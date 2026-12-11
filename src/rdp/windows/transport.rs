//! mstsc-side out-of-process COM/DVC transport.

use std::ffi::c_void;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, Mutex, Weak};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tracing::{debug, error, info, warn};
use windows_core::AgileReference;
use windows_core::{
    implement, Error, IUnknown, IUnknownImpl, Interface, OutRef, Ref, BOOL, BSTR, GUID, HRESULT,
    PSTR,
};

use super::bindings::{
    CloseHandle, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_OUTOFMEMORY, E_POINTER, HANDLE, S_OK,
};
use super::bindings::{
    CoInitializeEx, CoRegisterClassObject, CoResumeClassObjects, CoRevokeClassObject,
    CoUninitialize, IClassFactory, IClassFactory_Impl, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED,
    REGCLS_MULTIPLEUSE, REGCLS_SUSPENDED,
};
use super::bindings::{CreateEventW, SetEvent, WaitForSingleObject, INFINITE};
use super::bindings::{
    IWTSListener, IWTSListenerCallback, IWTSListenerCallback_Impl, IWTSPlugin, IWTSPlugin_Impl,
    IWTSVirtualChannel, IWTSVirtualChannelCallback, IWTSVirtualChannelCallback_Impl,
    IWTSVirtualChannelManager,
};
use super::bindings::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_SHUTDOWN_EVENT,
};
use super::pipe;
use super::registration::PLUGIN_CLSID;

pub const CHANNEL_NAME: &str = "alighieri::rdp::v1";
const CHANNEL_NAME_NUL: &[u8] = b"alighieri::rdp::v1\0";
const BRIDGE_QUEUE_CAPACITY: usize = 512;
const MAX_CALLBACK_BYTES: u32 = 65_536;
/// Conservative maximum accepted by every supported mstsc DVC implementation.
const DVC_WRITE_CHUNK: usize = 1_590;

const TRUE: BOOL = BOOL(1);
const FALSE: BOOL = BOOL(0);

static SHUTDOWN_EVENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

fn shutdown_handle() -> HANDLE {
    SHUTDOWN_EVENT.load(Ordering::Acquire)
}

unsafe extern "system" fn console_handler(control: u32) -> BOOL {
    if matches!(
        control,
        CTRL_C_EVENT | CTRL_BREAK_EVENT | CTRL_CLOSE_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        let event = shutdown_handle();
        if !event.is_null() {
            // SAFETY: `run_com_server` publishes a live manual-reset event until
            // after the handler is removed.
            unsafe {
                let _ = SetEvent(event);
            }
        }
        TRUE
    } else {
        FALSE
    }
}

#[derive(Default)]
struct BridgeHub {
    active: Mutex<Option<Weak<SessionBridge>>>,
}

impl BridgeHub {
    fn open(&self, channel: &IWTSVirtualChannel) -> windows_core::Result<Arc<SessionBridge>> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| Error::new(E_OUTOFMEMORY, "bridge lock poisoned"))?;
        if let Some(existing) = active.as_ref().and_then(Weak::upgrade) {
            if !existing.is_closed() {
                return Err(Error::new(
                    E_OUTOFMEMORY,
                    "an Alighieri DVC is already active",
                ));
            }
        }

        let agile = AgileReference::new(channel)?;
        let session = SessionBridge::start(agile)?;
        *active = Some(Arc::downgrade(&session));
        Ok(session)
    }

    fn close_active(&self) {
        if let Ok(active) = self.active.lock() {
            if let Some(session) = active.as_ref().and_then(Weak::upgrade) {
                session.close();
            }
        }
    }
}

struct SessionBridge {
    inbound: mpsc::Sender<Vec<u8>>,
    stop: watch::Sender<bool>,
    closed: AtomicBool,
}

impl SessionBridge {
    fn start(channel: AgileReference<IWTSVirtualChannel>) -> windows_core::Result<Arc<Self>> {
        let (inbound_tx, inbound_rx) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let (outbound_tx, outbound_rx) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let (stop, stop_rx) = watch::channel(false);
        let session = Arc::new(Self {
            inbound: inbound_tx,
            stop,
            closed: AtomicBool::new(false),
        });

        spawn_channel_writer(session.clone(), channel, outbound_rx).map_err(|error| {
            Error::new(
                E_OUTOFMEMORY,
                format!("failed to start DVC writer: {error}"),
            )
        })?;
        if let Err(error) = spawn_pipe_bridge(session.clone(), inbound_rx, outbound_tx, stop_rx) {
            session.close();
            return Err(Error::new(
                E_OUTOFMEMORY,
                format!("failed to start named-pipe bridge: {error}"),
            ));
        }
        Ok(session)
    }

    fn on_data(&self, data: &[u8]) -> windows_core::Result<()> {
        if self.is_closed() {
            return Ok(());
        }
        match self.inbound.try_send(data.to_vec()) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.close();
                Err(Error::new(
                    E_OUTOFMEMORY,
                    "Alighieri DVC receive queue is full",
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
        }
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.stop.send_replace(true);
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

impl Drop for SessionBridge {
    fn drop(&mut self) {
        self.close();
    }
}

fn spawn_channel_writer(
    session: Arc<SessionBridge>,
    channel: AgileReference<IWTSVirtualChannel>,
    mut outbound: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("alighieri-rdp-dvc-writer".into())
        .spawn(move || {
            // SAFETY: this thread owns one balanced MTA initialization.
            let initialized = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED as u32) }.is_ok();
            if !initialized {
                error!("failed to initialize the DVC writer COM apartment");
                session.close();
                return;
            }

            let result = channel.resolve().and_then(|resolved| {
                let writes = (|| -> windows_core::Result<()> {
                    while let Some(mut data) = outbound.blocking_recv() {
                        for chunk in data.chunks_mut(DVC_WRITE_CHUNK) {
                            if session.is_closed() {
                                return Ok(());
                            }
                            // A chunk is at most DVC_WRITE_CHUNK bytes, so it fits in u32.
                            let size = chunk.len() as u32;
                            // SAFETY: the resolved proxy is used only in this initialized
                            // apartment and `Write` copies the live chunk before returning.
                            unsafe {
                                resolved
                                    .Write(size, chunk.as_mut_ptr(), None::<&IUnknown>)
                                    .ok()?;
                            }
                        }
                    }
                    Ok(())
                })();
                // This is outside every DVC callback. Closing here makes pipe loss
                // visible to WTS immediately instead of waiting for keepalive expiry.
                let close = unsafe { resolved.Close() }.ok();
                drop(resolved);
                writes.and(close)
            });
            drop(channel);
            if let Err(error) = result {
                warn!(%error, "RDP DVC writer stopped");
            }
            session.close();
            // SAFETY: balances the successful initialization above on this thread.
            unsafe { CoUninitialize() };
        })?;
    Ok(())
}

fn spawn_pipe_bridge(
    session: Arc<SessionBridge>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<Vec<u8>>,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("alighieri-rdp-pipe".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    error!(%error, "failed to create local bridge runtime");
                    session.close();
                    return;
                }
            };
            runtime.block_on(async {
                let result = run_pipe_bridge(&mut inbound, &outbound, &mut stop).await;
                if let Err(error) = result {
                    debug!(%error, "local RDP pipe bridge stopped");
                }
                session.close();
            });
        })?;
    Ok(())
}

async fn run_pipe_bridge(
    inbound: &mut mpsc::Receiver<Vec<u8>>,
    outbound: &mpsc::Sender<Vec<u8>>,
    stop: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let pipe = pipe::create_server()?;
    tokio::select! {
        result = pipe.connect() => result?,
        _ = stop.wait_for(|value| *value) => return Ok(()),
    }
    info!(
        pipe = pipe::PIPE_NAME,
        "Alighieri connected to the RDP channel bridge"
    );

    pump_pipe_bridge(pipe, inbound, outbound, stop).await
}

async fn pump_pipe_bridge<T>(
    pipe: T,
    inbound: &mut mpsc::Receiver<Vec<u8>>,
    outbound: &mpsc::Sender<Vec<u8>>,
    stop: &mut watch::Receiver<bool>,
) -> io::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(pipe);
    let to_pipe = async {
        while let Some(data) = inbound.recv().await {
            writer.write_all(&data).await?;
        }
        Ok(())
    };
    let to_channel = async {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            let count = reader.read(&mut buffer).await?;
            if count == 0 {
                return Ok(());
            }
            outbound
                .send(buffer[..count].to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DVC writer closed"))?;
        }
    };
    // Each direction must remain independently pollable under backpressure.
    // Keep shutdown outside both complete forwarding loops so it can cancel
    // pending pipe writes and queue sends, releasing the pipe and COM writer.
    tokio::select! {
        biased;
        _ = stop.wait_for(|value| *value) => Ok(()),
        result = to_pipe => result,
        result = to_channel => result,
    }
}

// COM implementations must be `Send + Sync`, which raw interface pointers are
// not; the mstsc proxies retained for the plugin lifetime are held through
// agile references instead.
#[implement(IWTSPlugin, IWTSListenerCallback)]
struct RdpPlugin {
    listener: Mutex<Option<AgileReference<IWTSListener>>>,
    manager: Mutex<Option<AgileReference<IWTSVirtualChannelManager>>>,
    session: Mutex<Option<Weak<SessionBridge>>>,
    hub: Arc<BridgeHub>,
}

impl RdpPlugin {
    fn new(hub: Arc<BridgeHub>) -> Self {
        Self {
            listener: Mutex::new(None),
            manager: Mutex::new(None),
            session: Mutex::new(None),
            hub,
        }
    }

    fn close_owned_session(&self) {
        if let Ok(session) = self.session.lock() {
            if let Some(session) = session.as_ref().and_then(Weak::upgrade) {
                session.close();
            }
        }
    }

    /// Starts the bridge for a new DVC. `Ok(None)` rejects the channel
    /// without failing the COM call, e.g. when a session is already active.
    fn accept_channel(
        &self,
        channel: Option<&IWTSVirtualChannel>,
    ) -> windows_core::Result<Option<IWTSVirtualChannelCallback>> {
        let channel = channel.ok_or_else(|| Error::new(E_INVALIDARG, "null DVC"))?;
        // Acquire the only fallible per-plugin state before starting bridge
        // threads. If this mutex were poisoned after `hub.open`, those threads
        // would otherwise retain an ownerless live session.
        let mut owned_session = self
            .session
            .lock()
            .map_err(|_| Error::new(E_OUTOFMEMORY, "session lock poisoned"))?;
        let session = match self.hub.open(channel) {
            Ok(session) => session,
            Err(error) => {
                warn!(%error, "rejected additional RDP DVC");
                return Ok(None);
            }
        };
        *owned_session = Some(Arc::downgrade(&session));
        drop(owned_session);
        Ok(Some(RdpChannelCallback { session }.into()))
    }
}

impl Drop for RdpPlugin {
    fn drop(&mut self) {
        self.close_owned_session();
    }
}

impl RdpPlugin_Impl {
    fn initialize(
        &self,
        channel_manager: Ref<'_, IWTSVirtualChannelManager>,
    ) -> windows_core::Result<()> {
        let manager = channel_manager
            .as_ref()
            .ok_or_else(|| Error::new(E_INVALIDARG, "null manager"))?;
        // The `implement` declaration above advertises IWTSListenerCallback, so
        // this conversion is checked at compile time and cannot fail.
        let callback: IWTSListenerCallback = self.to_interface();
        // `CreateListener` only reads the NUL-terminated name; a local copy
        // supplies the mutable pointer its generated signature asks for.
        let mut name = CHANNEL_NAME_NUL.to_vec();
        let mut listener = None;
        // SAFETY: `name` is ASCII, NUL-terminated and live for the call, and
        // `listener` is a valid out slot that receives an owned reference.
        unsafe { manager.CreateListener(PSTR(name.as_mut_ptr()), 0, &callback, &mut listener) }
            .ok()?;
        let listener = listener.ok_or_else(|| Error::new(E_POINTER, "null DVC listener"))?;
        let listener = AgileReference::new(&listener)?;
        let manager = AgileReference::new(manager)?;
        *self
            .listener
            .lock()
            .map_err(|_| Error::new(E_OUTOFMEMORY, "listener lock poisoned"))? = Some(listener);
        *self
            .manager
            .lock()
            .map_err(|_| Error::new(E_OUTOFMEMORY, "manager lock poisoned"))? = Some(manager);
        info!(
            channel = CHANNEL_NAME,
            "registered RDP Dynamic Virtual Channel listener"
        );
        Ok(())
    }

    fn new_channel_connection(
        &self,
        channel: Ref<'_, IWTSVirtualChannel>,
        accept: *mut BOOL,
        callback: OutRef<'_, IWTSVirtualChannelCallback>,
    ) -> windows_core::Result<()> {
        if accept.is_null() || callback.is_null() {
            return Err(Error::new(E_INVALIDARG, "null DVC callback output"));
        }
        // SAFETY: COM supplies writable, potentially uninitialized out storage
        // when this pointer is non-null; reject until the bridge has started.
        unsafe { ptr::write(accept, FALSE) };
        // `OutRef::write` consumes the out parameter and never reads or drops
        // the uninitialized previous value, so it is written exactly once on
        // every path: the callback only after the bridge started, else `None`.
        match self.accept_channel(channel.as_ref()) {
            Ok(Some(channel_callback)) => {
                // SAFETY: `accept` was validated and initialized above.
                unsafe { ptr::write(accept, TRUE) };
                callback.write(Some(channel_callback))?;
                info!(
                    channel = CHANNEL_NAME,
                    "accepted RDP Dynamic Virtual Channel"
                );
                Ok(())
            }
            Ok(None) => callback.write(None),
            Err(error) => {
                callback.write(None)?;
                Err(error)
            }
        }
    }
}

// The generated implementation traits return the raw HRESULT. Fallible bodies
// keep `windows_core::Result` and convert at the trait boundary, exactly as the
// previous generated vtable shims did.
impl IWTSPlugin_Impl for RdpPlugin_Impl {
    fn Initialize(&self, channel_manager: Ref<'_, IWTSVirtualChannelManager>) -> HRESULT {
        self.initialize(channel_manager).into()
    }

    fn Connected(&self) -> HRESULT {
        info!("mstsc connected");
        S_OK
    }

    fn Disconnected(&self, disconnect_code: u32) -> HRESULT {
        info!(disconnect_code, "mstsc disconnected");
        self.close_owned_session();
        S_OK
    }

    fn Terminated(&self) -> HRESULT {
        self.close_owned_session();
        if let Ok(mut listener) = self.listener.lock() {
            *listener = None;
        }
        if let Ok(mut manager) = self.manager.lock() {
            *manager = None;
        }
        info!("RDP DVC plugin terminated");
        S_OK
    }
}

impl IWTSListenerCallback_Impl for RdpPlugin_Impl {
    fn OnNewChannelConnection(
        &self,
        channel: Ref<'_, IWTSVirtualChannel>,
        _data: &BSTR,
        accept: *mut BOOL,
        callback: OutRef<'_, IWTSVirtualChannelCallback>,
    ) -> HRESULT {
        self.new_channel_connection(channel, accept, callback)
            .into()
    }
}

#[implement(IWTSVirtualChannelCallback)]
struct RdpChannelCallback {
    session: Arc<SessionBridge>,
}

impl Drop for RdpChannelCallback {
    fn drop(&mut self) {
        // COM is not required to deliver OnClose when a client or proxy dies.
        // Closing from Drop wakes both bridge threads and releases the hub slot.
        self.session.close();
    }
}

impl RdpChannelCallback {
    fn data_received(&self, size: u32, buffer: *const u8) -> windows_core::Result<()> {
        if size == 0 {
            return Ok(());
        }
        if buffer.is_null() || size > MAX_CALLBACK_BYTES {
            self.session.close();
            return Err(Error::new(E_INVALIDARG, "invalid DVC callback buffer"));
        }
        // SAFETY: mstsc guarantees the callback buffer is readable for `size`
        // bytes during this call; it is copied before returning.
        let data = unsafe { std::slice::from_raw_parts(buffer, size as usize) };
        self.session.on_data(data)
    }
}

impl IWTSVirtualChannelCallback_Impl for RdpChannelCallback_Impl {
    fn OnDataReceived(&self, size: u32, buffer: *mut u8) -> HRESULT {
        // The buffer is input-only (`const` in the SDK); it is only read.
        self.data_received(size, buffer.cast_const()).into()
    }

    fn OnClose(&self) -> HRESULT {
        // Keep teardown out of the callback: signaling lets the dedicated COM
        // writer serialize the final Close and all proxy release operations.
        self.session.close();
        info!(channel = CHANNEL_NAME, "RDP Dynamic Virtual Channel closed");
        S_OK
    }
}

#[implement(IClassFactory)]
struct ClassFactory {
    hub: Arc<BridgeHub>,
}

impl ClassFactory {
    fn create_instance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> windows_core::Result<()> {
        if !object.is_null() {
            // SAFETY: a non-null COM out pointer is writable for this call.
            unsafe { *object = ptr::null_mut() };
        }
        if !outer.is_null() {
            return Err(Error::new(
                CLASS_E_NOAGGREGATION,
                "aggregation is unsupported",
            ));
        }
        if iid.is_null() || object.is_null() {
            return Err(Error::new(E_INVALIDARG, "null COM output"));
        }
        // SAFETY: validated pointers are supplied by COM; `query` AddRefs the
        // returned interface into the caller-owned out pointer.
        unsafe {
            let plugin: IWTSPlugin = RdpPlugin::new(self.hub.clone()).into();
            plugin.query(&*iid, object).ok()
        }
    }
}

impl IClassFactory_Impl for ClassFactory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<'_, IUnknown>,
        iid: *mut GUID,
        object: *mut *mut c_void,
    ) -> HRESULT {
        // The interface id is input-only (`REFIID`); it is only read.
        self.create_instance(outer, iid.cast_const(), object).into()
    }

    fn LockServer(&self, _lock: BOOL) -> HRESULT {
        S_OK
    }
}

/// Runs the free-threaded COM LocalServer until a console shutdown signal or
/// process termination. mstsc launches this entry point with `-Embedding`.
pub fn run() -> io::Result<()> {
    run_com_server().map_err(io::Error::other)
}

fn run_com_server() -> windows_core::Result<()> {
    // SAFETY: all COM/event registrations are balanced on this same main thread.
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED as u32).ok()?;
        let event = CreateEventW(None, true, false, None);
        if event.is_null() {
            // Capture the thread's last error before CoUninitialize can reset it.
            let error = Error::from_thread();
            CoUninitialize();
            return Err(error);
        }
        SHUTDOWN_EVENT.store(event, Ordering::Release);
        if let Err(error) = SetConsoleCtrlHandler(Some(console_handler), true).ok() {
            SHUTDOWN_EVENT.store(ptr::null_mut(), Ordering::Release);
            let _ = CloseHandle(event);
            CoUninitialize();
            return Err(error);
        }

        let hub = Arc::new(BridgeHub::default());
        let factory: IClassFactory = ClassFactory { hub: hub.clone() }.into();
        // COM only reads the class id; the local copy supplies the mutable
        // pointer the generated signature asks for.
        let mut clsid = PLUGIN_CLSID;
        let mut cookie = 0;
        if let Err(error) = CoRegisterClassObject(
            &mut clsid,
            &factory,
            CLSCTX_LOCAL_SERVER,
            (REGCLS_MULTIPLEUSE | REGCLS_SUSPENDED) as u32,
            &mut cookie,
        )
        .ok()
        {
            drop(factory);
            let _ = SetConsoleCtrlHandler(Some(console_handler), false);
            SHUTDOWN_EVENT.store(ptr::null_mut(), Ordering::Release);
            let _ = CloseHandle(event);
            CoUninitialize();
            return Err(error);
        }
        if let Err(error) = CoResumeClassObjects().ok() {
            let _ = CoRevokeClassObject(cookie);
            drop(factory);
            let _ = SetConsoleCtrlHandler(Some(console_handler), false);
            SHUTDOWN_EVENT.store(ptr::null_mut(), Ordering::Release);
            let _ = CloseHandle(event);
            CoUninitialize();
            return Err(error);
        }

        info!(clsid = %format!("{{{PLUGIN_CLSID:?}}}"), "RDP transport COM LocalServer ready");
        WaitForSingleObject(event, INFINITE);
        hub.close_active();
        let _ = CoRevokeClassObject(cookie);
        drop(factory);
        let _ = SetConsoleCtrlHandler(Some(console_handler), false);
        SHUTDOWN_EVENT.store(ptr::null_mut(), Ordering::Release);
        let _ = CloseHandle(event);
        CoUninitialize();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_session() -> (Arc<SessionBridge>, watch::Receiver<bool>) {
        let (inbound, _inbound_rx) = mpsc::channel(1);
        let (stop, stop_rx) = watch::channel(false);
        (
            Arc::new(SessionBridge {
                inbound,
                stop,
                closed: AtomicBool::new(false),
            }),
            stop_rx,
        )
    }

    #[test]
    fn callback_drop_closes_the_bridge_without_on_close() {
        let (session, stop) = test_session();
        drop(RdpChannelCallback {
            session: session.clone(),
        });

        assert!(session.is_closed());
        assert!(*stop.borrow());
    }

    #[test]
    fn plugin_drop_closes_its_owned_bridge() {
        let (session, stop) = test_session();
        let plugin = RdpPlugin::new(Arc::new(BridgeHub::default()));
        *plugin.session.lock().unwrap() = Some(Arc::downgrade(&session));
        drop(plugin);

        assert!(session.is_closed());
        assert!(*stop.borrow());
    }

    #[tokio::test]
    async fn stalled_pipe_write_does_not_block_reverse_traffic_or_shutdown() {
        let (pipe, mut client) = tokio::io::duplex(1);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(1);
        let (outbound_tx, mut outbound_rx) = mpsc::channel(1);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        inbound_tx.send(vec![1; 64]).await.unwrap();
        let bridge = tokio::spawn(async move {
            pump_pipe_bridge(pipe, &mut inbound_rx, &outbound_tx, &mut stop_rx).await
        });

        // Reading one byte proves the bridge is writing a message much larger
        // than the pipe capacity; leave the rest unread while sending back.
        let mut byte = [0];
        client.read_exact(&mut byte).await.unwrap();
        client.write_all(b"x").await.unwrap();
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(1), outbound_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            b"x"
        );
        stop_tx.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(1), bridge)
            .await
            .expect("shutdown must cancel the pending write")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stalled_outbound_queue_does_not_block_inbound_traffic_or_shutdown() {
        let (pipe, mut client) = tokio::io::duplex(1);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(1);
        let (outbound_tx, _outbound_rx) = mpsc::channel(1);
        outbound_tx.send(b"full".to_vec()).await.unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let bridge = tokio::spawn(async move {
            pump_pipe_bridge(pipe, &mut inbound_rx, &outbound_tx, &mut stop_rx).await
        });
        // Two bytes in a one-byte pipe prove the bridge has begun consuming
        // outbound traffic even though its next queue send cannot complete.
        client.write_all(b"ab").await.unwrap();
        inbound_tx.send(b"x".to_vec()).await.unwrap();
        let mut byte = [0];
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.read_exact(&mut byte),
        )
        .await
        .expect("reverse traffic must remain live")
        .unwrap();
        assert_eq!(&byte, b"x");
        stop_tx.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(1), bridge)
            .await
            .expect("shutdown must cancel the pending send")
            .unwrap()
            .unwrap();
    }
}
