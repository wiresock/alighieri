//! Bounded ALRD session multiplexing shared by the local connector and agent.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinError, JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior};
use tracing::debug;

use super::protocol::{
    self, canonicalize_address, CloseReason, Frame, Hello, NegotiatedLimits, OpenErrorCode, Role,
    CONTROL_QUEUE_CAPACITY, DATA_QUEUE_CAPACITY, MAX_RESOLVE_ADDRESSES,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(45);
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(45);
const READER_QUEUE_CAPACITY: usize = 256;
const WORKER_QUEUE_CAPACITY: usize = 256;
const SESSION_CONTROL_BURST: usize = 8;

static NEXT_GENERATION_NONCE: AtomicU64 = AtomicU64::new(1);
// OS resolver calls cannot be cancelled. Keep their permits inside the actual
// blocking jobs, so timeouts and reconnects cannot accumulate unbounded jobs.
static DNS_WORKER_SLOTS: Semaphore = Semaphore::const_new(protocol::MAX_STREAMS as usize);

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub(crate) enum MuxError {
    #[error("RDP transport is not connected")]
    Unavailable,
    #[error("RDP transport operation timed out")]
    Timeout,
    #[error("RDP session closed: {0}")]
    SessionClosed(String),
    #[error("RDP protocol error: {0}")]
    Protocol(String),
    #[error("RDP transport I/O error: {0}")]
    Transport(String),
    #[error("RDP stream resource limit reached")]
    ResourceLimit,
    #[error("RDP stream ID space exhausted")]
    StreamIdExhausted,
    #[error("invalid RDP stream state: {0}")]
    InvalidState(&'static str),
    #[error("address {0} was not returned by remote resolution")]
    InvalidCandidate(SocketAddr),
    #[error("remote operation failed ({code:?}): {diagnostic}")]
    Remote {
        code: OpenErrorCode,
        diagnostic: String,
    },
}

impl MuxError {
    pub(crate) fn into_io(self) -> io::Error {
        let kind = match &self {
            Self::Unavailable | Self::SessionClosed(_) => io::ErrorKind::NotConnected,
            Self::Timeout
            | Self::Remote {
                code: OpenErrorCode::Timeout,
                ..
            } => io::ErrorKind::TimedOut,
            Self::ResourceLimit | Self::StreamIdExhausted => io::ErrorKind::OutOfMemory,
            Self::InvalidCandidate(_) | Self::InvalidState(_) | Self::Protocol(_) => {
                io::ErrorKind::InvalidData
            }
            Self::Remote {
                code: OpenErrorCode::ConnectionRefused,
                ..
            } => io::ErrorKind::ConnectionRefused,
            Self::Remote {
                code: OpenErrorCode::HostUnreachable,
                ..
            } => io::ErrorKind::HostUnreachable,
            Self::Remote {
                code: OpenErrorCode::NetworkUnreachable,
                ..
            } => io::ErrorKind::NetworkUnreachable,
            Self::Remote {
                code: OpenErrorCode::PolicyDenied,
                ..
            } => io::ErrorKind::PermissionDenied,
            Self::Remote {
                code: OpenErrorCode::AddressTypeUnsupported,
                ..
            } => io::ErrorKind::Unsupported,
            Self::Remote { .. } | Self::Transport(_) => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }
}

impl From<protocol::FrameIoError> for MuxError {
    fn from(error: protocol::FrameIoError) -> Self {
        match error {
            protocol::FrameIoError::Io(error) => Self::Transport(error.to_string()),
            protocol::FrameIoError::Protocol(error) => Self::Protocol(error.to_string()),
        }
    }
}

fn protocol_error(message: impl Into<String>) -> MuxError {
    MuxError::Protocol(message.into())
}

fn operation_deadline(timeout: Duration) -> Result<Instant, MuxError> {
    Instant::now()
        .checked_add(timeout)
        .ok_or(MuxError::InvalidState(
            "operation timeout exceeds clock range",
        ))
}

async fn session_operation<T>(
    operation: impl Future<Output = Result<T, MuxError>>,
) -> Result<T, MuxError> {
    // A healthy but very slowly draining writer must not let a queue send or
    // stream gate suspend the driver's keepalive/cancellation checks forever.
    tokio::time::timeout(FRAME_WRITE_TIMEOUT, operation)
        .await
        .map_err(|_| MuxError::Timeout)?
}

fn generation_nonce() -> u64 {
    let clock = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    clock
        ^ (u64::from(std::process::id()) << 32)
        ^ NEXT_GENERATION_NONCE.fetch_add(1, Ordering::Relaxed)
}

async fn handshake<T>(io: &mut T, role: Role) -> Result<NegotiatedLimits, MuxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let local = Hello::new(role, generation_nonce());
    tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        protocol::write_frame(io, &Frame::Hello(local.clone())).await?;
        io.flush()
            .await
            .map_err(|error| MuxError::Transport(error.to_string()))?;
        let peer = match protocol::read_frame(io).await? {
            Frame::Hello(peer) => peer,
            frame => {
                return Err(protocol_error(format!(
                    "expected HELLO, received {:?}",
                    frame.message_type()
                )))
            }
        };
        local
            .negotiate(&peer)
            .map_err(|error| MuxError::Protocol(error.to_string()))
    })
    .await
    .map_err(|_| MuxError::Timeout)?
}

#[derive(Clone)]
pub(crate) struct ClientHandle {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    commands: mpsc::Sender<ClientCommand>,
    slots: Arc<Semaphore>,
    admission: AsyncMutex<()>,
    next_stream_id: AtomicU32,
    shutdown: Arc<Notify>,
}

impl ClientHandle {
    pub(crate) async fn resolve(
        &self,
        hostname: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ResolvedTarget, MuxError> {
        let validation = Frame::Resolve {
            stream_id: 1,
            port,
            hostname: hostname.to_owned(),
        };
        validation
            .validate()
            .map_err(|error| MuxError::Protocol(error.to_string()))?;
        let deadline = operation_deadline(timeout)?;
        let permit = tokio::time::timeout_at(deadline, self.inner.slots.clone().acquire_owned())
            .await
            .map_err(|_| MuxError::Timeout)?
            .map_err(|_| MuxError::Unavailable)?;
        let admission = tokio::time::timeout_at(deadline, self.inner.admission.lock())
            .await
            .map_err(|_| MuxError::Timeout)?;
        let stream_id = self.allocate_stream_id()?;
        let hostname = hostname.to_owned();
        let (reply, response) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.inner.commands.send(ClientCommand::Resolve {
                stream_id,
                hostname,
                port,
                reply,
                permit,
            }),
        )
        .await
        .map_err(|_| MuxError::Timeout)?
        .map_err(|_| MuxError::Unavailable)?;
        let mut cancellation = PendingClose::new(self, stream_id);
        drop(admission);
        match tokio::time::timeout_at(deadline, response).await {
            Ok(Ok(Ok(candidates))) => {
                cancellation.disarm();
                Ok(ResolvedTarget {
                    handle: self.clone(),
                    stream_id,
                    candidates,
                    finished: false,
                })
            }
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(MuxError::Unavailable),
            Err(_) => Err(MuxError::Timeout),
        }
    }

    pub(crate) async fn open_ip(
        &self,
        address: SocketAddr,
        timeout: Duration,
    ) -> Result<RdpStream, MuxError> {
        let address = canonicalize_address(address);
        Frame::Open {
            stream_id: 1,
            address,
        }
        .validate()
        .map_err(|error| MuxError::Protocol(error.to_string()))?;
        let deadline = operation_deadline(timeout)?;
        let permit = tokio::time::timeout_at(deadline, self.inner.slots.clone().acquire_owned())
            .await
            .map_err(|_| MuxError::Timeout)?
            .map_err(|_| MuxError::Unavailable)?;
        let admission = tokio::time::timeout_at(deadline, self.inner.admission.lock())
            .await
            .map_err(|_| MuxError::Timeout)?;
        let stream_id = self.allocate_stream_id()?;
        let (reply, response) = oneshot::channel();
        tokio::time::timeout_at(
            deadline,
            self.inner.commands.send(ClientCommand::OpenIp {
                stream_id,
                address,
                reply,
                permit,
            }),
        )
        .await
        .map_err(|_| MuxError::Timeout)?
        .map_err(|_| MuxError::Unavailable)?;
        let mut cancellation = PendingClose::new(self, stream_id);
        drop(admission);
        match tokio::time::timeout_at(deadline, response).await {
            Ok(Ok(Ok(stream))) => {
                cancellation.disarm();
                Ok(stream)
            }
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(MuxError::Unavailable),
            Err(_) => Err(MuxError::Timeout),
        }
    }

    #[allow(deprecated, reason = "try_update requires Rust 1.95; MSRV is 1.88")]
    fn allocate_stream_id(&self) -> Result<u32, MuxError> {
        self.inner
            .next_stream_id
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_add(2)
            })
            .map_err(|_| {
                self.inner.shutdown.notify_one();
                MuxError::StreamIdExhausted
            })
    }

    fn close_best_effort(&self, stream_id: u32) {
        let command = ClientCommand::Close { stream_id };
        match self.inner.commands.try_send(command) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                debug!(
                    stream_id,
                    "RDP cancellation queue is full; terminating the generation"
                );
                // This notification cannot be lost, even before the driver is
                // first polled. Failing the generation keeps cancellation both
                // bounded and non-lossy without spawning an unbounded sender.
                self.inner.shutdown.notify_one();
            }
        }
    }
}

/// Owns cancellation once an operation has entered the mux, including when its
/// caller drops the future instead of waiting for the explicit timeout.
struct PendingClose {
    handle: ClientHandle,
    stream_id: u32,
    armed: bool,
}

impl PendingClose {
    fn new(handle: &ClientHandle, stream_id: u32) -> Self {
        Self {
            handle: handle.clone(),
            stream_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingClose {
    fn drop(&mut self) {
        if self.armed {
            self.handle.close_best_effort(self.stream_id);
        }
    }
}

pub(crate) struct ResolvedTarget {
    handle: ClientHandle,
    stream_id: u32,
    candidates: Vec<SocketAddr>,
    finished: bool,
}

impl ResolvedTarget {
    pub(crate) fn candidates(&self) -> &[SocketAddr] {
        &self.candidates
    }

    pub(crate) async fn open(
        &mut self,
        address: SocketAddr,
        timeout: Duration,
    ) -> Result<RdpStream, MuxError> {
        if self.finished {
            return Err(MuxError::InvalidState("resolved target was already opened"));
        }
        let address = canonicalize_address(address);
        if !self.candidates.contains(&address) {
            return Err(MuxError::InvalidCandidate(address));
        }
        let deadline = operation_deadline(timeout)?;
        // A cancelled OPEN cannot be retried: its outcome is unknown. Only an
        // explicit remote OPEN_ERROR restores the resolved candidate set.
        self.finished = true;
        let mut cancellation = PendingClose::new(&self.handle, self.stream_id);
        let (reply, response) = oneshot::channel();
        let operation = async {
            self.handle
                .inner
                .commands
                .send(ClientCommand::Open {
                    stream_id: self.stream_id,
                    address,
                    reply,
                })
                .await
                .map_err(|_| MuxError::Unavailable)?;
            response.await.map_err(|_| MuxError::Unavailable)?
        };
        match tokio::time::timeout_at(deadline, operation).await {
            Ok(Ok(stream)) => {
                cancellation.disarm();
                Ok(stream)
            }
            Ok(Err(error)) => {
                if matches!(error, MuxError::Remote { .. }) {
                    cancellation.disarm();
                    self.finished = false;
                }
                Err(error)
            }
            Err(_) => Err(MuxError::Timeout),
        }
    }

    /// Opens one resolved candidate on behalf of `dns.tryall`. The resolved
    /// stream is reused while every earlier OPEN on it ended with an explicit
    /// remote error. Once an OPEN was cancelled locally, typically by its
    /// timeout, that stream is closed with an unknown outcome and can carry
    /// nothing else, so each further candidate gets a fresh IP-literal stream
    /// in the same generation. Only addresses the agent returned are accepted
    /// either way, and every attempt is bounded by its own `timeout`. Callers
    /// stop at the first success.
    pub(crate) async fn open_candidate(
        &mut self,
        address: SocketAddr,
        timeout: Duration,
    ) -> Result<RdpStream, MuxError> {
        if self.can_retry() {
            return self.open(address, timeout).await;
        }
        let address = canonicalize_address(address);
        if !self.candidates.contains(&address) {
            return Err(MuxError::InvalidCandidate(address));
        }
        self.handle.open_ip(address, timeout).await
    }

    pub(crate) fn can_retry(&self) -> bool {
        !self.finished
    }
}

impl Drop for ResolvedTarget {
    fn drop(&mut self) {
        if !self.finished {
            self.handle.close_best_effort(self.stream_id);
        }
    }
}

enum ClientCommand {
    Resolve {
        stream_id: u32,
        hostname: String,
        port: u16,
        reply: oneshot::Sender<Result<Vec<SocketAddr>, MuxError>>,
        permit: OwnedSemaphorePermit,
    },
    Open {
        stream_id: u32,
        address: SocketAddr,
        reply: oneshot::Sender<Result<RdpStream, MuxError>>,
    },
    OpenIp {
        stream_id: u32,
        address: SocketAddr,
        reply: oneshot::Sender<Result<RdpStream, MuxError>>,
        permit: OwnedSemaphorePermit,
    },
    Close {
        stream_id: u32,
    },
}

struct StreamState {
    inbound: VecDeque<u8>,
    outbound: VecDeque<u8>,
    returned_credit: u32,
    receive_credit: u32,
    inbound_eof: bool,
    write_shutdown: bool,
    shutdown_sent: bool,
    dropped: bool,
    close_queued: bool,
    close_reason: CloseReason,
    remote_closed: bool,
    failure: Option<(io::ErrorKind, String)>,
    pending_outbound: usize,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
}

struct StreamShared {
    state: Mutex<StreamState>,
    capacity: usize,
    event: Notify,
    credit_event: Notify,
    remote_close_event: Notify,
    peer_credit: CreditWindow,
    send_gate: AsyncMutex<()>,
    receive_credit_gate: AsyncMutex<()>,
}

impl StreamShared {
    fn new(window: u32) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(StreamState {
                inbound: VecDeque::with_capacity(window as usize),
                outbound: VecDeque::with_capacity(window as usize),
                returned_credit: 0,
                receive_credit: window,
                inbound_eof: false,
                write_shutdown: false,
                shutdown_sent: false,
                dropped: false,
                close_queued: false,
                close_reason: CloseReason::Normal,
                remote_closed: false,
                failure: None,
                pending_outbound: 0,
                read_waker: None,
                write_waker: None,
                flush_waker: None,
            }),
            capacity: window as usize,
            event: Notify::new(),
            credit_event: Notify::new(),
            remote_close_event: Notify::new(),
            peer_credit: CreditWindow::new(window),
            send_gate: AsyncMutex::new(()),
            receive_credit_gate: AsyncMutex::new(()),
        })
    }

    fn push_inbound(&self, payload: &[u8]) -> Result<(), MuxError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("stream buffer lock poisoned"))?;
        if state.inbound_eof || state.remote_closed {
            return Err(protocol_error("DATA arrived after peer write shutdown"));
        }
        if payload.len() > state.receive_credit as usize {
            return Err(protocol_error("peer sent DATA without receive credit"));
        }
        if payload.len() > self.capacity.saturating_sub(state.inbound.len()) {
            return Err(protocol_error(
                "peer exceeded the negotiated receive window",
            ));
        }
        state.receive_credit -= payload.len() as u32;
        state.inbound.extend(payload.iter().copied());
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
        Ok(())
    }

    fn finish_inbound(&self) -> Result<(), MuxError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("stream buffer lock poisoned"))?;
        if state.inbound_eof {
            return Err(protocol_error("duplicate SHUTDOWN_WRITE"));
        }
        state.inbound_eof = true;
        if let Some(waker) = state.read_waker.take() {
            waker.wake();
        }
        Ok(())
    }

    fn remote_close(&self, reason: CloseReason) {
        if let Ok(mut state) = self.state.lock() {
            state.remote_closed = true;
            state.inbound_eof = true;
            if reason != CloseReason::Normal {
                state.failure = Some((
                    io::ErrorKind::ConnectionReset,
                    format!("remote closed RDP stream: {reason:?}"),
                ));
            }
            state.outbound.clear();
            state.pending_outbound = 0;
            wake_all(&mut state);
        }
        self.peer_credit.close();
        self.event.notify_waiters();
        self.credit_event.notify_waiters();
        self.remote_close_event.notify_waiters();
    }

    fn session_failure(&self, error: &MuxError) {
        if let Ok(mut state) = self.state.lock() {
            state.remote_closed = true;
            state.inbound_eof = true;
            state.failure = Some((io::ErrorKind::ConnectionReset, error.to_string()));
            state.outbound.clear();
            state.pending_outbound = 0;
            wake_all(&mut state);
        }
        self.peer_credit.close();
        self.event.notify_waiters();
        self.credit_event.notify_waiters();
        self.remote_close_event.notify_waiters();
    }

    async fn wait_remote_close(&self) -> io::Result<()> {
        loop {
            let notified = self.remote_close_event.notified();
            {
                let state = self
                    .state
                    .lock()
                    .map_err(|_| io::Error::other("RDP stream lock poisoned"))?;
                if state.remote_closed {
                    return match &state.failure {
                        Some((kind, message)) => Err(io::Error::new(*kind, message.clone())),
                        None => Ok(()),
                    };
                }
            }
            notified.await;
        }
    }

    fn drop_local(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.dropped = true;
            state.outbound.clear();
            state.pending_outbound = 0;
            wake_all(&mut state);
        }
        self.peer_credit.close();
        self.event.notify_waiters();
        self.credit_event.notify_waiters();
    }

    fn set_close_reason(&self, reason: CloseReason) {
        if let Ok(mut state) = self.state.lock() {
            if state.close_reason == CloseReason::Normal {
                state.close_reason = reason;
            }
        }
    }

    async fn queue_close_once(
        &self,
        stream_id: u32,
        reason: CloseReason,
        ordered: &mpsc::Sender<Frame>,
    ) -> Result<bool, MuxError> {
        let _gate = self.send_gate.lock().await;
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| protocol_error("stream buffer lock poisoned"))?;
            if state.close_queued {
                return Ok(false);
            }
            state.close_queued = true;
        }
        ordered
            .send(Frame::Close { stream_id, reason })
            .await
            .map_err(|_| MuxError::Unavailable)?;
        Ok(true)
    }
}

fn wake_all(state: &mut StreamState) {
    if let Some(waker) = state.read_waker.take() {
        waker.wake();
    }
    if let Some(waker) = state.write_waker.take() {
        waker.wake();
    }
    if let Some(waker) = state.flush_waker.take() {
        waker.wake();
    }
}

struct CreditState {
    available: u32,
    closed: bool,
}

struct CreditWindow {
    maximum: u32,
    state: Mutex<CreditState>,
    notify: Notify,
}

impl CreditWindow {
    fn new(maximum: u32) -> Self {
        Self {
            maximum,
            state: Mutex::new(CreditState {
                available: maximum,
                closed: false,
            }),
            notify: Notify::new(),
        }
    }

    fn add(&self, credit: u32) -> Result<(), MuxError> {
        if credit == 0 {
            return Err(protocol_error("zero WINDOW_UPDATE"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| protocol_error("credit lock poisoned"))?;
        let Some(updated) = state.available.checked_add(credit) else {
            return Err(protocol_error("WINDOW_UPDATE overflow"));
        };
        if updated > self.maximum {
            return Err(protocol_error("WINDOW_UPDATE exceeds negotiated window"));
        }
        state.available = updated;
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    async fn take_up_to(&self, maximum: usize) -> Option<usize> {
        loop {
            let notified = self.notify.notified();
            if let Ok(mut state) = self.state.lock() {
                if state.closed {
                    return None;
                }
                if state.available != 0 {
                    let count = state.available.min(maximum as u32);
                    state.available -= count;
                    return Some(count as usize);
                }
            } else {
                return None;
            }
            notified.await;
        }
    }

    fn close(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.closed = true;
        }
        self.notify.notify_waiters();
    }
}

pub(crate) struct RdpStream {
    shared: Arc<StreamShared>,
    stream_id: u32,
    bound_address: SocketAddr,
}

impl std::fmt::Debug for RdpStream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RdpStream")
            .field("stream_id", &self.stream_id)
            .field("bound_address", &self.bound_address)
            .finish_non_exhaustive()
    }
}

impl RdpStream {
    #[cfg(test)]
    pub(crate) fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub(crate) fn bound_address(&self) -> SocketAddr {
        self.bound_address
    }

    pub(crate) fn set_close_reason(&self, reason: CloseReason) {
        self.shared.set_close_reason(reason);
    }

    /// Owned notification of full peer closure. A normal CLOSE permits the
    /// relay to drain inbound data; an error cancels both directions immediately.
    /// SHUTDOWN_WRITE alone never completes this future.
    pub(crate) fn closed(&self) -> impl Future<Output = io::Result<()>> + Send + 'static {
        let shared = self.shared.clone();
        async move { shared.wait_remote_close().await }
    }
}

impl AsyncRead for RdpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(io::Error::other("RDP stream lock poisoned"))),
        };
        if !state.inbound.is_empty() {
            let count = buffer.remaining().min(state.inbound.len());
            {
                let contiguous = state.inbound.make_contiguous();
                buffer.put_slice(&contiguous[..count]);
            }
            state.inbound.drain(..count);
            state.returned_credit += count as u32;
            drop(state);
            self.shared.credit_event.notify_one();
            return Poll::Ready(Ok(()));
        }
        if let Some((kind, message)) = state.failure.clone() {
            return Poll::Ready(Err(io::Error::new(kind, message)));
        }
        if state.inbound_eof || state.remote_closed {
            return Poll::Ready(Ok(()));
        }
        state.read_waker = Some(context.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for RdpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(io::Error::other("RDP stream lock poisoned"))),
        };
        if state.remote_closed || state.dropped {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RDP stream is closed",
            )));
        }
        if state.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RDP stream write half is shut down",
            )));
        }
        let available = self.shared.capacity.saturating_sub(state.outbound.len());
        if available == 0 {
            state.write_waker = Some(context.waker().clone());
            return Poll::Pending;
        }
        let count = available.min(buffer.len());
        state.outbound.extend(buffer[..count].iter().copied());
        state.pending_outbound += count;
        drop(state);
        self.shared.event.notify_one();
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(io::Error::other("RDP stream lock poisoned"))),
        };
        if let Some((kind, message)) = state.failure.clone() {
            return Poll::Ready(Err(io::Error::new(kind, message)));
        }
        if state.remote_closed || state.dropped {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RDP stream is closed",
            )));
        }
        if state.pending_outbound == 0 {
            return Poll::Ready(Ok(()));
        }
        state.flush_waker = Some(context.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(io::Error::other("RDP stream lock poisoned"))),
        };
        if let Some((kind, message)) = state.failure.clone() {
            return Poll::Ready(Err(io::Error::new(kind, message)));
        }
        if state.remote_closed {
            if state.shutdown_sent {
                // A later normal CLOSE cannot revoke an already completed
                // SHUTDOWN_WRITE (for example while the relay polls it again).
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "RDP stream is closed",
            )));
        }
        state.write_shutdown = true;
        if state.pending_outbound == 0 && state.shutdown_sent {
            return Poll::Ready(Ok(()));
        }
        state.flush_waker = Some(context.waker().clone());
        drop(state);
        self.shared.event.notify_one();
        Poll::Pending
    }
}

impl Drop for RdpStream {
    fn drop(&mut self) {
        self.shared.drop_local();
    }
}

struct StreamRecord {
    shared: Arc<StreamShared>,
    workers: Option<[JoinHandle<()>; 2]>,
    permit: Option<OwnedSemaphorePermit>,
}

impl Drop for StreamRecord {
    fn drop(&mut self) {
        if let Some(workers) = &self.workers {
            for worker in workers {
                worker.abort();
            }
        }
        // Dropping a session future (connector shutdown, agent cancellation,
        // or an early error) must wake callers holding the stream too.
        let unfinished = self
            .shared
            .state
            .lock()
            .is_ok_and(|state| !state.remote_closed && !state.dropped);
        if unfinished {
            self.shared
                .session_failure(&MuxError::SessionClosed("session driver stopped".into()));
        }
    }
}

enum WorkerEvent {
    LocalCloseQueued(u32),
    Stopped(u32),
}

fn spawn_stream(
    stream_id: u32,
    bound_address: SocketAddr,
    limits: NegotiatedLimits,
    ordered: mpsc::Sender<Frame>,
    events: mpsc::Sender<WorkerEvent>,
) -> (RdpStream, StreamRecord) {
    let shared = StreamShared::new(limits.receive_window);
    let outbound = tokio::spawn(outbound_worker(
        stream_id,
        limits.max_data as usize,
        shared.clone(),
        ordered.clone(),
        events,
    ));
    let credit = tokio::spawn(credit_worker(stream_id, shared.clone(), ordered));
    (
        RdpStream {
            shared: shared.clone(),
            stream_id,
            bound_address,
        },
        StreamRecord {
            shared,
            workers: Some([outbound, credit]),
            permit: None,
        },
    )
}

async fn outbound_worker(
    stream_id: u32,
    max_data: usize,
    shared: Arc<StreamShared>,
    ordered: mpsc::Sender<Frame>,
    events: mpsc::Sender<WorkerEvent>,
) {
    let mut local_close_queued = false;
    loop {
        let notified = shared.event.notified();
        let action = {
            let state = match shared.state.lock() {
                Ok(state) => state,
                Err(_) => break,
            };
            if state.remote_closed {
                OutboundAction::Stop
            } else if state.dropped {
                OutboundAction::Close
            } else if !state.outbound.is_empty() {
                OutboundAction::Data(state.outbound.len().min(max_data))
            } else if state.write_shutdown && !state.shutdown_sent {
                OutboundAction::Shutdown
            } else {
                OutboundAction::Wait
            }
        };
        match action {
            OutboundAction::Stop => break,
            OutboundAction::Close => {
                let reason = shared
                    .state
                    .lock()
                    .map(|state| state.close_reason)
                    .unwrap_or(CloseReason::Io);
                if let Ok(queued) = shared.queue_close_once(stream_id, reason, &ordered).await {
                    local_close_queued = queued;
                }
                break;
            }
            OutboundAction::Shutdown => {
                let _gate = shared.send_gate.lock().await;
                let should_send = match shared.state.lock() {
                    Ok(state) => {
                        !state.remote_closed
                            && !state.dropped
                            && state.write_shutdown
                            && !state.shutdown_sent
                    }
                    Err(_) => false,
                };
                if !should_send {
                    continue;
                }
                if ordered
                    .send(Frame::ShutdownWrite { stream_id })
                    .await
                    .is_err()
                {
                    break;
                }
                if let Ok(mut state) = shared.state.lock() {
                    state.shutdown_sent = true;
                    if state.pending_outbound == 0 {
                        if let Some(waker) = state.flush_waker.take() {
                            waker.wake();
                        }
                    }
                }
            }
            OutboundAction::Data(wanted) => {
                let Some(credit) = shared.peer_credit.take_up_to(wanted).await else {
                    // drop_local closes the credit window to wake this wait;
                    // the next iteration still needs to emit CLOSE.
                    continue;
                };
                let _gate = shared.send_gate.lock().await;
                let payload = {
                    let mut state = match shared.state.lock() {
                        Ok(state) => state,
                        Err(_) => break,
                    };
                    if state.dropped || state.remote_closed {
                        continue;
                    }
                    let count = credit.min(state.outbound.len());
                    let payload: Vec<u8> = state.outbound.drain(..count).collect();
                    if let Some(waker) = state.write_waker.take() {
                        waker.wake();
                    }
                    payload
                };
                if payload.is_empty() {
                    continue;
                }
                let count = payload.len();
                if ordered
                    .send(Frame::Data { stream_id, payload })
                    .await
                    .is_err()
                {
                    break;
                }
                if let Ok(mut state) = shared.state.lock() {
                    state.pending_outbound = state.pending_outbound.saturating_sub(count);
                    if state.pending_outbound == 0 {
                        if let Some(waker) = state.flush_waker.take() {
                            waker.wake();
                        }
                    }
                }
            }
            OutboundAction::Wait => notified.await,
        }
    }
    let event = if local_close_queued {
        WorkerEvent::LocalCloseQueued(stream_id)
    } else {
        WorkerEvent::Stopped(stream_id)
    };
    let _ = events.send(event).await;
}

enum OutboundAction {
    Data(usize),
    Shutdown,
    Close,
    Wait,
    Stop,
}

async fn credit_worker(stream_id: u32, shared: Arc<StreamShared>, ordered: mpsc::Sender<Frame>) {
    loop {
        let notified = shared.credit_event.notified();
        let has_credit = match shared.state.lock() {
            Ok(state) => {
                if state.dropped || state.remote_closed {
                    return;
                }
                state.returned_credit != 0
            }
            Err(_) => return,
        };
        if !has_credit {
            notified.await;
            continue;
        }
        let Ok(permit) = ordered.reserve().await else {
            return;
        };
        let _gate = shared.send_gate.lock().await;
        // Keep inbound DATA handling behind this gate until the corresponding
        // WINDOW_UPDATE is committed to the ordered writer queue and the local
        // advertised-credit counter is updated. This closes both possible
        // races: accepting bytes before advertising them, and rejecting bytes
        // that arrive immediately after the peer observes the update.
        let _receive_credit_gate = shared.receive_credit_gate.lock().await;
        let credit = match shared.state.lock() {
            Ok(mut state) => {
                if state.dropped || state.remote_closed {
                    return;
                }
                std::mem::take(&mut state.returned_credit)
            }
            Err(_) => return,
        };
        if credit != 0 {
            permit.send(Frame::WindowUpdate { stream_id, credit });
            let mut state = match shared.state.lock() {
                Ok(state) => state,
                Err(_) => return,
            };
            let Some(updated) = state.receive_credit.checked_add(credit) else {
                return;
            };
            if updated > shared.capacity as u32 {
                return;
            }
            state.receive_credit = updated;
        } else {
            drop(permit);
        }
        drop(_receive_credit_gate);
        drop(_gate);
    }
}

async fn frame_reader<R>(mut reader: R, frames: mpsc::Sender<Frame>) -> Result<(), MuxError>
where
    R: AsyncRead + Unpin,
{
    loop {
        let frame = protocol::read_frame(&mut reader).await?;
        frames
            .send(frame)
            .await
            .map_err(|_| MuxError::SessionClosed("session driver stopped".into()))?;
    }
}

async fn frame_writer<W>(
    mut writer: W,
    mut control: mpsc::Receiver<Frame>,
    mut ordered: mpsc::Receiver<Frame>,
) -> Result<(), MuxError>
where
    W: AsyncWrite + Unpin,
{
    enum Source {
        Control,
        Ordered,
    }

    let mut control_open = true;
    let mut ordered_open = true;
    let mut control_burst = 0usize;
    while control_open || ordered_open {
        let mut selected = None;
        if control_open && (control_burst < SESSION_CONTROL_BURST || !ordered_open) {
            match control.try_recv() {
                Ok(frame) => selected = Some((Some(frame), Source::Control)),
                Err(mpsc::error::TryRecvError::Disconnected) => control_open = false,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        if selected.is_none() && ordered_open {
            match ordered.try_recv() {
                Ok(frame) => selected = Some((Some(frame), Source::Ordered)),
                Err(mpsc::error::TryRecvError::Disconnected) => ordered_open = false,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        if selected.is_none() && control_open {
            match control.try_recv() {
                Ok(frame) => selected = Some((Some(frame), Source::Control)),
                Err(mpsc::error::TryRecvError::Disconnected) => control_open = false,
                Err(mpsc::error::TryRecvError::Empty) => {}
            }
        }
        if selected.is_none() {
            selected = match (control_open, ordered_open) {
                (true, true) if control_burst >= SESSION_CONTROL_BURST => Some(tokio::select! {
                    biased;
                    frame = ordered.recv() => (frame, Source::Ordered),
                    frame = control.recv() => (frame, Source::Control),
                }),
                (true, true) => Some(tokio::select! {
                    biased;
                    frame = control.recv() => (frame, Source::Control),
                    frame = ordered.recv() => (frame, Source::Ordered),
                }),
                (true, false) => Some((control.recv().await, Source::Control)),
                (false, true) => Some((ordered.recv().await, Source::Ordered)),
                (false, false) => None,
            };
        }
        let Some((frame, source)) = selected else {
            break;
        };
        let Some(frame) = frame else {
            match source {
                Source::Control => control_open = false,
                Source::Ordered => ordered_open = false,
            }
            continue;
        };
        match source {
            Source::Control => control_burst = control_burst.saturating_add(1),
            Source::Ordered => control_burst = 0,
        }
        tokio::time::timeout(
            FRAME_WRITE_TIMEOUT,
            protocol::write_frame(&mut writer, &frame),
        )
        .await
        .map_err(|_| MuxError::Timeout)??;
    }
    tokio::time::timeout(FRAME_WRITE_TIMEOUT, writer.shutdown())
        .await
        .map_err(|_| MuxError::Timeout)?
        .map_err(|error| MuxError::Transport(error.to_string()))?;
    Ok(())
}

/// JoinHandle drops detach tasks; generation cancellation must instead release
/// both transport halves and wake callers waiting for stream admission.
struct SessionTasks {
    reader: JoinHandle<Result<(), MuxError>>,
    writer: JoinHandle<Result<(), MuxError>>,
    slots: Option<Arc<Semaphore>>,
}

impl Drop for SessionTasks {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
        if let Some(slots) = &self.slots {
            slots.close();
        }
    }
}

pub(crate) async fn start_client_session<T>(
    mut io: T,
) -> Result<(ClientHandle, JoinHandle<Result<(), MuxError>>), MuxError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = handshake(&mut io, Role::Local).await?;
    let (reader, writer) = tokio::io::split(io);
    let (commands_tx, commands_rx) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
    let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
    let (ordered_tx, ordered_rx) = mpsc::channel(DATA_QUEUE_CAPACITY);
    let (frames_tx, frames_rx) = mpsc::channel(READER_QUEUE_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel(WORKER_QUEUE_CAPACITY);
    let slots = Arc::new(Semaphore::new(limits.max_streams as usize));
    let shutdown = Arc::new(Notify::new());
    let driver_shutdown = shutdown.clone();
    let tasks = SessionTasks {
        reader: tokio::spawn(frame_reader(reader, frames_tx)),
        writer: tokio::spawn(frame_writer(writer, control_rx, ordered_rx)),
        slots: Some(slots.clone()),
    };
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = driver_shutdown.notified() => Err(MuxError::ResourceLimit),
            result = drive_client(
                limits,
                commands_rx,
                control_tx,
                ordered_tx,
                frames_rx,
                events_tx,
                events_rx,
                tasks,
            ) => result,
        }
    });
    let handle = ClientHandle {
        inner: Arc::new(ClientInner {
            commands: commands_tx,
            slots,
            admission: AsyncMutex::new(()),
            next_stream_id: AtomicU32::new(1),
            shutdown,
        }),
    };
    Ok((handle, task))
}

/// One entry of the client's stream table. The entry owns the admission slot
/// its caller acquired from the first command until the entry is removed, in
/// every state: a `Closing` tombstone keeps the slot until the peer
/// acknowledges CLOSE. A caller that holds a slot therefore always finds room,
/// and the table never holds more than `max_streams` entries.
enum ClientStreamState {
    Resolving {
        port: u16,
        reply: oneshot::Sender<Result<Vec<SocketAddr>, MuxError>>,
        permit: Option<OwnedSemaphorePermit>,
    },
    Resolved {
        candidates: Vec<SocketAddr>,
        permit: Option<OwnedSemaphorePermit>,
    },
    Opening {
        candidates: Option<Vec<SocketAddr>>,
        reply: oneshot::Sender<Result<RdpStream, MuxError>>,
        permit: Option<OwnedSemaphorePermit>,
    },
    Open(StreamRecord),
    Closing(Option<OwnedSemaphorePermit>),
}

#[allow(clippy::too_many_arguments)]
async fn drive_client(
    limits: NegotiatedLimits,
    mut commands: mpsc::Receiver<ClientCommand>,
    control: mpsc::Sender<Frame>,
    ordered: mpsc::Sender<Frame>,
    mut frames: mpsc::Receiver<Frame>,
    events_tx: mpsc::Sender<WorkerEvent>,
    mut events: mpsc::Receiver<WorkerEvent>,
    mut tasks: SessionTasks,
) -> Result<(), MuxError> {
    let mut streams = BTreeMap::<u32, ClientStreamState>::new();
    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    keepalive.tick().await;
    let mut ping = None::<(u64, Instant)>;
    let result = loop {
        tokio::select! {
            result = &mut tasks.reader => break join_result("reader", result),
            result = &mut tasks.writer => break join_result("writer", result),
            _ = keepalive.tick() => {
                if let Some((_, sent)) = ping {
                    if sent.elapsed() >= KEEPALIVE_TIMEOUT {
                        break Err(MuxError::Timeout);
                    }
                } else {
                    let nonce = generation_nonce();
                    if let Err(error) = session_operation(async {
                        control.send(Frame::Ping { nonce }).await
                            .map_err(|_| MuxError::Unavailable)
                    }).await {
                        break Err(error);
                    }
                    ping = Some((nonce, Instant::now()));
                }
            }
            Some(event) = events.recv() => handle_client_worker_event(event, &mut streams),
            Some(command) = commands.recv() => {
                if let Err(error) = session_operation(handle_client_command(
                    command,
                    limits,
                    &mut streams,
                    &ordered,
                )).await {
                    break Err(error);
                }
            }
            Some(frame) = frames.recv() => {
                if let Err(error) = session_operation(handle_client_frame(
                    frame,
                    limits,
                    &mut streams,
                    &control,
                    &ordered,
                    &events_tx,
                    &mut ping,
                )).await {
                    break Err(error);
                }
            }
            else => break Err(MuxError::SessionClosed("all session channels closed".into())),
        }
    };

    tasks.reader.abort();
    tasks.writer.abort();
    let failure = result
        .as_ref()
        .err()
        .cloned()
        .unwrap_or_else(|| MuxError::SessionClosed("RDP session ended".into()));
    fail_client_streams(streams, &failure);
    result
}

fn join_result(
    component: &'static str,
    result: Result<Result<(), MuxError>, tokio::task::JoinError>,
) -> Result<(), MuxError> {
    match result {
        Ok(result) => result,
        Err(error) => Err(MuxError::SessionClosed(format!(
            "{component} task failed: {error}"
        ))),
    }
}

async fn handle_client_command(
    command: ClientCommand,
    limits: NegotiatedLimits,
    streams: &mut BTreeMap<u32, ClientStreamState>,
    ordered: &mpsc::Sender<Frame>,
) -> Result<(), MuxError> {
    match command {
        ClientCommand::Resolve {
            stream_id,
            hostname,
            port,
            reply,
            permit,
        } => {
            validate_local_stream_id(stream_id)?;
            // Defence in depth: every entry owns one of the max_streams
            // slots, so a command that carries a slot always finds room.
            if streams.len() >= limits.max_streams as usize {
                let _ = reply.send(Err(MuxError::ResourceLimit));
                return Ok(());
            }
            if streams.contains_key(&stream_id) {
                return Err(protocol_error("duplicate local stream ID"));
            }
            let frame = Frame::Resolve {
                stream_id,
                port,
                hostname,
            };
            frame
                .validate()
                .map_err(|error| MuxError::Protocol(error.to_string()))?;
            streams.insert(
                stream_id,
                ClientStreamState::Resolving {
                    port,
                    reply,
                    permit: Some(permit),
                },
            );
            if ordered.send(frame).await.is_err() {
                return Err(MuxError::Unavailable);
            }
        }
        ClientCommand::Open {
            stream_id,
            address,
            reply,
        } => {
            let Some(state) = streams.remove(&stream_id) else {
                let _ = reply.send(Err(MuxError::InvalidState("OPEN without RESOLVE")));
                return Ok(());
            };
            let ClientStreamState::Resolved { candidates, permit } = state else {
                streams.insert(stream_id, state);
                let _ = reply.send(Err(MuxError::InvalidState("stream is not resolved")));
                return Ok(());
            };
            if !candidates.contains(&address) {
                streams.insert(
                    stream_id,
                    ClientStreamState::Resolved { candidates, permit },
                );
                let _ = reply.send(Err(MuxError::InvalidCandidate(address)));
                return Ok(());
            }
            streams.insert(
                stream_id,
                ClientStreamState::Opening {
                    candidates: Some(candidates),
                    reply,
                    permit,
                },
            );
            ordered
                .send(Frame::Open { stream_id, address })
                .await
                .map_err(|_| MuxError::Unavailable)?;
        }
        ClientCommand::OpenIp {
            stream_id,
            address,
            reply,
            permit,
        } => {
            validate_local_stream_id(stream_id)?;
            // See RESOLVE above: unreachable while every entry owns a slot.
            if streams.len() >= limits.max_streams as usize {
                drop(permit);
                let _ = reply.send(Err(MuxError::ResourceLimit));
                return Ok(());
            }
            if streams.contains_key(&stream_id) {
                return Err(protocol_error("duplicate local stream ID"));
            }
            streams.insert(
                stream_id,
                ClientStreamState::Opening {
                    candidates: None,
                    reply,
                    permit: Some(permit),
                },
            );
            ordered
                .send(Frame::Open { stream_id, address })
                .await
                .map_err(|_| MuxError::Unavailable)?;
        }
        ClientCommand::Close { stream_id } => {
            if let Some(state) = streams.remove(&stream_id) {
                if let ClientStreamState::Closing(permit) = state {
                    streams.insert(stream_id, ClientStreamState::Closing(permit));
                    return Ok(());
                }
                if let ClientStreamState::Open(mut record) = state {
                    record
                        .shared
                        .session_failure(&MuxError::SessionClosed("operation cancelled".into()));
                    let permit = record.permit.take();
                    streams.insert(stream_id, ClientStreamState::Closing(permit));
                    record
                        .shared
                        .queue_close_once(stream_id, CloseReason::Cancelled, ordered)
                        .await?;
                    return Ok(());
                }
                // The tombstone keeps the stream's slot until the peer
                // acknowledges CLOSE, whatever state was cancelled.
                let permit = match state {
                    ClientStreamState::Opening { reply, permit, .. } => {
                        let _ =
                            reply.send(Err(MuxError::SessionClosed("operation cancelled".into())));
                        permit
                    }
                    ClientStreamState::Resolving { reply, permit, .. } => {
                        let _ =
                            reply.send(Err(MuxError::SessionClosed("operation cancelled".into())));
                        permit
                    }
                    ClientStreamState::Resolved { permit, .. } => permit,
                    ClientStreamState::Closing(permit) => permit,
                    ClientStreamState::Open(_) => unreachable!(),
                };
                streams.insert(stream_id, ClientStreamState::Closing(permit));
                ordered
                    .send(Frame::Close {
                        stream_id,
                        reason: CloseReason::Cancelled,
                    })
                    .await
                    .map_err(|_| MuxError::Unavailable)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_client_frame(
    frame: Frame,
    limits: NegotiatedLimits,
    streams: &mut BTreeMap<u32, ClientStreamState>,
    control: &mpsc::Sender<Frame>,
    ordered: &mpsc::Sender<Frame>,
    events: &mpsc::Sender<WorkerEvent>,
    ping: &mut Option<(u64, Instant)>,
) -> Result<(), MuxError> {
    match frame {
        Frame::ResolveOk {
            stream_id,
            addresses,
        } => {
            let (expected_port, reply, permit) = match streams.remove(&stream_id) {
                Some(ClientStreamState::Resolving {
                    port,
                    reply,
                    permit,
                }) => (port, reply, permit),
                Some(ClientStreamState::Closing(permit)) => {
                    streams.insert(stream_id, ClientStreamState::Closing(permit));
                    return Ok(());
                }
                Some(state) => {
                    streams.insert(stream_id, state);
                    return Err(protocol_error("RESOLVE_OK in the wrong stream state"));
                }
                None => return Err(protocol_error("RESOLVE_OK for an unknown stream")),
            };
            if addresses
                .iter()
                .any(|address| address.port() != expected_port)
            {
                let error =
                    protocol_error("RESOLVE_OK returned an address with an unexpected port");
                let _ = reply.send(Err(error.clone()));
                return Err(error);
            }
            if addresses.is_empty() {
                let _ = reply.send(Err(MuxError::Remote {
                    code: OpenErrorCode::HostUnreachable,
                    diagnostic: "remote resolution returned no addresses".into(),
                }));
            } else if reply.send(Ok(addresses.clone())).is_ok() {
                streams.insert(
                    stream_id,
                    ClientStreamState::Resolved {
                        candidates: addresses,
                        permit,
                    },
                );
            } else {
                // The caller is gone. Its queued cancellation finds this
                // tombstone, which keeps the slot until the peer answers.
                streams.insert(stream_id, ClientStreamState::Closing(permit));
                ordered
                    .send(Frame::Close {
                        stream_id,
                        reason: CloseReason::Cancelled,
                    })
                    .await
                    .map_err(|_| MuxError::Unavailable)?;
            }
        }
        Frame::OpenOk {
            stream_id,
            bound_address,
        } => {
            let (reply, permit) = match streams.remove(&stream_id) {
                Some(ClientStreamState::Opening { reply, permit, .. }) => (reply, permit),
                Some(ClientStreamState::Closing(permit)) => {
                    streams.insert(stream_id, ClientStreamState::Closing(permit));
                    return Ok(());
                }
                Some(state) => {
                    streams.insert(stream_id, state);
                    return Err(protocol_error("OPEN_OK in the wrong stream state"));
                }
                None => return Err(protocol_error("OPEN_OK for an unknown stream")),
            };
            let (stream, mut record) = spawn_stream(
                stream_id,
                bound_address,
                limits,
                ordered.clone(),
                events.clone(),
            );
            record.permit = permit;
            streams.insert(stream_id, ClientStreamState::Open(record));
            // An undelivered stream is dropped here, which closes it normally.
            let _ = reply.send(Ok(stream));
        }
        Frame::OpenError {
            stream_id,
            code,
            diagnostic,
        } => {
            let Some(state) = streams.remove(&stream_id) else {
                return Err(protocol_error("OPEN_ERROR for an unknown stream"));
            };
            let error = MuxError::Remote { code, diagnostic };
            match state {
                ClientStreamState::Resolving { reply, .. } => {
                    let _ = reply.send(Err(error));
                }
                ClientStreamState::Opening {
                    candidates,
                    reply,
                    permit,
                } => {
                    let _ = reply.send(Err(error));
                    if let Some(candidates) = candidates {
                        streams.insert(
                            stream_id,
                            ClientStreamState::Resolved { candidates, permit },
                        );
                    }
                }
                ClientStreamState::Closing(permit) => {
                    streams.insert(stream_id, ClientStreamState::Closing(permit));
                }
                other => {
                    streams.insert(stream_id, other);
                    return Err(protocol_error("OPEN_ERROR in the wrong stream state"));
                }
            }
        }
        Frame::Data { stream_id, payload } => {
            if payload.len() > limits.max_data as usize {
                return Err(protocol_error("DATA exceeds negotiated max_data"));
            }
            match streams.get(&stream_id) {
                Some(ClientStreamState::Open(record)) => {
                    let _gate = record.shared.receive_credit_gate.lock().await;
                    record.shared.push_inbound(&payload)?;
                }
                Some(ClientStreamState::Closing(_)) => {}
                Some(_) => return Err(protocol_error("DATA arrived before OPEN_OK")),
                None => return Err(protocol_error("DATA used an unknown stream ID")),
            }
        }
        Frame::ShutdownWrite { stream_id } => match streams.get(&stream_id) {
            Some(ClientStreamState::Open(record)) => record.shared.finish_inbound()?,
            Some(ClientStreamState::Closing(_)) => {}
            Some(_) => return Err(protocol_error("SHUTDOWN_WRITE arrived before OPEN_OK")),
            None => return Err(protocol_error("SHUTDOWN_WRITE used an unknown stream ID")),
        },
        Frame::WindowUpdate { stream_id, credit } => match streams.get(&stream_id) {
            Some(ClientStreamState::Open(record)) => record.shared.peer_credit.add(credit)?,
            Some(ClientStreamState::Closing(_)) => {}
            Some(_) => return Err(protocol_error("WINDOW_UPDATE arrived before OPEN_OK")),
            None => return Err(protocol_error("WINDOW_UPDATE used an unknown stream ID")),
        },
        Frame::Close { stream_id, reason } => {
            let Some(state) = streams.remove(&stream_id) else {
                return Err(protocol_error("CLOSE for an unknown stream"));
            };
            match state {
                ClientStreamState::Closing(_) => {}
                ClientStreamState::Open(record) => {
                    record.shared.remote_close(reason);
                    record
                        .shared
                        .queue_close_once(stream_id, CloseReason::Normal, ordered)
                        .await?;
                }
                state => {
                    fail_client_state(
                        state,
                        MuxError::SessionClosed(format!("remote closed stream: {reason:?}")),
                    );
                    ordered
                        .send(Frame::Close {
                            stream_id,
                            reason: CloseReason::Normal,
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                }
            }
        }
        Frame::Ping { nonce } => {
            control
                .send(Frame::Pong { nonce })
                .await
                .map_err(|_| MuxError::Unavailable)?;
        }
        Frame::Pong { nonce } => match *ping {
            Some((expected, _)) if expected == nonce => *ping = None,
            _ => return Err(protocol_error("unexpected PONG nonce")),
        },
        Frame::Hello(_) | Frame::Resolve { .. } | Frame::Open { .. } => {
            return Err(protocol_error("unexpected peer message for local role"))
        }
    }
    Ok(())
}

fn handle_client_worker_event(event: WorkerEvent, streams: &mut BTreeMap<u32, ClientStreamState>) {
    match event {
        WorkerEvent::LocalCloseQueued(stream_id) => {
            if let Some(state) = streams.remove(&stream_id) {
                let next = match state {
                    ClientStreamState::Open(mut record) => {
                        ClientStreamState::Closing(record.permit.take())
                    }
                    other => other,
                };
                streams.insert(stream_id, next);
            }
        }
        WorkerEvent::Stopped(stream_id) => {
            // Cancellation may already have replaced the live record with a
            // tombstone. Keep it until the peer acknowledges our CLOSE.
            if matches!(streams.get(&stream_id), Some(ClientStreamState::Open(_))) {
                streams.remove(&stream_id);
            }
        }
    }
}

fn validate_local_stream_id(stream_id: u32) -> Result<(), MuxError> {
    if stream_id == 0 || stream_id.is_multiple_of(2) {
        Err(protocol_error("local stream IDs must be nonzero and odd"))
    } else {
        Ok(())
    }
}

fn fail_client_streams(streams: BTreeMap<u32, ClientStreamState>, error: &MuxError) {
    for (_, state) in streams {
        fail_client_state(state, error.clone());
    }
}

fn fail_client_state(state: ClientStreamState, error: MuxError) {
    match state {
        ClientStreamState::Resolving { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        ClientStreamState::Opening { reply, .. } => {
            let _ = reply.send(Err(error));
        }
        ClientStreamState::Open(record) => record.shared.session_failure(&error),
        ClientStreamState::Resolved { .. } | ClientStreamState::Closing(_) => {}
    }
}

/// Defence-in-depth restrictions enforced by the remote agent. They default to
/// permissive because Alighieri's local DNS policy and ACL remain authoritative.
#[derive(Debug, Clone)]
pub(crate) struct AgentPolicy {
    pub(crate) deny_loopback: bool,
    pub(crate) deny_private: bool,
    pub(crate) deny_link_local: bool,
    pub(crate) resolve_timeout: Duration,
    pub(crate) connect_timeout: Duration,
    pub(crate) io_timeout: Duration,
    /// Bounds concurrent blocking lookups; process-wide outside tests.
    dns_workers: &'static Semaphore,
}

impl Default for AgentPolicy {
    fn default() -> Self {
        Self {
            deny_loopback: false,
            deny_private: false,
            deny_link_local: false,
            resolve_timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(30),
            io_timeout: Duration::ZERO,
            dns_workers: &DNS_WORKER_SLOTS,
        }
    }
}

enum AgentStreamState {
    Resolving,
    Resolved(Vec<SocketAddr>),
    Opening { candidates: Option<Vec<SocketAddr>> },
    Open(StreamRecord),
    Closing,
}

enum AgentOperation {
    Resolved {
        stream_id: u32,
        result: io::Result<Vec<SocketAddr>>,
    },
    Opened {
        stream_id: u32,
        result: io::Result<TcpStream>,
    },
}

impl AgentOperation {
    fn stream_id(&self) -> u32 {
        match self {
            Self::Resolved { stream_id, .. } | Self::Opened { stream_id, .. } => *stream_id,
        }
    }
}

/// The agent's pending resolve/connect tasks. Each one is registered under its
/// stream so that CLOSE can abort it: a cancelled operation stops counting
/// against admission at once instead of lingering until its own timeout.
struct AgentOperations {
    tasks: JoinSet<AgentOperation>,
    live: BTreeMap<u32, AbortHandle>,
}

impl AgentOperations {
    fn new() -> Self {
        Self {
            tasks: JoinSet::new(),
            live: BTreeMap::new(),
        }
    }

    fn spawn(
        &mut self,
        stream_id: u32,
        operation: impl Future<Output = AgentOperation> + Send + 'static,
    ) {
        let handle = self.tasks.spawn(operation);
        self.live.insert(stream_id, handle);
    }

    /// Operations that were neither cancelled nor reaped. Admission counts
    /// only these, and it caps them at `max_streams`.
    fn live(&self) -> usize {
        self.live.len()
    }

    /// Cancelled tasks the driver has not reaped yet. An aborted task leaves
    /// the set only once the runtime has dropped it and `join_next` saw it.
    fn unreaped(&self) -> usize {
        self.tasks.len().saturating_sub(self.live.len())
    }

    fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// Aborts the stream's pending operation, if any. A result that was
    /// already produced still surfaces from `join_next`; its stream is gone by
    /// then, so `finish_agent_operation` discards it.
    fn cancel(&mut self, stream_id: u32) {
        if let Some(handle) = self.live.remove(&stream_id) {
            handle.abort();
        }
    }

    /// Waits for the next task to end and returns its result. `None` means
    /// there is nothing to act on: an aborted task was reaped (it carries no
    /// stream ID, and its stream was already retired), or the set is drained.
    /// It does not wait on past an aborted task, because the driver pauses
    /// frame intake on [`Self::unreaped`] and must look at it again.
    async fn join_next(&mut self) -> Option<Result<AgentOperation, JoinError>> {
        match self.tasks.join_next().await? {
            Ok(operation) => {
                self.live.remove(&operation.stream_id());
                Some(Ok(operation))
            }
            Err(error) if error.is_cancelled() => None,
            Err(error) => Some(Err(error)),
        }
    }

    fn abort_all(&mut self) {
        self.live.clear();
        self.tasks.abort_all();
    }
}

pub(crate) async fn run_agent_session<T>(mut io: T, policy: AgentPolicy) -> Result<(), MuxError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = handshake(&mut io, Role::Agent).await?;
    let (reader, writer) = tokio::io::split(io);
    let (control_tx, control_rx) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
    let (ordered_tx, ordered_rx) = mpsc::channel(DATA_QUEUE_CAPACITY);
    let (frames_tx, frames_rx) = mpsc::channel(READER_QUEUE_CAPACITY);
    let (events_tx, events_rx) = mpsc::channel(WORKER_QUEUE_CAPACITY);
    let tasks = SessionTasks {
        reader: tokio::spawn(frame_reader(reader, frames_tx)),
        writer: tokio::spawn(frame_writer(writer, control_rx, ordered_rx)),
        slots: None,
    };
    drive_agent(
        limits, policy, control_tx, ordered_tx, frames_rx, events_tx, events_rx, tasks,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_agent(
    limits: NegotiatedLimits,
    policy: AgentPolicy,
    control: mpsc::Sender<Frame>,
    ordered: mpsc::Sender<Frame>,
    mut frames: mpsc::Receiver<Frame>,
    events_tx: mpsc::Sender<WorkerEvent>,
    mut events: mpsc::Receiver<WorkerEvent>,
    mut tasks: SessionTasks,
) -> Result<(), MuxError> {
    let mut streams = BTreeMap::<u32, AgentStreamState>::new();
    let mut operations = AgentOperations::new();
    let mut relays = JoinSet::<()>::new();
    let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    keepalive.tick().await;
    let mut ping = None::<(u64, Instant)>;
    let mut highest_stream_id = 0u32;

    let result = loop {
        tokio::select! {
            result = &mut tasks.reader => break join_result("reader", result),
            result = &mut tasks.writer => break join_result("writer", result),
            _ = keepalive.tick() => {
                if let Some((_, sent)) = ping {
                    if sent.elapsed() >= KEEPALIVE_TIMEOUT {
                        break Err(MuxError::Timeout);
                    }
                } else {
                    let nonce = generation_nonce();
                    if let Err(error) = session_operation(async {
                        control.send(Frame::Ping { nonce }).await
                            .map_err(|_| MuxError::Unavailable)
                    }).await {
                        break Err(error);
                    }
                    ping = Some((nonce, Instant::now()));
                }
            }
            Some(event) = events.recv() => handle_agent_worker_event(event, &mut streams),
            operation = operations.join_next(), if !operations.is_empty() => {
                match operation {
                    Some(Ok(operation)) => {
                        if let Err(error) = session_operation(finish_agent_operation(
                            operation,
                            limits,
                            &policy,
                            &mut streams,
                            &ordered,
                            &events_tx,
                            &mut relays,
                        )).await {
                            break Err(error);
                        }
                    }
                    Some(Err(error)) => break Err(MuxError::SessionClosed(format!(
                        "agent operation task failed: {error}"
                    ))),
                    None => {}
                }
            }
            relay = relays.join_next(), if !relays.is_empty() => {
                if let Some(Err(error)) = relay {
                    if error.is_panic() {
                        break Err(MuxError::SessionClosed(format!("relay task panicked: {error}")));
                    }
                }
            }
            // Cancelled operations stay in the task set until they are reaped
            // above. Admission caps live operations at max_streams; pausing
            // frame intake while as many cancelled ones await reaping caps the
            // set at twice that, however fast a peer sends OPEN and CLOSE.
            // The pause is brief: an aborted task finishes on its next poll, and
            // reaping it returns to this guard.
            Some(frame) = frames.recv(), if operations.unreaped() < limits.max_streams as usize => {
                if let Err(error) = session_operation(handle_agent_frame(
                    frame,
                    limits,
                    &policy,
                    &mut streams,
                    &control,
                    &ordered,
                    &mut operations,
                    &mut ping,
                    &mut highest_stream_id,
                    relays.len(),
                )).await {
                    break Err(error);
                }
            }
            else => break Err(MuxError::SessionClosed("agent session channels closed".into())),
        }
    };

    tasks.reader.abort();
    tasks.writer.abort();
    operations.abort_all();
    relays.abort_all();
    let failure = result
        .as_ref()
        .err()
        .cloned()
        .unwrap_or_else(|| MuxError::SessionClosed("RDP session ended".into()));
    for (_, state) in streams {
        if let AgentStreamState::Open(record) = state {
            record.shared.session_failure(&failure);
        }
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn handle_agent_frame(
    frame: Frame,
    limits: NegotiatedLimits,
    policy: &AgentPolicy,
    streams: &mut BTreeMap<u32, AgentStreamState>,
    control: &mpsc::Sender<Frame>,
    ordered: &mpsc::Sender<Frame>,
    operations: &mut AgentOperations,
    ping: &mut Option<(u64, Instant)>,
    highest_stream_id: &mut u32,
    active_relays: usize,
) -> Result<(), MuxError> {
    match frame {
        Frame::Resolve {
            stream_id,
            port,
            hostname,
        } => {
            validate_local_stream_id(stream_id)?;
            if streams.contains_key(&stream_id) {
                return Err(protocol_error("duplicate peer stream ID"));
            }
            register_peer_stream_id(stream_id, highest_stream_id)?;
            if streams.len() >= limits.max_streams as usize
                || active_relays + operations.live() >= limits.max_streams as usize
            {
                send_open_error(
                    ordered,
                    stream_id,
                    OpenErrorCode::ResourceLimit,
                    "agent stream limit reached",
                )
                .await?;
                return Ok(());
            }
            streams.insert(stream_id, AgentStreamState::Resolving);
            let timeout = policy.resolve_timeout;
            let policy = policy.clone();
            operations.spawn(stream_id, async move {
                let result = resolve_remote(hostname, port, timeout, &policy).await;
                AgentOperation::Resolved { stream_id, result }
            });
        }
        Frame::Open { stream_id, address } => {
            validate_local_stream_id(stream_id)?;
            let address = canonicalize_address(address);
            let candidates = match streams.remove(&stream_id) {
                Some(AgentStreamState::Resolved(candidates)) => {
                    if !candidates.contains(&address) {
                        streams.insert(stream_id, AgentStreamState::Resolved(candidates));
                        send_open_error(
                            ordered,
                            stream_id,
                            OpenErrorCode::PolicyDenied,
                            "OPEN address was not in RESOLVE_OK",
                        )
                        .await?;
                        return Ok(());
                    }
                    Some(candidates)
                }
                None => {
                    register_peer_stream_id(stream_id, highest_stream_id)?;
                    if streams.len() >= limits.max_streams as usize {
                        send_open_error(
                            ordered,
                            stream_id,
                            OpenErrorCode::ResourceLimit,
                            "agent stream limit reached",
                        )
                        .await?;
                        return Ok(());
                    }
                    None
                }
                Some(state) => {
                    streams.insert(stream_id, state);
                    return Err(protocol_error("OPEN in the wrong stream state"));
                }
            };
            // Normal CLOSE can retire its stream record while a relay drains
            // buffered bytes to TCP. Count those relays too, including pending
            // connects that will create a relay once they complete. Cancelled
            // operations are aborted and can no longer create one.
            if active_relays + operations.live() >= limits.max_streams as usize {
                if let Some(candidates) = candidates {
                    streams.insert(stream_id, AgentStreamState::Resolved(candidates));
                }
                send_open_error(
                    ordered,
                    stream_id,
                    OpenErrorCode::ResourceLimit,
                    "agent worker limit reached",
                )
                .await?;
                return Ok(());
            }
            if !agent_address_allowed(address.ip(), policy) {
                if let Some(candidates) = candidates {
                    streams.insert(stream_id, AgentStreamState::Resolved(candidates));
                }
                send_open_error(
                    ordered,
                    stream_id,
                    OpenErrorCode::PolicyDenied,
                    "address denied by remote agent policy",
                )
                .await?;
                return Ok(());
            }
            streams.insert(stream_id, AgentStreamState::Opening { candidates });
            let timeout = policy.connect_timeout;
            operations.spawn(stream_id, async move {
                let result = match tokio::time::timeout(timeout, TcpStream::connect(address)).await
                {
                    Ok(result) => result,
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
                };
                AgentOperation::Opened { stream_id, result }
            });
        }
        Frame::Data { stream_id, payload } => {
            if payload.len() > limits.max_data as usize {
                return Err(protocol_error("DATA exceeds negotiated max_data"));
            }
            match streams.get(&stream_id) {
                Some(AgentStreamState::Open(record)) => {
                    let _gate = record.shared.receive_credit_gate.lock().await;
                    record.shared.push_inbound(&payload)?;
                }
                Some(AgentStreamState::Closing) => {}
                Some(_) => return Err(protocol_error("DATA arrived before OPEN_OK")),
                None => return Err(protocol_error("DATA used an unknown stream ID")),
            }
        }
        Frame::ShutdownWrite { stream_id } => match streams.get(&stream_id) {
            Some(AgentStreamState::Open(record)) => record.shared.finish_inbound()?,
            Some(AgentStreamState::Closing) => {}
            Some(_) => return Err(protocol_error("SHUTDOWN_WRITE arrived before OPEN_OK")),
            None => return Err(protocol_error("SHUTDOWN_WRITE used an unknown stream ID")),
        },
        Frame::WindowUpdate { stream_id, credit } => match streams.get(&stream_id) {
            Some(AgentStreamState::Open(record)) => record.shared.peer_credit.add(credit)?,
            Some(AgentStreamState::Closing) => {}
            Some(_) => return Err(protocol_error("WINDOW_UPDATE arrived before OPEN_OK")),
            None => return Err(protocol_error("WINDOW_UPDATE used an unknown stream ID")),
        },
        Frame::Close { stream_id, reason } => {
            validate_local_stream_id(stream_id)?;
            let Some(state) = streams.remove(&stream_id) else {
                if stream_id <= *highest_stream_id {
                    // A local timeout can race a terminal OPEN_ERROR: the
                    // agent may have already removed the operation when the
                    // queued CLOSE arrives. Acknowledge the stale close so the
                    // client can retire its Closing tombstone. A repeated
                    // CLOSE for a retired stream is answered the same way.
                    ordered
                        .send(Frame::Close {
                            stream_id,
                            reason: CloseReason::Normal,
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                    return Ok(());
                }
                return Err(protocol_error("CLOSE for an unknown stream"));
            };
            match state {
                AgentStreamState::Closing => {}
                AgentStreamState::Open(record) => {
                    record.shared.remote_close(reason);
                    record
                        .shared
                        .queue_close_once(stream_id, CloseReason::Normal, ordered)
                        .await?;
                }
                AgentStreamState::Resolving | AgentStreamState::Opening { .. } => {
                    // Abort the pending work and retire the stream now, so a
                    // cancelled operation frees its stream and worker slots
                    // without waiting for its own timeout. An unfinished
                    // connect is dropped. A resolver call that already
                    // started cannot be interrupted; it keeps only its DNS
                    // worker slot until it returns. The ID stays registered,
                    // so a result that was already produced finds no stream.
                    operations.cancel(stream_id);
                    ordered
                        .send(Frame::Close {
                            stream_id,
                            reason: CloseReason::Normal,
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                }
                AgentStreamState::Resolved(_) => {
                    ordered
                        .send(Frame::Close {
                            stream_id,
                            reason: CloseReason::Normal,
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                }
            }
        }
        Frame::Ping { nonce } => {
            control
                .send(Frame::Pong { nonce })
                .await
                .map_err(|_| MuxError::Unavailable)?;
        }
        Frame::Pong { nonce } => match *ping {
            Some((expected, _)) if expected == nonce => *ping = None,
            _ => return Err(protocol_error("unexpected PONG nonce")),
        },
        Frame::Hello(_)
        | Frame::ResolveOk { .. }
        | Frame::OpenOk { .. }
        | Frame::OpenError { .. } => {
            return Err(protocol_error("unexpected peer message for agent role"));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn finish_agent_operation(
    operation: AgentOperation,
    limits: NegotiatedLimits,
    policy: &AgentPolicy,
    streams: &mut BTreeMap<u32, AgentStreamState>,
    ordered: &mpsc::Sender<Frame>,
    events: &mpsc::Sender<WorkerEvent>,
    relays: &mut JoinSet<()>,
) -> Result<(), MuxError> {
    match operation {
        AgentOperation::Resolved { stream_id, result } => {
            // CLOSE retires a stream together with its operation. A result
            // that was produced before the abort took effect finds no entry,
            // and since stream IDs are never reused it cannot find another
            // stream's entry either: it is discarded.
            let Some(state) = streams.remove(&stream_id) else {
                return Ok(());
            };
            if !matches!(state, AgentStreamState::Resolving) {
                return Err(protocol_error("resolution completed in the wrong state"));
            }
            match result {
                Ok(addresses) if !addresses.is_empty() => {
                    ordered
                        .send(Frame::ResolveOk {
                            stream_id,
                            addresses: addresses.clone(),
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                    streams.insert(stream_id, AgentStreamState::Resolved(addresses));
                }
                Ok(_) => {
                    send_open_error(
                        ordered,
                        stream_id,
                        OpenErrorCode::HostUnreachable,
                        "remote resolution returned no addresses",
                    )
                    .await?;
                }
                Err(error) => {
                    send_open_error(
                        ordered,
                        stream_id,
                        resolve_error_code(&error),
                        &error.to_string(),
                    )
                    .await?;
                }
            }
        }
        AgentOperation::Opened { stream_id, result } => {
            // As above. Dropping the result closes a socket whose connect had
            // already completed when its stream was cancelled.
            let Some(state) = streams.remove(&stream_id) else {
                return Ok(());
            };
            let AgentStreamState::Opening { candidates } = state else {
                return Err(protocol_error("connect completed in the wrong state"));
            };
            match result {
                Ok(socket) => {
                    let bound_address = match socket.local_addr() {
                        Ok(address) => canonicalize_address(address),
                        Err(error) => {
                            send_open_error(
                                ordered,
                                stream_id,
                                OpenErrorCode::General,
                                &format!("query remote bound address: {error}"),
                            )
                            .await?;
                            if let Some(candidates) = candidates {
                                streams.insert(stream_id, AgentStreamState::Resolved(candidates));
                            }
                            return Ok(());
                        }
                    };
                    if let Err(error) = socket.set_nodelay(true) {
                        debug!(%error, %stream_id, "failed to set TCP_NODELAY on RDP agent socket");
                    }
                    ordered
                        .send(Frame::OpenOk {
                            stream_id,
                            bound_address,
                        })
                        .await
                        .map_err(|_| MuxError::Unavailable)?;
                    let (stream, record) = spawn_stream(
                        stream_id,
                        bound_address,
                        limits,
                        ordered.clone(),
                        events.clone(),
                    );
                    streams.insert(stream_id, AgentStreamState::Open(record));
                    let io_timeout = policy.io_timeout;
                    relays.spawn(async move {
                        let closed = stream.closed();
                        let mut stream = stream;
                        let mut socket = socket;
                        // CLOSE terminates both directions. Treating a normal
                        // CLOSE as just read EOF leaves an idle TCP peer and
                        // its relay alive forever after the stream slot retires.
                        if let Err(error) = crate::relay::relay_generic_until(
                            &mut socket,
                            &mut stream,
                            io_timeout,
                            None,
                            closed,
                        )
                        .await
                        {
                            stream.set_close_reason(CloseReason::Io);
                            debug!(%error, %stream_id, "RDP agent relay ended with an error");
                        }
                    });
                }
                Err(error) => {
                    send_open_error(
                        ordered,
                        stream_id,
                        open_error_code(&error),
                        &error.to_string(),
                    )
                    .await?;
                    if let Some(candidates) = candidates {
                        streams.insert(stream_id, AgentStreamState::Resolved(candidates));
                    }
                }
            }
        }
    }
    Ok(())
}

async fn resolve_remote(
    hostname: String,
    port: u16,
    timeout: Duration,
    policy: &AgentPolicy,
) -> io::Result<Vec<SocketAddr>> {
    let policy = policy.clone();
    let lookup = run_dns_lookup(policy.dns_workers, move || {
        let addresses = (hostname.as_str(), port).to_socket_addrs()?;
        let mut result = Vec::new();
        for address in addresses {
            let address = canonicalize_address(address);
            if agent_address_allowed(address.ip(), &policy) && !result.contains(&address) {
                result.push(address);
                if result.len() == MAX_RESOLVE_ADDRESSES {
                    break;
                }
            }
        }
        Ok(result)
    });
    tokio::time::timeout(timeout, lookup)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS timed out"))?
}

async fn run_dns_lookup(
    slots: &'static Semaphore,
    lookup: impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
) -> io::Result<Vec<SocketAddr>> {
    let permit = slots
        .acquire()
        .await
        .map_err(|_| io::Error::other("DNS worker admission stopped"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        lookup()
    })
    .await
    .map_err(|error| io::Error::other(format!("DNS worker failed: {error}")))?
}

fn agent_address_allowed(ip: IpAddr, policy: &AgentPolicy) -> bool {
    if policy.deny_loopback && ip.is_loopback() {
        return false;
    }
    if policy.deny_link_local {
        let denied = match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        };
        if denied {
            return false;
        }
    }
    if policy.deny_private {
        let denied = match ip {
            IpAddr::V4(ip) => ip.is_private(),
            IpAddr::V6(ip) => ip.is_unique_local(),
        };
        if denied {
            return false;
        }
    }
    true
}

fn handle_agent_worker_event(event: WorkerEvent, streams: &mut BTreeMap<u32, AgentStreamState>) {
    match event {
        WorkerEvent::LocalCloseQueued(stream_id) => {
            if matches!(streams.get(&stream_id), Some(AgentStreamState::Open(_))) {
                streams.insert(stream_id, AgentStreamState::Closing);
            }
        }
        WorkerEvent::Stopped(stream_id) => {
            if matches!(streams.get(&stream_id), Some(AgentStreamState::Open(_))) {
                streams.remove(&stream_id);
            }
        }
    }
}

fn register_peer_stream_id(stream_id: u32, highest: &mut u32) -> Result<(), MuxError> {
    if stream_id <= *highest {
        return Err(protocol_error("peer reused or reordered a stream ID"));
    }
    *highest = stream_id;
    Ok(())
}

async fn send_open_error(
    ordered: &mpsc::Sender<Frame>,
    stream_id: u32,
    code: OpenErrorCode,
    diagnostic: &str,
) -> Result<(), MuxError> {
    let diagnostic = safe_diagnostic(diagnostic, protocol::MAX_DIAGNOSTIC_LEN);
    ordered
        .send(Frame::OpenError {
            stream_id,
            code,
            diagnostic,
        })
        .await
        .map_err(|_| MuxError::Unavailable)
}

fn safe_diagnostic(value: &str, maximum: usize) -> String {
    let value: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    truncate_utf8(&value, maximum)
}

fn truncate_utf8(value: &str, maximum: usize) -> String {
    if value.len() <= maximum {
        return value.to_owned();
    }
    let mut end = maximum;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn open_error_code(error: &io::Error) -> OpenErrorCode {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => OpenErrorCode::ConnectionRefused,
        io::ErrorKind::TimedOut => OpenErrorCode::Timeout,
        io::ErrorKind::NetworkUnreachable => OpenErrorCode::NetworkUnreachable,
        io::ErrorKind::NotFound
        | io::ErrorKind::AddrNotAvailable
        | io::ErrorKind::HostUnreachable => OpenErrorCode::HostUnreachable,
        io::ErrorKind::Unsupported => OpenErrorCode::AddressTypeUnsupported,
        io::ErrorKind::OutOfMemory => OpenErrorCode::ResourceLimit,
        io::ErrorKind::PermissionDenied => OpenErrorCode::PolicyDenied,
        _ => OpenErrorCode::General,
    }
}

fn resolve_error_code(error: &io::Error) -> OpenErrorCode {
    match open_error_code(error) {
        // getaddrinfo errors, including Windows WSANO_DATA/WSAHOST_NOT_FOUND,
        // are not consistently exposed as io::ErrorKind::NotFound. The DNS
        // operation context still establishes that the host cannot be resolved.
        OpenErrorCode::General => OpenErrorCode::HostUnreachable,
        code => code,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn sessions() -> (
        ClientHandle,
        JoinHandle<Result<(), MuxError>>,
        JoinHandle<Result<(), MuxError>>,
    ) {
        let (local, remote) = tokio::io::duplex(128 * 1024);
        let agent = tokio::spawn(run_agent_session(remote, AgentPolicy::default()));
        let (client, driver) = start_client_session(local).await.unwrap();
        (client, driver, agent)
    }

    async fn half_close_server() -> (SocketAddr, JoinHandle<io::Result<Vec<u8>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await?;
            socket.write_all(b"remote reply").await?;
            socket.shutdown().await?;
            Ok(request)
        });
        (address, task)
    }

    async fn echo_server(connection_count: usize) -> (SocketAddr, JoinHandle<io::Result<()>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for _ in 0..connection_count {
                let (mut socket, _) = listener.accept().await?;
                let mut value = [0u8; 1];
                socket.read_exact(&mut value).await?;
                socket.write_all(&value).await?;
                socket.shutdown().await?;
            }
            Ok(())
        });
        (address, task)
    }

    #[tokio::test]
    async fn ip_open_relays_and_preserves_tcp_half_close() {
        let (address, server) = half_close_server().await;
        let (client, driver, agent) = sessions().await;
        let mut stream = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(stream.stream_id() % 2, 1);
        assert_ne!(stream.bound_address().port(), 0);
        stream.write_all(b"local request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, b"remote reply");
        assert_eq!(server.await.unwrap().unwrap(), b"local request");
        drop(stream);
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn crossed_close_keeps_generation_ready_for_the_next_stream() {
        let (address, server) = echo_server(2).await;
        let (client, driver, agent) = sessions().await;

        let mut first = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        first.write_all(b"a").await.unwrap();
        let mut echoed = [0u8; 1];
        first.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, *b"a");
        let mut eof = Vec::new();
        first.read_to_end(&mut eof).await.unwrap();
        drop(first);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!driver.is_finished(), "client generation ended after CLOSE");
        assert!(!agent.is_finished(), "agent generation ended after CLOSE");

        let mut second = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        second.write_all(b"b").await.unwrap();
        second.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, *b"b");
        drop(second);

        server.await.unwrap().unwrap();
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn remote_resolution_is_two_phase_and_rejects_unlisted_candidate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (client, driver, agent) = sessions().await;
        let mut resolved = client
            .resolve("localhost", port, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(resolved.can_retry());
        assert!(!resolved.candidates().is_empty());
        let invalid = SocketAddr::from(([192, 0, 2, 1], port));
        assert_eq!(
            resolved
                .open(invalid, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MuxError::InvalidCandidate(invalid)
        );
        assert!(resolved.can_retry());
        let selected = resolved
            .candidates()
            .iter()
            .copied()
            .find(SocketAddr::is_ipv4)
            .unwrap();
        let accept = tokio::spawn(async move { listener.accept().await });
        let stream = resolved
            .open(selected, Duration::from_secs(3))
            .await
            .unwrap();
        assert!(!resolved.can_retry());
        accept.await.unwrap().unwrap();
        drop(stream);
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn many_streams_progress_independently() {
        const COUNT: usize = 12;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for _ in 0..COUNT {
                let (mut socket, _) = listener.accept().await.unwrap();
                tasks.spawn(async move {
                    let mut value = [0u8; 1];
                    socket.read_exact(&mut value).await.unwrap();
                    socket.write_all(&value).await.unwrap();
                });
            }
            while tasks.join_next().await.is_some() {}
        });
        let (client, driver, agent) = sessions().await;
        let mut tasks = JoinSet::new();
        for value in 0..COUNT as u8 {
            let client = client.clone();
            tasks.spawn(async move {
                let mut stream = client
                    .open_ip(address, Duration::from_secs(5))
                    .await
                    .unwrap();
                stream.write_all(&[value]).await.unwrap();
                let mut echoed = [0u8; 1];
                stream.read_exact(&mut echoed).await.unwrap();
                assert_eq!(echoed[0], value);
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        server.await.unwrap();
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn full_duplex_concurrency_soak_no_deadlock() {
        const STREAMS: usize = 64;
        const BYTES_PER_STREAM: usize = 1024 * 1024;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for _ in 0..STREAMS {
                let (mut socket, _) = listener.accept().await.unwrap();
                tasks.spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                });
            }
            while tasks.join_next().await.is_some() {}
        });

        let (client, driver, agent) = sessions().await;
        let mut tasks = JoinSet::new();

        for i in 0..STREAMS {
            let client = client.clone();
            tasks.spawn(async move {
                let stream = client
                    .open_ip(address, Duration::from_secs(30))
                    .await
                    .unwrap();

                let mut payload = vec![0u8; BYTES_PER_STREAM];
                for (chunk_idx, chunk) in payload.chunks_mut(4).enumerate() {
                    let val = ((i as u32) ^ (chunk_idx as u32)).to_le_bytes();
                    chunk.copy_from_slice(&val[..chunk.len()]);
                }

                let payload_clone = payload.clone();
                let (mut reader, mut writer) = tokio::io::split(stream);

                let writer_task = tokio::spawn(async move {
                    writer.write_all(&payload_clone).await.unwrap();
                    writer.shutdown().await.unwrap();
                });

                let mut received = Vec::with_capacity(BYTES_PER_STREAM);
                reader.read_to_end(&mut received).await.unwrap();

                writer_task.await.unwrap();

                assert_eq!(received.len(), BYTES_PER_STREAM);
                assert_eq!(received, payload);
            });
        }

        tokio::time::timeout(Duration::from_secs(60), async {
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .expect("soak test timed out; potential deadlock under queue saturation");

        server.await.unwrap();
        assert!(
            !driver.is_finished(),
            "client driver crashed or exited prematurely"
        );
        assert!(
            !agent.is_finished(),
            "agent driver crashed or exited prematurely"
        );
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn connection_failure_propagates_without_killing_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let (client, driver, agent) = sessions().await;
        let error = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            MuxError::Remote {
                code: OpenErrorCode::ConnectionRefused | OpenErrorCode::General,
                ..
            }
        ));
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn open_timeout_queues_a_cancelled_close() {
        let (local, mut remote) = tokio::io::duplex(128 * 1024);
        let peer = tokio::spawn(async move {
            handshake(&mut remote, Role::Agent).await.unwrap();
            let stream_id = match protocol::read_frame(&mut remote).await.unwrap() {
                Frame::Open { stream_id, .. } => stream_id,
                frame => panic!("expected OPEN, received {frame:?}"),
            };
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Close {
                    stream_id,
                    reason: CloseReason::Cancelled,
                }
            );
        });
        let (client, driver) = start_client_session(local).await.unwrap();
        let error = client
            .open_ip("192.0.2.1:443".parse().unwrap(), Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(error, MuxError::Timeout);
        tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        driver.abort();
    }

    #[tokio::test]
    async fn dropping_pending_requests_sends_a_cancelled_close() {
        for resolve in [false, true] {
            let (local, mut remote) = tokio::io::duplex(128 * 1024);
            let (started, ready) = oneshot::channel();
            let peer = tokio::spawn(async move {
                handshake(&mut remote, Role::Agent).await.unwrap();
                let request = protocol::read_frame(&mut remote).await.unwrap();
                assert!(matches!(request, Frame::Resolve { stream_id: 1, .. }) == resolve);
                if !resolve {
                    assert!(matches!(request, Frame::Open { stream_id: 1, .. }));
                }
                started.send(()).unwrap();
                assert_eq!(
                    protocol::read_frame(&mut remote).await.unwrap(),
                    Frame::Close {
                        stream_id: 1,
                        reason: CloseReason::Cancelled,
                    }
                );
            });
            let (client, driver) = start_client_session(local).await.unwrap();
            let caller = client.clone();
            let operation = tokio::spawn(async move {
                if resolve {
                    caller
                        .resolve("example.test", 443, Duration::from_secs(60))
                        .await
                        .map(|_| ())
                } else {
                    caller
                        .open_ip("192.0.2.1:443".parse().unwrap(), Duration::from_secs(60))
                        .await
                        .map(|_| ())
                }
            });
            ready.await.unwrap();
            operation.abort();
            assert!(operation.await.unwrap_err().is_cancelled());
            tokio::time::timeout(Duration::from_secs(1), peer)
                .await
                .expect("dropping a pending caller must immediately close its remote operation")
                .unwrap();
            driver.abort();
        }
    }

    #[tokio::test]
    async fn cancelling_resolved_open_closes_it_and_disables_retry() {
        let address: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (local, mut remote) = tokio::io::duplex(128 * 1024);
        let (started, ready) = oneshot::channel();
        let peer = tokio::spawn(async move {
            handshake(&mut remote, Role::Agent).await.unwrap();
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Resolve { stream_id: 1, .. }
            ));
            protocol::write_frame(
                &mut remote,
                &Frame::ResolveOk {
                    stream_id: 1,
                    addresses: vec![address],
                },
            )
            .await
            .unwrap();
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open { stream_id: 1, .. }
            ));
            started.send(()).unwrap();
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Close {
                    stream_id: 1,
                    reason: CloseReason::Cancelled,
                }
            );
        });
        let (client, driver) = start_client_session(local).await.unwrap();
        let mut resolved = client
            .resolve("example.test", 443, Duration::from_secs(1))
            .await
            .unwrap();
        let mut opening = Box::pin(resolved.open(address, Duration::from_secs(60)));
        tokio::select! {
            result = &mut opening => panic!("OPEN must remain pending: {result:?}"),
            _ = ready => {}
        }
        drop(opening);
        assert!(!resolved.can_retry());
        drop(resolved);
        tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        driver.abort();
    }

    #[tokio::test]
    async fn open_candidate_uses_a_fresh_stream_after_a_local_timeout() {
        let first: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let second: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let unlisted: SocketAddr = "192.0.2.3:443".parse().unwrap();
        let (local, mut remote) = tokio::io::duplex(128 * 1024);
        let peer = tokio::spawn(async move {
            handshake(&mut remote, Role::Agent).await.unwrap();
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Resolve { stream_id: 1, .. }
            ));
            let resolved = Frame::ResolveOk {
                stream_id: 1,
                addresses: vec![first, second],
            };
            protocol::write_frame(&mut remote, &resolved).await.unwrap();
            // The first candidate is a black hole: it never answers.
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open {
                    stream_id: 1,
                    address: first,
                }
            );
            // Its stream is cancelled before anything else is attempted.
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Close {
                    stream_id: 1,
                    reason: CloseReason::Cancelled,
                }
            );
            let acknowledgement = Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            };
            protocol::write_frame(&mut remote, &acknowledgement)
                .await
                .unwrap();
            // The next candidate arrives as an IP-literal OPEN on a new ID.
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open {
                    stream_id: 3,
                    address: second,
                }
            );
            let opened = Frame::OpenOk {
                stream_id: 3,
                bound_address: "198.51.100.7:50000".parse().unwrap(),
            };
            protocol::write_frame(&mut remote, &opened).await.unwrap();
            remote
        });
        let (client, driver) = start_client_session(local).await.unwrap();
        let mut resolved = client
            .resolve("example.test", 443, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            resolved
                .open_candidate(first, Duration::from_millis(50))
                .await
                .unwrap_err(),
            MuxError::Timeout
        );
        assert!(!resolved.can_retry());
        // The fresh-stream path still accepts only what the agent returned.
        assert_eq!(
            resolved
                .open_candidate(unlisted, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MuxError::InvalidCandidate(unlisted)
        );
        let stream = resolved
            .open_candidate(second, Duration::from_secs(1))
            .await
            .expect("the remaining candidate must be tried after a local timeout");
        assert_eq!(stream.stream_id(), 3);
        let _remote = tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        driver.abort();
    }

    #[tokio::test]
    async fn open_candidate_reuses_the_resolved_stream_after_a_remote_error() {
        let first: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let second: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let (local, mut remote) = tokio::io::duplex(128 * 1024);
        let peer = tokio::spawn(async move {
            handshake(&mut remote, Role::Agent).await.unwrap();
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Resolve { stream_id: 1, .. }
            ));
            let resolved = Frame::ResolveOk {
                stream_id: 1,
                addresses: vec![first, second],
            };
            protocol::write_frame(&mut remote, &resolved).await.unwrap();
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open {
                    stream_id: 1,
                    address: first,
                }
            );
            let refused = Frame::OpenError {
                stream_id: 1,
                code: OpenErrorCode::ConnectionRefused,
                diagnostic: "refused".into(),
            };
            protocol::write_frame(&mut remote, &refused).await.unwrap();
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open {
                    stream_id: 1,
                    address: second,
                }
            );
            let opened = Frame::OpenOk {
                stream_id: 1,
                bound_address: "198.51.100.7:50000".parse().unwrap(),
            };
            protocol::write_frame(&mut remote, &opened).await.unwrap();
            remote
        });
        let (client, driver) = start_client_session(local).await.unwrap();
        let mut resolved = client
            .resolve("example.test", 443, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(
            resolved
                .open_candidate(first, Duration::from_secs(1))
                .await
                .unwrap_err(),
            MuxError::Remote {
                code: OpenErrorCode::ConnectionRefused,
                ..
            }
        ));
        assert!(resolved.can_retry());
        let stream = resolved
            .open_candidate(second, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(stream.stream_id(), 1);
        assert_eq!(
            client.inner.slots.available_permits(),
            protocol::MAX_STREAMS as usize - 1,
            "a retried candidate must keep using the stream's single slot"
        );
        let _remote = tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        driver.abort();
    }

    #[tokio::test]
    async fn cancelled_resolve_keeps_its_slot_until_the_peer_acknowledges() {
        let address: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let (local, mut remote) = tokio::io::duplex(128 * 1024);
        let (cancelled, observed) = oneshot::channel();
        let (acknowledge, proceed) = oneshot::channel::<()>();
        let peer = tokio::spawn(async move {
            // Negotiate a single stream so one tombstone fills the table.
            let mut hello = Hello::new(Role::Agent, 7);
            hello.max_streams = 1;
            protocol::write_frame(&mut remote, &Frame::Hello(hello))
                .await
                .unwrap();
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Hello(_)
            ));
            assert!(matches!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Resolve { stream_id: 1, .. }
            ));
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Close {
                    stream_id: 1,
                    reason: CloseReason::Cancelled,
                }
            );
            cancelled.send(()).unwrap();
            proceed.await.unwrap();
            let acknowledgement = Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            };
            protocol::write_frame(&mut remote, &acknowledgement)
                .await
                .unwrap();
            assert_eq!(
                protocol::read_frame(&mut remote).await.unwrap(),
                Frame::Open {
                    stream_id: 3,
                    address,
                }
            );
            let opened = Frame::OpenOk {
                stream_id: 3,
                bound_address: "198.51.100.7:50000".parse().unwrap(),
            };
            protocol::write_frame(&mut remote, &opened).await.unwrap();
            remote
        });
        let (client, driver) = start_client_session(local).await.unwrap();
        assert!(matches!(
            client
                .resolve("example.test", 443, Duration::from_millis(50))
                .await,
            Err(MuxError::Timeout)
        ));
        observed.await.unwrap();
        // The peer has not acknowledged CLOSE, so the tombstone still owns the
        // only slot. The next caller waits for it instead of being admitted
        // into a full table and refused.
        assert_eq!(client.inner.slots.available_permits(), 0);
        let caller = client.clone();
        let mut next =
            tokio::spawn(async move { caller.open_ip(address, Duration::from_secs(5)).await });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut next)
                .await
                .is_err(),
            "the next caller must wait for the tombstone's slot"
        );
        acknowledge.send(()).unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(1), next)
            .await
            .expect("the acknowledged tombstone must release its slot")
            .unwrap()
            .expect("a caller that holds a slot must not be refused");
        assert_eq!(stream.stream_id(), 3);
        let _remote = tokio::time::timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        driver.abort();
    }

    #[tokio::test]
    async fn every_client_tombstone_keeps_its_slot() {
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 3,
        };
        let address: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let slots = Arc::new(Semaphore::new(limits.max_streams as usize));
        let permit = || Some(slots.clone().try_acquire_owned().unwrap());
        // Three ways to abandon a stream before OPEN: cancel a pending
        // resolve, drop a resolved target, and let RESOLVE_OK find no caller.
        let (pending, pending_response) = oneshot::channel();
        let (abandoned, abandoned_response) = oneshot::channel();
        drop(abandoned_response);
        let mut streams = BTreeMap::from([
            (
                1,
                ClientStreamState::Resolving {
                    port: 443,
                    reply: pending,
                    permit: permit(),
                },
            ),
            (
                3,
                ClientStreamState::Resolved {
                    candidates: vec![address],
                    permit: permit(),
                },
            ),
            (
                5,
                ClientStreamState::Resolving {
                    port: 443,
                    reply: abandoned,
                    permit: permit(),
                },
            ),
        ]);
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, mut frames) = mpsc::channel(4);
        let (events, _events_rx) = mpsc::channel(1);
        let mut ping = None;
        for stream_id in [1, 3] {
            handle_client_command(
                ClientCommand::Close { stream_id },
                limits,
                &mut streams,
                &ordered,
            )
            .await
            .unwrap();
        }
        assert!(pending_response.await.unwrap().is_err());
        handle_client_frame(
            Frame::ResolveOk {
                stream_id: 5,
                addresses: vec![address],
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut ping,
        )
        .await
        .unwrap();
        for stream_id in [1, 3, 5] {
            assert_eq!(
                frames.recv().await,
                Some(Frame::Close {
                    stream_id,
                    reason: CloseReason::Cancelled,
                })
            );
            assert!(matches!(
                streams.get(&stream_id),
                Some(ClientStreamState::Closing(Some(_)))
            ));
        }
        // With every slot still owned by a tombstone no caller can acquire
        // one, so none can reach the full table and be refused.
        assert_eq!(streams.len(), limits.max_streams as usize);
        assert_eq!(slots.available_permits(), 0);

        // Each acknowledgement frees exactly one slot and one entry.
        for (stream_id, released) in [(1, 1), (3, 2), (5, 3)] {
            handle_client_frame(
                Frame::Close {
                    stream_id,
                    reason: CloseReason::Normal,
                },
                limits,
                &mut streams,
                &control,
                &ordered,
                &events,
                &mut ping,
            )
            .await
            .unwrap();
            assert_eq!(slots.available_permits(), released);
            assert_eq!(streams.len(), limits.max_streams as usize - released);
        }

        // A caller that now holds a slot is admitted.
        let (reply, _response) = oneshot::channel();
        handle_client_command(
            ClientCommand::Resolve {
                stream_id: 7,
                hostname: "example.test".into(),
                port: 443,
                reply,
                permit: slots.clone().try_acquire_owned().unwrap(),
            },
            limits,
            &mut streams,
            &ordered,
        )
        .await
        .unwrap();
        assert!(matches!(
            frames.recv().await,
            Some(Frame::Resolve { stream_id: 7, .. })
        ));
        assert!(matches!(
            streams.get(&7),
            Some(ClientStreamState::Resolving { .. })
        ));
    }

    #[tokio::test]
    async fn full_cancellation_queue_terminates_generation_and_live_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, driver, agent) = sessions().await;
        let mut stream = client
            .open_ip(listener.local_addr().unwrap(), Duration::from_secs(3))
            .await
            .unwrap();
        for _ in 0..CONTROL_QUEUE_CAPACITY {
            client
                .inner
                .commands
                .try_send(ClientCommand::Close { stream_id: 3 })
                .unwrap();
        }
        client.close_best_effort(1);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), driver)
                .await
                .expect("overflow must terminate the generation without waiting for keepalive")
                .unwrap()
                .unwrap_err(),
            MuxError::ResourceLimit
        );
        assert!(client.inner.slots.is_closed());
        assert!(client.inner.commands.is_closed());
        let mut byte = [0; 1];
        assert!(stream.read(&mut byte).await.is_err());
        assert!(tokio::time::timeout(Duration::from_secs(1), agent)
            .await
            .expect("the peer must observe the closed transport")
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn dropping_credit_blocked_stream_still_sends_close() {
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let (ordered, mut frames) = mpsc::channel(4);
        let (events, mut events_rx) = mpsc::channel(1);
        let (mut stream, _record) =
            spawn_stream(1, "127.0.0.1:1".parse().unwrap(), limits, ordered, events);
        stream.write_all(b"123456789").await.unwrap();
        for payload in [b"1234", b"5678"] {
            assert_eq!(
                frames.recv().await.unwrap(),
                Frame::Data {
                    stream_id: 1,
                    payload: payload.to_vec(),
                }
            );
        }
        // The ninth byte now waits for WINDOW_UPDATE from an idle peer.
        drop(stream);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), frames.recv())
                .await
                .expect("dropping a credit-blocked stream must notify the peer")
                .unwrap(),
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            }
        );
        assert!(matches!(
            events_rx.recv().await,
            Some(WorkerEvent::LocalCloseQueued(1))
        ));
    }

    #[tokio::test]
    async fn duplicate_cancellation_and_worker_stop_preserve_close_tombstone() {
        let shared = StreamShared::new(8);
        let mut streams = BTreeMap::from([(
            1,
            ClientStreamState::Open(StreamRecord {
                shared,
                workers: None,
                permit: None,
            }),
        )]);
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let (ordered, mut frames) = mpsc::channel(4);
        for _ in 0..2 {
            handle_client_command(
                ClientCommand::Close { stream_id: 1 },
                limits,
                &mut streams,
                &ordered,
            )
            .await
            .unwrap();
        }
        assert_eq!(
            frames.recv().await.unwrap(),
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Cancelled,
            }
        );
        assert!(frames.try_recv().is_err(), "CLOSE must be queued only once");
        handle_client_worker_event(WorkerEvent::Stopped(1), &mut streams);
        assert!(matches!(
            streams.get(&1),
            Some(ClientStreamState::Closing(_))
        ));
        let (control, _control_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        handle_client_frame(
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut None,
        )
        .await
        .unwrap();
        assert!(streams.is_empty());
    }

    #[tokio::test]
    async fn duplicate_cancellation_and_local_close_queued_preserve_close_tombstone() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().try_acquire_owned().unwrap();
        assert_eq!(semaphore.available_permits(), 0);

        let mut streams = BTreeMap::from([(1, ClientStreamState::Closing(Some(permit)))]);
        handle_client_worker_event(WorkerEvent::LocalCloseQueued(1), &mut streams);

        assert!(matches!(
            streams.get(&1),
            Some(ClientStreamState::Closing(Some(_)))
        ));
        assert_eq!(
            semaphore.available_permits(),
            0,
            "permit must not be released early"
        );

        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);

        let result = handle_client_frame(
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut None,
        )
        .await;

        assert!(
            result.is_ok(),
            "peer CLOSE ack must succeed instead of killing generation"
        );
        assert!(streams.is_empty(), "tombstone must be retired");
        assert_eq!(
            semaphore.available_permits(),
            1,
            "permit must be released when tombstone is retired"
        );
    }

    #[tokio::test]
    async fn aborting_client_driver_closes_transport_and_releases_workers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, driver, agent) = sessions().await;
        let mut stream = client
            .open_ip(listener.local_addr().unwrap(), Duration::from_secs(3))
            .await
            .unwrap();
        let shared = Arc::downgrade(&stream.shared);
        driver.abort();
        assert!(driver.await.unwrap_err().is_cancelled());
        let mut byte = [0; 1];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
                .await
                .expect("driver cancellation must wake a live read")
                .is_err()
        );
        assert!(client.inner.slots.is_closed());
        drop(stream);
        tokio::time::timeout(Duration::from_secs(1), async {
            while shared.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both per-stream workers must release their shared buffers");
        assert!(tokio::time::timeout(Duration::from_secs(1), agent)
            .await
            .expect("both transport halves must be dropped on driver abort")
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn oversized_operation_timeouts_fail_without_panicking() {
        let (client, driver, agent) = sessions().await;
        let timeout = Duration::from_secs(u64::MAX);
        let expected = MuxError::InvalidState("operation timeout exceeds clock range");
        assert_eq!(
            client
                .open_ip("192.0.2.1:443".parse().unwrap(), timeout)
                .await
                .unwrap_err(),
            expected
        );
        assert!(matches!(
            client.resolve("example.test", 443, timeout).await,
            Err(error) if error == expected
        ));
        assert_eq!(client.inner.next_stream_id.load(Ordering::Relaxed), 1);
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn oversized_resolved_open_timeout_preserves_target_for_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, driver, agent) = sessions().await;
        let mut resolved = client
            .resolve("127.0.0.1", address.port(), Duration::from_secs(3))
            .await
            .unwrap();
        let candidates = resolved.candidates().to_vec();
        let available_slots = client.inner.slots.available_permits();

        assert_eq!(
            resolved
                .open(address, Duration::from_secs(u64::MAX))
                .await
                .unwrap_err(),
            MuxError::InvalidState("operation timeout exceeds clock range")
        );
        assert!(resolved.can_retry());
        assert_eq!(resolved.candidates(), candidates);
        // The resolved stream's slot is still held, by the driver's table.
        assert_eq!(available_slots, protocol::MAX_STREAMS as usize - 1);
        assert_eq!(client.inner.slots.available_permits(), available_slots);

        // Invalid input must neither send OPEN nor cancel the resolved stream:
        // a later valid call still uses the original remote candidate state.
        let stream = resolved
            .open(address, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(stream.stream_id(), 1);
        assert!(!resolved.can_retry());
        listener.accept().await.unwrap();
        drop(stream);
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn exhausted_stream_ids_end_the_generation_for_reconnect() {
        let (client, driver, agent) = sessions().await;
        client
            .inner
            .next_stream_id
            .store(u32::MAX, Ordering::Relaxed);
        assert_eq!(
            client
                .open_ip("192.0.2.1:443".parse().unwrap(), Duration::from_secs(1))
                .await
                .unwrap_err(),
            MuxError::StreamIdExhausted
        );
        assert!(tokio::time::timeout(Duration::from_secs(1), driver)
            .await
            .expect("ID exhaustion must allow the connector to establish a fresh generation")
            .unwrap()
            .is_err());
        assert!(client.inner.slots.is_closed());
        assert!(tokio::time::timeout(Duration::from_secs(1), agent)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn abrupt_generation_loss_fails_live_streams() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let (client, driver, agent) = sessions().await;
        let mut stream = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        agent.abort();
        let mut byte = [0u8; 1];
        let result = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .unwrap();
        assert!(result.is_err(), "live stream should fail on DVC loss");
        driver.abort();
        server.abort();
    }

    #[tokio::test]
    async fn reconnect_starts_a_fresh_generation_without_stale_stream_state() {
        let (address, server) = echo_server(2).await;

        let (client_a, driver_a, agent_a) = sessions().await;
        let mut first = client_a
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(first.stream_id(), 1);
        first.write_all(b"a").await.unwrap();
        let mut echoed = [0u8; 1];
        first.read_exact(&mut echoed).await.unwrap();
        agent_a.abort();
        let result = tokio::time::timeout(Duration::from_secs(3), driver_a)
            .await
            .expect("old client generation should stop")
            .unwrap();
        assert!(result.is_err());
        drop(first);
        drop(client_a);

        let (client_b, driver_b, agent_b) = sessions().await;
        let mut second = client_b
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(second.stream_id(), 1);
        second.write_all(b"b").await.unwrap();
        second.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, *b"b");

        server.await.unwrap().unwrap();
        drop(second);
        driver_b.abort();
        agent_b.abort();
    }

    #[tokio::test]
    async fn receive_window_replenishes_during_a_large_transfer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let expected = vec![0x5a; protocol::INITIAL_WINDOW as usize * 2 + 17];
        let payload = expected.clone();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(&payload).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let (client, driver, agent) = sessions().await;
        let mut stream = client
            .open_ip(address, Duration::from_secs(3))
            .await
            .unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected);
        server.await.unwrap();
        drop(stream);
        driver.abort();
        agent.abort();
    }

    #[tokio::test]
    async fn receive_credit_is_not_reissued_until_window_update_is_queued() {
        let shared = StreamShared::new(4);
        shared.push_inbound(b"abcd").unwrap();
        let mut stream = RdpStream {
            shared: shared.clone(),
            stream_id: 1,
            bound_address: "127.0.0.1:1".parse().unwrap(),
        };
        let mut consumed = [0u8; 2];
        stream.read_exact(&mut consumed).await.unwrap();
        assert_eq!(consumed, *b"ab");
        assert_eq!(
            shared.push_inbound(b"x").unwrap_err(),
            MuxError::Protocol("peer sent DATA without receive credit".into())
        );
    }

    #[tokio::test]
    async fn negotiated_max_data_is_enforced_by_the_mux() {
        let shared = StreamShared::new(8);
        let mut streams = BTreeMap::from([(
            1,
            ClientStreamState::Open(StreamRecord {
                shared,
                workers: None,
                permit: None,
            }),
        )]);
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut ping = None;
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let error = handle_client_frame(
            Frame::Data {
                stream_id: 1,
                payload: vec![0; 5],
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut ping,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            MuxError::Protocol("DATA exceeds negotiated max_data".into())
        );
    }

    #[tokio::test]
    async fn invalid_client_state_transitions_are_rejected() {
        let (reply, _response) = oneshot::channel();
        let mut streams = BTreeMap::from([(
            1,
            ClientStreamState::Resolving {
                port: 443,
                reply,
                permit: None,
            },
        )]);
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let limits = NegotiatedLimits {
            max_data: 8,
            receive_window: 8,
            max_streams: 1,
        };
        let mut ping = None;

        let data_error = handle_client_frame(
            Frame::Data {
                stream_id: 1,
                payload: b"x".to_vec(),
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut ping,
        )
        .await
        .unwrap_err();
        assert_eq!(
            data_error,
            MuxError::Protocol("DATA arrived before OPEN_OK".into())
        );

        let open_error = handle_client_frame(
            Frame::OpenOk {
                stream_id: 1,
                bound_address: "127.0.0.1:1".parse().unwrap(),
            },
            limits,
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut ping,
        )
        .await
        .unwrap_err();
        assert_eq!(
            open_error,
            MuxError::Protocol("OPEN_OK in the wrong stream state".into())
        );
    }

    #[tokio::test]
    async fn resolve_ok_rejects_a_peer_selected_port() {
        let (reply, response) = oneshot::channel();
        let mut streams = BTreeMap::from([(
            1,
            ClientStreamState::Resolving {
                port: 443,
                reply,
                permit: None,
            },
        )]);
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut ping = None;
        let error = handle_client_frame(
            Frame::ResolveOk {
                stream_id: 1,
                addresses: vec!["192.0.2.10:80".parse().unwrap()],
            },
            NegotiatedLimits {
                max_data: 8,
                receive_window: 8,
                max_streams: 1,
            },
            &mut streams,
            &control,
            &ordered,
            &events,
            &mut ping,
        )
        .await
        .unwrap_err();

        assert_eq!(
            error,
            MuxError::Protocol("RESOLVE_OK returned an address with an unexpected port".into())
        );
        assert_eq!(response.await.unwrap().unwrap_err(), error);
        assert!(streams.is_empty());
    }

    #[tokio::test]
    async fn remote_dns_failure_is_returned_as_open_error() {
        let mut streams = BTreeMap::from([(1, AgentStreamState::Resolving)]);
        let (ordered, mut ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut relays = JoinSet::new();
        finish_agent_operation(
            AgentOperation::Resolved {
                stream_id: 1,
                result: Err(io::Error::new(io::ErrorKind::NotFound, "name not found")),
            },
            NegotiatedLimits {
                max_data: 4,
                receive_window: 8,
                max_streams: 1,
            },
            &AgentPolicy::default(),
            &mut streams,
            &ordered,
            &events,
            &mut relays,
        )
        .await
        .unwrap();
        assert!(streams.is_empty());
        assert_eq!(
            ordered_rx.recv().await,
            Some(Frame::OpenError {
                stream_id: 1,
                code: OpenErrorCode::HostUnreachable,
                diagnostic: "name not found".into(),
            })
        );
    }

    #[tokio::test]
    async fn resolver_specific_errors_map_to_host_unreachable() {
        let mut errors = vec![io::Error::other("getaddrinfo returned an unknown name")];
        errors.extend((11001..=11004).map(io::Error::from_raw_os_error));
        for error in errors {
            let mut streams = BTreeMap::from([(1, AgentStreamState::Resolving)]);
            let (ordered, mut frames) = mpsc::channel(1);
            let (events, _events_rx) = mpsc::channel(1);
            finish_agent_operation(
                AgentOperation::Resolved {
                    stream_id: 1,
                    result: Err(error),
                },
                NegotiatedLimits {
                    max_data: 4,
                    receive_window: 8,
                    max_streams: 1,
                },
                &AgentPolicy::default(),
                &mut streams,
                &ordered,
                &events,
                &mut JoinSet::new(),
            )
            .await
            .unwrap();
            assert!(streams.is_empty());
            assert!(matches!(
                frames.recv().await.unwrap(),
                Frame::OpenError {
                    code: OpenErrorCode::HostUnreachable,
                    ..
                }
            ));
        }
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NetworkUnreachable,
        ] {
            assert_eq!(
                resolve_error_code(&io::Error::from(kind)),
                open_error_code(&io::Error::from(kind))
            );
        }
    }

    #[tokio::test]
    async fn cancelled_dns_job_keeps_its_slot_until_blocking_work_finishes() {
        static TEST_SLOTS: Semaphore = Semaphore::const_new(1);
        let (started, ready) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let first = tokio::spawn(run_dns_lookup(&TEST_SLOTS, move || {
            started.send(()).unwrap();
            wait.recv().unwrap();
            Ok(Vec::new())
        }));
        ready.await.unwrap();
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert_eq!(TEST_SLOTS.available_permits(), 0);
        let (second_started, mut second_ready) = oneshot::channel();
        let second = tokio::spawn(run_dns_lookup(&TEST_SLOTS, move || {
            second_started.send(()).unwrap();
            Ok(Vec::new())
        }));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second_ready)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), second_ready)
            .await
            .expect("the next generation may resolve once the real job releases its slot")
            .unwrap();
        second.await.unwrap().unwrap();
        assert_eq!(TEST_SLOTS.available_permits(), 1);
    }

    #[tokio::test]
    async fn normal_remote_close_terminates_agent_relay_with_idle_tcp_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let expected = vec![0x5a; 64 * 1024];
        let mut streams = BTreeMap::from([(1, AgentStreamState::Opening { candidates: None })]);
        let (ordered, mut frames) = mpsc::channel(4);
        let (events, _events_rx) = mpsc::channel(4);
        let mut relays = JoinSet::new();
        finish_agent_operation(
            AgentOperation::Opened {
                stream_id: 1,
                result: Ok(socket),
            },
            NegotiatedLimits {
                max_data: 4,
                receive_window: protocol::INITIAL_WINDOW,
                max_streams: 1,
            },
            &AgentPolicy::default(),
            &mut streams,
            &ordered,
            &events,
            &mut relays,
        )
        .await
        .unwrap();
        assert!(matches!(frames.recv().await, Some(Frame::OpenOk { .. })));
        let Some(AgentStreamState::Open(record)) = streams.remove(&1) else {
            panic!("agent stream was not opened");
        };
        record.shared.push_inbound(&expected).unwrap();
        record.shared.finish_inbound().unwrap();
        record.shared.remote_close(CloseReason::Normal);
        drop(record);
        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            received
        });
        tokio::time::timeout(Duration::from_secs(1), relays.join_next())
            .await
            .expect("full CLOSE must cancel both relay directions even when TCP peer is idle")
            .unwrap()
            .unwrap();
        assert_eq!(reader.await.unwrap(), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn normal_remote_close_terminates_agent_relay_when_tcp_peer_never_reads() {
        struct PendingStream;
        impl AsyncRead for PendingStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for PendingStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: protocol::INITIAL_WINDOW,
            max_streams: 1,
        };
        let (ordered, _ordered_rx) = mpsc::channel(4);
        let (events, _events_rx) = mpsc::channel(4);
        let (mut stream, record) =
            spawn_stream(1, "127.0.0.1:1".parse().unwrap(), limits, ordered, events);

        let payload = vec![0x42; 64 * 1024];
        record.shared.push_inbound(&payload).unwrap();
        record.shared.finish_inbound().unwrap();
        record.shared.remote_close(CloseReason::Normal);
        drop(record);

        let mut destination = PendingStream;
        let closed = stream.closed();
        // AgentPolicy::default() uses io_timeout = Duration::ZERO (idle = None),
        // which exercises the POST_CLOSE_DRAIN_TIMEOUT watchdog path.
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            crate::relay::relay_generic_until(
                &mut destination,
                &mut stream,
                Duration::ZERO,
                None,
                closed,
            ),
        )
        .await
        .expect("relay must terminate within watchdog timeout under paused time")
        .unwrap();

        assert_eq!(result, (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn finish_agent_operation_plumbs_io_timeout_to_relay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();

        let mut streams = BTreeMap::from([(1, AgentStreamState::Opening { candidates: None })]);
        let (ordered, mut frames) = mpsc::channel(4);
        let (events, _events_rx) = mpsc::channel(4);
        let mut relays = JoinSet::new();
        let policy = AgentPolicy {
            io_timeout: Duration::from_secs(5),
            ..Default::default()
        };
        finish_agent_operation(
            AgentOperation::Opened {
                stream_id: 1,
                result: Ok(socket),
            },
            NegotiatedLimits {
                max_data: 4,
                receive_window: protocol::INITIAL_WINDOW,
                max_streams: 1,
            },
            &policy,
            &mut streams,
            &ordered,
            &events,
            &mut relays,
        )
        .await
        .unwrap();

        assert!(matches!(frames.recv().await, Some(Frame::OpenOk { .. })));

        tokio::time::timeout(Duration::from_secs(10), relays.join_next())
            .await
            .expect("agent relay must terminate on configured io_timeout")
            .unwrap()
            .unwrap();
    }

    /// Every remaining operation must have been cancelled: the driver reaps
    /// aborted tasks without a result and without failing the session.
    async fn reap_cancelled(operations: &mut AgentOperations) {
        while !operations.is_empty() {
            let reaped = tokio::time::timeout(Duration::from_secs(1), operations.join_next())
                .await
                .expect("aborted operations must be reaped promptly");
            assert!(
                reaped.is_none(),
                "a cancelled operation must not report a result"
            );
        }
        assert!(operations.is_empty());
        assert_eq!(operations.unreaped(), 0);
    }

    #[tokio::test]
    async fn repeated_agent_cancel_keeps_pending_operations_bounded() {
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut streams = BTreeMap::from([(1, AgentStreamState::Opening { candidates: None })]);
        let mut operations = AgentOperations::new();
        operations.spawn(1, std::future::pending::<AgentOperation>());
        let (ordered, mut frames) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(1);
        let mut ping = None;
        let mut highest = 1;
        let policy = AgentPolicy::default();
        for _ in 0..2 {
            handle_agent_frame(
                Frame::Close {
                    stream_id: 1,
                    reason: CloseReason::Cancelled,
                },
                limits,
                &policy,
                &mut streams,
                &control,
                &ordered,
                &mut operations,
                &mut ping,
                &mut highest,
                0,
            )
            .await
            .unwrap();
            // The cancelled connect is released at once. A duplicate CLOSE
            // finds a retired stream: it is acknowledged like any late CLOSE
            // and cannot release anything twice.
            assert!(streams.is_empty());
            assert_eq!(operations.live(), 0);
            assert_eq!(operations.unreaped(), 1);
            assert_eq!(
                frames.recv().await,
                Some(Frame::Close {
                    stream_id: 1,
                    reason: CloseReason::Normal,
                })
            );
            assert!(frames.try_recv().is_err());
        }
        // The aborted task is still unreaped, yet it no longer counts against
        // admission: the only slot is free for the next OPEN.
        handle_agent_frame(
            Frame::Open {
                stream_id: 3,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(frames.try_recv().is_err());
        assert!(matches!(
            streams.get(&3),
            Some(AgentStreamState::Opening { candidates: None })
        ));
        assert_eq!(operations.live(), 1);
        // A live operation still does: admission stays bounded.
        handle_agent_frame(
            Frame::Open {
                stream_id: 5,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(matches!(
            frames.recv().await,
            Some(Frame::OpenError {
                stream_id: 5,
                code: OpenErrorCode::ResourceLimit,
                ..
            })
        ));
        assert_eq!(streams.len(), 1);
        assert_eq!(operations.live(), 1);
        handle_agent_frame(
            Frame::Close {
                stream_id: 3,
                reason: CloseReason::Cancelled,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(matches!(frames.recv().await, Some(Frame::Close { .. })));
        assert!(streams.is_empty());
        assert_eq!(operations.live(), 0);
        handle_agent_frame(
            Frame::Open {
                stream_id: 7,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            1,
        )
        .await
        .unwrap();
        assert!(matches!(
            frames.recv().await,
            Some(Frame::OpenError {
                stream_id: 7,
                code: OpenErrorCode::ResourceLimit,
                ..
            })
        ));
        assert!(
            streams.is_empty() && operations.live() == 0,
            "a draining relay must still count against admission"
        );
        reap_cancelled(&mut operations).await;
    }

    #[tokio::test]
    async fn cancelled_agent_operations_do_not_block_a_fresh_open() {
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 8,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut streams = BTreeMap::new();
        let mut operations = AgentOperations::new();
        let (ordered, mut frames) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(1);
        let mut ping = None;
        let mut highest = 0;
        let policy = AgentPolicy::default();
        let pending: Vec<u32> = (0..limits.max_streams).map(|index| 2 * index + 1).collect();
        let fresh = 2 * limits.max_streams + 3;

        // Fill every slot with pending work, alternating connects and resolves.
        for &stream_id in &pending {
            let frame = if stream_id % 4 == 1 {
                Frame::Open { stream_id, address }
            } else {
                Frame::Resolve {
                    stream_id,
                    port: address.port(),
                    hostname: "localhost".into(),
                }
            };
            handle_agent_frame(
                frame,
                limits,
                &policy,
                &mut streams,
                &control,
                &ordered,
                &mut operations,
                &mut ping,
                &mut highest,
                0,
            )
            .await
            .unwrap();
            assert!(frames.try_recv().is_err());
        }
        assert_eq!(streams.len(), pending.len());
        assert_eq!(operations.live(), pending.len());
        handle_agent_frame(
            Frame::Open {
                stream_id: fresh - 2,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(matches!(
            frames.recv().await,
            Some(Frame::OpenError {
                code: OpenErrorCode::ResourceLimit,
                ..
            })
        ));

        // The client gives up on all of them, as after local timeouts.
        for &stream_id in &pending {
            handle_agent_frame(
                Frame::Close {
                    stream_id,
                    reason: CloseReason::Cancelled,
                },
                limits,
                &policy,
                &mut streams,
                &control,
                &ordered,
                &mut operations,
                &mut ping,
                &mut highest,
                0,
            )
            .await
            .unwrap();
            assert_eq!(
                frames.recv().await,
                Some(Frame::Close {
                    stream_id,
                    reason: CloseReason::Normal,
                })
            );
        }
        assert!(streams.is_empty());
        assert_eq!(operations.live(), 0);
        assert_eq!(operations.unreaped(), pending.len());

        // Nothing was reaped yet and no operation timeout has elapsed, but
        // the agent has room again.
        handle_agent_frame(
            Frame::Open {
                stream_id: fresh,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(
            frames.try_recv().is_err(),
            "a fresh OPEN must be admitted after the cancellations"
        );
        assert!(matches!(
            streams.get(&fresh),
            Some(AgentStreamState::Opening { candidates: None })
        ));
        assert_eq!(operations.live(), 1);

        operations.cancel(fresh);
        reap_cancelled(&mut operations).await;
    }

    #[tokio::test]
    async fn cancelled_agent_resolve_releases_its_stream_but_not_its_dns_worker() {
        static TEST_SLOTS: Semaphore = Semaphore::const_new(1);
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 1,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (started, ready) = oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let mut streams = BTreeMap::from([(1, AgentStreamState::Resolving)]);
        let mut operations = AgentOperations::new();
        operations.spawn(1, async move {
            let result = run_dns_lookup(&TEST_SLOTS, move || {
                started.send(()).unwrap();
                wait.recv().unwrap();
                Ok(Vec::new())
            })
            .await;
            AgentOperation::Resolved {
                stream_id: 1,
                result,
            }
        });
        ready.await.unwrap();
        let (ordered, mut frames) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(1);
        let mut ping = None;
        let mut highest = 1;
        let policy = AgentPolicy::default();
        handle_agent_frame(
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Cancelled,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(matches!(frames.recv().await, Some(Frame::Close { .. })));
        assert!(streams.is_empty());
        assert_eq!(operations.live(), 0);

        // The resolver call cannot be interrupted, but it no longer holds the
        // stream slot: the only one is free for a new OPEN.
        handle_agent_frame(
            Frame::Open {
                stream_id: 3,
                address,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(frames.try_recv().is_err());
        assert!(matches!(
            streams.get(&3),
            Some(AgentStreamState::Opening { candidates: None })
        ));
        operations.cancel(3);
        reap_cancelled(&mut operations).await;

        // The DNS worker slot stays with the blocking job until it returns,
        // so cancelled lookups remain bounded by the worker limit.
        assert_eq!(TEST_SLOTS.available_permits(), 0);
        release.send(()).unwrap();
        let slot = tokio::time::timeout(Duration::from_secs(1), TEST_SLOTS.acquire())
            .await
            .expect("the finished lookup must release its DNS worker slot")
            .unwrap();
        drop(slot);
    }

    #[tokio::test]
    async fn late_result_for_a_cancelled_agent_stream_is_discarded() {
        let limits = NegotiatedLimits {
            max_data: 4,
            receive_window: 8,
            max_streams: 2,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        // Stream 1's connect finishes just before its CLOSE is handled, while
        // stream 3 is still pending.
        let mut streams = BTreeMap::from([
            (1, AgentStreamState::Opening { candidates: None }),
            (3, AgentStreamState::Opening { candidates: None }),
        ]);
        let mut operations = AgentOperations::new();
        operations.spawn(1, async move {
            AgentOperation::Opened {
                stream_id: 1,
                result: Ok(socket),
            }
        });
        operations.spawn(3, std::future::pending::<AgentOperation>());
        tokio::task::yield_now().await;
        let (ordered, mut frames) = mpsc::channel(4);
        let (control, _control_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut relays = JoinSet::new();
        let mut ping = None;
        let mut highest = 3;
        let policy = AgentPolicy::default();
        handle_agent_frame(
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Cancelled,
            },
            limits,
            &policy,
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest,
            0,
        )
        .await
        .unwrap();
        assert!(matches!(frames.recv().await, Some(Frame::Close { .. })));

        let late = tokio::time::timeout(Duration::from_secs(1), operations.join_next())
            .await
            .expect("the finished connect must still be reaped")
            .unwrap()
            .unwrap();
        assert_eq!(late.stream_id(), 1);
        finish_agent_operation(
            late,
            limits,
            &policy,
            &mut streams,
            &ordered,
            &events,
            &mut relays,
        )
        .await
        .unwrap();
        assert!(frames.try_recv().is_err(), "no OPEN_OK may follow CLOSE");
        assert!(relays.is_empty());
        assert_eq!(streams.len(), 1);
        assert!(matches!(
            streams.get(&3),
            Some(AgentStreamState::Opening { candidates: None })
        ));
        assert_eq!(operations.live(), 1);
        // The connected socket was dropped with the discarded result.
        let mut byte = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
                .await
                .expect("the abandoned connection must be closed")
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn reaping_a_cancelled_operation_does_not_wait_for_a_live_one() {
        // The driver pauses frame intake while too many cancelled operations
        // await reaping, and looks again after each `join_next`. If that call
        // went on to wait for a live operation, intake would stay paused until
        // something else woke the driver: up to 15 s, the keepalive interval.
        let mut operations = AgentOperations::new();
        operations.spawn(1, std::future::pending());
        operations.spawn(3, std::future::pending());
        operations.cancel(3);
        assert_eq!((operations.live(), operations.unreaped()), (1, 1));

        let reaped = tokio::time::timeout(Duration::from_secs(5), operations.join_next())
            .await
            .expect("reaping must return although an operation is still live");
        assert!(reaped.is_none(), "a cancelled operation has no result");
        assert_eq!((operations.live(), operations.unreaped()), (1, 0));
    }

    #[tokio::test]
    async fn agent_session_admits_a_fresh_open_after_every_slot_was_cancelled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // With no DNS worker free every lookup stays pending until it is
        // cancelled, just as a slow resolver would keep it. The pool is this
        // test's own, so tests running alongside keep theirs.
        let policy = AgentPolicy {
            dns_workers: Box::leak(Box::new(Semaphore::new(0))),
            ..AgentPolicy::default()
        };
        let (mut local, remote) = tokio::io::duplex(128 * 1024);
        let agent = tokio::spawn(run_agent_session(remote, policy));
        let limits = handshake(&mut local, Role::Local).await.unwrap();
        let cancelled: Vec<u32> = (0..limits.max_streams).map(|index| 2 * index + 1).collect();
        let fresh = 2 * limits.max_streams + 1;
        for &stream_id in &cancelled {
            let resolve = Frame::Resolve {
                stream_id,
                port: 443,
                hostname: "localhost".into(),
            };
            protocol::write_frame(&mut local, &resolve).await.unwrap();
        }
        for &stream_id in &cancelled {
            let close = Frame::Close {
                stream_id,
                reason: CloseReason::Cancelled,
            };
            protocol::write_frame(&mut local, &close).await.unwrap();
        }
        let open = Frame::Open {
            stream_id: fresh,
            address,
        };
        protocol::write_frame(&mut local, &open).await.unwrap();

        // Every slot was taken and then cancelled, so the driver has to reap
        // aborted operations before it reads the fresh OPEN, and it must admit
        // that OPEN long before any resolve timeout could have freed a slot.
        let mut acknowledged = Vec::new();
        loop {
            let frame =
                tokio::time::timeout(Duration::from_secs(5), protocol::read_frame(&mut local))
                    .await
                    .expect("the agent must answer the fresh OPEN")
                    .unwrap();
            match frame {
                Frame::Close {
                    stream_id,
                    reason: CloseReason::Normal,
                } => acknowledged.push(stream_id),
                Frame::OpenOk { stream_id, .. } => {
                    assert_eq!(stream_id, fresh);
                    break;
                }
                frame => panic!("unexpected agent frame: {frame:?}"),
            }
        }
        assert_eq!(acknowledged, cancelled);

        // Reaping the aborted operations did not end the generation.
        protocol::write_frame(&mut local, &Frame::Ping { nonce: 7 })
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), protocol::read_frame(&mut local))
                .await
                .unwrap()
                .unwrap(),
            Frame::Pong { nonce: 7 }
        );
        assert!(!agent.is_finished());
        agent.abort();
    }

    #[tokio::test]
    async fn remote_connect_host_unreachable_is_returned_as_open_error() {
        let candidates = vec!["192.0.2.10:443".parse().unwrap()];
        let mut streams = BTreeMap::from([(
            1,
            AgentStreamState::Opening {
                candidates: Some(candidates.clone()),
            },
        )]);
        let (ordered, mut ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut relays = JoinSet::new();
        finish_agent_operation(
            AgentOperation::Opened {
                stream_id: 1,
                result: Err(io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    "no route to host",
                )),
            },
            NegotiatedLimits {
                max_data: 4,
                receive_window: 8,
                max_streams: 1,
            },
            &AgentPolicy::default(),
            &mut streams,
            &ordered,
            &events,
            &mut relays,
        )
        .await
        .unwrap();

        assert_eq!(
            ordered_rx.recv().await,
            Some(Frame::OpenError {
                stream_id: 1,
                code: OpenErrorCode::HostUnreachable,
                diagnostic: "no route to host".into(),
            })
        );
        assert!(matches!(
            streams.get(&1),
            Some(AgentStreamState::Resolved(saved)) if saved == &candidates
        ));
    }

    #[tokio::test]
    async fn local_io_failure_queues_an_io_close() {
        let shared = StreamShared::new(8);
        shared.set_close_reason(CloseReason::Io);
        shared.drop_local();
        let (ordered, mut ordered_rx) = mpsc::channel(1);
        let (events, mut events_rx) = mpsc::channel(1);
        outbound_worker(1, 4, shared, ordered, events).await;
        assert_eq!(
            ordered_rx.recv().await,
            Some(Frame::Close {
                stream_id: 1,
                reason: CloseReason::Io,
            })
        );
        assert!(matches!(
            events_rx.recv().await,
            Some(WorkerEvent::LocalCloseQueued(1))
        ));
    }

    #[tokio::test]
    async fn zero_length_read_completes_immediately() {
        let mut stream = RdpStream {
            shared: StreamShared::new(8),
            stream_id: 1,
            bound_address: "127.0.0.1:1".parse().unwrap(),
        };
        let mut empty = [];
        let read = tokio::time::timeout(Duration::from_millis(50), stream.read(&mut empty))
            .await
            .expect("empty read should not wait")
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn normal_close_does_not_revoke_completed_write_shutdown() {
        for reason in [CloseReason::Normal, CloseReason::Io] {
            let shared = StreamShared::new(8);
            {
                let mut state = shared.state.lock().unwrap();
                state.write_shutdown = true;
                state.shutdown_sent = true;
            }
            let mut stream = RdpStream {
                shared: shared.clone(),
                stream_id: 1,
                bound_address: "127.0.0.1:1".parse().unwrap(),
            };
            shared.remote_close(reason);
            assert_eq!(
                stream.shutdown().await.is_ok(),
                reason == CloseReason::Normal
            );
        }
    }

    #[tokio::test]
    async fn credit_window_rejects_overflow_and_replenishes() {
        let credit = Arc::new(CreditWindow::new(8));
        assert_eq!(credit.take_up_to(6).await, Some(6));
        credit.add(4).unwrap();
        assert_eq!(credit.take_up_to(8).await, Some(6));
        assert_eq!(
            credit.add(9).unwrap_err(),
            MuxError::Protocol("WINDOW_UPDATE exceeds negotiated window".into())
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_frame_writer_times_out() {
        let (_reader, writer) = tokio::io::duplex(1);
        let (control_tx, control_rx) = mpsc::channel(1);
        let (_ordered_tx, ordered_rx) = mpsc::channel(1);
        control_tx.send(Frame::Ping { nonce: 1 }).await.unwrap();
        let task = tokio::spawn(frame_writer(writer, control_rx, ordered_rx));
        tokio::task::yield_now().await;

        tokio::time::advance(FRAME_WRITE_TIMEOUT + Duration::from_secs(1)).await;
        assert_eq!(task.await.unwrap().unwrap_err(), MuxError::Timeout);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_driver_handler_times_out_independently_of_writer() {
        let (_commands_tx, commands) = mpsc::channel(1);
        let (control, _control_rx) = mpsc::channel(1);
        control.send(Frame::Ping { nonce: 1 }).await.unwrap();
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (frames_tx, frames) = mpsc::channel(1);
        frames_tx.send(Frame::Ping { nonce: 2 }).await.unwrap();
        let (events_tx, events) = mpsc::channel(1);
        let tasks = SessionTasks {
            reader: tokio::spawn(std::future::pending()),
            writer: tokio::spawn(std::future::pending()),
            slots: None,
        };
        let reader = tasks.reader.abort_handle();
        let writer = tasks.writer.abort_handle();
        let driver = tokio::spawn(drive_client(
            NegotiatedLimits {
                max_data: 4,
                receive_window: 8,
                max_streams: 1,
            },
            commands,
            control,
            ordered,
            frames,
            events_tx,
            events,
            tasks,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(FRAME_WRITE_TIMEOUT + Duration::from_secs(1)).await;
        assert_eq!(driver.await.unwrap().unwrap_err(), MuxError::Timeout);
        tokio::task::yield_now().await;
        assert!(reader.is_finished());
        assert!(writer.is_finished());
    }

    #[tokio::test]
    async fn incoming_frames_progress_during_continuous_command_load() {
        let (commands_tx, commands) = mpsc::channel(CONTROL_QUEUE_CAPACITY);
        for _ in 0..CONTROL_QUEUE_CAPACITY {
            commands_tx
                .try_send(ClientCommand::Close { stream_id: 1 })
                .unwrap();
        }
        let producer = tokio::spawn(async move {
            while commands_tx
                .send(ClientCommand::Close { stream_id: 1 })
                .await
                .is_ok()
            {}
        });
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let (frames_tx, frames) = mpsc::channel(1);
        frames_tx
            .send(Frame::Hello(Hello::new(Role::Agent, 1)))
            .await
            .unwrap();
        let (events_tx, events) = mpsc::channel(1);
        let driver = tokio::spawn(drive_client(
            NegotiatedLimits {
                max_data: 4,
                receive_window: 8,
                max_streams: 1,
            },
            commands,
            control,
            ordered,
            frames,
            events_tx,
            events,
            SessionTasks {
                reader: tokio::spawn(std::future::pending()),
                writer: tokio::spawn(std::future::pending()),
                slots: None,
            },
        ));
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), driver)
                .await
                .expect("local commands must not starve peer frame handling")
                .unwrap()
                .unwrap_err(),
            MuxError::Protocol("unexpected peer message for local role".into())
        );
        producer.await.unwrap();
    }

    #[tokio::test]
    async fn stale_close_ack_retires_the_client_tombstone() {
        let mut agent_streams = BTreeMap::new();
        let (agent_control, _agent_control_rx) = mpsc::channel(1);
        let (agent_ordered, mut agent_ordered_rx) = mpsc::channel(1);
        let mut operations = AgentOperations::new();
        let mut agent_ping = None;
        let mut highest_stream_id = 1;
        let limits = NegotiatedLimits {
            max_data: 8,
            receive_window: 8,
            max_streams: 1,
        };
        handle_agent_frame(
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Cancelled,
            },
            limits,
            &AgentPolicy::default(),
            &mut agent_streams,
            &agent_control,
            &agent_ordered,
            &mut operations,
            &mut agent_ping,
            &mut highest_stream_id,
            0,
        )
        .await
        .unwrap();
        let acknowledgement = agent_ordered_rx.recv().await.unwrap();
        assert_eq!(
            acknowledgement,
            Frame::Close {
                stream_id: 1,
                reason: CloseReason::Normal,
            }
        );

        let mut client_streams = BTreeMap::from([(1, ClientStreamState::Closing(None))]);
        let (client_control, _client_control_rx) = mpsc::channel(1);
        let (client_ordered, _client_ordered_rx) = mpsc::channel(1);
        let (events, _events_rx) = mpsc::channel(1);
        let mut client_ping = None;
        handle_client_frame(
            acknowledgement,
            limits,
            &mut client_streams,
            &client_control,
            &client_ordered,
            &events,
            &mut client_ping,
        )
        .await
        .unwrap();
        assert!(client_streams.is_empty());
    }

    #[tokio::test]
    async fn stale_close_still_requires_a_valid_peer_stream_id() {
        let mut streams = BTreeMap::new();
        let (control, _control_rx) = mpsc::channel(1);
        let (ordered, _ordered_rx) = mpsc::channel(1);
        let mut operations = AgentOperations::new();
        let mut ping = None;
        let mut highest_stream_id = 3;
        let error = handle_agent_frame(
            Frame::Close {
                stream_id: 2,
                reason: CloseReason::Normal,
            },
            NegotiatedLimits {
                max_data: 8,
                receive_window: 8,
                max_streams: 1,
            },
            &AgentPolicy::default(),
            &mut streams,
            &control,
            &ordered,
            &mut operations,
            &mut ping,
            &mut highest_stream_id,
            0,
        )
        .await
        .unwrap_err();

        assert_eq!(
            error,
            MuxError::Protocol("local stream IDs must be nonzero and odd".into())
        );
    }

    #[test]
    fn io_error_kinds_map_to_open_error_codes() {
        let cases = [
            (
                io::ErrorKind::ConnectionRefused,
                OpenErrorCode::ConnectionRefused,
            ),
            (io::ErrorKind::TimedOut, OpenErrorCode::Timeout),
            (
                io::ErrorKind::NetworkUnreachable,
                OpenErrorCode::NetworkUnreachable,
            ),
            (
                io::ErrorKind::HostUnreachable,
                OpenErrorCode::HostUnreachable,
            ),
            (io::ErrorKind::NotFound, OpenErrorCode::HostUnreachable),
            (
                io::ErrorKind::AddrNotAvailable,
                OpenErrorCode::HostUnreachable,
            ),
            (
                io::ErrorKind::Unsupported,
                OpenErrorCode::AddressTypeUnsupported,
            ),
            (io::ErrorKind::OutOfMemory, OpenErrorCode::ResourceLimit),
            (io::ErrorKind::PermissionDenied, OpenErrorCode::PolicyDenied),
            (io::ErrorKind::Other, OpenErrorCode::General),
        ];

        for (kind, expected) in cases {
            assert_eq!(open_error_code(&io::Error::from(kind)), expected);
        }
    }

    #[test]
    fn stream_ids_and_agent_policy_are_strict() {
        assert!(validate_local_stream_id(1).is_ok());
        assert!(validate_local_stream_id(0).is_err());
        assert!(validate_local_stream_id(2).is_err());
        let mut highest = 0;
        register_peer_stream_id(1, &mut highest).unwrap();
        register_peer_stream_id(3, &mut highest).unwrap();
        assert!(register_peer_stream_id(3, &mut highest).is_err());
        assert!(register_peer_stream_id(1, &mut highest).is_err());
        let policy = AgentPolicy {
            deny_loopback: true,
            deny_private: true,
            deny_link_local: true,
            ..AgentPolicy::default()
        };
        assert!(!agent_address_allowed(
            "127.0.0.1".parse().unwrap(),
            &policy
        ));
        assert!(!agent_address_allowed("10.0.0.1".parse().unwrap(), &policy));
        assert!(!agent_address_allowed(
            "169.254.1.1".parse().unwrap(),
            &policy
        ));
        assert!(agent_address_allowed("192.0.2.1".parse().unwrap(), &policy));
        assert_eq!(
            MuxError::Remote {
                code: OpenErrorCode::HostUnreachable,
                diagnostic: "unreachable".into(),
            }
            .into_io()
            .kind(),
            io::ErrorKind::HostUnreachable
        );
    }
}
