//! Windows Service host for the SOCKS proxy runtime.

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{mpsc as std_mpsc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc as tokio_mpsc;
use tracing::{error, info};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType, UserEventCode,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;
use windows_sys::Win32::Foundation::ERROR_SERVICE_CANNOT_ACCEPT_CTRL;

use crate::config::Config;
use crate::platform::windows::event_log::{self, EventLevel};
use crate::platform::windows::service_manager::{
    default_config_path, default_log_dir, service_config_marker_path,
};
use crate::runtime::{init_service_logging, run_bound_windows_service_reloading_until_shutdown};
use crate::server::Server;

pub const SERVICE_NAME: &str = "Alighieri";
pub const SERVICE_DISPLAY_NAME: &str = "Alighieri SOCKS5 Proxy Server";
// SAFETY: 128 is in the Windows user-defined service control range 128..=255.
pub const SERVICE_RELOAD_CONTROL: UserEventCode = unsafe { UserEventCode::from_unchecked(128) };

const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;

/// How long the service may still need once the server has stopped (final log
/// flush, runtime teardown): the wait hint of the service thread's closing
/// `StopPending` report, and the margin added to the drain timeout for the
/// control handler's first one.
const STOP_FINALIZE_WAIT_HINT: Duration = Duration::from_secs(10);

/// Longest the runtime may take to wind down once the server has returned. Well
/// inside [`STOP_FINALIZE_WAIT_HINT`], which covers it.
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

static SERVICE_CONFIG_OVERRIDE: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Everything the SCM control handler shares with the service thread.
///
/// This deliberately lives in a process-wide static rather than in the handler
/// closure. `windows-service` (0.8.1) frees the boxed handler closure as soon as
/// it returns from the first `Stop`, `Shutdown` or `Preshutdown`, yet the SCM can
/// still call the handler afterwards — a control already queued behind that stop,
/// or a second stop while the service drains. A closure that owned the channel
/// senders would then run on freed memory (and be freed a second time). A handler
/// that captures nothing is zero-sized, so that release neither frees nor drops
/// anything and a later call is sound; see [`register_control_handler`].
static SERVICE_CONTROL: Mutex<Option<ServiceControlState>> = Mutex::new(None);

/// The contents of [`SERVICE_CONTROL`]: the channels into the service thread and
/// the progress of the stop sequence, which both threads report status for.
struct ServiceControlState {
    shutdown_tx: std_mpsc::Sender<()>,
    reload_tx: tokio_mpsc::UnboundedSender<()>,
    /// The handle the control handler reports `StopPending` through. `None` only
    /// until `register` has returned it (and in unit tests).
    status_handle: Option<ServiceStatusHandle>,
    /// Wait hint of the control handler's `StopPending` report: the configured
    /// drain timeout plus [`STOP_FINALIZE_WAIT_HINT`].
    stop_wait_hint: Duration,
    /// Checkpoint of the latest `StopPending` report; 0 while no stop is in
    /// progress. Only ever incremented, so checkpoints never go backwards.
    stop_checkpoint: u32,
    /// Set when `Stopped` is reported; nothing may be reported after it.
    stopped: bool,
}

impl ServiceControlState {
    fn new(shutdown_tx: std_mpsc::Sender<()>, reload_tx: tokio_mpsc::UnboundedSender<()>) -> Self {
        Self {
            shutdown_tx,
            reload_tx,
            status_handle: None,
            stop_wait_hint: stop_wait_hint(Duration::ZERO),
            stop_checkpoint: 0,
            stopped: false,
        }
    }

    fn is_stopping(&self) -> bool {
        self.stopped || self.stop_checkpoint != 0
    }

    /// Starts the stop sequence for a `Stop`/`Shutdown` control. Returns the
    /// `StopPending` status to report for the first request and `None` for every
    /// later one (or once the service thread is already stopping on its own), so
    /// a repeated stop is a no-op.
    fn begin_stop(&mut self) -> Option<ServiceStatus> {
        if self.is_stopping() {
            return None;
        }
        Some(self.next_stop_pending(self.stop_wait_hint))
    }

    /// The next `StopPending` status in the stop sequence, with a checkpoint one
    /// past the previous report's.
    fn next_stop_pending(&mut self, wait_hint: Duration) -> ServiceStatus {
        self.stop_checkpoint = self.stop_checkpoint.saturating_add(1);
        service_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            self.stop_checkpoint,
            wait_hint,
            SERVICE_EXIT_OK,
        )
    }
}

/// Locks [`SERVICE_CONTROL`]. A poisoned lock is recovered rather than
/// propagated: the control handler runs on an SCM thread behind an
/// `extern "system"` frame and must not panic, and the state stays coherent
/// under any partial update (each field is independently valid).
fn lock_service_control() -> MutexGuard<'static, Option<ServiceControlState>> {
    SERVICE_CONTROL
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The wait hint for the `StopPending` reported when a stop is requested: the
/// graceful drain may legitimately take the whole `drain_timeout`, plus the
/// teardown that follows it. Clamped to what `SERVICE_STATUS::dwWaitHint` (a
/// `u32` of milliseconds) can carry, because `windows-service` panics on a larger
/// value.
fn stop_wait_hint(drain_timeout: Duration) -> Duration {
    drain_timeout
        .saturating_add(STOP_FINALIZE_WAIT_HINT)
        .min(Duration::from_millis(u64::from(u32::MAX)))
}

define_windows_service!(ffi_service_main, service_main);

pub fn run_service_dispatcher(config_path: Option<PathBuf>) -> windows_service::Result<String> {
    let _ = SERVICE_CONFIG_OVERRIDE.set(config_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    Ok(String::new())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        eprintln!("Alighieri Windows Service exited with error: {e}");
    }
}

fn run_service() -> windows_service::Result<()> {
    let (shutdown_tx, shutdown_rx) = std_mpsc::channel::<()>();
    let (reload_tx, reload_rx) = tokio_mpsc::unbounded_channel::<()>();
    // Publish the shared state before registering, so the handler never runs
    // without it. The handler itself captures nothing (see `SERVICE_CONTROL`).
    *lock_service_control() = Some(ServiceControlState::new(shutdown_tx, reload_tx));

    let status_handle = register_control_handler(dispatch_service_control)?;
    if let Some(state) = lock_service_control().as_mut() {
        state.status_handle = Some(status_handle);
    }
    status_handle.set_service_status(service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        1,
        Duration::from_secs(10),
        SERVICE_EXIT_OK,
    ))?;

    let config_path = SERVICE_CONFIG_OVERRIDE
        .get()
        .cloned()
        .flatten()
        .unwrap_or_else(default_config_path);

    let config = match Config::load(&config_path).and_then(|config| {
        config.validate_windows_service_startup()?;
        Ok(config)
    }) {
        Ok(config) => config,
        Err(e) => {
            // No valid Config exists yet, so no file path can be proven disjoint
            // from every partially parsed service artifact. Report the complete
            // load error only through channels that cannot overwrite those files.
            eprintln!(
                "Failed to load service configuration '{}': {e}",
                config_path.display()
            );
            event_log::report(
                EventLevel::Error,
                event_log::EVENT_SERVICE_CONFIG_ERROR,
                format!(
                    "Failed to load service configuration '{}': {e}",
                    config_path.display()
                ),
            );
            error!(config = %config_path.display(), error = %e, "failed to load service config");
            set_stopped(&status_handle, SERVICE_EXIT_CONFIG)?;
            return Ok(());
        }
    };

    // `shutdown.draintimeout` is fixed for the life of the process (a reload does
    // not change it), so the stop wait hint can be settled before any stop can
    // be delivered.
    if let Some(state) = lock_service_control().as_mut() {
        state.stop_wait_hint = stop_wait_hint(config.shutdown_drain_timeout);
    }

    // Held for the life of the service; dropping it flushes queued records.
    let active_log_rotate_keep = config.log_rotate_keep;
    let (active_log_path, _log_guard) = match init_service_logging(
        &config,
        &config_path,
        &default_log_dir(),
        &service_config_marker_path(),
    ) {
        Ok(logging) => logging,
        Err(e) => {
            eprintln!("failed to initialise service file logging: {e}");
            event_log::report(
                EventLevel::Error,
                event_log::EVENT_SERVICE_LOGGING_ERROR,
                format!("Failed to initialise service file logging: {e}"),
            );
            set_stopped(&status_handle, SERVICE_EXIT_LOGGING)?;
            return Ok(());
        }
    };

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            event_log::report(
                EventLevel::Error,
                event_log::EVENT_SERVICE_RUNTIME_ERROR,
                format!("Failed to build service Tokio runtime: {e}"),
            );
            error!(error = %e, "failed to build service Tokio runtime");
            set_stopped(&status_handle, SERVICE_EXIT_RUNTIME)?;
            return Ok(());
        }
    };

    let server = match runtime.block_on(Server::bind(config)) {
        Ok(server) => server,
        Err(e) => {
            event_log::report(
                EventLevel::Error,
                event_log::EVENT_SERVICE_BIND_ERROR,
                format!("Failed to bind service server: {e}"),
            );
            error!(error = %e, "failed to bind service server");
            set_stopped(&status_handle, SERVICE_EXIT_BIND)?;
            return Ok(());
        }
    };

    status_handle.set_service_status(service_status(
        ServiceState::Running,
        // Accept SHUTDOWN as well as STOP so an OS shutdown/restart runs the
        // graceful stop path (final log flush, clean Stopped status) instead of
        // terminating the process abruptly. The control handler withdraws both
        // (reporting `StopPending`) as soon as the first one arrives.
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
        Duration::default(),
        SERVICE_EXIT_OK,
    ))?;

    info!(config = %config_path.display(), "Windows Service started");
    event_log::report(
        EventLevel::Info,
        event_log::EVENT_SERVICE_STARTED,
        format!(
            "Windows Service started using config '{}'",
            config_path.display()
        ),
    );
    let run_result = runtime.block_on(async move {
        let shutdown = async move {
            let _ = tokio::task::spawn_blocking(move || shutdown_rx.recv()).await;
        };
        run_bound_windows_service_reloading_until_shutdown(
            server,
            config_path,
            shutdown,
            reload_rx,
            active_log_path,
            active_log_rotate_keep,
            default_log_dir(),
            service_config_marker_path(),
        )
        .await
    });

    report_stop_finalizing(&status_handle)?;

    let exit_code = match run_result {
        Ok(()) => SERVICE_EXIT_OK,
        Err(e) => {
            event_log::report(
                EventLevel::Error,
                event_log::EVENT_SERVICE_SERVER_ERROR,
                format!("Service server runtime failed: {e}"),
            );
            error!(error = %e, "service server runtime failed");
            SERVICE_EXIT_SERVER
        }
    };

    // When the server ended on its own, the blocking task waiting for a stop
    // request is still parked: its sender lives in `SERVICE_CONTROL`. Release it,
    // and bound the wait for any other blocking task. Simply dropping the runtime
    // waits for them without limit, so this function would never return and the
    // log guard would never flush.
    release_stop_waiter();
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);

    set_stopped(&status_handle, exit_code)?;
    event_log::report(
        EventLevel::Info,
        event_log::EVENT_SERVICE_STOPPED,
        format!("Windows Service stopped with service exit code {exit_code}"),
    );

    Ok(())
}

/// Registers `handler` as the service's control handler, rejecting at compile
/// time any handler that owns state (see [`assert_stateless_handler`]).
fn register_control_handler<F>(handler: F) -> windows_service::Result<ServiceStatusHandle>
where
    F: FnMut(ServiceControl) -> ServiceControlHandlerResult + Send + 'static,
{
    assert_stateless_handler(&handler);
    service_control_handler::register(SERVICE_NAME, handler)
}

/// Compile-time proof that a control handler is zero-sized and has no drop glue.
///
/// `windows-service` boxes the handler, hands the raw pointer to the SCM as the
/// handler context, and reconstructs and drops that `Box` after the first
/// `Stop`/`Shutdown`/`Preshutdown` — while the SCM may still invoke the handler
/// with the same context (and a second stop drops the `Box` again). For a
/// zero-sized type `Box` never allocates or frees and the context is a dangling
/// but valid pointer, so the release and every later call are sound; with no drop
/// glue the repeated drop does nothing either. A handler that captured anything
/// — or a function *pointer*, which is pointer-sized, instead of a function item
/// — would be a use-after-free, so it must not compile.
fn assert_stateless_handler<F>(_handler: &F) {
    const {
        assert!(
            std::mem::size_of::<F>() == 0,
            "the service control handler must be zero-sized (capture nothing)"
        );
        assert!(
            !std::mem::needs_drop::<F>(),
            "the service control handler must not have drop glue"
        );
    }
}

/// The registered control handler: a plain function, so it carries no state of
/// its own, routing every control through [`SERVICE_CONTROL`].
fn dispatch_service_control(control_event: ServiceControl) -> ServiceControlHandlerResult {
    let mut control = lock_service_control();
    let Some(state) = control.as_mut() else {
        // Unreachable in practice — `run_service` publishes the state before it
        // registers this handler — but never panic on an SCM thread: acknowledge
        // what a service must always answer and decline the rest.
        return match control_event {
            ServiceControl::Interrogate | ServiceControl::Stop | ServiceControl::Shutdown => {
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        };
    };
    let status_handle = state.status_handle;
    handle_service_control(control_event, state, |status| {
        if let Some(status_handle) = status_handle {
            if let Err(e) = status_handle.set_service_status(status) {
                error!(error = %e, "failed to report StopPending to the service control manager");
            }
        }
    })
}

/// Handles one control. `report_status` is called — synchronously, before this
/// returns — with the `StopPending` status of the first stop request; the caller
/// holds the [`SERVICE_CONTROL`] lock throughout, which orders that report
/// against the service thread's own (see [`report_stop_finalizing`]).
fn handle_service_control(
    control_event: ServiceControl,
    state: &mut ServiceControlState,
    report_status: impl FnOnce(ServiceStatus),
) -> ServiceControlHandlerResult {
    match control_event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        // STOP (explicit) and SHUTDOWN (OS shutting down) both drive the same
        // graceful stop.
        ServiceControl::Stop | ServiceControl::Shutdown => {
            // Report `StopPending` with no accepted controls before returning:
            // until then the SCM still sees `Running` + STOP/SHUTDOWN for the
            // whole drain and keeps delivering controls (a second `service stop`,
            // the stop `service uninstall` sends, a reload). Only the first
            // request acts; a repeat is acknowledged and otherwise ignored.
            if let Some(status) = state.begin_stop() {
                report_status(status);
                let _ = state.shutdown_tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::UserEvent(code) if code == SERVICE_RELOAD_CONTROL => {
            if state.is_stopping() {
                // A reload queued behind the stop: there is nothing left to
                // reload. Answer what the SCM itself answers for a control sent
                // to a stopping service rather than claim it was applied.
                return ServiceControlHandlerResult::Other(ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
            }
            let _ = state.reload_tx.send(());
            event_log::report(
                EventLevel::Info,
                event_log::EVENT_SERVICE_RELOAD_REQUESTED,
                "Windows Service reload requested",
            );
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

const SERVICE_EXIT_OK: u32 = 0;
const SERVICE_EXIT_LOGGING: u32 = 1;
const SERVICE_EXIT_CONFIG: u32 = 2;
const SERVICE_EXIT_RUNTIME: u32 = 3;
const SERVICE_EXIT_BIND: u32 = 4;
const SERVICE_EXIT_SERVER: u32 = 5;

/// Reports the service thread's `StopPending` once the server has stopped —
/// because a stop was requested, or because it failed on its own. Takes the next
/// checkpoint after the control handler's report (if there was one) so the
/// sequence never goes backwards, and marks the stop as begun so a stop control
/// arriving from here on is a no-op.
fn report_stop_finalizing(status_handle: &ServiceStatusHandle) -> windows_service::Result<()> {
    // Held across the report: see `set_stopped`.
    let mut control = lock_service_control();
    let status = match control.as_mut() {
        Some(state) => state.next_stop_pending(STOP_FINALIZE_WAIT_HINT),
        None => service_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            1,
            STOP_FINALIZE_WAIT_HINT,
            SERVICE_EXIT_OK,
        ),
    };
    status_handle.set_service_status(status)
}

/// Wakes the task waiting for a stop request once the server no longer needs
/// one. A no-op when a stop was what ended the server.
fn release_stop_waiter() {
    if let Some(state) = lock_service_control().as_ref() {
        let _ = state.shutdown_tx.send(());
    }
}

fn set_stopped(
    status_handle: &ServiceStatusHandle,
    service_exit_code: u32,
) -> windows_service::Result<()> {
    // Hold the control lock across the report so it is ordered against the
    // control handler's: a stop control racing the service's exit either reports
    // its `StopPending` before this, or sees `stopped` and reports nothing. It
    // can never report `StopPending` after `Stopped`.
    let mut control = lock_service_control();
    if let Some(state) = control.as_mut() {
        state.stopped = true;
    }
    status_handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        0,
        Duration::default(),
        service_exit_code,
    ))?;
    Ok(())
}

fn service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    checkpoint: u32,
    wait_hint: Duration,
    service_exit_code: u32,
) -> ServiceStatus {
    let exit_code = if service_exit_code == SERVICE_EXIT_OK {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(service_exit_code)
    };

    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_pending_status_accepts_no_controls() {
        let status = service_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            1,
            Duration::from_secs(10),
            SERVICE_EXIT_OK,
        );
        assert_eq!(status.current_state, ServiceState::StopPending);
        assert!(status.controls_accepted.is_empty());
    }

    #[test]
    fn running_status_accepts_stop_and_shutdown() {
        let status = service_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
            Duration::default(),
            SERVICE_EXIT_OK,
        );
        assert!(status
            .controls_accepted
            .contains(ServiceControlAccept::STOP));
        assert!(status
            .controls_accepted
            .contains(ServiceControlAccept::SHUTDOWN));
    }

    /// A control state wired to fresh channels, as `run_service` builds it, plus
    /// the receiving ends.
    fn control_state() -> (
        ServiceControlState,
        std_mpsc::Receiver<()>,
        tokio_mpsc::UnboundedReceiver<()>,
    ) {
        let (shutdown_tx, shutdown_rx) = std_mpsc::channel::<()>();
        let (reload_tx, reload_rx) = tokio_mpsc::unbounded_channel::<()>();
        (
            ServiceControlState::new(shutdown_tx, reload_tx),
            shutdown_rx,
            reload_rx,
        )
    }

    /// Runs one control through the handler, collecting the statuses it reports.
    fn control(
        state: &mut ServiceControlState,
        control_event: ServiceControl,
        reported: &mut Vec<ServiceStatus>,
    ) -> ServiceControlHandlerResult {
        handle_service_control(control_event, state, |status| reported.push(status))
    }

    #[test]
    fn control_handler_is_zero_sized() {
        // `windows-service` frees the boxed handler after the first stop while the
        // SCM can still call it; that is only sound for a zero-sized handler (see
        // `assert_stateless_handler`). Instantiating the helper here makes the
        // const assertion part of every test build, and the runtime check keeps
        // the property visible in the test report.
        assert_stateless_handler(&dispatch_service_control);
        assert_eq!(std::mem::size_of_val(&dispatch_service_control), 0);
    }

    #[test]
    fn reload_control_signals_reload_channel() {
        let (mut state, shutdown_rx, mut reload_rx) = control_state();
        let mut reported = Vec::new();

        let result = control(
            &mut state,
            ServiceControl::UserEvent(SERVICE_RELOAD_CONTROL),
            &mut reported,
        );

        assert!(matches!(result, ServiceControlHandlerResult::NoError));
        assert!(shutdown_rx.try_recv().is_err());
        assert_eq!(reload_rx.try_recv(), Ok(()));
        assert!(reported.is_empty(), "a reload must not change the status");
    }

    #[test]
    fn stop_control_signals_shutdown_channel() {
        let (mut state, shutdown_rx, mut reload_rx) = control_state();
        let mut reported = Vec::new();

        let result = control(&mut state, ServiceControl::Stop, &mut reported);

        assert!(matches!(result, ServiceControlHandlerResult::NoError));
        assert_eq!(shutdown_rx.try_recv(), Ok(()));
        assert!(reload_rx.try_recv().is_err());
    }

    #[test]
    fn shutdown_control_signals_shutdown_channel() {
        let (mut state, shutdown_rx, mut reload_rx) = control_state();
        let mut reported = Vec::new();

        let result = control(&mut state, ServiceControl::Shutdown, &mut reported);

        assert!(matches!(result, ServiceControlHandlerResult::NoError));
        assert_eq!(shutdown_rx.try_recv(), Ok(()));
        assert!(reload_rx.try_recv().is_err());
    }

    #[test]
    fn first_stop_reports_stop_pending_without_accepted_controls() {
        let (mut state, _shutdown_rx, _reload_rx) = control_state();
        state.stop_wait_hint = stop_wait_hint(Duration::from_secs(30));
        let mut reported = Vec::new();

        control(&mut state, ServiceControl::Stop, &mut reported);

        // Reported from inside the handler, so the SCM stops delivering controls
        // for the whole drain instead of seeing `Running` + STOP until it ends.
        assert_eq!(reported.len(), 1);
        let status = &reported[0];
        assert_eq!(status.current_state, ServiceState::StopPending);
        assert!(status.controls_accepted.is_empty());
        assert_eq!(status.checkpoint, 1);
        assert_eq!(
            status.wait_hint,
            Duration::from_secs(30) + STOP_FINALIZE_WAIT_HINT,
            "the wait hint must cover the drain timeout"
        );
    }

    #[test]
    fn second_stop_is_a_no_op() {
        let (mut state, shutdown_rx, _reload_rx) = control_state();
        let mut reported = Vec::new();

        control(&mut state, ServiceControl::Stop, &mut reported);
        assert_eq!(shutdown_rx.try_recv(), Ok(()));

        // A repeated stop — and a shutdown on top of it — is acknowledged but
        // neither signals the service again nor reports another status.
        for repeat in [ServiceControl::Stop, ServiceControl::Shutdown] {
            let result = control(&mut state, repeat, &mut reported);
            assert!(matches!(result, ServiceControlHandlerResult::NoError));
        }
        assert!(shutdown_rx.try_recv().is_err());
        assert_eq!(reported.len(), 1);
    }

    #[test]
    fn reload_after_stop_is_ignored() {
        let (mut state, _shutdown_rx, mut reload_rx) = control_state();
        let mut reported = Vec::new();

        control(&mut state, ServiceControl::Stop, &mut reported);
        let result = control(
            &mut state,
            ServiceControl::UserEvent(SERVICE_RELOAD_CONTROL),
            &mut reported,
        );

        assert!(matches!(
            result,
            ServiceControlHandlerResult::Other(ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
        ));
        assert!(reload_rx.try_recv().is_err());
        assert_eq!(reported.len(), 1, "only the stop reports a status");
    }

    #[test]
    fn interrogate_after_stop_is_still_acknowledged() {
        let (mut state, _shutdown_rx, _reload_rx) = control_state();
        let mut reported = Vec::new();

        control(&mut state, ServiceControl::Stop, &mut reported);
        let result = control(&mut state, ServiceControl::Interrogate, &mut reported);

        assert!(matches!(result, ServiceControlHandlerResult::NoError));
        assert_eq!(reported.len(), 1);
    }

    #[test]
    fn stop_checkpoints_never_go_backwards() {
        let (mut state, _shutdown_rx, _reload_rx) = control_state();
        let mut reported = Vec::new();

        control(&mut state, ServiceControl::Stop, &mut reported);
        // The service thread's closing report, after the drain.
        let finalizing = state.next_stop_pending(STOP_FINALIZE_WAIT_HINT);

        assert_eq!(finalizing.current_state, ServiceState::StopPending);
        assert!(finalizing.controls_accepted.is_empty());
        assert!(finalizing.checkpoint > reported[0].checkpoint);
    }

    #[test]
    fn stop_after_the_service_began_stopping_on_its_own_is_a_no_op() {
        // The server failed without a stop request: the service thread is already
        // reporting `StopPending`/`Stopped`, so a stop control racing that exit
        // must not report a status behind it.
        let (mut state, shutdown_rx, _reload_rx) = control_state();
        let mut reported = Vec::new();

        let _ = state.next_stop_pending(STOP_FINALIZE_WAIT_HINT);
        let result = control(&mut state, ServiceControl::Stop, &mut reported);
        assert!(matches!(result, ServiceControlHandlerResult::NoError));

        state.stopped = true;
        let result = control(&mut state, ServiceControl::Stop, &mut reported);
        assert!(matches!(result, ServiceControlHandlerResult::NoError));

        assert!(reported.is_empty());
        assert!(shutdown_rx.try_recv().is_err());
    }

    #[test]
    fn stop_wait_hint_covers_the_drain_and_fits_the_status() {
        assert_eq!(stop_wait_hint(Duration::ZERO), STOP_FINALIZE_WAIT_HINT);
        assert_eq!(
            stop_wait_hint(Duration::from_secs(3600)),
            Duration::from_secs(3600) + STOP_FINALIZE_WAIT_HINT
        );
        // `windows-service` panics converting a wait hint that overflows a `u32`
        // of milliseconds; the hint is reported from the control handler, which
        // must never panic.
        assert_eq!(
            stop_wait_hint(Duration::MAX),
            Duration::from_millis(u64::from(u32::MAX))
        );
    }

    #[test]
    fn failure_status_reports_service_specific_exit_code() {
        let status = service_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            0,
            Duration::default(),
            SERVICE_EXIT_BIND,
        );
        assert_eq!(
            status.exit_code,
            ServiceExitCode::ServiceSpecific(SERVICE_EXIT_BIND)
        );
    }
}
