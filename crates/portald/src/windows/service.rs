//! Running under the service control manager.

use std::ffi::OsString;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result};
use portal_core::names::SERVICE_NAME;
use tracing::error;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

/// The daemon itself; runs until the receiver hears something.
type Main = fn(tokio::sync::oneshot::Receiver<()>) -> Result<()>;

static MAIN: Mutex<Option<Main>> = Mutex::new(None);

define_windows_service!(entry, service_main);

/// Called by the service control manager's start of the program; returns
/// when the service has stopped.
pub fn run(main: Main) -> Result<()> {
    *MAIN.lock().unwrap_or_else(|e| e.into_inner()) = Some(main);
    service_dispatcher::start(SERVICE_NAME, entry)
        .context("this is a Windows service; the system starts it")
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = serve() {
        error!("{e:#}");
        // Without a report that it stopped, the manager starts it again.
        std::process::exit(1);
    }
}

fn status(state: ServiceState) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: match state {
            ServiceState::Running => ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            _ => ServiceControlAccept::empty(),
        },
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        // Ending a connection takes a few seconds.
        wait_hint: Duration::from_secs(20),
        process_id: None,
    }
}

fn serve() -> Result<()> {
    let main = MAIN
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .context("nothing to run")?;
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let stop_tx = Mutex::new(Some(stop_tx));
    let (stopping_tx, stopping_rx) = mpsc::channel::<()>();
    let handle = service_control_handler::register(SERVICE_NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = tx.send(());
                let _ = stopping_tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    std::thread::spawn(move || {
        if stopping_rx.recv().is_ok() {
            let _ = handle.set_service_status(status(ServiceState::StopPending));
        }
    });
    handle.set_service_status(status(ServiceState::Running))?;
    main(stop_rx)?;
    handle.set_service_status(status(ServiceState::Stopped))?;
    Ok(())
}
