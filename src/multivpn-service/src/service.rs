//! Windows service and console entry points.

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::manager::Manager;
use crate::{dns, hook, ipc, logf, store};

pub const SERVICE_NAME: &str = "TunSplitService";

/// Everything the service needs, started in order. Fails if another
/// instance owns the pipes or the resolver address.
fn start(echo: bool) -> Result<Arc<Manager>, String> {
    store::ensure_dirs();
    crate::log::init(Some(store::data_dir().join("logs").join("service.log")), echo);
    logf!("service", "MultiVPN service {} starting (pid {})", env!("CARGO_PKG_VERSION"), std::process::id());
    crate::session::enable_ctrl_c_inheritance();
    let script = hook::ensure_script().map_err(|e| format!("cannot write the hook script: {e}"))?;
    let engine = crate::session::engine_path();
    if engine.exists() {
        logf!("service", "OpenConnect engine: {}", engine.display());
    } else {
        logf!("service", "OpenConnect engine missing at {}; connections will fail", engine.display());
    }
    let ovpn = crate::ovpn::engine_path();
    if ovpn.exists() {
        logf!("service", "OpenVPN engine: {}", ovpn.display());
    } else {
        logf!("service", "OpenVPN engine missing at {}; OpenVPN profiles cannot connect", ovpn.display());
    }
    let m = Manager::new(script);
    ipc::start(m.clone()).map_err(|e| e.to_string())?;
    dns::start(m.clone()).map_err(|e| format!("cannot listen on {}:53: {e}", dns::LISTEN))?;
    {
        let m = m.clone();
        std::thread::Builder::new()
            .name("ticker".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_secs(10));
                m.tick();
            })
            .map_err(|e| e.to_string())?;
    }
    logf!("service", "ready: pipe {} and resolver {}:53", multivpn_contracts::PIPE_NAME, dns::LISTEN);
    Ok(m)
}

// ------------------------------------------------------------ service ---

define_windows_service!(ffi_service_main, service_main);

pub fn run_as_service() -> i32 {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("TunSplitService must be started by the Service Control Manager ({e}). For a foreground run use: TunSplitService.exe console");
            1
        }
    }
}

fn service_main(_args: Vec<OsString>) {
    let (tx, rx) = mpsc::channel::<()>();
    let handler = move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(SERVICE_NAME, handler) else { return };
    let set = |state, accept, code: u32, wait: u64| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(wait),
            process_id: None,
        });
    };
    set(ServiceState::StartPending, ServiceControlAccept::empty(), 0, 10);
    match start(false) {
        Ok(m) => {
            set(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0, 0);
            let _ = rx.recv();
            set(ServiceState::StopPending, ServiceControlAccept::empty(), 0, 30);
            m.shutdown();
            set(ServiceState::Stopped, ServiceControlAccept::empty(), 0, 0);
        }
        Err(e) => {
            logf!("service", "failed to start: {e}");
            set(ServiceState::Stopped, ServiceControlAccept::empty(), 1064, 0); // ERROR_EXCEPTION_IN_SERVICE
        }
    }
}

// ------------------------------------------------------------ console ---

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_console_event(_: u32) -> windows::Win32::Foundation::BOOL {
    STOP.store(true, Ordering::SeqCst);
    true.into()
}

pub fn run_console() -> i32 {
    let m = match start(true) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("cannot start: {e}");
            return 1;
        }
    };
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(Some(on_console_event), true);
    }
    eprintln!("MultiVPN service running in the foreground. Press Ctrl+C, or create the file 'stop' in {}, to stop.", store::data_dir().display());
    let stop_file = store::data_dir().join("stop");
    let _ = std::fs::remove_file(&stop_file);
    while !STOP.load(Ordering::SeqCst) && !stop_file.exists() {
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = std::fs::remove_file(&stop_file);
    m.shutdown();
    0
}
