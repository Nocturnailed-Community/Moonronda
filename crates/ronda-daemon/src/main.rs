fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        None => ronda_daemon::run(),
        #[cfg(windows)]
        Some("--service") => service::start(),
        Some("--version") => {
            println!("rondad {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Some(a) => anyhow::bail!("argumen tidak dikenal: {a}"),
    }
}

#[cfg(windows)]
mod service {
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    const NAME: &str = "rondad";

    define_windows_service!(ffi_main, service_main);

    pub fn start() -> anyhow::Result<()> {
        service_dispatcher::start(NAME, ffi_main)?;
        Ok(())
    }

    fn service_main(_args: Vec<std::ffi::OsString>) {
        let _ = run();
    }

    fn run() -> windows_service::Result<()> {
        let (stop_tx, stop) = std::sync::mpsc::channel();
        let handle = service_control_handler::register(NAME, move |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let status = |state, accept, code| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))?;
        std::thread::spawn(|| {
            if let Err(e) = ronda_daemon::run() {
                eprintln!("{e:#}");
                // Keluar tidak normal supaya Service Control Manager tahu daemon gagal.
                std::process::exit(1);
            }
        });
        let _ = stop.recv();
        handle.set_service_status(status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            0,
        ))?;
        // Keluar proses menghentikan semua thread kolektor; SQLite aman terhadap ini.
        Ok(())
    }
}
