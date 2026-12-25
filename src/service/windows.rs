//! Windows Service Control Manager (SCM) lifecycle management and dispatcher.

use std::ffi::OsString;
use std::io::Write;
use std::time::Duration;

use tokio::sync::oneshot;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::cli::{CliAction, ServiceSubcommand, parse_cli};
use crate::config::RuntimeConfig;

const SERVICE_NAME: &str = "ot-mcp-gate";
const SERVICE_DISPLAY_NAME: &str = "ot-mcp-gate OT/IT DMZ Security Gate";

/// Executes `install`, `uninstall`, or `status` against the local Windows SCM.
pub(crate) fn run(action: ServiceSubcommand, stdout: &mut impl Write) -> Result<(), String> {
    match action {
        ServiceSubcommand::Install => install(stdout),
        ServiceSubcommand::Uninstall => uninstall(stdout),
        ServiceSubcommand::Status => status(stdout),
    }
}

/// Attempts to attach the process to the Windows SCM service dispatcher.
///
/// Exposed for SCM-launched Windows service hosts; standard interactive CLI
/// runs continue directly on the console runtime.
#[expect(dead_code, reason = "Windows SCM service dispatcher entry point")]
pub(crate) fn dispatch_service() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|err| format!("failed to start Windows service dispatcher: {err}"))
}

extern "system" fn ffi_service_main(_argc: u32, _argv: *mut *mut u16) {
    windows_service_main();
}

fn windows_service_main() {
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let mut tx_slot = Some(shutdown_tx);
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        if matches!(
            control_event,
            ServiceControl::Stop | ServiceControl::Shutdown
        ) {
            if let Some(sender) = tx_slot.take() {
                if let Err(()) = sender.send(()) {}
            }
            ServiceControlHandlerResult::NoError
        } else if matches!(control_event, ServiceControl::Interrogate) {
            ServiceControlHandlerResult::NoError
        } else {
            ServiceControlHandlerResult::NotImplemented
        }
    };
    let Ok(status_handle) = service_control_handler::register(SERVICE_NAME, event_handler) else {
        return;
    };
    if status_handle
        .set_service_status(service_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ))
        .is_err()
    {
        return;
    }

    let exit_code = run_service_daemon(shutdown_rx);
    if status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
        .is_err()
    {}
}

fn service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn run_service_daemon(shutdown_rx: oneshot::Receiver<()>) -> ServiceExitCode {
    let config = match parse_cli() {
        CliAction::Run(args) => RuntimeConfig::from_run_args(args),
        CliAction::Demo(args) => RuntimeConfig::from_demo_args(args),
        CliAction::Init(_)
        | CliAction::Validate(_)
        | CliAction::AuditVerify(_)
        | CliAction::Service(_)
        | CliAction::Pki(_) => return ServiceExitCode::Win32(1),
    };
    let Ok(cfg) = config else {
        return ServiceExitCode::Win32(1);
    };
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ServiceExitCode::Win32(1);
    };
    let result = runtime.block_on(crate::bootstrap::run_daemon(cfg, async move {
        if shutdown_rx.await.is_err() {}
    }));
    match result {
        Ok(()) => ServiceExitCode::Win32(0),
        Err(_) => ServiceExitCode::Win32(1),
    }
}

fn install(stdout: &mut impl Write) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|err| format!("failed to locate current executable: {err}"))?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|err| format!("failed to open Windows Service Manager: {err}"))?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![OsString::from("run")],
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };

    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|err| format!("failed to register Windows service `{SERVICE_NAME}`: {err}"))?;
    if service
        .set_description(
            "Single-binary OT/IT DMZ security gate for MCP agents (defense-in-depth proxy; non-SIS)",
        )
        .is_err()
    {}
    writeln!(stdout, "installed Windows service `{SERVICE_NAME}`")
        .map_err(|err| format!("failed to write stdout: {err}"))
}

fn uninstall(stdout: &mut impl Write) -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|err| format!("failed to open Windows Service Manager: {err}"))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        )
        .map_err(|err| format!("failed to open Windows service `{SERVICE_NAME}`: {err}"))?;
    if service.stop().is_err() {}
    service
        .delete()
        .map_err(|err| format!("failed to delete Windows service `{SERVICE_NAME}`: {err}"))?;
    writeln!(stdout, "removed Windows service `{SERVICE_NAME}`")
        .map_err(|err| format!("failed to write stdout: {err}"))
}

fn status(stdout: &mut impl Write) -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|err| format!("failed to open Windows Service Manager: {err}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .map_err(|err| format!("failed to open Windows service `{SERVICE_NAME}`: {err}"))?;
    let current = service
        .query_status()
        .map_err(|err| format!("failed to query status for `{SERVICE_NAME}`: {err}"))?;
    writeln!(
        stdout,
        "Windows service `{SERVICE_NAME}` state: {:?}",
        current.current_state
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}
