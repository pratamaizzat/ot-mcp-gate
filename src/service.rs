//! Cross-platform OS service lifecycle management (`systemd` and Windows SCM).

mod linux;
#[cfg(windows)]
mod windows;

use std::io::Write;

use crate::cli::ServiceSubcommand;

#[cfg(any(not(any(target_os = "linux", windows)), test))]
const UNSUPPORTED_OS_MESSAGE: &str = "OS service management is not supported on this platform; supported service managers are systemd (Linux) and Windows SCM (Windows)";

/// Dispatches `ot-mcp-gate service <install|uninstall|status>` for the host OS.
pub(crate) fn run_service_command(
    action: ServiceSubcommand,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        linux::run(action, stdout, stderr)
    }
    #[cfg(windows)]
    {
        let _ = stderr;
        windows::run(action, stdout)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (action, stdout, stderr);
        Err(UNSUPPORTED_OS_MESSAGE.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::UNSUPPORTED_OS_MESSAGE;

    #[test]
    fn unsupported_os_message_names_systemd_and_windows_scm() {
        assert!(UNSUPPORTED_OS_MESSAGE.contains("systemd"));
        assert!(UNSUPPORTED_OS_MESSAGE.contains("Windows SCM"));
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn unsupported_os_command_returns_explicit_error() {
        use super::run_service_command;
        use crate::cli::ServiceSubcommand;

        for action in [
            ServiceSubcommand::Install,
            ServiceSubcommand::Uninstall,
            ServiceSubcommand::Status,
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let msg = run_service_command(action, &mut out, &mut err).unwrap_err();
            assert!(msg.contains("systemd"));
            assert!(msg.contains("Windows SCM"));
        }
    }
}
