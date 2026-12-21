//! Cross-platform OS service lifecycle management (`systemd` and Windows SCM).

mod linux;
#[cfg(windows)]
mod windows;

use std::io::Write;

use crate::cli::ServiceSubcommand;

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
        Err(unsupported_os_message().to_owned())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
const fn unsupported_os_message() -> &'static str {
    "OS service management is not supported on this platform; supported service managers are systemd (Linux) and Windows SCM (Windows)"
}

#[cfg(test)]
mod tests {
    use super::run_service_command;
    use crate::cli::ServiceSubcommand;

    #[cfg(not(any(target_os = "linux", windows)))]
    #[test]
    fn unsupported_os_names_systemd_and_windows_scm() {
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
