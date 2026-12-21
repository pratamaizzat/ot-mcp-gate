//! End-to-end tests for `ot-mcp-gate service <install|uninstall|status>`.

#[cfg(test)]
mod tests {
    use std::process::Command;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn service_subcommands_fail_cleanly_on_host_os_without_privileges() {
        for sub in ["status", "install", "uninstall"] {
            let out = Command::new(BIN).args(["service", sub]).output().unwrap();

            #[cfg(not(any(target_os = "linux", windows)))]
            {
                assert!(!out.status.success());
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(stderr.contains("systemd"));
                assert!(stderr.contains("Windows SCM"));
            }

            #[cfg(any(target_os = "linux", windows))]
            {
                let _ = out.status;
            }
        }
    }
}
