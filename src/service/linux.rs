//! Hardened `systemd` unit rendering and Linux service management helpers.

#[cfg(any(target_os = "linux", test))]
use std::fs::{self, OpenOptions};
#[cfg(any(target_os = "linux", test))]
use std::io::Write;
#[cfg(any(target_os = "linux", test))]
use std::path::Path;

#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
use crate::cli::ServiceSubcommand;

#[cfg(any(target_os = "linux", test))]
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/ot-mcp-gate.service";
#[cfg(any(target_os = "linux", test))]
const DEFAULT_BINARY_PATH: &str = "/usr/bin/ot-mcp-gate";
#[cfg(any(target_os = "linux", test))]
const DEFAULT_SYSTEMD_POLICY_PATH: &str = "/etc/ot-mcp-gate/policy.yaml";
#[cfg(any(target_os = "linux", test))]
const DEFAULT_SYSTEMD_AUDIT_PATH: &str = "/var/lib/ot-mcp-gate/audit.jsonl";

#[cfg(any(target_os = "linux", test))]
pub(crate) fn render_systemd_unit(
    binary_path: &str,
    policy_path: &str,
    audit_log_path: &str,
) -> String {
    format!(
        "[Unit]\n\
Description=ot-mcp-gate OT/IT DMZ security gate for MCP agents\n\
Documentation=https://github.com/pratamaizzat/ot-mcp-gate\n\
After=network-online.target\n\
Wants=network-online.target\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart={binary_path} run --policy {policy_path} --audit-log {audit_log_path}\n\
Restart=on-failure\n\
RestartSec=5s\n\
DynamicUser=yes\n\
StateDirectory=ot-mcp-gate\n\
ConfigurationDirectory=ot-mcp-gate\n\
NoNewPrivileges=yes\n\
ProtectSystem=strict\n\
ProtectHome=yes\n\
PrivateTmp=yes\n\
RestrictAddressFamilies=AF_INET AF_INET6\n\
ReadWritePaths=/var/lib/ot-mcp-gate\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

#[cfg(any(target_os = "linux", test))]
fn resolve_unit_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn install_unit_to(path: &Path, content: &str) -> Result<(), String> {
    let parent = resolve_unit_parent(path);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "systemd unit path must end with a valid UTF-8 file name".to_owned())?;
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    let _ = opts.write(true).create_new(true);
    let mut file = opts.open(&tmp_path).map_err(|err| {
        format!(
            "failed to create temporary unit file `{}` (are you running as root?): {err}",
            tmp_path.display()
        )
    })?;
    let write_res = file
        .write_all(content.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        drop(fs::remove_file(&tmp_path));
        return Err(format!(
            "failed to write temporary unit file `{}`: {err}",
            tmp_path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(format!(
            "failed to atomically install systemd unit at `{}`: {err}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn uninstall_unit_from(path: &Path) -> Result<(), String> {
    let exists = path
        .try_exists()
        .map_err(|err| format!("failed to inspect `{}`: {err}", path.display()))?;
    if !exists {
        return Err(format!(
            "systemd unit `{}` is not installed",
            path.display()
        ));
    }
    fs::remove_file(path)
        .map_err(|err| format!("failed to remove systemd unit `{}`: {err}", path.display()))
}

#[cfg(target_os = "linux")]
pub(crate) fn run(
    action: ServiceSubcommand,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    let _ = stderr;
    let unit_path = Path::new(SYSTEMD_UNIT_PATH);
    match action {
        ServiceSubcommand::Install => {
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.to_str().map(str::to_owned))
                .unwrap_or_else(|| DEFAULT_BINARY_PATH.to_owned());
            let unit = render_systemd_unit(
                &exe,
                DEFAULT_SYSTEMD_POLICY_PATH,
                DEFAULT_SYSTEMD_AUDIT_PATH,
            );
            install_unit_to(unit_path, &unit)?;
            writeln!(
                stdout,
                "installed hardened systemd unit at {SYSTEMD_UNIT_PATH}"
            )
            .map_err(|err| format!("failed to write stdout: {err}"))?;
            writeln!(
                stdout,
                "next steps: sudo systemctl daemon-reload && sudo systemctl enable --now ot-mcp-gate"
            )
            .map_err(|err| format!("failed to write stdout: {err}"))
        }
        ServiceSubcommand::Uninstall => {
            uninstall_unit_from(unit_path)?;
            writeln!(stdout, "removed systemd unit at {SYSTEMD_UNIT_PATH}")
                .map_err(|err| format!("failed to write stdout: {err}"))?;
            writeln!(stdout, "next step: sudo systemctl daemon-reload")
                .map_err(|err| format!("failed to write stdout: {err}"))
        }
        ServiceSubcommand::Status => query_systemd_status(unit_path, stdout),
    }
}

#[cfg(target_os = "linux")]
fn query_systemd_status(unit_path: &Path, stdout: &mut impl Write) -> Result<(), String> {
    let exists = unit_path
        .try_exists()
        .map_err(|err| format!("failed to inspect `{}`: {err}", unit_path.display()))?;
    if !exists {
        return Err(format!(
            "systemd unit `{}` is not installed",
            unit_path.display()
        ));
    }
    let output = Command::new("systemctl")
        .args(["is-active", "ot-mcp-gate.service"])
        .output()
        .map_err(|err| format!("failed to run `systemctl is-active`: {err}"))?;
    let state = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    writeln!(stdout, "ot-mcp-gate.service: {state}")
        .map_err(|err| format!("failed to write stdout: {err}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("ot-mcp-gate.service is not active ({state})"))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use tempfile::tempdir;

    use super::{
        DEFAULT_BINARY_PATH, DEFAULT_SYSTEMD_AUDIT_PATH, DEFAULT_SYSTEMD_POLICY_PATH,
        SYSTEMD_UNIT_PATH, install_unit_to, render_systemd_unit, uninstall_unit_from,
    };

    #[test]
    fn rendered_unit_matches_packaging_file_exactly() {
        let rendered = render_systemd_unit(
            DEFAULT_BINARY_PATH,
            DEFAULT_SYSTEMD_POLICY_PATH,
            DEFAULT_SYSTEMD_AUDIT_PATH,
        );
        let packaged = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/systemd/ot-mcp-gate.service"),
        )
        .unwrap();
        assert_eq!(rendered, packaged.replace("\r\n", "\n"));
        assert!(SYSTEMD_UNIT_PATH.ends_with("ot-mcp-gate.service"));
    }

    #[test]
    fn install_and_uninstall_unit_operate_atomically_and_fail_cleanly() {
        let dir = tempdir().unwrap();
        let unit_path = dir.path().join("ot-mcp-gate.service");
        let content = render_systemd_unit(
            DEFAULT_BINARY_PATH,
            DEFAULT_SYSTEMD_POLICY_PATH,
            DEFAULT_SYSTEMD_AUDIT_PATH,
        );
        install_unit_to(&unit_path, &content).unwrap();
        assert_eq!(fs::read_to_string(&unit_path).unwrap(), content);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);

        uninstall_unit_from(&unit_path).unwrap();
        assert!(!unit_path.exists());
        assert!(uninstall_unit_from(&unit_path).is_err());

        let missing_dir_target = dir.path().join("no-such-dir").join("ot-mcp-gate.service");
        assert!(install_unit_to(&missing_dir_target, &content).is_err());
        assert!(install_unit_to(Path::new("/"), &content).is_err());
        assert!(uninstall_unit_from(Path::new("/")).is_err());
        assert_eq!(
            super::resolve_unit_parent(Path::new("ot-mcp-gate.service")),
            Path::new(".")
        );
        assert_eq!(
            super::resolve_unit_parent(Path::new("/etc/systemd/system/ot-mcp-gate.service")),
            Path::new("/etc/systemd/system")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn query_systemd_status_rejects_missing_unit() {
        let dir = tempdir().unwrap();
        let mut out = Vec::new();
        let err =
            super::query_systemd_status(&dir.path().join("missing.service"), &mut out).unwrap_err();
        assert!(err.contains("is not installed"));
    }
}
