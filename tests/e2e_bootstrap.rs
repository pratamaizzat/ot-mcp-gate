//! End-to-end tests verifying fail-closed composition-root bootstrap behavior.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{TcpListener, TcpStream};
    use std::process::Command;

    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn bootstrap_fails_closed_on_tampered_audit_and_invalid_policy() {
        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        let status = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(status.success());

        let tampered_audit = dir.path().join("tampered.jsonl");
        fs::write(&tampered_audit, "{\"seq\":1}\n").unwrap();
        let out = Command::new(BIN)
            .args([
                "run",
                "--policy",
                policy_path.to_str().unwrap(),
                "--audit-log",
                tampered_audit.to_str().unwrap(),
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("audit log startup check failed"));

        let bad_policy = dir.path().join("bad.yaml");
        fs::write(
            &bad_policy,
            "default_mode: hitl_writes\nassets:\n  - path: Bad/Path\n    endpoint: sim://x\n    tags: []\n",
        )
        .unwrap();
        let out_bad = Command::new(BIN)
            .args([
                "run",
                "--policy",
                bad_policy.to_str().unwrap(),
                "--audit-log",
                dir.path().join("clean.jsonl").to_str().unwrap(),
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
            ])
            .output()
            .unwrap();
        assert!(!out_bad.status.success());
        assert!(String::from_utf8_lossy(&out_bad.stderr).contains("failed to load policy"));
    }

    #[test]
    fn bootstrap_fails_on_occupied_ports_without_leaving_partial_ui_listener() {
        let dir = tempdir().unwrap();
        let occupied_ui = TcpListener::bind("127.0.0.1:0").unwrap();
        let ui_busy_addr = occupied_ui.local_addr().unwrap();

        let out_ui = Command::new(BIN)
            .args([
                "demo",
                "--audit-log",
                dir.path().join("a1.jsonl").to_str().unwrap(),
                "--ui-bind",
                &ui_busy_addr.to_string(),
                "--mcp-bind",
                "127.0.0.1:0",
            ])
            .output()
            .unwrap();
        assert!(!out_ui.status.success());
        drop(occupied_ui);

        let occupied_mcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let mcp_busy_addr = occupied_mcp.local_addr().unwrap();
        let probe_ui = TcpListener::bind("127.0.0.1:0").unwrap();
        let free_ui_addr = probe_ui.local_addr().unwrap();
        drop(probe_ui);

        let out_mcp = Command::new(BIN)
            .args([
                "demo",
                "--audit-log",
                dir.path().join("a2.jsonl").to_str().unwrap(),
                "--ui-bind",
                &free_ui_addr.to_string(),
                "--mcp-bind",
                &mcp_busy_addr.to_string(),
            ])
            .output()
            .unwrap();
        assert!(!out_mcp.status.success());
        let _err = TcpStream::connect(free_ui_addr).unwrap_err();
    }
}
