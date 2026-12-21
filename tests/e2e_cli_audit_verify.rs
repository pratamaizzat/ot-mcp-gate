//! End-to-end tests for `ot-mcp-gate audit verify`.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::process::{Command, Stdio};

    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    #[test]
    fn audit_verify_accepts_intact_log_and_rejects_tamper_truncation_and_missing() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("audit.jsonl");

        let mut child = Command::new(BIN)
            .args([
                "demo",
                "--stdio",
                "--ui-bind",
                "127.0.0.1:0",
                "--audit-log",
                audit_path.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{{\"name\":\"list_assets\",\"arguments\":{{}}}}}}"
            )
            .unwrap();
            writeln!(
                stdin,
                "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"read_tag\",\"arguments\":{{\"asset_path\":\"acme/plant-1/reactor-1\",\"tag\":\"pv_temp\"}}}}}}"
            )
            .unwrap();
        }
        let status = child.wait().unwrap();
        assert!(status.success());

        let intact = Command::new(BIN)
            .args([
                "audit",
                "verify",
                "--audit-log",
                audit_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(intact.status.success());
        assert!(String::from_utf8_lossy(&intact.stdout).contains("verified_entries=2"));

        let original = fs::read_to_string(&audit_path).unwrap();
        let tampered_path = dir.path().join("tampered.jsonl");
        let lines: Vec<&str> = original.lines().collect();
        let modified_line2 = lines[1].replace("pv_temp", "pv_hack");
        fs::write(&tampered_path, format!("{}\n{modified_line2}\n", lines[0])).unwrap();
        let tampered = Command::new(BIN)
            .args([
                "audit",
                "verify",
                "--audit-log",
                tampered_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!tampered.status.success());
        let tampered_err = String::from_utf8_lossy(&tampered.stderr);
        assert!(tampered_err.contains("line 2") || tampered_err.contains("seq 2"));

        let truncated_path = dir.path().join("truncated.jsonl");
        fs::write(
            &truncated_path,
            original
                .get(..original.len().saturating_sub(12))
                .unwrap_or(""),
        )
        .unwrap();
        let truncated = Command::new(BIN)
            .args([
                "audit",
                "verify",
                "--audit-log",
                truncated_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!truncated.status.success());

        let missing = Command::new(BIN)
            .args([
                "audit",
                "verify",
                "--audit-log",
                dir.path().join("missing.jsonl").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!missing.status.success());
    }
}
