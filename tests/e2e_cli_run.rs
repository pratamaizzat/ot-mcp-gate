//! End-to-end tests for bare invocation and `ot-mcp-gate run` defaults and overrides.

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    #[test]
    fn bare_and_run_fail_closed_with_init_and_demo_guidance_when_policy_missing() {
        let dir = tempdir().unwrap();

        let bare = Command::new(BIN).current_dir(dir.path()).output().unwrap();
        let explicit = Command::new(BIN)
            .current_dir(dir.path())
            .arg("run")
            .output()
            .unwrap();

        assert!(!bare.status.success());
        assert!(!explicit.status.success());

        let bare_err = String::from_utf8_lossy(&bare.stderr);
        let run_err = String::from_utf8_lossy(&explicit.stderr);
        assert!(bare_err.contains("not found"));
        assert!(bare_err.contains("ot-mcp-gate init"));
        assert!(bare_err.contains("ot-mcp-gate demo"));
        assert!(run_err.contains("not found"));
        assert!(run_err.contains("ot-mcp-gate init"));
        assert!(run_err.contains("ot-mcp-gate demo"));
    }

    #[test]
    fn run_respects_env_overrides_and_binds_loopback() {
        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("env-policy.yaml");
        let audit_path = dir.path().join("env-audit.jsonl");

        let init_status = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(init_status.success());

        let mut child = Command::new(BIN)
            .args([
                "run",
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
                "--hitl-timeout-secs",
                "15",
            ])
            .env("OT_MCP_GATE_POLICY", &policy_path)
            .env("OT_MCP_GATE_AUDIT_LOG", &audit_path)
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let stderr = child.stderr.take().unwrap();
        let _guard = ChildGuard(child);
        let (tx, rx) = std::sync::mpsc::channel();
        let _reader_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.contains("ot-mcp-gate listening") {
                    if let Err(_send_err) = tx.send(line) {}
                    break;
                }
                line.clear();
            }
        });
        let listening_line = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("timed out waiting for ot-mcp-gate listening log");
        assert!(listening_line.contains("ui_bind=127.0.0.1:"));
        assert!(listening_line.contains("mcp_bind=127.0.0.1:"));
        assert!(audit_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn run_exits_cleanly_on_sigint_with_active_ui_and_mcp_sse_clients() {
        use std::io::Write;
        use std::net::TcpStream;

        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("sse-policy.yaml");
        let audit_path = dir.path().join("sse-audit.jsonl");

        let init_status = Command::new(BIN)
            .args(["init", "--output", policy_path.to_str().unwrap()])
            .status()
            .unwrap();
        assert!(init_status.success());

        let mut child = Command::new(BIN)
            .args([
                "run",
                "--policy",
                policy_path.to_str().unwrap(),
                "--audit-log",
                audit_path.to_str().unwrap(),
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
            ])
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let stderr = child.stderr.take().unwrap();
        let pid = child.id();
        let (tx, rx) = std::sync::mpsc::channel();
        let _reader_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.contains("ot-mcp-gate listening") {
                    if let Err(_send_err) = tx.send(line) {}
                    break;
                }
                line.clear();
            }
        });
        let listening_line = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("timed out waiting for ot-mcp-gate listening log");
        let ui_bind = listening_line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("ui_bind="))
            .expect("missing ui_bind")
            .to_owned();
        let mcp_bind = listening_line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("mcp_bind="))
            .expect("missing mcp_bind")
            .to_owned();

        let mut ui_stream = TcpStream::connect(&ui_bind).unwrap();
        ui_stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        ui_stream
            .write_all(
                format!(
                    "GET /api/events HTTP/1.1\r\nHost: {ui_bind}\r\nAccept: text/event-stream\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut ui_buf = [0_u8; 512];
        let ui_n = std::io::Read::read(&mut ui_stream, &mut ui_buf).unwrap();
        assert!(String::from_utf8_lossy(&ui_buf[..ui_n]).starts_with("HTTP/1.1 200 OK"));

        let mut mcp_stream = TcpStream::connect(&mcp_bind).unwrap();
        mcp_stream
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        mcp_stream
            .write_all(
                format!(
                    "GET /mcp HTTP/1.1\r\nHost: {mcp_bind}\r\nAccept: text/event-stream\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        let mut mcp_buf = [0_u8; 512];
        let mcp_n = std::io::Read::read(&mut mcp_stream, &mut mcp_buf).unwrap();
        assert!(String::from_utf8_lossy(&mcp_buf[..mcp_n]).starts_with("HTTP/1.1 200 OK"));

        let kill_status = Command::new("kill")
            .args(["-INT", &pid.to_string()])
            .status()
            .unwrap();
        assert!(kill_status.success());

        let (wait_tx, wait_rx) = std::sync::mpsc::channel();
        let _waiter = std::thread::spawn(move || {
            let status = child.wait();
            if let Err(_send_err) = wait_tx.send(status) {}
        });
        let status = wait_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("ot-mcp-gate hung on SIGINT with active SSE clients")
            .unwrap();
        assert!(status.success(), "expected exit 0 on SIGINT, got {status}");
    }
}
