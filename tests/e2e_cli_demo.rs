//! End-to-end tests for `ot-mcp-gate demo` across HTTP and `--stdio` transports.

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command, Stdio};

    use serde_json::{Value, json};
    use tempfile::tempdir;

    const BIN: &str = env!("CARGO_BIN_EXE_ot-mcp-gate");

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    fn wait_for_addrs(stderr: std::process::ChildStderr) -> (String, String) {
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
        let line = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("server exited or timed out before logging listening addresses");
        let ui = extract_kv(&line, "ui_bind=").unwrap();
        let mcp = extract_kv(&line, "mcp_bind=").unwrap();
        (ui, mcp)
    }

    fn extract_kv(line: &str, key: &str) -> Option<String> {
        let start = line.find(key)?.saturating_add(key.len());
        Some(line.get(start..)?.split_whitespace().next()?.to_owned())
    }

    fn http_post_json(addr: &str, path: &str, body: &Value) -> (u16, String) {
        let payload = body.to_string();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        let _ = stream.read_to_string(&mut raw).unwrap();
        let (head, body_out) = raw.split_once("\r\n\r\n").unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, body_out.to_owned())
    }

    #[test]
    fn demo_http_exposes_sim_reads_denies_writes_in_read_only_and_verifies_audit() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("demo-audit.jsonl");

        let mut child = Command::new(BIN)
            .args([
                "demo",
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
                "--audit-log",
                audit_path.to_str().unwrap(),
                "--hitl-timeout-secs",
                "30",
            ])
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (_ui_addr, mcp_addr) = wait_for_addrs(child.stderr.take().unwrap());
        let _guard = ChildGuard(child);

        let (st_init, _) = http_post_json(
            &mcp_addr,
            "/mcp",
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"e2e"}}}),
        );
        assert_eq!(st_init, 200);

        let (st_assets, assets_body) = http_post_json(
            &mcp_addr,
            "/mcp",
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_assets","arguments":{}}}),
        );
        assert_eq!(st_assets, 200);
        assert!(assets_body.contains("sim://reactor-1"));

        let (st_read, read_body) = http_post_json(
            &mcp_addr,
            "/mcp",
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_tag","arguments":{"asset_path":"acme/plant-1/reactor-1","tag":"pv_temp"}}}),
        );
        assert_eq!(st_read, 200);
        assert!(read_body.contains("20"));

        let (st_write, write_body) = http_post_json(
            &mcp_addr,
            "/mcp",
            &json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_tag","arguments":{"asset_path":"acme/plant-1/reactor-1","tag":"sp_temp","value":65.0}}}),
        );
        assert_eq!(st_write, 200);
        assert!(write_body.contains("read_only") || write_body.contains("\"isError\":true"));

        let verify = Command::new(BIN)
            .args([
                "audit",
                "verify",
                "--audit-log",
                audit_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(verify.status.success());
    }

    #[test]
    fn demo_stdio_isolates_jsonrpc_framing_and_exits_cleanly_on_eof() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("stdio-audit.jsonl");

        let mut child = Command::new(BIN)
            .args([
                "demo",
                "--stdio",
                "--ui-bind",
                "127.0.0.1:0",
                "--audit-log",
                audit_path.to_str().unwrap(),
            ])
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{}}}}"
            )
            .unwrap();
            writeln!(
                stdin,
                "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}"
            )
            .unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let stdout_text = String::from_utf8(output.stdout).unwrap();
        let frames: Vec<&str> = stdout_text.lines().collect();
        assert_eq!(frames.len(), 2);
        for frame in frames {
            let parsed: Value = serde_json::from_str(frame).unwrap();
            assert_eq!(parsed["jsonrpc"], "2.0");
        }
    }
}
