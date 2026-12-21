//! End-to-end tests for non-loopback startup auth refusal and constant-time Bearer enforcement.

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use serde_json::json;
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
            .recv_timeout(Duration::from_secs(3))
            .expect("server exited or timed out before logging listening addresses");
        let ui = extract_kv(&line, "ui_bind=").unwrap();
        let mcp = extract_kv(&line, "mcp_bind=").unwrap();
        (ui, mcp)
    }

    fn extract_kv(line: &str, key: &str) -> Option<String> {
        let start = line.find(key)?.saturating_add(key.len());
        Some(line.get(start..)?.split_whitespace().next()?.to_owned())
    }

    fn connect_addr_for(bound: &str) -> String {
        let port = bound.rsplit(':').next().unwrap();
        format!("127.0.0.1:{port}")
    }

    fn raw_http(
        connect_addr: &str,
        host: &str,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
    ) -> u16 {
        let auth_hdr = auth.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(connect_addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        let mut buf = [0_u8; 256];
        let n = stream.read(&mut buf).unwrap();
        let head = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
        head.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap()
    }

    #[test]
    fn non_loopback_binds_refuse_startup_without_tokens() {
        let dir = tempdir().unwrap();

        let no_ui_token = Command::new(BIN)
            .args([
                "demo",
                "--ui-bind",
                "0.0.0.0:0",
                "--mcp-bind",
                "127.0.0.1:0",
                "--audit-log",
                dir.path().join("a1.jsonl").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!no_ui_token.status.success());

        let no_mcp_token = Command::new(BIN)
            .args([
                "demo",
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "0.0.0.0:0",
                "--audit-log",
                dir.path().join("a2.jsonl").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!no_mcp_token.status.success());
    }

    #[test]
    fn non_loopback_binds_enforce_constant_time_bearer_auth() {
        let dir = tempdir().unwrap();
        let mut child = Command::new(BIN)
            .args([
                "demo",
                "--ui-bind",
                "0.0.0.0:0",
                "--mcp-bind",
                "0.0.0.0:0",
                "--audit-log",
                dir.path().join("auth.jsonl").to_str().unwrap(),
            ])
            .env("OT_MCP_GATE_UI_TOKEN", "ui-secret-token")
            .env("OT_MCP_GATE_MCP_TOKEN", "mcp-secret-token")
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let (ui_bound, mcp_bound) = wait_for_addrs(child.stderr.take().unwrap());
        let _guard = ChildGuard(child);

        let ui_conn = connect_addr_for(&ui_bound);
        let mcp_conn = connect_addr_for(&mcp_bound);
        assert_eq!(
            raw_http(&ui_conn, &ui_conn, "GET", "/api/overview", None, ""),
            401
        );
        assert_eq!(
            raw_http(
                &ui_conn,
                &ui_conn,
                "GET",
                "/api/overview",
                Some("ui-secret-tokem"),
                ""
            ),
            401
        );
        assert_eq!(
            raw_http(
                &ui_conn,
                &ui_conn,
                "GET",
                "/api/overview",
                Some("ui-secret-token"),
                ""
            ),
            200
        );
        assert_eq!(
            raw_http(&ui_conn, &ui_conn, "GET", "/api/events", None, ""),
            401
        );

        let mcp_body = json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string();
        assert_eq!(
            raw_http(&mcp_conn, &mcp_conn, "POST", "/mcp", None, &mcp_body),
            401
        );
        assert_eq!(
            raw_http(
                &mcp_conn,
                &mcp_conn,
                "POST",
                "/mcp",
                Some("mcp-secret-tokem"),
                &mcp_body
            ),
            401
        );
        assert_eq!(
            raw_http(
                &mcp_conn,
                &mcp_conn,
                "POST",
                "/mcp",
                Some("mcp-secret-token"),
                &mcp_body
            ),
            200
        );
    }
}
