//! End-to-end tests for HITL approval lifecycle, TTL expiry, and audit-before-write ordering.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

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

    fn spawn_demo(
        audit_path: &std::path::Path,
        hitl_timeout_secs: u64,
    ) -> (ChildGuard, String, String) {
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
                &hitl_timeout_secs.to_string(),
            ])
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();

        let stderr = child.stderr.take().unwrap();
        let guard = ChildGuard(child);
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
            .expect("demo exited or timed out before logging listening addresses");
        let ui = extract_kv(&line, "ui_bind=").unwrap();
        let mcp = extract_kv(&line, "mcp_bind=").unwrap();
        (guard, ui, mcp)
    }

    fn extract_kv(line: &str, key: &str) -> Option<String> {
        let start = line.find(key)?.saturating_add(key.len());
        Some(line.get(start..)?.split_whitespace().next()?.to_owned())
    }

    fn http_request(addr: &str, method: &str, path: &str, body: Option<&Value>) -> (u16, String) {
        let payload = body.map_or_else(String::new, ToString::to_string);
        let origin_header = if matches!(method, "POST" | "PUT") {
            format!("Origin: http://{addr}\r\n")
        } else {
            String::new()
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{origin_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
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
    fn hitl_approve_executes_write_in_strict_audit_order_and_expiry_blocks_write() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("hitl-audit.jsonl");
        let (_guard, ui_addr, mcp_addr) = spawn_demo(&audit_path, 30);

        let (st_mode, _) = http_request(
            &ui_addr,
            "POST",
            "/api/policy/mode",
            Some(&json!({"mode":"hitl_writes","operator_id":"alice"})),
        );
        assert_eq!(st_mode, 200);

        let mcp_for_thread = mcp_addr.clone();
        let writer = std::thread::spawn(move || {
            http_request(
                &mcp_for_thread,
                "POST",
                "/mcp",
                Some(&json!({
                    "jsonrpc":"2.0",
                    "id":1,
                    "method":"tools/call",
                    "params":{
                        "name":"write_tag",
                        "arguments":{
                            "asset_path":"acme/plant-1/reactor-1",
                            "tag":"sp_temp",
                            "value":72.5
                        }
                    }
                })),
            )
        });

        let deadline = Instant::now().checked_add(Duration::from_secs(3)).unwrap();
        let approval_id = loop {
            let (st, body) = http_request(&ui_addr, "GET", "/api/approvals", None);
            assert_eq!(st, 200);
            let parsed: Value = serde_json::from_str(&body).unwrap();
            if let Some(id) = parsed["items"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|item| item["approval_id"].as_str())
            {
                break id.to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for pending approval"
            );
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async { tokio::time::sleep(Duration::from_millis(25)).await });
        };

        let (st_app, _) = http_request(
            &ui_addr,
            "POST",
            &format!("/api/approvals/{approval_id}/approve"),
            Some(&json!({"operator_id":"alice","note":"approved in e2e"})),
        );
        assert_eq!(st_app, 200);

        let (st_write, write_body) = writer.join().unwrap();
        assert_eq!(st_write, 200);
        assert!(write_body.contains("72.5"));

        let (st_read, read_body) = http_request(
            &mcp_addr,
            "POST",
            "/mcp",
            Some(&json!({
                "jsonrpc":"2.0",
                "id":2,
                "method":"tools/call",
                "params":{
                    "name":"read_tag",
                    "arguments":{
                        "asset_path":"acme/plant-1/reactor-1",
                        "tag":"sp_temp"
                    }
                }
            })),
        );
        assert_eq!(st_read, 200);
        assert!(read_body.contains("72.5"));

        let log_text = fs::read_to_string(&audit_path).unwrap();
        let req_pos = log_text.find("\"type\":\"hitl_requested\"").unwrap();
        let app_pos = log_text.find("\"type\":\"hitl_approved\"").unwrap();
        let exe_pos = log_text.find("\"type\":\"write_executed\"").unwrap();
        assert!(req_pos < app_pos && app_pos < exe_pos);
        assert!(log_text.contains("\"operator_id\":\"alice\""));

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
    fn hitl_expiry_unblocks_with_error_and_leaves_sim_register_unchanged() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("expiry-audit.jsonl");
        let (_guard, ui_addr, mcp_addr) = spawn_demo(&audit_path, 1);

        let (st_mode, _) = http_request(
            &ui_addr,
            "POST",
            "/api/policy/mode",
            Some(&json!({"mode":"hitl_writes","operator_id":"alice"})),
        );
        assert_eq!(st_mode, 200);

        let (st_write, write_body) = http_request(
            &mcp_addr,
            "POST",
            "/mcp",
            Some(&json!({
                "jsonrpc":"2.0",
                "id":1,
                "method":"tools/call",
                "params":{
                    "name":"write_tag",
                    "arguments":{
                        "asset_path":"acme/plant-1/reactor-1",
                        "tag":"sp_temp",
                        "value":99.0
                    }
                }
            })),
        );
        assert_eq!(st_write, 200);
        assert!(write_body.contains("expired") || write_body.contains("\"isError\":true"));

        let (st_read, read_body) = http_request(
            &mcp_addr,
            "POST",
            "/mcp",
            Some(&json!({
                "jsonrpc":"2.0",
                "id":2,
                "method":"tools/call",
                "params":{
                    "name":"read_tag",
                    "arguments":{
                        "asset_path":"acme/plant-1/reactor-1",
                        "tag":"sp_temp"
                    }
                }
            })),
        );
        assert_eq!(st_read, 200);
        assert!(read_body.contains("25"));
    }
}
