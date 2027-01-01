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

    fn wait_for_pending_approval_id(ui_addr: &str) -> String {
        let deadline = Instant::now().checked_add(Duration::from_secs(3)).unwrap();
        loop {
            let (st, body) = http_request(ui_addr, "GET", "/api/approvals", None);
            assert_eq!(st, 200);
            let parsed: Value = serde_json::from_str(&body).unwrap();
            if let Some(id) = parsed["items"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|item| item["approval_id"].as_str())
            {
                return id.to_owned();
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
        }
    }

    fn assert_scoped_req_1(id: &str) {
        let rest = id
            .strip_prefix("req_")
            .expect("approval ID must start with req_");
        let (boot_hex, seq) = rest
            .split_once('_')
            .expect("approval ID must contain boot ID and sequence");
        assert_eq!(boot_hex.len(), 32, "boot ID must be 32 hex chars: {id}");
        assert!(
            boot_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "boot ID must be lowercase hex: {id}"
        );
        assert_eq!(seq, "1", "first approval in process must end with _1: {id}");
    }

    fn enable_hitl_writes(ui_addr: &str) {
        let (st_mode, _) = http_request(
            ui_addr,
            "POST",
            "/api/policy/mode",
            Some(&json!({"mode":"hitl_writes","operator_id":"alice"})),
        );
        assert_eq!(st_mode, 200);
    }

    fn spawn_write_tag(
        mcp_addr: &str,
        req_id: u64,
        value: f64,
    ) -> std::thread::JoinHandle<(u16, String)> {
        let addr = mcp_addr.to_owned();
        std::thread::spawn(move || {
            http_request(
                &addr,
                "POST",
                "/mcp",
                Some(&json!({
                    "jsonrpc":"2.0",
                    "id":req_id,
                    "method":"tools/call",
                    "params":{
                        "name":"write_tag",
                        "arguments":{
                            "asset_path":"acme/plant-1/reactor-1",
                            "tag":"sp_temp",
                            "value":value
                        }
                    }
                })),
            )
        })
    }

    #[test]
    fn approval_ids_stay_unique_across_restarts_sharing_audit_log() {
        let dir = tempdir().unwrap();
        let audit_path = dir.path().join("restart-audit.jsonl");

        let (guard1, ui_addr1, mcp_addr1) = spawn_demo(&audit_path, 30);
        enable_hitl_writes(&ui_addr1);
        let writer1 = spawn_write_tag(&mcp_addr1, 1, 60.0);
        let id1 = wait_for_pending_approval_id(&ui_addr1);
        assert_scoped_req_1(&id1);
        let (st_rej, _) = http_request(
            &ui_addr1,
            "POST",
            &format!("/api/approvals/{id1}/reject"),
            Some(&json!({"operator_id":"alice","reason":"restart test reject"})),
        );
        assert_eq!(st_rej, 200);
        assert_eq!(writer1.join().unwrap().0, 200);
        drop(guard1);

        let (_guard2, ui_addr2, mcp_addr2) = spawn_demo(&audit_path, 30);
        enable_hitl_writes(&ui_addr2);
        let writer2 = spawn_write_tag(&mcp_addr2, 2, 65.0);
        let id2 = wait_for_pending_approval_id(&ui_addr2);
        assert_scoped_req_1(&id2);
        assert_ne!(id1, id2);
        let (st_app, _) = http_request(
            &ui_addr2,
            "POST",
            &format!("/api/approvals/{id2}/approve"),
            Some(&json!({"operator_id":"alice","note":"restart test approve"})),
        );
        assert_eq!(st_app, 200);
        assert_eq!(writer2.join().unwrap().0, 200);

        let (st_old, old_body) = http_request(
            &mcp_addr2,
            "POST",
            "/mcp",
            Some(&json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params":{"name":"get_approval_status","arguments":{"approval_id":id1}}
            })),
        );
        assert_eq!(st_old, 200);
        assert!(
            old_body.contains("approval_not_found"),
            "expected approval_not_found for pre-restart ID {id1}, got: {old_body}"
        );

        let entries: Vec<Value> = fs::read_to_string(&audit_path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let count_matching = |id: &str, kind: &str| {
            entries
                .iter()
                .filter(|e| e["event"]["approval_id"] == id && e["event"]["type"] == kind)
                .count()
        };
        assert_eq!(count_matching(&id1, "hitl_rejected"), 1);
        assert_eq!(count_matching(&id2, "hitl_approved"), 1);
        assert_eq!(count_matching(&id2, "write_executed"), 1);
        assert_eq!(count_matching(&id1, "hitl_approved"), 0);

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
}
