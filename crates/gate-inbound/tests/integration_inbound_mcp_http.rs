//! Integration tests for the Streamable HTTP MCP transport (`/mcp`).

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest, OperatorId};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        AssetHealth, AssetSummary, Policy, PolicyMode, TagSummary,
    };
    use ot_mcp_gate_core::domain::tag::TagValue;
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::ReadOutcome;
    use ot_mcp_gate_inbound::mcp::http::MCP_SESSION_HEADER;
    use ot_mcp_gate_inbound::mcp::protocol::{
        DEFAULT_CLIENT_ID, ERR_PARSE_ERROR, MCP_PROTOCOL_VERSION,
    };
    use ot_mcp_gate_inbound::mcp::{
        McpError, McpHttpConfig, bind_and_serve_http, build_mcp_router_with_shutdown,
    };
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct SpyGate {
        calls: AtomicUsize,
        last_client_id: std::sync::Mutex<Option<String>>,
    }

    impl SpyGate {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                last_client_id: std::sync::Mutex::new(None),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn last_client(&self) -> Option<String> {
            self.last_client_id.lock().unwrap().clone()
        }
    }

    impl GateInbound for SpyGate {
        fn list_assets(
            &self,
            _prefix: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Vec::new()) })
        }

        fn list_tags(
            &self,
            _asset_path: Isa95Path,
        ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_tag(
            &self,
            _request: ReadTagRequest,
        ) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(ReadOutcome {
                    value: TagValue::Int64(7),
                    coalesced: false,
                    timestamp_utc_ms: 1,
                })
            })
        }

        fn read_tags(
            &self,
            _request: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(Vec::new()) })
        }

        fn write_tag(
            &self,
            request: WriteTagRequest,
        ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last_client_id.lock().unwrap() = Some(request.client.client_id);
            Box::pin(async move {
                Ok(WriteTagOutcome {
                    approval_id: ApprovalId::new("apr_1"),
                    operator_id: OperatorId::parse("op_1").unwrap(),
                    value: request.value,
                    executed_at_utc_ms: 42,
                })
            })
        }

        fn get_approval_status(
            &self,
            approval_id: ApprovalId,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            let _ = self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: approval_id.as_str().to_owned(),
                })
            })
        }

        fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn approve_write(
            &self,
            _request: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async {
                Err(GateError::ApprovalNotFound {
                    approval_id: "x".to_owned(),
                })
            })
        }

        fn reject_write(
            &self,
            _request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async {
                Err(GateError::ApprovalNotFound {
                    approval_id: "x".to_owned(),
                })
            })
        }

        fn update_policy(
            &self,
            _request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn set_policy_mode(
            &self,
            _request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            Box::pin(async { Ok(PolicyMode::ReadOnly) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    struct HttpResp {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl HttpResp {
        fn header(&self, name: &str) -> Option<&str> {
            let lower = name.to_ascii_lowercase();
            self.headers
                .iter()
                .find(|(key, _)| key.to_ascii_lowercase() == lower)
                .map(|(_, val)| val.as_str())
        }
    }

    async fn spawn_server(
        auth_token: Option<&str>,
    ) -> (
        std::net::SocketAddr,
        Arc<SpyGate>,
        tokio::task::JoinHandle<()>,
    ) {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let gate = Arc::new(SpyGate::new());
        let gate_clone = Arc::clone(&gate);
        let gate_dyn: Arc<dyn GateInbound> = gate_clone;
        let cfg = McpHttpConfig {
            bind_addr: addr,
            auth_token: auth_token.map(str::to_owned),
            server_version: "0.1.0".to_owned(),
        };
        let handle = tokio::spawn(async move {
            drop(bind_and_serve_http(&cfg, gate_dyn).await);
        });

        let mut attempts = 0_u32;
        loop {
            match TcpStream::connect(addr).await {
                Ok(_) => break,
                Err(err) => {
                    attempts = attempts.saturating_add(1);
                    assert!(
                        attempts < 50,
                        "failed to connect to {addr} after {attempts} attempts: {err}"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        }

        (addr, gate, handle)
    }

    async fn send_raw(
        addr: std::net::SocketAddr,
        method: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        headers_only: bool,
    ) -> HttpResp {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut head = format!("{method} /mcp HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
        for (name, value) in headers {
            write!(head, "{name}: {value}\r\n").unwrap();
        }
        if !body.is_empty() {
            write!(head, "Content-Length: {}\r\n", body.len()).unwrap();
        }
        head.push_str("\r\n");
        let mut request_bytes = head.into_bytes();
        request_bytes.extend_from_slice(body);
        stream.write_all(&request_bytes).await.unwrap();

        let mut raw = Vec::new();
        let mut chunk = [0_u8; 4096];
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut chunk))
                .await
                .expect("HTTP read timed out")
            {
                Ok(0) => break,
                Ok(read) => {
                    raw.extend_from_slice(&chunk[..read]);
                    if headers_only && raw.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::ConnectionReset && !raw.is_empty() =>
                {
                    break;
                }
                Err(err) => panic!(
                    "HTTP read failed for {method} (got {} bytes): {err}",
                    raw.len()
                ),
            }
        }

        let text = String::from_utf8_lossy(&raw);
        let (header_block, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let mut lines = header_block.lines();
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let parsed_headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
            .collect();
        HttpResp {
            status,
            headers: parsed_headers,
            body: body_part.to_owned(),
        }
    }

    #[tokio::test]
    async fn bearer_auth_rejects_before_parsing_or_calling_gate() {
        let (addr, gate, handle) = spawn_server(Some("  secret-123  ")).await;

        let missing = send_raw(addr, "POST", &[], b"{broken-json", false).await;
        assert_eq!(missing.status, 401);

        let list_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "list_assets" }
        })
        .to_string();

        let wrong = send_raw(
            addr,
            "POST",
            &[("Authorization", "Bearer wrong")],
            list_body.as_bytes(),
            false,
        )
        .await;
        assert_eq!(wrong.status, 401);

        let get_unauth = send_raw(addr, "GET", &[], b"", false).await;
        assert_eq!(get_unauth.status, 401);

        assert_eq!(gate.call_count(), 0);

        let valid = send_raw(
            addr,
            "POST",
            &[("Authorization", "Bearer secret-123")],
            list_body.as_bytes(),
            false,
        )
        .await;
        assert_eq!(valid.status, 200);
        assert_eq!(gate.call_count(), 1);

        handle.abort();
    }

    #[tokio::test]
    async fn initialize_session_tracking_notification_parse_error_and_sse() {
        let (addr, gate, handle) = spawn_server(None).await;

        let bad_json = send_raw(addr, "POST", &[], b"{bad", false).await;
        assert_eq!(bad_json.status, 400);
        let bad_val: Value = serde_json::from_str(&bad_json.body).unwrap();
        assert_eq!(bad_val["error"]["code"], ERR_PARSE_ERROR);
        assert_eq!(gate.call_count(), 0);

        let bad_utf8 = send_raw(addr, "POST", &[], &[0xff, 0xfe], false).await;
        assert_eq!(bad_utf8.status, 400);
        let bad_utf8_val: Value = serde_json::from_str(&bad_utf8.body).unwrap();
        assert_eq!(bad_utf8_val["error"]["code"], ERR_PARSE_ERROR);

        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "clientInfo": { "name": "plant-copilot" } }
        })
        .to_string();
        let init_resp = send_raw(addr, "POST", &[], init_body.as_bytes(), false).await;
        assert_eq!(init_resp.status, 200);
        let session_id = init_resp.header(MCP_SESSION_HEADER).unwrap().to_owned();
        assert_eq!(session_id.len(), 32);
        assert!(
            session_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        let init_val: Value = serde_json::from_str(&init_resp.body).unwrap();
        assert_eq!(init_val["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let notif = send_raw(
            addr,
            "POST",
            &[(MCP_SESSION_HEADER, &session_id)],
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            false,
        )
        .await;
        assert_eq!(notif.status, 202);

        let write_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "write_tag",
                "arguments": {
                    "asset_path": "acme/plant1",
                    "tag": "sp",
                    "value": 10
                }
            }
        })
        .to_string();
        let with_session = send_raw(
            addr,
            "POST",
            &[(MCP_SESSION_HEADER, &session_id)],
            write_body.as_bytes(),
            false,
        )
        .await;
        assert_eq!(with_session.status, 200);
        assert_eq!(gate.last_client().as_deref(), Some("plant-copilot"));

        let stateless = send_raw(addr, "POST", &[], write_body.as_bytes(), false).await;
        assert_eq!(stateless.status, 200);
        assert_eq!(gate.last_client().as_deref(), Some(DEFAULT_CLIENT_ID));

        let ping = br#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#;
        let bogus_post = send_raw(
            addr,
            "POST",
            &[(MCP_SESSION_HEADER, "deadbeef")],
            ping,
            false,
        )
        .await;
        assert_eq!(bogus_post.status, 404);

        let blank_post = send_raw(addr, "POST", &[(MCP_SESSION_HEADER, "   ")], ping, false).await;
        assert_eq!(blank_post.status, 404);

        let dup_post = send_raw(
            addr,
            "POST",
            &[
                (MCP_SESSION_HEADER, &session_id),
                (MCP_SESSION_HEADER, &session_id),
            ],
            ping,
            false,
        )
        .await;
        assert_eq!(dup_post.status, 404);

        let bogus_get = send_raw(addr, "GET", &[(MCP_SESSION_HEADER, "unknown")], b"", false).await;
        assert_eq!(bogus_get.status, 404);

        let sse = send_raw(addr, "GET", &[(MCP_SESSION_HEADER, &session_id)], b"", true).await;
        assert_eq!(sse.status, 200);
        assert!(
            sse.header("content-type")
                .unwrap()
                .starts_with("text/event-stream")
        );

        handle.abort();
    }

    #[tokio::test]
    async fn bind_and_serve_http_rejects_non_loopback_and_bind_conflict() {
        let gate: Arc<dyn GateInbound> = Arc::new(SpyGate::new());

        let insecure = McpHttpConfig {
            bind_addr: "0.0.0.0:8788".parse().unwrap(),
            auth_token: None,
            server_version: "0.1.0".to_owned(),
        };
        let err = bind_and_serve_http(&insecure, Arc::clone(&gate))
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::NonLoopbackAuthRequired { .. }));

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let bind_conflict = McpHttpConfig {
            bind_addr: occupied_addr,
            auth_token: None,
            server_version: "0.1.0".to_owned(),
        };
        let bind_err = bind_and_serve_http(&bind_conflict, gate).await.unwrap_err();
        assert!(matches!(bind_err, McpError::BindFailed { .. }));
        drop(occupied);
    }

    #[tokio::test]
    async fn mcp_sse_closes_and_server_exits_promptly_on_shutdown() {
        let gate: Arc<dyn GateInbound> = Arc::new(SpyGate::new());
        let cfg = McpHttpConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            auth_token: None,
            server_version: "0.2.0".to_owned(),
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let router = build_mcp_router_with_shutdown(&cfg, gate, shutdown_rx.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut stop_rx = shutdown_rx;
        let server = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    if stop_rx.wait_for(|stopped| *stopped).await.is_err() {}
                })
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0_u8; 512];
        let n = client.read(&mut buf).await.unwrap();
        let header = String::from_utf8_lossy(&buf[..n]);
        assert!(
            header.starts_with("HTTP/1.1 200 OK"),
            "unexpected: {header}"
        );

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(500), server)
            .await
            .expect("MCP HTTP server should exit promptly when SSE shutdown fires")
            .unwrap();

        let mut tail = Vec::new();
        let _read_eof = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            client.read_to_end(&mut tail),
        )
        .await
        .expect("MCP SSE client should observe EOF promptly")
        .unwrap();
        assert!(
            tail.is_empty() || tail == b"0\r\n\r\n",
            "unexpected trailing bytes: {tail:?}"
        );
    }
}
