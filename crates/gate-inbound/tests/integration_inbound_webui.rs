//! Integration tests for embedded Web UI static assets and listener startup guards.

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;

    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Empty};
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        AssetHealth, AssetSummary, Policy, PolicyMode, TagSummary,
    };
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::ReadOutcome;
    use ot_mcp_gate_inbound::web_ui::{
        AuditChainStatus, AuditLogQuery, AuditTailSnapshot, PolicyYamlCodec, WebUiConfig,
        WebUiError, WebUiEventHub, WebUiServices, bind_and_serve, build_web_ui_router,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    struct StubGate;

    impl GateInbound for StubGate {
        fn list_assets(
            &self,
            _prefix: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn list_tags(
            &self,
            _asset_path: Isa95Path,
        ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_tag(
            &self,
            _request: ReadTagRequest,
        ) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            Box::pin(async {
                Err(GateError::UnknownAsset {
                    path: "none/none".to_owned(),
                })
            })
        }

        fn read_tags(
            &self,
            _request: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn write_tag(
            &self,
            _request: WriteTagRequest,
        ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }

        fn get_approval_status(
            &self,
            approval_id: ApprovalId,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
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
            request: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: request.approval_id.as_str().to_owned(),
                })
            })
        }

        fn reject_write(
            &self,
            request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: request.approval_id.as_str().to_owned(),
                })
            })
        }

        fn update_policy(
            &self,
            request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async move { Ok(request.policy) })
        }

        fn set_policy_mode(
            &self,
            request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            Box::pin(async move { Ok(request.mode) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    struct StubYamlCodec;

    impl PolicyYamlCodec for StubYamlCodec {
        fn parse_yaml(&self, _raw: &str) -> Result<Policy, GateError> {
            Ok(Policy::default())
        }

        fn serialize_yaml(&self, _policy: &Policy) -> Result<String, GateError> {
            Ok("default_mode: read_only\nassets: []\n".to_owned())
        }
    }

    struct StubAuditQuery;

    impl AuditLogQuery for StubAuditQuery {
        fn tail(&self, _limit: usize) -> BoxFuture<'_, Result<AuditTailSnapshot, GateError>> {
            Box::pin(async {
                Ok(AuditTailSnapshot {
                    entries: Vec::new(),
                    chain: AuditChainStatus {
                        verified: true,
                        verified_entries: 0,
                        last_seq: 0,
                        last_entry_hash: "0".repeat(64),
                        failing_seq: None,
                        failing_line: None,
                        error: None,
                    },
                })
            })
        }

        fn verify_chain(&self) -> BoxFuture<'_, Result<AuditChainStatus, GateError>> {
            Box::pin(async {
                Ok(AuditChainStatus {
                    verified: true,
                    verified_entries: 0,
                    last_seq: 0,
                    last_entry_hash: "0".repeat(64),
                    failing_seq: None,
                    failing_line: None,
                    error: None,
                })
            })
        }
    }

    fn stub_services() -> WebUiServices {
        WebUiServices {
            gate: Arc::new(StubGate),
            yaml_codec: Arc::new(StubYamlCodec),
            audit_query: Arc::new(StubAuditQuery),
            event_hub: Arc::new(WebUiEventHub::default()),
        }
    }

    fn get_req(path: &str, host: &str) -> Request<Empty<Bytes>> {
        Request::builder()
            .method("GET")
            .uri(path)
            .header(header::HOST, host)
            .body(Empty::new())
            .unwrap()
    }

    #[tokio::test]
    async fn serves_strictly_three_offline_assets_with_exact_mime_types() {
        let router = build_web_ui_router(WebUiConfig::default(), stub_services());

        for (path, expected_mime) in [
            ("/", "text/html; charset=utf-8"),
            ("/app.css", "text/css; charset=utf-8"),
            ("/app.js", "application/javascript; charset=utf-8"),
        ] {
            let resp = router
                .clone()
                .oneshot(get_req(path, "127.0.0.1:8787"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_mime),
                "path={path}"
            );
            assert_eq!(
                resp.headers()
                    .get(header::X_CONTENT_TYPE_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert_eq!(
                resp.headers()
                    .get(header::X_FRAME_OPTIONS)
                    .and_then(|v| v.to_str().ok()),
                Some("DENY")
            );
            assert_eq!(
                resp.headers()
                    .get(header::REFERRER_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );

            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            assert!(!text.is_empty(), "asset {path} must not be empty");
            assert!(
                !text.contains("http://") && !text.contains("https://"),
                "asset {path} must not reference external URLs"
            );
            if path == "/" {
                assert!(text.contains("NON-SIS / NON-SIL BOUNDARY"));
                for heading in [
                    "Overview &amp; PLC Health",
                    "HITL Approval Queue",
                    "ISA-95 Asset &amp; Tag Browser",
                    "Policy Controls",
                    "Live Audit Log Viewer",
                ] {
                    assert!(text.contains(heading), "missing view heading: {heading}");
                }
            }
        }
    }

    #[tokio::test]
    async fn returns_strict_404_for_unknown_asset_paths() {
        let router = build_web_ui_router(WebUiConfig::default(), stub_services());
        for missing in ["/nonexistent.js", "/assets/extra.txt", "/favicon.ico"] {
            let resp = router
                .clone()
                .oneshot(get_req(missing, "127.0.0.1:8787"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "path={missing}");
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(json["code"], "not_found");
        }
    }

    #[tokio::test]
    async fn bind_and_serve_refuses_non_loopback_without_token_before_binding() {
        for addr in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8787),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        ] {
            let cfg = WebUiConfig {
                bind_addr: addr,
                auth_token: None,
                ..WebUiConfig::default()
            };
            assert!(matches!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    bind_and_serve(cfg, stub_services()),
                )
                .await
                .expect("non-loopback bind without token must fail immediately"),
                Err(WebUiError::NonLoopbackAuthRequired)
            ));

            let blank_cfg = WebUiConfig {
                bind_addr: addr,
                auth_token: Some("   ".to_owned()),
                ..WebUiConfig::default()
            };
            assert!(matches!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    bind_and_serve(blank_cfg, stub_services()),
                )
                .await
                .expect("non-loopback bind with blank token must fail immediately"),
                Err(WebUiError::NonLoopbackAuthRequired)
            ));
        }
    }

    #[tokio::test]
    async fn bind_and_serve_accepts_loopback_http_and_locks_ephemeral_port() {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = WebUiConfig {
            bind_addr: addr,
            ..WebUiConfig::default()
        };
        let handle = tokio::spawn(async move { bind_and_serve(cfg, stub_services()).await });

        let mut stream = None;
        for _ in 0..40 {
            if let Ok(conn) = tokio::net::TcpStream::connect(addr).await {
                stream = Some(conn);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        let mut conn = stream.expect("server must accept loopback connection");
        let raw_req =
            format!("GET /api/overview HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        conn.write_all(raw_req.as_bytes()).await.unwrap();

        let mut buf = String::new();
        conn.read_to_string(&mut buf).await.unwrap();
        assert!(buf.starts_with("HTTP/1.1 200 OK"), "got: {buf}");
        assert!(buf.contains("\"auth_mode\":\"loopback\""));
        assert!(buf.contains(&format!("\"ui_bind\":\"{addr}\"")));

        let mut bad_host_conn = tokio::net::TcpStream::connect(addr).await.unwrap();
        let bad_req = "GET / HTTP/1.1\r\nHost: evil.example:8787\r\nConnection: close\r\n\r\n";
        bad_host_conn.write_all(bad_req.as_bytes()).await.unwrap();
        let mut bad_buf = String::new();
        bad_host_conn.read_to_string(&mut bad_buf).await.unwrap();
        assert!(
            bad_buf.starts_with("HTTP/1.1 403 Forbidden"),
            "got: {bad_buf}"
        );

        handle.abort();
    }

    #[tokio::test]
    async fn bind_and_serve_reports_bind_failed_on_occupied_port_and_services_debug() {
        let services = stub_services();
        assert!(format!("{services:?}").contains("WebUiServices"));

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = occupied.local_addr().unwrap();
        let cfg = WebUiConfig {
            bind_addr: addr,
            ..WebUiConfig::default()
        };
        assert!(matches!(
            bind_and_serve(cfg, services).await,
            Err(WebUiError::BindFailed { .. })
        ));
    }
}
