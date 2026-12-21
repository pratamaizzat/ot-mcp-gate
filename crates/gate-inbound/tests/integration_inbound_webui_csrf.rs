//! Integration tests for Web UI Host DNS-rebinding, CSRF, and authentication middleware.

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, ClientMetadata, HitlRequest, NewHitlRequest};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        AssetHealth, AssetSummary, Policy, PolicyMode, TagSummary,
    };
    use ot_mcp_gate_core::domain::tag::{TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::ReadOutcome;
    use ot_mcp_gate_inbound::web_ui::{
        AuditChainStatus, AuditLogQuery, AuditTailSnapshot, PolicyYamlCodec, WebUiConfig,
        WebUiEventHub, WebUiServices, build_web_ui_router,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    struct CountingGate {
        mutations: AtomicUsize,
    }

    impl CountingGate {
        fn new() -> Self {
            Self {
                mutations: AtomicUsize::new(0),
            }
        }

        fn mutation_count(&self) -> usize {
            self.mutations.load(Ordering::SeqCst)
        }
    }

    impl GateInbound for CountingGate {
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
                    path: "a/b".to_owned(),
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
            let _ = self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                let mut rec = HitlRequest::new(NewHitlRequest {
                    id: request.approval_id,
                    client: ClientMetadata {
                        client_id: "c".to_owned(),
                    },
                    asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                    tag_name: TagName::parse("sp").unwrap(),
                    node: "sim:sp".to_owned(),
                    proposed_value: TagValue::Bool(true),
                    bounds: ValueBounds::default(),
                    reason: None,
                    created_at_utc_ms: 1,
                    created_at_mono: MonotonicMillis::new(1),
                    expires_at_utc_ms: 100_000,
                    expires_at_mono: MonotonicMillis::new(100_000),
                });
                rec.approve(
                    request.operator_id,
                    request.note,
                    MonotonicMillis::new(2),
                    2,
                )?;
                Ok(rec)
            })
        }

        fn reject_write(
            &self,
            request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            let _ = self.mutations.fetch_add(1, Ordering::SeqCst);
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
            let _ = self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(request.policy) })
        }

        fn set_policy_mode(
            &self,
            request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            let _ = self.mutations.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(request.mode) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    struct DummyCodec;

    impl PolicyYamlCodec for DummyCodec {
        fn parse_yaml(&self, _raw: &str) -> Result<Policy, GateError> {
            Ok(Policy::default())
        }

        fn serialize_yaml(&self, _policy: &Policy) -> Result<String, GateError> {
            Ok("default_mode: read_only\n".to_owned())
        }
    }

    struct DummyAudit;

    impl AuditLogQuery for DummyAudit {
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

    fn services_with(gate: Arc<CountingGate>) -> WebUiServices {
        WebUiServices {
            gate,
            yaml_codec: Arc::new(DummyCodec),
            audit_query: Arc::new(DummyAudit),
            event_hub: Arc::new(WebUiEventHub::default()),
        }
    }

    async fn response_json<B>(resp: Response<B>) -> (StatusCode, Value)
    where
        B: BodyExt,
        B::Error: std::fmt::Debug,
    {
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn host_guard_blocks_dns_rebinding_across_all_routes_and_allows_loopback_aliases() {
        let gate = Arc::new(CountingGate::new());
        let router = build_web_ui_router(WebUiConfig::default(), services_with(gate));

        for route in ["/", "/app.css", "/app.js", "/api/overview", "/missing"] {
            let missing = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(route)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let (st, body) = response_json(missing).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "route={route}");
            assert_eq!(body["code"], "invalid_host");

            let foreign = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(route)
                        .header(header::HOST, "attacker.evil:8787")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(foreign.status(), StatusCode::FORBIDDEN, "route={route}");

            let wrong_port = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(route)
                        .header(header::HOST, "127.0.0.1:9999")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(wrong_port.status(), StatusCode::FORBIDDEN, "route={route}");
        }

        let dup_host = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_host.status(), StatusCode::FORBIDDEN);

        for alias in ["127.0.0.1:8787", "localhost:8787", "[::1]:8787"] {
            let ok = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/overview")
                        .header(header::HOST, alias)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK, "alias={alias}");
        }
    }

    #[tokio::test]
    async fn csrf_guard_blocks_cross_site_and_missing_headers_before_gate_mutations() {
        let gate = Arc::new(CountingGate::new());
        let router = build_web_ui_router(WebUiConfig::default(), services_with(Arc::clone(&gate)));

        let missing_both = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, json) = response_json(missing_both).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert_eq!(json["code"], "csrf_rejected");

        let cross_site = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/api/policy")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "cross-site")
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"yaml":"default_mode: read_only","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        let same_site = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/approvals/req-1/approve")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-site")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(same_site.status(), StatusCode::FORBIDDEN);

        let foreign_origin = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, "http://evil.example:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(foreign_origin.status(), StatusCode::FORBIDDEN);

        let spoofed = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::ORIGIN, "http://evil.example:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(spoofed.status(), StatusCode::FORBIDDEN);
        assert_eq!(gate.mutation_count(), 0);
    }

    #[tokio::test]
    async fn csrf_guard_blocks_login_patch_and_delete_without_headers() {
        let gate = Arc::new(CountingGate::new());
        let router = build_web_ui_router(WebUiConfig::default(), services_with(Arc::clone(&gate)));

        let login_no_csrf = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"token":"any"}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login_no_csrf.status(), StatusCode::FORBIDDEN);

        let patch_no_csrf = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/policy")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(patch_no_csrf.status(), StatusCode::FORBIDDEN);

        let delete_no_csrf = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/api/policy")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete_no_csrf.status(), StatusCode::FORBIDDEN);

        assert_eq!(gate.mutation_count(), 0);
    }

    #[tokio::test]
    async fn csrf_guard_allows_matching_http_and_https_origin_headers() {
        let gate = Arc::new(CountingGate::new());
        let router = build_web_ui_router(WebUiConfig::default(), services_with(Arc::clone(&gate)));

        let origin_ok = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, "http://127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(origin_ok.status(), StatusCode::OK);

        let https_origin_ok = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::ORIGIN, "https://127.0.0.1:8787")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"read_only","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(https_origin_ok.status(), StatusCode::OK);
        assert_eq!(gate.mutation_count(), 2);
    }

    #[tokio::test]
    async fn token_auth_protects_api_while_keeping_static_gate_and_session_exchange_working() {
        let gate = Arc::new(CountingGate::new());
        let cfg = WebUiConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 8787),
            auth_token: Some("  top-secret-token  ".to_owned()),
            ..WebUiConfig::default()
        };
        let router = build_web_ui_router(cfg, services_with(gate));

        for static_path in ["/", "/app.css", "/app.js"] {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(static_path)
                        .header(header::HOST, "192.0.2.10:8787")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "static={static_path}");
        }

        let unauth_overview = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::HOST, "192.0.2.10:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let (st, json) = response_json(unauth_overview).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_eq!(json["code"], "unauthorized");

        let bad_bearer = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_bearer.status(), StatusCode::UNAUTHORIZED);

        let bad_login = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"token":"nope"}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);

        let missing_login_token = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_login_token.status(), StatusCode::UNAUTHORIZED);

        let bad_json_login = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(b"{broken")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_json_login.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn token_auth_exchanges_session_cookie_and_accepts_bearer_token() {
        let gate = Arc::new(CountingGate::new());
        let cfg = WebUiConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 8787),
            auth_token: Some("  top-secret-token  ".to_owned()),
            ..WebUiConfig::default()
        };
        let router = build_web_ui_router(cfg, services_with(gate));

        let good_login = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"token":"top-secret-token"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(good_login.status(), StatusCode::OK);
        let set_cookie = good_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(set_cookie.starts_with("ot_mcp_gate_session="));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Path=/"));

        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
        let (cookie_st, cookie_overview) = response_json(
            router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/overview")
                        .header(header::HOST, "192.0.2.10:8787")
                        .header(header::COOKIE, cookie_pair)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(cookie_st, StatusCode::OK);
        assert_eq!(cookie_overview["auth_mode"], "token_verified");

        let bearer_ok = router
            .oneshot(
                Request::builder()
                    .uri("/api/overview")
                    .header(header::HOST, "192.0.2.10:8787")
                    .header(header::AUTHORIZATION, "Bearer top-secret-token")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bearer_ok.status(), StatusCode::OK);
    }
}
