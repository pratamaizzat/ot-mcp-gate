//! Integration tests for Web UI Server-Sent Events (`/api/events`) and live updates.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http::{Request, StatusCode, header};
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
        WebUiEventHub, WebUiServices, WebUiSseEvent, build_web_ui_router,
    };
    use tower::ServiceExt;

    struct SseFakeGate {
        policy: Mutex<Policy>,
    }

    impl SseFakeGate {
        fn new() -> Self {
            Self {
                policy: Mutex::new(Policy::default()),
            }
        }
    }

    impl GateInbound for SseFakeGate {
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
            Box::pin(async move {
                let mut rec = sample_hitl(request.approval_id.as_str());
                rec.approve(
                    request.operator_id,
                    request.note,
                    MonotonicMillis::new(2),
                    2_000,
                )?;
                Ok(rec)
            })
        }

        fn reject_write(
            &self,
            request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                let mut rec = sample_hitl(request.approval_id.as_str());
                rec.reject(
                    request.operator_id,
                    request.reason,
                    MonotonicMillis::new(2),
                    2_000,
                )?;
                Ok(rec)
            })
        }

        fn update_policy(
            &self,
            request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            let mut guard = self.policy.lock().unwrap();
            *guard = request.policy.clone();
            drop(guard);
            Box::pin(async move { Ok(request.policy) })
        }

        fn set_policy_mode(
            &self,
            request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            let mut guard = self.policy.lock().unwrap();
            guard.default_mode = request.mode;
            drop(guard);
            Box::pin(async move { Ok(request.mode) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            let pol = self.policy.lock().unwrap().clone();
            Box::pin(async move { Ok(pol) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    struct FakeCodec;

    impl PolicyYamlCodec for FakeCodec {
        fn parse_yaml(&self, _raw: &str) -> Result<Policy, GateError> {
            Ok(Policy {
                default_mode: PolicyMode::HitlWrites,
                ..Policy::default()
            })
        }

        fn serialize_yaml(&self, policy: &Policy) -> Result<String, GateError> {
            Ok(format!(
                "default_mode: {}\nassets: []\n",
                policy.default_mode
            ))
        }
    }

    struct FakeAudit;

    impl AuditLogQuery for FakeAudit {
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

    fn sample_hitl(id: &str) -> HitlRequest {
        HitlRequest::new(NewHitlRequest {
            id: ApprovalId::new(id),
            client: ClientMetadata {
                client_id: "agent-1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_temp").unwrap(),
            node: "sim:sp_temp".to_owned(),
            proposed_value: TagValue::float64(68.5).unwrap(),
            bounds: ValueBounds::default(),
            reason: Some("test".to_owned()),
            created_at_utc_ms: 1_000,
            created_at_mono: MonotonicMillis::new(1),
            expires_at_utc_ms: 121_000,
            expires_at_mono: MonotonicMillis::new(121_000),
        })
    }

    async fn read_sse_chunk<B>(body: &mut B, expected_substrings: &[&str]) -> String
    where
        B: BodyExt<Data = Bytes> + Unpin,
        B::Error: std::fmt::Debug,
    {
        let mut collected = String::new();
        for _ in 0..16 {
            let frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
                .await
                .expect("SSE frame timed out")
                .expect("SSE stream ended unexpectedly")
                .expect("SSE frame error");
            if let Ok(bytes) = frame.into_data() {
                collected.push_str(std::str::from_utf8(&bytes).unwrap());
                if expected_substrings
                    .iter()
                    .all(|needle| collected.contains(needle))
                {
                    return collected;
                }
            }
        }
        panic!("did not observe expected SSE substrings {expected_substrings:?} in: {collected}");
    }

    #[tokio::test]
    async fn sse_streams_all_five_event_types_and_mutation_notifications() {
        let hub = Arc::new(WebUiEventHub::default());
        let services = WebUiServices {
            gate: Arc::new(SseFakeGate::new()),
            yaml_codec: Arc::new(FakeCodec),
            audit_query: Arc::new(FakeAudit),
            event_hub: Arc::clone(&hub),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let sse_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/events")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        assert!(
            sse_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.starts_with("text/event-stream"))
        );

        let mut body = sse_resp.into_body();
        hub.publish(WebUiSseEvent::HitlRequested(
            "{\"approval_id\":\"req-1\"}".to_owned(),
        ));
        hub.publish(WebUiSseEvent::HitlStateChanged(
            "{\"approval_id\":\"req-1\",\"state\":\"executed\"}".to_owned(),
        ));
        hub.publish(WebUiSseEvent::BreakerStateChanged(
            "{\"asset\":\"acme/plant1\",\"state\":\"open\"}".to_owned(),
        ));
        hub.publish(WebUiSseEvent::PolicyModeChanged(
            "{\"mode\":\"hitl_writes\"}".to_owned(),
        ));
        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":42}".to_owned()));

        let chunk = read_sse_chunk(
            &mut body,
            &[
                "event: hitl_requested",
                "event: hitl_state_changed",
                "event: breaker_state_changed",
                "event: policy_mode_changed",
                "event: audit_recorded",
                "\"seq\":42",
            ],
        )
        .await;
        assert!(chunk.contains("req-1"));

        let approve_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/approvals/req-2/approve")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"operator_id":"lead-1","note":"verified"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_resp.status(), StatusCode::OK);

        let mode_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/policy/mode")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mode_resp.status(), StatusCode::OK);

        let follow_up = read_sse_chunk(
            &mut body,
            &[
                "event: hitl_state_changed",
                "\"approval_id\":\"req-2\"",
                "event: policy_mode_changed",
                "\"mode\":\"hitl_writes\"",
            ],
        )
        .await;
        assert!(follow_up.contains("\"state\":\"approved\""));
    }

    #[tokio::test]
    async fn sse_requires_auth_when_token_configured_and_allows_bearer_or_cookie() {
        let hub = Arc::new(WebUiEventHub::default());
        let cfg = WebUiConfig {
            auth_token: Some("operator-secret".to_owned()),
            ..WebUiConfig::default()
        };
        let services = WebUiServices {
            gate: Arc::new(SseFakeGate::new()),
            yaml_codec: Arc::new(FakeCodec),
            audit_query: Arc::new(FakeAudit),
            event_hub: Arc::clone(&hub),
        };
        let router = build_web_ui_router(cfg, services);

        let unauth = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/events")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let bytes = unauth.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!text.contains("event:"));
        assert!(!text.contains("data:"));

        let auth_bearer = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/events")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::AUTHORIZATION, "Bearer operator-secret")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_bearer.status(), StatusCode::OK);
        let mut bearer_body = auth_bearer.into_body();
        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":99}".to_owned()));
        let chunk =
            read_sse_chunk(&mut bearer_body, &["event: audit_recorded", "\"seq\":99"]).await;
        assert!(chunk.contains("99"));

        let login = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/auth/session")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"token":"operator-secret"}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::OK);
        let cookie_pair = login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let auth_cookie = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/events")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header(header::COOKIE, cookie_pair)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_cookie.status(), StatusCode::OK);

        let wrong_method_login = router
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/auth/session")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_method_login.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn sse_http_stream_reaches_eof_promptly_when_event_hub_closes() {
        let hub = Arc::new(WebUiEventHub::default());
        let services = WebUiServices {
            gate: Arc::new(SseFakeGate::new()),
            yaml_codec: Arc::new(FakeCodec),
            audit_query: Arc::new(FakeAudit),
            event_hub: Arc::clone(&hub),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let response = router
            .oneshot(
                Request::builder()
                    .uri("/api/events")
                    .header(header::HOST, "127.0.0.1:8787")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":7}".to_owned()));
        let chunk = read_sse_chunk(&mut body, &["event: audit_recorded", "\"seq\":7"]).await;
        assert!(chunk.contains('7'));

        hub.close();
        let eof = tokio::time::timeout(std::time::Duration::from_millis(250), body.frame())
            .await
            .expect("SSE response body should reach EOF promptly after hub.close()");
        assert!(eof.is_none());
    }
}
