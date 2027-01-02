//! Integration tests for Web UI overview, asset/tag browser, policy read/validate, and audit endpoints.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use ot_mcp_gate_core::domain::circuit_breaker::{
        BreakerState, BreakerStatusSnapshot, MonotonicMillis,
    };
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetHealth, AssetHealthStatus, AssetPolicy, AssetSummary, EndpointUri,
        Policy, PolicyMode, ProtocolScheme, TagAccess, TagPolicy, TagSummary,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::ReadOutcome;
    use ot_mcp_gate_inbound::web_ui::{
        AuditChainStatus, AuditLogQuery, AuditRecordView, AuditTailSnapshot, PolicyYamlCodec,
        WebUiConfig, WebUiEventHub, WebUiServices, build_web_ui_router,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    struct ViewsFakeGate {
        policy: Policy,
        read_error: Mutex<Option<GateError>>,
    }

    impl ViewsFakeGate {
        fn new() -> Self {
            let asset_a = AssetPolicy::from_tags_with_connection(
                Isa95Path::parse("acme/plant1/line1").unwrap(),
                EndpointUri::parse("opcua://plc-1:4840").unwrap(),
                ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::insecure_plaintext(),
                10,
                Some(20),
                250,
                vec![
                    TagPolicy {
                        name: TagName::parse("temp_pv").unwrap(),
                        node: "ns=2;s=TempPV".to_owned(),
                        data_type: DataType::Float64,
                        access: TagAccess::Read,
                        approval: ApprovalMode::None,
                        units: Some("C".to_owned()),
                        bounds: ValueBounds {
                            min: Some(0.0),
                            max: Some(200.0),
                            allowed_values: None,
                            max_string_len: None,
                        },
                        history: false,
                    },
                    TagPolicy {
                        name: TagName::parse("temp_sp").unwrap(),
                        node: "ns=2;s=TempSP".to_owned(),
                        data_type: DataType::Float64,
                        access: TagAccess::Write,
                        approval: ApprovalMode::HitlRequired,
                        units: Some("C".to_owned()),
                        bounds: ValueBounds {
                            min: Some(15.0),
                            max: Some(90.0),
                            allowed_values: None,
                            max_string_len: None,
                        },
                        history: false,
                    },
                ],
            )
            .unwrap();
            let asset_b = AssetPolicy::from_tags_with_connection(
                Isa95Path::parse("beta/site1").unwrap(),
                EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap(),
                ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::insecure_plaintext(),
                2,
                Some(4),
                0,
                vec![TagPolicy {
                    name: TagName::parse("valve_open").unwrap(),
                    node: "coil:0".to_owned(),
                    data_type: DataType::Bool,
                    access: TagAccess::Read,
                    approval: ApprovalMode::None,
                    units: None,
                    bounds: ValueBounds::default(),
                    history: false,
                }],
            )
            .unwrap();
            Self {
                policy: Policy::from_assets(PolicyMode::ReadOnly, Some(32), vec![asset_a, asset_b])
                    .unwrap(),
                read_error: Mutex::new(None),
            }
        }
    }

    impl GateInbound for ViewsFakeGate {
        fn list_assets(
            &self,
            prefix: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            let items = self
                .policy
                .matching_assets(prefix.as_ref())
                .into_iter()
                .map(|asset| {
                    let (ro, rw) = asset.access_counts();
                    AssetSummary {
                        path: asset.path.clone(),
                        scheme: asset.endpoint.scheme(),
                        endpoint: asset.endpoint.clone(),
                        connection_profile: asset.connection.profile.clone(),
                        allow_insecure_plaintext: asset.connection.allow_insecure_plaintext,
                        read_only_tag_count: ro,
                        writable_tag_count: rw,
                        breaker_state: "closed".to_owned(),
                        consecutive_failures: 1,
                        health_status: AssetHealthStatus::Degraded,
                        last_success_at_utc_ms: Some(1_700_000_000_000),
                        healthy: true,
                    }
                })
                .collect();
            Box::pin(async move { Ok(items) })
        }

        fn list_tags(
            &self,
            asset_path: Isa95Path,
        ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            let res = self
                .policy
                .lookup_asset(&asset_path)
                .map(|asset| asset.tags.values().map(TagPolicy::summary).collect());
            Box::pin(async move { res })
        }

        fn read_tag(
            &self,
            request: ReadTagRequest,
        ) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            let injected = self.read_error.lock().unwrap().clone();
            if let Some(err) = injected {
                return Box::pin(async move { Err(err) });
            }
            let res = self
                .policy
                .lookup_tag(&request.asset_path, &request.tag_name)
                .map(|_| ReadOutcome {
                    value: TagValue::float64(42.5).unwrap(),
                    coalesced: true,
                    timestamp_utc_ms: 1_700_000_000_000,
                });
            Box::pin(async move { res })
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
            let pol = self.policy.clone();
            Box::pin(async move { Ok(pol) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            let health = vec![
                AssetHealth {
                    path: Isa95Path::parse("acme/plant1/line1").unwrap(),
                    scheme: ProtocolScheme::Opcua,
                    endpoint: EndpointUri::parse("opcua://plc-1:4840").unwrap(),
                    connection_profile: None,
                    allow_insecure_plaintext: true,
                    max_polls_per_second: 10,
                    burst: 20,
                    coalesce_window_ms: 250,
                    breaker: BreakerStatusSnapshot {
                        state: BreakerState::Closed {
                            consecutive_failures: 1,
                        },
                        failure_threshold: 3,
                        cooldown_duration: Duration::from_secs(30),
                    },
                    read_only_tag_count: 1,
                    writable_tag_count: 1,
                    health_status: AssetHealthStatus::Degraded,
                    last_success_at_utc_ms: Some(1_700_000_000_000),
                    healthy: true,
                },
                AssetHealth {
                    path: Isa95Path::parse("beta/site1").unwrap(),
                    scheme: ProtocolScheme::Modbus,
                    endpoint: EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap(),
                    connection_profile: None,
                    allow_insecure_plaintext: true,
                    max_polls_per_second: 2,
                    burst: 4,
                    coalesce_window_ms: 0,
                    breaker: BreakerStatusSnapshot {
                        state: BreakerState::Open {
                            opened_at: MonotonicMillis::new(100),
                        },
                        failure_threshold: 3,
                        cooldown_duration: Duration::from_secs(30),
                    },
                    read_only_tag_count: 1,
                    writable_tag_count: 0,
                    health_status: AssetHealthStatus::Unhealthy,
                    last_success_at_utc_ms: None,
                    healthy: false,
                },
            ];
            Box::pin(async move { Ok(health) })
        }
    }

    struct ViewsYamlCodec;

    impl PolicyYamlCodec for ViewsYamlCodec {
        fn parse_yaml(&self, raw: &str) -> Result<Policy, GateError> {
            if raw.contains("invalid") {
                return Err(GateError::PolicyInvalid {
                    reason: "writable tag must declare approval: hitl_required".to_owned(),
                });
            }
            Ok(ViewsFakeGate::new().policy)
        }

        fn serialize_yaml(&self, policy: &Policy) -> Result<String, GateError> {
            Ok(format!(
                "default_mode: {}\nmax_read_batch_size: {}\n",
                policy.default_mode, policy.max_read_batch_size
            ))
        }
    }

    struct ViewsAuditQuery {
        chain_verified: Mutex<bool>,
    }

    impl ViewsAuditQuery {
        fn sample_entries() -> Vec<AuditRecordView> {
            vec![
                AuditRecordView {
                    seq: 1,
                    timestamp_utc_ms: 1000,
                    category: "ALLOW".to_owned(),
                    event_type: "read_tag".to_owned(),
                    decision: "ALLOW".to_owned(),
                    target: "acme/plant1/line1/temp_pv".to_owned(),
                    operator_id: None,
                    entry_hash: "aaaa".to_owned(),
                    chain_ok: true,
                    detail: "ok".to_owned(),
                },
                AuditRecordView {
                    seq: 2,
                    timestamp_utc_ms: 2000,
                    category: "HITL".to_owned(),
                    event_type: "hitl_approved".to_owned(),
                    decision: "ALLOW".to_owned(),
                    target: "acme/plant1/line1/temp_sp".to_owned(),
                    operator_id: Some("op-alice".to_owned()),
                    entry_hash: "bbbb".to_owned(),
                    chain_ok: true,
                    detail: "setpoint".to_owned(),
                },
                AuditRecordView {
                    seq: 3,
                    timestamp_utc_ms: 3000,
                    category: "TRIP".to_owned(),
                    event_type: "breaker_opened".to_owned(),
                    decision: "DENY".to_owned(),
                    target: "beta/site1".to_owned(),
                    operator_id: None,
                    entry_hash: "cccc".to_owned(),
                    chain_ok: false,
                    detail: "timeout".to_owned(),
                },
                AuditRecordView {
                    seq: 4,
                    timestamp_utc_ms: 4000,
                    category: "POLICY".to_owned(),
                    event_type: "policy_mode_changed".to_owned(),
                    decision: "ALLOW".to_owned(),
                    target: "global".to_owned(),
                    operator_id: Some("op-bob".to_owned()),
                    entry_hash: "dddd".to_owned(),
                    chain_ok: true,
                    detail: "hitl_writes".to_owned(),
                },
            ]
        }
    }

    impl AuditLogQuery for ViewsAuditQuery {
        fn tail(&self, limit: usize) -> BoxFuture<'_, Result<AuditTailSnapshot, GateError>> {
            let verified = *self.chain_verified.lock().unwrap();
            let all = Self::sample_entries();
            let start = all.len().saturating_sub(limit);
            let entries = all.into_iter().skip(start).collect();
            Box::pin(async move {
                Ok(AuditTailSnapshot {
                    entries,
                    chain: AuditChainStatus {
                        verified,
                        verified_entries: if verified { 4 } else { 2 },
                        last_seq: 4,
                        last_entry_hash: "dddd".to_owned(),
                        failing_seq: if verified { None } else { Some(3) },
                        failing_line: if verified { None } else { Some(3) },
                        error: if verified {
                            None
                        } else {
                            Some("hash mismatch".to_owned())
                        },
                    },
                })
            })
        }

        fn verify_chain(&self) -> BoxFuture<'_, Result<AuditChainStatus, GateError>> {
            let verified = *self.chain_verified.lock().unwrap();
            Box::pin(async move {
                Ok(AuditChainStatus {
                    verified,
                    verified_entries: if verified { 4 } else { 2 },
                    last_seq: 4,
                    last_entry_hash: "dddd".to_owned(),
                    failing_seq: if verified { None } else { Some(3) },
                    failing_line: if verified { None } else { Some(3) },
                    error: if verified {
                        None
                    } else {
                        Some("hash mismatch".to_owned())
                    },
                })
            })
        }
    }

    async fn send_json<S, R>(router: S, req: Request<Full<Bytes>>) -> (StatusCode, Value)
    where
        S: tower::Service<Request<Full<Bytes>>, Response = http::Response<R>>,
        S::Error: std::fmt::Debug,
        R: BodyExt + Unpin,
        R::Error: std::fmt::Debug,
    {
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn overview_assets_and_tags_list_succeed_and_reject_invalid_prefix() {
        let gate = Arc::new(ViewsFakeGate::new());
        let services = WebUiServices {
            gate,
            yaml_codec: Arc::new(ViewsYamlCodec),
            audit_query: Arc::new(ViewsAuditQuery {
                chain_verified: Mutex::new(true),
            }),
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let (overview_status, overview) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/overview")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(overview_status, StatusCode::OK);
        assert_eq!(overview["mode"], "read_only");
        assert_eq!(overview["auth_mode"], "loopback");
        assert_eq!(overview["mcp_tools"].as_array().unwrap().len(), 6);
        assert_eq!(overview["recent_audit"].as_array().unwrap().len(), 3);
        assert_eq!(overview["assets"][0]["breaker_state"], "closed");
        assert_eq!(overview["assets"][0]["consecutive_failures"], 1);
        assert_eq!(overview["assets"][0]["health_status"], "degraded");
        assert_eq!(
            overview["assets"][0]["last_success_at_utc_ms"],
            1_700_000_000_000_u64
        );
        assert_eq!(overview["assets"][0]["healthy"], true);
        assert_eq!(overview["assets"][1]["breaker_state"], "open");
        assert_eq!(overview["assets"][1]["health_status"], "unhealthy");
        assert!(overview["assets"][1]["last_success_at_utc_ms"].is_null());
        assert_eq!(overview["assets"][1]["healthy"], false);

        let (assets_status, assets) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/assets?prefix=acme")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(assets_status, StatusCode::OK);
        assert_eq!(assets["items"].as_array().unwrap().len(), 1);
        assert_eq!(assets["items"][0]["path"], "acme/plant1/line1");
        assert_eq!(assets["items"][0]["health_status"], "degraded");
        assert_eq!(assets["items"][0]["consecutive_failures"], 1);
        assert_eq!(
            assets["items"][0]["last_success_at_utc_ms"],
            1_700_000_000_000_u64
        );
        assert_eq!(assets["items"][0]["healthy"], true);

        let (bad_prefix_status, _) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/assets?prefix=INVALID")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(bad_prefix_status, StatusCode::BAD_REQUEST);

        let (tags_status, tags) = send_json(
            router,
            Request::builder()
                .method("POST")
                .uri("/api/tags/list")
                .header(header::HOST, "127.0.0.1:8787")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"asset_path":"acme/plant1/line1"}"#,
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(tags_status, StatusCode::OK);
        assert_eq!(tags["items"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn read_preview_returns_reading_and_maps_error_statuses() {
        let gate = Arc::new(ViewsFakeGate::new());
        let gate_port: Arc<ViewsFakeGate> = Arc::clone(&gate);
        let services = WebUiServices {
            gate: gate_port,
            yaml_codec: Arc::new(ViewsYamlCodec),
            audit_query: Arc::new(ViewsAuditQuery {
                chain_verified: Mutex::new(true),
            }),
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let (read_status, read_json) = send_json(
            router.clone(),
            Request::builder()
                .method("POST")
                .uri("/api/tags/read")
                .header(header::HOST, "127.0.0.1:8787")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"asset_path":"acme/plant1/line1","tag":"temp_pv"}"#,
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(read_status, StatusCode::OK);
        assert_eq!(read_json["value"], 42.5);
        assert_eq!(read_json["coalesced"], true);
        assert_eq!(read_json["data_type"], "float64");

        for (err, expected) in [
            (
                GateError::RateLimitExceeded {
                    asset: "a/b".to_owned(),
                },
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                GateError::BreakerOpen {
                    asset: "a/b".to_owned(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                GateError::AuditFailed {
                    reason: "disk full".to_owned(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                GateError::UnknownTag {
                    asset: "a/b".to_owned(),
                    tag: "missing".to_owned(),
                },
                StatusCode::NOT_FOUND,
            ),
        ] {
            *gate.read_error.lock().unwrap() = Some(err);
            let (st, body) = send_json(
                router.clone(),
                Request::builder()
                    .method("POST")
                    .uri("/api/tags/read")
                    .header(header::HOST, "127.0.0.1:8787")
                    .header("sec-fetch-site", "same-origin")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from_static(
                        br#"{"asset_path":"acme/plant1/line1","tag":"temp_pv"}"#,
                    )))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, expected);
            assert!(body.get("code").is_some());
        }
    }

    #[tokio::test]
    async fn policy_read_validate_and_audit_filter_and_verify() {
        let audit = Arc::new(ViewsAuditQuery {
            chain_verified: Mutex::new(false),
        });
        let services = WebUiServices {
            gate: Arc::new(ViewsFakeGate::new()),
            yaml_codec: Arc::new(ViewsYamlCodec),
            audit_query: audit,
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let (pol_status, pol_json) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/policy")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(pol_status, StatusCode::OK);
        assert_eq!(pol_json["mode"], "read_only");
        assert_eq!(pol_json["max_read_batch_size"], 32);
        assert_eq!(pol_json["assets"].as_array().unwrap().len(), 2);

        let (ok_val_status, ok_val) = send_json(
            router.clone(),
            Request::builder()
                .method("POST")
                .uri("/api/policy/validate")
                .header(header::HOST, "127.0.0.1:8787")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"yaml":"default_mode: read_only"}"#,
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(ok_val_status, StatusCode::OK);
        assert_eq!(ok_val["valid"], true);
        assert_eq!(ok_val["asset_count"], 2);
        assert_eq!(ok_val["tag_count"], 3);

        let (bad_val_status, bad_val) = send_json(
            router.clone(),
            Request::builder()
                .method("POST")
                .uri("/api/policy/validate")
                .header(header::HOST, "127.0.0.1:8787")
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(br#"{"yaml":"invalid"}"#)))
                .unwrap(),
        )
        .await;
        assert_eq!(bad_val_status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(bad_val["valid"], false);
        assert_eq!(bad_val["code"], "policy_invalid");
        assert_eq!(bad_val["errors"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn audit_filter_search_and_verify_chain() {
        let audit = Arc::new(ViewsAuditQuery {
            chain_verified: Mutex::new(false),
        });
        let services = WebUiServices {
            gate: Arc::new(ViewsFakeGate::new()),
            yaml_codec: Arc::new(ViewsYamlCodec),
            audit_query: audit,
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let (audit_status, audit_json) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/audit?limit=50&category=HITL&q=alice")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(audit_status, StatusCode::OK);
        assert_eq!(audit_json["entries"].as_array().unwrap().len(), 1);
        assert_eq!(audit_json["entries"][0]["operator_id"], "op-alice");
        assert_eq!(audit_json["chain"]["verified"], false);
        assert_eq!(audit_json["chain"]["failing_seq"], 3);

        let (miss_status, miss_json) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/audit?limit=50&category=HITL&q=nonexistent-needle")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(miss_status, StatusCode::OK);
        assert_eq!(miss_json["entries"].as_array().unwrap().len(), 0);

        let (bad_cat_status, _) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/audit?category=UNKNOWN")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(bad_cat_status, StatusCode::BAD_REQUEST);

        let (verify_status, verify_json) = send_json(
            router,
            Request::builder()
                .method("POST")
                .uri("/api/audit/verify")
                .header(header::HOST, "127.0.0.1:8787")
                .header("sec-fetch-site", "same-origin")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(verify_status, StatusCode::OK);
        assert_eq!(verify_json["verified"], false);
        assert_eq!(verify_json["failing_line"], 3);
    }

    #[tokio::test]
    async fn embedded_ui_assets_include_health_status_badges_and_last_ok_markers() {
        let services = WebUiServices {
            gate: Arc::new(ViewsFakeGate::new()),
            yaml_codec: Arc::new(ViewsYamlCodec),
            audit_query: Arc::new(ViewsAuditQuery {
                chain_verified: Mutex::new(true),
            }),
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let router = build_web_ui_router(WebUiConfig::default(), services);

        let fetch_text = |uri: &'static str| {
            let router = router.clone();
            async move {
                let resp = router
                    .oneshot(
                        Request::builder()
                            .uri(uri)
                            .header(header::HOST, "127.0.0.1:8787")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                String::from_utf8(bytes.to_vec()).unwrap()
            }
        };

        let html = fetch_text("/").await;
        assert!(html.contains("<th>HEALTH</th>"));
        assert!(html.contains("selected-asset-health"));
        assert!(html.contains("colspan=\"6\""));

        let js = fetch_text("/app.js").await;
        assert!(js.contains("createHealthBadge"));
        assert!(js.contains("Last OK:"));
        assert!(js.contains("pill-neutral"));

        let css = fetch_text("/app.css").await;
        assert!(css.contains(".pill-neutral"));
        assert!(css.contains(".health-cell"));
    }
}
