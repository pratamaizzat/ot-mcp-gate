//! Integration tests for mandatory operator sign-off across HITL and policy mutation endpoints.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, ClientMetadata, HitlRequest, NewHitlRequest};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetHealth, AssetPolicy, AssetSummary, EndpointUri, Policy, PolicyMode,
        TagAccess, TagPolicy, TagSummary,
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
        AuditChainStatus, AuditLogQuery, AuditTailSnapshot, PolicyYamlCodec, WebUiConfig,
        WebUiEventHub, WebUiServices, build_web_ui_router,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    struct SignoffFakeGate {
        approvals: Mutex<BTreeMap<String, HitlRequest>>,
        policy: Mutex<Policy>,
        injected_approve_err: Mutex<Option<GateError>>,
        injected_policy_err: Mutex<Option<GateError>>,
        gate_calls: Mutex<usize>,
    }

    impl SignoffFakeGate {
        fn new() -> Self {
            let mut approvals = BTreeMap::new();
            let req = HitlRequest::new(NewHitlRequest {
                id: ApprovalId::new("req-100"),
                client: ClientMetadata {
                    client_id: "planner-agent".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("sp_temp").unwrap(),
                node: "ns=2;s=SP".to_owned(),
                proposed_value: TagValue::float64(72.0).unwrap(),
                bounds: ValueBounds {
                    min: Some(20.0),
                    max: Some(80.0),
                    allowed_values: None,
                    max_string_len: None,
                },
                reason: Some("batch start".to_owned()),
                created_at_utc_ms: 10_000,
                created_at_mono: MonotonicMillis::new(10),
                expires_at_utc_ms: 130_000,
                expires_at_mono: MonotonicMillis::new(130),
            });
            drop(approvals.insert("req-100".to_owned(), req));
            let mut req_reject = HitlRequest::new(NewHitlRequest {
                id: ApprovalId::new("req-200"),
                client: ClientMetadata {
                    client_id: "planner-agent".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("sp_temp").unwrap(),
                node: "ns=2;s=SP".to_owned(),
                proposed_value: TagValue::float64(79.0).unwrap(),
                bounds: ValueBounds::default(),
                reason: None,
                created_at_utc_ms: 11_000,
                created_at_mono: MonotonicMillis::new(11),
                expires_at_utc_ms: 131_000,
                expires_at_mono: MonotonicMillis::new(131),
            });
            req_reject
                .mark_failed("precheck".to_owned(), 12_000)
                .unwrap();
            drop(approvals.insert("req-200".to_owned(), req_reject));

            Self {
                approvals: Mutex::new(approvals),
                policy: Mutex::new(Policy::default()),
                injected_approve_err: Mutex::new(None),
                injected_policy_err: Mutex::new(None),
                gate_calls: Mutex::new(0),
            }
        }

        fn calls(&self) -> usize {
            *self.gate_calls.lock().unwrap()
        }
    }

    impl GateInbound for SignoffFakeGate {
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
            let res = self
                .approvals
                .lock()
                .unwrap()
                .get(approval_id.as_str())
                .cloned()
                .ok_or_else(|| GateError::ApprovalNotFound {
                    approval_id: approval_id.as_str().to_owned(),
                });
            Box::pin(async move { res })
        }

        fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>> {
            let items = self
                .approvals
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.state.as_str() == "pending")
                .cloned()
                .collect();
            Box::pin(async move { Ok(items) })
        }

        fn approve_write(
            &self,
            request: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            let mut count = self.gate_calls.lock().unwrap();
            *count = count.saturating_add(1);
            drop(count);
            let injected = self.injected_approve_err.lock().unwrap().take();
            if let Some(err) = injected {
                return Box::pin(async move { Err(err) });
            }
            let res = (|| {
                let mut map = self.approvals.lock().unwrap();
                let rec = map.get_mut(request.approval_id.as_str()).ok_or_else(|| {
                    GateError::ApprovalNotFound {
                        approval_id: request.approval_id.as_str().to_owned(),
                    }
                })?;
                rec.approve(
                    request.operator_id,
                    request.note,
                    MonotonicMillis::new(20),
                    20_000,
                )?;
                rec.mark_executed(20_100)?;
                Ok(rec.clone())
            })();
            Box::pin(async move { res })
        }

        fn reject_write(
            &self,
            request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            let mut count = self.gate_calls.lock().unwrap();
            *count = count.saturating_add(1);
            drop(count);
            let res = (|| {
                let mut map = self.approvals.lock().unwrap();
                let rec = map.get_mut(request.approval_id.as_str()).ok_or_else(|| {
                    GateError::ApprovalNotFound {
                        approval_id: request.approval_id.as_str().to_owned(),
                    }
                })?;
                rec.reject(
                    request.operator_id,
                    request.reason,
                    MonotonicMillis::new(20),
                    20_000,
                )?;
                Ok(rec.clone())
            })();
            Box::pin(async move { res })
        }

        fn update_policy(
            &self,
            request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            let mut count = self.gate_calls.lock().unwrap();
            *count = count.saturating_add(1);
            drop(count);
            let injected = self.injected_policy_err.lock().unwrap().take();
            if let Some(err) = injected {
                return Box::pin(async move { Err(err) });
            }
            *self.policy.lock().unwrap() = request.policy.clone();
            Box::pin(async move { Ok(request.policy) })
        }

        fn set_policy_mode(
            &self,
            request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            let mut count = self.gate_calls.lock().unwrap();
            *count = count.saturating_add(1);
            drop(count);
            self.policy.lock().unwrap().default_mode = request.mode;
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

    struct SignoffCodec;

    impl PolicyYamlCodec for SignoffCodec {
        fn parse_yaml(&self, raw: &str) -> Result<Policy, GateError> {
            if raw.contains("bad") {
                return Err(GateError::PolicyInvalid {
                    reason: "bad yaml".to_owned(),
                });
            }
            let asset = AssetPolicy::from_tags(
                Isa95Path::parse("acme/plant1")?,
                EndpointUri::parse("sim://demo")?,
                5,
                None,
                0,
                vec![TagPolicy {
                    name: TagName::parse("sp")?,
                    node: "sim:sp".to_owned(),
                    data_type: DataType::Float64,
                    access: TagAccess::Write,
                    approval: ApprovalMode::HitlRequired,
                    units: Some("C".to_owned()),
                    bounds: ValueBounds::default(),
                    history: false,
                }],
            )?;
            Policy::from_assets(PolicyMode::HitlWrites, Some(16), vec![asset])
        }

        fn serialize_yaml(&self, policy: &Policy) -> Result<String, GateError> {
            Ok(format!(
                "default_mode: {}\nassets: {}\n",
                policy.default_mode,
                policy.assets.len()
            ))
        }
    }

    struct SignoffAudit;

    impl AuditLogQuery for SignoffAudit {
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

    fn post_same_origin(uri: &str, body: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8787")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
            .unwrap()
    }

    fn put_same_origin(uri: &str, body: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method("PUT")
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8787")
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
            .unwrap()
    }

    async fn send_json<S, R>(router: S, req: Request<Full<Bytes>>) -> (StatusCode, Value)
    where
        S: tower::Service<Request<Full<Bytes>>, Response = Response<R>>,
        S::Error: std::fmt::Debug,
        R: BodyExt,
        R::Error: std::fmt::Debug,
    {
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn mutating_endpoints_reject_missing_empty_and_whitespace_operator_id() {
        let gate = Arc::new(SignoffFakeGate::new());
        let gate_port: Arc<SignoffFakeGate> = Arc::clone(&gate);
        let router = build_web_ui_router(
            WebUiConfig::default(),
            WebUiServices {
                gate: gate_port,
                yaml_codec: Arc::new(SignoffCodec),
                audit_query: Arc::new(SignoffAudit),
                event_hub: Arc::new(WebUiEventHub::default()),
            },
        );

        for body in ["{}", r#"{"operator_id":""}"#, r#"{"operator_id":"  \t\n"}"#] {
            let (approve_st, json) = send_json(
                router.clone(),
                post_same_origin("/api/approvals/req-100/approve", body),
            )
            .await;
            assert_eq!(approve_st, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(json["code"], "invalid_operator_id");

            let (reject_st, _) = send_json(
                router.clone(),
                post_same_origin("/api/approvals/req-100/reject", body),
            )
            .await;
            assert_eq!(reject_st, StatusCode::UNPROCESSABLE_ENTITY);
        }

        for body in [
            r#"{"mode":"hitl_writes"}"#,
            r#"{"mode":"hitl_writes","operator_id":""}"#,
            r#"{"mode":"hitl_writes","operator_id":"   "}"#,
            r#"{"mode":"invalid","operator_id":"op-1"}"#,
        ] {
            let (st, _) =
                send_json(router.clone(), post_same_origin("/api/policy/mode", body)).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        }

        for body in [
            r#"{"yaml":"valid"}"#,
            r#"{"yaml":"valid","operator_id":"   "}"#,
            r#"{"yaml":"bad","operator_id":"op-1"}"#,
        ] {
            let (st, _) = send_json(router.clone(), put_same_origin("/api/policy", body)).await;
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        }

        assert_eq!(gate.calls(), 0);
    }

    #[tokio::test]
    async fn approval_lifecycle_maps_errors_and_executes_valid_signoff() {
        let gate = Arc::new(SignoffFakeGate::new());
        let gate_port: Arc<SignoffFakeGate> = Arc::clone(&gate);
        let router = build_web_ui_router(
            WebUiConfig::default(),
            WebUiServices {
                gate: gate_port,
                yaml_codec: Arc::new(SignoffCodec),
                audit_query: Arc::new(SignoffAudit),
                event_hub: Arc::new(WebUiEventHub::default()),
            },
        );

        let (list_st, list_json) = send_json(
            router.clone(),
            Request::builder()
                .uri("/api/approvals")
                .header(header::HOST, "127.0.0.1:8787")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await;
        assert_eq!(list_st, StatusCode::OK);
        assert_eq!(list_json["items"].as_array().unwrap().len(), 1);
        assert_eq!(list_json["items"][0]["approval_id"], "req-100");
        assert_eq!(list_json["items"][0]["bounds"]["min"], 20.0);

        for (err, expected) in [
            (
                GateError::ApprovalExpired {
                    approval_id: "req-100".to_owned(),
                },
                StatusCode::GONE,
            ),
            (GateError::ReadOnlyMode, StatusCode::FORBIDDEN),
            (
                GateError::BreakerOpen {
                    asset: "acme/plant1".to_owned(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                GateError::AuditFailed {
                    reason: "disk".to_owned(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            *gate.injected_approve_err.lock().unwrap() = Some(err);
            let (st, _) = send_json(
                router.clone(),
                post_same_origin(
                    "/api/approvals/req-100/approve",
                    r#"{"operator_id":"lead-1"}"#,
                ),
            )
            .await;
            assert_eq!(st, expected);
        }

        let (ok_st, ok_json) = send_json(
            router.clone(),
            post_same_origin(
                "/api/approvals/req-100/approve",
                r#"{"operator_id":"lead-1","note":"safe"}"#,
            ),
        )
        .await;
        assert_eq!(ok_st, StatusCode::OK);
        assert_eq!(ok_json["state"], "executed");
        assert_eq!(ok_json["operator_id"], "lead-1");
        assert_eq!(ok_json["decision_note"], "safe");

        let (conflict_st, _) = send_json(
            router.clone(),
            post_same_origin(
                "/api/approvals/req-100/approve",
                r#"{"operator_id":"lead-1"}"#,
            ),
        )
        .await;
        assert_eq!(conflict_st, StatusCode::CONFLICT);

        let (not_found_st, _) = send_json(
            router,
            post_same_origin(
                "/api/approvals/missing/reject",
                r#"{"operator_id":"lead-1"}"#,
            ),
        )
        .await;
        assert_eq!(not_found_st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn policy_mode_and_put_require_signoff_and_propagate_store_errors() {
        let gate = Arc::new(SignoffFakeGate::new());
        let gate_port: Arc<SignoffFakeGate> = Arc::clone(&gate);
        let router = build_web_ui_router(
            WebUiConfig::default(),
            WebUiServices {
                gate: gate_port,
                yaml_codec: Arc::new(SignoffCodec),
                audit_query: Arc::new(SignoffAudit),
                event_hub: Arc::new(WebUiEventHub::default()),
            },
        );

        let (mode_st, mode_json) = send_json(
            router.clone(),
            post_same_origin(
                "/api/policy/mode",
                r#"{"mode":"hitl_writes","operator_id":"lead-1"}"#,
            ),
        )
        .await;
        assert_eq!(mode_st, StatusCode::OK);
        assert_eq!(mode_json["mode"], "hitl_writes");

        *gate.injected_policy_err.lock().unwrap() = Some(GateError::PolicyStoreError {
            reason: "readonly fs".to_owned(),
        });
        let (store_err_st, _) = send_json(
            router.clone(),
            put_same_origin("/api/policy", r#"{"yaml":"valid","operator_id":"lead-1"}"#),
        )
        .await;
        assert_eq!(store_err_st, StatusCode::INTERNAL_SERVER_ERROR);

        let (put_st, put_json) = send_json(
            router.clone(),
            put_same_origin("/api/policy", r#"{"yaml":"valid","operator_id":"lead-1"}"#),
        )
        .await;
        assert_eq!(put_st, StatusCode::OK);
        assert_eq!(put_json["mode"], "hitl_writes");
        assert_eq!(put_json["asset_count"], 1);

        let (bad_id_st, _) = send_json(
            router.clone(),
            post_same_origin("/api/approvals/%20/approve", r#"{"operator_id":"lead-1"}"#),
        )
        .await;
        assert_eq!(bad_id_st, StatusCode::BAD_REQUEST);

        for uri in [
            "/api/approvals/req-100/approve",
            "/api/approvals/req-100/reject",
            "/api/tags/list",
            "/api/tags/read",
            "/api/policy/mode",
            "/api/policy/validate",
        ] {
            let (st, json) = send_json(router.clone(), post_same_origin(uri, "{broken")).await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "uri={uri}");
            assert_eq!(json["code"], "invalid_request");
        }
        let (put_bad_st, _) = send_json(router, put_same_origin("/api/policy", "{broken")).await;
        assert_eq!(put_bad_st, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn tags_list_and_read_reject_invalid_paths_and_tag_names() {
        let gate = Arc::new(SignoffFakeGate::new());
        let router = build_web_ui_router(
            WebUiConfig::default(),
            WebUiServices {
                gate,
                yaml_codec: Arc::new(SignoffCodec),
                audit_query: Arc::new(SignoffAudit),
                event_hub: Arc::new(WebUiEventHub::default()),
            },
        );
        let (bad_list_st, _) = send_json(
            router.clone(),
            post_same_origin("/api/tags/list", r#"{"asset_path":"BAD"}"#),
        )
        .await;
        assert_eq!(bad_list_st, StatusCode::BAD_REQUEST);

        let (bad_read_path, _) = send_json(
            router.clone(),
            post_same_origin("/api/tags/read", r#"{"asset_path":"BAD","tag":"pv"}"#),
        )
        .await;
        assert_eq!(bad_read_path, StatusCode::BAD_REQUEST);

        let (bad_read_tag, _) = send_json(
            router.clone(),
            post_same_origin(
                "/api/tags/read",
                r#"{"asset_path":"acme/plant1","tag":"bad tag"}"#,
            ),
        )
        .await;
        assert_eq!(bad_read_tag, StatusCode::BAD_REQUEST);

        let (loopback_login_st, login_json) = send_json(
            router,
            post_same_origin("/api/auth/session", r#"{"token":"ignored-on-loopback"}"#),
        )
        .await;
        assert_eq!(loopback_login_st, StatusCode::OK);
        assert_eq!(login_json["authenticated"], true);
    }
}
