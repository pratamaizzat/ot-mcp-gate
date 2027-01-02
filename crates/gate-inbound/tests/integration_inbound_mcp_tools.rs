//! Integration tests for MCP tool descriptors, strict parsing, and `GateInbound` dispatch.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
    use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
    use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{
        ApprovalId, ClientMetadata, HitlRequest, HitlState, NewHitlRequest, OperatorId,
    };
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetHealth, AssetPolicy, AssetSummary, EndpointUri, Policy, PolicyMode,
        TagAccess, TagPolicy, TagSummary,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::audit_sink::AuditSink;
    use ot_mcp_gate_core::ports::clock::Clock;
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::{OtConnector, ReadOutcome};
    use ot_mcp_gate_core::ports::policy_store::PolicyStore;
    use ot_mcp_gate_inbound::mcp::protocol::{ERR_INVALID_PARAMS, dispatch_message};
    use ot_mcp_gate_inbound::mcp::tools::call_tool;
    use serde_json::{Map, Value, json};

    struct TestClock {
        utc: AtomicU64,
        mono: AtomicU64,
        notify: tokio::sync::Notify,
    }

    impl TestClock {
        fn new(start: u64) -> Self {
            Self {
                utc: AtomicU64::new(start),
                mono: AtomicU64::new(start),
                notify: tokio::sync::Notify::new(),
            }
        }

        fn advance(&self, ms: u64) {
            let _ = self.utc.fetch_add(ms, Ordering::SeqCst);
            let _ = self.mono.fetch_add(ms, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }

    impl Clock for TestClock {
        fn now_utc_ms(&self) -> u64 {
            self.utc.load(Ordering::SeqCst)
        }

        fn monotonic_now(&self) -> MonotonicMillis {
            MonotonicMillis::new(self.mono.load(Ordering::SeqCst))
        }

        fn sleep_until(&self, deadline: MonotonicMillis) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                loop {
                    let notified = self.notify.notified();
                    if self.monotonic_now() >= deadline {
                        return;
                    }
                    notified.await;
                }
            })
        }
    }

    struct FakeConnector {
        values: Mutex<BTreeMap<String, TagValue>>,
        fail_reads: AtomicBool,
    }

    impl FakeConnector {
        fn new() -> Self {
            let mut map = BTreeMap::new();
            drop(map.insert("sim:temp".to_owned(), TagValue::float64(22.5).unwrap()));
            drop(map.insert("sim:count".to_owned(), TagValue::Int64(42)));
            drop(map.insert("sim:enabled".to_owned(), TagValue::Bool(true)));
            drop(map.insert("sim:mode".to_owned(), TagValue::String("auto".to_owned())));
            Self {
                values: Mutex::new(map),
                fail_reads: AtomicBool::new(false),
            }
        }
    }

    impl OtConnector for FakeConnector {
        fn read<'a>(
            &'a self,
            _endpoint: &'a EndpointUri,
            node: &'a str,
            _expected_type: DataType,
        ) -> BoxFuture<'a, Result<TagValue, GateError>> {
            Box::pin(async move {
                if self.fail_reads.load(Ordering::SeqCst) {
                    return Err(GateError::ConnectorError {
                        reason: "plc timeout".to_owned(),
                    });
                }
                self.values
                    .lock()
                    .unwrap()
                    .get(node)
                    .cloned()
                    .ok_or_else(|| GateError::ConnectorError {
                        reason: format!("missing node {node}"),
                    })
            })
        }

        fn write<'a>(
            &'a self,
            _endpoint: &'a EndpointUri,
            node: &'a str,
            value: &'a TagValue,
        ) -> BoxFuture<'a, Result<(), GateError>> {
            Box::pin(async move {
                drop(
                    self.values
                        .lock()
                        .unwrap()
                        .insert(node.to_owned(), value.clone()),
                );
                Ok(())
            })
        }
    }

    struct MemoryAudit {
        seq: AtomicU64,
        events: Mutex<Vec<AuditEvent>>,
    }

    impl MemoryAudit {
        fn new() -> Self {
            Self {
                seq: AtomicU64::new(0),
                events: Mutex::new(Vec::new()),
            }
        }

        fn snapshot(&self) -> Vec<AuditEvent> {
            self.events.lock().unwrap().clone()
        }
    }

    impl AuditSink for MemoryAudit {
        fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
            Box::pin(async move {
                let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                self.events.lock().unwrap().push(event);
                Ok(AuditReceipt { seq })
            })
        }
    }

    struct RecordingNotifier {
        pending_ids: Mutex<Vec<ApprovalId>>,
    }

    impl RecordingNotifier {
        fn new() -> Self {
            Self {
                pending_ids: Mutex::new(Vec::new()),
            }
        }

        fn latest_approval_id(&self) -> Option<ApprovalId> {
            self.pending_ids.lock().unwrap().last().cloned()
        }
    }

    impl ApprovalNotifier for RecordingNotifier {
        fn notify(&self, event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
            Box::pin(async move {
                if let GateNotification::HitlRequested(req) = event {
                    self.pending_ids.lock().unwrap().push(req.id);
                }
                Ok(())
            })
        }
    }

    struct MemoryPolicyStore;

    impl PolicyStore for MemoryPolicyStore {
        fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn save<'a>(&'a self, _policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn build_policy(mode: PolicyMode, max_batch: usize) -> Policy {
        let tags = vec![
            TagPolicy {
                name: TagName::parse("temp").unwrap(),
                node: "sim:temp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: Some("C".to_owned()),
                bounds: ValueBounds {
                    min: Some(-10.0),
                    max: Some(100.0),
                    allowed_values: None,
                    max_string_len: None,
                },
                history: false,
            },
            TagPolicy {
                name: TagName::parse("sp_temp").unwrap(),
                node: "sim:temp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: Some("C".to_owned()),
                bounds: ValueBounds {
                    min: Some(10.0),
                    max: Some(80.0),
                    allowed_values: None,
                    max_string_len: None,
                },
                history: false,
            },
            TagPolicy {
                name: TagName::parse("count").unwrap(),
                node: "sim:count".to_owned(),
                data_type: DataType::Int64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            },
            TagPolicy {
                name: TagName::parse("enabled").unwrap(),
                node: "sim:enabled".to_owned(),
                data_type: DataType::Bool,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            },
            TagPolicy {
                name: TagName::parse("mode").unwrap(),
                node: "sim:mode".to_owned(),
                data_type: DataType::String,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: None,
                bounds: ValueBounds {
                    min: None,
                    max: None,
                    allowed_values: Some(vec![
                        TagValue::String("auto".to_owned()),
                        TagValue::String("manual".to_owned()),
                    ]),
                    max_string_len: Some(16),
                },
                history: false,
            },
        ];
        let asset_a = AssetPolicy::from_tags(
            Isa95Path::parse("acme/plant1/line1").unwrap(),
            EndpointUri::parse("sim://plant1").unwrap(),
            100,
            Some(100),
            0,
            tags,
        )
        .unwrap();
        let asset_b = AssetPolicy::from_tags(
            Isa95Path::parse("other/site2").unwrap(),
            EndpointUri::parse("sim://site2").unwrap(),
            100,
            Some(100),
            0,
            vec![TagPolicy {
                name: TagName::parse("temp").unwrap(),
                node: "sim:temp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        Policy::from_assets(mode, Some(max_batch), vec![asset_a, asset_b]).unwrap()
    }

    struct TestGate {
        gate: Arc<GateService>,
        connector: Arc<FakeConnector>,
        clock: Arc<TestClock>,
        audit: Arc<MemoryAudit>,
        notifier: Arc<RecordingNotifier>,
    }

    fn make_gate(mode: PolicyMode, max_batch: usize) -> TestGate {
        let clock = Arc::new(TestClock::new(10_000));
        let connector = Arc::new(FakeConnector::new());
        let audit = Arc::new(MemoryAudit::new());
        let notifier = Arc::new(RecordingNotifier::new());
        let connector_clone = Arc::clone(&connector);
        let audit_clone = Arc::clone(&audit);
        let notifier_clone = Arc::clone(&notifier);
        let clock_clone = Arc::clone(&clock);
        let connector_dyn: Arc<dyn OtConnector> = connector_clone;
        let audit_dyn: Arc<dyn AuditSink> = audit_clone;
        let notifier_dyn: Arc<dyn ApprovalNotifier> = notifier_clone;
        let clock_dyn: Arc<dyn Clock> = clock_clone;
        let deps = GateDependencies {
            connector: connector_dyn,
            audit_sink: audit_dyn,
            policy_store: Arc::new(MemoryPolicyStore),
            notifier: notifier_dyn,
            clock: clock_dyn,
        };
        let gate = Arc::new(
            GateService::new(
                build_policy(mode, max_batch),
                GateConfig::new(Duration::from_secs(5)).unwrap(),
                deps,
            )
            .unwrap(),
        );
        TestGate {
            gate,
            connector,
            clock,
            audit,
            notifier,
        }
    }

    fn args(val: &Value) -> Map<String, Value> {
        val.as_object().unwrap().clone()
    }

    struct StateFixtureGate {
        requests: BTreeMap<String, HitlRequest>,
        fail_list_assets: bool,
    }

    impl GateInbound for StateFixtureGate {
        fn list_assets(
            &self,
            _prefix: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            let fail = self.fail_list_assets;
            Box::pin(async move {
                if fail {
                    Err(GateError::InternalLockPoisoned { context: "test" })
                } else {
                    Ok(Vec::new())
                }
            })
        }

        fn list_tags(
            &self,
            _asset_path: Isa95Path,
        ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            Box::pin(async {
                Err(GateError::UnknownAsset {
                    path: "x/y".to_owned(),
                })
            })
        }

        fn read_tag(
            &self,
            _request: ReadTagRequest,
        ) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            Box::pin(async {
                Err(GateError::BreakerOpen {
                    asset: "x/y".to_owned(),
                })
            })
        }

        fn read_tags(
            &self,
            _request: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            Box::pin(async {
                Err(GateError::RateLimitExceeded {
                    asset: "x/y".to_owned(),
                })
            })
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
            let found = self.requests.get(approval_id.as_str()).cloned();
            Box::pin(async move {
                found.ok_or_else(|| GateError::ApprovalNotFound {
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

    fn sample_hitl(id: &str, state: HitlState) -> HitlRequest {
        let mut req = HitlRequest::new(NewHitlRequest {
            id: ApprovalId::new(id),
            client: ClientMetadata {
                client_id: "agent-1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_temp").unwrap(),
            node: "sim:temp".to_owned(),
            proposed_value: TagValue::float64(30.0).unwrap(),
            bounds: ValueBounds {
                min: Some(10.0),
                max: Some(80.0),
                allowed_values: None,
                max_string_len: None,
            },
            reason: Some("adjust".to_owned()),
            created_at_utc_ms: 100,
            created_at_mono: MonotonicMillis::new(100),
            expires_at_utc_ms: 5_100,
            expires_at_mono: MonotonicMillis::new(5_100),
        });
        req.state = state;
        req
    }

    #[tokio::test]
    async fn list_assets_list_tags_and_read_tag_work_end_to_end() {
        let env = make_gate(PolicyMode::ReadOnly, 4);
        let gate_dyn: Arc<dyn GateInbound> = env.gate;

        let all_assets = call_tool(Arc::clone(&gate_dyn), "list_assets", Map::new(), "c")
            .await
            .unwrap();
        assert_eq!(all_assets["isError"], false);
        assert_eq!(
            all_assets["structuredContent"]["assets"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let filtered = call_tool(
            Arc::clone(&gate_dyn),
            "list_assets",
            args(&json!({ "prefix": "acme" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(
            filtered["structuredContent"]["assets"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            filtered["structuredContent"]["assets"][0]["path"],
            "acme/plant1/line1"
        );

        let tags = call_tool(
            Arc::clone(&gate_dyn),
            "list_tags",
            args(&json!({ "asset_path": "acme/plant1/line1" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(tags["isError"], false);
        assert_eq!(
            tags["structuredContent"]["tags"].as_array().unwrap().len(),
            5
        );

        let read_ok = call_tool(
            Arc::clone(&gate_dyn),
            "read_tag",
            args(&json!({ "asset_path": "acme/plant1/line1", "tag": "temp" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(read_ok["isError"], false);
        assert_eq!(read_ok["structuredContent"]["value"], 22.5);
        assert_eq!(read_ok["structuredContent"]["data_type"], "float64");

        let read_unknown = call_tool(
            gate_dyn,
            "read_tag",
            args(&json!({ "asset_path": "acme/plant1/line1", "tag": "missing" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(read_unknown["isError"], true);
        assert_eq!(read_unknown["structuredContent"]["code"], "unknown_tag");
    }

    #[tokio::test]
    async fn read_tags_enforces_batch_limit_and_isolates_per_tag_errors() {
        let env = make_gate(PolicyMode::ReadOnly, 2);
        let gate_dyn: Arc<dyn GateInbound> = env.gate;

        let mixed = call_tool(
            Arc::clone(&gate_dyn),
            "read_tags",
            args(&json!({
                "items": [
                    { "asset_path": "acme/plant1/line1", "tag": "temp" },
                    { "asset_path": "acme/plant1/line1", "tag": "unknown" }
                ]
            })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(mixed["isError"], false);
        let items = mixed["structuredContent"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["ok"], true);
        assert_eq!(items[0]["value"], 22.5);
        assert_eq!(items[1]["ok"], false);
        assert_eq!(items[1]["error"]["code"], "unknown_tag");
        assert_eq!(env.audit.snapshot().len(), 2);

        let exceeded = call_tool(
            gate_dyn,
            "read_tags",
            args(&json!({
                "items": [
                    { "asset_path": "acme/plant1/line1", "tag": "temp" },
                    { "asset_path": "acme/plant1/line1", "tag": "count" },
                    { "asset_path": "other/site2", "tag": "temp" }
                ]
            })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(exceeded["isError"], true);
        assert_eq!(exceeded["structuredContent"]["code"], "batch_size_exceeded");
    }

    async fn wait_for_approval_id(notifier: &RecordingNotifier) -> ApprovalId {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(id) = notifier.latest_approval_id() {
                    return id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("timed out waiting for HITL approval notification")
    }

    #[tokio::test]
    async fn write_tag_blocks_for_hitl_approval() {
        let env = make_gate(PolicyMode::HitlWrites, 4);
        let gate_clone = Arc::clone(&env.gate);
        let gate_dyn: Arc<dyn GateInbound> = gate_clone;

        let gate_for_write = Arc::clone(&gate_dyn);
        let write_task = tokio::spawn(async move {
            call_tool(
                gate_for_write,
                "write_tag",
                args(&json!({
                    "asset_path": "acme/plant1/line1",
                    "tag": "sp_temp",
                    "value": 35.0,
                    "reason": "warm up"
                })),
                "operator-agent",
            )
            .await
        });

        let approval_id = wait_for_approval_id(&env.notifier).await;

        let status_pending = call_tool(
            Arc::clone(&gate_dyn),
            "get_approval_status",
            args(&json!({ "approval_id": approval_id.as_str() })),
            "operator-agent",
        )
        .await
        .unwrap();
        assert_eq!(status_pending["isError"], false);
        assert_eq!(status_pending["structuredContent"]["state"], "pending");
        assert_eq!(
            status_pending["structuredContent"]["client_id"],
            "operator-agent"
        );

        drop(
            env.gate
                .approve_write(ApproveWriteRequest {
                    approval_id: approval_id.clone(),
                    operator_id: OperatorId::parse("shift-lead").unwrap(),
                    note: Some("safe".to_owned()),
                })
                .await
                .unwrap(),
        );

        let write_result = write_task.await.unwrap().unwrap();
        assert_eq!(write_result["isError"], false);
        assert_eq!(
            write_result["structuredContent"]["operator_id"],
            "shift-lead"
        );
        assert_eq!(write_result["structuredContent"]["value"], 35.0);

        let status_done = call_tool(
            gate_dyn,
            "get_approval_status",
            args(&json!({ "approval_id": approval_id.as_str() })),
            "operator-agent",
        )
        .await
        .unwrap();
        assert_eq!(status_done["structuredContent"]["state"], "executed");
    }

    #[tokio::test]
    async fn write_tag_blocks_for_hitl_rejection() {
        let env = make_gate(PolicyMode::HitlWrites, 4);
        let gate_clone = Arc::clone(&env.gate);
        let gate_for_reject: Arc<dyn GateInbound> = gate_clone;
        let reject_task = tokio::spawn(async move {
            call_tool(
                gate_for_reject,
                "write_tag",
                args(&json!({
                    "asset_path": "acme/plant1/line1",
                    "tag": "mode",
                    "value": "manual"
                })),
                "agent-b",
            )
            .await
        });

        let reject_id = wait_for_approval_id(&env.notifier).await;

        drop(
            env.gate
                .reject_write(RejectWriteRequest {
                    approval_id: reject_id,
                    operator_id: OperatorId::parse("op-2").unwrap(),
                    reason: Some("hold steady".to_owned()),
                })
                .await
                .unwrap(),
        );

        let rejected_result = reject_task.await.unwrap().unwrap();
        assert_eq!(rejected_result["isError"], true);
        assert_eq!(
            rejected_result["structuredContent"]["code"],
            "approval_rejected"
        );
    }

    #[tokio::test]
    async fn write_tag_handles_read_only_mode_and_expiry() {
        let ro_env = make_gate(PolicyMode::ReadOnly, 4);
        let denied = call_tool(
            ro_env.gate,
            "write_tag",
            args(&json!({
                "asset_path": "acme/plant1/line1",
                "tag": "sp_temp",
                "value": 30.0
            })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(denied["isError"], true);
        assert_eq!(denied["structuredContent"]["code"], "read_only_mode");

        let exp_env = make_gate(PolicyMode::HitlWrites, 4);
        let gate_dyn: Arc<dyn GateInbound> = exp_env.gate;
        let task = tokio::spawn(async move {
            call_tool(
                gate_dyn,
                "write_tag",
                args(&json!({
                    "asset_path": "acme/plant1/line1",
                    "tag": "enabled",
                    "value": false
                })),
                "c",
            )
            .await
        });
        loop {
            if exp_env.notifier.latest_approval_id().is_some() {
                break;
            }
            tokio::task::yield_now().await;
        }
        exp_env.clock.advance(5_000);
        let expired = task.await.unwrap().unwrap();
        assert_eq!(expired["isError"], true);
        assert_eq!(expired["structuredContent"]["code"], "approval_expired");
    }

    #[tokio::test]
    async fn invalid_tool_arguments_return_invalid_params_without_calling_gate() {
        let env = make_gate(PolicyMode::HitlWrites, 4);
        let gate_dyn: Arc<dyn GateInbound> = env.gate;

        let cases = [
            json!({ "name": "list_assets", "arguments": { "prefix": 123 } }),
            json!({ "name": "list_assets", "arguments": { "prefix": "INVALID" } }),
            json!({ "name": "list_assets", "arguments": { "extra": true } }),
            json!({ "name": "list_tags", "arguments": {} }),
            json!({ "name": "list_tags", "arguments": { "asset_path": "bad" } }),
            json!({ "name": "read_tag", "arguments": { "asset_path": "acme/plant1/line1" } }),
            json!({ "name": "read_tags", "arguments": { "items": "not-array" } }),
            json!({ "name": "read_tags", "arguments": { "items": [1] } }),
            json!({ "name": "write_tag", "arguments": { "asset_path": "acme/plant1/line1", "tag": "sp_temp" } }),
            json!({ "name": "write_tag", "arguments": { "asset_path": "acme/plant1/line1", "tag": "sp_temp", "value": null } }),
            json!({ "name": "write_tag", "arguments": { "asset_path": "acme/plant1/line1", "tag": "sp_temp", "value": [1] } }),
            json!({ "name": "write_tag", "arguments": { "asset_path": "acme/plant1/line1", "tag": "sp_temp", "value": { "a": 1 } } }),
            json!({ "name": "write_tag", "arguments": { "asset_path": "acme/plant1/line1", "tag": "sp_temp", "value": 1, "reason": 5 } }),
            json!({ "name": "get_approval_status", "arguments": { "approval_id": "   " } }),
        ];

        for params in cases {
            let out = dispatch_message(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": params
                }),
                Arc::clone(&gate_dyn),
                "0.1.0",
                "c",
            )
            .await;
            assert_eq!(out.response.unwrap()["error"]["code"], ERR_INVALID_PARAMS);
        }
        assert_eq!(env.audit.snapshot().len(), 0);
    }

    fn fixture_state_gate() -> Arc<dyn GateInbound> {
        let op = OperatorId::parse("op-1").unwrap();
        let mut requests = BTreeMap::new();
        drop(requests.insert("p".to_owned(), sample_hitl("p", HitlState::Pending)));
        drop(requests.insert(
            "a".to_owned(),
            sample_hitl(
                "a",
                HitlState::Approved {
                    operator_id: op.clone(),
                    note: Some("go".to_owned()),
                    decided_at_utc_ms: 200,
                },
            ),
        ));
        drop(requests.insert(
            "r".to_owned(),
            sample_hitl(
                "r",
                HitlState::Rejected {
                    operator_id: op.clone(),
                    reason: Some("no".to_owned()),
                    decided_at_utc_ms: 250,
                },
            ),
        ));
        drop(requests.insert(
            "x".to_owned(),
            sample_hitl(
                "x",
                HitlState::Expired {
                    expired_at_utc_ms: 5_100,
                },
            ),
        ));
        drop(requests.insert(
            "e".to_owned(),
            sample_hitl(
                "e",
                HitlState::Executed {
                    operator_id: op.clone(),
                    note: Some("done".to_owned()),
                    decided_at_utc_ms: 200,
                    executed_at_utc_ms: 300,
                },
            ),
        ));
        drop(requests.insert(
            "f".to_owned(),
            sample_hitl(
                "f",
                HitlState::Failed {
                    operator_id: Some(op),
                    error: "bus down".to_owned(),
                    failed_at_utc_ms: 400,
                },
            ),
        ));
        Arc::new(StateFixtureGate {
            requests,
            fail_list_assets: true,
        })
    }

    #[tokio::test]
    async fn get_approval_status_serializes_all_hitl_states_and_error_paths() {
        let gate = fixture_state_gate();

        let err_assets = call_tool(Arc::clone(&gate), "list_assets", Map::new(), "c")
            .await
            .unwrap();
        assert_eq!(err_assets["isError"], true);
        assert_eq!(
            err_assets["structuredContent"]["code"],
            "internal_lock_poisoned"
        );

        let err_tags = call_tool(
            Arc::clone(&gate),
            "list_tags",
            args(&json!({ "asset_path": "x/y" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(err_tags["isError"], true);

        let err_batch = call_tool(
            Arc::clone(&gate),
            "read_tags",
            args(&json!({ "items": [] })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(err_batch["isError"], true);

        for (id, expected) in [
            ("p", "pending"),
            ("a", "approved"),
            ("r", "rejected"),
            ("x", "expired"),
            ("e", "executed"),
            ("f", "failed"),
        ] {
            let out = call_tool(
                Arc::clone(&gate),
                "get_approval_status",
                args(&json!({ "approval_id": id })),
                "c",
            )
            .await
            .unwrap();
            assert_eq!(out["isError"], false);
            assert_eq!(out["structuredContent"]["state"], expected);
        }

        let missing = call_tool(
            gate,
            "get_approval_status",
            args(&json!({ "approval_id": "missing" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(missing["isError"], true);
        assert_eq!(missing["structuredContent"]["code"], "approval_not_found");
    }

    fn make_writable_int_and_float_gate() -> TestGate {
        let asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/plant1/line1").unwrap(),
            EndpointUri::parse("sim://plant1").unwrap(),
            100,
            Some(100),
            0,
            vec![
                TagPolicy {
                    name: TagName::parse("sp_temp").unwrap(),
                    node: "sim:temp".to_owned(),
                    data_type: DataType::Float64,
                    access: TagAccess::Write,
                    approval: ApprovalMode::HitlRequired,
                    units: Some("C".to_owned()),
                    bounds: ValueBounds {
                        min: Some(10.0),
                        max: Some(80.0),
                        allowed_values: None,
                        max_string_len: None,
                    },
                    history: false,
                },
                TagPolicy {
                    name: TagName::parse("sp_big").unwrap(),
                    node: "sim:temp".to_owned(),
                    data_type: DataType::Float64,
                    access: TagAccess::Write,
                    approval: ApprovalMode::HitlRequired,
                    units: None,
                    bounds: ValueBounds::default(),
                    history: false,
                },
                TagPolicy {
                    name: TagName::parse("sp_count").unwrap(),
                    node: "sim:count".to_owned(),
                    data_type: DataType::Int64,
                    access: TagAccess::Write,
                    approval: ApprovalMode::HitlRequired,
                    units: None,
                    bounds: ValueBounds::default(),
                    history: false,
                },
            ],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::HitlWrites, Some(4), vec![asset]).unwrap();
        let clock = Arc::new(TestClock::new(10_000));
        let connector = Arc::new(FakeConnector::new());
        let audit = Arc::new(MemoryAudit::new());
        let notifier = Arc::new(RecordingNotifier::new());
        let connector_clone = Arc::clone(&connector);
        let audit_clone = Arc::clone(&audit);
        let notifier_clone = Arc::clone(&notifier);
        let clock_clone = Arc::clone(&clock);
        let connector_dyn: Arc<dyn OtConnector> = connector_clone;
        let audit_dyn: Arc<dyn AuditSink> = audit_clone;
        let notifier_dyn: Arc<dyn ApprovalNotifier> = notifier_clone;
        let clock_dyn: Arc<dyn Clock> = clock_clone;
        let gate = Arc::new(
            GateService::new(
                policy,
                GateConfig::new(Duration::from_secs(5)).unwrap(),
                GateDependencies {
                    connector: connector_dyn,
                    audit_sink: audit_dyn,
                    policy_store: Arc::new(MemoryPolicyStore),
                    notifier: notifier_dyn,
                    clock: clock_dyn,
                },
            )
            .unwrap(),
        );
        TestGate {
            gate,
            connector,
            clock,
            audit,
            notifier,
        }
    }

    #[tokio::test]
    async fn write_tag_accepts_whole_number_for_float64_and_rejects_invalid_coercions() {
        let env = make_writable_int_and_float_gate();
        let gate_clone = Arc::clone(&env.gate);
        let gate_dyn: Arc<dyn GateInbound> = gate_clone;

        let gate_for_write = Arc::clone(&gate_dyn);
        let write_task = tokio::spawn(async move {
            call_tool(
                gate_for_write,
                "write_tag",
                args(&json!({
                    "asset_path": "acme/plant1/line1",
                    "tag": "sp_temp",
                    "value": 50
                })),
                "agent-int-float",
            )
            .await
        });

        let approval_id = wait_for_approval_id(&env.notifier).await;
        let pending = call_tool(
            Arc::clone(&gate_dyn),
            "get_approval_status",
            args(&json!({ "approval_id": approval_id.as_str() })),
            "agent-int-float",
        )
        .await
        .unwrap();
        assert_eq!(pending["isError"], false);
        assert_eq!(pending["structuredContent"]["data_type"], "float64");
        assert_eq!(pending["structuredContent"]["proposed_value"], 50.0);

        drop(
            env.gate
                .approve_write(ApproveWriteRequest {
                    approval_id,
                    operator_id: OperatorId::parse("shift-lead").unwrap(),
                    note: None,
                })
                .await
                .unwrap(),
        );

        let ok_res = write_task.await.unwrap().unwrap();
        assert_eq!(ok_res["isError"], false);
        assert_eq!(ok_res["structuredContent"]["data_type"], "float64");
        assert_eq!(ok_res["structuredContent"]["value"], 50.0);

        let oob = call_tool(
            Arc::clone(&gate_dyn),
            "write_tag",
            args(&json!({
                "asset_path": "acme/plant1/line1",
                "tag": "sp_temp",
                "value": 100
            })),
            "agent-int-float",
        )
        .await
        .unwrap();
        assert_eq!(oob["isError"], true);
        assert_eq!(oob["structuredContent"]["code"], "bounds_violation");

        let too_large = call_tool(
            Arc::clone(&gate_dyn),
            "write_tag",
            args(&json!({
                "asset_path": "acme/plant1/line1",
                "tag": "sp_big",
                "value": 9_007_199_254_740_993_i64
            })),
            "agent-int-float",
        )
        .await
        .unwrap();
        assert_eq!(too_large["isError"], true);
        assert_eq!(too_large["structuredContent"]["code"], "type_mismatch");

        let reverse = call_tool(
            gate_dyn,
            "write_tag",
            args(&json!({
                "asset_path": "acme/plant1/line1",
                "tag": "sp_count",
                "value": 10.0
            })),
            "agent-int-float",
        )
        .await
        .unwrap();
        assert_eq!(reverse["isError"], true);
        assert_eq!(reverse["structuredContent"]["code"], "type_mismatch");
    }

    async fn query_acme_asset(gate: &Arc<dyn GateInbound>) -> Value {
        let resp = call_tool(
            Arc::clone(gate),
            "list_assets",
            args(&json!({ "prefix": "acme" })),
            "c",
        )
        .await
        .unwrap();
        resp["structuredContent"]["assets"][0].clone()
    }

    async fn read_acme_temp(gate: &Arc<dyn GateInbound>, expect_err: bool) {
        let resp = call_tool(
            Arc::clone(gate),
            "read_tag",
            args(&json!({ "asset_path": "acme/plant1/line1", "tag": "temp" })),
            "c",
        )
        .await
        .unwrap();
        assert_eq!(resp["isError"], expect_err);
    }

    #[tokio::test]
    async fn list_assets_exposes_health_status_failures_last_success_and_clarifies_healthy() {
        let descriptors = ot_mcp_gate_inbound::mcp::tools::tool_descriptors();
        let desc = descriptors
            .iter()
            .find(|item| item["name"] == "list_assets")
            .unwrap()["description"]
            .as_str()
            .unwrap();
        assert!(desc.contains("healthy"));
        assert!(desc.contains("health_status"));
        assert!(desc.contains("circuit breaker"));

        let env = make_gate(PolicyMode::ReadOnly, 4);
        let gate_dyn: Arc<dyn GateInbound> = env.gate;

        let a0 = query_acme_asset(&gate_dyn).await;
        assert_eq!(a0["health_status"], "unknown");
        assert_eq!(a0["consecutive_failures"], 0);
        assert!(a0["last_success_at_utc_ms"].is_null());
        assert_eq!(a0["breaker_state"], "closed");
        assert_eq!(a0["healthy"], true);

        read_acme_temp(&gate_dyn, false).await;
        let a1 = query_acme_asset(&gate_dyn).await;
        assert_eq!(a1["health_status"], "healthy");
        assert_eq!(a1["consecutive_failures"], 0);
        assert_eq!(a1["last_success_at_utc_ms"], 10_000);
        assert_eq!(a1["healthy"], true);

        env.connector.fail_reads.store(true, Ordering::SeqCst);
        read_acme_temp(&gate_dyn, true).await;
        let a2 = query_acme_asset(&gate_dyn).await;
        assert_eq!(a2["health_status"], "degraded");
        assert_eq!(a2["consecutive_failures"], 1);
        assert_eq!(a2["last_success_at_utc_ms"], 10_000);
        assert_eq!(a2["healthy"], true);

        read_acme_temp(&gate_dyn, true).await;
        read_acme_temp(&gate_dyn, true).await;
        let a3 = query_acme_asset(&gate_dyn).await;
        assert_eq!(a3["health_status"], "unhealthy");
        assert_eq!(a3["consecutive_failures"], 3);
        assert_eq!(a3["last_success_at_utc_ms"], 10_000);
        assert_eq!(a3["breaker_state"], "open");
        assert_eq!(a3["healthy"], false);
    }
}
