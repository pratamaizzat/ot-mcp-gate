//! Small manual-DI adapter bridges wiring `ot-mcp-gate-core`, `ot-mcp-gate-outbound`, and `ot-mcp-gate-inbound`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, Policy};
use ot_mcp_gate_core::domain::tag::TagValue;
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
use ot_mcp_gate_core::ports::policy_store::PolicyStore;
use ot_mcp_gate_inbound::web_ui::{PolicyYamlCodec, WebUiEventHub, WebUiSseEvent};
use ot_mcp_gate_outbound::policy_store::{parse_policy_yaml, serialize_policy_yaml};
use serde_json::json;

use super::connector::extract_mqtt_topics;
use crate::connections::ConnectionsConfig;

/// Bridges [`ApprovalNotifier`] events into the Web UI SSE [`WebUiEventHub`].
#[derive(Debug)]
pub(crate) struct HubApprovalNotifier {
    hub: Arc<WebUiEventHub>,
}

impl HubApprovalNotifier {
    /// Creates a notifier publishing to `hub`.
    #[must_use]
    pub(crate) const fn new(hub: Arc<WebUiEventHub>) -> Self {
        Self { hub }
    }
}

impl ApprovalNotifier for HubApprovalNotifier {
    fn notify(&self, event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
        let sse_event = notification_to_sse(&event);
        self.hub.publish(sse_event);
        Box::pin(async { Ok(()) })
    }
}

fn notification_to_sse(event: &GateNotification) -> WebUiSseEvent {
    match event {
        GateNotification::HitlRequested(req) => {
            let payload = json!({
                "approval_id": req.id.as_str(),
                "client_id": req.client.client_id,
                "asset_path": req.asset_path.as_str(),
                "tag_name": req.tag_name.as_str(),
                "node": req.node,
                "data_type": req.proposed_value.data_type().as_str(),
                "proposed_value": tag_value_to_json(&req.proposed_value),
                "reason": req.reason,
                "created_at_utc_ms": req.created_at_utc_ms,
                "expires_at_utc_ms": req.expires_at_utc_ms,
                "state": req.state.as_str(),
            });
            WebUiSseEvent::HitlRequested(payload.to_string())
        }
        GateNotification::HitlStateChanged { approval_id, state } => {
            let payload = json!({
                "approval_id": approval_id.as_str(),
                "state": state.as_str(),
            });
            WebUiSseEvent::HitlStateChanged(payload.to_string())
        }
        GateNotification::BreakerStateChanged { asset_path, state } => {
            let payload = json!({
                "asset_path": asset_path.as_str(),
                "state": state.as_str(),
            });
            WebUiSseEvent::BreakerStateChanged(payload.to_string())
        }
        GateNotification::PolicyModeChanged { mode } => {
            let payload = json!({
                "mode": mode.as_str(),
            });
            WebUiSseEvent::PolicyModeChanged(payload.to_string())
        }
    }
}

fn tag_value_to_json(value: &TagValue) -> serde_json::Value {
    match value {
        TagValue::Bool(v) => serde_json::Value::Bool(*v),
        TagValue::Int64(v) => serde_json::Value::Number(serde_json::Number::from(*v)),
        TagValue::Float64(v) => serde_json::Number::from_f64(v.value())
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        TagValue::String(v) => serde_json::Value::String(v.clone()),
    }
}

/// Wraps an [`AuditSink`] and publishes an SSE notification only after durable append succeeds.
pub(crate) struct NotifyingAuditSink {
    inner: Arc<dyn AuditSink>,
    hub: Arc<WebUiEventHub>,
}

impl NotifyingAuditSink {
    /// Creates a notifying wrapper around `inner`.
    #[must_use]
    pub(crate) fn new(inner: Arc<dyn AuditSink>, hub: Arc<WebUiEventHub>) -> Self {
        Self { inner, hub }
    }
}

impl AuditSink for NotifyingAuditSink {
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            let receipt = self.inner.append(event).await?;
            let payload = json!({ "seq": receipt.seq }).to_string();
            self.hub.publish(WebUiSseEvent::AuditRecorded(payload));
            Ok(receipt)
        })
    }
}

/// Adapter delegating Web UI YAML validation/serialization to `ot-mcp-gate-outbound`.
#[derive(Debug, Default)]
pub(crate) struct YamlCodecAdapter;

impl PolicyYamlCodec for YamlCodecAdapter {
    fn parse_yaml(&self, raw: &str) -> Result<Policy, GateError> {
        parse_policy_yaml(raw)
    }

    fn serialize_yaml(&self, policy: &Policy) -> Result<String, GateError> {
        serialize_policy_yaml(policy)
    }
}

/// In-memory [`PolicyStore`] used strictly in `demo` mode so no disk policy is required.
#[derive(Debug)]
pub(crate) struct MemoryPolicyStore {
    policy: Mutex<Policy>,
}

impl MemoryPolicyStore {
    /// Creates a new in-memory policy store initialized with `initial`.
    #[must_use]
    pub(crate) const fn new(initial: Policy) -> Self {
        Self {
            policy: Mutex::new(initial),
        }
    }
}

impl PolicyStore for MemoryPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async move {
            let guard = self
                .policy
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "memory_policy_store",
                })?;
            Ok(guard.clone())
        })
    }

    fn save<'a>(&'a self, policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            policy.validate()?;
            let mut guard =
                self.policy
                    .lock()
                    .map_err(|_poison| GateError::InternalLockPoisoned {
                        context: "memory_policy_store",
                    })?;
            *guard = policy.clone();
            Ok(())
        })
    }
}

/// Wraps a [`PolicyStore`] and validates/refreshes connection and MQTT topic bindings on save.
pub(crate) struct SyncingPolicyStore {
    inner: Arc<dyn PolicyStore>,
    policy_topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>>,
    connections: Arc<ConnectionsConfig>,
}

impl SyncingPolicyStore {
    /// Creates a syncing wrapper updating `policy_topics` after successful saves.
    #[must_use]
    pub(crate) fn new(
        inner: Arc<dyn PolicyStore>,
        policy_topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>>,
        connections: Arc<ConnectionsConfig>,
    ) -> Self {
        Self {
            inner,
            policy_topics,
            connections,
        }
    }
}

impl PolicyStore for SyncingPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        self.inner.load()
    }

    fn save<'a>(&'a self, policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            self.connections.validate_against_policy(policy)?;
            self.inner.save(policy).await?;
            let next_topics = extract_mqtt_topics(policy);
            let mut guard =
                self.policy_topics
                    .write()
                    .map_err(|_poison| GateError::InternalLockPoisoned {
                        context: "mqtt_policy_topics",
                    })?;
            *guard = next_topics;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, RwLock};

    use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
    use ot_mcp_gate_core::domain::circuit_breaker::{BreakerState, MonotonicMillis};
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{
        ApprovalId, ClientMetadata, HitlRequest, HitlState, NewHitlRequest,
    };
    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::policy::{EndpointUri, PolicyMode};
    use ot_mcp_gate_core::domain::tag::{TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::audit_sink::AuditSink;
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
    use ot_mcp_gate_core::ports::policy_store::PolicyStore;
    use ot_mcp_gate_inbound::web_ui::{PolicyYamlCodec, WebUiEventHub, WebUiSseEvent};

    use super::{
        HubApprovalNotifier, MemoryPolicyStore, NotifyingAuditSink, SyncingPolicyStore,
        YamlCodecAdapter,
    };
    use crate::config::{demo_policy, starter_policy_yaml};

    struct StaticSink {
        should_fail: bool,
    }

    impl AuditSink for StaticSink {
        fn append(&self, _event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
            let fail = self.should_fail;
            Box::pin(async move {
                if fail {
                    Err(GateError::AuditFailed {
                        reason: "disk full".to_owned(),
                    })
                } else {
                    Ok(AuditReceipt { seq: 7 })
                }
            })
        }
    }

    #[tokio::test]
    async fn notifier_maps_all_four_gate_notifications() {
        let hub = Arc::new(WebUiEventHub::default());
        let mut rx = hub.subscribe();
        let notifier = HubApprovalNotifier::new(Arc::clone(&hub));

        let req = HitlRequest::new(NewHitlRequest {
            id: ApprovalId::new("req-1"),
            client: ClientMetadata {
                client_id: "agent".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant-1").unwrap(),
            tag_name: TagName::parse("sp_temp").unwrap(),
            node: "sp_temp".to_owned(),
            proposed_value: TagValue::float64(42.5).unwrap(),
            bounds: ValueBounds::default(),
            reason: None,
            created_at_utc_ms: 100,
            created_at_mono: MonotonicMillis::new(100),
            expires_at_utc_ms: 200,
            expires_at_mono: MonotonicMillis::new(200),
        });
        notifier
            .notify(GateNotification::HitlRequested(Box::new(req)))
            .await
            .unwrap();
        let ev1 = rx.recv().await.unwrap();
        assert!(matches!(
            ev1,
            WebUiSseEvent::HitlRequested(ref s) if s.contains("req-1") && s.contains("42.5")
        ));

        notifier
            .notify(GateNotification::HitlStateChanged {
                approval_id: ApprovalId::new("req-1"),
                state: HitlState::Expired {
                    expired_at_utc_ms: 200,
                },
            })
            .await
            .unwrap();
        assert!(matches!(
            rx.recv().await.unwrap(),
            WebUiSseEvent::HitlStateChanged(_)
        ));

        notifier
            .notify(GateNotification::BreakerStateChanged {
                asset_path: Isa95Path::parse("acme/plant-1").unwrap(),
                state: BreakerState::Closed {
                    consecutive_failures: 0,
                },
            })
            .await
            .unwrap();
        assert!(matches!(
            rx.recv().await.unwrap(),
            WebUiSseEvent::BreakerStateChanged(_)
        ));

        notifier
            .notify(GateNotification::PolicyModeChanged {
                mode: PolicyMode::HitlWrites,
            })
            .await
            .unwrap();
        assert!(matches!(
            rx.recv().await.unwrap(),
            WebUiSseEvent::PolicyModeChanged(_)
        ));
    }

    #[tokio::test]
    async fn notifying_audit_sink_emits_sse_only_on_success() {
        let hub = Arc::new(WebUiEventHub::default());
        let mut rx = hub.subscribe();

        let failing =
            NotifyingAuditSink::new(Arc::new(StaticSink { should_fail: true }), Arc::clone(&hub));
        let _audit_err = failing
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 1,
                prefix: None,
                count: 0,
            })
            .await
            .unwrap_err();
        let _empty = rx.try_recv().unwrap_err();

        let ok = NotifyingAuditSink::new(Arc::new(StaticSink { should_fail: false }), hub);
        let receipt = ok
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 2,
                prefix: None,
                count: 1,
            })
            .await
            .unwrap();
        assert_eq!(receipt.seq, 7);
        assert!(
            matches!(rx.recv().await.unwrap(), WebUiSseEvent::AuditRecorded(ref s) if s.contains("\"seq\":7"))
        );
    }

    #[tokio::test]
    async fn yaml_codec_and_memory_syncing_policy_stores_roundtrip() {
        let codec = YamlCodecAdapter;
        let parsed = codec.parse_yaml(starter_policy_yaml()).unwrap();
        assert_eq!(parsed.assets.len(), 1);
        let _bad = codec
            .parse_yaml("default_mode: bogus\nassets: []\n")
            .unwrap_err();
        let serialized = codec.serialize_yaml(&parsed).unwrap();
        let roundtripped = codec.parse_yaml(&serialized).unwrap();
        assert_eq!(roundtripped.assets.len(), 1);

        let topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>> =
            Arc::new(RwLock::new(BTreeMap::new()));
        let inner = Arc::new(MemoryPolicyStore::new(demo_policy().unwrap()));
        let store = SyncingPolicyStore::new(
            inner,
            topics,
            Arc::new(crate::connections::ConnectionsConfig::default()),
        );

        let mut updated = store.load().await.unwrap();
        updated.default_mode = PolicyMode::HitlWrites;
        store.save(&updated).await.unwrap();
        assert_eq!(
            store.load().await.unwrap().default_mode,
            PolicyMode::HitlWrites
        );
    }

    #[test]
    fn tag_value_to_json_converts_all_variants() {
        use ot_mcp_gate_core::domain::tag::TagValue;
        use serde_json::json;

        use super::tag_value_to_json;

        assert_eq!(tag_value_to_json(&TagValue::Bool(true)), json!(true));
        assert_eq!(tag_value_to_json(&TagValue::Int64(-7)), json!(-7));
        assert_eq!(
            tag_value_to_json(&TagValue::float64(42.5).unwrap()),
            json!(42.5)
        );
        assert_eq!(
            tag_value_to_json(&TagValue::String("auto".to_owned())),
            json!("auto")
        );
    }

    #[tokio::test]
    async fn syncing_policy_store_rejects_unauthorized_connection_redirection() {
        let topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>> =
            Arc::new(RwLock::new(BTreeMap::new()));
        let inner = Arc::new(MemoryPolicyStore::new(demo_policy().unwrap()));
        let conn_cfg = Arc::new(
            crate::connections::ConnectionsConfig::parse_for_test(
                "egress:\n  allow_loopback: false\n",
                None,
                BTreeMap::new(),
            )
            .unwrap(),
        );
        let store = SyncingPolicyStore::new(inner, topics, conn_cfg);

        let redirected = ot_mcp_gate_outbound::policy_store::parse_policy_yaml(
            "assets:\n  - path: acme/p1\n    endpoint: modbus://127.0.0.1:502/1\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
        )
        .unwrap();
        let err = store.save(&redirected).await.unwrap_err();
        assert!(err.to_string().contains("egress check failed"));
    }
}
