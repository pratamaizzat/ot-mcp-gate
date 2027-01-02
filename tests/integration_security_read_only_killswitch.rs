//! Integration test for the global `read_only` master kill-switch.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::ClientMetadata;
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::clock::Clock;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
use ot_mcp_gate_core::ports::inbound::{GateInbound, WriteTagRequest};
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..50 {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
    }
    panic!("future did not resolve");
}

struct StaticClock;

impl Clock for StaticClock {
    fn now_utc_ms(&self) -> u64 {
        1_000
    }

    fn monotonic_now(&self) -> MonotonicMillis {
        MonotonicMillis::new(1_000)
    }

    fn sleep_until(&self, _deadline: MonotonicMillis) -> BoxFuture<'_, ()> {
        Box::pin(std::future::pending())
    }
}

struct CountingConnector {
    writes: AtomicUsize,
}

impl OtConnector for CountingConnector {
    fn read<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async { TagValue::float64(10.0) })
    }

    fn write<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            let _ = self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct CountingAudit {
    seq: AtomicU64,
}

impl AuditSink for CountingAudit {
    fn append(&self, _event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            Ok(AuditReceipt { seq })
        })
    }
}

struct CountingNotifier {
    notifications: AtomicUsize,
}

impl ApprovalNotifier for CountingNotifier {
    fn notify(&self, _event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
        Box::pin(async move {
            let _ = self.notifications.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    }
}

struct StubPolicyStore;

impl PolicyStore for StubPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async { Ok(Policy::default()) })
    }

    fn save<'a>(&'a self, _policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_default_blocks_writable_hitl_tag_without_enqueue() {
        let asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/plant1").unwrap(),
            EndpointUri::parse("sim://plant1").unwrap(),
            5,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("sp_temp").unwrap(),
                node: "sim:sp_temp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: Some("C".to_owned()),
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::default(), None, vec![asset]).unwrap();
        assert_eq!(policy.default_mode, PolicyMode::ReadOnly);

        let conn = Arc::new(CountingConnector {
            writes: AtomicUsize::new(0),
        });
        let notifier = Arc::new(CountingNotifier {
            notifications: AtomicUsize::new(0),
        });
        let conn_port: Arc<CountingConnector> = Arc::clone(&conn);
        let notifier_port: Arc<CountingNotifier> = Arc::clone(&notifier);
        let svc = GateService::new(
            policy,
            GateConfig::new(Duration::from_secs(30)).unwrap(),
            GateDependencies {
                connector: conn_port,
                policy_store: Arc::new(StubPolicyStore),
                audit_sink: Arc::new(CountingAudit {
                    seq: AtomicU64::new(0),
                }),
                notifier: notifier_port,
                clock: Arc::new(StaticClock),
            },
        )
        .unwrap();

        let res = block_on(svc.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "agent-1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_temp").unwrap(),
            value: TagValue::float64(75.0).unwrap(),
            reason: Some("override".to_owned()),
        }));
        assert_eq!(res, Err(GateError::ReadOnlyMode));
        assert_eq!(notifier.notifications.load(Ordering::SeqCst), 0);
        assert_eq!(conn.writes.load(Ordering::SeqCst), 0);
        assert_eq!(block_on(svc.list_pending_approvals()).unwrap().len(), 0);
    }
}
