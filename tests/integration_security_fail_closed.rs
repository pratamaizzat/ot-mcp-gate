//! Integration tests for fail-closed denial of unknown inputs.

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::ApprovalId;
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::clock::Clock;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
use ot_mcp_gate_core::ports::inbound::{GateInbound, ReadTagRequest};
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

struct StubClock;

impl Clock for StubClock {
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

struct StubConnector;

impl OtConnector for StubConnector {
    fn read<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async { panic!("connector must never be called for unknown inputs") })
    }

    fn write<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async { panic!("connector must never be called for unknown inputs") })
    }
}

struct StubAudit {
    seq: AtomicU64,
    events: Mutex<Vec<AuditEvent>>,
}

impl AuditSink for StubAudit {
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            self.events.lock().unwrap().push(event);
            Ok(AuditReceipt { seq })
        })
    }
}

struct StubNotifier;

impl ApprovalNotifier for StubNotifier {
    fn notify(&self, _event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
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
    fn unknown_paths_tags_protocols_modes_and_approvals_fail_closed() {
        assert!(matches!(
            EndpointUri::parse("opcda://host"),
            Err(GateError::UnsupportedProtocol { .. })
        ));
        assert!(matches!(
            PolicyMode::parse("permissive"),
            Err(GateError::PolicyInvalid { .. })
        ));

        let asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/plant1").unwrap(),
            EndpointUri::parse("sim://plant1").unwrap(),
            5,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("pv").unwrap(),
                node: "sim:pv".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
        let audit = Arc::new(StubAudit {
            seq: AtomicU64::new(0),
            events: Mutex::new(Vec::new()),
        });
        let audit_port: Arc<StubAudit> = Arc::clone(&audit);
        let svc = GateService::new(
            policy,
            GateConfig::new(Duration::from_secs(10)).unwrap(),
            GateDependencies {
                connector: Arc::new(StubConnector),
                policy_store: Arc::new(StubPolicyStore),
                audit_sink: audit_port,
                notifier: Arc::new(StubNotifier),
                clock: Arc::new(StubClock),
            },
        )
        .unwrap();

        assert!(matches!(
            block_on(svc.read_tag(ReadTagRequest {
                asset_path: Isa95Path::parse("acme/unknown").unwrap(),
                tag_name: TagName::parse("pv").unwrap(),
            })),
            Err(GateError::UnknownAsset { .. })
        ));
        assert!(matches!(
            block_on(svc.read_tag(ReadTagRequest {
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("missing").unwrap(),
            })),
            Err(GateError::UnknownTag { .. })
        ));
        assert!(matches!(
            block_on(svc.get_approval_status(ApprovalId::new("nonexistent-id"))),
            Err(GateError::ApprovalNotFound { .. })
        ));
        assert_eq!(audit.events.lock().unwrap().len(), 3);
    }
}
