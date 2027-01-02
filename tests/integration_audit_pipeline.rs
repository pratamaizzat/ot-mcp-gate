//! Integration tests for the fail-closed audit pipeline.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::{ApprovalId, ClientMetadata, OperatorId};
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::clock::Clock;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::hitl::{ApprovalNotifier, GateNotification};
use ot_mcp_gate_core::ports::inbound::{
    GateInbound, ReadTagRequest, SetPolicyModeRequest, WriteTagRequest,
};
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..100 {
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

struct NoopConnector;

impl OtConnector for NoopConnector {
    fn read<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async { TagValue::float64(12.0) })
    }

    fn write<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
    }
}

struct RecordingAudit {
    seq: AtomicU64,
    fail: AtomicBool,
    events: Mutex<Vec<AuditEvent>>,
}

impl AuditSink for RecordingAudit {
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(GateError::AuditFailed {
                    reason: "sink unavailable".to_owned(),
                });
            }
            let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            self.events.lock().unwrap().push(event);
            Ok(AuditReceipt { seq })
        })
    }
}

struct NoopNotifier;

impl ApprovalNotifier for NoopNotifier {
    fn notify(&self, _event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
    }
}

struct NoopPolicyStore;

impl PolicyStore for NoopPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async { Ok(Policy::default()) })
    }

    fn save<'a>(&'a self, _policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
    }
}

fn build() -> (GateService, Arc<RecordingAudit>) {
    let asset = AssetPolicy::from_tags(
        Isa95Path::parse("acme/plant1").unwrap(),
        EndpointUri::parse("sim://plant1").unwrap(),
        10,
        None,
        0,
        vec![
            TagPolicy {
                name: TagName::parse("pv").unwrap(),
                node: "sim:pv".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            },
            TagPolicy {
                name: TagName::parse("sp").unwrap(),
                node: "sim:sp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: None,
                bounds: ValueBounds {
                    min: Some(0.0),
                    max: Some(10.0),
                    ..ValueBounds::default()
                },
                history: false,
            },
        ],
    )
    .unwrap();
    let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
    let audit = Arc::new(RecordingAudit {
        seq: AtomicU64::new(0),
        fail: AtomicBool::new(false),
        events: Mutex::new(Vec::new()),
    });
    let audit_port: Arc<RecordingAudit> = Arc::clone(&audit);
    let svc = GateService::new(
        policy,
        GateConfig::new(Duration::from_secs(10)).unwrap(),
        GateDependencies {
            connector: Arc::new(NoopConnector),
            policy_store: Arc::new(NoopPolicyStore),
            audit_sink: audit_port,
            notifier: Arc::new(NoopNotifier),
            clock: Arc::new(StaticClock),
        },
    )
    .unwrap();
    (svc, audit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_list_and_status_operations_record_audit_events() {
        let (svc, audit) = build();
        drop(block_on(svc.list_assets(None)).unwrap());
        drop(block_on(svc.list_tags(Isa95Path::parse("acme/plant1").unwrap())).unwrap());
        drop(
            block_on(svc.read_tag(ReadTagRequest {
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("pv").unwrap(),
            }))
            .unwrap(),
        );
        assert!(matches!(
            block_on(svc.get_approval_status(ApprovalId::new("missing"))),
            Err(GateError::ApprovalNotFound { .. })
        ));
        let events = audit.events.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert!(matches!(events[0], AuditEvent::AssetsListed { .. }));
        assert!(matches!(events[1], AuditEvent::TagsListed { .. }));
        assert!(matches!(events[2], AuditEvent::ReadAllowed { .. }));
        assert!(matches!(
            events[3],
            AuditEvent::ApprovalStatusNotFound { .. }
        ));
    }

    #[test]
    fn write_denials_and_policy_updates_record_audit_events() {
        let (svc, audit) = build();
        assert!(matches!(
            block_on(svc.write_tag(WriteTagRequest {
                client: ClientMetadata {
                    client_id: "c1".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("sp").unwrap(),
                value: TagValue::float64(5.0).unwrap(),
                reason: None,
            })),
            Err(GateError::ReadOnlyMode)
        ));
        assert_eq!(
            block_on(svc.set_policy_mode(SetPolicyModeRequest {
                mode: PolicyMode::HitlWrites,
                operator_id: OperatorId::parse("op").unwrap(),
            })),
            Ok(PolicyMode::HitlWrites)
        );
        assert!(matches!(
            block_on(svc.write_tag(WriteTagRequest {
                client: ClientMetadata {
                    client_id: "c1".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("sp").unwrap(),
                value: TagValue::float64(99.0).unwrap(),
                reason: None,
            })),
            Err(GateError::BoundsViolation { .. })
        ));
        let events = audit.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], AuditEvent::WriteDenied { .. }));
        assert!(matches!(events[1], AuditEvent::PolicyUpdated { .. }));
        assert!(matches!(events[2], AuditEvent::BoundsDenied { .. }));
    }

    #[test]
    fn audit_sink_failure_blocks_read_write_and_policy_mutation() {
        let (svc, audit) = build();
        audit.fail.store(true, Ordering::SeqCst);

        let read_res = block_on(svc.read_tag(ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        }));
        assert!(matches!(read_res, Err(GateError::AuditFailed { .. })));

        let mode_res = block_on(svc.set_policy_mode(SetPolicyModeRequest {
            mode: PolicyMode::HitlWrites,
            operator_id: OperatorId::parse("op").unwrap(),
        }));
        assert!(matches!(mode_res, Err(GateError::AuditFailed { .. })));

        audit.fail.store(false, Ordering::SeqCst);
        let write_res = block_on(svc.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(5.0).unwrap(),
            reason: None,
        }));
        assert_eq!(write_res, Err(GateError::ReadOnlyMode));
    }
}
