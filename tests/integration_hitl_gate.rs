//! Integration tests for HITL write gate pre-checks, blocking, expiry, and audit-before-write.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::{ApprovalBootId, ClientMetadata, OperatorId};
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
    ApproveWriteRequest, GateInbound, ReadTagRequest, RejectWriteRequest, SetPolicyModeRequest,
    WriteTagRequest,
};
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut pinned = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..200 {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
    }
    panic!("future did not complete within poll budget");
}

fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    Pin::new(fut).poll(&mut cx)
}

struct MockClock {
    utc: AtomicU64,
    mono: AtomicU64,
}

impl MockClock {
    fn new(start: u64) -> Self {
        Self {
            utc: AtomicU64::new(start),
            mono: AtomicU64::new(start),
        }
    }

    fn advance(&self, delta_ms: u64) {
        let _ = self.utc.fetch_add(delta_ms, Ordering::SeqCst);
        let _ = self.mono.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

struct DeadlineFuture<'a> {
    clock: &'a MockClock,
    deadline: MonotonicMillis,
}

impl Future for DeadlineFuture<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.clock.monotonic_now() >= self.deadline {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Clock for MockClock {
    fn now_utc_ms(&self) -> u64 {
        self.utc.load(Ordering::SeqCst)
    }

    fn monotonic_now(&self) -> MonotonicMillis {
        MonotonicMillis::new(self.mono.load(Ordering::SeqCst))
    }

    fn sleep_until(&self, deadline: MonotonicMillis) -> BoxFuture<'_, ()> {
        Box::pin(DeadlineFuture {
            clock: self,
            deadline,
        })
    }
}

struct MockConnector {
    writes: AtomicUsize,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    trace: Arc<Mutex<Vec<&'static str>>>,
}

impl OtConnector for MockConnector {
    fn read<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move {
            if self.fail_reads.load(Ordering::SeqCst) {
                Err(GateError::ConnectorError {
                    reason: "read timeout".to_owned(),
                })
            } else {
                TagValue::float64(20.0)
            }
        })
    }

    fn write<'a>(
        &'a self,
        _endpoint: &'a EndpointUri,
        _node: &'a str,
        _value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            self.trace.lock().unwrap().push("connector_write");
            let _ = self.writes.fetch_add(1, Ordering::SeqCst);
            if self.fail_writes.load(Ordering::SeqCst) {
                Err(GateError::ConnectorError {
                    reason: "write timeout".to_owned(),
                })
            } else {
                Ok(())
            }
        })
    }
}

struct MockAudit {
    seq: AtomicU64,
    fail_approved: AtomicBool,
    events: Mutex<Vec<AuditEvent>>,
    trace: Arc<Mutex<Vec<&'static str>>>,
}

impl AuditSink for MockAudit {
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            if matches!(event, AuditEvent::HitlApproved { .. }) {
                if self.fail_approved.load(Ordering::SeqCst) {
                    return Err(GateError::AuditFailed {
                        reason: "approved audit failed".to_owned(),
                    });
                }
                self.trace.lock().unwrap().push("audit_hitl_approved");
            }
            let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            self.events.lock().unwrap().push(event);
            Ok(AuditReceipt { seq })
        })
    }
}

struct MockNotifier {
    count: AtomicUsize,
}

impl ApprovalNotifier for MockNotifier {
    fn notify(&self, event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
        Box::pin(async move {
            if matches!(event, GateNotification::HitlRequested(_)) {
                let _ = self.count.fetch_add(1, Ordering::SeqCst);
            }
            Ok(())
        })
    }
}

struct MockPolicyStore;

impl PolicyStore for MockPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async { Ok(Policy::default()) })
    }

    fn save<'a>(&'a self, _policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Harness {
    service: Arc<GateService>,
    clock: Arc<MockClock>,
    connector: Arc<MockConnector>,
    audit: Arc<MockAudit>,
    notifier: Arc<MockNotifier>,
    trace: Arc<Mutex<Vec<&'static str>>>,
}

fn setup() -> Harness {
    setup_with_boot_id(None)
}

fn setup_with_boot_id(boot_id: Option<ApprovalBootId>) -> Harness {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let asset = AssetPolicy {
        path: Isa95Path::parse("acme/plant1").unwrap(),
        endpoint: EndpointUri::parse("sim://plant1").unwrap(),
        connection: ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::default(),
        max_polls_per_second: 10,
        burst: 10,
        failure_threshold: 1,
        cooldown_duration: Duration::from_secs(10),
        coalesce_window_ms: 0,
        tags: [
            (
                TagName::parse("pv").unwrap(),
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
            ),
            (
                TagName::parse("sp").unwrap(),
                TagPolicy {
                    name: TagName::parse("sp").unwrap(),
                    node: "sim:sp".to_owned(),
                    data_type: DataType::Float64,
                    access: TagAccess::Write,
                    approval: ApprovalMode::HitlRequired,
                    units: Some("C".to_owned()),
                    bounds: ValueBounds {
                        min: Some(0.0),
                        max: Some(100.0),
                        ..ValueBounds::default()
                    },
                    history: false,
                },
            ),
        ]
        .into_iter()
        .collect(),
        history: None,
        alarms: None,
    };
    let policy = Policy::from_assets(PolicyMode::HitlWrites, None, vec![asset]).unwrap();
    let clock = Arc::new(MockClock::new(1_000));
    let connector = Arc::new(MockConnector {
        writes: AtomicUsize::new(0),
        fail_reads: AtomicBool::new(false),
        fail_writes: AtomicBool::new(false),
        trace: Arc::clone(&trace),
    });
    let audit = Arc::new(MockAudit {
        seq: AtomicU64::new(0),
        fail_approved: AtomicBool::new(false),
        events: Mutex::new(Vec::new()),
        trace: Arc::clone(&trace),
    });
    let notifier = Arc::new(MockNotifier {
        count: AtomicUsize::new(0),
    });
    let connector_port: Arc<MockConnector> = Arc::clone(&connector);
    let audit_port: Arc<MockAudit> = Arc::clone(&audit);
    let notifier_port: Arc<MockNotifier> = Arc::clone(&notifier);
    let clock_port: Arc<MockClock> = Arc::clone(&clock);
    let mut gate_config = GateConfig::new(Duration::from_secs(30)).unwrap();
    if let Some(id) = boot_id {
        gate_config = gate_config.with_approval_boot_id(id);
    }
    let service = Arc::new(
        GateService::new(
            policy,
            gate_config,
            GateDependencies {
                connector: connector_port,
                policy_store: Arc::new(MockPolicyStore),
                audit_sink: audit_port,
                notifier: notifier_port,
                clock: clock_port,
            },
        )
        .unwrap(),
    );
    Harness {
        service,
        clock,
        connector,
        audit,
        notifier,
        trace,
    }
}

fn write_req(val: f64) -> WriteTagRequest {
    WriteTagRequest {
        client: ClientMetadata {
            client_id: "agent-1".to_owned(),
        },
        asset_path: Isa95Path::parse("acme/plant1").unwrap(),
        tag_name: TagName::parse("sp").unwrap(),
        value: TagValue::float64(val).unwrap(),
        reason: Some("setpoint".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prechecks_reject_out_of_bounds_and_open_breaker_before_enqueue() {
        let h = setup();
        let oob = block_on(h.service.write_tag(write_req(105.0)));
        assert!(matches!(oob, Err(GateError::BoundsViolation { .. })));
        assert_eq!(h.notifier.count.load(Ordering::SeqCst), 0);

        h.connector.fail_reads.store(true, Ordering::SeqCst);
        let read_err = block_on(h.service.read_tag(ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        }));
        assert!(matches!(read_err, Err(GateError::ConnectorError { .. })));

        let open_err = block_on(h.service.write_tag(write_req(50.0)));
        assert!(matches!(open_err, Err(GateError::BreakerOpen { .. })));
        assert_eq!(h.notifier.count.load(Ordering::SeqCst), 0);
        assert_eq!(h.connector.writes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn audit_before_write_order_and_late_approval_at_exact_expiry() {
        let h = setup();
        let mut fut = h.service.write_tag(write_req(42.5));
        assert_eq!(poll_once(&mut fut), Poll::Pending);
        let id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();

        let status_mid = block_on(h.service.get_approval_status(id.clone())).unwrap();
        assert_eq!(status_mid.state.as_str(), "pending");

        let res = block_on(h.service.approve_write(ApproveWriteRequest {
            approval_id: id.clone(),
            operator_id: OperatorId::parse("alice").unwrap(),
            note: Some("checked".to_owned()),
        }))
        .unwrap();
        assert_eq!(res.state.as_str(), "executed");
        assert_eq!(
            *h.trace.lock().unwrap(),
            vec!["audit_hitl_approved", "connector_write"]
        );
        assert!(matches!(poll_once(&mut fut), Poll::Ready(Ok(_))));

        let mut expiring = h.service.write_tag(write_req(60.0));
        assert_eq!(poll_once(&mut expiring), Poll::Pending);
        let exp_id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        h.clock.advance(30_000);
        let late = block_on(h.service.approve_write(ApproveWriteRequest {
            approval_id: exp_id.clone(),
            operator_id: OperatorId::parse("bob").unwrap(),
            note: None,
        }));
        assert!(matches!(late, Err(GateError::ApprovalExpired { .. })));
        assert!(matches!(
            poll_once(&mut expiring),
            Poll::Ready(Err(GateError::ApprovalExpired { .. }))
        ));
        assert_eq!(
            block_on(h.service.get_approval_status(exp_id))
                .unwrap()
                .state
                .as_str(),
            "expired"
        );
        assert_eq!(h.connector.writes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn approval_time_rechecks_read_only_breaker_and_audit_failure() {
        let h = setup();
        let mut ro_fut = h.service.write_tag(write_req(30.0));
        assert_eq!(poll_once(&mut ro_fut), Poll::Pending);
        let ro_id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        assert_eq!(
            block_on(h.service.set_policy_mode(SetPolicyModeRequest {
                mode: PolicyMode::ReadOnly,
                operator_id: OperatorId::parse("lead").unwrap(),
            })),
            Ok(PolicyMode::ReadOnly)
        );
        let denied_ro = block_on(h.service.approve_write(ApproveWriteRequest {
            approval_id: ro_id.clone(),
            operator_id: OperatorId::parse("op").unwrap(),
            note: None,
        }));
        assert_eq!(denied_ro, Err(GateError::ReadOnlyMode));
        assert!(matches!(
            poll_once(&mut ro_fut),
            Poll::Ready(Err(GateError::ReadOnlyMode))
        ));
        assert_eq!(h.connector.writes.load(Ordering::SeqCst), 0);

        assert_eq!(
            block_on(h.service.set_policy_mode(SetPolicyModeRequest {
                mode: PolicyMode::HitlWrites,
                operator_id: OperatorId::parse("lead").unwrap(),
            })),
            Ok(PolicyMode::HitlWrites)
        );

        let mut audit_fail_fut = h.service.write_tag(write_req(35.0));
        assert_eq!(poll_once(&mut audit_fail_fut), Poll::Pending);
        let af_id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        h.audit.fail_approved.store(true, Ordering::SeqCst);
        let af_res = block_on(h.service.approve_write(ApproveWriteRequest {
            approval_id: af_id.clone(),
            operator_id: OperatorId::parse("op").unwrap(),
            note: None,
        }));
        assert!(matches!(af_res, Err(GateError::AuditFailed { .. })));
        assert_eq!(
            block_on(h.service.get_approval_status(af_id))
                .unwrap()
                .state
                .as_str(),
            "failed"
        );
        assert_eq!(h.connector.writes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn rejection_and_connector_write_failure_record_terminal_states() {
        let h = setup();
        let mut rej_fut = h.service.write_tag(write_req(20.0));
        assert_eq!(poll_once(&mut rej_fut), Poll::Pending);
        let rej_id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        let rej = block_on(h.service.reject_write(RejectWriteRequest {
            approval_id: rej_id.clone(),
            operator_id: OperatorId::parse("op-2").unwrap(),
            reason: Some("unsafe pressure".to_owned()),
        }))
        .unwrap();
        assert_eq!(rej.state.as_str(), "rejected");
        assert!(matches!(
            poll_once(&mut rej_fut),
            Poll::Ready(Err(GateError::ApprovalRejected { .. }))
        ));

        let mut fail_fut = h.service.write_tag(write_req(25.0));
        assert_eq!(poll_once(&mut fail_fut), Poll::Pending);
        let fail_id = block_on(h.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        h.connector.fail_writes.store(true, Ordering::SeqCst);
        let fail_res = block_on(h.service.approve_write(ApproveWriteRequest {
            approval_id: fail_id.clone(),
            operator_id: OperatorId::parse("op-1").unwrap(),
            note: None,
        }));
        assert!(matches!(fail_res, Err(GateError::ConnectorError { .. })));
        assert_eq!(
            block_on(h.service.get_approval_status(fail_id))
                .unwrap()
                .state
                .as_str(),
            "failed"
        );
    }

    #[test]
    fn approval_boot_id_propagates_and_isolates_instances_under_identical_clock() {
        let fixed = ApprovalBootId::from_bytes([
            0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xee, 0xff,
        ]);
        let configured = setup_with_boot_id(Some(fixed));
        let mut cfg_fut = configured.service.write_tag(write_req(40.0));
        assert_eq!(poll_once(&mut cfg_fut), Poll::Pending);
        let cfg_id = block_on(configured.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        assert_eq!(cfg_id.as_str(), "req_aabbccdd00112233445566778899eeff_1");

        let events = configured.audit.events.lock().unwrap();
        assert!(events.iter().any(|evt| matches!(
            evt,
            AuditEvent::HitlRequested { approval_id, .. }
                if approval_id.as_str() == "req_aabbccdd00112233445566778899eeff_1"
        )));
        drop(events);

        let a = setup();
        let b = setup();
        let mut fut_a = a.service.write_tag(write_req(50.0));
        let mut fut_b = b.service.write_tag(write_req(50.0));
        assert_eq!(poll_once(&mut fut_a), Poll::Pending);
        assert_eq!(poll_once(&mut fut_b), Poll::Pending);
        let id_a = block_on(a.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        let id_b = block_on(b.service.list_pending_approvals()).unwrap()[0]
            .id
            .clone();
        assert_ne!(id_a, id_b);
        assert!(matches!(
            block_on(b.service.get_approval_status(id_a)),
            Err(GateError::ApprovalNotFound { .. })
        ));
    }
}
