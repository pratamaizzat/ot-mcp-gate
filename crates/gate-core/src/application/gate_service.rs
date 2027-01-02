//! Core security gate orchestration service.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::application::hitl_coordinator::{
    EnqueueParams, ExpireOutcome, HitlCoordinator, PendingCheckOutcome,
};
use crate::application::read_coalescer::{CoalesceDecision, LeaderGuard, ReadCoalescer};
use crate::domain::audit::AuditEvent;
use crate::domain::circuit_breaker::{
    BreakerState, BreakerStatusSnapshot, CallPermit, CircuitBreaker, FailureOutcome,
    MonotonicMillis, RateLimiter,
};
use crate::domain::error::GateError;
use crate::domain::hitl::{ApprovalBootId, ApprovalId, HitlRequest, OperatorId};
use crate::domain::isa95::{Isa95Path, Isa95Prefix};
use crate::domain::policy::{
    AssetConnectionPolicy, AssetHealth, AssetHealthStatus, AssetSummary, EndpointUri, Policy,
    PolicyMode, TagSummary,
};
use crate::domain::tag::{DataType, TagValue};
use crate::ports::audit_sink::AuditSink;
use crate::ports::clock::Clock;
use crate::ports::future::{BoxFuture, Either, Select2};
use crate::ports::hitl::{ApprovalNotifier, GateNotification};
use crate::ports::inbound::{
    ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
    RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
    WriteTagRequest,
};
use crate::ports::ot_connector::{AssetTarget, OtConnector, ReadOutcome};
use crate::ports::policy_store::PolicyStore;

/// Runtime configuration for [`GateService`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateConfig {
    /// Time-to-live duration for pending HITL write approvals.
    pub hitl_timeout: Duration,
    /// Optional explicit boot ID scoping generated HITL approval identifiers.
    pub approval_boot_id: Option<ApprovalBootId>,
}

impl GateConfig {
    /// Constructs a validated [`GateConfig`], rejecting zero HITL timeouts.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if `hitl_timeout` is zero.
    pub fn new(hitl_timeout: Duration) -> Result<Self, GateError> {
        if hitl_timeout.is_zero() {
            return Err(GateError::PolicyInvalid {
                reason: "hitl_timeout must be non-zero".to_owned(),
            });
        }
        Ok(Self {
            hitl_timeout,
            approval_boot_id: None,
        })
    }

    /// Configures an explicit [`ApprovalBootId`] for generated HITL approval identifiers.
    #[must_use]
    pub const fn with_approval_boot_id(mut self, boot_id: ApprovalBootId) -> Self {
        self.approval_boot_id = Some(boot_id);
        self
    }
}

/// Outbound port dependencies injected manually into [`GateService`].
pub struct GateDependencies {
    /// OT protocol connector adapter.
    pub connector: Arc<dyn OtConnector>,
    /// Policy persistence adapter.
    pub policy_store: Arc<dyn PolicyStore>,
    /// Fail-closed append-only audit sink.
    pub audit_sink: Arc<dyn AuditSink>,
    /// Real-time operator UI notification channel.
    pub notifier: Arc<dyn ApprovalNotifier>,
    /// Deterministic wall-clock, monotonic clock, and async timer.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for GateDependencies {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateDependencies").finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct AssetRuntime {
    endpoint: EndpointUri,
    connection: AssetConnectionPolicy,
    breaker: CircuitBreaker,
    rate_limiter: RateLimiter,
    last_success_at_utc_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ReadPlan {
    endpoint: EndpointUri,
    connection: AssetConnectionPolicy,
    node: String,
    data_type: DataType,
    coalesce_window_ms: u64,
}

/// Pure Hexagonal security gate service coordinating policy, coalescer,
/// rate limiter, circuit breaker, HITL write gate, and fail-closed audit log.
pub struct GateService {
    connector: Arc<dyn OtConnector>,
    policy_store: Arc<dyn PolicyStore>,
    audit_sink: Arc<dyn AuditSink>,
    notifier: Arc<dyn ApprovalNotifier>,
    clock: Arc<dyn Clock>,
    config: GateConfig,
    policy: RwLock<Policy>,
    runtimes: Mutex<BTreeMap<Isa95Path, AssetRuntime>>,
    coalescer: ReadCoalescer,
    hitl: HitlCoordinator,
}

impl fmt::Debug for GateService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GateService")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GateService {
    /// Constructs a validated [`GateService`] with explicit manual DI wiring.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if `initial_policy` fails validation.
    pub fn new(
        initial_policy: Policy,
        config: GateConfig,
        deps: GateDependencies,
    ) -> Result<Self, GateError> {
        initial_policy.validate()?;
        let mut runtimes = BTreeMap::new();
        for (path, asset) in &initial_policy.assets {
            drop(runtimes.insert(
                path.clone(),
                AssetRuntime {
                    endpoint: asset.endpoint.clone(),
                    connection: asset.connection.clone(),
                    breaker: CircuitBreaker::new(asset.failure_threshold, asset.cooldown_duration)?,
                    rate_limiter: RateLimiter::new(asset.max_polls_per_second, asset.burst)?,
                    last_success_at_utc_ms: None,
                },
            ));
        }
        let hitl = config
            .approval_boot_id
            .map_or_else(HitlCoordinator::new, HitlCoordinator::with_boot_id);
        Ok(Self {
            connector: deps.connector,
            policy_store: deps.policy_store,
            audit_sink: deps.audit_sink,
            notifier: deps.notifier,
            clock: deps.clock,
            config,
            policy: RwLock::new(initial_policy),
            runtimes: Mutex::new(runtimes),
            coalescer: ReadCoalescer::new(),
            hitl,
        })
    }

    async fn audit(&self, event: AuditEvent) -> Result<(), GateError> {
        let _receipt = self.audit_sink.append(event).await?;
        Ok(())
    }

    async fn notify_best_effort(&self, notification: GateNotification) {
        if let Err(_err) = self.notifier.notify(notification).await {}
    }

    fn snapshot_policy(&self) -> Result<Policy, GateError> {
        self.policy
            .read()
            .map(|guard| guard.clone())
            .map_err(|_poison| GateError::InternalLockPoisoned { context: "policy" })
    }

    fn asset_runtime_snapshot(
        &self,
        path: &Isa95Path,
        asset: &crate::domain::policy::AssetPolicy,
    ) -> Result<(BreakerStatusSnapshot, Option<u64>), GateError> {
        let runtimes = self
            .runtimes
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "runtimes",
            })?;
        Ok(runtimes.get(path).map_or(
            (
                BreakerStatusSnapshot {
                    state: BreakerState::Closed {
                        consecutive_failures: 0,
                    },
                    failure_threshold: asset.failure_threshold,
                    cooldown_duration: asset.cooldown_duration,
                },
                None,
            ),
            |rt| (rt.breaker.snapshot(), rt.last_success_at_utc_ms),
        ))
    }

    fn is_asset_breaker_blocked(
        &self,
        path: &Isa95Path,
        now_mono: MonotonicMillis,
    ) -> Result<bool, GateError> {
        let runtimes = self
            .runtimes
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "runtimes",
            })?;
        Ok(runtimes
            .get(path)
            .is_some_and(|rt| rt.breaker.is_blocked_at(now_mono)))
    }

    fn acquire_read_permit(
        &self,
        path: &Isa95Path,
        now_mono: MonotonicMillis,
    ) -> Result<CallPermit, GateError> {
        let mut runtimes =
            self.runtimes
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "runtimes",
                })?;
        let runtime = runtimes
            .get_mut(path)
            .ok_or_else(|| GateError::UnknownAsset {
                path: path.as_str().to_owned(),
            })?;
        if runtime.breaker.is_blocked_at(now_mono) {
            return Err(GateError::BreakerOpen {
                asset: path.as_str().to_owned(),
            });
        }
        runtime.rate_limiter.try_acquire(path.as_str(), now_mono)?;
        runtime.breaker.begin_call(path.as_str(), now_mono)
    }

    fn acquire_write_permit(
        &self,
        path: &Isa95Path,
        now_mono: MonotonicMillis,
    ) -> Result<CallPermit, GateError> {
        let mut runtimes =
            self.runtimes
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "runtimes",
                })?;
        let runtime = runtimes
            .get_mut(path)
            .ok_or_else(|| GateError::UnknownAsset {
                path: path.as_str().to_owned(),
            })?;
        runtime.breaker.begin_call(path.as_str(), now_mono)
    }

    fn record_breaker_success(
        &self,
        path: &Isa95Path,
        permit: CallPermit,
        now_utc_ms: u64,
    ) -> Option<BreakerState> {
        let mut runtimes = self.runtimes.lock().ok()?;
        let runtime = runtimes.get_mut(path)?;
        let prev = runtime.breaker.state();
        runtime.breaker.record_success(permit);
        runtime.last_success_at_utc_ms = Some(now_utc_ms);
        let next = runtime.breaker.state();
        (prev != next).then_some(next)
    }

    fn record_breaker_failure(
        &self,
        path: &Isa95Path,
        permit: CallPermit,
        now_mono: MonotonicMillis,
    ) -> (FailureOutcome, Option<BreakerState>) {
        let Ok(mut runtimes) = self.runtimes.lock() else {
            return (FailureOutcome::StillClosed, None);
        };
        let Some(runtime) = runtimes.get_mut(path) else {
            return (FailureOutcome::StillClosed, None);
        };
        let prev = runtime.breaker.state();
        let outcome = runtime.breaker.record_failure(permit, now_mono);
        let next = runtime.breaker.state();
        let changed = (prev != next).then_some(next);
        (outcome, changed)
    }

    fn reconcile_runtimes(&self, new_policy: &Policy) -> Result<(), GateError> {
        let mut runtimes =
            self.runtimes
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "runtimes",
                })?;
        runtimes.retain(|path, _| new_policy.assets.contains_key(path));
        for (path, asset) in &new_policy.assets {
            let target_unchanged = runtimes.get(path).is_some_and(|rt| {
                rt.endpoint == asset.endpoint && rt.connection == asset.connection
            });
            if target_unchanged {
                if let Some(existing) = runtimes.get_mut(path) {
                    existing
                        .breaker
                        .reconfigure(asset.failure_threshold, asset.cooldown_duration)?;
                    existing
                        .rate_limiter
                        .reconfigure(asset.max_polls_per_second, asset.burst)?;
                }
            } else {
                drop(runtimes.insert(
                    path.clone(),
                    AssetRuntime {
                        endpoint: asset.endpoint.clone(),
                        connection: asset.connection.clone(),
                        breaker: CircuitBreaker::new(
                            asset.failure_threshold,
                            asset.cooldown_duration,
                        )?,
                        rate_limiter: RateLimiter::new(asset.max_polls_per_second, asset.burst)?,
                        last_success_at_utc_ms: None,
                    },
                ));
            }
        }
        Ok(())
    }

    fn plan_read(&self, request: &ReadTagRequest) -> Result<ReadPlan, GateError> {
        let policy = self
            .policy
            .read()
            .map_err(|_poison| GateError::InternalLockPoisoned { context: "policy" })?;
        let (asset, tag) = policy.lookup_tag(&request.asset_path, &request.tag_name)?;
        Ok(ReadPlan {
            endpoint: asset.endpoint.clone(),
            connection: asset.connection.clone(),
            node: tag.node.clone(),
            data_type: tag.data_type,
            coalesce_window_ms: asset.coalesce_window_ms,
        })
    }

    async fn execute_leader_read(
        &self,
        request: &ReadTagRequest,
        plan: ReadPlan,
        guard: Option<LeaderGuard>,
    ) -> Result<ReadOutcome, GateError> {
        let now_mono = self.clock.monotonic_now();
        let permit = match self.acquire_read_permit(&request.asset_path, now_mono) {
            Ok(p) => p,
            Err(err) => {
                if let Some(g) = guard {
                    g.complete_err(err.clone());
                }
                self.audit_read_precheck_denial(request, &err).await?;
                return Err(err);
            }
        };

        let target = AssetTarget {
            asset_path: &request.asset_path,
            endpoint: &plan.endpoint,
            connection: &plan.connection,
        };
        let raw_result = self
            .connector
            .read_asset(&target, &plan.node, plan.data_type)
            .await
            .and_then(|val| validate_returned_type(plan.data_type, val));

        match raw_result {
            Ok(value) => self.finish_read_ok(request, permit, value, guard).await,
            Err(err) => self.finish_read_err(request, permit, err, guard).await,
        }
    }

    async fn audit_read_precheck_denial(
        &self,
        request: &ReadTagRequest,
        err: &GateError,
    ) -> Result<(), GateError> {
        let ts = self.clock.now_utc_ms();
        let event = match err {
            GateError::RateLimitExceeded { .. } => AuditEvent::RateLimitDenied {
                timestamp_utc_ms: ts,
                asset_path: request.asset_path.clone(),
                tag_name: request.tag_name.clone(),
            },
            GateError::BreakerOpen { .. } => AuditEvent::BreakerOpenDenied {
                timestamp_utc_ms: ts,
                asset_path: request.asset_path.clone(),
                tag_name: request.tag_name.clone(),
            },
            other @ (GateError::InvalidIsa95Path { .. }
            | GateError::InvalidTagName { .. }
            | GateError::InvalidOperatorId { .. }
            | GateError::InvalidEndpointUri { .. }
            | GateError::UnsupportedProtocol { .. }
            | GateError::NonFiniteFloat
            | GateError::TypeMismatch { .. }
            | GateError::BoundsViolation { .. }
            | GateError::PolicyInvalid { .. }
            | GateError::PolicyDenied { .. }
            | GateError::ReadOnlyMode
            | GateError::UnknownAsset { .. }
            | GateError::UnknownTag { .. }
            | GateError::BatchSizeExceeded { .. }
            | GateError::ApprovalNotFound { .. }
            | GateError::ApprovalExpired { .. }
            | GateError::ApprovalInvalidState { .. }
            | GateError::ApprovalRejected { .. }
            | GateError::AuditFailed { .. }
            | GateError::ConnectorError { .. }
            | GateError::WriteOutcomeUnknown { .. }
            | GateError::PolicyStoreError { .. }
            | GateError::InternalLockPoisoned { .. }) => AuditEvent::ReadDenied {
                timestamp_utc_ms: ts,
                asset_path: request.asset_path.clone(),
                tag_name: request.tag_name.clone(),
                reason: other.to_string(),
            },
        };
        self.audit(event).await
    }

    async fn finish_read_ok(
        &self,
        request: &ReadTagRequest,
        permit: CallPermit,
        value: TagValue,
        guard: Option<LeaderGuard>,
    ) -> Result<ReadOutcome, GateError> {
        let now_mono = self.clock.monotonic_now();
        let now_utc = self.clock.now_utc_ms();
        if let Some(new_state) = self.record_breaker_success(&request.asset_path, permit, now_utc) {
            self.notify_best_effort(GateNotification::BreakerStateChanged {
                asset_path: request.asset_path.clone(),
                state: new_state,
            })
            .await;
        }
        if let Some(g) = guard {
            g.complete_ok(value.clone(), now_mono, now_utc);
        }
        self.audit(AuditEvent::ReadAllowed {
            timestamp_utc_ms: now_utc,
            asset_path: request.asset_path.clone(),
            tag_name: request.tag_name.clone(),
            coalesced: false,
        })
        .await?;
        Ok(ReadOutcome {
            value,
            coalesced: false,
            timestamp_utc_ms: now_utc,
        })
    }

    async fn finish_read_err(
        &self,
        request: &ReadTagRequest,
        permit: CallPermit,
        err: GateError,
        guard: Option<LeaderGuard>,
    ) -> Result<ReadOutcome, GateError> {
        let now_mono = self.clock.monotonic_now();
        let now_utc = self.clock.now_utc_ms();
        let (outcome, changed) = self.record_breaker_failure(&request.asset_path, permit, now_mono);
        if let Some(g) = guard {
            g.complete_err(err.clone());
        }
        if outcome == FailureOutcome::TrippedToOpen {
            self.audit(AuditEvent::BreakerTripped {
                timestamp_utc_ms: now_utc,
                asset_path: request.asset_path.clone(),
                reason: err.to_string(),
            })
            .await?;
        }
        if let Some(new_state) = changed {
            self.notify_best_effort(GateNotification::BreakerStateChanged {
                asset_path: request.asset_path.clone(),
                state: new_state,
            })
            .await;
        }
        self.audit(AuditEvent::ReadDenied {
            timestamp_utc_ms: now_utc,
            asset_path: request.asset_path.clone(),
            tag_name: request.tag_name.clone(),
            reason: err.to_string(),
        })
        .await?;
        Err(err)
    }

    async fn fail_expired_request(
        &self,
        expired: HitlRequest,
        sender: Option<
            crate::application::hitl_coordinator::OneshotSender<Result<WriteTagOutcome, GateError>>,
        >,
    ) -> Result<HitlRequest, GateError> {
        let err = GateError::ApprovalExpired {
            approval_id: expired.id.as_str().to_owned(),
        };
        if let Some(tx) = sender {
            tx.send(Err(err.clone()));
        }
        self.audit(AuditEvent::HitlExpired {
            timestamp_utc_ms: self.clock.now_utc_ms(),
            approval_id: expired.id.clone(),
            asset_path: expired.asset_path,
            tag_name: expired.tag_name,
        })
        .await?;
        self.notify_best_effort(GateNotification::HitlStateChanged {
            approval_id: expired.id,
            state: expired.state,
        })
        .await;
        Err(err)
    }

    async fn fail_pending_approval(
        &self,
        req: &HitlRequest,
        err: GateError,
        audit_event: AuditEvent,
    ) -> Result<HitlRequest, GateError> {
        let (failed_req, sender) =
            self.hitl
                .mark_failed(&req.id, err.to_string(), self.clock.now_utc_ms())?;
        if let Some(tx) = sender {
            tx.send(Err(err.clone()));
        }
        self.audit(audit_event).await?;
        self.notify_best_effort(GateNotification::HitlStateChanged {
            approval_id: failed_req.id,
            state: failed_req.state,
        })
        .await;
        Err(err)
    }

    fn verify_write_prechecks_at_approval(
        &self,
        req: &HitlRequest,
        now_mono: MonotonicMillis,
    ) -> Result<(EndpointUri, AssetConnectionPolicy), Box<(GateError, AuditEvent)>> {
        let ts = self.clock.now_utc_ms();
        let policy = self.snapshot_policy().map_err(|err| {
            let evt = AuditEvent::WriteDenied {
                timestamp_utc_ms: ts,
                asset_path: req.asset_path.clone(),
                tag_name: req.tag_name.clone(),
                reason: err.to_string(),
            };
            Box::new((err, evt))
        })?;
        let (asset, tag) = policy
            .authorize_write(&req.asset_path, &req.tag_name)
            .map_err(|err| {
                let evt = AuditEvent::WriteDenied {
                    timestamp_utc_ms: ts,
                    asset_path: req.asset_path.clone(),
                    tag_name: req.tag_name.clone(),
                    reason: err.to_string(),
                };
                Box::new((err, evt))
            })?;
        tag.bounds
            .check(tag.data_type, &req.proposed_value)
            .map_err(|err| {
                let evt = AuditEvent::BoundsDenied {
                    timestamp_utc_ms: ts,
                    asset_path: req.asset_path.clone(),
                    tag_name: req.tag_name.clone(),
                    reason: err.to_string(),
                };
                Box::new((err, evt))
            })?;
        let blocked = self
            .is_asset_breaker_blocked(&req.asset_path, now_mono)
            .map_err(|err| {
                let evt = AuditEvent::WriteDenied {
                    timestamp_utc_ms: ts,
                    asset_path: req.asset_path.clone(),
                    tag_name: req.tag_name.clone(),
                    reason: err.to_string(),
                };
                Box::new((err, evt))
            })?;
        if blocked {
            return Err(Box::new((
                GateError::BreakerOpen {
                    asset: req.asset_path.as_str().to_owned(),
                },
                AuditEvent::BreakerOpenDenied {
                    timestamp_utc_ms: ts,
                    asset_path: req.asset_path.clone(),
                    tag_name: req.tag_name.clone(),
                },
            )));
        }
        Ok((asset.endpoint.clone(), asset.connection.clone()))
    }

    async fn execute_approved_write(
        &self,
        approved_req: HitlRequest,
        target_cfg: (EndpointUri, AssetConnectionPolicy),
        operator_id: OperatorId,
        note: Option<String>,
    ) -> Result<HitlRequest, GateError> {
        if let Err(audit_err) = self
            .audit(AuditEvent::HitlApproved {
                timestamp_utc_ms: self.clock.now_utc_ms(),
                approval_id: approved_req.id.clone(),
                operator_id: operator_id.clone(),
                note,
                asset_path: approved_req.asset_path.clone(),
                tag_name: approved_req.tag_name.clone(),
                node: approved_req.node.clone(),
                proposed_value: approved_req.proposed_value.clone(),
            })
            .await
        {
            let (failed_req, sender) = self.hitl.mark_failed(
                &approved_req.id,
                audit_err.to_string(),
                self.clock.now_utc_ms(),
            )?;
            if let Some(tx) = sender {
                tx.send(Err(audit_err.clone()));
            }
            self.notify_best_effort(GateNotification::HitlStateChanged {
                approval_id: failed_req.id,
                state: failed_req.state,
            })
            .await;
            return Err(audit_err);
        }

        let permit =
            match self.acquire_write_permit(&approved_req.asset_path, self.clock.monotonic_now()) {
                Ok(p) => p,
                Err(err) => {
                    let ts = self.clock.now_utc_ms();
                    let evt = AuditEvent::BreakerOpenDenied {
                        timestamp_utc_ms: ts,
                        asset_path: approved_req.asset_path.clone(),
                        tag_name: approved_req.tag_name.clone(),
                    };
                    return self.fail_pending_approval(&approved_req, err, evt).await;
                }
            };

        let (endpoint, connection) = target_cfg;
        let target = AssetTarget {
            asset_path: &approved_req.asset_path,
            endpoint: &endpoint,
            connection: &connection,
        };
        let transport_security = self.connector.transport_security_label(&target);
        let write_res = self
            .connector
            .write_asset(&target, &approved_req.node, &approved_req.proposed_value)
            .await;

        match write_res {
            Ok(()) => {
                self.finish_write_ok(approved_req, permit, operator_id, transport_security)
                    .await
            }
            Err(err) => {
                self.finish_write_err(approved_req, permit, operator_id, err, transport_security)
                    .await
            }
        }
    }

    async fn finish_write_ok(
        &self,
        approved_req: HitlRequest,
        permit: CallPermit,
        operator_id: OperatorId,
        transport_security: Option<String>,
    ) -> Result<HitlRequest, GateError> {
        let now_utc = self.clock.now_utc_ms();
        if let Some(new_state) =
            self.record_breaker_success(&approved_req.asset_path, permit, now_utc)
        {
            self.notify_best_effort(GateNotification::BreakerStateChanged {
                asset_path: approved_req.asset_path.clone(),
                state: new_state,
            })
            .await;
        }
        self.coalescer
            .invalidate(&approved_req.asset_path, &approved_req.tag_name);
        let (executed_req, sender) = self.hitl.mark_executed(&approved_req.id, now_utc)?;
        self.audit(AuditEvent::WriteExecuted {
            timestamp_utc_ms: now_utc,
            approval_id: executed_req.id.clone(),
            operator_id: operator_id.clone(),
            asset_path: executed_req.asset_path.clone(),
            tag_name: executed_req.tag_name.clone(),
            value: executed_req.proposed_value.clone(),
            transport_security,
        })
        .await?;
        if let Some(tx) = sender {
            tx.send(Ok(WriteTagOutcome {
                approval_id: executed_req.id.clone(),
                operator_id,
                value: executed_req.proposed_value.clone(),
                executed_at_utc_ms: now_utc,
            }));
        }
        self.notify_best_effort(GateNotification::HitlStateChanged {
            approval_id: executed_req.id.clone(),
            state: executed_req.state.clone(),
        })
        .await;
        Ok(executed_req)
    }

    async fn finish_write_err(
        &self,
        approved_req: HitlRequest,
        permit: CallPermit,
        operator_id: OperatorId,
        err: GateError,
        transport_security: Option<String>,
    ) -> Result<HitlRequest, GateError> {
        let now_mono = self.clock.monotonic_now();
        let now_utc = self.clock.now_utc_ms();
        let outcome_unknown = matches!(err, GateError::WriteOutcomeUnknown { .. });
        if outcome_unknown {
            self.coalescer
                .invalidate(&approved_req.asset_path, &approved_req.tag_name);
        }
        let (outcome, changed) =
            self.record_breaker_failure(&approved_req.asset_path, permit, now_mono);
        if outcome == FailureOutcome::TrippedToOpen {
            self.audit(AuditEvent::BreakerTripped {
                timestamp_utc_ms: now_utc,
                asset_path: approved_req.asset_path.clone(),
                reason: err.to_string(),
            })
            .await?;
        }
        if let Some(new_state) = changed {
            self.notify_best_effort(GateNotification::BreakerStateChanged {
                asset_path: approved_req.asset_path.clone(),
                state: new_state,
            })
            .await;
        }
        let (failed_req, sender) =
            self.hitl
                .mark_failed(&approved_req.id, err.to_string(), now_utc)?;
        let audit_event = if outcome_unknown {
            AuditEvent::WriteOutcomeUnknown {
                timestamp_utc_ms: now_utc,
                approval_id: failed_req.id.clone(),
                operator_id,
                asset_path: failed_req.asset_path.clone(),
                tag_name: failed_req.tag_name.clone(),
                reason: err.to_string(),
                transport_security,
            }
        } else {
            AuditEvent::WriteFailed {
                timestamp_utc_ms: now_utc,
                approval_id: failed_req.id.clone(),
                operator_id,
                asset_path: failed_req.asset_path.clone(),
                tag_name: failed_req.tag_name.clone(),
                reason: err.to_string(),
                transport_security,
            }
        };
        self.audit(audit_event).await?;
        if let Some(tx) = sender {
            tx.send(Err(err.clone()));
        }
        self.notify_best_effort(GateNotification::HitlStateChanged {
            approval_id: failed_req.id.clone(),
            state: failed_req.state.clone(),
        })
        .await;
        Err(err)
    }

    async fn await_hitl_resolution(
        &self,
        id: &ApprovalId,
        receiver: crate::application::hitl_coordinator::OneshotReceiver<
            Result<WriteTagOutcome, GateError>,
        >,
        expires_at_mono: MonotonicMillis,
    ) -> Result<WriteTagOutcome, GateError> {
        let sleep = self.clock.sleep_until(expires_at_mono);
        match Select2::new(receiver, sleep).await {
            Either::Left(Ok(outcome)) => outcome,
            Either::Left(Err(err)) => Err(err),
            Either::Right(()) => match self.hitl.try_expire(
                id,
                self.clock.monotonic_now(),
                self.clock.now_utc_ms(),
            )? {
                ExpireOutcome::Expired(expired, _sender) => {
                    self.audit(AuditEvent::HitlExpired {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        approval_id: expired.id.clone(),
                        asset_path: expired.asset_path,
                        tag_name: expired.tag_name,
                    })
                    .await?;
                    self.notify_best_effort(GateNotification::HitlStateChanged {
                        approval_id: expired.id.clone(),
                        state: expired.state,
                    })
                    .await;
                    Err(GateError::ApprovalExpired {
                        approval_id: expired.id.as_str().to_owned(),
                    })
                }
                ExpireOutcome::NotExpired => {
                    let status = self.hitl.get_status(id)?;
                    Err(GateError::ApprovalInvalidState {
                        approval_id: id.as_str().to_owned(),
                        reason: format!("unexpected state `{}`", status.state.as_str()),
                    })
                }
            },
        }
    }

    async fn apply_validated_policy(
        &self,
        candidate: Policy,
        operator_id: OperatorId,
    ) -> Result<Policy, GateError> {
        if let Err(err) = candidate.validate() {
            self.audit(AuditEvent::PolicyUpdateDenied {
                timestamp_utc_ms: self.clock.now_utc_ms(),
                operator_id: operator_id.as_str().to_owned(),
                reason: err.to_string(),
            })
            .await?;
            return Err(err);
        }
        if let Err(err) = self.policy_store.save(&candidate).await {
            self.audit(AuditEvent::PolicyUpdateDenied {
                timestamp_utc_ms: self.clock.now_utc_ms(),
                operator_id: operator_id.as_str().to_owned(),
                reason: err.to_string(),
            })
            .await?;
            return Err(err);
        }
        self.audit(AuditEvent::PolicyUpdated {
            timestamp_utc_ms: self.clock.now_utc_ms(),
            operator_id,
            mode: candidate.default_mode,
            asset_count: candidate.assets.len(),
        })
        .await?;
        self.reconcile_runtimes(&candidate)?;
        let new_mode = candidate.default_mode;
        {
            let mut active = self
                .policy
                .write()
                .map_err(|_poison| GateError::InternalLockPoisoned { context: "policy" })?;
            *active = candidate.clone();
        }
        self.notify_best_effort(GateNotification::PolicyModeChanged { mode: new_mode })
            .await;
        Ok(candidate)
    }
}

fn validate_returned_type(expected: DataType, value: TagValue) -> Result<TagValue, GateError> {
    if value.data_type() != expected {
        return Err(GateError::TypeMismatch {
            expected: expected.as_str(),
            actual: value.data_type().as_str(),
        });
    }
    Ok(value)
}

impl GateInbound for GateService {
    fn list_assets(
        &self,
        prefix: Option<Isa95Prefix>,
    ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
        Box::pin(async move {
            let policy = self.snapshot_policy()?;
            let mut summaries = Vec::new();
            for asset in policy.matching_assets(prefix.as_ref()) {
                let (read_only_tag_count, writable_tag_count) = asset.access_counts();
                let (breaker, last_success_at_utc_ms) =
                    self.asset_runtime_snapshot(&asset.path, asset)?;
                let health_status =
                    AssetHealthStatus::from_breaker(breaker.state, last_success_at_utc_ms);
                summaries.push(AssetSummary {
                    path: asset.path.clone(),
                    scheme: asset.endpoint.scheme(),
                    endpoint: asset.endpoint.clone(),
                    connection_profile: asset.connection.profile.clone(),
                    allow_insecure_plaintext: asset.connection.allow_insecure_plaintext,
                    read_only_tag_count,
                    writable_tag_count,
                    breaker_state: breaker.state.as_str().to_owned(),
                    consecutive_failures: breaker.consecutive_failures(),
                    health_status,
                    last_success_at_utc_ms,
                    healthy: matches!(breaker.state, BreakerState::Closed { .. }),
                });
            }
            self.audit(AuditEvent::AssetsListed {
                timestamp_utc_ms: self.clock.now_utc_ms(),
                prefix: prefix.map(|p| p.as_str().to_owned()),
                count: summaries.len(),
            })
            .await?;
            Ok(summaries)
        })
    }

    fn list_tags(
        &self,
        asset_path: Isa95Path,
    ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
        Box::pin(async move {
            let policy = self.snapshot_policy()?;
            match policy.lookup_asset(&asset_path) {
                Ok(asset) => {
                    let tags: Vec<TagSummary> = asset
                        .tags
                        .values()
                        .map(crate::domain::policy::TagPolicy::summary)
                        .collect();
                    self.audit(AuditEvent::TagsListed {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path,
                        count: tags.len(),
                        allowed: true,
                    })
                    .await?;
                    Ok(tags)
                }
                Err(err) => {
                    self.audit(AuditEvent::TagsListed {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path,
                        count: 0,
                        allowed: false,
                    })
                    .await?;
                    Err(err)
                }
            }
        })
    }

    fn read_tag(&self, request: ReadTagRequest) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
        Box::pin(async move {
            let plan = match self.plan_read(&request) {
                Ok(plan) => plan,
                Err(err) => {
                    self.audit(AuditEvent::ReadDenied {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path: request.asset_path,
                        tag_name: request.tag_name,
                        reason: err.to_string(),
                    })
                    .await?;
                    return Err(err);
                }
            };

            let decision = self.coalescer.acquire(
                &request.asset_path,
                &request.tag_name,
                plan.coalesce_window_ms,
                self.clock.monotonic_now(),
            )?;

            match decision {
                CoalesceDecision::CacheHit(outcome) => {
                    self.audit(AuditEvent::ReadAllowed {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path: request.asset_path,
                        tag_name: request.tag_name,
                        coalesced: true,
                    })
                    .await?;
                    Ok(outcome)
                }
                CoalesceDecision::Follower(fut) => match fut.await {
                    Ok(outcome) => {
                        self.audit(AuditEvent::ReadAllowed {
                            timestamp_utc_ms: self.clock.now_utc_ms(),
                            asset_path: request.asset_path,
                            tag_name: request.tag_name,
                            coalesced: true,
                        })
                        .await?;
                        Ok(outcome)
                    }
                    Err(err) => {
                        self.audit(AuditEvent::ReadDenied {
                            timestamp_utc_ms: self.clock.now_utc_ms(),
                            asset_path: request.asset_path,
                            tag_name: request.tag_name,
                            reason: err.to_string(),
                        })
                        .await?;
                        Err(err)
                    }
                },
                CoalesceDecision::Leader(guard) => {
                    self.execute_leader_read(&request, plan, Some(guard)).await
                }
                CoalesceDecision::Bypass => self.execute_leader_read(&request, plan, None).await,
            }
        })
    }

    fn read_tags(
        &self,
        request: ReadTagsRequest,
    ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
        Box::pin(async move {
            let limit = self.snapshot_policy()?.max_read_batch_size;
            if request.items.len() > limit {
                let err = GateError::BatchSizeExceeded {
                    requested: request.items.len(),
                    limit,
                };
                if let Some(first) = request.items.first() {
                    self.audit(AuditEvent::ReadDenied {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path: first.asset_path.clone(),
                        tag_name: first.tag_name.clone(),
                        reason: err.to_string(),
                    })
                    .await?;
                }
                return Err(err);
            }
            let mut results = Vec::with_capacity(request.items.len());
            for item in request.items {
                let asset_path = item.asset_path.clone();
                let tag_name = item.tag_name.clone();
                let result = self.read_tag(item).await;
                results.push(ReadTagItem {
                    asset_path,
                    tag_name,
                    result,
                });
            }
            Ok(results)
        })
    }

    fn write_tag(
        &self,
        request: WriteTagRequest,
    ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
        Box::pin(async move {
            let policy = self.snapshot_policy()?;
            let (_asset, tag) = match policy.authorize_write(&request.asset_path, &request.tag_name)
            {
                Ok(pair) => pair,
                Err(err) => {
                    self.audit(AuditEvent::WriteDenied {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path: request.asset_path,
                        tag_name: request.tag_name,
                        reason: err.to_string(),
                    })
                    .await?;
                    return Err(err);
                }
            };

            let value = match request.value.coerce_for_write(tag.data_type) {
                Ok(coerced) => coerced,
                Err(err) => {
                    self.audit(AuditEvent::BoundsDenied {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        asset_path: request.asset_path,
                        tag_name: request.tag_name,
                        reason: err.to_string(),
                    })
                    .await?;
                    return Err(err);
                }
            };

            if let Err(err) = tag.bounds.check(tag.data_type, &value) {
                self.audit(AuditEvent::BoundsDenied {
                    timestamp_utc_ms: self.clock.now_utc_ms(),
                    asset_path: request.asset_path,
                    tag_name: request.tag_name,
                    reason: err.to_string(),
                })
                .await?;
                return Err(err);
            }

            let now_mono = self.clock.monotonic_now();
            if self.is_asset_breaker_blocked(&request.asset_path, now_mono)? {
                let err = GateError::BreakerOpen {
                    asset: request.asset_path.as_str().to_owned(),
                };
                self.audit(AuditEvent::BreakerOpenDenied {
                    timestamp_utc_ms: self.clock.now_utc_ms(),
                    asset_path: request.asset_path,
                    tag_name: request.tag_name,
                })
                .await?;
                return Err(err);
            }

            let now_utc = self.clock.now_utc_ms();
            let timeout_ms =
                u64::try_from(self.config.hitl_timeout.as_millis()).unwrap_or(u64::MAX);
            let expires_at_utc = now_utc.saturating_add(timeout_ms);
            let id = self.hitl.next_approval_id();
            let node = tag.node.clone();
            let bounds = tag.bounds.clone();

            self.audit(AuditEvent::HitlRequested {
                timestamp_utc_ms: now_utc,
                approval_id: id.clone(),
                client_id: request.client.client_id.clone(),
                asset_path: request.asset_path.clone(),
                tag_name: request.tag_name.clone(),
                node: node.clone(),
                proposed_value: value.clone(),
                expires_at_utc_ms: expires_at_utc,
            })
            .await?;

            let (hitl_req, receiver) = self.hitl.enqueue(
                id.clone(),
                EnqueueParams {
                    client: request.client,
                    asset_path: request.asset_path,
                    tag_name: request.tag_name,
                    node,
                    proposed_value: value,
                    bounds,
                    reason: request.reason,
                    created_at_utc_ms: now_utc,
                    created_at_mono: now_mono,
                    hitl_timeout: self.config.hitl_timeout,
                },
            )?;
            let expires_at_mono = hitl_req.expires_at_mono;
            if let Err(err) = self
                .notifier
                .notify(GateNotification::HitlRequested(Box::new(hitl_req)))
                .await
            {
                drop(
                    self.hitl
                        .mark_failed(&id, err.to_string(), self.clock.now_utc_ms())?,
                );
                return Err(err);
            }

            self.await_hitl_resolution(&id, receiver, expires_at_mono)
                .await
        })
    }

    fn get_approval_status(
        &self,
        approval_id: ApprovalId,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
        Box::pin(async move {
            match self.hitl.get_status(&approval_id) {
                Ok(snapshot) => {
                    self.audit(AuditEvent::ApprovalStatusQueried {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        approval_id,
                        state: snapshot.state.as_str().to_owned(),
                    })
                    .await?;
                    Ok(snapshot)
                }
                Err(err) => {
                    self.audit(AuditEvent::ApprovalStatusNotFound {
                        timestamp_utc_ms: self.clock.now_utc_ms(),
                        approval_id,
                    })
                    .await?;
                    Err(err)
                }
            }
        })
    }

    fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>> {
        Box::pin(async move { self.hitl.list_pending() })
    }

    fn approve_write(
        &self,
        request: ApproveWriteRequest,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
        Box::pin(async move {
            let now_mono = self.clock.monotonic_now();
            let now_utc = self.clock.now_utc_ms();

            let pending_req =
                match self
                    .hitl
                    .check_pending_or_expire(&request.approval_id, now_mono, now_utc)?
                {
                    PendingCheckOutcome::Valid(req) => *req,
                    PendingCheckOutcome::Expired(expired, sender) => {
                        return self.fail_expired_request(*expired, sender).await;
                    }
                };

            let target_cfg = match self.verify_write_prechecks_at_approval(&pending_req, now_mono) {
                Ok(cfg) => cfg,
                Err(boxed) => {
                    let (err, audit_event) = *boxed;
                    return self
                        .fail_pending_approval(&pending_req, err, audit_event)
                        .await;
                }
            };

            let approved_req = match self.hitl.try_approve(
                &request.approval_id,
                request.operator_id.clone(),
                request.note.clone(),
                now_mono,
                now_utc,
            )? {
                PendingCheckOutcome::Valid(req) => *req,
                PendingCheckOutcome::Expired(expired, sender) => {
                    return self.fail_expired_request(*expired, sender).await;
                }
            };

            self.execute_approved_write(approved_req, target_cfg, request.operator_id, request.note)
                .await
        })
    }

    fn reject_write(
        &self,
        request: RejectWriteRequest,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
        Box::pin(async move {
            let now_mono = self.clock.monotonic_now();
            let now_utc = self.clock.now_utc_ms();
            let (outcome, sender) = self.hitl.try_reject(
                &request.approval_id,
                request.operator_id.clone(),
                request.reason.clone(),
                now_mono,
                now_utc,
            )?;
            let rejected_req = match outcome {
                PendingCheckOutcome::Valid(req) => *req,
                PendingCheckOutcome::Expired(expired, exp_sender) => {
                    return self.fail_expired_request(*expired, exp_sender).await;
                }
            };
            if let Some(tx) = sender {
                tx.send(Err(GateError::ApprovalRejected {
                    approval_id: rejected_req.id.as_str().to_owned(),
                    operator_id: request.operator_id.as_str().to_owned(),
                    reason: request.reason.clone(),
                }));
            }
            self.audit(AuditEvent::HitlRejected {
                timestamp_utc_ms: now_utc,
                approval_id: rejected_req.id.clone(),
                operator_id: request.operator_id,
                reason: request.reason,
                asset_path: rejected_req.asset_path.clone(),
                tag_name: rejected_req.tag_name.clone(),
            })
            .await?;
            self.notify_best_effort(GateNotification::HitlStateChanged {
                approval_id: rejected_req.id.clone(),
                state: rejected_req.state.clone(),
            })
            .await;
            Ok(rejected_req)
        })
    }

    fn update_policy(
        &self,
        request: UpdatePolicyRequest,
    ) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async move {
            self.apply_validated_policy(request.policy, request.operator_id)
                .await
        })
    }

    fn set_policy_mode(
        &self,
        request: SetPolicyModeRequest,
    ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
        Box::pin(async move {
            let mut candidate = self.snapshot_policy()?;
            candidate.default_mode = request.mode;
            let applied = self
                .apply_validated_policy(candidate, request.operator_id)
                .await?;
            Ok(applied.default_mode)
        })
    }

    fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        Box::pin(async move { self.snapshot_policy() })
    }

    fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
        Box::pin(async move {
            let policy = self.snapshot_policy()?;
            let runtimes =
                self.runtimes
                    .lock()
                    .map_err(|_poison| GateError::InternalLockPoisoned {
                        context: "runtimes",
                    })?;
            let mut snapshots = Vec::with_capacity(policy.assets.len());
            for asset in policy.assets.values() {
                let (read_only_tag_count, writable_tag_count) = asset.access_counts();
                let (breaker, last_success_at_utc_ms) = runtimes.get(&asset.path).map_or(
                    (
                        BreakerStatusSnapshot {
                            state: BreakerState::Closed {
                                consecutive_failures: 0,
                            },
                            failure_threshold: asset.failure_threshold,
                            cooldown_duration: asset.cooldown_duration,
                        },
                        None,
                    ),
                    |rt| (rt.breaker.snapshot(), rt.last_success_at_utc_ms),
                );
                let health_status =
                    AssetHealthStatus::from_breaker(breaker.state, last_success_at_utc_ms);
                let healthy = matches!(breaker.state, BreakerState::Closed { .. });
                snapshots.push(AssetHealth {
                    path: asset.path.clone(),
                    scheme: asset.endpoint.scheme(),
                    endpoint: asset.endpoint.clone(),
                    connection_profile: asset.connection.profile.clone(),
                    allow_insecure_plaintext: asset.connection.allow_insecure_plaintext,
                    max_polls_per_second: asset.max_polls_per_second,
                    burst: asset.burst,
                    coalesce_window_ms: asset.coalesce_window_ms,
                    breaker,
                    read_only_tag_count,
                    writable_tag_count,
                    health_status,
                    last_success_at_utc_ms,
                    healthy,
                });
            }
            Ok(snapshots)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;

    use super::{GateConfig, GateDependencies, GateService};
    use crate::domain::audit::{AuditEvent, AuditReceipt};
    use crate::domain::circuit_breaker::MonotonicMillis;
    use crate::domain::error::GateError;
    use crate::domain::hitl::{ApprovalId, ClientMetadata, OperatorId};
    use crate::domain::isa95::{Isa95Path, Isa95Prefix};
    use crate::domain::policy::{
        ApprovalMode, AssetConnectionPolicy, AssetHealthStatus, AssetPolicy, EndpointUri, Policy,
        PolicyMode, TagAccess, TagPolicy,
    };
    use crate::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use crate::ports::audit_sink::AuditSink;
    use crate::ports::clock::Clock;
    use crate::ports::future::BoxFuture;
    use crate::ports::hitl::{ApprovalNotifier, GateNotification};
    use crate::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagRequest, ReadTagsRequest, SetPolicyModeRequest,
        UpdatePolicyRequest, WriteTagRequest,
    };
    use crate::ports::ot_connector::OtConnector;
    use crate::ports::policy_store::PolicyStore;

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut pinned = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        for _ in 0..200 {
            if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
                return val;
            }
        }
        panic!("future did not resolve within deterministic poll budget");
    }

    fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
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
        reads: AtomicUsize,
        writes: AtomicUsize,
        fail_reads: AtomicBool,
        fail_writes: AtomicBool,
        unknown_writes: AtomicBool,
        written_values: Mutex<Vec<TagValue>>,
    }

    impl MockConnector {
        fn new() -> Self {
            Self {
                reads: AtomicUsize::new(0),
                writes: AtomicUsize::new(0),
                fail_reads: AtomicBool::new(false),
                fail_writes: AtomicBool::new(false),
                unknown_writes: AtomicBool::new(false),
                written_values: Mutex::new(Vec::new()),
            }
        }
    }

    impl OtConnector for MockConnector {
        fn read<'a>(
            &'a self,
            _endpoint: &'a EndpointUri,
            _node: &'a str,
            _expected_type: DataType,
        ) -> BoxFuture<'a, Result<TagValue, GateError>> {
            Box::pin(async move {
                let _ = self.reads.fetch_add(1, Ordering::SeqCst);
                if self.fail_reads.load(Ordering::SeqCst) {
                    Err(GateError::ConnectorError {
                        reason: "plc timeout".to_owned(),
                    })
                } else {
                    TagValue::float64(23.5)
                }
            })
        }

        fn write<'a>(
            &'a self,
            _endpoint: &'a EndpointUri,
            _node: &'a str,
            value: &'a TagValue,
        ) -> BoxFuture<'a, Result<(), GateError>> {
            Box::pin(async move {
                let _ = self.writes.fetch_add(1, Ordering::SeqCst);
                self.written_values.lock().unwrap().push(value.clone());
                if self.unknown_writes.load(Ordering::SeqCst) {
                    Err(GateError::WriteOutcomeUnknown {
                        reason: "tcp dropped after write send".to_owned(),
                    })
                } else if self.fail_writes.load(Ordering::SeqCst) {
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
        fail_next: AtomicBool,
        events: Mutex<Vec<AuditEvent>>,
    }

    impl MockAudit {
        fn new() -> Self {
            Self {
                seq: AtomicU64::new(0),
                fail_next: AtomicBool::new(false),
                events: Mutex::new(Vec::new()),
            }
        }
    }

    impl AuditSink for MockAudit {
        fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
            Box::pin(async move {
                if self.fail_next.load(Ordering::SeqCst) {
                    return Err(GateError::AuditFailed {
                        reason: "disk full".to_owned(),
                    });
                }
                let seq = self.seq.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                self.events.lock().unwrap().push(event);
                Ok(AuditReceipt { seq })
            })
        }
    }

    struct MockNotifier {
        events: Mutex<Vec<GateNotification>>,
    }

    impl MockNotifier {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
            }
        }
    }

    impl ApprovalNotifier for MockNotifier {
        fn notify(&self, event: GateNotification) -> BoxFuture<'_, Result<(), GateError>> {
            Box::pin(async move {
                self.events.lock().unwrap().push(event);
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

    struct ServiceFixture {
        service: Arc<GateService>,
        clock: Arc<MockClock>,
        connector: Arc<MockConnector>,
        audit: Arc<MockAudit>,
        notifier: Arc<MockNotifier>,
    }

    fn make_asset(path: &str, max_polls: u32, burst: u32, coalesce_ms: u64) -> AssetPolicy {
        AssetPolicy {
            path: Isa95Path::parse(path).unwrap(),
            endpoint: EndpointUri::parse("sim://plant1").unwrap(),
            connection: AssetConnectionPolicy::default(),
            max_polls_per_second: max_polls,
            burst,
            failure_threshold: 2,
            cooldown_duration: Duration::from_millis(5_000),
            coalesce_window_ms: coalesce_ms,
            tags: [
                (
                    TagName::parse("pv").unwrap(),
                    TagPolicy {
                        name: TagName::parse("pv").unwrap(),
                        node: "sim:pv".to_owned(),
                        data_type: DataType::Float64,
                        access: TagAccess::Read,
                        approval: ApprovalMode::None,
                        units: Some("C".to_owned()),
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
        }
    }

    fn build_fixture(mode: PolicyMode, burst: u32, coalesce_ms: u64) -> ServiceFixture {
        let asset = make_asset("acme/plant1", 5, burst, coalesce_ms);
        let policy = Policy::from_assets(mode, Some(2), vec![asset]).unwrap();
        let clock = Arc::new(MockClock::new(1_000));
        let connector = Arc::new(MockConnector::new());
        let audit = Arc::new(MockAudit::new());
        let notifier = Arc::new(MockNotifier::new());
        let connector_port: Arc<MockConnector> = Arc::clone(&connector);
        let audit_port: Arc<MockAudit> = Arc::clone(&audit);
        let notifier_port: Arc<MockNotifier> = Arc::clone(&notifier);
        let clock_port: Arc<MockClock> = Arc::clone(&clock);
        let deps = GateDependencies {
            connector: connector_port,
            policy_store: Arc::new(MockPolicyStore),
            audit_sink: audit_port,
            notifier: notifier_port,
            clock: clock_port,
        };
        assert!(format!("{deps:?}").contains("GateDependencies"));
        let service = Arc::new(
            GateService::new(
                policy,
                GateConfig::new(Duration::from_secs(30)).unwrap(),
                deps,
            )
            .unwrap(),
        );
        assert!(format!("{service:?}").contains("GateService"));
        ServiceFixture {
            service,
            clock,
            connector,
            audit,
            notifier,
        }
    }

    fn build_service(
        mode: PolicyMode,
        burst: u32,
        coalesce_ms: u64,
    ) -> (
        Arc<GateService>,
        Arc<MockClock>,
        Arc<MockConnector>,
        Arc<MockAudit>,
    ) {
        let fx = build_fixture(mode, burst, coalesce_ms);
        (fx.service, fx.clock, fx.connector, fx.audit)
    }

    #[test]
    fn coalesced_reads_preserve_rate_tokens_and_zero_config_rejected() {
        assert!(matches!(
            GateConfig::new(Duration::ZERO),
            Err(GateError::PolicyInvalid { .. })
        ));

        let (svc, clock, conn, _audit) = build_service(PolicyMode::ReadOnly, 1, 250);
        let req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        let first = block_on(svc.read_tag(req.clone())).unwrap();
        assert!(!first.coalesced);
        assert_eq!(conn.reads.load(Ordering::SeqCst), 1);

        clock.advance(100);
        let second = block_on(svc.read_tag(req.clone())).unwrap();
        assert!(second.coalesced);
        assert_eq!(conn.reads.load(Ordering::SeqCst), 1);

        clock.advance(150);
        let third = block_on(svc.read_tag(req)).unwrap();
        assert!(!third.coalesced);
        assert_eq!(conn.reads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn list_assets_tags_batch_bounds_and_breaker_trip() {
        let (svc, _clock, conn, _audit) = build_service(PolicyMode::ReadOnly, 10, 0);
        let assets = block_on(svc.list_assets(Some(Isa95Prefix::parse("acme").unwrap()))).unwrap();
        assert_eq!(assets.len(), 1);
        let tags = block_on(svc.list_tags(Isa95Path::parse("acme/plant1").unwrap())).unwrap();
        assert_eq!(tags.len(), 2);

        let over_batch = ReadTagsRequest {
            items: (0..3)
                .map(|_| ReadTagRequest {
                    asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                    tag_name: TagName::parse("pv").unwrap(),
                })
                .collect(),
        };
        assert!(matches!(
            block_on(svc.read_tags(over_batch)),
            Err(GateError::BatchSizeExceeded {
                requested: 3,
                limit: 2,
            })
        ));

        conn.fail_reads.store(true, Ordering::SeqCst);
        let req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        assert!(matches!(
            block_on(svc.read_tag(req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            block_on(svc.read_tag(req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            block_on(svc.read_tag(req)),
            Err(GateError::BreakerOpen { .. })
        ));
    }

    #[test]
    fn hitl_write_blocks_until_operator_approval_and_mode_toggle() {
        let (svc, clock, conn, _audit) = build_service(PolicyMode::HitlWrites, 5, 0);
        let mut write_fut = svc.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "mcp-1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(55.0).unwrap(),
            reason: Some("heat".to_owned()),
        });
        assert_eq!(poll_once(&mut write_fut), Poll::Pending);
        assert_eq!(conn.writes.load(Ordering::SeqCst), 0);

        let pending = block_on(svc.list_pending_approvals()).unwrap();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id.clone();

        clock.advance(1_000);
        let approved = block_on(svc.approve_write(ApproveWriteRequest {
            approval_id: id.clone(),
            operator_id: OperatorId::parse("op-1").unwrap(),
            note: Some("ok".to_owned()),
        }))
        .unwrap();
        assert_eq!(approved.state.as_str(), "executed");
        assert_eq!(conn.writes.load(Ordering::SeqCst), 1);

        match poll_once(&mut write_fut) {
            Poll::Ready(Ok(out)) => assert_eq!(out.approval_id, id),
            other @ (Poll::Ready(Err(_)) | Poll::Pending) => {
                panic!("expected resolved write outcome, got {other:?}")
            }
        }

        let mode = block_on(svc.set_policy_mode(SetPolicyModeRequest {
            mode: PolicyMode::ReadOnly,
            operator_id: OperatorId::parse("op-1").unwrap(),
        }))
        .unwrap();
        assert_eq!(mode, PolicyMode::ReadOnly);

        let unknown = ApprovalId::new("missing");
        assert!(matches!(
            block_on(svc.get_approval_status(unknown)),
            Err(GateError::ApprovalNotFound { .. })
        ));
    }

    #[test]
    fn audit_failure_aborts_read_and_write() {
        let (svc, _clock, conn, audit) = build_service(PolicyMode::HitlWrites, 5, 0);
        audit.fail_next.store(true, Ordering::SeqCst);
        let read_res = block_on(svc.read_tag(ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        }));
        assert!(matches!(read_res, Err(GateError::AuditFailed { .. })));

        let write_res = block_on(svc.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "mcp-1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(25.0).unwrap(),
            reason: None,
        }));
        assert!(matches!(write_res, Err(GateError::AuditFailed { .. })));
        assert_eq!(conn.writes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn batch_exact_limit_and_precheck_denial_audits() {
        let fx = build_fixture(PolicyMode::ReadOnly, 1, 0);
        let req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        let exact_batch = ReadTagsRequest {
            items: vec![req.clone(), req.clone()],
        };
        let items = block_on(fx.service.read_tags(exact_batch)).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].result.as_ref().map(|out| &out.value),
            Ok(&TagValue::float64(23.5).unwrap())
        );
        assert!(matches!(
            items[1].result,
            Err(GateError::RateLimitExceeded { .. })
        ));
        assert!(
            fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, AuditEvent::RateLimitDenied { .. }))
        );
        assert!(
            !fx.notifier
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|n| matches!(n, GateNotification::BreakerStateChanged { .. }))
        );
    }

    #[test]
    fn breaker_trip_recovery_notifications_and_write_trip() {
        let fx = build_fixture(PolicyMode::HitlWrites, 20, 0);
        let read_req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        fx.connector.fail_reads.store(true, Ordering::SeqCst);
        assert!(matches!(
            block_on(fx.service.read_tag(read_req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(
            !fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, AuditEvent::BreakerTripped { .. }))
        );
        assert!(matches!(
            block_on(fx.service.read_tag(read_req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        assert_eq!(
            fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, AuditEvent::BreakerTripped { .. }))
                .count(),
            1
        );
        assert!(matches!(
            block_on(fx.service.read_tag(read_req.clone())),
            Err(GateError::BreakerOpen { .. })
        ));
        assert!(
            fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, AuditEvent::BreakerOpenDenied { .. }))
        );
        let blocked_write = block_on(fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(25.0).unwrap(),
            reason: None,
        }));
        assert!(matches!(blocked_write, Err(GateError::BreakerOpen { .. })));

        fx.clock.advance(5_000);
        fx.connector.fail_reads.store(false, Ordering::SeqCst);
        drop(block_on(fx.service.read_tag(read_req)).unwrap());
        let breaker_notes = fx
            .notifier
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|n| matches!(n, GateNotification::BreakerStateChanged { .. }))
            .count();
        assert_eq!(breaker_notes, 3);
        let recovered = fx
            .notifier
            .events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|n| match n {
                GateNotification::BreakerStateChanged { state, .. } => Some(*state),
                GateNotification::HitlRequested(_)
                | GateNotification::HitlStateChanged { .. }
                | GateNotification::PolicyModeChanged { .. } => None,
            });
        assert_eq!(
            recovered,
            Some(crate::domain::circuit_breaker::BreakerState::Closed {
                consecutive_failures: 0
            })
        );
    }

    #[test]
    fn write_failure_trips_breaker_and_update_policy_reconciles_runtimes() {
        let fx = build_fixture(PolicyMode::HitlWrites, 20, 0);
        fx.connector.fail_writes.store(true, Ordering::SeqCst);
        for expected_trips in [0_usize, 1_usize] {
            let mut fut = fx.service.write_tag(WriteTagRequest {
                client: ClientMetadata {
                    client_id: "c1".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("sp").unwrap(),
                value: TagValue::float64(30.0).unwrap(),
                reason: None,
            });
            assert_eq!(poll_once(&mut fut), Poll::Pending);
            let pending = block_on(fx.service.list_pending_approvals()).unwrap();
            let err = block_on(fx.service.approve_write(ApproveWriteRequest {
                approval_id: pending[0].id.clone(),
                operator_id: OperatorId::parse("op-1").unwrap(),
                note: None,
            }));
            assert!(matches!(err, Err(GateError::ConnectorError { .. })));
            let trips = fx
                .audit
                .events
                .lock()
                .unwrap()
                .iter()
                .filter(|e| matches!(e, AuditEvent::BreakerTripped { .. }))
                .count();
            assert_eq!(trips, expected_trips);
        }

        let updated = Policy::from_assets(
            PolicyMode::ReadOnly,
            Some(4),
            vec![
                make_asset("acme/plant1", 1, 1, 0),
                make_asset("acme/plant2", 2, 2, 0),
            ],
        )
        .unwrap();
        let applied = block_on(fx.service.update_policy(UpdatePolicyRequest {
            policy: updated.clone(),
            operator_id: OperatorId::parse("lead").unwrap(),
        }))
        .unwrap();
        assert_eq!(applied, updated);
        assert!(fx.notifier.events.lock().unwrap().iter().any(|n| matches!(
            n,
            GateNotification::PolicyModeChanged {
                mode: PolicyMode::ReadOnly
            }
        )));

        let pruned = Policy::from_assets(
            PolicyMode::ReadOnly,
            Some(4),
            vec![make_asset("acme/plant2", 2, 2, 0)],
        )
        .unwrap();
        drop(
            block_on(fx.service.update_policy(UpdatePolicyRequest {
                policy: pruned,
                operator_id: OperatorId::parse("lead").unwrap(),
            }))
            .unwrap(),
        );
        assert_eq!(block_on(fx.service.list_assets(None)).unwrap().len(), 1);
        let plant2_read = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant2").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        assert_eq!(
            block_on(fx.service.read_tag(plant2_read.clone()))
                .unwrap()
                .value,
            TagValue::float64(23.5).unwrap()
        );
        assert_eq!(
            block_on(fx.service.read_tag(plant2_read.clone()))
                .unwrap()
                .value,
            TagValue::float64(23.5).unwrap()
        );
        assert!(matches!(
            block_on(fx.service.read_tag(plant2_read)),
            Err(GateError::RateLimitExceeded { .. })
        ));
    }

    #[test]
    fn current_policy_and_asset_health_reflect_mode_and_breaker_states() {
        let fx = build_fixture(PolicyMode::HitlWrites, 10, 250);
        let policy = block_on(fx.service.current_policy()).unwrap();
        assert_eq!(policy.default_mode, PolicyMode::HitlWrites);
        assert_eq!(policy.assets.len(), 1);

        let initial = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(initial.len(), 1);
        assert!(initial[0].healthy);
        assert_eq!(initial[0].max_polls_per_second, 5);
        assert_eq!(initial[0].burst, 10);
        assert_eq!(initial[0].coalesce_window_ms, 250);
        assert_eq!(initial[0].read_only_tag_count, 1);
        assert_eq!(initial[0].writable_tag_count, 1);
        assert_eq!(initial[0].breaker.failure_threshold, 2);
        assert_eq!(
            initial[0].breaker.cooldown_duration,
            Duration::from_millis(5_000)
        );
        assert_eq!(
            initial[0].breaker.state,
            crate::domain::circuit_breaker::BreakerState::Closed {
                consecutive_failures: 0
            }
        );

        let read_req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };
        fx.connector.fail_reads.store(true, Ordering::SeqCst);
        assert!(matches!(
            block_on(fx.service.read_tag(read_req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            block_on(fx.service.read_tag(read_req)),
            Err(GateError::ConnectorError { .. })
        ));

        let tripped = block_on(fx.service.asset_health()).unwrap();
        assert!(!tripped[0].healthy);
        assert_eq!(tripped[0].breaker.state.as_str(), "open");

        let _ = block_on(fx.service.set_policy_mode(SetPolicyModeRequest {
            mode: PolicyMode::ReadOnly,
            operator_id: OperatorId::parse("op-1").unwrap(),
        }))
        .unwrap();
        assert_eq!(
            block_on(fx.service.current_policy()).unwrap().default_mode,
            PolicyMode::ReadOnly
        );
    }

    #[test]
    fn health_status_and_last_success_track_real_calls_and_reload_resets() {
        let fx = build_fixture(PolicyMode::HitlWrites, 20, 500);
        let read_req = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("pv").unwrap(),
        };

        let s0 = block_on(fx.service.list_assets(None)).unwrap();
        let h0 = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(s0[0].health_status, AssetHealthStatus::Unknown);
        assert_eq!(s0[0].consecutive_failures, 0);
        assert_eq!(s0[0].last_success_at_utc_ms, None);
        assert!(s0[0].healthy);
        assert_eq!(h0[0].health_status, AssetHealthStatus::Unknown);
        assert_eq!(h0[0].last_success_at_utc_ms, None);

        drop(block_on(fx.service.read_tag(read_req.clone())).unwrap());
        let s1 = block_on(fx.service.list_assets(None)).unwrap();
        let h1 = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(s1[0].health_status, AssetHealthStatus::Healthy);
        assert_eq!(s1[0].last_success_at_utc_ms, Some(1_000));
        assert_eq!(h1[0].health_status, AssetHealthStatus::Healthy);
        assert_eq!(h1[0].last_success_at_utc_ms, Some(1_000));

        fx.clock.advance(100);
        let cached = block_on(fx.service.read_tag(read_req.clone())).unwrap();
        assert!(cached.coalesced);
        let s_cached = block_on(fx.service.list_assets(None)).unwrap();
        assert_eq!(s_cached[0].last_success_at_utc_ms, Some(1_000));

        fx.clock.advance(100);
        let mut write_fut = fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(42.0).unwrap(),
            reason: None,
        });
        assert_eq!(poll_once(&mut write_fut), Poll::Pending);
        let pending = block_on(fx.service.list_pending_approvals()).unwrap();
        drop(
            block_on(fx.service.approve_write(ApproveWriteRequest {
                approval_id: pending[0].id.clone(),
                operator_id: OperatorId::parse("op-1").unwrap(),
                note: None,
            }))
            .unwrap(),
        );
        let s_write = block_on(fx.service.list_assets(None)).unwrap();
        assert_eq!(s_write[0].health_status, AssetHealthStatus::Healthy);
        assert_eq!(s_write[0].last_success_at_utc_ms, Some(1_200));

        fx.clock.advance(500);
        fx.connector.fail_reads.store(true, Ordering::SeqCst);
        assert!(matches!(
            block_on(fx.service.read_tag(read_req.clone())),
            Err(GateError::ConnectorError { .. })
        ));
        let s_deg = block_on(fx.service.list_assets(None)).unwrap();
        let h_deg = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(s_deg[0].health_status, AssetHealthStatus::Degraded);
        assert_eq!(s_deg[0].consecutive_failures, 1);
        assert_eq!(s_deg[0].last_success_at_utc_ms, Some(1_200));
        assert!(s_deg[0].healthy);
        assert_eq!(h_deg[0].health_status, AssetHealthStatus::Degraded);
        assert!(h_deg[0].healthy);

        let _ = block_on(fx.service.set_policy_mode(SetPolicyModeRequest {
            mode: PolicyMode::ReadOnly,
            operator_id: OperatorId::parse("lead").unwrap(),
        }))
        .unwrap();
        let s_mode = block_on(fx.service.list_assets(None)).unwrap();
        assert_eq!(s_mode[0].health_status, AssetHealthStatus::Degraded);
        assert_eq!(s_mode[0].consecutive_failures, 1);
        assert_eq!(s_mode[0].last_success_at_utc_ms, Some(1_200));

        assert!(matches!(
            block_on(fx.service.read_tag(read_req)),
            Err(GateError::ConnectorError { .. })
        ));
        let s_open = block_on(fx.service.list_assets(None)).unwrap();
        assert_eq!(s_open[0].health_status, AssetHealthStatus::Unhealthy);
        assert_eq!(s_open[0].consecutive_failures, 2);
        assert!(!s_open[0].healthy);

        let mut moved = make_asset("acme/plant1", 5, 20, 500);
        moved.endpoint = EndpointUri::parse("sim://plant2").unwrap();
        let reloaded = Policy::from_assets(PolicyMode::ReadOnly, Some(2), vec![moved]).unwrap();
        drop(
            block_on(fx.service.update_policy(UpdatePolicyRequest {
                policy: reloaded,
                operator_id: OperatorId::parse("lead").unwrap(),
            }))
            .unwrap(),
        );
        let s_reset = block_on(fx.service.list_assets(None)).unwrap();
        let h_reset = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(s_reset[0].health_status, AssetHealthStatus::Unknown);
        assert_eq!(s_reset[0].consecutive_failures, 0);
        assert_eq!(s_reset[0].last_success_at_utc_ms, None);
        assert!(s_reset[0].healthy);
        assert_eq!(h_reset[0].health_status, AssetHealthStatus::Unknown);
        assert_eq!(h_reset[0].last_success_at_utc_ms, None);
    }

    #[test]
    fn write_outcome_unknown_audits_invalidates_coalescer_and_marks_failed() {
        let fx = build_fixture(PolicyMode::HitlWrites, 10, 5_000);
        let sp_read = ReadTagRequest {
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
        };
        let first_read = block_on(fx.service.read_tag(sp_read.clone())).unwrap();
        assert!(!first_read.coalesced);
        let cached_read = block_on(fx.service.read_tag(sp_read.clone())).unwrap();
        assert!(cached_read.coalesced);
        assert_eq!(fx.connector.reads.load(Ordering::SeqCst), 1);

        fx.connector.unknown_writes.store(true, Ordering::SeqCst);
        let mut fut = fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            value: TagValue::float64(42.0).unwrap(),
            reason: Some("pulse".to_owned()),
        });
        assert_eq!(poll_once(&mut fut), Poll::Pending);
        let pending = block_on(fx.service.list_pending_approvals()).unwrap();
        let approval_id = pending[0].id.clone();

        let approve_res = block_on(fx.service.approve_write(ApproveWriteRequest {
            approval_id: approval_id.clone(),
            operator_id: OperatorId::parse("op-1").unwrap(),
            note: None,
        }));
        assert!(matches!(
            approve_res,
            Err(GateError::WriteOutcomeUnknown { .. })
        ));
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Err(GateError::WriteOutcomeUnknown { .. }))
        ));

        let status = block_on(fx.service.get_approval_status(approval_id)).unwrap();
        assert_eq!(status.state.as_str(), "failed");
        let health = block_on(fx.service.asset_health()).unwrap();
        assert_eq!(
            health[0].breaker.state,
            crate::domain::circuit_breaker::BreakerState::Closed {
                consecutive_failures: 1
            }
        );
        assert!(
            fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|ev| matches!(ev, AuditEvent::WriteOutcomeUnknown { .. }))
        );
        assert!(
            !fx.audit
                .events
                .lock()
                .unwrap()
                .iter()
                .any(|ev| matches!(ev, AuditEvent::WriteFailed { .. }))
        );

        let after_read = block_on(fx.service.read_tag(sp_read)).unwrap();
        assert!(!after_read.coalesced);
        assert_eq!(fx.connector.reads.load(Ordering::SeqCst), 2);
    }

    fn build_coercion_fixture() -> ServiceFixture {
        let asset = AssetPolicy {
            path: Isa95Path::parse("acme/plant1").unwrap(),
            endpoint: EndpointUri::parse("sim://plant1").unwrap(),
            connection: AssetConnectionPolicy::default(),
            max_polls_per_second: 10,
            burst: 10,
            failure_threshold: 2,
            cooldown_duration: Duration::from_millis(5_000),
            coalesce_window_ms: 0,
            tags: [
                (
                    TagName::parse("sp_float").unwrap(),
                    TagPolicy {
                        name: TagName::parse("sp_float").unwrap(),
                        node: "sim:sp_float".to_owned(),
                        data_type: DataType::Float64,
                        access: TagAccess::Write,
                        approval: ApprovalMode::HitlRequired,
                        units: Some("C".to_owned()),
                        bounds: ValueBounds {
                            min: Some(0.0),
                            max: Some(1_200.0),
                            allowed_values: None,
                            max_string_len: None,
                        },
                        history: false,
                    },
                ),
                (
                    TagName::parse("sp_allowed").unwrap(),
                    TagPolicy {
                        name: TagName::parse("sp_allowed").unwrap(),
                        node: "sim:sp_allowed".to_owned(),
                        data_type: DataType::Float64,
                        access: TagAccess::Write,
                        approval: ApprovalMode::HitlRequired,
                        units: None,
                        bounds: ValueBounds {
                            min: None,
                            max: None,
                            allowed_values: Some(vec![
                                TagValue::float64(50.0).unwrap(),
                                TagValue::float64(100.0).unwrap(),
                            ]),
                            max_string_len: None,
                        },
                        history: false,
                    },
                ),
                (
                    TagName::parse("sp_int").unwrap(),
                    TagPolicy {
                        name: TagName::parse("sp_int").unwrap(),
                        node: "sim:sp_int".to_owned(),
                        data_type: DataType::Int64,
                        access: TagAccess::Write,
                        approval: ApprovalMode::HitlRequired,
                        units: None,
                        bounds: ValueBounds::default(),
                        history: false,
                    },
                ),
            ]
            .into_iter()
            .collect(),
            history: None,
            alarms: None,
        };
        let policy = Policy::from_assets(PolicyMode::HitlWrites, Some(2), vec![asset]).unwrap();
        let clock = Arc::new(MockClock::new(1_000));
        let connector = Arc::new(MockConnector::new());
        let audit = Arc::new(MockAudit::new());
        let notifier = Arc::new(MockNotifier::new());
        let connector_port: Arc<MockConnector> = Arc::clone(&connector);
        let audit_port: Arc<MockAudit> = Arc::clone(&audit);
        let notifier_port: Arc<MockNotifier> = Arc::clone(&notifier);
        let clock_port: Arc<MockClock> = Arc::clone(&clock);
        let deps = GateDependencies {
            connector: connector_port,
            policy_store: Arc::new(MockPolicyStore),
            audit_sink: audit_port,
            notifier: notifier_port,
            clock: clock_port,
        };
        let service = Arc::new(
            GateService::new(
                policy,
                GateConfig::new(Duration::from_secs(30)).unwrap(),
                deps,
            )
            .unwrap(),
        );
        ServiceFixture {
            service,
            clock,
            connector,
            audit,
            notifier,
        }
    }

    #[test]
    fn write_tag_normalizes_exact_int64_to_float64_across_pipeline() {
        let fx = build_coercion_fixture();
        let expected_value = TagValue::float64(100.0).unwrap();
        let mut fut = fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_float").unwrap(),
            value: TagValue::Int64(100),
            reason: Some("setpoint".to_owned()),
        });
        assert_eq!(poll_once(&mut fut), Poll::Pending);

        let pending = block_on(fx.service.list_pending_approvals()).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].proposed_value, expected_value);
        let approval_id = pending[0].id.clone();

        drop(
            block_on(fx.service.approve_write(ApproveWriteRequest {
                approval_id,
                operator_id: OperatorId::parse("op-1").unwrap(),
                note: None,
            }))
            .unwrap(),
        );

        let Poll::Ready(Ok(outcome)) = poll_once(&mut fut) else {
            panic!("expected executed WriteTagOutcome");
        };
        assert_eq!(outcome.value, expected_value);
        assert_eq!(
            fx.connector.written_values.lock().unwrap().as_slice(),
            std::slice::from_ref(&expected_value)
        );

        let events = fx.audit.events.lock().unwrap();
        assert!(events.iter().any(|ev| matches!(
            ev,
            AuditEvent::HitlRequested { proposed_value, .. } if proposed_value == &expected_value
        )));
        assert!(events.iter().any(|ev| matches!(
            ev,
            AuditEvent::WriteExecuted { value, .. } if value == &expected_value
        )));
    }

    #[test]
    fn write_tag_enforces_bounds_allowed_values_and_fail_closed_rejections() {
        let fx = build_coercion_fixture();

        let mut allowed_ok = fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_allowed").unwrap(),
            value: TagValue::Int64(50),
            reason: None,
        });
        assert_eq!(poll_once(&mut allowed_ok), Poll::Pending);
        let pending = block_on(fx.service.list_pending_approvals()).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].proposed_value, TagValue::float64(50.0).unwrap());

        let oob = block_on(fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_float").unwrap(),
            value: TagValue::Int64(1_300),
            reason: None,
        }));
        assert!(matches!(oob, Err(GateError::BoundsViolation { .. })));

        let not_allowed = block_on(fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_allowed").unwrap(),
            value: TagValue::Int64(75),
            reason: None,
        }));
        assert!(matches!(
            not_allowed,
            Err(GateError::BoundsViolation { .. })
        ));

        let too_large = block_on(fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_float").unwrap(),
            value: TagValue::Int64((1_i64 << 53) + 1),
            reason: None,
        }));
        assert!(matches!(too_large, Err(GateError::TypeMismatch { .. })));

        let reverse = block_on(fx.service.write_tag(WriteTagRequest {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_int").unwrap(),
            value: TagValue::float64(10.0).unwrap(),
            reason: None,
        }));
        assert!(matches!(reverse, Err(GateError::TypeMismatch { .. })));

        assert_eq!(
            block_on(fx.service.list_pending_approvals()).unwrap().len(),
            1
        );
        let bounds_denied_count = fx
            .audit
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|ev| matches!(ev, AuditEvent::BoundsDenied { .. }))
            .count();
        assert_eq!(bounds_denied_count, 4);
    }
}
