//! Stateful HITL approval coordinator and pure-`std` oneshot channel.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::BuildHasher;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::domain::circuit_breaker::MonotonicMillis;
use crate::domain::error::GateError;
use crate::domain::hitl::{
    ApprovalBootId, ApprovalId, ClientMetadata, HitlRequest, HitlState, NewHitlRequest, OperatorId,
};
use crate::domain::isa95::Isa95Path;
use crate::domain::tag::{TagName, TagValue, ValueBounds};
use crate::ports::inbound::WriteTagOutcome;

#[derive(Debug)]
struct OneshotState<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

/// Sender half of a pure-`std` single-use completion channel.
#[derive(Debug)]
pub struct OneshotSender<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> OneshotSender<T> {
    /// Delivers the resolution value and wakes any waiting receiver.
    pub fn send(self, value: T) {
        let waker = {
            let Ok(mut state) = self.state.lock() else {
                return;
            };
            state.value = Some(value);
            state.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// Receiver half of a pure-`std` single-use completion channel.
#[derive(Debug)]
pub struct OneshotReceiver<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> Future for OneshotReceiver<T> {
    type Output = Result<T, GateError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut state) = self.state.lock() else {
            return Poll::Ready(Err(GateError::InternalLockPoisoned {
                context: "hitl_oneshot",
            }));
        };
        if let Some(val) = state.value.take() {
            return Poll::Ready(Ok(val));
        }
        state.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

fn oneshot<T>() -> (OneshotSender<T>, OneshotReceiver<T>) {
    let state = Arc::new(Mutex::new(OneshotState {
        value: None,
        waker: None,
    }));
    (
        OneshotSender {
            state: Arc::clone(&state),
        },
        OneshotReceiver { state },
    )
}

/// Parameters for creating a new pending HITL approval request.
#[derive(Debug, Clone)]
pub struct EnqueueParams {
    /// Requesting MCP client metadata.
    pub client: ClientMetadata,
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target allowlisted tag name.
    pub tag_name: TagName,
    /// Resolved protocol node address.
    pub node: String,
    /// Pre-validated proposed write value.
    pub proposed_value: TagValue,
    /// Configured tag bounds snapshot.
    pub bounds: ValueBounds,
    /// Optional agent justification.
    pub reason: Option<String>,
    /// Creation UTC epoch milliseconds.
    pub created_at_utc_ms: u64,
    /// Creation monotonic timestamp.
    pub created_at_mono: MonotonicMillis,
    /// Configured HITL approval TTL duration.
    pub hitl_timeout: Duration,
}

type Resolution = Result<WriteTagOutcome, GateError>;

#[derive(Debug)]
struct HitlEntry {
    request: HitlRequest,
    sender: Option<OneshotSender<Resolution>>,
}

/// Result of attempting to expire a pending request.
#[derive(Debug)]
pub enum ExpireOutcome {
    /// Request transitioned `Pending -> Expired`.
    Expired(Box<HitlRequest>, Option<OneshotSender<Resolution>>),
    /// Request was already non-`Pending` or TTL had not elapsed.
    NotExpired,
}

/// Result of inspecting a request before approval execution.
#[derive(Debug)]
pub enum PendingCheckOutcome {
    /// Request is `Pending` and strictly unexpired (`now_mono < expires_at_mono`).
    Valid(Box<HitlRequest>),
    /// Request was `Pending` but reached `now_mono >= expires_at_mono` and expired.
    Expired(Box<HitlRequest>, Option<OneshotSender<Resolution>>),
}

fn generate_boot_id() -> ApprovalBootId {
    let hi = RandomState::new().hash_one(0_u8);
    let lo = RandomState::new().hash_one(1_u8);
    let [b0, b1, b2, b3, b4, b5, b6, b7] = hi.to_be_bytes();
    let [b8, b9, b10, b11, b12, b13, b14, b15] = lo.to_be_bytes();
    ApprovalBootId::from_bytes([
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ])
}

/// Coordinates HITL request storage, monotonic transitions, and waiter wakeups.
#[derive(Debug)]
pub struct HitlCoordinator {
    boot_id: ApprovalBootId,
    next_id: AtomicU64,
    entries: Mutex<BTreeMap<ApprovalId, HitlEntry>>,
}

impl Default for HitlCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl HitlCoordinator {
    /// Creates an empty [`HitlCoordinator`] with a fresh per-instance [`ApprovalBootId`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_boot_id(generate_boot_id())
    }

    /// Creates an empty [`HitlCoordinator`] scoped to the provided [`ApprovalBootId`].
    #[must_use]
    pub fn with_boot_id(boot_id: ApprovalBootId) -> Self {
        Self {
            boot_id,
            next_id: AtomicU64::new(1),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Reserves the next monotonic [`ApprovalId`] scoped to this coordinator's boot ID.
    #[must_use]
    pub fn next_approval_id(&self) -> ApprovalId {
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        ApprovalId::new(format!("req_{}_{seq}", self.boot_id))
    }

    /// Stores a new `Pending` request with a pre-allocated [`ApprovalId`] and returns its waiter.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the coordinator lock is poisoned.
    pub fn enqueue(
        &self,
        id: ApprovalId,
        params: EnqueueParams,
    ) -> Result<(HitlRequest, OneshotReceiver<Resolution>), GateError> {
        let timeout_ms = u64::try_from(params.hitl_timeout.as_millis()).unwrap_or(u64::MAX);
        let expires_at_utc_ms = params.created_at_utc_ms.saturating_add(timeout_ms);
        let expires_at_mono = params
            .created_at_mono
            .saturating_add_duration(params.hitl_timeout);
        let request = HitlRequest::new(NewHitlRequest {
            id: id.clone(),
            client: params.client,
            asset_path: params.asset_path,
            tag_name: params.tag_name,
            node: params.node,
            proposed_value: params.proposed_value,
            bounds: params.bounds,
            reason: params.reason,
            created_at_utc_ms: params.created_at_utc_ms,
            created_at_mono: params.created_at_mono,
            expires_at_utc_ms,
            expires_at_mono,
        });
        let (sender, receiver) = oneshot();
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        drop(entries.insert(
            id,
            HitlEntry {
                request: request.clone(),
                sender: Some(sender),
            },
        ));
        Ok((request, receiver))
    }

    /// Returns a read-only snapshot of an approval request without mutating state.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`] when unknown or lock poisoned.
    pub fn get_status(&self, id: &ApprovalId) -> Result<HitlRequest, GateError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "hitl_coordinator",
            })?;
        entries
            .get(id)
            .map(|entry| entry.request.clone())
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })
    }

    /// Returns snapshots of all requests currently in [`HitlState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the coordinator lock is poisoned.
    pub fn list_pending(&self) -> Result<Vec<HitlRequest>, GateError> {
        let entries = self
            .entries
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "hitl_coordinator",
            })?;
        Ok(entries
            .values()
            .filter(|entry| matches!(entry.request.state, HitlState::Pending))
            .map(|entry| entry.request.clone())
            .collect())
    }

    /// Checks whether `id` is `Pending` and unexpired, expiring atomically if `now >= expires_at`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`] if missing or
    /// [`GateError::ApprovalInvalidState`] if already non-`Pending`.
    pub fn check_pending_or_expire(
        &self,
        id: &ApprovalId,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<PendingCheckOutcome, GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })?;
        if !matches!(entry.request.state, HitlState::Pending) {
            return Err(GateError::ApprovalInvalidState {
                approval_id: id.as_str().to_owned(),
                reason: format!("request is already `{}`", entry.request.state.as_str()),
            });
        }
        if now_mono >= entry.request.expires_at_mono {
            entry.request.expire(now_mono, now_utc_ms)?;
            let sender = entry.sender.take();
            return Ok(PendingCheckOutcome::Expired(
                Box::new(entry.request.clone()),
                sender,
            ));
        }
        Ok(PendingCheckOutcome::Valid(Box::new(entry.request.clone())))
    }

    /// Atomically transitions `Pending -> Approved` strictly when `now < expires_at`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`], [`GateError::ApprovalExpired`],
    /// or [`GateError::ApprovalInvalidState`].
    pub fn try_approve(
        &self,
        id: &ApprovalId,
        operator_id: OperatorId,
        note: Option<String>,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<PendingCheckOutcome, GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })?;
        if !matches!(entry.request.state, HitlState::Pending) {
            return Err(GateError::ApprovalInvalidState {
                approval_id: id.as_str().to_owned(),
                reason: format!("request is already `{}`", entry.request.state.as_str()),
            });
        }
        if now_mono >= entry.request.expires_at_mono {
            entry.request.expire(now_mono, now_utc_ms)?;
            let sender = entry.sender.take();
            return Ok(PendingCheckOutcome::Expired(
                Box::new(entry.request.clone()),
                sender,
            ));
        }
        entry
            .request
            .approve(operator_id, note, now_mono, now_utc_ms)?;
        Ok(PendingCheckOutcome::Valid(Box::new(entry.request.clone())))
    }

    /// Atomically transitions `Pending -> Rejected` strictly when `now < expires_at`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`] or [`GateError::ApprovalInvalidState`].
    pub fn try_reject(
        &self,
        id: &ApprovalId,
        operator_id: OperatorId,
        reason: Option<String>,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<(PendingCheckOutcome, Option<OneshotSender<Resolution>>), GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })?;
        if !matches!(entry.request.state, HitlState::Pending) {
            return Err(GateError::ApprovalInvalidState {
                approval_id: id.as_str().to_owned(),
                reason: format!("request is already `{}`", entry.request.state.as_str()),
            });
        }
        if now_mono >= entry.request.expires_at_mono {
            entry.request.expire(now_mono, now_utc_ms)?;
            let sender = entry.sender.take();
            return Ok((
                PendingCheckOutcome::Expired(Box::new(entry.request.clone()), sender),
                None,
            ));
        }
        entry
            .request
            .reject(operator_id, reason, now_mono, now_utc_ms)?;
        let sender = entry.sender.take();
        Ok((
            PendingCheckOutcome::Valid(Box::new(entry.request.clone())),
            sender,
        ))
    }

    /// Atomically expires `id` if it is still `Pending` and `now_mono >= expires_at_mono`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the coordinator lock is poisoned.
    pub fn try_expire(
        &self,
        id: &ApprovalId,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<ExpireOutcome, GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let Some(entry) = entries.get_mut(id) else {
            return Ok(ExpireOutcome::NotExpired);
        };
        if !matches!(entry.request.state, HitlState::Pending)
            || now_mono < entry.request.expires_at_mono
        {
            return Ok(ExpireOutcome::NotExpired);
        }
        entry.request.expire(now_mono, now_utc_ms)?;
        let sender = entry.sender.take();
        Ok(ExpireOutcome::Expired(
            Box::new(entry.request.clone()),
            sender,
        ))
    }

    /// Transitions `Approved -> Executed` and extracts the waiter sender.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`] or [`GateError::ApprovalInvalidState`].
    pub fn mark_executed(
        &self,
        id: &ApprovalId,
        now_utc_ms: u64,
    ) -> Result<(HitlRequest, Option<OneshotSender<Resolution>>), GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })?;
        entry.request.mark_executed(now_utc_ms)?;
        let sender = entry.sender.take();
        Ok((entry.request.clone(), sender))
    }

    /// Transitions `Pending` or `Approved` to terminal `Failed` and extracts the waiter sender.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalNotFound`] or [`GateError::ApprovalInvalidState`].
    pub fn mark_failed(
        &self,
        id: &ApprovalId,
        error: String,
        now_utc_ms: u64,
    ) -> Result<(HitlRequest, Option<OneshotSender<Resolution>>), GateError> {
        let mut entries =
            self.entries
                .lock()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "hitl_coordinator",
                })?;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| GateError::ApprovalNotFound {
                approval_id: id.as_str().to_owned(),
            })?;
        entry.request.mark_failed(error, now_utc_ms)?;
        let sender = entry.sender.take();
        Ok((entry.request.clone(), sender))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{EnqueueParams, ExpireOutcome, HitlCoordinator, PendingCheckOutcome};
    use crate::domain::circuit_breaker::MonotonicMillis;
    use crate::domain::error::GateError;
    use crate::domain::hitl::{ApprovalBootId, ClientMetadata, OperatorId};
    use crate::domain::isa95::Isa95Path;
    use crate::domain::tag::{TagName, TagValue, ValueBounds};

    fn params() -> EnqueueParams {
        EnqueueParams {
            client: ClientMetadata {
                client_id: "c1".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/p1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            node: "sim:sp".to_owned(),
            proposed_value: TagValue::float64(50.0).unwrap(),
            bounds: ValueBounds::default(),
            reason: None,
            created_at_utc_ms: 1_000,
            created_at_mono: MonotonicMillis::new(1_000),
            hitl_timeout: Duration::from_secs(30),
        }
    }

    fn assert_scoped_approval_id<'a>(id: &'a str, expected_seq: &str) -> &'a str {
        let rest = id
            .strip_prefix("req_")
            .expect("approval ID must start with req_");
        let (boot_hex, seq) = rest
            .split_once('_')
            .expect("approval ID must include boot ID and sequence separator");
        assert_eq!(boot_hex.len(), 32, "boot ID must be 32 hex chars: {id}");
        assert!(
            boot_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "boot ID must be lowercase hex: {id}"
        );
        assert_eq!(seq, expected_seq);
        boot_hex
    }

    #[test]
    fn enqueue_status_expire_and_single_use_transitions() {
        let coord = HitlCoordinator::new();
        let id = coord.next_approval_id();
        let _ = assert_scoped_approval_id(id.as_str(), "1");

        let (req, _rx) = coord.enqueue(id.clone(), params()).unwrap();
        assert_eq!(req.expires_at_mono, MonotonicMillis::new(31_000));
        assert_eq!(coord.list_pending().unwrap().len(), 1);
        assert_eq!(coord.get_status(&id).unwrap().state.as_str(), "pending");
        assert!(matches!(
            coord
                .try_expire(&id, MonotonicMillis::new(30_999), 30_999)
                .unwrap(),
            ExpireOutcome::NotExpired
        ));
        assert!(matches!(
            coord
                .try_expire(&id, MonotonicMillis::new(31_000), 31_000)
                .unwrap(),
            ExpireOutcome::Expired(_, Some(_))
        ));
        assert_eq!(coord.list_pending().unwrap().len(), 0);
        assert!(matches!(
            coord.try_approve(
                &id,
                OperatorId::parse("op").unwrap(),
                None,
                MonotonicMillis::new(31_000),
                31_000
            ),
            Err(GateError::ApprovalInvalidState { .. })
        ));
        assert!(matches!(
            coord.check_pending_or_expire(&id, MonotonicMillis::new(31_000), 31_000),
            Err(GateError::ApprovalInvalidState { .. })
        ));
    }

    #[test]
    fn approve_execute_and_reject_transitions() {
        let coord = HitlCoordinator::new();
        let id2 = coord.next_approval_id();
        let (_req2, _rx2) = coord.enqueue(id2.clone(), params()).unwrap();
        assert!(matches!(
            coord
                .try_approve(
                    &id2,
                    OperatorId::parse("op").unwrap(),
                    Some("verified".to_owned()),
                    MonotonicMillis::new(5_000),
                    5_000,
                )
                .unwrap(),
            PendingCheckOutcome::Valid(_)
        ));
        assert!(
            coord
                .mark_executed(&id2, 5_010)
                .is_ok_and(|(r, _)| r.state.as_str() == "executed")
        );
        assert!(matches!(
            coord.try_reject(
                &id2,
                OperatorId::parse("op").unwrap(),
                None,
                MonotonicMillis::new(5_011),
                5_011,
            ),
            Err(GateError::ApprovalInvalidState { .. })
        ));

        let id3 = coord.next_approval_id();
        let (_req3, _rx3) = coord.enqueue(id3.clone(), params()).unwrap();
        assert!(matches!(
            coord
                .try_reject(
                    &id3,
                    OperatorId::parse("op").unwrap(),
                    Some("late".to_owned()),
                    MonotonicMillis::new(31_000),
                    31_000,
                )
                .unwrap()
                .0,
            PendingCheckOutcome::Expired(_, Some(_))
        ));
    }

    #[test]
    fn boot_id_scoping_defaults_and_distinct_instances() {
        let fixed = ApprovalBootId::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ]);
        let fixed_coord = HitlCoordinator::with_boot_id(fixed);
        assert_eq!(
            fixed_coord.next_approval_id().as_str(),
            "req_0123456789abcdef1032547698badcfe_1"
        );
        assert_eq!(
            fixed_coord.next_approval_id().as_str(),
            "req_0123456789abcdef1032547698badcfe_2"
        );

        let default_coord = HitlCoordinator::default();
        let default_id = default_coord.next_approval_id();
        let default_boot = assert_scoped_approval_id(default_id.as_str(), "1");
        let (hi, lo) = default_boot.split_at(16);
        assert_ne!(hi, lo);

        let first = HitlCoordinator::new();
        let second = HitlCoordinator::new();
        let first_id = first.next_approval_id();
        let second_id = second.next_approval_id();
        let boot_a = assert_scoped_approval_id(first_id.as_str(), "1");
        let boot_b = assert_scoped_approval_id(second_id.as_str(), "1");
        assert_ne!(boot_a, boot_b);
        let (a_hi, a_lo) = boot_a.split_at(16);
        let (b_hi, b_lo) = boot_b.split_at(16);
        assert_ne!(a_hi, b_hi);
        assert_ne!(a_lo, b_lo);
        assert_ne!(a_hi, a_lo);
        assert_ne!(b_hi, b_lo);
    }
}
