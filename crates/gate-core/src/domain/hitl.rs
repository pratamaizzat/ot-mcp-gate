//! Human-in-the-Loop (HITL) approval identifiers and monotonic state machine.

use std::fmt;

use super::circuit_breaker::MonotonicMillis;
use super::error::GateError;
use super::isa95::Isa95Path;
use super::tag::{TagName, TagValue, ValueBounds};

/// Fixed 128-bit per-process or per-instance identifier scoping generated [`ApprovalId`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApprovalBootId(u128);

impl ApprovalBootId {
    /// Constructs an [`ApprovalBootId`] from 16 raw bytes in big-endian order.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(u128::from_be_bytes(bytes))
    }
}

impl fmt::Display for ApprovalBootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

/// Unique identifier for a HITL write approval request.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApprovalId(String);

impl ApprovalId {
    /// Creates an [`ApprovalId`] from a string value.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ApprovalId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated non-empty operator identifier recorded on mutating actions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OperatorId(String);

impl OperatorId {
    /// Parses and validates an operator sign-off identifier.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidOperatorId`] if empty or whitespace-only.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(GateError::InvalidOperatorId {
                reason: "operator_id must be non-empty and non-whitespace".to_owned(),
            });
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the validated operator identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OperatorId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for OperatorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Metadata identifying the MCP client proposing a write request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientMetadata {
    /// Logical client or session identifier.
    pub client_id: String,
}

/// Single-use monotonic lifecycle state of a [`HitlRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitlState {
    /// Awaiting operator decision prior to `expires_at`.
    Pending,
    /// Operator approved before expiry; awaiting or executing OT write.
    Approved {
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Optional operator approval note.
        note: Option<String>,
        /// Decision UTC epoch milliseconds.
        decided_at_utc_ms: u64,
    },
    /// Operator explicitly rejected before expiry.
    Rejected {
        /// Rejecting operator identifier.
        operator_id: OperatorId,
        /// Optional operator rejection reason.
        reason: Option<String>,
        /// Decision UTC epoch milliseconds.
        decided_at_utc_ms: u64,
    },
    /// Request reached `now >= expires_at` without operator approval.
    Expired {
        /// Expiry UTC epoch milliseconds.
        expired_at_utc_ms: u64,
    },
    /// Approved OT write executed successfully.
    Executed {
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Optional operator approval note.
        note: Option<String>,
        /// Approval UTC epoch milliseconds.
        decided_at_utc_ms: u64,
        /// Execution completion UTC epoch milliseconds.
        executed_at_utc_ms: u64,
    },
    /// Approved write or pre-write audit/policy check failed fatally.
    Failed {
        /// Approving operator identifier when available.
        operator_id: Option<OperatorId>,
        /// Failure diagnostic message.
        error: String,
        /// Failure completion UTC epoch milliseconds.
        failed_at_utc_ms: u64,
    },
}

impl HitlState {
    /// Returns the canonical lowercase state label.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved { .. } => "approved",
            Self::Rejected { .. } => "rejected",
            Self::Expired { .. } => "expired",
            Self::Executed { .. } => "executed",
            Self::Failed { .. } => "failed",
        }
    }
}

/// Parameters required to construct a new `Pending` [`HitlRequest`].
#[derive(Debug, Clone)]
pub struct NewHitlRequest {
    /// Unique approval identifier.
    pub id: ApprovalId,
    /// Requesting MCP client metadata.
    pub client: ClientMetadata,
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target allowlisted tag name.
    pub tag_name: TagName,
    /// Resolved protocol node/register/topic address.
    pub node: String,
    /// Pre-validated proposed write value.
    pub proposed_value: TagValue,
    /// Configured value bounds snapshot for operator context.
    pub bounds: ValueBounds,
    /// Optional agent-supplied justification.
    pub reason: Option<String>,
    /// Creation UTC epoch milliseconds.
    pub created_at_utc_ms: u64,
    /// Creation monotonic timestamp.
    pub created_at_mono: MonotonicMillis,
    /// Expiry UTC epoch milliseconds.
    pub expires_at_utc_ms: u64,
    /// Expiry monotonic timestamp.
    pub expires_at_mono: MonotonicMillis,
}

/// Concrete HITL approval request enforcing monotonic single-use transitions.
#[derive(Debug, Clone, PartialEq)]
pub struct HitlRequest {
    /// Unique approval identifier.
    pub id: ApprovalId,
    /// Requesting MCP client metadata.
    pub client: ClientMetadata,
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target allowlisted tag name.
    pub tag_name: TagName,
    /// Resolved protocol node/register/topic address.
    pub node: String,
    /// Pre-validated proposed write value.
    pub proposed_value: TagValue,
    /// Configured value bounds snapshot for operator review.
    pub bounds: ValueBounds,
    /// Optional agent-supplied justification.
    pub reason: Option<String>,
    /// Creation UTC epoch milliseconds.
    pub created_at_utc_ms: u64,
    /// Creation monotonic timestamp.
    pub created_at_mono: MonotonicMillis,
    /// Expiry UTC epoch milliseconds.
    pub expires_at_utc_ms: u64,
    /// Expiry monotonic timestamp.
    pub expires_at_mono: MonotonicMillis,
    /// Current lifecycle state.
    pub state: HitlState,
}

impl HitlRequest {
    /// Creates a new [`HitlRequest`] initialized in [`HitlState::Pending`].
    #[must_use]
    pub fn new(params: NewHitlRequest) -> Self {
        Self {
            id: params.id,
            client: params.client,
            asset_path: params.asset_path,
            tag_name: params.tag_name,
            node: params.node,
            proposed_value: params.proposed_value,
            bounds: params.bounds,
            reason: params.reason,
            created_at_utc_ms: params.created_at_utc_ms,
            created_at_mono: params.created_at_mono,
            expires_at_utc_ms: params.expires_at_utc_ms,
            expires_at_mono: params.expires_at_mono,
            state: HitlState::Pending,
        }
    }

    /// Transitions `Pending -> Approved` strictly when `now_mono < expires_at_mono`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalExpired`] if `now_mono >= expires_at_mono`,
    /// or [`GateError::ApprovalInvalidState`] if no longer `Pending`.
    pub fn approve(
        &mut self,
        operator_id: OperatorId,
        note: Option<String>,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<(), GateError> {
        self.ensure_pending_and_unexpired(now_mono)?;
        self.state = HitlState::Approved {
            operator_id,
            note,
            decided_at_utc_ms: now_utc_ms,
        };
        Ok(())
    }

    /// Transitions `Pending -> Rejected` strictly when `now_mono < expires_at_mono`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalExpired`] if `now_mono >= expires_at_mono`,
    /// or [`GateError::ApprovalInvalidState`] if no longer `Pending`.
    pub fn reject(
        &mut self,
        operator_id: OperatorId,
        reason: Option<String>,
        now_mono: MonotonicMillis,
        now_utc_ms: u64,
    ) -> Result<(), GateError> {
        self.ensure_pending_and_unexpired(now_mono)?;
        self.state = HitlState::Rejected {
            operator_id,
            reason,
            decided_at_utc_ms: now_utc_ms,
        };
        Ok(())
    }

    /// Transitions `Pending -> Expired` strictly when `now_mono >= expires_at_mono`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalInvalidState`] if not `Pending` or if the
    /// TTL has not elapsed yet.
    pub fn expire(&mut self, now_mono: MonotonicMillis, now_utc_ms: u64) -> Result<(), GateError> {
        if !matches!(self.state, HitlState::Pending) {
            return Err(GateError::ApprovalInvalidState {
                approval_id: self.id.as_str().to_owned(),
                reason: format!("cannot expire from state `{}`", self.state.as_str()),
            });
        }
        if now_mono < self.expires_at_mono {
            return Err(GateError::ApprovalInvalidState {
                approval_id: self.id.as_str().to_owned(),
                reason: "approval TTL has not elapsed".to_owned(),
            });
        }
        self.state = HitlState::Expired {
            expired_at_utc_ms: now_utc_ms,
        };
        Ok(())
    }

    /// Transitions `Approved -> Executed`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalInvalidState`] if not currently `Approved`.
    pub fn mark_executed(&mut self, now_utc_ms: u64) -> Result<(), GateError> {
        match self.state.clone() {
            HitlState::Approved {
                operator_id,
                note,
                decided_at_utc_ms,
            } => {
                self.state = HitlState::Executed {
                    operator_id,
                    note,
                    decided_at_utc_ms,
                    executed_at_utc_ms: now_utc_ms,
                };
                Ok(())
            }
            other @ (HitlState::Pending
            | HitlState::Rejected { .. }
            | HitlState::Expired { .. }
            | HitlState::Executed { .. }
            | HitlState::Failed { .. }) => Err(GateError::ApprovalInvalidState {
                approval_id: self.id.as_str().to_owned(),
                reason: format!("cannot mark executed from state `{}`", other.as_str()),
            }),
        }
    }

    /// Transitions `Pending` or `Approved` to terminal `Failed`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ApprovalInvalidState`] if already in another state.
    pub fn mark_failed(&mut self, error: String, now_utc_ms: u64) -> Result<(), GateError> {
        let operator_id = match &self.state {
            HitlState::Pending => None,
            HitlState::Approved { operator_id, .. } => Some(operator_id.clone()),
            other @ (HitlState::Rejected { .. }
            | HitlState::Expired { .. }
            | HitlState::Executed { .. }
            | HitlState::Failed { .. }) => {
                return Err(GateError::ApprovalInvalidState {
                    approval_id: self.id.as_str().to_owned(),
                    reason: format!("cannot mark failed from state `{}`", other.as_str()),
                });
            }
        };
        self.state = HitlState::Failed {
            operator_id,
            error,
            failed_at_utc_ms: now_utc_ms,
        };
        Ok(())
    }

    fn ensure_pending_and_unexpired(&self, now_mono: MonotonicMillis) -> Result<(), GateError> {
        if !matches!(self.state, HitlState::Pending) {
            return Err(GateError::ApprovalInvalidState {
                approval_id: self.id.as_str().to_owned(),
                reason: format!("request is already `{}`", self.state.as_str()),
            });
        }
        if now_mono >= self.expires_at_mono {
            return Err(GateError::ApprovalExpired {
                approval_id: self.id.as_str().to_owned(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ApprovalBootId, ApprovalId, ClientMetadata, HitlRequest, HitlState, NewHitlRequest,
        OperatorId,
    };
    use crate::domain::circuit_breaker::MonotonicMillis;
    use crate::domain::error::GateError;
    use crate::domain::isa95::Isa95Path;
    use crate::domain::tag::{TagName, TagValue, ValueBounds};

    fn make_request() -> HitlRequest {
        HitlRequest::new(NewHitlRequest {
            id: ApprovalId::new("req_1"),
            client: ClientMetadata {
                client_id: "agent-a".to_owned(),
            },
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp_temp").unwrap(),
            node: "sim:sp_temp".to_owned(),
            proposed_value: TagValue::float64(70.0).unwrap(),
            bounds: ValueBounds::default(),
            reason: Some("ramp up".to_owned()),
            created_at_utc_ms: 1_000,
            created_at_mono: MonotonicMillis::new(1_000),
            expires_at_utc_ms: 121_000,
            expires_at_mono: MonotonicMillis::new(121_000),
        })
    }

    #[test]
    fn operator_id_rejects_empty_and_whitespace() {
        let valid = OperatorId::parse("  shift-lead-1 ").unwrap();
        assert_eq!(valid.as_str(), "shift-lead-1");
        assert_eq!(valid.as_ref(), "shift-lead-1");
        assert_eq!(valid.to_string(), "shift-lead-1");

        for blank in ["", "   ", "\t\n"] {
            assert!(matches!(
                OperatorId::parse(blank),
                Err(GateError::InvalidOperatorId { .. })
            ));
        }
    }

    #[test]
    fn approve_before_expiry_and_execute_is_single_use() {
        let mut req = make_request();
        let op = OperatorId::parse("op-1").unwrap();
        assert_eq!(req.id.to_string(), "req_1");
        assert_eq!(req.id.as_ref(), "req_1");
        assert_eq!(req.state.as_str(), "pending");
        assert!(matches!(
            req.expire(MonotonicMillis::new(120_999), 120_999),
            Err(GateError::ApprovalInvalidState { .. })
        ));
        assert_eq!(
            req.approve(
                op.clone(),
                Some("ok".to_owned()),
                MonotonicMillis::new(120_999),
                120_999
            ),
            Ok(())
        );
        assert_eq!(req.state.as_str(), "approved");
        assert!(matches!(
            req.approve(op.clone(), None, MonotonicMillis::new(120_999), 120_999),
            Err(GateError::ApprovalInvalidState { .. })
        ));
        assert!(matches!(
            req.reject(op.clone(), None, MonotonicMillis::new(120_999), 120_999),
            Err(GateError::ApprovalInvalidState { .. })
        ));
        assert_eq!(req.mark_executed(121_000), Ok(()));
        assert_eq!(req.state.as_str(), "executed");
        assert!(matches!(
            req.mark_failed("late".to_owned(), 121_001),
            Err(GateError::ApprovalInvalidState { .. })
        ));
    }

    #[test]
    fn exact_expiry_boundary_rejects_late_approval() {
        let mut req = make_request();
        let op = OperatorId::parse("op-1").unwrap();
        assert_eq!(
            req.approve(op.clone(), None, MonotonicMillis::new(121_000), 121_000),
            Err(GateError::ApprovalExpired {
                approval_id: "req_1".to_owned()
            })
        );
        assert_eq!(req.expire(MonotonicMillis::new(121_000), 121_000), Ok(()));
        assert!(matches!(req.state, HitlState::Expired { .. }));
        assert_eq!(req.state.as_str(), "expired");
        assert!(matches!(
            req.approve(op, None, MonotonicMillis::new(121_000), 121_000),
            Err(GateError::ApprovalInvalidState { .. })
        ));
    }

    #[test]
    fn reject_and_failed_are_terminal() {
        let mut rejected = make_request();
        let op = OperatorId::parse("op-2").unwrap();
        assert_eq!(
            rejected.reject(
                op.clone(),
                Some("unsafe".to_owned()),
                MonotonicMillis::new(5_000),
                5_000
            ),
            Ok(())
        );
        assert_eq!(rejected.state.as_str(), "rejected");
        assert!(matches!(
            rejected.approve(op.clone(), None, MonotonicMillis::new(5_001), 5_001),
            Err(GateError::ApprovalInvalidState { .. })
        ));
        assert!(matches!(
            rejected.mark_executed(5_002),
            Err(GateError::ApprovalInvalidState { .. })
        ));

        let mut failed_pre = make_request();
        assert_eq!(
            failed_pre.mark_failed("audit down".to_owned(), 2_000),
            Ok(())
        );
        assert_eq!(failed_pre.state.as_str(), "failed");
        assert!(matches!(
            failed_pre.approve(op, None, MonotonicMillis::new(2_001), 2_001),
            Err(GateError::ApprovalInvalidState { .. })
        ));
    }

    #[test]
    fn approval_boot_id_formats_fixed_width_lowercase_hex() {
        let zero = ApprovalBootId::from_bytes([0_u8; 16]);
        assert_eq!(zero.to_string(), "00000000000000000000000000000000");

        let leading = ApprovalBootId::from_bytes([
            0x00, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6,
            0xd7, 0xef,
        ]);
        assert_eq!(leading.to_string(), "000a1b2c3d4e5f60718293a4b5c6d7ef");
        assert_eq!(leading.to_string().len(), 32);
        assert_ne!(zero, leading);
    }
}
