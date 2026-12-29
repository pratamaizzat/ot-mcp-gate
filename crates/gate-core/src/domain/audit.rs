//! Structured audit event models for the fail-closed audit pipeline.

use super::hitl::{ApprovalId, OperatorId};
use super::isa95::Isa95Path;
use super::policy::PolicyMode;
use super::tag::{TagName, TagValue};

/// Acknowledgment returned by an `AuditSink` after durable persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditReceipt {
    /// Monotonic 1-based sequence number assigned by the audit sink.
    pub seq: u64,
}

/// Structured audit event emitted for every gate operation and transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEvent {
    /// Allowlisted assets were queried via `list_assets`.
    AssetsListed {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Optional ISA-95 prefix filter string.
        prefix: Option<String>,
        /// Number of assets returned.
        count: usize,
    },
    /// Allowlisted tags for an asset were queried via `list_tags`.
    TagsListed {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Number of tags returned (0 if denied).
        count: usize,
        /// Whether the query was allowed.
        allowed: bool,
    },
    /// A tag read succeeded through the gate pipeline.
    ReadAllowed {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Whether the reading was served from the read coalescer.
        coalesced: bool,
    },
    /// A tag read was denied or failed.
    ReadDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Denial or failure reason.
        reason: String,
    },
    /// A tag write proposal was denied by policy or mode.
    WriteDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Denial reason.
        reason: String,
    },
    /// A tag write proposal failed `DataType` or `ValueBounds` checks.
    BoundsDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Validation failure reason.
        reason: String,
    },
    /// A read poll was rejected by the per-asset rate limiter.
    RateLimitDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Rate-limited asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
    },
    /// A per-asset circuit breaker tripped to `Open`.
    BreakerTripped {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Affected asset path.
        asset_path: Isa95Path,
        /// Failure cause that tripped the breaker.
        reason: String,
    },
    /// An operation fast-failed because the asset circuit breaker was `Open`.
    BreakerOpenDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Protected asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
    },
    /// A HITL write request passed pre-checks and is being queued.
    HitlRequested {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Assigned approval identifier.
        approval_id: ApprovalId,
        /// Requesting client identifier.
        client_id: String,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Resolved protocol node address.
        node: String,
        /// Proposed typed value.
        proposed_value: TagValue,
        /// Request expiry UTC epoch milliseconds.
        expires_at_utc_ms: u64,
    },
    /// An operator approved a pending HITL request prior to OT execution.
    HitlApproved {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Optional operator approval note.
        note: Option<String>,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Resolved protocol node address.
        node: String,
        /// Approved typed value.
        proposed_value: TagValue,
    },
    /// An operator rejected a pending HITL request.
    HitlRejected {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Rejecting operator identifier.
        operator_id: OperatorId,
        /// Optional rejection reason.
        reason: Option<String>,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
    },
    /// A pending HITL request expired without valid approval.
    HitlExpired {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
    },
    /// An approved OT write executed successfully.
    WriteExecuted {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Executed typed value.
        value: TagValue,
        /// Non-secret summary of negotiated/configured transport security posture.
        transport_security: Option<String>,
    },
    /// An approved OT write failed on connector execution.
    WriteFailed {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Connector error message.
        reason: String,
        /// Non-secret summary of negotiated/configured transport security posture.
        transport_security: Option<String>,
    },
    /// An approved OT write may have been transmitted, so execution outcome is unknown.
    WriteOutcomeUnknown {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Approval identifier.
        approval_id: ApprovalId,
        /// Approving operator identifier.
        operator_id: OperatorId,
        /// Target asset path.
        asset_path: Isa95Path,
        /// Target tag name.
        tag_name: TagName,
        /// Underlying failure or timeout message.
        reason: String,
        /// Non-secret summary of negotiated/configured transport security posture.
        transport_security: Option<String>,
    },
    /// A read-only approval status query succeeded.
    ApprovalStatusQueried {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Queried approval identifier.
        approval_id: ApprovalId,
        /// State string at inspection time.
        state: String,
    },
    /// A read-only approval status query referenced an unknown ID.
    ApprovalStatusNotFound {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Missing approval identifier.
        approval_id: ApprovalId,
    },
    /// An operator updated the active policy or global mode.
    PolicyUpdated {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Operator identifier signing off the update.
        operator_id: OperatorId,
        /// Resulting global policy mode.
        mode: PolicyMode,
        /// Number of allowlisted assets in the new policy.
        asset_count: usize,
    },
    /// A policy update attempt was rejected before applying changes.
    PolicyUpdateDenied {
        /// Event UTC epoch milliseconds.
        timestamp_utc_ms: u64,
        /// Operator identifier attempting the update.
        operator_id: String,
        /// Validation or persistence failure reason.
        reason: String,
    },
}

impl AuditEvent {
    /// Returns the event's UTC epoch timestamp in milliseconds.
    #[must_use]
    pub const fn timestamp_utc_ms(&self) -> u64 {
        match self {
            Self::AssetsListed {
                timestamp_utc_ms, ..
            }
            | Self::TagsListed {
                timestamp_utc_ms, ..
            }
            | Self::ReadAllowed {
                timestamp_utc_ms, ..
            }
            | Self::ReadDenied {
                timestamp_utc_ms, ..
            }
            | Self::WriteDenied {
                timestamp_utc_ms, ..
            }
            | Self::BoundsDenied {
                timestamp_utc_ms, ..
            }
            | Self::RateLimitDenied {
                timestamp_utc_ms, ..
            }
            | Self::BreakerTripped {
                timestamp_utc_ms, ..
            }
            | Self::BreakerOpenDenied {
                timestamp_utc_ms, ..
            }
            | Self::HitlRequested {
                timestamp_utc_ms, ..
            }
            | Self::HitlApproved {
                timestamp_utc_ms, ..
            }
            | Self::HitlRejected {
                timestamp_utc_ms, ..
            }
            | Self::HitlExpired {
                timestamp_utc_ms, ..
            }
            | Self::WriteExecuted {
                timestamp_utc_ms, ..
            }
            | Self::WriteFailed {
                timestamp_utc_ms, ..
            }
            | Self::WriteOutcomeUnknown {
                timestamp_utc_ms, ..
            }
            | Self::ApprovalStatusQueried {
                timestamp_utc_ms, ..
            }
            | Self::ApprovalStatusNotFound {
                timestamp_utc_ms, ..
            }
            | Self::PolicyUpdated {
                timestamp_utc_ms, ..
            }
            | Self::PolicyUpdateDenied {
                timestamp_utc_ms, ..
            } => *timestamp_utc_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AuditEvent, AuditReceipt};

    #[test]
    fn receipt_and_timestamp_accessor() {
        let receipt = AuditReceipt { seq: 1 };
        assert_eq!(receipt.seq, 1);
        let event = AuditEvent::AssetsListed {
            timestamp_utc_ms: 42_000,
            prefix: None,
            count: 2,
        };
        assert_eq!(event.timestamp_utc_ms(), 42_000);
        let unknown = AuditEvent::WriteOutcomeUnknown {
            timestamp_utc_ms: 99_000,
            approval_id: super::ApprovalId::new("req_1"),
            operator_id: super::OperatorId::parse("op-1").unwrap(),
            asset_path: super::Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: super::TagName::parse("sp").unwrap(),
            reason: "connection reset after WriteRequest".to_owned(),
            transport_security: None,
        };
        assert_eq!(unknown.timestamp_utc_ms(), 99_000);
    }
}
