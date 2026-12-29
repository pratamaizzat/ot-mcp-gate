//! Structured fail-closed error types for `ot-mcp-gate-core`.

use std::fmt;

/// Unified error returned across domain validation, policy checks, and ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// An ISA-95 path or prefix violated segment grammar or count rules.
    InvalidIsa95Path {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// A tag name failed syntax validation.
    InvalidTagName {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// An operator sign-off identifier was empty or whitespace-only.
    InvalidOperatorId {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// An OT connector endpoint URI was malformed or empty.
    InvalidEndpointUri {
        /// Human-readable validation failure reason.
        reason: String,
    },
    /// An OT connector endpoint used an unsupported protocol scheme.
    UnsupportedProtocol {
        /// Rejected URI scheme string.
        scheme: String,
    },
    /// A floating-point value or bound was `NaN` or infinite.
    NonFiniteFloat,
    /// A proposed or returned value did not match the configured tag type.
    TypeMismatch {
        /// Expected tag data type name.
        expected: &'static str,
        /// Actual value data type name.
        actual: &'static str,
    },
    /// A tag value violated configured `ValueBounds` constraints.
    BoundsViolation {
        /// Human-readable bounds violation description.
        reason: String,
    },
    /// A policy configuration failed fail-closed validation.
    PolicyInvalid {
        /// Human-readable policy validation failure description.
        reason: String,
    },
    /// An operation was denied by the active allowlist policy.
    PolicyDenied {
        /// Human-readable denial reason.
        reason: String,
    },
    /// A write operation was denied because global mode is `read_only`.
    ReadOnlyMode,
    /// The target ISA-95 asset path is not in the policy allowlist.
    UnknownAsset {
        /// Unconfigured asset path string.
        path: String,
    },
    /// The target tag is not in the asset's policy allowlist.
    UnknownTag {
        /// Asset path string.
        asset: String,
        /// Unconfigured tag name string.
        tag: String,
    },
    /// A `read_tags` batch exceeded `max_read_batch_size`.
    BatchSizeExceeded {
        /// Requested batch length.
        requested: usize,
        /// Configured maximum batch length.
        limit: usize,
    },
    /// A per-asset poll rate limit was exhausted.
    RateLimitExceeded {
        /// Rate-limited asset path string.
        asset: String,
    },
    /// A per-asset circuit breaker is `Open` or has a `HalfOpen` probe active.
    BreakerOpen {
        /// Protected asset path string.
        asset: String,
    },
    /// No HITL approval request exists for the supplied identifier.
    ApprovalNotFound {
        /// Missing approval identifier string.
        approval_id: String,
    },
    /// A HITL approval request expired before operator action completed.
    ApprovalExpired {
        /// Expired approval identifier string.
        approval_id: String,
    },
    /// A HITL approval transition was rejected due to monotonic state rules.
    ApprovalInvalidState {
        /// Approval identifier string.
        approval_id: String,
        /// Description of the invalid transition attempt.
        reason: String,
    },
    /// An operator explicitly rejected a HITL write request.
    ApprovalRejected {
        /// Rejected approval identifier string.
        approval_id: String,
        /// Operator identifier who rejected the request.
        operator_id: String,
        /// Optional operator rejection reason.
        reason: Option<String>,
    },
    /// An `AuditSink::append` failure triggered fail-closed abortion.
    AuditFailed {
        /// Underlying audit persistence error message.
        reason: String,
    },
    /// An `OtConnector` read or write failed or timed out.
    ConnectorError {
        /// Underlying connector failure message.
        reason: String,
    },
    /// An approved OT write may have been transmitted, so its execution outcome is unknown.
    WriteOutcomeUnknown {
        /// Underlying failure or timeout description.
        reason: String,
    },
    /// A `PolicyStore` load or save operation failed.
    PolicyStoreError {
        /// Underlying policy store failure message.
        reason: String,
    },
    /// An internal synchronization primitive was poisoned.
    InternalLockPoisoned {
        /// Name of the poisoned lock boundary.
        context: &'static str,
    },
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIsa95Path { reason } => write!(f, "invalid ISA-95 path: {reason}"),
            Self::InvalidTagName { reason } => write!(f, "invalid tag name: {reason}"),
            Self::InvalidOperatorId { reason } => write!(f, "invalid operator_id: {reason}"),
            Self::InvalidEndpointUri { reason } => write!(f, "invalid endpoint URI: {reason}"),
            Self::UnsupportedProtocol { scheme } => write!(f, "unsupported protocol: {scheme}"),
            Self::NonFiniteFloat => write!(f, "floating-point value must be finite"),
            Self::TypeMismatch { expected, actual } => {
                write!(f, "type mismatch: expected {expected}, got {actual}")
            }
            Self::BoundsViolation { reason } => write!(f, "bounds violation: {reason}"),
            Self::PolicyInvalid { reason } => write!(f, "invalid policy: {reason}"),
            Self::PolicyDenied { reason } => write!(f, "policy denied: {reason}"),
            Self::ReadOnlyMode => write!(f, "write denied: global policy mode is read_only"),
            Self::UnknownAsset { path } => write!(f, "unknown asset path: {path}"),
            Self::UnknownTag { asset, tag } => write!(f, "unknown tag `{tag}` on asset `{asset}`"),
            Self::BatchSizeExceeded { requested, limit } => {
                write!(f, "read_tags batch size {requested} exceeds limit {limit}")
            }
            Self::RateLimitExceeded { asset } => {
                write!(f, "rate limit exceeded for asset `{asset}`")
            }
            Self::BreakerOpen { asset } => {
                write!(f, "circuit breaker open for asset `{asset}`")
            }
            Self::ApprovalNotFound { approval_id } => {
                write!(f, "approval request not found: {approval_id}")
            }
            Self::ApprovalExpired { approval_id } => {
                write!(f, "approval request expired: {approval_id}")
            }
            Self::ApprovalInvalidState {
                approval_id,
                reason,
            } => {
                write!(f, "invalid approval state for `{approval_id}`: {reason}")
            }
            Self::ApprovalRejected {
                approval_id,
                operator_id,
                reason,
            } => match reason {
                Some(text) => {
                    write!(
                        f,
                        "approval `{approval_id}` rejected by `{operator_id}`: {text}"
                    )
                }
                None => write!(f, "approval `{approval_id}` rejected by `{operator_id}`"),
            },
            Self::AuditFailed { reason } => write!(f, "audit sink failure: {reason}"),
            Self::ConnectorError { reason } => write!(f, "OT connector error: {reason}"),
            Self::WriteOutcomeUnknown { reason } => {
                write!(f, "OT write outcome unknown: {reason}")
            }
            Self::PolicyStoreError { reason } => write!(f, "policy store error: {reason}"),
            Self::InternalLockPoisoned { context } => {
                write!(f, "internal lock poisoned: {context}")
            }
        }
    }
}

impl std::error::Error for GateError {}

#[cfg(test)]
mod tests {
    use super::GateError;

    #[test]
    fn display_formats_all_variants() {
        let cases = [
            GateError::InvalidIsa95Path {
                reason: "bad".to_owned(),
            },
            GateError::InvalidTagName {
                reason: "empty".to_owned(),
            },
            GateError::InvalidOperatorId {
                reason: "blank".to_owned(),
            },
            GateError::InvalidEndpointUri {
                reason: "missing".to_owned(),
            },
            GateError::UnsupportedProtocol {
                scheme: "ftp".to_owned(),
            },
            GateError::NonFiniteFloat,
            GateError::TypeMismatch {
                expected: "float64",
                actual: "int64",
            },
            GateError::BoundsViolation {
                reason: "above max".to_owned(),
            },
            GateError::PolicyInvalid {
                reason: "dup".to_owned(),
            },
            GateError::PolicyDenied {
                reason: "no write".to_owned(),
            },
            GateError::ReadOnlyMode,
            GateError::UnknownAsset {
                path: "a/b".to_owned(),
            },
            GateError::UnknownTag {
                asset: "a/b".to_owned(),
                tag: "t".to_owned(),
            },
            GateError::BatchSizeExceeded {
                requested: 65,
                limit: 64,
            },
            GateError::RateLimitExceeded {
                asset: "a/b".to_owned(),
            },
            GateError::BreakerOpen {
                asset: "a/b".to_owned(),
            },
            GateError::ApprovalNotFound {
                approval_id: "req_1".to_owned(),
            },
            GateError::ApprovalExpired {
                approval_id: "req_1".to_owned(),
            },
            GateError::ApprovalInvalidState {
                approval_id: "req_1".to_owned(),
                reason: "done".to_owned(),
            },
            GateError::ApprovalRejected {
                approval_id: "req_1".to_owned(),
                operator_id: "op".to_owned(),
                reason: Some("unsafe".to_owned()),
            },
            GateError::ApprovalRejected {
                approval_id: "req_2".to_owned(),
                operator_id: "op".to_owned(),
                reason: None,
            },
            GateError::AuditFailed {
                reason: "disk".to_owned(),
            },
            GateError::ConnectorError {
                reason: "timeout".to_owned(),
            },
            GateError::WriteOutcomeUnknown {
                reason: "socket closed after send".to_owned(),
            },
            GateError::PolicyStoreError {
                reason: "io".to_owned(),
            },
            GateError::InternalLockPoisoned { context: "policy" },
        ];
        for err in cases {
            assert_ne!(err.to_string(), "");
        }
    }
}
