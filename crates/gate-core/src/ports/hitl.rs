//! Outbound HITL and real-time operator notification port.

use crate::domain::circuit_breaker::BreakerState;
use crate::domain::error::GateError;
use crate::domain::hitl::{ApprovalId, HitlRequest, HitlState};
use crate::domain::isa95::Isa95Path;
use crate::domain::policy::PolicyMode;
use crate::ports::future::BoxFuture;

/// Real-time event pushed to operator UI subscribers (e.g., SSE `/api/events`).
#[derive(Debug, Clone, PartialEq)]
pub enum GateNotification {
    /// A new HITL write request entered `Pending`.
    HitlRequested(Box<HitlRequest>),
    /// An existing HITL request transitioned state.
    HitlStateChanged {
        /// Identifier of the updated request.
        approval_id: ApprovalId,
        /// New lifecycle state.
        state: HitlState,
    },
    /// A per-asset circuit breaker changed state.
    BreakerStateChanged {
        /// Affected ISA-95 asset path.
        asset_path: Isa95Path,
        /// New circuit breaker state.
        state: BreakerState,
    },
    /// The global policy mode changed.
    PolicyModeChanged {
        /// Newly active policy mode.
        mode: PolicyMode,
    },
}

/// Outbound boundary trait for pushing gate notifications to operator UIs.
pub trait ApprovalNotifier: Send + Sync {
    /// Emits a real-time [`GateNotification`] to connected operator channels.
    fn notify(&self, event: GateNotification) -> BoxFuture<'_, Result<(), GateError>>;
}
