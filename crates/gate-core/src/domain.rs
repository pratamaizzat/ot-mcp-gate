//! Pure domain models and rules for `ot-mcp-gate`.
//!
//! Defines ISA-95 asset hierarchy types, typed tag values and bounds,
//! history query and result value objects, fail-closed allowlist policy
//! evaluation, deterministic rate limiting and PLC circuit breaker state
//! machines, HITL write-approval state machines, audit event records, and
//! structured domain errors.

pub mod audit;
pub mod circuit_breaker;
pub mod error;
pub mod history;
pub mod hitl;
pub mod isa95;
pub mod policy;
pub mod tag;
