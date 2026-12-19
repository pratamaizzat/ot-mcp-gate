//! Core security gate orchestration pipeline for `ot-mcp-gate`.
//!
//! Coordinates ISA-95 policy evaluation, PLC circuit breaking, HITL write
//! gating, audit logging, and OT dispatch through [`crate::ports`] and
//! [`crate::domain`].
