//! Core security gate orchestration pipeline for `ot-mcp-gate`.
//!
//! Coordinates ISA-95 policy evaluation, read coalescing, per-asset rate
//! limiting, PLC circuit breaking, HITL write gating, fail-closed audit
//! logging, and OT dispatch through [`crate::ports`] and [`crate::domain`].

pub mod gate_service;
pub mod hitl_coordinator;
pub mod read_coalescer;
