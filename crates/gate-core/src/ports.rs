//! Inbound and outbound boundary port traits for `ot-mcp-gate`.
//!
//! Traits defined here represent real I/O or swappable boundaries (OT
//! protocol connectors, historian connectors, JSONL audit sink, YAML policy
//! store, HITL approval channel, deterministic clock sources, and the
//! inbound gate surface).

pub mod audit_sink;
pub mod clock;
pub mod future;
pub mod history_connector;
pub mod hitl;
pub mod inbound;
pub mod ot_connector;
pub mod policy_store;
