//! Outbound driven adapters for `ot-mcp-gate`.
//!
//! Implements `ot-mcp-gate-core` outbound port traits for industrial OT protocols
//! (`sim`, `modbus`, `mqtt`/`mqtts`, `opcua`), YAML policy storage,
//! append-only hash-chained JSONL audit logging, and the system clock.

pub mod audit_log;
pub mod clock;
pub mod modbus;
pub mod mqtt;
pub mod opcua;
pub mod policy_store;
pub mod sim;
