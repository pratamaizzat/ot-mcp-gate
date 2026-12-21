//! Inbound driving adapters for `ot-mcp-gate`.
//!
//! Houses driving surfaces for the MCP JSON-RPC 2.0 server ([`mcp`]) and the
//! embedded offline-first operator Web UI ([`web_ui`]). Adapters in this crate
//! depend only on `ot-mcp-gate-core` and must never bypass the core gate to access
//! `ot-mcp-gate-outbound` directly.

pub mod mcp;
pub mod web_ui;
