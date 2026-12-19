//! Inbound driving adapters for `ot-mcp-gate`.
//!
//! Houses driving surfaces such as the MCP server and the embedded Web UI
//! (`rust-embed`). Adapters in this crate depend only on `gate-core` and must
//! never bypass the core gate to access `gate-outbound` directly.
