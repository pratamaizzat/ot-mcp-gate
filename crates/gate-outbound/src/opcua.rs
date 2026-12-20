//! Pure-Rust OPC-UA TCP binary protocol outbound connector adapter.

pub mod client;
pub mod codec;
pub mod protocol;

pub use client::{OpcuaAuth, OpcuaConfig, OpcuaConnector, parse_opcua_endpoint};
