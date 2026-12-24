//! Pure-Rust OPC-UA TCP binary protocol outbound connector adapter.

pub mod client;
pub mod codec;
pub mod protocol;

pub use client::{
    OpcuaAuth, OpcuaConfig, OpcuaConnector, opcua_wire_endpoint_url, parse_opcua_endpoint,
};
