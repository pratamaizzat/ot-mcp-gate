//! Pure-Rust OPC-UA TCP binary protocol outbound connector adapter.

pub mod client;
pub mod codec;
pub mod protocol;
pub mod security;

pub use client::{
    OpcuaAuth, OpcuaConfig, OpcuaConnector, opcua_wire_endpoint_url, parse_opcua_endpoint,
};
pub use codec::OpcuaScalarType;
pub use security::{OpcuaSecurityConfig, OpcuaSecurityMode, OpcuaSecurityPolicy};
