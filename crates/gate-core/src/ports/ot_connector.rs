//! Outbound OT protocol connector boundary port.

use crate::domain::error::GateError;
use crate::domain::isa95::Isa95Path;
use crate::domain::policy::{AssetConnectionPolicy, EndpointUri};
use crate::domain::tag::{DataType, TagValue};
use crate::ports::future::BoxFuture;

/// Result returned from a gated `read_tag` pipeline call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOutcome {
    /// Typed tag value returned from the PLC or coalescer cache.
    pub value: TagValue,
    /// Whether the reading was satisfied from the read coalescer.
    pub coalesced: bool,
    /// Wall-clock UTC epoch milliseconds associated with the reading.
    pub timestamp_utc_ms: u64,
}

/// Per-asset outbound target metadata passed from [`crate::application::gate_service::GateService`]
/// to [`OtConnector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetTarget<'a> {
    /// Canonical ISA-95 path of the target asset.
    pub asset_path: &'a Isa95Path,
    /// Configured OT protocol endpoint URI.
    pub endpoint: &'a EndpointUri,
    /// Asset-level connection profile reference or plaintext opt-in.
    pub connection: &'a AssetConnectionPolicy,
}

/// Outbound boundary trait implemented by protocol adapters (`sim`, `modbus`, `mqtt`, `opcua`).
pub trait OtConnector: Send + Sync {
    /// Reads a single protocol node expecting `expected_type`.
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>>;

    /// Writes a pre-validated, HITL-approved `value` to a protocol node.
    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>>;

    /// Reads a single protocol node with full asset and connection-profile context.
    fn read_asset<'a>(
        &'a self,
        target: &'a AssetTarget<'a>,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        self.read(target.endpoint, node, expected_type)
    }

    /// Writes a pre-validated, HITL-approved `value` with full asset and connection-profile context.
    fn write_asset<'a>(
        &'a self,
        target: &'a AssetTarget<'a>,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        self.write(target.endpoint, node, value)
    }

    /// Returns a non-secret summary label describing the active transport security posture.
    fn transport_security_label(&self, _target: &AssetTarget<'_>) -> Option<String> {
        None
    }
}
