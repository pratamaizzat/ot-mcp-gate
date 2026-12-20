//! Outbound OT protocol connector boundary port.

use crate::domain::error::GateError;
use crate::domain::policy::EndpointUri;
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
}
