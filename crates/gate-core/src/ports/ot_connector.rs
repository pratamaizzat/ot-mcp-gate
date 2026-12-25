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

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::{AssetTarget, OtConnector};
    use crate::domain::error::GateError;
    use crate::domain::isa95::Isa95Path;
    use crate::domain::policy::{AssetConnectionPolicy, EndpointUri};
    use crate::domain::tag::{DataType, TagValue};
    use crate::ports::future::BoxFuture;

    struct DummyConnector;

    impl OtConnector for DummyConnector {
        fn read<'a>(
            &'a self,
            endpoint: &'a EndpointUri,
            node: &'a str,
            expected_type: DataType,
        ) -> BoxFuture<'a, Result<TagValue, GateError>> {
            let msg = format!("{}:{node}:{expected_type}", endpoint.as_str());
            Box::pin(async move { Ok(TagValue::String(msg)) })
        }

        fn write<'a>(
            &'a self,
            endpoint: &'a EndpointUri,
            node: &'a str,
            value: &'a TagValue,
        ) -> BoxFuture<'a, Result<(), GateError>> {
            if endpoint.as_str() == "sim://err" && node == "fail" {
                return Box::pin(async move {
                    Err(GateError::ConnectorError {
                        reason: format!("rejected {value:?}"),
                    })
                });
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn poll_ready<T>(fut: &mut BoxFuture<'_, T>) -> Option<T> {
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => Some(val),
            Poll::Pending => None,
        }
    }

    #[test]
    fn default_asset_methods_delegate_to_endpoint_methods() {
        let conn = DummyConnector;
        let path = Isa95Path::parse("acme/site/line1").unwrap();
        let endpoint = EndpointUri::parse("sim://demo").unwrap();
        let connection = AssetConnectionPolicy::default();
        let target = AssetTarget {
            asset_path: &path,
            endpoint: &endpoint,
            connection: &connection,
        };
        assert_eq!(conn.transport_security_label(&target), None);

        let mut read_fut = conn.read_asset(&target, "tag1", DataType::String);
        let read_val = poll_ready(&mut read_fut).unwrap().unwrap();
        assert_eq!(
            read_val,
            TagValue::String("sim://demo:tag1:string".to_owned())
        );

        let write_val = TagValue::Int64(7);
        let mut write_fut = conn.write_asset(&target, "tag1", &write_val);
        poll_ready(&mut write_fut).unwrap().unwrap();

        let err_endpoint = EndpointUri::parse("sim://err").unwrap();
        let err_target = AssetTarget {
            asset_path: &path,
            endpoint: &err_endpoint,
            connection: &connection,
        };
        let mut err_fut = conn.write_asset(&err_target, "fail", &write_val);
        let err = poll_ready(&mut err_fut).unwrap().unwrap_err();
        assert!(matches!(err, GateError::ConnectorError { .. }));
    }
}
