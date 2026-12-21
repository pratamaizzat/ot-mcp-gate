//! Pure-Rust Modbus TCP outbound connector adapter.

pub mod address;
pub mod codec;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use tokio_modbus::client::{Reader, Writer, tcp};
use tokio_modbus::{ExceptionCode, Slave};

use self::address::{ModbusNode, RegisterKind, parse_modbus_endpoint, parse_modbus_node};
use self::codec::{decode_registers, encode_registers};

/// Default timeout applied to Modbus TCP connect, read, and write operations.
pub const DEFAULT_MODBUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration parameters for [`ModbusConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusConfig {
    /// End-to-end deadline covering DNS resolution, TCP connect, and PDU exchange.
    pub request_timeout: Duration,
}

impl Default for ModbusConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_MODBUS_TIMEOUT,
        }
    }
}

/// Fail-closed Modbus TCP implementation of [`OtConnector`].
#[derive(Debug, Clone)]
pub struct ModbusConnector {
    config: ModbusConfig,
}

impl ModbusConnector {
    /// Creates a new [`ModbusConnector`] with the supplied configuration.
    #[must_use]
    pub const fn new(config: ModbusConfig) -> Self {
        Self { config }
    }

    async fn read_inner(
        &self,
        endpoint: &EndpointUri,
        node: &str,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        let (host, port, unit_id) = parse_modbus_endpoint(endpoint)?;
        let parsed_node = parse_modbus_node(node)?;
        let actual_type = parsed_node.expected_data_type();
        if actual_type != expected_type {
            return Err(GateError::TypeMismatch {
                expected: expected_type.as_str(),
                actual: actual_type.as_str(),
            });
        }
        let timeout = self.config.request_timeout;
        let result =
            tokio::time::timeout(timeout, execute_read(&host, port, unit_id, parsed_node)).await;
        match result {
            Ok(inner) => inner,
            Err(_) => Err(GateError::ConnectorError {
                reason: format!("Modbus read timed out after {timeout:?}"),
            }),
        }
    }

    async fn write_inner(
        &self,
        endpoint: &EndpointUri,
        node: &str,
        value: &TagValue,
    ) -> Result<(), GateError> {
        let (host, port, unit_id) = parse_modbus_endpoint(endpoint)?;
        let parsed_node = parse_modbus_node(node)?;
        if !parsed_node.is_writable() {
            return Err(GateError::ConnectorError {
                reason: format!("Modbus node `{node}` targets a read-only table"),
            });
        }
        let expected = parsed_node.expected_data_type();
        if value.data_type() != expected {
            return Err(GateError::TypeMismatch {
                expected: expected.as_str(),
                actual: value.data_type().as_str(),
            });
        }
        let payload = prepare_write_payload(parsed_node, value)?;
        let timeout = self.config.request_timeout;
        let result = tokio::time::timeout(
            timeout,
            execute_write(&host, port, unit_id, parsed_node.address, payload),
        )
        .await;
        match result {
            Ok(inner) => inner,
            Err(_) => Err(GateError::ConnectorError {
                reason: format!("Modbus write timed out after {timeout:?}"),
            }),
        }
    }
}

impl Default for ModbusConnector {
    fn default() -> Self {
        Self::new(ModbusConfig::default())
    }
}

impl OtConnector for ModbusConnector {
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move { self.read_inner(endpoint, node, expected_type).await })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move { self.write_inner(endpoint, node, value).await })
    }
}

enum WritePayload {
    Coil(bool),
    Holding(Vec<u16>),
}

fn prepare_write_payload(node: ModbusNode, value: &TagValue) -> Result<WritePayload, GateError> {
    match node.kind {
        RegisterKind::Coil => match value {
            TagValue::Bool(bit) => Ok(WritePayload::Coil(*bit)),
            TagValue::Int64(_) | TagValue::Float64(_) | TagValue::String(_) => {
                Err(GateError::TypeMismatch {
                    expected: DataType::Bool.as_str(),
                    actual: value.data_type().as_str(),
                })
            }
        },
        RegisterKind::Holding => {
            let regs = encode_registers(value, node.wire_type, node.word_order)?;
            if regs.is_empty() {
                return Err(GateError::ConnectorError {
                    reason: "encoded Modbus holding register payload is empty".to_owned(),
                });
            }
            Ok(WritePayload::Holding(regs))
        }
        RegisterKind::DiscreteInput | RegisterKind::Input => Err(GateError::ConnectorError {
            reason: "cannot prepare write payload for a read-only Modbus table".to_owned(),
        }),
    }
}

async fn resolve_socket_addr(host: &str, port: u16) -> Result<SocketAddr, GateError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs =
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|err| GateError::ConnectorError {
                reason: format!("failed to resolve Modbus host `{host}:{port}`: {err}"),
            })?;
    addrs.next().ok_or_else(|| GateError::ConnectorError {
        reason: format!("Modbus host `{host}:{port}` resolved to no socket addresses"),
    })
}

async fn execute_read(
    host: &str,
    port: u16,
    unit_id: u8,
    node: ModbusNode,
) -> Result<TagValue, GateError> {
    let addr = resolve_socket_addr(host, port).await?;
    let mut ctx = tcp::connect_slave(addr, Slave(unit_id))
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("Modbus TCP connect to `{addr}` failed: {err}"),
        })?;
    let outcome = match node.kind {
        RegisterKind::Coil => decode_single_bit(ctx.read_coils(node.address, 1).await),
        RegisterKind::DiscreteInput => {
            decode_single_bit(ctx.read_discrete_inputs(node.address, 1).await)
        }
        RegisterKind::Holding => {
            let regs = map_modbus_result(
                ctx.read_holding_registers(node.address, node.register_count())
                    .await,
            )?;
            decode_registers(&regs, node.wire_type, node.word_order)
        }
        RegisterKind::Input => {
            let regs = map_modbus_result(
                ctx.read_input_registers(node.address, node.register_count())
                    .await,
            )?;
            decode_registers(&regs, node.wire_type, node.word_order)
        }
    };
    drop(ctx);
    outcome
}

async fn execute_write(
    host: &str,
    port: u16,
    unit_id: u8,
    address: u16,
    payload: WritePayload,
) -> Result<(), GateError> {
    let addr = resolve_socket_addr(host, port).await?;
    let mut ctx = tcp::connect_slave(addr, Slave(unit_id))
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("Modbus TCP connect to `{addr}` failed: {err}"),
        })?;
    let outcome = match payload {
        WritePayload::Coil(bit) => map_modbus_result(ctx.write_single_coil(address, bit).await),
        WritePayload::Holding(regs) => match regs.as_slice() {
            [] => Err(GateError::ConnectorError {
                reason: "Modbus holding register write payload is empty".to_owned(),
            }),
            [single] => map_modbus_result(ctx.write_single_register(address, *single).await),
            many => map_modbus_result(ctx.write_multiple_registers(address, many).await),
        },
    };
    drop(ctx);
    outcome
}

fn decode_single_bit(
    result: Result<Result<Vec<bool>, ExceptionCode>, tokio_modbus::Error>,
) -> Result<TagValue, GateError> {
    let bits = map_modbus_result(result)?;
    let [bit] = bits.as_slice() else {
        return Err(GateError::ConnectorError {
            reason: format!(
                "Modbus bit response length mismatch: expected 1, got {}",
                bits.len()
            ),
        });
    };
    Ok(TagValue::Bool(*bit))
}

fn map_modbus_result<T>(
    result: Result<Result<T, ExceptionCode>, tokio_modbus::Error>,
) -> Result<T, GateError> {
    match result {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(exception)) => Err(GateError::ConnectorError {
            reason: format!("Modbus server returned exception: {exception}"),
        }),
        Err(err) => Err(GateError::ConnectorError {
            reason: format!("Modbus transport error: {err}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;
    use tokio::net::TcpListener;
    use tokio_modbus::ExceptionCode;

    use super::address::{ModbusNode, RegisterKind, WireType, WordOrder};
    use super::{
        ModbusConfig, ModbusConnector, WritePayload, decode_single_bit, execute_write,
        map_modbus_result, prepare_write_payload, resolve_socket_addr,
    };

    #[test]
    fn prepare_write_payload_and_result_mappers_fail_closed() {
        let coil_node = ModbusNode {
            kind: RegisterKind::Coil,
            address: 0,
            wire_type: WireType::Bool,
            word_order: WordOrder::BigEndian,
        };
        assert!(matches!(
            prepare_write_payload(coil_node, &TagValue::Int64(1)),
            Err(GateError::TypeMismatch { .. })
        ));

        let input_node = ModbusNode {
            kind: RegisterKind::Input,
            address: 0,
            wire_type: WireType::U16,
            word_order: WordOrder::BigEndian,
        };
        assert!(matches!(
            prepare_write_payload(input_node, &TagValue::Int64(1)),
            Err(GateError::ConnectorError { .. })
        ));

        let discrete_node = ModbusNode {
            kind: RegisterKind::DiscreteInput,
            address: 0,
            wire_type: WireType::Bool,
            word_order: WordOrder::BigEndian,
        };
        assert!(matches!(
            prepare_write_payload(discrete_node, &TagValue::Bool(true)),
            Err(GateError::ConnectorError { .. })
        ));

        assert!(matches!(
            decode_single_bit(Ok(Ok(vec![]))),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            decode_single_bit(Ok(Ok(vec![true, false]))),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            map_modbus_result::<u16>(Ok(Err(ExceptionCode::IllegalDataAddress))),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            map_modbus_result::<u16>(Err(tokio_modbus::Error::Transport(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "broken"
            )))),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[tokio::test]
    async fn resolve_write_mismatch_timeout_and_connect_errors_fail_closed() {
        let ip_resolved = resolve_socket_addr("127.0.0.1", 502).await.unwrap();
        assert_eq!(ip_resolved.port(), 502);
        let resolved = resolve_socket_addr("localhost", 502).await.unwrap();
        assert_eq!(resolved.port(), 502);

        let connector = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_millis(150),
        });
        let ep_bad = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        assert!(matches!(
            connector
                .read(&ep_bad, "holding:0:u16", DataType::Bool)
                .await,
            Err(GateError::TypeMismatch { .. })
        ));
        assert!(matches!(
            connector
                .write(&ep_bad, "holding:0:u16", &TagValue::Bool(true))
                .await,
            Err(GateError::TypeMismatch { .. })
        ));

        let closed_connector = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(5),
        });
        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = unused.local_addr().unwrap();
        drop(unused);
        let closed_ep = EndpointUri::parse(&format!("modbus://{closed_addr}/1")).unwrap();
        let closed_read_err = closed_connector
            .read(&closed_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(
            matches!(&closed_read_err, GateError::ConnectorError { reason } if reason.contains("TCP connect")),
            "unexpected closed-port read error: {closed_read_err:?}"
        );
        let closed_err = closed_connector
            .write(&closed_ep, "holding:0:u16", &TagValue::Int64(1))
            .await
            .unwrap_err();
        assert!(
            matches!(&closed_err, GateError::ConnectorError { reason } if reason.contains("TCP connect")),
            "unexpected closed-port error: {closed_err:?}"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = listener.local_addr().unwrap();
        let (stall_done_tx, stall_done_rx) = tokio::sync::oneshot::channel::<()>();
        let stall_task = tokio::spawn(async move {
            let Ok((_s, _)) = listener.accept().await else {
                return;
            };
            drop(stall_done_rx.await);
        });
        let stall_ep = EndpointUri::parse(&format!("modbus://{stall_addr}/1")).unwrap();
        let stall_err = connector
            .write(&stall_ep, "holding:0:u16", &TagValue::Int64(1))
            .await
            .unwrap_err();
        assert!(
            matches!(&stall_err, GateError::ConnectorError { reason } if reason.contains("timed out")),
            "unexpected timeout error: {stall_err:?}"
        );
        let _stall_sent = stall_done_tx.send(());
        stall_task.await.unwrap();

        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let (live_done_tx, live_done_rx) = tokio::sync::oneshot::channel::<()>();
        let accept_task = tokio::spawn(async move {
            let _accepted = live_listener.accept().await;
            let _done = live_done_rx.await;
        });
        let empty_err = execute_write(
            "127.0.0.1",
            live_addr.port(),
            1,
            0,
            WritePayload::Holding(Vec::new()),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&empty_err, GateError::ConnectorError { reason } if reason.contains("empty")),
            "unexpected empty-write error: {empty_err:?}"
        );
        let _live_sent = live_done_tx.send(());
        accept_task.await.unwrap();
    }
}
