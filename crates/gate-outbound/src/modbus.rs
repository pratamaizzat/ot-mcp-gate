//! Pure-Rust Modbus TCP and MBAPS TLS outbound connector adapter.

pub mod address;
pub mod codec;
pub mod tls;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use tokio_modbus::client::{Context, Reader, Writer, tcp};
use tokio_modbus::{ExceptionCode, Slave};

use self::address::{
    ModbusNode, RegisterKind, is_reserved_unit_id, parse_modbus_endpoint_full, parse_modbus_node,
};
use self::codec::{decode_registers, encode_registers};
use self::tls::connect_modbus_tls;

pub use address::{ParsedModbusEndpoint, parse_modbus_endpoint};
pub use tls::ModbusTlsConfig;

/// Default timeout applied to Modbus TCP connect, read, and write operations.
pub const DEFAULT_MODBUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration parameters for [`ModbusConnector`].
#[derive(Debug, Clone)]
pub struct ModbusConfig {
    /// End-to-end deadline covering DNS resolution, TCP/TLS connect, and PDU exchange.
    pub request_timeout: Duration,
    /// Explicitly allow Modbus unit ID `0` (broadcast address). Defaults to `false`.
    pub allow_broadcast_unit_id: bool,
    /// Explicitly allow reserved Modbus unit IDs `248..=255`. Defaults to `false`.
    pub allow_reserved_unit_ids: bool,
    /// Optional MBAPS TLS parameters required for `modbuss://` / `modbus+tls://`.
    pub tls: Option<ModbusTlsConfig>,
}

impl Default for ModbusConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_MODBUS_TIMEOUT,
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: None,
        }
    }
}

/// Fail-closed Modbus TCP / MBAPS TLS implementation of [`OtConnector`].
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

    /// Returns the active Modbus connector configuration.
    #[must_use]
    pub const fn config(&self) -> &ModbusConfig {
        &self.config
    }

    fn validate_target(&self, endpoint: &EndpointUri) -> Result<ParsedModbusEndpoint, GateError> {
        let parsed = parse_modbus_endpoint_full(endpoint)?;
        if parsed.unit_id == 0 && !self.config.allow_broadcast_unit_id {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "refusing Modbus broadcast unit ID 0 on `{endpoint}` unless allow_broadcast_unit_id is enabled"
                ),
            });
        }
        if is_reserved_unit_id(parsed.unit_id) && !self.config.allow_reserved_unit_ids {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "refusing Modbus reserved unit ID {} on `{endpoint}` unless allow_reserved_unit_ids is enabled",
                    parsed.unit_id
                ),
            });
        }
        if parsed.is_tls {
            let Some(tls) = &self.config.tls else {
                return Err(GateError::ConnectorError {
                    reason: format!("MBAPS endpoint `{endpoint}` requires TLS configuration"),
                });
            };
            tls.validate()?;
        } else if self.config.tls.is_some() {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "plaintext Modbus endpoint `{endpoint}` cannot use MBAPS TLS configuration"
                ),
            });
        }
        Ok(parsed)
    }

    async fn read_inner(
        &self,
        endpoint: &EndpointUri,
        node: &str,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        let parsed = self.validate_target(endpoint)?;
        let parsed_node = parse_modbus_node(node)?;
        let actual_type = parsed_node.expected_data_type();
        if actual_type != expected_type {
            return Err(GateError::TypeMismatch {
                expected: expected_type.as_str(),
                actual: actual_type.as_str(),
            });
        }
        let timeout = self.config.request_timeout;
        let result = tokio::time::timeout(
            timeout,
            execute_read(&parsed, self.config.tls.as_ref(), parsed_node),
        )
        .await;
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
        let parsed = self.validate_target(endpoint)?;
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
            execute_write(
                &parsed,
                self.config.tls.as_ref(),
                parsed_node.address,
                payload,
            ),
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

async fn connect_context(
    parsed: &ParsedModbusEndpoint,
    tls: Option<&ModbusTlsConfig>,
) -> Result<Context, GateError> {
    let addr = resolve_socket_addr(&parsed.host, parsed.port).await?;
    let slave = Slave(parsed.unit_id);
    if parsed.is_tls {
        let tls_cfg = tls.ok_or_else(|| GateError::ConnectorError {
            reason: "MBAPS connection requires TLS configuration".to_owned(),
        })?;
        let tls_stream = connect_modbus_tls(addr, &parsed.host, tls_cfg).await?;
        Ok(tcp::attach_slave(tls_stream, slave))
    } else {
        tcp::connect_slave(addr, slave)
            .await
            .map_err(|err| GateError::ConnectorError {
                reason: format!("Modbus TCP connect to `{addr}` failed: {err}"),
            })
    }
}

async fn execute_read(
    parsed: &ParsedModbusEndpoint,
    tls: Option<&ModbusTlsConfig>,
    node: ModbusNode,
) -> Result<TagValue, GateError> {
    let mut ctx = connect_context(parsed, tls).await?;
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
    parsed: &ParsedModbusEndpoint,
    tls: Option<&ModbusTlsConfig>,
    address: u16,
    payload: WritePayload,
) -> Result<(), GateError> {
    let mut ctx = connect_context(parsed, tls).await?;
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
    async fn validates_broadcast_and_tls_scheme_mismatches_fail_closed() {
        let connector = ModbusConnector::new(ModbusConfig::default());
        let broadcast_ep = EndpointUri::parse("modbus://127.0.0.1:502/0").unwrap();
        let broadcast_err = connector
            .read(&broadcast_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(broadcast_err.to_string().contains("broadcast unit ID 0"));

        let missing_tls_ep = EndpointUri::parse("modbuss://127.0.0.1:802/1").unwrap();
        let missing_tls_err = connector
            .read(&missing_tls_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(
            missing_tls_err
                .to_string()
                .contains("requires TLS configuration")
        );

        let mismatched_tls = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(1),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: Some(super::ModbusTlsConfig {
                ca_cert_pem: b"dummy".to_vec(),
                client_cert_pem: None,
                client_key_pem: None,
                server_name: None,
            }),
        });
        let plain_ep = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        let mismatch_err = mismatched_tls
            .read(&plain_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(mismatch_err.to_string().contains("cannot use MBAPS TLS"));
    }

    #[tokio::test]
    async fn resolve_write_mismatch_timeout_and_connect_errors_fail_closed() {
        let ip_resolved = resolve_socket_addr("127.0.0.1", 502).await.unwrap();
        assert_eq!(ip_resolved.port(), 502);
        let resolved = resolve_socket_addr("localhost", 502).await.unwrap();
        assert_eq!(resolved.port(), 502);

        let connector = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_millis(150),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: None,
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
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: None,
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
            &super::ParsedModbusEndpoint {
                is_tls: false,
                host: "127.0.0.1".to_owned(),
                port: live_addr.port(),
                unit_id: 1,
            },
            None,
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

    #[tokio::test]
    async fn validates_reserved_unit_ids_fail_closed_by_default_and_allow_opt_in() {
        let default_connector = ModbusConnector::new(ModbusConfig::default());
        let ep_247 = EndpointUri::parse("modbus://127.0.0.1:502/247").unwrap();
        assert_eq!(
            default_connector.validate_target(&ep_247).unwrap().unit_id,
            247
        );

        for unit_id in [248_u8, 255_u8] {
            let ep = EndpointUri::parse(&format!("modbus://127.0.0.1:502/{unit_id}")).unwrap();
            let read_err = default_connector
                .read(&ep, "holding:0:u16", DataType::Int64)
                .await
                .unwrap_err();
            assert!(
                matches!(&read_err, GateError::ConnectorError { reason }
                    if reason.contains("reserved unit ID") && reason.contains("allow_reserved_unit_ids")),
                "unexpected read error for unit {unit_id}: {read_err:?}"
            );
            let write_err = default_connector
                .write(&ep, "holding:0:u16", &TagValue::Int64(1))
                .await
                .unwrap_err();
            assert!(
                matches!(&write_err, GateError::ConnectorError { reason }
                    if reason.contains("reserved unit ID") && reason.contains("allow_reserved_unit_ids")),
                "unexpected write error for unit {unit_id}: {write_err:?}"
            );
        }

        let opt_in_connector = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(1),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: true,
            tls: None,
        });
        for unit_id in [248_u8, 255_u8] {
            let ep = EndpointUri::parse(&format!("modbus://127.0.0.1:502/{unit_id}")).unwrap();
            assert_eq!(
                opt_in_connector.validate_target(&ep).unwrap().unit_id,
                unit_id
            );
        }

        let broadcast_ep = EndpointUri::parse("modbus://127.0.0.1:502/0").unwrap();
        let broadcast_err = opt_in_connector.validate_target(&broadcast_ep).unwrap_err();
        assert!(broadcast_err.to_string().contains("broadcast unit ID 0"));
    }
}
