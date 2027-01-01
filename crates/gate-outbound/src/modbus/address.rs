//! Endpoint URI and register node address parsers for Modbus TCP.

use std::net::Ipv6Addr;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use ot_mcp_gate_core::domain::tag::DataType;

/// Modbus data table category for a register or bit address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RegisterKind {
    /// Read/write single-bit coil (`0x01` / `0x05`).
    Coil,
    /// Read-only single-bit discrete input (`0x02`).
    DiscreteInput,
    /// Read/write 16-bit holding register (`0x03` / `0x06` / `0x10`).
    Holding,
    /// Read-only 16-bit input register (`0x04`).
    Input,
}

/// Wire encoding type mapped onto a Modbus bit or register span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WireType {
    /// Single-bit boolean value for coils and discrete inputs.
    Bool,
    /// Unsigned 16-bit integer (1 register).
    U16,
    /// Signed 16-bit two's-complement integer (1 register).
    I16,
    /// Unsigned 32-bit integer (2 registers).
    U32,
    /// Signed 32-bit two's-complement integer (2 registers).
    I32,
    /// IEEE-754 32-bit floating-point number (2 registers).
    F32,
    /// IEEE-754 64-bit floating-point number (4 registers).
    F64,
}

impl WireType {
    /// Parses a register wire type name (`u16`, `i16`, `u32`, `i32`, `f32`, `f64`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unknown or unsupported register types.
    pub fn parse_register_type(raw: &str) -> Result<Self, GateError> {
        match raw {
            "u16" => Ok(Self::U16),
            "i16" => Ok(Self::I16),
            "u32" => Ok(Self::U32),
            "i32" => Ok(Self::I32),
            "f32" => Ok(Self::F32),
            "f64" => Ok(Self::F64),
            other => Err(GateError::ConnectorError {
                reason: format!("unsupported Modbus register wire type `{other}`"),
            }),
        }
    }

    /// Returns the number of 16-bit registers occupied by this wire type.
    #[must_use]
    pub const fn register_count(self) -> u16 {
        match self {
            Self::Bool | Self::U16 | Self::I16 => 1,
            Self::U32 | Self::I32 | Self::F32 => 2,
            Self::F64 => 4,
        }
    }

    /// Returns the canonical `ot-mcp-gate-core` [`DataType`] for this wire type.
    #[must_use]
    pub const fn expected_data_type(self) -> DataType {
        match self {
            Self::Bool => DataType::Bool,
            Self::U16 | Self::I16 | Self::U32 | Self::I32 => DataType::Int64,
            Self::F32 | Self::F64 => DataType::Float64,
        }
    }
}

/// 16-bit word ordering across multi-register Modbus values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum WordOrder {
    /// High 16-bit word first (`:be`, default).
    #[default]
    BigEndian,
    /// Low 16-bit word first (`:le`, word-swapped).
    LittleEndian,
}

impl WordOrder {
    /// Parses a Modbus word-order suffix (`be` or `le`).
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for any unrecognized word order.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        match raw {
            "be" => Ok(Self::BigEndian),
            "le" => Ok(Self::LittleEndian),
            other => Err(GateError::ConnectorError {
                reason: format!("unsupported Modbus word order `{other}`"),
            }),
        }
    }
}

/// Parsed and validated Modbus register or bit node address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModbusNode {
    /// Modbus table kind.
    pub kind: RegisterKind,
    /// Zero-based starting register or bit address.
    pub address: u16,
    /// Wire representation decoded from or encoded into the target table.
    pub wire_type: WireType,
    /// 16-bit word order for multi-register values.
    pub word_order: WordOrder,
}

impl ModbusNode {
    /// Returns the number of 16-bit registers or bits addressed by this node.
    #[must_use]
    pub const fn register_count(&self) -> u16 {
        self.wire_type.register_count()
    }

    /// Returns the `ot-mcp-gate-core` [`DataType`] expected for this node.
    #[must_use]
    pub const fn expected_data_type(&self) -> DataType {
        self.wire_type.expected_data_type()
    }

    /// Returns `true` for writable Modbus tables (`coil` and `holding`).
    #[must_use]
    pub const fn is_writable(&self) -> bool {
        matches!(self.kind, RegisterKind::Coil | RegisterKind::Holding)
    }
}

/// Default Modbus TCP port (`502`).
pub const DEFAULT_MODBUS_PORT: u16 = 502;

/// Default Modbus/TCP Security (MBAPS TLS) port (`802`).
pub const DEFAULT_MODBUSS_PORT: u16 = 802;

/// First Modbus unit identifier reserved by the Modbus specification (`248..=255`).
pub const MODBUS_RESERVED_UNIT_ID_START: u8 = 248;

/// Returns `true` when `unit_id` falls in the reserved Modbus range (`248..=255`).
#[must_use]
pub const fn is_reserved_unit_id(unit_id: u8) -> bool {
    unit_id >= MODBUS_RESERVED_UNIT_ID_START
}

/// Parsed Modbus TCP or MBAPS TLS endpoint components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModbusEndpoint {
    /// Whether the scheme requires MBAPS TLS (`modbuss://` or `modbus+tls://`).
    pub is_tls: bool,
    /// Target host or bracketed IPv6 literal without brackets.
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// Target Modbus slave / unit identifier (`0..=255`).
    pub unit_id: u8,
}

/// Parses a `modbus://host:port/unit_id`, `modbuss://host:port/unit_id`, or
/// `modbus+tls://host:port/unit_id` endpoint URI into [`ParsedModbusEndpoint`].
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] if `endpoint.scheme()` is not
/// `Modbus` or `Modbuss`, or [`GateError::InvalidEndpointUri`] if the host,
/// port, or `unit_id` is missing, malformed, or out of range.
pub fn parse_modbus_endpoint_full(
    endpoint: &EndpointUri,
) -> Result<ParsedModbusEndpoint, GateError> {
    let raw = endpoint.as_str();
    let (is_tls, rest) = match endpoint.scheme() {
        ProtocolScheme::Modbus => {
            let stripped =
                raw.strip_prefix("modbus://")
                    .ok_or_else(|| GateError::InvalidEndpointUri {
                        reason: format!("Modbus endpoint `{raw}` must start with `modbus://`"),
                    })?;
            (false, stripped)
        }
        ProtocolScheme::Modbuss => {
            let stripped = raw
                .strip_prefix("modbuss://")
                .or_else(|| raw.strip_prefix("modbus+tls://"))
                .ok_or_else(|| GateError::InvalidEndpointUri {
                    reason: format!(
                        "MBAPS endpoint `{raw}` must start with `modbuss://` or `modbus+tls://`"
                    ),
                })?;
            (true, stripped)
        }
        other @ (ProtocolScheme::Sim
        | ProtocolScheme::Mqtt
        | ProtocolScheme::Mqtts
        | ProtocolScheme::Opcua) => {
            return Err(GateError::UnsupportedProtocol {
                scheme: other.as_str().to_owned(),
            });
        }
    };
    let Some((authority, unit_str)) = rest.split_once('/') else {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` is missing required `/unit_id` path segment"),
        });
    };
    let unit_id = parse_unit_id(raw, unit_str)?;
    let (host, port) = parse_authority(raw, authority)?;
    Ok(ParsedModbusEndpoint {
        is_tls,
        host: host.to_owned(),
        port,
        unit_id,
    })
}

/// Parses a `modbus://host:port/unit_id` endpoint URI into `(host, port, unit_id)`.
///
/// Supports IPv4/hostnames (`modbus://127.0.0.1:502/1`) and bracketed IPv6
/// literals (`modbus://[::1]:502/1`).
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] if `endpoint.scheme()` is not
/// [`ProtocolScheme::Modbus`], or [`GateError::InvalidEndpointUri`] if the
/// host, port, or `unit_id` is missing, malformed, or out of range.
pub fn parse_modbus_endpoint(endpoint: &EndpointUri) -> Result<(String, u16, u8), GateError> {
    if endpoint.scheme() != ProtocolScheme::Modbus {
        return Err(GateError::UnsupportedProtocol {
            scheme: endpoint.scheme().as_str().to_owned(),
        });
    }
    let parsed = parse_modbus_endpoint_full(endpoint)?;
    Ok((parsed.host, parsed.port, parsed.unit_id))
}

/// Parses a Modbus node address string into a validated [`ModbusNode`].
///
/// Supported forms:
/// - `coil:<addr>`
/// - `discrete:<addr>` or `discrete_input:<addr>`
/// - `holding:<addr>:<u16|i16|u32|i32|f32|f64>[:be|:le]`
/// - `input:<addr>:<u16|i16|u32|i32|f32|f64>[:be|:le]`
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on invalid syntax, unknown table kind,
/// wire type, or word order, invalid `u16` address, extra colon-separated fields,
/// or register span overflow beyond `u16::MAX`.
pub fn parse_modbus_node(raw: &str) -> Result<ModbusNode, GateError> {
    let mut parts = raw.split(':');
    let Some(kind_str) = parts.next() else {
        return Err(GateError::ConnectorError {
            reason: "Modbus node address must not be empty".to_owned(),
        });
    };
    match kind_str {
        "coil" => parse_bit_node(raw, RegisterKind::Coil, parts),
        "discrete" | "discrete_input" => parse_bit_node(raw, RegisterKind::DiscreteInput, parts),
        "holding" => parse_register_node(raw, RegisterKind::Holding, parts),
        "input" => parse_register_node(raw, RegisterKind::Input, parts),
        other => Err(GateError::ConnectorError {
            reason: format!("unsupported Modbus table kind `{other}` in node `{raw}`"),
        }),
    }
}

fn parse_unit_id(raw: &str, unit_str: &str) -> Result<u8, GateError> {
    if unit_str.is_empty() || !unit_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` has invalid or extra unit_id `{unit_str}`"),
        });
    }
    unit_str
        .parse::<u8>()
        .map_err(|err| GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` has out-of-range unit_id `{unit_str}`: {err}"),
        })
}

fn parse_authority<'a>(raw: &str, authority: &'a str) -> Result<(&'a str, u16), GateError> {
    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, after_close)) = after_open.split_once(']') else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("Modbus endpoint `{raw}` has unclosed IPv6 bracket"),
            });
        };
        if ipv6_host.parse::<Ipv6Addr>().is_err() {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("Modbus endpoint `{raw}` has invalid IPv6 host `{ipv6_host}`"),
            });
        }
        let Some(port_part) = after_close.strip_prefix(':') else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("Modbus endpoint `{raw}` is missing `:port` after IPv6 host"),
            });
        };
        (ipv6_host, port_part)
    } else {
        let Some((host_part, port_part)) = authority.rsplit_once(':') else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("Modbus endpoint `{raw}` is missing `:port`"),
            });
        };
        if host_part.is_empty()
            || host_part.contains(':')
            || host_part.contains('@')
            || host_part.contains('?')
            || host_part.contains('#')
            || host_part
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("Modbus endpoint `{raw}` has invalid host `{host_part}`"),
            });
        }
        (host_part, port_part)
    };
    let port = parse_port(raw, port_str)?;
    Ok((host, port))
}

fn parse_port(raw: &str, port_str: &str) -> Result<u16, GateError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` has invalid port `{port_str}`"),
        });
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|err| GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` has out-of-range port `{port_str}`: {err}"),
        })?;
    if port == 0 {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("Modbus endpoint `{raw}` port must be greater than 0"),
        });
    }
    Ok(port)
}

fn parse_address(raw: &str, addr_str: &str) -> Result<u16, GateError> {
    if addr_str.is_empty() || !addr_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::ConnectorError {
            reason: format!("invalid Modbus address `{addr_str}` in node `{raw}`"),
        });
    }
    addr_str
        .parse::<u16>()
        .map_err(|err| GateError::ConnectorError {
            reason: format!("out-of-range Modbus address `{addr_str}` in node `{raw}`: {err}"),
        })
}

fn parse_bit_node<'a>(
    raw: &str,
    kind: RegisterKind,
    mut parts: impl Iterator<Item = &'a str>,
) -> Result<ModbusNode, GateError> {
    let Some(addr_str) = parts.next() else {
        return Err(GateError::ConnectorError {
            reason: format!("Modbus node `{raw}` is missing address"),
        });
    };
    if parts.next().is_some() {
        return Err(GateError::ConnectorError {
            reason: format!("Modbus bit node `{raw}` has unexpected extra colon-separated fields"),
        });
    }
    let address = parse_address(raw, addr_str)?;
    Ok(ModbusNode {
        kind,
        address,
        wire_type: WireType::Bool,
        word_order: WordOrder::BigEndian,
    })
}

fn parse_register_node<'a>(
    raw: &str,
    kind: RegisterKind,
    mut parts: impl Iterator<Item = &'a str>,
) -> Result<ModbusNode, GateError> {
    let Some(addr_str) = parts.next() else {
        return Err(GateError::ConnectorError {
            reason: format!("Modbus register node `{raw}` is missing address"),
        });
    };
    let Some(type_str) = parts.next() else {
        return Err(GateError::ConnectorError {
            reason: format!("Modbus register node `{raw}` is missing wire type"),
        });
    };
    let word_order = match parts.next() {
        Some(order_str) => WordOrder::parse(order_str)?,
        None => WordOrder::BigEndian,
    };
    if parts.next().is_some() {
        return Err(GateError::ConnectorError {
            reason: format!(
                "Modbus register node `{raw}` has unexpected extra colon-separated fields"
            ),
        });
    }
    let address = parse_address(raw, addr_str)?;
    let wire_type = WireType::parse_register_type(type_str)?;
    let span_offset = wire_type.register_count().saturating_sub(1);
    if address.checked_add(span_offset).is_none() {
        return Err(GateError::ConnectorError {
            reason: format!(
                "Modbus node `{raw}` overflows 16-bit register address space starting at {address}"
            ),
        });
    }
    Ok(ModbusNode {
        kind,
        address,
        wire_type,
        word_order,
    })
}

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::DataType;

    use super::{
        DEFAULT_MODBUS_PORT, DEFAULT_MODBUSS_PORT, ModbusNode, ParsedModbusEndpoint, RegisterKind,
        WireType, WordOrder, parse_modbus_endpoint, parse_modbus_endpoint_full, parse_modbus_node,
    };

    #[test]
    fn parses_valid_ipv4_hostname_and_ipv6_endpoints() {
        assert_eq!(DEFAULT_MODBUS_PORT, 502);
        assert_eq!(DEFAULT_MODBUSS_PORT, 802);

        let ep_v4 = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        assert_eq!(
            parse_modbus_endpoint(&ep_v4),
            Ok(("127.0.0.1".to_owned(), 502, 1))
        );

        let ep_host = EndpointUri::parse("modbus://plc-01.ot.local:1502/247").unwrap();
        assert_eq!(
            parse_modbus_endpoint(&ep_host),
            Ok(("plc-01.ot.local".to_owned(), 1502, 247))
        );

        let ep_v6 = EndpointUri::parse("modbus://[::1]:5020/0").unwrap();
        assert_eq!(
            parse_modbus_endpoint(&ep_v6),
            Ok(("::1".to_owned(), 5020, 0))
        );

        let ep_tls = EndpointUri::parse("modbuss://plc-tls.ot.local:802/3").unwrap();
        assert_eq!(
            parse_modbus_endpoint_full(&ep_tls),
            Ok(ParsedModbusEndpoint {
                is_tls: true,
                host: "plc-tls.ot.local".to_owned(),
                port: 802,
                unit_id: 3,
            })
        );
        let ep_plus = EndpointUri::parse("modbus+tls://[::1]:8802/7").unwrap();
        assert_eq!(
            parse_modbus_endpoint_full(&ep_plus),
            Ok(ParsedModbusEndpoint {
                is_tls: true,
                host: "::1".to_owned(),
                port: 8802,
                unit_id: 7,
            })
        );
        drop(parse_modbus_endpoint(&ep_tls).unwrap_err());
    }

    #[test]
    fn rejects_invalid_endpoints_fail_closed() {
        let sim = EndpointUri::parse("sim://plant").unwrap();
        assert!(matches!(
            parse_modbus_endpoint(&sim),
            Err(GateError::UnsupportedProtocol { .. })
        ));

        for bad in [
            "modbus://127.0.0.1:502",
            "modbus://127.0.0.1:502/",
            "modbus://127.0.0.1:502/1/extra",
            "modbus://127.0.0.1:502/256",
            "modbus://127.0.0.1:502/abc",
            "modbus://127.0.0.1:502/+1",
            "modbus://:502/1",
            "modbus://127.0.0.1/1",
            "modbus://127.0.0.1:0/1",
            "modbus://127.0.0.1:70000/1",
            "modbus://127.0.0.1:abc/1",
            "modbus://::1:502/1",
            "modbus://[::1/1",
            "modbus://[not-ipv6]:502/1",
            "modbus://[::1]/1",
            "modbus://user@127.0.0.1:502/1",
            "modbus://127.0.0.1:502/1?foo=bar",
        ] {
            let uri = EndpointUri::parse(bad).unwrap();
            assert!(
                matches!(
                    parse_modbus_endpoint(&uri),
                    Err(GateError::InvalidEndpointUri { .. })
                ),
                "expected InvalidEndpointUri for `{bad}`"
            );
        }
    }

    #[test]
    fn parses_valid_bit_node_addresses() {
        let coil = parse_modbus_node("coil:10").unwrap();
        assert_eq!(
            coil,
            ModbusNode {
                kind: RegisterKind::Coil,
                address: 10,
                wire_type: WireType::Bool,
                word_order: WordOrder::BigEndian,
            }
        );
        assert_eq!(coil.register_count(), 1);
        assert_eq!(coil.expected_data_type(), DataType::Bool);
        assert!(coil.is_writable());

        let discrete = parse_modbus_node("discrete:2").unwrap();
        assert_eq!(discrete.kind, RegisterKind::DiscreteInput);
        assert!(!discrete.is_writable());

        let discrete_long = parse_modbus_node("discrete_input:65535").unwrap();
        assert_eq!(discrete_long.kind, RegisterKind::DiscreteInput);
        assert_eq!(discrete_long.address, 65535);
        assert!(!discrete_long.is_writable());
    }

    #[test]
    fn parses_valid_register_node_addresses() {
        let holding_default = parse_modbus_node("holding:100:f32").unwrap();
        assert_eq!(holding_default.kind, RegisterKind::Holding);
        assert_eq!(holding_default.wire_type, WireType::F32);
        assert_eq!(holding_default.word_order, WordOrder::BigEndian);
        assert_eq!(holding_default.register_count(), 2);
        assert_eq!(holding_default.expected_data_type(), DataType::Float64);
        assert!(holding_default.is_writable());

        let holding_le = parse_modbus_node("holding:65532:f64:le").unwrap();
        assert_eq!(holding_le.word_order, WordOrder::LittleEndian);
        assert_eq!(holding_le.register_count(), 4);

        let holding_u16_max = parse_modbus_node("holding:65535:u16:be").unwrap();
        assert_eq!(holding_u16_max.register_count(), 1);
        assert_eq!(holding_u16_max.expected_data_type(), DataType::Int64);

        let input_i32 = parse_modbus_node("input:65534:i32:le").unwrap();
        assert_eq!(input_i32.kind, RegisterKind::Input);
        assert_eq!(input_i32.wire_type, WireType::I32);
        assert_eq!(input_i32.word_order, WordOrder::LittleEndian);
        assert!(!input_i32.is_writable());
    }

    #[test]
    fn rejects_invalid_and_overflowing_node_addresses() {
        for bad in [
            "",
            "coil",
            "coil:0:extra",
            "coil:65536",
            "coil:-1",
            "coil:+1",
            "discrete:0:be",
            "discrete_input:",
            "holding:0",
            "holding:0:bool",
            "holding:0:u64",
            "holding:0:u16:me",
            "holding:0:u16:be:extra",
            "holding:65535:u32",
            "holding:65535:i32",
            "holding:65535:f32",
            "holding:65533:f64",
            "input:65534:f64",
            "unknown:0",
            "holding:abc:u16",
        ] {
            assert!(
                matches!(
                    parse_modbus_node(bad),
                    Err(GateError::ConnectorError { .. })
                ),
                "expected ConnectorError for `{bad}`"
            );
        }
    }

    #[test]
    fn parse_authority_and_port_reject_invalid_host_chars_and_empty_port() {
        for bad_auth in [
            "host?q:502",
            "host#f:502",
            "host name:502",
            "host\x07:502",
            "user@host:502",
        ] {
            assert!(
                matches!(
                    super::parse_authority("modbus://raw/1", bad_auth),
                    Err(GateError::InvalidEndpointUri { reason }) if reason.contains("invalid host")
                ),
                "expected invalid host error for `{bad_auth}`"
            );
        }
        assert!(matches!(
            super::parse_port("modbus://host:/1", ""),
            Err(GateError::InvalidEndpointUri { reason }) if reason.contains("has invalid port")
        ));
    }

    #[test]
    fn classifies_reserved_unit_id_boundaries() {
        assert_eq!(super::MODBUS_RESERVED_UNIT_ID_START, 248);
        assert!(!super::is_reserved_unit_id(0));
        assert!(!super::is_reserved_unit_id(1));
        assert!(!super::is_reserved_unit_id(247));
        assert!(super::is_reserved_unit_id(248));
        assert!(super::is_reserved_unit_id(254));
        assert!(super::is_reserved_unit_id(255));
    }
}
