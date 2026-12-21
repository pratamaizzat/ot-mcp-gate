//! Configuration types and endpoint parsing for the MQTT/MQTTS connector.

use std::collections::BTreeSet;
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use rumqttc::mqttbytes::QoS as V4QoS;
use rumqttc::v5::mqttbytes::QoS as V5QoS;

/// Default TCP port for plain MQTT (`mqtt://`).
pub const DEFAULT_MQTT_PORT: u16 = 1883;

/// Default TCP port for TLS-encrypted MQTT (`mqtts://`).
pub const DEFAULT_MQTTS_PORT: u16 = 8883;

/// Quality of Service (`QoS`) level for MQTT messages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MqttQos {
    /// Deliver at most once without broker acknowledgment (`QoS` 0).
    #[default]
    AtMostOnce,
    /// Deliver at least once with `PUBACK` acknowledgment (`QoS` 1).
    AtLeastOnce,
    /// Deliver exactly once with four-part handshake (`QoS` 2).
    ExactlyOnce,
}

impl MqttQos {
    /// Converts this `QoS` level to the MQTT 3.1.1 codec enum.
    #[must_use]
    pub(crate) const fn to_v4(self) -> V4QoS {
        match self {
            Self::AtMostOnce => V4QoS::AtMostOnce,
            Self::AtLeastOnce => V4QoS::AtLeastOnce,
            Self::ExactlyOnce => V4QoS::ExactlyOnce,
        }
    }

    /// Converts this `QoS` level to the MQTT 5.0 codec enum.
    #[must_use]
    pub(crate) const fn to_v5(self) -> V5QoS {
        match self {
            Self::AtMostOnce => V5QoS::AtMostOnce,
            Self::AtLeastOnce => V5QoS::AtLeastOnce,
            Self::ExactlyOnce => V5QoS::ExactlyOnce,
        }
    }

    /// Converts an MQTT 3.1.1 codec `QoS` enum into [`Self`].
    #[must_use]
    pub(crate) const fn from_v4(qos: V4QoS) -> Self {
        match qos {
            V4QoS::AtMostOnce => Self::AtMostOnce,
            V4QoS::AtLeastOnce => Self::AtLeastOnce,
            V4QoS::ExactlyOnce => Self::ExactlyOnce,
        }
    }

    /// Converts an MQTT 5.0 codec `QoS` enum into [`Self`].
    #[must_use]
    pub(crate) const fn from_v5(qos: V5QoS) -> Self {
        match qos {
            V5QoS::AtMostOnce => Self::AtMostOnce,
            V5QoS::AtLeastOnce => Self::AtLeastOnce,
            V5QoS::ExactlyOnce => Self::ExactlyOnce,
        }
    }
}

/// MQTT wire protocol version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MqttProtocolVersion {
    /// MQTT 3.1.1 (protocol level 4).
    #[default]
    V311,
    /// MQTT 5.0 (protocol level 5).
    V5,
}

/// Configuration for [`crate::mqtt::MqttConnector`].
#[derive(Debug, Clone)]
pub struct MqttConnectorConfig {
    /// Validated `mqtt://` or `mqtts://` broker endpoint URI.
    pub endpoint: EndpointUri,
    /// Non-empty MQTT client identifier.
    pub client_id: String,
    /// MQTT protocol version (`V311` by default).
    pub protocol_version: MqttProtocolVersion,
    /// Exact topic allowlist permitted for subscription, reads, and writes.
    pub allowlisted_topics: BTreeSet<String>,
    /// Quality of Service level used for outgoing `PUBLISH` commands.
    pub publish_qos: MqttQos,
    /// Retain flag used for outgoing `PUBLISH` commands.
    pub publish_retain: bool,
    /// Keep-alive interval advertised in `CONNECT`.
    pub keep_alive: Duration,
    /// Timeout applied to connect, handshake, and publish acknowledgment waits.
    pub request_timeout: Duration,
    /// Optional maximum age for cached payloads before reads fail closed.
    pub max_payload_age: Option<Duration>,
    /// Optional root CA certificate bundle in PEM format required for `mqtts://`.
    pub tls_ca_pem: Option<Vec<u8>>,
}

impl MqttConnectorConfig {
    /// Validates fail-closed configuration invariants and returns parsed endpoint parts.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnsupportedProtocol`], [`GateError::InvalidEndpointUri`],
    /// or [`GateError::ConnectorError`] when any setting is invalid or incomplete.
    pub(crate) fn validate(&self) -> Result<(bool, String, u16, u16), GateError> {
        let (is_tls, host, port) = parse_mqtt_endpoint(&self.endpoint)?;
        if self.client_id.trim().is_empty() {
            return Err(GateError::ConnectorError {
                reason: "MQTT client_id must not be empty".to_owned(),
            });
        }
        if self.request_timeout.is_zero() {
            return Err(GateError::ConnectorError {
                reason: "MQTT request_timeout must be non-zero".to_owned(),
            });
        }
        let keep_alive_secs = validate_keep_alive(self.keep_alive)?;
        validate_topics(&self.allowlisted_topics)?;
        if is_tls && self.tls_ca_pem.is_none() {
            return Err(GateError::ConnectorError {
                reason: "mqtts:// endpoint requires tls_ca_pem root CA bundle".to_owned(),
            });
        }
        Ok((is_tls, host, port, keep_alive_secs))
    }
}

fn validate_keep_alive(keep_alive: Duration) -> Result<u16, GateError> {
    if keep_alive.is_zero() {
        return Err(GateError::ConnectorError {
            reason: "MQTT keep_alive must be non-zero".to_owned(),
        });
    }
    let secs = keep_alive.as_secs().max(1);
    u16::try_from(secs).map_err(|err| GateError::ConnectorError {
        reason: format!("MQTT keep_alive {secs}s exceeds u16::MAX: {err}"),
    })
}

fn validate_topics(topics: &BTreeSet<String>) -> Result<(), GateError> {
    if topics.is_empty() {
        return Err(GateError::ConnectorError {
            reason: "MQTT allowlisted_topics must not be empty".to_owned(),
        });
    }
    for topic in topics {
        if topic.is_empty() {
            return Err(GateError::ConnectorError {
                reason: "MQTT allowlisted topic must not be empty".to_owned(),
            });
        }
        if topic.contains('+') || topic.contains('#') {
            return Err(GateError::ConnectorError {
                reason: format!("MQTT allowlisted topic `{topic}` must not contain wildcards"),
            });
        }
        if topic.chars().any(char::is_control) {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "MQTT allowlisted topic `{topic}` must not contain control characters"
                ),
            });
        }
    }
    Ok(())
}

/// Parses an `mqtt://` or `mqtts://` endpoint URI into `(is_tls, host, port)`.
///
/// Default ports are `1883` for `mqtt://` and `8883` for `mqtts://`.
/// Bracketed IPv6 literals such as `mqtt://[::1]:1883` are supported.
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] if the URI scheme is not `mqtt` or
/// `mqtts`, or [`GateError::InvalidEndpointUri`] for malformed host or port syntax.
pub fn parse_mqtt_endpoint(endpoint: &EndpointUri) -> Result<(bool, String, u16), GateError> {
    let (is_tls, prefix, default_port) = match endpoint.scheme() {
        ProtocolScheme::Mqtt => (false, "mqtt://", DEFAULT_MQTT_PORT),
        ProtocolScheme::Mqtts => (true, "mqtts://", DEFAULT_MQTTS_PORT),
        other @ (ProtocolScheme::Sim | ProtocolScheme::Modbus | ProtocolScheme::Opcua) => {
            return Err(GateError::UnsupportedProtocol {
                scheme: other.as_str().to_owned(),
            });
        }
    };
    let authority =
        endpoint
            .as_str()
            .strip_prefix(prefix)
            .ok_or_else(|| GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` does not start with `{prefix}`"),
            })?;
    validate_authority(authority, endpoint.as_str())?;
    let (host, port) = parse_host_port(authority, default_port, endpoint)?;
    Ok((is_tls, host, port))
}

fn validate_authority(authority: &str, endpoint: &str) -> Result<(), GateError> {
    if authority.is_empty()
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#' | '@'))
    {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{endpoint}` has invalid authority syntax"),
        });
    }
    Ok(())
}

fn parse_host_port(
    authority: &str,
    default_port: u16,
    endpoint: &EndpointUri,
) -> Result<(String, u16), GateError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` has unclosed IPv6 bracket"),
            });
        };
        if host.is_empty() || host.contains('[') {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` has empty or malformed IPv6 host"),
            });
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str, endpoint)?
        } else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` has invalid trailing characters after `]`"),
            });
        };
        return Ok((host.to_owned(), port));
    }

    if let Some((host, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` must enclose IPv6 host in brackets"),
            });
        }
        if host.is_empty() || host.contains(']') {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{endpoint}` has empty or malformed host"),
            });
        }
        let port = parse_port(port_str, endpoint)?;
        return Ok((host.to_owned(), port));
    }

    if authority.contains(']') {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{endpoint}` has unmatched `]` in host"),
        });
    }
    Ok((authority.to_owned(), default_port))
}

fn parse_port(raw: &str, endpoint: &EndpointUri) -> Result<u16, GateError> {
    if raw.is_empty() || !raw.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{endpoint}` has invalid port `{raw}`"),
        });
    }
    let port = raw
        .parse::<u16>()
        .map_err(|err| GateError::InvalidEndpointUri {
            reason: format!("endpoint `{endpoint}` has invalid port `{raw}`: {err}"),
        })?;
    if port == 0 {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{endpoint}` port must be greater than 0"),
        });
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;

    use super::{
        DEFAULT_MQTT_PORT, DEFAULT_MQTTS_PORT, MqttConnectorConfig, MqttProtocolVersion, MqttQos,
        parse_mqtt_endpoint,
    };

    #[test]
    fn parses_valid_mqtt_and_mqtts_endpoints() {
        let plain = EndpointUri::parse("mqtt://broker.local").unwrap();
        assert_eq!(
            parse_mqtt_endpoint(&plain),
            Ok((false, "broker.local".to_owned(), DEFAULT_MQTT_PORT))
        );

        let tls = EndpointUri::parse("mqtts://127.0.0.1:8884").unwrap();
        assert_eq!(
            parse_mqtt_endpoint(&tls),
            Ok((true, "127.0.0.1".to_owned(), 8884))
        );

        let ipv6_default = EndpointUri::parse("mqtts://[::1]").unwrap();
        assert_eq!(
            parse_mqtt_endpoint(&ipv6_default),
            Ok((true, "::1".to_owned(), DEFAULT_MQTTS_PORT))
        );

        let ipv6_port = EndpointUri::parse("mqtt://[::1]:18883").unwrap();
        assert_eq!(
            parse_mqtt_endpoint(&ipv6_port),
            Ok((false, "::1".to_owned(), 18883))
        );
    }

    #[test]
    fn rejects_invalid_endpoints_and_schemes() {
        let wrong = EndpointUri::parse("sim://plant").unwrap();
        assert!(matches!(
            parse_mqtt_endpoint(&wrong),
            Err(GateError::UnsupportedProtocol { .. })
        ));
        for bad in [
            "mqtt://broker:0",
            "mqtt://broker:99999",
            "mqtt://broker:abc",
            "mqtt://broker:",
            "mqtt://:1883",
            "mqtt://[::1",
            "mqtt://[]",
            "mqtt://[[::1]]:1883",
            "mqtt://[::1]extra",
            "mqtt://::1:1883",
            "mqtt://broker]",
            "mqtt://broker]:1883",
            "mqtt://broker/path",
            "mqtt://broker?x=1",
            "mqtt://broker#frag",
            "mqtt://user@broker:1883",
        ] {
            let uri = EndpointUri::parse(bad).unwrap();
            assert!(
                matches!(
                    parse_mqtt_endpoint(&uri),
                    Err(GateError::InvalidEndpointUri { .. })
                ),
                "expected invalid endpoint for {bad}"
            );
        }
    }

    #[test]
    fn qos_conversions_roundtrip_for_v4_and_v5() {
        for qos in [
            MqttQos::AtMostOnce,
            MqttQos::AtLeastOnce,
            MqttQos::ExactlyOnce,
        ] {
            assert_eq!(MqttQos::from_v4(qos.to_v4()), qos);
            assert_eq!(MqttQos::from_v5(qos.to_v5()), qos);
        }
        assert_eq!(MqttQos::default(), MqttQos::AtMostOnce);
        assert_eq!(MqttProtocolVersion::default(), MqttProtocolVersion::V311);
    }

    fn sample_config() -> MqttConnectorConfig {
        let mut topics = BTreeSet::new();
        topics.insert("plant/temp".to_owned());
        MqttConnectorConfig {
            endpoint: EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap(),
            client_id: "gate-1".to_owned(),
            protocol_version: MqttProtocolVersion::V311,
            allowlisted_topics: topics,
            publish_qos: MqttQos::AtLeastOnce,
            publish_retain: false,
            keep_alive: Duration::from_secs(30),
            request_timeout: Duration::from_secs(5),
            max_payload_age: None,
            tls_ca_pem: None,
        }
    }

    #[test]
    fn config_validation_enforces_keep_alive_and_timeout_bounds() {
        let base = sample_config();
        let (is_tls, host, port, keep_alive_secs) = base.validate().unwrap();
        assert!(!is_tls);
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 1883);
        assert_eq!(keep_alive_secs, 30);

        let mut sub_sec = base.clone();
        sub_sec.keep_alive = Duration::from_millis(250);
        assert_eq!(sub_sec.validate().unwrap().3, 1);

        let mut zero_timeout = base.clone();
        zero_timeout.request_timeout = Duration::ZERO;
        assert!(matches!(
            zero_timeout.validate(),
            Err(GateError::ConnectorError { .. })
        ));

        let mut zero_keep_alive = base.clone();
        zero_keep_alive.keep_alive = Duration::ZERO;
        assert!(matches!(
            zero_keep_alive.validate(),
            Err(GateError::ConnectorError { .. })
        ));

        let mut huge_keep_alive = base;
        huge_keep_alive.keep_alive = Duration::from_secs(u64::from(u16::MAX) + 1);
        assert!(matches!(
            huge_keep_alive.validate(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn config_validation_rejects_missing_tls_ca_wildcards_and_empty_fields() {
        let base = sample_config();

        let mut tls_missing_ca = base.clone();
        tls_missing_ca.endpoint = EndpointUri::parse("mqtts://127.0.0.1:8883").unwrap();
        assert!(matches!(
            tls_missing_ca.validate(),
            Err(GateError::ConnectorError { .. })
        ));

        let mut empty_topics = base.clone();
        empty_topics.allowlisted_topics.clear();
        assert!(matches!(
            empty_topics.validate(),
            Err(GateError::ConnectorError { .. })
        ));

        for bad_topic in ["", "plant/#", "plant/+/temp", "plant/\ntemp"] {
            let mut cfg = base.clone();
            cfg.allowlisted_topics.insert(bad_topic.to_owned());
            assert!(
                matches!(cfg.validate(), Err(GateError::ConnectorError { .. })),
                "expected error for bad topic `{bad_topic}`"
            );
        }

        for bad_client in ["", "   "] {
            let mut cfg = base.clone();
            cfg.client_id = bad_client.to_owned();
            assert!(matches!(
                cfg.validate(),
                Err(GateError::ConnectorError { .. })
            ));
        }

        for bad_auth in [
            "",
            "host name",
            "host\x07",
            "host/path",
            "host?q",
            "host#f",
            "u@h",
        ] {
            assert!(matches!(
                super::validate_authority(bad_auth, "mqtt://raw"),
                Err(GateError::InvalidEndpointUri { reason }) if reason.contains("invalid authority syntax")
            ));
        }
        let ep = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let empty_port_err = super::parse_port("", &ep).unwrap_err();
        assert_eq!(
            empty_port_err,
            GateError::InvalidEndpointUri {
                reason: format!("endpoint `{ep}` has invalid port ``"),
            }
        );
    }
}
