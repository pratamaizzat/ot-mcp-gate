//! TCP/TLS stream wrapper and MQTT 3.1.1 / 5.0 packet framing helpers.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use gate_core::domain::error::GateError;
use rumqttc::mqttbytes::{Error as V4Error, v4};
use rumqttc::v5::mqttbytes::{Error as V5Error, v5};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::config::{MqttProtocolVersion, MqttQos};

/// Maximum MQTT frame size accepted or emitted (1 MiB).
pub(crate) const MAX_PACKET_SIZE: usize = 1024 * 1024;

/// Maximum MQTT v5 frame size accepted or emitted (1 MiB).
const MAX_PACKET_SIZE_U32: u32 = 1024 * 1024;

/// Explicit plain TCP or TLS-encrypted TCP transport stream.
pub(crate) enum MqttStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl fmt::Debug for MqttStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(_) => f.write_str("MqttStream::Plain(..)"),
            Self::Tls(_) => f.write_str("MqttStream::Tls(..)"),
        }
    }
}

impl MqttStream {
    async fn read_buf(&mut self, buf: &mut BytesMut) -> Result<usize, GateError> {
        let res = match self {
            Self::Plain(stream) => stream.read_buf(buf).await,
            Self::Tls(stream) => stream.read_buf(buf).await,
        };
        res.map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT socket read failed: {err}"),
        })
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), GateError> {
        let res = match self {
            Self::Plain(stream) => stream.write_all(bytes).await,
            Self::Tls(stream) => stream.write_all(bytes).await,
        };
        res.map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT socket write failed: {err}"),
        })
    }

    async fn flush(&mut self) -> Result<(), GateError> {
        let res = match self {
            Self::Plain(stream) => stream.flush().await,
            Self::Tls(stream) => stream.flush().await,
        };
        res.map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT socket flush failed: {err}"),
        })
    }
}

/// Builds a fail-closed `rustls::ClientConfig` trusting only `tls_ca_pem`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if `tls_ca_pem` is missing, contains
/// malformed PEM data, yields zero certificates, or TLS configuration fails.
pub(crate) fn build_tls_config(tls_ca_pem: Option<&[u8]>) -> Result<Arc<ClientConfig>, GateError> {
    let Some(pem) = tls_ca_pem else {
        return Err(GateError::ConnectorError {
            reason: "mqtts:// requires tls_ca_pem to be configured".to_owned(),
        });
    };
    let mut root_store = RootCertStore::empty();
    let mut added = 0_usize;
    for entry in CertificateDer::pem_slice_iter(pem) {
        let cert = entry.map_err(|err| GateError::ConnectorError {
            reason: format!("invalid PEM certificate in tls_ca_pem: {err}"),
        })?;
        root_store
            .add(cert)
            .map_err(|err| GateError::ConnectorError {
                reason: format!("failed to add root CA certificate: {err}"),
            })?;
        added = added.saturating_add(1);
    }
    if added == 0 {
        return Err(GateError::ConnectorError {
            reason: "tls_ca_pem did not contain any root CA certificates".to_owned(),
        });
    }
    #[expect(
        deprecated,
        reason = "Cargo.toml configures rustls with the ring crypto provider only"
    )]
    let provider = Arc::new(ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to configure TLS protocol versions: {err}"),
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Opens a plain TCP or TLS MQTT transport connection within `timeout`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on DNS, TCP, TLS, or timeout failures.
pub(crate) async fn open_stream(
    is_tls: bool,
    host: &str,
    port: u16,
    tls_ca_pem: Option<&[u8]>,
    timeout: Duration,
) -> Result<MqttStream, GateError> {
    let tls_config = if is_tls {
        Some(build_tls_config(tls_ca_pem)?)
    } else {
        None
    };
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host, port)))
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT TCP connect to {host}:{port} timed out: {err}"),
        })?
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT TCP connect to {host}:{port} failed: {err}"),
        })?;
    let Some(config) = tls_config else {
        return Ok(MqttStream::Plain(tcp));
    };
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|err| GateError::ConnectorError {
            reason: format!("invalid TLS server name `{host}`: {err}"),
        })?;
    let connector = TlsConnector::from(config);
    let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT TLS handshake with {host}:{port} timed out: {err}"),
        })?
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT TLS handshake with {host}:{port} failed: {err}"),
        })?;
    Ok(MqttStream::Tls(Box::new(tls_stream)))
}

/// Protocol-normalized inbound MQTT packet.
#[derive(Debug)]
pub(crate) enum InboundPacket {
    ConnAck {
        ok: bool,
        detail: String,
    },
    SubAck {
        pkid: u16,
        all_ok: bool,
        detail: String,
    },
    Publish {
        topic: String,
        qos: MqttQos,
        pkid: u16,
        payload: Vec<u8>,
    },
    PubAck {
        pkid: u16,
        ok: bool,
        detail: String,
    },
    PubRec {
        pkid: u16,
        ok: bool,
        detail: String,
    },
    PubRel {
        pkid: u16,
    },
    PubComp {
        pkid: u16,
        ok: bool,
        detail: String,
    },
    PingResp,
    Disconnect {
        detail: String,
    },
    Unexpected {
        kind: &'static str,
    },
}

/// Buffered MQTT packet reader and writer supporting v3.1.1 and v5.
#[derive(Debug)]
pub(crate) struct MqttFramed {
    stream: MqttStream,
    read_buf: BytesMut,
    write_buf: BytesMut,
    protocol: MqttProtocolVersion,
}

impl MqttFramed {
    pub(crate) fn new(stream: MqttStream, protocol: MqttProtocolVersion) -> Self {
        Self {
            stream,
            read_buf: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(1024),
            protocol,
        }
    }

    pub(crate) async fn read_packet(&mut self) -> Result<InboundPacket, GateError> {
        loop {
            if let Some(packet) = self.try_decode_one()? {
                return Ok(packet);
            }
            if self.read_buf.len() > MAX_PACKET_SIZE {
                return Err(GateError::ConnectorError {
                    reason: "MQTT inbound frame buffer exceeded maximum packet size".to_owned(),
                });
            }
            let n = self.stream.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                return Err(GateError::ConnectorError {
                    reason: "MQTT broker closed connection unexpectedly".to_owned(),
                });
            }
        }
    }

    fn try_decode_one(&mut self) -> Result<Option<InboundPacket>, GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                match v4::Packet::read(&mut self.read_buf, MAX_PACKET_SIZE) {
                    Ok(packet) => Ok(Some(map_v4_packet(packet))),
                    Err(V4Error::InsufficientBytes(_)) => Ok(None),
                    Err(err) => Err(GateError::ConnectorError {
                        reason: format!("invalid MQTT 3.1.1 packet: {err}"),
                    }),
                }
            }
            MqttProtocolVersion::V5 => {
                match v5::Packet::read(&mut self.read_buf, Some(MAX_PACKET_SIZE_U32)) {
                    Ok(packet) => map_v5_packet(packet).map(Some),
                    Err(V5Error::InsufficientBytes(_)) => Ok(None),
                    Err(err) => Err(GateError::ConnectorError {
                        reason: format!("invalid MQTT 5.0 packet: {err}"),
                    }),
                }
            }
        }
    }

    pub(crate) async fn send_connect(
        &mut self,
        client_id: &str,
        keep_alive_secs: u16,
    ) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                let mut connect = v4::Connect::new(client_id);
                connect.keep_alive = keep_alive_secs;
                connect.clean_session = true;
                self.write_v4(&v4::Packet::Connect(connect)).await
            }
            MqttProtocolVersion::V5 => {
                let connect = v5::Connect {
                    keep_alive: keep_alive_secs,
                    client_id: client_id.to_owned(),
                    clean_start: true,
                    properties: None,
                };
                self.write_v5(&v5::Packet::Connect(connect, None, None))
                    .await
            }
        }
    }

    pub(crate) async fn send_subscribe(
        &mut self,
        pkid: u16,
        topics: &BTreeSet<String>,
        qos: MqttQos,
    ) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                let filters = topics
                    .iter()
                    .map(|topic| v4::SubscribeFilter {
                        path: topic.clone(),
                        qos: qos.to_v4(),
                    })
                    .collect::<Vec<_>>();
                let mut subscribe = v4::Subscribe::new_many(filters);
                subscribe.pkid = pkid;
                self.write_v4(&v4::Packet::Subscribe(subscribe)).await
            }
            MqttProtocolVersion::V5 => {
                let filters = topics
                    .iter()
                    .map(|topic| v5::Filter::new(topic.clone(), qos.to_v5()))
                    .collect::<Vec<_>>();
                let mut subscribe = v5::Subscribe::new_many(filters, None);
                subscribe.pkid = pkid;
                self.write_v5(&v5::Packet::Subscribe(subscribe)).await
            }
        }
    }

    pub(crate) async fn send_publish(
        &mut self,
        topic: &str,
        qos: MqttQos,
        retain: bool,
        pkid: u16,
        payload: Vec<u8>,
    ) -> Result<(), GateError> {
        let effective_pkid = if qos == MqttQos::AtMostOnce { 0 } else { pkid };
        match self.protocol {
            MqttProtocolVersion::V311 => {
                let mut publish = v4::Publish::new(topic, qos.to_v4(), payload);
                publish.retain = retain;
                publish.pkid = effective_pkid;
                self.write_v4(&v4::Packet::Publish(publish)).await
            }
            MqttProtocolVersion::V5 => {
                let mut publish = v5::Publish::new(topic, qos.to_v5(), Bytes::from(payload), None);
                publish.retain = retain;
                publish.pkid = effective_pkid;
                self.write_v5(&v5::Packet::Publish(publish)).await
            }
        }
    }

    pub(crate) async fn send_puback(&mut self, pkid: u16) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                self.write_v4(&v4::Packet::PubAck(v4::PubAck::new(pkid)))
                    .await
            }
            MqttProtocolVersion::V5 => {
                self.write_v5(&v5::Packet::PubAck(v5::PubAck::new(pkid, None)))
                    .await
            }
        }
    }

    pub(crate) async fn send_pubrec(&mut self, pkid: u16) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                self.write_v4(&v4::Packet::PubRec(v4::PubRec::new(pkid)))
                    .await
            }
            MqttProtocolVersion::V5 => {
                self.write_v5(&v5::Packet::PubRec(v5::PubRec::new(pkid, None)))
                    .await
            }
        }
    }

    pub(crate) async fn send_pubrel(&mut self, pkid: u16) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                self.write_v4(&v4::Packet::PubRel(v4::PubRel::new(pkid)))
                    .await
            }
            MqttProtocolVersion::V5 => {
                self.write_v5(&v5::Packet::PubRel(v5::PubRel::new(pkid, None)))
                    .await
            }
        }
    }

    pub(crate) async fn send_pubcomp(&mut self, pkid: u16) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                self.write_v4(&v4::Packet::PubComp(v4::PubComp::new(pkid)))
                    .await
            }
            MqttProtocolVersion::V5 => {
                self.write_v5(&v5::Packet::PubComp(v5::PubComp::new(pkid, None)))
                    .await
            }
        }
    }

    pub(crate) async fn send_pingreq(&mut self) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => self.write_v4(&v4::Packet::PingReq).await,
            MqttProtocolVersion::V5 => self.write_v5(&v5::Packet::PingReq(v5::PingReq)).await,
        }
    }

    pub(crate) async fn send_disconnect(&mut self) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => self.write_v4(&v4::Packet::Disconnect).await,
            MqttProtocolVersion::V5 => {
                let disconnect = v5::Disconnect {
                    reason_code: v5::DisconnectReasonCode::NormalDisconnection,
                    properties: None,
                };
                self.write_v5(&v5::Packet::Disconnect(disconnect)).await
            }
        }
    }

    async fn write_v4(&mut self, packet: &v4::Packet) -> Result<(), GateError> {
        self.write_buf.clear();
        let _written = packet
            .write(&mut self.write_buf, MAX_PACKET_SIZE)
            .map_err(|err| GateError::ConnectorError {
                reason: format!("failed to encode MQTT 3.1.1 packet: {err}"),
            })?;
        self.flush_write_buf().await
    }

    async fn write_v5(&mut self, packet: &v5::Packet) -> Result<(), GateError> {
        self.write_buf.clear();
        let _written = packet
            .write(&mut self.write_buf, Some(MAX_PACKET_SIZE_U32))
            .map_err(|err| GateError::ConnectorError {
                reason: format!("failed to encode MQTT 5.0 packet: {err}"),
            })?;
        self.flush_write_buf().await
    }

    async fn flush_write_buf(&mut self) -> Result<(), GateError> {
        self.stream.write_all(&self.write_buf).await?;
        self.stream.flush().await?;
        self.write_buf.clear();
        Ok(())
    }
}

fn map_v4_packet(packet: v4::Packet) -> InboundPacket {
    match packet {
        v4::Packet::ConnAck(ack) => InboundPacket::ConnAck {
            ok: ack.code == v4::ConnectReturnCode::Success,
            detail: format!("{:?}", ack.code),
        },
        v4::Packet::SubAck(ack) => {
            let all_ok = !ack.return_codes.is_empty()
                && ack
                    .return_codes
                    .iter()
                    .all(|code| matches!(code, v4::SubscribeReasonCode::Success(_)));
            InboundPacket::SubAck {
                pkid: ack.pkid,
                all_ok,
                detail: format!("{:?}", ack.return_codes),
            }
        }
        v4::Packet::Publish(publish) => InboundPacket::Publish {
            topic: publish.topic,
            qos: MqttQos::from_v4(publish.qos),
            pkid: publish.pkid,
            payload: publish.payload.to_vec(),
        },
        v4::Packet::PubAck(ack) => InboundPacket::PubAck {
            pkid: ack.pkid,
            ok: true,
            detail: "ok".to_owned(),
        },
        v4::Packet::PubRec(rec) => InboundPacket::PubRec {
            pkid: rec.pkid,
            ok: true,
            detail: "ok".to_owned(),
        },
        v4::Packet::PubRel(rel) => InboundPacket::PubRel { pkid: rel.pkid },
        v4::Packet::PubComp(comp) => InboundPacket::PubComp {
            pkid: comp.pkid,
            ok: true,
            detail: "ok".to_owned(),
        },
        v4::Packet::PingResp => InboundPacket::PingResp,
        v4::Packet::Disconnect => InboundPacket::Disconnect {
            detail: "server disconnect".to_owned(),
        },
        v4::Packet::Connect(_) => InboundPacket::Unexpected { kind: "CONNECT" },
        v4::Packet::Subscribe(_) => InboundPacket::Unexpected { kind: "SUBSCRIBE" },
        v4::Packet::Unsubscribe(_) => InboundPacket::Unexpected {
            kind: "UNSUBSCRIBE",
        },
        v4::Packet::UnsubAck(_) => InboundPacket::Unexpected { kind: "UNSUBACK" },
        v4::Packet::PingReq => InboundPacket::Unexpected { kind: "PINGREQ" },
    }
}

fn map_v5_packet(packet: v5::Packet) -> Result<InboundPacket, GateError> {
    let mapped = match packet {
        v5::Packet::ConnAck(ack) => InboundPacket::ConnAck {
            ok: ack.code == v5::ConnectReturnCode::Success,
            detail: format!("{:?}", ack.code),
        },
        v5::Packet::SubAck(ack) => {
            let all_ok = !ack.return_codes.is_empty()
                && ack
                    .return_codes
                    .iter()
                    .all(|code| matches!(code, v5::SubscribeReasonCode::Success(_)));
            InboundPacket::SubAck {
                pkid: ack.pkid,
                all_ok,
                detail: format!("{:?}", ack.return_codes),
            }
        }
        v5::Packet::Publish(publish) => {
            let topic = std::str::from_utf8(&publish.topic)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("MQTT 5.0 publish topic is not UTF-8: {err}"),
                })?
                .to_owned();
            InboundPacket::Publish {
                topic,
                qos: MqttQos::from_v5(publish.qos),
                pkid: publish.pkid,
                payload: publish.payload.to_vec(),
            }
        }
        v5::Packet::PubAck(ack) => InboundPacket::PubAck {
            pkid: ack.pkid,
            ok: matches!(
                ack.reason,
                v5::PubAckReason::Success | v5::PubAckReason::NoMatchingSubscribers
            ),
            detail: format!("{:?}", ack.reason),
        },
        v5::Packet::PubRec(rec) => InboundPacket::PubRec {
            pkid: rec.pkid,
            ok: matches!(
                rec.reason,
                v5::PubRecReason::Success | v5::PubRecReason::NoMatchingSubscribers
            ),
            detail: format!("{:?}", rec.reason),
        },
        v5::Packet::PubRel(rel) => InboundPacket::PubRel { pkid: rel.pkid },
        v5::Packet::PubComp(comp) => InboundPacket::PubComp {
            pkid: comp.pkid,
            ok: comp.reason == v5::PubCompReason::Success,
            detail: format!("{:?}", comp.reason),
        },
        v5::Packet::PingResp(_) => InboundPacket::PingResp,
        v5::Packet::Disconnect(disc) => InboundPacket::Disconnect {
            detail: format!("{:?}", disc.reason_code),
        },
        v5::Packet::Auth(_) => InboundPacket::Unexpected { kind: "AUTH" },
        v5::Packet::Connect(_, _, _) => InboundPacket::Unexpected { kind: "CONNECT" },
        v5::Packet::Subscribe(_) => InboundPacket::Unexpected { kind: "SUBSCRIBE" },
        v5::Packet::Unsubscribe(_) => InboundPacket::Unexpected {
            kind: "UNSUBSCRIBE",
        },
        v5::Packet::UnsubAck(_) => InboundPacket::Unexpected { kind: "UNSUBACK" },
        v5::Packet::PingReq(_) => InboundPacket::Unexpected { kind: "PINGREQ" },
    };
    Ok(mapped)
}

#[cfg(test)]
mod tests {
    use gate_core::domain::error::GateError;

    use super::build_tls_config;

    #[test]
    fn tls_config_fails_closed_on_missing_or_invalid_pem() {
        assert!(matches!(
            build_tls_config(None),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            build_tls_config(Some(b"")),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            build_tls_config(Some(b"not a valid pem")),
            Err(GateError::ConnectorError { .. })
        ));
    }
}
