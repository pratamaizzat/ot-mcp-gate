//! TCP/TLS stream wrapper and MQTT 3.1.1 / 5.0 packet framing helpers.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ot_mcp_gate_core::domain::error::GateError;
use rumqttc::mqttbytes::{Error as V4Error, v4};
use rumqttc::v5::mqttbytes::{Error as V5Error, v5};
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::config::{MqttAuth, MqttMinTlsVersion, MqttProtocolVersion, MqttQos};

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

    async fn write_all_and_flush(&mut self, bytes: &[u8]) -> Result<(), GateError> {
        let res = match self {
            Self::Plain(stream) => match stream.write_all(bytes).await {
                Ok(()) => stream.flush().await,
                Err(err) => Err(err),
            },
            Self::Tls(stream) => match stream.write_all(bytes).await {
                Ok(()) => stream.flush().await,
                Err(err) => Err(err),
            },
        };
        res.map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT socket write failed: {err}"),
        })
    }
}

/// TLS trust and optional mTLS client identity parameters for `mqtts://`.
#[derive(Clone, Copy)]
pub(crate) struct MqttTlsParams<'a> {
    pub(crate) ca_pem: Option<&'a [u8]>,
    pub(crate) client_cert_pem: Option<&'a [u8]>,
    pub(crate) client_key_pem: Option<&'a [u8]>,
    pub(crate) min_version: MqttMinTlsVersion,
}

/// Connection parameters for [`open_stream`].
#[derive(Clone, Copy)]
pub(crate) struct OpenStreamParams<'a> {
    pub(crate) is_tls: bool,
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) tls: MqttTlsParams<'a>,
    pub(crate) server_name_override: Option<&'a str>,
    pub(crate) timeout: Duration,
}

/// Builds a fail-closed `rustls::ClientConfig` trusting only `ca_pem`, with optional mTLS.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if `ca_pem` is missing/malformed, client
/// mTLS cert/key pairing is invalid, or TLS configuration fails.
pub(crate) fn build_tls_config(params: MqttTlsParams<'_>) -> Result<Arc<ClientConfig>, GateError> {
    let Some(pem) = params.ca_pem else {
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
    let versions: &[&'static rustls::SupportedProtocolVersion] = match params.min_version {
        MqttMinTlsVersion::Tls12 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        MqttMinTlsVersion::Tls13 => &[&rustls::version::TLS13],
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to configure TLS protocol versions: {err}"),
        })?
        .with_root_certificates(root_store);

    let config = match (params.client_cert_pem, params.client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let mut certs = Vec::new();
            for item in CertificateDer::pem_slice_iter(cert_pem) {
                certs.push(item.map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid mTLS client certificate PEM: {err}"),
                })?);
            }
            if certs.is_empty() {
                return Err(GateError::ConnectorError {
                    reason: "mTLS client certificate PEM contained no certificates".to_owned(),
                });
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("invalid mTLS client private key PEM: {err}"),
                }
            })?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid mTLS client certificate/key pair: {err}"),
                })?
        }
        (None, None) => builder.with_no_client_auth(),
        (Some(_), None) | (None, Some(_)) => {
            return Err(GateError::ConnectorError {
                reason: "mTLS requires both client certificate and private key".to_owned(),
            });
        }
    };
    Ok(Arc::new(config))
}

/// Opens a plain TCP or TLS MQTT transport connection within `timeout`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on DNS, TCP, TLS, or timeout failures.
pub(crate) async fn open_stream(params: OpenStreamParams<'_>) -> Result<MqttStream, GateError> {
    let tls_config = if params.is_tls {
        Some(build_tls_config(params.tls)?)
    } else {
        None
    };
    let host = params.host;
    let port = params.port;
    let tcp = tokio::time::timeout(params.timeout, TcpStream::connect((host, port)))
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
    let sni_host = params.server_name_override.unwrap_or(host);
    let server_name =
        ServerName::try_from(sni_host.to_owned()).map_err(|err| GateError::ConnectorError {
            reason: format!("invalid TLS server name `{sni_host}`: {err}"),
        })?;
    let connector = TlsConnector::from(config);
    let tls_stream = tokio::time::timeout(params.timeout, connector.connect(server_name, tcp))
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
    UnsubAck {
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
            let before_len = self.read_buf.len();
            let _bytes_read = self.stream.read_buf(&mut self.read_buf).await?;
            if self.read_buf.len() == before_len {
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
        auth: &MqttAuth,
    ) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                let mut connect = v4::Connect::new(client_id);
                connect.keep_alive = keep_alive_secs;
                connect.clean_session = true;
                if let MqttAuth::UsernamePassword { username, password } = auth {
                    let _updated =
                        connect.set_login(username.clone(), password.as_str().to_owned());
                }
                self.write_v4(&v4::Packet::Connect(connect)).await
            }
            MqttProtocolVersion::V5 => {
                let connect = v5::Connect {
                    keep_alive: keep_alive_secs,
                    client_id: client_id.to_owned(),
                    clean_start: true,
                    properties: None,
                };
                let login = match auth {
                    MqttAuth::Anonymous => None,
                    MqttAuth::UsernamePassword { username, password } => Some(v5::Login::new(
                        username.clone(),
                        password.as_str().to_owned(),
                    )),
                };
                self.write_v5(&v5::Packet::Connect(connect, None, login))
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

    pub(crate) async fn send_unsubscribe(
        &mut self,
        pkid: u16,
        topics: &BTreeSet<String>,
    ) -> Result<(), GateError> {
        match self.protocol {
            MqttProtocolVersion::V311 => {
                let unsubscribe = v4::Unsubscribe {
                    pkid,
                    topics: topics.iter().cloned().collect(),
                };
                self.write_v4(&v4::Packet::Unsubscribe(unsubscribe)).await
            }
            MqttProtocolVersion::V5 => {
                let unsubscribe = v5::Unsubscribe {
                    pkid,
                    filters: topics.iter().cloned().collect(),
                    properties: None,
                };
                self.write_v5(&v5::Packet::Unsubscribe(unsubscribe)).await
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
        self.stream.write_all_and_flush(&self.write_buf).await?;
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
        v4::Packet::UnsubAck(ack) => InboundPacket::UnsubAck {
            pkid: ack.pkid,
            all_ok: true,
            detail: "ok".to_owned(),
        },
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
        v5::Packet::UnsubAck(ack) => {
            let all_ok = !ack.reasons.is_empty()
                && ack.reasons.iter().all(|code| {
                    matches!(
                        code,
                        v5::UnsubAckReason::Success | v5::UnsubAckReason::NoSubscriptionExisted
                    )
                });
            InboundPacket::UnsubAck {
                pkid: ack.pkid,
                all_ok,
                detail: format!("{:?}", ack.reasons),
            }
        }
        v5::Packet::PingReq(_) => InboundPacket::Unexpected { kind: "PINGREQ" },
    };
    Ok(mapped)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use ot_mcp_gate_core::domain::error::GateError;
    use rumqttc::mqttbytes::{QoS as V4QoS, v4};
    use rumqttc::v5::mqttbytes::{QoS as V5QoS, v5};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        InboundPacket, MAX_PACKET_SIZE, MqttFramed, MqttMinTlsVersion, MqttProtocolVersion,
        MqttQos, MqttStream, MqttTlsParams, OpenStreamParams, build_tls_config, map_v4_packet,
        map_v5_packet, open_stream,
    };

    #[test]
    fn tls_config_fails_closed_on_missing_or_invalid_pem() {
        for bad_ca in [
            None,
            Some(b"".as_slice()),
            Some(b"not a valid pem".as_slice()),
            Some(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".as_slice()),
        ] {
            drop(
                build_tls_config(MqttTlsParams {
                    ca_pem: bad_ca,
                    client_cert_pem: None,
                    client_key_pem: None,
                    min_version: MqttMinTlsVersion::Tls12,
                })
                .unwrap_err(),
            );
        }
    }

    #[test]
    fn map_v4_packet_covers_ack_and_session_variants() {
        assert!(matches!(
            map_v4_packet(v4::Packet::ConnAck(v4::ConnAck::new(
                v4::ConnectReturnCode::Success,
                false
            ))),
            InboundPacket::ConnAck { ok: true, .. }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::ConnAck(v4::ConnAck::new(
                v4::ConnectReturnCode::NotAuthorized,
                false
            ))),
            InboundPacket::ConnAck { ok: false, .. }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::SubAck(v4::SubAck::new(1, Vec::new()))),
            InboundPacket::SubAck {
                pkid: 1,
                all_ok: false,
                ..
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::SubAck(v4::SubAck::new(
                2,
                vec![v4::SubscribeReasonCode::Failure]
            ))),
            InboundPacket::SubAck {
                pkid: 2,
                all_ok: false,
                ..
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::PubAck(v4::PubAck::new(3))),
            InboundPacket::PubAck {
                pkid: 3,
                ok: true,
                ..
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::PubRec(v4::PubRec::new(4))),
            InboundPacket::PubRec {
                pkid: 4,
                ok: true,
                ..
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::PubRel(v4::PubRel::new(5))),
            InboundPacket::PubRel { pkid: 5 }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::PubComp(v4::PubComp::new(6))),
            InboundPacket::PubComp {
                pkid: 6,
                ok: true,
                ..
            }
        ));
    }

    #[test]
    fn map_v4_packet_covers_control_and_unexpected_variants() {
        assert!(matches!(
            map_v4_packet(v4::Packet::PingResp),
            InboundPacket::PingResp
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::Disconnect),
            InboundPacket::Disconnect { .. }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::Connect(v4::Connect::new("c"))),
            InboundPacket::Unexpected { kind: "CONNECT" }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::Subscribe(v4::Subscribe::new(
                "t",
                V4QoS::AtMostOnce
            ))),
            InboundPacket::Unexpected { kind: "SUBSCRIBE" }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::Unsubscribe(v4::Unsubscribe::new("t"))),
            InboundPacket::Unexpected {
                kind: "UNSUBSCRIBE"
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::UnsubAck(v4::UnsubAck::new(7))),
            InboundPacket::UnsubAck {
                pkid: 7,
                all_ok: true,
                ..
            }
        ));
        assert!(matches!(
            map_v4_packet(v4::Packet::PingReq),
            InboundPacket::Unexpected { kind: "PINGREQ" }
        ));
    }

    #[test]
    fn map_v5_packet_covers_ack_variants_and_rejects_bad_utf8() {
        assert!(matches!(
            map_v5_packet(v5::Packet::ConnAck(v5::ConnAck {
                session_present: false,
                code: v5::ConnectReturnCode::NotAuthorized,
                properties: None,
            }))
            .unwrap(),
            InboundPacket::ConnAck { ok: false, .. }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::SubAck(v5::SubAck {
                pkid: 1,
                return_codes: vec![v5::SubscribeReasonCode::NotAuthorized],
                properties: None,
            }))
            .unwrap(),
            InboundPacket::SubAck {
                pkid: 1,
                all_ok: false,
                ..
            }
        ));

        let mut bad_pub = v5::Publish::new("ok", V5QoS::AtMostOnce, Bytes::new(), None);
        bad_pub.topic = Bytes::from_static(&[0xFF, 0xFE]);
        assert!(matches!(
            map_v5_packet(v5::Packet::Publish(bad_pub)),
            Err(GateError::ConnectorError { .. })
        ));

        let mut puback_no_sub = v5::PubAck::new(10, None);
        puback_no_sub.reason = v5::PubAckReason::NoMatchingSubscribers;
        assert!(matches!(
            map_v5_packet(v5::Packet::PubAck(puback_no_sub)).unwrap(),
            InboundPacket::PubAck {
                pkid: 10,
                ok: true,
                ..
            }
        ));
        let mut puback_err = v5::PubAck::new(11, None);
        puback_err.reason = v5::PubAckReason::NotAuthorized;
        assert!(matches!(
            map_v5_packet(v5::Packet::PubAck(puback_err)).unwrap(),
            InboundPacket::PubAck {
                pkid: 11,
                ok: false,
                ..
            }
        ));

        let mut pubrec_ok = v5::PubRec::new(12, None);
        pubrec_ok.reason = v5::PubRecReason::NoMatchingSubscribers;
        assert!(matches!(
            map_v5_packet(v5::Packet::PubRec(pubrec_ok)).unwrap(),
            InboundPacket::PubRec {
                pkid: 12,
                ok: true,
                ..
            }
        ));
        let mut pubrec_err = v5::PubRec::new(13, None);
        pubrec_err.reason = v5::PubRecReason::UnspecifiedError;
        assert!(matches!(
            map_v5_packet(v5::Packet::PubRec(pubrec_err)).unwrap(),
            InboundPacket::PubRec {
                pkid: 13,
                ok: false,
                ..
            }
        ));
    }

    #[test]
    fn map_v5_packet_covers_pubrel_pubcomp_and_session_controls() {
        assert_eq!(MAX_PACKET_SIZE, 1_048_576);
        assert_eq!(super::MAX_PACKET_SIZE_U32, 1_048_576);

        let empty_suback = v5::SubAck {
            pkid: 7,
            return_codes: Vec::new(),
            properties: None,
        };
        assert!(matches!(
            map_v5_packet(v5::Packet::SubAck(empty_suback)).unwrap(),
            InboundPacket::SubAck {
                pkid: 7,
                all_ok: false,
                ..
            }
        ));
        let ok_suback = v5::SubAck {
            pkid: 8,
            return_codes: vec![v5::SubscribeReasonCode::Success(V5QoS::AtMostOnce)],
            properties: None,
        };
        assert!(matches!(
            map_v5_packet(v5::Packet::SubAck(ok_suback)).unwrap(),
            InboundPacket::SubAck {
                pkid: 8,
                all_ok: true,
                ..
            }
        ));

        assert!(matches!(
            map_v5_packet(v5::Packet::PubRel(v5::PubRel::new(14, None))).unwrap(),
            InboundPacket::PubRel { pkid: 14 }
        ));
        let mut pubcomp_err = v5::PubComp::new(15, None);
        pubcomp_err.reason = v5::PubCompReason::PacketIdentifierNotFound;
        assert!(matches!(
            map_v5_packet(v5::Packet::PubComp(pubcomp_err)).unwrap(),
            InboundPacket::PubComp {
                pkid: 15,
                ok: false,
                ..
            }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::PingResp(v5::PingResp)).unwrap(),
            InboundPacket::PingResp
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::Disconnect(v5::Disconnect::new(
                v5::DisconnectReasonCode::NormalDisconnection
            )))
            .unwrap(),
            InboundPacket::Disconnect { .. }
        ));
    }

    #[test]
    fn map_v5_packet_covers_unexpected_variants() {
        let auth = v5::Auth::read(
            v5::FixedHeader::new(0xF0, 1, 2),
            Bytes::from_static(&[0xF0, 0x02, 0x00, 0x00]),
        )
        .unwrap();
        assert!(matches!(
            map_v5_packet(v5::Packet::Auth(auth)).unwrap(),
            InboundPacket::Unexpected { kind: "AUTH" }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::Connect(
                v5::Connect {
                    keep_alive: 30,
                    client_id: String::from("c"),
                    clean_start: true,
                    properties: None,
                },
                None,
                None
            ))
            .unwrap(),
            InboundPacket::Unexpected { kind: "CONNECT" }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::Subscribe(v5::Subscribe::new(
                v5::Filter::new("t", V5QoS::AtMostOnce),
                None
            )))
            .unwrap(),
            InboundPacket::Unexpected { kind: "SUBSCRIBE" }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::Unsubscribe(v5::Unsubscribe::new("t", None))).unwrap(),
            InboundPacket::Unexpected {
                kind: "UNSUBSCRIBE"
            }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::UnsubAck(v5::UnsubAck {
                pkid: 16,
                reasons: Vec::new(),
                properties: None,
            }))
            .unwrap(),
            InboundPacket::UnsubAck {
                pkid: 16,
                all_ok: false,
                ..
            }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::UnsubAck(v5::UnsubAck {
                pkid: 17,
                reasons: vec![
                    v5::UnsubAckReason::Success,
                    v5::UnsubAckReason::NoSubscriptionExisted,
                ],
                properties: None,
            }))
            .unwrap(),
            InboundPacket::UnsubAck {
                pkid: 17,
                all_ok: true,
                ..
            }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::UnsubAck(v5::UnsubAck {
                pkid: 18,
                reasons: vec![v5::UnsubAckReason::NotAuthorized],
                properties: None,
            }))
            .unwrap(),
            InboundPacket::UnsubAck {
                pkid: 18,
                all_ok: false,
                ..
            }
        ));
        assert!(matches!(
            map_v5_packet(v5::Packet::PingReq(v5::PingReq)).unwrap(),
            InboundPacket::Unexpected { kind: "PINGREQ" }
        ));
    }

    #[tokio::test]
    async fn framed_stream_v4_encodes_controls_and_rejects_corrupt_frames() {
        use tokio::io::AsyncReadExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let accept_task = tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut sbuf = bytes::BytesMut::new();
            let mut got = Vec::new();
            while got.len() < 6 {
                match v4::Packet::read(&mut sbuf, MAX_PACKET_SIZE) {
                    Ok(pkt) => got.push(pkt),
                    Err(rumqttc::mqttbytes::Error::InsufficientBytes(_)) => {
                        let n = tokio::time::timeout(
                            Duration::from_secs(1),
                            server.read_buf(&mut sbuf),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        assert!(n > 0);
                    }
                    Err(err) => panic!("unexpected v4 frame error: {err}"),
                }
            }
            assert!(matches!(got[0], v4::Packet::PubRec(ref p) if p.pkid == 1));
            assert!(matches!(got[1], v4::Packet::PubRel(ref p) if p.pkid == 1));
            assert!(matches!(got[2], v4::Packet::PubComp(ref p) if p.pkid == 1));
            assert!(matches!(got[3], v4::Packet::PingReq));
            assert!(matches!(got[4], v4::Packet::Publish(ref p) if p.pkid == 0));
            assert!(matches!(got[5], v4::Packet::Publish(ref p) if p.pkid == 77));
            server.write_all(&[0x00, 0x00]).await.unwrap();
            server.flush().await.unwrap();
            done_rx.await.unwrap();
        });

        let client = TcpStream::connect(addr).await.unwrap();
        let stream = MqttStream::Plain(client);
        assert!(format!("{stream:?}").contains("Plain"));
        let mut framed = MqttFramed::new(stream, MqttProtocolVersion::V311);
        framed.send_pubrec(1).await.unwrap();
        framed.send_pubrel(1).await.unwrap();
        framed.send_pubcomp(1).await.unwrap();
        framed.send_pingreq().await.unwrap();
        framed
            .send_publish("t", MqttQos::AtMostOnce, false, 99, b"1".to_vec())
            .await
            .unwrap();
        framed
            .send_publish("t", MqttQos::AtLeastOnce, false, 77, b"2".to_vec())
            .await
            .unwrap();
        let err_v4 = tokio::time::timeout(Duration::from_secs(1), framed.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_v4, GateError::ConnectorError { reason } if reason.contains("invalid MQTT 3.1.1 packet")),
            "unexpected v4 error: {err_v4:?}"
        );
        done_tx.send(()).unwrap();
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn framed_stream_v5_encodes_controls_and_rejects_corrupt_frames() {
        use tokio::io::AsyncReadExt;

        let listener_v5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v5 = listener_v5.local_addr().unwrap();
        let (done_v5_tx, done_v5_rx) = tokio::sync::oneshot::channel::<()>();
        let accept_v5 = tokio::spawn(async move {
            let (mut server, _) = listener_v5.accept().await.unwrap();
            let mut sbuf = bytes::BytesMut::new();
            let mut got = Vec::new();
            while got.len() < 6 {
                match v5::Packet::read(&mut sbuf, Some(super::MAX_PACKET_SIZE_U32)) {
                    Ok(pkt) => got.push(pkt),
                    Err(rumqttc::v5::mqttbytes::Error::InsufficientBytes(_)) => {
                        let n = tokio::time::timeout(
                            Duration::from_secs(1),
                            server.read_buf(&mut sbuf),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        assert!(n > 0);
                    }
                    Err(err) => panic!("unexpected v5 frame error: {err}"),
                }
            }
            assert!(matches!(got[0], v5::Packet::PubRec(ref p) if p.pkid == 1));
            assert!(matches!(got[1], v5::Packet::PubRel(ref p) if p.pkid == 1));
            assert!(matches!(got[2], v5::Packet::PubComp(ref p) if p.pkid == 1));
            assert!(matches!(got[3], v5::Packet::PingReq(_)));
            assert!(matches!(got[4], v5::Packet::Publish(ref p) if p.pkid == 0));
            assert!(matches!(got[5], v5::Packet::Publish(ref p) if p.pkid == 77));
            server.write_all(&[0x00, 0x00]).await.unwrap();
            server.flush().await.unwrap();
            done_v5_rx.await.unwrap();
        });
        let client_v5 = TcpStream::connect(addr_v5).await.unwrap();
        let mut framed_v5 = MqttFramed::new(MqttStream::Plain(client_v5), MqttProtocolVersion::V5);
        framed_v5.send_pubrec(1).await.unwrap();
        framed_v5.send_pubrel(1).await.unwrap();
        framed_v5.send_pubcomp(1).await.unwrap();
        framed_v5.send_pingreq().await.unwrap();
        framed_v5
            .send_publish("t", MqttQos::AtMostOnce, false, 99, b"1".to_vec())
            .await
            .unwrap();
        framed_v5
            .send_publish("t", MqttQos::AtLeastOnce, false, 77, b"2".to_vec())
            .await
            .unwrap();
        let err_v5 = tokio::time::timeout(Duration::from_secs(1), framed_v5.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_v5, GateError::ConnectorError { reason } if reason.contains("invalid MQTT 5.0 packet")),
            "unexpected v5 error: {err_v5:?}"
        );
        done_v5_tx.send(()).unwrap();
        accept_v5.await.unwrap();
    }

    #[tokio::test]
    async fn framed_stream_rejects_eof_oversized_buffer_and_refused_connect() {
        let listener_eof = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_eof = listener_eof.local_addr().unwrap();
        let accept_eof = tokio::spawn(async move {
            let (server, _) = listener_eof.accept().await.unwrap();
            drop(server);
        });
        let client_eof = TcpStream::connect(addr_eof).await.unwrap();
        let mut framed_eof =
            MqttFramed::new(MqttStream::Plain(client_eof), MqttProtocolVersion::V311);
        let err_eof = tokio::time::timeout(Duration::from_secs(1), framed_eof.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_eof, GateError::ConnectorError { reason } if reason.contains("closed connection unexpectedly")),
            "unexpected eof error: {err_eof:?}"
        );
        accept_eof.await.unwrap();

        let listener_exact = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_exact = listener_exact.local_addr().unwrap();
        let accept_exact = tokio::spawn(async move {
            let (server, _) = listener_exact.accept().await.unwrap();
            drop(server);
        });
        let client_exact = TcpStream::connect(addr_exact).await.unwrap();
        let mut framed_exact =
            MqttFramed::new(MqttStream::Plain(client_exact), MqttProtocolVersion::V311);
        framed_exact
            .read_buf
            .extend_from_slice(&[0x30, 0x80, 0x80, 0x40]);
        framed_exact.read_buf.resize(MAX_PACKET_SIZE, 0x01);
        let err_exact = tokio::time::timeout(Duration::from_secs(1), framed_exact.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_exact, GateError::ConnectorError { reason } if reason.contains("closed connection unexpectedly")),
            "unexpected exact-limit error: {err_exact:?}"
        );
        accept_exact.await.unwrap();

        let listener_big = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_big = listener_big.local_addr().unwrap();
        let (done_big_tx, done_big_rx) = tokio::sync::oneshot::channel::<()>();
        let accept_big = tokio::spawn(async move {
            let (_s, _) = listener_big.accept().await.unwrap();
            done_big_rx.await.unwrap();
        });
        let client_big = TcpStream::connect(addr_big).await.unwrap();
        let mut framed_big =
            MqttFramed::new(MqttStream::Plain(client_big), MqttProtocolVersion::V311);
        framed_big
            .read_buf
            .extend_from_slice(&[0x30, 0xFF, 0xFF, 0x7F]);
        let err_hdr = tokio::time::timeout(Duration::from_secs(1), framed_big.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_hdr, GateError::ConnectorError { reason } if reason.contains("invalid MQTT 3.1.1 packet")),
            "unexpected oversized-header error: {err_hdr:?}"
        );

        framed_big.read_buf.clear();
        framed_big
            .read_buf
            .extend_from_slice(&[0x30, 0x80, 0x80, 0x40]);
        framed_big.read_buf.resize(MAX_PACKET_SIZE + 1, 0x01);
        let err_buf = tokio::time::timeout(Duration::from_secs(1), framed_big.read_packet())
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(&err_buf, GateError::ConnectorError { reason } if reason.contains("exceeded maximum packet size")),
            "unexpected buffer-limit error: {err_buf:?}"
        );
        done_big_tx.send(()).unwrap();
        accept_big.await.unwrap();

        let unused = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = unused.local_addr().unwrap().port();
        drop(unused);
        let err_conn = open_stream(OpenStreamParams {
            is_tls: false,
            host: "127.0.0.1",
            port: closed_port,
            tls: MqttTlsParams {
                ca_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                min_version: MqttMinTlsVersion::Tls12,
            },
            server_name_override: None,
            timeout: Duration::from_secs(5),
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&err_conn, GateError::ConnectorError { reason } if reason.contains("TCP connect")),
            "unexpected connect error: {err_conn:?}"
        );
    }

    #[tokio::test]
    async fn framed_stream_encodes_v4_and_v5_unsubscribe() {
        use std::collections::BTreeSet;
        use tokio::io::AsyncReadExt;

        let mut topics = BTreeSet::new();
        topics.insert("plant/a".to_owned());
        topics.insert("plant/b".to_owned());

        let listener_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v4 = listener_v4.local_addr().unwrap();
        let accept_v4 = tokio::spawn(async move {
            let (mut server, _) = listener_v4.accept().await.unwrap();
            let mut sbuf = bytes::BytesMut::new();
            loop {
                match v4::Packet::read(&mut sbuf, MAX_PACKET_SIZE) {
                    Ok(pkt) => {
                        assert!(matches!(
                            pkt,
                            v4::Packet::Unsubscribe(ref u)
                                if u.pkid == 42 && u.topics == vec!["plant/a", "plant/b"]
                        ));
                        break;
                    }
                    Err(rumqttc::mqttbytes::Error::InsufficientBytes(_)) => {
                        let n = tokio::time::timeout(
                            Duration::from_secs(1),
                            server.read_buf(&mut sbuf),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        assert!(n > 0);
                    }
                    Err(err) => panic!("unexpected v4 unsubscribe decode error: {err}"),
                }
            }
        });
        let client_v4 = TcpStream::connect(addr_v4).await.unwrap();
        let mut framed_v4 =
            MqttFramed::new(MqttStream::Plain(client_v4), MqttProtocolVersion::V311);
        framed_v4.send_unsubscribe(42, &topics).await.unwrap();
        accept_v4.await.unwrap();

        let listener_v5 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_v5 = listener_v5.local_addr().unwrap();
        let accept_v5 = tokio::spawn(async move {
            let (mut server, _) = listener_v5.accept().await.unwrap();
            let mut sbuf = bytes::BytesMut::new();
            loop {
                match v5::Packet::read(&mut sbuf, Some(super::MAX_PACKET_SIZE_U32)) {
                    Ok(pkt) => {
                        assert!(matches!(
                            pkt,
                            v5::Packet::Unsubscribe(ref u)
                                if u.pkid == 43 && u.filters == vec!["plant/a", "plant/b"]
                        ));
                        break;
                    }
                    Err(rumqttc::v5::mqttbytes::Error::InsufficientBytes(_)) => {
                        let n = tokio::time::timeout(
                            Duration::from_secs(1),
                            server.read_buf(&mut sbuf),
                        )
                        .await
                        .unwrap()
                        .unwrap();
                        assert!(n > 0);
                    }
                    Err(err) => panic!("unexpected v5 unsubscribe decode error: {err}"),
                }
            }
        });
        let client_v5 = TcpStream::connect(addr_v5).await.unwrap();
        let mut framed_v5 = MqttFramed::new(MqttStream::Plain(client_v5), MqttProtocolVersion::V5);
        framed_v5.send_unsubscribe(43, &topics).await.unwrap();
        accept_v5.await.unwrap();
    }

    #[test]
    fn build_tls_config_validates_ca_and_mtls_materials() {
        use rsa::pkcs8::EncodePrivateKey;
        use sha2::Sha256;
        use std::str::FromStr;
        use x509_cert::builder::{Builder, CertificateBuilder, profile};
        use x509_cert::der::EncodePem;
        use x509_cert::der::pem::{LineEnding, encode_string};
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::Validity;

        drop(
            build_tls_config(MqttTlsParams {
                ca_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                min_version: MqttMinTlsVersion::Tls12,
            })
            .unwrap_err(),
        );
        drop(
            build_tls_config(MqttTlsParams {
                ca_pem: Some(b"not-a-pem"),
                client_cert_pem: None,
                client_key_pem: None,
                min_version: MqttMinTlsVersion::Tls12,
            })
            .unwrap_err(),
        );

        let mut rng = getrandom::SysRng;
        let priv_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let sign_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key.clone());
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&priv_key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=mqtt-test,O=OT-MCP-Gate,C=US").unwrap();
        let builder = CertificateBuilder::new(
            profile::cabf::Root::new(false, subject).unwrap(),
            SerialNumber::from(12_u32),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            spki,
        )
        .unwrap();
        let cert_pem = builder
            .build(&sign_key)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        let key_der = priv_key.to_pkcs8_der().unwrap();
        let key_pem = encode_string("PRIVATE KEY", LineEnding::LF, key_der.as_bytes())
            .unwrap()
            .into_bytes();

        drop(
            build_tls_config(MqttTlsParams {
                ca_pem: Some(&cert_pem),
                client_cert_pem: Some(&cert_pem),
                client_key_pem: Some(&key_pem),
                min_version: MqttMinTlsVersion::Tls13,
            })
            .unwrap(),
        );
        drop(
            build_tls_config(MqttTlsParams {
                ca_pem: Some(&cert_pem),
                client_cert_pem: Some(b"no cert"),
                client_key_pem: Some(&key_pem),
                min_version: MqttMinTlsVersion::Tls12,
            })
            .unwrap_err(),
        );
        drop(
            build_tls_config(MqttTlsParams {
                ca_pem: Some(&cert_pem),
                client_cert_pem: Some(&cert_pem),
                client_key_pem: Some(b"bad key"),
                min_version: MqttMinTlsVersion::Tls12,
            })
            .unwrap_err(),
        );
    }
}
