//! Pure-Rust UA-TCP binary session client implementing [`OtConnector`].

use std::fmt;
use std::time::Duration;

use gate_core::domain::error::GateError;
use gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use gate_core::domain::tag::{DataType, TagValue};
use gate_core::ports::future::BoxFuture;
use gate_core::ports::ot_connector::OtConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::codec::{ByteCursor, DataValue, UaNodeId, Variant, codec_err};
use super::protocol::{
    AckMessage, CHUNK_FINAL, CreateSessionResponse, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT,
    FrameHeader, HEADER_LEN, HelloMessage, MAX_MESSAGE_SIZE, MessageType,
    NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE, NODE_ANONYMOUS_IDENTITY_TOKEN,
    NODE_CLOSE_SECURE_CHANNEL_REQUEST, NODE_CLOSE_SESSION_REQUEST, NODE_CREATE_SESSION_REQUEST,
    NODE_CREATE_SESSION_RESPONSE, NODE_OPEN_SECURE_CHANNEL_REQUEST,
    NODE_OPEN_SECURE_CHANNEL_RESPONSE, NODE_READ_REQUEST, NODE_READ_RESPONSE,
    NODE_USERNAME_IDENTITY_TOKEN, NODE_WRITE_REQUEST, NODE_WRITE_RESPONSE,
    OpenSecureChannelResponse, PROTOCOL_VERSION, RequestHeader, SymmetricHeader,
    decode_activate_session_response, decode_err_frame, decode_opn_prefix, decode_read_response,
    decode_symmetric_prefix, decode_write_response, encode_activate_session_request,
    encode_anonymous_identity_token, encode_close_session_request, encode_create_session_request,
    encode_open_secure_channel_request, encode_opn_frame, encode_read_request,
    encode_symmetric_frame, encode_username_identity_token, encode_write_request,
};

/// Default OPC-UA TCP port when omitted from an endpoint URI.
pub const DEFAULT_OPCUA_PORT: u16 = 4840;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CHANNEL_LIFETIME_MS: u32 = 60_000;
const DEFAULT_SESSION_TIMEOUT_MS: f64 = 60_000.0;
const ANONYMOUS_POLICY_ID: &str = "anonymous";
const USERNAME_POLICY_ID: &str = "username";
const SESSION_NAME: &str = "ot-mcp-gate";

/// OPC-UA session authentication mode.
#[derive(Clone, PartialEq, Eq)]
pub enum OpcuaAuth {
    /// Anonymous session activation using `AnonymousIdentityToken` (`NodeId` 321).
    Anonymous,
    /// Username/password session activation using `UserNameIdentityToken` (`NodeId` 324).
    ///
    /// Under `SecurityPolicy::None`, credentials are transmitted without
    /// asymmetric encryption (`encryption_algorithm` is omitted).
    UsernamePassword {
        /// OPC-UA username.
        username: String,
        /// OPC-UA password (redacted in `Debug` output).
        password: String,
    },
}

impl fmt::Debug for OpcuaAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::UsernamePassword { username, .. } => f
                .debug_struct("UsernamePassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

/// Configuration for [`OpcuaConnector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpcuaConfig {
    /// End-to-end timeout covering TCP connect, session handshake, and read/write.
    pub request_timeout: Duration,
    /// Session identity token mode sent during `ActivateSession`.
    pub auth: OpcuaAuth,
}

impl Default for OpcuaConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            auth: OpcuaAuth::Anonymous,
        }
    }
}

/// Parses an `opcua://` [`EndpointUri`] into `(host, port)`.
///
/// Supports IPv4, hostnames, bracketed IPv6 literals (such as `[::1]:4840`),
/// and optional trailing paths (such as `/opcua`). Defaults the port to `4840`
/// when omitted.
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] for non-`opcua` schemes, or
/// [`GateError::InvalidEndpointUri`] for malformed authorities or invalid ports.
pub fn parse_opcua_endpoint(endpoint: &EndpointUri) -> Result<(String, u16), GateError> {
    if endpoint.scheme() != ProtocolScheme::Opcua {
        return Err(GateError::UnsupportedProtocol {
            scheme: endpoint.scheme().as_str().to_owned(),
        });
    }
    let raw = endpoint.as_str();
    let Some(rest) = raw.strip_prefix("opcua://") else {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{raw}` is missing `opcua://` prefix"),
        });
    };
    let authority = match rest.split_once('/') {
        Some((host_port, _path)) => host_port,
        None => rest,
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("OPC-UA endpoint `{raw}` has an invalid host authority"),
        });
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, suffix)) = after_open.split_once(']') else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("OPC-UA endpoint `{raw}` has an unclosed IPv6 literal"),
            });
        };
        if ipv6_host.is_empty() {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("OPC-UA endpoint `{raw}` has an empty IPv6 host"),
            });
        }
        let port = if suffix.is_empty() {
            DEFAULT_OPCUA_PORT
        } else {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return Err(GateError::InvalidEndpointUri {
                    reason: format!("OPC-UA endpoint `{raw}` has trailing characters after `]`"),
                });
            };
            parse_port(raw, port_str)?
        };
        return Ok((ipv6_host.to_owned(), port));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("OPC-UA endpoint `{raw}` has a malformed host:port"),
            });
        }
        return Ok((host.to_owned(), parse_port(raw, port_str)?));
    }
    Ok((authority.to_owned(), DEFAULT_OPCUA_PORT))
}

fn parse_port(raw: &str, port_str: &str) -> Result<u16, GateError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("OPC-UA endpoint `{raw}` has invalid port `{port_str}`"),
        });
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|err| GateError::InvalidEndpointUri {
            reason: format!("OPC-UA endpoint `{raw}` port overflows u16: `{port_str}` ({err})"),
        })?;
    if port == 0 {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("OPC-UA endpoint `{raw}` port must be greater than 0"),
        });
    }
    Ok(port)
}

/// Pure-Rust UA-TCP binary protocol outbound connector adapter.
#[derive(Debug, Clone)]
pub struct OpcuaConnector {
    config: OpcuaConfig,
}

impl OpcuaConnector {
    /// Creates a new [`OpcuaConnector`] with the provided configuration.
    #[must_use]
    pub const fn new(config: OpcuaConfig) -> Self {
        Self { config }
    }

    /// Returns the active connector configuration.
    #[must_use]
    pub const fn config(&self) -> &OpcuaConfig {
        &self.config
    }

    fn timeout_ms(&self) -> u32 {
        u32::try_from(self.config.request_timeout.as_millis()).unwrap_or(u32::MAX)
    }

    async fn execute_read(
        &self,
        host: &str,
        port: u16,
        endpoint_url: &str,
        node_id: &UaNodeId,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        let mut session = OpcuaSession::open(
            host,
            port,
            endpoint_url,
            &self.config.auth,
            self.timeout_ms(),
        )
        .await?;
        let read_result = session.read_value(node_id, expected_type).await;
        session.close_best_effort().await;
        read_result
    }

    async fn execute_write(
        &self,
        host: &str,
        port: u16,
        endpoint_url: &str,
        node_id: &UaNodeId,
        value: &TagValue,
    ) -> Result<(), GateError> {
        let mut session = OpcuaSession::open(
            host,
            port,
            endpoint_url,
            &self.config.auth,
            self.timeout_ms(),
        )
        .await?;
        let write_result = session.write_value(node_id, value).await;
        session.close_best_effort().await;
        write_result
    }
}

impl Default for OpcuaConnector {
    fn default() -> Self {
        Self::new(OpcuaConfig::default())
    }
}

impl OtConnector for OpcuaConnector {
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move {
            let (host, port) = parse_opcua_endpoint(endpoint)?;
            let node_id = UaNodeId::parse(node)?;
            let timeout = self.config.request_timeout;
            tokio::time::timeout(
                timeout,
                self.execute_read(&host, port, endpoint.as_str(), &node_id, expected_type),
            )
            .await
            .map_err(|elapsed| {
                codec_err(format!(
                    "OPC-UA read timed out after {}ms ({elapsed})",
                    timeout.as_millis()
                ))
            })?
        })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            let (host, port) = parse_opcua_endpoint(endpoint)?;
            let node_id = UaNodeId::parse(node)?;
            let timeout = self.config.request_timeout;
            tokio::time::timeout(
                timeout,
                self.execute_write(&host, port, endpoint.as_str(), &node_id, value),
            )
            .await
            .map_err(|elapsed| {
                codec_err(format!(
                    "OPC-UA write timed out after {}ms ({elapsed})",
                    timeout.as_millis()
                ))
            })?
        })
    }
}

struct OpcuaSession {
    stream: TcpStream,
    channel_id: u32,
    token_id: u32,
    auth_token: UaNodeId,
    next_seq: u32,
    next_req_id: u32,
    timeout_ms: u32,
}

impl OpcuaSession {
    async fn open(
        host: &str,
        port: u16,
        endpoint_url: &str,
        auth: &OpcuaAuth,
        timeout_ms: u32,
    ) -> Result<Self, GateError> {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|err| codec_err(format!("OPC-UA TCP connect failed: {err}")))?;
        handshake_hel_ack(&mut stream, endpoint_url).await?;
        let (channel_id, token_id) = open_secure_channel(&mut stream, timeout_ms).await?;
        let mut session = Self {
            stream,
            channel_id,
            token_id,
            auth_token: UaNodeId::numeric(0, 0),
            next_seq: 2,
            next_req_id: 2,
            timeout_ms,
        };
        session.create_session(endpoint_url).await?;
        session.activate_session(auth).await?;
        Ok(session)
    }

    fn alloc_ids(&mut self) -> (u32, u32) {
        let seq = self.next_seq;
        let req = self.next_req_id;
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_req_id = self.next_req_id.saturating_add(1);
        (seq, req)
    }

    async fn exchange_msg(
        &mut self,
        request_node_id: u32,
        expected_response_node_id: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>, GateError> {
        let (seq, req_id) = self.alloc_ids();
        let frame = encode_symmetric_frame(
            MessageType::Msg,
            SymmetricHeader {
                channel_id: self.channel_id,
                token_id: self.token_id,
                sequence_number: seq,
                request_id: req_id,
            },
            request_node_id,
            payload,
        )?;
        write_all_frame(&mut self.stream, &frame).await?;
        let (header, body) = read_frame(&mut self.stream).await?;
        if header.msg_type != MessageType::Msg {
            return Err(codec_err(format!(
                "expected UA-TCP MSG response, got {:?}",
                header.msg_type
            )));
        }
        let (resp_channel, resp_token, _seq, resp_req_id, service_id, rest_offset) =
            decode_symmetric_prefix(&body)?;
        if resp_channel != self.channel_id || resp_token != self.token_id {
            return Err(codec_err("OPC-UA response channel/token ID mismatch"));
        }
        if resp_req_id != req_id {
            return Err(codec_err("OPC-UA response request_id mismatch"));
        }
        if service_id != expected_response_node_id {
            return Err(codec_err(format!(
                "unexpected OPC-UA response NodeId {service_id}, expected {expected_response_node_id}"
            )));
        }
        let rest = body
            .get(rest_offset..)
            .ok_or_else(|| codec_err("truncated OPC-UA service response payload"))?;
        Ok(rest.to_vec())
    }

    async fn create_session(&mut self, endpoint_url: &str) -> Result<(), GateError> {
        let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), 2, self.timeout_ms);
        let payload = encode_create_session_request(
            &req_header,
            endpoint_url,
            SESSION_NAME,
            DEFAULT_SESSION_TIMEOUT_MS,
        )?;
        let resp_bytes = self
            .exchange_msg(
                NODE_CREATE_SESSION_REQUEST,
                NODE_CREATE_SESSION_RESPONSE,
                &payload,
            )
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let resp = CreateSessionResponse::decode(&mut cursor)?;
        resp.response_header.verify_service_result()?;
        self.auth_token = resp.authentication_token;
        Ok(())
    }

    async fn activate_session(&mut self, auth: &OpcuaAuth) -> Result<(), GateError> {
        let (token_type_id, token_body) = match auth {
            OpcuaAuth::Anonymous => (
                NODE_ANONYMOUS_IDENTITY_TOKEN,
                encode_anonymous_identity_token(ANONYMOUS_POLICY_ID)?,
            ),
            OpcuaAuth::UsernamePassword { username, password } => (
                NODE_USERNAME_IDENTITY_TOKEN,
                encode_username_identity_token(USERNAME_POLICY_ID, username, password)?,
            ),
        };
        let req_header = RequestHeader::new(self.auth_token.clone(), 3, self.timeout_ms);
        let payload = encode_activate_session_request(&req_header, token_type_id, &token_body)?;
        let resp_bytes = self
            .exchange_msg(
                NODE_ACTIVATE_SESSION_REQUEST,
                NODE_ACTIVATE_SESSION_RESPONSE,
                &payload,
            )
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let resp_header = decode_activate_session_response(&mut cursor)?;
        resp_header.verify_service_result()
    }

    async fn read_value(
        &mut self,
        node_id: &UaNodeId,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let payload = encode_read_request(&req_header, node_id)?;
        let resp_bytes = self
            .exchange_msg(NODE_READ_REQUEST, NODE_READ_RESPONSE, &payload)
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) = decode_read_response(&mut cursor)?;
        resp_header.verify_service_result()?;
        let [data_value] = results.as_slice() else {
            return Err(codec_err(format!(
                "OPC-UA ReadResponse returned {} values, expected 1",
                results.len()
            )));
        };
        if let Some(status) = data_value.status {
            if !status.is_good() {
                return Err(codec_err(format!(
                    "OPC-UA read for `{node_id}` failed with status {status}"
                )));
            }
        }
        let Some(variant) = &data_value.value else {
            return Err(codec_err(format!(
                "OPC-UA read for `{node_id}` returned no value"
            )));
        };
        let tag_value = variant.to_tag_value()?;
        if tag_value.data_type() != expected_type {
            return Err(GateError::TypeMismatch {
                expected: expected_type.as_str(),
                actual: tag_value.data_type().as_str(),
            });
        }
        Ok(tag_value)
    }

    async fn write_value(&mut self, node_id: &UaNodeId, value: &TagValue) -> Result<(), GateError> {
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let data_value = DataValue::from_variant(Variant::from_tag_value(value));
        let payload = encode_write_request(&req_header, node_id, &data_value)?;
        let resp_bytes = self
            .exchange_msg(NODE_WRITE_REQUEST, NODE_WRITE_RESPONSE, &payload)
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) = decode_write_response(&mut cursor)?;
        resp_header.verify_service_result()?;
        let [status] = results.as_slice() else {
            return Err(codec_err(format!(
                "OPC-UA WriteResponse returned {} status codes, expected 1",
                results.len()
            )));
        };
        if !status.is_good() {
            return Err(codec_err(format!(
                "OPC-UA write for `{node_id}` failed with status {status}"
            )));
        }
        Ok(())
    }

    async fn close_best_effort(&mut self) {
        let req_header = RequestHeader::new(self.auth_token.clone(), 5, self.timeout_ms);
        if let Ok(payload) = encode_close_session_request(&req_header, true) {
            let (seq, req_id) = self.alloc_ids();
            if let Ok(frame) = encode_symmetric_frame(
                MessageType::Msg,
                SymmetricHeader {
                    channel_id: self.channel_id,
                    token_id: self.token_id,
                    sequence_number: seq,
                    request_id: req_id,
                },
                NODE_CLOSE_SESSION_REQUEST,
                &payload,
            ) {
                if self.stream.write_all(&frame).await.is_ok() {
                    let _close_ack = read_frame(&mut self.stream).await;
                }
            }
        }
        let (seq, req_id) = self.alloc_ids();
        let clo_header = RequestHeader::new(UaNodeId::numeric(0, 0), 6, self.timeout_ms);
        let mut writer = super::codec::ByteWriter::with_capacity(32);
        if clo_header.encode(&mut writer).is_ok() {
            if let Ok(frame) = encode_symmetric_frame(
                MessageType::Clo,
                SymmetricHeader {
                    channel_id: self.channel_id,
                    token_id: self.token_id,
                    sequence_number: seq,
                    request_id: req_id,
                },
                NODE_CLOSE_SECURE_CHANNEL_REQUEST,
                writer.as_slice(),
            ) {
                let _sent = self.stream.write_all(&frame).await;
            }
        }
        let _shutdown = self.stream.shutdown().await;
    }
}

async fn handshake_hel_ack(stream: &mut TcpStream, endpoint_url: &str) -> Result<(), GateError> {
    let max_msg_u32 = u32::try_from(MAX_MESSAGE_SIZE)
        .map_err(|err| codec_err(format!("MAX_MESSAGE_SIZE overflows u32: {err}")))?;
    let hel = HelloMessage {
        protocol_version: PROTOCOL_VERSION,
        receive_buffer_size: DEFAULT_BUFFER_SIZE,
        send_buffer_size: DEFAULT_BUFFER_SIZE,
        max_message_size: max_msg_u32,
        max_chunk_count: DEFAULT_MAX_CHUNK_COUNT,
        endpoint_url: endpoint_url.to_owned(),
    };
    let hel_frame = hel.encode_frame()?;
    write_all_frame(stream, &hel_frame).await?;
    let (header, body) = read_frame(stream).await?;
    if header.msg_type != MessageType::Ack {
        return Err(codec_err(format!(
            "expected UA-TCP ACK frame, got {:?}",
            header.msg_type
        )));
    }
    let _ack = AckMessage::decode_body(&body)?;
    Ok(())
}

async fn open_secure_channel(
    stream: &mut TcpStream,
    timeout_ms: u32,
) -> Result<(u32, u32), GateError> {
    let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), 1, timeout_ms);
    let payload = encode_open_secure_channel_request(&req_header, DEFAULT_CHANNEL_LIFETIME_MS)?;
    let frame = encode_opn_frame(0, 1, 1, NODE_OPEN_SECURE_CHANNEL_REQUEST, &payload)?;
    write_all_frame(stream, &frame).await?;
    let (header, body) = read_frame(stream).await?;
    if header.msg_type != MessageType::Opn {
        return Err(codec_err(format!(
            "expected UA-TCP OPN response, got {:?}",
            header.msg_type
        )));
    }
    let (_prefix_channel, service_id, rest_offset) = decode_opn_prefix(&body)?;
    if service_id != NODE_OPEN_SECURE_CHANNEL_RESPONSE {
        return Err(codec_err(format!(
            "unexpected OPN response NodeId {service_id}, expected {NODE_OPEN_SECURE_CHANNEL_RESPONSE}"
        )));
    }
    let rest = body
        .get(rest_offset..)
        .ok_or_else(|| codec_err("truncated OpenSecureChannelResponse payload"))?;
    let mut cursor = ByteCursor::new(rest);
    let channel_resp = OpenSecureChannelResponse::decode(&mut cursor)?;
    channel_resp.response_header.verify_service_result()?;
    Ok((channel_resp.channel_id, channel_resp.token_id))
}

async fn write_all_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), GateError> {
    stream
        .write_all(frame)
        .await
        .map_err(|err| codec_err(format!("OPC-UA socket write failed: {err}")))
}

/// Reads and validates a single UA-TCP frame, failing closed on `ERR` or invalid headers.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on I/O errors, invalid or oversized
/// headers, non-final chunks, or server `ERR` frames.
pub async fn read_frame(stream: &mut TcpStream) -> Result<(FrameHeader, Vec<u8>), GateError> {
    let mut header_buf = [0_u8; HEADER_LEN];
    let _read_hdr = stream
        .read_exact(&mut header_buf)
        .await
        .map_err(|err| codec_err(format!("OPC-UA frame header read failed: {err}")))?;
    let header = FrameHeader::decode(header_buf)?;
    let body_len = header.body_len()?;
    let mut body = vec![0_u8; body_len];
    if body_len > 0 {
        let _read_body = stream
            .read_exact(&mut body)
            .await
            .map_err(|err| codec_err(format!("OPC-UA frame body read failed: {err}")))?;
    }
    if header.msg_type == MessageType::Err {
        return Err(decode_err_frame(&body));
    }
    if header.chunk_type != CHUNK_FINAL {
        return Err(codec_err("unexpected non-final UA-TCP chunk"));
    }
    Ok((header, body))
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_OPCUA_PORT, OpcuaAuth, parse_opcua_endpoint};
    use gate_core::domain::error::GateError;
    use gate_core::domain::policy::EndpointUri;

    #[test]
    fn parse_opcua_endpoint_variants_and_rejections() {
        let with_port = EndpointUri::parse("opcua://127.0.0.1:4840").unwrap();
        assert_eq!(
            parse_opcua_endpoint(&with_port).unwrap(),
            ("127.0.0.1".to_owned(), 4840)
        );

        let with_path = EndpointUri::parse("opcua://plc.local:4841/opcua").unwrap();
        assert_eq!(
            parse_opcua_endpoint(&with_path).unwrap(),
            ("plc.local".to_owned(), 4841)
        );

        let default_port = EndpointUri::parse("opcua://plc.local").unwrap();
        assert_eq!(
            parse_opcua_endpoint(&default_port).unwrap(),
            ("plc.local".to_owned(), DEFAULT_OPCUA_PORT)
        );

        let ipv6 = EndpointUri::parse("opcua://[::1]:4842/server").unwrap();
        assert_eq!(
            parse_opcua_endpoint(&ipv6).unwrap(),
            ("::1".to_owned(), 4842)
        );

        let ipv6_default = EndpointUri::parse("opcua://[::1]").unwrap();
        assert_eq!(
            parse_opcua_endpoint(&ipv6_default).unwrap(),
            ("::1".to_owned(), DEFAULT_OPCUA_PORT)
        );

        let wrong_scheme = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        assert!(matches!(
            parse_opcua_endpoint(&wrong_scheme),
            Err(GateError::UnsupportedProtocol { .. })
        ));

        for bad in [
            "opcua://:4840",
            "opcua://host:0",
            "opcua://host:abc",
            "opcua://user@host:4840",
            "opcua://[::1",
            "opcua://[]",
            "opcua://::1:4840",
            "opcua:///onlypath",
        ] {
            let uri = EndpointUri::parse(bad).unwrap();
            assert!(matches!(
                parse_opcua_endpoint(&uri),
                Err(GateError::InvalidEndpointUri { .. })
            ));
        }
    }

    #[test]
    fn auth_debug_redacts_password() {
        let auth = OpcuaAuth::UsernamePassword {
            username: "operator".to_owned(),
            password: "super-secret-password".to_owned(),
        };
        let rendered = format!("{auth:?}");
        assert!(rendered.contains("operator"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("super-secret-password"));
    }
}
