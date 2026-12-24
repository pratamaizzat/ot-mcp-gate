//! Pure-Rust UA-TCP binary session client implementing [`OtConnector`].

use std::fmt;
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::codec::{ByteCursor, DataValue, UaNodeId, Variant, codec_err};
use super::protocol::{
    AckMessage, CreateSessionResponse, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT, FrameHeader,
    HEADER_LEN, HelloMessage, MAX_MESSAGE_SIZE, MessageType, NODE_ACTIVATE_SESSION_REQUEST,
    NODE_ACTIVATE_SESSION_RESPONSE, NODE_ANONYMOUS_IDENTITY_TOKEN,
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

/// Parses an `opc.tcp://` or `opcua://` [`EndpointUri`] into `(host, port)`.
///
/// Supports IPv4, hostnames, bracketed IPv6 literals (such as `[::1]:4840`),
/// and optional trailing paths (such as `/opcua`). Defaults the port to `4840`
/// when omitted.
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] for non-OPC-UA schemes, or
/// [`GateError::InvalidEndpointUri`] for malformed authorities or invalid ports.
pub fn parse_opcua_endpoint(endpoint: &EndpointUri) -> Result<(String, u16), GateError> {
    parse_opcua_endpoint_parts(endpoint).map(|(host, port, _wire_url)| (host, port))
}

/// Normalizes an OPC-UA [`EndpointUri`] to the standard `opc.tcp://` wire URI.
///
/// Preserves the host, optional port, and optional path or trailing slash while
/// rewriting `opcua://` to `opc.tcp://` for UA-TCP `HEL` and `CreateSession`.
///
/// # Errors
///
/// Returns [`GateError::UnsupportedProtocol`] for non-OPC-UA schemes, or
/// [`GateError::InvalidEndpointUri`] for malformed authorities or invalid ports.
pub fn opcua_wire_endpoint_url(endpoint: &EndpointUri) -> Result<String, GateError> {
    parse_opcua_endpoint_parts(endpoint).map(|(_host, _port, wire_url)| wire_url)
}

fn parse_opcua_endpoint_parts(endpoint: &EndpointUri) -> Result<(String, u16, String), GateError> {
    if endpoint.scheme() != ProtocolScheme::Opcua {
        return Err(GateError::UnsupportedProtocol {
            scheme: endpoint.scheme().as_str().to_owned(),
        });
    }
    let raw = endpoint.as_str();
    let Some(rest) = raw
        .strip_prefix("opc.tcp://")
        .or_else(|| raw.strip_prefix("opcua://"))
    else {
        return Err(GateError::InvalidEndpointUri {
            reason: format!("endpoint `{raw}` is missing `opc.tcp://` or `opcua://` prefix"),
        });
    };
    let authority = match rest.split_once('/') {
        Some((host_port, _path)) => host_port,
        None => rest,
    };
    validate_opcua_authority(raw, authority)?;
    let wire_url = format!("opc.tcp://{rest}");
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
        return Ok((ipv6_host.to_owned(), port, wire_url));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("OPC-UA endpoint `{raw}` has a malformed host:port"),
            });
        }
        return Ok((host.to_owned(), parse_port(raw, port_str)?, wire_url));
    }
    Ok((authority.to_owned(), DEFAULT_OPCUA_PORT, wire_url))
}

fn validate_opcua_authority(raw: &str, authority: &str) -> Result<(), GateError> {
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
    Ok(())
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
            let (host, port, wire_url) = parse_opcua_endpoint_parts(endpoint)?;
            let node_id = UaNodeId::parse(node)?;
            let timeout = self.config.request_timeout;
            tokio::time::timeout(
                timeout,
                self.execute_read(&host, port, &wire_url, &node_id, expected_type),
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
            let (host, port, wire_url) = parse_opcua_endpoint_parts(endpoint)?;
            let node_id = UaNodeId::parse(node)?;
            let timeout = self.config.request_timeout;
            tokio::time::timeout(
                timeout,
                self.execute_write(&host, port, &wire_url, &node_id, value),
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
    let _read_body = stream
        .read_exact(&mut body)
        .await
        .map_err(|err| codec_err(format!("OPC-UA frame body read failed: {err}")))?;
    if header.msg_type == MessageType::Err {
        return Err(decode_err_frame(&body));
    }
    Ok((header, body))
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_OPCUA_PORT, OpcuaAuth, opcua_wire_endpoint_url, parse_opcua_endpoint};
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;

    #[test]
    fn parse_opcua_endpoint_variants_and_rejections() {
        for (raw, expected_host, expected_port, expected_wire) in [
            (
                "opcua://127.0.0.1:4840",
                "127.0.0.1",
                4840,
                "opc.tcp://127.0.0.1:4840",
            ),
            (
                "opc.tcp://127.0.0.1:4840",
                "127.0.0.1",
                4840,
                "opc.tcp://127.0.0.1:4840",
            ),
            (
                "opcua://localhost:4840/",
                "localhost",
                4840,
                "opc.tcp://localhost:4840/",
            ),
            (
                "opcua://plc.local:4841/opcua",
                "plc.local",
                4841,
                "opc.tcp://plc.local:4841/opcua",
            ),
            (
                "opc.tcp://plc.local:4841/opcua",
                "plc.local",
                4841,
                "opc.tcp://plc.local:4841/opcua",
            ),
            (
                "opcua://plc.local",
                "plc.local",
                DEFAULT_OPCUA_PORT,
                "opc.tcp://plc.local",
            ),
            (
                "opc.tcp://plc.local",
                "plc.local",
                DEFAULT_OPCUA_PORT,
                "opc.tcp://plc.local",
            ),
            (
                "opcua://[::1]:4842/server",
                "::1",
                4842,
                "opc.tcp://[::1]:4842/server",
            ),
            (
                "opc.tcp://[::1]:4842/server",
                "::1",
                4842,
                "opc.tcp://[::1]:4842/server",
            ),
            (
                "opcua://[::1]",
                "::1",
                DEFAULT_OPCUA_PORT,
                "opc.tcp://[::1]",
            ),
        ] {
            let uri = EndpointUri::parse(raw).unwrap();
            assert_eq!(
                parse_opcua_endpoint(&uri).unwrap(),
                (expected_host.to_owned(), expected_port)
            );
            assert_eq!(opcua_wire_endpoint_url(&uri).unwrap(), expected_wire);
        }

        let wrong_scheme = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        assert!(matches!(
            parse_opcua_endpoint(&wrong_scheme),
            Err(GateError::UnsupportedProtocol { .. })
        ));
        assert!(matches!(
            opcua_wire_endpoint_url(&wrong_scheme),
            Err(GateError::UnsupportedProtocol { .. })
        ));

        for bad in [
            "opcua://:4840",
            "opc.tcp://:4840",
            "opcua://host:0",
            "opcua://host:abc",
            "opcua://user@host:4840",
            "opcua://[::1",
            "opcua://[]",
            "opcua://::1:4840",
            "opcua:///onlypath",
            "opc.tcp:///onlypath",
        ] {
            let uri = EndpointUri::parse(bad).unwrap();
            assert!(matches!(
                parse_opcua_endpoint(&uri),
                Err(GateError::InvalidEndpointUri { .. })
            ));
            assert!(matches!(
                opcua_wire_endpoint_url(&uri),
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

        for bad_auth in ["", "u@h", "host name", "host\x07"] {
            assert!(matches!(
                super::validate_opcua_authority("opcua://raw", bad_auth),
                Err(GateError::InvalidEndpointUri { reason }) if reason.contains("invalid host authority")
            ));
        }
        assert!(matches!(
            super::parse_port("opcua://host:", ""),
            Err(GateError::InvalidEndpointUri { reason }) if reason.contains("has invalid port")
        ));

        let connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_millis(2500),
            auth: OpcuaAuth::Anonymous,
        });
        assert_eq!(connector.timeout_ms(), 2500);
    }

    async fn loopback_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ((server, _), client) =
            tokio::try_join!(listener.accept(), tokio::net::TcpStream::connect(addr)).unwrap();
        (client, server)
    }

    async fn read_frame_timed(stream: &mut tokio::net::TcpStream) -> (super::FrameHeader, Vec<u8>) {
        tokio::time::timeout(std::time::Duration::from_secs(1), super::read_frame(stream))
            .await
            .expect("timed out reading UA-TCP frame")
            .unwrap()
    }

    #[tokio::test]
    async fn handshake_opn_and_read_frame_validate_headers() {
        use tokio::io::AsyncWriteExt;

        let (mut err_c, mut err_s) = loopback_pair().await;
        let err_frame = crate::opcua::protocol::encode_err_frame(
            crate::opcua::codec::StatusCode::BAD_NODE_ID_UNKNOWN,
            Some("boom"),
        )
        .unwrap();
        err_s.write_all(&err_frame).await.unwrap();
        let err = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            super::read_frame(&mut err_c),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(err.to_string().contains("boom"));

        let (mut hel_c, mut hel_s) = loopback_pair().await;
        let hel_task = tokio::spawn(async move {
            let (hdr, _body) = read_frame_timed(&mut hel_s).await;
            assert_eq!(hdr.msg_type, super::MessageType::Hel);
            let bad = crate::opcua::protocol::encode_frame(super::MessageType::Msg, &[]).unwrap();
            hel_s.write_all(&bad).await.unwrap();
        });
        let hel_err = super::handshake_hel_ack(&mut hel_c, "opc.tcp://127.0.0.1:4840")
            .await
            .unwrap_err();
        assert!(hel_err.to_string().contains("expected UA-TCP ACK frame"));
        hel_task.await.unwrap();

        let (mut bad_opn_c, mut bad_opn_s) = loopback_pair().await;
        let bad_opn_task = tokio::spawn(async move {
            let (hdr, _body) = read_frame_timed(&mut bad_opn_s).await;
            assert_eq!(hdr.msg_type, super::MessageType::Opn);
            let bad = crate::opcua::protocol::encode_frame(super::MessageType::Ack, &[]).unwrap();
            bad_opn_s.write_all(&bad).await.unwrap();
        });
        let opn_type_err = super::open_secure_channel(&mut bad_opn_c, 1000)
            .await
            .unwrap_err();
        assert!(
            opn_type_err
                .to_string()
                .contains("expected UA-TCP OPN response")
        );
        bad_opn_task.await.unwrap();

        let (mut svc_c, mut svc_s) = loopback_pair().await;
        let svc_task = tokio::spawn(async move {
            let _req = read_frame_timed(&mut svc_s).await;
            let bad = super::encode_opn_frame(77, 1, 1, 999, &[]).unwrap();
            svc_s.write_all(&bad).await.unwrap();
        });
        let opn_svc_err = super::open_secure_channel(&mut svc_c, 1000)
            .await
            .unwrap_err();
        assert!(
            opn_svc_err
                .to_string()
                .contains("unexpected OPN response NodeId")
        );
        svc_task.await.unwrap();

        let (mut ok_c, mut ok_s) = loopback_pair().await;
        let ok_task = tokio::spawn(async move {
            let (hdr, body) = read_frame_timed(&mut ok_s).await;
            assert_eq!(hdr.msg_type, super::MessageType::Opn);
            let (_ch, svc, _off) = super::decode_opn_prefix(&body).unwrap();
            assert_eq!(svc, super::NODE_OPEN_SECURE_CHANNEL_REQUEST);
            let resp = super::OpenSecureChannelResponse {
                response_header: super::super::protocol::ResponseHeader::ok(1),
                server_protocol_version: 0,
                channel_id: 77,
                token_id: 88,
                created_at: 0,
                revised_lifetime: 300_000,
                server_nonce: None,
            }
            .encode()
            .unwrap();
            let frame =
                super::encode_opn_frame(77, 1, 1, super::NODE_OPEN_SECURE_CHANNEL_RESPONSE, &resp)
                    .unwrap();
            ok_s.write_all(&frame).await.unwrap();
        });
        assert_eq!(
            super::open_secure_channel(&mut ok_c, 1000).await.unwrap(),
            (77, 88)
        );
        ok_task.await.unwrap();
    }

    #[tokio::test]
    async fn session_alloc_ids_and_exchange_msg_reject_mismatches() {
        use tokio::io::AsyncWriteExt;

        let (client, mut server) = loopback_pair().await;
        let mut sess = super::OpcuaSession {
            stream: client,
            channel_id: 77,
            token_id: 88,
            auth_token: super::UaNodeId::numeric(0, 0),
            next_seq: 2,
            next_req_id: 2,
            timeout_ms: 1000,
        };
        assert_eq!(sess.alloc_ids(), (2, 2));
        assert_eq!(sess.alloc_ids(), (3, 3));

        for (reply_frame, expected_substr) in [
            (
                crate::opcua::protocol::encode_frame(super::MessageType::Ack, &[]).unwrap(),
                "expected UA-TCP MSG response",
            ),
            (
                super::encode_symmetric_frame(
                    super::MessageType::Msg,
                    super::SymmetricHeader {
                        channel_id: 99,
                        token_id: 88,
                        sequence_number: 4,
                        request_id: 4,
                    },
                    634,
                    &[],
                )
                .unwrap(),
                "channel/token ID mismatch",
            ),
            (
                super::encode_symmetric_frame(
                    super::MessageType::Msg,
                    super::SymmetricHeader {
                        channel_id: 77,
                        token_id: 99,
                        sequence_number: 5,
                        request_id: 5,
                    },
                    634,
                    &[],
                )
                .unwrap(),
                "channel/token ID mismatch",
            ),
            (
                super::encode_symmetric_frame(
                    super::MessageType::Msg,
                    super::SymmetricHeader {
                        channel_id: 77,
                        token_id: 88,
                        sequence_number: 6,
                        request_id: 999,
                    },
                    634,
                    &[],
                )
                .unwrap(),
                "request_id mismatch",
            ),
            (
                super::encode_symmetric_frame(
                    super::MessageType::Msg,
                    super::SymmetricHeader {
                        channel_id: 77,
                        token_id: 88,
                        sequence_number: 8,
                        request_id: 8,
                    },
                    999,
                    &[],
                )
                .unwrap(),
                "unexpected OPC-UA response NodeId",
            ),
        ] {
            let reply_task = tokio::spawn(async move {
                let _req = read_frame_timed(&mut server).await;
                server.write_all(&reply_frame).await.unwrap();
                server
            });
            let mismatch_err = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                sess.exchange_msg(631, 634, &[]),
            )
            .await
            .expect("timed out awaiting exchange_msg error")
            .unwrap_err();
            assert!(
                mismatch_err.to_string().contains(expected_substr),
                "expected `{expected_substr}`, got {mismatch_err:?}"
            );
            server = reply_task.await.unwrap();
        }
    }

    async fn write_sym_msg(
        stream: &mut tokio::net::TcpStream,
        header: super::SymmetricHeader,
        node_id: u32,
        payload: &[u8],
    ) {
        use tokio::io::AsyncWriteExt;

        let frame =
            super::encode_symmetric_frame(super::MessageType::Msg, header, node_id, payload)
                .unwrap();
        stream.write_all(&frame).await.unwrap();
    }

    async fn mock_serve_hel_and_opn(stream: &mut tokio::net::TcpStream) -> String {
        use super::super::protocol::{
            AckMessage, HelloMessage, NODE_OPEN_SECURE_CHANNEL_REQUEST,
            NODE_OPEN_SECURE_CHANNEL_RESPONSE, OpenSecureChannelResponse, ResponseHeader,
        };
        use tokio::io::AsyncWriteExt;

        let (hel_hdr, hel_body) = read_frame_timed(stream).await;
        assert_eq!(hel_hdr.msg_type, super::MessageType::Hel);
        let hel = HelloMessage::decode_body(&hel_body).unwrap();
        assert!(
            hel.endpoint_url.starts_with("opc.tcp://"),
            "HEL endpoint_url must use opc.tcp://, got {}",
            hel.endpoint_url
        );
        let ack = AckMessage {
            protocol_version: 0,
            receive_buffer_size: 65_536,
            send_buffer_size: 65_536,
            max_message_size: 65_536,
            max_chunk_count: 1,
        }
        .encode_frame()
        .unwrap();
        stream.write_all(&ack).await.unwrap();

        let (opn_hdr, opn_body) = read_frame_timed(stream).await;
        assert_eq!(opn_hdr.msg_type, super::MessageType::Opn);
        let (_, opn_svc, _) = super::decode_opn_prefix(&opn_body).unwrap();
        assert_eq!(opn_svc, NODE_OPEN_SECURE_CHANNEL_REQUEST);
        let opn_resp = OpenSecureChannelResponse {
            response_header: ResponseHeader::ok(1),
            server_protocol_version: 0,
            channel_id: 77,
            token_id: 88,
            created_at: 0,
            revised_lifetime: 300_000,
            server_nonce: None,
        }
        .encode()
        .unwrap();
        stream
            .write_all(
                &super::encode_opn_frame(77, 1, 1, NODE_OPEN_SECURE_CHANNEL_RESPONSE, &opn_resp)
                    .unwrap(),
            )
            .await
            .unwrap();
        hel.endpoint_url
    }

    async fn mock_serve_handshake_and_session(stream: &mut tokio::net::TcpStream) {
        use super::super::codec::UaNodeId;
        use super::super::protocol::{
            CreateSessionResponse, NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE,
            NODE_CREATE_SESSION_REQUEST, NODE_CREATE_SESSION_RESPONSE, ResponseHeader,
            decode_activate_session_identity, encode_activate_session_response,
        };

        let hel_endpoint_url = mock_serve_hel_and_opn(stream).await;

        let (_, cs_body) = read_frame_timed(stream).await;
        let (cs_ch, cs_tok, cs_seq_num, cs_req_id, cs_svc, cs_off) =
            super::decode_symmetric_prefix(&cs_body).unwrap();
        assert_eq!(
            (cs_ch, cs_tok, cs_svc),
            (77, 88, NODE_CREATE_SESSION_REQUEST)
        );
        let (_cs_hdr, cs_endpoint_url) =
            super::super::protocol::decode_create_session_endpoint_url(
                &mut super::ByteCursor::new(&cs_body[cs_off..]),
            )
            .unwrap();
        assert_eq!(cs_endpoint_url.as_deref(), Some(hel_endpoint_url.as_str()));
        let cs_resp = CreateSessionResponse {
            response_header: ResponseHeader::ok(2),
            session_id: UaNodeId::numeric(1, 10),
            authentication_token: UaNodeId::numeric(1, 20),
            revised_session_timeout: 60_000.0,
        }
        .encode()
        .unwrap();
        write_sym_msg(
            stream,
            super::SymmetricHeader {
                channel_id: cs_ch,
                token_id: cs_tok,
                sequence_number: cs_seq_num,
                request_id: cs_req_id,
            },
            NODE_CREATE_SESSION_RESPONSE,
            &cs_resp,
        )
        .await;

        let (_, act_body) = read_frame_timed(stream).await;
        let (act_ch, act_tok, act_seq_num, act_req_id, act_svc, act_off) =
            super::decode_symmetric_prefix(&act_body).unwrap();
        assert_eq!(
            (act_ch, act_tok, act_svc),
            (77, 88, NODE_ACTIVATE_SESSION_REQUEST)
        );
        let (act_hdr, _ident) =
            decode_activate_session_identity(&mut super::ByteCursor::new(&act_body[act_off..]))
                .unwrap();
        assert_eq!(act_hdr.authentication_token, UaNodeId::numeric(1, 20));
        let act_resp = encode_activate_session_response(&ResponseHeader::ok(3)).unwrap();
        write_sym_msg(
            stream,
            super::SymmetricHeader {
                channel_id: act_ch,
                token_id: act_tok,
                sequence_number: act_seq_num,
                request_id: act_req_id,
            },
            NODE_ACTIVATE_SESSION_RESPONSE,
            &act_resp,
        )
        .await;
    }

    async fn mock_serve_operation_and_close(
        stream: &mut tokio::net::TcpStream,
        step: usize,
        recorded_writes: &mut Vec<super::super::codec::DataValue>,
    ) {
        use super::super::codec::{DataValue, StatusCode, Variant};
        use super::super::protocol::{
            NODE_CLOSE_SECURE_CHANNEL_REQUEST, NODE_CLOSE_SESSION_REQUEST,
            NODE_CLOSE_SESSION_RESPONSE, NODE_READ_REQUEST, NODE_READ_RESPONSE, NODE_WRITE_REQUEST,
            NODE_WRITE_RESPONSE, ResponseHeader, decode_read_request, decode_write_request,
            encode_close_session_response, encode_read_response, encode_write_response,
        };

        let (_, op_body) = read_frame_timed(stream).await;
        let (op_ch, op_tok, op_seq_num, op_req_id, op_svc, op_off) =
            super::decode_symmetric_prefix(&op_body).unwrap();
        let op_sym = super::SymmetricHeader {
            channel_id: op_ch,
            token_id: op_tok,
            sequence_number: op_seq_num,
            request_id: op_req_id,
        };
        if step <= 2 {
            assert_eq!(op_svc, NODE_READ_REQUEST);
            let (_rh, items) =
                decode_read_request(&mut super::ByteCursor::new(&op_body[op_off..])).unwrap();
            assert_eq!(items.len(), 1);
            let dv = DataValue {
                value: Some(Variant::Double(if step == 2 { 9.5 } else { 42.5 })),
                status: Some(if step == 2 {
                    StatusCode::BAD_NODE_ID_UNKNOWN
                } else {
                    StatusCode::GOOD
                }),
                source_timestamp: None,
                source_picoseconds: None,
                server_timestamp: None,
                server_picoseconds: None,
            };
            let resp = encode_read_response(&ResponseHeader::ok(4), &[dv]).unwrap();
            write_sym_msg(stream, op_sym, NODE_READ_RESPONSE, &resp).await;
        } else {
            assert!(step == 3 || step == 4);
            assert_eq!(op_svc, NODE_WRITE_REQUEST);
            let (_wh, items) =
                decode_write_request(&mut super::ByteCursor::new(&op_body[op_off..])).unwrap();
            assert_eq!(items.len(), 1);
            recorded_writes.push(items[0].value.clone());
            let code = if step == 3 {
                StatusCode::GOOD
            } else {
                StatusCode::BAD_NODE_ID_UNKNOWN
            };
            let resp = encode_write_response(&ResponseHeader::ok(4), &[code]).unwrap();
            write_sym_msg(stream, op_sym, NODE_WRITE_RESPONSE, &resp).await;
        }

        let (close_hdr, close_body) = read_frame_timed(stream).await;
        assert_eq!(close_hdr.msg_type, super::MessageType::Msg);
        let (c_ch, c_tok, c_seq_num, c_req_id, c_svc, _) =
            super::decode_symmetric_prefix(&close_body).unwrap();
        assert_eq!(c_svc, NODE_CLOSE_SESSION_REQUEST);
        let close_resp = encode_close_session_response(&ResponseHeader::ok(5)).unwrap();
        write_sym_msg(
            stream,
            super::SymmetricHeader {
                channel_id: c_ch,
                token_id: c_tok,
                sequence_number: c_seq_num,
                request_id: c_req_id,
            },
            NODE_CLOSE_SESSION_RESPONSE,
            &close_resp,
        )
        .await;

        let (chan_close_hdr, chan_close_body) = read_frame_timed(stream).await;
        assert_eq!(chan_close_hdr.msg_type, super::MessageType::Clo);
        let (_, _, _, _, chan_close_svc, _) =
            super::decode_symmetric_prefix(&chan_close_body).unwrap();
        assert_eq!(chan_close_svc, NODE_CLOSE_SECURE_CHANNEL_REQUEST);
    }

    #[tokio::test]
    async fn connector_read_write_session_lifecycle_and_status_checks() {
        use super::super::codec::{DataValue, Variant};
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();

        let server = tokio::spawn(async move {
            let mut recorded_writes: Vec<DataValue> = Vec::new();
            let mut saw_close_frames = 0_usize;
            for step in 0..5_usize {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                mock_serve_handshake_and_session(&mut stream).await;
                mock_serve_operation_and_close(&mut stream, step, &mut recorded_writes).await;
                saw_close_frames = saw_close_frames.saturating_add(1);
            }
            (recorded_writes, saw_close_frames)
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::Anonymous,
        });
        let user_connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::UsernamePassword {
                username: "op".to_owned(),
                password: "pw".to_owned(),
            },
        });

        let ok_read = connector
            .read(&uri, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(ok_read, TagValue::float64(42.5).unwrap());

        let mismatch = user_connector
            .read(&uri, "ns=2;s=Temp", DataType::Bool)
            .await
            .unwrap_err();
        assert!(matches!(mismatch, GateError::TypeMismatch { .. }));

        let bad_status_read = connector
            .read(&uri, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap_err();
        assert!(bad_status_read.to_string().contains("failed with status"));

        connector
            .write(&uri, "ns=2;s=Temp", &TagValue::float64(55.0).unwrap())
            .await
            .unwrap();

        let bad_status_write = connector
            .write(&uri, "ns=2;s=Temp", &TagValue::float64(66.0).unwrap())
            .await
            .unwrap_err();
        assert!(bad_status_write.to_string().contains("failed with status"));

        let (recorded_writes, saw_close_frames) = server.await.unwrap();
        assert_eq!(saw_close_frames, 5);
        assert_eq!(recorded_writes.len(), 2);
        assert_eq!(recorded_writes[0].value, Some(Variant::Double(55.0)));
        assert_eq!(recorded_writes[1].value, Some(Variant::Double(66.0)));
    }
}
