//! UA-TCP framing and UA Binary service message codecs.

use std::time::{SystemTime, UNIX_EPOCH};

use ot_mcp_gate_core::domain::error::GateError;

use super::codec::{
    ByteCursor, ByteWriter, DataValue, LocalizedText, MAX_ARRAY_LEN, MAX_STRING_BYTES,
    QualifiedName, StatusCode, UaNodeId, codec_err,
};

/// Maximum permitted UA-TCP message size (4 MiB), validated before allocation.
pub const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

/// UA-TCP protocol version (`0`).
pub const PROTOCOL_VERSION: u32 = 0;

/// OPC-UA `SecurityPolicy#None` URI.
pub const SECURITY_POLICY_NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

/// Fixed UA-TCP frame header byte length.
pub const HEADER_LEN: usize = 8;

/// Default UA-TCP send and receive buffer size advertised during `HEL`.
pub const DEFAULT_BUFFER_SIZE: u32 = 65_536;

/// Default maximum chunk count advertised during `HEL`.
pub const DEFAULT_MAX_CHUNK_COUNT: u32 = 64;

/// Final chunk marker (`'F'`).
pub const CHUNK_FINAL: u8 = b'F';

/// Intermediate chunk marker (`'C'`).
pub const CHUNK_INTERMEDIATE: u8 = b'C';

/// Abort chunk marker (`'A'`).
pub const CHUNK_ABORT: u8 = b'A';

/// Standard OPC-UA binary encoding `NodeId` for `ServiceFault`.
pub const NODE_SERVICE_FAULT: u32 = 397;

/// Standard OPC-UA binary encoding `NodeId` for `GetEndpointsRequest`.
pub const NODE_GET_ENDPOINTS_REQUEST: u32 = 428;

/// Standard OPC-UA binary encoding `NodeId` for `GetEndpointsResponse`.
pub const NODE_GET_ENDPOINTS_RESPONSE: u32 = 431;

/// Standard OPC-UA binary encoding `NodeId` for `OpenSecureChannelRequest`.
pub const NODE_OPEN_SECURE_CHANNEL_REQUEST: u32 = 446;

/// Standard OPC-UA binary encoding `NodeId` for `OpenSecureChannelResponse`.
pub const NODE_OPEN_SECURE_CHANNEL_RESPONSE: u32 = 449;

/// Standard OPC-UA binary encoding `NodeId` for `CloseSecureChannelRequest`.
pub const NODE_CLOSE_SECURE_CHANNEL_REQUEST: u32 = 452;

/// Standard OPC-UA binary encoding `NodeId` for `CreateSessionRequest`.
pub const NODE_CREATE_SESSION_REQUEST: u32 = 461;

/// Standard OPC-UA binary encoding `NodeId` for `CreateSessionResponse`.
pub const NODE_CREATE_SESSION_RESPONSE: u32 = 464;

/// Standard OPC-UA binary encoding `NodeId` for `ActivateSessionRequest`.
pub const NODE_ACTIVATE_SESSION_REQUEST: u32 = 467;

/// Standard OPC-UA binary encoding `NodeId` for `ActivateSessionResponse`.
pub const NODE_ACTIVATE_SESSION_RESPONSE: u32 = 470;

/// Standard OPC-UA binary encoding `NodeId` for `CloseSessionRequest`.
pub const NODE_CLOSE_SESSION_REQUEST: u32 = 473;

/// Standard OPC-UA binary encoding `NodeId` for `CloseSessionResponse`.
pub const NODE_CLOSE_SESSION_RESPONSE: u32 = 476;

/// Standard OPC-UA binary encoding `NodeId` for `ReadRequest`.
pub const NODE_READ_REQUEST: u32 = 631;

/// Standard OPC-UA binary encoding `NodeId` for `ReadResponse`.
pub const NODE_READ_RESPONSE: u32 = 634;

/// Standard OPC-UA binary encoding `NodeId` for `WriteRequest`.
pub const NODE_WRITE_REQUEST: u32 = 673;

/// Standard OPC-UA binary encoding `NodeId` for `WriteResponse`.
pub const NODE_WRITE_RESPONSE: u32 = 676;

/// Standard OPC-UA binary encoding `NodeId` for `AnonymousIdentityToken`.
pub const NODE_ANONYMOUS_IDENTITY_TOKEN: u32 = 321;

/// Standard OPC-UA binary encoding `NodeId` for `UserNameIdentityToken`.
pub const NODE_USERNAME_IDENTITY_TOKEN: u32 = 324;

/// Standard OPC-UA binary encoding `NodeId` for `X509IdentityToken`.
pub const NODE_X509_IDENTITY_TOKEN: u32 = 327;

/// Standard OPC-UA numeric `NodeId` (`ns=0;i=2255`) for `Server_NamespaceArray`.
pub const NODE_SERVER_NAMESPACE_ARRAY: u32 = 2255;

/// Standard OPC-UA `Value` attribute identifier.
pub const ATTRIBUTE_ID_VALUE: u32 = 13;

/// Standard OPC-UA `DataType` attribute identifier.
pub const ATTRIBUTE_ID_DATA_TYPE: u32 = 14;

/// Standard OPC-UA `TimestampsToReturn::Both` discriminant.
pub const TIMESTAMPS_TO_RETURN_BOTH: u32 = 2;

/// Standard OPC-UA `ApplicationType::Client` discriminant.
pub const APPLICATION_TYPE_CLIENT: u32 = 1;

/// Standard OPC-UA `SecurityTokenRequestType::Issue` discriminant.
pub const TOKEN_REQUEST_TYPE_ISSUE: u32 = 0;

/// Standard OPC-UA `SecurityTokenRequestType::Renew` discriminant.
pub const TOKEN_REQUEST_TYPE_RENEW: u32 = 1;

/// Standard OPC-UA `MessageSecurityMode::None` discriminant.
pub const SECURITY_MODE_NONE: u32 = 1;

const FILETIME_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
const TICKS_PER_SEC: u64 = 10_000_000;
const NANOS_PER_TICK: u64 = 100;
const DEFAULT_TRANSPORT_PROFILE_URI: &str =
    "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary";

const EXTENSION_BODY_NONE: u8 = 0x00;
const EXTENSION_BODY_BYTE_STRING: u8 = 0x01;
const EXTENSION_BODY_XML_STRING: u8 = 0x02;

const MAX_DIAGNOSTIC_DEPTH: u8 = 8;

/// Supported 3-byte UA-TCP message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    /// Client connection handshake (`HEL`).
    Hel,
    /// Server handshake acknowledgement (`ACK`).
    Ack,
    /// Server fatal transport error (`ERR`).
    Err,
    /// Asymmetric open secure channel message (`OPN`).
    Opn,
    /// Symmetric service message (`MSG`).
    Msg,
    /// Secure channel close message (`CLO`).
    Clo,
}

impl MessageType {
    /// Returns the 3-byte ASCII wire tag.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 3] {
        match self {
            Self::Hel => *b"HEL",
            Self::Ack => *b"ACK",
            Self::Err => *b"ERR",
            Self::Opn => *b"OPN",
            Self::Msg => *b"MSG",
            Self::Clo => *b"CLO",
        }
    }

    /// Parses a 3-byte ASCII wire tag strictly, rejecting unknown types.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unrecognized message types.
    pub fn parse(bytes: [u8; 3]) -> Result<Self, GateError> {
        match &bytes {
            b"HEL" => Ok(Self::Hel),
            b"ACK" => Ok(Self::Ack),
            b"ERR" => Ok(Self::Err),
            b"OPN" => Ok(Self::Opn),
            b"MSG" => Ok(Self::Msg),
            b"CLO" => Ok(Self::Clo),
            other => Err(codec_err(format!("unknown UA-TCP message type {other:?}"))),
        }
    }
}

/// Decoded 8-byte UA-TCP frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// 3-byte message type tag.
    pub msg_type: MessageType,
    /// Single-byte chunk type (`b'F'` for final chunk).
    pub chunk_type: u8,
    /// Total frame size in bytes including this 8-byte header.
    pub message_size: u32,
}

impl FrameHeader {
    /// Serializes this frame header to its 8-byte wire representation.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let tag = self.msg_type.as_bytes();
        let size = self.message_size.to_le_bytes();
        [
            tag[0],
            tag[1],
            tag[2],
            self.chunk_type,
            size[0],
            size[1],
            size[2],
            size[3],
        ]
    }

    /// Decodes and validates an 8-byte UA-TCP header before body allocation.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unknown message types,
    /// unsupported chunk types, sizes below [`HEADER_LEN`], or sizes exceeding
    /// [`MAX_MESSAGE_SIZE`].
    pub fn decode(bytes: [u8; HEADER_LEN]) -> Result<Self, GateError> {
        let msg_type = MessageType::parse([bytes[0], bytes[1], bytes[2]])?;
        let chunk_type = bytes[3];
        if !matches!(chunk_type, CHUNK_FINAL | CHUNK_INTERMEDIATE | CHUNK_ABORT) {
            return Err(codec_err(format!(
                "unsupported UA-TCP chunk type 0x{chunk_type:02X}"
            )));
        }
        let message_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let size_usize = usize::try_from(message_size)
            .map_err(|err| codec_err(format!("UA-TCP message_size overflows usize: {err}")))?;
        if size_usize < HEADER_LEN {
            return Err(codec_err(format!(
                "UA-TCP message_size {message_size} is smaller than header size {HEADER_LEN}"
            )));
        }
        if size_usize > MAX_MESSAGE_SIZE {
            return Err(codec_err(format!(
                "UA-TCP message_size {message_size} exceeds maximum {MAX_MESSAGE_SIZE}"
            )));
        }
        Ok(Self {
            msg_type,
            chunk_type,
            message_size,
        })
    }

    /// Returns the validated payload body length excluding the 8-byte header.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if `message_size` is invalid.
    pub fn body_len(&self) -> Result<usize, GateError> {
        let total = usize::try_from(self.message_size)
            .map_err(|err| codec_err(format!("UA-TCP message_size overflows usize: {err}")))?;
        total
            .checked_sub(HEADER_LEN)
            .ok_or_else(|| codec_err("UA-TCP message_size is smaller than header size"))
    }
}

/// Frames a body payload with a validated 8-byte UA-TCP header.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if total frame size exceeds
/// [`MAX_MESSAGE_SIZE`] or overflows `u32`.
pub fn encode_frame(msg_type: MessageType, body: &[u8]) -> Result<Vec<u8>, GateError> {
    let total = HEADER_LEN
        .checked_add(body.len())
        .ok_or_else(|| codec_err("UA-TCP frame length overflow"))?;
    if total > MAX_MESSAGE_SIZE {
        return Err(codec_err(format!(
            "outgoing UA-TCP frame size {total} exceeds maximum {MAX_MESSAGE_SIZE}"
        )));
    }
    let message_size = u32::try_from(total)
        .map_err(|err| codec_err(format!("UA-TCP frame length overflows u32: {err}")))?;
    let header = FrameHeader {
        msg_type,
        chunk_type: CHUNK_FINAL,
        message_size,
    };
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(body);
    Ok(out)
}

/// `HEL` handshake message body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloMessage {
    /// Protocol version (`0`).
    pub protocol_version: u32,
    /// Client receive buffer size in bytes.
    pub receive_buffer_size: u32,
    /// Client send buffer size in bytes.
    pub send_buffer_size: u32,
    /// Maximum message size accepted by the client.
    pub max_message_size: u32,
    /// Maximum chunk count accepted by the client.
    pub max_chunk_count: u32,
    /// Target OPC-UA endpoint URI.
    pub endpoint_url: String,
}

impl HelloMessage {
    /// Encodes a `HEL` frame ready to write to a TCP stream.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding or framing fails.
    pub fn encode_frame(&self) -> Result<Vec<u8>, GateError> {
        let mut writer = ByteWriter::with_capacity(64);
        writer.write_u32(self.protocol_version);
        writer.write_u32(self.receive_buffer_size);
        writer.write_u32(self.send_buffer_size);
        writer.write_u32(self.max_message_size);
        writer.write_u32(self.max_chunk_count);
        writer.write_ua_string(Some(self.endpoint_url.as_str()))?;
        encode_frame(MessageType::Hel, writer.as_slice())
    }

    /// Decodes a `HEL` message body.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or missing endpoint URI.
    pub fn decode_body(body: &[u8]) -> Result<Self, GateError> {
        let mut cursor = ByteCursor::new(body);
        let protocol_version = cursor.read_u32()?;
        let receive_buffer_size = cursor.read_u32()?;
        let send_buffer_size = cursor.read_u32()?;
        let max_message_size = cursor.read_u32()?;
        let max_chunk_count = cursor.read_u32()?;
        let endpoint_url = cursor
            .read_ua_string(MAX_STRING_BYTES)?
            .ok_or_else(|| codec_err("UA-TCP HEL message missing endpoint_url"))?;
        Ok(Self {
            protocol_version,
            receive_buffer_size,
            send_buffer_size,
            max_message_size,
            max_chunk_count,
            endpoint_url,
        })
    }
}

/// `ACK` handshake acknowledgement message body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckMessage {
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Server receive buffer size in bytes.
    pub receive_buffer_size: u32,
    /// Server send buffer size in bytes.
    pub send_buffer_size: u32,
    /// Negotiated maximum message size.
    pub max_message_size: u32,
    /// Negotiated maximum chunk count.
    pub max_chunk_count: u32,
}

impl AckMessage {
    /// Encodes an `ACK` frame.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if framing fails.
    pub fn encode_frame(&self) -> Result<Vec<u8>, GateError> {
        let mut writer = ByteWriter::with_capacity(20);
        writer.write_u32(self.protocol_version);
        writer.write_u32(self.receive_buffer_size);
        writer.write_u32(self.send_buffer_size);
        writer.write_u32(self.max_message_size);
        writer.write_u32(self.max_chunk_count);
        encode_frame(MessageType::Ack, writer.as_slice())
    }

    /// Decodes an `ACK` message body.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation.
    pub fn decode_body(body: &[u8]) -> Result<Self, GateError> {
        let mut cursor = ByteCursor::new(body);
        Ok(Self {
            protocol_version: cursor.read_u32()?,
            receive_buffer_size: cursor.read_u32()?,
            send_buffer_size: cursor.read_u32()?,
            max_message_size: cursor.read_u32()?,
            max_chunk_count: cursor.read_u32()?,
        })
    }
}

/// Encodes a UA-TCP `ERR` frame carrying a status code and optional reason string.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding or framing fails.
pub fn encode_err_frame(error: StatusCode, reason: Option<&str>) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(32);
    writer.write_status_code(error);
    writer.write_ua_string(reason)?;
    encode_frame(MessageType::Err, writer.as_slice())
}

/// Decodes a UA-TCP `ERR` message body into [`GateError::ConnectorError`].
#[must_use]
pub fn decode_err_frame(body: &[u8]) -> GateError {
    let mut cursor = ByteCursor::new(body);
    let Ok(code) = cursor.read_status_code() else {
        return codec_err("OPC-UA server returned truncated ERR frame");
    };
    let reason = cursor.read_ua_string(MAX_STRING_BYTES).unwrap_or(None);
    match reason {
        Some(text) if !text.is_empty() => codec_err(format!("OPC-UA ERR {code}: {text}")),
        Some(_) | None => codec_err(format!("OPC-UA ERR {code}")),
    }
}

/// Common OPC-UA `RequestHeader` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    /// Session authentication token (`ns=0;i=0` before session creation).
    pub authentication_token: UaNodeId,
    /// Client request timestamp (100ns ticks since 1601-01-01 UTC).
    pub timestamp: i64,
    /// Client-assigned request handle.
    pub request_handle: u32,
    /// Bitmask of requested diagnostics (`0` for none).
    pub return_diagnostics: u32,
    /// Optional audit entry identifier.
    pub audit_entry_id: Option<String>,
    /// Client timeout hint in milliseconds.
    pub timeout_hint: u32,
}

/// Converts a duration since [`UNIX_EPOCH`] into Windows FILETIME 100-nanosecond ticks.
#[must_use]
pub fn duration_to_opcua_filetime(duration: std::time::Duration) -> i64 {
    let unix_secs = duration.as_secs();
    let subsec_ticks = u64::from(duration.subsec_nanos()) / NANOS_PER_TICK;
    let total_ticks = unix_secs
        .saturating_add(FILETIME_UNIX_EPOCH_SECS)
        .saturating_mul(TICKS_PER_SEC)
        .saturating_add(subsec_ticks);
    i64::try_from(total_ticks).unwrap_or(i64::MAX)
}

/// Returns the current UTC time in Windows FILETIME 100-nanosecond ticks since `1601-01-01T00:00:00Z`.
#[must_use]
pub fn opcua_utc_now_filetime() -> i64 {
    let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        return 0;
    };
    duration_to_opcua_filetime(duration)
}

impl RequestHeader {
    /// Builds a `RequestHeader` with current UTC FILETIME timestamp and empty audit ID.
    #[must_use]
    pub fn new(authentication_token: UaNodeId, request_handle: u32, timeout_ms: u32) -> Self {
        Self {
            authentication_token,
            timestamp: opcua_utc_now_filetime(),
            request_handle,
            return_diagnostics: 0,
            audit_entry_id: None,
            timeout_hint: timeout_ms,
        }
    }

    /// Attaches an operator/trace `auditEntryId` to this `RequestHeader`.
    #[must_use]
    pub fn with_audit_entry_id(mut self, audit_entry_id: String) -> Self {
        self.audit_entry_id = Some(audit_entry_id);
        self
    }

    /// Encodes this request header in UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if any field fails to encode.
    pub fn encode(&self, writer: &mut ByteWriter) -> Result<(), GateError> {
        writer.write_node_id(&self.authentication_token)?;
        writer.write_i64(self.timestamp);
        writer.write_u32(self.request_handle);
        writer.write_u32(self.return_diagnostics);
        writer.write_ua_string(self.audit_entry_id.as_deref())?;
        writer.write_u32(self.timeout_hint);
        write_empty_extension_object(writer)
    }

    /// Decodes a `RequestHeader` from UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on malformed or truncated data.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let authentication_token = cursor.read_node_id()?;
        let timestamp = cursor.read_i64()?;
        let request_handle = cursor.read_u32()?;
        let return_diagnostics = cursor.read_u32()?;
        let audit_entry_id = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let timeout_hint = cursor.read_u32()?;
        let _additional = read_extension_object(cursor)?;
        Ok(Self {
            authentication_token,
            timestamp,
            request_handle,
            return_diagnostics,
            audit_entry_id,
            timeout_hint,
        })
    }
}

/// Common OPC-UA `ResponseHeader` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHeader {
    /// Server response timestamp.
    pub timestamp: i64,
    /// Echoed client request handle.
    pub request_handle: u32,
    /// Overall service execution status code.
    pub service_result: StatusCode,
}

impl ResponseHeader {
    /// Creates a successful `ResponseHeader` echoing `request_handle`.
    #[must_use]
    pub const fn ok(request_handle: u32) -> Self {
        Self {
            timestamp: 0,
            request_handle,
            service_result: StatusCode::GOOD,
        }
    }

    /// Encodes this response header with empty diagnostics, string table, and additional header.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding fails.
    pub fn encode(&self, writer: &mut ByteWriter) -> Result<(), GateError> {
        writer.write_i64(self.timestamp);
        writer.write_u32(self.request_handle);
        writer.write_status_code(self.service_result);
        writer.write_u8(0);
        writer.write_i32(0);
        write_empty_extension_object(writer)
    }

    /// Decodes a `ResponseHeader`, validating diagnostics, string table, and additional header.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on malformed or truncated payloads.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let timestamp = cursor.read_i64()?;
        let request_handle = cursor.read_u32()?;
        let service_result = cursor.read_status_code()?;
        skip_diagnostic_info(cursor, 0)?;
        let string_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
        for _ in 0..string_count {
            let _entry = cursor.read_ua_string(MAX_STRING_BYTES)?;
        }
        let _additional = read_extension_object(cursor)?;
        Ok(Self {
            timestamp,
            request_handle,
            service_result,
        })
    }

    /// Fails closed when `service_result` is not `Good`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] containing the failing status code.
    pub fn verify_service_result(&self) -> Result<(), GateError> {
        if self.service_result.is_good() {
            Ok(())
        } else {
            Err(codec_err(format!(
                "OPC-UA service failed with status {}",
                self.service_result
            )))
        }
    }
}

/// Decoded OPC-UA `ExtensionObject` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionObject {
    /// Binary encoding type `NodeId`.
    pub type_id: UaNodeId,
    /// Optional binary body bytes (`encoding == 0x01`).
    pub body: Option<Vec<u8>>,
}

/// Encodes an empty `ExtensionObject` (`ns=0;i=0`, encoding `0x00`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if the `NodeId` fails to encode.
pub fn write_empty_extension_object(writer: &mut ByteWriter) -> Result<(), GateError> {
    writer.write_node_id(&UaNodeId::numeric(0, 0))?;
    writer.write_u8(EXTENSION_BODY_NONE);
    Ok(())
}

/// Encodes a binary-body `ExtensionObject` (encoding `0x01`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if the `NodeId` or body length fails to encode.
pub fn write_binary_extension_object(
    writer: &mut ByteWriter,
    type_id: &UaNodeId,
    body: &[u8],
) -> Result<(), GateError> {
    writer.write_node_id(type_id)?;
    writer.write_u8(EXTENSION_BODY_BYTE_STRING);
    writer.write_ua_byte_string(Some(body))
}

/// Decodes an `ExtensionObject`, rejecting unknown encoding bytes.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on unknown encoding flags or truncation.
pub fn read_extension_object(cursor: &mut ByteCursor<'_>) -> Result<ExtensionObject, GateError> {
    let type_id = cursor.read_expanded_node_id()?;
    let encoding = cursor.read_u8()?;
    let body = match encoding {
        EXTENSION_BODY_NONE => None,
        EXTENSION_BODY_BYTE_STRING => cursor.read_ua_byte_string(MAX_STRING_BYTES)?,
        EXTENSION_BODY_XML_STRING => cursor
            .read_ua_string(MAX_STRING_BYTES)?
            .map(String::into_bytes),
        other => {
            return Err(codec_err(format!(
                "unsupported OPC-UA ExtensionObject encoding 0x{other:02X}"
            )));
        }
    };
    Ok(ExtensionObject { type_id, body })
}

fn skip_diagnostic_info(cursor: &mut ByteCursor<'_>, depth: u8) -> Result<(), GateError> {
    if depth > MAX_DIAGNOSTIC_DEPTH {
        return Err(codec_err("OPC-UA DiagnosticInfo nesting depth exceeded"));
    }
    let mask = cursor.read_u8()?;
    if (mask & 0x80) != 0 {
        return Err(codec_err(format!(
            "unknown OPC-UA DiagnosticInfo mask 0x{mask:02X}"
        )));
    }
    if (mask & 0x01) != 0 {
        let _symbolic_id = cursor.read_i32()?;
    }
    if (mask & 0x02) != 0 {
        let _namespace_uri = cursor.read_i32()?;
    }
    if (mask & 0x04) != 0 {
        let _localized_text = cursor.read_i32()?;
    }
    if (mask & 0x08) != 0 {
        let _locale = cursor.read_i32()?;
    }
    if (mask & 0x10) != 0 {
        let _additional_info = cursor.read_ua_string(MAX_STRING_BYTES)?;
    }
    if (mask & 0x20) != 0 {
        let _inner_status = cursor.read_status_code()?;
    }
    if (mask & 0x40) != 0 {
        skip_diagnostic_info(cursor, depth.saturating_add(1))?;
    }
    Ok(())
}

/// Encodes an asymmetric `OPN` frame carrying a `SecurityPolicy::None` service payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding or framing fails.
pub fn encode_opn_frame(
    channel_id: u32,
    sequence_number: u32,
    request_id: u32,
    service_node_id: u32,
    service_body: &[u8],
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(service_body.len().saturating_add(96));
    writer.write_u32(channel_id);
    writer.write_ua_string(Some(SECURITY_POLICY_NONE))?;
    writer.write_ua_byte_string(None)?;
    writer.write_ua_byte_string(None)?;
    writer.write_u32(sequence_number);
    writer.write_u32(request_id);
    writer.write_node_id(&UaNodeId::numeric(0, service_node_id))?;
    writer.write_bytes(service_body);
    encode_frame(MessageType::Opn, writer.as_slice())
}

/// Symmetric security and sequence header for `MSG` and `CLO` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymmetricHeader {
    /// Secure channel identifier.
    pub channel_id: u32,
    /// Security token identifier.
    pub token_id: u32,
    /// Monotonic chunk sequence number.
    pub sequence_number: u32,
    /// Request identifier echoed in the matching response.
    pub request_id: u32,
}

/// Encodes a symmetric `MSG` or `CLO` frame carrying a service payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding or framing fails.
pub fn encode_symmetric_frame(
    msg_type: MessageType,
    header: SymmetricHeader,
    service_node_id: u32,
    service_body: &[u8],
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(service_body.len().saturating_add(32));
    writer.write_u32(header.channel_id);
    writer.write_u32(header.token_id);
    writer.write_u32(header.sequence_number);
    writer.write_u32(header.request_id);
    writer.write_node_id(&UaNodeId::numeric(0, service_node_id))?;
    writer.write_bytes(service_body);
    encode_frame(msg_type, writer.as_slice())
}

/// Decodes the header prefix of an `OPN` frame body and returns `(channel_id, service_node_id, rest_offset)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if the security policy is not
/// [`SECURITY_POLICY_NONE`] or the frame is truncated.
pub fn decode_opn_prefix(body: &[u8]) -> Result<(u32, u32, usize), GateError> {
    let mut cursor = ByteCursor::new(body);
    let channel_id = cursor.read_u32()?;
    let policy = cursor.read_ua_string(MAX_STRING_BYTES)?;
    if policy.as_deref() != Some(SECURITY_POLICY_NONE) {
        return Err(codec_err(format!(
            "unsupported OPC-UA security policy: {policy:?}"
        )));
    }
    let _sender_cert = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let _thumbprint = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let _sequence_number = cursor.read_u32()?;
    let _request_id = cursor.read_u32()?;
    let service_id = expect_numeric_zero_node(&cursor.read_node_id()?)?;
    Ok((channel_id, service_id, cursor.position()))
}

/// Decodes the header prefix of a symmetric `MSG`/`CLO` frame body.
///
/// Returns `(channel_id, token_id, sequence_number, request_id, service_node_id, rest_offset)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or unexpected service `NodeId`.
pub fn decode_symmetric_prefix(body: &[u8]) -> Result<(u32, u32, u32, u32, u32, usize), GateError> {
    let mut cursor = ByteCursor::new(body);
    let channel_id = cursor.read_u32()?;
    let token_id = cursor.read_u32()?;
    let sequence_number = cursor.read_u32()?;
    let request_id = cursor.read_u32()?;
    let service_id = expect_numeric_zero_node(&cursor.read_node_id()?)?;
    Ok((
        channel_id,
        token_id,
        sequence_number,
        request_id,
        service_id,
        cursor.position(),
    ))
}

fn expect_numeric_zero_node(node_id: &UaNodeId) -> Result<u32, GateError> {
    match node_id {
        UaNodeId::Numeric {
            namespace: 0,
            identifier,
        } => Ok(*identifier),
        other @ (UaNodeId::Numeric { .. }
        | UaNodeId::String { .. }
        | UaNodeId::Guid { .. }
        | UaNodeId::ByteString { .. }) => Err(codec_err(format!(
            "expected namespace-0 numeric service NodeId, got {other}"
        ))),
    }
}

/// Decodes an OPC-UA `ServiceFault` (`NodeId = 397`) response payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if the response header cannot be decoded.
pub fn decode_service_fault(cursor: &mut ByteCursor<'_>) -> Result<ResponseHeader, GateError> {
    ResponseHeader::decode(cursor)
}

/// Encodes an OPC-UA `ServiceFault` (`NodeId = 397`) response payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_service_fault(header: &ResponseHeader) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(32);
    header.encode(&mut writer)?;
    Ok(writer.into_bytes())
}

/// OPC-UA `SignatureData` structure.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignatureData {
    /// Signature algorithm URI (`Option<String>`).
    pub algorithm: Option<String>,
    /// Raw signature bytes (`Option<Vec<u8>>`).
    pub signature: Option<Vec<u8>>,
}

impl SignatureData {
    /// Encodes `SignatureData` in UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding fails.
    pub fn encode(&self, writer: &mut ByteWriter) -> Result<(), GateError> {
        writer.write_ua_string(self.algorithm.as_deref())?;
        writer.write_ua_byte_string(self.signature.as_deref())
    }

    /// Decodes `SignatureData` from UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or oversized fields.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let algorithm = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let signature = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        Ok(Self {
            algorithm,
            signature,
        })
    }
}

/// OPC-UA `UserTokenType` enumeration (`Part 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserTokenType {
    /// Anonymous token (`0`).
    Anonymous,
    /// Username/password token (`1`).
    UserName,
    /// X.509 certificate token (`2`).
    Certificate,
    /// WS-Security / JWT issued token (`3`).
    IssuedToken,
}

impl UserTokenType {
    /// Returns the wire `u32` discriminant.
    #[must_use]
    pub const fn wire_value(self) -> u32 {
        match self {
            Self::Anonymous => 0,
            Self::UserName => 1,
            Self::Certificate => 2,
            Self::IssuedToken => 3,
        }
    }

    /// Parses a wire `u32` discriminant.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] for unknown token type codes.
    pub fn from_wire_value(value: u32) -> Result<Self, GateError> {
        match value {
            0 => Ok(Self::Anonymous),
            1 => Ok(Self::UserName),
            2 => Ok(Self::Certificate),
            3 => Ok(Self::IssuedToken),
            other => Err(codec_err(format!("unknown OPC-UA UserTokenType {other}"))),
        }
    }
}

/// OPC-UA `UserTokenPolicy` metadata returned in `EndpointDescription`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserTokenPolicy {
    /// Server-assigned `policyId` string.
    pub policy_id: String,
    /// Token category (`Anonymous`, `UserName`, `Certificate`, `IssuedToken`).
    pub token_type: UserTokenType,
    /// Optional override security policy URI for protecting token secrets.
    pub security_policy_uri: Option<String>,
}

impl UserTokenPolicy {
    /// Encodes a `UserTokenPolicy` in UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding fails.
    pub fn encode(&self, writer: &mut ByteWriter) -> Result<(), GateError> {
        writer.write_ua_string(Some(self.policy_id.as_str()))?;
        writer.write_u32(self.token_type.wire_value());
        writer.write_ua_string(None)?;
        writer.write_ua_string(None)?;
        writer.write_ua_string(self.security_policy_uri.as_deref())
    }

    /// Decodes a `UserTokenPolicy` from UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or unknown token type.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let policy_id = cursor.read_ua_string(MAX_STRING_BYTES)?.unwrap_or_default();
        let token_type = UserTokenType::from_wire_value(cursor.read_u32()?)?;
        let _issued_token_type = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let _issuer_endpoint_url = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let security_policy_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
        Ok(Self {
            policy_id,
            token_type,
            security_policy_uri,
        })
    }
}

/// OPC-UA `EndpointDescription` metadata returned by `GetEndpoints` and `CreateSession`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointDescription {
    /// Endpoint URI (e.g., `opc.tcp://host:4840`).
    pub endpoint_url: String,
    /// Server application instance X.509 DER certificate bytes.
    pub server_certificate: Option<Vec<u8>>,
    /// Wire `MessageSecurityMode` (`1 = None`, `2 = Sign`, `3 = SignAndEncrypt`).
    pub security_mode: u32,
    /// `SecurityPolicy` URI supported by this endpoint.
    pub security_policy_uri: String,
    /// Supported user identity token policies on this endpoint.
    pub user_identity_tokens: Vec<UserTokenPolicy>,
}

impl EndpointDescription {
    /// Encodes an `EndpointDescription` in UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding or array conversion fails.
    pub fn encode(&self, writer: &mut ByteWriter) -> Result<(), GateError> {
        writer.write_ua_string(Some(self.endpoint_url.as_str()))?;
        writer.write_ua_string(Some("urn:ot-mcp-gate:server"))?;
        writer.write_ua_string(Some("urn:ot-mcp-gate:product"))?;
        writer.write_localized_text(&LocalizedText {
            locale: None,
            text: Some("ot-mcp-gate".to_owned()),
        })?;
        writer.write_u32(0);
        writer.write_ua_string(None)?;
        writer.write_ua_string(None)?;
        writer.write_i32(0);
        writer.write_ua_byte_string(self.server_certificate.as_deref())?;
        writer.write_u32(self.security_mode);
        writer.write_ua_string(Some(self.security_policy_uri.as_str()))?;
        let token_count = i32::try_from(self.user_identity_tokens.len())
            .map_err(|err| codec_err(format!("UserTokenPolicy count overflows i32: {err}")))?;
        writer.write_i32(token_count);
        for token in &self.user_identity_tokens {
            token.encode(writer)?;
        }
        writer.write_ua_string(Some(DEFAULT_TRANSPORT_PROFILE_URI))?;
        writer.write_u8(1);
        Ok(())
    }

    /// Decodes an `EndpointDescription` from UA Binary format.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let endpoint_url = cursor.read_ua_string(MAX_STRING_BYTES)?.unwrap_or_default();
        skip_application_description(cursor)?;
        let server_certificate = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        let security_mode = cursor.read_u32()?;
        let security_policy_uri = cursor.read_ua_string(MAX_STRING_BYTES)?.unwrap_or_default();
        let token_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
        let mut user_identity_tokens = Vec::with_capacity(token_count);
        for _ in 0..token_count {
            user_identity_tokens.push(UserTokenPolicy::decode(cursor)?);
        }
        let _transport_profile_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let _security_level = cursor.read_u8()?;
        Ok(Self {
            endpoint_url,
            server_certificate,
            security_mode,
            security_policy_uri,
            user_identity_tokens,
        })
    }
}

fn skip_application_description(cursor: &mut ByteCursor<'_>) -> Result<(), GateError> {
    let _app_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let _prod_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let _app_name = cursor.read_localized_text()?;
    let _app_type = cursor.read_u32()?;
    let _gateway_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let _disc_prof_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let disc_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..disc_count {
        let _url = cursor.read_ua_string(MAX_STRING_BYTES)?;
    }
    Ok(())
}

/// Decoded OPC-UA `AsymmetricAlgorithmSecurityHeader` preceding `OPN` bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsymmetricSecurityHeader {
    /// Secure channel identifier (`0` on client initial `OPN` Issue).
    pub channel_id: u32,
    /// `SecurityPolicy` URI for this channel.
    pub security_policy_uri: String,
    /// Sender X.509 DER certificate (`None` when `SecurityPolicy::None`).
    pub sender_certificate: Option<Vec<u8>>,
    /// 20-byte SHA-1 receiver certificate thumbprint (`None` when `SecurityPolicy::None`).
    pub receiver_cert_thumbprint: Option<Vec<u8>>,
}

impl AsymmetricSecurityHeader {
    /// Serializes `channel_id` and `AsymmetricAlgorithmSecurityHeader` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if any field overflows limits.
    pub fn encode(&self) -> Result<Vec<u8>, GateError> {
        let mut writer = ByteWriter::with_capacity(128);
        writer.write_u32(self.channel_id);
        writer.write_ua_string(Some(self.security_policy_uri.as_str()))?;
        writer.write_ua_byte_string(self.sender_certificate.as_deref())?;
        writer.write_ua_byte_string(self.receiver_cert_thumbprint.as_deref())?;
        Ok(writer.into_bytes())
    }

    /// Decodes an `AsymmetricSecurityHeader` from an `OPN` body and returns `(header, offset)`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or missing `securityPolicyUri`.
    pub fn decode_with_offset(opn_body: &[u8]) -> Result<(Self, usize), GateError> {
        let mut cursor = ByteCursor::new(opn_body);
        let channel_id = cursor.read_u32()?;
        let security_policy_uri = cursor
            .read_ua_string(MAX_STRING_BYTES)?
            .ok_or_else(|| codec_err("OPN missing SecurityPolicyUri"))?;
        let sender_certificate = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        let receiver_cert_thumbprint = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        Ok((
            Self {
                channel_id,
                security_policy_uri,
                sender_certificate,
                receiver_cert_thumbprint,
            },
            cursor.position(),
        ))
    }
}

/// Parameters for `OpenSecureChannelRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSecureChannelParams<'a> {
    /// `0` = Issue, `1` = Renew.
    pub request_type: u32,
    /// `1` = None, `2` = Sign, `3` = `SignAndEncrypt`.
    pub security_mode: u32,
    /// Optional client random nonce bytes.
    pub client_nonce: Option<&'a [u8]>,
    /// Requested token lifetime in milliseconds.
    pub requested_lifetime_ms: u32,
}

/// Decoded `OpenSecureChannelRequest` fields for server/test inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedOpenSecureChannelRequest {
    /// Decoded request header.
    pub header: RequestHeader,
    /// `0` = Issue, `1` = Renew.
    pub request_type: u32,
    /// Wire `MessageSecurityMode`.
    pub security_mode: u32,
    /// Optional client nonce bytes.
    pub client_nonce: Option<Vec<u8>>,
    /// Requested channel token lifetime in milliseconds.
    pub requested_lifetime_ms: u32,
}

/// Encodes an `OpenSecureChannelRequest` payload with explicit security parameters.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if header or nonce encoding fails.
pub fn encode_open_secure_channel_request_with_params(
    request_header: &RequestHeader,
    params: &OpenSecureChannelParams<'_>,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(96);
    request_header.encode(&mut writer)?;
    writer.write_u32(PROTOCOL_VERSION);
    writer.write_u32(params.request_type);
    writer.write_u32(params.security_mode);
    writer.write_ua_byte_string(params.client_nonce)?;
    writer.write_u32(params.requested_lifetime_ms);
    Ok(writer.into_bytes())
}

/// Encodes an `OpenSecureChannelRequest` payload (`SecurityPolicy::None`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if header encoding fails.
pub fn encode_open_secure_channel_request(
    request_header: &RequestHeader,
    requested_lifetime_ms: u32,
) -> Result<Vec<u8>, GateError> {
    encode_open_secure_channel_request_with_params(
        request_header,
        &OpenSecureChannelParams {
            request_type: TOKEN_REQUEST_TYPE_ISSUE,
            security_mode: SECURITY_MODE_NONE,
            client_nonce: None,
            requested_lifetime_ms,
        },
    )
}

/// Decodes an `OpenSecureChannelRequest` payload (used by tests and mock servers).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_open_secure_channel_request(
    cursor: &mut ByteCursor<'_>,
) -> Result<DecodedOpenSecureChannelRequest, GateError> {
    let header = RequestHeader::decode(cursor)?;
    let _protocol_version = cursor.read_u32()?;
    let request_type = cursor.read_u32()?;
    let security_mode = cursor.read_u32()?;
    let client_nonce = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let requested_lifetime_ms = cursor.read_u32()?;
    Ok(DecodedOpenSecureChannelRequest {
        header,
        request_type,
        security_mode,
        client_nonce,
        requested_lifetime_ms,
    })
}

/// Encodes a `GetEndpointsRequest` payload (`NodeId = 428`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_get_endpoints_request(
    request_header: &RequestHeader,
    endpoint_url: &str,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(96);
    request_header.encode(&mut writer)?;
    writer.write_ua_string(Some(endpoint_url))?;
    writer.write_i32(0);
    writer.write_i32(0);
    Ok(writer.into_bytes())
}

/// Decodes a `GetEndpointsRequest` payload into `(RequestHeader, endpoint_url)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed arrays.
pub fn decode_get_endpoints_request(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, Option<String>), GateError> {
    let header = RequestHeader::decode(cursor)?;
    let endpoint_url = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let locale_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..locale_count {
        let _loc = cursor.read_ua_string(MAX_STRING_BYTES)?;
    }
    let profile_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..profile_count {
        let _prof = cursor.read_ua_string(MAX_STRING_BYTES)?;
    }
    Ok((header, endpoint_url))
}

/// Encodes a `GetEndpointsResponse` payload (`NodeId = 431`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_get_endpoints_response(
    response_header: &ResponseHeader,
    endpoints: &[EndpointDescription],
) -> Result<Vec<u8>, GateError> {
    let count = i32::try_from(endpoints.len())
        .map_err(|err| codec_err(format!("EndpointDescription count overflows i32: {err}")))?;
    let mut writer = ByteWriter::with_capacity(256);
    response_header.encode(&mut writer)?;
    writer.write_i32(count);
    for ep in endpoints {
        ep.encode(&mut writer)?;
    }
    Ok(writer.into_bytes())
}

/// Decodes a `GetEndpointsResponse` payload into `(ResponseHeader, Vec<EndpointDescription>)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed endpoint records.
pub fn decode_get_endpoints_response(
    cursor: &mut ByteCursor<'_>,
) -> Result<(ResponseHeader, Vec<EndpointDescription>), GateError> {
    let response_header = ResponseHeader::decode(cursor)?;
    let count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    let mut endpoints = Vec::with_capacity(count);
    for _ in 0..count {
        endpoints.push(EndpointDescription::decode(cursor)?);
    }
    Ok((response_header, endpoints))
}

/// Decoded `OpenSecureChannelResponse` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSecureChannelResponse {
    /// Service response header.
    pub response_header: ResponseHeader,
    /// Server protocol version.
    pub server_protocol_version: u32,
    /// Assigned secure channel identifier.
    pub channel_id: u32,
    /// Assigned security token identifier.
    pub token_id: u32,
    /// Token creation timestamp.
    pub created_at: i64,
    /// Revised token lifetime in milliseconds.
    pub revised_lifetime: u32,
    /// Optional server nonce bytes.
    pub server_nonce: Option<Vec<u8>>,
}

impl OpenSecureChannelResponse {
    /// Encodes an `OpenSecureChannelResponse` payload.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, GateError> {
        let mut writer = ByteWriter::with_capacity(64);
        self.response_header.encode(&mut writer)?;
        writer.write_u32(self.server_protocol_version);
        writer.write_u32(self.channel_id);
        writer.write_u32(self.token_id);
        writer.write_i64(self.created_at);
        writer.write_u32(self.revised_lifetime);
        writer.write_ua_byte_string(self.server_nonce.as_deref())?;
        Ok(writer.into_bytes())
    }

    /// Decodes an `OpenSecureChannelResponse` payload.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        Ok(Self {
            response_header: ResponseHeader::decode(cursor)?,
            server_protocol_version: cursor.read_u32()?,
            channel_id: cursor.read_u32()?,
            token_id: cursor.read_u32()?,
            created_at: cursor.read_i64()?,
            revised_lifetime: cursor.read_u32()?,
            server_nonce: cursor.read_ua_byte_string(MAX_STRING_BYTES)?,
        })
    }
}

/// Encodes a `CreateSessionRequest` payload with optional client certificate and nonce.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_create_session_request_secure(
    request_header: &RequestHeader,
    endpoint_url: &str,
    session_name: &str,
    requested_timeout_ms: f64,
    client_nonce: Option<&[u8]>,
    client_certificate: Option<&[u8]>,
) -> Result<Vec<u8>, GateError> {
    let max_resp = u32::try_from(MAX_MESSAGE_SIZE)
        .map_err(|err| codec_err(format!("MAX_MESSAGE_SIZE overflows u32: {err}")))?;
    let mut writer = ByteWriter::with_capacity(256);
    request_header.encode(&mut writer)?;
    writer.write_ua_string(Some("urn:ot-mcp-gate:client"))?;
    writer.write_ua_string(Some("urn:ot-mcp-gate"))?;
    writer.write_localized_text(&LocalizedText {
        locale: None,
        text: Some("ot-mcp-gate".to_owned()),
    })?;
    writer.write_u32(APPLICATION_TYPE_CLIENT);
    writer.write_ua_string(None)?;
    writer.write_ua_string(None)?;
    writer.write_i32(0);
    writer.write_ua_string(None)?;
    writer.write_ua_string(Some(endpoint_url))?;
    writer.write_ua_string(Some(session_name))?;
    writer.write_ua_byte_string(client_nonce)?;
    writer.write_ua_byte_string(client_certificate)?;
    writer.write_f64(requested_timeout_ms);
    writer.write_u32(max_resp);
    Ok(writer.into_bytes())
}

/// Encodes a `CreateSessionRequest` payload (`SecurityPolicy::None`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_create_session_request(
    request_header: &RequestHeader,
    endpoint_url: &str,
    session_name: &str,
    requested_timeout_ms: f64,
) -> Result<Vec<u8>, GateError> {
    encode_create_session_request_secure(
        request_header,
        endpoint_url,
        session_name,
        requested_timeout_ms,
        None,
        None,
    )
}

/// Decodes the `RequestHeader` and `endpointUrl` from a `CreateSessionRequest` payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_create_session_endpoint_url(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, Option<String>), GateError> {
    let header = RequestHeader::decode(cursor)?;
    skip_application_description(cursor)?;
    let _server_uri = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let endpoint_url = cursor.read_ua_string(MAX_STRING_BYTES)?;
    Ok((header, endpoint_url))
}

/// Decoded `CreateSessionRequest` fields for server/test inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCreateSessionRequest {
    /// Decoded request header.
    pub header: RequestHeader,
    /// Client requested endpoint URL.
    pub endpoint_url: Option<String>,
    /// Client nonce bytes.
    pub client_nonce: Option<Vec<u8>>,
    /// Client X.509 DER certificate bytes.
    pub client_certificate: Option<Vec<u8>>,
}

/// Decodes `CreateSessionRequest` fields needed by secure mock servers.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_create_session_request(
    cursor: &mut ByteCursor<'_>,
) -> Result<DecodedCreateSessionRequest, GateError> {
    let (header, endpoint_url) = decode_create_session_endpoint_url(cursor)?;
    let _session_name = cursor.read_ua_string(MAX_STRING_BYTES)?;
    let client_nonce = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let client_certificate = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let _requested_timeout = cursor.read_f64()?;
    let _max_resp = cursor.read_u32()?;
    Ok(DecodedCreateSessionRequest {
        header,
        endpoint_url,
        client_nonce,
        client_certificate,
    })
}

/// Decoded `CreateSessionResponse` fields required by secure and plaintext clients.
#[derive(Debug, Clone, PartialEq)]
pub struct CreateSessionResponse {
    /// Service response header.
    pub response_header: ResponseHeader,
    /// Server-assigned session `NodeId`.
    pub session_id: UaNodeId,
    /// Authentication token to supply on subsequent requests.
    pub authentication_token: UaNodeId,
    /// Revised session timeout in milliseconds.
    pub revised_session_timeout: f64,
    /// Optional server nonce bytes for session signature & password encryption.
    pub server_nonce: Option<Vec<u8>>,
    /// Optional server X.509 DER certificate bytes.
    pub server_certificate: Option<Vec<u8>>,
    /// Endpoint descriptions advertised by the server.
    pub server_endpoints: Vec<EndpointDescription>,
    /// Optional server `SignatureData` over `clientCertificate || clientNonce`.
    pub server_signature: Option<SignatureData>,
}

impl CreateSessionResponse {
    /// Constructs a minimal `CreateSessionResponse` with no optional security fields.
    #[must_use]
    pub const fn minimal(
        response_header: ResponseHeader,
        session_id: UaNodeId,
        authentication_token: UaNodeId,
        revised_session_timeout: f64,
    ) -> Self {
        Self {
            response_header,
            session_id,
            authentication_token,
            revised_session_timeout,
            server_nonce: None,
            server_certificate: None,
            server_endpoints: Vec::new(),
            server_signature: None,
        }
    }

    /// Encodes a `CreateSessionResponse` payload.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if encoding fails.
    pub fn encode(&self) -> Result<Vec<u8>, GateError> {
        let mut writer = ByteWriter::with_capacity(256);
        self.response_header.encode(&mut writer)?;
        writer.write_node_id(&self.session_id)?;
        writer.write_node_id(&self.authentication_token)?;
        writer.write_f64(self.revised_session_timeout);
        writer.write_ua_byte_string(self.server_nonce.as_deref())?;
        writer.write_ua_byte_string(self.server_certificate.as_deref())?;
        let ep_count = i32::try_from(self.server_endpoints.len())
            .map_err(|err| codec_err(format!("serverEndpoints count overflows i32: {err}")))?;
        writer.write_i32(ep_count);
        for ep in &self.server_endpoints {
            ep.encode(&mut writer)?;
        }
        writer.write_i32(0);
        match &self.server_signature {
            Some(sig) => sig.encode(&mut writer)?,
            None => write_empty_signature(&mut writer)?,
        }
        writer.write_u32(
            u32::try_from(MAX_MESSAGE_SIZE)
                .map_err(|err| codec_err(format!("MAX_MESSAGE_SIZE overflows u32: {err}")))?,
        );
        Ok(writer.into_bytes())
    }

    /// Decodes a `CreateSessionResponse` payload.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
    pub fn decode(cursor: &mut ByteCursor<'_>) -> Result<Self, GateError> {
        let response_header = ResponseHeader::decode(cursor)?;
        let session_id = cursor.read_node_id()?;
        let authentication_token = cursor.read_node_id()?;
        let revised_session_timeout = cursor.read_f64()?;
        if cursor.remaining() == 0 {
            return Ok(Self::minimal(
                response_header,
                session_id,
                authentication_token,
                revised_session_timeout,
            ));
        }
        let server_nonce = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        let server_certificate = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        let ep_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
        let mut server_endpoints = Vec::with_capacity(ep_count);
        for _ in 0..ep_count {
            server_endpoints.push(EndpointDescription::decode(cursor)?);
        }
        let soft_cert_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
        for _ in 0..soft_cert_count {
            let _cert_data = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
            let _cert_sig = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
        }
        let sig = SignatureData::decode(cursor)?;
        let server_signature = if sig.algorithm.is_some() || sig.signature.is_some() {
            Some(sig)
        } else {
            None
        };
        if cursor.remaining() >= 4 {
            let _max_req_size = cursor.read_u32()?;
        }
        Ok(Self {
            response_header,
            session_id,
            authentication_token,
            revised_session_timeout,
            server_nonce,
            server_certificate,
            server_endpoints,
            server_signature,
        })
    }
}

/// Encodes an `AnonymousIdentityToken` binary `ExtensionObject` body.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_anonymous_identity_token(policy_id: &str) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(policy_id.len().saturating_add(4));
    writer.write_ua_string(Some(policy_id))?;
    Ok(writer.into_bytes())
}

/// Encodes a `UserNameIdentityToken` binary `ExtensionObject` body.
///
/// Under `SecurityPolicy::None`, the password bytes are transmitted without
/// asymmetric wrapping and `encryption_algorithm` is omitted (`None`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_username_identity_token(
    policy_id: &str,
    username: &str,
    password: &str,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(
        policy_id
            .len()
            .saturating_add(username.len())
            .saturating_add(password.len())
            .saturating_add(16),
    );
    writer.write_ua_string(Some(policy_id))?;
    writer.write_ua_string(Some(username))?;
    writer.write_ua_byte_string(Some(password.as_bytes()))?;
    writer.write_ua_string(None)?;
    Ok(writer.into_bytes())
}

/// Encodes a `UserNameIdentityToken` with an RSA-OAEP encrypted secret and encryption algorithm URI.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_encrypted_username_identity_token(
    policy_id: &str,
    username: &str,
    encrypted_password: &[u8],
    encryption_algorithm_uri: &str,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(
        policy_id
            .len()
            .saturating_add(username.len())
            .saturating_add(encrypted_password.len())
            .saturating_add(encryption_algorithm_uri.len())
            .saturating_add(24),
    );
    writer.write_ua_string(Some(policy_id))?;
    writer.write_ua_string(Some(username))?;
    writer.write_ua_byte_string(Some(encrypted_password))?;
    writer.write_ua_string(Some(encryption_algorithm_uri))?;
    Ok(writer.into_bytes())
}

/// Encodes an `X509IdentityToken` binary `ExtensionObject` body (`NodeId = 327`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_x509_identity_token(policy_id: &str, cert_der: &[u8]) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(
        policy_id
            .len()
            .saturating_add(cert_der.len())
            .saturating_add(16),
    );
    writer.write_ua_string(Some(policy_id))?;
    writer.write_ua_byte_string(Some(cert_der))?;
    Ok(writer.into_bytes())
}

/// Encodes an `ActivateSessionRequest` payload with optional client and user-token signatures.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_activate_session_request_with_signatures(
    request_header: &RequestHeader,
    client_signature: &SignatureData,
    identity_token_type_id: u32,
    identity_token_body: &[u8],
    user_token_signature: &SignatureData,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(identity_token_body.len().saturating_add(256));
    request_header.encode(&mut writer)?;
    client_signature.encode(&mut writer)?;
    writer.write_i32(0);
    writer.write_i32(0);
    write_binary_extension_object(
        &mut writer,
        &UaNodeId::numeric(0, identity_token_type_id),
        identity_token_body,
    )?;
    user_token_signature.encode(&mut writer)?;
    Ok(writer.into_bytes())
}

/// Encodes an `ActivateSessionRequest` payload with empty signatures (`SecurityPolicy::None`).
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_activate_session_request(
    request_header: &RequestHeader,
    identity_token_type_id: u32,
    identity_token_body: &[u8],
) -> Result<Vec<u8>, GateError> {
    let empty_sig = SignatureData::default();
    encode_activate_session_request_with_signatures(
        request_header,
        &empty_sig,
        identity_token_type_id,
        identity_token_body,
        &empty_sig,
    )
}

/// Decodes `RequestHeader`, `clientSignature`, `userIdentityToken`, and `userTokenSignature` from `ActivateSessionRequest`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_activate_session_request_full(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, SignatureData, ExtensionObject, SignatureData), GateError> {
    let header = RequestHeader::decode(cursor)?;
    let client_signature = SignatureData::decode(cursor)?;
    let cert_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..cert_count {
        let _cert = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    }
    let locale_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..locale_count {
        let _locale = cursor.read_ua_string(MAX_STRING_BYTES)?;
    }
    let token = read_extension_object(cursor)?;
    let user_token_signature = SignatureData::decode(cursor)?;
    Ok((header, client_signature, token, user_token_signature))
}

/// Decodes the `ExtensionObject` identity token inside an `ActivateSessionRequest`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_activate_session_identity(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, ExtensionObject), GateError> {
    let (header, _client_sig, token, _token_sig) = decode_activate_session_request_full(cursor)?;
    Ok((header, token))
}

/// Encodes an `ActivateSessionResponse` payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_activate_session_response(
    response_header: &ResponseHeader,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(32);
    response_header.encode(&mut writer)?;
    writer.write_ua_byte_string(None)?;
    writer.write_i32(0);
    writer.write_i32(0);
    Ok(writer.into_bytes())
}

/// Decodes an `ActivateSessionResponse` payload and verifies its `ResponseHeader`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or non-Good status.
pub fn decode_activate_session_response(
    cursor: &mut ByteCursor<'_>,
) -> Result<ResponseHeader, GateError> {
    let response_header = ResponseHeader::decode(cursor)?;
    let _server_nonce = cursor.read_ua_byte_string(MAX_STRING_BYTES)?;
    let result_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..result_count {
        let _status = cursor.read_status_code()?;
    }
    let diag_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..diag_count {
        skip_diagnostic_info(cursor, 0)?;
    }
    Ok(response_header)
}

/// Encodes a `CloseSessionRequest` payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_close_session_request(
    request_header: &RequestHeader,
    delete_subscriptions: bool,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(48);
    request_header.encode(&mut writer)?;
    writer.write_bool(delete_subscriptions);
    Ok(writer.into_bytes())
}

/// Encodes a `CloseSessionResponse` payload.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_close_session_response(
    response_header: &ResponseHeader,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(32);
    response_header.encode(&mut writer)?;
    Ok(writer.into_bytes())
}

/// Single `ReadValueId` item inside a `ReadRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadValueId {
    /// Target node identifier.
    pub node_id: UaNodeId,
    /// Target attribute ID (`13` for `Value`).
    pub attribute_id: u32,
}

/// Encodes a single-node `ReadRequest` payload for the `Value` attribute.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_read_request(
    request_header: &RequestHeader,
    node_id: &UaNodeId,
) -> Result<Vec<u8>, GateError> {
    encode_read_attribute_request(request_header, node_id, ATTRIBUTE_ID_VALUE)
}

/// Encodes a single-node `ReadRequest` payload for the specified OPC-UA `attribute_id`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_read_attribute_request(
    request_header: &RequestHeader,
    node_id: &UaNodeId,
    attribute_id: u32,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(96);
    request_header.encode(&mut writer)?;
    writer.write_f64(0.0);
    writer.write_u32(TIMESTAMPS_TO_RETURN_BOTH);
    writer.write_i32(1);
    writer.write_node_id(node_id)?;
    writer.write_u32(attribute_id);
    writer.write_ua_string(None)?;
    writer.write_qualified_name(&QualifiedName::null())?;
    Ok(writer.into_bytes())
}

/// Decodes a `ReadRequest` payload into `(RequestHeader, Vec<ReadValueId>)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_read_request(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, Vec<ReadValueId>), GateError> {
    let header = RequestHeader::decode(cursor)?;
    let _max_age = cursor.read_f64()?;
    let _timestamps = cursor.read_u32()?;
    let count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let node_id = cursor.read_node_id()?;
        let attribute_id = cursor.read_u32()?;
        let _index_range = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let _data_encoding = cursor.read_qualified_name()?;
        items.push(ReadValueId {
            node_id,
            attribute_id,
        });
    }
    Ok((header, items))
}

/// Encodes a `ReadResponse` payload carrying `results`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_read_response(
    response_header: &ResponseHeader,
    results: &[DataValue],
) -> Result<Vec<u8>, GateError> {
    let count = i32::try_from(results.len())
        .map_err(|err| codec_err(format!("ReadResponse results length overflows i32: {err}")))?;
    let mut writer = ByteWriter::with_capacity(results.len().saturating_mul(24).saturating_add(32));
    response_header.encode(&mut writer)?;
    writer.write_i32(count);
    for value in results {
        writer.write_data_value(value)?;
    }
    writer.write_i32(0);
    Ok(writer.into_bytes())
}

/// Decodes a `ReadResponse` payload into `(ResponseHeader, Vec<DataValue>)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_read_response(
    cursor: &mut ByteCursor<'_>,
) -> Result<(ResponseHeader, Vec<DataValue>), GateError> {
    let response_header = ResponseHeader::decode(cursor)?;
    let count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(cursor.read_data_value()?);
    }
    let diag_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..diag_count {
        skip_diagnostic_info(cursor, 0)?;
    }
    Ok((response_header, results))
}

/// Single `WriteValue` item inside a `WriteRequest`.
#[derive(Debug, Clone, PartialEq)]
pub struct WriteValue {
    /// Target node identifier.
    pub node_id: UaNodeId,
    /// Target attribute ID (`13` for `Value`).
    pub attribute_id: u32,
    /// Encoded value payload.
    pub value: DataValue,
}

/// Encodes a single-node `WriteRequest` payload for the `Value` attribute.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_write_request(
    request_header: &RequestHeader,
    node_id: &UaNodeId,
    value: &DataValue,
) -> Result<Vec<u8>, GateError> {
    let mut writer = ByteWriter::with_capacity(96);
    request_header.encode(&mut writer)?;
    writer.write_i32(1);
    writer.write_node_id(node_id)?;
    writer.write_u32(ATTRIBUTE_ID_VALUE);
    writer.write_ua_string(None)?;
    writer.write_data_value(value)?;
    Ok(writer.into_bytes())
}

/// Decodes a `WriteRequest` payload into `(RequestHeader, Vec<WriteValue>)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_write_request(
    cursor: &mut ByteCursor<'_>,
) -> Result<(RequestHeader, Vec<WriteValue>), GateError> {
    let header = RequestHeader::decode(cursor)?;
    let count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let node_id = cursor.read_node_id()?;
        let attribute_id = cursor.read_u32()?;
        let _index_range = cursor.read_ua_string(MAX_STRING_BYTES)?;
        let value = cursor.read_data_value()?;
        items.push(WriteValue {
            node_id,
            attribute_id,
            value,
        });
    }
    Ok((header, items))
}

/// Encodes a `WriteResponse` payload carrying per-node status codes.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if encoding fails.
pub fn encode_write_response(
    response_header: &ResponseHeader,
    results: &[StatusCode],
) -> Result<Vec<u8>, GateError> {
    let count = i32::try_from(results.len())
        .map_err(|err| codec_err(format!("WriteResponse results length overflows i32: {err}")))?;
    let mut writer = ByteWriter::with_capacity(results.len().saturating_mul(4).saturating_add(32));
    response_header.encode(&mut writer)?;
    writer.write_i32(count);
    for status in results {
        writer.write_status_code(*status);
    }
    writer.write_i32(0);
    Ok(writer.into_bytes())
}

/// Decodes a `WriteResponse` payload into `(ResponseHeader, Vec<StatusCode>)`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on truncation or malformed fields.
pub fn decode_write_response(
    cursor: &mut ByteCursor<'_>,
) -> Result<(ResponseHeader, Vec<StatusCode>), GateError> {
    let response_header = ResponseHeader::decode(cursor)?;
    let count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(cursor.read_status_code()?);
    }
    let diag_count = cursor.read_array_len(MAX_ARRAY_LEN)?;
    for _ in 0..diag_count {
        skip_diagnostic_info(cursor, 0)?;
    }
    Ok((response_header, results))
}

fn write_empty_signature(writer: &mut ByteWriter) -> Result<(), GateError> {
    writer.write_ua_string(None)?;
    writer.write_ua_byte_string(None)
}

#[cfg(test)]
mod tests {
    use super::{
        AckMessage, CHUNK_FINAL, FrameHeader, HEADER_LEN, HelloMessage, MAX_MESSAGE_SIZE,
        MessageType, RequestHeader, ResponseHeader, SymmetricHeader,
        decode_activate_session_identity, decode_activate_session_response, decode_err_frame,
        decode_opn_prefix, decode_read_response, decode_symmetric_prefix, decode_write_response,
        encode_close_session_response, encode_err_frame, encode_frame, encode_opn_frame,
        encode_symmetric_frame, read_extension_object, skip_diagnostic_info,
    };
    use crate::opcua::codec::{ByteCursor, ByteWriter, StatusCode, UaNodeId};
    use ot_mcp_gate_core::domain::error::GateError;

    #[test]
    fn frame_header_validates_bounds_and_types() {
        assert_eq!(MAX_MESSAGE_SIZE, 4_194_304);
        for msg_type in [
            MessageType::Hel,
            MessageType::Ack,
            MessageType::Err,
            MessageType::Opn,
            MessageType::Msg,
            MessageType::Clo,
        ] {
            assert_eq!(MessageType::parse(msg_type.as_bytes()).unwrap(), msg_type);
        }

        let frame = encode_frame(MessageType::Hel, b"hello").unwrap();
        let hdr: [u8; HEADER_LEN] = frame[..HEADER_LEN].try_into().unwrap();
        let decoded = FrameHeader::decode(hdr).unwrap();
        assert_eq!(decoded.msg_type, MessageType::Hel);
        assert_eq!(decoded.chunk_type, CHUNK_FINAL);
        assert_eq!(decoded.body_len().unwrap(), 5);

        let intermediate = FrameHeader::decode([b'M', b'S', b'G', b'C', 8, 0, 0, 0]).unwrap();
        assert_eq!(intermediate.chunk_type, super::CHUNK_INTERMEDIATE);
        let abort = FrameHeader::decode([b'M', b'S', b'G', b'A', 8, 0, 0, 0]).unwrap();
        assert_eq!(abort.chunk_type, super::CHUNK_ABORT);

        let invalid_chunk = [b'M', b'S', b'G', b'X', 8, 0, 0, 0];
        assert!(matches!(
            FrameHeader::decode(invalid_chunk),
            Err(GateError::ConnectorError { .. })
        ));

        let too_small = [b'A', b'C', b'K', b'F', 7, 0, 0, 0];
        assert!(matches!(
            FrameHeader::decode(too_small),
            Err(GateError::ConnectorError { .. })
        ));

        let bad_hdr = FrameHeader {
            msg_type: MessageType::Msg,
            chunk_type: CHUNK_FINAL,
            message_size: 4,
        };
        assert!(matches!(
            bad_hdr.body_len(),
            Err(GateError::ConnectorError { .. })
        ));

        let oversized_bytes = u32::try_from(MAX_MESSAGE_SIZE + 1).unwrap().to_le_bytes();
        let too_large = [
            b'M',
            b'S',
            b'G',
            b'F',
            oversized_bytes[0],
            oversized_bytes[1],
            oversized_bytes[2],
            oversized_bytes[3],
        ];
        assert!(matches!(
            FrameHeader::decode(too_large),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            encode_frame(MessageType::Msg, &vec![0_u8; MAX_MESSAGE_SIZE]),
            Err(GateError::ConnectorError { .. })
        ));

        let bad_type = [b'B', b'A', b'D', b'F', 8, 0, 0, 0];
        assert!(matches!(
            FrameHeader::decode(bad_type),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn err_frame_roundtrips_into_connector_error() {
        let encoded = encode_err_frame(StatusCode::BAD_NODE_ID_UNKNOWN, Some("denied")).unwrap();
        let err = decode_err_frame(&encoded[HEADER_LEN..]);
        assert!(err.to_string().contains("0x80340000"));
        assert!(err.to_string().contains("denied"));

        let no_reason = encode_err_frame(StatusCode::BAD_NODE_ID_UNKNOWN, None).unwrap();
        let err_none = decode_err_frame(&no_reason[HEADER_LEN..]);
        assert!(err_none.to_string().contains("0x80340000"));

        let empty_reason = encode_err_frame(StatusCode::BAD_NODE_ID_UNKNOWN, Some("")).unwrap();
        let err_empty = decode_err_frame(&empty_reason[HEADER_LEN..]);
        assert_eq!(err_empty, err_none);

        let truncated = decode_err_frame(&[1, 2]);
        assert!(truncated.to_string().contains("truncated"));
    }

    #[test]
    fn hello_ack_extension_and_diagnostic_decoders_handle_edge_cases() {
        let hel = HelloMessage {
            protocol_version: 0,
            receive_buffer_size: 65_536,
            send_buffer_size: 65_536,
            max_message_size: 65_536,
            max_chunk_count: 1,
            endpoint_url: "opc.tcp://127.0.0.1:4840".to_owned(),
        };
        let hel_frame = hel.encode_frame().unwrap();
        assert_eq!(
            HelloMessage::decode_body(&hel_frame[HEADER_LEN..]).unwrap(),
            hel
        );

        let mut null_hel = ByteWriter::new();
        for _ in 0..5 {
            null_hel.write_u32(0);
        }
        null_hel.write_ua_string(None).unwrap();
        assert!(matches!(
            HelloMessage::decode_body(null_hel.as_slice()),
            Err(GateError::ConnectorError { .. })
        ));

        let ack = AckMessage {
            protocol_version: 0,
            receive_buffer_size: 65_536,
            send_buffer_size: 65_536,
            max_message_size: 65_536,
            max_chunk_count: 1,
        };
        let ack_frame = ack.encode_frame().unwrap();
        assert_eq!(
            AckMessage::decode_body(&ack_frame[HEADER_LEN..]).unwrap(),
            ack
        );

        let mut ext_xml = ByteWriter::new();
        ext_xml.write_node_id(&UaNodeId::numeric(0, 1)).unwrap();
        ext_xml.write_u8(0x02);
        ext_xml.write_ua_string(Some("<x/>")).unwrap();
        let parsed_xml = read_extension_object(&mut ByteCursor::new(ext_xml.as_slice())).unwrap();
        assert_eq!(parsed_xml.body, Some(b"<x/>".to_vec()));

        let mut ext_expanded = ByteWriter::new();
        ext_expanded.write_u8(0xC0);
        ext_expanded.write_u8(42);
        ext_expanded.write_ua_string(Some("urn:ext")).unwrap();
        ext_expanded.write_u32(3);
        ext_expanded.write_u8(0x01);
        ext_expanded.write_ua_byte_string(Some(b"body")).unwrap();
        let parsed_expanded =
            read_extension_object(&mut ByteCursor::new(ext_expanded.as_slice())).unwrap();
        assert_eq!(parsed_expanded.type_id, UaNodeId::numeric(0, 42));
        assert_eq!(parsed_expanded.body.as_deref(), Some(b"body".as_slice()));

        let mut ext_bad = ByteWriter::new();
        ext_bad.write_node_id(&UaNodeId::numeric(0, 1)).unwrap();
        ext_bad.write_u8(0x09);
        assert!(matches!(
            read_extension_object(&mut ByteCursor::new(ext_bad.as_slice())),
            Err(GateError::ConnectorError { .. })
        ));

        let mut diag_full = ByteWriter::new();
        diag_full.write_u8(0x7F);
        diag_full.write_i32(1);
        diag_full.write_i32(2);
        diag_full.write_i32(3);
        diag_full.write_i32(4);
        diag_full.write_ua_string(Some("info")).unwrap();
        diag_full.write_status_code(StatusCode::GOOD);
        diag_full.write_u8(0x00);
        skip_diagnostic_info(&mut ByteCursor::new(diag_full.as_slice()), 0).unwrap();
        skip_diagnostic_info(&mut ByteCursor::new(&[0x00]), super::MAX_DIAGNOSTIC_DEPTH).unwrap();
        assert!(matches!(
            skip_diagnostic_info(&mut ByteCursor::new(&[0x80]), 0),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            skip_diagnostic_info(&mut ByteCursor::new(&[0x00]), 9),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn service_headers_and_prefixes_validate_inputs() {
        let mut resp_with_table = ByteWriter::new();
        resp_with_table.write_i64(1);
        resp_with_table.write_u32(2);
        resp_with_table.write_status_code(StatusCode::GOOD);
        resp_with_table.write_u8(0x00);
        resp_with_table.write_i32(1);
        resp_with_table.write_ua_string(Some("s")).unwrap();
        resp_with_table
            .write_node_id(&UaNodeId::numeric(0, 0))
            .unwrap();
        resp_with_table.write_u8(0x00);
        let hdr = ResponseHeader::decode(&mut ByteCursor::new(resp_with_table.as_slice())).unwrap();
        assert_eq!(hdr.request_handle, 2);
        hdr.verify_service_result().unwrap();

        let bad_opn = {
            let mut w = ByteWriter::new();
            w.write_u32(1);
            w.write_ua_string(Some("http://invalid/policy")).unwrap();
            w.into_bytes()
        };
        assert!(matches!(
            decode_opn_prefix(&bad_opn),
            Err(GateError::ConnectorError { .. })
        ));

        for bad_node in [
            UaNodeId::String {
                namespace: 2,
                identifier: "bad".to_owned(),
            },
            UaNodeId::guid(0, [1_u8; 16]),
            UaNodeId::byte_string(0, vec![1, 2, 3]),
        ] {
            let mut w = ByteWriter::new();
            w.write_u32(1);
            w.write_u32(2);
            w.write_u32(3);
            w.write_u32(4);
            w.write_node_id(&bad_node).unwrap();
            assert!(matches!(
                decode_symmetric_prefix(&w.into_bytes()),
                Err(GateError::ConnectorError { .. })
            ));
        }
    }

    #[test]
    fn activate_read_write_and_close_frames_encode_and_decode_cleanly() {
        let mut act_req = ByteWriter::new();
        RequestHeader::new(UaNodeId::numeric(0, 0), 1, 100)
            .encode(&mut act_req)
            .unwrap();
        act_req.write_ua_string(None).unwrap();
        act_req.write_ua_byte_string(None).unwrap();
        act_req.write_i32(1);
        act_req.write_ua_byte_string(Some(b"cert")).unwrap();
        act_req.write_i32(1);
        act_req.write_ua_string(Some("en-US")).unwrap();
        act_req.write_node_id(&UaNodeId::numeric(0, 0)).unwrap();
        act_req.write_u8(0x00);
        act_req.write_ua_string(None).unwrap();
        act_req.write_ua_byte_string(None).unwrap();
        let (decoded_act_hdr, decoded_act_token) =
            decode_activate_session_identity(&mut ByteCursor::new(act_req.as_slice())).unwrap();
        assert_eq!(decoded_act_hdr.request_handle, 1);
        assert_eq!(decoded_act_token.type_id, UaNodeId::numeric(0, 0));

        let mut act_resp = ByteWriter::new();
        ResponseHeader::ok(1).encode(&mut act_resp).unwrap();
        act_resp.write_ua_byte_string(None).unwrap();
        act_resp.write_i32(1);
        act_resp.write_status_code(StatusCode::GOOD);
        act_resp.write_i32(1);
        act_resp.write_u8(0x00);
        let hdr =
            decode_activate_session_response(&mut ByteCursor::new(act_resp.as_slice())).unwrap();
        assert_eq!(hdr.request_handle, 1);
        hdr.verify_service_result().unwrap();

        let mut read_resp = ByteWriter::new();
        ResponseHeader::ok(1).encode(&mut read_resp).unwrap();
        read_resp.write_i32(0);
        read_resp.write_i32(1);
        read_resp.write_u8(0x00);
        assert_eq!(
            decode_read_response(&mut ByteCursor::new(read_resp.as_slice()))
                .unwrap()
                .1
                .len(),
            0
        );

        let mut write_resp = ByteWriter::new();
        ResponseHeader::ok(1).encode(&mut write_resp).unwrap();
        write_resp.write_i32(0);
        write_resp.write_i32(1);
        write_resp.write_u8(0x00);
        assert_eq!(
            decode_write_response(&mut ByteCursor::new(write_resp.as_slice()))
                .unwrap()
                .1
                .len(),
            0
        );

        let closed = encode_close_session_response(&ResponseHeader::ok(5)).unwrap();
        let closed_hdr = ResponseHeader::decode(&mut ByteCursor::new(&closed)).unwrap();
        assert_eq!(closed_hdr.request_handle, 5);

        let opn = encode_opn_frame(1, 1, 1, 446, &[]).unwrap();
        let (opn_chan, opn_svc, _) = decode_opn_prefix(&opn[HEADER_LEN..]).unwrap();
        assert_eq!((opn_chan, opn_svc), (1, 446));

        let sym = encode_symmetric_frame(
            MessageType::Msg,
            SymmetricHeader {
                channel_id: 1,
                token_id: 2,
                sequence_number: 3,
                request_id: 4,
            },
            631,
            &[],
        )
        .unwrap();
        let (channel_id, token_id, sequence_number, request_id, service_id, _) =
            decode_symmetric_prefix(&sym[HEADER_LEN..]).unwrap();
        assert_eq!(
            (
                channel_id,
                token_id,
                sequence_number,
                request_id,
                service_id
            ),
            (1, 2, 3, 4, 631)
        );
    }

    #[test]
    fn frame_header_accepts_exact_min_and_max_sizes() {
        assert_eq!(MAX_MESSAGE_SIZE, 4_194_304);
        let exact_min = [b'A', b'C', b'K', b'F', 8, 0, 0, 0];
        assert_eq!(
            FrameHeader::decode(exact_min).unwrap().body_len().unwrap(),
            0
        );

        let exact_max_bytes = u32::try_from(MAX_MESSAGE_SIZE).unwrap().to_le_bytes();
        let exact_max = [
            b'M',
            b'S',
            b'G',
            b'F',
            exact_max_bytes[0],
            exact_max_bytes[1],
            exact_max_bytes[2],
            exact_max_bytes[3],
        ];
        assert_eq!(
            FrameHeader::decode(exact_max).unwrap().body_len().unwrap(),
            MAX_MESSAGE_SIZE - HEADER_LEN
        );
        let max_encoded =
            encode_frame(MessageType::Msg, &vec![0_u8; MAX_MESSAGE_SIZE - HEADER_LEN]).unwrap();
        assert_eq!(max_encoded.len(), MAX_MESSAGE_SIZE);
    }

    #[test]
    fn channel_encoders_and_helpers_roundtrip_all_fields() {
        use super::{
            OpenSecureChannelResponse, encode_open_secure_channel_request,
            write_binary_extension_object, write_empty_signature,
        };

        let failing_hdr = ResponseHeader {
            timestamp: 0,
            request_handle: 9,
            service_result: StatusCode::BAD_NODE_ID_UNKNOWN,
        };
        assert!(matches!(
            failing_hdr.verify_service_result(),
            Err(GateError::ConnectorError { reason }) if reason.contains("0x80340000")
        ));

        let mut ext_w = ByteWriter::new();
        write_binary_extension_object(&mut ext_w, &UaNodeId::numeric(0, 321), b"tok").unwrap();
        let ext_obj = read_extension_object(&mut ByteCursor::new(ext_w.as_slice())).unwrap();
        assert_eq!(ext_obj.type_id, UaNodeId::numeric(0, 321));
        assert_eq!(ext_obj.body.as_deref(), Some(b"tok".as_slice()));

        let mut sig_w = ByteWriter::new();
        write_empty_signature(&mut sig_w).unwrap();
        assert_eq!(sig_w.len(), 8);
        let mut sig_c = ByteCursor::new(sig_w.as_slice());
        assert_eq!(
            super::SignatureData::decode(&mut sig_c).unwrap(),
            super::SignatureData::default()
        );
        assert_eq!(sig_c.remaining(), 0);

        let req_hdr = RequestHeader::new(UaNodeId::numeric(0, 77), 12, 5000);
        let opn_req = encode_open_secure_channel_request(&req_hdr, 300_000).unwrap();
        let mut opn_cur = ByteCursor::new(&opn_req);
        assert_eq!(
            RequestHeader::decode(&mut opn_cur).unwrap().request_handle,
            12
        );
        assert_eq!(opn_cur.read_u32().unwrap(), 0);
        assert_eq!(opn_cur.read_u32().unwrap(), 0);
        assert_eq!(opn_cur.read_u32().unwrap(), 1);
        assert_eq!(opn_cur.read_ua_byte_string(64).unwrap(), None);
        assert_eq!(opn_cur.read_u32().unwrap(), 300_000);

        let opn_resp = OpenSecureChannelResponse {
            response_header: ResponseHeader::ok(12),
            server_protocol_version: 0,
            channel_id: 11,
            token_id: 22,
            created_at: 33,
            revised_lifetime: 300_000,
            server_nonce: Some(vec![9, 8]),
        };
        let opn_resp_bytes = opn_resp.encode().unwrap();
        assert_eq!(
            OpenSecureChannelResponse::decode(&mut ByteCursor::new(&opn_resp_bytes)).unwrap(),
            opn_resp
        );
    }

    #[test]
    fn session_and_identity_encoders_roundtrip_all_fields() {
        use super::{
            CreateSessionResponse, decode_create_session_endpoint_url,
            encode_activate_session_request, encode_activate_session_response,
            encode_anonymous_identity_token, encode_create_session_request,
            encode_username_identity_token,
        };

        let req_hdr = RequestHeader::new(UaNodeId::numeric(0, 77), 12, 5000);
        let create_req =
            encode_create_session_request(&req_hdr, "opc.tcp://127.0.0.1:4840", "s1", 60_000.0)
                .unwrap();
        let mut create_cur = ByteCursor::new(&create_req);
        let (decoded_hdr, decoded_endpoint) =
            decode_create_session_endpoint_url(&mut create_cur).unwrap();
        assert_eq!(decoded_hdr.request_handle, 12);
        assert_eq!(
            decoded_endpoint.as_deref(),
            Some("opc.tcp://127.0.0.1:4840")
        );

        let mut create_with_discovery = ByteWriter::new();
        req_hdr.encode(&mut create_with_discovery).unwrap();
        create_with_discovery
            .write_ua_string(Some("urn:c"))
            .unwrap();
        create_with_discovery
            .write_ua_string(Some("urn:p"))
            .unwrap();
        create_with_discovery
            .write_localized_text(&crate::opcua::codec::LocalizedText::null())
            .unwrap();
        create_with_discovery.write_u32(1);
        create_with_discovery.write_ua_string(None).unwrap();
        create_with_discovery.write_ua_string(None).unwrap();
        create_with_discovery.write_i32(1);
        create_with_discovery
            .write_ua_string(Some("opc.tcp://127.0.0.1:4840/discovery"))
            .unwrap();
        create_with_discovery.write_ua_string(None).unwrap();
        create_with_discovery
            .write_ua_string(Some("opc.tcp://127.0.0.1:4840/session"))
            .unwrap();
        let (disc_hdr, disc_ep) = decode_create_session_endpoint_url(&mut ByteCursor::new(
            create_with_discovery.as_slice(),
        ))
        .unwrap();
        assert_eq!(disc_hdr.request_handle, 12);
        assert_eq!(disc_ep.as_deref(), Some("opc.tcp://127.0.0.1:4840/session"));

        let create_resp = CreateSessionResponse::minimal(
            ResponseHeader::ok(13),
            UaNodeId::numeric(1, 100),
            UaNodeId::numeric(1, 200),
            60_000.0,
        );
        let create_resp_bytes = create_resp.encode().unwrap();
        assert_eq!(
            CreateSessionResponse::decode(&mut ByteCursor::new(&create_resp_bytes)).unwrap(),
            create_resp
        );

        let anon = encode_anonymous_identity_token("anon-pol").unwrap();
        assert_eq!(
            ByteCursor::new(&anon)
                .read_ua_string(64)
                .unwrap()
                .as_deref(),
            Some("anon-pol")
        );

        let user = encode_username_identity_token("user-pol", "op", "pw").unwrap();
        let mut uc = ByteCursor::new(&user);
        assert_eq!(uc.read_ua_string(64).unwrap().as_deref(), Some("user-pol"));
        assert_eq!(uc.read_ua_string(64).unwrap().as_deref(), Some("op"));
        assert_eq!(
            uc.read_ua_byte_string(64).unwrap().as_deref(),
            Some(b"pw".as_slice())
        );
        assert_eq!(uc.read_ua_string(64).unwrap(), None);

        let act_req = encode_activate_session_request(&req_hdr, 321, &anon).unwrap();
        let (act_hdr, act_tok) =
            decode_activate_session_identity(&mut ByteCursor::new(&act_req)).unwrap();
        assert_eq!(act_hdr.request_handle, 12);
        assert_eq!(act_tok.type_id, UaNodeId::numeric(0, 321));
        assert_eq!(act_tok.body.as_deref(), Some(anon.as_slice()));

        let act_resp = encode_activate_session_response(&ResponseHeader::ok(14)).unwrap();
        assert_eq!(
            decode_activate_session_response(&mut ByteCursor::new(&act_resp))
                .unwrap()
                .request_handle,
            14
        );
    }

    #[test]
    fn close_read_and_write_encoders_roundtrip_all_fields() {
        use super::{
            decode_read_request, decode_write_request, encode_close_session_request,
            encode_read_request, encode_read_response, encode_write_request, encode_write_response,
        };
        use crate::opcua::codec::{DataValue, Variant};

        let req_hdr = RequestHeader::new(UaNodeId::numeric(0, 77), 12, 5000);
        let close_req = encode_close_session_request(&req_hdr, true).unwrap();
        let mut cc = ByteCursor::new(&close_req);
        assert_eq!(RequestHeader::decode(&mut cc).unwrap().request_handle, 12);
        assert!(cc.read_bool().unwrap());

        let node = UaNodeId::parse("ns=2;s=Temp").unwrap();
        let read_req = encode_read_request(&req_hdr, &node).unwrap();
        let (rr_hdr, rr_items) = decode_read_request(&mut ByteCursor::new(&read_req)).unwrap();
        assert_eq!(rr_hdr.request_handle, 12);
        assert_eq!(rr_items.len(), 1);
        assert_eq!(rr_items[0].node_id, node);
        assert_eq!(rr_items[0].attribute_id, super::ATTRIBUTE_ID_VALUE);

        let dt_req =
            super::encode_read_attribute_request(&req_hdr, &node, super::ATTRIBUTE_ID_DATA_TYPE)
                .unwrap();
        let (_dt_hdr, dt_items) = decode_read_request(&mut ByteCursor::new(&dt_req)).unwrap();
        assert_eq!(dt_items[0].attribute_id, super::ATTRIBUTE_ID_DATA_TYPE);

        let dv = DataValue::from_variant(Variant::Double(42.5));
        let read_resp =
            encode_read_response(&ResponseHeader::ok(15), std::slice::from_ref(&dv)).unwrap();
        let (rresp_hdr, rresp_vals) =
            decode_read_response(&mut ByteCursor::new(&read_resp)).unwrap();
        assert_eq!(rresp_hdr.request_handle, 15);
        assert_eq!(rresp_vals, vec![dv.clone()]);

        let write_req = encode_write_request(&req_hdr, &node, &dv).unwrap();
        let (wr_hdr, wr_items) = decode_write_request(&mut ByteCursor::new(&write_req)).unwrap();
        assert_eq!(wr_hdr.request_handle, 12);
        assert_eq!(wr_items.len(), 1);
        assert_eq!(wr_items[0].node_id, node);
        assert_eq!(wr_items[0].value, dv);

        let write_resp =
            encode_write_response(&ResponseHeader::ok(16), &[StatusCode::GOOD]).unwrap();
        let (wresp_hdr, wresp_codes) =
            decode_write_response(&mut ByteCursor::new(&write_resp)).unwrap();
        assert_eq!(wresp_hdr.request_handle, 16);
        assert_eq!(wresp_codes, vec![StatusCode::GOOD]);
    }

    #[test]
    fn secure_protocol_filetime_fault_and_opn_headers_roundtrip() {
        use super::{
            AsymmetricSecurityHeader, OpenSecureChannelParams, decode_get_endpoints_request,
            decode_open_secure_channel_request, decode_service_fault, encode_get_endpoints_request,
            encode_open_secure_channel_request_with_params, encode_service_fault,
            opcua_utc_now_filetime,
        };

        let ts = opcua_utc_now_filetime();
        assert!(ts > 130_000_000_000_000_000);

        let hdr = RequestHeader::new(UaNodeId::numeric(0, 10), 42, 3000)
            .with_audit_entry_id("audit-123".to_owned());
        assert_eq!(hdr.audit_entry_id.as_deref(), Some("audit-123"));
        assert!(hdr.timestamp > 0);

        let fault = ResponseHeader {
            timestamp: ts,
            request_handle: 99,
            service_result: StatusCode(0x8020_0000),
        };
        let encoded_fault = encode_service_fault(&fault).unwrap();
        let decoded_fault = decode_service_fault(&mut ByteCursor::new(&encoded_fault)).unwrap();
        assert_eq!(decoded_fault.service_result, StatusCode(0x8020_0000));

        let asym = AsymmetricSecurityHeader {
            channel_id: 77,
            security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
                .to_owned(),
            sender_certificate: Some(b"cert".to_vec()),
            receiver_cert_thumbprint: Some(vec![7_u8; 20]),
        };
        let asym_bytes = asym.encode().unwrap();
        let (decoded_asym, offset) =
            AsymmetricSecurityHeader::decode_with_offset(&asym_bytes).unwrap();
        assert_eq!(decoded_asym, asym);
        assert_eq!(offset, asym_bytes.len());

        let opn_req = encode_open_secure_channel_request_with_params(
            &hdr,
            &OpenSecureChannelParams {
                request_type: super::TOKEN_REQUEST_TYPE_RENEW,
                security_mode: 3,
                client_nonce: Some(b"nonce-bytes"),
                requested_lifetime_ms: 120_000,
            },
        )
        .unwrap();
        let decoded_opn =
            decode_open_secure_channel_request(&mut ByteCursor::new(&opn_req)).unwrap();
        assert_eq!(decoded_opn.request_type, 1);
        assert_eq!(decoded_opn.security_mode, 3);
        assert_eq!(
            decoded_opn.client_nonce.as_deref(),
            Some(b"nonce-bytes".as_slice())
        );
        assert_eq!(decoded_opn.requested_lifetime_ms, 120_000);

        let ge_req = encode_get_endpoints_request(&hdr, "opc.tcp://plc:4840").unwrap();
        let (_ge_hdr, ge_url) =
            decode_get_endpoints_request(&mut ByteCursor::new(&ge_req)).unwrap();
        assert_eq!(ge_url.as_deref(), Some("opc.tcp://plc:4840"));
    }

    #[test]
    fn secure_protocol_endpoints_and_create_session_roundtrip() {
        use super::{
            CreateSessionResponse, EndpointDescription, SignatureData, UserTokenPolicy,
            UserTokenType, decode_create_session_request, decode_get_endpoints_response,
            encode_create_session_request_secure, encode_get_endpoints_response,
        };

        let hdr = RequestHeader::new(UaNodeId::numeric(0, 10), 42, 3000);
        let endpoint = EndpointDescription {
            endpoint_url: "opc.tcp://plc:4840".to_owned(),
            server_certificate: Some(b"server-cert".to_vec()),
            security_mode: 3,
            security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
                .to_owned(),
            user_identity_tokens: vec![
                UserTokenPolicy {
                    policy_id: "Kepware_UserName".to_owned(),
                    token_type: UserTokenType::UserName,
                    security_policy_uri: None,
                },
                UserTokenPolicy {
                    policy_id: "Siemens_X509".to_owned(),
                    token_type: UserTokenType::Certificate,
                    security_policy_uri: Some(
                        "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256".to_owned(),
                    ),
                },
            ],
        };
        let ge_resp =
            encode_get_endpoints_response(&ResponseHeader::ok(42), std::slice::from_ref(&endpoint))
                .unwrap();
        let (_gr_hdr, decoded_eps) =
            decode_get_endpoints_response(&mut ByteCursor::new(&ge_resp)).unwrap();
        assert_eq!(decoded_eps, vec![endpoint.clone()]);

        let cs_req = encode_create_session_request_secure(
            &hdr,
            "opc.tcp://plc:4840",
            "sess",
            60_000.0,
            Some(b"cnonce"),
            Some(b"ccert"),
        )
        .unwrap();
        let decoded_cs = decode_create_session_request(&mut ByteCursor::new(&cs_req)).unwrap();
        assert_eq!(
            decoded_cs.endpoint_url.as_deref(),
            Some("opc.tcp://plc:4840")
        );
        assert_eq!(
            decoded_cs.client_nonce.as_deref(),
            Some(b"cnonce".as_slice())
        );
        assert_eq!(
            decoded_cs.client_certificate.as_deref(),
            Some(b"ccert".as_slice())
        );

        let cs_resp = CreateSessionResponse {
            response_header: ResponseHeader::ok(43),
            session_id: UaNodeId::numeric(1, 5),
            authentication_token: UaNodeId::numeric(1, 6),
            revised_session_timeout: 30_000.0,
            server_nonce: Some(b"snonce".to_vec()),
            server_certificate: Some(b"scert".to_vec()),
            server_endpoints: vec![endpoint],
            server_signature: Some(SignatureData {
                algorithm: Some("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256".to_owned()),
                signature: Some(b"sigbytes".to_vec()),
            }),
        };
        let cs_resp_bytes = cs_resp.encode().unwrap();
        assert_eq!(
            CreateSessionResponse::decode(&mut ByteCursor::new(&cs_resp_bytes)).unwrap(),
            cs_resp
        );
    }

    #[test]
    fn secure_protocol_identity_tokens_and_activate_roundtrip() {
        use super::{
            SignatureData, decode_activate_session_request_full,
            encode_activate_session_request_with_signatures,
            encode_encrypted_username_identity_token, encode_x509_identity_token,
        };

        let hdr = RequestHeader::new(UaNodeId::numeric(0, 10), 42, 3000);
        let enc_user = encode_encrypted_username_identity_token(
            "Kepware_UserName",
            "op",
            b"ciphertext",
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep",
        )
        .unwrap();
        let mut uc = ByteCursor::new(&enc_user);
        assert_eq!(
            uc.read_ua_string(64).unwrap().as_deref(),
            Some("Kepware_UserName")
        );
        assert_eq!(uc.read_ua_string(64).unwrap().as_deref(), Some("op"));
        assert_eq!(
            uc.read_ua_byte_string(64).unwrap().as_deref(),
            Some(b"ciphertext".as_slice())
        );
        assert_eq!(
            uc.read_ua_string(128).unwrap().as_deref(),
            Some("http://www.w3.org/2001/04/xmlenc#rsa-oaep")
        );

        let x509_tok = encode_x509_identity_token("Siemens_X509", b"x509der").unwrap();
        let csig = SignatureData {
            algorithm: Some("alg-1".to_owned()),
            signature: Some(b"sig-1".to_vec()),
        };
        let tsig = SignatureData {
            algorithm: Some("alg-2".to_owned()),
            signature: Some(b"sig-2".to_vec()),
        };
        let act_req = encode_activate_session_request_with_signatures(
            &hdr,
            &csig,
            super::NODE_X509_IDENTITY_TOKEN,
            &x509_tok,
            &tsig,
        )
        .unwrap();
        let (_ahdr, client_sig, a_tok, token_sig) =
            decode_activate_session_request_full(&mut ByteCursor::new(&act_req)).unwrap();
        assert_eq!(client_sig, csig);
        assert_eq!(
            a_tok.type_id,
            UaNodeId::numeric(0, super::NODE_X509_IDENTITY_TOKEN)
        );
        let mut xc = ByteCursor::new(a_tok.body.as_deref().unwrap());
        assert_eq!(
            xc.read_ua_string(64).unwrap().as_deref(),
            Some("Siemens_X509")
        );
        assert_eq!(
            xc.read_ua_byte_string(64).unwrap().as_deref(),
            Some(b"x509der".as_slice())
        );
        assert_eq!(token_sig, tsig);

        let mut min_cs = super::CreateSessionResponse::minimal(
            ResponseHeader::ok(44),
            UaNodeId::numeric(1, 7),
            UaNodeId::numeric(1, 8),
            12_000.0,
        );
        min_cs.server_endpoints = Vec::new();
        let min_bytes = min_cs.encode().unwrap();
        let mut min_cur = ByteCursor::new(&min_bytes);
        let min_dec = super::CreateSessionResponse::decode(&mut min_cur).unwrap();
        assert!(min_dec.server_signature.is_none());
        assert_eq!(min_dec.authentication_token, UaNodeId::numeric(1, 8));
        assert_eq!(min_cur.remaining(), 0);

        min_cs.server_signature = Some(SignatureData {
            algorithm: Some("alg-only".to_owned()),
            signature: None,
        });
        let half_sig_bytes = min_cs.encode().unwrap();
        let half_sig_dec =
            super::CreateSessionResponse::decode(&mut ByteCursor::new(&half_sig_bytes)).unwrap();
        assert!(half_sig_dec.server_signature.is_some());

        let exact_ft = super::duration_to_opcua_filetime(std::time::Duration::new(1, 500));
        assert_eq!(exact_ft, 116_444_736_010_000_005);
    }
}
