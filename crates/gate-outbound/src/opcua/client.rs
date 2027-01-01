//! Pure-Rust UA-TCP binary session client implementing [`OtConnector`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::codec::{
    ByteCursor, ByteWriter, DataValue, NamespaceTable, OpcuaScalarType, StatusCode, UaNodeId,
    UaNodeTarget, Variant, codec_err,
};
use super::protocol::{
    ATTRIBUTE_ID_DATA_TYPE, AckMessage, AsymmetricSecurityHeader, CHUNK_ABORT, CHUNK_FINAL,
    CreateSessionResponse, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT, EndpointDescription,
    FrameHeader, HEADER_LEN, HelloMessage, MAX_MESSAGE_SIZE, MessageType,
    NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE, NODE_ANONYMOUS_IDENTITY_TOKEN,
    NODE_CLOSE_SECURE_CHANNEL_REQUEST, NODE_CLOSE_SESSION_REQUEST, NODE_CREATE_SESSION_REQUEST,
    NODE_CREATE_SESSION_RESPONSE, NODE_GET_ENDPOINTS_REQUEST, NODE_GET_ENDPOINTS_RESPONSE,
    NODE_OPEN_SECURE_CHANNEL_REQUEST, NODE_OPEN_SECURE_CHANNEL_RESPONSE, NODE_READ_REQUEST,
    NODE_READ_RESPONSE, NODE_SERVER_NAMESPACE_ARRAY, NODE_SERVICE_FAULT,
    NODE_USERNAME_IDENTITY_TOKEN, NODE_WRITE_REQUEST, NODE_WRITE_RESPONSE,
    NODE_X509_IDENTITY_TOKEN, OpenSecureChannelParams, OpenSecureChannelResponse, PROTOCOL_VERSION,
    RequestHeader, ResponseHeader, SignatureData, SymmetricHeader, TOKEN_REQUEST_TYPE_ISSUE,
    TOKEN_REQUEST_TYPE_RENEW, UserTokenPolicy, UserTokenType, decode_activate_session_response,
    decode_err_frame, decode_get_endpoints_response, decode_opn_prefix, decode_read_response,
    decode_service_fault, decode_write_response, encode_activate_session_request_with_signatures,
    encode_anonymous_identity_token, encode_close_session_request,
    encode_create_session_request_secure, encode_encrypted_username_identity_token,
    encode_get_endpoints_request, encode_open_secure_channel_request_with_params, encode_opn_frame,
    encode_read_attribute_request, encode_read_request, encode_symmetric_frame,
    encode_username_identity_token, encode_write_request, encode_x509_identity_token,
};
use super::security::{
    LoadedPki, OpcuaSecurityConfig, OpcuaSecurityMode, OpcuaSecurityPolicy, OpnFrameSlices,
    SymmetricChunkHeader, SymmetricKeyPair, compute_session_signature, derive_symmetric_keys,
    encrypt_username_password, generate_nonce, protect_opn_frame, protect_symmetric_chunk,
    unprotect_opn_frame, unprotect_symmetric_chunk, verify_session_signature,
};

/// Default OPC-UA TCP port when omitted from an endpoint URI.
pub const DEFAULT_OPCUA_PORT: u16 = 4840;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CHANNEL_LIFETIME_MS: u32 = 300_000;
const DEFAULT_SESSION_TIMEOUT_MS: f64 = 60_000.0;
const ANONYMOUS_POLICY_ID: &str = "anonymous";
const USERNAME_POLICY_ID: &str = "username";
const SESSION_NAME: &str = "ot-mcp-gate";
const MIN_RENEW_INTERVAL: Duration = Duration::from_secs(1);
const MIN_IDLE_REPLACE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_IDLE_REPLACE_INTERVAL: Duration = Duration::from_hours(24);
const MAX_SEQ_FORWARD_WINDOW: u32 = 0x8000_0000;
const MAX_CACHED_NODE_TYPES: usize = 4096;
const CLOSE_BEST_EFFORT_TIMEOUT: Duration = Duration::from_secs(1);

/// OPC-UA session authentication mode.
#[derive(Clone, PartialEq, Eq)]
pub enum OpcuaAuth {
    /// Anonymous session activation using `AnonymousIdentityToken` (`NodeId` 321).
    Anonymous,
    /// Username/password session activation using `UserNameIdentityToken` (`NodeId` 324).
    UsernamePassword {
        /// OPC-UA username.
        username: String,
        /// OPC-UA password (redacted in `Debug` output and zeroized on drop).
        password: Zeroizing<String>,
    },
    /// X.509 certificate session activation using `X509IdentityToken` (`NodeId` 327).
    X509Certificate,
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
            Self::X509Certificate => f.write_str("X509Certificate"),
        }
    }
}

/// Configuration for [`OpcuaConnector`].
#[derive(Debug, Clone)]
pub struct OpcuaConfig {
    /// End-to-end timeout covering TCP connect, session handshake, and read/write.
    pub request_timeout: Duration,
    /// Session identity token mode sent during `ActivateSession`.
    pub auth: OpcuaAuth,
    /// Transport security policy, mode, and PKI materials.
    pub security: OpcuaSecurityConfig,
}

impl Default for OpcuaConfig {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            auth: OpcuaAuth::Anonymous,
            security: OpcuaSecurityConfig::default(),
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

type SessionSlot = Arc<Mutex<Option<OpcuaSession>>>;

/// Pure-Rust UA-TCP binary protocol outbound connector adapter with pooled sessions.
#[derive(Debug, Clone)]
pub struct OpcuaConnector {
    config: OpcuaConfig,
    sessions: Arc<Mutex<BTreeMap<String, SessionSlot>>>,
}

impl OpcuaConnector {
    /// Creates a new [`OpcuaConnector`] with the provided configuration.
    #[must_use]
    pub fn new(config: OpcuaConfig) -> Self {
        Self {
            config,
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Returns the active connector configuration.
    #[must_use]
    pub const fn config(&self) -> &OpcuaConfig {
        &self.config
    }

    /// Gracefully closes all pooled OPC-UA sessions and secure channels.
    pub async fn shutdown(&self) {
        let slots: Vec<SessionSlot> = {
            let mut map = self.sessions.lock().await;
            let entries = std::mem::take(&mut *map);
            entries.into_values().collect()
        };
        for slot in slots {
            let mut guard = slot.lock().await;
            if let Some(mut session) = guard.take() {
                session.close_best_effort().await;
            }
        }
    }

    fn timeout_ms(&self) -> u32 {
        u32::try_from(self.config.request_timeout.as_millis()).unwrap_or(u32::MAX)
    }

    async fn session_slot(&self, endpoint_url: &str) -> SessionSlot {
        let mut map = self.sessions.lock().await;
        if let Some(existing) = map.get(endpoint_url) {
            return Arc::clone(existing);
        }
        let slot = Arc::new(Mutex::new(None));
        drop(map.insert(endpoint_url.to_owned(), Arc::clone(&slot)));
        slot
    }

    async fn ensure_ready_session(
        &self,
        slot: &mut Option<OpcuaSession>,
        host: &str,
        port: u16,
        endpoint_url: &str,
    ) -> Result<(OpcuaSession, bool), GateError> {
        if let Some(mut cached) = slot.take() {
            if cached.last_activity.elapsed() >= cached.idle_replace_after {
                cached.close_best_effort().await;
            } else if Instant::now() >= cached.token_renew_at {
                if cached.renew_secure_channel().await.is_ok() {
                    return Ok((cached, true));
                }
                cached.close_best_effort().await;
            } else {
                return Ok((cached, true));
            }
        }
        let fresh =
            OpcuaSession::open(host, port, endpoint_url, &self.config, self.timeout_ms()).await?;
        Ok((fresh, false))
    }

    async fn execute_read(
        &self,
        host: &str,
        port: u16,
        endpoint_url: &str,
        target: &UaNodeTarget,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        let slot_arc = self.session_slot(endpoint_url).await;
        let mut guard = slot_arc.lock().await;
        let (mut session, was_cached) = self
            .ensure_ready_session(&mut guard, host, port, endpoint_url)
            .await?;
        match session.read_value(target, expected_type).await {
            Ok(val) => {
                *guard = Some(session);
                Ok(val)
            }
            Err(err) if err.is_session_healthy() => {
                *guard = Some(session);
                Err(err.into_gate_error())
            }
            Err(_err) if was_cached => {
                session.close_best_effort().await;
                let mut fresh =
                    OpcuaSession::open(host, port, endpoint_url, &self.config, self.timeout_ms())
                        .await?;
                match fresh.read_value(target, expected_type).await {
                    Ok(val) => {
                        *guard = Some(fresh);
                        Ok(val)
                    }
                    Err(retry_err) => {
                        if retry_err.is_session_healthy() {
                            *guard = Some(fresh);
                        } else {
                            fresh.close_best_effort().await;
                        }
                        Err(retry_err.into_gate_error())
                    }
                }
            }
            Err(err) => {
                session.close_best_effort().await;
                Err(err.into_gate_error())
            }
        }
    }

    async fn execute_write(
        &self,
        target: &OpcuaTarget<'_>,
        node_target: &UaNodeTarget,
        value: &TagValue,
        write_dispatched: &Arc<AtomicBool>,
    ) -> Result<(), GateError> {
        let slot_arc = self.session_slot(target.endpoint_url).await;
        let mut guard = slot_arc.lock().await;
        let (mut session, was_cached) = self
            .ensure_ready_session(&mut guard, target.host, target.port, target.endpoint_url)
            .await?;
        match session
            .write_value(node_target, value, write_dispatched)
            .await
        {
            Ok(()) => {
                *guard = Some(session);
                Ok(())
            }
            Err(OpcuaCallError::SessionHealthy(err)) => {
                *guard = Some(session);
                Err(err)
            }
            Err(OpcuaCallError::DeadSession(_) | OpcuaCallError::PreSendTransport(_))
                if was_cached =>
            {
                write_dispatched.store(false, Ordering::SeqCst);
                session.close_best_effort().await;
                let mut fresh = OpcuaSession::open(
                    target.host,
                    target.port,
                    target.endpoint_url,
                    &self.config,
                    self.timeout_ms(),
                )
                .await?;
                match fresh
                    .write_value(node_target, value, write_dispatched)
                    .await
                {
                    Ok(()) => {
                        *guard = Some(fresh);
                        Ok(())
                    }
                    Err(OpcuaCallError::SessionHealthy(err)) => {
                        *guard = Some(fresh);
                        Err(err)
                    }
                    Err(OpcuaCallError::PostSendTransport(err)) => {
                        fresh.close_best_effort().await;
                        Err(into_write_outcome_unknown(err))
                    }
                    Err(
                        OpcuaCallError::DeadSession(err) | OpcuaCallError::PreSendTransport(err),
                    ) => {
                        fresh.close_best_effort().await;
                        Err(err)
                    }
                }
            }
            Err(OpcuaCallError::PostSendTransport(err)) => {
                session.close_best_effort().await;
                Err(into_write_outcome_unknown(err))
            }
            Err(OpcuaCallError::DeadSession(err) | OpcuaCallError::PreSendTransport(err)) => {
                session.close_best_effort().await;
                Err(err)
            }
        }
    }
}

struct OpcuaTarget<'a> {
    host: &'a str,
    port: u16,
    endpoint_url: &'a str,
}

#[derive(Debug)]
enum OpcuaCallError {
    DeadSession(GateError),
    SessionHealthy(GateError),
    PreSendTransport(GateError),
    PostSendTransport(GateError),
}

impl OpcuaCallError {
    fn into_gate_error(self) -> GateError {
        match self {
            Self::DeadSession(err)
            | Self::SessionHealthy(err)
            | Self::PreSendTransport(err)
            | Self::PostSendTransport(err) => err,
        }
    }

    const fn is_session_healthy(&self) -> bool {
        match self {
            Self::SessionHealthy(_) => true,
            Self::DeadSession(_) | Self::PreSendTransport(_) | Self::PostSendTransport(_) => false,
        }
    }
}

impl fmt::Display for OpcuaCallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeadSession(err)
            | Self::SessionHealthy(err)
            | Self::PreSendTransport(err)
            | Self::PostSendTransport(err) => fmt::Display::fmt(err, f),
        }
    }
}

fn into_write_outcome_unknown(err: GateError) -> GateError {
    match err {
        GateError::WriteOutcomeUnknown { .. } => err,
        other @ (GateError::InvalidIsa95Path { .. }
        | GateError::InvalidTagName { .. }
        | GateError::InvalidOperatorId { .. }
        | GateError::InvalidEndpointUri { .. }
        | GateError::UnsupportedProtocol { .. }
        | GateError::NonFiniteFloat
        | GateError::TypeMismatch { .. }
        | GateError::BoundsViolation { .. }
        | GateError::PolicyInvalid { .. }
        | GateError::PolicyDenied { .. }
        | GateError::ReadOnlyMode
        | GateError::UnknownAsset { .. }
        | GateError::UnknownTag { .. }
        | GateError::BatchSizeExceeded { .. }
        | GateError::RateLimitExceeded { .. }
        | GateError::BreakerOpen { .. }
        | GateError::ApprovalNotFound { .. }
        | GateError::ApprovalExpired { .. }
        | GateError::ApprovalInvalidState { .. }
        | GateError::ApprovalRejected { .. }
        | GateError::AuditFailed { .. }
        | GateError::ConnectorError { .. }
        | GateError::PolicyStoreError { .. }
        | GateError::InternalLockPoisoned { .. }) => GateError::WriteOutcomeUnknown {
            reason: format!("OPC-UA failure after WriteRequest dispatch: {other}"),
        },
    }
}

fn is_dead_session_err_frame(err: &GateError) -> bool {
    let GateError::ConnectorError { reason } = err else {
        return false;
    };
    let Some(rest) = reason.strip_prefix("OPC-UA ERR ") else {
        return false;
    };
    let code_token = rest.split_once(": ").map_or(rest, |(code, _msg)| code);
    let Some(hex) = code_token.strip_prefix("0x") else {
        return false;
    };
    if hex.len() != 8 {
        return false;
    }
    u32::from_str_radix(hex, 16).is_ok_and(|raw| StatusCode(raw).is_dead_session_or_channel())
}

fn classify_status_error(status: StatusCode, err: GateError) -> OpcuaCallError {
    if status.is_dead_session_or_channel() {
        OpcuaCallError::DeadSession(err)
    } else {
        OpcuaCallError::SessionHealthy(err)
    }
}

fn verify_service_result_for_call(header: &ResponseHeader) -> Result<(), OpcuaCallError> {
    header
        .verify_service_result()
        .map_err(|err| classify_status_error(header.service_result, err))
}

fn classify_gate_error(err: GateError) -> OpcuaCallError {
    if is_session_level_healthy_error(&err) {
        OpcuaCallError::SessionHealthy(err)
    } else {
        OpcuaCallError::PreSendTransport(err)
    }
}

fn demote_post_send_to_pre_send(err: OpcuaCallError) -> OpcuaCallError {
    match err {
        OpcuaCallError::PostSendTransport(inner) => OpcuaCallError::PreSendTransport(inner),
        other @ (OpcuaCallError::DeadSession(_)
        | OpcuaCallError::SessionHealthy(_)
        | OpcuaCallError::PreSendTransport(_)) => other,
    }
}

fn contains_dead_session_status_code(reason: &str) -> bool {
    reason.as_bytes().windows(10).any(|window| {
        let [b'0', b'x' | b'X', hex @ ..] = window else {
            return false;
        };
        if !hex.iter().all(u8::is_ascii_hexdigit) {
            return false;
        }
        let Ok(digits) = std::str::from_utf8(hex) else {
            return false;
        };
        let Ok(raw) = u32::from_str_radix(digits, 16) else {
            return false;
        };
        StatusCode(raw).is_dead_session_or_channel()
    })
}

fn session_idle_replace_delay(revised_session_timeout_ms: f64) -> Duration {
    let effective_ms = if revised_session_timeout_ms.is_finite() && revised_session_timeout_ms > 0.0
    {
        revised_session_timeout_ms
    } else {
        DEFAULT_SESSION_TIMEOUT_MS
    };
    let Ok(revised) = Duration::try_from_secs_f64(effective_ms / 1_000.0) else {
        return MAX_IDLE_REPLACE_INTERVAL;
    };
    revised
        .saturating_mul(3)
        .checked_div(4)
        .unwrap_or(MAX_IDLE_REPLACE_INTERVAL)
        .clamp(MIN_IDLE_REPLACE_INTERVAL, MAX_IDLE_REPLACE_INTERVAL)
}

fn cache_node_type_in_map(
    node_types: &mut BTreeMap<UaNodeId, OpcuaScalarType>,
    node_id: &UaNodeId,
    scalar_type: OpcuaScalarType,
) {
    if let Some(existing) = node_types.get_mut(node_id) {
        *existing = scalar_type;
    } else if node_types.len() < MAX_CACHED_NODE_TYPES {
        let _ = node_types.insert(node_id.clone(), scalar_type);
    }
}

fn is_session_level_healthy_error(err: &GateError) -> bool {
    const HEALTHY_CONNECTOR_SUBSTRINGS: [&str; 9] = [
        "failed with status",
        "returned no value",
        "ServiceFault",
        "out of range for OPC-UA",
        "overflows IEEE-754 f32",
        "unsupported OPC-UA target DataType",
        "exceeds i64::MAX",
        "not a scalar tag value",
        "non-NodeId variant",
    ];
    if matches!(err, GateError::TypeMismatch { .. }) {
        return true;
    }
    if let GateError::ConnectorError { reason } = err {
        if contains_dead_session_status_code(reason) {
            return false;
        }
        return HEALTHY_CONNECTOR_SUBSTRINGS
            .iter()
            .any(|needle| reason.contains(needle));
    }
    false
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
            let node_target = UaNodeTarget::parse(node)?;
            let timeout = self.config.request_timeout;
            tokio::time::timeout(
                timeout,
                self.execute_read(&host, port, &wire_url, &node_target, expected_type),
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
            let node_target = UaNodeTarget::parse(node)?;
            let timeout = self.config.request_timeout;
            let write_dispatched = Arc::new(AtomicBool::new(false));
            let target = OpcuaTarget {
                host: &host,
                port,
                endpoint_url: &wire_url,
            };
            tokio::time::timeout(
                timeout,
                self.execute_write(&target, &node_target, value, &write_dispatched),
            )
            .await
            .map_err(|elapsed| {
                let reason = format!(
                    "OPC-UA write timed out after {}ms ({elapsed})",
                    timeout.as_millis()
                );
                if write_dispatched.load(Ordering::SeqCst) {
                    GateError::WriteOutcomeUnknown { reason }
                } else {
                    codec_err(reason)
                }
            })?
        })
    }
}

#[derive(Debug)]
struct OpcuaSession {
    stream: TcpStream,
    channel_id: u32,
    token_id: u32,
    auth_token: UaNodeId,
    next_seq: u32,
    next_req_id: u32,
    last_server_seq: Option<u32>,
    timeout_ms: u32,
    security_policy: OpcuaSecurityPolicy,
    security_mode: OpcuaSecurityMode,
    pki: Option<LoadedPki>,
    active_keys: Option<SymmetricKeyPair>,
    token_renew_at: Instant,
    idle_replace_after: Duration,
    last_activity: Instant,
    namespace_table: Option<NamespaceTable>,
    node_types: BTreeMap<UaNodeId, OpcuaScalarType>,
}

impl OpcuaSession {
    async fn open(
        host: &str,
        port: u16,
        endpoint_url: &str,
        config: &OpcuaConfig,
        timeout_ms: u32,
    ) -> Result<Self, GateError> {
        config.security.validate()?;
        let pki = if config.security.policy.is_none() {
            if config.security.client_cert_bytes.is_some()
                && config.security.client_key_bytes.is_some()
                && config.security.server_trust_cert_bytes.is_some()
            {
                Some(LoadedPki::load(&config.security)?)
            } else {
                None
            }
        } else {
            Some(LoadedPki::load(&config.security)?)
        };
        if matches!(config.auth, OpcuaAuth::X509Certificate) && pki.is_none() {
            return Err(codec_err(
                "X509Certificate user authentication requires client certificate/key and pinned server trust PKI",
            ));
        }

        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|err| codec_err(format!("OPC-UA TCP connect failed: {err}")))?;
        handshake_hel_ack(&mut stream, endpoint_url).await?;
        let opn_result = open_or_renew_secure_channel(
            &mut stream,
            OpnChannelRequest {
                channel_id: 0,
                request_type: TOKEN_REQUEST_TYPE_ISSUE,
                seq: 1,
                req_id: 1,
                timeout_ms,
                policy: config.security.policy,
                mode: config.security.mode,
                pki: pki.as_ref(),
            },
        )
        .await?;
        let mut session = Self {
            stream,
            channel_id: opn_result.channel_id,
            token_id: opn_result.token_id,
            auth_token: UaNodeId::numeric(0, 0),
            next_seq: 2,
            next_req_id: 2,
            last_server_seq: None,
            timeout_ms,
            security_policy: config.security.policy,
            security_mode: config.security.mode,
            pki,
            active_keys: opn_result.keys,
            token_renew_at: opn_result.renew_at,
            idle_replace_after: session_idle_replace_delay(DEFAULT_SESSION_TIMEOUT_MS),
            last_activity: Instant::now(),
            namespace_table: None,
            node_types: BTreeMap::new(),
        };
        let create_outcome = session.create_session(endpoint_url).await?;
        let endpoints = if !create_outcome.endpoints.is_empty() {
            create_outcome.endpoints
        } else if !session.security_policy.is_none() {
            session.fetch_endpoints(endpoint_url).await?
        } else {
            Vec::new()
        };
        let token_policy = select_user_token_policy(
            &endpoints,
            session.security_policy,
            session.security_mode,
            &config.auth,
        )?;
        session
            .activate_session(
                &config.auth,
                &token_policy,
                create_outcome.server_nonce.as_deref(),
            )
            .await?;
        Ok(session)
    }

    async fn renew_secure_channel(&mut self) -> Result<(), GateError> {
        let (seq, req_id) = self.alloc_ids();
        let outcome = open_or_renew_secure_channel(
            &mut self.stream,
            OpnChannelRequest {
                channel_id: self.channel_id,
                request_type: TOKEN_REQUEST_TYPE_RENEW,
                seq,
                req_id,
                timeout_ms: self.timeout_ms,
                policy: self.security_policy,
                mode: self.security_mode,
                pki: self.pki.as_ref(),
            },
        )
        .await?;
        self.channel_id = outcome.channel_id;
        self.token_id = outcome.token_id;
        self.active_keys = outcome.keys;
        self.token_renew_at = outcome.renew_at;
        Ok(())
    }

    fn alloc_ids(&mut self) -> (u32, u32) {
        let seq = self.next_seq;
        let req = self.next_req_id;
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_req_id = self.next_req_id.saturating_add(1);
        (seq, req)
    }

    fn encode_symmetric_message(
        &mut self,
        msg_type: MessageType,
        service_node_id: u32,
        payload: &[u8],
    ) -> Result<(u32, u32, Vec<u8>), GateError> {
        let (seq, req_id) = self.alloc_ids();
        let frame = if let Some(keys) = &self.active_keys {
            let mut seq_body = ByteWriter::with_capacity(payload.len().saturating_add(16));
            seq_body.write_u32(seq);
            seq_body.write_u32(req_id);
            seq_body.write_node_id(&UaNodeId::numeric(0, service_node_id))?;
            seq_body.write_bytes(payload);
            protect_symmetric_chunk(
                self.security_policy,
                self.security_mode,
                SymmetricChunkHeader {
                    msg_type: msg_type.as_bytes(),
                    chunk_type: CHUNK_FINAL,
                    channel_id: self.channel_id,
                    token_id: self.token_id,
                },
                seq_body.as_slice(),
                &keys.client,
            )?
        } else {
            encode_symmetric_frame(
                msg_type,
                SymmetricHeader {
                    channel_id: self.channel_id,
                    token_id: self.token_id,
                    sequence_number: seq,
                    request_id: req_id,
                },
                service_node_id,
                payload,
            )?
        };
        Ok((seq, req_id, frame))
    }

    async fn send_symmetric_message(
        &mut self,
        msg_type: MessageType,
        service_node_id: u32,
        payload: &[u8],
    ) -> Result<(u32, u32), GateError> {
        let (seq, req_id, frame) =
            self.encode_symmetric_message(msg_type, service_node_id, payload)?;
        write_all_frame(&mut self.stream, &frame).await?;
        Ok((seq, req_id))
    }

    async fn exchange_msg(
        &mut self,
        request_node_id: u32,
        expected_response_node_id: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>, OpcuaCallError> {
        self.exchange_msg_tracked(request_node_id, expected_response_node_id, payload, None)
            .await
    }

    async fn exchange_msg_tracked(
        &mut self,
        request_node_id: u32,
        expected_response_node_id: u32,
        payload: &[u8],
        dispatched: Option<&Arc<AtomicBool>>,
    ) -> Result<Vec<u8>, OpcuaCallError> {
        let (_seq, req_id, frame) = self
            .encode_symmetric_message(MessageType::Msg, request_node_id, payload)
            .map_err(OpcuaCallError::PreSendTransport)?;
        if let Some(flag) = dispatched {
            flag.store(true, Ordering::SeqCst);
        }
        write_all_frame(&mut self.stream, &frame)
            .await
            .map_err(OpcuaCallError::PostSendTransport)?;
        let assembled = self.read_assembled_msg_response(req_id).await?;
        self.decode_service_response_body(&assembled, expected_response_node_id)
    }

    async fn read_assembled_msg_response(
        &mut self,
        req_id: u32,
    ) -> Result<Vec<u8>, OpcuaCallError> {
        let mut assembled = Vec::new();
        let max_chunks = usize::try_from(DEFAULT_MAX_CHUNK_COUNT).unwrap_or(64);
        let mut finished = false;
        for _chunk_idx in 0..max_chunks {
            let (header, body) = read_frame(&mut self.stream).await.map_err(|err| {
                if self.active_keys.is_none() && is_dead_session_err_frame(&err) {
                    OpcuaCallError::DeadSession(err)
                } else {
                    OpcuaCallError::PostSendTransport(err)
                }
            })?;
            if header.msg_type != MessageType::Msg {
                return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                    "expected UA-TCP MSG response, got {:?}",
                    header.msg_type
                ))));
            }
            if header.chunk_type == CHUNK_ABORT {
                return Err(OpcuaCallError::PostSendTransport(codec_err(
                    "OPC-UA server sent ABORT ('A') chunk",
                )));
            }
            let (resp_channel, resp_token, seq, resp_req_id, chunk_body) = self
                .unwrap_incoming_symmetric_chunk(header, &body)
                .map_err(OpcuaCallError::PostSendTransport)?;
            if resp_channel != self.channel_id || resp_token != self.token_id {
                return Err(OpcuaCallError::PostSendTransport(codec_err(
                    "OPC-UA response channel/token ID mismatch",
                )));
            }
            if resp_req_id != req_id {
                return Err(OpcuaCallError::PostSendTransport(codec_err(
                    "OPC-UA response request_id mismatch",
                )));
            }
            self.verify_server_sequence(seq)
                .map_err(OpcuaCallError::PostSendTransport)?;
            let next_len = assembled
                .len()
                .checked_add(chunk_body.len())
                .ok_or_else(|| {
                    OpcuaCallError::PostSendTransport(codec_err(
                        "OPC-UA multi-chunk response size overflow",
                    ))
                })?;
            if exceeds_max_message_size(next_len) {
                return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                    "OPC-UA assembled response exceeds MAX_MESSAGE_SIZE {MAX_MESSAGE_SIZE}"
                ))));
            }
            assembled.extend_from_slice(&chunk_body);
            if header.chunk_type == CHUNK_FINAL {
                finished = true;
                break;
            }
        }
        if !finished {
            return Err(OpcuaCallError::PostSendTransport(codec_err(
                "OPC-UA response exceeded maximum chunk count",
            )));
        }
        Ok(assembled)
    }

    fn decode_service_response_body(
        &mut self,
        assembled: &[u8],
        expected_response_node_id: u32,
    ) -> Result<Vec<u8>, OpcuaCallError> {
        let mut cursor = ByteCursor::new(assembled);
        let service_id = match cursor
            .read_node_id()
            .map_err(OpcuaCallError::PostSendTransport)?
        {
            UaNodeId::Numeric {
                namespace: 0,
                identifier,
            } => identifier,
            other @ (UaNodeId::Numeric { .. }
            | UaNodeId::String { .. }
            | UaNodeId::Guid { .. }
            | UaNodeId::ByteString { .. }) => {
                return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                    "expected namespace-0 numeric service NodeId, got {other}"
                ))));
            }
        };
        if service_id == NODE_SERVICE_FAULT {
            let fault_hdr =
                decode_service_fault(&mut cursor).map_err(OpcuaCallError::PostSendTransport)?;
            let err = codec_err(format!(
                "OPC-UA ServiceFault (handle={}, status={})",
                fault_hdr.request_handle, fault_hdr.service_result
            ));
            if fault_hdr.service_result.is_dead_session_or_channel() {
                return Err(OpcuaCallError::DeadSession(err));
            }
            self.last_activity = Instant::now();
            return Err(OpcuaCallError::SessionHealthy(err));
        }
        if service_id != expected_response_node_id {
            return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                "unexpected OPC-UA response NodeId {service_id}, expected {expected_response_node_id}"
            ))));
        }
        let rest = assembled.get(cursor.position()..).ok_or_else(|| {
            OpcuaCallError::PostSendTransport(codec_err(
                "truncated OPC-UA service response payload",
            ))
        })?;
        self.last_activity = Instant::now();
        Ok(rest.to_vec())
    }

    fn unwrap_incoming_symmetric_chunk(
        &self,
        header: FrameHeader,
        body: &[u8],
    ) -> Result<(u32, u32, u32, u32, Vec<u8>), GateError> {
        if let Some(keys) = &self.active_keys {
            let mut sec_cur = ByteCursor::new(body);
            let resp_channel = sec_cur.read_u32()?;
            let resp_token = sec_cur.read_u32()?;
            let mut raw_frame = Vec::with_capacity(HEADER_LEN.saturating_add(body.len()));
            raw_frame.extend_from_slice(&header.encode());
            raw_frame.extend_from_slice(body);
            let plain_seq_body = unprotect_symmetric_chunk(
                self.security_policy,
                self.security_mode,
                &raw_frame,
                &keys.server,
            )?;
            let mut cur = ByteCursor::new(&plain_seq_body);
            let seq = cur.read_u32()?;
            let resp_req_id = cur.read_u32()?;
            let rest = plain_seq_body
                .get(cur.position()..)
                .ok_or_else(|| codec_err("decrypted symmetric chunk missing body"))?;
            Ok((resp_channel, resp_token, seq, resp_req_id, rest.to_vec()))
        } else {
            let mut cur = ByteCursor::new(body);
            let resp_channel = cur.read_u32()?;
            let resp_token = cur.read_u32()?;
            let seq = cur.read_u32()?;
            let resp_req_id = cur.read_u32()?;
            let rest = body
                .get(cur.position()..)
                .ok_or_else(|| codec_err("plaintext symmetric chunk missing body"))?;
            Ok((resp_channel, resp_token, seq, resp_req_id, rest.to_vec()))
        }
    }

    fn verify_server_sequence(&mut self, seq: u32) -> Result<(), GateError> {
        if let Some(prev) = self.last_server_seq {
            let delta = seq.wrapping_sub(prev);
            if delta == 0 || delta >= MAX_SEQ_FORWARD_WINDOW {
                return Err(codec_err(format!(
                    "OPC-UA server sequence replay/out-of-order detected (prev={prev}, got={seq})"
                )));
            }
        }
        self.last_server_seq = Some(seq);
        Ok(())
    }

    async fn fetch_endpoints(
        &mut self,
        endpoint_url: &str,
    ) -> Result<Vec<EndpointDescription>, GateError> {
        let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), 2, self.timeout_ms);
        let payload = encode_get_endpoints_request(&req_header, endpoint_url)?;
        let resp_bytes = self
            .exchange_msg(
                NODE_GET_ENDPOINTS_REQUEST,
                NODE_GET_ENDPOINTS_RESPONSE,
                &payload,
            )
            .await
            .map_err(OpcuaCallError::into_gate_error)?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, endpoints) = decode_get_endpoints_response(&mut cursor)?;
        resp_header.verify_service_result()?;
        Ok(endpoints)
    }

    async fn create_session(
        &mut self,
        endpoint_url: &str,
    ) -> Result<CreateSessionOutcome, GateError> {
        let client_nonce = if self.security_policy.is_none() {
            None
        } else {
            Some(generate_nonce(self.security_policy.nonce_len())?)
        };
        let client_cert = self.pki.as_ref().map(LoadedPki::client_cert_der);
        let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), 2, self.timeout_ms);
        let payload = encode_create_session_request_secure(
            &req_header,
            endpoint_url,
            SESSION_NAME,
            DEFAULT_SESSION_TIMEOUT_MS,
            client_nonce.as_deref(),
            client_cert,
        )?;
        let resp_bytes = self
            .exchange_msg(
                NODE_CREATE_SESSION_REQUEST,
                NODE_CREATE_SESSION_RESPONSE,
                &payload,
            )
            .await
            .map_err(OpcuaCallError::into_gate_error)?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let resp = CreateSessionResponse::decode(&mut cursor)?;
        resp.response_header.verify_service_result()?;

        if !self.security_policy.is_none() {
            let pki = self.pki.as_ref().ok_or_else(|| {
                codec_err("missing LoadedPki for secured CreateSessionResponse verification")
            })?;
            let wire_server_cert = resp.server_certificate.as_deref().ok_or_else(|| {
                codec_err("secured CreateSessionResponse missing serverCertificate")
            })?;
            pki.verify_server_cert_matches(wire_server_cert, None)?;
            let wire_server_nonce = resp
                .server_nonce
                .as_deref()
                .ok_or_else(|| codec_err("secured CreateSessionResponse missing serverNonce"))?;
            if wire_server_nonce.len() < self.security_policy.nonce_len() {
                return Err(codec_err("CreateSessionResponse serverNonce too short"));
            }
            let c_nonce = client_nonce
                .as_deref()
                .ok_or_else(|| codec_err("missing client session nonce"))?;
            let sig = resp.server_signature.as_ref().ok_or_else(|| {
                codec_err("secured CreateSessionResponse missing serverSignature")
            })?;
            let alg = sig.algorithm.as_deref().ok_or_else(|| {
                codec_err("CreateSessionResponse serverSignature missing algorithm")
            })?;
            let sig_bytes = sig.signature.as_deref().ok_or_else(|| {
                codec_err("CreateSessionResponse serverSignature missing signature")
            })?;
            verify_session_signature(
                self.security_policy,
                pki.server_public_key(),
                pki.client_cert_der(),
                c_nonce,
                alg,
                sig_bytes,
            )?;
        }

        self.auth_token = resp.authentication_token;
        self.idle_replace_after = session_idle_replace_delay(resp.revised_session_timeout);
        self.last_activity = Instant::now();
        Ok(CreateSessionOutcome {
            server_nonce: resp.server_nonce,
            endpoints: resp.server_endpoints,
        })
    }

    async fn activate_session(
        &mut self,
        auth: &OpcuaAuth,
        token_policy: &UserTokenPolicy,
        server_nonce: Option<&[u8]>,
    ) -> Result<(), GateError> {
        let client_signature = if self.security_policy.is_none() {
            SignatureData::default()
        } else {
            let pki = self.pki.as_ref().ok_or_else(|| {
                codec_err("missing LoadedPki for ActivateSession clientSignature")
            })?;
            let nonce = server_nonce.ok_or_else(|| {
                codec_err("missing serverNonce for ActivateSession clientSignature")
            })?;
            let (alg, sig) = compute_session_signature(
                self.security_policy,
                pki.client_key(),
                pki.server_cert_der(),
                nonce,
            )?;
            SignatureData {
                algorithm: Some(alg),
                signature: Some(sig),
            }
        };

        let (token_type_id, token_body, user_token_signature) = build_identity_token_and_sig(
            auth,
            token_policy,
            self.security_policy,
            self.security_mode,
            self.pki.as_ref(),
            server_nonce,
        )?;

        let req_header = RequestHeader::new(self.auth_token.clone(), 3, self.timeout_ms);
        let payload = encode_activate_session_request_with_signatures(
            &req_header,
            &client_signature,
            token_type_id,
            &token_body,
            &user_token_signature,
        )?;
        let resp_bytes = self
            .exchange_msg(
                NODE_ACTIVATE_SESSION_REQUEST,
                NODE_ACTIVATE_SESSION_RESPONSE,
                &payload,
            )
            .await
            .map_err(OpcuaCallError::into_gate_error)?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let resp_header = decode_activate_session_response(&mut cursor)?;
        resp_header.verify_service_result()
    }

    async fn read_namespace_array(&mut self) -> Result<NamespaceTable, OpcuaCallError> {
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let node_id = UaNodeId::numeric(0, NODE_SERVER_NAMESPACE_ARRAY);
        let payload =
            encode_read_request(&req_header, &node_id).map_err(OpcuaCallError::PreSendTransport)?;
        let resp_bytes = self
            .exchange_msg(NODE_READ_REQUEST, NODE_READ_RESPONSE, &payload)
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) =
            decode_read_response(&mut cursor).map_err(OpcuaCallError::PostSendTransport)?;
        verify_service_result_for_call(&resp_header)?;
        let [data_value] = results.as_slice() else {
            return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                "OPC-UA NamespaceArray ReadResponse returned {} values, expected 1",
                results.len()
            ))));
        };
        if let Some(status) = data_value.status
            && !status.is_good()
        {
            return Err(classify_status_error(
                status,
                codec_err(format!(
                    "OPC-UA NamespaceArray read failed with status {status}"
                )),
            ));
        }
        let Some(variant) = &data_value.value else {
            return Err(OpcuaCallError::SessionHealthy(codec_err(
                "OPC-UA NamespaceArray read returned no value",
            )));
        };
        NamespaceTable::from_variant(variant).map_err(OpcuaCallError::SessionHealthy)
    }

    async fn resolve_node_target(
        &mut self,
        target: &UaNodeTarget,
    ) -> Result<UaNodeId, OpcuaCallError> {
        match target {
            UaNodeTarget::Indexed(node_id) => Ok(node_id.clone()),
            UaNodeTarget::NamespaceUri { .. } => {
                if self.namespace_table.is_none() {
                    let table = self.read_namespace_array().await?;
                    self.namespace_table = Some(table);
                }
                let Some(table) = self.namespace_table.as_ref() else {
                    return Err(OpcuaCallError::SessionHealthy(codec_err(
                        "OPC-UA NamespaceArray unavailable for target resolution",
                    )));
                };
                table
                    .resolve_target(target)
                    .map_err(OpcuaCallError::SessionHealthy)
            }
        }
    }

    async fn read_value(
        &mut self,
        target: &UaNodeTarget,
        expected_type: DataType,
    ) -> Result<TagValue, OpcuaCallError> {
        let node_id = self.resolve_node_target(target).await?;
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let payload =
            encode_read_request(&req_header, &node_id).map_err(OpcuaCallError::PreSendTransport)?;
        let resp_bytes = self
            .exchange_msg(NODE_READ_REQUEST, NODE_READ_RESPONSE, &payload)
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) =
            decode_read_response(&mut cursor).map_err(OpcuaCallError::PostSendTransport)?;
        verify_service_result_for_call(&resp_header)?;
        let [data_value] = results.as_slice() else {
            return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                "OPC-UA ReadResponse returned {} values, expected 1",
                results.len()
            ))));
        };
        if let Some(status) = data_value.status
            && !status.is_good()
        {
            return Err(classify_status_error(
                status,
                codec_err(format!(
                    "OPC-UA read for `{node_id}` failed with status {status}"
                )),
            ));
        }
        let Some(variant) = &data_value.value else {
            return Err(OpcuaCallError::SessionHealthy(codec_err(format!(
                "OPC-UA read for `{node_id}` returned no value"
            ))));
        };
        let tag_value = variant.to_tag_value().map_err(classify_gate_error)?;
        if tag_value.data_type() != expected_type {
            return Err(OpcuaCallError::SessionHealthy(GateError::TypeMismatch {
                expected: expected_type.as_str(),
                actual: tag_value.data_type().as_str(),
            }));
        }
        if let Some(scalar_type) = variant.scalar_type() {
            self.cache_node_type(&node_id, scalar_type);
        }
        Ok(tag_value)
    }

    fn cache_node_type(&mut self, node_id: &UaNodeId, scalar_type: OpcuaScalarType) {
        cache_node_type_in_map(&mut self.node_types, node_id, scalar_type);
    }

    async fn resolve_target_scalar_type(
        &mut self,
        node_id: &UaNodeId,
    ) -> Result<OpcuaScalarType, OpcuaCallError> {
        if let Some(&cached) = self.node_types.get(node_id) {
            return Ok(cached);
        }
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let payload = encode_read_attribute_request(&req_header, node_id, ATTRIBUTE_ID_DATA_TYPE)
            .map_err(OpcuaCallError::PreSendTransport)?;
        let resp_bytes = self
            .exchange_msg(NODE_READ_REQUEST, NODE_READ_RESPONSE, &payload)
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) =
            decode_read_response(&mut cursor).map_err(OpcuaCallError::PostSendTransport)?;
        verify_service_result_for_call(&resp_header)?;
        let [data_value] = results.as_slice() else {
            return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                "OPC-UA DataType ReadResponse returned {} values, expected 1",
                results.len()
            ))));
        };
        if let Some(status) = data_value.status
            && !status.is_good()
        {
            return Err(classify_status_error(
                status,
                codec_err(format!(
                    "OPC-UA DataType read for `{node_id}` failed with status {status}"
                )),
            ));
        }
        let Some(variant) = &data_value.value else {
            return Err(OpcuaCallError::SessionHealthy(codec_err(format!(
                "OPC-UA DataType read for `{node_id}` returned no value"
            ))));
        };
        let Variant::NodeId(dt_node) = variant else {
            return Err(OpcuaCallError::SessionHealthy(codec_err(format!(
                "OPC-UA DataType read for `{node_id}` returned non-NodeId variant type ID {}",
                variant.type_id()
            ))));
        };
        let scalar_type =
            OpcuaScalarType::from_data_type_node_id(dt_node).map_err(classify_gate_error)?;
        self.cache_node_type(node_id, scalar_type);
        Ok(scalar_type)
    }

    async fn write_value(
        &mut self,
        target: &UaNodeTarget,
        value: &TagValue,
        write_dispatched: &Arc<AtomicBool>,
    ) -> Result<(), OpcuaCallError> {
        let node_id = self
            .resolve_node_target(target)
            .await
            .map_err(demote_post_send_to_pre_send)?;
        let target_type = self
            .resolve_target_scalar_type(&node_id)
            .await
            .map_err(demote_post_send_to_pre_send)?;
        let variant =
            Variant::from_tag_value_for_type(value, target_type).map_err(classify_gate_error)?;
        let req_header = RequestHeader::new(self.auth_token.clone(), 4, self.timeout_ms);
        let data_value = DataValue::from_variant(variant);
        let payload = encode_write_request(&req_header, &node_id, &data_value)
            .map_err(OpcuaCallError::PreSendTransport)?;
        let resp_bytes = self
            .exchange_msg_tracked(
                NODE_WRITE_REQUEST,
                NODE_WRITE_RESPONSE,
                &payload,
                Some(write_dispatched),
            )
            .await?;
        let mut cursor = ByteCursor::new(&resp_bytes);
        let (resp_header, results) =
            decode_write_response(&mut cursor).map_err(OpcuaCallError::PostSendTransport)?;
        verify_service_result_for_call(&resp_header)?;
        let [status] = results.as_slice() else {
            return Err(OpcuaCallError::PostSendTransport(codec_err(format!(
                "OPC-UA WriteResponse returned {} status codes, expected 1",
                results.len()
            ))));
        };
        if !status.is_good() {
            return Err(classify_status_error(
                *status,
                codec_err(format!(
                    "OPC-UA write for `{node_id}` failed with status {status}"
                )),
            ));
        }
        Ok(())
    }

    async fn close_best_effort(&mut self) {
        let _timed = tokio::time::timeout(CLOSE_BEST_EFFORT_TIMEOUT, async {
            let req_header = RequestHeader::new(self.auth_token.clone(), 5, self.timeout_ms);
            if let Ok(payload) = encode_close_session_request(&req_header, true)
                && self
                    .send_symmetric_message(MessageType::Msg, NODE_CLOSE_SESSION_REQUEST, &payload)
                    .await
                    .is_ok()
            {
                let _close_ack = read_frame(&mut self.stream).await;
            }
            let clo_header = RequestHeader::new(UaNodeId::numeric(0, 0), 6, self.timeout_ms);
            let mut writer = ByteWriter::with_capacity(32);
            if clo_header.encode(&mut writer).is_ok() {
                let _sent = self
                    .send_symmetric_message(
                        MessageType::Clo,
                        NODE_CLOSE_SECURE_CHANNEL_REQUEST,
                        writer.as_slice(),
                    )
                    .await;
            }
            let _shutdown = self.stream.shutdown().await;
        })
        .await;
    }
}

struct CreateSessionOutcome {
    server_nonce: Option<Vec<u8>>,
    endpoints: Vec<EndpointDescription>,
}

struct OpnChannelRequest<'a> {
    channel_id: u32,
    request_type: u32,
    seq: u32,
    req_id: u32,
    timeout_ms: u32,
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    pki: Option<&'a LoadedPki>,
}

#[derive(Debug)]
struct OpnChannelOutcome {
    channel_id: u32,
    token_id: u32,
    keys: Option<SymmetricKeyPair>,
    renew_at: Instant,
}

fn build_identity_token_and_sig(
    auth: &OpcuaAuth,
    token_policy: &UserTokenPolicy,
    channel_policy: OpcuaSecurityPolicy,
    channel_mode: OpcuaSecurityMode,
    pki: Option<&LoadedPki>,
    server_nonce: Option<&[u8]>,
) -> Result<(u32, Vec<u8>, SignatureData), GateError> {
    let token_policy_sec = match token_policy.security_policy_uri.as_deref() {
        Some(uri) if !uri.is_empty() => OpcuaSecurityPolicy::from_uri(uri)?,
        Some(_) | None => channel_policy,
    };
    match auth {
        OpcuaAuth::Anonymous => Ok((
            NODE_ANONYMOUS_IDENTITY_TOKEN,
            encode_anonymous_identity_token(&token_policy.policy_id)?,
            SignatureData::default(),
        )),
        OpcuaAuth::UsernamePassword { username, password } => {
            if token_policy_sec.is_none() {
                if channel_mode == OpcuaSecurityMode::Sign {
                    return Err(codec_err(
                        "refusing plaintext UserNameIdentityToken over Sign-only channel",
                    ));
                }
                return Ok((
                    NODE_USERNAME_IDENTITY_TOKEN,
                    encode_username_identity_token(
                        &token_policy.policy_id,
                        username,
                        password.as_str(),
                    )?,
                    SignatureData::default(),
                ));
            }
            let pki = pki.ok_or_else(|| {
                codec_err("encrypting UserNameIdentityToken requires pinned server PKI")
            })?;
            let nonce = server_nonce.ok_or_else(|| {
                codec_err("encrypting UserNameIdentityToken requires serverNonce")
            })?;
            let encrypted = encrypt_username_password(
                token_policy_sec,
                pki.server_public_key(),
                password.as_str(),
                nonce,
            )?;
            Ok((
                NODE_USERNAME_IDENTITY_TOKEN,
                encode_encrypted_username_identity_token(
                    &token_policy.policy_id,
                    username,
                    &encrypted,
                    token_policy_sec.password_encryption_uri(),
                )?,
                SignatureData::default(),
            ))
        }
        OpcuaAuth::X509Certificate => {
            let pki = pki.ok_or_else(|| {
                codec_err("X509IdentityToken requires client certificate and key PKI")
            })?;
            let nonce = server_nonce.ok_or_else(|| {
                codec_err("X509IdentityToken requires serverNonce for userTokenSignature")
            })?;
            let sig_policy = if token_policy_sec.is_none() {
                if channel_policy.is_none() {
                    OpcuaSecurityPolicy::Basic256Sha256
                } else {
                    channel_policy
                }
            } else {
                token_policy_sec
            };
            let (alg, sig) = compute_session_signature(
                sig_policy,
                pki.client_key(),
                pki.server_cert_der(),
                nonce,
            )?;
            Ok((
                NODE_X509_IDENTITY_TOKEN,
                encode_x509_identity_token(&token_policy.policy_id, pki.client_cert_der())?,
                SignatureData {
                    algorithm: Some(alg),
                    signature: Some(sig),
                },
            ))
        }
    }
}

fn select_user_token_policy(
    endpoints: &[EndpointDescription],
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    auth: &OpcuaAuth,
) -> Result<UserTokenPolicy, GateError> {
    if endpoints.is_empty() {
        if !policy.is_none() {
            return Err(codec_err(
                "secured OPC-UA server returned no endpoints for UserTokenPolicy negotiation",
            ));
        }
        return Ok(match auth {
            OpcuaAuth::Anonymous => UserTokenPolicy {
                policy_id: ANONYMOUS_POLICY_ID.to_owned(),
                token_type: UserTokenType::Anonymous,
                security_policy_uri: None,
            },
            OpcuaAuth::UsernamePassword { .. } => UserTokenPolicy {
                policy_id: USERNAME_POLICY_ID.to_owned(),
                token_type: UserTokenType::UserName,
                security_policy_uri: None,
            },
            OpcuaAuth::X509Certificate => UserTokenPolicy {
                policy_id: "x509".to_owned(),
                token_type: UserTokenType::Certificate,
                security_policy_uri: None,
            },
        });
    }

    let wanted_type = match auth {
        OpcuaAuth::Anonymous => UserTokenType::Anonymous,
        OpcuaAuth::UsernamePassword { .. } => UserTokenType::UserName,
        OpcuaAuth::X509Certificate => UserTokenType::Certificate,
    };
    let target_uri = policy.as_uri();
    let target_mode = mode.wire_value();
    for ep in endpoints {
        if ep.security_policy_uri == target_uri
            && ep.security_mode == target_mode
            && let Some(token) = ep
                .user_identity_tokens
                .iter()
                .find(|tok| tok.token_type == wanted_type)
        {
            return Ok(token.clone());
        }
    }
    Err(codec_err(format!(
        "OPC-UA server does not advertise matching {wanted_type:?} token policy for {} / {}",
        policy.label(),
        mode.label()
    )))
}

fn exceeds_max_message_size(len: usize) -> bool {
    len > MAX_MESSAGE_SIZE
}

fn token_renewal_delay(revised_lifetime_ms: u32) -> Duration {
    let renew_ms = (u64::from(revised_lifetime_ms).saturating_mul(3)) / 4;
    Duration::from_millis(renew_ms).max(MIN_RENEW_INTERVAL)
}

fn token_renewal_deadline(revised_lifetime_ms: u32) -> Instant {
    let delay = token_renewal_delay(revised_lifetime_ms);
    Instant::now()
        .checked_add(delay)
        .unwrap_or_else(Instant::now)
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

async fn open_or_renew_secure_channel(
    stream: &mut TcpStream,
    req: OpnChannelRequest<'_>,
) -> Result<OpnChannelOutcome, GateError> {
    if req.policy.is_none() {
        open_or_renew_plaintext_channel(stream, &req).await
    } else {
        open_or_renew_protected_channel(stream, &req).await
    }
}

async fn open_or_renew_plaintext_channel(
    stream: &mut TcpStream,
    req: &OpnChannelRequest<'_>,
) -> Result<OpnChannelOutcome, GateError> {
    let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), req.req_id, req.timeout_ms);
    let payload = encode_open_secure_channel_request_with_params(
        &req_header,
        &OpenSecureChannelParams {
            request_type: req.request_type,
            security_mode: OpcuaSecurityMode::None.wire_value(),
            client_nonce: None,
            requested_lifetime_ms: DEFAULT_CHANNEL_LIFETIME_MS,
        },
    )?;
    let frame = encode_opn_frame(
        req.channel_id,
        req.seq,
        req.req_id,
        NODE_OPEN_SECURE_CHANNEL_REQUEST,
        &payload,
    )?;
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
    Ok(OpnChannelOutcome {
        channel_id: channel_resp.channel_id,
        token_id: channel_resp.token_id,
        keys: None,
        renew_at: token_renewal_deadline(channel_resp.revised_lifetime),
    })
}

async fn open_or_renew_protected_channel(
    stream: &mut TcpStream,
    req: &OpnChannelRequest<'_>,
) -> Result<OpnChannelOutcome, GateError> {
    let pki = req
        .pki
        .ok_or_else(|| codec_err("secured OPC-UA OpenSecureChannel requires LoadedPki"))?;
    let client_nonce = send_protected_opn_request(stream, req, pki).await?;
    decode_protected_opn_response(stream, req, pki, &client_nonce).await
}

async fn send_protected_opn_request(
    stream: &mut TcpStream,
    req: &OpnChannelRequest<'_>,
    pki: &LoadedPki,
) -> Result<Vec<u8>, GateError> {
    let req_header = RequestHeader::new(UaNodeId::numeric(0, 0), req.req_id, req.timeout_ms);
    let client_nonce = generate_nonce(req.policy.nonce_len())?;
    let asym_hdr = AsymmetricSecurityHeader {
        channel_id: req.channel_id,
        security_policy_uri: req.policy.as_uri().to_owned(),
        sender_certificate: Some(pki.client_cert_der().to_vec()),
        receiver_cert_thumbprint: Some(pki.server_thumbprint().to_vec()),
    };
    let asym_hdr_bytes = asym_hdr.encode()?;
    let payload = encode_open_secure_channel_request_with_params(
        &req_header,
        &OpenSecureChannelParams {
            request_type: req.request_type,
            security_mode: req.mode.wire_value(),
            client_nonce: Some(&client_nonce),
            requested_lifetime_ms: DEFAULT_CHANNEL_LIFETIME_MS,
        },
    )?;
    let mut seq_body = ByteWriter::with_capacity(payload.len().saturating_add(16));
    seq_body.write_u32(req.seq);
    seq_body.write_u32(req.req_id);
    seq_body.write_node_id(&UaNodeId::numeric(0, NODE_OPEN_SECURE_CHANNEL_REQUEST))?;
    seq_body.write_bytes(&payload);
    let wire_frame = protect_opn_frame(
        req.policy,
        req.mode,
        &asym_hdr_bytes,
        seq_body.as_slice(),
        pki.client_key(),
        pki.server_public_key(),
    )?;
    write_all_frame(stream, &wire_frame).await?;
    Ok(client_nonce)
}

async fn decode_protected_opn_response(
    stream: &mut TcpStream,
    req: &OpnChannelRequest<'_>,
    pki: &LoadedPki,
    client_nonce: &[u8],
) -> Result<OpnChannelOutcome, GateError> {
    let (header, body) = read_frame(stream).await?;
    if header.msg_type != MessageType::Opn {
        return Err(codec_err(format!(
            "expected UA-TCP OPN response, got {:?}",
            header.msg_type
        )));
    }
    let (resp_asym, asym_end) = AsymmetricSecurityHeader::decode_with_offset(&body)?;
    if resp_asym.security_policy_uri != req.policy.as_uri() {
        return Err(codec_err(format!(
            "server OPN SecurityPolicy `{}` does not match `{}`",
            resp_asym.security_policy_uri,
            req.policy.as_uri()
        )));
    }
    let resp_server_cert = resp_asym
        .sender_certificate
        .as_deref()
        .ok_or_else(|| codec_err("secured OPN response missing server SenderCertificate"))?;
    pki.verify_server_cert_matches(resp_server_cert, None)?;
    let asym_slice = body
        .get(..asym_end)
        .ok_or_else(|| codec_err("OPN asymmetric header slice out of bounds"))?;
    let protected_slice = body
        .get(asym_end..)
        .ok_or_else(|| codec_err("OPN protected payload slice out of bounds"))?;
    let plain_seq_body = unprotect_opn_frame(
        req.policy,
        req.mode,
        OpnFrameSlices {
            header_prefix_8: &header.encode(),
            asym_header: asym_slice,
            protected_payload: protected_slice,
        },
        pki.server_public_key(),
        pki.client_key(),
    )?;
    let mut cur = ByteCursor::new(&plain_seq_body);
    let _resp_seq = cur.read_u32()?;
    let resp_req_id = cur.read_u32()?;
    if resp_req_id != req.req_id {
        return Err(codec_err("OPC-UA OPN response request_id mismatch"));
    }
    let service_id = match cur.read_node_id()? {
        UaNodeId::Numeric {
            namespace: 0,
            identifier,
        } => identifier,
        other @ (UaNodeId::Numeric { .. }
        | UaNodeId::String { .. }
        | UaNodeId::Guid { .. }
        | UaNodeId::ByteString { .. }) => {
            return Err(codec_err(format!(
                "expected numeric OPN response NodeId, got {other}"
            )));
        }
    };
    if service_id != NODE_OPEN_SECURE_CHANNEL_RESPONSE {
        return Err(codec_err(format!(
            "unexpected OPN response NodeId {service_id}, expected {NODE_OPEN_SECURE_CHANNEL_RESPONSE}"
        )));
    }
    let channel_resp = OpenSecureChannelResponse::decode(&mut cur)?;
    channel_resp.response_header.verify_service_result()?;
    let server_nonce = channel_resp
        .server_nonce
        .as_deref()
        .ok_or_else(|| codec_err("secured OpenSecureChannelResponse missing serverNonce"))?;
    let keys = derive_symmetric_keys(req.policy, client_nonce, server_nonce)?;
    Ok(OpnChannelOutcome {
        channel_id: channel_resp.channel_id,
        token_id: channel_resp.token_id,
        keys: Some(keys),
        renew_at: token_renewal_deadline(channel_resp.revised_lifetime),
    })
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
    use super::super::protocol::decode_symmetric_prefix;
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
            password: zeroize::Zeroizing::new("super-secret-password".to_owned()),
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
            security: super::OpcuaSecurityConfig::default(),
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

    const fn plain_opn_req() -> super::OpnChannelRequest<'static> {
        super::OpnChannelRequest {
            channel_id: 0,
            request_type: super::TOKEN_REQUEST_TYPE_ISSUE,
            seq: 1,
            req_id: 1,
            timeout_ms: 1000,
            policy: super::OpcuaSecurityPolicy::None,
            mode: super::OpcuaSecurityMode::None,
            pki: None,
        }
    }

    fn test_plaintext_session(stream: tokio::net::TcpStream) -> super::OpcuaSession {
        super::OpcuaSession {
            stream,
            channel_id: 77,
            token_id: 88,
            auth_token: super::UaNodeId::numeric(0, 0),
            next_seq: 2,
            next_req_id: 2,
            last_server_seq: None,
            timeout_ms: 1000,
            security_policy: super::OpcuaSecurityPolicy::None,
            security_mode: super::OpcuaSecurityMode::None,
            pki: None,
            active_keys: None,
            token_renew_at: std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .unwrap(),
            idle_replace_after: std::time::Duration::from_secs(45),
            last_activity: std::time::Instant::now(),
            namespace_table: None,
            node_types: std::collections::BTreeMap::new(),
        }
    }

    fn sym_msg_frame(ch: u32, tok: u32, seq: u32, req_id: u32, svc: u32) -> Vec<u8> {
        super::encode_symmetric_frame(
            super::MessageType::Msg,
            super::SymmetricHeader {
                channel_id: ch,
                token_id: tok,
                sequence_number: seq,
                request_id: req_id,
            },
            svc,
            &[],
        )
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
        let opn_type_err = super::open_or_renew_secure_channel(&mut bad_opn_c, plain_opn_req())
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
        let opn_svc_err = super::open_or_renew_secure_channel(&mut svc_c, plain_opn_req())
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
        let ok_opn = super::open_or_renew_secure_channel(&mut ok_c, plain_opn_req())
            .await
            .unwrap();
        assert_eq!((ok_opn.channel_id, ok_opn.token_id), (77, 88));
        ok_task.await.unwrap();
    }

    #[tokio::test]
    async fn session_alloc_ids_and_exchange_msg_reject_mismatches() {
        use tokio::io::AsyncWriteExt;

        let (client, mut server) = loopback_pair().await;
        let mut sess = test_plaintext_session(client);
        assert_eq!(sess.alloc_ids(), (2, 2));
        assert_eq!(sess.alloc_ids(), (3, 3));

        for (reply_frame, expected_substr) in [
            (
                crate::opcua::protocol::encode_frame(super::MessageType::Ack, &[]).unwrap(),
                "expected UA-TCP MSG response",
            ),
            (
                sym_msg_frame(99, 88, 4, 4, 634),
                "channel/token ID mismatch",
            ),
            (
                sym_msg_frame(77, 99, 5, 5, 634),
                "channel/token ID mismatch",
            ),
            (sym_msg_frame(77, 88, 6, 999, 634), "request_id mismatch"),
            (
                sym_msg_frame(77, 88, 8, 8, 999),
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
            decode_symmetric_prefix(&cs_body).unwrap();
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
        let cs_resp = CreateSessionResponse::minimal(
            ResponseHeader::ok(2),
            UaNodeId::numeric(1, 10),
            UaNodeId::numeric(1, 20),
            60_000.0,
        )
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
            decode_symmetric_prefix(&act_body).unwrap();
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

    async fn mock_serve_connection_ops(
        stream: &mut tokio::net::TcpStream,
        recorded_writes: &mut Vec<super::super::codec::DataValue>,
        fail_next_read: &mut bool,
    ) -> usize {
        use super::super::codec::{DataValue, StatusCode, Variant};
        use super::super::protocol::{
            NODE_CLOSE_SECURE_CHANNEL_REQUEST, NODE_CLOSE_SESSION_REQUEST,
            NODE_CLOSE_SESSION_RESPONSE, NODE_READ_REQUEST, NODE_READ_RESPONSE, NODE_WRITE_REQUEST,
            NODE_WRITE_RESPONSE, ResponseHeader, decode_read_request, decode_write_request,
            encode_close_session_response, encode_read_response, encode_write_response,
        };

        let mut close_count = 0_usize;
        loop {
            let (hdr, body) = read_frame_timed(stream).await;
            if hdr.msg_type == super::MessageType::Clo {
                let (_, _, _, _, chan_close_svc, _) = decode_symmetric_prefix(&body).unwrap();
                assert_eq!(chan_close_svc, NODE_CLOSE_SECURE_CHANNEL_REQUEST);
                break;
            }
            let (op_ch, op_tok, op_seq_num, op_req_id, op_svc, op_off) =
                decode_symmetric_prefix(&body).unwrap();
            let op_sym = super::SymmetricHeader {
                channel_id: op_ch,
                token_id: op_tok,
                sequence_number: op_seq_num,
                request_id: op_req_id,
            };
            match op_svc {
                NODE_READ_REQUEST => {
                    let (_rh, items) =
                        decode_read_request(&mut super::ByteCursor::new(&body[op_off..])).unwrap();
                    assert_eq!(items.len(), 1);
                    let dv = if items[0].attribute_id == super::ATTRIBUTE_ID_DATA_TYPE {
                        DataValue::with_status(
                            Some(Variant::NodeId(
                                super::OpcuaScalarType::Double.to_data_type_node_id(),
                            )),
                            StatusCode::GOOD,
                        )
                    } else {
                        let fail = *fail_next_read;
                        *fail_next_read = true;
                        DataValue {
                            value: Some(Variant::Double(if fail { 9.5 } else { 42.5 })),
                            status: Some(if fail {
                                StatusCode::BAD_NODE_ID_UNKNOWN
                            } else {
                                StatusCode::GOOD
                            }),
                            source_timestamp: None,
                            source_picoseconds: None,
                            server_timestamp: None,
                            server_picoseconds: None,
                        }
                    };
                    let resp = encode_read_response(&ResponseHeader::ok(op_req_id), &[dv]).unwrap();
                    write_sym_msg(stream, op_sym, NODE_READ_RESPONSE, &resp).await;
                }
                NODE_WRITE_REQUEST => {
                    let (_wh, items) =
                        decode_write_request(&mut super::ByteCursor::new(&body[op_off..])).unwrap();
                    assert_eq!(items.len(), 1);
                    let next_val = items[0].value.clone();
                    let fail = !recorded_writes.is_empty();
                    recorded_writes.push(next_val);
                    let code = if fail {
                        StatusCode::BAD_NODE_ID_UNKNOWN
                    } else {
                        StatusCode::GOOD
                    };
                    let resp =
                        encode_write_response(&ResponseHeader::ok(op_req_id), &[code]).unwrap();
                    write_sym_msg(stream, op_sym, NODE_WRITE_RESPONSE, &resp).await;
                }
                NODE_CLOSE_SESSION_REQUEST => {
                    close_count = close_count.saturating_add(1);
                    let close_resp =
                        encode_close_session_response(&ResponseHeader::ok(op_req_id)).unwrap();
                    write_sym_msg(stream, op_sym, NODE_CLOSE_SESSION_RESPONSE, &close_resp).await;
                }
                other => panic!("unexpected OPC-UA service NodeId {other}"),
            }
        }
        close_count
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
            let mut tasks = Vec::new();
            for _conn_idx in 0..2_usize {
                let (mut stream, _) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut conn_writes: Vec<DataValue> = Vec::new();
                    mock_serve_handshake_and_session(&mut stream).await;
                    let mut fail_next_read = false;
                    let closes = mock_serve_connection_ops(
                        &mut stream,
                        &mut conn_writes,
                        &mut fail_next_read,
                    )
                    .await;
                    (conn_writes, closes)
                }));
            }
            let mut recorded_writes = Vec::new();
            let mut saw_close_frames = 0_usize;
            for task in tasks {
                let (mut writes, closes) = task.await.unwrap();
                recorded_writes.append(&mut writes);
                saw_close_frames = saw_close_frames.saturating_add(closes);
            }
            (recorded_writes, saw_close_frames)
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::Anonymous,
            security: super::OpcuaSecurityConfig::default(),
        });
        let user_connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::UsernamePassword {
                username: "op".to_owned(),
                password: zeroize::Zeroizing::new("pw".to_owned()),
            },
            security: super::OpcuaSecurityConfig::default(),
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

        connector.shutdown().await;
        user_connector.shutdown().await;

        let (recorded_writes, saw_close_frames) = server.await.unwrap();
        assert_eq!(saw_close_frames, 2);
        assert_eq!(recorded_writes.len(), 2);
        assert_eq!(recorded_writes[0].value, Some(Variant::Double(55.0)));
        assert_eq!(recorded_writes[1].value, Some(Variant::Double(66.0)));
    }

    #[test]
    fn sequence_renewal_token_policy_and_health_helpers() {
        assert_eq!(
            super::token_renewal_delay(10_000),
            std::time::Duration::from_millis(7_500)
        );
        assert_eq!(
            super::token_renewal_delay(500),
            std::time::Duration::from_millis(1_000)
        );
        assert_eq!(format!("{:?}", OpcuaAuth::Anonymous), "Anonymous");
        assert_eq!(
            format!("{:?}", OpcuaAuth::X509Certificate),
            "X509Certificate"
        );
        assert!(super::is_session_level_healthy_error(
            &GateError::TypeMismatch {
                expected: "float64",
                actual: "bool",
            }
        ));
        assert!(super::is_session_level_healthy_error(
            &GateError::ConnectorError {
                reason: "OPC-UA ServiceFault (status=Bad)".to_owned(),
            }
        ));
        assert!(!super::is_session_level_healthy_error(
            &GateError::ConnectorError {
                reason: "broken pipe".to_owned(),
            }
        ));

        let eps = vec![
            super::EndpointDescription {
                endpoint_url: "opc.tcp://plc:4840".to_owned(),
                server_certificate: None,
                security_mode: 2,
                security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
                    .to_owned(),
                user_identity_tokens: vec![super::UserTokenPolicy {
                    policy_id: "sign-only-user".to_owned(),
                    token_type: super::UserTokenType::UserName,
                    security_policy_uri: None,
                }],
            },
            super::EndpointDescription {
                endpoint_url: "opc.tcp://plc:4840".to_owned(),
                server_certificate: None,
                security_mode: 3,
                security_policy_uri: "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"
                    .to_owned(),
                user_identity_tokens: vec![super::UserTokenPolicy {
                    policy_id: "enc-user".to_owned(),
                    token_type: super::UserTokenType::UserName,
                    security_policy_uri: Some(String::new()),
                }],
            },
        ];
        let picked = super::select_user_token_policy(
            &eps,
            super::OpcuaSecurityPolicy::Basic256Sha256,
            super::OpcuaSecurityMode::SignAndEncrypt,
            &OpcuaAuth::UsernamePassword {
                username: "u".to_owned(),
                password: zeroize::Zeroizing::new("p".to_owned()),
            },
        )
        .unwrap();
        assert_eq!(picked.policy_id, "enc-user");
    }

    #[test]
    fn build_identity_token_fallbacks_and_empty_policy_selection() {
        let (tok_id, tok_bytes, _) = super::build_identity_token_and_sig(
            &OpcuaAuth::UsernamePassword {
                username: "u".to_owned(),
                password: zeroize::Zeroizing::new("p".to_owned()),
            },
            &super::UserTokenPolicy {
                policy_id: "plain-on-sign".to_owned(),
                token_type: super::UserTokenType::UserName,
                security_policy_uri: Some(String::new()),
            },
            super::OpcuaSecurityPolicy::None,
            super::OpcuaSecurityMode::None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(tok_id, super::NODE_USERNAME_IDENTITY_TOKEN);
        assert!(tok_bytes.len() > 10);

        let sign_err = super::build_identity_token_and_sig(
            &OpcuaAuth::UsernamePassword {
                username: "u".to_owned(),
                password: zeroize::Zeroizing::new("p".to_owned()),
            },
            &super::UserTokenPolicy {
                policy_id: "plain-on-sign".to_owned(),
                token_type: super::UserTokenType::UserName,
                security_policy_uri: None,
            },
            super::OpcuaSecurityPolicy::None,
            super::OpcuaSecurityMode::Sign,
            None,
            None,
        )
        .unwrap_err();
        assert!(sign_err.to_string().contains("Sign-only"));

        drop(
            super::build_identity_token_and_sig(
                &OpcuaAuth::UsernamePassword {
                    username: "u".to_owned(),
                    password: zeroize::Zeroizing::new("p".to_owned()),
                },
                &super::UserTokenPolicy {
                    policy_id: "enc-only".to_owned(),
                    token_type: super::UserTokenType::UserName,
                    security_policy_uri: Some(
                        super::OpcuaSecurityPolicy::Basic256Sha256
                            .as_uri()
                            .to_owned(),
                    ),
                },
                super::OpcuaSecurityPolicy::None,
                super::OpcuaSecurityMode::None,
                None,
                None,
            )
            .unwrap_err(),
        );
        assert!(!super::exceeds_max_message_size(super::MAX_MESSAGE_SIZE));
        assert!(super::exceeds_max_message_size(super::MAX_MESSAGE_SIZE + 1));

        let anon_pol = super::select_user_token_policy(
            &[],
            super::OpcuaSecurityPolicy::None,
            super::OpcuaSecurityMode::None,
            &OpcuaAuth::Anonymous,
        )
        .unwrap();
        assert_eq!(anon_pol.policy_id, super::ANONYMOUS_POLICY_ID);
        drop(
            super::select_user_token_policy(
                &[],
                super::OpcuaSecurityPolicy::Basic256Sha256,
                super::OpcuaSecurityMode::Sign,
                &OpcuaAuth::Anonymous,
            )
            .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn server_seq_session_open_and_uncached_vs_cached_retry() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let (c, _s) = loopback_pair().await;
        let mut sess = test_plaintext_session(c);
        sess.verify_server_sequence(10).unwrap();
        sess.verify_server_sequence(11).unwrap();
        drop(sess.verify_server_sequence(11).unwrap_err());
        drop(sess.verify_server_sequence(9).unwrap_err());

        let partial_x509 = super::OpcuaConfig {
            request_timeout: std::time::Duration::from_millis(500),
            auth: OpcuaAuth::X509Certificate,
            security: super::OpcuaSecurityConfig {
                policy: super::OpcuaSecurityPolicy::None,
                mode: super::OpcuaSecurityMode::None,
                client_cert_bytes: Some(b"only-cert".to_vec()),
                client_key_bytes: None,
                server_trust_cert_bytes: Some(b"srv".to_vec()),
                expected_server_app_uri: None,
            },
        };
        let open_err = super::OpcuaSession::open(
            "127.0.0.1",
            4840,
            "opc.tcp://127.0.0.1:4840",
            &partial_x509,
            500,
        )
        .await
        .unwrap_err();
        assert!(
            open_err
                .to_string()
                .contains("requires client certificate/key")
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let srv_conns = Arc::clone(&conns);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            srv_conns.fetch_add(1, Ordering::SeqCst);
            mock_serve_handshake_and_session(&mut s1).await;
            let _req1 = read_frame_timed(&mut s1).await;
            s1.shutdown().await.unwrap();
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            srv_conns.fetch_add(1, Ordering::SeqCst);
            mock_serve_handshake_and_session(&mut s2).await;
            let mut writes = Vec::new();
            let mut fail_next = false;
            let _closes = mock_serve_connection_ops(&mut s2, &mut writes, &mut fail_next).await;
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::Anonymous,
            security: super::OpcuaSecurityConfig::default(),
        });
        drop(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap_err(),
        );
        assert_eq!(conns.load(Ordering::SeqCst), 1);

        let ok = connector
            .read(&uri, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(ok, TagValue::float64(42.5).unwrap());
        assert_eq!(conns.load(Ordering::SeqCst), 2);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn cached_session_retry_on_drop_and_renew_channel() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let srv_conns = Arc::clone(&conns);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            srv_conns.fetch_add(1, Ordering::SeqCst);
            mock_serve_handshake_and_session(&mut s1).await;
            let (_, body1) = read_frame_timed(&mut s1).await;
            let (c1, t1, sq1, rq1, _, _) = decode_symmetric_prefix(&body1).unwrap();
            let resp1 = super::super::protocol::encode_read_response(
                &super::super::protocol::ResponseHeader::ok(rq1),
                &[super::super::codec::DataValue {
                    value: Some(super::super::codec::Variant::Double(12.5)),
                    status: Some(super::super::codec::StatusCode::GOOD),
                    source_timestamp: None,
                    source_picoseconds: None,
                    server_timestamp: None,
                    server_picoseconds: None,
                }],
            )
            .unwrap();
            write_sym_msg(
                &mut s1,
                super::SymmetricHeader {
                    channel_id: c1,
                    token_id: t1,
                    sequence_number: sq1,
                    request_id: rq1,
                },
                super::NODE_READ_RESPONSE,
                &resp1,
            )
            .await;
            let _req2 = read_frame_timed(&mut s1).await;
            s1.shutdown().await.unwrap();
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            srv_conns.fetch_add(1, Ordering::SeqCst);
            mock_serve_handshake_and_session(&mut s2).await;
            let mut writes = Vec::new();
            let mut fail_next = false;
            let _closes = mock_serve_connection_ops(&mut s2, &mut writes, &mut fail_next).await;
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(12.5).unwrap()
        );
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(42.5).unwrap()
        );
        assert_eq!(conns.load(Ordering::SeqCst), 2);
        connector.shutdown().await;
        srv.await.unwrap();

        let (cli_s, mut srv_s) = loopback_pair().await;
        let renew_srv = tokio::spawn(async move {
            let (hdr, body) = read_frame_timed(&mut srv_s).await;
            assert_eq!(hdr.msg_type, super::MessageType::Opn);
            let (_ch, svc, _) = super::decode_opn_prefix(&body).unwrap();
            assert_eq!(svc, super::NODE_OPEN_SECURE_CHANNEL_REQUEST);
            let resp = super::OpenSecureChannelResponse {
                response_header: super::super::protocol::ResponseHeader::ok(2),
                server_protocol_version: 0,
                channel_id: 77,
                token_id: 99,
                created_at: 0,
                revised_lifetime: 5000,
                server_nonce: None,
            }
            .encode()
            .unwrap();
            let frame =
                super::encode_opn_frame(77, 2, 2, super::NODE_OPEN_SECURE_CHANNEL_RESPONSE, &resp)
                    .unwrap();
            srv_s.write_all(&frame).await.unwrap();
        });
        let mut sess = test_plaintext_session(cli_s);
        sess.renew_secure_channel().await.unwrap();
        assert_eq!(sess.token_id, 99);
        renew_srv.await.unwrap();
    }

    async fn serve_uncached_then_cached_write_drop(
        listener: tokio::net::TcpListener,
        srv_conns: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncWriteExt;

        let (mut s1, _) = listener.accept().await.unwrap();
        srv_conns.fetch_add(1, Ordering::SeqCst);
        mock_serve_handshake_and_session(&mut s1).await;
        let _w1 = read_frame_timed(&mut s1).await;
        s1.shutdown().await.unwrap();
        drop(s1);

        let (mut s2, _) = listener.accept().await.unwrap();
        srv_conns.fetch_add(1, Ordering::SeqCst);
        mock_serve_handshake_and_session(&mut s2).await;
        let (dt_sym, dt_svc, _) = read_sym_request(&mut s2).await.unwrap();
        assert_eq!(dt_svc, super::NODE_READ_REQUEST);
        reply_sym_read_datatype(&mut s2, dt_sym, 11).await;
        let (w_sym, w_svc, _) = read_sym_request(&mut s2).await.unwrap();
        assert_eq!(w_svc, super::NODE_WRITE_REQUEST);
        reply_sym_write_ok(&mut s2, w_sym).await;
        let _drop_w = read_frame_timed(&mut s2).await;
        s2.shutdown().await.unwrap();
        drop(s2);

        let (mut s3, _) = listener.accept().await.unwrap();
        srv_conns.fetch_add(1, Ordering::SeqCst);
        mock_serve_handshake_and_session(&mut s3).await;
        let mut writes = Vec::new();
        let mut fail_next = false;
        let _closes = mock_serve_connection_ops(&mut s3, &mut writes, &mut fail_next).await;
    }

    #[tokio::test]
    async fn execute_write_uncached_drop_vs_cached_retry_counts_connections() {
        use ot_mcp_gate_core::domain::tag::TagValue;
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(serve_uncached_then_cached_write_drop(
            listener,
            Arc::clone(&conns),
        ));

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert!(matches!(
            connector
                .write(&uri, "ns=2;s=Temp", &TagValue::float64(1.0).unwrap())
                .await
                .unwrap_err(),
            GateError::ConnectorError { .. }
        ));
        assert_eq!(conns.load(Ordering::SeqCst), 1);

        connector
            .write(&uri, "ns=2;s=Temp", &TagValue::float64(2.0).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            connector
                .write(&uri, "ns=2;s=Temp", &TagValue::float64(3.0).unwrap())
                .await
                .unwrap_err(),
            GateError::WriteOutcomeUnknown { .. }
        ));
        assert_eq!(conns.load(Ordering::SeqCst), 2);

        connector
            .write(&uri, "ns=2;s=Temp", &TagValue::float64(4.0).unwrap())
            .await
            .unwrap();
        assert_eq!(conns.load(Ordering::SeqCst), 3);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    fn build_test_pki_cert(uri: &str) -> (Vec<u8>, Vec<u8>, rsa::PrivateKey) {
        use rsa::pkcs8::EncodePrivateKey;
        use sha2::Sha256;
        use std::str::FromStr;
        use x509_cert::builder::{Builder, CertificateBuilder, profile};
        use x509_cert::der::Encode;
        use x509_cert::der::asn1::Ia5String;
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::Validity;

        let priv_key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let sign_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key.clone());
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&priv_key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=opcua-unit,O=OT-MCP-Gate,C=US").unwrap();
        let validity = Validity::from_now(std::time::Duration::from_secs(3600)).unwrap();
        let mut builder = CertificateBuilder::new(
            profile::cabf::Root::new(false, subject).unwrap(),
            SerialNumber::from(55_u32),
            validity,
            spki,
        )
        .unwrap();
        builder
            .add_extension(&SubjectAltName(vec![
                GeneralName::UniformResourceIdentifier(Ia5String::new(uri).unwrap()),
            ]))
            .unwrap();
        let cert_der = builder.build(&sign_key).unwrap().to_der().unwrap();
        let key_der = priv_key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        (cert_der, key_der, priv_key)
    }

    #[tokio::test]
    async fn protected_opn_decode_rejections_verify_every_header_check() {
        use super::super::security::{
            OpcuaSecurityConfig, OpcuaSecurityMode, OpcuaSecurityPolicy, protect_opn_frame,
        };
        use tokio::io::AsyncWriteExt;

        let (c_der, c_key_der, c_priv) = build_test_pki_cert("urn:client");
        let (s_der, _, s_priv) = build_test_pki_cert("urn:server");
        let sec_cfg = OpcuaSecurityConfig {
            policy: OpcuaSecurityPolicy::Basic256Sha256,
            mode: OpcuaSecurityMode::SignAndEncrypt,
            client_cert_bytes: Some(c_der),
            client_key_bytes: Some(zeroize::Zeroizing::new(c_key_der)),
            server_trust_cert_bytes: Some(s_der.clone()),
            expected_server_app_uri: Some("urn:server".to_owned()),
        };
        let pki = super::LoadedPki::load(&sec_cfg).unwrap();
        let opn_req = super::OpnChannelRequest {
            channel_id: 0,
            request_type: super::TOKEN_REQUEST_TYPE_ISSUE,
            seq: 1,
            req_id: 1,
            timeout_ms: 1000,
            policy: OpcuaSecurityPolicy::Basic256Sha256,
            mode: OpcuaSecurityMode::SignAndEncrypt,
            pki: Some(&pki),
        };

        let (mut c_bad, mut s_bad) = loopback_pair().await;
        let bad_srv = tokio::spawn(async move {
            for case in 0..4_usize {
                let (_hdr, _body) = read_frame_timed(&mut s_bad).await;
                if case == 0 {
                    let f = crate::opcua::protocol::encode_frame(super::MessageType::Msg, b"x")
                        .unwrap();
                    s_bad.write_all(&f).await.unwrap();
                    continue;
                }
                let bad_asym = super::AsymmetricSecurityHeader {
                    channel_id: 1,
                    security_policy_uri: if case == 1 {
                        OpcuaSecurityPolicy::Aes128Sha256RsaOaep.as_uri().to_owned()
                    } else {
                        OpcuaSecurityPolicy::Basic256Sha256.as_uri().to_owned()
                    },
                    sender_certificate: if case == 2 { None } else { Some(s_der.clone()) },
                    receiver_cert_thumbprint: None,
                }
                .encode()
                .unwrap();
                let mut sb = super::ByteWriter::with_capacity(64);
                sb.write_u32(1);
                sb.write_u32(if case == 3 { 999 } else { 1 });
                let f = if case == 3 {
                    protect_opn_frame(
                        OpcuaSecurityPolicy::Basic256Sha256,
                        OpcuaSecurityMode::SignAndEncrypt,
                        &bad_asym,
                        sb.as_slice(),
                        &s_priv,
                        &c_priv.to_public_key(),
                    )
                    .unwrap()
                } else {
                    let mut raw = Vec::new();
                    let tlen = u32::try_from(8_usize.saturating_add(bad_asym.len())).unwrap();
                    raw.extend_from_slice(b"OPNF");
                    raw.extend_from_slice(&tlen.to_le_bytes());
                    raw.extend_from_slice(&bad_asym);
                    raw
                };
                s_bad.write_all(&f).await.unwrap();
            }
        });
        for _ in 0..4 {
            let _c_nonce = super::send_protected_opn_request(&mut c_bad, &opn_req, &pki)
                .await
                .unwrap();
            drop(
                super::decode_protected_opn_response(&mut c_bad, &opn_req, &pki, &[7_u8; 32])
                    .await
                    .unwrap_err(),
            );
        }
        bad_srv.await.unwrap();
    }

    async fn read_sym_plain(
        s: &mut tokio::net::TcpStream,
        policy: super::OpcuaSecurityPolicy,
        mode: super::OpcuaSecurityMode,
        keys: &super::super::security::SymmetricKeys,
    ) -> (u32, u32) {
        let (hdr, body) = read_frame_timed(s).await;
        let mut raw = hdr.encode().to_vec();
        raw.extend_from_slice(&body);
        let plain =
            super::super::security::unprotect_symmetric_chunk(policy, mode, &raw, keys).unwrap();
        let mut cur = super::ByteCursor::new(&plain);
        let _sq = cur.read_u32().unwrap();
        let rq = cur.read_u32().unwrap();
        (rq, u32::try_from(plain.len()).unwrap())
    }

    async fn write_sym_plain(
        s: &mut tokio::net::TcpStream,
        keys: &super::super::security::SymmetricKeys,
        seq: u32,
        rq: u32,
        svc: u32,
        payload: &[u8],
    ) {
        use tokio::io::AsyncWriteExt;

        let mut b = super::ByteWriter::with_capacity(payload.len().saturating_add(16));
        b.write_u32(seq);
        b.write_u32(rq);
        b.write_node_id(&super::UaNodeId::numeric(0, svc)).unwrap();
        b.write_bytes(payload);
        let f = super::super::security::protect_symmetric_chunk(
            super::OpcuaSecurityPolicy::Basic256Sha256,
            super::OpcuaSecurityMode::SignAndEncrypt,
            super::super::security::SymmetricChunkHeader {
                msg_type: *b"MSG",
                chunk_type: b'F',
                channel_id: 77,
                token_id: 88,
            },
            b.as_slice(),
            keys,
        )
        .unwrap();
        s.write_all(&f).await.unwrap();
    }

    async fn mock_serve_secured_handshake(
        s: &mut tokio::net::TcpStream,
        c_der: &[u8],
        c_priv: &rsa::PrivateKey,
        s_der: &[u8],
        s_priv: &rsa::PrivateKey,
    ) -> super::super::security::SymmetricKeyPair {
        use super::super::protocol::{
            AckMessage, AsymmetricSecurityHeader, NODE_OPEN_SECURE_CHANNEL_RESPONSE,
            OpenSecureChannelResponse, ResponseHeader,
        };
        use super::super::security::{
            OpcuaSecurityMode, OpcuaSecurityPolicy, OpnFrameSlices, derive_symmetric_keys,
            protect_opn_frame, unprotect_opn_frame,
        };
        use tokio::io::AsyncWriteExt;

        drop(read_frame_timed(s).await);
        let ack = AckMessage {
            protocol_version: 0,
            receive_buffer_size: 65_536,
            send_buffer_size: 65_536,
            max_message_size: 65_536,
            max_chunk_count: 1,
        }
        .encode_frame()
        .unwrap();
        s.write_all(&ack).await.unwrap();

        let (opn_hdr, opn_body) = read_frame_timed(s).await;
        let (_c_asym, a_off) = AsymmetricSecurityHeader::decode_with_offset(&opn_body).unwrap();
        let c_plain = unprotect_opn_frame(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            OpnFrameSlices {
                header_prefix_8: &opn_hdr.encode(),
                asym_header: &opn_body[..a_off],
                protected_payload: &opn_body[a_off..],
            },
            &c_priv.to_public_key(),
            s_priv,
        )
        .unwrap();
        let mut cur = super::ByteCursor::new(&c_plain);
        let _sq = cur.read_u32().unwrap();
        let rq = cur.read_u32().unwrap();
        let _svc = cur.read_node_id().unwrap();
        let decoded_opn =
            super::super::protocol::decode_open_secure_channel_request(&mut cur).unwrap();
        let c_nonce = decoded_opn.client_nonce.unwrap();
        let s_nonce = vec![9_u8; 32];
        let s_asym = AsymmetricSecurityHeader {
            channel_id: 77,
            security_policy_uri: OpcuaSecurityPolicy::Basic256Sha256.as_uri().to_owned(),
            sender_certificate: Some(s_der.to_vec()),
            receiver_cert_thumbprint: None,
        }
        .encode()
        .unwrap();
        let opn_resp = OpenSecureChannelResponse {
            response_header: ResponseHeader::ok(rq),
            server_protocol_version: 0,
            channel_id: 77,
            token_id: 88,
            created_at: 0,
            revised_lifetime: 60_000,
            server_nonce: Some(s_nonce.clone()),
        }
        .encode()
        .unwrap();
        let mut ob = super::ByteWriter::with_capacity(256);
        ob.write_u32(1);
        ob.write_u32(rq);
        ob.write_node_id(&super::UaNodeId::numeric(
            0,
            NODE_OPEN_SECURE_CHANNEL_RESPONSE,
        ))
        .unwrap();
        ob.write_bytes(&opn_resp);
        let s_opn = protect_opn_frame(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &s_asym,
            ob.as_slice(),
            s_priv,
            &c_priv.to_public_key(),
        )
        .unwrap();
        s.write_all(&s_opn).await.unwrap();
        let _ = c_der;
        derive_symmetric_keys(OpcuaSecurityPolicy::Basic256Sha256, &c_nonce, &s_nonce).unwrap()
    }

    async fn serve_secured_open_cases(
        listener: tokio::net::TcpListener,
        addr: std::net::SocketAddr,
        c_d: Vec<u8>,
        c_priv: rsa::PrivateKey,
        s_d: Vec<u8>,
        s_priv: rsa::PrivateKey,
    ) {
        use super::super::protocol::{
            EndpointDescription, NODE_ACTIVATE_SESSION_RESPONSE, NODE_CREATE_SESSION_RESPONSE,
            NODE_GET_ENDPOINTS_RESPONSE, ResponseHeader, UserTokenPolicy, UserTokenType,
            encode_activate_session_response, encode_get_endpoints_response,
        };
        use super::super::security::{
            OpcuaSecurityMode, OpcuaSecurityPolicy, compute_session_signature,
            unprotect_symmetric_chunk,
        };

        let pol = OpcuaSecurityPolicy::Basic256Sha256;
        let mode = OpcuaSecurityMode::SignAndEncrypt;
        for (case_idx, provide_eps) in [(0_usize, true), (1, false), (2, true)] {
            let (mut s, _) = listener.accept().await.unwrap();
            let keys = mock_serve_secured_handshake(&mut s, &c_d, &c_priv, &s_d, &s_priv).await;
            let (hdr, body) = read_frame_timed(&mut s).await;
            let mut raw = hdr.encode().to_vec();
            raw.extend_from_slice(&body);
            let cs_plain = unprotect_symmetric_chunk(pol, mode, &raw, &keys.client).unwrap();
            let mut cur = super::ByteCursor::new(&cs_plain);
            let _sq = cur.read_u32().unwrap();
            let cs_rq = cur.read_u32().unwrap();
            let _svc = cur.read_node_id().unwrap();
            let create_req =
                super::super::protocol::decode_create_session_request(&mut cur).unwrap();
            let (sig_alg, sig_bytes) = compute_session_signature(
                pol,
                &s_priv,
                &c_d,
                create_req.client_nonce.as_deref().unwrap(),
            )
            .unwrap();
            let ep = EndpointDescription {
                endpoint_url: format!("opc.tcp://{addr}"),
                server_certificate: Some(s_d.clone()),
                security_mode: 3,
                security_policy_uri: pol.as_uri().to_owned(),
                user_identity_tokens: vec![UserTokenPolicy {
                    policy_id: "anon-pol".to_owned(),
                    token_type: UserTokenType::Anonymous,
                    security_policy_uri: None,
                }],
            };
            let mut cs_resp = super::CreateSessionResponse::minimal(
                ResponseHeader::ok(cs_rq),
                super::UaNodeId::numeric(1, 10),
                super::UaNodeId::numeric(1, 20),
                60_000.0,
            );
            cs_resp.server_nonce = Some(vec![8_u8; if case_idx == 2 { 31 } else { 32 }]);
            cs_resp.server_certificate = Some(s_d.clone());
            cs_resp.server_signature = Some(super::SignatureData {
                algorithm: Some(sig_alg),
                signature: Some(sig_bytes),
            });
            if provide_eps {
                cs_resp.server_endpoints = vec![ep.clone()];
            }
            write_sym_plain(
                &mut s,
                &keys.server,
                1,
                cs_rq,
                NODE_CREATE_SESSION_RESPONSE,
                &cs_resp.encode().unwrap(),
            )
            .await;
            if case_idx == 2 {
                continue;
            }
            let mut next_seq = 2_u32;
            if !provide_eps {
                let (ge_rq, _) = read_sym_plain(&mut s, pol, mode, &keys.client).await;
                let ge_resp =
                    encode_get_endpoints_response(&ResponseHeader::ok(ge_rq), &[ep]).unwrap();
                write_sym_plain(
                    &mut s,
                    &keys.server,
                    next_seq,
                    ge_rq,
                    NODE_GET_ENDPOINTS_RESPONSE,
                    &ge_resp,
                )
                .await;
                next_seq = next_seq.saturating_add(1);
            }
            let (act_rq, _) = read_sym_plain(&mut s, pol, mode, &keys.client).await;
            let act_resp = encode_activate_session_response(&ResponseHeader::ok(act_rq)).unwrap();
            write_sym_plain(
                &mut s,
                &keys.server,
                next_seq,
                act_rq,
                NODE_ACTIVATE_SESSION_RESPONSE,
                &act_resp,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn secured_open_uses_embedded_endpoints_and_falls_back_to_fetch_endpoints() {
        use super::super::security::{OpcuaSecurityConfig, OpcuaSecurityMode, OpcuaSecurityPolicy};

        let (c_der, c_key_der, c_priv) = build_test_pki_cert("urn:client");
        let (s_der, _, s_priv) = build_test_pki_cert("urn:server");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opc.tcp://{addr}")).unwrap();

        let srv = tokio::spawn(serve_secured_open_cases(
            listener,
            addr,
            c_der.clone(),
            c_priv,
            s_der.clone(),
            s_priv,
        ));

        let cfg = super::OpcuaConfig {
            request_timeout: std::time::Duration::from_secs(2),
            auth: OpcuaAuth::Anonymous,
            security: OpcuaSecurityConfig {
                policy: OpcuaSecurityPolicy::Basic256Sha256,
                mode: OpcuaSecurityMode::SignAndEncrypt,
                client_cert_bytes: Some(c_der),
                client_key_bytes: Some(zeroize::Zeroizing::new(c_key_der)),
                server_trust_cert_bytes: Some(s_der),
                expected_server_app_uri: Some("urn:server".to_owned()),
            },
        };
        drop(
            super::OpcuaSession::open(
                &addr.ip().to_string(),
                addr.port(),
                uri.as_str(),
                &cfg,
                1000,
            )
            .await
            .unwrap(),
        );
        drop(
            super::OpcuaSession::open(
                &addr.ip().to_string(),
                addr.port(),
                uri.as_str(),
                &cfg,
                1000,
            )
            .await
            .unwrap(),
        );
        let short_err = super::OpcuaSession::open(
            &addr.ip().to_string(),
            addr.port(),
            uri.as_str(),
            &cfg,
            1000,
        )
        .await
        .unwrap_err();
        assert!(short_err.to_string().contains("serverNonce too short"));
        srv.await.unwrap();
    }

    #[test]
    fn x509_policy_token_builder_and_protocol_error_branches() {
        use super::super::protocol::{
            EndpointDescription, NODE_X509_IDENTITY_TOKEN, UserTokenPolicy, UserTokenType,
        };
        use super::super::security::{LoadedPki, OpcuaSecurityMode, OpcuaSecurityPolicy};

        let ep_x509 = EndpointDescription {
            endpoint_url: "opc.tcp://127.0.0.1:4840".to_owned(),
            server_certificate: None,
            security_mode: 3,
            security_policy_uri: OpcuaSecurityPolicy::Basic256Sha256.as_uri().to_owned(),
            user_identity_tokens: vec![UserTokenPolicy {
                policy_id: "cert".to_owned(),
                token_type: UserTokenType::Certificate,
                security_policy_uri: Some(OpcuaSecurityPolicy::Basic256Sha256.as_uri().to_owned()),
            }],
        };
        let empty_ep = super::select_user_token_policy(
            &[],
            OpcuaSecurityPolicy::None,
            OpcuaSecurityMode::None,
            &OpcuaAuth::X509Certificate,
        )
        .unwrap();
        assert_eq!(empty_ep.token_type, UserTokenType::Certificate);

        let chosen = super::select_user_token_policy(
            &[ep_x509],
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &OpcuaAuth::X509Certificate,
        )
        .unwrap();
        assert_eq!(chosen.policy_id, "cert");

        let (c_der, c_key_der, _) = build_test_pki_cert("urn:client");
        let (s_der, _s_key_der, _) = build_test_pki_cert("urn:server");
        let pki = LoadedPki::from_raw(&c_der, &c_key_der, &s_der, Some("urn:server")).unwrap();
        let n32 = [4_u8; 32];

        let anon_pol = UserTokenPolicy {
            policy_id: "u".to_owned(),
            token_type: UserTokenType::UserName,
            security_policy_uri: Some(OpcuaSecurityPolicy::Basic256Sha256.as_uri().to_owned()),
        };
        drop(
            super::build_identity_token_and_sig(
                &OpcuaAuth::UsernamePassword {
                    username: "u".to_owned(),
                    password: zeroize::Zeroizing::new("p".to_owned()),
                },
                &anon_pol,
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::SignAndEncrypt,
                Some(&pki),
                None,
            )
            .unwrap_err(),
        );

        let cert_pol = UserTokenPolicy {
            policy_id: "cert".to_owned(),
            token_type: UserTokenType::Certificate,
            security_policy_uri: None,
        };
        drop(
            super::build_identity_token_and_sig(
                &OpcuaAuth::X509Certificate,
                &cert_pol,
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::None,
                None,
                Some(&n32),
            )
            .unwrap_err(),
        );
        drop(
            super::build_identity_token_and_sig(
                &OpcuaAuth::X509Certificate,
                &cert_pol,
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::None,
                Some(&pki),
                None,
            )
            .unwrap_err(),
        );
        let (tid, body, sig) = super::build_identity_token_and_sig(
            &OpcuaAuth::X509Certificate,
            &cert_pol,
            OpcuaSecurityPolicy::None,
            OpcuaSecurityMode::None,
            Some(&pki),
            Some(&n32),
        )
        .unwrap();
        assert_eq!(tid, NODE_X509_IDENTITY_TOKEN);
        assert_ne!(body.len(), 0);
        assert!(sig.signature.is_some());
    }

    #[test]
    fn endpoint_validation_rejects_malformed_inputs() {
        for bad_raw in [
            "sim://demo",
            "opc.tcp://[::1]extra",
            "opc.tcp://127.0.0.1:99999",
        ] {
            let uri = EndpointUri::parse(bad_raw).unwrap();
            drop(parse_opcua_endpoint(&uri).unwrap_err());
        }
    }

    async fn serve_target_width_discovery_mock(
        listener: tokio::net::TcpListener,
        srv_dt_reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> usize {
        use super::super::codec::{DataValue, StatusCode, UaNodeId, Variant};
        use super::super::protocol::{
            NODE_CLOSE_SESSION_RESPONSE, ResponseHeader, decode_read_request, encode_read_response,
            encode_write_response,
        };
        use std::sync::atomic::Ordering;

        let (mut s, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s).await;
        let mut writes = 0_usize;
        while let Ok((hdr, body)) = super::read_frame(&mut s).await {
            if hdr.msg_type == super::MessageType::Clo {
                break;
            }
            let (ch, tok, sq, rq, svc, off) = decode_symmetric_prefix(&body).unwrap();
            let sym = super::SymmetricHeader {
                channel_id: ch,
                token_id: tok,
                sequence_number: sq,
                request_id: rq,
            };
            match svc {
                super::NODE_READ_REQUEST => {
                    let (_rh, items) =
                        decode_read_request(&mut super::ByteCursor::new(&body[off..])).unwrap();
                    let dv = if items[0].attribute_id == super::ATTRIBUTE_ID_DATA_TYPE {
                        srv_dt_reads.fetch_add(1, Ordering::SeqCst);
                        match items[0].node_id.to_string().as_str() {
                            "ns=2;s=ColdInt32" => DataValue::with_status(
                                Some(Variant::NodeId(UaNodeId::numeric(0, 6))),
                                StatusCode::GOOD,
                            ),
                            "ns=2;s=BadDtStatus" => {
                                DataValue::with_status(None, StatusCode::BAD_NODE_ID_UNKNOWN)
                            }
                            "ns=2;s=EmptyDt" => DataValue::with_status(None, StatusCode::GOOD),
                            "ns=2;s=WrongVariantDt" => {
                                DataValue::with_status(Some(Variant::Int32(6)), StatusCode::GOOD)
                            }
                            _ => DataValue::with_status(
                                Some(Variant::NodeId(UaNodeId::numeric(0, 26))),
                                StatusCode::GOOD,
                            ),
                        }
                    } else {
                        DataValue::with_status(Some(Variant::Float(12.5)), StatusCode::GOOD)
                    };
                    let resp = encode_read_response(&ResponseHeader::ok(rq), &[dv]).unwrap();
                    write_sym_msg(&mut s, sym, super::NODE_READ_RESPONSE, &resp).await;
                }
                super::NODE_WRITE_REQUEST => {
                    writes = writes.saturating_add(1);
                    let resp = encode_write_response(&ResponseHeader::ok(rq), &[StatusCode::GOOD])
                        .unwrap();
                    write_sym_msg(&mut s, sym, super::NODE_WRITE_RESPONSE, &resp).await;
                }
                super::NODE_CLOSE_SESSION_REQUEST => {
                    let resp = super::super::protocol::encode_close_session_response(
                        &ResponseHeader::ok(rq),
                    )
                    .unwrap();
                    write_sym_msg(&mut s, sym, NODE_CLOSE_SESSION_RESPONSE, &resp).await;
                }
                other => panic!("unexpected svc {other}"),
            }
        }
        writes
    }

    #[tokio::test]
    async fn target_width_datatype_cache_discovery_and_errors() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let dt_reads = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(serve_target_width_discovery_mock(
            listener,
            Arc::clone(&dt_reads),
        ));

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=WarmFloat", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(12.5).unwrap()
        );
        connector
            .write(&uri, "ns=2;s=WarmFloat", &TagValue::float64(13.5).unwrap())
            .await
            .unwrap();
        assert_eq!(dt_reads.load(Ordering::SeqCst), 0);

        connector
            .write(&uri, "ns=2;s=ColdInt32", &TagValue::Int64(42))
            .await
            .unwrap();
        connector
            .write(&uri, "ns=2;s=ColdInt32", &TagValue::Int64(43))
            .await
            .unwrap();
        assert_eq!(dt_reads.load(Ordering::SeqCst), 1);

        drop(
            connector
                .write(&uri, "ns=2;s=ColdInt32", &TagValue::Int64(i64::MAX))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=BadDtStatus", &TagValue::Int64(1))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=EmptyDt", &TagValue::Int64(1))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=WrongVariantDt", &TagValue::Int64(1))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=AbstractDt", &TagValue::Int64(1))
                .await
                .unwrap_err(),
        );
        connector
            .write(&uri, "ns=2;s=ColdInt32", &TagValue::Int64(44))
            .await
            .unwrap();
        assert_eq!(dt_reads.load(Ordering::SeqCst), 5);
        connector.shutdown().await;
        assert_eq!(srv.await.unwrap(), 4);
    }

    #[tokio::test]
    async fn node_type_cache_bounds_and_health_error_classification() {
        let mut cache: std::collections::BTreeMap<super::UaNodeId, super::OpcuaScalarType> =
            std::collections::BTreeMap::new();
        for idx in 0..super::MAX_CACHED_NODE_TYPES {
            let id = super::UaNodeId::numeric(0, u32::try_from(idx).unwrap());
            super::cache_node_type_in_map(&mut cache, &id, super::OpcuaScalarType::Int32);
        }
        assert_eq!(cache.len(), super::MAX_CACHED_NODE_TYPES);
        let existing_id = super::UaNodeId::numeric(0, 0);
        super::cache_node_type_in_map(&mut cache, &existing_id, super::OpcuaScalarType::Float);
        assert_eq!(
            cache.get(&existing_id),
            Some(&super::OpcuaScalarType::Float)
        );
        let overflow_id =
            super::UaNodeId::numeric(0, u32::try_from(super::MAX_CACHED_NODE_TYPES).unwrap());
        super::cache_node_type_in_map(&mut cache, &overflow_id, super::OpcuaScalarType::Int32);
        assert_eq!(cache.len(), super::MAX_CACHED_NODE_TYPES);
        assert!(!cache.contains_key(&overflow_id));
        assert!(!super::is_session_level_healthy_error(
            &GateError::NonFiniteFloat
        ));
        for msg in [
            "failed with status 0x80340000",
            "returned no value",
            "ServiceFault 0x80090000",
            "out of range for OPC-UA Int32",
            "overflows IEEE-754 f32",
            "unsupported OPC-UA target DataType NodeId",
            "exceeds i64::MAX",
            "not a scalar tag value",
            "non-NodeId variant type ID 6",
        ] {
            assert!(super::is_session_level_healthy_error(&super::codec_err(
                msg
            )));
        }
        assert!(!super::is_session_level_healthy_error(&super::codec_err(
            "unexpected TCP EOF"
        )));
    }

    #[tokio::test]
    async fn shutdown_times_out_promptly_against_stalled_peer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let session = super::OpcuaSession {
            stream: client_stream,
            channel_id: 1,
            token_id: 1,
            auth_token: super::UaNodeId::numeric(0, 1),
            next_seq: 1,
            next_req_id: 1,
            last_server_seq: None,
            timeout_ms: 10_000,
            security_policy: super::OpcuaSecurityPolicy::None,
            security_mode: super::OpcuaSecurityMode::None,
            pki: None,
            active_keys: None,
            token_renew_at: std::time::Instant::now() + std::time::Duration::from_secs(60),
            idle_replace_after: std::time::Duration::from_secs(45),
            last_activity: std::time::Instant::now(),
            namespace_table: None,
            node_types: std::collections::BTreeMap::new(),
        };
        let connector = super::OpcuaConnector::default();
        let slot = connector.session_slot("opc.tcp://127.0.0.1:4840").await;
        *slot.lock().await = Some(session);

        tokio::time::timeout(std::time::Duration::from_secs(2), connector.shutdown())
            .await
            .expect("OPC-UA shutdown should bound stalled close_best_effort");
        server_task.abort();
    }

    async fn mock_serve_handshake_with_timeout(
        stream: &mut tokio::net::TcpStream,
        revised_session_timeout_ms: f64,
    ) {
        use super::super::codec::UaNodeId;
        use super::super::protocol::{
            CreateSessionResponse, NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE,
            NODE_CREATE_SESSION_REQUEST, NODE_CREATE_SESSION_RESPONSE, ResponseHeader,
            encode_activate_session_response,
        };

        let _hel_url = mock_serve_hel_and_opn(stream).await;
        let (_, cs_body) = read_frame_timed(stream).await;
        let (cs_ch, cs_tok, cs_seq_num, cs_req_id, cs_svc, _cs_off) =
            decode_symmetric_prefix(&cs_body).unwrap();
        assert_eq!(cs_svc, NODE_CREATE_SESSION_REQUEST);
        let cs_resp = CreateSessionResponse::minimal(
            ResponseHeader::ok(2),
            UaNodeId::numeric(1, 10),
            UaNodeId::numeric(1, 20),
            revised_session_timeout_ms,
        )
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
        let (act_ch, act_tok, act_seq_num, act_req_id, act_svc, _act_off) =
            decode_symmetric_prefix(&act_body).unwrap();
        assert_eq!(act_svc, NODE_ACTIVATE_SESSION_REQUEST);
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

    async fn read_sym_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<(super::SymmetricHeader, u32, Vec<u8>)> {
        let Ok((hdr, body)) = super::read_frame(stream).await else {
            return None;
        };
        if hdr.msg_type == super::MessageType::Clo {
            return None;
        }
        let (ch, tok, sq, rq, svc, off) = decode_symmetric_prefix(&body).unwrap();
        let sym = super::SymmetricHeader {
            channel_id: ch,
            token_id: tok,
            sequence_number: sq,
            request_id: rq,
        };
        Some((sym, svc, body[off..].to_vec()))
    }

    async fn reply_sym_service_fault(
        stream: &mut tokio::net::TcpStream,
        sym: super::SymmetricHeader,
        status: super::StatusCode,
    ) {
        let hdr = super::ResponseHeader {
            timestamp: 0,
            request_handle: sym.request_id,
            service_result: status,
        };
        let payload = super::super::protocol::encode_service_fault(&hdr).unwrap();
        write_sym_msg(stream, sym, super::NODE_SERVICE_FAULT, &payload).await;
    }

    async fn reply_sym_read_double(
        stream: &mut tokio::net::TcpStream,
        sym: super::SymmetricHeader,
        header_status: super::StatusCode,
        dv_status: super::StatusCode,
        value: f64,
    ) {
        use super::super::codec::{DataValue, Variant};
        let hdr = super::ResponseHeader {
            timestamp: 0,
            request_handle: sym.request_id,
            service_result: header_status,
        };
        let dv = if header_status.is_good() && dv_status.is_good() {
            DataValue::with_status(Some(Variant::Double(value)), dv_status)
        } else {
            DataValue::with_status(None, dv_status)
        };
        let payload = super::super::protocol::encode_read_response(&hdr, &[dv]).unwrap();
        write_sym_msg(stream, sym, super::NODE_READ_RESPONSE, &payload).await;
    }

    async fn reply_sym_read_datatype(
        stream: &mut tokio::net::TcpStream,
        sym: super::SymmetricHeader,
        scalar_id: u32,
    ) {
        use super::super::codec::{DataValue, Variant};
        let dv = DataValue::with_status(
            Some(Variant::NodeId(super::UaNodeId::numeric(0, scalar_id))),
            super::StatusCode::GOOD,
        );
        let payload = super::super::protocol::encode_read_response(
            &super::ResponseHeader::ok(sym.request_id),
            &[dv],
        )
        .unwrap();
        write_sym_msg(stream, sym, super::NODE_READ_RESPONSE, &payload).await;
    }

    async fn reply_sym_write_ok(stream: &mut tokio::net::TcpStream, sym: super::SymmetricHeader) {
        let payload = super::super::protocol::encode_write_response(
            &super::ResponseHeader::ok(sym.request_id),
            &[super::StatusCode::GOOD],
        )
        .unwrap();
        write_sym_msg(stream, sym, super::NODE_WRITE_RESPONSE, &payload).await;
    }

    async fn reply_sym_close_session(
        stream: &mut tokio::net::TcpStream,
        sym: super::SymmetricHeader,
    ) {
        let payload = super::super::protocol::encode_close_session_response(
            &super::ResponseHeader::ok(sym.request_id),
        )
        .unwrap();
        write_sym_msg(
            stream,
            sym,
            super::super::protocol::NODE_CLOSE_SESSION_RESPONSE,
            &payload,
        )
        .await;
    }

    #[test]
    fn dead_session_status_codes_excluded_from_healthy_error_classification() {
        use super::StatusCode;

        for dead in [
            StatusCode::BAD_SECURE_CHANNEL_ID_INVALID,
            StatusCode::BAD_SESSION_ID_INVALID,
            StatusCode::BAD_SESSION_CLOSED,
            StatusCode::BAD_SESSION_NOT_ACTIVATED,
            StatusCode::BAD_SECURE_CHANNEL_CLOSED,
            StatusCode(0x8025_0001),
        ] {
            let fault_err =
                super::codec_err(format!("OPC-UA ServiceFault (handle=4, status={dead})"));
            let status_err = super::codec_err(format!(
                "OPC-UA read for `ns=2;s=Temp` failed with status {dead}"
            ));
            assert!(!super::is_session_level_healthy_error(&fault_err));
            assert!(!super::is_session_level_healthy_error(&status_err));
            let hdr = super::ResponseHeader {
                timestamp: 0,
                request_handle: 4,
                service_result: dead,
            };
            assert!(matches!(
                super::verify_service_result_for_call(&hdr),
                Err(super::OpcuaCallError::DeadSession(_))
            ));
        }

        for alive in [
            StatusCode(0x8009_0000),
            StatusCode::BAD_NODE_ID_UNKNOWN,
            StatusCode::BAD_TYPE_MISMATCH,
        ] {
            let fault_err =
                super::codec_err(format!("OPC-UA ServiceFault (handle=4, status={alive})"));
            let status_err = super::codec_err(format!(
                "OPC-UA read for `ns=2;s=Temp` failed with status {alive}"
            ));
            assert!(super::is_session_level_healthy_error(&fault_err));
            assert!(super::is_session_level_healthy_error(&status_err));
            let hdr = super::ResponseHeader {
                timestamp: 0,
                request_handle: 4,
                service_result: alive,
            };
            assert!(matches!(
                super::verify_service_result_for_call(&hdr),
                Err(super::OpcuaCallError::SessionHealthy(_))
            ));
        }
    }

    async fn reply_if_close_session(stream: &mut tokio::net::TcpStream) {
        if let Some((close_sym, super::NODE_CLOSE_SESSION_REQUEST, _)) =
            read_sym_request(stream).await
        {
            reply_sym_close_session(stream, close_sym).await;
        }
    }

    async fn serve_reads_until_close(stream: &mut tokio::net::TcpStream, value: f64) -> usize {
        let mut reads = 0_usize;
        while let Some((req_sym, req_svc, _)) = read_sym_request(stream).await {
            match req_svc {
                super::NODE_READ_REQUEST => {
                    reads = reads.saturating_add(1);
                    reply_sym_read_double(
                        stream,
                        req_sym,
                        super::StatusCode::GOOD,
                        super::StatusCode::GOOD,
                        value,
                    )
                    .await;
                }
                super::NODE_CLOSE_SESSION_REQUEST => {
                    reply_sym_close_session(stream, req_sym).await;
                }
                other => panic!("unexpected svc {other}"),
            }
        }
        reads
    }

    async fn serve_dead_read_mock(
        listener: tokio::net::TcpListener,
        fail_with_service_fault: bool,
    ) -> usize {
        use super::StatusCode;

        let (mut s1, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s1).await;
        let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
        assert_eq!(svc1, super::NODE_READ_REQUEST);
        reply_sym_read_double(&mut s1, sym1, StatusCode::GOOD, StatusCode::GOOD, 21.0).await;
        let (sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
        assert_eq!(svc2, super::NODE_READ_REQUEST);
        if fail_with_service_fault {
            reply_sym_service_fault(&mut s1, sym2, StatusCode::BAD_SESSION_ID_INVALID).await;
        } else {
            reply_sym_read_double(
                &mut s1,
                sym2,
                StatusCode::BAD_SESSION_CLOSED,
                StatusCode::GOOD,
                0.0,
            )
            .await;
        }
        reply_if_close_session(&mut s1).await;

        let (mut s2, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s2).await;
        assert_eq!(serve_reads_until_close(&mut s2, 22.0).await, 2);
        2
    }

    #[tokio::test]
    async fn cached_read_replaces_dead_session_on_bad_session_id_invalid() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;

        for fail_with_service_fault in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
            let srv = tokio::spawn(serve_dead_read_mock(listener, fail_with_service_fault));

            let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Temp", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(21.0).unwrap()
            );
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Temp", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(22.0).unwrap()
            );
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Temp", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(22.0).unwrap()
            );
            connector.shutdown().await;
            assert_eq!(srv.await.unwrap(), 2);
        }
    }

    async fn serve_write_and_reads_until_close(
        stream: &mut tokio::net::TcpStream,
        dt_reads_s2: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use super::StatusCode;
        use std::sync::atomic::Ordering;

        while let Some((req_sym, req_svc, rest)) = read_sym_request(stream).await {
            match req_svc {
                super::NODE_READ_REQUEST => {
                    let (_rh, items) = super::super::protocol::decode_read_request(
                        &mut super::ByteCursor::new(&rest),
                    )
                    .unwrap();
                    if items[0].attribute_id == super::ATTRIBUTE_ID_DATA_TYPE {
                        dt_reads_s2.fetch_add(1, Ordering::SeqCst);
                        reply_sym_read_datatype(stream, req_sym, 11).await;
                    } else {
                        reply_sym_read_double(
                            stream,
                            req_sym,
                            StatusCode::GOOD,
                            StatusCode::GOOD,
                            11.0,
                        )
                        .await;
                    }
                }
                super::NODE_WRITE_REQUEST => reply_sym_write_ok(stream, req_sym).await,
                super::NODE_CLOSE_SESSION_REQUEST => {
                    reply_sym_close_session(stream, req_sym).await;
                }
                other => panic!("unexpected svc {other}"),
            }
        }
    }

    async fn serve_dead_write_mock(
        listener: tokio::net::TcpListener,
        fault_on_datatype_read: bool,
        dt_reads_s2: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> usize {
        use super::StatusCode;

        let (mut s1, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s1).await;
        let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
        assert_eq!(svc1, super::NODE_READ_REQUEST);
        reply_sym_read_double(&mut s1, sym1, StatusCode::GOOD, StatusCode::GOOD, 10.0).await;
        let (sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
        let expected_fault_svc = if fault_on_datatype_read {
            super::NODE_READ_REQUEST
        } else {
            super::NODE_WRITE_REQUEST
        };
        assert_eq!(svc2, expected_fault_svc);
        reply_sym_service_fault(&mut s1, sym2, StatusCode::BAD_SESSION_ID_INVALID).await;
        reply_if_close_session(&mut s1).await;

        let (mut s2, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s2).await;
        serve_write_and_reads_until_close(&mut s2, dt_reads_s2).await;
        2
    }

    #[tokio::test]
    async fn cached_write_replaces_dead_session_on_write_and_datatype_faults() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for fault_on_datatype_read in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
            let dt_reads_s2 = Arc::new(AtomicUsize::new(0));
            let srv = tokio::spawn(serve_dead_write_mock(
                listener,
                fault_on_datatype_read,
                Arc::clone(&dt_reads_s2),
            ));

            let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Warm", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(10.0).unwrap()
            );
            let target = if fault_on_datatype_read {
                "ns=2;s=Cold"
            } else {
                "ns=2;s=Warm"
            };
            connector
                .write(&uri, target, &TagValue::float64(99.0).unwrap())
                .await
                .unwrap();
            assert_eq!(dt_reads_s2.load(Ordering::SeqCst), 1);
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Warm", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(11.0).unwrap()
            );
            connector.shutdown().await;
            assert_eq!(srv.await.unwrap(), 2);
        }
    }

    async fn serve_double_dead_fault_mock(
        listener: tokio::net::TcpListener,
        for_write: bool,
    ) -> usize {
        use super::StatusCode;

        let (mut s1, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s1).await;
        let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
        reply_sym_read_double(&mut s1, sym1, StatusCode::GOOD, StatusCode::GOOD, 1.0).await;
        let (sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
        assert_eq!(
            svc2,
            if for_write {
                super::NODE_WRITE_REQUEST
            } else {
                super::NODE_READ_REQUEST
            }
        );
        reply_sym_service_fault(&mut s1, sym2, StatusCode::BAD_SESSION_ID_INVALID).await;
        reply_if_close_session(&mut s1).await;

        let (mut s2, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s2).await;
        let (sym3, _, _) = read_sym_request(&mut s2).await.unwrap();
        reply_sym_service_fault(&mut s2, sym3, StatusCode::BAD_SESSION_ID_INVALID).await;
        reply_if_close_session(&mut s2).await;
        2
    }

    async fn serve_non_dead_errors_mock(listener: tokio::net::TcpListener) -> usize {
        use super::StatusCode;

        let (mut s, _) = listener.accept().await.unwrap();
        mock_serve_handshake_and_session(&mut s).await;
        let (sym1, _, _) = read_sym_request(&mut s).await.unwrap();
        reply_sym_read_double(&mut s, sym1, StatusCode::GOOD, StatusCode::GOOD, 5.0).await;
        let (sym2, _, _) = read_sym_request(&mut s).await.unwrap();
        reply_sym_service_fault(&mut s, sym2, StatusCode(0x8009_0000)).await;
        let (sym3, _, _) = read_sym_request(&mut s).await.unwrap();
        reply_sym_read_double(
            &mut s,
            sym3,
            StatusCode::GOOD,
            StatusCode::BAD_NODE_ID_UNKNOWN,
            0.0,
        )
        .await;
        let (sym4, _, _) = read_sym_request(&mut s).await.unwrap();
        reply_sym_read_double(&mut s, sym4, StatusCode::GOOD, StatusCode::GOOD, 6.0).await;
        reply_if_close_session(&mut s).await;
        1
    }

    #[tokio::test]
    async fn dead_session_retry_is_bounded_and_non_dead_errors_preserve_session() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;

        for for_write in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
            let wire_url = opcua_wire_endpoint_url(&uri).unwrap();
            let srv = tokio::spawn(serve_double_dead_fault_mock(listener, for_write));

            let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap();
            let err = if for_write {
                connector
                    .write(&uri, "ns=2;s=Temp", &TagValue::float64(2.0).unwrap())
                    .await
                    .unwrap_err()
            } else {
                connector
                    .read(&uri, "ns=2;s=Temp", DataType::Float64)
                    .await
                    .unwrap_err()
            };
            assert!(
                matches!(&err, GateError::ConnectorError { reason } if reason.contains("0x80250000")),
                "expected 0x80250000 error, got {err:?}"
            );
            let slot = connector.session_slot(&wire_url).await;
            assert!(slot.lock().await.is_none());
            assert_eq!(srv.await.unwrap(), 2);
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let srv = tokio::spawn(serve_non_dead_errors_mock(listener));

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(5.0).unwrap()
        );
        let fault_err = connector
            .read(&uri, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap_err();
        assert!(matches!(fault_err, GateError::ConnectorError { .. }));
        let unknown_err = connector
            .read(&uri, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap_err();
        assert!(matches!(unknown_err, GateError::ConnectorError { .. }));
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(6.0).unwrap()
        );
        connector.shutdown().await;
        assert_eq!(srv.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn session_idle_replace_delay_and_proactive_replacement() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::time::Duration;

        for (input_ms, expected) in [
            (f64::NAN, Duration::from_secs(45)),
            (f64::INFINITY, Duration::from_secs(45)),
            (f64::NEG_INFINITY, Duration::from_secs(45)),
            (0.0, Duration::from_secs(45)),
            (-5.0, Duration::from_secs(45)),
            (500.0, Duration::from_secs(1)),
            (60_000.0, Duration::from_secs(45)),
            (1_000_000_000.0, Duration::from_hours(24)),
            (f64::MAX, Duration::from_hours(24)),
        ] {
            assert_eq!(super::session_idle_replace_delay(input_ms), expected);
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let wire_url = opcua_wire_endpoint_url(&uri).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_with_timeout(&mut s1, 20_000.0).await;
            let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc1, super::NODE_READ_REQUEST);
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                31.0,
            )
            .await;
            let (close_sym1, close_svc1, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(close_svc1, super::NODE_CLOSE_SESSION_REQUEST);
            reply_sym_close_session(&mut s1, close_sym1).await;

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_with_timeout(&mut s2, 20_000.0).await;
            let (sym2, svc2, _) = read_sym_request(&mut s2).await.unwrap();
            assert_eq!(svc2, super::NODE_READ_REQUEST);
            reply_sym_read_double(
                &mut s2,
                sym2,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                32.0,
            )
            .await;
            reply_if_close_session(&mut s2).await;
            2_usize
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(31.0).unwrap()
        );
        let slot = connector.session_slot(&wire_url).await;
        {
            let mut guard = slot.lock().await;
            let session = guard.as_mut().unwrap();
            assert_eq!(session.idle_replace_after, Duration::from_secs(15));
            session.idle_replace_after = Duration::ZERO;
        }
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(32.0).unwrap()
        );
        connector.shutdown().await;
        assert_eq!(srv.await.unwrap(), 2);
    }

    async fn send_err_frame(
        stream: &mut tokio::net::TcpStream,
        status: super::StatusCode,
        reason: &str,
    ) {
        use tokio::io::AsyncWriteExt;

        let mut body = super::ByteWriter::with_capacity(reason.len().saturating_add(16));
        body.write_u32(status.0);
        body.write_ua_string(Some(reason)).unwrap();
        let total = u32::try_from(super::HEADER_LEN.saturating_add(body.len())).unwrap();
        let hdr = super::FrameHeader {
            msg_type: super::MessageType::Err,
            chunk_type: super::CHUNK_FINAL,
            message_size: total,
        };
        let mut frame = Vec::with_capacity(super::HEADER_LEN.saturating_add(body.len()));
        frame.extend_from_slice(&hdr.encode());
        frame.extend_from_slice(body.as_slice());
        stream.write_all(&frame).await.unwrap();
    }

    #[tokio::test]
    async fn write_post_send_tcp_drop_does_not_retry_and_reports_outcome_unknown() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        for warm_cache in [true, false] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
            let wire_url = opcua_wire_endpoint_url(&uri).unwrap();
            let write_count = Arc::new(AtomicUsize::new(0));
            let write_count_srv = Arc::clone(&write_count);

            let srv = tokio::spawn(async move {
                let (mut s1, _) = listener.accept().await.unwrap();
                mock_serve_handshake_and_session(&mut s1).await;
                if warm_cache {
                    let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
                    assert_eq!(svc1, super::NODE_READ_REQUEST);
                    reply_sym_read_double(
                        &mut s1,
                        sym1,
                        super::StatusCode::GOOD,
                        super::StatusCode::GOOD,
                        10.0,
                    )
                    .await;
                    let (_sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
                    assert_eq!(svc2, super::NODE_WRITE_REQUEST);
                    write_count_srv.fetch_add(1, Ordering::SeqCst);
                    drop(s1);
                } else {
                    let (sym_dt, svc_dt, _) = read_sym_request(&mut s1).await.unwrap();
                    assert_eq!(svc_dt, super::NODE_READ_REQUEST);
                    reply_sym_read_datatype(&mut s1, sym_dt, 11).await;
                    let (_sym_w, svc_w, _) = read_sym_request(&mut s1).await.unwrap();
                    assert_eq!(svc_w, super::NODE_WRITE_REQUEST);
                    write_count_srv.fetch_add(1, Ordering::SeqCst);
                    drop(s1);
                }

                let (mut s2, _) = listener.accept().await.unwrap();
                mock_serve_handshake_and_session(&mut s2).await;
                let (sym_r, svc_r, _) = read_sym_request(&mut s2).await.unwrap();
                assert_eq!(svc_r, super::NODE_READ_REQUEST);
                reply_sym_read_double(
                    &mut s2,
                    sym_r,
                    super::StatusCode::GOOD,
                    super::StatusCode::GOOD,
                    12.0,
                )
                .await;
                reply_if_close_session(&mut s2).await;
            });

            let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
            if warm_cache {
                assert_eq!(
                    connector
                        .read(&uri, "ns=2;s=Pulse", DataType::Float64)
                        .await
                        .unwrap(),
                    TagValue::float64(10.0).unwrap()
                );
            }
            let err = connector
                .write(&uri, "ns=2;s=Pulse", &TagValue::float64(1.0).unwrap())
                .await
                .unwrap_err();
            assert!(
                matches!(err, GateError::WriteOutcomeUnknown { .. }),
                "expected WriteOutcomeUnknown, got {err:?}"
            );
            assert_eq!(write_count.load(Ordering::SeqCst), 1);
            let slot = connector.session_slot(&wire_url).await;
            assert!(slot.lock().await.is_none());

            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=Pulse", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(12.0).unwrap()
            );
            connector.shutdown().await;
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn write_post_send_timeout_reports_outcome_unknown_without_retry() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let wire_url = opcua_wire_endpoint_url(&uri).unwrap();
        let write_count = Arc::new(AtomicUsize::new(0));
        let write_count_srv = Arc::clone(&write_count);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc1, super::NODE_READ_REQUEST);
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                5.0,
            )
            .await;
            let (_sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_WRITE_REQUEST);
            write_count_srv.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let cfg = super::OpcuaConfig {
            request_timeout: Duration::from_millis(250),
            ..super::OpcuaConfig::default()
        };
        let connector = super::OpcuaConnector::new(cfg);
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Pulse", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(5.0).unwrap()
        );
        let err = connector
            .write(&uri, "ns=2;s=Pulse", &TagValue::float64(1.0).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, GateError::WriteOutcomeUnknown { .. }),
            "expected WriteOutcomeUnknown on post-send timeout, got {err:?}"
        );
        assert_eq!(write_count.load(Ordering::SeqCst), 1);
        let slot = connector.session_slot(&wire_url).await;
        assert!(slot.lock().await.is_none());
        srv.abort();
    }

    async fn assert_datatype_drop_retries_write() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let dt_reads_s2 = Arc::new(AtomicUsize::new(0));
        let dt_reads_srv = Arc::clone(&dt_reads_s2);
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, svc1, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc1, super::NODE_READ_REQUEST);
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                1.0,
            )
            .await;
            let (_sym_dt, svc_dt, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc_dt, super::NODE_READ_REQUEST);
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s2).await;
            serve_write_and_reads_until_close(&mut s2, dt_reads_srv).await;
        });
        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        connector
            .read(&uri, "ns=2;s=Warm", DataType::Float64)
            .await
            .unwrap();
        connector
            .write(&uri, "ns=2;s=Cold", &TagValue::float64(7.0).unwrap())
            .await
            .unwrap();
        assert_eq!(dt_reads_s2.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    async fn assert_dead_channel_err_retries_write() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let dt_reads = Arc::new(AtomicUsize::new(0));
        let dt_reads_srv = Arc::clone(&dt_reads);
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                2.0,
            )
            .await;
            let (_sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_WRITE_REQUEST);
            send_err_frame(
                &mut s1,
                super::StatusCode::BAD_SECURE_CHANNEL_CLOSED,
                "channel closed",
            )
            .await;
            reply_if_close_session(&mut s1).await;

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s2).await;
            serve_write_and_reads_until_close(&mut s2, dt_reads_srv).await;
        });
        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        connector
            .read(&uri, "ns=2;s=Warm", DataType::Float64)
            .await
            .unwrap();
        connector
            .write(&uri, "ns=2;s=Warm", &TagValue::float64(9.0).unwrap())
            .await
            .unwrap();
        assert_eq!(dt_reads.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    async fn assert_pre_send_retry_timeout_returns_connector_error() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::time::Duration;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                3.0,
            )
            .await;
            let (sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_WRITE_REQUEST);
            reply_sym_service_fault(&mut s1, sym2, super::StatusCode::BAD_SESSION_ID_INVALID).await;
            reply_if_close_session(&mut s1).await;

            let (_s2, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let connector = super::OpcuaConnector::new(super::OpcuaConfig {
            request_timeout: Duration::from_millis(250),
            ..super::OpcuaConfig::default()
        });
        connector
            .read(&uri, "ns=2;s=Warm", DataType::Float64)
            .await
            .unwrap();
        let pre_err = connector
            .write(&uri, "ns=2;s=Warm", &TagValue::float64(9.0).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(pre_err, GateError::ConnectorError { .. }),
            "expected ConnectorError on pre-send retry timeout, got {pre_err:?}"
        );
        srv.abort();
    }

    async fn assert_cached_read_drop_retries() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                40.0,
            )
            .await;
            let (_sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_READ_REQUEST);
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s2).await;
            let (sym3, svc3, _) = read_sym_request(&mut s2).await.unwrap();
            assert_eq!(svc3, super::NODE_READ_REQUEST);
            reply_sym_read_double(
                &mut s2,
                sym3,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                41.0,
            )
            .await;
            reply_if_close_session(&mut s2).await;
        });
        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(40.0).unwrap()
        );
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(41.0).unwrap()
        );
        connector.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn write_pre_send_and_dead_session_retry_succeeds_and_read_keeps_retry() {
        assert_datatype_drop_retries_write().await;
        assert_dead_channel_err_retries_write().await;
        assert_pre_send_retry_timeout_returns_connector_error().await;
        assert_cached_read_drop_retries().await;
    }

    #[test]
    fn dead_session_err_frame_checks_only_leading_status_code() {
        assert!(super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR 0x80860000"
        )));
        assert!(super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR 0x80860000: closed"
        )));
        assert!(!super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR 0x80020000: mentions 0x80250000"
        )));
        assert!(!super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR 0x802500001234"
        )));
        assert!(!super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR 0x0080250000"
        )));
        assert!(!super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ERR truncated"
        )));
        assert!(!super::is_dead_session_err_frame(&super::codec_err(
            "OPC-UA ServiceFault (handle=4, status=0x80250000)"
        )));
    }

    #[tokio::test]
    async fn non_dead_err_frame_after_write_returns_outcome_unknown_without_retry() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let write_count = Arc::new(AtomicUsize::new(0));
        let write_count_srv = Arc::clone(&write_count);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                1.0,
            )
            .await;
            let (_sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_WRITE_REQUEST);
            write_count_srv.fetch_add(1, Ordering::SeqCst);
            send_err_frame(
                &mut s1,
                super::StatusCode(0x8002_0000),
                "failed near 0x80250000",
            )
            .await;
            reply_if_close_session(&mut s1).await;
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        connector
            .read(&uri, "ns=2;s=Pulse", DataType::Float64)
            .await
            .unwrap();
        let err = connector
            .write(&uri, "ns=2;s=Pulse", &TagValue::float64(1.0).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, GateError::WriteOutcomeUnknown { .. }),
            "expected WriteOutcomeUnknown, got {err:?}"
        );
        assert_eq!(write_count.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn post_send_drop_on_retried_write_returns_outcome_unknown_without_second_retry() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let write_count = Arc::new(AtomicUsize::new(0));
        let write_count_srv = Arc::clone(&write_count);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym1, _, _) = read_sym_request(&mut s1).await.unwrap();
            reply_sym_read_double(
                &mut s1,
                sym1,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                5.0,
            )
            .await;
            let (sym2, svc2, _) = read_sym_request(&mut s1).await.unwrap();
            assert_eq!(svc2, super::NODE_WRITE_REQUEST);
            write_count_srv.fetch_add(1, Ordering::SeqCst);
            reply_sym_service_fault(&mut s1, sym2, super::StatusCode::BAD_SESSION_ID_INVALID).await;
            reply_if_close_session(&mut s1).await;

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s2).await;
            let (dt_sym, dt_svc, _) = read_sym_request(&mut s2).await.unwrap();
            assert_eq!(dt_svc, super::NODE_READ_REQUEST);
            reply_sym_read_datatype(&mut s2, dt_sym, 11).await;
            let (_w2_sym, w2_svc, _) = read_sym_request(&mut s2).await.unwrap();
            assert_eq!(w2_svc, super::NODE_WRITE_REQUEST);
            write_count_srv.fetch_add(1, Ordering::SeqCst);
            drop(s2);
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        connector
            .read(&uri, "ns=2;s=Pulse", DataType::Float64)
            .await
            .unwrap();
        let err = connector
            .write(&uri, "ns=2;s=Pulse", &TagValue::float64(9.0).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, GateError::WriteOutcomeUnknown { .. }),
            "expected WriteOutcomeUnknown on retried post-send drop, got {err:?}"
        );
        assert_eq!(write_count.load(Ordering::SeqCst), 2);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    async fn read_decoded_read_node_ids(
        stream: &mut tokio::net::TcpStream,
    ) -> (super::SymmetricHeader, Vec<super::UaNodeId>) {
        let (sym, svc, payload) = read_sym_request(stream).await.unwrap();
        assert_eq!(svc, super::NODE_READ_REQUEST);
        let mut cur = super::ByteCursor::new(&payload);
        let (_hdr, items) = super::super::protocol::decode_read_request(&mut cur).unwrap();
        (sym, items.into_iter().map(|i| i.node_id).collect())
    }

    async fn reply_sym_read_variant(
        stream: &mut tokio::net::TcpStream,
        sym: super::SymmetricHeader,
        variant: Option<super::Variant>,
        status: super::StatusCode,
    ) {
        let dv = super::DataValue::with_status(variant, status);
        let payload = super::super::protocol::encode_read_response(
            &super::ResponseHeader::ok(sym.request_id),
            &[dv],
        )
        .unwrap();
        write_sym_msg(stream, sym, super::NODE_READ_RESPONSE, &payload).await;
    }

    fn ns_array_variant(entries: &[&str]) -> super::Variant {
        super::Variant::StringArray(entries.iter().map(|s| Some((*s).to_owned())).collect())
    }

    async fn serve_nsu_session_one(
        stream: &mut tokio::net::TcpStream,
        ns_reads: &std::sync::atomic::AtomicUsize,
    ) {
        use std::sync::atomic::Ordering;

        mock_serve_handshake_and_session(stream).await;
        let (s1, ids1) = read_decoded_read_node_ids(stream).await;
        assert_eq!(ids1, vec![super::UaNodeId::numeric(0, 2255)]);
        ns_reads.fetch_add(1, Ordering::SeqCst);
        reply_sym_read_variant(
            stream,
            s1,
            Some(ns_array_variant(&[
                "http://opcfoundation.org/UA/",
                "urn:server",
                "urn:plant:filler",
            ])),
            super::StatusCode::GOOD,
        )
        .await;

        let (s2, ids2) = read_decoded_read_node_ids(stream).await;
        assert_eq!(ids2, vec![super::UaNodeId::parse("ns=2;s=Temp").unwrap()]);
        reply_sym_read_double(
            stream,
            s2,
            super::StatusCode::GOOD,
            super::StatusCode::GOOD,
            10.0,
        )
        .await;

        let (s3, ids3) = read_decoded_read_node_ids(stream).await;
        assert_eq!(ids3, vec![super::UaNodeId::parse("ns=2;s=Temp").unwrap()]);
        reply_sym_read_double(
            stream,
            s3,
            super::StatusCode::GOOD,
            super::StatusCode::GOOD,
            11.0,
        )
        .await;

        let (s4, w4_svc, _) = read_sym_request(stream).await.unwrap();
        assert_eq!(w4_svc, super::NODE_WRITE_REQUEST);
        reply_sym_service_fault(stream, s4, super::StatusCode::BAD_SESSION_ID_INVALID).await;
        reply_if_close_session(stream).await;
    }

    async fn serve_nsu_session_two(
        stream: &mut tokio::net::TcpStream,
        ns_reads: &std::sync::atomic::AtomicUsize,
    ) {
        use std::sync::atomic::Ordering;

        mock_serve_handshake_and_session(stream).await;
        let (s1, ids1) = read_decoded_read_node_ids(stream).await;
        assert_eq!(ids1, vec![super::UaNodeId::numeric(0, 2255)]);
        ns_reads.fetch_add(1, Ordering::SeqCst);
        reply_sym_read_variant(
            stream,
            s1,
            Some(ns_array_variant(&[
                "http://opcfoundation.org/UA/",
                "urn:server",
                "urn:other",
                "urn:plant:filler",
            ])),
            super::StatusCode::GOOD,
        )
        .await;

        let (s2, ids2) = read_decoded_read_node_ids(stream).await;
        assert_eq!(ids2, vec![super::UaNodeId::parse("ns=3;s=Temp").unwrap()]);
        reply_sym_read_datatype(stream, s2, 10).await;

        let (ws, wsvc, wpayload) = read_sym_request(stream).await.unwrap();
        assert_eq!(wsvc, super::NODE_WRITE_REQUEST);
        let mut cur = super::ByteCursor::new(&wpayload);
        let (_wh, items) = super::super::protocol::decode_write_request(&mut cur).unwrap();
        let [item] = items.as_slice() else {
            panic!("expected 1 write item, got {}", items.len());
        };
        assert_eq!(item.node_id, super::UaNodeId::parse("ns=3;s=Temp").unwrap());
        assert_eq!(item.value.value, Some(super::Variant::Float(25.5)));
        reply_sym_write_ok(stream, ws).await;
        reply_if_close_session(stream).await;
    }

    #[tokio::test]
    async fn nsu_caches_per_session_and_rereads_namespace_and_types_on_reconnect() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri =
            EndpointUri::parse(&format!("opcua://{}", listener.local_addr().unwrap())).unwrap();
        let ns_reads = Arc::new(AtomicUsize::new(0));
        let ns_reads_srv = Arc::clone(&ns_reads);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            serve_nsu_session_one(&mut s1, &ns_reads_srv).await;
            let (mut s2, _) = listener.accept().await.unwrap();
            serve_nsu_session_two(&mut s2, &ns_reads_srv).await;
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(10.0).unwrap()
        );
        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=Temp", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(11.0).unwrap()
        );
        assert_eq!(ns_reads.load(Ordering::SeqCst), 1);

        connector
            .write(
                &uri,
                "nsu=urn:plant:filler;s=Temp",
                &TagValue::float64(25.5).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ns_reads.load(Ordering::SeqCst), 2);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn nsu_write_pre_send_drop_retries_and_post_send_drop_is_unknown() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri =
            EndpointUri::parse(&format!("opcua://{}", listener.local_addr().unwrap())).unwrap();
        let writes = Arc::new(AtomicUsize::new(0));
        let writes_srv = Arc::clone(&writes);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s1).await;
            let (sym_ns_read, _) = read_decoded_read_node_ids(&mut s1).await;
            reply_sym_read_double(
                &mut s1,
                sym_ns_read,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                1.0,
            )
            .await;
            let (_sym_2255, ids) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids, vec![super::UaNodeId::numeric(0, 2255)]);
            drop(s1);

            let (mut s2, _) = listener.accept().await.unwrap();
            mock_serve_handshake_and_session(&mut s2).await;
            let (sym_ns, _) = read_decoded_read_node_ids(&mut s2).await;
            reply_sym_read_variant(
                &mut s2,
                sym_ns,
                Some(ns_array_variant(&[
                    "http://opcfoundation.org/UA/",
                    "urn:server",
                    "urn:plant:filler",
                ])),
                super::StatusCode::GOOD,
            )
            .await;
            let (sym_dt, _) = read_decoded_read_node_ids(&mut s2).await;
            reply_sym_read_datatype(&mut s2, sym_dt, 11).await;
            let (_ws, wsvc, _) = read_sym_request(&mut s2).await.unwrap();
            assert_eq!(wsvc, super::NODE_WRITE_REQUEST);
            writes_srv.fetch_add(1, Ordering::SeqCst);
            drop(s2);
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        connector
            .read(&uri, "ns=2;s=Warm", DataType::Float64)
            .await
            .unwrap();
        let err = connector
            .write(
                &uri,
                "nsu=urn:plant:filler;s=SP",
                &TagValue::float64(9.0).unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::WriteOutcomeUnknown { .. }));
        assert_eq!(writes.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn nsu_invalid_namespace_array_fails_closed_without_caching_or_dropping_session() {
        use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
        use ot_mcp_gate_core::ports::ot_connector::OtConnector;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri =
            EndpointUri::parse(&format!("opcua://{}", listener.local_addr().unwrap())).unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let conns_srv = Arc::clone(&conns);

        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            conns_srv.fetch_add(1, Ordering::SeqCst);
            mock_serve_handshake_and_session(&mut s1).await;

            let (r1, ids1) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids1, vec![super::UaNodeId::numeric(0, 2255)]);
            reply_sym_read_variant(&mut s1, r1, None, super::StatusCode::BAD_NODE_ID_UNKNOWN).await;

            let (r2, ids2) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids2, vec![super::UaNodeId::numeric(0, 2255)]);
            reply_sym_read_variant(&mut s1, r2, None, super::StatusCode::GOOD).await;

            let (r3, ids3) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids3, vec![super::UaNodeId::numeric(0, 2255)]);
            reply_sym_read_variant(
                &mut s1,
                r3,
                Some(super::Variant::StringArray(vec![
                    Some("http://opcfoundation.org/UA/".to_owned()),
                    Some("urn:dup".to_owned()),
                    Some("urn:dup".to_owned()),
                ])),
                super::StatusCode::GOOD,
            )
            .await;

            let (r4, ids4) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids4, vec![super::UaNodeId::numeric(0, 2255)]);
            reply_sym_read_variant(
                &mut s1,
                r4,
                Some(ns_array_variant(&["http://opcfoundation.org/UA/"])),
                super::StatusCode::GOOD,
            )
            .await;

            let (r5, ids5) = read_decoded_read_node_ids(&mut s1).await;
            assert_eq!(ids5, vec![super::UaNodeId::parse("ns=2;s=Ok").unwrap()]);
            reply_sym_read_double(
                &mut s1,
                r5,
                super::StatusCode::GOOD,
                super::StatusCode::GOOD,
                55.0,
            )
            .await;
            reply_if_close_session(&mut s1).await;
        });

        let connector = super::OpcuaConnector::new(super::OpcuaConfig::default());
        let expected_fragments = [
            "0x80340000",
            "returned no value",
            "ambiguous duplicate URI",
            "not found",
        ];
        for expected in expected_fragments {
            let err = connector
                .write(
                    &uri,
                    "nsu=urn:missing;s=SP",
                    &TagValue::float64(1.0).unwrap(),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, GateError::ConnectorError { ref reason } if reason.contains(expected)),
                "expected error containing `{expected}`, got {err:?}"
            );
        }
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Ok", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(55.0).unwrap()
        );
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.await.unwrap();
    }
}
