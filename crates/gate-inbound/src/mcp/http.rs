//! Streamable HTTP transport (`/mcp`) for the MCP JSON-RPC 2.0 driving adapter.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use futures_core::Stream;
use ot_mcp_gate_core::ports::inbound::GateInbound;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::wrappers::WatchStream;

use crate::mcp::protocol::{DEFAULT_CLIENT_ID, dispatch_message, parse_jsonrpc_bytes};
use crate::mcp::{McpError, McpHttpConfig};

/// Canonical Streamable HTTP endpoint path.
pub const MCP_ENDPOINT_PATH: &str = "/mcp";

/// Lowercase HTTP header name carrying the MCP session identifier.
pub const MCP_SESSION_HEADER: &str = "mcp-session-id";

const MAX_REQUEST_BODY_BYTES: usize = 1_048_576;
const SESSION_ID_BYTES: usize = 16;
const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

struct McpHttpState {
    gate: Arc<dyn GateInbound>,
    auth_token: Option<String>,
    server_version: String,
    sessions: Mutex<BTreeMap<String, String>>,
    shutdown: watch::Receiver<bool>,
    _shutdown_guard: Option<watch::Sender<bool>>,
}

/// Builds the Axum router serving `POST /mcp` and `GET /mcp`.
pub fn build_mcp_router(config: &McpHttpConfig, gate: Arc<dyn GateInbound>) -> Router {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    build_mcp_router_inner(config, gate, shutdown_rx, Some(shutdown_tx))
}

/// Builds the Axum router serving `POST /mcp` and `GET /mcp` with external SSE shutdown.
///
/// Sending `true` on the matching `watch::Sender` (or dropping it) closes active
/// `GET /mcp` keep-alive SSE streams promptly so graceful server shutdown completes.
pub fn build_mcp_router_with_shutdown(
    config: &McpHttpConfig,
    gate: Arc<dyn GateInbound>,
    shutdown: watch::Receiver<bool>,
) -> Router {
    build_mcp_router_inner(config, gate, shutdown, None)
}

fn build_mcp_router_inner(
    config: &McpHttpConfig,
    gate: Arc<dyn GateInbound>,
    shutdown: watch::Receiver<bool>,
    shutdown_guard: Option<watch::Sender<bool>>,
) -> Router {
    let state = Arc::new(McpHttpState {
        gate,
        auth_token: config.normalized_auth_token().map(str::to_owned),
        server_version: config.server_version.clone(),
        sessions: Mutex::new(BTreeMap::new()),
        shutdown,
        _shutdown_guard: shutdown_guard,
    });
    Router::new()
        .route(MCP_ENDPOINT_PATH, post(handle_post).get(handle_get))
        .with_state(state)
}

/// Validates `config`, binds the TCP listener, and serves the MCP HTTP router.
///
/// # Errors
///
/// Returns [`McpError::NonLoopbackAuthRequired`] before binding if `config`
/// exposes a non-loopback address without a bearer token,
/// [`McpError::BindFailed`] if TCP binding fails, or [`McpError::Serve`] if the
/// server exits with an error.
pub async fn bind_and_serve_http(
    config: &McpHttpConfig,
    gate: Arc<dyn GateInbound>,
) -> Result<(), McpError> {
    config.validate()?;
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|source| McpError::BindFailed {
            bind_addr: config.bind_addr,
            source,
        })?;
    let router = build_mcp_router(config, gate);
    axum::serve(listener, router).await.map_err(McpError::Serve)
}

async fn handle_post(State(state): State<Arc<McpHttpState>>, request: Request) -> Response {
    if !is_authorized(request.headers(), state.auth_token.as_deref()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let client_id = match resolve_session_client_id(request.headers(), &state.sessions) {
        Ok(id) => id,
        Err(status) => return status.into_response(),
    };

    let Ok(body) = axum::body::to_bytes(request.into_body(), MAX_REQUEST_BODY_BYTES).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    let message = match parse_jsonrpc_bytes(&body) {
        Ok(val) => val,
        Err(err_resp) => return json_response(StatusCode::BAD_REQUEST, &err_resp, None),
    };

    let outcome = dispatch_message(
        message,
        Arc::clone(&state.gate),
        &state.server_version,
        &client_id,
    )
    .await;

    let Some(response_value) = outcome.response else {
        return StatusCode::ACCEPTED.into_response();
    };

    let session_header = if outcome.is_initialize {
        let init_client = outcome
            .initialized_client_id
            .unwrap_or_else(|| DEFAULT_CLIENT_ID.to_owned());
        match create_session(&state.sessions, init_client) {
            Ok(session_id) => Some(session_id),
            Err(status) => return status.into_response(),
        }
    } else {
        None
    };

    json_response(StatusCode::OK, &response_value, session_header.as_deref())
}

async fn handle_get(State(state): State<Arc<McpHttpState>>, headers: HeaderMap) -> Response {
    if !is_authorized(&headers, state.auth_token.as_deref()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    if let Err(status) = resolve_session_client_id(&headers, &state.sessions) {
        return status.into_response();
    }

    let stream = KeepAliveStream {
        shutdown: WatchStream::new(state.shutdown.clone()),
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

fn is_authorized(headers: &HeaderMap, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(raw_header) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(header_str) = raw_header.to_str() else {
        return false;
    };
    let Some((scheme, supplied)) = header_str.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || supplied.is_empty() {
        return false;
    }
    bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
}

fn resolve_session_client_id(
    headers: &HeaderMap,
    sessions: &Mutex<BTreeMap<String, String>>,
) -> Result<String, StatusCode> {
    let mut values = headers.get_all(MCP_SESSION_HEADER).iter();
    let Some(raw_header) = values.next() else {
        return Ok(DEFAULT_CLIENT_ID.to_owned());
    };
    if values.next().is_some() {
        return Err(StatusCode::NOT_FOUND);
    }
    let Ok(raw_str) = raw_header.to_str() else {
        return Err(StatusCode::NOT_FOUND);
    };
    let session_id = raw_str.trim();
    if session_id.is_empty() {
        return Err(StatusCode::NOT_FOUND);
    }
    let Ok(guard) = sessions.lock() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    guard.get(session_id).cloned().ok_or(StatusCode::NOT_FOUND)
}

fn create_session(
    sessions: &Mutex<BTreeMap<String, String>>,
    client_id: String,
) -> Result<String, StatusCode> {
    let Ok(session_id) = generate_session_id() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Ok(mut guard) = sessions.lock() else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    drop(guard.insert(session_id.clone(), client_id));
    Ok(session_id)
}

fn generate_session_id() -> Result<String, getrandom::Error> {
    let mut bytes = [0_u8; SESSION_ID_BYTES];
    getrandom::fill(&mut bytes)?;
    Ok(encode_hex_lower(&bytes))
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        if let Some(&ch) = HEX_DIGITS.get(hi) {
            out.push(char::from(ch));
        }
        if let Some(&ch) = HEX_DIGITS.get(lo) {
            out.push(char::from(ch));
        }
    }
    out
}

fn json_response(
    status: StatusCode,
    payload: &serde_json::Value,
    session_id: Option<&str>,
) -> Response {
    let body = serde_json::to_vec(payload)
        .unwrap_or_else(|_| b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"serialization error\"}}".to_vec());
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    drop(response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    ));
    if let Some(id) = session_id
        && let Ok(header_val) = HeaderValue::from_str(id)
    {
        drop(
            response
                .headers_mut()
                .insert(HeaderName::from_static(MCP_SESSION_HEADER), header_val),
        );
    }
    response
}

struct KeepAliveStream {
    shutdown: WatchStream<bool>,
}

impl Stream for KeepAliveStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.shutdown).poll_next(cx) {
                Poll::Ready(Some(false)) => {}
                Poll::Ready(Some(true) | None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::{encode_hex_lower, generate_session_id, is_authorized};

    #[tokio::test]
    async fn keep_alive_stream_stays_pending_and_closes_on_shutdown() {
        use std::future::poll_fn;
        use std::pin::Pin;
        use std::task::Poll;

        use futures_core::Stream;
        use tokio::sync::watch;
        use tokio_stream::wrappers::WatchStream;

        let (tx, rx) = watch::channel(false);
        let mut stream = super::KeepAliveStream {
            shutdown: WatchStream::new(rx),
        };
        let initial = poll_fn(|cx| Poll::Ready(Pin::new(&mut stream).poll_next(cx))).await;
        assert!(matches!(initial, Poll::Pending));

        tx.send(true).unwrap();
        let closed = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
        )
        .await
        .expect("keep-alive stream should close promptly on shutdown signal");
        assert!(closed.is_none());

        let (dropped_tx, dropped_rx) = watch::channel(false);
        drop(dropped_tx);
        let mut dropped_stream = super::KeepAliveStream {
            shutdown: WatchStream::new(dropped_rx),
        };
        let dropped_closed = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            poll_fn(|cx| Pin::new(&mut dropped_stream).poll_next(cx)),
        )
        .await
        .expect("keep-alive stream should close when shutdown sender drops");
        assert!(dropped_closed.is_none());
    }

    #[test]
    fn hex_encoding_and_session_id_format() {
        assert_eq!(encode_hex_lower(&[0x00, 0x0f, 0xab, 0xff]), "000fabff");
        let id = generate_session_id().unwrap();
        assert_eq!(id.len(), 32);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
    }

    #[test]
    fn bearer_auth_checks_strictly() {
        let empty = HeaderMap::new();
        assert!(is_authorized(&empty, None));
        assert!(!is_authorized(&empty, Some("tok")));

        let mut ok_headers = HeaderMap::new();
        drop(ok_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        ));
        assert!(is_authorized(&ok_headers, Some("tok")));

        let mut wrong_tok = HeaderMap::new();
        drop(wrong_tok.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer nope"),
        ));
        assert!(!is_authorized(&wrong_tok, Some("tok")));

        let mut wrong_len = HeaderMap::new();
        drop(wrong_len.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer to")));
        assert!(!is_authorized(&wrong_len, Some("tok")));

        let mut basic = HeaderMap::new();
        drop(basic.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic tok")));
        assert!(!is_authorized(&basic, Some("tok")));

        let mut no_space = HeaderMap::new();
        drop(no_space.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer")));
        assert!(!is_authorized(&no_space, Some("tok")));

        let mut non_utf8 = HeaderMap::new();
        drop(non_utf8.insert(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        ));
        assert!(!is_authorized(&non_utf8, Some("tok")));

        let mut dup = HeaderMap::new();
        dup.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        dup.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok"),
        );
        assert!(!is_authorized(&dup, Some("tok")));

        let sessions = std::sync::Mutex::new(std::collections::BTreeMap::new());
        let mut bad_sess = HeaderMap::new();
        drop(bad_sess.insert(
            super::MCP_SESSION_HEADER,
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        ));
        assert_eq!(
            super::resolve_session_client_id(&bad_sess, &sessions),
            Err(super::StatusCode::NOT_FOUND)
        );
    }
}
