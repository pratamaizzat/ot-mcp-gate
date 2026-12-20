//! Host DNS-rebinding guard, CSRF protection, bearer token, and session cookies.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use subtle::{Choice, ConstantTimeEq};

use super::router::AppState;

/// Cookie name issued by `POST /api/auth/session` for browser sessions.
pub(crate) const SESSION_COOKIE_NAME: &str = "ot_mcp_gate_session";

/// Header name used by browsers to report request fetch-site provenance.
const SEC_FETCH_SITE_HEADER: &str = "sec-fetch-site";

/// Number of CSPRNG bytes encoded into each session cookie value (64 hex chars).
const SESSION_TOKEN_BYTES: usize = 32;

/// Validated `Host` authority stored in request extensions for downstream CSRF checks.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedHost(String);

#[derive(Debug, Serialize)]
struct AuthErrorBody {
    code: &'static str,
    error: &'static str,
}

/// Policy defining which HTTP `Host` authorities are accepted for a bound listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExpectedHostPolicy {
    bind_ip: IpAddr,
    bind_port: u16,
}

impl ExpectedHostPolicy {
    /// Constructs a host allowlist policy matching the configured socket address.
    ///
    /// Loopback binds accept `127.0.0.1`, `localhost`, and `[::1]` on the exact
    /// configured port. Unspecified wildcard binds (`0.0.0.0` / `::`) accept IP
    /// literals and `localhost` on the exact configured port while rejecting
    /// arbitrary foreign domain names. Specific non-loopback binds accept only
    /// their exact IP address and port. When `bind_port` is `0` (used by
    /// ephemeral in-memory router tests), any valid non-zero port is accepted.
    pub(crate) const fn from_bind_addr(bind_addr: SocketAddr) -> Self {
        Self {
            bind_ip: bind_addr.ip(),
            bind_port: bind_addr.port(),
        }
    }

    /// Validates a raw `Host` header value and returns its lowercase canonical form.
    pub(crate) fn validate_host_header(self, raw: &str) -> Option<String> {
        let (host, port) = parse_host_authority(raw)?;
        if port == 0 {
            return None;
        }
        if self.bind_port != 0 && port != self.bind_port {
            return None;
        }
        if !self.is_allowed_host(&host) {
            return None;
        }
        Some(format!("{host}:{port}"))
    }

    fn is_allowed_host(self, host_lower: &str) -> bool {
        if self.bind_ip.is_loopback() {
            return matches!(host_lower, "127.0.0.1" | "localhost" | "[::1]");
        }
        if self.bind_ip.is_unspecified() {
            return host_lower == "localhost" || parse_ip_host(host_lower).is_some();
        }
        parse_ip_host(host_lower).is_some_and(|ip| ip == self.bind_ip)
    }
}

/// Thread-safe set of CSPRNG-issued Web UI session cookies.
#[derive(Debug, Default)]
pub(crate) struct SessionStore {
    sessions: Mutex<BTreeSet<String>>,
}

impl SessionStore {
    /// Generates a new CSPRNG session token, records it, and returns its hex value.
    pub(crate) fn issue(&self) -> Result<String, String> {
        let mut bytes = [0_u8; SESSION_TOKEN_BYTES];
        getrandom::fill(&mut bytes)
            .map_err(|err| format!("CSPRNG session token generation failed: {err}"))?;
        let token = encode_hex(&bytes);
        let Ok(mut guard) = self.sessions.lock() else {
            return Err("session store lock poisoned".to_owned());
        };
        let _ = guard.insert(token.clone());
        Ok(token)
    }

    /// Validates a candidate session token using constant-time comparison across all entries.
    pub(crate) fn is_valid(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let Ok(guard) = self.sessions.lock() else {
            return false;
        };
        let candidate_bytes = candidate.as_bytes();
        let mut matched = Choice::from(0_u8);
        for stored in guard.iter() {
            matched |= stored.as_bytes().ct_eq(candidate_bytes);
        }
        bool::from(matched)
    }
}

/// Compares two UTF-8 strings in constant time using `subtle::ConstantTimeEq`.
pub(crate) fn constant_time_eq(lhs: &str, rhs: &str) -> bool {
    bool::from(lhs.as_bytes().ct_eq(rhs.as_bytes()))
}

/// Formats the strict `Set-Cookie` header value for an issued session token.
pub(crate) fn build_session_cookie_header(token: &str) -> Option<HeaderValue> {
    let raw = format!("{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/");
    HeaderValue::from_str(&raw).ok()
}

/// Middleware enforcing strict `Host` validation on every HTTP request.
pub(crate) async fn host_guard(
    State(state): State<Arc<AppState>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(raw_host) = single_header_str(request.headers(), header::HOST.as_str()) else {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "missing or invalid Host header",
        );
    };
    let Some(validated) = state.host_policy.validate_host_header(raw_host) else {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header does not match bound Web UI address",
        );
    };
    drop(request.extensions_mut().insert(ValidatedHost(validated)));
    next.run(request).await
}

/// Middleware blocking cross-site mutating requests using `Sec-Fetch-Site` and `Origin`.
pub(crate) async fn csrf_guard(request: Request<Body>, next: Next) -> Response {
    if !is_mutating_method(request.method()) {
        return next.run(request).await;
    }
    let Some(validated_host) = request.extensions().get::<ValidatedHost>() else {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "csrf_rejected",
            "request lacked validated Host context",
        );
    };
    if !verify_csrf_headers(request.headers(), &validated_host.0) {
        return json_error_response(
            StatusCode::FORBIDDEN,
            "csrf_rejected",
            "cross-site mutating request rejected by CSRF policy",
        );
    }
    next.run(request).await
}

/// Middleware enforcing Bearer token or session cookie auth on API routes when configured.
pub(crate) async fn auth_guard(
    State(state): State<Arc<AppState>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let Some(expected_token) = state.config.normalized_auth_token() else {
        return next.run(request).await;
    };
    let path = request.uri().path();
    let is_api_path = path == "/api" || path.starts_with("/api/");
    if !is_api_path {
        return next.run(request).await;
    }
    if request.method() == Method::POST && path == "/api/auth/session" {
        return next.run(request).await;
    }
    if is_authorized(request.headers(), expected_token, &state.sessions) {
        return next.run(request).await;
    }
    json_error_response(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "operator authentication required",
    )
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

fn verify_csrf_headers(headers: &HeaderMap, validated_host: &str) -> bool {
    let mut fetch_site_ok = false;
    let fetch_sites: Vec<&HeaderValue> = headers.get_all(SEC_FETCH_SITE_HEADER).iter().collect();
    if !fetch_sites.is_empty() {
        if fetch_sites.len() != 1 {
            return false;
        }
        let Some(first) = fetch_sites.first() else {
            return false;
        };
        let Ok(value) = first.to_str() else {
            return false;
        };
        if !value.trim().eq_ignore_ascii_case("same-origin") {
            return false;
        }
        fetch_site_ok = true;
    }

    let mut origin_ok = false;
    let origins: Vec<&HeaderValue> = headers.get_all(header::ORIGIN).iter().collect();
    if !origins.is_empty() {
        if origins.len() != 1 {
            return false;
        }
        let Some(first) = origins.first() else {
            return false;
        };
        let Ok(value) = first.to_str() else {
            return false;
        };
        if !origin_matches_host(value, validated_host) {
            return false;
        }
        origin_ok = true;
    }

    fetch_site_ok || origin_ok
}

fn origin_matches_host(raw_origin: &str, validated_host_lower: &str) -> bool {
    let trimmed = raw_origin.trim();
    let Some(after_scheme) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .or_else(|| strip_scheme_ascii_ci(trimmed))
    else {
        return false;
    };
    after_scheme.to_ascii_lowercase() == validated_host_lower
}

fn strip_scheme_ascii_ci(raw: &str) -> Option<&str> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        Some(rest)
    } else {
        None
    }
}

fn is_authorized(headers: &HeaderMap, expected_token: &str, sessions: &SessionStore) -> bool {
    if let Some(auth_value) = single_header_str(headers, header::AUTHORIZATION.as_str()) {
        if let Some(bearer_token) = extract_bearer_token(auth_value) {
            if constant_time_eq(bearer_token, expected_token) {
                return true;
            }
        }
    }
    for cookie_value in extract_cookie_values(headers, SESSION_COOKIE_NAME) {
        if sessions.is_valid(&cookie_value) {
            return true;
        }
    }
    false
}

fn extract_bearer_token(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

fn extract_cookie_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut values = Vec::new();
    for header_val in headers.get_all(header::COOKIE) {
        let Ok(raw) = header_val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let Some((key, val)) = pair.trim().split_once('=') else {
                continue;
            };
            if key.trim() == name {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    values.push(trimmed.to_owned());
                }
            }
        }
    }
    values
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut iter = headers.get_all(name).iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

fn parse_host_authority(raw: &str) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '/' | '?' | '#' | '@'))
    {
        return None;
    }
    let (host, port_str) = if trimmed.starts_with('[') {
        let (addr_part, rest) = trimmed.split_once(']')?;
        let port_part = rest.strip_prefix(':')?;
        let host_with_brackets = format!("{addr_part}]");
        (host_with_brackets, port_part)
    } else {
        let (host_part, port_part) = trimmed.rsplit_once(':')?;
        if host_part.contains(':') {
            return None;
        }
        (host_part.to_owned(), port_part)
    };
    if host.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((host.to_ascii_lowercase(), port))
}

fn parse_ip_host(host_lower: &str) -> Option<IpAddr> {
    let candidate = host_lower
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host_lower);
    candidate.parse::<IpAddr>().ok()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        if let (Some(&hi), Some(&lo)) = (HEX.get(high), HEX.get(low)) {
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn json_error_response(status: StatusCode, code: &'static str, error: &'static str) -> Response {
    (
        status,
        [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
        Json(AuthErrorBody { code, error }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use axum::http::{HeaderMap, HeaderValue, header};

    use super::{
        ExpectedHostPolicy, SESSION_COOKIE_NAME, SessionStore, build_session_cookie_header,
        constant_time_eq, extract_bearer_token, extract_cookie_values, origin_matches_host,
        parse_host_authority, verify_csrf_headers,
    };

    #[test]
    fn host_policy_allows_loopback_aliases_and_blocks_foreign_hosts() {
        let loopback = ExpectedHostPolicy::from_bind_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            8787,
        ));
        assert_eq!(
            loopback.validate_host_header("127.0.0.1:8787").as_deref(),
            Some("127.0.0.1:8787")
        );
        assert_eq!(
            loopback.validate_host_header("LOCALHOST:8787").as_deref(),
            Some("localhost:8787")
        );
        assert_eq!(
            loopback.validate_host_header("[::1]:8787").as_deref(),
            Some("[::1]:8787")
        );
        assert!(loopback.validate_host_header("evil.example:8787").is_none());
        assert!(loopback.validate_host_header("127.0.0.1:9999").is_none());
        assert!(loopback.validate_host_header("127.0.0.1").is_none());
        assert!(loopback.validate_host_header("127.0.0.1:0").is_none());
        assert!(
            loopback
                .validate_host_header("user@127.0.0.1:8787")
                .is_none()
        );

        let any_v4 = ExpectedHostPolicy::from_bind_addr(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            8787,
        ));
        assert!(any_v4.validate_host_header("10.0.0.5:8787").is_some());
        assert!(any_v4.validate_host_header("localhost:8787").is_some());
        assert!(
            any_v4
                .validate_host_header("rebind.attacker.test:8787")
                .is_none()
        );

        let exact_v6 = ExpectedHostPolicy::from_bind_addr(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            9000,
        ));
        assert!(exact_v6.validate_host_header("[fd00::1]:9000").is_some());
        assert!(exact_v6.validate_host_header("[fd00::2]:9000").is_none());
        assert!(exact_v6.validate_host_header("127.0.0.1:9000").is_none());

        let ephemeral =
            ExpectedHostPolicy::from_bind_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        assert!(ephemeral.validate_host_header("127.0.0.1:43210").is_some());
        assert!(ephemeral.validate_host_header("127.0.0.1:0").is_none());
    }

    #[test]
    fn parse_authority_and_origin_reject_malformed_inputs() {
        assert!(parse_host_authority("").is_none());
        assert!(parse_host_authority("127.0.0.1:abc").is_none());
        assert!(parse_host_authority("::1:8787").is_none());
        assert!(parse_host_authority("127.0.0.1:8787/path").is_none());
        assert!(parse_host_authority("127.0.0.1:8787?a").is_none());
        assert!(parse_host_authority("127.0.0.1:8787#frag").is_none());
        assert!(parse_host_authority("user@127.0.0.1:8787").is_none());
        assert!(parse_host_authority("127.0.0.1 :8787").is_none());
        assert!(parse_host_authority("127.0.0.1\x07:8787").is_none());
        assert!(parse_host_authority(":8787").is_none());
        assert!(origin_matches_host(
            "http://127.0.0.1:8787",
            "127.0.0.1:8787"
        ));
        assert!(origin_matches_host(
            "HTTPS://LOCALHOST:8787",
            "localhost:8787"
        ));
        assert!(!origin_matches_host(
            "ftp://127.0.0.1:8787",
            "127.0.0.1:8787"
        ));
        assert!(!origin_matches_host("http://", "127.0.0.1:8787"));
        assert!(!origin_matches_host(
            "http://127.0.0.1:8787/",
            "127.0.0.1:8787"
        ));
        assert!(!origin_matches_host(
            "http://127.0.0.1:8787?x",
            "127.0.0.1:8787"
        ));
        assert!(!origin_matches_host(
            "http://127.0.0.1:8787#x",
            "127.0.0.1:8787"
        ));
        assert!(!origin_matches_host(
            "http://user@127.0.0.1:8787",
            "127.0.0.1:8787"
        ));
        assert!(!origin_matches_host("http://evil.test", "127.0.0.1:8787"));
    }

    #[test]
    fn csrf_checks_cover_missing_cross_site_and_valid_combinations() {
        let empty = HeaderMap::new();
        assert!(!verify_csrf_headers(&empty, "127.0.0.1:8787"));

        let mut same_origin_fetch = HeaderMap::new();
        same_origin_fetch.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        assert!(verify_csrf_headers(&same_origin_fetch, "127.0.0.1:8787"));

        let mut cross_site = HeaderMap::new();
        cross_site.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        cross_site.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8787"),
        );
        assert!(!verify_csrf_headers(&cross_site, "127.0.0.1:8787"));

        let mut valid_origin = HeaderMap::new();
        valid_origin.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8787"),
        );
        assert!(verify_csrf_headers(&valid_origin, "127.0.0.1:8787"));

        let mut spoofed_origin = HeaderMap::new();
        spoofed_origin.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        spoofed_origin.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://evil.example:8787"),
        );
        assert!(!verify_csrf_headers(&spoofed_origin, "127.0.0.1:8787"));

        let mut dup_origin = HeaderMap::new();
        dup_origin.append(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8787"),
        );
        dup_origin.append(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:8787"),
        );
        assert!(!verify_csrf_headers(&dup_origin, "127.0.0.1:8787"));
    }

    #[test]
    fn session_store_and_bearer_extraction_work_safely() {
        let store = SessionStore::default();
        assert!(!store.is_valid(""));
        assert!(!store.is_valid("nonexistent"));

        let tok = store.issue().unwrap();
        assert_eq!(tok.len(), 64);
        assert!(store.is_valid(&tok));
        assert!(!store.is_valid("0000"));
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));

        let cookie = build_session_cookie_header(&tok).unwrap();
        let cookie_str = cookie.to_str().unwrap();
        assert!(cookie_str.contains(&format!("{SESSION_COOKIE_NAME}={tok}")));
        assert!(cookie_str.contains("HttpOnly"));
        assert!(cookie_str.contains("SameSite=Strict"));
        assert!(cookie_str.contains("Path=/"));

        assert_eq!(extract_bearer_token("Bearer secret123"), Some("secret123"));
        assert_eq!(extract_bearer_token("bearer   tok "), Some("tok"));
        assert_eq!(extract_bearer_token("Basic abc"), None);
        assert_eq!(extract_bearer_token("Bearer   "), None);

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("other=1; ot_mcp_gate_session=abc; trailing=2"),
        );
        assert_eq!(
            extract_cookie_values(&headers, SESSION_COOKIE_NAME),
            vec!["abc"]
        );
    }
}
