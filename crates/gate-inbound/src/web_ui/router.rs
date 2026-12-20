//! Router composition and TCP listener bootstrap for the embedded Web UI.

use std::sync::Arc;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::routing::{get, post, put};
use tokio::net::TcpListener;

use super::api::{
    approvals_handler, approve_handler, assets_handler, audit_get_handler, audit_verify_handler,
    auth_session_handler, overview_handler, policy_get_handler, policy_mode_handler,
    policy_put_handler, policy_validate_handler, reject_handler, tags_list_handler,
    tags_read_handler,
};
use super::assets::{css_handler, index_handler, js_handler, not_found_handler};
use super::auth::{ExpectedHostPolicy, SessionStore, auth_guard, csrf_guard, host_guard};
use super::sse::events_handler;
use super::{WebUiConfig, WebUiError, WebUiServices};

/// Shared immutable state attached to every Web UI route and middleware layer.
#[derive(Debug)]
pub(crate) struct AppState {
    pub(crate) config: WebUiConfig,
    pub(crate) services: WebUiServices,
    pub(crate) sessions: SessionStore,
    pub(crate) host_policy: ExpectedHostPolicy,
}

/// Constructs the embedded Web UI [`Router`] with security middleware enforced.
///
/// Layer execution order on every incoming request:
/// 1. `Host` DNS-rebinding guard (all routes, including static assets and login)
/// 2. CSRF guard (`Sec-Fetch-Site` / `Origin`) on `POST`, `PUT`, `PATCH`, `DELETE`
/// 3. Bearer / session cookie authentication on `/api/*` except `POST /api/auth/session`
pub fn build_web_ui_router(config: WebUiConfig, services: WebUiServices) -> Router {
    let host_policy = ExpectedHostPolicy::from_bind_addr(config.bind_addr);
    let state = Arc::new(AppState {
        config,
        services,
        sessions: SessionStore::default(),
        host_policy,
    });

    Router::new()
        .route("/", get(index_handler))
        .route("/app.css", get(css_handler))
        .route("/app.js", get(js_handler))
        .route("/api/auth/session", post(auth_session_handler))
        .route("/api/overview", get(overview_handler))
        .route("/api/approvals", get(approvals_handler))
        .route("/api/approvals/{id}/approve", post(approve_handler))
        .route("/api/approvals/{id}/reject", post(reject_handler))
        .route("/api/assets", get(assets_handler))
        .route("/api/tags/list", post(tags_list_handler))
        .route("/api/tags/read", post(tags_read_handler))
        .route("/api/policy", get(policy_get_handler))
        .route("/api/policy", put(policy_put_handler))
        .route("/api/policy/mode", post(policy_mode_handler))
        .route("/api/policy/validate", post(policy_validate_handler))
        .route("/api/audit", get(audit_get_handler))
        .route("/api/audit/verify", post(audit_verify_handler))
        .route("/api/events", get(events_handler))
        .fallback(not_found_handler)
        .layer(from_fn_with_state(Arc::clone(&state), auth_guard))
        .layer(axum::middleware::from_fn(csrf_guard))
        .layer(from_fn_with_state(Arc::clone(&state), host_guard))
        .with_state(state)
}

/// Validates configuration, binds the TCP listener, and serves the Web UI HTTP server.
///
/// # Errors
///
/// Returns [`WebUiError::NonLoopbackAuthRequired`] before opening any socket if
/// `config.bind_addr` is non-loopback without a non-empty `auth_token`, or
/// [`WebUiError::BindFailed`], [`WebUiError::Io`], or [`WebUiError::Serve`] on
/// listener/server failures.
pub async fn bind_and_serve(
    mut config: WebUiConfig,
    services: WebUiServices,
) -> Result<(), WebUiError> {
    config.validate()?;
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .map_err(|source| WebUiError::BindFailed {
            addr: config.bind_addr,
            source,
        })?;
    config.bind_addr = listener.local_addr().map_err(WebUiError::Io)?;
    let router = build_web_ui_router(config, services);
    axum::serve(listener, router)
        .await
        .map_err(WebUiError::Serve)
}
