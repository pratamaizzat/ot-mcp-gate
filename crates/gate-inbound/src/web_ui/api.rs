//! REST JSON API handlers for the embedded operator Web UI.

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use ot_mcp_gate_core::domain::circuit_breaker::BreakerState;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest, HitlState, OperatorId};
use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetHealth, AssetPolicy, AssetSummary, PolicyMode, TagAccess, TagSummary,
};
use ot_mcp_gate_core::domain::tag::{TagName, TagValue, ValueBounds};
use ot_mcp_gate_core::ports::inbound::{
    ApproveWriteRequest, ReadTagRequest, RejectWriteRequest, SetPolicyModeRequest,
    UpdatePolicyRequest,
};
use serde::{Deserialize, Serialize};

use super::auth::{build_session_cookie_header, constant_time_eq};
use super::router::AppState;
use super::sse::WebUiSseEvent;
use super::{AuditChainStatus, AuditRecordView};

const DEFAULT_AUDIT_LIMIT: usize = 200;
const MAX_AUDIT_LIMIT: usize = 1_000;
const OVERVIEW_AUDIT_LIMIT: usize = 3;
const MCP_TOOL_NAMES: [&str; 6] = [
    "list_assets",
    "list_tags",
    "read_tag",
    "read_tags",
    "write_tag",
    "get_approval_status",
];

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    code: &'static str,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    errors: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
struct PolicyValidateErrorBody {
    valid: bool,
    code: &'static str,
    error: String,
    errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuthSessionRequest {
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuthSessionResponse {
    authenticated: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ValueBoundsDto {
    min: Option<f64>,
    max: Option<f64>,
    allowed_values: Option<Vec<serde_json::Value>>,
    max_string_len: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
struct AssetHealthDto {
    path: String,
    scheme: &'static str,
    endpoint: String,
    connection_profile: Option<String>,
    allow_insecure_plaintext: bool,
    max_polls_per_second: u32,
    burst: u32,
    coalesce_window_ms: u64,
    breaker_state: &'static str,
    consecutive_failures: u32,
    failure_threshold: u32,
    cooldown_secs: u64,
    probe_in_flight: bool,
    read_only_tag_count: usize,
    writable_tag_count: usize,
    health_status: &'static str,
    last_success_at_utc_ms: Option<u64>,
    healthy: bool,
}

#[derive(Debug, Serialize)]
struct OverviewResponse {
    version: String,
    mode: &'static str,
    ui_bind: String,
    mcp_bind: String,
    stdio_enabled: bool,
    auth_mode: &'static str,
    hitl_timeout_secs: u64,
    pending_hitl_count: usize,
    policy_path: String,
    assets: Vec<AssetHealthDto>,
    mcp_tools: [&'static str; 6],
    recent_audit: Vec<AuditRecordView>,
    audit_chain: AuditChainStatus,
}

#[derive(Debug, Clone, Serialize)]
struct HitlApprovalDto {
    approval_id: String,
    client_id: String,
    asset_path: String,
    tag_name: String,
    node: String,
    data_type: &'static str,
    proposed_value: serde_json::Value,
    bounds: ValueBoundsDto,
    reason: Option<String>,
    created_at_utc_ms: u64,
    expires_at_utc_ms: u64,
    state: &'static str,
    operator_id: Option<String>,
    decision_note: Option<String>,
}

#[derive(Debug, Serialize)]
struct ApprovalsResponse {
    items: Vec<HitlApprovalDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApproveWriteBody {
    #[serde(default)]
    operator_id: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct RejectWriteBody {
    #[serde(default)]
    operator_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AssetsQuery {
    #[serde(default)]
    prefix: Option<String>,
}

#[derive(Debug, Serialize)]
struct AssetSummaryDto {
    path: String,
    scheme: &'static str,
    endpoint: String,
    connection_profile: Option<String>,
    allow_insecure_plaintext: bool,
    read_only_tag_count: usize,
    writable_tag_count: usize,
    breaker_state: String,
    consecutive_failures: u32,
    health_status: &'static str,
    last_success_at_utc_ms: Option<u64>,
    healthy: bool,
}

#[derive(Debug, Serialize)]
struct AssetsResponse {
    items: Vec<AssetSummaryDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListTagsBody {
    asset_path: String,
}

#[derive(Debug, Clone, Serialize)]
struct TagSummaryDto {
    name: String,
    node: String,
    data_type: &'static str,
    access: &'static str,
    approval: &'static str,
    units: Option<String>,
    bounds: ValueBoundsDto,
}

#[derive(Debug, Serialize)]
struct ListTagsResponse {
    asset_path: String,
    items: Vec<TagSummaryDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReadTagBody {
    asset_path: String,
    tag: String,
}

#[derive(Debug, Serialize)]
struct ReadTagResponse {
    asset_path: String,
    tag: String,
    data_type: &'static str,
    value: serde_json::Value,
    coalesced: bool,
    timestamp_utc_ms: u64,
}

#[derive(Debug, Serialize)]
struct PolicyAssetDto {
    path: String,
    endpoint: String,
    connection_profile: Option<String>,
    allow_insecure_plaintext: bool,
    max_polls_per_second: u32,
    burst: u32,
    failure_threshold: u32,
    cooldown_secs: u64,
    coalesce_window_ms: u64,
    tags: Vec<TagSummaryDto>,
}

#[derive(Debug, Serialize)]
struct PolicyResponse {
    mode: &'static str,
    policy_path: String,
    max_read_batch_size: usize,
    yaml: String,
    assets: Vec<PolicyAssetDto>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SetPolicyModeBody {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    operator_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct SetPolicyModeResponse {
    mode: &'static str,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PolicyValidateBody {
    yaml: String,
}

#[derive(Debug, Serialize)]
struct PolicyValidateOkResponse {
    valid: bool,
    mode: &'static str,
    asset_count: usize,
    tag_count: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PolicyPutBody {
    yaml: String,
    #[serde(default)]
    operator_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct PolicyPutResponse {
    mode: &'static str,
    yaml: String,
    asset_count: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuditQueryParams {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

#[derive(Debug, Serialize)]
struct AuditResponse {
    entries: Vec<AuditRecordView>,
    chain: AuditChainStatus,
}

/// Handles `POST /api/auth/session`, issuing a CSPRNG `HttpOnly` session cookie.
pub(crate) async fn auth_session_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<AuthSessionRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    if let Some(expected) = state.config.normalized_auth_token() {
        let provided = req.token.as_deref().unwrap_or("");
        if provided.is_empty() || !constant_time_eq(provided, expected) {
            return api_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid authentication token".to_owned(),
            );
        }
    }
    let session_token = match state.sessions.issue() {
        Ok(token) => token,
        Err(reason) => {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, "session_error", reason);
        }
    };
    let Some(cookie_value) = build_session_cookie_header(&session_token) else {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session_error",
            "failed to format session cookie header".to_owned(),
        );
    };
    (
        StatusCode::OK,
        [
            (header::SET_COOKIE, cookie_value),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                header::HeaderValue::from_static("nosniff"),
            ),
        ],
        Json(AuthSessionResponse {
            authenticated: true,
        }),
    )
        .into_response()
}

/// Handles `GET /api/overview`.
pub(crate) async fn overview_handler(State(state): State<Arc<AppState>>) -> Response {
    let policy = match state.services.gate.current_policy().await {
        Ok(policy) => policy,
        Err(err) => return gate_error_response(&err),
    };
    let assets = match state.services.gate.asset_health().await {
        Ok(items) => items.iter().map(asset_health_dto).collect(),
        Err(err) => return gate_error_response(&err),
    };
    let pending_hitl_count = match state.services.gate.list_pending_approvals().await {
        Ok(items) => items.len(),
        Err(err) => return gate_error_response(&err),
    };
    let audit = match state.services.audit_query.tail(OVERVIEW_AUDIT_LIMIT).await {
        Ok(snapshot) => snapshot,
        Err(err) => return gate_error_response(&err),
    };
    let auth_mode = if state.config.normalized_auth_token().is_some() {
        "token_verified"
    } else {
        "loopback"
    };
    let response = OverviewResponse {
        version: state.config.server_version.clone(),
        mode: policy.default_mode.as_str(),
        ui_bind: state.config.bind_addr.to_string(),
        mcp_bind: state.config.mcp_bind_summary.clone(),
        stdio_enabled: state.config.stdio_enabled,
        auth_mode,
        hitl_timeout_secs: state.config.hitl_timeout_secs,
        pending_hitl_count,
        policy_path: state.config.policy_path_label.clone(),
        assets,
        mcp_tools: MCP_TOOL_NAMES,
        recent_audit: audit.entries,
        audit_chain: audit.chain,
    };
    (StatusCode::OK, Json(response)).into_response()
}

/// Handles `GET /api/approvals`.
pub(crate) async fn approvals_handler(State(state): State<Arc<AppState>>) -> Response {
    match state.services.gate.list_pending_approvals().await {
        Ok(items) => {
            let dtos = items.into_iter().map(hitl_dto).collect();
            (StatusCode::OK, Json(ApprovalsResponse { items: dtos })).into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `POST /api/approvals/{id}/approve`.
pub(crate) async fn approve_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Result<Json<ApproveWriteBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let approval_id = match parse_approval_id(&id) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let operator_id = match parse_operator_id(req.operator_id.as_deref()) {
        Ok(parsed) => parsed,
        Err(err) => return gate_error_response(&err),
    };
    let outcome = state
        .services
        .gate
        .approve_write(ApproveWriteRequest {
            approval_id,
            operator_id,
            note: req.note,
        })
        .await;
    match outcome {
        Ok(record) => {
            let dto = hitl_dto(record);
            if let Ok(payload) = serde_json::to_string(&dto) {
                state
                    .services
                    .event_hub
                    .publish(WebUiSseEvent::HitlStateChanged(payload));
            }
            (StatusCode::OK, Json(dto)).into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `POST /api/approvals/{id}/reject`.
pub(crate) async fn reject_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Result<Json<RejectWriteBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let approval_id = match parse_approval_id(&id) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let operator_id = match parse_operator_id(req.operator_id.as_deref()) {
        Ok(parsed) => parsed,
        Err(err) => return gate_error_response(&err),
    };
    let outcome = state
        .services
        .gate
        .reject_write(RejectWriteRequest {
            approval_id,
            operator_id,
            reason: req.reason,
        })
        .await;
    match outcome {
        Ok(record) => {
            let dto = hitl_dto(record);
            if let Ok(payload) = serde_json::to_string(&dto) {
                state
                    .services
                    .event_hub
                    .publish(WebUiSseEvent::HitlStateChanged(payload));
            }
            (StatusCode::OK, Json(dto)).into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `GET /api/assets`.
pub(crate) async fn assets_handler(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AssetsQuery>,
) -> Response {
    let prefix = match query.prefix.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match Isa95Prefix::parse(raw) {
            Ok(parsed) => Some(parsed),
            Err(err) => return gate_error_response(&err),
        },
    };
    match state.services.gate.list_assets(prefix).await {
        Ok(items) => {
            let dtos = items.into_iter().map(asset_summary_dto).collect();
            (StatusCode::OK, Json(AssetsResponse { items: dtos })).into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `POST /api/tags/list`.
pub(crate) async fn tags_list_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<ListTagsBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let asset_path = match Isa95Path::parse(req.asset_path.trim()) {
        Ok(path) => path,
        Err(err) => return gate_error_response(&err),
    };
    let asset_path_str = asset_path.as_str().to_owned();
    match state.services.gate.list_tags(asset_path).await {
        Ok(items) => {
            let dtos = items.into_iter().map(tag_summary_dto).collect();
            (
                StatusCode::OK,
                Json(ListTagsResponse {
                    asset_path: asset_path_str,
                    items: dtos,
                }),
            )
                .into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `POST /api/tags/read`.
pub(crate) async fn tags_read_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<ReadTagBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let asset_path = match Isa95Path::parse(req.asset_path.trim()) {
        Ok(path) => path,
        Err(err) => return gate_error_response(&err),
    };
    let tag_name = match TagName::parse(req.tag.trim()) {
        Ok(tag) => tag,
        Err(err) => return gate_error_response(&err),
    };
    let asset_path_str = asset_path.as_str().to_owned();
    let tag_str = tag_name.as_str().to_owned();
    let outcome = state
        .services
        .gate
        .read_tag(ReadTagRequest {
            asset_path,
            tag_name,
        })
        .await;
    match outcome {
        Ok(reading) => (
            StatusCode::OK,
            Json(ReadTagResponse {
                asset_path: asset_path_str,
                tag: tag_str,
                data_type: reading.value.data_type().as_str(),
                value: tag_value_to_json(&reading.value),
                coalesced: reading.coalesced,
                timestamp_utc_ms: reading.timestamp_utc_ms,
            }),
        )
            .into_response(),
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `GET /api/policy`.
pub(crate) async fn policy_get_handler(State(state): State<Arc<AppState>>) -> Response {
    let policy = match state.services.gate.current_policy().await {
        Ok(policy) => policy,
        Err(err) => return gate_error_response(&err),
    };
    let yaml = match state.services.yaml_codec.serialize_yaml(&policy) {
        Ok(text) => text,
        Err(err) => return gate_error_response(&err),
    };
    let assets = policy.assets.values().map(policy_asset_dto).collect();
    (
        StatusCode::OK,
        Json(PolicyResponse {
            mode: policy.default_mode.as_str(),
            policy_path: state.config.policy_path_label.clone(),
            max_read_batch_size: policy.max_read_batch_size,
            yaml,
            assets,
        }),
    )
        .into_response()
}

/// Handles `POST /api/policy/mode`.
pub(crate) async fn policy_mode_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<SetPolicyModeBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let operator_id = match parse_operator_id(req.operator_id.as_deref()) {
        Ok(parsed) => parsed,
        Err(err) => return gate_error_response(&err),
    };
    let mode = match PolicyMode::parse(req.mode.as_deref().unwrap_or("")) {
        Ok(parsed) => parsed,
        Err(err) => return gate_error_response(&err),
    };
    match state
        .services
        .gate
        .set_policy_mode(SetPolicyModeRequest { mode, operator_id })
        .await
    {
        Ok(updated_mode) => {
            let mode_str = updated_mode.as_str();
            if let Ok(payload) = serde_json::to_string(&SetPolicyModeResponse { mode: mode_str }) {
                state
                    .services
                    .event_hub
                    .publish(WebUiSseEvent::PolicyModeChanged(payload));
            }
            (
                StatusCode::OK,
                Json(SetPolicyModeResponse { mode: mode_str }),
            )
                .into_response()
        }
        Err(err) => gate_error_response(&err),
    }
}

/// Handles `POST /api/policy/validate`.
pub(crate) async fn policy_validate_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<PolicyValidateBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let policy = match state.services.yaml_codec.parse_yaml(&req.yaml) {
        Ok(parsed) => parsed,
        Err(err) => return policy_invalid_response(&err),
    };
    if let Err(err) = policy.validate() {
        return policy_invalid_response(&err);
    }
    let asset_count = policy.assets.len();
    let tag_count = policy
        .assets
        .values()
        .fold(0_usize, |acc, asset| acc.saturating_add(asset.tags.len()));
    (
        StatusCode::OK,
        Json(PolicyValidateOkResponse {
            valid: true,
            mode: policy.default_mode.as_str(),
            asset_count,
            tag_count,
        }),
    )
        .into_response()
}

/// Handles `PUT /api/policy`.
pub(crate) async fn policy_put_handler(
    State(state): State<Arc<AppState>>,
    body: Result<Json<PolicyPutBody>, JsonRejection>,
) -> Response {
    let Json(req) = match body {
        Ok(payload) => payload,
        Err(rejection) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                rejection.body_text(),
            );
        }
    };
    let operator_id = match parse_operator_id(req.operator_id.as_deref()) {
        Ok(parsed) => parsed,
        Err(err) => return gate_error_response(&err),
    };
    let policy = match state.services.yaml_codec.parse_yaml(&req.yaml) {
        Ok(parsed) => parsed,
        Err(err) => return policy_invalid_response(&err),
    };
    if let Err(err) = policy.validate() {
        return policy_invalid_response(&err);
    }
    let updated = match state
        .services
        .gate
        .update_policy(UpdatePolicyRequest {
            policy,
            operator_id,
        })
        .await
    {
        Ok(pol) => pol,
        Err(err) => return gate_error_response(&err),
    };
    let yaml = match state.services.yaml_codec.serialize_yaml(&updated) {
        Ok(text) => text,
        Err(err) => return gate_error_response(&err),
    };
    let mode_str = updated.default_mode.as_str();
    if let Ok(payload) = serde_json::to_string(&SetPolicyModeResponse { mode: mode_str }) {
        state
            .services
            .event_hub
            .publish(WebUiSseEvent::PolicyModeChanged(payload));
    }
    (
        StatusCode::OK,
        Json(PolicyPutResponse {
            mode: mode_str,
            yaml,
            asset_count: updated.assets.len(),
        }),
    )
        .into_response()
}

/// Handles `GET /api/audit`.
pub(crate) async fn audit_get_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AuditQueryParams>,
) -> Response {
    let limit = params
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .clamp(1, MAX_AUDIT_LIMIT);
    let category_filter = match parse_audit_category(params.category.as_deref()) {
        Ok(cat) => cat,
        Err(resp) => return resp,
    };
    let search = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let snapshot = match state.services.audit_query.tail(limit).await {
        Ok(snap) => snap,
        Err(err) => return gate_error_response(&err),
    };
    let entries = snapshot
        .entries
        .into_iter()
        .filter(|entry| matches_audit_category(entry, category_filter))
        .filter(|entry| matches_audit_search(entry, search.as_deref()))
        .collect();
    (
        StatusCode::OK,
        Json(AuditResponse {
            entries,
            chain: snapshot.chain,
        }),
    )
        .into_response()
}

/// Handles `POST /api/audit/verify`.
pub(crate) async fn audit_verify_handler(State(state): State<Arc<AppState>>) -> Response {
    match state.services.audit_query.verify_chain().await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(err) => gate_error_response(&err),
    }
}

fn parse_approval_id(raw: &str) -> Result<ApprovalId, Response> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "approval_id must be non-empty".to_owned(),
        ));
    }
    Ok(ApprovalId::new(trimmed))
}

fn parse_operator_id(raw: Option<&str>) -> Result<OperatorId, GateError> {
    OperatorId::parse(raw.unwrap_or(""))
}

fn parse_audit_category(raw: Option<&str>) -> Result<Option<&'static str>, Response> {
    let normalized = raw.map_or("", str::trim).to_ascii_uppercase();
    match normalized.as_str() {
        "" | "ALL" => Ok(None),
        "ALLOW" => Ok(Some("ALLOW")),
        "DENY" => Ok(Some("DENY")),
        "HITL" => Ok(Some("HITL")),
        "TRIP" => Ok(Some("TRIP")),
        "POLICY" => Ok(Some("POLICY")),
        other => Err(api_error(
            StatusCode::BAD_REQUEST,
            "invalid_category",
            format!("unknown audit category filter `{other}`"),
        )),
    }
}

fn matches_audit_category(entry: &AuditRecordView, filter: Option<&'static str>) -> bool {
    filter.is_none_or(|expected| entry.category.eq_ignore_ascii_case(expected))
}

fn matches_audit_search(entry: &AuditRecordView, needle_lower: Option<&str>) -> bool {
    let Some(needle) = needle_lower else {
        return true;
    };
    entry.target.to_ascii_lowercase().contains(needle)
        || entry.event_type.to_ascii_lowercase().contains(needle)
        || entry.decision.to_ascii_lowercase().contains(needle)
        || entry.detail.to_ascii_lowercase().contains(needle)
        || entry.entry_hash.to_ascii_lowercase().contains(needle)
        || entry
            .operator_id
            .as_deref()
            .is_some_and(|op| op.to_ascii_lowercase().contains(needle))
}

fn asset_health_dto(health: &AssetHealth) -> AssetHealthDto {
    let probe_in_flight = match health.breaker.state {
        BreakerState::Closed { .. } | BreakerState::Open { .. } => false,
        BreakerState::HalfOpen { probe_in_flight } => probe_in_flight,
    };
    AssetHealthDto {
        path: health.path.as_str().to_owned(),
        scheme: health.scheme.as_str(),
        endpoint: health.endpoint.as_str().to_owned(),
        connection_profile: health
            .connection_profile
            .as_ref()
            .map(|p| p.as_str().to_owned()),
        allow_insecure_plaintext: health.allow_insecure_plaintext,
        max_polls_per_second: health.max_polls_per_second,
        burst: health.burst,
        coalesce_window_ms: health.coalesce_window_ms,
        breaker_state: health.breaker.state.as_str(),
        consecutive_failures: health.breaker.consecutive_failures(),
        failure_threshold: health.breaker.failure_threshold,
        cooldown_secs: health.breaker.cooldown_duration.as_secs(),
        probe_in_flight,
        read_only_tag_count: health.read_only_tag_count,
        writable_tag_count: health.writable_tag_count,
        health_status: health.health_status.as_str(),
        last_success_at_utc_ms: health.last_success_at_utc_ms,
        healthy: health.healthy,
    }
}

fn asset_summary_dto(summary: AssetSummary) -> AssetSummaryDto {
    AssetSummaryDto {
        path: summary.path.as_str().to_owned(),
        scheme: summary.scheme.as_str(),
        endpoint: summary.endpoint.as_str().to_owned(),
        connection_profile: summary
            .connection_profile
            .as_ref()
            .map(|p| p.as_str().to_owned()),
        allow_insecure_plaintext: summary.allow_insecure_plaintext,
        read_only_tag_count: summary.read_only_tag_count,
        writable_tag_count: summary.writable_tag_count,
        breaker_state: summary.breaker_state,
        consecutive_failures: summary.consecutive_failures,
        health_status: summary.health_status.as_str(),
        last_success_at_utc_ms: summary.last_success_at_utc_ms,
        healthy: summary.healthy,
    }
}

fn tag_summary_dto(summary: TagSummary) -> TagSummaryDto {
    TagSummaryDto {
        name: summary.name.as_str().to_owned(),
        node: summary.node,
        data_type: summary.data_type.as_str(),
        access: match summary.access {
            TagAccess::Read => "read",
            TagAccess::Write => "write",
        },
        approval: match summary.approval {
            ApprovalMode::None => "none",
            ApprovalMode::HitlRequired => "hitl_required",
        },
        units: summary.units,
        bounds: value_bounds_dto(&summary.bounds),
    }
}

fn policy_asset_dto(asset: &AssetPolicy) -> PolicyAssetDto {
    PolicyAssetDto {
        path: asset.path.as_str().to_owned(),
        endpoint: asset.endpoint.as_str().to_owned(),
        connection_profile: asset
            .connection
            .profile
            .as_ref()
            .map(|p| p.as_str().to_owned()),
        allow_insecure_plaintext: asset.connection.allow_insecure_plaintext,
        max_polls_per_second: asset.max_polls_per_second,
        burst: asset.burst,
        failure_threshold: asset.failure_threshold,
        cooldown_secs: asset.cooldown_duration.as_secs(),
        coalesce_window_ms: asset.coalesce_window_ms,
        tags: asset
            .tags
            .values()
            .map(|tag| tag_summary_dto(tag.summary()))
            .collect(),
    }
}

fn hitl_dto(record: HitlRequest) -> HitlApprovalDto {
    let (operator_id, decision_note) = match &record.state {
        HitlState::Pending | HitlState::Expired { .. } => (None, None),
        HitlState::Approved {
            operator_id, note, ..
        }
        | HitlState::Executed {
            operator_id, note, ..
        } => (Some(operator_id.as_str().to_owned()), note.clone()),
        HitlState::Rejected {
            operator_id,
            reason,
            ..
        } => (Some(operator_id.as_str().to_owned()), reason.clone()),
        HitlState::Failed {
            operator_id, error, ..
        } => (
            operator_id.as_ref().map(|id| id.as_str().to_owned()),
            Some(error.clone()),
        ),
    };
    HitlApprovalDto {
        approval_id: record.id.as_str().to_owned(),
        client_id: record.client.client_id,
        asset_path: record.asset_path.as_str().to_owned(),
        tag_name: record.tag_name.as_str().to_owned(),
        node: record.node,
        data_type: record.proposed_value.data_type().as_str(),
        proposed_value: tag_value_to_json(&record.proposed_value),
        bounds: value_bounds_dto(&record.bounds),
        reason: record.reason,
        created_at_utc_ms: record.created_at_utc_ms,
        expires_at_utc_ms: record.expires_at_utc_ms,
        state: record.state.as_str(),
        operator_id,
        decision_note,
    }
}

fn value_bounds_dto(bounds: &ValueBounds) -> ValueBoundsDto {
    ValueBoundsDto {
        min: bounds.min,
        max: bounds.max,
        allowed_values: bounds
            .allowed_values
            .as_ref()
            .map(|items| items.iter().map(tag_value_to_json).collect()),
        max_string_len: bounds.max_string_len,
    }
}

fn tag_value_to_json(value: &TagValue) -> serde_json::Value {
    match value {
        TagValue::Bool(v) => serde_json::Value::Bool(*v),
        TagValue::Int64(v) => serde_json::Value::Number(serde_json::Number::from(*v)),
        TagValue::Float64(v) => serde_json::Number::from_f64(v.value())
            .map_or(serde_json::Value::Null, serde_json::Value::Number),
        TagValue::String(v) => serde_json::Value::String(v.clone()),
    }
}

fn policy_invalid_response(err: &GateError) -> Response {
    let msg = err.to_string();
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
        Json(PolicyValidateErrorBody {
            valid: false,
            code: "policy_invalid",
            error: msg.clone(),
            errors: vec![msg],
        }),
    )
        .into_response()
}

fn gate_error_response(err: &GateError) -> Response {
    let (status, code) = map_gate_error_status(err);
    api_error(status, code, err.to_string())
}

fn map_gate_error_status(err: &GateError) -> (StatusCode, &'static str) {
    match err {
        GateError::InvalidOperatorId { .. } => {
            (StatusCode::UNPROCESSABLE_ENTITY, "invalid_operator_id")
        }
        GateError::InvalidIsa95Path { .. } => (StatusCode::BAD_REQUEST, "invalid_isa95_path"),
        GateError::InvalidTagName { .. } => (StatusCode::BAD_REQUEST, "invalid_tag_name"),
        GateError::InvalidEndpointUri { .. } => {
            (StatusCode::UNPROCESSABLE_ENTITY, "invalid_endpoint_uri")
        }
        GateError::UnsupportedProtocol { .. } => {
            (StatusCode::UNPROCESSABLE_ENTITY, "unsupported_protocol")
        }
        GateError::NonFiniteFloat => (StatusCode::UNPROCESSABLE_ENTITY, "non_finite_float"),
        GateError::TypeMismatch { .. } => (StatusCode::UNPROCESSABLE_ENTITY, "type_mismatch"),
        GateError::BoundsViolation { .. } => (StatusCode::UNPROCESSABLE_ENTITY, "bounds_violation"),
        GateError::PolicyInvalid { .. } => (StatusCode::UNPROCESSABLE_ENTITY, "policy_invalid"),
        GateError::ReadOnlyMode => (StatusCode::FORBIDDEN, "read_only_mode"),
        GateError::PolicyDenied { .. } => (StatusCode::FORBIDDEN, "policy_denied"),
        GateError::UnknownAsset { .. } => (StatusCode::NOT_FOUND, "unknown_asset"),
        GateError::UnknownTag { .. } => (StatusCode::NOT_FOUND, "unknown_tag"),
        GateError::ApprovalNotFound { .. } => (StatusCode::NOT_FOUND, "approval_not_found"),
        GateError::ApprovalInvalidState { .. } => (StatusCode::CONFLICT, "approval_invalid_state"),
        GateError::ApprovalRejected { .. } => (StatusCode::CONFLICT, "approval_rejected"),
        GateError::ApprovalExpired { .. } => (StatusCode::GONE, "approval_expired"),
        GateError::BatchSizeExceeded { .. } => (StatusCode::BAD_REQUEST, "batch_size_exceeded"),
        GateError::RateLimitExceeded { .. } => {
            (StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded")
        }
        GateError::BreakerOpen { .. } => (StatusCode::SERVICE_UNAVAILABLE, "breaker_open"),
        GateError::AuditFailed { .. } => (StatusCode::INTERNAL_SERVER_ERROR, "audit_failed"),
        GateError::ConnectorError { .. } => (StatusCode::INTERNAL_SERVER_ERROR, "connector_error"),
        GateError::WriteOutcomeUnknown { .. } => (StatusCode::BAD_GATEWAY, "write_outcome_unknown"),
        GateError::PolicyStoreError { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "policy_store_error")
        }
        GateError::InternalLockPoisoned { .. } => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    }
}

fn api_error(status: StatusCode, code: &'static str, error: String) -> Response {
    (
        status,
        [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
        Json(ApiErrorBody {
            code,
            error,
            errors: None,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::tag::TagValue;

    use super::{map_gate_error_status, matches_audit_search, tag_value_to_json};
    use crate::web_ui::AuditRecordView;

    #[test]
    fn error_status_mapping_covers_validation_and_policy_variants() {
        let cases = [
            (
                GateError::InvalidOperatorId {
                    reason: "blank".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                GateError::InvalidIsa95Path {
                    reason: "bad".to_owned(),
                },
                StatusCode::BAD_REQUEST,
            ),
            (
                GateError::InvalidTagName {
                    reason: "bad".to_owned(),
                },
                StatusCode::BAD_REQUEST,
            ),
            (
                GateError::InvalidEndpointUri {
                    reason: "bad".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                GateError::UnsupportedProtocol {
                    scheme: "ftp".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (GateError::NonFiniteFloat, StatusCode::UNPROCESSABLE_ENTITY),
            (
                GateError::TypeMismatch {
                    expected: "bool",
                    actual: "int64",
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                GateError::BoundsViolation {
                    reason: "high".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                GateError::PolicyInvalid {
                    reason: "dup".to_owned(),
                },
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (GateError::ReadOnlyMode, StatusCode::FORBIDDEN),
            (
                GateError::PolicyDenied {
                    reason: "ro".to_owned(),
                },
                StatusCode::FORBIDDEN,
            ),
            (
                GateError::UnknownAsset {
                    path: "a/b".to_owned(),
                },
                StatusCode::NOT_FOUND,
            ),
            (
                GateError::UnknownTag {
                    asset: "a/b".to_owned(),
                    tag: "t".to_owned(),
                },
                StatusCode::NOT_FOUND,
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(map_gate_error_status(&err).0, expected);
        }
        assert_eq!(
            map_gate_error_status(&GateError::WriteOutcomeUnknown {
                reason: "connection lost after send".to_owned(),
            }),
            (StatusCode::BAD_GATEWAY, "write_outcome_unknown")
        );
    }

    #[test]
    fn error_status_mapping_covers_runtime_and_hitl_variants() {
        let cases = [
            (
                GateError::ApprovalNotFound {
                    approval_id: "1".to_owned(),
                },
                StatusCode::NOT_FOUND,
            ),
            (
                GateError::ApprovalInvalidState {
                    approval_id: "1".to_owned(),
                    reason: "done".to_owned(),
                },
                StatusCode::CONFLICT,
            ),
            (
                GateError::ApprovalRejected {
                    approval_id: "1".to_owned(),
                    operator_id: "op".to_owned(),
                    reason: None,
                },
                StatusCode::CONFLICT,
            ),
            (
                GateError::ApprovalExpired {
                    approval_id: "1".to_owned(),
                },
                StatusCode::GONE,
            ),
            (
                GateError::BatchSizeExceeded {
                    requested: 65,
                    limit: 64,
                },
                StatusCode::BAD_REQUEST,
            ),
            (
                GateError::RateLimitExceeded {
                    asset: "a/b".to_owned(),
                },
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                GateError::BreakerOpen {
                    asset: "a/b".to_owned(),
                },
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                GateError::AuditFailed {
                    reason: "io".to_owned(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                GateError::ConnectorError {
                    reason: "timeout".to_owned(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                GateError::WriteOutcomeUnknown {
                    reason: "connection lost after send".to_owned(),
                },
                StatusCode::BAD_GATEWAY,
            ),
            (
                GateError::PolicyStoreError {
                    reason: "io".to_owned(),
                },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                GateError::InternalLockPoisoned { context: "x" },
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];

        for (err, expected) in cases {
            assert_eq!(map_gate_error_status(&err).0, expected);
        }
        assert_eq!(
            map_gate_error_status(&GateError::WriteOutcomeUnknown {
                reason: "connection lost after send".to_owned(),
            }),
            (StatusCode::BAD_GATEWAY, "write_outcome_unknown")
        );
    }

    #[test]
    fn tag_value_serialization_and_audit_search_behave_cleanly() {
        assert_eq!(tag_value_to_json(&TagValue::Bool(true)), true);
        assert_eq!(tag_value_to_json(&TagValue::Int64(-42)), -42);
        assert_eq!(tag_value_to_json(&TagValue::float64(3.5).unwrap()), 3.5);
        assert_eq!(
            tag_value_to_json(&TagValue::String("run".to_owned())),
            "run"
        );

        let entry = AuditRecordView {
            seq: 1,
            timestamp_utc_ms: 100,
            category: "HITL".to_owned(),
            event_type: "hitl_approved".to_owned(),
            decision: "ALLOW".to_owned(),
            target: "acme/plant1/temp_sp".to_owned(),
            operator_id: Some("shift-lead-1".to_owned()),
            entry_hash: "deadbeef".to_owned(),
            chain_ok: true,
            detail: "ramp".to_owned(),
        };
        assert!(matches_audit_search(&entry, None));
        assert!(matches_audit_search(&entry, Some("shift-lead")));
        assert!(matches_audit_search(&entry, Some("plant1")));
        assert!(matches_audit_search(&entry, Some("deadbeef")));
        assert!(matches_audit_search(&entry, Some("hitl_approved")));
        assert!(matches_audit_search(&entry, Some("allow")));
        assert!(matches_audit_search(&entry, Some("ramp")));
        assert!(!matches_audit_search(&entry, Some("missing")));
        assert!(super::matches_audit_category(&entry, None));
        assert!(super::matches_audit_category(&entry, Some("HITL")));
        assert!(!super::matches_audit_category(&entry, Some("DENY")));
    }

    #[test]
    fn audit_category_and_approval_id_parsers_cover_all_branches() {
        assert_eq!(super::parse_audit_category(None).unwrap(), None);
        assert_eq!(super::parse_audit_category(Some("")).unwrap(), None);
        assert_eq!(super::parse_audit_category(Some("all")).unwrap(), None);
        assert_eq!(
            super::parse_audit_category(Some("allow")).unwrap(),
            Some("ALLOW")
        );
        assert_eq!(
            super::parse_audit_category(Some("DENY")).unwrap(),
            Some("DENY")
        );
        assert_eq!(
            super::parse_audit_category(Some("hitl")).unwrap(),
            Some("HITL")
        );
        assert_eq!(
            super::parse_audit_category(Some("trip")).unwrap(),
            Some("TRIP")
        );
        assert_eq!(
            super::parse_audit_category(Some("policy")).unwrap(),
            Some("POLICY")
        );
        assert_eq!(
            super::parse_audit_category(Some("other"))
                .unwrap_err()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            super::parse_approval_id("  ").unwrap_err().status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            super::parse_approval_id(" req-1 ").unwrap().as_str(),
            "req-1"
        );
    }

    #[test]
    fn dtos_cover_half_open_breaker_and_all_hitl_states_and_bounds() {
        use std::time::Duration;

        use ot_mcp_gate_core::domain::circuit_breaker::{
            BreakerState, BreakerStatusSnapshot, MonotonicMillis,
        };
        use ot_mcp_gate_core::domain::hitl::{
            ClientMetadata, HitlRequest, NewHitlRequest, OperatorId,
        };
        use ot_mcp_gate_core::domain::isa95::Isa95Path;
        use ot_mcp_gate_core::domain::policy::{
            AssetHealth, AssetHealthStatus, EndpointUri, ProtocolScheme,
        };
        use ot_mcp_gate_core::domain::tag::{TagName, ValueBounds};

        let half_open = AssetHealth {
            path: Isa95Path::parse("acme/plant1").unwrap(),
            scheme: ProtocolScheme::Mqtt,
            endpoint: EndpointUri::parse("mqtt://broker:1883").unwrap(),
            connection_profile: None,
            allow_insecure_plaintext: true,
            max_polls_per_second: 4,
            burst: 8,
            coalesce_window_ms: 100,
            breaker: BreakerStatusSnapshot {
                state: BreakerState::HalfOpen {
                    probe_in_flight: true,
                },
                failure_threshold: 3,
                cooldown_duration: Duration::from_secs(30),
            },
            read_only_tag_count: 2,
            writable_tag_count: 1,
            health_status: AssetHealthStatus::Unhealthy,
            last_success_at_utc_ms: Some(1_000),
            healthy: false,
        };
        let health_dto = super::asset_health_dto(&half_open);
        assert_eq!(health_dto.breaker_state, "half_open");
        assert!(health_dto.probe_in_flight);
        assert_eq!(health_dto.consecutive_failures, 3);
        assert_eq!(health_dto.health_status, "unhealthy");
        assert_eq!(health_dto.last_success_at_utc_ms, Some(1_000));
        assert!(!health_dto.healthy);

        let make_req = || {
            HitlRequest::new(NewHitlRequest {
                id: ot_mcp_gate_core::domain::hitl::ApprovalId::new("r1"),
                client: ClientMetadata {
                    client_id: "c1".to_owned(),
                },
                asset_path: Isa95Path::parse("acme/plant1").unwrap(),
                tag_name: TagName::parse("mode").unwrap(),
                node: "n:1".to_owned(),
                proposed_value: TagValue::String("auto".to_owned()),
                bounds: ValueBounds {
                    min: None,
                    max: None,
                    allowed_values: Some(vec![
                        TagValue::String("auto".to_owned()),
                        TagValue::String("manual".to_owned()),
                    ]),
                    max_string_len: Some(8),
                },
                reason: Some("change".to_owned()),
                created_at_utc_ms: 1,
                created_at_mono: MonotonicMillis::new(1),
                expires_at_utc_ms: 100,
                expires_at_mono: MonotonicMillis::new(100),
            })
        };

        let mut rejected = make_req();
        rejected
            .reject(
                OperatorId::parse("op-r").unwrap(),
                Some("unsafe".to_owned()),
                MonotonicMillis::new(5),
                5,
            )
            .unwrap();
        let rej_dto = super::hitl_dto(rejected);
        assert_eq!(rej_dto.state, "rejected");
        assert_eq!(rej_dto.operator_id.as_deref(), Some("op-r"));
        assert_eq!(rej_dto.decision_note.as_deref(), Some("unsafe"));
        assert_eq!(rej_dto.bounds.allowed_values.unwrap().len(), 2);

        let mut expired = make_req();
        expired.expire(MonotonicMillis::new(100), 100).unwrap();
        assert_eq!(super::hitl_dto(expired).state, "expired");

        let mut failed = make_req();
        failed.mark_failed("audit down".to_owned(), 10).unwrap();
        let fail_dto = super::hitl_dto(failed);
        assert_eq!(fail_dto.state, "failed");
        assert_eq!(fail_dto.decision_note.as_deref(), Some("audit down"));
    }
}
