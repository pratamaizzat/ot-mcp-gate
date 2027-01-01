//! MCP tool descriptors, strict argument validation, and `GateInbound` dispatch.

use std::sync::Arc;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::{ApprovalId, ClientMetadata, HitlRequest, HitlState};
use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
use ot_mcp_gate_core::domain::policy::{ApprovalMode, AssetSummary, TagAccess, TagSummary};
use ot_mcp_gate_core::domain::tag::{TagName, TagValue, ValueBounds};
use ot_mcp_gate_core::ports::inbound::{
    GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest, WriteTagRequest,
};
use serde_json::{Map, Number, Value, json};

/// Returns the exact six MCP tool descriptors with JSON Schema `inputSchema`.
#[must_use]
pub fn tool_descriptors() -> Vec<Value> {
    vec![
        list_assets_descriptor(),
        list_tags_descriptor(),
        read_tag_descriptor(),
        read_tags_descriptor(),
        write_tag_descriptor(),
        get_approval_status_descriptor(),
    ]
}

fn descriptor(name: &str, description: &str, schema: Value) -> Value {
    let mut obj = Map::new();
    drop(obj.insert("name".to_owned(), Value::String(name.to_owned())));
    drop(obj.insert(
        "description".to_owned(),
        Value::String(description.to_owned()),
    ));
    drop(obj.insert("inputSchema".to_owned(), schema));
    Value::Object(obj)
}

fn list_assets_descriptor() -> Value {
    descriptor(
        "list_assets",
        "List allowlisted ISA-95 assets matching an optional prefix filter. Note: `healthy` is a legacy boolean reflecting only whether the circuit breaker is closed; inspect `health_status` (`unknown`, `healthy`, `degraded`, `unhealthy`), `consecutive_failures`, and `last_success_at_utc_ms` for operational health.",
        json!({
            "type": "object",
            "properties": {
                "prefix": {
                    "type": "string",
                    "description": "Optional 1-to-5 segment ISA-95 prefix filter."
                }
            },
            "additionalProperties": false
        }),
    )
}

fn list_tags_descriptor() -> Value {
    descriptor(
        "list_tags",
        "List allowlisted tags and bounds for an ISA-95 asset.",
        json!({
            "type": "object",
            "properties": {
                "asset_path": {
                    "type": "string",
                    "description": "Target 2-to-5 segment ISA-95 asset path."
                }
            },
            "required": ["asset_path"],
            "additionalProperties": false
        }),
    )
}

fn read_tag_descriptor() -> Value {
    descriptor(
        "read_tag",
        "Read a single allowlisted tag through policy, rate-limit, breaker, and audit checks.",
        json!({
            "type": "object",
            "properties": {
                "asset_path": { "type": "string" },
                "tag": { "type": "string" }
            },
            "required": ["asset_path", "tag"],
            "additionalProperties": false
        }),
    )
}

fn read_tags_descriptor() -> Value {
    descriptor(
        "read_tags",
        "Read a bounded batch of allowlisted tags with per-tag isolation.",
        json!({
            "type": "object",
            "properties": {
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "asset_path": { "type": "string" },
                            "tag": { "type": "string" }
                        },
                        "required": ["asset_path", "tag"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["items"],
            "additionalProperties": false
        }),
    )
}

fn write_tag_descriptor() -> Value {
    descriptor(
        "write_tag",
        "Propose a HITL-gated write and block until approved, rejected, or expired.",
        json!({
            "type": "object",
            "properties": {
                "asset_path": { "type": "string" },
                "tag": { "type": "string" },
                "value": {
                    "oneOf": [
                        { "type": "boolean" },
                        { "type": "number" },
                        { "type": "string" }
                    ]
                },
                "reason": { "type": "string" }
            },
            "required": ["asset_path", "tag", "value"],
            "additionalProperties": false
        }),
    )
}

fn get_approval_status_descriptor() -> Value {
    descriptor(
        "get_approval_status",
        "Return a read-only snapshot of a HITL approval request.",
        json!({
            "type": "object",
            "properties": {
                "approval_id": { "type": "string", "minLength": 1 }
            },
            "required": ["approval_id"],
            "additionalProperties": false
        }),
    )
}

/// Validates arguments and invokes the named MCP tool on `gate`.
///
/// # Errors
///
/// Returns a diagnostic message suitable for JSON-RPC `-32602` when the tool
/// name is unknown or arguments fail strict schema/domain parsing before
/// invoking `gate`.
pub async fn call_tool(
    gate: Arc<dyn GateInbound>,
    tool_name: &str,
    arguments: Map<String, Value>,
    client_id: &str,
) -> Result<Value, String> {
    match tool_name {
        "list_assets" => exec_list_assets(gate, arguments).await,
        "list_tags" => exec_list_tags(gate, arguments).await,
        "read_tag" => exec_read_tag(gate, arguments).await,
        "read_tags" => exec_read_tags(gate, arguments).await,
        "write_tag" => exec_write_tag(gate, arguments, client_id).await,
        "get_approval_status" => exec_get_approval_status(gate, arguments).await,
        other => Err(format!("unknown tool: {other}")),
    }
}

async fn exec_list_assets(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    let prefix = match args.remove("prefix") {
        None => None,
        Some(Value::String(raw)) => Some(Isa95Prefix::parse(&raw).map_err(|err| err.to_string())?),
        Some(_) => return Err("`prefix` must be a string".to_owned()),
    };
    reject_extra_keys(&args)?;
    match gate.list_assets(prefix).await {
        Ok(assets) => {
            let entries: Vec<Value> = assets.iter().map(asset_summary_json).collect();
            Ok(tool_result(json!({ "assets": entries }), false))
        }
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

async fn exec_list_tags(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    let raw_asset = require_string(&mut args, "asset_path")?;
    reject_extra_keys(&args)?;
    let asset_path = Isa95Path::parse(&raw_asset).map_err(|err| err.to_string())?;
    match gate.list_tags(asset_path.clone()).await {
        Ok(tags) => {
            let entries: Vec<Value> = tags.iter().map(tag_summary_json).collect();
            Ok(tool_result(
                json!({
                    "asset_path": asset_path.as_str(),
                    "tags": entries,
                }),
                false,
            ))
        }
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

async fn exec_read_tag(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    let raw_asset = require_string(&mut args, "asset_path")?;
    let raw_tag = require_string(&mut args, "tag")?;
    reject_extra_keys(&args)?;
    let asset_path = Isa95Path::parse(&raw_asset).map_err(|err| err.to_string())?;
    let tag_name = TagName::parse(&raw_tag).map_err(|err| err.to_string())?;
    let req = ReadTagRequest {
        asset_path: asset_path.clone(),
        tag_name: tag_name.clone(),
    };
    match gate.read_tag(req).await {
        Ok(outcome) => Ok(tool_result(
            json!({
                "asset_path": asset_path.as_str(),
                "tag": tag_name.as_str(),
                "value": tag_value_json(&outcome.value),
                "data_type": outcome.value.data_type().as_str(),
                "coalesced": outcome.coalesced,
                "timestamp_utc_ms": outcome.timestamp_utc_ms,
            }),
            false,
        )),
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

async fn exec_read_tags(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    let Some(Value::Array(raw_items)) = args.remove("items") else {
        return Err("`items` must be an array".to_owned());
    };
    reject_extra_keys(&args)?;
    let mut items = Vec::with_capacity(raw_items.len());
    for entry in raw_items {
        let Value::Object(mut obj) = entry else {
            return Err("each entry in `items` must be an object".to_owned());
        };
        let raw_asset = require_string(&mut obj, "asset_path")?;
        let raw_tag = require_string(&mut obj, "tag")?;
        reject_extra_keys(&obj)?;
        let asset_path = Isa95Path::parse(&raw_asset).map_err(|err| err.to_string())?;
        let tag_name = TagName::parse(&raw_tag).map_err(|err| err.to_string())?;
        items.push(ReadTagRequest {
            asset_path,
            tag_name,
        });
    }
    match gate.read_tags(ReadTagsRequest { items }).await {
        Ok(results) => {
            let entries: Vec<Value> = results.iter().map(read_tag_item_json).collect();
            Ok(tool_result(json!({ "items": entries }), false))
        }
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

async fn exec_write_tag(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
    client_id: &str,
) -> Result<Value, String> {
    let raw_asset = require_string(&mut args, "asset_path")?;
    let raw_tag = require_string(&mut args, "tag")?;
    let Some(raw_value) = args.remove("value") else {
        return Err("missing required parameter `value`".to_owned());
    };
    let reason = match args.remove("reason") {
        None => None,
        Some(Value::String(text)) => Some(text),
        Some(_) => return Err("`reason` must be a string".to_owned()),
    };
    reject_extra_keys(&args)?;

    let asset_path = Isa95Path::parse(&raw_asset).map_err(|err| err.to_string())?;
    let tag_name = TagName::parse(&raw_tag).map_err(|err| err.to_string())?;
    let value = parse_strict_tag_value(raw_value)?;
    let req = WriteTagRequest {
        client: ClientMetadata {
            client_id: client_id.to_owned(),
        },
        asset_path,
        tag_name,
        value,
        reason,
    };
    match gate.write_tag(req).await {
        Ok(outcome) => Ok(tool_result(
            json!({
                "approval_id": outcome.approval_id.as_str(),
                "operator_id": outcome.operator_id.as_str(),
                "value": tag_value_json(&outcome.value),
                "data_type": outcome.value.data_type().as_str(),
                "executed_at_utc_ms": outcome.executed_at_utc_ms,
            }),
            false,
        )),
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

async fn exec_get_approval_status(
    gate: Arc<dyn GateInbound>,
    mut args: Map<String, Value>,
) -> Result<Value, String> {
    let raw_id = require_string(&mut args, "approval_id")?;
    reject_extra_keys(&args)?;
    let trimmed = raw_id.trim();
    if trimmed.is_empty() {
        return Err("`approval_id` must be non-empty".to_owned());
    }
    match gate
        .get_approval_status(ApprovalId::new(trimmed.to_owned()))
        .await
    {
        Ok(request) => Ok(tool_result(hitl_request_json(&request), false)),
        Err(err) => Ok(gate_error_tool_result(&err)),
    }
}

fn require_string(args: &mut Map<String, Value>, key: &str) -> Result<String, String> {
    match args.remove(key) {
        Some(Value::String(val)) => Ok(val),
        Some(_) => Err(format!("`{key}` must be a string")),
        None => Err(format!("missing required parameter `{key}`")),
    }
}

fn reject_extra_keys(args: &Map<String, Value>) -> Result<(), String> {
    if let Some(unexpected) = args.keys().next() {
        return Err(format!("unexpected parameter `{unexpected}`"));
    }
    Ok(())
}

fn parse_strict_tag_value(value: Value) -> Result<TagValue, String> {
    match value {
        Value::Bool(flag) => Ok(TagValue::Bool(flag)),
        Value::Number(num) => parse_strict_number(&num),
        Value::String(text) => Ok(TagValue::String(text)),
        Value::Null | Value::Array(_) | Value::Object(_) => {
            Err("`value` must be a bool, integer, finite number, or string".to_owned())
        }
    }
}

fn parse_strict_number(num: &Number) -> Result<TagValue, String> {
    if let Some(signed) = num.as_i64() {
        return Ok(TagValue::Int64(signed));
    }
    if num.is_u64() || num.is_i64() {
        return Err("integer `value` is outside signed 64-bit range".to_owned());
    }
    let Some(float) = num.as_f64() else {
        return Err("numeric `value` is not representable as finite float64".to_owned());
    };
    TagValue::float64(float).map_err(|err| err.to_string())
}

fn tool_result(structured: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&structured)
        .unwrap_or_else(|_| "{\"code\":\"serialization_error\"}".to_owned());
    let mut obj = Map::new();
    drop(obj.insert(
        "content".to_owned(),
        json!([{ "type": "text", "text": text }]),
    ));
    drop(obj.insert("structuredContent".to_owned(), structured));
    drop(obj.insert("isError".to_owned(), Value::Bool(is_error)));
    Value::Object(obj)
}

fn gate_error_tool_result(err: &GateError) -> Value {
    tool_result(gate_error_json(err), true)
}

fn gate_error_json(err: &GateError) -> Value {
    json!({
        "code": gate_error_code(err),
        "message": err.to_string(),
    })
}

const fn gate_error_code(err: &GateError) -> &'static str {
    match err {
        GateError::InvalidIsa95Path { .. } => "invalid_isa95_path",
        GateError::InvalidTagName { .. } => "invalid_tag_name",
        GateError::InvalidOperatorId { .. } => "invalid_operator_id",
        GateError::InvalidEndpointUri { .. } => "invalid_endpoint_uri",
        GateError::UnsupportedProtocol { .. } => "unsupported_protocol",
        GateError::NonFiniteFloat => "non_finite_float",
        GateError::TypeMismatch { .. } => "type_mismatch",
        GateError::BoundsViolation { .. } => "bounds_violation",
        GateError::PolicyInvalid { .. } => "policy_invalid",
        GateError::PolicyDenied { .. } => "policy_denied",
        GateError::ReadOnlyMode => "read_only_mode",
        GateError::UnknownAsset { .. } => "unknown_asset",
        GateError::UnknownTag { .. } => "unknown_tag",
        GateError::BatchSizeExceeded { .. } => "batch_size_exceeded",
        GateError::RateLimitExceeded { .. } => "rate_limit_exceeded",
        GateError::BreakerOpen { .. } => "breaker_open",
        GateError::ApprovalNotFound { .. } => "approval_not_found",
        GateError::ApprovalExpired { .. } => "approval_expired",
        GateError::ApprovalInvalidState { .. } => "approval_invalid_state",
        GateError::ApprovalRejected { .. } => "approval_rejected",
        GateError::AuditFailed { .. } => "audit_failed",
        GateError::ConnectorError { .. } => "connector_error",
        GateError::WriteOutcomeUnknown { .. } => "write_outcome_unknown",
        GateError::PolicyStoreError { .. } => "policy_store_error",
        GateError::InternalLockPoisoned { .. } => "internal_lock_poisoned",
    }
}

fn tag_value_json(value: &TagValue) -> Value {
    match value {
        TagValue::Bool(flag) => Value::Bool(*flag),
        TagValue::Int64(num) => Value::Number(Number::from(*num)),
        TagValue::Float64(num) => Number::from_f64(num.value()).map_or(Value::Null, Value::Number),
        TagValue::String(text) => Value::String(text.clone()),
    }
}

fn value_bounds_json(bounds: &ValueBounds) -> Value {
    let allowed = bounds
        .allowed_values
        .as_ref()
        .map(|vals| vals.iter().map(tag_value_json).collect::<Vec<Value>>());
    json!({
        "min": bounds.min,
        "max": bounds.max,
        "allowed_values": allowed,
        "max_string_len": bounds.max_string_len,
    })
}

fn asset_summary_json(asset: &AssetSummary) -> Value {
    json!({
        "path": asset.path.as_str(),
        "scheme": asset.scheme.as_str(),
        "endpoint": asset.endpoint.as_str(),
        "read_only_tag_count": asset.read_only_tag_count,
        "writable_tag_count": asset.writable_tag_count,
        "breaker_state": asset.breaker_state,
        "consecutive_failures": asset.consecutive_failures,
        "health_status": asset.health_status.as_str(),
        "last_success_at_utc_ms": asset.last_success_at_utc_ms,
        "healthy": asset.healthy,
    })
}

fn tag_summary_json(tag: &TagSummary) -> Value {
    let access = match tag.access {
        TagAccess::Read => "read",
        TagAccess::Write => "write",
    };
    let approval = match tag.approval {
        ApprovalMode::None => "none",
        ApprovalMode::HitlRequired => "hitl_required",
    };
    json!({
        "name": tag.name.as_str(),
        "node": tag.node,
        "data_type": tag.data_type.as_str(),
        "access": access,
        "approval": approval,
        "units": tag.units,
        "bounds": value_bounds_json(&tag.bounds),
    })
}

fn read_tag_item_json(item: &ReadTagItem) -> Value {
    match &item.result {
        Ok(outcome) => json!({
            "asset_path": item.asset_path.as_str(),
            "tag": item.tag_name.as_str(),
            "ok": true,
            "value": tag_value_json(&outcome.value),
            "data_type": outcome.value.data_type().as_str(),
            "coalesced": outcome.coalesced,
            "timestamp_utc_ms": outcome.timestamp_utc_ms,
        }),
        Err(err) => json!({
            "asset_path": item.asset_path.as_str(),
            "tag": item.tag_name.as_str(),
            "ok": false,
            "error": gate_error_json(err),
        }),
    }
}

struct HitlStateFields<'a> {
    operator_id: Option<&'a str>,
    note: Option<&'a str>,
    rejection_reason: Option<&'a str>,
    error: Option<&'a str>,
    decided_at: Option<u64>,
    executed_at: Option<u64>,
    expired_at: Option<u64>,
    failed_at: Option<u64>,
}

impl<'a> HitlStateFields<'a> {
    fn from_state(state: &'a HitlState) -> Self {
        let mut fields = Self {
            operator_id: None,
            note: None,
            rejection_reason: None,
            error: None,
            decided_at: None,
            executed_at: None,
            expired_at: None,
            failed_at: None,
        };
        match state {
            HitlState::Pending => {}
            HitlState::Approved {
                operator_id,
                note,
                decided_at_utc_ms,
            } => {
                fields.operator_id = Some(operator_id.as_str());
                fields.note = note.as_deref();
                fields.decided_at = Some(*decided_at_utc_ms);
            }
            HitlState::Rejected {
                operator_id,
                reason,
                decided_at_utc_ms,
            } => {
                fields.operator_id = Some(operator_id.as_str());
                fields.rejection_reason = reason.as_deref();
                fields.decided_at = Some(*decided_at_utc_ms);
            }
            HitlState::Expired { expired_at_utc_ms } => {
                fields.expired_at = Some(*expired_at_utc_ms);
            }
            HitlState::Executed {
                operator_id,
                note,
                decided_at_utc_ms,
                executed_at_utc_ms,
            } => {
                fields.operator_id = Some(operator_id.as_str());
                fields.note = note.as_deref();
                fields.decided_at = Some(*decided_at_utc_ms);
                fields.executed_at = Some(*executed_at_utc_ms);
            }
            HitlState::Failed {
                operator_id,
                error,
                failed_at_utc_ms,
            } => {
                fields.operator_id = operator_id
                    .as_ref()
                    .map(ot_mcp_gate_core::domain::hitl::OperatorId::as_str);
                fields.error = Some(error.as_str());
                fields.failed_at = Some(*failed_at_utc_ms);
            }
        }
        fields
    }
}

fn hitl_request_json(req: &HitlRequest) -> Value {
    let fields = HitlStateFields::from_state(&req.state);
    json!({
        "approval_id": req.id.as_str(),
        "client_id": req.client.client_id,
        "asset_path": req.asset_path.as_str(),
        "tag": req.tag_name.as_str(),
        "node": req.node,
        "proposed_value": tag_value_json(&req.proposed_value),
        "data_type": req.proposed_value.data_type().as_str(),
        "bounds": value_bounds_json(&req.bounds),
        "reason": req.reason,
        "created_at_utc_ms": req.created_at_utc_ms,
        "expires_at_utc_ms": req.expires_at_utc_ms,
        "state": req.state.as_str(),
        "operator_id": fields.operator_id,
        "note": fields.note,
        "rejection_reason": fields.rejection_reason,
        "error": fields.error,
        "decided_at_utc_ms": fields.decided_at,
        "executed_at_utc_ms": fields.executed_at,
        "expired_at_utc_ms": fields.expired_at,
        "failed_at_utc_ms": fields.failed_at,
    })
}

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::tag::TagValue;
    use serde_json::{Number, json};

    use super::{gate_error_code, parse_strict_tag_value, tool_descriptors};

    #[test]
    fn tool_descriptors_list_exact_six_names() {
        let descriptors = tool_descriptors();
        let names: Vec<&str> = descriptors
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec![
                "list_assets",
                "list_tags",
                "read_tag",
                "read_tags",
                "write_tag",
                "get_approval_status",
            ]
        );
    }

    #[test]
    fn strict_tag_value_conversion_and_rejections() {
        assert_eq!(
            parse_strict_tag_value(json!(true)).unwrap(),
            TagValue::Bool(true)
        );
        assert_eq!(
            parse_strict_tag_value(json!(-42)).unwrap(),
            TagValue::Int64(-42)
        );
        assert_eq!(
            parse_strict_tag_value(json!(i64::MAX)).unwrap(),
            TagValue::Int64(i64::MAX)
        );
        assert_eq!(
            parse_strict_tag_value(json!(25.5)).unwrap(),
            TagValue::float64(25.5).unwrap()
        );
        assert_eq!(
            parse_strict_tag_value(json!("auto")).unwrap(),
            TagValue::String("auto".to_owned())
        );

        let too_big = serde_json::Value::Number(Number::from(u64::MAX));
        drop(parse_strict_tag_value(too_big).unwrap_err());
        drop(parse_strict_tag_value(json!(null)).unwrap_err());
        drop(parse_strict_tag_value(json!([1, 2])).unwrap_err());
        drop(parse_strict_tag_value(json!({ "a": 1 })).unwrap_err());
    }

    #[test]
    fn gate_error_codes_cover_validation_and_policy_variants() {
        let s = || "x".to_owned();
        let cases = [
            (
                GateError::InvalidIsa95Path { reason: s() },
                "invalid_isa95_path",
            ),
            (
                GateError::InvalidTagName { reason: s() },
                "invalid_tag_name",
            ),
            (
                GateError::InvalidOperatorId { reason: s() },
                "invalid_operator_id",
            ),
            (
                GateError::InvalidEndpointUri { reason: s() },
                "invalid_endpoint_uri",
            ),
            (
                GateError::UnsupportedProtocol { scheme: s() },
                "unsupported_protocol",
            ),
            (GateError::NonFiniteFloat, "non_finite_float"),
            (
                GateError::TypeMismatch {
                    expected: "a",
                    actual: "b",
                },
                "type_mismatch",
            ),
            (
                GateError::BoundsViolation { reason: s() },
                "bounds_violation",
            ),
            (GateError::PolicyInvalid { reason: s() }, "policy_invalid"),
            (GateError::PolicyDenied { reason: s() }, "policy_denied"),
            (GateError::ReadOnlyMode, "read_only_mode"),
            (GateError::UnknownAsset { path: s() }, "unknown_asset"),
        ];
        for (err, expected) in cases {
            assert_eq!(gate_error_code(&err), expected);
        }
    }

    #[test]
    fn gate_error_codes_cover_runtime_and_hitl_variants() {
        let s = || "x".to_owned();
        let cases = [
            (
                GateError::UnknownTag {
                    asset: s(),
                    tag: s(),
                },
                "unknown_tag",
            ),
            (
                GateError::BatchSizeExceeded {
                    requested: 2,
                    limit: 1,
                },
                "batch_size_exceeded",
            ),
            (
                GateError::RateLimitExceeded { asset: s() },
                "rate_limit_exceeded",
            ),
            (GateError::BreakerOpen { asset: s() }, "breaker_open"),
            (
                GateError::ApprovalNotFound { approval_id: s() },
                "approval_not_found",
            ),
            (
                GateError::ApprovalExpired { approval_id: s() },
                "approval_expired",
            ),
            (
                GateError::ApprovalInvalidState {
                    approval_id: s(),
                    reason: s(),
                },
                "approval_invalid_state",
            ),
            (
                GateError::ApprovalRejected {
                    approval_id: s(),
                    operator_id: s(),
                    reason: None,
                },
                "approval_rejected",
            ),
            (GateError::AuditFailed { reason: s() }, "audit_failed"),
            (GateError::ConnectorError { reason: s() }, "connector_error"),
            (
                GateError::WriteOutcomeUnknown { reason: s() },
                "write_outcome_unknown",
            ),
            (
                GateError::PolicyStoreError { reason: s() },
                "policy_store_error",
            ),
            (
                GateError::InternalLockPoisoned { context: "c" },
                "internal_lock_poisoned",
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(gate_error_code(&err), expected);
        }
    }

    #[test]
    fn value_bounds_and_tag_summary_json_emit_all_fields() {
        use ot_mcp_gate_core::domain::policy::{ApprovalMode, TagAccess, TagSummary};
        use ot_mcp_gate_core::domain::tag::{DataType, TagName, ValueBounds};

        let bounds = ValueBounds {
            min: Some(1.0),
            max: Some(10.0),
            allowed_values: Some(vec![TagValue::Int64(5)]),
            max_string_len: Some(12),
        };
        let bounds_json = super::value_bounds_json(&bounds);
        assert_eq!(bounds_json["min"], 1.0);
        assert_eq!(bounds_json["max"], 10.0);
        assert_eq!(bounds_json["allowed_values"], json!([5]));
        assert_eq!(bounds_json["max_string_len"], 12);

        let tag = TagSummary {
            name: TagName::parse("sp_temp").unwrap(),
            node: "ns=2;s=SP".to_owned(),
            data_type: DataType::Float64,
            access: TagAccess::Write,
            approval: ApprovalMode::HitlRequired,
            units: Some("C".to_owned()),
            bounds,
        };
        let tag_json = super::tag_summary_json(&tag);
        assert_eq!(tag_json["name"], "sp_temp");
        assert_eq!(tag_json["node"], "ns=2;s=SP");
        assert_eq!(tag_json["data_type"], "float64");
        assert_eq!(tag_json["access"], "write");
        assert_eq!(tag_json["approval"], "hitl_required");
        assert_eq!(tag_json["units"], "C");
        assert_eq!(tag_json["bounds"], bounds_json);
    }

    #[test]
    fn write_tag_value_schema_uses_disjoint_one_of_branches() {
        let descriptors = tool_descriptors();
        let write_tool = descriptors
            .iter()
            .find(|t| t["name"] == "write_tag")
            .unwrap();
        let one_of = write_tool["inputSchema"]["properties"]["value"]["oneOf"]
            .as_array()
            .unwrap();
        assert_eq!(
            one_of,
            &vec![
                json!({ "type": "boolean" }),
                json!({ "type": "number" }),
                json!({ "type": "string" }),
            ]
        );
    }
}
