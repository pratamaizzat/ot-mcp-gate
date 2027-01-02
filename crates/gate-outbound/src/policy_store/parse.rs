//! Strict fail-closed YAML policy parser.

use std::collections::BTreeMap;
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetConnectionPolicy, AssetPolicy, ConnectionProfileName,
    DEFAULT_COOLDOWN_DURATION, DEFAULT_FAILURE_THRESHOLD, EndpointUri, Policy, PolicyMode,
    TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use yaml_rust2::yaml::Hash as YamlHash;
use yaml_rust2::{Yaml, YamlLoader};

const TOP_LEVEL_KEYS: &[&str] = &[
    "default_mode",
    "max_read_batch_size",
    "circuit_breaker",
    "assets",
];

const CIRCUIT_BREAKER_KEYS: &[&str] = &[
    "max_polls_per_second",
    "burst",
    "failure_threshold",
    "cooldown_ms",
    "coalesce_window_ms",
];

const ASSET_KEYS: &[&str] = &[
    "path",
    "endpoint",
    "connection_profile",
    "allow_insecure_plaintext",
    "max_polls_per_second",
    "burst",
    "failure_threshold",
    "cooldown_ms",
    "coalesce_window_ms",
    "tags",
];

const TAG_KEYS: &[&str] = &[
    "name",
    "node",
    "data_type",
    "access",
    "approval",
    "units",
    "bounds",
];

const BOUNDS_KEYS: &[&str] = &["min", "max", "allowed_values", "max_string_len"];

#[derive(Debug, Default)]
struct CircuitBreakerDefaults {
    max_polls_per_second: Option<u32>,
    burst: Option<u32>,
    failure_threshold: Option<u32>,
    cooldown_ms: Option<u64>,
    coalesce_window_ms: Option<u64>,
}

pub(super) fn parse_policy_document(yaml: &str) -> Result<Policy, GateError> {
    let docs =
        YamlLoader::load_from_str(yaml).map_err(|err| invalid(format!("invalid YAML: {err}")))?;
    let [doc] = docs.as_slice() else {
        if docs.is_empty() {
            return Err(invalid("policy YAML is empty"));
        }
        return Err(invalid("policy YAML must contain exactly one document"));
    };
    let root = expect_hash(doc, "policy root")?;
    reject_unknown_keys(root, TOP_LEVEL_KEYS, "top-level")?;

    let default_mode = match get_field(root, "default_mode") {
        Some(node) => PolicyMode::parse(expect_str(node, "default_mode")?)?,
        None => PolicyMode::ReadOnly,
    };
    let max_read_batch_size = match get_field(root, "max_read_batch_size") {
        Some(node) => Some(expect_positive_usize(node, "max_read_batch_size")?),
        None => None,
    };
    let defaults = match get_field(root, "circuit_breaker") {
        Some(node) => parse_circuit_breaker_defaults(node)?,
        None => CircuitBreakerDefaults::default(),
    };
    let assets_node = require_field(root, "assets", "top-level")?;
    let asset_items = expect_array(assets_node, "assets")?;
    let mut assets = Vec::with_capacity(asset_items.len());
    for (idx, item) in asset_items.iter().enumerate() {
        let context = format!("assets[{idx}]");
        let asset_map = expect_hash(item, &context)?;
        assets.push(parse_asset(asset_map, &defaults, &context)?);
    }

    Policy::from_assets(default_mode, max_read_batch_size, assets)
}

fn parse_circuit_breaker_defaults(node: &Yaml) -> Result<CircuitBreakerDefaults, GateError> {
    let map = expect_hash(node, "circuit_breaker")?;
    reject_unknown_keys(map, CIRCUIT_BREAKER_KEYS, "circuit_breaker")?;
    let max_polls_per_second =
        optional_positive_u32(map, "max_polls_per_second", "circuit_breaker")?;
    let burst = optional_positive_u32(map, "burst", "circuit_breaker")?;
    let failure_threshold = optional_positive_u32(map, "failure_threshold", "circuit_breaker")?;
    let cooldown_ms = optional_positive_u64(map, "cooldown_ms", "circuit_breaker")?;
    let coalesce_window_ms =
        optional_non_negative_u64(map, "coalesce_window_ms", "circuit_breaker")?;
    Ok(CircuitBreakerDefaults {
        max_polls_per_second,
        burst,
        failure_threshold,
        cooldown_ms,
        coalesce_window_ms,
    })
}

fn parse_asset(
    map: &YamlHash,
    defaults: &CircuitBreakerDefaults,
    context: &str,
) -> Result<AssetPolicy, GateError> {
    reject_unknown_keys(map, ASSET_KEYS, context)?;

    let path_str = expect_str(
        require_field(map, "path", context)?,
        &format!("{context}.path"),
    )?;
    let path = Isa95Path::parse(path_str)?;

    let endpoint_str = expect_str(
        require_field(map, "endpoint", context)?,
        &format!("{context}.endpoint"),
    )?;
    let endpoint = EndpointUri::parse(endpoint_str)?;

    let profile = match get_field(map, "connection_profile") {
        Some(raw) => Some(ConnectionProfileName::parse(expect_str(
            raw,
            &format!("{context}.connection_profile"),
        )?)?),
        None => None,
    };
    let allow_insecure_plaintext = match get_field(map, "allow_insecure_plaintext") {
        Some(raw) => expect_bool(raw, &format!("{context}.allow_insecure_plaintext"))?,
        None => false,
    };
    let connection = AssetConnectionPolicy {
        profile,
        allow_insecure_plaintext,
    };

    let max_polls_per_second = optional_positive_u32(map, "max_polls_per_second", context)?
        .or(defaults.max_polls_per_second)
        .ok_or_else(|| {
            invalid(format!(
                "{context}: max_polls_per_second is required when omitted from circuit_breaker"
            ))
        })?;
    let burst = optional_positive_u32(map, "burst", context)?
        .or(defaults.burst)
        .unwrap_or_else(|| max_polls_per_second.max(1));
    let failure_threshold = optional_positive_u32(map, "failure_threshold", context)?
        .or(defaults.failure_threshold)
        .unwrap_or(DEFAULT_FAILURE_THRESHOLD);
    let cooldown_duration =
        match optional_positive_u64(map, "cooldown_ms", context)?.or(defaults.cooldown_ms) {
            Some(ms) => Duration::from_millis(ms),
            None => DEFAULT_COOLDOWN_DURATION,
        };
    let coalesce_window_ms = optional_non_negative_u64(map, "coalesce_window_ms", context)?
        .or(defaults.coalesce_window_ms)
        .unwrap_or(0);

    let tags_node = require_field(map, "tags", context)?;
    let tag_items = expect_array(tags_node, &format!("{context}.tags"))?;
    let mut tags = BTreeMap::new();
    for (idx, item) in tag_items.iter().enumerate() {
        let tag_ctx = format!("{context}.tags[{idx}]");
        let tag_map = expect_hash(item, &tag_ctx)?;
        let tag = parse_tag(tag_map, &tag_ctx)?;
        if tags.contains_key(&tag.name) {
            return Err(invalid(format!(
                "duplicate tag `{}` on asset `{path}`",
                tag.name
            )));
        }
        drop(tags.insert(tag.name.clone(), tag));
    }

    let asset = AssetPolicy {
        path,
        endpoint,
        connection,
        max_polls_per_second,
        burst,
        failure_threshold,
        cooldown_duration,
        coalesce_window_ms,
        tags,
        history: None,
        alarms: None,
    };
    asset.validate()?;
    Ok(asset)
}

fn parse_tag(map: &YamlHash, context: &str) -> Result<TagPolicy, GateError> {
    reject_unknown_keys(map, TAG_KEYS, context)?;

    let name_str = expect_str(
        require_field(map, "name", context)?,
        &format!("{context}.name"),
    )?;
    let name = TagName::parse(name_str)?;

    let node = expect_str(
        require_field(map, "node", context)?,
        &format!("{context}.node"),
    )?
    .to_owned();

    let data_type_str = expect_str(
        require_field(map, "data_type", context)?,
        &format!("{context}.data_type"),
    )?;
    let data_type = parse_data_type(data_type_str, context)?;

    let access_str = expect_str(
        require_field(map, "access", context)?,
        &format!("{context}.access"),
    )?;
    let access = parse_access(access_str, context)?;

    let approval = match get_field(map, "approval") {
        Some(raw) => {
            let approval_str = expect_str(raw, &format!("{context}.approval"))?;
            parse_approval(approval_str, context)?
        }
        None => ApprovalMode::None,
    };

    let units = match get_field(map, "units") {
        Some(raw) => Some(expect_str(raw, &format!("{context}.units"))?.to_owned()),
        None => None,
    };

    let bounds = match get_field(map, "bounds") {
        Some(raw) => parse_bounds(raw, data_type, &format!("{context}.bounds"))?,
        None => ValueBounds::default(),
    };

    let tag = TagPolicy {
        name,
        node,
        data_type,
        access,
        approval,
        units,
        bounds,
        history: false,
    };
    tag.validate()?;
    Ok(tag)
}

fn parse_bounds(node: &Yaml, data_type: DataType, context: &str) -> Result<ValueBounds, GateError> {
    let map = expect_hash(node, context)?;
    reject_unknown_keys(map, BOUNDS_KEYS, context)?;

    let min = match get_field(map, "min") {
        Some(raw) => Some(expect_finite_f64(raw, &format!("{context}.min"))?),
        None => None,
    };
    let max = match get_field(map, "max") {
        Some(raw) => Some(expect_finite_f64(raw, &format!("{context}.max"))?),
        None => None,
    };
    let allowed_values = match get_field(map, "allowed_values") {
        Some(raw) => {
            let items = expect_array(raw, &format!("{context}.allowed_values"))?;
            let mut parsed = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let item_ctx = format!("{context}.allowed_values[{idx}]");
                parsed.push(parse_typed_scalar(item, data_type, &item_ctx)?);
            }
            Some(parsed)
        }
        None => None,
    };
    let max_string_len = match get_field(map, "max_string_len") {
        Some(raw) => Some(expect_non_negative_usize(
            raw,
            &format!("{context}.max_string_len"),
        )?),
        None => None,
    };

    let bounds = ValueBounds {
        min,
        max,
        allowed_values,
        max_string_len,
    };
    bounds.validate_for(data_type)?;
    Ok(bounds)
}

fn parse_data_type(raw: &str, context: &str) -> Result<DataType, GateError> {
    match raw {
        "bool" => Ok(DataType::Bool),
        "int64" => Ok(DataType::Int64),
        "float64" => Ok(DataType::Float64),
        "string" => Ok(DataType::String),
        other => Err(invalid(format!("{context}: unknown data_type `{other}`"))),
    }
}

fn parse_access(raw: &str, context: &str) -> Result<TagAccess, GateError> {
    match raw {
        "read" => Ok(TagAccess::Read),
        "write" => Ok(TagAccess::Write),
        other => Err(invalid(format!("{context}: unknown access `{other}`"))),
    }
}

fn parse_approval(raw: &str, context: &str) -> Result<ApprovalMode, GateError> {
    match raw {
        "none" => Ok(ApprovalMode::None),
        "hitl_required" => Ok(ApprovalMode::HitlRequired),
        other => Err(invalid(format!("{context}: unknown approval `{other}`"))),
    }
}

fn parse_typed_scalar(
    node: &Yaml,
    data_type: DataType,
    context: &str,
) -> Result<TagValue, GateError> {
    match data_type {
        DataType::Bool => match node {
            Yaml::Boolean(val) => Ok(TagValue::Bool(*val)),
            Yaml::Real(_)
            | Yaml::Integer(_)
            | Yaml::String(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => Err(invalid(format!("{context}: expected bool scalar"))),
        },
        DataType::Int64 => match node {
            Yaml::Integer(val) => Ok(TagValue::Int64(*val)),
            Yaml::Real(_)
            | Yaml::String(_)
            | Yaml::Boolean(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => Err(invalid(format!("{context}: expected int64 scalar"))),
        },
        DataType::Float64 => match node {
            Yaml::Real(raw) => {
                let parsed = parse_real_str(raw, context)?;
                TagValue::float64(parsed)
            }
            Yaml::Integer(_)
            | Yaml::String(_)
            | Yaml::Boolean(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => Err(invalid(format!("{context}: expected float64 scalar"))),
        },
        DataType::String => match node {
            Yaml::String(val) => Ok(TagValue::String(val.clone())),
            Yaml::Real(_)
            | Yaml::Integer(_)
            | Yaml::Boolean(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => Err(invalid(format!("{context}: expected string scalar"))),
        },
    }
}

fn reject_unknown_keys(map: &YamlHash, allowed: &[&str], context: &str) -> Result<(), GateError> {
    for key in map.keys() {
        let key_str = match key {
            Yaml::String(s) => s.as_str(),
            Yaml::Real(_)
            | Yaml::Integer(_)
            | Yaml::Boolean(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => {
                return Err(invalid(format!("{context}: mapping keys must be strings")));
            }
        };
        if !allowed.contains(&key_str) {
            return Err(invalid(format!("unknown {context} key `{key_str}`")));
        }
    }
    Ok(())
}

fn get_field<'a>(map: &'a YamlHash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_owned()))
}

fn require_field<'a>(map: &'a YamlHash, key: &str, context: &str) -> Result<&'a Yaml, GateError> {
    get_field(map, key).ok_or_else(|| invalid(format!("{context}: missing required key `{key}`")))
}

fn expect_hash<'a>(node: &'a Yaml, context: &str) -> Result<&'a YamlHash, GateError> {
    match node {
        Yaml::Hash(map) => Ok(map),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(invalid(format!("{context} must be a mapping"))),
    }
}

fn expect_array<'a>(node: &'a Yaml, context: &str) -> Result<&'a [Yaml], GateError> {
    match node {
        Yaml::Array(items) => Ok(items.as_slice()),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(invalid(format!("{context} must be a list"))),
    }
}

fn expect_str<'a>(node: &'a Yaml, context: &str) -> Result<&'a str, GateError> {
    match node {
        Yaml::String(text) => Ok(text.as_str()),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(invalid(format!("{context} must be a string"))),
    }
}

fn expect_bool(node: &Yaml, context: &str) -> Result<bool, GateError> {
    match node {
        Yaml::Boolean(val) => Ok(*val),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(invalid(format!("{context} must be a boolean"))),
    }
}

fn expect_i64(node: &Yaml, context: &str) -> Result<i64, GateError> {
    match node {
        Yaml::Integer(val) => Ok(*val),
        Yaml::Real(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(invalid(format!("{context} must be an integer"))),
    }
}

fn expect_finite_f64(node: &Yaml, context: &str) -> Result<f64, GateError> {
    let val = match node {
        Yaml::Real(raw) => parse_real_str(raw, context)?,
        Yaml::Integer(num) => format!("{num}").parse::<f64>().map_err(|err| {
            invalid(format!(
                "{context} could not be parsed as finite float: {err}"
            ))
        })?,
        Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => {
            return Err(invalid(format!("{context} must be a finite number")));
        }
    };
    if !val.is_finite() {
        return Err(invalid(format!("{context} must be finite")));
    }
    Ok(if val == 0.0 { 0.0 } else { val })
}

fn parse_real_str(raw: &str, context: &str) -> Result<f64, GateError> {
    let parsed = match raw {
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
        | ".nan" | ".NaN" | ".NAN" => {
            return Err(invalid(format!("{context} must be finite")));
        }
        other => other
            .parse::<f64>()
            .map_err(|err| invalid(format!("{context} is not a valid float `{other}`: {err}")))?,
    };
    if !parsed.is_finite() {
        return Err(invalid(format!("{context} must be finite")));
    }
    Ok(if parsed == 0.0 { 0.0 } else { parsed })
}

fn expect_non_negative_usize(node: &Yaml, context: &str) -> Result<usize, GateError> {
    let raw = expect_i64(node, context)?;
    usize::try_from(raw)
        .map_err(|err| invalid(format!("{context} must be a non-negative integer: {err}")))
}

fn expect_positive_usize(node: &Yaml, context: &str) -> Result<usize, GateError> {
    let val = expect_non_negative_usize(node, context)?;
    if val == 0 {
        return Err(invalid(format!("{context} must be greater than 0")));
    }
    Ok(val)
}

fn optional_positive_u32(
    map: &YamlHash,
    key: &str,
    context: &str,
) -> Result<Option<u32>, GateError> {
    let Some(node) = get_field(map, key) else {
        return Ok(None);
    };
    let field_ctx = format!("{context}.{key}");
    let raw = expect_i64(node, &field_ctx)?;
    let val = u32::try_from(raw).map_err(|err| {
        invalid(format!(
            "{field_ctx} must be an unsigned 32-bit integer: {err}"
        ))
    })?;
    if val == 0 {
        return Err(invalid(format!("{field_ctx} must be greater than 0")));
    }
    Ok(Some(val))
}

fn optional_positive_u64(
    map: &YamlHash,
    key: &str,
    context: &str,
) -> Result<Option<u64>, GateError> {
    let Some(node) = get_field(map, key) else {
        return Ok(None);
    };
    let field_ctx = format!("{context}.{key}");
    let raw = expect_i64(node, &field_ctx)?;
    let val = u64::try_from(raw)
        .map_err(|err| invalid(format!("{field_ctx} must be a non-negative integer: {err}")))?;
    if val == 0 {
        return Err(invalid(format!("{field_ctx} must be greater than 0")));
    }
    Ok(Some(val))
}

fn optional_non_negative_u64(
    map: &YamlHash,
    key: &str,
    context: &str,
) -> Result<Option<u64>, GateError> {
    let Some(node) = get_field(map, key) else {
        return Ok(None);
    };
    let field_ctx = format!("{context}.{key}");
    let raw = expect_i64(node, &field_ctx)?;
    let val = u64::try_from(raw)
        .map_err(|err| invalid(format!("{field_ctx} must be a non-negative integer: {err}")))?;
    Ok(Some(val))
}

fn invalid(reason: impl Into<String>) -> GateError {
    GateError::PolicyInvalid {
        reason: reason.into(),
    }
}
