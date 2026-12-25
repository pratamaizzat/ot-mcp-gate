//! Deterministic canonical YAML policy serializer.

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{ApprovalMode, AssetPolicy, Policy, TagAccess, TagPolicy};
use ot_mcp_gate_core::domain::tag::{TagValue, ValueBounds};
use yaml_rust2::yaml::Hash as YamlHash;
use yaml_rust2::{Yaml, YamlEmitter};

pub(super) fn serialize_policy_document(policy: &Policy) -> Result<String, GateError> {
    policy.validate()?;

    let mut root = YamlHash::new();
    insert_str(&mut root, "default_mode", policy.default_mode.as_str());
    let batch_size =
        i64::try_from(policy.max_read_batch_size).map_err(|err| GateError::PolicyInvalid {
            reason: format!("max_read_batch_size exceeds YAML i64 range: {err}"),
        })?;
    insert_int(&mut root, "max_read_batch_size", batch_size);

    let mut assets = Vec::with_capacity(policy.assets.len());
    for asset in policy.assets.values() {
        assets.push(encode_asset(asset)?);
    }
    insert_yaml(&mut root, "assets", Yaml::Array(assets));

    let mut output = String::new();
    let mut emitter = YamlEmitter::new(&mut output);
    emitter
        .dump(&Yaml::Hash(root))
        .map_err(|err| GateError::PolicyStoreError {
            reason: format!("failed to emit YAML: {err}"),
        })?;
    if !output.ends_with('\n') {
        output.push('\n');
    }
    Ok(output)
}

fn encode_asset(asset: &AssetPolicy) -> Result<Yaml, GateError> {
    let mut map = YamlHash::new();
    insert_str(&mut map, "path", asset.path.as_str());
    insert_str(&mut map, "endpoint", asset.endpoint.as_str());
    if let Some(profile) = &asset.connection.profile {
        insert_str(&mut map, "connection_profile", profile.as_str());
    }
    if asset.connection.allow_insecure_plaintext {
        insert_yaml(&mut map, "allow_insecure_plaintext", Yaml::Boolean(true));
    }
    insert_int(
        &mut map,
        "max_polls_per_second",
        i64::from(asset.max_polls_per_second),
    );
    insert_int(&mut map, "burst", i64::from(asset.burst));
    insert_int(
        &mut map,
        "failure_threshold",
        i64::from(asset.failure_threshold),
    );

    let cooldown_ms = duration_to_exact_ms(asset)?;
    let cooldown_i64 = i64::try_from(cooldown_ms).map_err(|err| GateError::PolicyInvalid {
        reason: format!(
            "asset `{}` cooldown_ms exceeds YAML i64 range: {err}",
            asset.path
        ),
    })?;
    insert_int(&mut map, "cooldown_ms", cooldown_i64);

    let coalesce_i64 =
        i64::try_from(asset.coalesce_window_ms).map_err(|err| GateError::PolicyInvalid {
            reason: format!(
                "asset `{}` coalesce_window_ms exceeds YAML i64 range: {err}",
                asset.path
            ),
        })?;
    insert_int(&mut map, "coalesce_window_ms", coalesce_i64);

    let mut tags = Vec::with_capacity(asset.tags.len());
    for tag in asset.tags.values() {
        tags.push(encode_tag(tag)?);
    }
    insert_yaml(&mut map, "tags", Yaml::Array(tags));
    Ok(Yaml::Hash(map))
}

fn duration_to_exact_ms(asset: &AssetPolicy) -> Result<u128, GateError> {
    let subsec_nanos = asset.cooldown_duration.subsec_nanos();
    if subsec_nanos.checked_rem(1_000_000) != Some(0) {
        return Err(GateError::PolicyInvalid {
            reason: format!(
                "asset `{}` cooldown_duration must be an exact number of milliseconds",
                asset.path
            ),
        });
    }
    let ms = asset.cooldown_duration.as_millis();
    if ms == 0 {
        return Err(GateError::PolicyInvalid {
            reason: format!("asset `{}` cooldown_ms must be greater than 0", asset.path),
        });
    }
    Ok(ms)
}

fn encode_tag(tag: &TagPolicy) -> Result<Yaml, GateError> {
    let mut map = YamlHash::new();
    insert_str(&mut map, "name", tag.name.as_str());
    insert_str(&mut map, "node", &tag.node);
    insert_str(&mut map, "data_type", tag.data_type.as_str());
    insert_str(&mut map, "access", access_str(tag.access));
    insert_str(&mut map, "approval", approval_str(tag.approval));
    if let Some(units) = &tag.units {
        insert_str(&mut map, "units", units);
    }
    if let Some(bounds_yaml) = encode_bounds(&tag.bounds)? {
        insert_yaml(&mut map, "bounds", bounds_yaml);
    }
    Ok(Yaml::Hash(map))
}

fn encode_bounds(bounds: &ValueBounds) -> Result<Option<Yaml>, GateError> {
    let mut map = YamlHash::new();
    if let Some(min_val) = bounds.min {
        insert_yaml(&mut map, "min", encode_finite_f64(min_val)?);
    }
    if let Some(max_val) = bounds.max {
        insert_yaml(&mut map, "max", encode_finite_f64(max_val)?);
    }
    if let Some(allowed) = &bounds.allowed_values {
        let mut entries = Vec::with_capacity(allowed.len());
        for value in allowed {
            entries.push(encode_tag_value(value)?);
        }
        insert_yaml(&mut map, "allowed_values", Yaml::Array(entries));
    }
    if let Some(max_len) = bounds.max_string_len {
        let max_len_i64 = i64::try_from(max_len).map_err(|err| GateError::PolicyInvalid {
            reason: format!("max_string_len exceeds YAML i64 range: {err}"),
        })?;
        insert_int(&mut map, "max_string_len", max_len_i64);
    }
    if map.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Yaml::Hash(map)))
    }
}

fn encode_tag_value(value: &TagValue) -> Result<Yaml, GateError> {
    match value {
        TagValue::Bool(v) => Ok(Yaml::Boolean(*v)),
        TagValue::Int64(v) => Ok(Yaml::Integer(*v)),
        TagValue::Float64(v) => encode_finite_f64(v.value()),
        TagValue::String(v) => Ok(Yaml::String(v.clone())),
    }
}

fn encode_finite_f64(value: f64) -> Result<Yaml, GateError> {
    if !value.is_finite() {
        return Err(GateError::NonFiniteFloat);
    }
    let normalized = if value == 0.0 { 0.0 } else { value };
    let formatted = format!("{normalized}");
    let real_str = if formatted.contains('.') {
        formatted
    } else {
        format!("{formatted}.0")
    };
    Ok(Yaml::Real(real_str))
}

const fn access_str(access: TagAccess) -> &'static str {
    match access {
        TagAccess::Read => "read",
        TagAccess::Write => "write",
    }
}

const fn approval_str(approval: ApprovalMode) -> &'static str {
    match approval {
        ApprovalMode::None => "none",
        ApprovalMode::HitlRequired => "hitl_required",
    }
}

fn insert_str(map: &mut YamlHash, key: &str, value: &str) {
    insert_yaml(map, key, Yaml::String(value.to_owned()));
}

fn insert_int(map: &mut YamlHash, key: &str, value: i64) {
    insert_yaml(map, key, Yaml::Integer(value));
}

fn insert_yaml(map: &mut YamlHash, key: &str, value: Yaml) {
    drop(map.insert(Yaml::String(key.to_owned()), value));
}
