//! Canonical serialization DTOs and SHA-256 chain hashing helpers for JSONL audit logs.

use std::collections::BTreeMap;

use ot_mcp_gate_core::domain::audit::AuditEvent;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::tag::TagValue;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const SHA256_HEX_LEN: usize = 64;

#[derive(Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub(crate) enum TagValueDto<'a> {
    Bool(bool),
    Int64(i64),
    Float64(f64),
    String(&'a str),
}

impl<'a> TagValueDto<'a> {
    pub(crate) fn from_domain(value: &'a TagValue) -> Self {
        match value {
            TagValue::Bool(v) => Self::Bool(*v),
            TagValue::Int64(v) => Self::Int64(*v),
            TagValue::Float64(v) => Self::Float64(v.value()),
            TagValue::String(v) => Self::String(v.as_str()),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum AuditEventDto<'a> {
    AssetsListed {
        prefix: Option<&'a str>,
        count: usize,
    },
    TagsListed {
        asset_path: &'a str,
        count: usize,
        allowed: bool,
    },
    ReadAllowed {
        asset_path: &'a str,
        tag_name: &'a str,
        coalesced: bool,
    },
    ReadDenied {
        asset_path: &'a str,
        tag_name: &'a str,
        reason: &'a str,
    },
    WriteDenied {
        asset_path: &'a str,
        tag_name: &'a str,
        reason: &'a str,
    },
    BoundsDenied {
        asset_path: &'a str,
        tag_name: &'a str,
        reason: &'a str,
    },
    RateLimitDenied {
        asset_path: &'a str,
        tag_name: &'a str,
    },
    BreakerTripped {
        asset_path: &'a str,
        reason: &'a str,
    },
    BreakerOpenDenied {
        asset_path: &'a str,
        tag_name: &'a str,
    },
    HitlRequested {
        approval_id: &'a str,
        client_id: &'a str,
        asset_path: &'a str,
        tag_name: &'a str,
        node: &'a str,
        proposed_value: TagValueDto<'a>,
        expires_at_utc_ms: u64,
    },
    HitlApproved {
        approval_id: &'a str,
        operator_id: &'a str,
        note: Option<&'a str>,
        asset_path: &'a str,
        tag_name: &'a str,
        node: &'a str,
        proposed_value: TagValueDto<'a>,
    },
    HitlRejected {
        approval_id: &'a str,
        operator_id: &'a str,
        reason: Option<&'a str>,
        asset_path: &'a str,
        tag_name: &'a str,
    },
    HitlExpired {
        approval_id: &'a str,
        asset_path: &'a str,
        tag_name: &'a str,
    },
    WriteExecuted {
        approval_id: &'a str,
        operator_id: &'a str,
        asset_path: &'a str,
        tag_name: &'a str,
        value: TagValueDto<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport_security: Option<&'a str>,
    },
    WriteFailed {
        approval_id: &'a str,
        operator_id: &'a str,
        asset_path: &'a str,
        tag_name: &'a str,
        reason: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport_security: Option<&'a str>,
    },
    WriteOutcomeUnknown {
        approval_id: &'a str,
        operator_id: &'a str,
        asset_path: &'a str,
        tag_name: &'a str,
        reason: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport_security: Option<&'a str>,
    },
    ApprovalStatusQueried {
        approval_id: &'a str,
        state: &'a str,
    },
    ApprovalStatusNotFound {
        approval_id: &'a str,
    },
    PolicyUpdated {
        operator_id: &'a str,
        mode: &'static str,
        asset_count: usize,
    },
    PolicyUpdateDenied {
        operator_id: &'a str,
        reason: &'a str,
    },
}

#[derive(Serialize)]
struct HashPayload<'a> {
    seq: u64,
    timestamp: u64,
    prev_hash: &'a str,
    event: &'a Value,
}

#[derive(Serialize)]
struct AuditEnvelope<'a> {
    seq: u64,
    timestamp: u64,
    prev_hash: &'a str,
    entry_hash: &'a str,
    event: &'a Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawAuditEnvelope {
    pub(crate) seq: u64,
    pub(crate) timestamp: u64,
    pub(crate) prev_hash: String,
    pub(crate) entry_hash: String,
    pub(crate) event: Value,
}

pub(crate) fn serialize_canonical_event(event: &AuditEvent) -> Result<Value, GateError> {
    let dto = build_event_dto(event);
    let raw = serde_json::to_value(&dto).map_err(|err| GateError::AuditFailed {
        reason: format!("failed to serialize audit event: {err}"),
    })?;
    Ok(canonicalize_value(raw))
}

pub(crate) fn canonicalize_value(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (key, val) in map {
                drop(sorted.insert(key, canonicalize_value(val)));
            }
            let mut out = Map::new();
            for (key, val) in sorted {
                drop(out.insert(key, val));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize_value).collect()),
        other @ (Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) => other,
    }
}

pub(crate) fn compute_entry_hash(
    seq: u64,
    timestamp: u64,
    prev_hash: &str,
    canonical_event: &Value,
) -> Result<String, GateError> {
    let payload = HashPayload {
        seq,
        timestamp,
        prev_hash,
        event: canonical_event,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|err| GateError::AuditFailed {
        reason: format!("failed to encode audit hash payload for seq {seq}: {err}"),
    })?;
    let digest = Sha256::digest(bytes);
    Ok(bytes_to_lower_hex(digest.as_slice()))
}

pub(crate) fn serialize_envelope_line(
    seq: u64,
    timestamp: u64,
    prev_hash: &str,
    entry_hash: &str,
    canonical_event: &Value,
) -> Result<String, GateError> {
    let envelope = AuditEnvelope {
        seq,
        timestamp,
        prev_hash,
        entry_hash,
        event: canonical_event,
    };
    let mut line = serde_json::to_string(&envelope).map_err(|err| GateError::AuditFailed {
        reason: format!("failed to encode audit envelope for seq {seq}: {err}"),
    })?;
    line.push('\n');
    Ok(line)
}

pub(crate) fn is_valid_sha256_hex(candidate: &str) -> bool {
    candidate.len() == SHA256_HEX_LEN
        && candidate
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        if let (Some(&high_char), Some(&low_char)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(high_char));
            out.push(char::from(low_char));
        }
    }
    out
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustive field-by-field mapping of all 19 AuditEvent variants with no wildcard arm"
)]
fn build_event_dto(event: &AuditEvent) -> AuditEventDto<'_> {
    match event {
        AuditEvent::AssetsListed {
            timestamp_utc_ms: _,
            prefix,
            count,
        } => AuditEventDto::AssetsListed {
            prefix: prefix.as_deref(),
            count: *count,
        },
        AuditEvent::TagsListed {
            timestamp_utc_ms: _,
            asset_path,
            count,
            allowed,
        } => AuditEventDto::TagsListed {
            asset_path: asset_path.as_str(),
            count: *count,
            allowed: *allowed,
        },
        AuditEvent::ReadAllowed {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
            coalesced,
        } => AuditEventDto::ReadAllowed {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            coalesced: *coalesced,
        },
        AuditEvent::ReadDenied {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
            reason,
        } => AuditEventDto::ReadDenied {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            reason: reason.as_str(),
        },
        AuditEvent::WriteDenied {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
            reason,
        } => AuditEventDto::WriteDenied {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            reason: reason.as_str(),
        },
        AuditEvent::BoundsDenied {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
            reason,
        } => AuditEventDto::BoundsDenied {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            reason: reason.as_str(),
        },
        AuditEvent::RateLimitDenied {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
        } => AuditEventDto::RateLimitDenied {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
        },
        AuditEvent::BreakerTripped {
            timestamp_utc_ms: _,
            asset_path,
            reason,
        } => AuditEventDto::BreakerTripped {
            asset_path: asset_path.as_str(),
            reason: reason.as_str(),
        },
        AuditEvent::BreakerOpenDenied {
            timestamp_utc_ms: _,
            asset_path,
            tag_name,
        } => AuditEventDto::BreakerOpenDenied {
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
        },
        AuditEvent::HitlRequested {
            timestamp_utc_ms: _,
            approval_id,
            client_id,
            asset_path,
            tag_name,
            node,
            proposed_value,
            expires_at_utc_ms,
        } => AuditEventDto::HitlRequested {
            approval_id: approval_id.as_str(),
            client_id: client_id.as_str(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            node: node.as_str(),
            proposed_value: TagValueDto::from_domain(proposed_value),
            expires_at_utc_ms: *expires_at_utc_ms,
        },
        AuditEvent::HitlApproved {
            timestamp_utc_ms: _,
            approval_id,
            operator_id,
            note,
            asset_path,
            tag_name,
            node,
            proposed_value,
        } => AuditEventDto::HitlApproved {
            approval_id: approval_id.as_str(),
            operator_id: operator_id.as_str(),
            note: note.as_deref(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            node: node.as_str(),
            proposed_value: TagValueDto::from_domain(proposed_value),
        },
        AuditEvent::HitlRejected {
            timestamp_utc_ms: _,
            approval_id,
            operator_id,
            reason,
            asset_path,
            tag_name,
        } => AuditEventDto::HitlRejected {
            approval_id: approval_id.as_str(),
            operator_id: operator_id.as_str(),
            reason: reason.as_deref(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
        },
        AuditEvent::HitlExpired {
            timestamp_utc_ms: _,
            approval_id,
            asset_path,
            tag_name,
        } => AuditEventDto::HitlExpired {
            approval_id: approval_id.as_str(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
        },
        AuditEvent::WriteExecuted {
            timestamp_utc_ms: _,
            approval_id,
            operator_id,
            asset_path,
            tag_name,
            value,
            transport_security,
        } => AuditEventDto::WriteExecuted {
            approval_id: approval_id.as_str(),
            operator_id: operator_id.as_str(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            value: TagValueDto::from_domain(value),
            transport_security: transport_security.as_deref(),
        },
        AuditEvent::WriteFailed {
            timestamp_utc_ms: _,
            approval_id,
            operator_id,
            asset_path,
            tag_name,
            reason,
            transport_security,
        } => AuditEventDto::WriteFailed {
            approval_id: approval_id.as_str(),
            operator_id: operator_id.as_str(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            reason: reason.as_str(),
            transport_security: transport_security.as_deref(),
        },
        AuditEvent::WriteOutcomeUnknown {
            timestamp_utc_ms: _,
            approval_id,
            operator_id,
            asset_path,
            tag_name,
            reason,
            transport_security,
        } => AuditEventDto::WriteOutcomeUnknown {
            approval_id: approval_id.as_str(),
            operator_id: operator_id.as_str(),
            asset_path: asset_path.as_str(),
            tag_name: tag_name.as_str(),
            reason: reason.as_str(),
            transport_security: transport_security.as_deref(),
        },
        AuditEvent::ApprovalStatusQueried {
            timestamp_utc_ms: _,
            approval_id,
            state,
        } => AuditEventDto::ApprovalStatusQueried {
            approval_id: approval_id.as_str(),
            state: state.as_str(),
        },
        AuditEvent::ApprovalStatusNotFound {
            timestamp_utc_ms: _,
            approval_id,
        } => AuditEventDto::ApprovalStatusNotFound {
            approval_id: approval_id.as_str(),
        },
        AuditEvent::PolicyUpdated {
            timestamp_utc_ms: _,
            operator_id,
            mode,
            asset_count,
        } => AuditEventDto::PolicyUpdated {
            operator_id: operator_id.as_str(),
            mode: mode.as_str(),
            asset_count: *asset_count,
        },
        AuditEvent::PolicyUpdateDenied {
            timestamp_utc_ms: _,
            operator_id,
            reason,
        } => AuditEventDto::PolicyUpdateDenied {
            operator_id: operator_id.as_str(),
            reason: reason.as_str(),
        },
    }
}
