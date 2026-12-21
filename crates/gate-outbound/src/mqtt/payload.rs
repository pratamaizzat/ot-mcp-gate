//! Strict UTF-8 / JSON payload encoding and decoding for MQTT tags.

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use serde_json::Value;

/// Decodes an MQTT payload according to `expected_type`.
///
/// Requires valid UTF-8. For `Bool`, `Int64`, and `Float64`, only strict JSON
/// values of the matching kind are accepted (with non-finite floats rejected).
/// For `String`, a JSON-quoted string is unquoted; otherwise the exact UTF-8
/// text is returned.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on invalid UTF-8 or malformed JSON,
/// [`GateError::TypeMismatch`] when the JSON value kind does not match
/// `expected_type`, or [`GateError::NonFiniteFloat`] for non-finite numbers.
pub fn decode_payload(bytes: &[u8], expected_type: DataType) -> Result<TagValue, GateError> {
    let text = std::str::from_utf8(bytes).map_err(|err| GateError::ConnectorError {
        reason: format!("invalid UTF-8 MQTT payload: {err}"),
    })?;
    match expected_type {
        DataType::Bool => decode_bool(text),
        DataType::Int64 => decode_int64(text),
        DataType::Float64 => decode_float64(text),
        DataType::String => Ok(decode_string(text)),
    }
}

fn decode_bool(text: &str) -> Result<TagValue, GateError> {
    let value = parse_json(text)?;
    match value {
        Value::Bool(b) => Ok(TagValue::Bool(b)),
        other @ (Value::Null
        | Value::Number(_)
        | Value::String(_)
        | Value::Array(_)
        | Value::Object(_)) => Err(GateError::TypeMismatch {
            expected: DataType::Bool.as_str(),
            actual: json_type_name(&other),
        }),
    }
}

fn decode_int64(text: &str) -> Result<TagValue, GateError> {
    let value = parse_json(text)?;
    match value {
        Value::Number(num) => {
            num.as_i64()
                .map(TagValue::Int64)
                .ok_or_else(|| GateError::ConnectorError {
                    reason: format!("MQTT payload `{text}` is not a valid i64 JSON integer"),
                })
        }
        other @ (Value::Null
        | Value::Bool(_)
        | Value::String(_)
        | Value::Array(_)
        | Value::Object(_)) => Err(GateError::TypeMismatch {
            expected: DataType::Int64.as_str(),
            actual: json_type_name(&other),
        }),
    }
}

fn decode_float64(text: &str) -> Result<TagValue, GateError> {
    let value = parse_json(text)?;
    match value {
        Value::Number(num) => {
            let parsed = num.as_f64().ok_or_else(|| GateError::ConnectorError {
                reason: format!("MQTT payload `{text}` is not representable as f64"),
            })?;
            TagValue::float64(parsed)
        }
        other @ (Value::Null
        | Value::Bool(_)
        | Value::String(_)
        | Value::Array(_)
        | Value::Object(_)) => Err(GateError::TypeMismatch {
            expected: DataType::Float64.as_str(),
            actual: json_type_name(&other),
        }),
    }
}

fn decode_string(text: &str) -> TagValue {
    if text.trim_start().starts_with('"') {
        if let Ok(Value::String(parsed)) = serde_json::from_str::<Value>(text) {
            return TagValue::String(parsed);
        }
    }
    TagValue::String(text.to_owned())
}

fn parse_json(text: &str) -> Result<Value, GateError> {
    serde_json::from_str::<Value>(text).map_err(|err| GateError::ConnectorError {
        reason: format!("malformed JSON MQTT payload: {err}"),
    })
}

const fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Encodes a strongly typed [`TagValue`] as a canonical JSON UTF-8 byte vector.
///
/// # Errors
///
/// Returns [`GateError::NonFiniteFloat`] if a float is non-finite, or
/// [`GateError::ConnectorError`] if serialization fails.
pub fn encode_payload(value: &TagValue) -> Result<Vec<u8>, GateError> {
    match value {
        TagValue::Bool(b) => {
            if *b {
                Ok(b"true".to_vec())
            } else {
                Ok(b"false".to_vec())
            }
        }
        TagValue::Int64(n) => Ok(n.to_string().into_bytes()),
        TagValue::Float64(f) => {
            if !f.value().is_finite() {
                return Err(GateError::NonFiniteFloat);
            }
            serde_json::to_vec(&f.value()).map_err(|err| GateError::ConnectorError {
                reason: format!("failed to encode float64 MQTT payload: {err}"),
            })
        }
        TagValue::String(s) => serde_json::to_vec(s).map_err(|err| GateError::ConnectorError {
            reason: format!("failed to encode string MQTT payload: {err}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};

    use super::{decode_payload, encode_payload};

    #[test]
    fn roundtrips_all_supported_types() {
        for value in [
            TagValue::Bool(true),
            TagValue::Bool(false),
            TagValue::Int64(0),
            TagValue::Int64(-42),
            TagValue::Int64(i64::MAX),
            TagValue::float64(23.75).unwrap(),
            TagValue::String("running".to_owned()),
            TagValue::String("quoted \"text\"".to_owned()),
            TagValue::String(String::new()),
        ] {
            let encoded = encode_payload(&value).unwrap();
            let decoded = decode_payload(&encoded, value.data_type()).unwrap();
            assert_eq!(decoded, value);
        }
    }

    #[test]
    fn decodes_raw_utf8_strings_and_json_strings() {
        assert_eq!(
            decode_payload(b"auto", DataType::String).unwrap(),
            TagValue::String("auto".to_owned())
        );
        assert_eq!(
            decode_payload(br#"  "manual"  "#, DataType::String).unwrap(),
            TagValue::String("manual".to_owned())
        );
        assert_eq!(
            decode_payload(b"\"unterminated", DataType::String).unwrap(),
            TagValue::String("\"unterminated".to_owned())
        );
    }

    #[test]
    fn rejects_invalid_and_mismatched_payloads() {
        for (bytes, data_type) in [
            (&[0xFF_u8, 0xFE_u8][..], DataType::String),
            (&[0xFF_u8][..], DataType::Bool),
            (br#""true""#, DataType::Bool),
            (b"1", DataType::Bool),
            (b"null", DataType::Bool),
            (b"[true]", DataType::Bool),
            (br#"{"v":true}"#, DataType::Bool),
            (b"1.5", DataType::Int64),
            (b"1.0", DataType::Int64),
            (br#""42""#, DataType::Int64),
            (b"true", DataType::Int64),
            (b"null", DataType::Int64),
            (b"[1]", DataType::Int64),
            (br#"{"v":1}"#, DataType::Int64),
            (b"99999999999999999999999999", DataType::Int64),
            (br#""12.3""#, DataType::Float64),
            (b"false", DataType::Float64),
            (b"null", DataType::Float64),
            (b"[1.0]", DataType::Float64),
            (b"NaN", DataType::Float64),
            (b"Infinity", DataType::Float64),
            (b"1e309", DataType::Float64),
            (br#"{"v":1}"#, DataType::Float64),
        ] {
            let err = decode_payload(bytes, data_type).unwrap_err();
            assert_ne!(err.to_string(), "");
        }

        assert_eq!(
            decode_payload(b"null", DataType::Bool),
            Err(GateError::TypeMismatch {
                expected: "bool",
                actual: "null",
            })
        );
        assert_eq!(
            decode_payload(b"true", DataType::Int64),
            Err(GateError::TypeMismatch {
                expected: "int64",
                actual: "bool",
            })
        );
        assert_eq!(
            decode_payload(b"1", DataType::Bool),
            Err(GateError::TypeMismatch {
                expected: "bool",
                actual: "number",
            })
        );
        assert_eq!(
            decode_payload(br#""txt""#, DataType::Bool),
            Err(GateError::TypeMismatch {
                expected: "bool",
                actual: "string",
            })
        );
        assert_eq!(
            decode_payload(b"[1]", DataType::Float64),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "array",
            })
        );
        assert_eq!(
            decode_payload(br#"{"a":1}"#, DataType::Float64),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "object",
            })
        );
    }
}
