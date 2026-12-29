//! Append-only SHA-256 hash-chained JSONL audit sink and chain verifier.

mod dto;

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ot_mcp_gate_core::domain::audit::{AuditEvent, AuditReceipt};
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::future::BoxFuture;
use tokio::sync::Mutex;

use self::dto::{
    RawAuditEnvelope, canonicalize_value, compute_entry_hash, is_valid_sha256_hex,
    serialize_canonical_event, serialize_envelope_line,
};

/// Genesis `prev_hash` value (64 ASCII zeros) anchoring sequence entry `1`.
pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Summary returned after verifying an entire JSONL audit log hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerificationReport {
    /// Total number of verified entries in the log.
    pub verified_entries: u64,
    /// Sequence number of the final verified entry (`0` when empty).
    pub last_seq: u64,
    /// Lowercase hex SHA-256 hash of the final entry (`GENESIS_PREV_HASH` when empty).
    pub last_entry_hash: String,
}

#[derive(Debug)]
struct AuditWriterState {
    file: Option<File>,
    last_seq: u64,
    last_entry_hash: String,
}

/// Fail-closed append-only JSONL audit sink with SHA-256 hash chaining.
///
/// Existing logs are verified in full before opening for append. All file
/// writes and `sync_all` calls run on `tokio::task::spawn_blocking`. If a
/// write or `sync_all` fails, sequence state is not advanced and the writer
/// handle is permanently closed so subsequent appends fail closed.
#[derive(Debug, Clone)]
pub struct JsonlAuditLog {
    path: PathBuf,
    state: Arc<Mutex<AuditWriterState>>,
}

impl JsonlAuditLog {
    /// Opens or creates a JSONL audit log at `path`.
    ///
    /// When `path` already exists, [`verify_audit_log`] runs first. Any chain
    /// corruption, truncation, malformed line, or unexpected field fails closed
    /// before opening the file for append, writing zero bytes to disk.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::AuditFailed`] if existence probing, verification,
    /// or opening/creating the log file fails (including when the parent
    /// directory does not exist).
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, GateError> {
        let path = path.into();
        let exists = path.try_exists().map_err(|err| GateError::AuditFailed {
            reason: format!("failed to probe audit log `{}`: {err}", path.display()),
        })?;
        let (file, report) = if exists {
            let report = verify_audit_log(&path)?;
            let file = OpenOptions::new().append(true).open(&path).map_err(|err| {
                GateError::AuditFailed {
                    reason: format!(
                        "failed to open audit log `{}` for append: {err}",
                        path.display()
                    ),
                }
            })?;
            (file, report)
        } else {
            let file = OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&path)
                .map_err(|err| GateError::AuditFailed {
                    reason: format!("failed to create audit log `{}`: {err}", path.display()),
                })?;
            (file, empty_report())
        };
        Ok(Self {
            path,
            state: Arc::new(Mutex::new(AuditWriterState {
                file: Some(file),
                last_seq: report.last_seq,
                last_entry_hash: report.last_entry_hash,
            })),
        })
    }

    /// Returns the filesystem path of this audit log.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for JsonlAuditLog {
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>> {
        Box::pin(async move {
            let mut guard = self.state.lock().await;
            let next_seq = guard
                .last_seq
                .checked_add(1)
                .ok_or_else(|| GateError::AuditFailed {
                    reason: "audit sequence number overflowed u64::MAX".to_owned(),
                })?;
            let timestamp = event.timestamp_utc_ms();
            let canonical_event = serialize_canonical_event(&event)?;
            let entry_hash = compute_entry_hash(
                next_seq,
                timestamp,
                &guard.last_entry_hash,
                &canonical_event,
            )?;
            let line = serialize_envelope_line(
                next_seq,
                timestamp,
                &guard.last_entry_hash,
                &entry_hash,
                &canonical_event,
            )?;
            let mut file = guard.file.take().ok_or_else(|| GateError::AuditFailed {
                reason: format!(
                    "audit log `{}` writer is closed after a previous write failure",
                    self.path.display()
                ),
            })?;
            let path_display = self.path.display().to_string();
            let write_outcome = tokio::task::spawn_blocking(move || {
                let result = file
                    .write_all(line.as_bytes())
                    .and_then(|()| file.sync_all());
                (file, result)
            })
            .await;
            match write_outcome {
                Ok((returned_file, Ok(()))) => {
                    guard.file = Some(returned_file);
                    guard.last_seq = next_seq;
                    guard.last_entry_hash = entry_hash;
                    Ok(AuditReceipt { seq: next_seq })
                }
                Ok((_returned_file, Err(err))) => Err(GateError::AuditFailed {
                    reason: format!(
                        "failed to persist audit entry seq {next_seq} to `{path_display}`: {err}"
                    ),
                }),
                Err(join_err) => Err(GateError::AuditFailed {
                    reason: format!(
                        "audit writer task failed for seq {next_seq} on `{path_display}`: {join_err}"
                    ),
                }),
            }
        })
    }
}

/// Verifies the structural integrity and SHA-256 hash chain of a JSONL audit log.
///
/// An empty file returns a zero-entry report anchored at [`GENESIS_PREV_HASH`].
/// Any missing trailing newline, invalid UTF-8, blank line, malformed JSON,
/// missing/extra/duplicate envelope field, non-object `event`, sequence gap,
/// uppercase or malformed hex digest, `prev_hash` mismatch, or recomputed
/// `entry_hash` mismatch fails closed with an error naming the offending line
/// number and sequence number.
///
/// # Errors
///
/// Returns [`GateError::AuditFailed`] if the file cannot be read or fails any
/// integrity or hash-chain verification check.
pub fn verify_audit_log(path: &Path) -> Result<AuditVerificationReport, GateError> {
    let bytes = std::fs::read(path).map_err(|err| GateError::AuditFailed {
        reason: format!("failed to read audit log `{}`: {err}", path.display()),
    })?;
    verify_audit_bytes(&bytes)
}

fn verify_audit_bytes(bytes: &[u8]) -> Result<AuditVerificationReport, GateError> {
    if bytes.is_empty() {
        return Ok(empty_report());
    }
    if !bytes.ends_with(b"\n") {
        let last_line = line_number_from_newline_count(bytes);
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {last_line}: truncated entry (missing trailing newline)"
            ),
        });
    }
    let content = std::str::from_utf8(bytes).map_err(|err| {
        let prefix = bytes.get(..err.valid_up_to()).unwrap_or(bytes);
        let line_num = line_number_from_newline_count(prefix);
        GateError::AuditFailed {
            reason: format!("audit log line {line_num}: invalid UTF-8: {err}"),
        }
    })?;
    let trimmed = content.strip_suffix('\n').unwrap_or(content);
    let mut verified_entries = 0_u64;
    let mut expected_prev_hash = GENESIS_PREV_HASH.to_owned();
    for (idx, raw_line) in trimmed.split('\n').enumerate() {
        let line_num = u64::try_from(idx)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or_else(|| GateError::AuditFailed {
                reason: "audit log line counter overflowed u64::MAX".to_owned(),
            })?;
        let expected_seq =
            verified_entries
                .checked_add(1)
                .ok_or_else(|| GateError::AuditFailed {
                    reason: format!(
                        "audit log line {line_num}: sequence counter overflowed u64::MAX"
                    ),
                })?;
        let entry_hash = verify_entry_line(line_num, expected_seq, &expected_prev_hash, raw_line)?;
        verified_entries = expected_seq;
        expected_prev_hash = entry_hash;
    }
    Ok(AuditVerificationReport {
        verified_entries,
        last_seq: verified_entries,
        last_entry_hash: expected_prev_hash,
    })
}

fn verify_entry_line(
    line_num: u64,
    expected_seq: u64,
    expected_prev_hash: &str,
    raw_line: &str,
) -> Result<String, GateError> {
    if raw_line.is_empty() {
        return Err(GateError::AuditFailed {
            reason: format!("audit log line {line_num} (expected seq {expected_seq}): blank line"),
        });
    }
    if raw_line.ends_with('\r') {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (expected seq {expected_seq}): unexpected carriage return"
            ),
        });
    }
    let envelope: RawAuditEnvelope =
        serde_json::from_str(raw_line).map_err(|err| GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (expected seq {expected_seq}): invalid audit envelope JSON: {err}"
            ),
        })?;
    if envelope.seq != expected_seq {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num}: expected seq {expected_seq}, got seq {}",
                envelope.seq
            ),
        });
    }
    validate_hashes_and_event(line_num, expected_prev_hash, &envelope)?;
    let canonical_event = canonicalize_value(envelope.event);
    let computed_hash = compute_entry_hash(
        envelope.seq,
        envelope.timestamp,
        &envelope.prev_hash,
        &canonical_event,
    )?;
    if computed_hash != envelope.entry_hash {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (seq {}): entry_hash mismatch (expected {computed_hash}, got {})",
                envelope.seq, envelope.entry_hash
            ),
        });
    }
    Ok(envelope.entry_hash)
}

fn validate_hashes_and_event(
    line_num: u64,
    expected_prev_hash: &str,
    envelope: &RawAuditEnvelope,
) -> Result<(), GateError> {
    let seq = envelope.seq;
    if !is_valid_sha256_hex(&envelope.prev_hash) {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (seq {seq}): invalid prev_hash format (expected 64 lowercase hex chars)"
            ),
        });
    }
    if envelope.prev_hash != expected_prev_hash {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (seq {seq}): prev_hash mismatch (expected {expected_prev_hash}, got {})",
                envelope.prev_hash
            ),
        });
    }
    if !is_valid_sha256_hex(&envelope.entry_hash) {
        return Err(GateError::AuditFailed {
            reason: format!(
                "audit log line {line_num} (seq {seq}): invalid entry_hash format (expected 64 lowercase hex chars)"
            ),
        });
    }
    if !envelope.event.is_object() {
        return Err(GateError::AuditFailed {
            reason: format!("audit log line {line_num} (seq {seq}): event must be a JSON object"),
        });
    }
    Ok(())
}

fn empty_report() -> AuditVerificationReport {
    AuditVerificationReport {
        verified_entries: 0,
        last_seq: 0,
        last_entry_hash: GENESIS_PREV_HASH.to_owned(),
    }
}

fn line_number_from_newline_count(bytes: &[u8]) -> u64 {
    let mut newlines = 0_u64;
    for byte in bytes {
        if *byte == b'\n' {
            newlines = newlines.saturating_add(1);
        }
    }
    newlines.saturating_add(1)
}

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::audit::AuditEvent;
    use ot_mcp_gate_core::domain::tag::TagValue;
    use serde_json::{Value, json};

    use super::dto::{
        TagValueDto, canonicalize_value, compute_entry_hash, is_valid_sha256_hex,
        serialize_canonical_event,
    };
    use super::{GENESIS_PREV_HASH, verify_audit_bytes};

    #[test]
    fn genesis_prev_hash_is_sixty_four_zeros() {
        assert_eq!(GENESIS_PREV_HASH.len(), 64);
        assert!(GENESIS_PREV_HASH.bytes().all(|b| b == b'0'));
        assert!(is_valid_sha256_hex(GENESIS_PREV_HASH));
        assert!(!is_valid_sha256_hex(&"A".repeat(64)));
        assert!(!is_valid_sha256_hex(&"0".repeat(63)));
    }

    #[test]
    fn tag_value_serialization_discriminates_variants() {
        let bool_json =
            serde_json::to_value(TagValueDto::from_domain(&TagValue::Bool(true))).unwrap();
        let int_json =
            serde_json::to_value(TagValueDto::from_domain(&TagValue::Int64(42))).unwrap();
        let float_json =
            serde_json::to_value(TagValueDto::from_domain(&TagValue::float64(42.0).unwrap()))
                .unwrap();
        let string_json =
            serde_json::to_value(TagValueDto::from_domain(&TagValue::String("42".to_owned())))
                .unwrap();
        assert_eq!(bool_json, json!({"type": "bool", "value": true}));
        assert_eq!(int_json, json!({"type": "int64", "value": 42}));
        assert_eq!(float_json, json!({"type": "float64", "value": 42.0}));
        assert_eq!(string_json, json!({"type": "string", "value": "42"}));
        assert_ne!(int_json, float_json);
        assert_ne!(int_json, string_json);
    }

    #[test]
    fn canonicalize_value_sorts_nested_keys_and_hash_is_stable() {
        let unsorted: Value =
            serde_json::from_str(r#"{"z":1,"a":{"d":4,"b":[true,{"y":2,"x":3}]}}"#).unwrap();
        let canonical = canonicalize_value(unsorted);
        assert_eq!(
            serde_json::to_string(&canonical).unwrap(),
            r#"{"a":{"b":[true,{"x":3,"y":2}],"d":4},"z":1}"#
        );

        let event = AuditEvent::AssetsListed {
            timestamp_utc_ms: 1_700_000_000_000,
            prefix: Some("acme".to_owned()),
            count: 3,
        };
        let encoded_event = serialize_canonical_event(&event).unwrap();
        assert_eq!(
            encoded_event,
            json!({
                "count": 3,
                "prefix": "acme",
                "type": "assets_listed"
            })
        );
        let hash_a =
            compute_entry_hash(1, 1_700_000_000_000, GENESIS_PREV_HASH, &encoded_event).unwrap();
        let reparsed: Value =
            serde_json::from_str(&serde_json::to_string(&encoded_event).unwrap()).unwrap();
        let hash_b = compute_entry_hash(
            1,
            1_700_000_000_000,
            GENESIS_PREV_HASH,
            &canonicalize_value(reparsed),
        )
        .unwrap();
        assert_eq!(hash_a, hash_b);
        assert!(is_valid_sha256_hex(&hash_a));
    }

    #[test]
    fn verify_accepts_valid_chain_and_rejects_seq_and_hash_tampering() {
        let ev1 = serialize_canonical_event(&AuditEvent::AssetsListed {
            timestamp_utc_ms: 100,
            prefix: None,
            count: 1,
        })
        .unwrap();
        let h1 = compute_entry_hash(1, 100, GENESIS_PREV_HASH, &ev1).unwrap();
        let line1 =
            super::dto::serialize_envelope_line(1, 100, GENESIS_PREV_HASH, &h1, &ev1).unwrap();
        assert!(line1.ends_with('\n'));

        let ev2 = serialize_canonical_event(&AuditEvent::AssetsListed {
            timestamp_utc_ms: 200,
            prefix: Some("site".to_owned()),
            count: 2,
        })
        .unwrap();
        let h2 = compute_entry_hash(2, 200, &h1, &ev2).unwrap();
        let line2 = super::dto::serialize_envelope_line(2, 200, &h1, &h2, &ev2).unwrap();

        let valid = format!("{line1}{line2}");
        let report = verify_audit_bytes(valid.as_bytes()).unwrap();
        assert_eq!(report.verified_entries, 2);
        assert_eq!(report.last_seq, 2);
        assert_eq!(report.last_entry_hash, h2);

        let bad_seq_hash = compute_entry_hash(9, 100, GENESIS_PREV_HASH, &ev1).unwrap();
        let bad_seq =
            super::dto::serialize_envelope_line(9, 100, GENESIS_PREV_HASH, &bad_seq_hash, &ev1)
                .unwrap();
        assert!(
            verify_audit_bytes(bad_seq.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("expected seq 1, got seq 9")
        );

        let wrong_entry_hash = format!("{}{}", "f".repeat(63), "0");
        let bad_eh =
            super::dto::serialize_envelope_line(1, 100, GENESIS_PREV_HASH, &wrong_entry_hash, &ev1)
                .unwrap();
        assert!(
            verify_audit_bytes(bad_eh.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("entry_hash mismatch")
        );

        let invalid_prev_line =
            super::dto::serialize_envelope_line(1, 100, "NOT-HEX", &h1, &ev1).unwrap();
        assert!(
            verify_audit_bytes(invalid_prev_line.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("invalid prev_hash format")
        );

        let wrong_prev = "a".repeat(64);
        let h_wrong_prev = compute_entry_hash(1, 100, &wrong_prev, &ev1).unwrap();
        let mismatch_prev =
            super::dto::serialize_envelope_line(1, 100, &wrong_prev, &h_wrong_prev, &ev1).unwrap();
        assert!(
            verify_audit_bytes(mismatch_prev.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("prev_hash mismatch")
        );

        let invalid_eh_line =
            super::dto::serialize_envelope_line(1, 100, GENESIS_PREV_HASH, "NOT-HEX", &ev1)
                .unwrap();
        assert!(
            verify_audit_bytes(invalid_eh_line.as_bytes())
                .unwrap_err()
                .to_string()
                .contains("invalid entry_hash format")
        );
    }

    #[test]
    fn verify_rejects_duplicate_envelope_keys_and_non_object_event() {
        let event = json!({"type": "assets_listed", "count": 1, "prefix": null});
        let hash = compute_entry_hash(1, 10, GENESIS_PREV_HASH, &canonicalize_value(event.clone()))
            .unwrap();
        let dup_line = format!(
            r#"{{"seq":1,"seq":1,"timestamp":10,"prev_hash":"{GENESIS_PREV_HASH}","entry_hash":"{hash}","event":{event}}}"#
        ) + "\n";
        let dup_err = verify_audit_bytes(dup_line.as_bytes()).unwrap_err();
        assert!(dup_err.to_string().contains("line 1 ("));

        let bad_event = json!("not-an-object");
        let bad_hash = compute_entry_hash(1, 10, GENESIS_PREV_HASH, &bad_event).unwrap();
        let bad_line = format!(
            r#"{{"seq":1,"timestamp":10,"prev_hash":"{GENESIS_PREV_HASH}","entry_hash":"{bad_hash}","event":"not-an-object"}}"#
        ) + "\n";
        let bad_err = verify_audit_bytes(bad_line.as_bytes()).unwrap_err();
        assert!(bad_err.to_string().contains("line 1 "));
        assert!(bad_err.to_string().contains("seq 1"));
    }

    #[test]
    fn verify_rejects_invalid_utf8_with_line_number() {
        let event = json!({"type": "assets_listed", "count": 1, "prefix": null});
        let hash = compute_entry_hash(1, 10, GENESIS_PREV_HASH, &canonicalize_value(event.clone()))
            .unwrap();
        let mut bytes = format!(
            r#"{{"seq":1,"timestamp":10,"prev_hash":"{GENESIS_PREV_HASH}","entry_hash":"{hash}","event":{event}}}"#
        )
        .into_bytes();
        bytes.push(b'\n');
        bytes.extend_from_slice(&[0xFF, 0xFE, b'\n']);
        let err = verify_audit_bytes(&bytes).unwrap_err();
        assert!(err.to_string().contains("line 2:"));
    }

    #[test]
    fn write_outcome_unknown_event_roundtrips_and_hashes_cleanly() {
        use ot_mcp_gate_core::domain::hitl::{ApprovalId, OperatorId};
        use ot_mcp_gate_core::domain::isa95::Isa95Path;
        use ot_mcp_gate_core::domain::tag::TagName;

        let event = AuditEvent::WriteOutcomeUnknown {
            timestamp_utc_ms: 1_700_000_000_123,
            approval_id: ApprovalId::new("req_9"),
            operator_id: OperatorId::parse("op-1").unwrap(),
            asset_path: Isa95Path::parse("acme/plant1").unwrap(),
            tag_name: TagName::parse("sp").unwrap(),
            reason: "tcp dropped after WriteRequest".to_owned(),
            transport_security: Some("opcua:Basic256Sha256/SignAndEncrypt".to_owned()),
        };
        let encoded = serialize_canonical_event(&event).unwrap();
        assert_eq!(
            encoded,
            json!({
                "approval_id": "req_9",
                "asset_path": "acme/plant1",
                "operator_id": "op-1",
                "reason": "tcp dropped after WriteRequest",
                "tag_name": "sp",
                "transport_security": "opcua:Basic256Sha256/SignAndEncrypt",
                "type": "write_outcome_unknown"
            })
        );
        let hash = compute_entry_hash(1, 1_700_000_000_123, GENESIS_PREV_HASH, &encoded).unwrap();
        let line = super::dto::serialize_envelope_line(
            1,
            1_700_000_000_123,
            GENESIS_PREV_HASH,
            &hash,
            &encoded,
        )
        .unwrap();
        let report = verify_audit_bytes(line.as_bytes()).unwrap();
        assert_eq!(report.verified_entries, 1);
    }
}
