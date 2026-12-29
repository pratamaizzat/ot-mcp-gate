//! Read-only JSONL audit log query and hash-chain verification adapter.

use std::fs;
use std::path::PathBuf;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_inbound::web_ui::{
    AuditChainStatus, AuditLogQuery, AuditRecordView, AuditTailSnapshot,
};
use ot_mcp_gate_outbound::audit_log::{GENESIS_PREV_HASH, verify_audit_log};
use serde_json::Value;

/// Read-only [`AuditLogQuery`] implementation backed by a JSONL audit log file.
#[derive(Debug, Clone)]
pub(crate) struct JsonlAuditQueryAdapter {
    path: PathBuf,
}

impl JsonlAuditQueryAdapter {
    /// Creates a new query adapter targeting `path`.
    #[must_use]
    pub(crate) fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl AuditLogQuery for JsonlAuditQueryAdapter {
    fn tail(&self, limit: usize) -> BoxFuture<'_, Result<AuditTailSnapshot, GateError>> {
        let path = self.path.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || read_tail_sync(&path, limit))
                .await
                .map_err(|err| GateError::AuditFailed {
                    reason: format!("audit tail task failed: {err}"),
                })?
        })
    }

    fn verify_chain(&self) -> BoxFuture<'_, Result<AuditChainStatus, GateError>> {
        let path = self.path.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || verify_status_sync(&path))
                .await
                .map_err(|err| GateError::AuditFailed {
                    reason: format!("audit verify task failed: {err}"),
                })
        })
    }
}

fn verify_status_sync(path: &std::path::Path) -> AuditChainStatus {
    match verify_audit_log(path) {
        Ok(report) => AuditChainStatus {
            verified: true,
            verified_entries: report.verified_entries,
            last_seq: report.last_seq,
            last_entry_hash: report.last_entry_hash,
            failing_seq: None,
            failing_line: None,
            error: None,
        },
        Err(err) => {
            let message = err.to_string();
            let (failing_line, failing_seq) = parse_failure_location(&message);
            AuditChainStatus {
                verified: false,
                verified_entries: 0,
                last_seq: 0,
                last_entry_hash: GENESIS_PREV_HASH.to_owned(),
                failing_seq,
                failing_line,
                error: Some(message),
            }
        }
    }
}

fn read_tail_sync(path: &std::path::Path, limit: usize) -> Result<AuditTailSnapshot, GateError> {
    let chain = verify_status_sync(path);
    let content = fs::read_to_string(path).map_err(|err| GateError::AuditFailed {
        reason: format!("failed to read audit log `{}`: {err}", path.display()),
    })?;
    let mut entries = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_num = u64::try_from(idx).unwrap_or(u64::MAX).saturating_add(1);
        let chain_ok = chain.failing_line.is_none_or(|fail| line_num < fail);
        if let Ok(raw) = serde_json::from_str::<Value>(line) {
            entries.push(project_record(&raw, line_num, chain_ok));
        }
    }
    let keep = limit.max(1);
    let start = entries.len().saturating_sub(keep);
    let mut tail: Vec<AuditRecordView> = entries.into_iter().skip(start).collect();
    tail.reverse();
    Ok(AuditTailSnapshot {
        entries: tail,
        chain,
    })
}

fn project_record(raw: &Value, line_num: u64, chain_ok: bool) -> AuditRecordView {
    let seq = raw.get("seq").and_then(Value::as_u64).unwrap_or(line_num);
    let timestamp_utc_ms = raw.get("timestamp").and_then(Value::as_u64).unwrap_or(0);
    let entry_hash = raw
        .get("entry_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let event = raw.get("event").unwrap_or(&Value::Null);
    let event_type = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let (category, decision) = classify_event(&event_type);
    let target = extract_target(event);
    let operator_id = event
        .get("operator_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let detail = extract_detail(event);

    AuditRecordView {
        seq,
        timestamp_utc_ms,
        category: category.to_owned(),
        event_type,
        decision: decision.to_owned(),
        target,
        operator_id,
        entry_hash,
        chain_ok,
        detail,
    }
}

fn classify_event(event_type: &str) -> (&'static str, &'static str) {
    match event_type {
        "assets_listed" | "tags_listed" | "read_allowed" | "approval_status_queried" => {
            ("ALLOW", "ALLOW")
        }
        "read_denied"
        | "write_denied"
        | "bounds_denied"
        | "rate_limit_denied"
        | "breaker_open_denied"
        | "approval_status_not_found" => ("DENY", "DENY"),
        "breaker_tripped" => ("TRIP", "TRIP"),
        "hitl_requested"
        | "hitl_approved"
        | "hitl_rejected"
        | "hitl_expired"
        | "write_executed"
        | "write_failed"
        | "write_outcome_unknown" => ("HITL", event_label(event_type)),
        "policy_updated" | "policy_update_denied" => ("POLICY", event_label(event_type)),
        _ => ("ALLOW", "RECORDED"),
    }
}

fn event_label(event_type: &str) -> &'static str {
    match event_type {
        "hitl_requested" => "PENDING",
        "hitl_approved" => "APPROVED",
        "hitl_rejected" => "REJECTED",
        "hitl_expired" => "EXPIRED",
        "write_executed" => "EXECUTED",
        "write_failed" => "FAILED",
        "write_outcome_unknown" => "OUTCOME_UNKNOWN",
        "policy_updated" => "UPDATED",
        "policy_update_denied" => "DENIED",
        _ => "RECORDED",
    }
}

fn extract_target(event: &Value) -> String {
    match (
        event.get("asset_path").and_then(Value::as_str),
        event.get("tag_name").and_then(Value::as_str),
    ) {
        (Some(asset), Some(tag)) => format!("{asset}:{tag}"),
        (Some(asset), None) => asset.to_owned(),
        (None, Some(tag)) => tag.to_owned(),
        (None, None) => event
            .get("approval_id")
            .and_then(Value::as_str)
            .or_else(|| event.get("prefix").and_then(Value::as_str))
            .unwrap_or("policy")
            .to_owned(),
    }
}

fn extract_detail(event: &Value) -> String {
    if let Some(reason) = event.get("reason").and_then(Value::as_str) {
        return reason.to_owned();
    }
    if let Some(note) = event.get("note").and_then(Value::as_str) {
        return note.to_owned();
    }
    if let Some(mode) = event.get("mode").and_then(Value::as_str) {
        return format!("mode={mode}");
    }
    if let Some(count) = event.get("count").and_then(Value::as_u64) {
        return format!("count={count}");
    }
    if let Some(state) = event.get("state").and_then(Value::as_str) {
        return format!("state={state}");
    }
    String::new()
}

fn parse_failure_location(message: &str) -> (Option<u64>, Option<u64>) {
    let line = extract_u64_after(message, "line ");
    let seq = extract_u64_after(message, "seq ");
    (line, seq)
}

fn extract_u64_after(haystack: &str, marker: &str) -> Option<u64> {
    let pos = haystack.find(marker)?;
    let start = pos.saturating_add(marker.len());
    let rest = haystack.get(start..)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ot_mcp_gate_core::domain::audit::AuditEvent;
    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::tag::TagName;
    use ot_mcp_gate_core::ports::audit_sink::AuditSink;
    use ot_mcp_gate_inbound::web_ui::AuditLogQuery;
    use ot_mcp_gate_outbound::audit_log::JsonlAuditLog;
    use tempfile::tempdir;

    use super::{JsonlAuditQueryAdapter, parse_failure_location};

    #[tokio::test]
    async fn tail_and_verify_report_valid_entries_newest_first_and_detect_tamper() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let log = JsonlAuditLog::open(&path).unwrap();
        let _ = log
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 1_000,
                prefix: None,
                count: 2,
            })
            .await
            .unwrap();
        let _ = log
            .append(AuditEvent::ReadDenied {
                timestamp_utc_ms: 2_000,
                asset_path: Isa95Path::parse("acme/plant-1").unwrap(),
                tag_name: TagName::parse("secret").unwrap(),
                reason: "unknown tag".to_owned(),
            })
            .await
            .unwrap();
        let _ = log
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 3_000,
                prefix: None,
                count: 5,
            })
            .await
            .unwrap();
        drop(log);

        let adapter = JsonlAuditQueryAdapter::new(&path);
        let status = adapter.verify_chain().await.unwrap();
        assert!(status.verified);
        assert_eq!(status.verified_entries, 3);

        let tail = adapter.tail(1).await.unwrap();
        assert_eq!(tail.entries.len(), 1);
        let first = tail.entries.first().unwrap();
        assert_eq!(first.seq, 3);
        assert_eq!(first.category, "ALLOW");
        assert!(first.chain_ok);

        let raw = fs::read_to_string(&path).unwrap();
        fs::write(&path, raw.replace("unknown tag", "tamperedtag")).unwrap();
        let bad_tail = adapter.tail(10).await.unwrap();
        assert!(!bad_tail.chain.verified);
        assert_eq!(bad_tail.chain.failing_line, Some(2));
        assert_eq!(bad_tail.chain.failing_seq, Some(2));
        assert_eq!(bad_tail.entries.len(), 3);
        assert!(!bad_tail.entries[0].chain_ok);
        assert!(!bad_tail.entries[1].chain_ok);
        assert!(bad_tail.entries[2].chain_ok);
    }

    #[test]
    fn parse_failure_location_extracts_line_and_seq() {
        assert_eq!(
            parse_failure_location("audit log line 3 (seq 3): entry_hash mismatch"),
            (Some(3), Some(3))
        );
        assert_eq!(
            parse_failure_location("audit log line 5: truncated entry"),
            (Some(5), None)
        );
        assert_eq!(parse_failure_location("no location here"), (None, None));
    }

    #[tokio::test]
    async fn classification_targets_details_and_missing_file_error_are_covered() {
        use serde_json::json;

        use super::{classify_event, extract_detail, extract_target, project_record};

        let events = [
            ("assets_listed", "ALLOW", "ALLOW"),
            ("tags_listed", "ALLOW", "ALLOW"),
            ("read_allowed", "ALLOW", "ALLOW"),
            ("approval_status_queried", "ALLOW", "ALLOW"),
            ("read_denied", "DENY", "DENY"),
            ("write_denied", "DENY", "DENY"),
            ("bounds_denied", "DENY", "DENY"),
            ("rate_limit_denied", "DENY", "DENY"),
            ("breaker_open_denied", "DENY", "DENY"),
            ("approval_status_not_found", "DENY", "DENY"),
            ("breaker_tripped", "TRIP", "TRIP"),
            ("hitl_requested", "HITL", "PENDING"),
            ("hitl_approved", "HITL", "APPROVED"),
            ("hitl_rejected", "HITL", "REJECTED"),
            ("hitl_expired", "HITL", "EXPIRED"),
            ("write_executed", "HITL", "EXECUTED"),
            ("write_failed", "HITL", "FAILED"),
            ("write_outcome_unknown", "HITL", "OUTCOME_UNKNOWN"),
            ("policy_updated", "POLICY", "UPDATED"),
            ("policy_update_denied", "POLICY", "DENIED"),
            ("custom_future", "ALLOW", "RECORDED"),
        ];
        for (ev, cat, dec) in events {
            assert_eq!(classify_event(ev), (cat, dec));
        }

        assert_eq!(
            extract_target(&json!({"asset_path": "a/b", "tag_name": "t"})),
            "a/b:t"
        );
        assert_eq!(extract_target(&json!({"asset_path": "a/b"})), "a/b");
        assert_eq!(extract_target(&json!({"tag_name": "t"})), "t");
        assert_eq!(extract_target(&json!({"approval_id": "req-9"})), "req-9");
        assert_eq!(extract_target(&json!({"prefix": "acme"})), "acme");
        assert_eq!(extract_target(&json!({})), "policy");

        assert_eq!(extract_detail(&json!({"reason": "r"})), "r");
        assert_eq!(extract_detail(&json!({"note": "n"})), "n");
        assert_eq!(
            extract_detail(&json!({"mode": "read_only"})),
            "mode=read_only"
        );
        assert_eq!(extract_detail(&json!({"count": 3})), "count=3");
        assert_eq!(
            extract_detail(&json!({"state": "pending"})),
            "state=pending"
        );
        assert_eq!(extract_detail(&json!({})), "");

        let view = project_record(
            &json!({
                "seq": 4,
                "timestamp": 123,
                "entry_hash": "abc",
                "event": {"type": "hitl_approved", "operator_id": "op-1", "asset_path": "a/b", "tag_name": "sp", "note": "ok"}
            }),
            4,
            true,
        );
        assert_eq!(view.operator_id.as_deref(), Some("op-1"));
        assert_eq!(view.decision, "APPROVED");

        let dir = tempdir().unwrap();
        let adapter = JsonlAuditQueryAdapter::new(dir.path().join("missing.jsonl"));
        let _err = adapter.tail(10).await.unwrap_err();
    }
}
