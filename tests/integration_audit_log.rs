//! Integration tests for the append-only hash-chained JSONL audit log.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ot_mcp_gate_core::domain::audit::AuditEvent;
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::hitl::{ApprovalId, OperatorId};
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::PolicyMode;
use ot_mcp_gate_core::domain::tag::{TagName, TagValue};
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_outbound::audit_log::{GENESIS_PREV_HASH, JsonlAuditLog, verify_audit_log};
use tempfile::TempDir;

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(u64),
    Float(f64),
    Str(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, Self> {
        match self {
            Self::Object(map) => map,
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_) => {
                panic!("expected JSON object, got {self:?}")
            }
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Self::Int(n) => *n,
            Self::Null
            | Self::Bool(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Array(_)
            | Self::Object(_) => {
                panic!("expected JSON unsigned integer, got {self:?}")
            }
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s.as_str(),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Float(_)
            | Self::Array(_)
            | Self::Object(_) => {
                panic!("expected JSON string, got {self:?}")
            }
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> JsonVal {
        let mut parser = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let value = parser.parse_value();
        parser.skip_ws();
        assert_eq!(
            parser.pos,
            parser.bytes.len(),
            "trailing bytes in JSON: {input}"
        );
        value
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> u8 {
        let b = self.bytes[self.pos];
        self.pos = self.pos.saturating_add(1);
        b
    }

    fn expect_bytes(&mut self, expected: &[u8]) {
        for &byte in expected {
            assert_eq!(self.bump(), byte);
        }
    }

    fn parse_value(&mut self) -> JsonVal {
        self.skip_ws();
        match self.peek().expect("unexpected EOF in JSON") {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => JsonVal::Str(self.parse_string()),
            b't' => {
                self.expect_bytes(b"true");
                JsonVal::Bool(true)
            }
            b'f' => {
                self.expect_bytes(b"false");
                JsonVal::Bool(false)
            }
            b'n' => {
                self.expect_bytes(b"null");
                JsonVal::Null
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => panic!("unexpected JSON byte: {other}"),
        }
    }

    fn parse_object(&mut self) -> JsonVal {
        assert_eq!(self.bump(), b'{');
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            let _ = self.bump();
            return JsonVal::Object(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.skip_ws();
            assert_eq!(self.bump(), b':');
            let value = self.parse_value();
            assert!(
                map.insert(key, value).is_none(),
                "duplicate key in JSON object"
            );
            self.skip_ws();
            match self.bump() {
                b',' => {}
                b'}' => break,
                other => panic!("expected ',' or '}}', got {other}"),
            }
        }
        JsonVal::Object(map)
    }

    fn parse_array(&mut self) -> JsonVal {
        assert_eq!(self.bump(), b'[');
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            let _ = self.bump();
            return JsonVal::Array(items);
        }
        loop {
            items.push(self.parse_value());
            self.skip_ws();
            match self.bump() {
                b',' => {}
                b']' => break,
                other => panic!("expected ',' or ']', got {other}"),
            }
        }
        JsonVal::Array(items)
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.bump(), b'"');
        let start = self.pos;
        let mut out = String::new();
        let mut slice_start = start;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let segment = std::str::from_utf8(&self.bytes[slice_start..self.pos]).unwrap();
                out.push_str(segment);
                self.pos = self.pos.saturating_add(1);
                return out;
            }
            if b == b'\\' {
                let segment = std::str::from_utf8(&self.bytes[slice_start..self.pos]).unwrap();
                out.push_str(segment);
                self.pos = self.pos.saturating_add(1);
                let esc = self.bump();
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => panic!("unsupported escape in test parser: {other}"),
                }
                slice_start = self.pos;
            } else {
                self.pos = self.pos.saturating_add(1);
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_number(&mut self) -> JsonVal {
        let start = self.pos;
        let mut is_float = false;
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b'0'..=b'9' | b'-' | b'+') {
                self.pos = self.pos.saturating_add(1);
            } else if matches!(b, b'.' | b'e' | b'E') {
                is_float = true;
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        if is_float {
            JsonVal::Float(raw.parse::<f64>().unwrap())
        } else {
            JsonVal::Int(raw.parse::<u64>().unwrap())
        }
    }
}

fn asset_path(raw: &str) -> Isa95Path {
    Isa95Path::parse(raw).unwrap()
}

fn tag_name(raw: &str) -> TagName {
    TagName::parse(raw).unwrap()
}

fn operator_id(raw: &str) -> OperatorId {
    OperatorId::parse(raw).unwrap()
}

fn all_nineteen_events() -> Vec<AuditEvent> {
    let path = asset_path("acme/plant1/area1");
    let pv = tag_name("pv_temp");
    let sp = tag_name("sp_temp");
    let mut events = access_events(&path, &pv, &sp);
    events.extend(lifecycle_events(&path, &sp));
    events
}

fn access_events(path: &Isa95Path, pv: &TagName, sp: &TagName) -> Vec<AuditEvent> {
    vec![
        AuditEvent::AssetsListed {
            timestamp_utc_ms: 1_700_000_000_001,
            prefix: Some("acme".to_owned()),
            count: 2,
        },
        AuditEvent::TagsListed {
            timestamp_utc_ms: 1_700_000_000_002,
            asset_path: path.clone(),
            count: 4,
            allowed: true,
        },
        AuditEvent::ReadAllowed {
            timestamp_utc_ms: 1_700_000_000_003,
            asset_path: path.clone(),
            tag_name: pv.clone(),
            coalesced: false,
        },
        AuditEvent::ReadDenied {
            timestamp_utc_ms: 1_700_000_000_004,
            asset_path: path.clone(),
            tag_name: pv.clone(),
            reason: "unknown tag".to_owned(),
        },
        AuditEvent::WriteDenied {
            timestamp_utc_ms: 1_700_000_000_005,
            asset_path: path.clone(),
            tag_name: sp.clone(),
            reason: "read_only mode".to_owned(),
        },
        AuditEvent::BoundsDenied {
            timestamp_utc_ms: 1_700_000_000_006,
            asset_path: path.clone(),
            tag_name: sp.clone(),
            reason: "above max".to_owned(),
        },
        AuditEvent::RateLimitDenied {
            timestamp_utc_ms: 1_700_000_000_007,
            asset_path: path.clone(),
            tag_name: pv.clone(),
        },
        AuditEvent::BreakerTripped {
            timestamp_utc_ms: 1_700_000_000_008,
            asset_path: path.clone(),
            reason: "timeout".to_owned(),
        },
        AuditEvent::BreakerOpenDenied {
            timestamp_utc_ms: 1_700_000_000_009,
            asset_path: path.clone(),
            tag_name: pv.clone(),
        },
    ]
}

fn lifecycle_events(path: &Isa95Path, sp: &TagName) -> Vec<AuditEvent> {
    let approval = ApprovalId::new("apr-001");
    let operator = operator_id("op-alice");
    vec![
        AuditEvent::HitlRequested {
            timestamp_utc_ms: 1_700_000_000_010,
            approval_id: approval.clone(),
            client_id: "agent-01".to_owned(),
            asset_path: path.clone(),
            tag_name: sp.clone(),
            node: "ns=2;s=sp_temp".to_owned(),
            proposed_value: TagValue::float64(72.5).unwrap(),
            expires_at_utc_ms: 1_700_000_060_010,
        },
        AuditEvent::HitlApproved {
            timestamp_utc_ms: 1_700_000_000_011,
            approval_id: approval.clone(),
            operator_id: operator.clone(),
            note: Some("verified".to_owned()),
            asset_path: path.clone(),
            tag_name: sp.clone(),
            node: "ns=2;s=sp_temp".to_owned(),
            proposed_value: TagValue::Int64(72),
        },
        AuditEvent::HitlRejected {
            timestamp_utc_ms: 1_700_000_000_012,
            approval_id: approval.clone(),
            operator_id: operator.clone(),
            reason: Some("unsafe".to_owned()),
            asset_path: path.clone(),
            tag_name: sp.clone(),
        },
        AuditEvent::HitlExpired {
            timestamp_utc_ms: 1_700_000_000_013,
            approval_id: approval.clone(),
            asset_path: path.clone(),
            tag_name: sp.clone(),
        },
        AuditEvent::WriteExecuted {
            timestamp_utc_ms: 1_700_000_000_014,
            approval_id: approval.clone(),
            operator_id: operator.clone(),
            asset_path: path.clone(),
            tag_name: sp.clone(),
            value: TagValue::Bool(true),
            transport_security: Some("sim:in_memory".to_owned()),
        },
        AuditEvent::WriteFailed {
            timestamp_utc_ms: 1_700_000_000_015,
            approval_id: approval.clone(),
            operator_id: operator.clone(),
            asset_path: path.clone(),
            tag_name: sp.clone(),
            reason: "plc disconnected".to_owned(),
            transport_security: None,
        },
        AuditEvent::ApprovalStatusQueried {
            timestamp_utc_ms: 1_700_000_000_016,
            approval_id: approval.clone(),
            state: "executed".to_owned(),
        },
        AuditEvent::ApprovalStatusNotFound {
            timestamp_utc_ms: 1_700_000_000_017,
            approval_id: approval,
        },
        AuditEvent::PolicyUpdated {
            timestamp_utc_ms: 1_700_000_000_018,
            operator_id: operator,
            mode: PolicyMode::HitlWrites,
            asset_count: 3,
        },
        AuditEvent::PolicyUpdateDenied {
            timestamp_utc_ms: 1_700_000_000_019,
            operator_id: "op-bob".to_owned(),
            reason: "invalid policy".to_owned(),
        },
    ]
}

async fn write_five_entries(path: &Path) {
    let log = JsonlAuditLog::open(path).unwrap();
    let events = all_nineteen_events();
    for (idx, event) in events.into_iter().take(5).enumerate() {
        let receipt = log.append(event).await.unwrap();
        let expected_seq = u64::try_from(idx).unwrap().saturating_add(1);
        assert_eq!(receipt.seq, expected_seq);
    }
}

fn assert_tampered_rejected_without_modification(path: &Path, expected_terms: &[&str]) {
    let before = fs::read(path).unwrap();

    let verify_err = verify_audit_log(path).unwrap_err();
    let verify_msg = verify_err.to_string();
    assert!(
        matches!(verify_err, GateError::AuditFailed { .. }),
        "unexpected error variant: {verify_msg}"
    );
    for term in expected_terms {
        assert!(
            verify_msg.contains(term),
            "expected `{term}` in verify error: {verify_msg}"
        );
    }

    let open_err = JsonlAuditLog::open(path).unwrap_err();
    let open_msg = open_err.to_string();
    assert!(
        matches!(open_err, GateError::AuditFailed { .. }),
        "unexpected error variant: {open_msg}"
    );
    for term in expected_terms {
        assert!(
            open_msg.contains(term),
            "expected `{term}` in open error: {open_msg}"
        );
    }

    let after = fs::read(path).unwrap();
    assert_eq!(before, after, "failed open must write zero bytes to disk");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn append_reopen_append_and_verify_chain_continuity() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        let events = all_nineteen_events();

        let log = JsonlAuditLog::open(&path).unwrap();
        assert_eq!(log.path(), path.as_path());
        for (idx, event) in events.iter().take(3).enumerate() {
            let receipt = log.append(event.clone()).await.unwrap();
            let expected = u64::try_from(idx).unwrap().saturating_add(1);
            assert_eq!(receipt.seq, expected);
        }
        drop(log);

        let reopened = JsonlAuditLog::open(&path).unwrap();
        for (idx, event) in events.iter().skip(3).take(2).enumerate() {
            let receipt = reopened.append(event.clone()).await.unwrap();
            let expected = u64::try_from(idx).unwrap().saturating_add(4);
            assert_eq!(receipt.seq, expected);
        }
        drop(reopened);

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.ends_with('\n'));
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 5);

        let expected_keys = ["entry_hash", "event", "prev_hash", "seq", "timestamp"];
        let mut prev_hash = GENESIS_PREV_HASH.to_owned();
        for (idx, line) in lines.iter().enumerate() {
            let parsed = JsonParser::parse(line);
            let obj = parsed.as_obj();
            let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            assert_eq!(keys, expected_keys);

            let expected_seq = u64::try_from(idx).unwrap().saturating_add(1);
            assert_eq!(obj["seq"].as_u64(), expected_seq);
            assert!(obj["timestamp"].as_u64() > 0);
            assert_eq!(obj["prev_hash"].as_str(), prev_hash);
            let entry_hash = obj["entry_hash"].as_str();
            assert_eq!(entry_hash.len(), 64);
            assert!(
                entry_hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            );
            assert!(obj["event"].as_obj().contains_key("type"));
            prev_hash = entry_hash.to_owned();
        }

        let report = verify_audit_log(&path).unwrap();
        assert_eq!(report.verified_entries, 5);
        assert_eq!(report.last_seq, 5);
        assert_eq!(report.last_entry_hash, prev_hash);
    }

    #[tokio::test]
    async fn roundtrip_all_nineteen_event_variants() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("all-events.jsonl");

        let log = JsonlAuditLog::open(&path).unwrap();
        let mut events = all_nineteen_events();
        events.push(AuditEvent::WriteExecuted {
            timestamp_utc_ms: 1_700_000_000_020,
            approval_id: ApprovalId::new("apr-002"),
            operator_id: operator_id("op-alice"),
            asset_path: asset_path("acme/plant1"),
            tag_name: tag_name("mode"),
            value: TagValue::String("auto".to_owned()),
            transport_security: None,
        });
        for (idx, event) in events.iter().enumerate() {
            let receipt = log.append(event.clone()).await.unwrap();
            let expected = u64::try_from(idx).unwrap().saturating_add(1);
            assert_eq!(receipt.seq, expected);
        }
        drop(log);

        let report = verify_audit_log(&path).unwrap();
        assert_eq!(report.verified_entries, 20);
        assert_eq!(report.last_seq, 20);

        let reopened = JsonlAuditLog::open(&path).unwrap();
        let next_receipt = reopened
            .append(AuditEvent::ApprovalStatusNotFound {
                timestamp_utc_ms: 1_700_000_000_021,
                approval_id: ApprovalId::new("apr-missing"),
            })
            .await
            .unwrap();
        assert_eq!(next_receipt.seq, 21);

        let final_report = verify_audit_log(&path).unwrap();
        assert_eq!(final_report.verified_entries, 21);
        assert_eq!(final_report.last_seq, 21);
    }

    #[tokio::test]
    async fn empty_file_verifies_zero_entries_and_starts_at_genesis() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("empty.jsonl");
        fs::write(&path, b"").unwrap();

        let report = verify_audit_log(&path).unwrap();
        assert_eq!(report.verified_entries, 0);
        assert_eq!(report.last_seq, 0);
        assert_eq!(report.last_entry_hash, GENESIS_PREV_HASH);

        let log = JsonlAuditLog::open(&path).unwrap();
        let receipt = log
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 100,
                prefix: None,
                count: 0,
            })
            .await
            .unwrap();
        assert_eq!(receipt.seq, 1);

        let content = fs::read_to_string(&path).unwrap();
        let parsed = JsonParser::parse(content.trim_end_matches('\n'));
        assert_eq!(parsed.as_obj()["prev_hash"].as_str(), GENESIS_PREV_HASH);
    }

    #[tokio::test]
    async fn detects_single_byte_event_tamper_on_line_three() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("tamper-event.jsonl");
        write_five_entries(&path).await;

        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert!(lines[2].contains("\"coalesced\":false"));
        lines[2] = lines[2].replacen("\"coalesced\":false", "\"coalesced\":true", 1);
        let mut updated = lines.join("\n");
        updated.push('\n');
        fs::write(&path, updated).unwrap();

        assert_tampered_rejected_without_modification(&path, &["line 3", "seq 3"]);
    }

    #[tokio::test]
    async fn detects_altered_prev_hash_on_line_four() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("tamper-prev.jsonl");
        write_five_entries(&path).await;

        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let parsed = JsonParser::parse(&lines[3]);
        let old_prev = parsed.as_obj()["prev_hash"].as_str();
        let replacement = if old_prev.starts_with('0') { "1" } else { "0" };
        let new_prev = format!(
            "{replacement}{}",
            old_prev.chars().skip(1).collect::<String>()
        );
        lines[3] = lines[3].replacen(old_prev, &new_prev, 1);
        let mut updated = lines.join("\n");
        updated.push('\n');
        fs::write(&path, updated).unwrap();

        assert_tampered_rejected_without_modification(&path, &["line 4", "seq 4", "prev_hash"]);
    }

    #[tokio::test]
    async fn detects_deleted_line_two_sequence_gap() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("deleted-line.jsonl");
        write_five_entries(&path).await;

        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        drop(lines.remove(1));
        let mut updated = lines.join("\n");
        updated.push('\n');
        fs::write(&path, updated).unwrap();

        assert_tampered_rejected_without_modification(
            &path,
            &["line 2", "expected seq 2", "seq 3"],
        );
    }

    #[tokio::test]
    async fn detects_truncated_line_five_mid_json() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("truncated.jsonl");
        write_five_entries(&path).await;

        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let truncated_len = lines[4].len() / 2;
        let truncated_prefix: String = lines[4].chars().take(truncated_len).collect();
        lines[4] = truncated_prefix;
        let updated = lines.join("\n");
        fs::write(&path, updated).unwrap();

        assert_tampered_rejected_without_modification(&path, &["line 5"]);
    }

    #[tokio::test]
    async fn detects_trailing_malformed_json_line() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("trailing-garbage.jsonl");
        write_five_entries(&path).await;

        let mut content = fs::read_to_string(&path).unwrap();
        content.push_str("{\"seq\":6,\"broken\":\n");
        fs::write(&path, content).unwrap();

        assert_tampered_rejected_without_modification(&path, &["line 6", "seq 6"]);
    }

    #[tokio::test]
    async fn rejects_extra_envelope_field_missing_newline_and_uppercase_hex() {
        let dir = TempDir::new().unwrap();

        let extra_path = dir.path().join("extra-field.jsonl");
        write_five_entries(&extra_path).await;
        let mut lines: Vec<String> = fs::read_to_string(&extra_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        lines[0] = lines[0].replacen("\"seq\":1,", "\"seq\":1,\"extra\":true,", 1);
        let mut with_extra = lines.join("\n");
        with_extra.push('\n');
        fs::write(&extra_path, with_extra).unwrap();
        assert_tampered_rejected_without_modification(&extra_path, &["line 1", "seq 1"]);

        let no_nl_path = dir.path().join("missing-newline.jsonl");
        write_five_entries(&no_nl_path).await;
        let trimmed = fs::read_to_string(&no_nl_path)
            .unwrap()
            .trim_end_matches('\n')
            .to_owned();
        fs::write(&no_nl_path, trimmed).unwrap();
        assert_tampered_rejected_without_modification(&no_nl_path, &["line 5"]);

        let upper_path = dir.path().join("uppercase-hex.jsonl");
        write_five_entries(&upper_path).await;
        let mut upper_lines: Vec<String> = fs::read_to_string(&upper_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let first_hash = JsonParser::parse(&upper_lines[0]).as_obj()["entry_hash"]
            .as_str()
            .to_owned();
        let upper_hash = format!("A{}", first_hash.chars().skip(1).collect::<String>());
        upper_lines[0] = upper_lines[0].replacen(&first_hash, &upper_hash, 1);
        let mut content = upper_lines.join("\n");
        content.push('\n');
        fs::write(&upper_path, content).unwrap();
        assert_tampered_rejected_without_modification(&upper_path, &["line 1", "seq 1"]);
    }

    #[tokio::test]
    async fn rejects_blank_line_crlf_and_missing_parent_dir() {
        let dir = TempDir::new().unwrap();

        let missing_parent = dir.path().join("does-not-exist").join("audit.jsonl");
        let err = JsonlAuditLog::open(&missing_parent).unwrap_err();
        assert!(matches!(err, GateError::AuditFailed { .. }));

        let blank_path = dir.path().join("blank-line.jsonl");
        write_five_entries(&blank_path).await;
        let mut content = fs::read_to_string(&blank_path).unwrap();
        content.push('\n');
        fs::write(&blank_path, content).unwrap();
        assert_tampered_rejected_without_modification(&blank_path, &["line 6", "seq 6"]);

        let crlf_path = dir.path().join("crlf.jsonl");
        write_five_entries(&crlf_path).await;
        let crlf_content = fs::read_to_string(&crlf_path)
            .unwrap()
            .replace('\n', "\r\n");
        fs::write(&crlf_path, crlf_content).unwrap();
        assert_tampered_rejected_without_modification(&crlf_path, &["line 1", "seq 1"]);
    }
}
