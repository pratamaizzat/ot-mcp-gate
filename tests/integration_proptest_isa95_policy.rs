//! Property-based integration tests for `Isa95Path`, `ValueBounds`, and `Policy`.

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::isa95::{
    Isa95Path, MAX_SEGMENT_LEN, MAX_SEGMENTS, MIN_PATH_SEGMENTS,
};
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use proptest::prelude::*;

fn reference_is_valid_isa95_path(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    let parts: Vec<&str> = raw.split('/').collect();
    if parts.len() < MIN_PATH_SEGMENTS || parts.len() > MAX_SEGMENTS {
        return false;
    }
    for seg in parts {
        if seg.is_empty() || seg.len() > MAX_SEGMENT_LEN {
            return false;
        }
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        let last = bytes.next_back().unwrap_or(first);
        let edge_ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !edge_ok(first) || !edge_ok(last) {
            return false;
        }
        if bytes.any(|b| !(edge_ok(b) || b == b'-' || b == b'_')) {
            return false;
        }
    }
    true
}

fn valid_segment_strategy() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just(b'a'),
            Just(b'm'),
            Just(b'z'),
            Just(b'0'),
            Just(b'9'),
            Just(b'-'),
            Just(b'_'),
        ],
        1..=MAX_SEGMENT_LEN,
    )
    .prop_filter_map("edge must be lower alnum", |mut bytes| {
        if let Some(first) = bytes.first_mut()
            && (*first == b'-' || *first == b'_')
        {
            *first = b'a';
        }
        if let Some(last) = bytes.last_mut()
            && (*last == b'-' || *last == b'_')
        {
            *last = b'0';
        }
        String::from_utf8(bytes).ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn isa95_path_matches_grammar_for_arbitrary_strings(raw in "\\PC{0,160}") {
            let parsed = Isa95Path::parse(&raw);
            let expected_valid = reference_is_valid_isa95_path(&raw);
            assert_eq!(parsed.is_ok(), expected_valid, "raw={raw:?}");
        }

        #[test]
        fn isa95_path_accepts_generated_valid_paths(
            segments in prop::collection::vec(valid_segment_strategy(), MIN_PATH_SEGMENTS..=MAX_SEGMENTS)
        ) {
            let joined = segments.join("/");
            let parsed = Isa95Path::parse(&joined).unwrap();
            assert_eq!(parsed.as_str(), joined);
            assert_eq!(parsed.segments().len(), segments.len());
        }

        #[test]
        fn value_bounds_never_panics_and_rejects_inverted_bounds(
            min in -1_000_000.0_f64..1_000_000.0_f64,
            max in -1_000_000.0_f64..1_000_000.0_f64,
            val in -1_000_000.0_f64..1_000_000.0_f64,
        ) {
            let bounds = ValueBounds {
                min: Some(min),
                max: Some(max),
                ..ValueBounds::default()
            };
            let valid_res = bounds.validate_for(DataType::Float64);
            if min > max {
                assert!(matches!(valid_res, Err(GateError::PolicyInvalid { .. })));
            } else {
                assert_eq!(valid_res, Ok(()));
                let tag_val = TagValue::float64(val).unwrap();
                let check_res = bounds.check(DataType::Float64, &tag_val);
                let inside = val >= min && val <= max;
                assert_eq!(check_res.is_ok(), inside);
            }
        }

        #[test]
        fn policy_write_requires_hitl_and_respects_mode(
            is_hitl_mode in any::<bool>(),
            is_write_tag in any::<bool>(),
            has_hitl_approval in any::<bool>(),
        ) {
            let access = if is_write_tag { TagAccess::Write } else { TagAccess::Read };
            let approval = if has_hitl_approval { ApprovalMode::HitlRequired } else { ApprovalMode::None };
            let tag = TagPolicy {
                name: TagName::parse("tag1").unwrap(),
                node: "sim:tag1".to_owned(),
                data_type: DataType::Float64,
                access,
                approval,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            };
            let asset_res = AssetPolicy::from_tags(
                Isa95Path::parse("acme/plant1").unwrap(),
                EndpointUri::parse("sim://plant1").unwrap(),
                5,
                None,
                0,
                vec![tag],
            );
            if is_write_tag && !has_hitl_approval {
                assert!(matches!(asset_res, Err(GateError::PolicyInvalid { .. })));
                return Ok(());
            }
            let asset = asset_res.unwrap();
            let mode = if is_hitl_mode { PolicyMode::HitlWrites } else { PolicyMode::ReadOnly };
            let policy = Policy::from_assets(mode, None, vec![asset]).unwrap();
            let auth = policy.authorize_write(
                &Isa95Path::parse("acme/plant1").unwrap(),
                &TagName::parse("tag1").unwrap(),
            );
            let should_allow = is_hitl_mode && is_write_tag && has_hitl_approval;
            assert_eq!(auth.is_ok(), should_allow);
        }
    }
}
