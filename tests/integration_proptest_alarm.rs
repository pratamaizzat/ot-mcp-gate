//! Property-based integration tests for `ot_mcp_gate_core::domain::alarm`.

use ot_mcp_gate_core::domain::alarm::{
    ActiveAlarm, AlarmEvent, AlarmEventInput, AlarmLimit, AlarmSeverity, AlarmSeverityBand,
    MAX_ALARM_LIMIT_CEILING, MAX_ALARM_MESSAGE_BYTES, MAX_ALARM_SEVERITY, MAX_CONDITION_NAME_BYTES,
    MAX_EVENT_ID_BYTES, MAX_EVENT_TYPE_BYTES, MIN_ALARM_SEVERITY, MinSeverity, TRUNCATION_MARKER,
};
use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use proptest::prelude::*;

fn test_asset() -> Isa95Path {
    Isa95Path::parse("acme/plant1/line2").unwrap()
}

fn check_bounded_field(raw: &str, actual: &str, cap: usize) {
    assert!(actual.len() <= cap);
    if raw.len() <= cap {
        assert_eq!(actual, raw);
    } else {
        assert!(actual.ends_with(TRUNCATION_MARKER));
        let prefix = actual.strip_suffix(TRUNCATION_MARKER).unwrap();
        assert!(raw.starts_with(prefix));
        let budget = cap.saturating_sub(TRUNCATION_MARKER.len());
        assert!(prefix.len() <= budget);
        let remainder = raw.strip_prefix(prefix).unwrap();
        if let Some(next_ch) = remainder.chars().next() {
            assert!(prefix.len().saturating_add(next_ch.len_utf8()) > budget);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn alarm_severity_matches_opcua_range_and_bands(raw in any::<u16>()) {
            let result = AlarmSeverity::new(raw);
            if (MIN_ALARM_SEVERITY..=MAX_ALARM_SEVERITY).contains(&raw) {
                let sev = result.unwrap();
                assert_eq!(sev.value(), raw);
                let expected_band = if raw <= 250 {
                    AlarmSeverityBand::Low
                } else if raw <= 500 {
                    AlarmSeverityBand::Medium
                } else if raw <= 750 {
                    AlarmSeverityBand::High
                } else {
                    AlarmSeverityBand::Critical
                };
                assert_eq!(sev.band(), expected_band);
            } else {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            }
        }

        #[test]
        fn alarm_limit_matches_ceiling_invariant(raw in any::<usize>()) {
            let result = AlarmLimit::new(raw);
            if (1..=MAX_ALARM_LIMIT_CEILING).contains(&raw) {
                assert_eq!(result.unwrap().value(), raw);
            } else {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            }
        }

        #[test]
        fn min_severity_matches_is_inclusive_and_monotone(
            threshold in MIN_ALARM_SEVERITY..=MAX_ALARM_SEVERITY,
            candidate in MIN_ALARM_SEVERITY..=MAX_ALARM_SEVERITY,
        ) {
            let filter = MinSeverity::from_raw(threshold).unwrap();
            let sev = AlarmSeverity::new(candidate).unwrap();
            assert_eq!(filter.matches(sev), candidate >= threshold);
        }

        #[test]
        fn alarm_event_truncates_arbitrary_utf8_within_caps(
            event_id in "\\PC{0,200}",
            condition_name in "\\PC{0,200}",
            event_type in "\\PC{0,200}",
            message in "\\PC{0,700}",
        ) {
            let expected_truncated = event_id.len() > MAX_EVENT_ID_BYTES
                || condition_name.len() > MAX_CONDITION_NAME_BYTES
                || event_type.len() > MAX_EVENT_TYPE_BYTES
                || message.len() > MAX_ALARM_MESSAGE_BYTES;
            let input = AlarmEventInput {
                event_id: event_id.clone(),
                source_asset: test_asset(),
                condition_name: condition_name.clone(),
                event_type: event_type.clone(),
                message: message.clone(),
                severity: AlarmSeverity::new(500).unwrap(),
                time_utc_ms: 1_700_000_000_000,
                active: true,
                acked: false,
                confirmed: false,
            };
            let first = AlarmEvent::new(input.clone());
            let second = AlarmEvent::new(input);
            assert_eq!(first, second);
            assert_eq!(first.is_truncated(), expected_truncated);
            check_bounded_field(&event_id, first.event_id(), MAX_EVENT_ID_BYTES);
            check_bounded_field(&condition_name, first.condition_name(), MAX_CONDITION_NAME_BYTES);
            check_bounded_field(&event_type, first.event_type(), MAX_EVENT_TYPE_BYTES);
            check_bounded_field(&message, first.message(), MAX_ALARM_MESSAGE_BYTES);
        }

        #[test]
        fn active_alarm_enforces_active_flag(
            active in any::<bool>(),
            acked in any::<bool>(),
            confirmed in any::<bool>(),
            time_utc_ms in any::<u64>(),
        ) {
            let event = AlarmEvent::new(AlarmEventInput {
                event_id: "evt".to_owned(),
                source_asset: test_asset(),
                condition_name: "Cond".to_owned(),
                event_type: "Type".to_owned(),
                message: "msg".to_owned(),
                severity: AlarmSeverity::new(751).unwrap(),
                time_utc_ms,
                active,
                acked,
                confirmed,
            });
            let result = ActiveAlarm::try_new(event.clone());
            if active {
                let wrapped = result.unwrap();
                assert_eq!(wrapped.as_event(), &event);
                assert_eq!(wrapped.into_event(), event);
            } else {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            }
        }
    }
}
