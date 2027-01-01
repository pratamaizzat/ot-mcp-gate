//! Property-based integration tests for `ot_mcp_gate_core::domain::history`.

use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::history::{
    HistoryInterval, MAX_HISTORY_POINTS_CEILING, MaxPoints, TimeWindow,
};
use proptest::prelude::*;

#[cfg(test)]
mod tests {
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn time_window_new_accepts_strictly_increasing_bounds(
            start in any::<u64>(),
            end in any::<u64>(),
        ) {
            let result = TimeWindow::new(start, end);
            if start < end {
                let win = result.unwrap();
                assert_eq!(win.start_utc_ms(), start);
                assert_eq!(win.end_utc_ms(), end);
                let expected_span = end.saturating_sub(start);
                assert_eq!(win.span_ms(), expected_span);
                assert_eq!(win.span(), Duration::from_millis(expected_span));
                assert!(win.contains(start));
                assert!(!win.contains(end));
                if start > 0 {
                    assert!(!win.contains(start.saturating_sub(1)));
                }
                assert!(win.contains(end.saturating_sub(1)));
            } else {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            }
        }

        #[test]
        fn time_window_from_start_and_span_rejects_zero_and_overflow(
            start in any::<u64>(),
            span_ms in any::<u64>(),
        ) {
            let result = TimeWindow::from_start_and_span(start, span_ms);
            match start.checked_add(span_ms) {
                Some(end) if span_ms > 0 => {
                    let win = result.unwrap();
                    assert_eq!(win.start_utc_ms(), start);
                    assert_eq!(win.end_utc_ms(), end);
                    assert_eq!(win.span_ms(), span_ms);
                    assert_eq!(win.span(), Duration::from_millis(span_ms));
                    assert_eq!(TimeWindow::new(start, end), Ok(win));
                }
                Some(_) | None => {
                    assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
                }
            }
        }

        #[test]
        fn time_window_contains_matches_half_open_interval(
            a in any::<u64>(),
            b in any::<u64>(),
            probe in any::<u64>(),
        ) {
            prop_assume!(a != b);
            let (start, end) = if a < b { (a, b) } else { (b, a) };
            let win = TimeWindow::new(start, end).unwrap();
            let expected = probe >= start && probe < end;
            assert_eq!(win.contains(probe), expected);
        }

        #[test]
        fn history_interval_matches_nonzero_invariant(millis in any::<u64>()) {
            let result = HistoryInterval::from_millis(millis);
            if millis == 0 {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            } else {
                let interval = result.unwrap();
                assert_eq!(interval.as_millis(), millis);
                assert_eq!(interval.as_duration(), Duration::from_millis(millis));
            }
        }

        #[test]
        fn max_points_matches_ceiling_invariant(value in any::<usize>()) {
            let result = MaxPoints::new(value);
            if (1..=MAX_HISTORY_POINTS_CEILING).contains(&value) {
                assert_eq!(result.unwrap().value(), value);
            } else {
                assert!(matches!(result, Err(GateError::BoundsViolation { .. })));
            }
        }
    }
}
