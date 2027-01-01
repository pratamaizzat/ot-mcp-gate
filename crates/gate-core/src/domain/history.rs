//! Pure domain value objects for bounded historical time-series queries and results.

use std::fmt;
use std::time::Duration;

use super::error::GateError;
use super::tag::TagValue;

/// Global hard ceiling for the maximum number of points requested from a historian.
pub const MAX_HISTORY_POINTS_CEILING: usize = 5_000;

/// Validated half-open UTC epoch millisecond time window `[start_utc_ms, end_utc_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeWindow {
    start_utc_ms: u64,
    end_utc_ms: u64,
}

impl TimeWindow {
    /// Constructs a [`TimeWindow`] from inclusive start and exclusive end UTC epoch milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `end_utc_ms <= start_utc_ms`.
    pub fn new(start_utc_ms: u64, end_utc_ms: u64) -> Result<Self, GateError> {
        match end_utc_ms.checked_sub(start_utc_ms) {
            None => Err(GateError::BoundsViolation {
                reason: format!("time window end ({end_utc_ms}) precedes start ({start_utc_ms})"),
            }),
            Some(0) => Err(GateError::BoundsViolation {
                reason: format!("time window must be non-empty (start == end == {start_utc_ms})"),
            }),
            Some(_) => Ok(Self {
                start_utc_ms,
                end_utc_ms,
            }),
        }
    }

    /// Constructs a [`TimeWindow`] from an inclusive start timestamp and positive span in milliseconds.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `span_ms == 0` or `start_utc_ms + span_ms` overflows `u64`.
    pub fn from_start_and_span(start_utc_ms: u64, span_ms: u64) -> Result<Self, GateError> {
        if span_ms == 0 {
            return Err(GateError::BoundsViolation {
                reason: "time window span must be greater than 0 ms".to_owned(),
            });
        }
        let end_utc_ms =
            start_utc_ms
                .checked_add(span_ms)
                .ok_or_else(|| GateError::BoundsViolation {
                    reason: format!(
                        "time window end overflows u64 (start={start_utc_ms}, span_ms={span_ms})"
                    ),
                })?;
        Ok(Self {
            start_utc_ms,
            end_utc_ms,
        })
    }

    /// Returns the inclusive window start timestamp in UTC epoch milliseconds.
    #[must_use]
    pub const fn start_utc_ms(self) -> u64 {
        self.start_utc_ms
    }

    /// Returns the exclusive window end timestamp in UTC epoch milliseconds.
    #[must_use]
    pub const fn end_utc_ms(self) -> u64 {
        self.end_utc_ms
    }

    /// Returns the positive window width in milliseconds.
    #[must_use]
    pub const fn span_ms(self) -> u64 {
        self.end_utc_ms.saturating_sub(self.start_utc_ms)
    }

    /// Returns the positive window width as a [`Duration`].
    #[must_use]
    pub const fn span(self) -> Duration {
        Duration::from_millis(self.span_ms())
    }

    /// Returns `true` when `timestamp_utc_ms` lies inside the half-open window `[start, end)`.
    #[must_use]
    pub const fn contains(self, timestamp_utc_ms: u64) -> bool {
        timestamp_utc_ms >= self.start_utc_ms && timestamp_utc_ms < self.end_utc_ms
    }
}

impl fmt::Display for TimeWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}, {})", self.start_utc_ms, self.end_utc_ms)
    }
}

/// Validated non-zero millisecond bucket width for historical aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HistoryInterval(u64);

impl HistoryInterval {
    /// Constructs a [`HistoryInterval`] from a non-zero millisecond duration.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `millis == 0`.
    pub fn from_millis(millis: u64) -> Result<Self, GateError> {
        if millis == 0 {
            return Err(GateError::BoundsViolation {
                reason: "history interval must be greater than 0 ms".to_owned(),
            });
        }
        Ok(Self(millis))
    }

    /// Returns the bucket width in milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Returns the bucket width as a [`Duration`].
    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_millis(self.as_millis())
    }
}

impl fmt::Display for HistoryInterval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.0)
    }
}

/// Exhaustive set of supported historical aggregation functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryAggregate {
    /// Arithmetic mean of samples in the bucket.
    Average,
    /// Minimum sample value in the bucket.
    Minimum,
    /// Maximum sample value in the bucket.
    Maximum,
    /// Number of samples in the bucket.
    Count,
    /// Standard deviation of samples in the bucket.
    StandardDeviation,
}

impl HistoryAggregate {
    /// Returns the canonical lowercase aggregate name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Average => "average",
            Self::Minimum => "minimum",
            Self::Maximum => "maximum",
            Self::Count => "count",
            Self::StandardDeviation => "standard_deviation",
        }
    }
}

impl fmt::Display for HistoryAggregate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated upper bound on the number of history points returned, within `1..=MAX_HISTORY_POINTS_CEILING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaxPoints(usize);

impl MaxPoints {
    /// Constructs a [`MaxPoints`] limit within `1..=MAX_HISTORY_POINTS_CEILING`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `value == 0` or `value > MAX_HISTORY_POINTS_CEILING`.
    pub fn new(value: usize) -> Result<Self, GateError> {
        if value == 0 {
            return Err(GateError::BoundsViolation {
                reason: "max_points must be greater than 0".to_owned(),
            });
        }
        if value > MAX_HISTORY_POINTS_CEILING {
            return Err(GateError::BoundsViolation {
                reason: format!(
                    "max_points ({value}) exceeds ceiling ({MAX_HISTORY_POINTS_CEILING})"
                ),
            });
        }
        Ok(Self(value))
    }

    /// Returns the validated point limit.
    #[must_use]
    pub const fn value(self) -> usize {
        self.0
    }
}

impl fmt::Display for MaxPoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Exhaustive quality indicator reported for historical samples and aggregate buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryQuality {
    /// Sample quality is valid and trustworthy.
    Good,
    /// Sample quality is degraded, substituted, or uncertain.
    Uncertain,
    /// Sample quality is invalid or failed acquisition.
    Bad,
}

impl HistoryQuality {
    /// Returns the canonical lowercase quality label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Uncertain => "uncertain",
            Self::Bad => "bad",
        }
    }
}

impl fmt::Display for HistoryQuality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single timestamped historical tag reading with explicit quality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistorySample {
    /// Sample UTC epoch timestamp in milliseconds.
    pub timestamp_utc_ms: u64,
    /// Strongly typed tag value.
    pub value: TagValue,
    /// Quality indicator reported for this sample.
    pub quality: HistoryQuality,
}

/// Sequence of historical samples returned by a historian query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistorySeries {
    /// Ordered or raw samples returned for the query.
    pub samples: Vec<HistorySample>,
    /// `true` if additional samples existed beyond the enforced point limit.
    pub truncated: bool,
}

/// Single aggregated bucket returned by a historian aggregate query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateBucket {
    /// Time window covered by this bucket.
    pub window: TimeWindow,
    /// Aggregation function applied to samples in this bucket.
    pub aggregate: HistoryAggregate,
    /// Computed aggregate value.
    pub value: TagValue,
    /// Total number of source samples represented by this bucket.
    pub sample_count: u64,
    /// Aggregate quality indicator for this bucket.
    pub quality: HistoryQuality,
    /// `true` if the aggregate response or underlying bucket was truncated.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        AggregateBucket, HistoryAggregate, HistoryInterval, HistoryQuality, HistorySample,
        HistorySeries, MAX_HISTORY_POINTS_CEILING, MaxPoints, TimeWindow,
    };
    use crate::domain::error::GateError;
    use crate::domain::tag::TagValue;

    #[test]
    fn time_window_accepts_valid_ranges_and_computes_span_and_contains() {
        let win = TimeWindow::new(1_000, 1_500).unwrap();
        assert_eq!(win.start_utc_ms(), 1_000);
        assert_eq!(win.end_utc_ms(), 1_500);
        assert_eq!(win.span_ms(), 500);
        assert_eq!(win.span(), Duration::from_millis(500));
        assert_eq!(win.to_string(), "[1000, 1500)");
        assert!(!win.contains(999));
        assert!(win.contains(1_000));
        assert!(win.contains(1_499));
        assert!(!win.contains(1_500));

        let min_span = TimeWindow::from_start_and_span(u64::MAX - 1, 1).unwrap();
        assert_eq!(min_span.start_utc_ms(), u64::MAX - 1);
        assert_eq!(min_span.end_utc_ms(), u64::MAX);
        assert_eq!(min_span.span_ms(), 1);
        assert_eq!(min_span.span(), Duration::from_millis(1));
        assert!(min_span.contains(u64::MAX - 1));
        assert!(!min_span.contains(u64::MAX));
    }

    #[test]
    fn time_window_rejects_zero_inverted_and_overflowing_bounds() {
        for (start, end) in [(0, 0), (1_000, 1_000), (1_000, 999), (u64::MAX, 0)] {
            assert!(matches!(
                TimeWindow::new(start, end),
                Err(GateError::BoundsViolation { .. })
            ));
        }

        for (start, span) in [
            (0, 0),
            (1_000, 0),
            (u64::MAX, 1),
            (u64::MAX - 5, 6),
            (1, u64::MAX),
        ] {
            assert!(matches!(
                TimeWindow::from_start_and_span(start, span),
                Err(GateError::BoundsViolation { .. })
            ));
        }
    }

    #[test]
    fn history_interval_rejects_zero_and_preserves_nonzero() {
        assert!(matches!(
            HistoryInterval::from_millis(0),
            Err(GateError::BoundsViolation { .. })
        ));
        let one = HistoryInterval::from_millis(1).unwrap();
        assert_eq!(one.as_millis(), 1);
        assert_eq!(one.as_duration(), Duration::from_millis(1));
        assert_eq!(one.to_string(), "1ms");

        let max = HistoryInterval::from_millis(u64::MAX).unwrap();
        assert_eq!(max.as_millis(), u64::MAX);
        assert_eq!(max.as_duration(), Duration::from_millis(u64::MAX));
        assert_eq!(max.to_string(), format!("{}ms", u64::MAX));
    }

    #[test]
    fn max_points_enforces_ceiling_bounds() {
        assert_eq!(MAX_HISTORY_POINTS_CEILING, 5_000);
        for bad in [0, MAX_HISTORY_POINTS_CEILING + 1, usize::MAX] {
            assert!(matches!(
                MaxPoints::new(bad),
                Err(GateError::BoundsViolation { .. })
            ));
        }
        let one = MaxPoints::new(1).unwrap();
        assert_eq!(one.value(), 1);
        assert_eq!(one.to_string(), "1");

        let ceiling = MaxPoints::new(MAX_HISTORY_POINTS_CEILING).unwrap();
        assert_eq!(ceiling.value(), MAX_HISTORY_POINTS_CEILING);
        assert_eq!(ceiling.to_string(), "5000");
    }

    #[test]
    fn aggregate_and_quality_labels_are_exhaustive() {
        let aggregates = [
            (HistoryAggregate::Average, "average"),
            (HistoryAggregate::Minimum, "minimum"),
            (HistoryAggregate::Maximum, "maximum"),
            (HistoryAggregate::Count, "count"),
            (HistoryAggregate::StandardDeviation, "standard_deviation"),
        ];
        for (variant, expected) in aggregates {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
        }

        let qualities = [
            (HistoryQuality::Good, "good"),
            (HistoryQuality::Uncertain, "uncertain"),
            (HistoryQuality::Bad, "bad"),
        ];
        for (variant, expected) in qualities {
            assert_eq!(variant.as_str(), expected);
            assert_eq!(variant.to_string(), expected);
        }
    }

    #[test]
    fn result_structs_preserve_fields_and_truncated_flag() {
        let sample = HistorySample {
            timestamp_utc_ms: 1_050,
            value: TagValue::float64(21.5).unwrap(),
            quality: HistoryQuality::Good,
        };
        let series = HistorySeries {
            samples: vec![sample.clone()],
            truncated: true,
        };
        assert_eq!(series.samples, vec![sample]);
        assert!(series.truncated);

        let window = TimeWindow::new(1_000, 2_000).unwrap();
        let bucket = AggregateBucket {
            window,
            aggregate: HistoryAggregate::Average,
            value: TagValue::float64(22.0).unwrap(),
            sample_count: 10,
            quality: HistoryQuality::Uncertain,
            truncated: false,
        };
        assert_eq!(bucket.window, window);
        assert_eq!(bucket.aggregate, HistoryAggregate::Average);
        assert_eq!(bucket.value, TagValue::float64(22.0).unwrap());
        assert_eq!(bucket.sample_count, 10);
        assert_eq!(bucket.quality, HistoryQuality::Uncertain);
        assert!(!bucket.truncated);
    }
}
