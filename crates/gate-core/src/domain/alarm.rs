//! Pure domain value objects for bounded OT alarms and events.

use std::fmt;

use super::error::GateError;
use super::isa95::Isa95Path;

/// Minimum valid OPC UA alarm severity value.
pub const MIN_ALARM_SEVERITY: u16 = 1;

/// Maximum valid OPC UA alarm severity value.
pub const MAX_ALARM_SEVERITY: u16 = 1_000;

/// Global hard ceiling for the maximum number of alarms returned by a query.
pub const MAX_ALARM_LIMIT_CEILING: usize = 1_000;

/// Maximum UTF-8 byte length for an alarm event identifier, inclusive of any truncation marker.
pub const MAX_EVENT_ID_BYTES: usize = 128;

/// Maximum UTF-8 byte length for an alarm condition name, inclusive of any truncation marker.
pub const MAX_CONDITION_NAME_BYTES: usize = 128;

/// Maximum UTF-8 byte length for an alarm event type name, inclusive of any truncation marker.
pub const MAX_EVENT_TYPE_BYTES: usize = 128;

/// Maximum UTF-8 byte length for an alarm message, inclusive of any truncation marker.
pub const MAX_ALARM_MESSAGE_BYTES: usize = 512;

/// Deterministic ASCII suffix appended when an oversized alarm string is truncated.
pub const TRUNCATION_MARKER: &str = "...[truncated]";

/// Exhaustive ISA-18.2-style priority bands partitioning OPC UA severities `1..=1000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlarmSeverityBand {
    /// Low priority band (`1..=250`).
    Low,
    /// Medium priority band (`251..=500`).
    Medium,
    /// High priority band (`501..=750`).
    High,
    /// Critical priority band (`751..=1000`).
    Critical,
}

impl AlarmSeverityBand {
    /// Returns the canonical lowercase band name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Returns the lowest inclusive OPC UA severity value belonging to this band.
    #[must_use]
    pub const fn min_severity(self) -> u16 {
        match self {
            Self::Low => 1,
            Self::Medium => 251,
            Self::High => 501,
            Self::Critical => 751,
        }
    }
}

impl fmt::Display for AlarmSeverityBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated OPC UA alarm severity within `1..=1000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlarmSeverity(u16);

impl AlarmSeverity {
    /// Constructs an [`AlarmSeverity`] within `MIN_ALARM_SEVERITY..=MAX_ALARM_SEVERITY`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `value == 0` or `value > MAX_ALARM_SEVERITY`.
    pub fn new(value: u16) -> Result<Self, GateError> {
        if value < MIN_ALARM_SEVERITY {
            return Err(GateError::BoundsViolation {
                reason: format!("alarm severity must be at least {MIN_ALARM_SEVERITY}"),
            });
        }
        if value > MAX_ALARM_SEVERITY {
            return Err(GateError::BoundsViolation {
                reason: format!("alarm severity ({value}) exceeds maximum ({MAX_ALARM_SEVERITY})"),
            });
        }
        Ok(Self(value))
    }

    /// Returns the validated severity value in `1..=1000`.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Classifies this severity into its ISA-18.2-style priority band.
    #[must_use]
    pub const fn band(self) -> AlarmSeverityBand {
        if self.0 <= 250 {
            AlarmSeverityBand::Low
        } else if self.0 <= 500 {
            AlarmSeverityBand::Medium
        } else if self.0 <= 750 {
            AlarmSeverityBand::High
        } else {
            AlarmSeverityBand::Critical
        }
    }
}

impl fmt::Display for AlarmSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated upper bound on the number of alarms returned, within `1..=MAX_ALARM_LIMIT_CEILING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlarmLimit(usize);

impl AlarmLimit {
    /// Constructs an [`AlarmLimit`] within `1..=MAX_ALARM_LIMIT_CEILING`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `value == 0` or `value > MAX_ALARM_LIMIT_CEILING`.
    pub fn new(value: usize) -> Result<Self, GateError> {
        if value == 0 {
            return Err(GateError::BoundsViolation {
                reason: "alarm limit must be greater than 0".to_owned(),
            });
        }
        if value > MAX_ALARM_LIMIT_CEILING {
            return Err(GateError::BoundsViolation {
                reason: format!(
                    "alarm limit ({value}) exceeds ceiling ({MAX_ALARM_LIMIT_CEILING})"
                ),
            });
        }
        Ok(Self(value))
    }

    /// Returns the validated alarm query limit.
    #[must_use]
    pub const fn value(self) -> usize {
        self.0
    }
}

impl fmt::Display for AlarmLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Inclusive minimum severity filter for alarm queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MinSeverity(AlarmSeverity);

impl MinSeverity {
    /// Constructs a [`MinSeverity`] filter from a validated [`AlarmSeverity`].
    #[must_use]
    pub const fn new(severity: AlarmSeverity) -> Self {
        Self(severity)
    }

    /// Constructs a [`MinSeverity`] filter from a raw OPC UA severity value.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `value` is outside `1..=1000`.
    pub fn from_raw(value: u16) -> Result<Self, GateError> {
        Ok(Self(AlarmSeverity::new(value)?))
    }

    /// Constructs a [`MinSeverity`] filter matching an entire [`AlarmSeverityBand`] and above.
    #[must_use]
    pub const fn from_band(band: AlarmSeverityBand) -> Self {
        Self(AlarmSeverity(band.min_severity()))
    }

    /// Returns the threshold [`AlarmSeverity`].
    #[must_use]
    pub const fn value(self) -> AlarmSeverity {
        self.0
    }

    /// Returns `true` when `severity` meets or exceeds this threshold.
    #[must_use]
    pub const fn matches(self, severity: AlarmSeverity) -> bool {
        severity.value() >= self.0.value()
    }

    /// Returns `true` when `event.severity()` meets or exceeds this threshold.
    #[must_use]
    pub const fn matches_event(self, event: &AlarmEvent) -> bool {
        self.matches(event.severity())
    }
}

impl fmt::Display for MinSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, ">={}", self.0)
    }
}

/// Unbounded string fields and validated metadata used to construct an [`AlarmEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmEventInput {
    /// Raw event identifier before bounded UTF-8 truncation.
    pub event_id: String,
    /// Validated ISA-95 source asset path.
    pub source_asset: Isa95Path,
    /// Raw condition name before bounded UTF-8 truncation.
    pub condition_name: String,
    /// Raw event type name before bounded UTF-8 truncation.
    pub event_type: String,
    /// Raw operator-facing message before bounded UTF-8 truncation.
    pub message: String,
    /// Validated OPC UA alarm severity (`1..=1000`).
    pub severity: AlarmSeverity,
    /// Event timestamp in UTC epoch milliseconds.
    pub time_utc_ms: u64,
    /// Whether the alarm condition is currently active.
    pub active: bool,
    /// Whether the alarm condition has been acknowledged.
    pub acked: bool,
    /// Whether the alarm condition has been confirmed.
    pub confirmed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AlarmConditionFlags {
    active: bool,
    acked: bool,
    confirmed: bool,
}

/// Validated OT alarm or event record with deterministically bounded UTF-8 string fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmEvent {
    event_id: String,
    source_asset: Isa95Path,
    condition_name: String,
    event_type: String,
    message: String,
    severity: AlarmSeverity,
    time_utc_ms: u64,
    flags: AlarmConditionFlags,
    truncated: bool,
}

impl AlarmEvent {
    /// Constructs an [`AlarmEvent`] from [`AlarmEventInput`], deterministically truncating any
    /// oversized string field on a UTF-8 character boundary with [`TRUNCATION_MARKER`].
    #[must_use]
    pub fn new(input: AlarmEventInput) -> Self {
        let (event_id, id_truncated) =
            truncate_utf8_with_marker(input.event_id, MAX_EVENT_ID_BYTES);
        let (condition_name, cond_truncated) =
            truncate_utf8_with_marker(input.condition_name, MAX_CONDITION_NAME_BYTES);
        let (event_type, type_truncated) =
            truncate_utf8_with_marker(input.event_type, MAX_EVENT_TYPE_BYTES);
        let (message, msg_truncated) =
            truncate_utf8_with_marker(input.message, MAX_ALARM_MESSAGE_BYTES);
        Self {
            event_id,
            source_asset: input.source_asset,
            condition_name,
            event_type,
            message,
            severity: input.severity,
            time_utc_ms: input.time_utc_ms,
            flags: AlarmConditionFlags {
                active: input.active,
                acked: input.acked,
                confirmed: input.confirmed,
            },
            truncated: id_truncated || cond_truncated || type_truncated || msg_truncated,
        }
    }

    /// Returns the bounded event identifier.
    #[must_use]
    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    /// Returns the validated ISA-95 source asset path.
    #[must_use]
    pub const fn source_asset(&self) -> &Isa95Path {
        &self.source_asset
    }

    /// Returns the bounded condition name.
    #[must_use]
    pub fn condition_name(&self) -> &str {
        &self.condition_name
    }

    /// Returns the bounded event type name.
    #[must_use]
    pub fn event_type(&self) -> &str {
        &self.event_type
    }

    /// Returns the bounded operator-facing message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Returns the validated OPC UA alarm severity.
    #[must_use]
    pub const fn severity(&self) -> AlarmSeverity {
        self.severity
    }

    /// Returns the event timestamp in UTC epoch milliseconds.
    #[must_use]
    pub const fn time_utc_ms(&self) -> u64 {
        self.time_utc_ms
    }

    /// Returns `true` when the alarm condition is active.
    #[must_use]
    pub const fn active(&self) -> bool {
        self.flags.active
    }

    /// Returns `true` when the alarm condition has been acknowledged.
    #[must_use]
    pub const fn acked(&self) -> bool {
        self.flags.acked
    }

    /// Returns `true` when the alarm condition has been confirmed.
    #[must_use]
    pub const fn confirmed(&self) -> bool {
        self.flags.confirmed
    }

    /// Returns `true` if any bounded string field was truncated during construction.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

/// Validated alarm record guaranteed to represent an active condition (`active == true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAlarm(AlarmEvent);

impl ActiveAlarm {
    /// Wraps an [`AlarmEvent`] as an [`ActiveAlarm`] if and only if `event.active()` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BoundsViolation`] if `event.active()` is `false`.
    pub fn try_new(event: AlarmEvent) -> Result<Self, GateError> {
        if !event.active() {
            return Err(GateError::BoundsViolation {
                reason: "active alarm requires event.active() == true".to_owned(),
            });
        }
        Ok(Self(event))
    }

    /// Borrows the underlying active [`AlarmEvent`].
    #[must_use]
    pub const fn as_event(&self) -> &AlarmEvent {
        &self.0
    }

    /// Consumes this wrapper and returns the underlying active [`AlarmEvent`].
    #[must_use]
    pub fn into_event(self) -> AlarmEvent {
        self.0
    }
}

fn truncate_utf8_with_marker(raw: String, max_bytes: usize) -> (String, bool) {
    if raw.len() <= max_bytes {
        return (raw, false);
    }
    let budget = max_bytes.saturating_sub(TRUNCATION_MARKER.len());
    let mut out = String::with_capacity(max_bytes);
    let mut used = 0_usize;
    for ch in raw.chars() {
        let ch_len = ch.len_utf8();
        match used.checked_add(ch_len) {
            Some(next) if next <= budget => {
                out.push(ch);
                used = next;
            }
            Some(_) | None => break,
        }
    }
    out.push_str(TRUNCATION_MARKER);
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveAlarm, AlarmEvent, AlarmEventInput, AlarmLimit, AlarmSeverity, AlarmSeverityBand,
        MAX_ALARM_LIMIT_CEILING, MAX_ALARM_MESSAGE_BYTES, MAX_ALARM_SEVERITY,
        MAX_CONDITION_NAME_BYTES, MAX_EVENT_ID_BYTES, MAX_EVENT_TYPE_BYTES, MIN_ALARM_SEVERITY,
        MinSeverity, TRUNCATION_MARKER,
    };
    use crate::domain::error::GateError;
    use crate::domain::isa95::Isa95Path;

    fn sample_input(active: bool) -> AlarmEventInput {
        AlarmEventInput {
            event_id: "evt-001".to_owned(),
            source_asset: Isa95Path::parse("acme/plant1/reactor2").unwrap(),
            condition_name: "HighTempAlarm".to_owned(),
            event_type: "ExclusiveLevelAlarmType".to_owned(),
            message: "Reactor temperature above limit".to_owned(),
            severity: AlarmSeverity::new(750).unwrap(),
            time_utc_ms: 1_700_000_000_123,
            active,
            acked: false,
            confirmed: true,
        }
    }

    #[test]
    fn alarm_severity_enforces_range_and_maps_bands() {
        assert_eq!(MIN_ALARM_SEVERITY, 1);
        assert_eq!(MAX_ALARM_SEVERITY, 1_000);
        for bad in [0, 1_001, 2_000, u16::MAX] {
            assert!(matches!(
                AlarmSeverity::new(bad),
                Err(GateError::BoundsViolation { .. })
            ));
        }

        let cases = [
            (1, AlarmSeverityBand::Low, "low"),
            (250, AlarmSeverityBand::Low, "low"),
            (251, AlarmSeverityBand::Medium, "medium"),
            (500, AlarmSeverityBand::Medium, "medium"),
            (501, AlarmSeverityBand::High, "high"),
            (750, AlarmSeverityBand::High, "high"),
            (751, AlarmSeverityBand::Critical, "critical"),
            (1_000, AlarmSeverityBand::Critical, "critical"),
        ];
        for (raw, expected_band, expected_label) in cases {
            let sev = AlarmSeverity::new(raw).unwrap();
            assert_eq!(sev.value(), raw);
            assert_eq!(sev.to_string(), raw.to_string());
            assert_eq!(sev.band(), expected_band);
            assert_eq!(sev.band().as_str(), expected_label);
            assert_eq!(sev.band().to_string(), expected_label);
        }
    }

    #[test]
    fn alarm_limit_enforces_ceiling_bounds() {
        assert_eq!(MAX_ALARM_LIMIT_CEILING, 1_000);
        for bad in [0, MAX_ALARM_LIMIT_CEILING + 1, usize::MAX] {
            assert!(matches!(
                AlarmLimit::new(bad),
                Err(GateError::BoundsViolation { .. })
            ));
        }
        let one = AlarmLimit::new(1).unwrap();
        assert_eq!(one.value(), 1);
        assert_eq!(one.to_string(), "1");

        let max = AlarmLimit::new(MAX_ALARM_LIMIT_CEILING).unwrap();
        assert_eq!(max.value(), MAX_ALARM_LIMIT_CEILING);
        assert_eq!(max.to_string(), "1000");
    }

    #[test]
    fn min_severity_filters_inclusively() {
        assert!(matches!(
            MinSeverity::from_raw(0),
            Err(GateError::BoundsViolation { .. })
        ));
        assert!(matches!(
            MinSeverity::from_raw(1_001),
            Err(GateError::BoundsViolation { .. })
        ));

        let from_raw = MinSeverity::from_raw(501).unwrap();
        assert_eq!(from_raw.value().value(), 501);
        assert_eq!(from_raw.to_string(), ">=501");

        assert_eq!(
            MinSeverity::from_band(AlarmSeverityBand::Low)
                .value()
                .value(),
            1
        );
        assert_eq!(
            MinSeverity::from_band(AlarmSeverityBand::Medium)
                .value()
                .value(),
            251
        );
        assert_eq!(
            MinSeverity::from_band(AlarmSeverityBand::High)
                .value()
                .value(),
            501
        );
        assert_eq!(
            MinSeverity::from_band(AlarmSeverityBand::Critical)
                .value()
                .value(),
            751
        );

        let threshold = MinSeverity::new(AlarmSeverity::new(500).unwrap());
        assert!(!threshold.matches(AlarmSeverity::new(499).unwrap()));
        assert!(threshold.matches(AlarmSeverity::new(500).unwrap()));
        assert!(threshold.matches(AlarmSeverity::new(501).unwrap()));

        let event = AlarmEvent::new(sample_input(true));
        assert!(threshold.matches_event(&event));
        let critical = MinSeverity::from_band(AlarmSeverityBand::Critical);
        assert!(!critical.matches_event(&event));
    }

    #[test]
    fn alarm_event_preserves_within_and_exact_cap_fields() {
        let mut input = sample_input(true);
        input.event_id = "e".repeat(MAX_EVENT_ID_BYTES);
        input.condition_name = "c".repeat(MAX_CONDITION_NAME_BYTES);
        input.event_type = "t".repeat(MAX_EVENT_TYPE_BYTES);
        input.message = "m".repeat(MAX_ALARM_MESSAGE_BYTES);
        let expected_asset = input.source_asset.clone();

        let event = AlarmEvent::new(input);
        assert_eq!(event.event_id().len(), MAX_EVENT_ID_BYTES);
        assert_eq!(event.condition_name().len(), MAX_CONDITION_NAME_BYTES);
        assert_eq!(event.event_type().len(), MAX_EVENT_TYPE_BYTES);
        assert_eq!(event.message().len(), MAX_ALARM_MESSAGE_BYTES);
        assert_eq!(event.source_asset(), &expected_asset);
        assert_eq!(event.severity().value(), 750);
        assert_eq!(event.time_utc_ms(), 1_700_000_000_123);
        assert!(event.active());
        assert!(!event.acked());
        assert!(event.confirmed());
        assert!(!event.is_truncated());

        let mut flipped_input = sample_input(false);
        flipped_input.acked = true;
        flipped_input.confirmed = false;
        let flipped = AlarmEvent::new(flipped_input);
        assert!(!flipped.active());
        assert!(flipped.acked());
        assert!(!flipped.confirmed());
    }

    #[test]
    fn alarm_event_truncates_each_oversized_field_with_marker() {
        let cases = [
            ("event_id", MAX_EVENT_ID_BYTES),
            ("condition_name", MAX_CONDITION_NAME_BYTES),
            ("event_type", MAX_EVENT_TYPE_BYTES),
            ("message", MAX_ALARM_MESSAGE_BYTES),
        ];
        for (field, cap) in cases {
            let mut input = sample_input(true);
            let oversized = "a".repeat(cap + 1);
            match field {
                "event_id" => input.event_id = oversized,
                "condition_name" => input.condition_name = oversized,
                "event_type" => input.event_type = oversized,
                "message" => input.message = oversized,
                _ => panic!("unexpected field name"),
            }
            let event = AlarmEvent::new(input.clone());
            let repeated = AlarmEvent::new(input);
            assert_eq!(event, repeated);
            assert!(event.is_truncated(), "expected truncated for {field}");
            let value = match field {
                "event_id" => event.event_id(),
                "condition_name" => event.condition_name(),
                "event_type" => event.event_type(),
                "message" => event.message(),
                _ => panic!("unexpected field name"),
            };
            assert!(value.len() <= cap, "{field} length {} > {cap}", value.len());
            assert!(value.ends_with(TRUNCATION_MARKER));
            assert_eq!(value.len(), cap);
        }
    }

    #[test]
    fn alarm_event_truncation_respects_multibyte_utf8_boundaries() {
        let samples = ["é", "中", "🔥"];
        for glyph in samples {
            let mut input = sample_input(true);
            let repeats = (MAX_ALARM_MESSAGE_BYTES / glyph.len()) + 5;
            input.message = glyph.repeat(repeats);
            let event = AlarmEvent::new(input);
            assert!(event.is_truncated());
            assert!(event.message().len() <= MAX_ALARM_MESSAGE_BYTES);
            assert!(event.message().ends_with(TRUNCATION_MARKER));
            let prefix = event.message().strip_suffix(TRUNCATION_MARKER).unwrap();
            assert!(prefix.chars().all(|ch| ch.to_string() == glyph));
            let budget = MAX_ALARM_MESSAGE_BYTES - TRUNCATION_MARKER.len();
            assert!(budget - prefix.len() < glyph.len());
        }
    }

    #[test]
    fn active_alarm_accepts_active_and_rejects_inactive_events() {
        let active_event = AlarmEvent::new(sample_input(true));
        let active = ActiveAlarm::try_new(active_event.clone()).unwrap();
        assert_eq!(active.as_event(), &active_event);
        assert_eq!(active.into_event(), active_event);

        let inactive_event = AlarmEvent::new(sample_input(false));
        assert!(matches!(
            ActiveAlarm::try_new(inactive_event),
            Err(GateError::BoundsViolation { .. })
        ));
    }
}
