//! Fail-closed allowlist policy model and summary projections.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use super::alarm::{AlarmLimit, MinSeverity};
use super::circuit_breaker::{BreakerState, BreakerStatusSnapshot};
use super::error::GateError;
use super::history::{HistoryAggregate, HistoryInterval, MaxPoints};
use super::isa95::{Isa95Path, Isa95Prefix};
use super::tag::{DataType, TagName, ValueBounds};

/// Default per-asset circuit breaker consecutive failure threshold.
pub const DEFAULT_FAILURE_THRESHOLD: u32 = 3;

/// Default per-asset circuit breaker cooldown duration.
pub const DEFAULT_COOLDOWN_DURATION: Duration = Duration::from_secs(30);

/// Default maximum batch size for `read_tags` requests.
pub const DEFAULT_MAX_READ_BATCH_SIZE: usize = 64;

/// Global operational mode acting as a master kill-switch for writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PolicyMode {
    /// Fail-closed default: all write/setpoint operations are denied globally.
    #[default]
    ReadOnly,
    /// Writes are permitted strictly when allowlisted and approved via HITL.
    HitlWrites,
}

impl PolicyMode {
    /// Parses a policy mode string strictly, rejecting unknown modes.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] for any unrecognized mode string.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        match raw {
            "read_only" => Ok(Self::ReadOnly),
            "hitl_writes" => Ok(Self::HitlWrites),
            other => Err(GateError::PolicyInvalid {
                reason: format!("unknown default_mode `{other}`"),
            }),
        }
    }

    /// Returns the canonical lowercase mode string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::HitlWrites => "hitl_writes",
        }
    }
}

impl fmt::Display for PolicyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported industrial protocol URI schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtocolScheme {
    /// Built-in deterministic plant simulator (`sim://`).
    Sim,
    /// Modbus TCP (`modbus://`).
    Modbus,
    /// Modbus/TCP Security over TLS (`modbuss://` or `modbus+tls://`).
    Modbuss,
    /// Plain MQTT UNS (`mqtt://`).
    Mqtt,
    /// TLS-encrypted MQTT UNS (`mqtts://`).
    Mqtts,
    /// OPC-UA binary TCP (`opc.tcp://` or legacy `opcua://`).
    Opcua,
}

impl ProtocolScheme {
    /// Parses a protocol scheme string strictly.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnsupportedProtocol`] for any unrecognized scheme.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        match raw {
            "sim" => Ok(Self::Sim),
            "modbus" => Ok(Self::Modbus),
            "modbuss" | "modbus+tls" => Ok(Self::Modbuss),
            "mqtt" => Ok(Self::Mqtt),
            "mqtts" => Ok(Self::Mqtts),
            "opcua" | "opc.tcp" => Ok(Self::Opcua),
            other => Err(GateError::UnsupportedProtocol {
                scheme: other.to_owned(),
            }),
        }
    }

    /// Returns the canonical lowercase URI scheme name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sim => "sim",
            Self::Modbus => "modbus",
            Self::Modbuss => "modbuss",
            Self::Mqtt => "mqtt",
            Self::Mqtts => "mqtts",
            Self::Opcua => "opcua",
        }
    }
}

impl fmt::Display for ProtocolScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validated OT connector endpoint URI with a supported protocol scheme.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EndpointUri {
    raw: String,
    scheme: ProtocolScheme,
}

impl EndpointUri {
    /// Parses and validates an OT connector endpoint URI.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidEndpointUri`] for malformed or empty URIs,
    /// or [`GateError::UnsupportedProtocol`] for unknown URI schemes.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        let Some((scheme_str, rest)) = raw.split_once("://") else {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{raw}` is missing `://` scheme delimiter"),
            });
        };
        if rest.is_empty() || rest.trim() != rest || rest.chars().any(char::is_control) {
            return Err(GateError::InvalidEndpointUri {
                reason: format!("endpoint `{raw}` has an empty or malformed target"),
            });
        }
        let scheme = ProtocolScheme::parse(scheme_str)?;
        Ok(Self {
            raw: raw.to_owned(),
            scheme,
        })
    }

    /// Returns the full URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the validated [`ProtocolScheme`].
    #[must_use]
    pub const fn scheme(&self) -> ProtocolScheme {
        self.scheme
    }
}

impl fmt::Display for EndpointUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-tag access mode declared in policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagAccess {
    /// Read-only tag access.
    Read,
    /// Writable/setpoint tag access (requires [`ApprovalMode::HitlRequired`]).
    Write,
}

/// Approval requirement declared on a tag policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalMode {
    /// No operator approval required (valid only for [`TagAccess::Read`]).
    None,
    /// Mandatory Human-in-the-Loop approval before every OT write.
    HitlRequired,
}

/// Policy configuration for a single allowlisted tag.
#[derive(Debug, Clone, PartialEq)]
pub struct TagPolicy {
    /// Tag identifier exposed to MCP clients.
    pub name: TagName,
    /// Underlying protocol-specific node, register, or topic address.
    pub node: String,
    /// Expected strong value type.
    pub data_type: DataType,
    /// Permitted access mode (`read` or `write`).
    pub access: TagAccess,
    /// Required approval mode (must be `HitlRequired` when `access == Write`).
    pub approval: ApprovalMode,
    /// Optional engineering units label for operator display.
    pub units: Option<String>,
    /// Optional value constraints enforced prior to HITL enqueue.
    pub bounds: ValueBounds,
    /// Explicit opt-in to historian queries (`false` means history is denied).
    pub history: bool,
}

impl TagPolicy {
    /// Validates all fail-closed invariants on this tag policy.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if `node` is empty, `access` is
    /// [`TagAccess::Write`] without [`ApprovalMode::HitlRequired`], or `bounds`
    /// is invalid for `data_type`.
    pub fn validate(&self) -> Result<(), GateError> {
        if self.node.trim().is_empty() {
            return Err(GateError::PolicyInvalid {
                reason: format!("tag `{}` has an empty node address", self.name),
            });
        }
        if self.access == TagAccess::Write && self.approval != ApprovalMode::HitlRequired {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "writable tag `{}` must declare approval: hitl_required",
                    self.name
                ),
            });
        }
        self.bounds.validate_for(self.data_type)
    }

    /// Produces a read-only summary projection for `list_tags`.
    #[must_use]
    pub fn summary(&self) -> TagSummary {
        TagSummary {
            name: self.name.clone(),
            node: self.node.clone(),
            data_type: self.data_type,
            access: self.access,
            approval: self.approval,
            units: self.units.clone(),
            bounds: self.bounds.clone(),
        }
    }
}

/// Validated logical connection profile identifier referenced by an [`AssetPolicy`].
///
/// Identifiers must be `1..=64` lowercase ASCII characters (`a-z`, `0-9`, `-`, `_`)
/// starting and ending with an ASCII alphanumeric character.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConnectionProfileName(String);

impl ConnectionProfileName {
    /// Parses and validates a connection profile identifier strictly.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when the identifier is empty,
    /// exceeds 64 bytes, or contains invalid characters.
    pub fn parse(raw: &str) -> Result<Self, GateError> {
        const MAX_LEN: usize = 64;
        if raw.is_empty() || raw.len() > MAX_LEN {
            return Err(GateError::PolicyInvalid {
                reason: format!("connection_profile `{raw}` must be 1..={MAX_LEN} ASCII bytes"),
            });
        }
        let bytes = raw.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        let valid_inner = |b: u8| valid_edge(b) || b == b'-' || b == b'_';
        if !bytes.first().copied().is_some_and(valid_edge)
            || !bytes.last().copied().is_some_and(valid_edge)
            || !bytes.iter().copied().all(valid_inner)
        {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "connection_profile `{raw}` must use lowercase [a-z0-9_-] and start/end with [a-z0-9]"
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated profile name slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ConnectionProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fail-closed outbound transport security reference declared on an [`AssetPolicy`].
///
/// Secrets and certificate paths are intentionally absent from this policy model so
/// operator-editable policy YAML remains free of credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetConnectionPolicy {
    /// Logical host-side connection profile name resolved by the composition root.
    pub profile: Option<ConnectionProfileName>,
    /// Explicit acknowledgment required when permitting unprofiled plaintext OT protocols.
    pub allow_insecure_plaintext: bool,
}

impl AssetConnectionPolicy {
    /// Constructs a connection policy referencing a host-side connection profile.
    #[must_use]
    pub const fn profile(name: ConnectionProfileName) -> Self {
        Self {
            profile: Some(name),
            allow_insecure_plaintext: false,
        }
    }

    /// Constructs a connection policy explicitly opting into unprofiled plaintext transport.
    #[must_use]
    pub const fn insecure_plaintext() -> Self {
        Self {
            profile: None,
            allow_insecure_plaintext: true,
        }
    }
}

/// Opt-in guardrails for read-only historian queries against an [`AssetPolicy`].
///
/// The historian endpoint is independent of the live PLC endpoint. Point limits above
/// [`crate::domain::history::MAX_HISTORY_POINTS_CEILING`] are unrepresentable in [`MaxPoints`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryPolicy {
    /// Validated historian endpoint URI.
    pub endpoint: EndpointUri,
    /// Outbound connection security profile reference or explicit plaintext opt-in.
    pub connection: AssetConnectionPolicy,
    /// Longest permitted query window (at least `min_interval`).
    pub max_window: Duration,
    /// Smallest permitted aggregation bucket width.
    pub min_interval: HistoryInterval,
    /// Maximum number of points permitted per query.
    pub max_points: MaxPoints,
    /// Permitted aggregate functions (empty denies every aggregate).
    pub allowed_aggregates: BTreeSet<HistoryAggregate>,
    /// Maximum number of tags permitted per query (`1..=max_points`).
    pub max_tags_per_query: usize,
}

impl HistoryPolicy {
    fn validate(&self, subject: &str) -> Result<(), GateError> {
        validate_query_endpoint(subject, &self.endpoint, &self.connection)?;
        if self.max_window < self.min_interval.as_duration() {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "{subject} max_window must be at least min_interval ({})",
                    self.min_interval
                ),
            });
        }
        if self.max_tags_per_query == 0 || self.max_tags_per_query > self.max_points.value() {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "{subject} max_tags_per_query must be within 1..={} (max_points)",
                    self.max_points
                ),
            });
        }
        Ok(())
    }
}

/// Opt-in guardrails for read-only alarm and event queries against an [`AssetPolicy`].
///
/// The alarm endpoint is independent of the live PLC endpoint. Event limits above
/// [`crate::domain::alarm::MAX_ALARM_LIMIT_CEILING`] are unrepresentable in [`AlarmLimit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmPolicy {
    /// Validated alarm server endpoint URI.
    pub endpoint: EndpointUri,
    /// Outbound connection security profile reference or explicit plaintext opt-in.
    pub connection: AssetConnectionPolicy,
    /// Protocol-specific notifier node that emits this asset's events.
    pub source_node: String,
    /// Longest permitted alarm history window.
    pub max_window: Duration,
    /// Maximum number of events permitted per query.
    pub max_events: AlarmLimit,
    /// Lowest severity that may be queried.
    pub min_severity: MinSeverity,
}

impl AlarmPolicy {
    fn validate(&self, subject: &str) -> Result<(), GateError> {
        validate_query_endpoint(subject, &self.endpoint, &self.connection)?;
        if self.source_node.trim().is_empty() {
            return Err(GateError::PolicyInvalid {
                reason: format!("{subject} source_node must not be empty"),
            });
        }
        if self.max_window.is_zero() {
            return Err(GateError::PolicyInvalid {
                reason: format!("{subject} max_window must be non-zero"),
            });
        }
        Ok(())
    }
}

/// Policy configuration for a single allowlisted ISA-95 asset.
#[derive(Debug, Clone, PartialEq)]
pub struct AssetPolicy {
    /// Canonical ISA-95 path uniquely identifying this asset.
    pub path: Isa95Path,
    /// Validated OT connector endpoint URI.
    pub endpoint: EndpointUri,
    /// Outbound connection security profile reference or explicit plaintext opt-in.
    pub connection: AssetConnectionPolicy,
    /// Maximum steady-state PLC poll rate per second (must be `> 0`).
    pub max_polls_per_second: u32,
    /// Token-bucket burst capacity (defaults to `max_polls_per_second.max(1)`).
    pub burst: u32,
    /// Consecutive connector failures required to trip the breaker (`> 0`).
    pub failure_threshold: u32,
    /// Cooldown duration before allowing a `HalfOpen` probe (must be non-zero).
    pub cooldown_duration: Duration,
    /// Read coalescing/caching window in milliseconds (`0` disables coalescing).
    pub coalesce_window_ms: u64,
    /// Deterministic allowlist map of tags belonging to this asset.
    pub tags: BTreeMap<TagName, TagPolicy>,
    /// Historian query guardrails (`None` means history is denied).
    pub history: Option<HistoryPolicy>,
    /// Alarm query guardrails (`None` means alarms are denied).
    pub alarms: Option<AlarmPolicy>,
}

impl AssetPolicy {
    /// Builds a validated [`AssetPolicy`] from a list of tags, rejecting duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] on duplicate tag names or invalid
    /// asset/tag parameters.
    pub fn from_tags(
        path: Isa95Path,
        endpoint: EndpointUri,
        max_polls_per_second: u32,
        burst: Option<u32>,
        coalesce_window_ms: u64,
        tag_list: Vec<TagPolicy>,
    ) -> Result<Self, GateError> {
        Self::from_tags_with_connection(
            path,
            endpoint,
            AssetConnectionPolicy::default(),
            max_polls_per_second,
            burst,
            coalesce_window_ms,
            tag_list,
        )
    }

    /// Builds a validated [`AssetPolicy`] with explicit [`AssetConnectionPolicy`] settings.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] on duplicate tag names or invalid
    /// asset, connection, or tag parameters.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors from_tags with explicit AssetConnectionPolicy without duplicating validation"
    )]
    pub fn from_tags_with_connection(
        path: Isa95Path,
        endpoint: EndpointUri,
        connection: AssetConnectionPolicy,
        max_polls_per_second: u32,
        burst: Option<u32>,
        coalesce_window_ms: u64,
        tag_list: Vec<TagPolicy>,
    ) -> Result<Self, GateError> {
        let mut tags = BTreeMap::new();
        for tag in tag_list {
            tag.validate()?;
            if tags.contains_key(&tag.name) {
                return Err(GateError::PolicyInvalid {
                    reason: format!("duplicate tag `{}` on asset `{path}`", tag.name),
                });
            }
            drop(tags.insert(tag.name.clone(), tag));
        }
        let policy = Self {
            path,
            endpoint,
            connection,
            max_polls_per_second,
            burst: burst.unwrap_or_else(|| max_polls_per_second.max(1)),
            failure_threshold: DEFAULT_FAILURE_THRESHOLD,
            cooldown_duration: DEFAULT_COOLDOWN_DURATION,
            coalesce_window_ms,
            tags,
            history: None,
            alarms: None,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates rate-limit, breaker, history, alarm, and tag invariants for this asset.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if any constraint fails.
    pub fn validate(&self) -> Result<(), GateError> {
        if self.max_polls_per_second == 0 {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "asset `{}` max_polls_per_second must be greater than 0",
                    self.path
                ),
            });
        }
        if self.burst == 0 {
            return Err(GateError::PolicyInvalid {
                reason: format!("asset `{}` burst must be greater than 0", self.path),
            });
        }
        if self.failure_threshold == 0 {
            return Err(GateError::PolicyInvalid {
                reason: format!(
                    "asset `{}` failure_threshold must be greater than 0",
                    self.path
                ),
            });
        }
        if self.cooldown_duration.is_zero() {
            return Err(GateError::PolicyInvalid {
                reason: format!("asset `{}` cooldown_duration must be non-zero", self.path),
            });
        }
        validate_connection(
            &format!("asset `{}`", self.path),
            &self.endpoint,
            &self.connection,
        )?;
        if let Some(history) = &self.history {
            history.validate(&format!("asset `{}` history", self.path))?;
        }
        if let Some(alarms) = &self.alarms {
            alarms.validate(&format!("asset `{}` alarms", self.path))?;
        }
        for tag in self.tags.values() {
            tag.validate()?;
        }
        Ok(())
    }

    /// Returns counts of read-only and writable tags on this asset.
    #[must_use]
    pub fn access_counts(&self) -> (usize, usize) {
        let mut read_only = 0_usize;
        let mut writable = 0_usize;
        for tag in self.tags.values() {
            match tag.access {
                TagAccess::Read => read_only = read_only.saturating_add(1),
                TagAccess::Write => writable = writable.saturating_add(1),
            }
        }
        (read_only, writable)
    }
}

fn validate_connection(
    subject: &str,
    endpoint: &EndpointUri,
    connection: &AssetConnectionPolicy,
) -> Result<(), GateError> {
    match endpoint.scheme() {
        ProtocolScheme::Sim => {
            if connection.profile.is_some() {
                return Err(GateError::PolicyInvalid {
                    reason: format!("sim:// {subject} must not declare connection_profile"),
                });
            }
        }
        ProtocolScheme::Opcua | ProtocolScheme::Mqtt | ProtocolScheme::Modbus => {
            if connection.profile.is_none() && !connection.allow_insecure_plaintext {
                return Err(GateError::PolicyInvalid {
                    reason: format!(
                        "{subject} ({endpoint}) requires connection_profile or explicit allow_insecure_plaintext: true"
                    ),
                });
            }
            if connection.profile.is_some() && connection.allow_insecure_plaintext {
                return Err(GateError::PolicyInvalid {
                    reason: format!(
                        "{subject} cannot combine connection_profile with allow_insecure_plaintext: true"
                    ),
                });
            }
        }
        ProtocolScheme::Mqtts | ProtocolScheme::Modbuss => {
            if connection.profile.is_none() {
                return Err(GateError::PolicyInvalid {
                    reason: format!("TLS {subject} ({endpoint}) requires connection_profile"),
                });
            }
            if connection.allow_insecure_plaintext {
                return Err(GateError::PolicyInvalid {
                    reason: format!(
                        "TLS {subject} ({endpoint}) must not set allow_insecure_plaintext: true"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn validate_query_endpoint(
    subject: &str,
    endpoint: &EndpointUri,
    connection: &AssetConnectionPolicy,
) -> Result<(), GateError> {
    match endpoint.scheme() {
        ProtocolScheme::Sim | ProtocolScheme::Opcua => {
            validate_connection(subject, endpoint, connection)
        }
        scheme @ (ProtocolScheme::Modbus
        | ProtocolScheme::Modbuss
        | ProtocolScheme::Mqtt
        | ProtocolScheme::Mqtts) => Err(GateError::PolicyInvalid {
            reason: format!("{subject} endpoint scheme `{scheme}` is not supported"),
        }),
    }
}

/// Complete fail-closed ISA-95 allowlist policy.
///
/// Defaults to [`PolicyMode::ReadOnly`] and `max_read_batch_size = 64`.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    /// Global mode acting as the master write kill-switch.
    pub default_mode: PolicyMode,
    /// Maximum number of tags permitted in a single `read_tags` call.
    pub max_read_batch_size: usize,
    /// Deterministic allowlist map of ISA-95 assets.
    pub assets: BTreeMap<Isa95Path, AssetPolicy>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            default_mode: PolicyMode::ReadOnly,
            max_read_batch_size: DEFAULT_MAX_READ_BATCH_SIZE,
            assets: BTreeMap::new(),
        }
    }
}

impl Policy {
    /// Constructs a validated [`Policy`] from a list of assets, rejecting duplicates.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] on duplicate asset paths or invalid
    /// asset/tag/batch settings.
    pub fn from_assets(
        default_mode: PolicyMode,
        max_read_batch_size: Option<usize>,
        asset_list: Vec<AssetPolicy>,
    ) -> Result<Self, GateError> {
        let mut assets = BTreeMap::new();
        for asset in asset_list {
            asset.validate()?;
            if assets.contains_key(&asset.path) {
                return Err(GateError::PolicyInvalid {
                    reason: format!("duplicate asset path `{}`", asset.path),
                });
            }
            drop(assets.insert(asset.path.clone(), asset));
        }
        let policy = Self {
            default_mode,
            max_read_batch_size: max_read_batch_size.unwrap_or(DEFAULT_MAX_READ_BATCH_SIZE),
            assets,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates all global, asset, and tag invariants.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if any rule fails.
    pub fn validate(&self) -> Result<(), GateError> {
        if self.max_read_batch_size == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "max_read_batch_size must be greater than 0".to_owned(),
            });
        }
        for (path, asset) in &self.assets {
            if path != &asset.path {
                return Err(GateError::PolicyInvalid {
                    reason: format!(
                        "asset map key `{path}` does not match asset path `{}`",
                        asset.path
                    ),
                });
            }
            asset.validate()?;
        }
        Ok(())
    }

    /// Resolves an allowlisted asset by ISA-95 path, failing closed if absent.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnknownAsset`] if `path` is not allowlisted.
    pub fn lookup_asset(&self, path: &Isa95Path) -> Result<&AssetPolicy, GateError> {
        self.assets
            .get(path)
            .ok_or_else(|| GateError::UnknownAsset {
                path: path.as_str().to_owned(),
            })
    }

    /// Resolves an allowlisted `(asset, tag)` pair, failing closed if absent.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnknownAsset`] or [`GateError::UnknownTag`] when
    /// either identifier is not allowlisted.
    pub fn lookup_tag(
        &self,
        path: &Isa95Path,
        tag: &TagName,
    ) -> Result<(&AssetPolicy, &TagPolicy), GateError> {
        let asset = self.lookup_asset(path)?;
        let tag_policy = asset.tags.get(tag).ok_or_else(|| GateError::UnknownTag {
            asset: path.as_str().to_owned(),
            tag: tag.as_str().to_owned(),
        })?;
        Ok((asset, tag_policy))
    }

    /// Verifies that a write to `(path, tag)` is permitted under global mode and tag policy.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ReadOnlyMode`] when `default_mode` is `ReadOnly`,
    /// [`GateError::UnknownAsset`]/[`GateError::UnknownTag`] on misses, or
    /// [`GateError::PolicyDenied`] when the tag is read-only or lacks HITL.
    pub fn authorize_write(
        &self,
        path: &Isa95Path,
        tag: &TagName,
    ) -> Result<(&AssetPolicy, &TagPolicy), GateError> {
        if self.default_mode == PolicyMode::ReadOnly {
            return Err(GateError::ReadOnlyMode);
        }
        let (asset, tag_policy) = self.lookup_tag(path, tag)?;
        if tag_policy.access != TagAccess::Write {
            return Err(GateError::PolicyDenied {
                reason: format!("tag `{tag}` on `{path}` is read-only"),
            });
        }
        if tag_policy.approval != ApprovalMode::HitlRequired {
            return Err(GateError::PolicyDenied {
                reason: format!("tag `{tag}` on `{path}` lacks hitl_required approval"),
            });
        }
        Ok((asset, tag_policy))
    }

    /// Verifies that historian queries for `(path, tag)` are permitted.
    ///
    /// History is read-only, so the global [`PolicyMode`] does not affect this lookup.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnknownAsset`]/[`GateError::UnknownTag`] on misses, or
    /// [`GateError::PolicyDenied`] when the asset has no history section or the tag
    /// has not opted in.
    pub fn authorize_history(
        &self,
        path: &Isa95Path,
        tag: &TagName,
    ) -> Result<(&HistoryPolicy, &TagPolicy), GateError> {
        let (asset, tag_policy) = self.lookup_tag(path, tag)?;
        let history = asset
            .history
            .as_ref()
            .ok_or_else(|| GateError::PolicyDenied {
                reason: format!("asset `{path}` has no history policy"),
            })?;
        if !tag_policy.history {
            return Err(GateError::PolicyDenied {
                reason: format!("tag `{tag}` on `{path}` has not opted in to history"),
            });
        }
        Ok((history, tag_policy))
    }

    /// Verifies that alarm queries for `path` are permitted.
    ///
    /// Alarm queries are read-only, so the global [`PolicyMode`] does not affect this lookup.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnknownAsset`] on a miss, or [`GateError::PolicyDenied`]
    /// when the asset has no alarms section.
    pub fn authorize_alarms(&self, path: &Isa95Path) -> Result<&AlarmPolicy, GateError> {
        self.lookup_asset(path)?
            .alarms
            .as_ref()
            .ok_or_else(|| GateError::PolicyDenied {
                reason: format!("asset `{path}` has no alarms policy"),
            })
    }

    /// Lists allowlisted assets matching an optional ISA-95 prefix filter.
    #[must_use]
    pub fn matching_assets(&self, prefix: Option<&Isa95Prefix>) -> Vec<&AssetPolicy> {
        self.assets
            .values()
            .filter(|asset| prefix.is_none_or(|p| asset.path.starts_with(p)))
            .collect()
    }
}

/// Operational asset health status derived from circuit breaker state and last success time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetHealthStatus {
    /// No real OT read or write call has succeeded or failed yet (or state was reset).
    Unknown,
    /// The circuit breaker is closed with zero consecutive failures after at least one success.
    Healthy,
    /// The circuit breaker is still closed but consecutive failures are non-zero.
    Degraded,
    /// The circuit breaker is open or half-open.
    Unhealthy,
}

impl AssetHealthStatus {
    /// Derives operational health status from the breaker state and optional last success time.
    #[must_use]
    pub const fn from_breaker(state: BreakerState, last_success_at_utc_ms: Option<u64>) -> Self {
        match state {
            BreakerState::Open { .. } | BreakerState::HalfOpen { .. } => Self::Unhealthy,
            BreakerState::Closed {
                consecutive_failures,
            } => {
                if consecutive_failures > 0 {
                    Self::Degraded
                } else if last_success_at_utc_ms.is_some() {
                    Self::Healthy
                } else {
                    Self::Unknown
                }
            }
        }
    }

    /// Returns the canonical lowercase status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }
}

impl fmt::Display for AssetHealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read-only asset health projection exposing rate budget and breaker telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetHealth {
    /// Canonical ISA-95 path.
    pub path: Isa95Path,
    /// Protocol scheme of the configured connector endpoint.
    pub scheme: ProtocolScheme,
    /// Endpoint URI string.
    pub endpoint: EndpointUri,
    /// Optional host-side connection profile name configured for this asset.
    pub connection_profile: Option<ConnectionProfileName>,
    /// Whether this asset explicitly opted into unprofiled plaintext transport.
    pub allow_insecure_plaintext: bool,
    /// Maximum steady-state PLC polls per second.
    pub max_polls_per_second: u32,
    /// Token-bucket burst capacity.
    pub burst: u32,
    /// Read coalescing window in milliseconds.
    pub coalesce_window_ms: u64,
    /// Detailed circuit breaker snapshot.
    pub breaker: BreakerStatusSnapshot,
    /// Number of read-only allowlisted tags.
    pub read_only_tag_count: usize,
    /// Number of writable HITL-gated allowlisted tags.
    pub writable_tag_count: usize,
    /// Derived operational health status (`unknown`, `healthy`, `degraded`, or `unhealthy`).
    pub health_status: AssetHealthStatus,
    /// UTC epoch milliseconds of the most recent successful real OT read or write, if any.
    pub last_success_at_utc_ms: Option<u64>,
    /// Legacy boolean reflecting only whether the asset circuit breaker is currently `Closed`.
    pub healthy: bool,
}

/// Read-only asset summary projection returned by `list_assets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetSummary {
    /// Canonical ISA-95 path.
    pub path: Isa95Path,
    /// Protocol scheme of the configured connector endpoint.
    pub scheme: ProtocolScheme,
    /// Endpoint URI string.
    pub endpoint: EndpointUri,
    /// Optional host-side connection profile name configured for this asset.
    pub connection_profile: Option<ConnectionProfileName>,
    /// Whether this asset explicitly opted into unprofiled plaintext transport.
    pub allow_insecure_plaintext: bool,
    /// Number of read-only allowlisted tags.
    pub read_only_tag_count: usize,
    /// Number of writable HITL-gated allowlisted tags.
    pub writable_tag_count: usize,
    /// Current circuit breaker state label (`closed`, `open`, or `half_open`).
    pub breaker_state: String,
    /// Consecutive failures since the last success (or `failure_threshold` when open/half-open).
    pub consecutive_failures: u32,
    /// Derived operational health status (`unknown`, `healthy`, `degraded`, or `unhealthy`).
    pub health_status: AssetHealthStatus,
    /// UTC epoch milliseconds of the most recent successful real OT read or write, if any.
    pub last_success_at_utc_ms: Option<u64>,
    /// Legacy boolean reflecting only whether the asset circuit breaker is currently `Closed`.
    pub healthy: bool,
}

/// Read-only tag summary projection returned by `list_tags`.
#[derive(Debug, Clone, PartialEq)]
pub struct TagSummary {
    /// Tag identifier.
    pub name: TagName,
    /// Protocol node/register/topic address.
    pub node: String,
    /// Strong value data type.
    pub data_type: DataType,
    /// Declared access mode.
    pub access: TagAccess,
    /// Declared approval requirement.
    pub approval: ApprovalMode,
    /// Optional engineering units label.
    pub units: Option<String>,
    /// Configured value bounds.
    pub bounds: ValueBounds,
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::{
        AlarmPolicy, ApprovalMode, AssetConnectionPolicy, AssetHealthStatus, AssetPolicy,
        ConnectionProfileName, DEFAULT_COOLDOWN_DURATION, DEFAULT_FAILURE_THRESHOLD,
        DEFAULT_MAX_READ_BATCH_SIZE, EndpointUri, HistoryPolicy, Policy, PolicyMode,
        ProtocolScheme, TagAccess, TagPolicy,
    };
    use crate::domain::alarm::{AlarmLimit, MinSeverity};
    use crate::domain::circuit_breaker::{BreakerState, MonotonicMillis};
    use crate::domain::error::GateError;
    use crate::domain::history::{HistoryAggregate, HistoryInterval, MaxPoints};
    use crate::domain::isa95::{Isa95Path, Isa95Prefix};
    use crate::domain::tag::{DataType, TagName, ValueBounds};

    fn sample_tag(name: &str, access: TagAccess, approval: ApprovalMode) -> TagPolicy {
        TagPolicy {
            name: TagName::parse(name).unwrap(),
            node: format!("node:{name}"),
            data_type: DataType::Float64,
            access,
            approval,
            units: Some("C".to_owned()),
            bounds: ValueBounds::default(),
            history: false,
        }
    }

    fn sample_asset(path: &str, tags: Vec<TagPolicy>) -> AssetPolicy {
        AssetPolicy::from_tags(
            Isa95Path::parse(path).unwrap(),
            EndpointUri::parse("sim://plant").unwrap(),
            5,
            None,
            0,
            tags,
        )
        .unwrap()
    }

    fn sample_history() -> HistoryPolicy {
        HistoryPolicy {
            endpoint: EndpointUri::parse("opc.tcp://historian:4840").unwrap(),
            connection: AssetConnectionPolicy::insecure_plaintext(),
            max_window: Duration::from_secs(3_600),
            min_interval: HistoryInterval::from_millis(1_000).unwrap(),
            max_points: MaxPoints::new(100).unwrap(),
            allowed_aggregates: BTreeSet::from([HistoryAggregate::Average]),
            max_tags_per_query: 4,
        }
    }

    fn sample_alarms() -> AlarmPolicy {
        AlarmPolicy {
            endpoint: EndpointUri::parse("opc.tcp://alarms:4840").unwrap(),
            connection: AssetConnectionPolicy::insecure_plaintext(),
            source_node: "ns=0;i=2253".to_owned(),
            max_window: Duration::from_secs(3_600),
            max_events: AlarmLimit::new(50).unwrap(),
            min_severity: MinSeverity::from_raw(500).unwrap(),
        }
    }

    fn single_asset_policy(asset: AssetPolicy) -> Policy {
        Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap()
    }

    #[test]
    fn history_and_alarms_default_to_denied() {
        let tag = sample_tag("pv", TagAccess::Read, ApprovalMode::None);
        let asset = sample_asset("acme/p1", vec![tag.clone()]);
        assert_eq!(asset.history, None);
        assert_eq!(asset.alarms, None);
        let path = asset.path.clone();
        let policy = single_asset_policy(asset);

        assert!(matches!(
            policy.authorize_history(&path, &tag.name),
            Err(GateError::PolicyDenied { reason }) if reason.contains("history")
        ));
        assert!(matches!(
            policy.authorize_alarms(&path),
            Err(GateError::PolicyDenied { reason }) if reason.contains("alarms")
        ));
    }

    #[test]
    fn authorize_history_requires_section_and_tag_opt_in() {
        let opted_in = TagPolicy {
            history: true,
            ..sample_tag("pv", TagAccess::Read, ApprovalMode::None)
        };
        let opted_out = sample_tag("raw", TagAccess::Read, ApprovalMode::None);
        let mut asset = sample_asset("acme/p1", vec![opted_in.clone(), opted_out.clone()]);
        let path = asset.path.clone();

        let without_section = single_asset_policy(asset.clone());
        assert!(matches!(
            without_section.authorize_history(&path, &opted_in.name),
            Err(GateError::PolicyDenied { .. })
        ));

        asset.history = Some(sample_history());
        let policy = single_asset_policy(asset);
        let (history, tag) = policy.authorize_history(&path, &opted_in.name).unwrap();
        assert_eq!(history, &sample_history());
        assert_eq!(tag, &opted_in);
        assert!(matches!(
            policy.authorize_history(&path, &opted_out.name),
            Err(GateError::PolicyDenied { reason }) if reason.contains("raw")
        ));
        assert!(matches!(
            policy.authorize_history(&path, &TagName::parse("ghost").unwrap()),
            Err(GateError::UnknownTag { .. })
        ));
        assert!(matches!(
            policy.authorize_history(&Isa95Path::parse("acme/p2").unwrap(), &opted_in.name),
            Err(GateError::UnknownAsset { .. })
        ));
        assert!(matches!(
            policy.authorize_alarms(&path),
            Err(GateError::PolicyDenied { .. })
        ));
    }

    #[test]
    fn read_only_mode_allows_history_and_alarm_lookups_but_not_writes() {
        let setpoint = TagPolicy {
            history: true,
            ..sample_tag("sp", TagAccess::Write, ApprovalMode::HitlRequired)
        };
        let mut asset = sample_asset("acme/p1", vec![setpoint.clone()]);
        asset.history = Some(sample_history());
        asset.alarms = Some(sample_alarms());
        let path = asset.path.clone();
        let policy = single_asset_policy(asset);

        let _authorized = policy.authorize_history(&path, &setpoint.name).unwrap();
        assert_eq!(policy.authorize_alarms(&path).unwrap(), &sample_alarms());
        assert!(matches!(
            policy.authorize_alarms(&Isa95Path::parse("acme/p2").unwrap()),
            Err(GateError::UnknownAsset { .. })
        ));
        assert_eq!(
            policy.authorize_write(&path, &setpoint.name),
            Err(GateError::ReadOnlyMode)
        );
    }

    fn assert_sections_valid(history: HistoryPolicy, alarms: AlarmPolicy) {
        let mut asset = sample_asset("acme/p1", vec![]);
        asset.history = Some(history);
        asset.alarms = Some(alarms);
        asset.validate().unwrap();
    }

    fn history_error(history: HistoryPolicy) -> String {
        let mut asset = sample_asset("acme/p1", vec![]);
        asset.history = Some(history);
        let err = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap_err();
        assert!(matches!(err, GateError::PolicyInvalid { .. }));
        err.to_string()
    }

    fn alarms_error(alarms: AlarmPolicy) -> String {
        let mut asset = sample_asset("acme/p1", vec![]);
        asset.alarms = Some(alarms);
        let err = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap_err();
        assert!(matches!(err, GateError::PolicyInvalid { .. }));
        err.to_string()
    }

    #[test]
    fn history_and_alarm_endpoints_follow_transport_rules() {
        let profile =
            AssetConnectionPolicy::profile(ConnectionProfileName::parse("historian").unwrap());
        let plaintext = AssetConnectionPolicy::insecure_plaintext();
        let conflicting = AssetConnectionPolicy {
            allow_insecure_plaintext: true,
            ..profile.clone()
        };
        let none = AssetConnectionPolicy::default();
        let with = |uri: &str, connection: &AssetConnectionPolicy| {
            let endpoint = EndpointUri::parse(uri).unwrap();
            (
                HistoryPolicy {
                    endpoint: endpoint.clone(),
                    connection: connection.clone(),
                    ..sample_history()
                },
                AlarmPolicy {
                    endpoint,
                    connection: connection.clone(),
                    ..sample_alarms()
                },
            )
        };

        for (uri, connection) in [
            ("opc.tcp://historian:4840", &profile),
            ("opc.tcp://historian:4840", &plaintext),
            ("sim://historian", &none),
        ] {
            let (history, alarms) = with(uri, connection);
            assert_sections_valid(history, alarms);
        }

        for (uri, connection, expected) in [
            ("modbus://plc:502/1", &plaintext, "not supported"),
            ("modbuss://plc:802/1", &profile, "not supported"),
            ("mqtt://broker:1883", &plaintext, "not supported"),
            ("mqtts://broker:8883", &profile, "not supported"),
            (
                "opc.tcp://historian:4840",
                &none,
                "requires connection_profile",
            ),
            ("opc.tcp://historian:4840", &conflicting, "cannot combine"),
            ("sim://historian", &profile, "must not declare"),
        ] {
            let (history, alarms) = with(uri, connection);
            let history_err = history_error(history);
            assert!(history_err.contains(expected), "{history_err}");
            assert!(
                history_err.contains("asset `acme/p1` history"),
                "{history_err}"
            );
            let alarms_err = alarms_error(alarms);
            assert!(alarms_err.contains(expected), "{alarms_err}");
            assert!(
                alarms_err.contains("asset `acme/p1` alarms"),
                "{alarms_err}"
            );
        }
    }

    #[test]
    fn history_and_alarm_limits_are_enforced_at_boundaries() {
        let max_points = MaxPoints::new(5_000).unwrap();
        let max_events = AlarmLimit::new(1_000).unwrap();
        let _over_points = MaxPoints::new(5_001).unwrap_err();
        let _over_events = AlarmLimit::new(1_001).unwrap_err();

        assert_sections_valid(
            HistoryPolicy {
                max_points,
                max_tags_per_query: max_points.value(),
                max_window: sample_history().min_interval.as_duration(),
                allowed_aggregates: BTreeSet::new(),
                ..sample_history()
            },
            AlarmPolicy {
                max_events,
                max_window: Duration::from_millis(1),
                ..sample_alarms()
            },
        );
        assert_sections_valid(
            HistoryPolicy {
                max_tags_per_query: 1,
                ..sample_history()
            },
            sample_alarms(),
        );

        for max_window in [Duration::ZERO, Duration::from_millis(999)] {
            let err = history_error(HistoryPolicy {
                max_window,
                ..sample_history()
            });
            assert!(err.contains("max_window"), "{err}");
        }
        for max_tags_per_query in [0, 101] {
            let err = history_error(HistoryPolicy {
                max_tags_per_query,
                ..sample_history()
            });
            assert!(err.contains("max_tags_per_query"), "{err}");
        }
        let window_err = alarms_error(AlarmPolicy {
            max_window: Duration::ZERO,
            ..sample_alarms()
        });
        assert!(window_err.contains("max_window"), "{window_err}");
        for source_node in ["", "  "] {
            let err = alarms_error(AlarmPolicy {
                source_node: source_node.to_owned(),
                ..sample_alarms()
            });
            assert!(err.contains("source_node"), "{err}");
        }
    }

    #[test]
    fn defaults_and_mode_parsing() {
        let default_policy = Policy::default();
        assert_eq!(default_policy.default_mode, PolicyMode::ReadOnly);
        assert_eq!(
            default_policy.max_read_batch_size,
            DEFAULT_MAX_READ_BATCH_SIZE
        );
        assert_eq!(PolicyMode::parse("read_only"), Ok(PolicyMode::ReadOnly));
        assert_eq!(PolicyMode::parse("hitl_writes"), Ok(PolicyMode::HitlWrites));
        assert_eq!(PolicyMode::ReadOnly.to_string(), "read_only");
        assert_eq!(PolicyMode::HitlWrites.to_string(), "hitl_writes");
        assert!(matches!(
            PolicyMode::parse("allow_all"),
            Err(GateError::PolicyInvalid { .. })
        ));
    }

    #[test]
    fn endpoint_uri_and_protocol_validation() {
        for (uri, scheme, expected_str) in [
            ("sim://demo", ProtocolScheme::Sim, "sim"),
            ("modbus://127.0.0.1:502/1", ProtocolScheme::Modbus, "modbus"),
            ("mqtt://broker:1883", ProtocolScheme::Mqtt, "mqtt"),
            ("mqtts://broker:8883", ProtocolScheme::Mqtts, "mqtts"),
            ("opcua://plc:4840", ProtocolScheme::Opcua, "opcua"),
            ("opc.tcp://plc:4840", ProtocolScheme::Opcua, "opcua"),
        ] {
            let parsed = EndpointUri::parse(uri).unwrap();
            assert_eq!(parsed.scheme(), scheme);
            assert_eq!(parsed.as_str(), uri);
            assert_eq!(parsed.to_string(), uri);
            assert_eq!(scheme.as_str(), expected_str);
            assert_eq!(scheme.to_string(), expected_str);
        }
        for bad_proto in ["ftp://plc:21", "opc.https://plc:4840", "opcda://host"] {
            assert!(matches!(
                EndpointUri::parse(bad_proto),
                Err(GateError::UnsupportedProtocol { .. })
            ));
        }
        for bad_uri in [
            "opcua://",
            "opc.tcp://",
            "sim://a\0b",
            "sim:// plant ",
            "missing-scheme",
        ] {
            assert!(matches!(
                EndpointUri::parse(bad_uri),
                Err(GateError::InvalidEndpointUri { .. })
            ));
        }
    }

    #[test]
    fn policy_rejects_write_without_hitl_duplicates_and_zero_limits() {
        let bad_write = sample_tag("sp", TagAccess::Write, ApprovalMode::None);
        assert!(matches!(
            bad_write.validate(),
            Err(GateError::PolicyInvalid { .. })
        ));

        let dup_a = sample_tag("pv", TagAccess::Read, ApprovalMode::None);
        let dup_b = sample_tag("pv", TagAccess::Read, ApprovalMode::None);
        assert!(matches!(
            AssetPolicy::from_tags(
                Isa95Path::parse("acme/p1").unwrap(),
                EndpointUri::parse("sim://p1").unwrap(),
                5,
                None,
                0,
                vec![dup_a, dup_b],
            ),
            Err(GateError::PolicyInvalid { .. })
        ));

        let asset = sample_asset(
            "acme/p1",
            vec![sample_tag("pv", TagAccess::Read, ApprovalMode::None)],
        );
        assert_eq!(asset.burst, 5);
        assert_eq!(asset.failure_threshold, DEFAULT_FAILURE_THRESHOLD);
        assert_eq!(asset.cooldown_duration, DEFAULT_COOLDOWN_DURATION);

        let mut zero_rate = asset.clone();
        zero_rate.max_polls_per_second = 0;
        assert!(matches!(
            zero_rate.validate(),
            Err(GateError::PolicyInvalid { .. })
        ));

        let mut zero_burst = asset.clone();
        zero_burst.burst = 0;
        assert!(matches!(
            zero_burst.validate(),
            Err(GateError::PolicyInvalid { .. })
        ));

        let mut zero_threshold = asset.clone();
        zero_threshold.failure_threshold = 0;
        assert!(matches!(
            zero_threshold.validate(),
            Err(GateError::PolicyInvalid { .. })
        ));

        let mut zero_cooldown = asset.clone();
        zero_cooldown.cooldown_duration = Duration::ZERO;
        assert!(matches!(
            zero_cooldown.validate(),
            Err(GateError::PolicyInvalid { .. })
        ));

        assert!(matches!(
            Policy::from_assets(PolicyMode::ReadOnly, Some(0), vec![]),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert!(matches!(
            Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset.clone(), asset]),
            Err(GateError::PolicyInvalid { .. })
        ));
    }

    #[test]
    fn authorize_write_enforces_killswitch_and_matching_assets() {
        let asset = sample_asset(
            "acme/plant1",
            vec![
                sample_tag("pv", TagAccess::Read, ApprovalMode::None),
                sample_tag("sp", TagAccess::Write, ApprovalMode::HitlRequired),
            ],
        );
        assert_eq!(asset.access_counts(), (1, 1));
        let ro_only = sample_asset(
            "acme/plant2",
            vec![
                sample_tag("pv1", TagAccess::Read, ApprovalMode::None),
                sample_tag("pv2", TagAccess::Read, ApprovalMode::None),
            ],
        );
        assert_eq!(ro_only.access_counts(), (2, 0));
        let path = Isa95Path::parse("acme/plant1").unwrap();
        let pv = TagName::parse("pv").unwrap();
        let sp = TagName::parse("sp").unwrap();

        let ro = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset.clone()]).unwrap();
        assert_eq!(ro.authorize_write(&path, &sp), Err(GateError::ReadOnlyMode));

        let hw = Policy::from_assets(PolicyMode::HitlWrites, None, vec![asset]).unwrap();
        let (_, tag_pol) = hw.authorize_write(&path, &sp).unwrap();
        assert_eq!(tag_pol.summary().name, sp);
        assert!(matches!(
            hw.authorize_write(&path, &pv),
            Err(GateError::PolicyDenied { .. })
        ));
        let prefix = Isa95Prefix::parse("acme").unwrap();
        assert_eq!(hw.matching_assets(Some(&prefix)).len(), 1);
    }

    #[test]
    fn connection_profile_and_fail_closed_transport_validation() {
        assert_eq!(
            ProtocolScheme::parse("modbuss"),
            Ok(ProtocolScheme::Modbuss)
        );
        assert_eq!(
            ProtocolScheme::parse("modbus+tls"),
            Ok(ProtocolScheme::Modbuss)
        );
        assert_eq!(ProtocolScheme::Modbuss.as_str(), "modbuss");

        let _valid_prof = ConnectionProfileName::parse("line1_opcua-01").unwrap();
        let _exact_64 = ConnectionProfileName::parse(&"a".repeat(64)).unwrap();
        for bad in ["", "-bad", "bad-", "Bad", "a b", &"x".repeat(65)] {
            assert!(matches!(
                ConnectionProfileName::parse(bad),
                Err(GateError::PolicyInvalid { .. })
            ));
        }

        let prof = ConnectionProfileName::parse("secure-prof").unwrap();
        assert_eq!(prof.as_str(), "secure-prof");
        assert_eq!(prof.to_string(), "secure-prof");
        let path = Isa95Path::parse("acme/p1").unwrap();

        for modbuss_ep in ["modbuss://plc:802/1", "modbus+tls://plc:802/1"] {
            let ep = EndpointUri::parse(modbuss_ep).unwrap();
            assert_eq!(ep.scheme(), ProtocolScheme::Modbuss);
        }

        for uri in [
            "opc.tcp://plc:4840",
            "mqtt://broker:1883",
            "modbus://plc:502/1",
            "mqtts://broker:8883",
            "modbuss://plc:802/1",
        ] {
            assert!(matches!(
                AssetPolicy::from_tags(
                    path.clone(),
                    EndpointUri::parse(uri).unwrap(),
                    2,
                    None,
                    0,
                    vec![],
                ),
                Err(GateError::PolicyInvalid { .. })
            ));
        }

        for plaintext_ok in [
            "opc.tcp://plc:4840",
            "mqtt://broker:1883",
            "modbus://plc:502/1",
        ] {
            let asset = AssetPolicy::from_tags_with_connection(
                path.clone(),
                EndpointUri::parse(plaintext_ok).unwrap(),
                AssetConnectionPolicy::insecure_plaintext(),
                2,
                None,
                0,
                vec![],
            )
            .unwrap();
            assert!(asset.connection.allow_insecure_plaintext);
        }

        for tls_uri in ["mqtts://broker:8883", "modbuss://plc:802/1"] {
            assert!(matches!(
                AssetPolicy::from_tags_with_connection(
                    path.clone(),
                    EndpointUri::parse(tls_uri).unwrap(),
                    AssetConnectionPolicy::insecure_plaintext(),
                    2,
                    None,
                    0,
                    vec![],
                ),
                Err(GateError::PolicyInvalid { .. })
            ));
        }
    }

    #[test]
    fn connection_profile_rejects_conflicting_and_sim_profiles() {
        let prof = ConnectionProfileName::parse("secure-prof").unwrap();
        let path = Isa95Path::parse("acme/p1").unwrap();

        assert!(matches!(
            AssetPolicy::from_tags_with_connection(
                path.clone(),
                EndpointUri::parse("sim://plant").unwrap(),
                AssetConnectionPolicy::profile(prof.clone()),
                2,
                None,
                0,
                vec![],
            ),
            Err(GateError::PolicyInvalid { .. })
        ));

        assert!(matches!(
            AssetPolicy::from_tags_with_connection(
                path.clone(),
                EndpointUri::parse("opc.tcp://plc:4840").unwrap(),
                AssetConnectionPolicy {
                    profile: Some(prof.clone()),
                    allow_insecure_plaintext: true,
                },
                2,
                None,
                0,
                vec![],
            ),
            Err(GateError::PolicyInvalid { .. })
        ));

        drop(
            AssetPolicy::from_tags_with_connection(
                path,
                EndpointUri::parse("modbuss://plc:802/1").unwrap(),
                AssetConnectionPolicy::profile(prof),
                2,
                None,
                0,
                vec![],
            )
            .unwrap(),
        );
    }

    #[test]
    fn asset_health_status_derives_from_breaker_and_last_success() {
        let closed_zero = BreakerState::Closed {
            consecutive_failures: 0,
        };
        let closed_failing = BreakerState::Closed {
            consecutive_failures: 1,
        };
        let open = BreakerState::Open {
            opened_at: MonotonicMillis::new(50),
        };
        let half_open = BreakerState::HalfOpen {
            probe_in_flight: true,
        };

        assert_eq!(
            AssetHealthStatus::from_breaker(closed_zero, None),
            AssetHealthStatus::Unknown
        );
        assert_eq!(
            AssetHealthStatus::from_breaker(closed_zero, Some(1_000)),
            AssetHealthStatus::Healthy
        );
        assert_eq!(
            AssetHealthStatus::from_breaker(closed_failing, None),
            AssetHealthStatus::Degraded
        );
        assert_eq!(
            AssetHealthStatus::from_breaker(closed_failing, Some(1_000)),
            AssetHealthStatus::Degraded
        );
        assert_eq!(
            AssetHealthStatus::from_breaker(open, Some(1_000)),
            AssetHealthStatus::Unhealthy
        );
        assert_eq!(
            AssetHealthStatus::from_breaker(half_open, None),
            AssetHealthStatus::Unhealthy
        );

        assert_eq!(AssetHealthStatus::Unknown.as_str(), "unknown");
        assert_eq!(AssetHealthStatus::Healthy.as_str(), "healthy");
        assert_eq!(AssetHealthStatus::Degraded.as_str(), "degraded");
        assert_eq!(AssetHealthStatus::Unhealthy.as_str(), "unhealthy");
        assert_eq!(AssetHealthStatus::Unknown.to_string(), "unknown");
        assert_eq!(AssetHealthStatus::Healthy.to_string(), "healthy");
        assert_eq!(AssetHealthStatus::Degraded.to_string(), "degraded");
        assert_eq!(AssetHealthStatus::Unhealthy.to_string(), "unhealthy");
    }
}
