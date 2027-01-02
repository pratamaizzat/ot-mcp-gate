//! Fail-closed YAML policy store adapter with atomic persistence.

mod parse;
mod serialize;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::Policy;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_TMP_CREATE_ATTEMPTS: u32 = 16;

/// File-backed [`PolicyStore`] implementation using strict YAML parsing and
/// atomic same-directory temporary-file replacement.
#[derive(Debug, Clone)]
pub struct YamlPolicyStore {
    path: PathBuf,
}

impl YamlPolicyStore {
    /// Creates a new [`YamlPolicyStore`] targeting `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configured policy file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Parses and strictly validates a canonical policy YAML document.
///
/// Rejects empty documents, multi-document streams, non-mapping roots,
/// duplicate keys, unknown keys at any nesting level, invalid scalar types,
/// non-finite bounds, and fail-closed policy invariant violations.
///
/// # Errors
///
/// Returns [`GateError::PolicyInvalid`], [`GateError::InvalidIsa95Path`],
/// [`GateError::InvalidEndpointUri`], [`GateError::UnsupportedProtocol`],
/// [`GateError::InvalidTagName`], or [`GateError::NonFiniteFloat`] when the
/// document fails strict validation.
pub fn parse_policy_yaml(yaml: &str) -> Result<Policy, GateError> {
    parse::parse_policy_document(yaml)
}

/// Validates and deterministically serializes a [`Policy`] to canonical YAML.
///
/// Assets and tags are emitted in `BTreeMap` key order using `endpoint` and
/// `cooldown_ms` so re-parsing yields an identical [`Policy`].
///
/// # Errors
///
/// Returns [`GateError::PolicyInvalid`] or [`GateError::NonFiniteFloat`] if
/// the policy fails validation, or [`GateError::PolicyStoreError`] if YAML
/// emission fails.
pub fn serialize_policy_yaml(policy: &Policy) -> Result<String, GateError> {
    serialize::serialize_policy_document(policy)
}

impl PolicyStore for YamlPolicyStore {
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
        let path = self.path.clone();
        Box::pin(async move {
            let content = tokio::task::spawn_blocking(move || fs::read_to_string(&path))
                .await
                .map_err(|err| store_error(format!("policy load task failed: {err}")))?
                .map_err(|err| store_error(format!("failed to read policy file: {err}")))?;
            parse_policy_yaml(&content)
        })
    }

    fn save<'a>(&'a self, policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            policy.validate()?;
            let yaml = serialize_policy_yaml(policy)?;
            let path = self.path.clone();
            tokio::task::spawn_blocking(move || write_file_atomically(&path, yaml.as_bytes()))
                .await
                .map_err(|err| store_error(format!("policy save task failed: {err}")))?
        })
    }
}

fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<(), GateError> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| store_error("policy file path must end with a valid UTF-8 file name"))?;

    let (tmp_path, mut file) = create_unique_temp_file(parent, file_name)?;
    let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_result {
        drop(fs::remove_file(&tmp_path));
        return Err(store_error(format!(
            "failed to write temporary policy file: {err}"
        )));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        drop(fs::remove_file(&tmp_path));
        return Err(store_error(format!(
            "failed to atomically replace policy file: {err}"
        )));
    }
    Ok(())
}

fn create_unique_temp_file(
    parent: &Path,
    file_name: &str,
) -> Result<(PathBuf, fs::File), GateError> {
    let pid = std::process::id();
    create_unique_temp_file_with(parent, || {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!(".{file_name}.tmp-{pid}-{nanos}-{seq}")
    })
}

fn create_unique_temp_file_with<F>(
    parent: &Path,
    mut next_name: F,
) -> Result<(PathBuf, fs::File), GateError>
where
    F: FnMut() -> String,
{
    for _ in 0..MAX_TMP_CREATE_ATTEMPTS {
        let tmp_path = parent.join(next_name());
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => {
                return Err(store_error(format!(
                    "failed to create temporary policy file: {err}"
                )));
            }
        }
    }
    Err(store_error(
        "failed to allocate unique temporary policy file after repeated collisions",
    ))
}

fn store_error(reason: impl Into<String>) -> GateError {
    GateError::PolicyStoreError {
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetPolicy, DEFAULT_COOLDOWN_DURATION, DEFAULT_FAILURE_THRESHOLD,
        DEFAULT_MAX_READ_BATCH_SIZE, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};

    use super::{YamlPolicyStore, parse_policy_yaml, serialize_policy_yaml};

    #[test]
    fn store_exposes_configured_path() {
        let store = YamlPolicyStore::new("config/policy.yaml");
        assert_eq!(store.path(), std::path::Path::new("config/policy.yaml"));
    }

    #[test]
    fn parses_defaults_and_roundtrips_deterministic_yaml() {
        let yaml = r#"
circuit_breaker:
  max_polls_per_second: 10
  burst: 20
  failure_threshold: 5
  cooldown_ms: 15000
  coalesce_window_ms: 250
assets:
  - path: acme/plant-b
    endpoint: sim://plant-b
    tags:
      - name: mode
        node: ns=2;s=mode
        data_type: string
        access: read
        bounds:
          allowed_values: ["auto", "123", "true"]
          max_string_len: 8
  - path: acme/plant-a
    endpoint: modbus://127.0.0.1:502/1
    allow_insecure_plaintext: true
    max_polls_per_second: 2
    tags:
      - name: sp_temp
        node: hr:100
        data_type: float64
        access: write
        approval: hitl_required
        units: "C"
        bounds:
          min: 10
          max: 50.5
          allowed_values: [10.0, 25.5, 50.5]
      - name: enabled
        node: coil:1
        data_type: bool
        access: read
        bounds:
          allowed_values: [true, false]
"#;
        let parsed = parse_policy_yaml(yaml).unwrap();
        assert_eq!(parsed.default_mode, PolicyMode::ReadOnly);
        assert_eq!(parsed.max_read_batch_size, DEFAULT_MAX_READ_BATCH_SIZE);
        let plant_a = &parsed.assets[&Isa95Path::parse("acme/plant-a").unwrap()];
        assert_eq!(plant_a.max_polls_per_second, 2);
        assert_eq!(plant_a.burst, 20);
        assert_eq!(plant_a.failure_threshold, 5);
        assert_eq!(plant_a.cooldown_duration, Duration::from_secs(15));
        assert_eq!(plant_a.coalesce_window_ms, 250);

        let serialized_a = serialize_policy_yaml(&parsed).unwrap();
        let serialized_b = serialize_policy_yaml(&parsed).unwrap();
        assert_eq!(serialized_a, serialized_b);
        let pos_a = serialized_a.find("acme/plant-a").unwrap();
        let pos_b = serialized_a.find("acme/plant-b").unwrap();
        assert!(pos_a < pos_b);
        assert!(serialized_a.contains("endpoint:"));
        assert!(serialized_a.contains("cooldown_ms:"));
        assert!(!serialized_a.contains("source:"));

        let reparsed = parse_policy_yaml(&serialized_a).unwrap();
        assert_eq!(reparsed, parsed);
    }

    #[test]
    fn fallback_defaults_when_circuit_breaker_omitted() {
        let yaml = "
assets:
  - path: acme/line1
    endpoint: sim://line1
    max_polls_per_second: 7
    tags: []
";
        let policy = parse_policy_yaml(yaml).unwrap();
        let asset = &policy.assets[&Isa95Path::parse("acme/line1").unwrap()];
        assert_eq!(asset.burst, 7);
        assert_eq!(asset.failure_threshold, DEFAULT_FAILURE_THRESHOLD);
        assert_eq!(asset.cooldown_duration, DEFAULT_COOLDOWN_DURATION);
        assert_eq!(asset.coalesce_window_ms, 0);
    }

    #[test]
    fn rejects_empty_duplicate_keys_and_type_errors() {
        for bad in [
            "",
            "   \n# only comment\n",
            "---\n[]\n",
            "---\nassets: []\n---\nassets: []\n",
            "default_mode: read_only\ndefault_mode: hitl_writes\nassets: []\n",
            "default_mode: null\nassets: []\n",
            "default_mode: allow_all\nassets: []\n",
            "123: bad\nassets: []\n",
            "assets: []\nallow_all: true\n",
            "assets:\n  - path: acme/p1\n    source: sim://p1\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          allowed_values: [1]\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: \"10\"\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: -1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    coalesce_window_ms: -5\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: string\n        access: read\n        bounds:\n          max_string_len: -1\n",
            "assets:\n  - path: acme/p1\n    endpoint: opc.tcp://10.0.0.1:4840\n    max_polls_per_second: 1\n    allow_insecure_plaintext: false\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    allow_insecure_plaintext: \"yes\"\n    tags: []\n",
        ] {
            assert!(
                matches!(parse_policy_yaml(bad), Err(GateError::PolicyInvalid { .. })),
                "expected PolicyInvalid for:\n{bad}"
            );
        }
    }

    #[test]
    fn serialize_rejects_sub_millisecond_cooldown_and_non_finite_values() {
        let path = Isa95Path::parse("acme/p1").unwrap();
        let tag_name = TagName::parse("temp").unwrap();
        let mut tags = BTreeMap::new();
        drop(tags.insert(
            tag_name.clone(),
            TagPolicy {
                name: tag_name,
                node: "n1".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds {
                    min: Some(0.0),
                    max: Some(100.0),
                    allowed_values: Some(vec![TagValue::float64(50.0).unwrap()]),
                    max_string_len: None,
                },
                history: false,
            },
        ));
        let mut assets = BTreeMap::new();
        drop(assets.insert(
            path.clone(),
            AssetPolicy {
                path,
                endpoint: EndpointUri::parse("sim://p1").unwrap(),
                connection: ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::default(),
                max_polls_per_second: 5,
                burst: 5,
                failure_threshold: 3,
                cooldown_duration: Duration::from_nanos(500),
                coalesce_window_ms: 0,
                tags,
                history: None,
                alarms: None,
            },
        ));
        let policy = Policy {
            default_mode: PolicyMode::ReadOnly,
            max_read_batch_size: 16,
            assets,
        };
        assert!(matches!(
            serialize_policy_yaml(&policy),
            Err(GateError::PolicyInvalid { .. })
        ));
    }

    #[tokio::test]
    async fn atomic_save_load_trailing_newline_and_temp_collisions() {
        use ot_mcp_gate_core::ports::policy_store::PolicyStore;

        let dir = std::env::temp_dir().join(format!(
            "ot-mcp-gate-policy-unit-{}-{}",
            std::process::id(),
            super::TMP_FILE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.yaml");
        let policy = parse_policy_yaml(
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 5\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n",
        )
        .unwrap();

        let serialized = serialize_policy_yaml(&policy).unwrap();
        assert!(serialized.ends_with('\n'));
        assert!(!serialized.ends_with("\n\n"));

        let store = YamlPolicyStore::new(&policy_path);
        store.save(&policy).await.unwrap();
        let loaded = store.load().await.unwrap();
        assert_eq!(loaded, policy);

        let missing_dir_path = dir.join("nonexistent-sub").join("policy.yaml");
        let missing_err =
            super::write_file_atomically(&missing_dir_path, serialized.as_bytes()).unwrap_err();
        assert!(
            matches!(&missing_err, GateError::PolicyStoreError { reason } if reason.contains("failed to create temporary policy file")),
            "unexpected missing-dir error: {missing_err:?}"
        );

        let occupied = dir.join("occupied.tmp");
        std::fs::write(&occupied, b"busy").unwrap();
        let mut attempt = 0_usize;
        let (created_path, created_file) = super::create_unique_temp_file_with(&dir, || {
            attempt = attempt.saturating_add(1);
            if attempt == 1 {
                "occupied.tmp".to_owned()
            } else {
                "fresh.tmp".to_owned()
            }
        })
        .unwrap();
        drop(created_file);
        assert_eq!(attempt, 2);
        assert_eq!(created_path, dir.join("fresh.tmp"));

        let exhaust_err =
            super::create_unique_temp_file_with(&dir, || "occupied.tmp".to_owned()).unwrap_err();
        assert!(
            matches!(&exhaust_err, GateError::PolicyStoreError { reason } if reason.contains("repeated collisions")),
            "unexpected collision-exhaustion error: {exhaust_err:?}"
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn rejects_unconfigured_plaintext_and_inline_secrets_in_policy_yaml() {
        for bad in [
            "assets:\n  - path: acme/p1\n    endpoint: opc.tcp://plc:4840\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: mqtt://broker:1883\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: modbus://127.0.0.1:502/1\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: mqtts://broker:8883\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: opc.tcp://plc:4840\n    connection_profile: p1\n    password: secret\n    max_polls_per_second: 1\n    tags: []\n",
        ] {
            assert!(
                matches!(parse_policy_yaml(bad), Err(GateError::PolicyInvalid { .. })),
                "expected PolicyInvalid for:\n{bad}"
            );
        }
    }

    #[test]
    fn parse_and_serialize_reject_scalar_float_and_enum_errors() {
        for bad in [
            "max_read_batch_size: -1\nassets: []\n",
            "assets: \"not-a-list\"\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    burst: -1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    failure_threshold: -1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    cooldown_ms: -1\n    tags: []\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: decimal\n        access: read\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: bool\n        access: exec\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: bool\n        access: read\n        approval: dual\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: 123\n        node: true\n        data_type: bool\n        access: read\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: [1]\n        data_type: bool\n        access: read\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: not_a_num\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: .nan\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: 1e309\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: bool\n        access: read\n        bounds:\n          allowed_values: [null]\n",
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: int64\n        access: read\n        bounds:\n          allowed_values: [true]\n",
        ] {
            drop(parse_policy_yaml(bad).unwrap_err());
        }

        let mut pol = parse_policy_yaml(
            "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: int64\n        access: read\n",
        )
        .unwrap();
        pol.max_read_batch_size = usize::MAX;
        drop(serialize_policy_yaml(&pol).unwrap_err());
    }
}
