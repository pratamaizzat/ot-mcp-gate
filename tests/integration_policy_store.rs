//! Integration tests for `YamlPolicyStore` parsing, validation, and atomic persistence.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetPolicy, DEFAULT_COOLDOWN_DURATION, DEFAULT_FAILURE_THRESHOLD,
        DEFAULT_MAX_READ_BATCH_SIZE, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::policy_store::PolicyStore;
    use ot_mcp_gate_outbound::policy_store::{
        YamlPolicyStore, parse_policy_yaml, serialize_policy_yaml,
    };
    use tempfile::TempDir;

    fn dir_entries_sorted(dir: &Path) -> Vec<String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        names
    }

    fn insert_tag(tags: &mut BTreeMap<TagName, TagPolicy>, tag: TagPolicy) {
        drop(tags.insert(tag.name.clone(), tag));
    }

    fn plant_a_tags() -> BTreeMap<TagName, TagPolicy> {
        let mut tags = BTreeMap::new();
        insert_tag(
            &mut tags,
            TagPolicy {
                name: TagName::parse("valve_open").unwrap(),
                node: "coil:10".to_owned(),
                data_type: DataType::Bool,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds {
                    allowed_values: Some(vec![TagValue::Bool(true), TagValue::Bool(false)]),
                    ..ValueBounds::default()
                },
                history: false,
            },
        );
        insert_tag(
            &mut tags,
            TagPolicy {
                name: TagName::parse("batch_count").unwrap(),
                node: "hr:20".to_owned(),
                data_type: DataType::Int64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: Some("units".to_owned()),
                bounds: ValueBounds {
                    min: Some(0.0),
                    max: Some(1000.0),
                    allowed_values: Some(vec![TagValue::Int64(0), TagValue::Int64(500)]),
                    max_string_len: None,
                },
                history: false,
            },
        );
        insert_tag(
            &mut tags,
            TagPolicy {
                name: TagName::parse("temp_setpoint").unwrap(),
                node: "ns=2;s=sp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: Some("C".to_owned()),
                bounds: ValueBounds {
                    min: Some(-10.5),
                    max: Some(85.0),
                    allowed_values: Some(vec![
                        TagValue::float64(-10.5).unwrap(),
                        TagValue::float64(25.0).unwrap(),
                        TagValue::float64(85.0).unwrap(),
                    ]),
                    max_string_len: None,
                },
                history: false,
            },
        );
        insert_tag(
            &mut tags,
            TagPolicy {
                name: TagName::parse("mode").unwrap(),
                node: "plant/a/mode".to_owned(),
                data_type: DataType::String,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: Some(String::new()),
                bounds: ValueBounds {
                    allowed_values: Some(vec![
                        TagValue::String("auto".to_owned()),
                        TagValue::String("true".to_owned()),
                        TagValue::String("123".to_owned()),
                        TagValue::String("null".to_owned()),
                        TagValue::String(String::new()),
                    ]),
                    max_string_len: Some(16),
                    ..ValueBounds::default()
                },
                history: false,
            },
        );
        tags
    }

    fn full_valid_policy() -> Policy {
        let mut assets = BTreeMap::new();
        let path_a = Isa95Path::parse("acme/plant-a/line_1").unwrap();
        drop(assets.insert(
            path_a.clone(),
            AssetPolicy {
                path: path_a,
                endpoint: EndpointUri::parse("opcua://plc.local:4840").unwrap(),
                connection:
                    ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::insecure_plaintext(),
                max_polls_per_second: 4,
                burst: 8,
                failure_threshold: 5,
                cooldown_duration: Duration::from_millis(12_500),
                coalesce_window_ms: 250,
                tags: plant_a_tags(),
                history: None,
                alarms: None,
            },
        ));
        let path_b = Isa95Path::parse("acme/plant-b").unwrap();
        drop(
            assets.insert(
                path_b.clone(),
                AssetPolicy {
                    path: path_b,
                    endpoint: EndpointUri::parse("mqtts://broker.local:8883").unwrap(),
                    connection: ot_mcp_gate_core::domain::policy::AssetConnectionPolicy::profile(
                        ot_mcp_gate_core::domain::policy::ConnectionProfileName::parse(
                            "mqtts-broker",
                        )
                        .unwrap(),
                    ),
                    max_polls_per_second: 1,
                    burst: 2,
                    failure_threshold: DEFAULT_FAILURE_THRESHOLD,
                    cooldown_duration: DEFAULT_COOLDOWN_DURATION,
                    coalesce_window_ms: 0,
                    tags: BTreeMap::new(),
                    history: None,
                    alarms: None,
                },
            ),
        );
        Policy {
            default_mode: PolicyMode::HitlWrites,
            max_read_batch_size: 32,
            assets,
        }
    }

    #[tokio::test]
    async fn load_valid_yaml_with_defaults_overrides_and_all_data_types() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let yaml = r#"
circuit_breaker:
  max_polls_per_second: 6
  burst: 12
  failure_threshold: 4
  cooldown_ms: 20000
  coalesce_window_ms: 100
assets:
  - path: acme/plant-1
    endpoint: sim://plant-1
    tags:
      - name: pump_run
        node: coil:0
        data_type: bool
        access: read
        bounds:
          allowed_values: [true, false]
      - name: cycle_count
        node: ir:1
        data_type: int64
        access: read
        bounds:
          min: 0
          max: 100
          allowed_values: [0, 50, 100]
      - name: pressure
        node: hr:2
        data_type: float64
        access: write
        approval: hitl_required
        units: bar
        bounds:
          min: 1.5
          max: 9
          allowed_values: [1.5, 5.0, 9.0]
      - name: recipe
        node: ns=1;s=recipe
        data_type: string
        access: read
        bounds:
          allowed_values: ["std", "fast"]
          max_string_len: 12
  - path: acme/plant-2
    endpoint: modbus://127.0.0.1:502/1
    allow_insecure_plaintext: true
    max_polls_per_second: 2
    burst: 3
    failure_threshold: 7
    cooldown_ms: 45000
    coalesce_window_ms: 0
    tags: []
"#;
        fs::write(&path, yaml).unwrap();

        let store = YamlPolicyStore::new(&path);
        let policy = store.load().await.unwrap();
        assert_eq!(policy.default_mode, PolicyMode::ReadOnly);
        assert_eq!(policy.max_read_batch_size, DEFAULT_MAX_READ_BATCH_SIZE);
        assert_eq!(policy.assets.len(), 2);

        let p1 = &policy.assets[&Isa95Path::parse("acme/plant-1").unwrap()];
        assert_eq!(p1.max_polls_per_second, 6);
        assert_eq!(p1.burst, 12);
        assert_eq!(p1.failure_threshold, 4);
        assert_eq!(p1.cooldown_duration, Duration::from_secs(20));
        assert_eq!(p1.coalesce_window_ms, 100);
        assert_eq!(p1.tags.len(), 4);

        let p2 = &policy.assets[&Isa95Path::parse("acme/plant-2").unwrap()];
        assert_eq!(p2.max_polls_per_second, 2);
        assert_eq!(p2.burst, 3);
        assert_eq!(p2.failure_threshold, 7);
        assert_eq!(p2.cooldown_duration, Duration::from_secs(45));
        assert_eq!(p2.coalesce_window_ms, 0);
    }

    #[tokio::test]
    async fn atomic_save_roundtrips_and_leaves_no_orphan_temp_files() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let store = YamlPolicyStore::new(&path);

        let original = full_valid_policy();
        store.save(&original).await.unwrap();
        assert_eq!(dir_entries_sorted(dir.path()), vec!["policy.yaml"]);

        let reloaded = store.load().await.unwrap();
        assert_eq!(reloaded, original);

        let canonical_once = serialize_policy_yaml(&original).unwrap();
        let canonical_twice = serialize_policy_yaml(&reloaded).unwrap();
        assert_eq!(canonical_once, canonical_twice);
        assert_eq!(parse_policy_yaml(&canonical_once).unwrap(), original);
    }

    #[tokio::test]
    async fn rejects_invalid_documents_without_mutating_existing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let store = YamlPolicyStore::new(&path);
        let baseline = full_valid_policy();
        store.save(&baseline).await.unwrap();
        let baseline_bytes = fs::read(&path).unwrap();

        let invalid_cases = [
            ("malformed yaml", "assets: [unclosed"),
            ("multi document", "---\nassets: []\n---\nassets: []\n"),
            ("unknown top-level key", "allow_all: true\nassets: []\n"),
            (
                "unknown asset key source",
                "assets:\n  - path: acme/p1\n    source: sim://p1\n    max_polls_per_second: 1\n    tags: []\n",
            ),
            (
                "unknown tag key",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: bool\n        access: read\n        extra: true\n",
            ),
            (
                "unknown bounds key",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: 0\n          step: 1\n",
            ),
            (
                "min greater than max",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: 10.0\n          max: 5.0\n",
            ),
            (
                "non-finite bound nan",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          min: .nan\n",
            ),
            (
                "non-finite bound inf",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: t1\n        node: n1\n        data_type: float64\n        access: read\n        bounds:\n          max: .inf\n",
            ),
            (
                "write without hitl",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: sp\n        node: hr:1\n        data_type: float64\n        access: write\n",
            ),
            (
                "duplicate asset path",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags: []\n  - path: acme/p1\n    endpoint: sim://p2\n    max_polls_per_second: 1\n    tags: []\n",
            ),
            (
                "duplicate tag name",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    tags:\n      - name: pv\n        node: hr:1\n        data_type: float64\n        access: read\n      - name: pv\n        node: hr:2\n        data_type: float64\n        access: read\n",
            ),
            (
                "missing max_polls_per_second",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    tags: []\n",
            ),
            (
                "zero cooldown_ms",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    cooldown_ms: 0\n    tags: []\n",
            ),
            (
                "zero failure_threshold",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    failure_threshold: 0\n    tags: []\n",
            ),
            (
                "zero burst",
                "assets:\n  - path: acme/p1\n    endpoint: sim://p1\n    max_polls_per_second: 1\n    burst: 0\n    tags: []\n",
            ),
            (
                "zero max_read_batch_size",
                "max_read_batch_size: 0\nassets: []\n",
            ),
            (
                "duplicate yaml key",
                "assets: []\ndefault_mode: read_only\ndefault_mode: hitl_writes\n",
            ),
        ];

        for (label, doc) in invalid_cases {
            let err = parse_policy_yaml(doc).unwrap_err();
            assert!(
                matches!(err, GateError::PolicyInvalid { .. }),
                "case `{label}` returned unexpected error: {err:?}"
            );
        }

        let mut invalid_policy = baseline.clone();
        invalid_policy.max_read_batch_size = 0;
        let save_err = store.save(&invalid_policy).await.unwrap_err();
        assert!(matches!(save_err, GateError::PolicyInvalid { .. }));

        assert_eq!(fs::read(&path).unwrap(), baseline_bytes);
        assert_eq!(dir_entries_sorted(dir.path()), vec!["policy.yaml"]);
    }

    #[tokio::test]
    async fn failed_load_on_invalid_disk_file_leaves_bytes_unchanged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("policy.yaml");
        let raw = b"allow_all: true\nassets: []\n";
        fs::write(&path, raw).unwrap();

        let store = YamlPolicyStore::new(&path);
        let err = store.load().await.unwrap_err();
        assert!(matches!(err, GateError::PolicyInvalid { .. }));
        assert_eq!(fs::read(&path).unwrap(), raw);
    }

    #[tokio::test]
    async fn missing_file_and_unwritable_parent_return_policy_store_error() {
        let dir = TempDir::new().unwrap();
        let missing_path = dir.path().join("does-not-exist.yaml");
        let missing_store = YamlPolicyStore::new(&missing_path);
        assert!(matches!(
            missing_store.load().await,
            Err(GateError::PolicyStoreError { .. })
        ));

        let existing_file = dir.path().join("not-a-dir");
        let sentinel = b"unchanged-sentinel";
        fs::write(&existing_file, sentinel).unwrap();

        let bad_target = existing_file.join("policy.yaml");
        let bad_store = YamlPolicyStore::new(&bad_target);
        assert!(matches!(
            bad_store.save(&full_valid_policy()).await,
            Err(GateError::PolicyStoreError { .. })
        ));
        assert_eq!(fs::read(&existing_file).unwrap(), sentinel);
        assert_eq!(dir_entries_sorted(dir.path()), vec!["not-a-dir"]);

        let nested_missing = dir.path().join("no-such-dir").join("policy.yaml");
        let nested_store = YamlPolicyStore::new(&nested_missing);
        assert!(matches!(
            nested_store.save(&full_valid_policy()).await,
            Err(GateError::PolicyStoreError { .. })
        ));
        assert_eq!(dir_entries_sorted(dir.path()), vec!["not-a-dir"]);
    }

    #[test]
    fn roundtrips_opc_tcp_endpoint_uri_in_policy_yaml() {
        let yaml = r#"
assets:
  - path: acme/plant-opc
    endpoint: opc.tcp://plc.local:4840
    connection_profile: opc-secure
    max_polls_per_second: 2
    tags:
      - name: temp
        node: "ns=2;s=Temperature"
        data_type: float64
        access: read
"#;
        let policy = parse_policy_yaml(yaml).unwrap();
        let asset = &policy.assets[&Isa95Path::parse("acme/plant-opc").unwrap()];
        assert_eq!(asset.endpoint.as_str(), "opc.tcp://plc.local:4840");
        assert_eq!(
            asset.endpoint.scheme(),
            ot_mcp_gate_core::domain::policy::ProtocolScheme::Opcua
        );
        let serialized = serialize_policy_yaml(&policy).unwrap();
        assert!(serialized.contains("opc.tcp://plc.local:4840"));
        assert_eq!(parse_policy_yaml(&serialized).unwrap(), policy);
    }
}
