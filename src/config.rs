//! Runtime configuration validation, starter policy generation, and demo policy.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::isa95::Isa95Path;
use ot_mcp_gate_core::domain::policy::{
    ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
use ot_mcp_gate_inbound::mcp::McpHttpConfig;
use ot_mcp_gate_inbound::web_ui::WebUiConfig;

use crate::cli::{DemoArgs, RunArgs};

const STARTER_POLICY_YAML: &str = "# ot-mcp-gate v0.1.0 starter policy
# Safety Notice (Non-SIS / Non-SIL): ot-mcp-gate is a software OT/IT DMZ
# defense-in-depth proxy only. It is not a Safety Instrumented System (SIS)
# and must never replace PLC/DCS hardware interlocks or SIL-rated controls.

default_mode: read_only

circuit_breaker:
  max_polls_per_second: 2
  burst: 4
  failure_threshold: 3
  cooldown_ms: 30000
  coalesce_window_ms: 500

assets:
  - path: acme/plant-1/reactor-1
    endpoint: sim://reactor-1
    tags:
      - name: pv_temp
        node: pv_temp
        data_type: float64
        access: read
        units: degC
      - name: sp_temp
        node: sp_temp
        data_type: float64
        access: write
        approval: hitl_required
        units: degC
        bounds:
          min: 0.0
          max: 150.0
";

/// Source of the active allowlist policy for a daemon run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PolicySource {
    File(PathBuf),
    Demo,
}

/// Validated runtime configuration consumed by the composition root.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeConfig {
    pub(crate) policy_source: PolicySource,
    pub(crate) connections_path: Option<PathBuf>,
    pub(crate) certs_dir: Option<PathBuf>,
    pub(crate) audit_log_path: PathBuf,
    pub(crate) ui_config: WebUiConfig,
    pub(crate) mcp_http_config: McpHttpConfig,
    pub(crate) stdio: bool,
    pub(crate) hitl_timeout: Duration,
}

impl RuntimeConfig {
    /// Builds and validates a [`RuntimeConfig`] from `run` or bare CLI args.
    pub(crate) fn from_run_args(args: RunArgs) -> Result<Self, String> {
        let policy_label = args.policy.display().to_string();
        let mut cfg = build_runtime_config(
            PolicySource::File(args.policy),
            policy_label,
            args.audit_log,
            args.ui_bind,
            args.mcp_bind,
            args.ui_auth_token,
            args.mcp_auth_token,
            args.stdio,
            args.hitl_timeout_secs,
        )?;
        cfg.connections_path = args.connections;
        cfg.certs_dir = args.certs_dir;
        Ok(cfg)
    }

    /// Builds and validates a [`RuntimeConfig`] from `demo` CLI args.
    pub(crate) fn from_demo_args(args: DemoArgs) -> Result<Self, String> {
        let cfg = build_runtime_config(
            PolicySource::Demo,
            "built-in demo (sim://reactor-1)".to_owned(),
            args.audit_log,
            args.ui_bind,
            args.mcp_bind,
            args.ui_auth_token,
            args.mcp_auth_token,
            args.stdio,
            args.hitl_timeout_secs,
        )?;
        Ok(cfg)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal constructor mapping flat CLI flags into validated RuntimeConfig"
)]
fn build_runtime_config(
    policy_source: PolicySource,
    policy_path_label: String,
    audit_log_path: PathBuf,
    ui_bind: std::net::SocketAddr,
    mcp_bind: std::net::SocketAddr,
    ui_auth_token: Option<String>,
    mcp_auth_token: Option<String>,
    stdio: bool,
    hitl_timeout_secs: u64,
) -> Result<RuntimeConfig, String> {
    if hitl_timeout_secs == 0 {
        return Err("hitl_timeout_secs must be greater than 0".to_owned());
    }
    let ui_config = WebUiConfig {
        bind_addr: ui_bind,
        auth_token: ui_auth_token,
        mcp_bind_summary: if stdio {
            "stdio".to_owned()
        } else {
            mcp_bind.to_string()
        },
        stdio_enabled: stdio,
        hitl_timeout_secs,
        policy_path_label,
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    ui_config.validate().map_err(|err| err.to_string())?;

    let mcp_http_config = McpHttpConfig {
        bind_addr: mcp_bind,
        auth_token: mcp_auth_token,
        server_version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    if !stdio {
        mcp_http_config.validate().map_err(|err| err.to_string())?;
    }

    Ok(RuntimeConfig {
        policy_source,
        connections_path: None,
        certs_dir: None,
        audit_log_path,
        ui_config,
        mcp_http_config,
        stdio,
        hitl_timeout: Duration::from_secs(hitl_timeout_secs),
    })
}

/// Returns the documented fail-closed starter policy YAML template.
#[must_use]
pub(crate) const fn starter_policy_yaml() -> &'static str {
    STARTER_POLICY_YAML
}

/// Writes the starter policy YAML file, refusing to overwrite without `force`.
pub(crate) fn write_starter_policy(output: &Path, force: bool) -> Result<(), String> {
    let exists = output
        .try_exists()
        .map_err(|err| format!("failed to inspect `{}`: {err}", output.display()))?;
    if exists && !force {
        return Err(format!(
            "refusing to overwrite existing policy file `{}` (pass --force to overwrite)",
            output.display()
        ));
    }
    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create parent directory `{}`: {err}",
                parent.display()
            )
        })?;
    }
    let mut opts = OpenOptions::new();
    let _ = opts.write(true).create(true).truncate(true);
    let mut file = opts
        .open(output)
        .map_err(|err| format!("failed to open `{}` for write: {err}", output.display()))?;
    file.write_all(starter_policy_yaml().as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| format!("failed to write `{}`: {err}", output.display()))
}

/// Constructs the built-in read-only-by-default demo policy for `sim://reactor-1`.
pub(crate) fn demo_policy() -> Result<Policy, GateError> {
    let tags = vec![
        read_tag("pv_temp", DataType::Float64, Some("degC"))?,
        write_tag(
            "sp_temp",
            DataType::Float64,
            Some("degC"),
            ValueBounds {
                min: Some(0.0),
                max: Some(150.0),
                allowed_values: None,
                max_string_len: None,
            },
        )?,
        read_tag("pv_pressure", DataType::Float64, Some("bar"))?,
        write_tag(
            "sp_pressure",
            DataType::Float64,
            Some("bar"),
            ValueBounds {
                min: Some(0.0),
                max: Some(10.0),
                allowed_values: None,
                max_string_len: None,
            },
        )?,
        write_tag("pump_running", DataType::Bool, None, ValueBounds::default())?,
        read_tag("batch_count", DataType::Int64, None)?,
        write_tag(
            "mode",
            DataType::String,
            None,
            ValueBounds {
                min: None,
                max: None,
                allowed_values: Some(vec![
                    TagValue::String("auto".to_owned()),
                    TagValue::String("manual".to_owned()),
                ]),
                max_string_len: Some(16),
            },
        )?,
    ];
    let asset = AssetPolicy::from_tags(
        Isa95Path::parse("acme/plant-1/reactor-1")?,
        EndpointUri::parse("sim://reactor-1")?,
        10,
        Some(20),
        200,
        tags,
    )?;
    Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset])
}

fn read_tag(name: &str, data_type: DataType, units: Option<&str>) -> Result<TagPolicy, GateError> {
    Ok(TagPolicy {
        name: TagName::parse(name)?,
        node: name.to_owned(),
        data_type,
        access: TagAccess::Read,
        approval: ApprovalMode::None,
        units: units.map(str::to_owned),
        bounds: ValueBounds::default(),
        history: false,
    })
}

fn write_tag(
    name: &str,
    data_type: DataType,
    units: Option<&str>,
    bounds: ValueBounds,
) -> Result<TagPolicy, GateError> {
    Ok(TagPolicy {
        name: TagName::parse(name)?,
        node: name.to_owned(),
        data_type,
        access: TagAccess::Write,
        approval: ApprovalMode::HitlRequired,
        units: units.map(str::to_owned),
        bounds,
        history: false,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use ot_mcp_gate_core::domain::policy::{ApprovalMode, PolicyMode, TagAccess};
    use ot_mcp_gate_outbound::policy_store::parse_policy_yaml;
    use tempfile::tempdir;

    use super::{RuntimeConfig, demo_policy, starter_policy_yaml, write_starter_policy};
    use crate::cli::{DemoArgs, RunArgs};

    fn sample_run_args() -> RunArgs {
        RunArgs {
            policy: PathBuf::from("policy.yaml"),
            connections: None,
            certs_dir: None,
            audit_log: PathBuf::from("audit.jsonl"),
            ui_bind: "127.0.0.1:8787".parse().unwrap(),
            mcp_bind: "127.0.0.1:8788".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            stdio: false,
            hitl_timeout_secs: 120,
        }
    }

    #[test]
    fn starter_policy_parses_strictly_as_read_only_with_disclaimer() {
        let yaml = starter_policy_yaml();
        assert!(yaml.contains("Non-SIS / Non-SIL"));
        let policy = parse_policy_yaml(yaml).unwrap();
        assert_eq!(policy.default_mode, PolicyMode::ReadOnly);
        policy.validate().unwrap();
    }

    #[test]
    fn demo_policy_is_read_only_and_covers_all_sim_nodes() {
        let policy = demo_policy().unwrap();
        assert_eq!(policy.default_mode, PolicyMode::ReadOnly);
        let asset = policy.assets.values().next().unwrap();
        assert_eq!(asset.path.as_str(), "acme/plant-1/reactor-1");
        assert_eq!(asset.endpoint.as_str(), "sim://reactor-1");
        assert_eq!(asset.tags.len(), 7);
        for tag in asset.tags.values() {
            if tag.access == TagAccess::Write {
                assert_eq!(tag.approval, ApprovalMode::HitlRequired);
            }
        }
    }

    #[test]
    fn runtime_config_rejects_zero_timeout_and_unauth_non_loopback() {
        let mut zero_timeout = sample_run_args();
        zero_timeout.hitl_timeout_secs = 0;
        let _err = RuntimeConfig::from_run_args(zero_timeout).unwrap_err();

        let mut bad_ui = sample_run_args();
        bad_ui.ui_bind = "0.0.0.0:8787".parse().unwrap();
        let _err_ui = RuntimeConfig::from_run_args(bad_ui).unwrap_err();

        let mut bad_mcp = sample_run_args();
        bad_mcp.mcp_bind = "0.0.0.0:8788".parse().unwrap();
        let _err_mcp = RuntimeConfig::from_run_args(bad_mcp).unwrap_err();

        let mut stdio_non_loopback_mcp = sample_run_args();
        stdio_non_loopback_mcp.stdio = true;
        stdio_non_loopback_mcp.mcp_bind = "0.0.0.0:8788".parse().unwrap();
        let cfg = RuntimeConfig::from_run_args(stdio_non_loopback_mcp).unwrap();
        assert_eq!(cfg.ui_config.mcp_bind_summary, "stdio");

        let demo_cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: PathBuf::from("demo-audit.jsonl"),
            stdio: false,
            hitl_timeout_secs: 30,
        })
        .unwrap();
        assert_eq!(demo_cfg.hitl_timeout.as_secs(), 30);
    }

    #[test]
    fn write_starter_policy_protects_existing_files_unless_forced() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("nested").join("policy.yaml");

        write_starter_policy(&target, false).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), starter_policy_yaml());

        fs::write(&target, "# sentinel\n").unwrap();
        assert!(write_starter_policy(&target, false).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "# sentinel\n");

        write_starter_policy(&target, true).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), starter_policy_yaml());
    }
}
