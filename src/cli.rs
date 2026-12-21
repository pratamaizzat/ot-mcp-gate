//! Command-line interface definitions for the `ot-mcp-gate` composition root.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

/// Default YAML policy path used by bare/`run` and `init`.
pub(crate) const DEFAULT_POLICY_PATH: &str = "./policy.yaml";

/// Default JSONL audit log path used by bare/`run`.
pub(crate) const DEFAULT_AUDIT_LOG_PATH: &str = "./audit.jsonl";

/// Default JSONL audit log path used by `demo`.
pub(crate) const DEFAULT_DEMO_AUDIT_LOG_PATH: &str = "./demo-audit.jsonl";

/// Default loopback bind address for the embedded Web UI.
pub(crate) const DEFAULT_UI_BIND: &str = "127.0.0.1:8787";

/// Default loopback bind address for the MCP Streamable HTTP server.
pub(crate) const DEFAULT_MCP_BIND: &str = "127.0.0.1:8788";

/// Default HITL write approval timeout in seconds.
pub(crate) const DEFAULT_HITL_TIMEOUT_SECS: u64 = 120;

/// Safety disclaimer displayed in CLI help text.
pub(crate) const NON_SIS_DISCLAIMER: &str = "Safety Notice (Non-SIS / Non-SIL): ot-mcp-gate is a software OT/IT DMZ defense-in-depth proxy only. It is not a Safety Instrumented System (SIS) and must never replace PLC/DCS hardware interlocks, emergency stops, or SIL-rated safety controls.";

/// Arguments shared by bare invocation and `ot-mcp-gate run`.
#[derive(Clone)]
pub(crate) struct RunArgs {
    /// Path to the fail-closed ISA-95 allowlist policy YAML file.
    pub(crate) policy: PathBuf,
    /// Path to the append-only SHA-256 hash-chained JSONL audit log.
    pub(crate) audit_log: PathBuf,
    /// Listen address for the embedded operator Web UI.
    pub(crate) ui_bind: SocketAddr,
    /// Listen address for the MCP Streamable HTTP server.
    pub(crate) mcp_bind: SocketAddr,
    /// Operator authentication token required when `--ui-bind` is non-loopback.
    pub(crate) ui_auth_token: Option<String>,
    /// Bearer token required when `--mcp-bind` is non-loopback.
    pub(crate) mcp_auth_token: Option<String>,
    /// Serve MCP JSON-RPC 2.0 over stdin/stdout instead of Streamable HTTP.
    pub(crate) stdio: bool,
    /// Time-to-live in seconds for pending HITL write approvals.
    pub(crate) hitl_timeout_secs: u64,
}

impl fmt::Debug for RunArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunArgs")
            .field("policy", &self.policy)
            .field("audit_log", &self.audit_log)
            .field("ui_bind", &self.ui_bind)
            .field("mcp_bind", &self.mcp_bind)
            .field("ui_auth_token", &redacted_opt(self.ui_auth_token.as_ref()))
            .field(
                "mcp_auth_token",
                &redacted_opt(self.mcp_auth_token.as_ref()),
            )
            .field("stdio", &self.stdio)
            .field("hitl_timeout_secs", &self.hitl_timeout_secs)
            .finish()
    }
}

/// Arguments accepted by `ot-mcp-gate demo`.
#[derive(Clone)]
pub(crate) struct DemoArgs {
    /// Listen address for the embedded operator Web UI.
    pub(crate) ui_bind: SocketAddr,
    /// Listen address for the MCP Streamable HTTP server.
    pub(crate) mcp_bind: SocketAddr,
    /// Operator authentication token required when `--ui-bind` is non-loopback.
    pub(crate) ui_auth_token: Option<String>,
    /// Bearer token required when `--mcp-bind` is non-loopback.
    pub(crate) mcp_auth_token: Option<String>,
    /// Path to the append-only JSONL audit log for the demo session.
    pub(crate) audit_log: PathBuf,
    /// Serve MCP JSON-RPC 2.0 over stdin/stdout instead of Streamable HTTP.
    pub(crate) stdio: bool,
    /// Time-to-live in seconds for pending HITL write approvals.
    pub(crate) hitl_timeout_secs: u64,
}

impl fmt::Debug for DemoArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DemoArgs")
            .field("ui_bind", &self.ui_bind)
            .field("mcp_bind", &self.mcp_bind)
            .field("ui_auth_token", &redacted_opt(self.ui_auth_token.as_ref()))
            .field(
                "mcp_auth_token",
                &redacted_opt(self.mcp_auth_token.as_ref()),
            )
            .field("audit_log", &self.audit_log)
            .field("stdio", &self.stdio)
            .field("hitl_timeout_secs", &self.hitl_timeout_secs)
            .finish()
    }
}

/// Arguments accepted by `ot-mcp-gate init`.
#[derive(Debug, Clone)]
pub(crate) struct InitArgs {
    /// Output path for the generated starter policy file.
    pub(crate) output: PathBuf,
    /// Overwrite an existing file at `--output` if present.
    pub(crate) force: bool,
}

/// Arguments accepted by `ot-mcp-gate validate`.
#[derive(Debug, Clone)]
pub(crate) struct ValidateArgs {
    /// Path to the policy YAML file to parse and validate.
    pub(crate) policy: PathBuf,
}

/// Arguments accepted by `ot-mcp-gate audit verify`.
#[derive(Debug, Clone)]
pub(crate) struct AuditVerifyArgs {
    /// Path to the JSONL audit log file to verify.
    pub(crate) audit_log: PathBuf,
}

/// Supported subcommands under `ot-mcp-gate service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceSubcommand {
    /// Install the OS service definition.
    Install,
    /// Uninstall the OS service definition.
    Uninstall,
    /// Query current OS service installation and runtime status.
    Status,
}

/// Normalized action resolved from bare or subcommand invocation.
#[derive(Debug)]
pub(crate) enum CliAction {
    Run(RunArgs),
    Demo(DemoArgs),
    Init(InitArgs),
    Validate(ValidateArgs),
    AuditVerify(AuditVerifyArgs),
    Service(ServiceSubcommand),
}

/// Builds the complete `clap` command tree for `ot-mcp-gate`.
#[must_use]
pub(crate) fn build_cli() -> Command {
    let base = Command::new("ot-mcp-gate")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Single-binary OT/IT DMZ security gate for MCP agents")
        .after_help(NON_SIS_DISCLAIMER);
    let with_defaults = add_run_args(base);
    with_defaults
        .subcommand(
            add_run_args(Command::new("run"))
                .about("Run the security gate with an explicit or default allowlist policy file"),
        )
        .subcommand(add_common_server_args(
            Command::new("demo")
                .about("Boot with the built-in read-only-by-default simulator plant policy"),
            DEFAULT_DEMO_AUDIT_LOG_PATH,
        ))
        .subcommand(
            Command::new("init")
                .about("Generate a documented fail-closed starter policy YAML file")
                .arg(
                    Arg::new("output")
                        .long("output")
                        .value_name("PATH")
                        .value_parser(value_parser!(PathBuf))
                        .default_value(DEFAULT_POLICY_PATH)
                        .help("Output path for the generated starter policy file"),
                )
                .arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help("Overwrite an existing file at --output if present"),
                ),
        )
        .subcommand(
            Command::new("validate")
                .about("Parse and strictly validate a policy YAML file without starting listeners")
                .arg(
                    Arg::new("policy")
                        .long("policy")
                        .value_name("PATH")
                        .env("OT_MCP_GATE_POLICY")
                        .value_parser(value_parser!(PathBuf))
                        .required(true)
                        .help("Path to the policy YAML file to parse and validate"),
                ),
        )
        .subcommand(
            Command::new("audit")
                .about("Inspect and verify tamper-evident JSONL audit logs")
                .subcommand_required(true)
                .subcommand(
                    Command::new("verify")
                        .about("Verify sequence continuity and SHA-256 hash chaining")
                        .arg(
                            Arg::new("audit-log")
                                .long("audit-log")
                                .value_name("PATH")
                                .env("OT_MCP_GATE_AUDIT_LOG")
                                .value_parser(value_parser!(PathBuf))
                                .required(true)
                                .help("Path to the JSONL audit log file to verify"),
                        ),
                ),
        )
        .subcommand(
            Command::new("service")
                .about("Manage the OS service lifecycle (systemd on Linux, Windows SCM on Windows)")
                .subcommand_required(true)
                .subcommand(Command::new("install").about("Install the OS service definition"))
                .subcommand(Command::new("uninstall").about("Uninstall the OS service definition"))
                .subcommand(
                    Command::new("status")
                        .about("Query current OS service installation and runtime status"),
                ),
        )
}

/// Parses process arguments and normalizes bare invocation to `CliAction::Run`.
#[must_use]
pub(crate) fn parse_cli() -> CliAction {
    let matches = build_cli().get_matches();
    action_from_matches(&matches)
}

fn add_run_args(cmd: Command) -> Command {
    let with_policy = cmd.arg(
        Arg::new("policy")
            .long("policy")
            .value_name("PATH")
            .env("OT_MCP_GATE_POLICY")
            .value_parser(value_parser!(PathBuf))
            .default_value(DEFAULT_POLICY_PATH)
            .help("Path to the fail-closed ISA-95 allowlist policy YAML file"),
    );
    add_common_server_args(with_policy, DEFAULT_AUDIT_LOG_PATH)
}

fn add_common_server_args(cmd: Command, default_audit_log: &'static str) -> Command {
    cmd.arg(
        Arg::new("audit-log")
            .long("audit-log")
            .value_name("PATH")
            .env("OT_MCP_GATE_AUDIT_LOG")
            .value_parser(value_parser!(PathBuf))
            .default_value(default_audit_log)
            .help("Path to the append-only SHA-256 hash-chained JSONL audit log"),
    )
    .arg(
        Arg::new("ui-bind")
            .long("ui-bind")
            .value_name("SOCKET_ADDR")
            .value_parser(value_parser!(SocketAddr))
            .default_value(DEFAULT_UI_BIND)
            .help("Listen address for the embedded operator Web UI"),
    )
    .arg(
        Arg::new("mcp-bind")
            .long("mcp-bind")
            .value_name("SOCKET_ADDR")
            .value_parser(value_parser!(SocketAddr))
            .default_value(DEFAULT_MCP_BIND)
            .help("Listen address for the MCP Streamable HTTP server"),
    )
    .arg(
        Arg::new("ui-auth-token")
            .long("ui-auth-token")
            .value_name("TOKEN")
            .env("OT_MCP_GATE_UI_TOKEN")
            .help("Operator authentication token required when --ui-bind is non-loopback"),
    )
    .arg(
        Arg::new("mcp-auth-token")
            .long("mcp-auth-token")
            .value_name("TOKEN")
            .env("OT_MCP_GATE_MCP_TOKEN")
            .help("Bearer token required when --mcp-bind is non-loopback"),
    )
    .arg(
        Arg::new("stdio")
            .long("stdio")
            .action(ArgAction::SetTrue)
            .help("Serve MCP JSON-RPC 2.0 over stdin/stdout instead of Streamable HTTP"),
    )
    .arg(
        Arg::new("hitl-timeout-secs")
            .long("hitl-timeout-secs")
            .value_name("SECONDS")
            .value_parser(value_parser!(u64))
            .default_value("120")
            .help("Time-to-live in seconds for pending HITL write approvals"),
    )
}

fn action_from_matches(matches: &ArgMatches) -> CliAction {
    match matches.subcommand() {
        Some(("run", sub)) => CliAction::Run(extract_run_args(sub)),
        Some(("demo", sub)) => CliAction::Demo(extract_demo_args(sub)),
        Some(("init", sub)) => CliAction::Init(InitArgs {
            output: sub
                .get_one::<PathBuf>("output")
                .cloned()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY_PATH)),
            force: sub.get_flag("force"),
        }),
        Some(("validate", sub)) => CliAction::Validate(ValidateArgs {
            policy: sub
                .get_one::<PathBuf>("policy")
                .cloned()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY_PATH)),
        }),
        Some(("audit", sub)) => match sub.subcommand() {
            Some(("verify", verify)) => CliAction::AuditVerify(AuditVerifyArgs {
                audit_log: verify
                    .get_one::<PathBuf>("audit-log")
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_AUDIT_LOG_PATH)),
            }),
            _ => CliAction::AuditVerify(AuditVerifyArgs {
                audit_log: PathBuf::from(DEFAULT_AUDIT_LOG_PATH),
            }),
        },
        Some(("service", sub)) => match sub.subcommand() {
            Some(("install", _)) => CliAction::Service(ServiceSubcommand::Install),
            Some(("uninstall", _)) => CliAction::Service(ServiceSubcommand::Uninstall),
            _ => CliAction::Service(ServiceSubcommand::Status),
        },
        None | Some((_, _)) => CliAction::Run(extract_run_args(matches)),
    }
}

fn extract_run_args(matches: &ArgMatches) -> RunArgs {
    let default_ui = SocketAddr::from(([127, 0, 0, 1], 8787));
    let default_mcp = SocketAddr::from(([127, 0, 0, 1], 8788));
    RunArgs {
        policy: matches
            .get_one::<PathBuf>("policy")
            .cloned()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_POLICY_PATH)),
        audit_log: matches
            .get_one::<PathBuf>("audit-log")
            .cloned()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_AUDIT_LOG_PATH)),
        ui_bind: matches
            .get_one::<SocketAddr>("ui-bind")
            .copied()
            .unwrap_or(default_ui),
        mcp_bind: matches
            .get_one::<SocketAddr>("mcp-bind")
            .copied()
            .unwrap_or(default_mcp),
        ui_auth_token: matches.get_one::<String>("ui-auth-token").cloned(),
        mcp_auth_token: matches.get_one::<String>("mcp-auth-token").cloned(),
        stdio: matches.get_flag("stdio"),
        hitl_timeout_secs: matches
            .get_one::<u64>("hitl-timeout-secs")
            .copied()
            .unwrap_or(DEFAULT_HITL_TIMEOUT_SECS),
    }
}

fn extract_demo_args(matches: &ArgMatches) -> DemoArgs {
    let default_ui = SocketAddr::from(([127, 0, 0, 1], 8787));
    let default_mcp = SocketAddr::from(([127, 0, 0, 1], 8788));
    DemoArgs {
        ui_bind: matches
            .get_one::<SocketAddr>("ui-bind")
            .copied()
            .unwrap_or(default_ui),
        mcp_bind: matches
            .get_one::<SocketAddr>("mcp-bind")
            .copied()
            .unwrap_or(default_mcp),
        ui_auth_token: matches.get_one::<String>("ui-auth-token").cloned(),
        mcp_auth_token: matches.get_one::<String>("mcp-auth-token").cloned(),
        audit_log: matches
            .get_one::<PathBuf>("audit-log")
            .cloned()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DEMO_AUDIT_LOG_PATH)),
        stdio: matches.get_flag("stdio"),
        hitl_timeout_secs: matches
            .get_one::<u64>("hitl-timeout-secs")
            .copied()
            .unwrap_or(DEFAULT_HITL_TIMEOUT_SECS),
    }
}

fn redacted_opt(value: Option<&String>) -> Option<&'static str> {
    value.map(|_| "<redacted>")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        CliAction, DEFAULT_AUDIT_LOG_PATH, DEFAULT_DEMO_AUDIT_LOG_PATH, DEFAULT_HITL_TIMEOUT_SECS,
        DEFAULT_MCP_BIND, DEFAULT_POLICY_PATH, DEFAULT_UI_BIND, NON_SIS_DISCLAIMER,
        ServiceSubcommand, action_from_matches, build_cli,
    };

    fn parse_action(args: &[&str]) -> CliAction {
        let matches = build_cli().try_get_matches_from(args).unwrap();
        action_from_matches(&matches)
    }

    #[test]
    fn bare_invocation_matches_run_defaults() {
        let bare = parse_action(&["ot-mcp-gate"]);
        let explicit = parse_action(&["ot-mcp-gate", "run"]);

        let (CliAction::Run(b), CliAction::Run(e)) = (bare, explicit) else {
            panic!("expected Run actions");
        };
        assert_eq!(b.policy, PathBuf::from(DEFAULT_POLICY_PATH));
        assert_eq!(b.audit_log, PathBuf::from(DEFAULT_AUDIT_LOG_PATH));
        assert_eq!(b.ui_bind, DEFAULT_UI_BIND.parse().unwrap());
        assert_eq!(b.mcp_bind, DEFAULT_MCP_BIND.parse().unwrap());
        assert_eq!(b.hitl_timeout_secs, DEFAULT_HITL_TIMEOUT_SECS);
        assert!(!b.stdio);
        assert_eq!(b.policy, e.policy);
        assert_eq!(b.audit_log, e.audit_log);
        assert_eq!(b.ui_bind, e.ui_bind);
        assert_eq!(b.mcp_bind, e.mcp_bind);
        assert_eq!(b.hitl_timeout_secs, e.hitl_timeout_secs);
    }

    #[test]
    fn run_flags_override_defaults_and_redact_tokens_in_debug() {
        let action = parse_action(&[
            "ot-mcp-gate",
            "run",
            "--policy",
            "/tmp/p.yaml",
            "--audit-log",
            "/tmp/a.jsonl",
            "--ui-bind",
            "127.0.0.1:9001",
            "--mcp-bind",
            "127.0.0.1:9002",
            "--ui-auth-token",
            "ui-secret",
            "--mcp-auth-token",
            "mcp-secret",
            "--stdio",
            "--hitl-timeout-secs",
            "15",
        ]);

        let CliAction::Run(args) = action else {
            panic!("expected Run action");
        };
        assert_eq!(args.policy, PathBuf::from("/tmp/p.yaml"));
        assert_eq!(args.audit_log, PathBuf::from("/tmp/a.jsonl"));
        assert_eq!(args.ui_bind, "127.0.0.1:9001".parse().unwrap());
        assert_eq!(args.mcp_bind, "127.0.0.1:9002".parse().unwrap());
        assert!(args.stdio);
        assert_eq!(args.hitl_timeout_secs, 15);
        let dbg = format!("{args:?}");
        assert!(!dbg.contains("ui-secret"));
        assert!(!dbg.contains("mcp-secret"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn demo_parses_and_redacts_debug_token() {
        let demo = parse_action(&[
            "ot-mcp-gate",
            "demo",
            "--ui-auth-token",
            "secret-demo",
            "--stdio",
        ]);
        let CliAction::Demo(d) = demo else {
            panic!("expected Demo");
        };
        assert_eq!(d.audit_log, PathBuf::from(DEFAULT_DEMO_AUDIT_LOG_PATH));
        assert!(d.stdio);
        let demo_dbg = format!("{d:?}");
        assert!(demo_dbg.contains("DemoArgs"));
        assert!(demo_dbg.contains("<redacted>"));
        assert!(!demo_dbg.contains("secret-demo"));
    }

    #[test]
    fn init_validate_audit_and_service_parse_correctly() {
        let init = parse_action(&["ot-mcp-gate", "init", "--output", "out.yaml", "--force"]);
        assert!(
            matches!(init, CliAction::Init(a) if a.force && a.output == std::path::Path::new("out.yaml"))
        );

        let validate = parse_action(&["ot-mcp-gate", "validate", "--policy", "p.yaml"]);
        assert!(
            matches!(validate, CliAction::Validate(a) if a.policy == std::path::Path::new("p.yaml"))
        );

        let verify = parse_action(&["ot-mcp-gate", "audit", "verify", "--audit-log", "a.jsonl"]);
        assert!(
            matches!(verify, CliAction::AuditVerify(a) if a.audit_log == std::path::Path::new("a.jsonl"))
        );

        assert!(matches!(
            parse_action(&["ot-mcp-gate", "service", "install"]),
            CliAction::Service(ServiceSubcommand::Install)
        ));
        assert!(matches!(
            parse_action(&["ot-mcp-gate", "service", "uninstall"]),
            CliAction::Service(ServiceSubcommand::Uninstall)
        ));
        assert!(matches!(
            parse_action(&["ot-mcp-gate", "service", "status"]),
            CliAction::Service(ServiceSubcommand::Status)
        ));
    }

    #[test]
    fn help_contains_non_sis_disclaimer_and_passes_debug_assert() {
        let mut cmd = build_cli();
        let help = cmd.render_long_help().to_string();
        assert!(help.contains(NON_SIS_DISCLAIMER));
        cmd.debug_assert();
    }
}
