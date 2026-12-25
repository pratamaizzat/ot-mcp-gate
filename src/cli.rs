//! Command-line interface definitions for the `ot-mcp-gate` composition root.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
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

/// Default output directory for `ot-mcp-gate pki init`.
pub(crate) const DEFAULT_PKI_OUT_DIR: &str = "./certs/client";

/// Safety disclaimer displayed in CLI help text.
pub(crate) const NON_SIS_DISCLAIMER: &str = "Safety Notice (Non-SIS / Non-SIL): ot-mcp-gate is a software OT/IT DMZ defense-in-depth proxy only. It is not a Safety Instrumented System (SIS) and must never replace PLC/DCS hardware interlocks, emergency stops, or SIL-rated safety controls.";

/// Arguments shared by bare invocation and `ot-mcp-gate run`.
#[derive(Clone)]
pub(crate) struct RunArgs {
    /// Path to the fail-closed ISA-95 allowlist policy YAML file.
    pub(crate) policy: PathBuf,
    /// Optional path to host-only OT connection profiles YAML file.
    pub(crate) connections: Option<PathBuf>,
    /// Optional root directory containing OT TLS/PKI certificates and keys.
    pub(crate) certs_dir: Option<PathBuf>,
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
            .field("connections", &self.connections)
            .field("certs_dir", &self.certs_dir)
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
    /// Optional path to host-only OT connection profiles YAML file.
    pub(crate) connections: Option<PathBuf>,
    /// Optional root directory containing OT TLS/PKI certificates and keys.
    pub(crate) certs_dir: Option<PathBuf>,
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

/// Arguments accepted by `ot-mcp-gate pki init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PkiInitArgs {
    /// Directory where generated certificate, CSR, and key files are written.
    pub(crate) out_dir: PathBuf,
    /// Filename stem used for output artifacts (`<name>.der`, `<name>.pem`, `<name>.key`).
    pub(crate) name: String,
    /// X.509 Subject Common Name (`CN`).
    pub(crate) common_name: String,
    /// X.509 Subject Organization (`O`).
    pub(crate) organization: String,
    /// OPC-UA `ApplicationUri` stored in `SubjectAltName` (`URI`).
    pub(crate) app_uri: String,
    /// DNS names included in `SubjectAltName` (`DNS`).
    pub(crate) dns_names: Vec<String>,
    /// IP addresses included in `SubjectAltName` (`IP`).
    pub(crate) ip_addrs: Vec<IpAddr>,
    /// RSA key modulus size in bits (`2048`, `3072`, or `4096`).
    pub(crate) key_bits: u32,
    /// Certificate lifetime in days (`1..=3650`).
    pub(crate) validity_days: u32,
    /// Generate a PKCS#10 CSR and private key instead of a self-signed certificate.
    pub(crate) csr: bool,
    /// Overwrite existing files at target paths if present.
    pub(crate) force: bool,
}

/// Arguments accepted by `ot-mcp-gate pki inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PkiInspectArgs {
    /// Path to a PEM or DER X.509 certificate file to inspect.
    pub(crate) cert: PathBuf,
}

/// Supported subcommands under `ot-mcp-gate pki`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PkiSubcommand {
    /// Generate a self-signed OPC-UA/mTLS keypair or PKCS#10 CSR.
    Init(PkiInitArgs),
    /// Inspect an X.509 certificate and print thumbprints and SAN entries.
    Inspect(PkiInspectArgs),
}

/// Normalized action resolved from bare or subcommand invocation.
#[derive(Debug)]
pub(crate) enum CliAction {
    Run(RunArgs),
    Demo(DemoArgs),
    Init(InitArgs),
    Validate(ValidateArgs),
    AuditVerify(AuditVerifyArgs),
    Pki(PkiSubcommand),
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
                )
                .arg(
                    Arg::new("connections")
                        .long("connections")
                        .value_name("PATH")
                        .env("OT_MCP_GATE_CONNECTIONS")
                        .value_parser(value_parser!(PathBuf))
                        .help("Path to host-only OT connection profiles YAML file"),
                )
                .arg(
                    Arg::new("certs-dir")
                        .long("certs-dir")
                        .value_name("PATH")
                        .env("OT_MCP_GATE_CERTS_DIR")
                        .value_parser(value_parser!(PathBuf))
                        .help("Directory containing OT TLS/PKI certificates and keys"),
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
        .subcommand(build_pki_command())
}

fn build_pki_command() -> Command {
    Command::new("pki")
        .about("Generate and inspect pure-Rust X.509 application certificates and CSRs")
        .subcommand_required(true)
        .subcommand(
            Command::new("init")
                .about("Generate an OPC-UA/mTLS RSA keypair with self-signed cert or PKCS#10 CSR")
                .arg(
                    Arg::new("out-dir")
                        .long("out-dir")
                        .value_name("DIR")
                        .value_parser(value_parser!(PathBuf))
                        .default_value(DEFAULT_PKI_OUT_DIR)
                        .help("Output directory for generated PKI files"),
                )
                .arg(
                    Arg::new("name")
                        .long("name")
                        .value_name("STEM")
                        .default_value("gate")
                        .help("Filename stem for generated artifacts"),
                )
                .arg(
                    Arg::new("common-name")
                        .long("common-name")
                        .value_name("CN")
                        .default_value("ot-mcp-gate")
                        .help("X.509 Subject Common Name (CN)"),
                )
                .arg(
                    Arg::new("org")
                        .long("org")
                        .value_name("O")
                        .default_value("OT-MCP-Gate")
                        .help("X.509 Subject Organization (O)"),
                )
                .arg(
                    Arg::new("app-uri")
                        .long("app-uri")
                        .value_name("URI")
                        .default_value("urn:ot-mcp-gate:client")
                        .help("OPC-UA ApplicationUri for SubjectAltName"),
                )
                .arg(
                    Arg::new("dns")
                        .long("dns")
                        .value_name("HOST")
                        .action(ArgAction::Append)
                        .help("DNS hostname for SubjectAltName (repeatable)"),
                )
                .arg(
                    Arg::new("ip")
                        .long("ip")
                        .value_name("ADDR")
                        .value_parser(value_parser!(IpAddr))
                        .action(ArgAction::Append)
                        .help("IP address for SubjectAltName (repeatable)"),
                )
                .arg(
                    Arg::new("key-bits")
                        .long("key-bits")
                        .value_name("BITS")
                        .value_parser(value_parser!(u32))
                        .default_value("2048")
                        .help("RSA key modulus size (2048, 3072, or 4096)"),
                )
                .arg(
                    Arg::new("validity-days")
                        .long("validity-days")
                        .value_name("DAYS")
                        .value_parser(value_parser!(u32))
                        .default_value("365")
                        .help("Validity period in days for self-signed certificates"),
                )
                .arg(
                    Arg::new("csr")
                        .long("csr")
                        .action(ArgAction::SetTrue)
                        .help("Emit a PKCS#10 CSR (.csr.pem) and key instead of self-signing"),
                )
                .arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help("Overwrite existing output files if present"),
                ),
        )
        .subcommand(
            Command::new("inspect")
                .about("Inspect a PEM or DER certificate and print SHA-1/SHA-256 thumbprints")
                .arg(
                    Arg::new("cert")
                        .long("cert")
                        .value_name("PATH")
                        .value_parser(value_parser!(PathBuf))
                        .required(true)
                        .help("Path to the X.509 certificate file (DER or PEM)"),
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
    let with_policy = cmd
        .arg(
            Arg::new("policy")
                .long("policy")
                .value_name("PATH")
                .env("OT_MCP_GATE_POLICY")
                .value_parser(value_parser!(PathBuf))
                .default_value(DEFAULT_POLICY_PATH)
                .help("Path to the fail-closed ISA-95 allowlist policy YAML file"),
        )
        .arg(
            Arg::new("connections")
                .long("connections")
                .value_name("PATH")
                .env("OT_MCP_GATE_CONNECTIONS")
                .value_parser(value_parser!(PathBuf))
                .help("Path to host-only OT connection profiles YAML file"),
        )
        .arg(
            Arg::new("certs-dir")
                .long("certs-dir")
                .value_name("PATH")
                .env("OT_MCP_GATE_CERTS_DIR")
                .value_parser(value_parser!(PathBuf))
                .help("Directory containing OT TLS/PKI certificates and keys"),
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
            connections: sub.get_one::<PathBuf>("connections").cloned(),
            certs_dir: sub.get_one::<PathBuf>("certs-dir").cloned(),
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
        Some(("pki", sub)) => CliAction::Pki(extract_pki_subcommand(sub)),
        None | Some((_, _)) => CliAction::Run(extract_run_args(matches)),
    }
}

fn extract_pki_subcommand(matches: &ArgMatches) -> PkiSubcommand {
    match matches.subcommand() {
        Some(("inspect", sub)) => PkiSubcommand::Inspect(PkiInspectArgs {
            cert: sub.get_one::<PathBuf>("cert").cloned().unwrap_or_default(),
        }),
        Some(("init", sub)) => PkiSubcommand::Init(PkiInitArgs {
            out_dir: sub
                .get_one::<PathBuf>("out-dir")
                .cloned()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_PKI_OUT_DIR)),
            name: sub
                .get_one::<String>("name")
                .cloned()
                .unwrap_or_else(|| "gate".to_owned()),
            common_name: sub
                .get_one::<String>("common-name")
                .cloned()
                .unwrap_or_else(|| "ot-mcp-gate".to_owned()),
            organization: sub
                .get_one::<String>("org")
                .cloned()
                .unwrap_or_else(|| "OT-MCP-Gate".to_owned()),
            app_uri: sub
                .get_one::<String>("app-uri")
                .cloned()
                .unwrap_or_else(|| "urn:ot-mcp-gate:client".to_owned()),
            dns_names: sub
                .get_many::<String>("dns")
                .map_or_default(|vals| vals.cloned().collect()),
            ip_addrs: sub
                .get_many::<IpAddr>("ip")
                .map_or_default(|vals| vals.copied().collect()),
            key_bits: sub.get_one::<u32>("key-bits").copied().unwrap_or(2048),
            validity_days: sub.get_one::<u32>("validity-days").copied().unwrap_or(365),
            csr: sub.get_flag("csr"),
            force: sub.get_flag("force"),
        }),
        _ => PkiSubcommand::Inspect(PkiInspectArgs {
            cert: PathBuf::new(),
        }),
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
        connections: matches.get_one::<PathBuf>("connections").cloned(),
        certs_dir: matches.get_one::<PathBuf>("certs-dir").cloned(),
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
        assert!(dbg.contains("connections"));
        assert!(dbg.contains("certs_dir"));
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
            matches!(validate, CliAction::Validate(a) if a.policy == std::path::Path::new("p.yaml") && a.connections.is_none())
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

        let pki_init = parse_action(&[
            "ot-mcp-gate",
            "pki",
            "init",
            "--out-dir",
            "/tmp/pki",
            "--name",
            "custom",
            "--dns",
            "gate.ot.local",
            "--ip",
            "10.20.0.5",
            "--key-bits",
            "3072",
            "--validity-days",
            "730",
            "--csr",
            "--force",
        ]);
        let CliAction::Pki(crate::cli::PkiSubcommand::Init(pki_args)) = pki_init else {
            panic!("expected pki init");
        };
        assert_eq!(pki_args.out_dir, PathBuf::from("/tmp/pki"));
        assert_eq!(pki_args.name, "custom");
        assert_eq!(pki_args.dns_names, vec!["gate.ot.local".to_owned()]);
        assert_eq!(
            pki_args.ip_addrs,
            vec!["10.20.0.5".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(pki_args.key_bits, 3072);
        assert_eq!(pki_args.validity_days, 730);
        assert!(pki_args.csr);
        assert!(pki_args.force);

        let pki_inspect = parse_action(&["ot-mcp-gate", "pki", "inspect", "--cert", "gate.der"]);
        assert!(matches!(
            pki_inspect,
            CliAction::Pki(crate::cli::PkiSubcommand::Inspect(a))
                if a.cert == std::path::Path::new("gate.der")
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
