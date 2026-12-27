//! Single-binary composition root for `ot-mcp-gate`.

mod bootstrap;
mod cli;
mod config;
mod connections;
mod pki;
mod service;

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

use ot_mcp_gate_outbound::audit_log::verify_audit_log;
use ot_mcp_gate_outbound::policy_store::parse_policy_yaml;
use tracing_subscriber::EnvFilter;

use crate::cli::{AuditVerifyArgs, CliAction, InitArgs, ValidateArgs, parse_cli};
use crate::config::{RuntimeConfig, write_starter_policy};
use crate::connections::ConnectionsConfig;

fn main() -> ExitCode {
    init_tracing();
    let action = parse_cli();
    let result = dispatch_action(action, &mut io::stdout(), &mut io::stderr());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            drop(writeln!(io::stderr(), "error: {message}"));
            ExitCode::FAILURE
        }
    }
}

struct BestEffortWriter<W>(W);

impl<W: Write> Write for BestEffortWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(self.0.write(buf).unwrap_or(buf.len()))
    }

    fn flush(&mut self) -> io::Result<()> {
        let _flushed = self.0.flush();
        Ok(())
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    drop(
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(|| BestEffortWriter(io::stderr()))
            .with_target(false)
            .try_init(),
    );
}

fn dispatch_action(
    action: CliAction,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<(), String> {
    match action {
        CliAction::Run(args) => {
            let cfg = RuntimeConfig::from_run_args(args)?;
            run_daemon_blocking(cfg)
        }
        CliAction::Demo(args) => {
            let cfg = RuntimeConfig::from_demo_args(args)?;
            run_daemon_blocking(cfg)
        }
        CliAction::Init(args) => run_init(&args, stdout),
        CliAction::Validate(args) => run_validate(&args, stdout),
        CliAction::AuditVerify(args) => run_audit_verify(&args, stdout),
        CliAction::Pki(sub) => pki::run_pki_command(sub, stdout),
        CliAction::Service(action) => service::run_service_command(action, stdout, stderr),
    }
}

fn run_daemon_blocking(cfg: RuntimeConfig) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to start async runtime: {err}"))?;
    let outcome = runtime.block_on(bootstrap::run_daemon(cfg, shutdown_signal()));
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    outcome
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut term) = sigterm {
                    let _ = term.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        drop(tokio::signal::ctrl_c().await);
    }
}

fn run_init(args: &InitArgs, stdout: &mut impl Write) -> Result<(), String> {
    write_starter_policy(&args.output, args.force)?;
    writeln!(
        stdout,
        "initialized fail-closed starter policy (default_mode: read_only) at {}",
        args.output.display()
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

fn run_validate(args: &ValidateArgs, stdout: &mut impl Write) -> Result<(), String> {
    let content = fs::read_to_string(&args.policy).map_err(|err| {
        format!(
            "failed to read policy file `{}`: {err}",
            args.policy.display()
        )
    })?;
    let policy = parse_policy_yaml(&content)
        .map_err(|err| format!("policy `{}` is invalid: {err}", args.policy.display()))?;
    let connections = match &args.connections {
        Some(path) => ConnectionsConfig::load_file(path, args.certs_dir.as_deref())?,
        None => ConnectionsConfig::default(),
    };
    connections
        .validate_against_policy(&policy)
        .map_err(|err| {
            format!(
                "policy `{}` failed connection validation: {err}",
                args.policy.display()
            )
        })?;
    writeln!(
        stdout,
        "policy OK: {} (mode={}, assets={}, profiles={})",
        args.policy.display(),
        policy.default_mode,
        policy.assets.len(),
        connections.profiles.len()
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

fn run_audit_verify(args: &AuditVerifyArgs, stdout: &mut impl Write) -> Result<(), String> {
    let report = verify_audit_log(&args.audit_log).map_err(|err| {
        format!(
            "audit log `{}` verification failed: {err}",
            args.audit_log.display()
        )
    })?;
    writeln!(
        stdout,
        "audit OK: {} (verified_entries={}, last_seq={}, last_entry_hash={})",
        args.audit_log.display(),
        report.verified_entries,
        report.last_seq,
        report.last_entry_hash
    )
    .map_err(|err| format!("failed to write stdout: {err}"))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use ot_mcp_gate_core::domain::audit::AuditEvent;
    use ot_mcp_gate_core::ports::audit_sink::AuditSink;
    use ot_mcp_gate_outbound::audit_log::JsonlAuditLog;
    use tempfile::tempdir;

    use super::{run_audit_verify, run_init, run_validate};
    use crate::cli::{AuditVerifyArgs, InitArgs, ValidateArgs};

    #[test]
    fn init_and_validate_subcommand_helpers_succeed_and_fail_closed() {
        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        let mut out = Vec::new();

        run_init(
            &InitArgs {
                output: policy_path.clone(),
                force: false,
            },
            &mut out,
        )
        .unwrap();
        assert!(
            String::from_utf8(out.clone())
                .unwrap()
                .contains("read_only")
        );

        out.clear();
        run_validate(
            &ValidateArgs {
                policy: policy_path.clone(),
                connections: None,
                certs_dir: None,
            },
            &mut out,
        )
        .unwrap();
        assert!(
            String::from_utf8(out.clone())
                .unwrap()
                .contains("policy OK")
        );

        fs::write(&policy_path, "default_mode: allow_all\nassets: []\n").unwrap();
        assert!(
            run_validate(
                &ValidateArgs {
                    policy: policy_path,
                    connections: None,
                    certs_dir: None,
                },
                &mut out,
            )
            .is_err()
        );
        assert!(
            run_validate(
                &ValidateArgs {
                    policy: dir.path().join("missing.yaml"),
                    connections: None,
                    certs_dir: None,
                },
                &mut out,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn audit_verify_helper_handles_valid_and_tampered_logs() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.jsonl");
        let log = JsonlAuditLog::open(&log_path).unwrap();
        let _ = log
            .append(AuditEvent::AssetsListed {
                timestamp_utc_ms: 1_000,
                prefix: None,
                count: 1,
            })
            .await
            .unwrap();
        drop(log);

        let mut out = Vec::new();
        run_audit_verify(
            &AuditVerifyArgs {
                audit_log: log_path.clone(),
            },
            &mut out,
        )
        .unwrap();
        assert!(
            String::from_utf8(out.clone())
                .unwrap()
                .contains("verified_entries=1")
        );

        let content = fs::read_to_string(&log_path).unwrap();
        fs::write(&log_path, content.replace("\"count\":1", "\"count\":9")).unwrap();
        assert!(
            run_audit_verify(
                &AuditVerifyArgs {
                    audit_log: log_path
                },
                &mut out,
            )
            .is_err()
        );
        assert!(
            run_audit_verify(
                &AuditVerifyArgs {
                    audit_log: dir.path().join("missing.jsonl")
                },
                &mut out,
            )
            .is_err()
        );
    }

    #[test]
    fn best_effort_writer_forwards_and_swallows_broken_pipe_errors() {
        use std::io::{self, Write};

        struct RecordingWriter {
            bytes: Vec<u8>,
            flushed: usize,
            fail: bool,
        }

        impl Write for RecordingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                self.flushed = self.flushed.saturating_add(1);
                if self.fail {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
                }
                Ok(())
            }
        }

        let mut ok_writer = super::BestEffortWriter(RecordingWriter {
            bytes: Vec::new(),
            flushed: 0,
            fail: false,
        });
        assert_eq!(ok_writer.write(b"ok").unwrap(), 2);
        ok_writer.flush().unwrap();
        assert_eq!(ok_writer.0.bytes, b"ok");
        assert_eq!(ok_writer.0.flushed, 1);

        let mut broken = super::BestEffortWriter(RecordingWriter {
            bytes: Vec::new(),
            flushed: 0,
            fail: true,
        });
        assert_eq!(broken.write(b"drop").unwrap(), 4);
        broken.flush().unwrap();
        assert_eq!(broken.0.flushed, 1);
    }
}
