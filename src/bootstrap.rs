//! Manual `Arc<dyn Port>` composition root and graceful daemon lifecycle.

mod adapters;
mod audit_query;
mod connector;

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use ot_mcp_gate_core::application::gate_service::{GateConfig, GateDependencies, GateService};
use ot_mcp_gate_core::domain::policy::Policy;
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::inbound::GateInbound;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;
use ot_mcp_gate_inbound::mcp::{McpHttpConfig, build_mcp_router, serve_stdio};
use ot_mcp_gate_inbound::web_ui::{WebUiConfig, WebUiEventHub, WebUiServices, build_web_ui_router};
use ot_mcp_gate_outbound::audit_log::JsonlAuditLog;
use ot_mcp_gate_outbound::clock::SystemClock;
use ot_mcp_gate_outbound::policy_store::YamlPolicyStore;
use ot_mcp_gate_outbound::sim::SimConnector;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use self::adapters::{
    HubApprovalNotifier, MemoryPolicyStore, NotifyingAuditSink, SyncingPolicyStore,
    YamlCodecAdapter,
};
use self::audit_query::JsonlAuditQueryAdapter;
use self::connector::CompositeOtConnector;
use crate::config::{PolicySource, RuntimeConfig, demo_policy};
use crate::connections::ConnectionsConfig;

const DEMO_SIM_TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Fully wired, pre-bound servers ready to accept traffic without partial binds.
pub(crate) struct BoundServers {
    ui_listener: TcpListener,
    pub(crate) ui_addr: SocketAddr,
    mcp_listener: Option<(TcpListener, SocketAddr)>,
    gate: Arc<dyn GateInbound>,
    web_ui_router: Router,
    mcp_router: Option<Router>,
    connector: Arc<CompositeOtConnector>,
    demo_sim: Option<Arc<SimConnector>>,
    stdio: bool,
}

/// Validates config, loads policy, verifies audit log, wires ports, and pre-binds sockets.
pub(crate) async fn prepare_servers(mut config: RuntimeConfig) -> Result<BoundServers, String> {
    config.ui_config.validate().map_err(|err| err.to_string())?;
    if !config.stdio {
        config
            .mcp_http_config
            .validate()
            .map_err(|err| err.to_string())?;
    }

    let (initial_policy, base_policy_store, demo_sim) =
        load_policy_and_sim(&config.policy_source).await?;
    let connections = match &config.connections_path {
        Some(path) => Arc::new(ConnectionsConfig::load_file(
            path,
            config.certs_dir.as_deref(),
        )?),
        None => Arc::new(ConnectionsConfig::default()),
    };
    connections
        .validate_against_policy(&initial_policy)
        .map_err(|err| format!("policy failed connection validation: {err}"))?;
    let raw_audit = JsonlAuditLog::open(&config.audit_log_path).map_err(|err| {
        format!(
            "audit log startup check failed for `{}`: {err}",
            config.audit_log_path.display()
        )
    })?;

    let (ui_listener, ui_addr, mcp_listener) =
        bind_all_listeners(&config.ui_config, &config.mcp_http_config, config.stdio).await?;
    config.ui_config.bind_addr = ui_addr;
    if let Some((_, mcp_addr)) = &mcp_listener {
        config.ui_config.mcp_bind_summary = mcp_addr.to_string();
    }

    let sim_for_connector = demo_sim
        .clone()
        .unwrap_or_else(|| Arc::new(SimConnector::new()));
    let connector = Arc::new(CompositeOtConnector::new(
        sim_for_connector,
        &initial_policy,
        Arc::clone(&connections),
    ));
    let event_hub = Arc::new(WebUiEventHub::default());
    let policy_store: Arc<dyn PolicyStore> = Arc::new(SyncingPolicyStore::new(
        base_policy_store,
        connector.policy_topics(),
        connections,
    ));
    let audit_sink: Arc<dyn AuditSink> = Arc::new(NotifyingAuditSink::new(
        Arc::new(raw_audit),
        Arc::clone(&event_hub),
    ));
    let gate_config = GateConfig::new(config.hitl_timeout).map_err(|err| err.to_string())?;
    let ot_connector: Arc<dyn ot_mcp_gate_core::ports::ot_connector::OtConnector> =
        Arc::<CompositeOtConnector>::clone(&connector);
    let gate: Arc<dyn GateInbound> = Arc::new(
        GateService::new(
            initial_policy,
            gate_config,
            GateDependencies {
                connector: ot_connector,
                policy_store,
                audit_sink,
                notifier: Arc::new(HubApprovalNotifier::new(Arc::clone(&event_hub))),
                clock: Arc::new(SystemClock::new()),
            },
        )
        .map_err(|err| format!("failed to initialize security gate: {err}"))?,
    );

    let web_ui_router = build_web_ui_router(
        config.ui_config,
        WebUiServices {
            gate: Arc::clone(&gate),
            yaml_codec: Arc::new(YamlCodecAdapter),
            audit_query: Arc::new(JsonlAuditQueryAdapter::new(&config.audit_log_path)),
            event_hub,
        },
    );
    let mcp_router = if config.stdio {
        None
    } else {
        Some(build_mcp_router(&config.mcp_http_config, Arc::clone(&gate)))
    };

    Ok(BoundServers {
        ui_listener,
        ui_addr,
        mcp_listener,
        gate,
        web_ui_router,
        mcp_router,
        connector,
        demo_sim,
        stdio: config.stdio,
    })
}

/// Runs the composition root end-to-end until `shutdown` resolves or stdio hits EOF.
pub(crate) async fn run_daemon<F>(config: RuntimeConfig, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let servers = prepare_servers(config).await?;
    serve_bound(servers, shutdown).await
}

/// Serves pre-bound listeners with coordinated graceful shutdown.
pub(crate) async fn serve_bound<F>(servers: BoundServers, shutdown: F) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mcp_label = servers
        .mcp_listener
        .as_ref()
        .map_or_else(|| "stdio".to_owned(), |(_, addr)| addr.to_string());
    tracing::info!(ui_bind = %servers.ui_addr, mcp_bind = %mcp_label, "ot-mcp-gate listening");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        if stop_tx.send(true).is_err() {}
    });

    let tick_task = servers.demo_sim.map(|sim| {
        let mut rx = stop_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(DEMO_SIM_TICK_INTERVAL);
            let _ = interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Err(err) = sim.tick() {
                            tracing::warn!(error = %err, "demo simulator tick failed");
                        }
                    }
                    _ = rx.changed() => break,
                }
            }
        })
    });

    let mut ui_stop = stop_rx.clone();
    let (stdio_done_tx, stdio_done_rx) = oneshot::channel::<()>();
    let is_stdio = servers.stdio;
    let ui_server = axum::serve(servers.ui_listener, servers.web_ui_router).with_graceful_shutdown(
        async move {
            if is_stdio {
                tokio::select! {
                    _ = ui_stop.changed() => {}
                    _ = stdio_done_rx => {}
                }
            } else if ui_stop.changed().await.is_err() {
            }
        },
    );

    let outcome = if servers.stdio {
        let gate = Arc::clone(&servers.gate);
        let stdio_fut = async move {
            let res = serve_stdio(gate).await.map_err(|err| err.to_string());
            if let Err(()) = stdio_done_tx.send(()) {}
            res
        };
        let (ui_res, stdio_res) = tokio::join!(ui_server, stdio_fut);
        ui_res
            .map_err(|err| format!("Web UI server failed: {err}"))
            .and(stdio_res)
    } else if let (Some((mcp_listener, _)), Some(mcp_router)) =
        (servers.mcp_listener, servers.mcp_router)
    {
        drop(stdio_done_tx);
        let mut mcp_stop = stop_rx;
        let mcp_server = axum::serve(mcp_listener, mcp_router)
            .with_graceful_shutdown(async move { if mcp_stop.changed().await.is_err() {} });
        let (ui_res, mcp_res) = tokio::join!(ui_server, mcp_server);
        ui_res
            .map_err(|err| format!("Web UI server failed: {err}"))
            .and_then(|()| mcp_res.map_err(|err| format!("MCP HTTP server failed: {err}")))
    } else {
        drop(stdio_done_tx);
        Err("internal error: MCP HTTP listener missing".to_owned())
    };

    shutdown_task.abort();
    if let Some(task) = tick_task {
        task.abort();
    }
    servers.connector.shutdown().await;
    outcome
}

async fn load_policy_and_sim(
    source: &PolicySource,
) -> Result<(Policy, Arc<dyn PolicyStore>, Option<Arc<SimConnector>>), String> {
    match source {
        PolicySource::File(path) => {
            ensure_policy_exists(path)?;
            let store = YamlPolicyStore::new(path);
            let policy = store.load().await.map_err(|err| {
                format!(
                    "failed to load policy `{}`: {err} (run `ot-mcp-gate validate --policy {}`, `ot-mcp-gate init`, or `ot-mcp-gate demo`)",
                    path.display(),
                    path.display()
                )
            })?;
            Ok((policy, Arc::new(store), None))
        }
        PolicySource::Demo => {
            let policy =
                demo_policy().map_err(|err| format!("invalid built-in demo policy: {err}"))?;
            let sim = SimConnector::demo_plant()
                .map_err(|err| format!("failed to initialize demo simulator: {err}"))?;
            let store = MemoryPolicyStore::new(policy.clone());
            Ok((policy, Arc::new(store), Some(Arc::new(sim))))
        }
    }
}

fn ensure_policy_exists(path: &Path) -> Result<(), String> {
    let exists = path
        .try_exists()
        .map_err(|err| format!("failed to inspect policy path `{}`: {err}", path.display()))?;
    if !exists {
        return Err(format!(
            "policy file `{}` not found; run `ot-mcp-gate init` to generate a read-only starter policy or `ot-mcp-gate demo` to evaluate with the built-in simulator",
            path.display()
        ));
    }
    Ok(())
}

async fn bind_all_listeners(
    ui_config: &WebUiConfig,
    mcp_config: &McpHttpConfig,
    stdio: bool,
) -> Result<(TcpListener, SocketAddr, Option<(TcpListener, SocketAddr)>), String> {
    let ui_listener = TcpListener::bind(ui_config.bind_addr)
        .await
        .map_err(|err| {
            format!(
                "failed to bind Web UI listener at {}: {err}",
                ui_config.bind_addr
            )
        })?;
    let ui_addr = ui_listener
        .local_addr()
        .map_err(|err| format!("failed to read Web UI listener address: {err}"))?;
    let mcp_listener = if stdio {
        None
    } else {
        let listener = TcpListener::bind(mcp_config.bind_addr)
            .await
            .map_err(|err| {
                format!(
                    "failed to bind MCP HTTP listener at {}: {err}",
                    mcp_config.bind_addr
                )
            })?;
        let addr = listener
            .local_addr()
            .map_err(|err| format!("failed to read MCP HTTP listener address: {err}"))?;
        Some((listener, addr))
    };
    Ok((ui_listener, ui_addr, mcp_listener))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::TcpStream;

    use tempfile::tempdir;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    use super::{prepare_servers, serve_bound};
    use crate::cli::{DemoArgs, RunArgs};
    use crate::config::RuntimeConfig;

    #[tokio::test]
    async fn prepare_servers_fails_closed_on_missing_policy_and_tampered_audit() {
        let dir = tempdir().unwrap();
        let missing_cfg = RuntimeConfig::from_run_args(RunArgs {
            policy: dir.path().join("missing.yaml"),
            connections: None,
            certs_dir: None,
            audit_log: dir.path().join("audit.jsonl"),
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let Err(err) = prepare_servers(missing_cfg).await else {
            panic!("expected missing policy error");
        };
        assert!(err.contains("not found"));
        assert!(err.contains("ot-mcp-gate init"));
        assert!(err.contains("ot-mcp-gate demo"));

        let bad_audit = dir.path().join("bad.jsonl");
        fs::write(&bad_audit, "{corrupt\n").unwrap();
        let bad_cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: bad_audit,
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        assert!(prepare_servers(bad_cfg).await.is_err());
    }

    #[tokio::test]
    async fn mcp_bind_failure_releases_ui_listener_and_demo_shuts_down_cleanly() {
        let dir = tempdir().unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let probe_ui = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ui_port = probe_ui.local_addr().unwrap();
        drop(probe_ui);

        let cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: ui_port,
            mcp_bind: occupied_addr,
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("audit.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let _bind_err = prepare_servers(cfg)
            .await
            .err()
            .expect("expected bind error");
        let _connect_err = TcpStream::connect(ui_port).unwrap_err();
        drop(occupied);

        let ok_cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("demo.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let servers = prepare_servers(ok_cfg).await.unwrap();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve_bound(servers, async move {
            rx.await.unwrap();
        }));
        tx.send(()).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn prepare_servers_loads_valid_file_and_rejects_invalid_yaml_and_non_loopback() {
        let dir = tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        crate::config::write_starter_policy(&policy_path, false).unwrap();

        let file_cfg = RuntimeConfig::from_run_args(RunArgs {
            policy: policy_path.clone(),
            connections: None,
            certs_dir: None,
            audit_log: dir.path().join("file.jsonl"),
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let servers = prepare_servers(file_cfg).await.unwrap();
        drop(servers);

        fs::write(&policy_path, "default_mode: bogus\nassets: []\n").unwrap();
        let invalid_cfg = RuntimeConfig::from_run_args(RunArgs {
            policy: policy_path,
            connections: None,
            certs_dir: None,
            audit_log: dir.path().join("invalid.jsonl"),
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let Err(msg) = prepare_servers(invalid_cfg).await else {
            panic!("expected invalid policy error");
        };
        assert!(msg.contains("ot-mcp-gate validate"));

        let mut bad_ui_cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("auth.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        bad_ui_cfg.ui_config.bind_addr = "0.0.0.0:8787".parse().unwrap();
        let _err_ui = prepare_servers(bad_ui_cfg).await.err().unwrap();

        let mut bad_mcp_cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("auth2.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        bad_mcp_cfg.mcp_http_config.bind_addr = "0.0.0.0:8788".parse().unwrap();
        let _err_mcp = prepare_servers(bad_mcp_cfg).await.err().unwrap();
    }
}
