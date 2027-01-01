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
use ot_mcp_gate_core::domain::hitl::ApprovalBootId;
use ot_mcp_gate_core::domain::policy::Policy;
use ot_mcp_gate_core::ports::audit_sink::AuditSink;
use ot_mcp_gate_core::ports::inbound::GateInbound;
use ot_mcp_gate_core::ports::policy_store::PolicyStore;
use ot_mcp_gate_inbound::mcp::{McpHttpConfig, build_mcp_router_with_shutdown, serve_stdio};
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
use self::connector::{CompositeOtConnector, MQTT_INSTANCE_ID_BYTES};
use crate::config::{PolicySource, RuntimeConfig, demo_policy};
use crate::connections::ConnectionsConfig;

const DEMO_SIM_TICK_INTERVAL: Duration = Duration::from_secs(1);
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECTOR_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Fully wired, pre-bound servers ready to accept traffic without partial binds.
pub(crate) struct BoundServers {
    ui_listener: TcpListener,
    pub(crate) ui_addr: SocketAddr,
    mcp_listener: Option<(TcpListener, SocketAddr)>,
    gate: Arc<dyn GateInbound>,
    web_ui_router: Router,
    mcp_router: Option<Router>,
    event_hub: Arc<WebUiEventHub>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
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
    let connections = load_and_validate_connections(&config, &initial_policy)?;
    let raw_audit = JsonlAuditLog::open(&config.audit_log_path).map_err(|err| {
        format!(
            "audit log startup check failed for `{}`: {err}",
            config.audit_log_path.display()
        )
    })?;

    let mqtt_instance_id = generate_mqtt_instance_id()?;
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
        mqtt_instance_id,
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
    let gate_config = build_gate_config(config.hitl_timeout)?;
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

    let (shutdown_tx, _) = tokio::sync::watch::channel(false);
    let web_ui_router = build_web_ui_router(
        config.ui_config,
        WebUiServices {
            gate: Arc::clone(&gate),
            yaml_codec: Arc::new(YamlCodecAdapter),
            audit_query: Arc::new(JsonlAuditQueryAdapter::new(&config.audit_log_path)),
            event_hub: Arc::clone(&event_hub),
        },
    );
    let mcp_router = if config.stdio {
        None
    } else {
        Some(build_mcp_router_with_shutdown(
            &config.mcp_http_config,
            Arc::clone(&gate),
            shutdown_tx.subscribe(),
        ))
    };

    Ok(BoundServers {
        ui_listener,
        ui_addr,
        mcp_listener,
        gate,
        web_ui_router,
        mcp_router,
        event_hub,
        shutdown_tx,
        connector,
        demo_sim,
        stdio: config.stdio,
    })
}

fn load_and_validate_connections(
    config: &RuntimeConfig,
    policy: &Policy,
) -> Result<Arc<ConnectionsConfig>, String> {
    let connections = match &config.connections_path {
        Some(path) => Arc::new(ConnectionsConfig::load_file(
            path,
            config.certs_dir.as_deref(),
        )?),
        None => Arc::new(ConnectionsConfig::default()),
    };
    connections
        .validate_against_policy(policy)
        .map_err(|err| format!("policy failed connection validation: {err}"))?;
    Ok(connections)
}

fn build_gate_config(hitl_timeout: Duration) -> Result<GateConfig, String> {
    let approval_boot_id = generate_approval_boot_id()?;
    Ok(GateConfig::new(hitl_timeout)
        .map_err(|err| err.to_string())?
        .with_approval_boot_id(approval_boot_id))
}

fn generate_approval_boot_id() -> Result<ApprovalBootId, String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| format!("failed to generate HITL approval boot ID: {err}"))?;
    Ok(ApprovalBootId::from_bytes(bytes))
}

fn generate_mqtt_instance_id() -> Result<[u8; MQTT_INSTANCE_ID_BYTES], String> {
    generate_mqtt_instance_id_with(getrandom::fill)
}

fn generate_mqtt_instance_id_with<F, E>(fill: F) -> Result<[u8; MQTT_INSTANCE_ID_BYTES], String>
where
    F: FnOnce(&mut [u8]) -> Result<(), E>,
    E: std::fmt::Display,
{
    let mut bytes = [0_u8; MQTT_INSTANCE_ID_BYTES];
    fill(&mut bytes).map_err(|err| format!("failed to generate MQTT client instance ID: {err}"))?;
    Ok(bytes)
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
    serve_bound_with_drain_timeout(servers, shutdown, GRACEFUL_SHUTDOWN_TIMEOUT).await
}

async fn serve_bound_with_drain_timeout<F>(
    servers: BoundServers,
    shutdown: F,
    drain_timeout: Duration,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send + 'static,
{
    let mcp_label = servers
        .mcp_listener
        .as_ref()
        .map_or_else(|| "stdio".to_owned(), |(_, addr)| addr.to_string());
    tracing::info!(ui_bind = %servers.ui_addr, mcp_bind = %mcp_label, "ot-mcp-gate listening");

    let stop_rx = servers.shutdown_tx.subscribe();
    let shutdown_tx = servers.shutdown_tx;
    let event_hub = servers.event_hub;
    let shutdown_event_hub = Arc::clone(&event_hub);
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        shutdown_event_hub.close();
        let _sent = shutdown_tx.send(true);
        tracing::info!("shutdown signal received, draining active connections");
    });

    let tick_task = spawn_demo_tick_task(servers.demo_sim, stop_rx.clone());
    let serve_fut = serve_listeners(
        servers.ui_listener,
        servers.web_ui_router,
        servers.mcp_listener,
        servers.mcp_router,
        servers.gate,
        event_hub,
        stop_rx.clone(),
        servers.stdio,
    );
    let outcome = race_with_drain_timeout(serve_fut, stop_rx, drain_timeout).await;

    shutdown_task.abort();
    if let Some(task) = tick_task {
        task.abort();
    }
    if tokio::time::timeout(CONNECTOR_SHUTDOWN_TIMEOUT, servers.connector.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(
            timeout_secs = CONNECTOR_SHUTDOWN_TIMEOUT.as_secs(),
            "outbound connector shutdown timed out"
        );
    }
    outcome
}

fn spawn_demo_tick_task(
    demo_sim: Option<Arc<SimConnector>>,
    mut rx: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    demo_sim.map(|sim| {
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
    })
}

async fn race_with_drain_timeout<F>(
    serve_fut: F,
    mut deadline_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<(), String>
where
    F: Future<Output = Result<(), String>> + Send,
{
    let drain_deadline = async move {
        drop(deadline_rx.wait_for(|stopped| *stopped).await);
        tokio::time::sleep(drain_timeout).await;
    };
    tokio::select! {
        res = serve_fut => res,
        () = drain_deadline => {
            tracing::warn!(
                timeout_ms = u64::try_from(drain_timeout.as_millis()).unwrap_or(u64::MAX),
                "graceful shutdown drain timed out; forcing connection close"
            );
            Ok(())
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper receives pre-bound listener handles and shutdown channels"
)]
async fn serve_listeners(
    ui_listener: TcpListener,
    web_ui_router: Router,
    mcp_listener: Option<(TcpListener, SocketAddr)>,
    mcp_router: Option<Router>,
    gate: Arc<dyn GateInbound>,
    event_hub: Arc<WebUiEventHub>,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    stdio: bool,
) -> Result<(), String> {
    if stdio {
        serve_stdio_pair(ui_listener, web_ui_router, gate, event_hub, stop_rx).await
    } else if let (Some((listener, _)), Some(router)) = (mcp_listener, mcp_router) {
        serve_http_pair(ui_listener, web_ui_router, listener, router, stop_rx).await
    } else {
        Err("internal error: MCP HTTP listener missing".to_owned())
    }
}

async fn serve_stdio_pair(
    ui_listener: TcpListener,
    web_ui_router: Router,
    gate: Arc<dyn GateInbound>,
    event_hub: Arc<WebUiEventHub>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let (stdio_done_tx, stdio_done_rx) = oneshot::channel::<()>();
    let mut ui_stop = stop_rx.clone();
    let ui_server = axum::serve(ui_listener, web_ui_router).with_graceful_shutdown(async move {
        tokio::select! {
            _ = ui_stop.wait_for(|stopped| *stopped) => {}
            _ = stdio_done_rx => {}
        }
    });
    let stdio_fut = async move {
        let res = tokio::select! {
            r = serve_stdio(gate) => r.map_err(|err| err.to_string()),
            _ = stop_rx.wait_for(|stopped| *stopped) => Ok(()),
        };
        event_hub.close();
        if let Err(()) = stdio_done_tx.send(()) {}
        res
    };
    let (ui_res, stdio_res) = tokio::join!(ui_server, stdio_fut);
    ui_res
        .map_err(|err| format!("Web UI server failed: {err}"))
        .and(stdio_res)
}

async fn serve_http_pair(
    ui_listener: TcpListener,
    web_ui_router: Router,
    mcp_listener: TcpListener,
    mcp_router: Router,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let mut mcp_stop = stop_rx.clone();
    let ui_server = axum::serve(ui_listener, web_ui_router).with_graceful_shutdown(async move {
        if stop_rx.wait_for(|stopped| *stopped).await.is_err() {}
    });
    let mcp_server = axum::serve(mcp_listener, mcp_router).with_graceful_shutdown(async move {
        if mcp_stop.wait_for(|stopped| *stopped).await.is_err() {}
    });
    let (ui_res, mcp_res) = tokio::join!(ui_server, mcp_server);
    ui_res
        .map_err(|err| format!("Web UI server failed: {err}"))
        .and_then(|()| mcp_res.map_err(|err| format!("MCP HTTP server failed: {err}")))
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

    #[tokio::test]
    async fn serve_bound_shuts_down_promptly_with_active_ui_and_mcp_sse_clients() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempdir().unwrap();
        let cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("sse-shutdown.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let servers = prepare_servers(cfg).await.unwrap();
        let ui_addr = servers.ui_addr;
        let mcp_addr = servers.mcp_listener.as_ref().unwrap().1;

        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(serve_bound(servers, async move {
            rx.await.unwrap();
        }));

        let mut ui_client = tokio::net::TcpStream::connect(ui_addr).await.unwrap();
        let ui_req = format!(
            "GET /api/events HTTP/1.1\r\nHost: {ui_addr}\r\nAccept: text/event-stream\r\n\r\n"
        );
        ui_client.write_all(ui_req.as_bytes()).await.unwrap();
        let mut ui_buf = [0_u8; 512];
        let ui_n = ui_client.read(&mut ui_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&ui_buf[..ui_n]).starts_with("HTTP/1.1 200 OK"));

        let mut mcp_client = tokio::net::TcpStream::connect(mcp_addr).await.unwrap();
        let mcp_req =
            format!("GET /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nAccept: text/event-stream\r\n\r\n");
        mcp_client.write_all(mcp_req.as_bytes()).await.unwrap();
        let mut mcp_buf = [0_u8; 512];
        let mcp_n = mcp_client.read(&mut mcp_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&mcp_buf[..mcp_n]).starts_with("HTTP/1.1 200 OK"));

        tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("daemon should shut down promptly despite active SSE clients")
            .unwrap()
            .unwrap();

        let mut ui_tail = Vec::new();
        let _ui_eof = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            ui_client.read_to_end(&mut ui_tail),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            ui_tail.is_empty() || ui_tail == b"0\r\n\r\n",
            "unexpected trailing bytes: {ui_tail:?}"
        );

        let mut mcp_tail = Vec::new();
        let _mcp_eof = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            mcp_client.read_to_end(&mut mcp_tail),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            mcp_tail.is_empty() || mcp_tail == b"0\r\n\r\n",
            "unexpected trailing bytes: {mcp_tail:?}"
        );
    }

    #[tokio::test]
    async fn serve_bound_with_drain_timeout_forces_exit_on_stalled_request() {
        let dir = tempdir().unwrap();
        let cfg = RuntimeConfig::from_demo_args(DemoArgs {
            ui_bind: "127.0.0.1:0".parse().unwrap(),
            mcp_bind: "127.0.0.1:0".parse().unwrap(),
            ui_auth_token: None,
            mcp_auth_token: None,
            audit_log: dir.path().join("drain.jsonl"),
            stdio: false,
            hitl_timeout_secs: 60,
        })
        .unwrap();
        let servers = prepare_servers(cfg).await.unwrap();
        let (tx, rx) = oneshot::channel();
        let stalled_future = std::future::pending::<Result<(), String>>();
        let (_, stop_rx) = tokio::sync::watch::channel(false);
        let (watch_tx, watch_rx) = tokio::sync::watch::channel(false);
        drop(stop_rx);
        drop(servers);

        let task = tokio::spawn(super::race_with_drain_timeout(
            stalled_future,
            watch_rx,
            std::time::Duration::from_millis(120),
        ));
        tokio::spawn(async move {
            rx.await.unwrap();
            watch_tx.send(true).unwrap();
        });
        tx.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .expect("drain timeout should force clean exit on stalled future")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn spawn_demo_tick_task_returns_handle_for_sim_and_stops_on_shutdown() {
        let (_none_tx, none_rx) = tokio::sync::watch::channel(false);
        assert!(super::spawn_demo_tick_task(None, none_rx).is_none());

        let sim =
            std::sync::Arc::new(ot_mcp_gate_outbound::sim::SimConnector::demo_plant().unwrap());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = super::spawn_demo_tick_task(Some(sim), rx)
            .expect("demo tick task should spawn when simulator is present");
        tx.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), handle)
            .await
            .expect("demo tick task should stop on shutdown")
            .unwrap();
    }

    #[test]
    fn generate_approval_boot_id_returns_distinct_values() {
        let first = super::generate_approval_boot_id().unwrap();
        let second = super::generate_approval_boot_id().unwrap();
        assert_ne!(first, second);
        assert_eq!(first.to_string().len(), 32);
        assert_eq!(second.to_string().len(), 32);
    }

    #[test]
    fn generate_mqtt_instance_id_returns_distinct_values_and_fails_closed_on_rng_error() {
        let first = super::generate_mqtt_instance_id().unwrap();
        let second = super::generate_mqtt_instance_id().unwrap();
        assert_ne!(first, second);
        assert_eq!(first.len(), super::MQTT_INSTANCE_ID_BYTES);

        let err = super::generate_mqtt_instance_id_with(|_buf| Err("rng unavailable")).unwrap_err();
        assert!(err.contains("MQTT client instance ID"));
        assert!(err.contains("rng unavailable"));
    }
}
