//! Pure-Rust MQTT and MQTTS Unified Namespace outbound connector adapter.

pub mod config;
pub mod payload;
mod transport;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

pub use config::{
    DEFAULT_MQTT_CLIENT_ID_MAX_BYTES, DEFAULT_MQTT_PORT, DEFAULT_MQTTS_PORT,
    MAX_MQTT_CLIENT_ID_BYTES, MqttAuth, MqttConnectorConfig, MqttMinTlsVersion,
    MqttProtocolVersion, MqttQos, parse_mqtt_endpoint,
};
pub use payload::{decode_payload, encode_payload};
use transport::{InboundPacket, MqttFramed, MqttTlsParams, OpenStreamParams, open_stream};

/// Channel capacity for outbound publish and shutdown commands.
const COMMAND_CHANNEL_CAPACITY: usize = 64;
const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_millis(200);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);

/// Cached inbound MQTT payload with UTC receive timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedPayload {
    /// Raw payload bytes received from the broker.
    pub bytes: Vec<u8>,
    /// UTC epoch milliseconds when the payload was received.
    pub received_utc_ms: u64,
}

type AckSender = oneshot::Sender<Result<(), GateError>>;
type PayloadCache = Arc<RwLock<BTreeMap<String, CachedPayload>>>;
type TopicAllowlist = Arc<RwLock<BTreeSet<String>>>;

#[derive(Debug)]
struct PendingTopicUpdate {
    remaining: u8,
    failed: Option<String>,
    ack: Option<AckSender>,
}

struct TopicDiff {
    added: BTreeSet<String>,
    removed: BTreeSet<String>,
}

#[derive(Debug)]
enum WorkerCommand {
    Publish {
        topic: String,
        payload: Vec<u8>,
        qos: MqttQos,
        retain: bool,
        ack: AckSender,
    },
    UpdateTopics {
        topics: BTreeSet<String>,
        ack: AckSender,
    },
    Shutdown,
}

#[derive(Debug)]
enum LoopEvent {
    Packet(Result<InboundPacket, GateError>),
    Command(Option<WorkerCommand>),
    PingTick,
}

#[derive(Debug, Clone)]
struct MqttReconnectSpec {
    config: MqttConnectorConfig,
    is_tls: bool,
    host: String,
    port: u16,
    keep_alive_secs: u16,
}

#[derive(Debug)]
struct WorkerState {
    framed: MqttFramed,
    allowlisted_topics: TopicAllowlist,
    cache: PayloadCache,
    keep_alive: Duration,
    reconnect: Option<MqttReconnectSpec>,
    next_pkid: u16,
    next_update_id: u64,
    pending_qos1: BTreeMap<u16, AckSender>,
    pending_qos2_rec: BTreeMap<u16, AckSender>,
    pending_qos2_comp: BTreeMap<u16, AckSender>,
    pending_topic_updates: BTreeMap<u64, PendingTopicUpdate>,
    pending_subacks: BTreeMap<u16, u64>,
    pending_unsubacks: BTreeMap<u16, u64>,
}

impl WorkerState {
    fn new(
        framed: MqttFramed,
        allowlisted_topics: TopicAllowlist,
        cache: PayloadCache,
        keep_alive: Duration,
    ) -> Self {
        Self {
            framed,
            allowlisted_topics,
            cache,
            keep_alive,
            reconnect: None,
            next_pkid: 2,
            next_update_id: 1,
            pending_qos1: BTreeMap::new(),
            pending_qos2_rec: BTreeMap::new(),
            pending_qos2_comp: BTreeMap::new(),
            pending_topic_updates: BTreeMap::new(),
            pending_subacks: BTreeMap::new(),
            pending_unsubacks: BTreeMap::new(),
        }
    }

    fn with_reconnect(mut self, spec: MqttReconnectSpec) -> Self {
        self.reconnect = Some(spec);
        self
    }

    fn alloc_pkid(&mut self) -> u16 {
        let pkid = self.next_pkid;
        let next = pkid.wrapping_add(1);
        self.next_pkid = if next == 0 { 1 } else { next };
        pkid
    }

    fn alloc_update_id(&mut self) -> u64 {
        let id = self.next_update_id;
        let next = id.wrapping_add(1);
        self.next_update_id = if next == 0 { 1 } else { next };
        id
    }

    fn fail_all_pending(&mut self, reason: &str) {
        fail_map(&mut self.pending_qos1, reason);
        fail_map(&mut self.pending_qos2_rec, reason);
        fail_map(&mut self.pending_qos2_comp, reason);
        self.pending_subacks.clear();
        self.pending_unsubacks.clear();
        let updates = std::mem::take(&mut self.pending_topic_updates);
        for (_, mut entry) in updates {
            if let Some(ack) = entry.ack.take() {
                send_ack(
                    ack,
                    Err(GateError::ConnectorError {
                        reason: reason.to_owned(),
                    }),
                );
            }
        }
    }

    async fn run(mut self, mut cmd_rx: mpsc::Receiver<WorkerCommand>) {
        let ping_every = self
            .keep_alive
            .checked_div(2)
            .unwrap_or(self.keep_alive)
            .max(Duration::from_millis(100));
        let mut ping_interval = tokio::time::interval(ping_every);
        ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let _first = ping_interval.tick().await;

        loop {
            let outcome = self
                .step_connected_event(&mut cmd_rx, &mut ping_interval)
                .await;
            match outcome {
                WorkerStep::Continue => {}
                WorkerStep::ExitClean => break,
                WorkerStep::Disconnected => {
                    if !self.reconnect_loop(&mut cmd_rx).await {
                        break;
                    }
                    ping_interval.reset();
                }
            }
        }
    }

    async fn step_connected_event(
        &mut self,
        cmd_rx: &mut mpsc::Receiver<WorkerCommand>,
        ping_interval: &mut tokio::time::Interval,
    ) -> WorkerStep {
        let event = tokio::select! {
            pkt = self.framed.read_packet() => LoopEvent::Packet(pkt),
            cmd = cmd_rx.recv() => LoopEvent::Command(cmd),
            _ = ping_interval.tick() => LoopEvent::PingTick,
        };
        match event {
            LoopEvent::Packet(pkt_res) => {
                if self.handle_packet_result(pkt_res).await {
                    WorkerStep::Continue
                } else {
                    WorkerStep::Disconnected
                }
            }
            LoopEvent::Command(Some(cmd)) => {
                let is_shutdown = matches!(cmd, WorkerCommand::Shutdown);
                if self.handle_command(cmd).await {
                    WorkerStep::Continue
                } else if is_shutdown {
                    WorkerStep::ExitClean
                } else {
                    WorkerStep::Disconnected
                }
            }
            LoopEvent::Command(None) => {
                let _res =
                    tokio::time::timeout(Duration::from_millis(250), self.framed.send_disconnect())
                        .await;
                self.fail_all_pending("MQTT worker command channel closed");
                WorkerStep::ExitClean
            }
            LoopEvent::PingTick => {
                if let Err(err) = self.framed.send_pingreq().await {
                    self.fail_all_pending(&err.to_string());
                    WorkerStep::Disconnected
                } else {
                    WorkerStep::Continue
                }
            }
        }
    }

    async fn handle_command(&mut self, cmd: WorkerCommand) -> bool {
        match cmd {
            WorkerCommand::Publish {
                topic,
                payload,
                qos,
                retain,
                ack,
            } => {
                self.handle_publish_command(topic, payload, qos, retain, ack)
                    .await
            }
            WorkerCommand::UpdateTopics { topics, ack } => {
                self.handle_update_topics_command(topics, ack).await
            }
            WorkerCommand::Shutdown => {
                let _res =
                    tokio::time::timeout(Duration::from_millis(250), self.framed.send_disconnect())
                        .await;
                self.fail_all_pending("MQTT connector shut down");
                false
            }
        }
    }

    async fn handle_update_topics_command(
        &mut self,
        topics: BTreeSet<String>,
        ack: AckSender,
    ) -> bool {
        let diff = match apply_topic_update(&self.allowlisted_topics, &self.cache, topics.clone()) {
            Ok(diff) => diff,
            Err(err) => {
                send_ack(ack, Err(err));
                return true;
            }
        };
        if let Some(spec) = &mut self.reconnect {
            spec.config.allowlisted_topics = topics;
        }
        if diff.removed.is_empty() && diff.added.is_empty() {
            send_ack(ack, Ok(()));
            return true;
        }
        let unsub_pkid = if diff.removed.is_empty() {
            None
        } else {
            let pkid = self.alloc_pkid();
            if let Err(err) = self.framed.send_unsubscribe(pkid, &diff.removed).await {
                let msg = err.to_string();
                send_ack(ack, Err(err));
                self.fail_all_pending(&msg);
                return false;
            }
            Some(pkid)
        };
        let sub_pkid = if diff.added.is_empty() {
            None
        } else {
            let pkid = self.alloc_pkid();
            if let Err(err) = self
                .framed
                .send_subscribe(pkid, &diff.added, MqttQos::AtLeastOnce)
                .await
            {
                let msg = err.to_string();
                send_ack(ack, Err(err));
                self.fail_all_pending(&msg);
                return false;
            }
            Some(pkid)
        };
        let remaining = u8::from(unsub_pkid.is_some()).saturating_add(u8::from(sub_pkid.is_some()));
        let update_id = self.alloc_update_id();
        drop(self.pending_topic_updates.insert(
            update_id,
            PendingTopicUpdate {
                remaining,
                failed: None,
                ack: Some(ack),
            },
        ));
        if let Some(pkid) = unsub_pkid {
            let _prev = self.pending_unsubacks.insert(pkid, update_id);
        }
        if let Some(pkid) = sub_pkid {
            let _prev = self.pending_subacks.insert(pkid, update_id);
        }
        true
    }

    async fn reconnect_loop(&mut self, cmd_rx: &mut mpsc::Receiver<WorkerCommand>) -> bool {
        if self.reconnect.is_none() {
            return false;
        }
        let mut backoff = INITIAL_RECONNECT_BACKOFF;
        loop {
            if !wait_backoff_or_command(cmd_rx, backoff, &self.allowlisted_topics, &self.cache)
                .await
            {
                return false;
            }
            let Some(mut spec) = self.reconnect.clone() else {
                return false;
            };
            match snapshot_allowlist(&self.allowlisted_topics) {
                Ok(snapshot) => {
                    spec.config.allowlisted_topics = snapshot;
                }
                Err(err) => {
                    self.fail_all_pending(&err.to_string());
                    return false;
                }
            }
            let connect_res = tokio::select! {
                res = connect_and_handshake(&spec, &self.allowlisted_topics, &self.cache) => Some(res),
                () = wait_shutdown_command(cmd_rx, &self.allowlisted_topics, &self.cache) => None,
            };
            let Some(res) = connect_res else {
                return false;
            };
            if let Ok(mut new_framed) = res {
                match snapshot_allowlist(&self.allowlisted_topics) {
                    Ok(current) if current != spec.config.allowlisted_topics => {
                        if let Some(rec) = &mut self.reconnect {
                            rec.config.allowlisted_topics = current;
                        }
                        let _disc = tokio::time::timeout(
                            Duration::from_millis(250),
                            new_framed.send_disconnect(),
                        )
                        .await;
                        backoff = INITIAL_RECONNECT_BACKOFF;
                        continue;
                    }
                    Ok(current) => {
                        if let Some(rec) = &mut self.reconnect {
                            rec.config.allowlisted_topics = current;
                        }
                        self.framed = new_framed;
                        return true;
                    }
                    Err(err) => {
                        self.fail_all_pending(&err.to_string());
                        return false;
                    }
                }
            }
            backoff = backoff.saturating_mul(2).min(MAX_RECONNECT_BACKOFF);
        }
    }

    async fn handle_publish_command(
        &mut self,
        topic: String,
        payload: Vec<u8>,
        qos: MqttQos,
        retain: bool,
        ack: AckSender,
    ) -> bool {
        let is_allowed = self
            .allowlisted_topics
            .read()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "mqtt_allowlist",
            })
            .map(|guard| guard.contains(&topic));
        match is_allowed {
            Ok(true) => {}
            Ok(false) => {
                send_ack(
                    ack,
                    Err(GateError::ConnectorError {
                        reason: format!("MQTT topic `{topic}` is not in connector allowlist"),
                    }),
                );
                return true;
            }
            Err(err) => {
                send_ack(ack, Err(err));
                return true;
            }
        }
        let pkid = if qos == MqttQos::AtMostOnce {
            0
        } else {
            self.alloc_pkid()
        };
        if let Err(err) = self
            .framed
            .send_publish(&topic, qos, retain, pkid, payload)
            .await
        {
            let msg = err.to_string();
            send_ack(ack, Err(err));
            self.fail_all_pending(&msg);
            return false;
        }
        match qos {
            MqttQos::AtMostOnce => {
                send_ack(ack, Ok(()));
            }
            MqttQos::AtLeastOnce => {
                drop(self.pending_qos1.insert(pkid, ack));
            }
            MqttQos::ExactlyOnce => {
                drop(self.pending_qos2_rec.insert(pkid, ack));
            }
        }
        true
    }

    async fn handle_packet_result(&mut self, pkt_res: Result<InboundPacket, GateError>) -> bool {
        let packet = match pkt_res {
            Ok(pkt) => pkt,
            Err(err) => {
                self.fail_all_pending(&err.to_string());
                return false;
            }
        };
        match packet {
            InboundPacket::Publish {
                topic,
                qos,
                pkid,
                payload,
            } => self.handle_inbound_publish(topic, qos, pkid, payload).await,
            InboundPacket::PubAck { pkid, ok, detail } => {
                resolve_ack(&mut self.pending_qos1, pkid, ok, "PUBACK", &detail);
                true
            }
            InboundPacket::PubRec { pkid, ok, detail } => {
                self.handle_pubrec(pkid, ok, &detail).await
            }
            InboundPacket::PubRel { pkid } => {
                if let Err(err) = self.framed.send_pubcomp(pkid).await {
                    self.fail_all_pending(&err.to_string());
                    false
                } else {
                    true
                }
            }
            InboundPacket::PubComp { pkid, ok, detail } => {
                resolve_ack(&mut self.pending_qos2_comp, pkid, ok, "PUBCOMP", &detail);
                true
            }
            InboundPacket::Disconnect { detail } => {
                self.fail_all_pending(&format!("broker disconnected: {detail}"));
                false
            }
            InboundPacket::PingResp => true,
            InboundPacket::ConnAck { .. } => {
                self.fail_all_pending("unexpected MQTT CONNACK received");
                false
            }
            InboundPacket::SubAck {
                pkid,
                all_ok,
                detail,
            } => self.handle_topic_ack(pkid, all_ok, "SUBACK", &detail, true),
            InboundPacket::UnsubAck {
                pkid,
                all_ok,
                detail,
            } => self.handle_topic_ack(pkid, all_ok, "UNSUBACK", &detail, false),
            InboundPacket::Unexpected { kind } => {
                self.fail_all_pending(&format!("unexpected MQTT {kind} packet received"));
                false
            }
        }
    }

    fn handle_topic_ack(
        &mut self,
        pkid: u16,
        ok: bool,
        kind: &str,
        detail: &str,
        is_sub: bool,
    ) -> bool {
        let update_id = if is_sub {
            self.pending_subacks.remove(&pkid)
        } else {
            self.pending_unsubacks.remove(&pkid)
        };
        let Some(update_id) = update_id else {
            self.fail_all_pending(&format!("unexpected MQTT {kind} received"));
            return false;
        };
        let Some(entry) = self.pending_topic_updates.get_mut(&update_id) else {
            return true;
        };
        if !ok && entry.failed.is_none() {
            entry.failed = Some(format!("MQTT broker rejected {kind} pkid {pkid}: {detail}"));
        }
        entry.remaining = entry.remaining.saturating_sub(1);
        if entry.remaining == 0
            && let Some(mut done) = self.pending_topic_updates.remove(&update_id)
            && let Some(ack) = done.ack.take()
        {
            match done.failed {
                Some(reason) => send_ack(ack, Err(GateError::ConnectorError { reason })),
                None => send_ack(ack, Ok(())),
            }
        }
        true
    }

    async fn handle_inbound_publish(
        &mut self,
        topic: String,
        qos: MqttQos,
        pkid: u16,
        payload: Vec<u8>,
    ) -> bool {
        if let Err(err) =
            cache_payload_if_allowlisted(&self.allowlisted_topics, &self.cache, topic, payload)
        {
            self.fail_all_pending(&err.to_string());
            return false;
        }
        let ack_res = match qos {
            MqttQos::AtMostOnce => Ok(()),
            MqttQos::AtLeastOnce => self.framed.send_puback(pkid).await,
            MqttQos::ExactlyOnce => self.framed.send_pubrec(pkid).await,
        };
        if let Err(err) = ack_res {
            self.fail_all_pending(&err.to_string());
            return false;
        }
        true
    }

    async fn handle_pubrec(&mut self, pkid: u16, ok: bool, detail: &str) -> bool {
        let Some(ack) = self.pending_qos2_rec.remove(&pkid) else {
            return true;
        };
        if !ok {
            send_ack(
                ack,
                Err(GateError::ConnectorError {
                    reason: format!("MQTT PUBREC rejected pkid {pkid}: {detail}"),
                }),
            );
            return true;
        }
        if let Err(err) = self.framed.send_pubrel(pkid).await {
            let msg = err.to_string();
            send_ack(ack, Err(err));
            self.fail_all_pending(&msg);
            return false;
        }
        drop(self.pending_qos2_comp.insert(pkid, ack));
        true
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerStep {
    Continue,
    Disconnected,
    ExitClean,
}

async fn wait_backoff_or_command(
    cmd_rx: &mut mpsc::Receiver<WorkerCommand>,
    delay: Duration,
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
) -> bool {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    loop {
        tokio::select! {
            () = &mut sleep => return true,
            cmd = cmd_rx.recv() => match cmd {
                Some(WorkerCommand::Shutdown) | None => return false,
                Some(WorkerCommand::Publish { ack, .. }) => {
                    send_ack(
                        ack,
                        Err(GateError::ConnectorError {
                            reason: "MQTT broker disconnected; reconnect in progress".to_owned(),
                        }),
                    );
                }
                Some(WorkerCommand::UpdateTopics { topics, ack }) => {
                    let res = apply_topic_update(allowlisted, cache, topics).map(|_diff| ());
                    send_ack(ack, res);
                }
            }
        }
    }
}

async fn wait_shutdown_command(
    cmd_rx: &mut mpsc::Receiver<WorkerCommand>,
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
) {
    loop {
        match cmd_rx.recv().await {
            Some(WorkerCommand::Shutdown) | None => return,
            Some(WorkerCommand::Publish { ack, .. }) => {
                send_ack(
                    ack,
                    Err(GateError::ConnectorError {
                        reason: "MQTT broker disconnected; reconnect in progress".to_owned(),
                    }),
                );
            }
            Some(WorkerCommand::UpdateTopics { topics, ack }) => {
                let res = apply_topic_update(allowlisted, cache, topics).map(|_diff| ());
                send_ack(ack, res);
            }
        }
    }
}

async fn connect_and_handshake(
    spec: &MqttReconnectSpec,
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
) -> Result<MqttFramed, GateError> {
    let stream = open_stream(OpenStreamParams {
        is_tls: spec.is_tls,
        host: &spec.host,
        port: spec.port,
        tls: MqttTlsParams {
            ca_pem: spec.config.tls_ca_pem.as_deref(),
            client_cert_pem: spec.config.tls_client_cert_pem.as_deref(),
            client_key_pem: spec
                .config
                .tls_client_key_pem
                .as_ref()
                .map(|key| key.as_slice()),
            min_version: spec.config.tls_min_version,
        },
        server_name_override: spec.config.tls_server_name.as_deref(),
        timeout: spec.config.request_timeout,
    })
    .await?;
    let mut framed = MqttFramed::new(stream, spec.config.protocol_version);
    perform_handshake(
        &mut framed,
        &spec.config,
        spec.keep_alive_secs,
        allowlisted,
        cache,
    )
    .await?;
    Ok(framed)
}

fn send_ack(ack: AckSender, result: Result<(), GateError>) {
    drop(ack.send(result));
}

fn fail_map(map: &mut BTreeMap<u16, AckSender>, reason: &str) {
    let entries = std::mem::take(map);
    for (_, ack) in entries {
        send_ack(
            ack,
            Err(GateError::ConnectorError {
                reason: reason.to_owned(),
            }),
        );
    }
}

fn resolve_ack(map: &mut BTreeMap<u16, AckSender>, pkid: u16, ok: bool, kind: &str, detail: &str) {
    let Some(ack) = map.remove(&pkid) else {
        return;
    };
    if ok {
        send_ack(ack, Ok(()));
    } else {
        send_ack(
            ack,
            Err(GateError::ConnectorError {
                reason: format!("MQTT {kind} rejected pkid {pkid}: {detail}"),
            }),
        );
    }
}

fn cache_payload_if_allowlisted(
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
    topic: String,
    bytes: Vec<u8>,
) -> Result<(), GateError> {
    let allow_guard = allowlisted
        .read()
        .map_err(|_poison| GateError::InternalLockPoisoned {
            context: "mqtt_allowlist",
        })?;
    if !allow_guard.contains(&topic) {
        return Ok(());
    }
    let received_utc_ms = now_utc_ms()?;
    let mut cache_guard = cache
        .write()
        .map_err(|_poison| GateError::InternalLockPoisoned {
            context: "mqtt_cache",
        })?;
    drop(cache_guard.insert(
        topic,
        CachedPayload {
            bytes,
            received_utc_ms,
        },
    ));
    Ok(())
}

fn apply_topic_update(
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
    new_topics: BTreeSet<String>,
) -> Result<TopicDiff, GateError> {
    let mut allow_guard =
        allowlisted
            .write()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "mqtt_allowlist",
            })?;
    let added = new_topics.difference(&*allow_guard).cloned().collect();
    let removed = allow_guard.difference(&new_topics).cloned().collect();
    *allow_guard = new_topics;
    let mut cache_guard = cache
        .write()
        .map_err(|_poison| GateError::InternalLockPoisoned {
            context: "mqtt_cache",
        })?;
    cache_guard.retain(|topic, _| allow_guard.contains(topic));
    Ok(TopicDiff { added, removed })
}

fn snapshot_allowlist(allowlisted: &TopicAllowlist) -> Result<BTreeSet<String>, GateError> {
    let guard = allowlisted
        .read()
        .map_err(|_poison| GateError::InternalLockPoisoned {
            context: "mqtt_allowlist",
        })?;
    Ok(guard.clone())
}

fn now_utc_ms() -> Result<u64, GateError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| GateError::ConnectorError {
            reason: format!("system clock before UNIX epoch: {err}"),
        })?;
    u64::try_from(elapsed.as_millis()).map_err(|err| GateError::ConnectorError {
        reason: format!("system clock UTC milliseconds overflow u64: {err}"),
    })
}

async fn perform_handshake(
    framed: &mut MqttFramed,
    config: &MqttConnectorConfig,
    keep_alive_secs: u16,
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
) -> Result<(), GateError> {
    tokio::time::timeout(config.request_timeout, async {
        framed
            .send_connect(&config.client_id, keep_alive_secs, &config.auth)
            .await?;
        match framed.read_packet().await? {
            InboundPacket::ConnAck { ok: true, .. } => {}
            InboundPacket::ConnAck { ok: false, detail } => {
                return Err(GateError::ConnectorError {
                    reason: format!("MQTT broker rejected CONNECT: {detail}"),
                });
            }
            other @ (InboundPacket::SubAck { .. }
            | InboundPacket::UnsubAck { .. }
            | InboundPacket::Publish { .. }
            | InboundPacket::PubAck { .. }
            | InboundPacket::PubRec { .. }
            | InboundPacket::PubRel { .. }
            | InboundPacket::PubComp { .. }
            | InboundPacket::PingResp
            | InboundPacket::Disconnect { .. }
            | InboundPacket::Unexpected { .. }) => {
                return Err(GateError::ConnectorError {
                    reason: format!("expected MQTT CONNACK, received {other:?}"),
                });
            }
        }
        if !config.allowlisted_topics.is_empty() {
            let subscribe_pkid = 1_u16;
            framed
                .send_subscribe(
                    subscribe_pkid,
                    &config.allowlisted_topics,
                    MqttQos::AtLeastOnce,
                )
                .await?;
            await_suback(framed, subscribe_pkid, allowlisted, cache).await?;
        }
        Ok(())
    })
    .await
    .map_err(|err| GateError::ConnectorError {
        reason: format!("MQTT CONNECT/SUBSCRIBE handshake timed out: {err}"),
    })?
}

async fn await_suback(
    framed: &mut MqttFramed,
    expected_pkid: u16,
    allowlisted: &TopicAllowlist,
    cache: &PayloadCache,
) -> Result<(), GateError> {
    loop {
        match framed.read_packet().await? {
            InboundPacket::SubAck {
                pkid,
                all_ok: true,
                detail: _,
            } if pkid == expected_pkid => return Ok(()),
            InboundPacket::SubAck {
                pkid,
                all_ok: false,
                detail,
            } if pkid == expected_pkid => {
                return Err(GateError::ConnectorError {
                    reason: format!("MQTT broker rejected SUBSCRIBE: {detail}"),
                });
            }
            InboundPacket::Publish {
                topic,
                qos,
                pkid,
                payload,
            } => {
                cache_payload_if_allowlisted(allowlisted, cache, topic, payload)?;
                match qos {
                    MqttQos::AtMostOnce => {}
                    MqttQos::AtLeastOnce => framed.send_puback(pkid).await?,
                    MqttQos::ExactlyOnce => framed.send_pubrec(pkid).await?,
                }
            }
            InboundPacket::PubRel { pkid } => {
                framed.send_pubcomp(pkid).await?;
            }
            other @ (InboundPacket::ConnAck { .. }
            | InboundPacket::SubAck { .. }
            | InboundPacket::UnsubAck { .. }
            | InboundPacket::PubAck { .. }
            | InboundPacket::PubRec { .. }
            | InboundPacket::PubComp { .. }
            | InboundPacket::PingResp
            | InboundPacket::Disconnect { .. }
            | InboundPacket::Unexpected { .. }) => {
                return Err(GateError::ConnectorError {
                    reason: format!("expected MQTT SUBACK, received {other:?}"),
                });
            }
        }
    }
}

/// Fail-closed MQTT / MQTTS outbound connector implementing [`OtConnector`].
#[derive(Debug)]
pub struct MqttConnector {
    config: MqttConnectorConfig,
    allowlisted_topics: TopicAllowlist,
    cache: PayloadCache,
    cmd_tx: mpsc::Sender<WorkerCommand>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl MqttConnector {
    /// Connects to the configured broker, subscribes strictly to
    /// `config.allowlisted_topics`, and starts the background I/O loop.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnsupportedProtocol`], [`GateError::InvalidEndpointUri`],
    /// or [`GateError::ConnectorError`] on validation, network, TLS, or protocol failures.
    pub async fn connect(config: MqttConnectorConfig) -> Result<Self, GateError> {
        let (is_tls, host, port, keep_alive_secs) = config.validate()?;
        let spec = MqttReconnectSpec {
            config: config.clone(),
            is_tls,
            host,
            port,
            keep_alive_secs,
        };
        let allowlisted_topics: TopicAllowlist =
            Arc::new(RwLock::new(config.allowlisted_topics.clone()));
        let cache: PayloadCache = Arc::new(RwLock::new(BTreeMap::new()));
        let framed = connect_and_handshake(&spec, &allowlisted_topics, &cache).await?;

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let worker = WorkerState::new(
            framed,
            Arc::clone(&allowlisted_topics),
            Arc::clone(&cache),
            config.keep_alive,
        )
        .with_reconnect(spec);
        let handle = tokio::spawn(worker.run(cmd_rx));
        Ok(Self {
            config,
            allowlisted_topics,
            cache,
            cmd_tx,
            task: Mutex::new(Some(handle)),
        })
    }

    /// Atomically replaces the allowlisted topic set and evicts removed topics from the payload
    /// cache, sending `UNSUBSCRIBE` for removed topics and `SUBSCRIBE` for added topics on the
    /// live broker session without disrupting in-flight `QoS` 1/2 acknowledgements.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if the background worker is stopped, the update
    /// times out, or the broker rejects `SUBSCRIBE` / `UNSUBSCRIBE`.
    pub async fn update_topics(&self, new_topics: BTreeSet<String>) -> Result<(), GateError> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let command = WorkerCommand::UpdateTopics {
            topics: new_topics,
            ack: ack_tx,
        };
        tokio::time::timeout(self.config.request_timeout, async {
            self.cmd_tx
                .send(command)
                .await
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("MQTT connector background task is no longer running: {err}"),
                })?;
            ack_rx.await.map_err(|err| GateError::ConnectorError {
                reason: format!("MQTT topic update acknowledgment channel dropped: {err}"),
            })?
        })
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT topic update timed out: {err}"),
        })?
    }

    /// Requests graceful broker disconnection and awaits background task exit.
    pub async fn shutdown(&self) {
        let _send =
            tokio::time::timeout(SHUTDOWN_TIMEOUT, self.cmd_tx.send(WorkerCommand::Shutdown)).await;
        let handle = match self.task.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => None,
        };
        if let Some(mut join) = handle
            && tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut join)
                .await
                .is_err()
        {
            join.abort();
        }
    }

    /// Returns a snapshot of the cached inbound payload for `topic`, if present.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the cache lock is poisoned.
    pub fn cached_payload(&self, topic: &str) -> Result<Option<CachedPayload>, GateError> {
        let guard = self
            .cache
            .read()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "mqtt_cache",
            })?;
        Ok(guard.get(topic).cloned())
    }

    fn verify_endpoint_and_topic(
        &self,
        endpoint: &EndpointUri,
        node: &str,
    ) -> Result<(), GateError> {
        drop(parse_mqtt_endpoint(endpoint)?);
        if endpoint != &self.config.endpoint {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "endpoint mismatch: expected `{}`, got `{endpoint}`",
                    self.config.endpoint
                ),
            });
        }
        let allow_guard =
            self.allowlisted_topics
                .read()
                .map_err(|_poison| GateError::InternalLockPoisoned {
                    context: "mqtt_allowlist",
                })?;
        if !allow_guard.contains(node) {
            return Err(GateError::ConnectorError {
                reason: format!("MQTT topic `{node}` is not in connector allowlist"),
            });
        }
        Ok(())
    }

    fn read_cached_value(
        &self,
        endpoint: &EndpointUri,
        node: &str,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        self.verify_endpoint_and_topic(endpoint, node)?;
        let Some(entry) = self.cached_payload(node)? else {
            return Err(GateError::ConnectorError {
                reason: format!("no cached MQTT payload available for topic `{node}`"),
            });
        };
        if let Some(max_age) = self.config.max_payload_age {
            let now_ms = now_utc_ms()?;
            let age_ms = now_ms.saturating_sub(entry.received_utc_ms);
            let max_age_ms = u64::try_from(max_age.as_millis()).unwrap_or(u64::MAX);
            if is_payload_stale(age_ms, max_age_ms) {
                return Err(GateError::ConnectorError {
                    reason: format!(
                        "cached MQTT payload for topic `{node}` is stale ({age_ms}ms > {max_age_ms}ms)"
                    ),
                });
            }
        }
        decode_payload(&entry.bytes, expected_type)
    }

    async fn publish_value(
        &self,
        endpoint: &EndpointUri,
        node: &str,
        value: &TagValue,
    ) -> Result<(), GateError> {
        self.verify_endpoint_and_topic(endpoint, node)?;
        let payload = encode_payload(value)?;
        let (ack_tx, ack_rx) = oneshot::channel();
        let command = WorkerCommand::Publish {
            topic: node.to_owned(),
            payload,
            qos: self.config.publish_qos,
            retain: self.config.publish_retain,
            ack: ack_tx,
        };
        tokio::time::timeout(self.config.request_timeout, async {
            self.cmd_tx
                .send(command)
                .await
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("MQTT connector background task is no longer running: {err}"),
                })?;
            ack_rx.await.map_err(|err| GateError::ConnectorError {
                reason: format!("MQTT publish acknowledgment channel dropped: {err}"),
            })?
        })
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MQTT publish to `{node}` timed out: {err}"),
        })?
    }
}

const fn is_payload_stale(age_ms: u64, max_age_ms: u64) -> bool {
    age_ms > max_age_ms
}

impl Drop for MqttConnector {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.task.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl OtConnector for MqttConnector {
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move { self.read_cached_value(endpoint, node, expected_type) })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move { self.publish_value(endpoint, node, value).await })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, RwLock};
    use std::time::Duration;

    use bytes::BytesMut;
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;
    use rumqttc::mqttbytes::{QoS as V4QoS, v4};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, oneshot};

    use super::transport::{InboundPacket, MAX_PACKET_SIZE, MqttFramed, MqttStream};
    use super::{
        MqttAuth, MqttConnector, MqttConnectorConfig, MqttMinTlsVersion, MqttProtocolVersion,
        MqttQos, WorkerCommand, WorkerState, fail_map, perform_handshake, resolve_ack,
    };

    async fn await_2s<F: Future>(fut: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(2), fut)
            .await
            .expect("timed out awaiting future")
    }

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ((server, _), client) =
            tokio::try_join!(listener.accept(), TcpStream::connect(addr)).unwrap();
        (client, server)
    }

    async fn write_v4(stream: &mut TcpStream, pkt: &v4::Packet) {
        let mut buf = BytesMut::new();
        let _len = pkt.write(&mut buf, MAX_PACKET_SIZE).unwrap();
        stream.write_all(&buf).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn read_v4(stream: &mut TcpStream, buf: &mut BytesMut) -> v4::Packet {
        loop {
            match v4::Packet::read(buf, MAX_PACKET_SIZE) {
                Ok(pkt) => return pkt,
                Err(rumqttc::mqttbytes::Error::InsufficientBytes(_)) => {
                    let n = tokio::time::timeout(Duration::from_secs(2), stream.read_buf(buf))
                        .await
                        .expect("timed out reading MQTT v4 packet")
                        .unwrap();
                    assert!(n > 0);
                }
                Err(err) => panic!("unexpected v4 decode error: {err}"),
            }
        }
    }

    fn make_config(endpoint: EndpointUri) -> MqttConnectorConfig {
        let mut topics = BTreeSet::new();
        topics.insert("plant/t".to_owned());
        MqttConnectorConfig {
            endpoint,
            client_id: "unit-client".to_owned(),
            protocol_version: MqttProtocolVersion::V311,
            allowlisted_topics: topics,
            publish_qos: MqttQos::AtMostOnce,
            publish_retain: false,
            keep_alive: Duration::from_millis(100),
            request_timeout: Duration::from_secs(1),
            max_payload_age: None,
            tls_ca_pem: None,
            tls_client_cert_pem: None,
            tls_client_key_pem: None,
            tls_server_name: None,
            tls_min_version: MqttMinTlsVersion::default(),
            auth: MqttAuth::default(),
        }
    }

    #[test]
    fn resolve_ack_and_fail_map_handle_pending_entries() {
        let mut map = BTreeMap::new();
        resolve_ack(&mut map, 99, true, "PUBACK", "ok");

        let (tx_ok, mut rx_ok) = oneshot::channel();
        map.insert(1, tx_ok);
        resolve_ack(&mut map, 1, true, "PUBACK", "ok");
        rx_ok.try_recv().unwrap().unwrap();

        let (tx_err, mut rx_err) = oneshot::channel();
        map.insert(2, tx_err);
        resolve_ack(&mut map, 2, false, "PUBACK", "denied");
        assert!(matches!(
            rx_err.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));

        let (tx_fail, mut rx_fail) = oneshot::channel();
        map.insert(3, tx_fail);
        fail_map(&mut map, "dropped");
        assert!(map.is_empty());
        assert!(matches!(
            rx_fail.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(super::now_utc_ms().unwrap() > 1_700_000_000_000);
        assert!(!super::is_payload_stale(49, 50));
        assert!(!super::is_payload_stale(50, 50));
        assert!(super::is_payload_stale(51, 50));
    }

    #[tokio::test]
    async fn worker_alloc_pkid_wraps_and_handles_qos0_and_qos1_publishes() {
        let (client, mut server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let mut allow = BTreeSet::new();
        allow.insert("plant/t".to_owned());
        let allow = Arc::new(RwLock::new(allow));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker =
            WorkerState::new(framed, allow, Arc::clone(&cache), Duration::from_secs(10));

        worker.next_pkid = u16::MAX;
        assert_eq!(worker.alloc_pkid(), u16::MAX);
        assert_eq!(worker.alloc_pkid(), 1);

        let (tx0, mut rx0) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::Publish {
                    topic: "plant/t".to_owned(),
                    payload: b"1".to_vec(),
                    qos: MqttQos::AtMostOnce,
                    retain: false,
                    ack: tx0,
                })
                .await
        );
        rx0.try_recv().unwrap().unwrap();

        let (tx1, mut rx1) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::Publish {
                    topic: "plant/t".to_owned(),
                    payload: b"2".to_vec(),
                    qos: MqttQos::AtLeastOnce,
                    retain: false,
                    ack: tx1,
                })
                .await
        );
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubAck {
                    pkid: 2,
                    ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        rx1.try_recv().unwrap().unwrap();

        let mut sbuf = BytesMut::new();
        assert!(matches!(
            read_v4(&mut server, &mut sbuf).await,
            v4::Packet::Publish(ref p) if p.pkid == 0
        ));
        assert!(matches!(
            read_v4(&mut server, &mut sbuf).await,
            v4::Packet::Publish(ref p) if p.pkid == 2
        ));
    }

    #[tokio::test]
    async fn worker_handles_qos2_outbound_and_inbound_flows() {
        let (client, mut server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let mut allow = BTreeSet::new();
        allow.insert("plant/t".to_owned());
        let allow = Arc::new(RwLock::new(allow));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker =
            WorkerState::new(framed, allow, Arc::clone(&cache), Duration::from_secs(10));

        let (tx_rec_ok, mut rx_rec_ok) = oneshot::channel();
        worker.pending_qos2_rec.insert(43, tx_rec_ok);
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubRec {
                    pkid: 43,
                    ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubComp {
                    pkid: 43,
                    ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        rx_rec_ok.try_recv().unwrap().unwrap();

        let (tx_rec_err, mut rx_rec_err) = oneshot::channel();
        worker.pending_qos2_rec.insert(44, tx_rec_err);
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubRec {
                    pkid: 44,
                    ok: false,
                    detail: "rejected".to_owned(),
                }))
                .await
        );
        assert!(matches!(
            rx_rec_err.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubRec {
                    pkid: 999,
                    ok: true,
                    detail: "unknown".to_owned(),
                }))
                .await
        );

        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::Publish {
                    topic: "plant/t".to_owned(),
                    qos: MqttQos::ExactlyOnce,
                    pkid: 55,
                    payload: b"7".to_vec(),
                }))
                .await
        );
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PubRel { pkid: 55 }))
                .await
        );
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::PingResp))
                .await
        );

        let mut sbuf = BytesMut::new();
        assert!(matches!(
            read_v4(&mut server, &mut sbuf).await,
            v4::Packet::PubRel(ref p) if p.pkid == 43
        ));
        assert!(matches!(
            read_v4(&mut server, &mut sbuf).await,
            v4::Packet::PubRec(ref p) if p.pkid == 55
        ));
        assert!(matches!(
            read_v4(&mut server, &mut sbuf).await,
            v4::Packet::PubComp(ref p) if p.pkid == 55
        ));
    }

    #[tokio::test]
    async fn worker_stops_on_disconnect_unexpected_or_io_error() {
        let (client, _server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker = WorkerState::new(
            framed,
            Arc::new(RwLock::new(BTreeSet::new())),
            cache,
            Duration::from_secs(10),
        );

        let (q1_tx, mut q1_rx) = oneshot::channel();
        let (q2r_tx, mut q2r_rx) = oneshot::channel();
        let (q2c_tx, mut q2c_rx) = oneshot::channel();
        worker.pending_qos1.insert(1, q1_tx);
        worker.pending_qos2_rec.insert(2, q2r_tx);
        worker.pending_qos2_comp.insert(3, q2c_tx);
        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::Disconnect {
                    detail: "bye".to_owned(),
                }))
                .await
        );
        assert!(matches!(
            q1_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            q2r_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            q2c_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::ConnAck {
                    ok: true,
                    detail: "dup".to_owned(),
                }))
                .await
        );
        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::SubAck {
                    pkid: 1,
                    all_ok: true,
                    detail: "dup".to_owned(),
                }))
                .await
        );
        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::Unexpected { kind: "PINGREQ" }))
                .await
        );
        assert!(
            !worker
                .handle_packet_result(Err(GateError::ConnectorError {
                    reason: "io".to_owned(),
                }))
                .await
        );
    }

    #[tokio::test]
    async fn worker_loop_sends_ping_and_exits_when_command_channel_closes() {
        let (client, mut server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let worker = WorkerState::new(
            framed,
            Arc::new(RwLock::new(BTreeSet::new())),
            cache,
            Duration::from_millis(100),
        );
        let (tx, rx) = mpsc::channel(4);
        let task = tokio::spawn(worker.run(rx));

        let mut sbuf = BytesMut::new();
        let pkt = tokio::time::timeout(Duration::from_secs(5), read_v4(&mut server, &mut sbuf))
            .await
            .unwrap();
        assert!(matches!(pkt, v4::Packet::PingReq));
        write_v4(&mut server, &v4::Packet::PingResp).await;
        let mut sync_pub = v4::Publish::new("plant/sync", V4QoS::AtLeastOnce, b"0".to_vec());
        sync_pub.pkid = 7;
        write_v4(&mut server, &v4::Packet::Publish(sync_pub)).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let sync_reply = read_v4(&mut server, &mut sbuf).await;
                if matches!(sync_reply, v4::Packet::PubAck(ref a) if a.pkid == 7) {
                    break;
                }
                assert!(matches!(sync_reply, v4::Packet::PingReq));
            }
        })
        .await
        .unwrap();

        drop(tx);
        let got_disconnect = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let next_pkt = read_v4(&mut server, &mut sbuf).await;
                if matches!(next_pkt, v4::Packet::Disconnect) {
                    return true;
                }
                assert!(
                    matches!(next_pkt, v4::Packet::PingReq),
                    "unexpected packet while awaiting Disconnect: {next_pkt:?}"
                );
            }
        })
        .await
        .unwrap();
        assert!(got_disconnect);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn handshake_caches_pre_suback_publishes_and_times_out_when_stalled() {
        let (client, mut server) = loopback_pair().await;
        let endpoint = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let config = make_config(endpoint.clone());
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut sbuf = BytesMut::new();
            let _conn = read_v4(&mut server, &mut sbuf).await;
            write_v4(
                &mut server,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            let _sub = read_v4(&mut server, &mut sbuf).await;
            let mut p0 = v4::Publish::new("plant/t", V4QoS::AtMostOnce, b"1".to_vec());
            p0.pkid = 0;
            write_v4(&mut server, &v4::Packet::Publish(p0)).await;
            let mut p1 = v4::Publish::new("plant/t", V4QoS::AtLeastOnce, b"2".to_vec());
            p1.pkid = 10;
            write_v4(&mut server, &v4::Packet::Publish(p1)).await;
            let _ack1 = read_v4(&mut server, &mut sbuf).await;
            let mut p2 = v4::Publish::new("plant/t", V4QoS::ExactlyOnce, b"3".to_vec());
            p2.pkid = 11;
            write_v4(&mut server, &v4::Packet::Publish(p2)).await;
            let _rec2 = read_v4(&mut server, &mut sbuf).await;
            write_v4(&mut server, &v4::Packet::PubRel(v4::PubRel::new(11))).await;
            let _comp2 = read_v4(&mut server, &mut sbuf).await;
            write_v4(
                &mut server,
                &v4::Packet::SubAck(v4::SubAck::new(
                    1,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;
            drop(done_rx.await);
        });
        let mut framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let allow_hs = Arc::new(RwLock::new(config.allowlisted_topics.clone()));
        perform_handshake(&mut framed, &config, 1, &allow_hs, &cache)
            .await
            .unwrap();
        done_tx.send(()).unwrap();
        server_task.await.unwrap();
        assert_eq!(cache.read().unwrap().get("plant/t").unwrap().bytes, b"3");

        let mut timeout_cfg = make_config(endpoint);
        timeout_cfg.request_timeout = Duration::from_millis(100);
        let (c_to, mut s_to) = loopback_pair().await;
        let (to_tx, to_rx) = oneshot::channel::<()>();
        let t_to = tokio::spawn(async move {
            let mut sb = BytesMut::new();
            let _conn = read_v4(&mut s_to, &mut sb).await;
            drop(to_rx.await);
        });
        let mut f_to = MqttFramed::new(MqttStream::Plain(c_to), MqttProtocolVersion::V311);
        let timeout_err = perform_handshake(&mut f_to, &timeout_cfg, 1, &allow_hs, &cache)
            .await
            .unwrap_err();
        assert!(
            matches!(&timeout_err, GateError::ConnectorError { reason } if reason.contains("timed out")),
            "unexpected handshake timeout error: {timeout_err:?}"
        );
        to_tx.send(()).unwrap();
        t_to.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_rejects_bad_connack_suback_and_unexpected_packets() {
        let endpoint = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let config = make_config(endpoint);
        let cache = Arc::new(RwLock::new(BTreeMap::new()));

        for (reply, expected_reason) in [
            (
                v4::Packet::ConnAck(v4::ConnAck::new(
                    v4::ConnectReturnCode::NotAuthorized,
                    false,
                )),
                "rejected CONNECT",
            ),
            (v4::Packet::PingResp, "expected MQTT CONNACK"),
        ] {
            let (c, mut s) = loopback_pair().await;
            let (done_tx, done_rx) = oneshot::channel::<()>();
            let t = tokio::spawn(async move {
                let mut sb = BytesMut::new();
                let _conn = read_v4(&mut s, &mut sb).await;
                write_v4(&mut s, &reply).await;
                drop(done_rx.await);
            });
            let mut f = MqttFramed::new(MqttStream::Plain(c), MqttProtocolVersion::V311);
            let allow_err = Arc::new(RwLock::new(config.allowlisted_topics.clone()));
            let err = perform_handshake(&mut f, &config, 1, &allow_err, &cache)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, GateError::ConnectorError { reason } if reason.contains(expected_reason)),
                "expected `{expected_reason}`, got {err:?}"
            );
            done_tx.send(()).unwrap();
            t.await.unwrap();
        }

        for (sub_reply, expected_reason) in [
            (
                v4::Packet::SubAck(v4::SubAck::new(1, vec![v4::SubscribeReasonCode::Failure])),
                "rejected SUBSCRIBE",
            ),
            (
                v4::Packet::SubAck(v4::SubAck::new(
                    99,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
                "expected MQTT SUBACK",
            ),
            (
                v4::Packet::SubAck(v4::SubAck::new(99, vec![v4::SubscribeReasonCode::Failure])),
                "expected MQTT SUBACK",
            ),
            (v4::Packet::PingResp, "expected MQTT SUBACK"),
        ] {
            let (c, mut s) = loopback_pair().await;
            let (done_tx, done_rx) = oneshot::channel::<()>();
            let t = tokio::spawn(async move {
                let mut sb = BytesMut::new();
                let _conn = read_v4(&mut s, &mut sb).await;
                write_v4(
                    &mut s,
                    &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
                )
                .await;
                let _sub = read_v4(&mut s, &mut sb).await;
                write_v4(&mut s, &sub_reply).await;
                drop(done_rx.await);
            });
            let mut f = MqttFramed::new(MqttStream::Plain(c), MqttProtocolVersion::V311);
            let allow_err = Arc::new(RwLock::new(config.allowlisted_topics.clone()));
            let err = perform_handshake(&mut f, &config, 1, &allow_err, &cache)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, GateError::ConnectorError { reason } if reason.contains(expected_reason)),
                "expected `{expected_reason}`, got {err:?}"
            );
            done_tx.send(()).unwrap();
            t.await.unwrap();
        }
    }

    #[tokio::test]
    async fn connector_rejects_endpoint_mismatch_and_drop_aborts_worker() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut sb = BytesMut::new();
            let _conn = read_v4(&mut s, &mut sb).await;
            write_v4(
                &mut s,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            let _sub = read_v4(&mut s, &mut sb).await;
            let mut initial = v4::Publish::new("plant/t", V4QoS::AtMostOnce, b"42".to_vec());
            initial.pkid = 0;
            write_v4(&mut s, &v4::Packet::Publish(initial)).await;
            write_v4(
                &mut s,
                &v4::Packet::SubAck(v4::SubAck::new(
                    1,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;
            let pub_pkt = loop {
                let pkt = read_v4(&mut s, &mut sb).await;
                if let v4::Packet::Publish(p) = pkt {
                    break p;
                }
                assert!(matches!(pkt, v4::Packet::PingReq));
            };
            assert_eq!(pub_pkt.topic, "plant/t");
            assert_eq!(pub_pkt.payload.as_ref(), b"5");
            loop {
                let pkt = read_v4(&mut s, &mut sb).await;
                if matches!(pkt, v4::Packet::Disconnect) {
                    break;
                }
                assert!(matches!(pkt, v4::Packet::PingReq));
            }
            drop(done_rx.await);
        });

        let endpoint = EndpointUri::parse(&format!("mqtt://{addr}")).unwrap();
        let connector = MqttConnector::connect(make_config(endpoint.clone()))
            .await
            .unwrap();

        assert_eq!(
            connector.cached_payload("plant/t").unwrap().unwrap().bytes,
            b"42"
        );
        assert_eq!(
            connector
                .read(&endpoint, "plant/t", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(42)
        );

        let other = EndpointUri::parse("mqtt://127.0.0.1:19999").unwrap();
        let mismatch_err = connector
            .read(&other, "plant/t", DataType::Int64)
            .await
            .unwrap_err();
        assert!(
            matches!(&mismatch_err, GateError::ConnectorError { reason } if reason.contains("endpoint mismatch")),
            "unexpected endpoint mismatch error: {mismatch_err:?}"
        );
        connector
            .write(&endpoint, "plant/t", &TagValue::Int64(5))
            .await
            .unwrap();
        connector.shutdown().await;
        assert!(
            connector
                .write(&endpoint, "plant/t", &TagValue::Int64(6))
                .await
                .is_err()
        );
        done_tx.send(()).unwrap();
        server.await.unwrap();

        let (abort_tx, abort_rx) = oneshot::channel::<()>();
        let (dummy_tx, _dummy_rx) = mpsc::channel(1);
        let dummy = MqttConnector {
            allowlisted_topics: Arc::new(RwLock::new(BTreeSet::new())),
            config: make_config(endpoint),
            cache: Arc::new(RwLock::new(BTreeMap::new())),
            cmd_tx: dummy_tx,
            task: std::sync::Mutex::new(Some(tokio::spawn(async move {
                let _hold = abort_tx;
                std::future::pending::<()>().await;
            }))),
        };
        drop(dummy);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), abort_rx)
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn wait_backoff_and_reconnect_loop_handle_recovery_and_shutdown() {
        let (tx, mut rx) = mpsc::channel(4);
        let (allow_b, cache_b) = (
            Arc::new(RwLock::new(BTreeSet::new())),
            Arc::new(RwLock::new(BTreeMap::new())),
        );
        let wait_ok =
            super::wait_backoff_or_command(&mut rx, Duration::from_millis(5), &allow_b, &cache_b);
        assert!(wait_ok.await);

        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(WorkerCommand::Publish {
            topic: "plant/t".to_owned(),
            payload: b"1".to_vec(),
            qos: MqttQos::AtMostOnce,
            retain: false,
            ack: ack_tx,
        })
        .await
        .unwrap();
        tx.send(WorkerCommand::Shutdown).await.unwrap();
        let wait_stop =
            super::wait_backoff_or_command(&mut rx, Duration::from_secs(1), &allow_b, &cache_b);
        assert!(!wait_stop.await);
        assert!(await_2s(ack_rx).await.unwrap().is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut sb = BytesMut::new();
            let _conn = read_v4(&mut s, &mut sb).await;
            write_v4(
                &mut s,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            let _sub = read_v4(&mut s, &mut sb).await;
            write_v4(
                &mut s,
                &v4::Packet::SubAck(v4::SubAck::new(
                    1,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let (c_dead, s_dead) = loopback_pair().await;
        drop(s_dead);
        let dead_framed = MqttFramed::new(MqttStream::Plain(c_dead), MqttProtocolVersion::V311);
        let ep = EndpointUri::parse(&format!("mqtt://{addr}")).unwrap();
        let cfg = make_config(ep);
        let (is_tls, host, port, keep_alive_secs) = cfg.validate().unwrap();
        let spec = super::MqttReconnectSpec {
            is_tls,
            host,
            port,
            keep_alive_secs,
            config: cfg.clone(),
        };
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker = WorkerState::new(
            dead_framed,
            Arc::new(RwLock::new(cfg.allowlisted_topics)),
            cache,
            cfg.keep_alive,
        )
        .with_reconnect(spec);
        let (_tx2, mut rx2) = mpsc::channel(2);
        let reconnected =
            tokio::time::timeout(Duration::from_secs(3), worker.reconnect_loop(&mut rx2))
                .await
                .unwrap();
        assert!(reconnected);

        let (c_none, _s_none) = loopback_pair().await;
        let none_framed = MqttFramed::new(MqttStream::Plain(c_none), MqttProtocolVersion::V311);
        let mut no_rec_worker = WorkerState::new(
            none_framed,
            Arc::new(RwLock::new(BTreeSet::new())),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(5),
        );
        assert!(!no_rec_worker.reconnect_loop(&mut rx2).await);

        let (c_run, s_run) = loopback_pair().await;
        drop(s_run);
        let run_framed = MqttFramed::new(MqttStream::Plain(c_run), MqttProtocolVersion::V311);
        let run_worker = WorkerState::new(
            run_framed,
            Arc::new(RwLock::new(BTreeSet::new())),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(5),
        );
        let (_tx3, rx3) = mpsc::channel(1);
        tokio::time::timeout(Duration::from_secs(1), run_worker.run(rx3))
            .await
            .unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn worker_fail_pending_and_timeout_paths_cover_error_branches() {
        let (c_err, _s_err) = loopback_pair().await;
        let framed_err = MqttFramed::new(MqttStream::Plain(c_err), MqttProtocolVersion::V311);
        let mut w_err = WorkerState::new(
            framed_err,
            Arc::new(RwLock::new(BTreeSet::new())),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(5),
        );
        let (ack_tx, ack_rx) = oneshot::channel();
        drop(w_err.pending_qos1.insert(9, ack_tx));
        assert!(
            !w_err
                .handle_packet_result(Err(GateError::ConnectorError {
                    reason: "rx err".to_owned(),
                }))
                .await
        );
        assert!(await_2s(ack_rx).await.unwrap().is_err());

        let (qos2_tx, qos2_rx) = oneshot::channel();
        drop(w_err.pending_qos2_rec.insert(10, qos2_tx));
        assert!(w_err.handle_pubrec(10, false, "denied").await);
        assert!(qos2_rx.await.unwrap().is_err());
        assert!(w_err.handle_pubrec(999, true, "ok").await);
    }

    #[tokio::test]
    async fn shutdown_aborts_reconnect_promptly_against_stalled_peer() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _stalled = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let (c_dead, s_dead) = loopback_pair().await;
        drop(s_dead);
        let dead_framed = MqttFramed::new(MqttStream::Plain(c_dead), MqttProtocolVersion::V311);
        let mut cfg = make_config(EndpointUri::parse(&format!("mqtt://{addr}")).unwrap());
        cfg.request_timeout = Duration::from_secs(10);
        let (is_tls, host, port, keep_alive_secs) = cfg.validate().unwrap();
        let cache: super::PayloadCache = Arc::new(RwLock::new(BTreeMap::new()));
        let spec = super::MqttReconnectSpec {
            config: cfg.clone(),
            is_tls,
            host,
            port,
            keep_alive_secs,
        };
        let allow_stalled = Arc::new(RwLock::new(cfg.allowlisted_topics.clone()));
        let worker = WorkerState::new(
            dead_framed,
            Arc::clone(&allow_stalled),
            Arc::clone(&cache),
            cfg.keep_alive,
        )
        .with_reconnect(spec);
        let (cmd_tx, cmd_rx) = mpsc::channel(super::COMMAND_CHANNEL_CAPACITY);
        let handle = tokio::spawn(worker.run(cmd_rx));
        let connector = MqttConnector {
            config: cfg,
            allowlisted_topics: allow_stalled,
            cache,
            cmd_tx,
            task: std::sync::Mutex::new(Some(handle)),
        };

        tokio::time::sleep(Duration::from_millis(250)).await;
        tokio::time::timeout(Duration::from_secs(1), connector.shutdown())
            .await
            .expect("MQTT shutdown should interrupt stalled reconnect promptly");
        let _closed_err = connector
            .update_topics(BTreeSet::from(["plant/t".to_owned()]))
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn update_topics_tracks_acks_and_evicts_cache() {
        let (client, mut server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let initial = BTreeSet::from(["plant/old".to_owned(), "plant/keep".to_owned()]);
        let allow = Arc::new(RwLock::new(initial));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        super::cache_payload_if_allowlisted(&allow, &cache, "plant/old".to_owned(), b"1".to_vec())
            .unwrap();
        super::cache_payload_if_allowlisted(&allow, &cache, "plant/keep".to_owned(), b"2".to_vec())
            .unwrap();
        let mut worker = WorkerState::new(
            framed,
            Arc::clone(&allow),
            Arc::clone(&cache),
            Duration::from_secs(10),
        );

        worker.next_update_id = u64::MAX;
        assert_eq!(worker.alloc_update_id(), u64::MAX);
        assert_eq!(worker.alloc_update_id(), 1);
        assert_eq!(worker.alloc_update_id(), 2);

        let (tx_upd, mut rx_upd) = oneshot::channel();
        let next = BTreeSet::from(["plant/keep".to_owned(), "plant/new".to_owned()]);
        assert!(
            worker
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: next,
                    ack: tx_upd,
                })
                .await
        );
        assert!(cache.read().unwrap().get("plant/old").is_none());
        assert!(cache.read().unwrap().get("plant/keep").is_some());
        assert!(!allow.read().unwrap().contains("plant/old"));
        assert!(allow.read().unwrap().contains("plant/new"));

        let mut sbuf = BytesMut::new();
        let unsub_pkt = read_v4(&mut server, &mut sbuf).await;
        let sub_pkt = read_v4(&mut server, &mut sbuf).await;
        let v4::Packet::Unsubscribe(unsub) = unsub_pkt else {
            panic!("expected UNSUBSCRIBE, got {unsub_pkt:?}");
        };
        let v4::Packet::Subscribe(sub) = sub_pkt else {
            panic!("expected SUBSCRIBE, got {sub_pkt:?}");
        };
        assert_eq!(unsub.topics, vec!["plant/old".to_owned()]);
        assert_eq!(sub.filters[0].path, "plant/new");

        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::UnsubAck {
                    pkid: unsub.pkid,
                    all_ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        let _pending = rx_upd.try_recv().unwrap_err();
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::SubAck {
                    pkid: sub.pkid,
                    all_ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        rx_upd.try_recv().unwrap().unwrap();

        super::cache_payload_if_allowlisted(&allow, &cache, "plant/old".to_owned(), b"9".to_vec())
            .unwrap();
        assert!(cache.read().unwrap().get("plant/old").is_none());

        let (tx_add, mut rx_add) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: BTreeSet::from([
                        "plant/keep".to_owned(),
                        "plant/new".to_owned(),
                        "plant/extra".to_owned(),
                    ]),
                    ack: tx_add,
                })
                .await
        );
        let add_sub = read_v4(&mut server, &mut sbuf).await;
        let v4::Packet::Subscribe(add_pkt) = add_sub else {
            panic!("expected SUBSCRIBE for add-only update, got {add_sub:?}");
        };
        assert_eq!(add_pkt.filters[0].path, "plant/extra");
        let _pending_add = rx_add.try_recv().unwrap_err();
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::SubAck {
                    pkid: add_pkt.pkid,
                    all_ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        rx_add.try_recv().unwrap().unwrap();
    }

    #[tokio::test]
    async fn update_topics_reports_broker_rejection_and_disconnects_on_unknown_unsuback() {
        let (client, mut server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let allow = Arc::new(RwLock::new(BTreeSet::from([
            "plant/keep".to_owned(),
            "plant/old".to_owned(),
        ])));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        super::cache_payload_if_allowlisted(&allow, &cache, "plant/old".to_owned(), b"1".to_vec())
            .unwrap();
        let mut worker = WorkerState::new(
            framed,
            Arc::clone(&allow),
            Arc::clone(&cache),
            Duration::from_secs(10),
        );
        let mut sbuf = BytesMut::new();

        let (tx_rej, mut rx_rej) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: BTreeSet::from(["plant/keep".to_owned(), "plant/denied".to_owned()]),
                    ack: tx_rej,
                })
                .await
        );
        let unsub_rej = read_v4(&mut server, &mut sbuf).await;
        let sub_rej = read_v4(&mut server, &mut sbuf).await;
        let v4::Packet::Unsubscribe(u2) = unsub_rej else {
            panic!("expected UNSUBSCRIBE, got {unsub_rej:?}");
        };
        let v4::Packet::Subscribe(s2) = sub_rej else {
            panic!("expected SUBSCRIBE, got {sub_rej:?}");
        };
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::UnsubAck {
                    pkid: u2.pkid,
                    all_ok: true,
                    detail: "ok".to_owned(),
                }))
                .await
        );
        assert!(
            worker
                .handle_packet_result(Ok(InboundPacket::SubAck {
                    pkid: s2.pkid,
                    all_ok: false,
                    detail: "Failure".to_owned(),
                }))
                .await
        );
        assert!(matches!(
            rx_rej.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(cache.read().unwrap().get("plant/old").is_none());

        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::UnsubAck {
                    pkid: 999,
                    all_ok: true,
                    detail: "dup".to_owned(),
                }))
                .await
        );
    }

    #[tokio::test]
    async fn update_topics_during_backoff_and_empty_reconnect_skips_subscribe() {
        let allow = Arc::new(RwLock::new(BTreeSet::from(["plant/old".to_owned()])));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        super::cache_payload_if_allowlisted(&allow, &cache, "plant/old".to_owned(), b"1".to_vec())
            .unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let (ack_tx, ack_rx) = oneshot::channel();
        tx.send(WorkerCommand::UpdateTopics {
            topics: BTreeSet::new(),
            ack: ack_tx,
        })
        .await
        .unwrap();
        assert!(
            super::wait_backoff_or_command(&mut rx, Duration::from_millis(50), &allow, &cache)
                .await
        );
        await_2s(ack_rx).await.unwrap().unwrap();
        assert!(allow.read().unwrap().is_empty());
        assert!(cache.read().unwrap().is_empty());

        let (client, mut server) = loopback_pair().await;
        let endpoint = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let mut cfg = make_config(endpoint);
        cfg.allowlisted_topics = BTreeSet::new();
        let (done_tx, done_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let mut sb = BytesMut::new();
            let _conn = read_v4(&mut server, &mut sb).await;
            write_v4(
                &mut server,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            drop(done_rx.await);
        });
        let mut framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        perform_handshake(&mut framed, &cfg, 1, &allow, &cache)
            .await
            .unwrap();
        done_tx.send(()).unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn handle_publish_command_rejects_revoked_topic() {
        let (client, _server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let allow = Arc::new(RwLock::new(BTreeSet::from(["plant/keep".to_owned()])));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker = WorkerState::new(framed, allow, cache, Duration::from_secs(10));

        let (ack_tx, mut ack_rx) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::Publish {
                    topic: "plant/revoked".to_owned(),
                    payload: b"1".to_vec(),
                    qos: MqttQos::AtLeastOnce,
                    retain: false,
                    ack: ack_tx,
                })
                .await
        );
        let err = ack_rx.try_recv().unwrap().unwrap_err();
        assert!(err.to_string().contains("allowlist"));
        assert!(worker.pending_qos1.is_empty());
    }

    #[tokio::test]
    async fn reconnect_loop_reconciles_mid_handshake_topic_update() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sub1_seen_tx, sub1_seen_rx) = oneshot::channel::<()>();
        let (release_sub1_tx, release_sub1_rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut sb1 = BytesMut::new();
            let _conn1 = read_v4(&mut s1, &mut sb1).await;
            write_v4(
                &mut s1,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            let _sub1 = read_v4(&mut s1, &mut sb1).await;
            sub1_seen_tx.send(()).unwrap();
            drop(release_sub1_rx.await);
            let mut pub_old = v4::Publish::new("plant/old", V4QoS::AtMostOnce, b"9".to_vec());
            pub_old.pkid = 0;
            write_v4(&mut s1, &v4::Packet::Publish(pub_old)).await;
            write_v4(
                &mut s1,
                &v4::Packet::SubAck(v4::SubAck::new(
                    1,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;

            let (mut s2, _) = await_2s(listener.accept()).await.unwrap();
            let mut sb2 = BytesMut::new();
            let _conn2 = read_v4(&mut s2, &mut sb2).await;
            write_v4(
                &mut s2,
                &v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false)),
            )
            .await;
            let second_sub = read_v4(&mut s2, &mut sb2).await;
            let v4::Packet::Subscribe(sub_pkt) = second_sub else {
                panic!("expected SUBSCRIBE on second reconnect, got {second_sub:?}");
            };
            assert_eq!(sub_pkt.filters.len(), 1);
            assert_eq!(sub_pkt.filters[0].path, "plant/new");
            write_v4(
                &mut s2,
                &v4::Packet::SubAck(v4::SubAck::new(
                    sub_pkt.pkid,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;
        });

        let (c_dead, s_dead) = loopback_pair().await;
        drop(s_dead);
        let dead_framed = MqttFramed::new(MqttStream::Plain(c_dead), MqttProtocolVersion::V311);
        let mut cfg = make_config(EndpointUri::parse(&format!("mqtt://{addr}")).unwrap());
        cfg.allowlisted_topics = BTreeSet::from(["plant/old".to_owned()]);
        let (is_tls, host, port, keep_alive_secs) = cfg.validate().unwrap();
        let spec = super::MqttReconnectSpec {
            is_tls,
            host,
            port,
            keep_alive_secs,
            config: cfg.clone(),
        };
        let allow = Arc::new(RwLock::new(cfg.allowlisted_topics));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker = WorkerState::new(
            dead_framed,
            Arc::clone(&allow),
            Arc::clone(&cache),
            cfg.keep_alive,
        )
        .with_reconnect(spec);
        let (cmd_tx, mut cmd_rx) = mpsc::channel(4);
        let reconn = tokio::spawn(async move { worker.reconnect_loop(&mut cmd_rx).await });

        tokio::time::timeout(Duration::from_secs(2), sub1_seen_rx)
            .await
            .unwrap()
            .unwrap();
        let (upd_tx, upd_rx) = oneshot::channel();
        cmd_tx
            .send(WorkerCommand::UpdateTopics {
                topics: BTreeSet::from(["plant/new".to_owned()]),
                ack: upd_tx,
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), upd_rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        release_sub1_tx.send(()).unwrap();

        assert!(await_2s(reconn).await.unwrap());
        assert!(cache.read().unwrap().get("plant/old").is_none());
        await_2s(srv).await.unwrap();
    }

    fn poisoned_allowlist() -> super::TopicAllowlist {
        let lock = Arc::new(RwLock::new(BTreeSet::from(["plant/a".to_owned()])));
        let lock_clone = Arc::clone(&lock);
        let _err = std::thread::spawn(move || {
            let _guard = lock_clone.write().unwrap();
            panic!("intentional lock poison for test");
        })
        .join()
        .unwrap_err();
        lock
    }

    fn poisoned_cache() -> super::PayloadCache {
        let lock = Arc::new(RwLock::new(BTreeMap::new()));
        let lock_clone = Arc::clone(&lock);
        let _err = std::thread::spawn(move || {
            let _guard = lock_clone.write().unwrap();
            panic!("intentional cache poison for test");
        })
        .join()
        .unwrap_err();
        lock
    }

    async fn closed_write_stream() -> TcpStream {
        use tokio::io::AsyncWriteExt;

        let (mut client, server) = loopback_pair().await;
        drop(server);
        client.shutdown().await.unwrap();
        client
    }

    #[tokio::test]
    async fn update_topics_noop_fail_all_pending_stale_ack_and_write_errors() {
        let (client, server) = loopback_pair().await;
        let framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        let allow = Arc::new(RwLock::new(BTreeSet::from(["plant/keep".to_owned()])));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let mut worker = WorkerState::new(
            framed,
            Arc::clone(&allow),
            Arc::clone(&cache),
            Duration::from_secs(10),
        );

        let (noop_tx, mut noop_rx) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: BTreeSet::from(["plant/keep".to_owned()]),
                    ack: noop_tx,
                })
                .await
        );
        noop_rx.try_recv().unwrap().unwrap();

        let (stale_tx, mut stale_rx) = oneshot::channel();
        drop(worker.pending_topic_updates.insert(
            77,
            super::PendingTopicUpdate {
                remaining: 1,
                failed: None,
                ack: Some(stale_tx),
            },
        ));
        let _prev = worker.pending_subacks.insert(50, 999);
        assert!(worker.handle_topic_ack(50, true, "SUBACK", "ok", true));
        worker.fail_all_pending("disconnect");
        assert!(matches!(
            stale_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));

        drop(server);
        drop(worker);
        let mut w_unsub = WorkerState::new(
            MqttFramed::new(
                MqttStream::Plain(closed_write_stream().await),
                MqttProtocolVersion::V311,
            ),
            Arc::new(RwLock::new(BTreeSet::from(["plant/keep".to_owned()]))),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(10),
        );
        let (unsub_tx, mut unsub_rx) = oneshot::channel();
        assert!(
            !w_unsub
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: BTreeSet::from(["plant/other".to_owned()]),
                    ack: unsub_tx,
                })
                .await
        );
        assert!(matches!(
            unsub_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));

        let mut w2 = WorkerState::new(
            MqttFramed::new(
                MqttStream::Plain(closed_write_stream().await),
                MqttProtocolVersion::V311,
            ),
            Arc::new(RwLock::new(BTreeSet::from(["plant/keep".to_owned()]))),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(10),
        );
        let (sub_tx, mut sub_rx) = oneshot::channel();
        assert!(
            !w2.handle_command(WorkerCommand::UpdateTopics {
                topics: BTreeSet::from(["plant/keep".to_owned(), "plant/added".to_owned()]),
                ack: sub_tx,
            })
            .await
        );
        assert!(matches!(
            sub_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[tokio::test]
    async fn await_suback_handles_interleaved_publish_and_pubrel() {
        let (client, mut server) = loopback_pair().await;
        let allow = Arc::new(RwLock::new(BTreeSet::from(["plant/a".to_owned()])));
        let cache = Arc::new(RwLock::new(BTreeMap::new()));
        let srv = tokio::spawn(async move {
            let mut sb = BytesMut::new();
            let mut p0 = v4::Publish::new("plant/a", V4QoS::AtMostOnce, b"1".to_vec());
            p0.pkid = 0;
            write_v4(&mut server, &v4::Packet::Publish(p0)).await;
            let mut p1 = v4::Publish::new("plant/a", V4QoS::AtLeastOnce, b"2".to_vec());
            p1.pkid = 11;
            write_v4(&mut server, &v4::Packet::Publish(p1)).await;
            let _puback = read_v4(&mut server, &mut sb).await;
            let mut p2 = v4::Publish::new("plant/a", V4QoS::ExactlyOnce, b"3".to_vec());
            p2.pkid = 12;
            write_v4(&mut server, &v4::Packet::Publish(p2)).await;
            let _pubrec = read_v4(&mut server, &mut sb).await;
            write_v4(&mut server, &v4::Packet::PubRel(v4::PubRel::new(12))).await;
            let _pubcomp = read_v4(&mut server, &mut sb).await;
            write_v4(
                &mut server,
                &v4::Packet::SubAck(v4::SubAck::new(
                    1,
                    vec![v4::SubscribeReasonCode::Success(V4QoS::AtLeastOnce)],
                )),
            )
            .await;
        });

        let mut framed = MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311);
        super::await_suback(&mut framed, 1, &allow, &cache)
            .await
            .unwrap();
        assert_eq!(cache.read().unwrap().get("plant/a").unwrap().bytes, b"3");
        await_2s(srv).await.unwrap();
    }

    #[tokio::test]
    async fn worker_fails_closed_on_poisoned_locks() {
        let p_allow = poisoned_allowlist();
        let p_cache = poisoned_cache();
        let ok_allow = Arc::new(RwLock::new(BTreeSet::from(["plant/a".to_owned()])));
        let ok_cache = Arc::new(RwLock::new(BTreeMap::new()));

        assert!(matches!(
            super::cache_payload_if_allowlisted(&p_allow, &ok_cache, "plant/a".to_owned(), vec![]),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_allowlist"
            })
        ));
        assert!(matches!(
            super::cache_payload_if_allowlisted(&ok_allow, &p_cache, "plant/a".to_owned(), vec![]),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_cache"
            })
        ));
        assert!(matches!(
            super::apply_topic_update(&p_allow, &ok_cache, BTreeSet::new()),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_allowlist"
            })
        ));
        assert!(matches!(
            super::apply_topic_update(&ok_allow, &p_cache, BTreeSet::new()),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_cache"
            })
        ));
        assert!(matches!(
            super::snapshot_allowlist(&p_allow),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_allowlist"
            })
        ));

        let (client, _server) = loopback_pair().await;
        let mut worker = WorkerState::new(
            MqttFramed::new(MqttStream::Plain(client), MqttProtocolVersion::V311),
            Arc::clone(&p_allow),
            Arc::clone(&ok_cache),
            Duration::from_secs(10),
        );
        let (upd_tx, mut upd_rx) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::UpdateTopics {
                    topics: BTreeSet::new(),
                    ack: upd_tx,
                })
                .await
        );
        assert!(matches!(
            upd_rx.try_recv().unwrap(),
            Err(GateError::InternalLockPoisoned { .. })
        ));
        let (pub_tx, mut pub_rx) = oneshot::channel();
        assert!(
            worker
                .handle_command(WorkerCommand::Publish {
                    topic: "plant/a".to_owned(),
                    payload: vec![],
                    qos: MqttQos::AtMostOnce,
                    retain: false,
                    ack: pub_tx,
                })
                .await
        );
        assert!(matches!(
            pub_rx.try_recv().unwrap(),
            Err(GateError::InternalLockPoisoned { .. })
        ));
        assert!(
            !worker
                .handle_inbound_publish("plant/a".to_owned(), MqttQos::AtMostOnce, 0, vec![])
                .await
        );
        let (_no_reconn_tx, mut no_reconn_rx) = mpsc::channel(2);
        assert!(!worker.reconnect_loop(&mut no_reconn_rx).await);
    }

    #[tokio::test]
    async fn connector_and_reconnect_fail_closed_on_poison_drop_and_timeout() {
        let p_allow = poisoned_allowlist();
        let p_cache = poisoned_cache();
        let ok_allow = Arc::new(RwLock::new(BTreeSet::from(["plant/a".to_owned()])));
        let ok_cache = Arc::new(RwLock::new(BTreeMap::new()));
        let ep = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let mut cfg = make_config(ep.clone());
        cfg.request_timeout = Duration::from_millis(40);
        let (spec_is_tls, spec_host, spec_port, spec_ka) = cfg.validate().unwrap();
        let (reconn_tx, mut reconn_rx) = mpsc::channel(2);
        drop(reconn_tx);
        let (rc, _rs) = loopback_pair().await;
        let mut pw = WorkerState::new(
            MqttFramed::new(MqttStream::Plain(rc), MqttProtocolVersion::V311),
            Arc::clone(&p_allow),
            Arc::clone(&ok_cache),
            Duration::from_secs(10),
        )
        .with_reconnect(super::MqttReconnectSpec {
            config: cfg.clone(),
            is_tls: spec_is_tls,
            host: spec_host,
            port: spec_port,
            keep_alive_secs: spec_ka,
        });
        assert!(!pw.reconnect_loop(&mut reconn_rx).await);

        let (cmd_tx, mut cmd_rx) = mpsc::channel(2);
        let conn = MqttConnector {
            config: cfg,
            allowlisted_topics: p_allow,
            cache: p_cache,
            cmd_tx,
            task: std::sync::Mutex::new(None),
        };
        assert!(matches!(
            conn.cached_payload("plant/a"),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_cache"
            })
        ));
        assert!(matches!(
            conn.verify_endpoint_and_topic(&ep, "plant/a"),
            Err(GateError::InternalLockPoisoned {
                context: "mqtt_allowlist"
            })
        ));
        let drop_task = tokio::spawn(async move {
            let cmd = cmd_rx.recv().await.unwrap();
            drop(cmd);
        });
        assert!(matches!(
            conn.update_topics(BTreeSet::new()).await,
            Err(GateError::ConnectorError { reason }) if reason.contains("channel dropped")
        ));
        await_2s(drop_task).await.unwrap();

        let (slow_tx, slow_rx) = mpsc::channel(2);
        let mut slow_cfg = conn.config.clone();
        slow_cfg.request_timeout = Duration::from_millis(25);
        let slow_conn = MqttConnector {
            config: slow_cfg,
            allowlisted_topics: ok_allow,
            cache: ok_cache,
            cmd_tx: slow_tx,
            task: std::sync::Mutex::new(None),
        };
        assert!(matches!(
            slow_conn.update_topics(BTreeSet::new()).await,
            Err(GateError::ConnectorError { reason }) if reason.contains("timed out")
        ));
        drop(slow_rx);
    }

    #[tokio::test]
    async fn closed_socket_write_errors_fail_pending_cleanly() {
        let mut worker = WorkerState::new(
            MqttFramed::new(
                MqttStream::Plain(closed_write_stream().await),
                MqttProtocolVersion::V311,
            ),
            Arc::new(RwLock::new(BTreeSet::from(["plant/a".to_owned()]))),
            Arc::new(RwLock::new(BTreeMap::new())),
            Duration::from_secs(10),
        );

        let (pub_tx, mut pub_rx) = oneshot::channel();
        assert!(
            !worker
                .handle_publish_command(
                    "plant/a".to_owned(),
                    b"1".to_vec(),
                    MqttQos::AtLeastOnce,
                    false,
                    pub_tx,
                )
                .await
        );
        assert!(matches!(
            pub_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));

        let (q2_tx, mut q2_rx) = oneshot::channel();
        drop(worker.pending_qos2_rec.insert(7, q2_tx));
        assert!(!worker.handle_pubrec(7, true, "ok").await);
        assert!(matches!(
            q2_rx.try_recv().unwrap(),
            Err(GateError::ConnectorError { .. })
        ));

        assert!(
            !worker
                .handle_packet_result(Ok(InboundPacket::PubRel { pkid: 9 }))
                .await
        );
        assert!(
            !worker
                .handle_inbound_publish("plant/a".to_owned(), MqttQos::AtLeastOnce, 10, vec![])
                .await
        );
    }
}
