//! Pure-Rust MQTT and MQTTS Unified Namespace outbound connector adapter.

pub mod config;
pub mod payload;
mod transport;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gate_core::domain::error::GateError;
use gate_core::domain::policy::EndpointUri;
use gate_core::domain::tag::{DataType, TagValue};
use gate_core::ports::future::BoxFuture;
use gate_core::ports::ot_connector::OtConnector;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

pub use config::{
    DEFAULT_MQTT_PORT, DEFAULT_MQTTS_PORT, MqttConnectorConfig, MqttProtocolVersion, MqttQos,
    parse_mqtt_endpoint,
};
pub use payload::{decode_payload, encode_payload};
use transport::{InboundPacket, MqttFramed, open_stream};

/// Channel capacity for outbound publish and shutdown commands.
const COMMAND_CHANNEL_CAPACITY: usize = 64;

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

#[derive(Debug)]
enum WorkerCommand {
    Publish {
        topic: String,
        payload: Vec<u8>,
        qos: MqttQos,
        retain: bool,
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

#[derive(Debug)]
struct WorkerState {
    framed: MqttFramed,
    allowlisted_topics: BTreeSet<String>,
    cache: PayloadCache,
    keep_alive: Duration,
    next_pkid: u16,
    pending_qos1: BTreeMap<u16, AckSender>,
    pending_qos2_rec: BTreeMap<u16, AckSender>,
    pending_qos2_comp: BTreeMap<u16, AckSender>,
}

impl WorkerState {
    fn new(
        framed: MqttFramed,
        allowlisted_topics: BTreeSet<String>,
        cache: PayloadCache,
        keep_alive: Duration,
    ) -> Self {
        Self {
            framed,
            allowlisted_topics,
            cache,
            keep_alive,
            next_pkid: 2,
            pending_qos1: BTreeMap::new(),
            pending_qos2_rec: BTreeMap::new(),
            pending_qos2_comp: BTreeMap::new(),
        }
    }

    fn alloc_pkid(&mut self) -> u16 {
        let pkid = self.next_pkid;
        let next = pkid.wrapping_add(1);
        self.next_pkid = if next == 0 { 1 } else { next };
        pkid
    }

    fn fail_all_pending(&mut self, reason: &str) {
        fail_map(&mut self.pending_qos1, reason);
        fail_map(&mut self.pending_qos2_rec, reason);
        fail_map(&mut self.pending_qos2_comp, reason);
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
            let event = tokio::select! {
                pkt = self.framed.read_packet() => LoopEvent::Packet(pkt),
                cmd = cmd_rx.recv() => LoopEvent::Command(cmd),
                _ = ping_interval.tick() => LoopEvent::PingTick,
            };
            let keep_running = match event {
                LoopEvent::Packet(pkt_res) => self.handle_packet_result(pkt_res).await,
                LoopEvent::Command(Some(cmd)) => self.handle_command(cmd).await,
                LoopEvent::Command(None) => {
                    let _res = tokio::time::timeout(
                        Duration::from_millis(250),
                        self.framed.send_disconnect(),
                    )
                    .await;
                    self.fail_all_pending("MQTT worker command channel closed");
                    false
                }
                LoopEvent::PingTick => {
                    if let Err(err) = self.framed.send_pingreq().await {
                        self.fail_all_pending(&err.to_string());
                        false
                    } else {
                        true
                    }
                }
            };
            if !keep_running {
                break;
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
            WorkerCommand::Shutdown => {
                let _res =
                    tokio::time::timeout(Duration::from_millis(250), self.framed.send_disconnect())
                        .await;
                self.fail_all_pending("MQTT connector shut down");
                false
            }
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
            InboundPacket::SubAck { .. } => {
                self.fail_all_pending("unexpected MQTT SUBACK received");
                false
            }
            InboundPacket::Unexpected { kind } => {
                self.fail_all_pending(&format!("unexpected MQTT {kind} packet received"));
                false
            }
        }
    }

    async fn handle_inbound_publish(
        &mut self,
        topic: String,
        qos: MqttQos,
        pkid: u16,
        payload: Vec<u8>,
    ) -> bool {
        if self.allowlisted_topics.contains(&topic) {
            if let Err(err) = cache_payload(&self.cache, topic, payload) {
                self.fail_all_pending(&err.to_string());
                return false;
            }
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

fn cache_payload(cache: &PayloadCache, topic: String, bytes: Vec<u8>) -> Result<(), GateError> {
    let received_utc_ms = now_utc_ms()?;
    let mut guard = cache
        .write()
        .map_err(|_poison| GateError::InternalLockPoisoned {
            context: "mqtt_cache",
        })?;
    drop(guard.insert(
        topic,
        CachedPayload {
            bytes,
            received_utc_ms,
        },
    ));
    Ok(())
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
    cache: &PayloadCache,
) -> Result<(), GateError> {
    tokio::time::timeout(config.request_timeout, async {
        framed
            .send_connect(&config.client_id, keep_alive_secs)
            .await?;
        match framed.read_packet().await? {
            InboundPacket::ConnAck { ok: true, .. } => {}
            InboundPacket::ConnAck { ok: false, detail } => {
                return Err(GateError::ConnectorError {
                    reason: format!("MQTT broker rejected CONNECT: {detail}"),
                });
            }
            other @ (InboundPacket::SubAck { .. }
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
        let subscribe_pkid = 1_u16;
        framed
            .send_subscribe(
                subscribe_pkid,
                &config.allowlisted_topics,
                MqttQos::AtLeastOnce,
            )
            .await?;
        await_suback(framed, subscribe_pkid, &config.allowlisted_topics, cache).await
    })
    .await
    .map_err(|err| GateError::ConnectorError {
        reason: format!("MQTT CONNECT/SUBSCRIBE handshake timed out: {err}"),
    })?
}

async fn await_suback(
    framed: &mut MqttFramed,
    expected_pkid: u16,
    allowlisted_topics: &BTreeSet<String>,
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
                if allowlisted_topics.contains(&topic) {
                    cache_payload(cache, topic, payload)?;
                }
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
        let stream = open_stream(
            is_tls,
            &host,
            port,
            config.tls_ca_pem.as_deref(),
            config.request_timeout,
        )
        .await?;
        let mut framed = MqttFramed::new(stream, config.protocol_version);
        let cache: PayloadCache = Arc::new(RwLock::new(BTreeMap::new()));
        perform_handshake(&mut framed, &config, keep_alive_secs, &cache).await?;

        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let worker = WorkerState::new(
            framed,
            config.allowlisted_topics.clone(),
            Arc::clone(&cache),
            config.keep_alive,
        );
        let handle = tokio::spawn(worker.run(cmd_rx));
        Ok(Self {
            config,
            cache,
            cmd_tx,
            task: Mutex::new(Some(handle)),
        })
    }

    /// Requests graceful broker disconnection and awaits background task exit.
    pub async fn shutdown(&self) {
        let _send = self.cmd_tx.send(WorkerCommand::Shutdown).await;
        let handle = match self.task.lock() {
            Ok(mut guard) => guard.take(),
            Err(_) => None,
        };
        if let Some(join) = handle {
            drop(join.await);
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
        if !self.config.allowlisted_topics.contains(node) {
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
            if age_ms > max_age_ms {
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

impl Drop for MqttConnector {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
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
