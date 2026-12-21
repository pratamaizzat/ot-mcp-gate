//! Integration tests for the pure-Rust MQTT / MQTTS outbound connector.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_outbound::mqtt::{
    MqttConnector, MqttConnectorConfig, MqttProtocolVersion, MqttQos,
};
use rumqttc::mqttbytes::{Error as V4Error, QoS as V4QoS, v4};
use rumqttc::v5::mqttbytes::{Error as V5Error, QoS as V5QoS, v5};
use rustls::ServerConfig;
use rustls::crypto::ring;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

const MAX_FRAME: usize = 1024 * 1024;
const MAX_FRAME_U32: u32 = 1024 * 1024;

const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBbzCCARagAwIBAgIUTKjpF8KzqPhyJuLGw3oYZgHFY+wwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTb3QtbWNwLWdhdGUtdGVzdC1jYTAeFw0yNjEyMjAwNjM5NTda
Fw00NjEyMTUwNjM5NTdaMB4xHDAaBgNVBAMME290LW1jcC1nYXRlLXRlc3QtY2Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQup9EaHaVPnOjb+mwUR50en1CBN+Ts
/5XTHS1NN5bv//GMpJFtphg4meEtgUsoX5yS7EBcJwsDQQHUVql3fT4tozIwMDAd
BgNVHQ4EFgQU1O8ZvEmo/vahcGUHOAjylipssLIwDwYDVR0TAQH/BAUwAwEB/zAK
BggqhkjOPQQDAgNHADBEAiA/dzZeV9Y6+pEELuRywcF2uGkEecWYmkLkRvb0aMpB
dAIgbk+pvu7pWz8KO57Vo4EkBKDzgokcWmLXsZ9bO9PfG78=
-----END CERTIFICATE-----
";

const TEST_SERVER_CERT_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBfzCCASWgAwIBAgIUczAMKU/X+rP2/qFcyy4eId6CejYwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTb3QtbWNwLWdhdGUtdGVzdC1jYTAeFw0yNjEyMjAwNjM5NTda
Fw00NjEyMTUwNjM5NTdaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABAywMT1u2xIHmHwlY1gNLVvYfKtD2b4pANPoIU+mNcwv
b03foFhrsd0Nh6UZ4trH1AtpV7gFh4ZvQQj74yy93MKjSzBJMAkGA1UdEwQCMAAw
CwYDVR0PBAQDAgWgMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxv
Y2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNIADBFAiBxBl8CKzJ/EXaD/m11Orkl
xwmYodrmKy2KjI3Cc1T9vAIhAOUWOKSkDhB10ycrFDy/2jkYms8guySGf4o2oDQo
pXXI
-----END CERTIFICATE-----
";

const TEST_SERVER_KEY_PEM: &[u8] = b"\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxqiDvhX3eaBJz8+u
iSKSEWU+GODGM4jn+OMw6XJkL8WhRANCAAQMsDE9btsSB5h8JWNYDS1b2HyrQ9m+
KQDT6CFPpjXML29N36BYa7HdDYelGeLax9QLaVe4BYeGb0EI++MsvdzC
-----END PRIVATE KEY-----
";

const UNTRUSTED_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----
MIIBezCCASCgAwIBAgIUU1d2QDoQlj9STUo/kFW3lh+7uz8wCgYIKoZIzj0EAwIw
IzEhMB8GA1UEAwwYb3QtbWNwLWdhdGUtdW50cnVzdGVkLWNhMB4XDTI2MTIyMDA2
Mzk1N1oXDTQ2MTIxNTA2Mzk1N1owIzEhMB8GA1UEAwwYb3QtbWNwLWdhdGUtdW50
cnVzdGVkLWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnnT9bOD4vkkHNjKQ
i82yC/gmIW6wNZ2Q82cJIxSY1ge0VehGR8YIw8UQlo8sUTCGm8/RGR4Pcp8kn8CG
9O3ZRqMyMDAwHQYDVR0OBBYEFMAttJ/HEp2nHXJL9lExVpEKzhgGMA8GA1UdEwEB
/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAMTdzaRdSQCf6yepTdnEFl5PQk/i
eE3DOl2YHabS+H9eAiEAptNuZqXtztjnXZvzJn3MAz4JBHcwVK+VCBeKPi58JJU=
-----END CERTIFICATE-----
";

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedPublish {
    topic: String,
    payload: Vec<u8>,
    qos: u8,
    retain: bool,
}

#[derive(Debug, Clone)]
struct InitialMessage {
    topic: String,
    payload: Vec<u8>,
    qos: u8,
    retain: bool,
}

#[derive(Debug)]
struct MockBroker {
    addr: SocketAddr,
    published: Arc<Mutex<Vec<RecordedPublish>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl MockBroker {
    async fn start(
        protocol: MqttProtocolVersion,
        use_tls: bool,
        initial: Vec<InitialMessage>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let published = Arc::new(Mutex::new(Vec::new()));
        let subscribed = Arc::new(Mutex::new(Vec::new()));
        let pub_clone = Arc::clone(&published);
        let sub_clone = Arc::clone(&subscribed);
        let acceptor = use_tls.then(build_server_acceptor);

        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            if let Some(tls_acceptor) = acceptor {
                if let Ok(tls_stream) = tls_acceptor.accept(tcp).await {
                    run_broker_conn(tls_stream, protocol, initial, pub_clone, sub_clone).await;
                }
            } else {
                run_broker_conn(tcp, protocol, initial, pub_clone, sub_clone).await;
            }
        });

        Self {
            addr,
            published,
            subscribed,
            task,
        }
    }

    fn endpoint(&self, scheme: &str) -> EndpointUri {
        EndpointUri::parse(&format!("{scheme}://{}", self.addr)).expect("endpoint")
    }

    fn published(&self) -> Vec<RecordedPublish> {
        self.published.lock().expect("lock").clone()
    }

    fn subscribed(&self) -> Vec<String> {
        self.subscribed.lock().expect("lock").clone()
    }
}

impl Drop for MockBroker {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn build_server_acceptor() -> TlsAcceptor {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(TEST_SERVER_CERT_PEM)
        .map(|entry| entry.expect("server cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM).expect("server key");
    #[expect(
        deprecated,
        reason = "Cargo.toml configures rustls with the ring crypto provider only"
    )]
    let provider = Arc::new(ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server config");
    TlsAcceptor::from(Arc::new(config))
}

async fn run_broker_conn<S>(
    stream: S,
    protocol: MqttProtocolVersion,
    initial: Vec<InitialMessage>,
    published: Arc<Mutex<Vec<RecordedPublish>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
) where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    match protocol {
        MqttProtocolVersion::V311 => {
            run_v4_broker(stream, initial, published, subscribed).await;
        }
        MqttProtocolVersion::V5 => {
            run_v5_broker(stream, initial, published, subscribed).await;
        }
    }
}

async fn run_v4_broker<S>(
    mut stream: S,
    initial: Vec<InitialMessage>,
    published: Arc<Mutex<Vec<RecordedPublish>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
) where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = BytesMut::with_capacity(1024);
    while let Some(pkt) = read_v4_packet(&mut stream, &mut read_buf).await {
        match pkt {
            v4::Packet::Connect(_) => {
                let ack =
                    v4::Packet::ConnAck(v4::ConnAck::new(v4::ConnectReturnCode::Success, false));
                write_v4_packet(&mut stream, &mut write_buf, &ack).await;
            }
            v4::Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for filter in &sub.filters {
                    subscribed.lock().expect("lock").push(filter.path.clone());
                    codes.push(v4::SubscribeReasonCode::Success(filter.qos));
                }
                let suback = v4::Packet::SubAck(v4::SubAck::new(sub.pkid, codes));
                write_v4_packet(&mut stream, &mut write_buf, &suback).await;
                send_v4_initial(&mut stream, &mut write_buf, &initial).await;
            }
            v4::Packet::Publish(p) => {
                published.lock().expect("lock").push(RecordedPublish {
                    topic: p.topic,
                    payload: p.payload.to_vec(),
                    qos: qos_v4_to_u8(p.qos),
                    retain: p.retain,
                });
                match p.qos {
                    V4QoS::AtMostOnce => {}
                    V4QoS::AtLeastOnce => {
                        let ack = v4::Packet::PubAck(v4::PubAck::new(p.pkid));
                        write_v4_packet(&mut stream, &mut write_buf, &ack).await;
                    }
                    V4QoS::ExactlyOnce => {
                        let rec = v4::Packet::PubRec(v4::PubRec::new(p.pkid));
                        write_v4_packet(&mut stream, &mut write_buf, &rec).await;
                    }
                }
            }
            v4::Packet::PubRel(rel) => {
                let comp = v4::Packet::PubComp(v4::PubComp::new(rel.pkid));
                write_v4_packet(&mut stream, &mut write_buf, &comp).await;
            }
            v4::Packet::PingReq => {
                write_v4_packet(&mut stream, &mut write_buf, &v4::Packet::PingResp).await;
            }
            v4::Packet::Disconnect => break,
            v4::Packet::ConnAck(_)
            | v4::Packet::PubAck(_)
            | v4::Packet::PubRec(_)
            | v4::Packet::PubComp(_)
            | v4::Packet::SubAck(_)
            | v4::Packet::Unsubscribe(_)
            | v4::Packet::UnsubAck(_)
            | v4::Packet::PingResp => {}
        }
    }
}

async fn send_v4_initial<S>(stream: &mut S, write_buf: &mut BytesMut, initial: &[InitialMessage])
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    for (idx, msg) in initial.iter().enumerate() {
        let qos = u8_to_v4_qos(msg.qos);
        let mut publish = v4::Publish::new(msg.topic.clone(), qos, msg.payload.clone());
        publish.retain = msg.retain;
        publish.pkid = if qos == V4QoS::AtMostOnce {
            0
        } else {
            u16::try_from(idx.saturating_add(10)).expect("pkid")
        };
        write_v4_packet(stream, write_buf, &v4::Packet::Publish(publish)).await;
    }
}

async fn run_v5_broker<S>(
    mut stream: S,
    initial: Vec<InitialMessage>,
    published: Arc<Mutex<Vec<RecordedPublish>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
) where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = BytesMut::with_capacity(1024);
    while let Some(pkt) = read_v5_packet(&mut stream, &mut read_buf).await {
        match pkt {
            v5::Packet::Connect(_, _, _) => {
                let ack = v5::Packet::ConnAck(v5::ConnAck {
                    session_present: false,
                    code: v5::ConnectReturnCode::Success,
                    properties: None,
                });
                write_v5_packet(&mut stream, &mut write_buf, &ack).await;
            }
            v5::Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for filter in &sub.filters {
                    subscribed.lock().expect("lock").push(filter.path.clone());
                    codes.push(v5::SubscribeReasonCode::Success(filter.qos));
                }
                let suback = v5::Packet::SubAck(v5::SubAck {
                    pkid: sub.pkid,
                    return_codes: codes,
                    properties: None,
                });
                write_v5_packet(&mut stream, &mut write_buf, &suback).await;
                send_v5_initial(&mut stream, &mut write_buf, &initial).await;
            }
            v5::Packet::Publish(p) => {
                let topic = String::from_utf8(p.topic.to_vec()).expect("utf8 topic");
                published.lock().expect("lock").push(RecordedPublish {
                    topic,
                    payload: p.payload.to_vec(),
                    qos: qos_v5_to_u8(p.qos),
                    retain: p.retain,
                });
                match p.qos {
                    V5QoS::AtMostOnce => {}
                    V5QoS::AtLeastOnce => {
                        let ack = v5::Packet::PubAck(v5::PubAck::new(p.pkid, None));
                        write_v5_packet(&mut stream, &mut write_buf, &ack).await;
                    }
                    V5QoS::ExactlyOnce => {
                        let rec = v5::Packet::PubRec(v5::PubRec::new(p.pkid, None));
                        write_v5_packet(&mut stream, &mut write_buf, &rec).await;
                    }
                }
            }
            v5::Packet::PubRel(rel) => {
                let comp = v5::Packet::PubComp(v5::PubComp::new(rel.pkid, None));
                write_v5_packet(&mut stream, &mut write_buf, &comp).await;
            }
            v5::Packet::PingReq(_) => {
                write_v5_packet(
                    &mut stream,
                    &mut write_buf,
                    &v5::Packet::PingResp(v5::PingResp),
                )
                .await;
            }
            v5::Packet::Disconnect(_) => break,
            v5::Packet::Auth(_)
            | v5::Packet::ConnAck(_)
            | v5::Packet::PubAck(_)
            | v5::Packet::PubRec(_)
            | v5::Packet::PubComp(_)
            | v5::Packet::SubAck(_)
            | v5::Packet::Unsubscribe(_)
            | v5::Packet::UnsubAck(_)
            | v5::Packet::PingResp(_) => {}
        }
    }
}

async fn send_v5_initial<S>(stream: &mut S, write_buf: &mut BytesMut, initial: &[InitialMessage])
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    for (idx, msg) in initial.iter().enumerate() {
        let qos = u8_to_v5_qos(msg.qos);
        let mut publish = v5::Publish::new(
            msg.topic.clone(),
            qos,
            Bytes::from(msg.payload.clone()),
            None,
        );
        publish.retain = msg.retain;
        publish.pkid = if qos == V5QoS::AtMostOnce {
            0
        } else {
            u16::try_from(idx.saturating_add(10)).expect("pkid")
        };
        write_v5_packet(stream, write_buf, &v5::Packet::Publish(publish)).await;
    }
}

async fn read_v4_packet<S>(stream: &mut S, buf: &mut BytesMut) -> Option<v4::Packet>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    loop {
        match v4::Packet::read(buf, MAX_FRAME) {
            Ok(pkt) => return Some(pkt),
            Err(V4Error::InsufficientBytes(_)) => {
                if stream.read_buf(buf).await.ok()? == 0 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

async fn write_v4_packet<S>(stream: &mut S, buf: &mut BytesMut, pkt: &v4::Packet)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    buf.clear();
    if pkt.write(buf, MAX_FRAME).is_ok() {
        drop(stream.write_all(buf).await);
        drop(stream.flush().await);
    }
}

async fn read_v5_packet<S>(stream: &mut S, buf: &mut BytesMut) -> Option<v5::Packet>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    loop {
        match v5::Packet::read(buf, Some(MAX_FRAME_U32)) {
            Ok(pkt) => return Some(pkt),
            Err(V5Error::InsufficientBytes(_)) => {
                if stream.read_buf(buf).await.ok()? == 0 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

async fn write_v5_packet<S>(stream: &mut S, buf: &mut BytesMut, pkt: &v5::Packet)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    buf.clear();
    if pkt.write(buf, Some(MAX_FRAME_U32)).is_ok() {
        drop(stream.write_all(buf).await);
        drop(stream.flush().await);
    }
}

const fn qos_v4_to_u8(qos: V4QoS) -> u8 {
    match qos {
        V4QoS::AtMostOnce => 0,
        V4QoS::AtLeastOnce => 1,
        V4QoS::ExactlyOnce => 2,
    }
}

const fn qos_v5_to_u8(qos: V5QoS) -> u8 {
    match qos {
        V5QoS::AtMostOnce => 0,
        V5QoS::AtLeastOnce => 1,
        V5QoS::ExactlyOnce => 2,
    }
}

const fn u8_to_v4_qos(qos: u8) -> V4QoS {
    match qos {
        1 => V4QoS::AtLeastOnce,
        2 => V4QoS::ExactlyOnce,
        _ => V4QoS::AtMostOnce,
    }
}

const fn u8_to_v5_qos(qos: u8) -> V5QoS {
    match qos {
        1 => V5QoS::AtLeastOnce,
        2 => V5QoS::ExactlyOnce,
        _ => V5QoS::AtMostOnce,
    }
}

fn base_config(
    endpoint: EndpointUri,
    protocol_version: MqttProtocolVersion,
    topics: &[&str],
) -> MqttConnectorConfig {
    let allowlisted_topics = topics
        .iter()
        .map(|topic| (*topic).to_owned())
        .collect::<BTreeSet<_>>();
    MqttConnectorConfig {
        endpoint,
        client_id: "gate-test-client".to_owned(),
        protocol_version,
        allowlisted_topics,
        publish_qos: MqttQos::AtLeastOnce,
        publish_retain: true,
        keep_alive: Duration::from_secs(30),
        request_timeout: Duration::from_secs(3),
        max_payload_age: None,
        tls_ca_pem: None,
    }
}

async fn wait_for_cached(connector: &MqttConnector, topic: &str) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if connector
                .cached_payload(topic)
                .expect("cache lock")
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("cached payload timeout");
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;
    use ot_mcp_gate_outbound::mqtt::{MqttConnector, MqttProtocolVersion, MqttQos};

    use super::{
        InitialMessage, MockBroker, RecordedPublish, TEST_CA_PEM, UNTRUSTED_CA_PEM, base_config,
        wait_for_cached,
    };

    #[tokio::test]
    async fn v311_plain_reads_all_types_and_writes_qos1_retain() {
        let initial = vec![
            InitialMessage {
                topic: "plant/temp".to_owned(),
                payload: b"72.5".to_vec(),
                qos: 0,
                retain: true,
            },
            InitialMessage {
                topic: "plant/count".to_owned(),
                payload: b"42".to_vec(),
                qos: 1,
                retain: true,
            },
            InitialMessage {
                topic: "plant/running".to_owned(),
                payload: b"true".to_vec(),
                qos: 0,
                retain: true,
            },
            InitialMessage {
                topic: "plant/mode".to_owned(),
                payload: b"auto".to_vec(),
                qos: 0,
                retain: true,
            },
        ];
        let broker = MockBroker::start(MqttProtocolVersion::V311, false, initial).await;
        let endpoint = broker.endpoint("mqtt");
        let config = base_config(
            endpoint.clone(),
            MqttProtocolVersion::V311,
            &[
                "plant/temp",
                "plant/count",
                "plant/running",
                "plant/mode",
                "plant/setpoint",
            ],
        );
        let connector = MqttConnector::connect(config).await.expect("connect");

        for topic in ["plant/temp", "plant/count", "plant/running", "plant/mode"] {
            wait_for_cached(&connector, topic).await;
        }

        let cached_meta = connector
            .cached_payload("plant/temp")
            .expect("cache lock")
            .expect("temp cached");
        assert!(cached_meta.received_utc_ms > 0);
        assert_eq!(broker.subscribed().len(), 5);

        assert_eq!(
            connector
                .read(&endpoint, "plant/temp", DataType::Float64)
                .await
                .expect("read temp"),
            TagValue::float64(72.5).expect("finite")
        );
        assert_eq!(
            connector
                .read(&endpoint, "plant/count", DataType::Int64)
                .await
                .expect("read count"),
            TagValue::Int64(42)
        );
        assert_eq!(
            connector
                .read(&endpoint, "plant/running", DataType::Bool)
                .await
                .expect("read running"),
            TagValue::Bool(true)
        );
        assert_eq!(
            connector
                .read(&endpoint, "plant/mode", DataType::String)
                .await
                .expect("read mode"),
            TagValue::String("auto".to_owned())
        );

        let sp = TagValue::float64(68.25).expect("finite");
        connector
            .write(&endpoint, "plant/setpoint", &sp)
            .await
            .expect("write setpoint");

        let published = broker.published();
        assert_eq!(
            published,
            vec![RecordedPublish {
                topic: "plant/setpoint".to_owned(),
                payload: b"68.25".to_vec(),
                qos: 1,
                retain: true,
            }]
        );
        connector.shutdown().await;
    }

    #[tokio::test]
    async fn v311_qos2_write_handshake_completes() {
        let broker = MockBroker::start(MqttProtocolVersion::V311, false, Vec::new()).await;
        let endpoint = broker.endpoint("mqtt");
        let mut config = base_config(endpoint.clone(), MqttProtocolVersion::V311, &["plant/sp"]);
        config.publish_qos = MqttQos::ExactlyOnce;
        config.publish_retain = false;

        let connector = MqttConnector::connect(config).await.expect("connect");
        connector
            .write(&endpoint, "plant/sp", &TagValue::Int64(99))
            .await
            .expect("qos2 write");

        assert_eq!(
            broker.published(),
            vec![RecordedPublish {
                topic: "plant/sp".to_owned(),
                payload: b"99".to_vec(),
                qos: 2,
                retain: false,
            }]
        );
        connector.shutdown().await;
    }

    #[tokio::test]
    async fn v5_plain_roundtrip_reads_and_writes_qos1_retain() {
        let initial = vec![InitialMessage {
            topic: "uns/line1/temp".to_owned(),
            payload: b"55.75".to_vec(),
            qos: 1,
            retain: true,
        }];
        let broker = MockBroker::start(MqttProtocolVersion::V5, false, initial).await;
        let endpoint = broker.endpoint("mqtt");
        let config = base_config(
            endpoint.clone(),
            MqttProtocolVersion::V5,
            &["uns/line1/temp", "uns/line1/sp"],
        );
        let connector = MqttConnector::connect(config).await.expect("connect v5");
        wait_for_cached(&connector, "uns/line1/temp").await;

        assert_eq!(
            connector
                .read(&endpoint, "uns/line1/temp", DataType::Float64)
                .await
                .expect("read v5"),
            TagValue::float64(55.75).expect("finite")
        );
        connector
            .write(
                &endpoint,
                "uns/line1/sp",
                &TagValue::String("override".to_owned()),
            )
            .await
            .expect("write v5");

        assert_eq!(
            broker.published(),
            vec![RecordedPublish {
                topic: "uns/line1/sp".to_owned(),
                payload: br#""override""#.to_vec(),
                qos: 1,
                retain: true,
            }]
        );
        connector.shutdown().await;
    }

    #[tokio::test]
    async fn mqtts_with_trusted_ca_roundtrips_read_and_write() {
        let initial = vec![InitialMessage {
            topic: "tls/pressure".to_owned(),
            payload: b"101.25".to_vec(),
            qos: 1,
            retain: true,
        }];
        let broker = MockBroker::start(MqttProtocolVersion::V311, true, initial).await;
        let endpoint = broker.endpoint("mqtts");
        let mut config = base_config(
            endpoint.clone(),
            MqttProtocolVersion::V311,
            &["tls/pressure", "tls/valve"],
        );
        config.tls_ca_pem = Some(TEST_CA_PEM.to_vec());

        let connector = MqttConnector::connect(config).await.expect("tls connect");
        wait_for_cached(&connector, "tls/pressure").await;

        assert_eq!(
            connector
                .read(&endpoint, "tls/pressure", DataType::Float64)
                .await
                .expect("tls read"),
            TagValue::float64(101.25).expect("finite")
        );
        connector
            .write(&endpoint, "tls/valve", &TagValue::Bool(false))
            .await
            .expect("tls write");

        assert_eq!(
            broker.published(),
            vec![RecordedPublish {
                topic: "tls/valve".to_owned(),
                payload: b"false".to_vec(),
                qos: 1,
                retain: true,
            }]
        );
        connector.shutdown().await;
    }

    #[tokio::test]
    async fn fail_closed_on_unallowlisted_missing_malformed_stale_and_wrong_scheme() {
        let initial = vec![
            InitialMessage {
                topic: "plant/bad_float".to_owned(),
                payload: b"NaN".to_vec(),
                qos: 0,
                retain: false,
            },
            InitialMessage {
                topic: "plant/quoted_num".to_owned(),
                payload: br#""42""#.to_vec(),
                qos: 0,
                retain: false,
            },
            InitialMessage {
                topic: "plant/stale".to_owned(),
                payload: b"10.0".to_vec(),
                qos: 0,
                retain: false,
            },
        ];
        let broker = MockBroker::start(MqttProtocolVersion::V311, false, initial).await;
        let endpoint = broker.endpoint("mqtt");
        let mut config = base_config(
            endpoint.clone(),
            MqttProtocolVersion::V311,
            &[
                "plant/missing",
                "plant/bad_float",
                "plant/quoted_num",
                "plant/stale",
            ],
        );
        config.max_payload_age = Some(Duration::from_millis(50));

        let connector = MqttConnector::connect(config).await.expect("connect");
        for topic in ["plant/bad_float", "plant/quoted_num", "plant/stale"] {
            wait_for_cached(&connector, topic).await;
        }

        assert!(matches!(
            connector
                .read(&endpoint, "plant/unlisted", DataType::Float64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            connector
                .write(&endpoint, "plant/unlisted", &TagValue::Bool(true))
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            connector
                .read(&endpoint, "plant/missing", DataType::Int64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        let _bad_float_err = connector
            .read(&endpoint, "plant/bad_float", DataType::Float64)
            .await
            .expect_err("NaN payload must fail");
        let _quoted_num_err = connector
            .read(&endpoint, "plant/quoted_num", DataType::Int64)
            .await
            .expect_err("quoted integer payload must fail");
        let wrong_scheme = EndpointUri::parse("sim://x").expect("sim uri");
        assert!(matches!(
            connector
                .read(&wrong_scheme, "plant/stale", DataType::Float64)
                .await,
            Err(GateError::UnsupportedProtocol { .. })
        ));

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(matches!(
            connector
                .read(&endpoint, "plant/stale", DataType::Float64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        connector.shutdown().await;
    }

    #[tokio::test]
    async fn mqtts_rejects_untrusted_cert_and_missing_ca_pem() {
        let broker = MockBroker::start(MqttProtocolVersion::V311, true, Vec::new()).await;
        let endpoint = broker.endpoint("mqtts");

        let missing_ca = base_config(endpoint.clone(), MqttProtocolVersion::V311, &["tls/temp"]);
        assert!(matches!(
            MqttConnector::connect(missing_ca).await,
            Err(GateError::ConnectorError { .. })
        ));

        let mut untrusted = base_config(endpoint, MqttProtocolVersion::V311, &["tls/temp"]);
        untrusted.tls_ca_pem = Some(UNTRUSTED_CA_PEM.to_vec());
        let err = MqttConnector::connect(untrusted)
            .await
            .expect_err("untrusted cert must fail");
        assert!(
            matches!(err, GateError::ConnectorError { ref reason } if reason.contains("TLS handshake")),
            "expected TLS handshake rejection, got: {err}"
        );
    }
}
