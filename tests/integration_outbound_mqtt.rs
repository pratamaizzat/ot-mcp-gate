//! Integration tests for the pure-Rust MQTT / MQTTS outbound connector.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_outbound::mqtt::{
    MqttAuth, MqttConnector, MqttConnectorConfig, MqttMinTlsVersion, MqttProtocolVersion, MqttQos,
};
use rumqttc::mqttbytes::{Error as V4Error, QoS as V4QoS, v4};
use rumqttc::v5::mqttbytes::{Error as V5Error, QoS as V5QoS, v5};
use rustls::crypto::ring;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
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

#[derive(Debug, Clone)]
struct BrokerBehavior {
    protocol: MqttProtocolVersion,
    use_tls: bool,
    expected_login: Option<(String, String)>,
    client_ca_pem: Option<Vec<u8>>,
    tls13_only: bool,
    server_cert_pem: Option<Vec<u8>>,
    server_key_pem: Option<Vec<u8>>,
    drop_after_first_subscribe: bool,
    connections: usize,
    per_conn_initial: Vec<Vec<InitialMessage>>,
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
        Self::start_with_behavior(BrokerBehavior {
            protocol,
            use_tls,
            expected_login: None,
            client_ca_pem: None,
            tls13_only: false,
            server_cert_pem: None,
            server_key_pem: None,
            drop_after_first_subscribe: false,
            connections: 1,
            per_conn_initial: vec![initial],
        })
        .await
    }

    async fn start_with_behavior(behavior: BrokerBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let published = Arc::new(Mutex::new(Vec::new()));
        let subscribed = Arc::new(Mutex::new(Vec::new()));
        let pub_clone = Arc::clone(&published);
        let sub_clone = Arc::clone(&subscribed);
        let acceptor = behavior.use_tls.then(|| build_server_acceptor(&behavior));

        let task = tokio::spawn(async move {
            for idx in 0..behavior.connections {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let initial = behavior
                    .per_conn_initial
                    .get(idx)
                    .cloned()
                    .unwrap_or_default();
                let expected_login = behavior.expected_login.clone();
                let drop_early = behavior.drop_after_first_subscribe && idx == 0;
                let pub_conn = Arc::clone(&pub_clone);
                let sub_conn = Arc::clone(&sub_clone);
                if let Some(tls_acceptor) = acceptor.as_ref() {
                    if let Ok(tls_stream) = tls_acceptor.accept(tcp).await {
                        run_broker_conn(BrokerConnArgs {
                            stream: tls_stream,
                            protocol: behavior.protocol,
                            expected_login,
                            initial,
                            drop_early,
                            published: pub_conn,
                            subscribed: sub_conn,
                        })
                        .await;
                    }
                } else {
                    run_broker_conn(BrokerConnArgs {
                        stream: tcp,
                        protocol: behavior.protocol,
                        expected_login,
                        initial,
                        drop_early,
                        published: pub_conn,
                        subscribed: sub_conn,
                    })
                    .await;
                }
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

struct BrokerConnArgs<S> {
    stream: S,
    protocol: MqttProtocolVersion,
    expected_login: Option<(String, String)>,
    initial: Vec<InitialMessage>,
    drop_early: bool,
    published: Arc<Mutex<Vec<RecordedPublish>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
}

fn build_server_acceptor(behavior: &BrokerBehavior) -> TlsAcceptor {
    let cert_bytes = behavior
        .server_cert_pem
        .as_deref()
        .unwrap_or(TEST_SERVER_CERT_PEM);
    let key_bytes = behavior
        .server_key_pem
        .as_deref()
        .unwrap_or(TEST_SERVER_KEY_PEM);
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_bytes)
        .map(|entry| entry.expect("server cert"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_bytes).expect("server key");
    #[expect(
        deprecated,
        reason = "Cargo.toml configures rustls with the ring crypto provider only"
    )]
    let provider = Arc::new(ring::default_provider());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if behavior.tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .expect("tls versions");
    let builder = if let Some(client_ca_pem) = &behavior.client_ca_pem {
        let mut root_store = RootCertStore::empty();
        for entry in CertificateDer::pem_slice_iter(client_ca_pem) {
            root_store
                .add(entry.expect("client ca"))
                .expect("add client ca");
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .expect("client verifier");
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };
    let config = builder.with_single_cert(certs, key).expect("server config");
    TlsAcceptor::from(Arc::new(config))
}

async fn run_broker_conn<S>(args: BrokerConnArgs<S>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    match args.protocol {
        MqttProtocolVersion::V311 => {
            run_v4_broker(args).await;
        }
        MqttProtocolVersion::V5 => {
            run_v5_broker(args).await;
        }
    }
}

async fn run_v4_broker<S>(args: BrokerConnArgs<S>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut stream = args.stream;
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = BytesMut::with_capacity(1024);
    while let Some(pkt) = read_v4_packet(&mut stream, &mut read_buf).await {
        match pkt {
            v4::Packet::Connect(conn) => {
                let auth_ok = match &args.expected_login {
                    None => true,
                    Some((exp_u, exp_p)) => conn
                        .login
                        .as_ref()
                        .is_some_and(|l| &l.username == exp_u && &l.password == exp_p),
                };
                let code = if auth_ok {
                    v4::ConnectReturnCode::Success
                } else {
                    v4::ConnectReturnCode::BadUserNamePassword
                };
                let ack = v4::Packet::ConnAck(v4::ConnAck::new(code, false));
                write_v4_packet(&mut stream, &mut write_buf, &ack).await;
                if !auth_ok {
                    break;
                }
            }
            v4::Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for filter in &sub.filters {
                    args.subscribed
                        .lock()
                        .expect("lock")
                        .push(filter.path.clone());
                    codes.push(v4::SubscribeReasonCode::Success(filter.qos));
                }
                let suback = v4::Packet::SubAck(v4::SubAck::new(sub.pkid, codes));
                write_v4_packet(&mut stream, &mut write_buf, &suback).await;
                send_v4_initial(&mut stream, &mut write_buf, &args.initial).await;
                if args.drop_early {
                    break;
                }
            }
            v4::Packet::Publish(p) => {
                args.published.lock().expect("lock").push(RecordedPublish {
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

async fn run_v5_broker<S>(args: BrokerConnArgs<S>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut stream = args.stream;
    let mut read_buf = BytesMut::with_capacity(4096);
    let mut write_buf = BytesMut::with_capacity(1024);
    while let Some(pkt) = read_v5_packet(&mut stream, &mut read_buf).await {
        match pkt {
            v5::Packet::Connect(_, _, login) => {
                let auth_ok = match &args.expected_login {
                    None => true,
                    Some((exp_u, exp_p)) => login
                        .as_ref()
                        .is_some_and(|l| &l.username == exp_u && &l.password == exp_p),
                };
                let code = if auth_ok {
                    v5::ConnectReturnCode::Success
                } else {
                    v5::ConnectReturnCode::BadUserNamePassword
                };
                let ack = v5::Packet::ConnAck(v5::ConnAck {
                    session_present: false,
                    code,
                    properties: None,
                });
                write_v5_packet(&mut stream, &mut write_buf, &ack).await;
                if !auth_ok {
                    break;
                }
            }
            v5::Packet::Subscribe(sub) => {
                let mut codes = Vec::new();
                for filter in &sub.filters {
                    args.subscribed
                        .lock()
                        .expect("lock")
                        .push(filter.path.clone());
                    codes.push(v5::SubscribeReasonCode::Success(filter.qos));
                }
                let suback = v5::Packet::SubAck(v5::SubAck {
                    pkid: sub.pkid,
                    return_codes: codes,
                    properties: None,
                });
                write_v5_packet(&mut stream, &mut write_buf, &suback).await;
                send_v5_initial(&mut stream, &mut write_buf, &args.initial).await;
                if args.drop_early {
                    break;
                }
            }
            v5::Packet::Publish(p) => {
                let topic = String::from_utf8(p.topic.to_vec()).expect("utf8 topic");
                args.published.lock().expect("lock").push(RecordedPublish {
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
        tls_client_cert_pem: None,
        tls_client_key_pem: None,
        tls_server_name: None,
        tls_min_version: MqttMinTlsVersion::default(),
        auth: MqttAuth::default(),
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
    use ot_mcp_gate_outbound::mqtt::{
        MqttAuth, MqttConnector, MqttMinTlsVersion, MqttProtocolVersion, MqttQos,
    };

    use super::{
        BrokerBehavior, InitialMessage, MockBroker, RecordedPublish, TEST_CA_PEM, UNTRUSTED_CA_PEM,
        base_config, wait_for_cached,
    };

    fn der_to_pem(label: &str, der: &[u8]) -> Vec<u8> {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = usize::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0_usize, usize::from);
            let b2 = chunk.get(2).copied().map_or(0_usize, usize::from);
            b64.push(char::from(TABLE[b0 >> 2]));
            b64.push(char::from(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]));
            b64.push(if chunk.len() > 1 {
                char::from(TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)])
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                char::from(TABLE[b2 & 0x3F])
            } else {
                '='
            });
        }
        format!("-----BEGIN {label}-----\n{b64}\n-----END {label}-----\n").into_bytes()
    }

    struct EphemeralMtlsPki {
        ca: Vec<u8>,
        server_cert: Vec<u8>,
        server_key: Vec<u8>,
        client_cert: Vec<u8>,
        client_key: Vec<u8>,
    }

    fn build_ephemeral_mtls_pki() -> EphemeralMtlsPki {
        use std::net::Ipv4Addr;
        use std::str::FromStr;

        use rsa::pkcs8::EncodePrivateKey;
        use sha2::Sha256;
        use x509_cert::builder::profile::cabf;
        use x509_cert::builder::{Builder, CertificateBuilder};
        use x509_cert::der::Encode;
        use x509_cert::der::asn1::Ia5String;
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::Validity;

        let mut rng = getrandom::SysRng;
        let ca_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let ca_signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(ca_key.clone());
        let ca_spki = x509_cert::SubjectPublicKeyInfo::from_key(&ca_key.to_public_key()).unwrap();
        let ca_subject = Name::from_str("CN=ot-gate-ca,O=OT-MCP-Gate,C=US").unwrap();
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let ca_cert = CertificateBuilder::new(
            cabf::Root::new(true, ca_subject.clone()).unwrap(),
            SerialNumber::from(1_u32),
            validity,
            ca_spki,
        )
        .unwrap()
        .build(&ca_signer)
        .unwrap();

        let srv_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let srv_spki = x509_cert::SubjectPublicKeyInfo::from_key(&srv_key.to_public_key()).unwrap();
        let srv_names = vec![
            GeneralName::DnsName(Ia5String::new("localhost").unwrap()),
            GeneralName::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        let srv_cert_type = cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=localhost").unwrap(),
            srv_names.clone(),
        )
        .unwrap();
        let mut srv_builder = CertificateBuilder::new(
            cabf::tls::Subscriber {
                certificate_type: srv_cert_type,
                issuer: ca_subject.clone(),
                client_auth: false,
            },
            SerialNumber::from(2_u32),
            validity,
            srv_spki,
        )
        .unwrap();
        srv_builder
            .add_extension(&SubjectAltName(srv_names))
            .unwrap();
        let srv_cert = srv_builder.build(&ca_signer).unwrap();

        let cli_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let cli_spki = x509_cert::SubjectPublicKeyInfo::from_key(&cli_key.to_public_key()).unwrap();
        let cli_names = vec![GeneralName::DnsName(
            Ia5String::new("gate-client.local").unwrap(),
        )];
        let cli_cert_type = cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=gate-client.local").unwrap(),
            cli_names.clone(),
        )
        .unwrap();
        let mut cli_builder = CertificateBuilder::new(
            cabf::tls::Subscriber {
                certificate_type: cli_cert_type,
                issuer: ca_subject,
                client_auth: true,
            },
            SerialNumber::from(3_u32),
            validity,
            cli_spki,
        )
        .unwrap();
        cli_builder
            .add_extension(&SubjectAltName(cli_names))
            .unwrap();
        let cli_cert = cli_builder.build(&ca_signer).unwrap();

        EphemeralMtlsPki {
            ca: der_to_pem("CERTIFICATE", &ca_cert.to_der().unwrap()),
            server_cert: der_to_pem("CERTIFICATE", &srv_cert.to_der().unwrap()),
            server_key: der_to_pem("PRIVATE KEY", srv_key.to_pkcs8_der().unwrap().as_bytes()),
            client_cert: der_to_pem("CERTIFICATE", &cli_cert.to_der().unwrap()),
            client_key: der_to_pem("PRIVATE KEY", cli_key.to_pkcs8_der().unwrap().as_bytes()),
        }
    }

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

    #[tokio::test]
    async fn mqtts_v311_and_v5_username_password_auth_enforces_credentials() {
        for protocol in [MqttProtocolVersion::V311, MqttProtocolVersion::V5] {
            let broker = MockBroker::start_with_behavior(BrokerBehavior {
                protocol,
                use_tls: true,
                expected_login: Some(("ot-user".to_owned(), "ot-pass-123".to_owned())),
                client_ca_pem: None,
                tls13_only: false,
                server_cert_pem: None,
                server_key_pem: None,
                drop_after_first_subscribe: false,
                connections: 2,
                per_conn_initial: vec![
                    vec![InitialMessage {
                        topic: "tls/temp".to_owned(),
                        payload: b"24.5".to_vec(),
                        qos: 1,
                        retain: false,
                    }],
                    Vec::new(),
                ],
            })
            .await;
            let endpoint = broker.endpoint("mqtts");

            let mut ok_cfg = base_config(endpoint.clone(), protocol, &["tls/temp"]);
            ok_cfg.tls_ca_pem = Some(TEST_CA_PEM.to_vec());
            ok_cfg.tls_server_name = Some("localhost".to_owned());
            ok_cfg.auth = MqttAuth::UsernamePassword {
                username: "ot-user".to_owned(),
                password: zeroize::Zeroizing::new("ot-pass-123".to_owned()),
            };
            let connector = MqttConnector::connect(ok_cfg).await.expect("auth connect");
            wait_for_cached(&connector, "tls/temp").await;
            assert_eq!(
                connector
                    .read(&endpoint, "tls/temp", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(24.5).unwrap()
            );
            connector.shutdown().await;

            let mut bad_cfg = base_config(endpoint, protocol, &["tls/temp"]);
            bad_cfg.tls_ca_pem = Some(TEST_CA_PEM.to_vec());
            bad_cfg.tls_server_name = Some("localhost".to_owned());
            bad_cfg.auth = MqttAuth::UsernamePassword {
                username: "ot-user".to_owned(),
                password: zeroize::Zeroizing::new("wrong-password".to_owned()),
            };
            let auth_err = MqttConnector::connect(bad_cfg)
                .await
                .expect_err("wrong credentials must fail");
            assert!(auth_err.to_string().contains("rejected CONNECT"));
        }
    }

    #[tokio::test]
    async fn mqtts_mutual_tls_client_cert_and_tls13_enforcement() {
        let pki = build_ephemeral_mtls_pki();
        let broker = MockBroker::start_with_behavior(BrokerBehavior {
            protocol: MqttProtocolVersion::V5,
            use_tls: true,
            expected_login: None,
            client_ca_pem: Some(pki.ca.clone()),
            tls13_only: true,
            server_cert_pem: Some(pki.server_cert),
            server_key_pem: Some(pki.server_key),
            drop_after_first_subscribe: false,
            connections: 2,
            per_conn_initial: vec![vec![InitialMessage {
                topic: "mtls/val".to_owned(),
                payload: b"77".to_vec(),
                qos: 1,
                retain: false,
            }]],
        })
        .await;
        let endpoint = broker.endpoint("mqtts");

        let mut ok_cfg = base_config(endpoint.clone(), MqttProtocolVersion::V5, &["mtls/val"]);
        ok_cfg.tls_ca_pem = Some(pki.ca.clone());
        ok_cfg.tls_client_cert_pem = Some(pki.client_cert);
        ok_cfg.tls_client_key_pem = Some(zeroize::Zeroizing::new(pki.client_key));
        ok_cfg.tls_server_name = Some("localhost".to_owned());
        ok_cfg.tls_min_version = MqttMinTlsVersion::Tls13;

        let connector = MqttConnector::connect(ok_cfg).await.expect("mtls connect");
        wait_for_cached(&connector, "mtls/val").await;
        assert_eq!(
            connector
                .read(&endpoint, "mtls/val", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(77)
        );
        connector.shutdown().await;

        let mut no_client_cert = base_config(endpoint, MqttProtocolVersion::V5, &["mtls/val"]);
        no_client_cert.tls_ca_pem = Some(pki.ca);
        no_client_cert.tls_server_name = Some("localhost".to_owned());
        drop(MqttConnector::connect(no_client_cert).await.unwrap_err());
    }

    #[tokio::test]
    async fn mqtt_worker_reconnects_and_resubscribes_after_broker_drop() {
        let broker = MockBroker::start_with_behavior(BrokerBehavior {
            protocol: MqttProtocolVersion::V311,
            use_tls: false,
            expected_login: None,
            client_ca_pem: None,
            tls13_only: false,
            server_cert_pem: None,
            server_key_pem: None,
            drop_after_first_subscribe: true,
            connections: 2,
            per_conn_initial: vec![
                vec![InitialMessage {
                    topic: "plant/reconn".to_owned(),
                    payload: b"10".to_vec(),
                    qos: 1,
                    retain: false,
                }],
                vec![InitialMessage {
                    topic: "plant/reconn".to_owned(),
                    payload: b"99".to_vec(),
                    qos: 1,
                    retain: false,
                }],
            ],
        })
        .await;
        let endpoint = broker.endpoint("mqtt");
        let cfg = base_config(
            endpoint.clone(),
            MqttProtocolVersion::V311,
            &["plant/reconn"],
        );
        let connector = MqttConnector::connect(cfg).await.expect("connect");

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(TagValue::Int64(99)) = connector
                    .read(&endpoint, "plant/reconn", DataType::Int64)
                    .await
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("timed out waiting for reconnect payload 99");

        connector
            .write(&endpoint, "plant/reconn", &TagValue::Int64(123))
            .await
            .expect("publish succeeds after reconnect");
        assert_eq!(broker.subscribed().len(), 2);
        assert_eq!(broker.published().len(), 1);
        connector.shutdown().await;
    }
}
