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
    client_ids: Arc<Mutex<Vec<String>>>,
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
        let client_ids = Arc::new(Mutex::new(Vec::new()));
        let published = Arc::new(Mutex::new(Vec::new()));
        let subscribed = Arc::new(Mutex::new(Vec::new()));
        let cid_clone = Arc::clone(&client_ids);
        let pub_clone = Arc::clone(&published);
        let sub_clone = Arc::clone(&subscribed);
        let acceptor = behavior.use_tls.then(|| build_server_acceptor(&behavior));

        let task = tokio::spawn(async move {
            let mut handlers = Vec::new();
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
                let cid_conn = Arc::clone(&cid_clone);
                let pub_conn = Arc::clone(&pub_clone);
                let sub_conn = Arc::clone(&sub_clone);
                let acceptor_conn = acceptor.clone();
                handlers.push(tokio::spawn(async move {
                    if let Some(tls_acceptor) = acceptor_conn.as_ref() {
                        if let Ok(tls_stream) = tls_acceptor.accept(tcp).await {
                            run_broker_conn(BrokerConnArgs {
                                stream: tls_stream,
                                protocol: behavior.protocol,
                                expected_login,
                                initial,
                                drop_early,
                                client_ids: cid_conn,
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
                            client_ids: cid_conn,
                            published: pub_conn,
                            subscribed: sub_conn,
                        })
                        .await;
                    }
                }));
            }
            for handler in handlers {
                drop(handler.await);
            }
        });

        Self {
            addr,
            client_ids,
            published,
            subscribed,
            task,
        }
    }

    fn endpoint(&self, scheme: &str) -> EndpointUri {
        EndpointUri::parse(&format!("{scheme}://{}", self.addr)).expect("endpoint")
    }

    fn client_ids(&self) -> Vec<String> {
        self.client_ids.lock().expect("lock").clone()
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
    client_ids: Arc<Mutex<Vec<String>>>,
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
                args.client_ids
                    .lock()
                    .expect("lock")
                    .push(conn.client_id.clone());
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
            v5::Packet::Connect(conn, _, login) => {
                args.client_ids
                    .lock()
                    .expect("lock")
                    .push(conn.client_id.clone());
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

    #[tokio::test]
    async fn explicit_client_id_is_sent_verbatim_on_v311_and_v5_connect() {
        for version in [MqttProtocolVersion::V311, MqttProtocolVersion::V5] {
            let broker = MockBroker::start(version, false, Vec::new()).await;
            let cfg = base_config(broker.endpoint("mqtt"), version, &["plant/temp"]);
            let connector = MqttConnector::connect(cfg).await.expect("connect");
            assert_eq!(broker.client_ids(), vec!["gate-test-client".to_owned()]);
            connector.shutdown().await;
        }
    }

    struct ProcessGuard(std::process::Child);

    impl Drop for ProcessGuard {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    fn spawn_gate_run(
        policy_path: &std::path::Path,
        connections_path: &std::path::Path,
        audit_path: &std::path::Path,
    ) -> (ProcessGuard, String) {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut child = Command::new(env!("CARGO_BIN_EXE_ot-mcp-gate"))
            .args([
                "run",
                "--policy",
                policy_path.to_str().unwrap(),
                "--connections",
                connections_path.to_str().unwrap(),
                "--audit-log",
                audit_path.to_str().unwrap(),
                "--ui-bind",
                "127.0.0.1:0",
                "--mcp-bind",
                "127.0.0.1:0",
            ])
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let guard = ProcessGuard(child);
        let (tx, rx) = std::sync::mpsc::channel();
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let captured_reader = std::sync::Arc::clone(&captured);
        let _reader = std::thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if let Ok(mut buf) = captured_reader.lock() {
                    buf.push_str(&line);
                }
                if line.contains("ot-mcp-gate listening") {
                    drop(tx.send(line));
                    break;
                }
                line.clear();
            }
        });
        let line = rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|err| {
                let stderr_text = captured.lock().map_or_default(|buf| buf.clone());
                panic!("ot-mcp-gate run exited or timed out ({err}); stderr:\n{stderr_text}");
            });
        let start = line
            .find("mcp_bind=")
            .expect("missing mcp_bind")
            .saturating_add("mcp_bind=".len());
        let mcp = line
            .get(start..)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned();
        (guard, mcp)
    }

    async fn read_tag_until_cached(mcp_addr: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_tag",
                "arguments": {
                    "asset_path": "acme/plant-1/uns-01",
                    "tag": "temp"
                }
            }
        })
        .to_string();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {mcp_addr}\r\nOrigin: http://{mcp_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let mut last_body = String::new();
        let res = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let mut stream = TcpStream::connect(mcp_addr).await.unwrap();
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut body = String::new();
                let _read = stream.read_to_string(&mut body).await.unwrap();
                if body.contains("72.5") {
                    return body;
                }
                last_body = body;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
        res.unwrap_or_else(|err| {
            panic!("timed out waiting for cached MQTT read_tag response ({err}); last body:\n{last_body}")
        })
    }

    #[tokio::test]
    async fn two_gate_processes_present_distinct_default_mqtt_client_ids_on_connect() {
        let initial = vec![InitialMessage {
            topic: "plant/temp".to_owned(),
            payload: b"72.5".to_vec(),
            qos: 0,
            retain: true,
        }];
        let broker = MockBroker::start_with_behavior(BrokerBehavior {
            protocol: MqttProtocolVersion::V311,
            use_tls: false,
            expected_login: None,
            client_ca_pem: None,
            tls13_only: false,
            server_cert_pem: None,
            server_key_pem: None,
            drop_after_first_subscribe: false,
            connections: 2,
            per_conn_initial: vec![initial.clone(), initial],
        })
        .await;
        let endpoint = broker.endpoint("mqtt");
        let dir = tempfile::tempdir().unwrap();
        let policy_path = dir.path().join("policy.yaml");
        let conn_path = dir.path().join("connections.yaml");
        std::fs::write(
            &policy_path,
            format!(
                "default_mode: read_only\ncircuit_breaker:\n  max_polls_per_second: 5\n  burst: 5\n  failure_threshold: 3\n  cooldown_ms: 1000\n  coalesce_window_ms: 0\nassets:\n  - path: acme/plant-1/uns-01\n    endpoint: {endpoint}\n    connection_profile: mq-default\n    tags:\n      - name: temp\n        node: plant/temp\n        data_type: float64\n        access: read\n"
            ),
        )
        .unwrap();
        std::fs::write(
            &conn_path,
            format!(
                "egress:\n  allow_loopback: true\nprofiles:\n  mq-default:\n    protocol: mqtt\n    protocol_version: v311\n    allow_insecure_plaintext: true\n    allowed_endpoints: [\"{endpoint}\"]\n"
            ),
        )
        .unwrap();

        let (_g1, mcp1) =
            spawn_gate_run(&policy_path, &conn_path, &dir.path().join("audit1.jsonl"));
        let (_g2, mcp2) =
            spawn_gate_run(&policy_path, &conn_path, &dir.path().join("audit2.jsonl"));

        let body1 = read_tag_until_cached(&mcp1).await;
        let body2 = read_tag_until_cached(&mcp2).await;
        assert!(body1.contains("72.5"));
        assert!(body2.contains("72.5"));

        let client_ids = broker.client_ids();
        assert_eq!(
            client_ids.len(),
            2,
            "expected 2 CONNECTs, got {client_ids:?}"
        );
        assert_ne!(client_ids[0], client_ids[1]);
        for id in client_ids {
            assert_eq!(id.len(), 22, "unexpected default client_id length: {id}");
            assert!(
                id.len() <= ot_mcp_gate_outbound::mqtt::DEFAULT_MQTT_CLIENT_ID_MAX_BYTES,
                "default client_id exceeds 23-byte limit: {id}"
            );
            let hex = id
                .strip_prefix("otmg")
                .expect("default client_id must start with otmg");
            assert_eq!(hex.len(), 18);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "default client_id must use lowercase hex suffix: {id}"
            );
        }
    }

    struct RefreshBrokerHandle {
        addr: std::net::SocketAddr,
        subscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        unsubscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        pub_seen: std::sync::Arc<tokio::sync::Notify>,
        release_acks: std::sync::Arc<tokio::sync::Notify>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for RefreshBrokerHandle {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_refresh_broker(
        protocol: MqttProtocolVersion,
        hold_publish_acks: bool,
    ) -> RefreshBrokerHandle {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let subscribed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let unsubscribed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let pub_seen = std::sync::Arc::new(tokio::sync::Notify::new());
        let release_acks = std::sync::Arc::new(tokio::sync::Notify::new());
        let sub_c = std::sync::Arc::clone(&subscribed);
        let unsub_c = std::sync::Arc::clone(&unsubscribed);
        let seen_c = std::sync::Arc::clone(&pub_seen);
        let rel_c = std::sync::Arc::clone(&release_acks);

        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            match protocol {
                MqttProtocolVersion::V311 => {
                    run_refresh_v4(stream, sub_c, unsub_c, hold_publish_acks, seen_c, rel_c).await;
                }
                MqttProtocolVersion::V5 => {
                    run_refresh_v5(stream, sub_c, unsub_c).await;
                }
            }
        });

        RefreshBrokerHandle {
            addr,
            subscribed,
            unsubscribed,
            pub_seen,
            release_acks,
            task,
        }
    }

    async fn run_refresh_v4(
        mut stream: tokio::net::TcpStream,
        subscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        unsubscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        hold_publish_acks: bool,
        pub_seen: std::sync::Arc<tokio::sync::Notify>,
        release_acks: std::sync::Arc<tokio::sync::Notify>,
    ) {
        use bytes::BytesMut;
        use rumqttc::mqttbytes::{QoS as V4QoS, v4};

        let (mut read_buf, mut write_buf) = (BytesMut::with_capacity(4096), BytesMut::new());
        while let Some(pkt) = super::read_v4_packet(&mut stream, &mut read_buf).await {
            match pkt {
                v4::Packet::Connect(_) => {
                    let ack = v4::Packet::ConnAck(v4::ConnAck::new(
                        v4::ConnectReturnCode::Success,
                        false,
                    ));
                    super::write_v4_packet(&mut stream, &mut write_buf, &ack).await;
                }
                v4::Packet::Subscribe(sub) => {
                    let mut codes = Vec::new();
                    let mut has_b = false;
                    let mut has_a = false;
                    for filter in &sub.filters {
                        has_a |= filter.path == "plant/a";
                        has_b |= filter.path == "plant/b";
                        subscribed.lock().unwrap().push(filter.path.clone());
                        codes.push(v4::SubscribeReasonCode::Success(filter.qos));
                    }
                    let ack = v4::Packet::SubAck(v4::SubAck::new(sub.pkid, codes));
                    super::write_v4_packet(&mut stream, &mut write_buf, &ack).await;
                    let mut msgs = Vec::new();
                    if has_a {
                        msgs.push(InitialMessage {
                            topic: "plant/a".to_owned(),
                            payload: b"10.0".to_vec(),
                            qos: 0,
                            retain: false,
                        });
                    }
                    if has_b {
                        msgs.push(InitialMessage {
                            topic: "plant/a".to_owned(),
                            payload: b"99.0".to_vec(),
                            qos: 0,
                            retain: false,
                        });
                        msgs.push(InitialMessage {
                            topic: "plant/b".to_owned(),
                            payload: b"42.5".to_vec(),
                            qos: 1,
                            retain: false,
                        });
                    }
                    super::send_v4_initial(&mut stream, &mut write_buf, &msgs).await;
                }
                v4::Packet::Unsubscribe(unsub) => {
                    unsubscribed.lock().unwrap().extend(unsub.topics);
                    let ack = v4::Packet::UnsubAck(v4::UnsubAck::new(unsub.pkid));
                    super::write_v4_packet(&mut stream, &mut write_buf, &ack).await;
                }
                v4::Packet::Publish(p) => {
                    if hold_publish_acks {
                        pub_seen.notify_waiters();
                        if !matches!(p.qos, V4QoS::AtMostOnce) {
                            let mut pending = vec![(p.pkid, p.qos)];
                            handle_held_v4(
                                &mut stream,
                                &mut read_buf,
                                &mut write_buf,
                                &subscribed,
                                &unsubscribed,
                                &release_acks,
                                &mut pending,
                            )
                            .await;
                            break;
                        }
                    }
                }
                v4::Packet::Disconnect => break,
                v4::Packet::PubRel(rel) => {
                    let comp = v4::Packet::PubComp(v4::PubComp::new(rel.pkid));
                    super::write_v4_packet(&mut stream, &mut write_buf, &comp).await;
                }
                v4::Packet::ConnAck(_)
                | v4::Packet::SubAck(_)
                | v4::Packet::UnsubAck(_)
                | v4::Packet::PubAck(_)
                | v4::Packet::PubRec(_)
                | v4::Packet::PubComp(_)
                | v4::Packet::PingReq
                | v4::Packet::PingResp => {}
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test broker loop helper keeps held-ack test state explicit"
    )]
    async fn handle_held_v4(
        stream: &mut tokio::net::TcpStream,
        read_buf: &mut bytes::BytesMut,
        write_buf: &mut bytes::BytesMut,
        subscribed: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        unsubscribed: &std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        release_acks: &std::sync::Arc<tokio::sync::Notify>,
        pending: &mut Vec<(u16, rumqttc::mqttbytes::QoS)>,
    ) {
        use rumqttc::mqttbytes::{QoS as V4QoS, v4};

        loop {
            tokio::select! {
                () = release_acks.notified() => {
                    for (pkid, qos) in pending.drain(..) {
                        match qos {
                            V4QoS::AtMostOnce => {}
                            V4QoS::AtLeastOnce => {
                                let ack = v4::Packet::PubAck(v4::PubAck::new(pkid));
                                super::write_v4_packet(stream, write_buf, &ack).await;
                            }
                            V4QoS::ExactlyOnce => {
                                let rec = v4::Packet::PubRec(v4::PubRec::new(pkid));
                                super::write_v4_packet(stream, write_buf, &rec).await;
                            }
                        }
                    }
                }
                pkt_opt = super::read_v4_packet(stream, read_buf) => {
                    let Some(pkt) = pkt_opt else { break };
                    match pkt {
                        v4::Packet::Subscribe(sub) => {
                            let codes = sub.filters.iter().map(|f| {
                                subscribed.lock().unwrap().push(f.path.clone());
                                v4::SubscribeReasonCode::Success(f.qos)
                            }).collect();
                            let ack = v4::Packet::SubAck(v4::SubAck::new(sub.pkid, codes));
                            super::write_v4_packet(stream, write_buf, &ack).await;
                        }
                        v4::Packet::Unsubscribe(unsub) => {
                            unsubscribed.lock().unwrap().extend(unsub.topics);
                            let ack = v4::Packet::UnsubAck(v4::UnsubAck::new(unsub.pkid));
                            super::write_v4_packet(stream, write_buf, &ack).await;
                        }
                        v4::Packet::PubRel(rel) => {
                            let comp = v4::Packet::PubComp(v4::PubComp::new(rel.pkid));
                            super::write_v4_packet(stream, write_buf, &comp).await;
                        }
                        v4::Packet::Disconnect => break,
                        v4::Packet::Connect(_)
                        | v4::Packet::ConnAck(_)
                        | v4::Packet::Publish(_)
                        | v4::Packet::PubAck(_)
                        | v4::Packet::PubRec(_)
                        | v4::Packet::PubComp(_)
                        | v4::Packet::SubAck(_)
                        | v4::Packet::UnsubAck(_)
                        | v4::Packet::PingReq
                        | v4::Packet::PingResp => {}
                    }
                }
            }
        }
    }

    async fn run_refresh_v5(
        mut stream: tokio::net::TcpStream,
        subscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        unsubscribed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        use bytes::BytesMut;
        use rumqttc::v5::mqttbytes::v5;

        let (mut read_buf, mut write_buf) = (BytesMut::with_capacity(4096), BytesMut::new());
        while let Some(pkt) = super::read_v5_packet(&mut stream, &mut read_buf).await {
            match pkt {
                v5::Packet::Connect(_, _, _) => {
                    let ack = v5::Packet::ConnAck(v5::ConnAck {
                        session_present: false,
                        code: v5::ConnectReturnCode::Success,
                        properties: None,
                    });
                    super::write_v5_packet(&mut stream, &mut write_buf, &ack).await;
                }
                v5::Packet::Subscribe(sub) => {
                    let mut codes = Vec::new();
                    let mut has_b = false;
                    let mut has_a = false;
                    for filter in &sub.filters {
                        has_a |= filter.path == "plant/a";
                        has_b |= filter.path == "plant/b";
                        subscribed.lock().unwrap().push(filter.path.clone());
                        codes.push(v5::SubscribeReasonCode::Success(filter.qos));
                    }
                    let ack = v5::Packet::SubAck(v5::SubAck {
                        pkid: sub.pkid,
                        return_codes: codes,
                        properties: None,
                    });
                    super::write_v5_packet(&mut stream, &mut write_buf, &ack).await;
                    let mut msgs = Vec::new();
                    if has_a {
                        msgs.push(InitialMessage {
                            topic: "plant/a".to_owned(),
                            payload: b"10.0".to_vec(),
                            qos: 0,
                            retain: false,
                        });
                    }
                    if has_b {
                        msgs.push(InitialMessage {
                            topic: "plant/a".to_owned(),
                            payload: b"99.0".to_vec(),
                            qos: 0,
                            retain: false,
                        });
                        msgs.push(InitialMessage {
                            topic: "plant/b".to_owned(),
                            payload: b"42.5".to_vec(),
                            qos: 1,
                            retain: false,
                        });
                    }
                    super::send_v5_initial(&mut stream, &mut write_buf, &msgs).await;
                }
                v5::Packet::Unsubscribe(unsub) => {
                    let reasons = vec![v5::UnsubAckReason::Success; unsub.filters.len()];
                    unsubscribed.lock().unwrap().extend(unsub.filters);
                    let ack = v5::Packet::UnsubAck(v5::UnsubAck {
                        pkid: unsub.pkid,
                        reasons,
                        properties: None,
                    });
                    super::write_v5_packet(&mut stream, &mut write_buf, &ack).await;
                }
                v5::Packet::Disconnect(_) => break,
                v5::Packet::Auth(_)
                | v5::Packet::ConnAck(_)
                | v5::Packet::Publish(_)
                | v5::Packet::PubAck(_)
                | v5::Packet::PingReq(_)
                | v5::Packet::PingResp(_)
                | v5::Packet::SubAck(_)
                | v5::Packet::PubRec(_)
                | v5::Packet::PubRel(_)
                | v5::Packet::PubComp(_)
                | v5::Packet::UnsubAck(_) => {}
            }
        }
    }

    #[tokio::test]
    async fn v311_and_v5_update_topics_adds_subscribes_and_evicts_removed_topics() {
        use std::collections::BTreeSet;

        for protocol in [MqttProtocolVersion::V311, MqttProtocolVersion::V5] {
            let broker = spawn_refresh_broker(protocol, false).await;
            let endpoint = EndpointUri::parse(&format!("mqtt://{}", broker.addr)).unwrap();
            let config = base_config(endpoint.clone(), protocol, &["plant/a", "plant/sp"]);
            let connector = MqttConnector::connect(config).await.unwrap();
            wait_for_cached(&connector, "plant/a").await;
            assert_eq!(
                connector
                    .read(&endpoint, "plant/a", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(10.0).unwrap()
            );
            let err_before = connector
                .read(&endpoint, "plant/b", DataType::Float64)
                .await
                .unwrap_err();
            assert!(err_before.to_string().contains("allowlist"));

            connector
                .update_topics(BTreeSet::from([
                    "plant/b".to_owned(),
                    "plant/sp".to_owned(),
                ]))
                .await
                .unwrap();
            assert!(connector.cached_payload("plant/a").unwrap().is_none());
            let err_removed = connector
                .read(&endpoint, "plant/a", DataType::Float64)
                .await
                .unwrap_err();
            assert!(err_removed.to_string().contains("allowlist"));
            let err_removed_write = connector
                .write(&endpoint, "plant/a", &TagValue::float64(1.0).unwrap())
                .await
                .unwrap_err();
            assert!(err_removed_write.to_string().contains("allowlist"));

            wait_for_cached(&connector, "plant/b").await;
            assert_eq!(
                connector
                    .read(&endpoint, "plant/b", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(42.5).unwrap()
            );
            assert!(connector.cached_payload("plant/a").unwrap().is_none());
            assert!(
                broker
                    .unsubscribed
                    .lock()
                    .unwrap()
                    .contains(&"plant/a".to_owned())
            );
            assert!(
                broker
                    .subscribed
                    .lock()
                    .unwrap()
                    .contains(&"plant/b".to_owned())
            );
            connector.shutdown().await;
        }
    }

    #[tokio::test]
    async fn update_topics_preserves_in_flight_qos1_and_qos2_acknowledgements() {
        use std::collections::BTreeSet;

        for qos in [MqttQos::AtLeastOnce, MqttQos::ExactlyOnce] {
            let broker = spawn_refresh_broker(MqttProtocolVersion::V311, true).await;
            let endpoint = EndpointUri::parse(&format!("mqtt://{}", broker.addr)).unwrap();
            let mut config = base_config(
                endpoint.clone(),
                MqttProtocolVersion::V311,
                &["plant/old", "plant/sp"],
            );
            config.publish_qos = qos;
            let connector = std::sync::Arc::new(MqttConnector::connect(config).await.unwrap());

            let conn_w = std::sync::Arc::clone(&connector);
            let ep_w = endpoint.clone();
            let write_task =
                tokio::spawn(
                    async move { conn_w.write(&ep_w, "plant/sp", &TagValue::Int64(77)).await },
                );
            tokio::time::timeout(Duration::from_secs(2), broker.pub_seen.notified())
                .await
                .expect("write should reach broker");

            connector
                .update_topics(BTreeSet::from([
                    "plant/new".to_owned(),
                    "plant/sp".to_owned(),
                ]))
                .await
                .unwrap();
            let err_old_read = connector
                .read(&endpoint, "plant/old", DataType::Int64)
                .await
                .unwrap_err();
            assert!(err_old_read.to_string().contains("allowlist"));
            let err_old_write = connector
                .write(&endpoint, "plant/old", &TagValue::Int64(1))
                .await
                .unwrap_err();
            assert!(err_old_write.to_string().contains("allowlist"));
            assert!(!write_task.is_finished());
            assert!(
                broker
                    .unsubscribed
                    .lock()
                    .unwrap()
                    .contains(&"plant/old".to_owned())
            );
            assert!(
                broker
                    .subscribed
                    .lock()
                    .unwrap()
                    .contains(&"plant/new".to_owned())
            );

            broker.release_acks.notify_waiters();
            tokio::time::timeout(Duration::from_secs(2), write_task)
                .await
                .expect("in-flight QoS ack should complete")
                .unwrap()
                .unwrap();
            connector.shutdown().await;
        }
    }
}
