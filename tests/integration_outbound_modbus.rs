//! Integration tests for the Modbus TCP outbound connector adapter.

use std::collections::BTreeMap;
use std::future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use ot_mcp_gate_outbound::modbus::{ModbusConfig, ModbusConnector};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_modbus::server::Service;
use tokio_modbus::server::tcp::{Server, accept_tcp_connection};
use tokio_modbus::{ExceptionCode, Request, Response, SlaveRequest};

const UNIT_ID: u8 = 1;

#[derive(Default)]
struct MockTables {
    coils: BTreeMap<u16, bool>,
    discrete_inputs: BTreeMap<u16, bool>,
    holding: BTreeMap<u16, u16>,
    input: BTreeMap<u16, u16>,
}

#[derive(Clone)]
struct MockModbusService {
    tables: Arc<Mutex<MockTables>>,
}

impl MockModbusService {
    fn read_bits(
        table: &BTreeMap<u16, bool>,
        addr: u16,
        qty: u16,
    ) -> Result<Vec<bool>, ExceptionCode> {
        let mut out = Vec::with_capacity(usize::from(qty));
        for offset in 0..qty {
            let key = addr
                .checked_add(offset)
                .ok_or(ExceptionCode::IllegalDataAddress)?;
            let bit = *table.get(&key).ok_or(ExceptionCode::IllegalDataAddress)?;
            out.push(bit);
        }
        Ok(out)
    }

    fn read_words(
        table: &BTreeMap<u16, u16>,
        addr: u16,
        qty: u16,
    ) -> Result<Vec<u16>, ExceptionCode> {
        let mut out = Vec::with_capacity(usize::from(qty));
        for offset in 0..qty {
            let key = addr
                .checked_add(offset)
                .ok_or(ExceptionCode::IllegalDataAddress)?;
            let word = *table.get(&key).ok_or(ExceptionCode::IllegalDataAddress)?;
            out.push(word);
        }
        Ok(out)
    }

    fn dispatch(&self, req: SlaveRequest<'static>) -> Result<Response, ExceptionCode> {
        if req.slave != UNIT_ID {
            return Err(ExceptionCode::GatewayTargetDevice);
        }
        let mut guard = self
            .tables
            .lock()
            .map_err(|_poison| ExceptionCode::ServerDeviceFailure)?;
        match req.request {
            Request::ReadCoils(addr, qty) => Ok(Response::ReadCoils(Self::read_bits(
                &guard.coils,
                addr,
                qty,
            )?)),
            Request::ReadDiscreteInputs(addr, qty) => Ok(Response::ReadDiscreteInputs(
                Self::read_bits(&guard.discrete_inputs, addr, qty)?,
            )),
            Request::ReadHoldingRegisters(addr, qty) => Ok(Response::ReadHoldingRegisters(
                Self::read_words(&guard.holding, addr, qty)?,
            )),
            Request::ReadInputRegisters(addr, qty) => Ok(Response::ReadInputRegisters(
                Self::read_words(&guard.input, addr, qty)?,
            )),
            Request::WriteSingleCoil(addr, value) => {
                let _prev = guard.coils.insert(addr, value);
                Ok(Response::WriteSingleCoil(addr, value))
            }
            Request::WriteSingleRegister(addr, value) => {
                let _prev = guard.holding.insert(addr, value);
                Ok(Response::WriteSingleRegister(addr, value))
            }
            Request::WriteMultipleRegisters(addr, values) => {
                let qty =
                    u16::try_from(values.len()).map_err(|_err| ExceptionCode::IllegalDataValue)?;
                for (idx, word) in values.iter().enumerate() {
                    let offset =
                        u16::try_from(idx).map_err(|_err| ExceptionCode::IllegalDataValue)?;
                    let key = addr
                        .checked_add(offset)
                        .ok_or(ExceptionCode::IllegalDataAddress)?;
                    let _prev = guard.holding.insert(key, *word);
                }
                Ok(Response::WriteMultipleRegisters(addr, qty))
            }
            Request::WriteMultipleCoils(_, _)
            | Request::ReportServerId
            | Request::MaskWriteRegister(_, _, _)
            | Request::ReadWriteMultipleRegisters(_, _, _, _)
            | Request::ReadDeviceIdentification(_, _)
            | Request::Custom(_, _) => Err(ExceptionCode::IllegalFunction),
        }
    }
}

impl Service for MockModbusService {
    type Request = SlaveRequest<'static>;
    type Response = Response;
    type Exception = ExceptionCode;
    type Future = future::Ready<Result<Self::Response, Self::Exception>>;

    fn call(&self, req: Self::Request) -> Self::Future {
        future::ready(self.dispatch(req))
    }
}

struct MockServerHandle {
    addr: SocketAddr,
    tables: Arc<Mutex<MockTables>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockServerHandle {
    fn endpoint(&self) -> EndpointUri {
        EndpointUri::parse(&format!("modbus://{}/{UNIT_ID}", self.addr)).unwrap()
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ignored = tx.send(());
        }
        drop(self.task.await);
    }
}

async fn spawn_mock_server() -> MockServerHandle {
    let tables = Arc::new(Mutex::new(MockTables::default()));
    let service = MockModbusService {
        tables: Arc::clone(&tables),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = Server::new(listener);
    let (tx, rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        let on_connected = move |stream, socket_addr| {
            let svc = service.clone();
            async move { accept_tcp_connection(stream, socket_addr, move |_| Ok(Some(svc.clone()))) }
        };
        let abort = async move {
            drop(rx.await);
        };
        drop(server.serve_until(&on_connected, |_err| {}, abort).await);
    });

    MockServerHandle {
        addr,
        tables,
        shutdown: Some(tx),
        task,
    }
}

fn seed_holding(tables: &Arc<Mutex<MockTables>>, start: u16, words: &[u16]) {
    let mut guard = tables.lock().unwrap();
    for (idx, word) in words.iter().enumerate() {
        let offset = u16::try_from(idx).unwrap();
        let _prev = guard
            .holding
            .insert(start.checked_add(offset).unwrap(), *word);
    }
}

fn seed_input(tables: &Arc<Mutex<MockTables>>, start: u16, words: &[u16]) {
    let mut guard = tables.lock().unwrap();
    for (idx, word) in words.iter().enumerate() {
        let offset = u16::try_from(idx).unwrap();
        let _prev = guard
            .input
            .insert(start.checked_add(offset).unwrap(), *word);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DataType, Duration, EndpointUri, GateError, ModbusConfig, ModbusConnector, OtConnector,
        TagValue, TcpListener, UNIT_ID, oneshot, seed_holding, seed_input, spawn_mock_server,
    };

    #[tokio::test]
    async fn roundtrips_bool_coils_and_reads_discrete_inputs() {
        let server = spawn_mock_server().await;
        {
            let mut guard = server.tables.lock().unwrap();
            let _prev_coil = guard.coils.insert(0, false);
            let _prev_disc = guard.discrete_inputs.insert(5, true);
        }
        let connector = ModbusConnector::default();
        let endpoint = server.endpoint();

        assert_eq!(
            connector.read(&endpoint, "coil:0", DataType::Bool).await,
            Ok(TagValue::Bool(false))
        );
        assert_eq!(
            connector
                .write(&endpoint, "coil:0", &TagValue::Bool(true))
                .await,
            Ok(())
        );
        assert_eq!(
            connector.read(&endpoint, "coil:0", DataType::Bool).await,
            Ok(TagValue::Bool(true))
        );
        assert_eq!(
            connector
                .read(&endpoint, "discrete:5", DataType::Bool)
                .await,
            Ok(TagValue::Bool(true))
        );
        assert_eq!(
            connector
                .read(&endpoint, "discrete_input:5", DataType::Bool)
                .await,
            Ok(TagValue::Bool(true))
        );

        server.stop().await;
    }

    #[tokio::test]
    async fn roundtrips_holding_and_reads_input_registers_be_and_le() {
        let server = spawn_mock_server().await;
        let connector = ModbusConnector::default();
        let endpoint = server.endpoint();

        let holding_cases = [
            ("holding:0:u16", TagValue::Int64(51_234)),
            ("holding:1:i16", TagValue::Int64(-12_345)),
            ("holding:2:u32:be", TagValue::Int64(0xDEAD_BEEF)),
            ("holding:4:u32:le", TagValue::Int64(0xCAFE_BABE)),
            ("holding:6:i32:be", TagValue::Int64(-987_654_321)),
            ("holding:8:i32:le", TagValue::Int64(-123_456_789)),
            ("holding:10:f32:be", TagValue::float64(12.5).unwrap()),
            ("holding:12:f32:le", TagValue::float64(-42.25).unwrap()),
            (
                "holding:14:f64:be",
                TagValue::float64(123_456.789_012).unwrap(),
            ),
            (
                "holding:18:f64:le",
                TagValue::float64(-98_765.432_109).unwrap(),
            ),
        ];

        for (node, value) in &holding_cases {
            assert_eq!(connector.write(&endpoint, node, value).await, Ok(()));
            assert_eq!(
                connector.read(&endpoint, node, value.data_type()).await,
                Ok(value.clone()),
                "roundtrip failed for {node}"
            );
        }

        let u32_le_words = {
            let guard = server.tables.lock().unwrap();
            [guard.holding[&4], guard.holding[&5]]
        };
        assert_eq!(u32_le_words, [0xBABE, 0xCAFE]);

        seed_input(&server.tables, 0, &[42_000]);
        seed_input(&server.tables, 1, &[0xFFCE]);
        seed_input(&server.tables, 2, &[0x1234, 0x5678]);
        seed_input(&server.tables, 4, &[0x5678, 0x1234]);
        let f32_bits = (-42.25_f32).to_bits().to_be_bytes();
        let f32_hi = u16::from_be_bytes([f32_bits[0], f32_bits[1]]);
        let f32_lo = u16::from_be_bytes([f32_bits[2], f32_bits[3]]);
        seed_input(&server.tables, 6, &[f32_hi, f32_lo]);
        seed_input(&server.tables, 8, &[f32_lo, f32_hi]);
        let f64_bytes = 3.25_f64.to_be_bytes();
        let f64_w = [
            u16::from_be_bytes([f64_bytes[0], f64_bytes[1]]),
            u16::from_be_bytes([f64_bytes[2], f64_bytes[3]]),
            u16::from_be_bytes([f64_bytes[4], f64_bytes[5]]),
            u16::from_be_bytes([f64_bytes[6], f64_bytes[7]]),
        ];
        seed_input(&server.tables, 10, &f64_w);
        seed_input(
            &server.tables,
            14,
            &[f64_w[3], f64_w[2], f64_w[1], f64_w[0]],
        );

        let input_cases = [
            ("input:0:u16", TagValue::Int64(42_000)),
            ("input:1:i16", TagValue::Int64(-50)),
            ("input:2:u32:be", TagValue::Int64(0x1234_5678)),
            ("input:4:u32:le", TagValue::Int64(0x1234_5678)),
            ("input:6:f32:be", TagValue::float64(-42.25).unwrap()),
            ("input:8:f32:le", TagValue::float64(-42.25).unwrap()),
            ("input:10:f64:be", TagValue::float64(3.25).unwrap()),
            ("input:14:f64:le", TagValue::float64(3.25).unwrap()),
        ];
        for (node, expected) in &input_cases {
            assert_eq!(
                connector.read(&endpoint, node, expected.data_type()).await,
                Ok(expected.clone()),
                "input read failed for {node}"
            );
        }

        server.stop().await;
    }

    #[tokio::test]
    async fn fails_closed_on_bad_endpoints_readonly_writes_ranges_and_non_finite_floats() {
        let server = spawn_mock_server().await;
        seed_holding(&server.tables, 20, &[0x7FC0, 0x0000]);
        seed_holding(&server.tables, 22, &[0x7FF0, 0x0000, 0x0000, 0x0000]);
        let connector = ModbusConnector::default();
        let endpoint = server.endpoint();

        let missing_unit = EndpointUri::parse("modbus://127.0.0.1:502").unwrap();
        assert!(matches!(
            connector
                .read(&missing_unit, "holding:0:u16", DataType::Int64)
                .await,
            Err(GateError::InvalidEndpointUri { .. })
        ));

        let wrong_scheme = EndpointUri::parse("sim://x").unwrap();
        assert!(matches!(
            connector
                .read(&wrong_scheme, "holding:0:u16", DataType::Int64)
                .await,
            Err(GateError::UnsupportedProtocol { .. })
        ));

        assert!(matches!(
            connector
                .write(&endpoint, "discrete:0", &TagValue::Bool(true))
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            connector
                .write(&endpoint, "input:0:u16", &TagValue::Int64(1))
                .await,
            Err(GateError::ConnectorError { .. })
        ));

        assert_eq!(
            connector
                .read(&endpoint, "holding:20:f32:be", DataType::Float64)
                .await,
            Err(GateError::NonFiniteFloat)
        );
        assert_eq!(
            connector
                .read(&endpoint, "holding:22:f64:be", DataType::Float64)
                .await,
            Err(GateError::NonFiniteFloat)
        );

        assert!(matches!(
            connector
                .write(&endpoint, "holding:0:u16", &TagValue::Int64(70_000))
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            connector
                .write(&endpoint, "holding:0:i16", &TagValue::Int64(-40_000))
                .await,
            Err(GateError::ConnectorError { .. })
        ));

        assert!(matches!(
            connector
                .read(&endpoint, "holding:999:u16", DataType::Int64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            connector
                .read(&endpoint, "holding:20:f32:be", DataType::Int64)
                .await,
            Err(GateError::TypeMismatch { .. })
        ));

        let wrong_unit = EndpointUri::parse(&format!("modbus://{}/2", server.addr)).unwrap();
        assert!(matches!(
            connector
                .read(&wrong_unit, "holding:20:u16", DataType::Int64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));

        server.stop().await;
    }

    #[tokio::test]
    async fn fails_closed_on_request_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            if let Ok((_socket, _peer)) = listener.accept().await {
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(5)) => {},
                    _ = rx => {},
                }
            }
        });

        let connector = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_millis(100),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: None,
        });
        let endpoint = EndpointUri::parse(&format!("modbus://{addr}/{UNIT_ID}")).unwrap();

        let err = connector
            .read(&endpoint, "holding:0:u16", DataType::Int64)
            .await;
        assert!(matches!(err, Err(GateError::ConnectorError { .. })));

        let _ignored = tx.send(());
        drop(server_task.await);
    }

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

    struct EphemeralMbapsPki {
        ca: Vec<u8>,
        wrong_ca: Vec<u8>,
        server_cert: Vec<u8>,
        server_key: Vec<u8>,
        client_cert: Vec<u8>,
        client_key: Vec<u8>,
    }

    fn build_mbaps_pki() -> EphemeralMbapsPki {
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
        let ca_subject = Name::from_str("CN=mbaps-ca,O=OT-MCP-Gate,C=US").unwrap();
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let ca_cert = CertificateBuilder::new(
            cabf::Root::new(true, ca_subject.clone()).unwrap(),
            SerialNumber::from(10_u32),
            validity,
            ca_spki,
        )
        .unwrap()
        .build(&ca_signer)
        .unwrap();

        let wrong_ca_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let wrong_ca_signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(wrong_ca_key.clone());
        let wrong_ca_spki =
            x509_cert::SubjectPublicKeyInfo::from_key(&wrong_ca_key.to_public_key()).unwrap();
        let wrong_ca = CertificateBuilder::new(
            cabf::Root::new(false, Name::from_str("CN=wrong-ca,O=Other,C=US").unwrap()).unwrap(),
            SerialNumber::from(11_u32),
            validity,
            wrong_ca_spki,
        )
        .unwrap()
        .build(&wrong_ca_signer)
        .unwrap();

        let srv_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let srv_spki = x509_cert::SubjectPublicKeyInfo::from_key(&srv_key.to_public_key()).unwrap();
        let srv_names = vec![
            GeneralName::DnsName(Ia5String::new("localhost").unwrap()),
            GeneralName::from(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)),
        ];
        let srv_type = cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=localhost").unwrap(),
            srv_names.clone(),
        )
        .unwrap();
        let mut srv_builder = CertificateBuilder::new(
            cabf::tls::Subscriber {
                certificate_type: srv_type,
                issuer: ca_subject.clone(),
                client_auth: false,
            },
            SerialNumber::from(12_u32),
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
            Ia5String::new("mbaps-client").unwrap(),
        )];
        let cli_type = cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=mbaps-client").unwrap(),
            cli_names.clone(),
        )
        .unwrap();
        let mut cli_builder = CertificateBuilder::new(
            cabf::tls::Subscriber {
                certificate_type: cli_type,
                issuer: ca_subject,
                client_auth: true,
            },
            SerialNumber::from(13_u32),
            validity,
            cli_spki,
        )
        .unwrap();
        cli_builder
            .add_extension(&SubjectAltName(cli_names))
            .unwrap();
        let cli_cert = cli_builder.build(&ca_signer).unwrap();

        EphemeralMbapsPki {
            ca: der_to_pem("CERTIFICATE", &ca_cert.to_der().unwrap()),
            wrong_ca: der_to_pem("CERTIFICATE", &wrong_ca.to_der().unwrap()),
            server_cert: der_to_pem("CERTIFICATE", &srv_cert.to_der().unwrap()),
            server_key: der_to_pem("PRIVATE KEY", srv_key.to_pkcs8_der().unwrap().as_bytes()),
            client_cert: der_to_pem("CERTIFICATE", &cli_cert.to_der().unwrap()),
            client_key: der_to_pem("PRIVATE KEY", cli_key.to_pkcs8_der().unwrap().as_bytes()),
        }
    }

    async fn spawn_mock_mbaps_server(
        pki: &EphemeralMbapsPki,
        require_client_cert: bool,
    ) -> super::MockServerHandle {
        use std::sync::{Arc, Mutex};

        use rustls::crypto::ring;
        use rustls::server::WebPkiClientVerifier;
        use rustls::{RootCertStore, ServerConfig};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_modbus::server::tcp::Server;
        use tokio_rustls::TlsAcceptor;

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pki.server_cert)
            .map(|r| r.unwrap())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&pki.server_key).unwrap();
        #[expect(
            deprecated,
            reason = "Cargo.toml configures rustls with the ring crypto provider only"
        )]
        let provider = Arc::new(ring::default_provider());
        let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if require_client_cert {
            let mut roots = RootCertStore::empty();
            for item in CertificateDer::pem_slice_iter(&pki.ca) {
                roots.add(item.unwrap()).unwrap();
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let tls_cfg = Arc::new(builder.with_single_cert(certs, key).unwrap());
        let acceptor = TlsAcceptor::from(tls_cfg);

        let tables = Arc::new(Mutex::new(super::MockTables::default()));
        let service = super::MockModbusService {
            tables: Arc::clone(&tables),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Server::new(listener);
        let (tx, rx) = oneshot::channel::<()>();

        let task = tokio::spawn(async move {
            let on_connected = move |stream, _addr| {
                let acc = acceptor.clone();
                let svc = service.clone();
                async move {
                    match acc.accept(stream).await {
                        Ok(tls_stream) => Ok(Some((svc, tls_stream))),
                        Err(_) => Ok(None),
                    }
                }
            };
            let abort = async move {
                drop(rx.await);
            };
            drop(server.serve_until(&on_connected, |_err| {}, abort).await);
        });

        super::MockServerHandle {
            addr,
            tables,
            shutdown: Some(tx),
            task,
        }
    }

    #[tokio::test]
    async fn modbuss_tls_and_mtls_roundtrips_and_rejects_untrusted_peers() {
        use ot_mcp_gate_outbound::modbus::ModbusTlsConfig;

        let pki = build_mbaps_pki();
        let server = spawn_mock_mbaps_server(&pki, true).await;
        seed_holding(&server.tables, 10, &[42]);

        let ok_conn = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(5),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: Some(ModbusTlsConfig {
                ca_cert_pem: pki.ca.clone(),
                client_cert_pem: Some(pki.client_cert),
                client_key_pem: Some(zeroize::Zeroizing::new(pki.client_key)),
                server_name: Some("localhost".to_owned()),
            }),
        });
        for (scheme, initial, updated) in
            [("modbuss", 42_i64, 77_i64), ("modbus+tls", 77_i64, 88_i64)]
        {
            let ep = EndpointUri::parse(&format!("{scheme}://{}/{UNIT_ID}", server.addr)).unwrap();
            assert_eq!(
                ok_conn
                    .read(&ep, "holding:10:u16", DataType::Int64)
                    .await
                    .unwrap(),
                TagValue::Int64(initial)
            );
            ok_conn
                .write(&ep, "holding:10:u16", &TagValue::Int64(updated))
                .await
                .unwrap();
            assert_eq!(
                ok_conn
                    .read(&ep, "holding:10:u16", DataType::Int64)
                    .await
                    .unwrap(),
                TagValue::Int64(updated)
            );
        }

        let missing_client_cert = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(5),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: Some(ModbusTlsConfig {
                ca_cert_pem: pki.ca,
                client_cert_pem: None,
                client_key_pem: None,
                server_name: Some("localhost".to_owned()),
            }),
        });
        let ep = EndpointUri::parse(&format!("modbuss://{}/{UNIT_ID}", server.addr)).unwrap();
        drop(
            missing_client_cert
                .read(&ep, "holding:10:u16", DataType::Int64)
                .await
                .unwrap_err(),
        );

        let wrong_ca = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(5),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: false,
            tls: Some(ModbusTlsConfig {
                ca_cert_pem: pki.wrong_ca,
                client_cert_pem: None,
                client_key_pem: None,
                server_name: Some("localhost".to_owned()),
            }),
        });
        drop(
            wrong_ca
                .read(&ep, "holding:10:u16", DataType::Int64)
                .await
                .unwrap_err(),
        );

        server.stop().await;
    }

    #[tokio::test]
    async fn modbus_broadcast_unit_id_zero_fails_closed_by_default_and_allows_opt_in() {
        let server = spawn_mock_server().await;
        let broadcast_ep = EndpointUri::parse(&format!("modbus://{}/0", server.addr)).unwrap();

        let default_conn = ModbusConnector::default();
        let err = default_conn
            .read(&broadcast_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("broadcast unit ID 0"));

        let opt_in_conn = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(2),
            allow_broadcast_unit_id: true,
            allow_reserved_unit_ids: false,
            tls: None,
        });
        let srv_err = opt_in_conn
            .read(&broadcast_ep, "holding:0:u16", DataType::Int64)
            .await
            .unwrap_err();
        assert!(srv_err.to_string().contains("server returned exception"));

        server.stop().await;
    }

    #[tokio::test]
    async fn modbus_reserved_unit_ids_reject_without_tcp_connect_and_allow_opt_in() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_counter = Arc::clone(&accepted);
        let (tx, mut rx) = oneshot::channel::<()>();

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        if res.is_ok() {
                            let _prev = accepted_counter.fetch_add(1, Ordering::SeqCst);
                        } else {
                            break;
                        }
                    }
                    _ = &mut rx => break,
                }
            }
        });

        let default_conn = ModbusConnector::default();
        for unit_id in [248_u8, 255_u8] {
            let ep = EndpointUri::parse(&format!("modbus://{addr}/{unit_id}")).unwrap();
            let read_err = default_conn
                .read(&ep, "holding:0:u16", DataType::Int64)
                .await
                .unwrap_err();
            assert!(
                read_err.to_string().contains("reserved unit ID")
                    && read_err.to_string().contains("allow_reserved_unit_ids"),
                "unexpected read error for unit {unit_id}: {read_err}"
            );
            let write_err = default_conn
                .write(&ep, "holding:0:u16", &TagValue::Int64(1))
                .await
                .unwrap_err();
            assert!(
                write_err.to_string().contains("reserved unit ID")
                    && write_err.to_string().contains("allow_reserved_unit_ids"),
                "unexpected write error for unit {unit_id}: {write_err}"
            );
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _stopped = tx.send(());
        accept_task.await.unwrap();
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "reserved unit IDs must be rejected before any TCP connection is attempted"
        );

        let server = spawn_mock_server().await;
        let opt_in_conn = ModbusConnector::new(ModbusConfig {
            request_timeout: Duration::from_secs(2),
            allow_broadcast_unit_id: false,
            allow_reserved_unit_ids: true,
            tls: None,
        });
        for unit_id in [248_u8, 255_u8] {
            let ep = EndpointUri::parse(&format!("modbus://{}/{unit_id}", server.addr)).unwrap();
            let srv_err = opt_in_conn
                .read(&ep, "holding:0:u16", DataType::Int64)
                .await
                .unwrap_err();
            assert!(
                srv_err.to_string().contains("server returned exception"),
                "expected mock server exception for opted-in unit {unit_id}, got: {srv_err}"
            );
        }
        server.stop().await;
    }
}
