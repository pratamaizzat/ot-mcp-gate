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
        });
        let endpoint = EndpointUri::parse(&format!("modbus://{addr}/{UNIT_ID}")).unwrap();

        let err = connector
            .read(&endpoint, "holding:0:u16", DataType::Int64)
            .await;
        assert!(matches!(err, Err(GateError::ConnectorError { .. })));

        let _ignored = tx.send(());
        drop(server_task.await);
    }
}
