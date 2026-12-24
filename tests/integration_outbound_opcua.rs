//! Integration tests for the pure-Rust UA-TCP binary OPC-UA connector.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_outbound::opcua::client::read_frame;
use ot_mcp_gate_outbound::opcua::codec::{
    ByteCursor, DataValue, MAX_STRING_BYTES, StatusCode, UaNodeId, Variant,
};
use ot_mcp_gate_outbound::opcua::protocol::{
    AckMessage, CreateSessionResponse, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT, HelloMessage,
    MAX_MESSAGE_SIZE, MessageType, NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE,
    NODE_ANONYMOUS_IDENTITY_TOKEN, NODE_CLOSE_SESSION_REQUEST, NODE_CLOSE_SESSION_RESPONSE,
    NODE_CREATE_SESSION_REQUEST, NODE_CREATE_SESSION_RESPONSE, NODE_OPEN_SECURE_CHANNEL_REQUEST,
    NODE_OPEN_SECURE_CHANNEL_RESPONSE, NODE_READ_REQUEST, NODE_READ_RESPONSE,
    NODE_USERNAME_IDENTITY_TOKEN, NODE_WRITE_REQUEST, NODE_WRITE_RESPONSE,
    OpenSecureChannelResponse, PROTOCOL_VERSION, RequestHeader, ResponseHeader, SymmetricHeader,
    decode_activate_session_identity, decode_create_session_endpoint_url, decode_opn_prefix,
    decode_read_request, decode_symmetric_prefix, decode_write_request,
    encode_activate_session_response, encode_close_session_response, encode_err_frame,
    encode_opn_frame, encode_read_response, encode_symmetric_frame, encode_write_response,
};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const MOCK_CHANNEL_ID: u32 = 10;
const MOCK_TOKEN_ID: u32 = 20;
const BAD_TCP_ENDPOINT_URL_INVALID: StatusCode = StatusCode(0x8083_0000);

#[derive(Clone)]
struct MockServerConfig {
    nodes: Arc<Mutex<BTreeMap<UaNodeId, Variant>>>,
    expected_auth: Option<(String, String)>,
    session_id: UaNodeId,
    auth_token: UaNodeId,
}

impl MockServerConfig {
    fn new(nodes: BTreeMap<UaNodeId, Variant>, expected_auth: Option<(String, String)>) -> Self {
        Self {
            nodes: Arc::new(Mutex::new(nodes)),
            expected_auth,
            session_id: UaNodeId::numeric(1, 500),
            auth_token: UaNodeId::numeric(1, 600),
        }
    }

    fn with_session_tokens(mut self, session_id: UaNodeId, auth_token: UaNodeId) -> Self {
        self.session_id = session_id;
        self.auth_token = auth_token;
        self
    }
}

async fn spawn_mock_server(config: MockServerConfig) -> (EndpointUri, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                break;
            };
            let cfg = config.clone();
            tokio::spawn(async move {
                let _done = serve_connection(stream, cfg).await;
            });
        }
    });
    (uri, handle)
}

async fn serve_connection(mut stream: TcpStream, config: MockServerConfig) -> Result<(), String> {
    let (hel_hdr, hel_body) = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
    if hel_hdr.msg_type != MessageType::Hel {
        return Err("expected HEL".to_owned());
    }
    let hel = HelloMessage::decode_body(&hel_body).map_err(|e| e.to_string())?;
    if !hel.endpoint_url.starts_with("opc.tcp://") {
        let err_frame = encode_err_frame(
            BAD_TCP_ENDPOINT_URL_INVALID,
            Some("HELLO endpoint url is invalid"),
        )
        .map_err(|e| e.to_string())?;
        let _sent = stream.write_all(&err_frame).await;
        return Err(format!("invalid HEL endpoint_url: {}", hel.endpoint_url));
    }
    let ack = AckMessage {
        protocol_version: PROTOCOL_VERSION,
        receive_buffer_size: DEFAULT_BUFFER_SIZE,
        send_buffer_size: DEFAULT_BUFFER_SIZE,
        max_message_size: u32::try_from(MAX_MESSAGE_SIZE).unwrap(),
        max_chunk_count: DEFAULT_MAX_CHUNK_COUNT,
    };
    stream
        .write_all(&ack.encode_frame().unwrap())
        .await
        .map_err(|e| e.to_string())?;

    let (opn_hdr, opn_body) = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
    if opn_hdr.msg_type != MessageType::Opn {
        return Err("expected OPN".to_owned());
    }
    let (_opn_ch, service_id, rest_offset) =
        decode_opn_prefix(&opn_body).map_err(|e| e.to_string())?;
    if service_id != NODE_OPEN_SECURE_CHANNEL_REQUEST {
        return Err("expected OpenSecureChannelRequest".to_owned());
    }
    let _req_cursor = ByteCursor::new(&opn_body[rest_offset..]);
    let opn_resp = OpenSecureChannelResponse {
        response_header: ResponseHeader::ok(1),
        server_protocol_version: PROTOCOL_VERSION,
        channel_id: MOCK_CHANNEL_ID,
        token_id: MOCK_TOKEN_ID,
        created_at: 0,
        revised_lifetime: 60_000,
        server_nonce: None,
    };
    let opn_frame = encode_opn_frame(
        MOCK_CHANNEL_ID,
        1,
        1,
        NODE_OPEN_SECURE_CHANNEL_RESPONSE,
        &opn_resp.encode().map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    stream
        .write_all(&opn_frame)
        .await
        .map_err(|e| e.to_string())?;

    loop {
        let Ok((hdr, body)) = read_frame(&mut stream).await else {
            break;
        };
        if hdr.msg_type == MessageType::Clo {
            break;
        }
        if hdr.msg_type != MessageType::Msg {
            break;
        }
        let (_msg_ch, _tok, seq, req_id, msg_service_id, offset) =
            decode_symmetric_prefix(&body).map_err(|e| e.to_string())?;
        let payload = &body[offset..];
        let (resp_node_id, resp_body) =
            handle_service(msg_service_id, payload, &config, &hel.endpoint_url)?;
        let resp_frame = encode_symmetric_frame(
            MessageType::Msg,
            SymmetricHeader {
                channel_id: MOCK_CHANNEL_ID,
                token_id: MOCK_TOKEN_ID,
                sequence_number: seq,
                request_id: req_id,
            },
            resp_node_id,
            &resp_body,
        )
        .map_err(|e| e.to_string())?;
        stream
            .write_all(&resp_frame)
            .await
            .map_err(|e| e.to_string())?;
        if msg_service_id == NODE_CLOSE_SESSION_REQUEST {
            break;
        }
    }
    Ok(())
}

fn handle_service(
    service_id: u32,
    payload: &[u8],
    config: &MockServerConfig,
    expected_endpoint_url: &str,
) -> Result<(u32, Vec<u8>), String> {
    let mut cursor = ByteCursor::new(payload);
    match service_id {
        NODE_CREATE_SESSION_REQUEST => {
            let (header, endpoint_url) =
                decode_create_session_endpoint_url(&mut cursor).map_err(|e| e.to_string())?;
            if endpoint_url.as_deref() != Some(expected_endpoint_url) {
                return Err(format!(
                    "CreateSessionRequest endpointUrl mismatch: got {endpoint_url:?}, expected {expected_endpoint_url}"
                ));
            }
            let resp = CreateSessionResponse {
                response_header: ResponseHeader::ok(header.request_handle),
                session_id: config.session_id.clone(),
                authentication_token: config.auth_token.clone(),
                revised_session_timeout: 60_000.0,
            };
            Ok((
                NODE_CREATE_SESSION_RESPONSE,
                resp.encode().map_err(|e| e.to_string())?,
            ))
        }
        NODE_ACTIVATE_SESSION_REQUEST => {
            let (header, token) =
                decode_activate_session_identity(&mut cursor).map_err(|e| e.to_string())?;
            let status = if header.authentication_token == config.auth_token {
                verify_identity_token(&token, config.expected_auth.as_ref())
            } else {
                StatusCode(0x8025_0000)
            };
            let resp_header = ResponseHeader {
                timestamp: 0,
                request_handle: header.request_handle,
                service_result: status,
            };
            Ok((
                NODE_ACTIVATE_SESSION_RESPONSE,
                encode_activate_session_response(&resp_header).map_err(|e| e.to_string())?,
            ))
        }
        NODE_READ_REQUEST => handle_read_service(&mut cursor, config),
        NODE_WRITE_REQUEST => handle_write_service(&mut cursor, config),
        NODE_CLOSE_SESSION_REQUEST => {
            let header = RequestHeader::decode(&mut cursor).map_err(|e| e.to_string())?;
            let status = if header.authentication_token == config.auth_token {
                StatusCode::GOOD
            } else {
                StatusCode(0x8025_0000)
            };
            let resp_header = ResponseHeader {
                timestamp: 0,
                request_handle: header.request_handle,
                service_result: status,
            };
            Ok((
                NODE_CLOSE_SESSION_RESPONSE,
                encode_close_session_response(&resp_header).map_err(|e| e.to_string())?,
            ))
        }
        other => Err(format!("unexpected service id {other}")),
    }
}

fn handle_read_service(
    cursor: &mut ByteCursor<'_>,
    config: &MockServerConfig,
) -> Result<(u32, Vec<u8>), String> {
    let (header, items) = decode_read_request(cursor).map_err(|e| e.to_string())?;
    if header.authentication_token != config.auth_token {
        let resp_header = ResponseHeader {
            timestamp: 0,
            request_handle: header.request_handle,
            service_result: StatusCode(0x8025_0000),
        };
        return Ok((
            NODE_READ_RESPONSE,
            encode_read_response(&resp_header, &[]).map_err(|e| e.to_string())?,
        ));
    }
    let store = config.nodes.lock().map_err(|e| e.to_string())?;
    let results: Vec<DataValue> = items
        .iter()
        .map(|item| match store.get(&item.node_id) {
            Some(variant) => DataValue::with_status(Some(variant.clone()), StatusCode::GOOD),
            None => DataValue::with_status(None, StatusCode::BAD_NODE_ID_UNKNOWN),
        })
        .collect();
    drop(store);
    let resp_header = ResponseHeader::ok(header.request_handle);
    Ok((
        NODE_READ_RESPONSE,
        encode_read_response(&resp_header, &results).map_err(|e| e.to_string())?,
    ))
}

fn handle_write_service(
    cursor: &mut ByteCursor<'_>,
    config: &MockServerConfig,
) -> Result<(u32, Vec<u8>), String> {
    let (header, items) = decode_write_request(cursor).map_err(|e| e.to_string())?;
    if header.authentication_token != config.auth_token {
        let resp_header = ResponseHeader {
            timestamp: 0,
            request_handle: header.request_handle,
            service_result: StatusCode(0x8025_0000),
        };
        return Ok((
            NODE_WRITE_RESPONSE,
            encode_write_response(&resp_header, &[]).map_err(|e| e.to_string())?,
        ));
    }
    let mut store = config.nodes.lock().map_err(|e| e.to_string())?;
    let results: Vec<StatusCode> = items
        .iter()
        .map(|item| {
            if !store.contains_key(&item.node_id) {
                return StatusCode::BAD_NODE_ID_UNKNOWN;
            }
            let Some(variant) = &item.value.value else {
                return StatusCode(0x8002_0000);
            };
            drop(store.insert(item.node_id.clone(), variant.clone()));
            StatusCode::GOOD
        })
        .collect();
    drop(store);
    let resp_header = ResponseHeader::ok(header.request_handle);
    Ok((
        NODE_WRITE_RESPONSE,
        encode_write_response(&resp_header, &results).map_err(|e| e.to_string())?,
    ))
}

fn verify_identity_token(
    token: &ot_mcp_gate_outbound::opcua::protocol::ExtensionObject,
    expected_auth: Option<&(String, String)>,
) -> StatusCode {
    match expected_auth {
        None => {
            if token.type_id == UaNodeId::numeric(0, NODE_ANONYMOUS_IDENTITY_TOKEN) {
                StatusCode::GOOD
            } else {
                StatusCode(0x8020_0000)
            }
        }
        Some((expected_user, expected_pass)) => {
            if token.type_id != UaNodeId::numeric(0, NODE_USERNAME_IDENTITY_TOKEN) {
                return StatusCode(0x8020_0000);
            }
            let Some(body) = &token.body else {
                return StatusCode(0x8020_0000);
            };
            let mut cursor = ByteCursor::new(body);
            let policy = cursor.read_ua_string(MAX_STRING_BYTES).ok().flatten();
            let user = cursor.read_ua_string(MAX_STRING_BYTES).ok().flatten();
            let pass = cursor.read_ua_byte_string(MAX_STRING_BYTES).ok().flatten();
            let enc_alg = cursor.read_ua_string(MAX_STRING_BYTES).ok().flatten();
            if policy.as_deref() == Some("username")
                && user.as_deref() == Some(expected_user.as_str())
                && pass.as_deref() == Some(expected_pass.as_bytes())
                && enc_alg.is_none()
            {
                StatusCode::GOOD
            } else {
                StatusCode(0x8020_0000)
            }
        }
    }
}

fn sample_nodes() -> BTreeMap<UaNodeId, Variant> {
    let mut nodes = BTreeMap::new();
    drop(nodes.insert(
        UaNodeId::parse("ns=2;s=TankLevel").unwrap(),
        Variant::Double(72.5),
    ));
    drop(nodes.insert(
        UaNodeId::parse("ns=2;s=ValveSetpoint").unwrap(),
        Variant::Int64(10),
    ));
    drop(nodes.insert(
        UaNodeId::parse("ns=2;s=PumpRunning").unwrap(),
        Variant::Boolean(false),
    ));
    drop(nodes.insert(
        UaNodeId::parse("ns=2;s=LineMode").unwrap(),
        Variant::String(Some("standby".to_owned())),
    ));
    drop(nodes.insert(
        UaNodeId::parse("ns=2;i=1001").unwrap(),
        Variant::UInt32(250),
    ));
    nodes
}

async fn spawn_raw_frame_server(bytes: Vec<u8>) -> (EndpointUri, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
    let handle = tokio::spawn(async move {
        if let Ok((mut stream, _peer)) = listener.accept().await {
            let _hel = read_frame(&mut stream).await;
            let _written = stream.write_all(&bytes).await;
            let _shutdown = stream.shutdown().await;
        }
    });
    (uri, handle)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;
    use ot_mcp_gate_outbound::opcua::codec::StatusCode;
    use ot_mcp_gate_outbound::opcua::protocol::{HEADER_LEN, MAX_MESSAGE_SIZE, encode_err_frame};
    use ot_mcp_gate_outbound::opcua::{OpcuaAuth, OpcuaConfig, OpcuaConnector};
    use tokio::net::TcpListener;

    use super::{MockServerConfig, sample_nodes, spawn_mock_server, spawn_raw_frame_server};

    #[tokio::test]
    async fn roundtrips_string_and_numeric_nodes_anonymous() {
        let (uri, server) = spawn_mock_server(MockServerConfig::new(sample_nodes(), None)).await;
        let connector = OpcuaConnector::default();

        let level = connector
            .read(&uri, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(level, TagValue::float64(72.5).unwrap());

        connector
            .write(&uri, "ns=2;s=ValveSetpoint", &TagValue::Int64(42))
            .await
            .unwrap();
        let setpoint = connector
            .read(&uri, "ns=2;s=ValveSetpoint", DataType::Int64)
            .await
            .unwrap();
        assert_eq!(setpoint, TagValue::Int64(42));

        connector
            .write(&uri, "ns=2;s=PumpRunning", &TagValue::Bool(true))
            .await
            .unwrap();
        let running = connector
            .read(&uri, "ns=2;s=PumpRunning", DataType::Bool)
            .await
            .unwrap();
        assert_eq!(running, TagValue::Bool(true));

        connector
            .write(
                &uri,
                "ns=2;s=LineMode",
                &TagValue::String("auto".to_owned()),
            )
            .await
            .unwrap();
        let mode = connector
            .read(&uri, "ns=2;s=LineMode", DataType::String)
            .await
            .unwrap();
        assert_eq!(mode, TagValue::String("auto".to_owned()));

        let numeric = connector
            .read(&uri, "ns=2;i=1001", DataType::Int64)
            .await
            .unwrap();
        assert_eq!(numeric, TagValue::Int64(250));

        server.abort();
    }

    #[tokio::test]
    async fn username_password_activation_succeeds_and_wrong_password_fails() {
        let expected = Some(("operator".to_owned(), "s3cr3t!".to_owned()));
        let (uri, server) =
            spawn_mock_server(MockServerConfig::new(sample_nodes(), expected)).await;

        let ok_connector = OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_secs(2),
            auth: OpcuaAuth::UsernamePassword {
                username: "operator".to_owned(),
                password: "s3cr3t!".to_owned(),
            },
        });
        let val = ok_connector
            .read(&uri, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(val, TagValue::float64(72.5).unwrap());

        let bad_connector = OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_secs(2),
            auth: OpcuaAuth::UsernamePassword {
                username: "operator".to_owned(),
                password: "wrong".to_owned(),
            },
        });
        let err = bad_connector
            .read(&uri, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::ConnectorError { .. }));

        server.abort();
    }

    #[tokio::test]
    async fn rejects_bad_node_id_type_mismatch_scheme_and_malformed_node() {
        let (uri, server) = spawn_mock_server(MockServerConfig::new(sample_nodes(), None)).await;
        let connector = OpcuaConnector::default();

        let unknown_err = connector
            .read(&uri, "ns=2;s=DoesNotExist", DataType::Float64)
            .await
            .unwrap_err();
        assert!(matches!(unknown_err, GateError::ConnectorError { .. }));
        assert!(unknown_err.to_string().contains("0x80340000"));

        let mismatch_err = connector
            .read(&uri, "ns=2;s=LineMode", DataType::Float64)
            .await
            .unwrap_err();
        assert_eq!(
            mismatch_err,
            GateError::TypeMismatch {
                expected: "float64",
                actual: "string",
            }
        );

        let bad_scheme = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        assert!(matches!(
            connector
                .read(&bad_scheme, "ns=2;s=TankLevel", DataType::Float64)
                .await,
            Err(GateError::UnsupportedProtocol { .. })
        ));

        assert!(matches!(
            connector.read(&uri, "bad-node", DataType::Float64).await,
            Err(GateError::ConnectorError { .. })
        ));

        server.abort();
    }

    #[tokio::test]
    async fn rejects_corrupt_header_lengths_err_frames_and_timeouts() {
        let connector = OpcuaConnector::default();

        let too_small = vec![b'A', b'C', b'K', b'F', 7, 0, 0, 0];
        let (uri_small, srv_small) = spawn_raw_frame_server(too_small).await;
        assert!(matches!(
            connector
                .read(&uri_small, "ns=2;s=TankLevel", DataType::Float64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        srv_small.abort();

        let huge = u32::try_from(MAX_MESSAGE_SIZE + 1024)
            .unwrap()
            .to_le_bytes();
        let too_large = vec![b'A', b'C', b'K', b'F', huge[0], huge[1], huge[2], huge[3]];
        let (uri_large, srv_large) = spawn_raw_frame_server(too_large).await;
        assert!(matches!(
            connector
                .read(&uri_large, "ns=2;s=TankLevel", DataType::Float64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        srv_large.abort();

        let truncated = vec![b'A', b'C', b'K', b'F'];
        let (uri_trunc, srv_trunc) = spawn_raw_frame_server(truncated).await;
        assert!(matches!(
            connector
                .read(&uri_trunc, "ns=2;s=TankLevel", DataType::Float64)
                .await,
            Err(GateError::ConnectorError { .. })
        ));
        srv_trunc.abort();

        let err_frame =
            encode_err_frame(StatusCode(0x8001_0000), Some("rejected by server")).unwrap();
        assert!(err_frame.len() >= HEADER_LEN);
        let (uri_err, srv_err) = spawn_raw_frame_server(err_frame).await;
        let err = connector
            .read(&uri_err, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("0x80010000"));
        assert!(err.to_string().contains("rejected by server"));
        srv_err.abort();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = listener.local_addr().unwrap();
        let stall_uri = EndpointUri::parse(&format!("opcua://{stall_addr}")).unwrap();
        let stall_srv = tokio::spawn(async move {
            if let Ok((_stream, _peer)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let short_timeout = OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_millis(100),
            auth: OpcuaAuth::Anonymous,
        });
        let timeout_err = short_timeout
            .read(&stall_uri, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(timeout_err.to_string().contains("timed out"));
        stall_srv.abort();
    }

    #[tokio::test]
    async fn rewrites_opcua_scheme_and_accepts_opc_tcp_on_wire() {
        let (opcua_uri, server) =
            spawn_mock_server(MockServerConfig::new(sample_nodes(), None)).await;
        let authority = opcua_uri.as_str().strip_prefix("opcua://").unwrap();
        let connector = OpcuaConnector::default();

        for endpoint_str in [
            format!("opcua://{authority}"),
            format!("opcua://{authority}/"),
            format!("opc.tcp://{authority}"),
            format!("opc.tcp://{authority}/opcua"),
        ] {
            let ep = EndpointUri::parse(&endpoint_str).unwrap();
            let val = connector
                .read(&ep, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap();
            assert_eq!(val, TagValue::float64(72.5).unwrap());
        }

        server.abort();
    }

    #[tokio::test]
    async fn roundtrips_bytestring_auth_token_and_opaque_nodes() {
        use ot_mcp_gate_outbound::opcua::codec::UaNodeId;

        let mut nodes = sample_nodes();
        drop(nodes.insert(
            UaNodeId::parse("ns=2;b=AQIDBA==").unwrap(),
            ot_mcp_gate_outbound::opcua::codec::Variant::Double(19.5),
        ));
        let token = UaNodeId::byte_string(0, (1_u8..=32).collect());
        let session_id = UaNodeId::byte_string(1, vec![0xAA, 0xBB, 0xCC, 0xDD]);
        let (uri, server) = spawn_mock_server(
            MockServerConfig::new(nodes, None).with_session_tokens(session_id, token),
        )
        .await;
        let connector = OpcuaConnector::default();

        assert_eq!(
            connector
                .read(&uri, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(72.5).unwrap()
        );
        connector
            .write(&uri, "ns=2;s=ValveSetpoint", &TagValue::Int64(99))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=ValveSetpoint", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(99)
        );
        connector
            .write(&uri, "ns=2;s=PumpRunning", &TagValue::Bool(true))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=PumpRunning", DataType::Bool)
                .await
                .unwrap(),
            TagValue::Bool(true)
        );
        assert_eq!(
            connector
                .read(&uri, "ns=2;b=AQIDBA==", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(19.5).unwrap()
        );
        connector
            .write(&uri, "ns=2;b=AQIDBA==", &TagValue::float64(25.25).unwrap())
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "ns=2;b=AQIDBA==", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(25.25).unwrap()
        );

        server.abort();
    }

    #[tokio::test]
    async fn roundtrips_guid_auth_token_and_guid_nodes() {
        use ot_mcp_gate_outbound::opcua::codec::UaNodeId;

        let mut nodes = sample_nodes();
        let guid_node_str = "ns=2;g=72962b91-fa75-4ae6-8d28-b404dc7daf63";
        drop(nodes.insert(
            UaNodeId::parse(guid_node_str).unwrap(),
            ot_mcp_gate_outbound::opcua::codec::Variant::Int64(404),
        ));
        let guid_session = UaNodeId::guid(1, [0x11_u8; 16]);
        let guid_token = UaNodeId::guid(1, [0x22_u8; 16]);
        let (uri, server) = spawn_mock_server(
            MockServerConfig::new(nodes, None).with_session_tokens(guid_session, guid_token),
        )
        .await;
        let connector = OpcuaConnector::default();

        assert_eq!(
            connector
                .read(&uri, guid_node_str, DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(404)
        );
        connector
            .write(&uri, guid_node_str, &TagValue::Int64(505))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, guid_node_str, DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(505)
        );

        server.abort();
    }
}
