//! Integration tests for the pure-Rust UA-TCP binary OPC-UA connector.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ot_mcp_gate_core::domain::policy::EndpointUri;
use ot_mcp_gate_outbound::opcua::client::read_frame;
use ot_mcp_gate_outbound::opcua::codec::{
    ByteCursor, DataValue, MAX_STRING_BYTES, StatusCode, UaNodeId, Variant,
};
use ot_mcp_gate_outbound::opcua::protocol::{
    ATTRIBUTE_ID_DATA_TYPE, ATTRIBUTE_ID_VALUE, AckMessage, CreateSessionResponse,
    DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT, HelloMessage, MAX_MESSAGE_SIZE, MessageType,
    NODE_ACTIVATE_SESSION_REQUEST, NODE_ACTIVATE_SESSION_RESPONSE, NODE_ANONYMOUS_IDENTITY_TOKEN,
    NODE_CLOSE_SESSION_REQUEST, NODE_CLOSE_SESSION_RESPONSE, NODE_CREATE_SESSION_REQUEST,
    NODE_CREATE_SESSION_RESPONSE, NODE_OPEN_SECURE_CHANNEL_REQUEST,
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
    strict_write_types: bool,
}

impl MockServerConfig {
    fn new(nodes: BTreeMap<UaNodeId, Variant>, expected_auth: Option<(String, String)>) -> Self {
        Self {
            nodes: Arc::new(Mutex::new(nodes)),
            expected_auth,
            session_id: UaNodeId::numeric(1, 500),
            auth_token: UaNodeId::numeric(1, 600),
            strict_write_types: false,
        }
    }

    fn with_strict_write_types(mut self, strict: bool) -> Self {
        self.strict_write_types = strict;
        self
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
            let resp = CreateSessionResponse::minimal(
                ResponseHeader::ok(header.request_handle),
                config.session_id.clone(),
                config.auth_token.clone(),
                60_000.0,
            );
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
        .map(|item| match (store.get(&item.node_id), item.attribute_id) {
            (Some(variant), ATTRIBUTE_ID_VALUE) => {
                DataValue::with_status(Some(variant.clone()), StatusCode::GOOD)
            }
            (Some(variant), ATTRIBUTE_ID_DATA_TYPE) => match variant.scalar_type() {
                Some(scalar) => DataValue::with_status(
                    Some(Variant::NodeId(scalar.to_data_type_node_id())),
                    StatusCode::GOOD,
                ),
                None => DataValue::with_status(None, StatusCode(0x8035_0000)),
            },
            (Some(_), _) => DataValue::with_status(None, StatusCode(0x8035_0000)),
            (None, _) => DataValue::with_status(None, StatusCode::BAD_NODE_ID_UNKNOWN),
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
            let Some(existing) = store.get(&item.node_id) else {
                return StatusCode::BAD_NODE_ID_UNKNOWN;
            };
            let Some(variant) = &item.value.value else {
                return StatusCode(0x8002_0000);
            };
            if config.strict_write_types && variant.type_id() != existing.type_id() {
                return StatusCode::BAD_TYPE_MISMATCH;
            }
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
    use ot_mcp_gate_outbound::opcua::client::read_frame;
    use ot_mcp_gate_outbound::opcua::codec::{
        ByteCursor, MAX_STRING_BYTES, StatusCode, UaNodeId, Variant,
    };
    use ot_mcp_gate_outbound::opcua::protocol::{
        AckMessage, CreateSessionResponse, DEFAULT_BUFFER_SIZE, DEFAULT_MAX_CHUNK_COUNT,
        HEADER_LEN, HelloMessage, MAX_MESSAGE_SIZE, MessageType, NODE_ACTIVATE_SESSION_REQUEST,
        NODE_ACTIVATE_SESSION_RESPONSE, NODE_ANONYMOUS_IDENTITY_TOKEN, NODE_CLOSE_SESSION_REQUEST,
        NODE_CLOSE_SESSION_RESPONSE, NODE_CREATE_SESSION_REQUEST, NODE_CREATE_SESSION_RESPONSE,
        NODE_OPEN_SECURE_CHANNEL_RESPONSE, NODE_READ_REQUEST, NODE_USERNAME_IDENTITY_TOKEN,
        NODE_WRITE_REQUEST, OpenSecureChannelResponse, PROTOCOL_VERSION, RequestHeader,
        ResponseHeader, encode_err_frame,
    };
    use ot_mcp_gate_outbound::opcua::{
        OpcuaAuth, OpcuaConfig, OpcuaConnector, OpcuaSecurityConfig,
    };
    use tokio::net::TcpListener;

    use super::{
        MockServerConfig, encode_activate_session_response, encode_close_session_response,
        handle_read_service, handle_write_service, sample_nodes, spawn_mock_server,
        spawn_raw_frame_server,
    };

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
                password: zeroize::Zeroizing::new("s3cr3t!".to_owned()),
            },
            security: OpcuaSecurityConfig::default(),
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
                password: zeroize::Zeroizing::new("wrong".to_owned()),
            },
            security: OpcuaSecurityConfig::default(),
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
            security: OpcuaSecurityConfig::default(),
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
            Variant::Double(19.5),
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
        drop(nodes.insert(UaNodeId::parse(guid_node_str).unwrap(), Variant::Int64(404)));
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

    struct EphemeralIdentity {
        cert_der: Vec<u8>,
        key_pkcs8_der: Vec<u8>,
        private_key: rsa::PrivateKey,
    }

    fn build_ephemeral_identity(uri: &str) -> EphemeralIdentity {
        use std::str::FromStr;

        use rsa::pkcs8::EncodePrivateKey;
        use sha2::Sha256;
        use x509_cert::builder::{Builder, CertificateBuilder, profile};
        use x509_cert::der::Encode;
        use x509_cert::der::asn1::Ia5String;
        use x509_cert::ext::pkix::SubjectAltName;
        use x509_cert::ext::pkix::name::GeneralName;
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::Validity;

        let mut rng = getrandom::SysRng;
        let private_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(private_key.clone());
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&private_key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=ot-mcp-gate-e2e,O=OT-MCP-Gate,C=US").unwrap();
        let serial = SerialNumber::from(77_u32);
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let cert_profile = profile::cabf::Root::new(false, subject).unwrap();
        let mut builder = CertificateBuilder::new(cert_profile, serial, validity, spki).unwrap();
        let san = SubjectAltName(vec![GeneralName::UniformResourceIdentifier(
            Ia5String::new(uri).unwrap(),
        )]);
        builder.add_extension(&san).unwrap();
        let cert = builder.build(&signing_key).unwrap();
        let cert_der = cert.to_der().unwrap();
        let key_pkcs8_der = private_key.to_pkcs8_der().unwrap().as_bytes().to_vec();
        EphemeralIdentity {
            cert_der,
            key_pkcs8_der,
            private_key,
        }
    }

    #[derive(Clone)]
    enum ExpectedSecureAuth {
        Anonymous {
            policy_id: String,
        },
        Username {
            policy_id: String,
            username: String,
            password: String,
        },
        X509 {
            policy_id: String,
        },
    }

    #[derive(Clone)]
    struct SecureMockConfig {
        policy: ot_mcp_gate_outbound::opcua::OpcuaSecurityPolicy,
        mode: ot_mcp_gate_outbound::opcua::OpcuaSecurityMode,
        server_cert_der: Vec<u8>,
        server_key: rsa::PrivateKey,
        client_cert_der: Vec<u8>,
        client_public_key: rsa::PublicKey,
        expected_auth: ExpectedSecureAuth,
        advertise_tokens: bool,
        multi_chunk_read: bool,
        service_fault: Option<StatusCode>,
        tamper_msg_mac: bool,
        nodes: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<UaNodeId, Variant>>>,
        connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    async fn spawn_secure_mock_server(
        cfg: SecureMockConfig,
    ) -> (EndpointUri, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uri = EndpointUri::parse(&format!("opcua://{addr}")).unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    break;
                };
                cfg.connections
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let clone = cfg.clone();
                tokio::spawn(async move {
                    let _res = serve_secure_connection(stream, clone).await;
                });
            }
        });
        (uri, handle)
    }

    async fn serve_secure_connection(
        mut stream: tokio::net::TcpStream,
        cfg: SecureMockConfig,
    ) -> Result<(), String> {
        use tokio::io::AsyncWriteExt;

        let (hel_hdr, hel_body) = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
        if hel_hdr.msg_type != MessageType::Hel {
            return Err("expected HEL".to_owned());
        }
        let hel = HelloMessage::decode_body(&hel_body).map_err(|e| e.to_string())?;
        let ack = AckMessage {
            protocol_version: PROTOCOL_VERSION,
            receive_buffer_size: DEFAULT_BUFFER_SIZE,
            send_buffer_size: DEFAULT_BUFFER_SIZE,
            max_message_size: u32::try_from(MAX_MESSAGE_SIZE).map_err(|e| e.to_string())?,
            max_chunk_count: DEFAULT_MAX_CHUNK_COUNT,
        };
        stream
            .write_all(&ack.encode_frame().map_err(|e| e.to_string())?)
            .await
            .map_err(|e| e.to_string())?;

        let pair = serve_secure_opn(&mut stream, &cfg).await?;
        let mut server_seq = 10_u32;
        loop {
            let Ok((hdr, body)) = read_frame(&mut stream).await else {
                break;
            };
            if hdr.msg_type != MessageType::Msg && hdr.msg_type != MessageType::Clo {
                break;
            }
            let mut raw = Vec::with_capacity(8_usize.saturating_add(body.len()));
            raw.extend_from_slice(&hdr.encode());
            raw.extend_from_slice(&body);
            let seq_body = ot_mcp_gate_outbound::opcua::security::unprotect_symmetric_chunk(
                cfg.policy,
                cfg.mode,
                &raw,
                &pair.client,
            )
            .map_err(|e| e.to_string())?;
            if hdr.msg_type == MessageType::Clo {
                break;
            }
            let mut cur = ByteCursor::new(&seq_body);
            let _cseq = cur.read_u32().map_err(|e| e.to_string())?;
            let req_id = cur.read_u32().map_err(|e| e.to_string())?;
            let svc_id = match cur.read_node_id().map_err(|e| e.to_string())? {
                UaNodeId::Numeric {
                    namespace: 0,
                    identifier,
                } => identifier,
                other @ (UaNodeId::Numeric { .. }
                | UaNodeId::String { .. }
                | UaNodeId::Guid { .. }
                | UaNodeId::ByteString { .. }) => {
                    return Err(format!("unexpected service node {other}"));
                }
            };
            let payload = &seq_body[cur.position()..];
            server_seq = server_seq.saturating_add(1);
            let frames = build_secure_response_frames(
                &SecureResponseInput {
                    svc_id,
                    req_id,
                    server_seq,
                    payload,
                    expected_url: &hel.endpoint_url,
                },
                &cfg,
                &pair.server,
            )?;
            for frame in frames {
                stream.write_all(&frame).await.map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    async fn serve_secure_opn(
        stream: &mut tokio::net::TcpStream,
        cfg: &SecureMockConfig,
    ) -> Result<ot_mcp_gate_outbound::opcua::security::SymmetricKeyPair, String> {
        use ot_mcp_gate_outbound::opcua::protocol::AsymmetricSecurityHeader;
        use ot_mcp_gate_outbound::opcua::security::{
            OpnFrameSlices, derive_symmetric_keys, generate_nonce, protect_opn_frame,
            sha1_thumbprint, unprotect_opn_frame,
        };
        use tokio::io::AsyncWriteExt;

        let (opn_hdr, opn_body) = read_frame(stream).await.map_err(|e| e.to_string())?;
        if opn_hdr.msg_type != MessageType::Opn {
            return Err("expected OPN".to_owned());
        }
        let (_asym, asym_end) =
            AsymmetricSecurityHeader::decode_with_offset(&opn_body).map_err(|e| e.to_string())?;
        let plain_seq_body = unprotect_opn_frame(
            cfg.policy,
            cfg.mode,
            OpnFrameSlices {
                header_prefix_8: &opn_hdr.encode(),
                asym_header: &opn_body[..asym_end],
                protected_payload: &opn_body[asym_end..],
            },
            &cfg.client_public_key,
            &cfg.server_key,
        )
        .map_err(|e| e.to_string())?;
        let mut cur = ByteCursor::new(&plain_seq_body);
        let req_seq = cur.read_u32().map_err(|e| e.to_string())?;
        let req_id = cur.read_u32().map_err(|e| e.to_string())?;
        let _svc = cur.read_node_id().map_err(|e| e.to_string())?;
        let decoded =
            ot_mcp_gate_outbound::opcua::protocol::decode_open_secure_channel_request(&mut cur)
                .map_err(|e| e.to_string())?;
        let c_nonce = decoded
            .client_nonce
            .ok_or_else(|| "OPN missing clientNonce".to_owned())?;
        let s_nonce = generate_nonce(32).map_err(|e| e.to_string())?;
        let pair =
            derive_symmetric_keys(cfg.policy, &c_nonce, &s_nonce).map_err(|e| e.to_string())?;

        let resp = OpenSecureChannelResponse {
            response_header: ResponseHeader::ok(decoded.header.request_handle),
            server_protocol_version: PROTOCOL_VERSION,
            channel_id: 99,
            token_id: 199,
            created_at: 0,
            revised_lifetime: 60_000,
            server_nonce: Some(s_nonce),
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let resp_asym = AsymmetricSecurityHeader {
            channel_id: 99,
            security_policy_uri: cfg.policy.as_uri().to_owned(),
            sender_certificate: Some(cfg.server_cert_der.clone()),
            receiver_cert_thumbprint: Some(sha1_thumbprint(&cfg.client_cert_der).to_vec()),
        }
        .encode()
        .map_err(|e| e.to_string())?;
        let mut seq_body = ot_mcp_gate_outbound::opcua::codec::ByteWriter::new();
        seq_body.write_u32(req_seq);
        seq_body.write_u32(req_id);
        seq_body
            .write_node_id(&UaNodeId::numeric(0, NODE_OPEN_SECURE_CHANNEL_RESPONSE))
            .map_err(|e| e.to_string())?;
        seq_body.write_bytes(&resp);
        let wire = protect_opn_frame(
            cfg.policy,
            cfg.mode,
            &resp_asym,
            seq_body.as_slice(),
            &cfg.server_key,
            &cfg.client_public_key,
        )
        .map_err(|e| e.to_string())?;
        stream.write_all(&wire).await.map_err(|e| e.to_string())?;
        Ok(pair)
    }

    struct SecureResponseInput<'a> {
        svc_id: u32,
        req_id: u32,
        server_seq: u32,
        payload: &'a [u8],
        expected_url: &'a str,
    }

    fn build_secure_response_frames(
        input: &SecureResponseInput<'_>,
        cfg: &SecureMockConfig,
        server_keys: &ot_mcp_gate_outbound::opcua::security::SymmetricKeys,
    ) -> Result<Vec<Vec<u8>>, String> {
        let (resp_node_id, resp_body) = dispatch_secure_service_body(input, cfg)?;
        encode_secure_chunks(input, cfg, server_keys, resp_node_id, &resp_body)
    }

    fn dispatch_secure_service_body(
        input: &SecureResponseInput<'_>,
        cfg: &SecureMockConfig,
    ) -> Result<(u32, Vec<u8>), String> {
        use std::sync::Arc;

        use ot_mcp_gate_outbound::opcua::protocol::{NODE_SERVICE_FAULT, encode_service_fault};

        let mut cursor = ByteCursor::new(input.payload);
        match input.svc_id {
            NODE_CREATE_SESSION_REQUEST => {
                build_secure_create_session(&mut cursor, cfg, input.expected_url)
            }
            NODE_ACTIVATE_SESSION_REQUEST => build_secure_activate_session(&mut cursor, cfg),
            NODE_READ_REQUEST => {
                if let Some(fault_code) = cfg.service_fault {
                    let hdr = RequestHeader::decode(&mut cursor).map_err(|e| e.to_string())?;
                    let fault_body = encode_service_fault(&ResponseHeader {
                        timestamp: 0,
                        request_handle: hdr.request_handle,
                        service_result: fault_code,
                    })
                    .map_err(|e| e.to_string())?;
                    Ok((NODE_SERVICE_FAULT, fault_body))
                } else {
                    handle_read_service(
                        &mut cursor,
                        &MockServerConfig {
                            nodes: Arc::clone(&cfg.nodes),
                            expected_auth: None,
                            session_id: UaNodeId::numeric(1, 500),
                            auth_token: UaNodeId::numeric(1, 600),
                            strict_write_types: true,
                        },
                    )
                }
            }
            NODE_WRITE_REQUEST => handle_write_service(
                &mut cursor,
                &MockServerConfig {
                    nodes: Arc::clone(&cfg.nodes),
                    expected_auth: None,
                    session_id: UaNodeId::numeric(1, 500),
                    auth_token: UaNodeId::numeric(1, 600),
                    strict_write_types: true,
                },
            ),
            NODE_CLOSE_SESSION_REQUEST => {
                let hdr = RequestHeader::decode(&mut cursor).map_err(|e| e.to_string())?;
                Ok((
                    NODE_CLOSE_SESSION_RESPONSE,
                    encode_close_session_response(&ResponseHeader::ok(hdr.request_handle))
                        .map_err(|e| e.to_string())?,
                ))
            }
            other => Err(format!("unexpected service {other}")),
        }
    }

    fn encode_secure_chunks(
        input: &SecureResponseInput<'_>,
        cfg: &SecureMockConfig,
        server_keys: &ot_mcp_gate_outbound::opcua::security::SymmetricKeys,
        resp_node_id: u32,
        resp_body: &[u8],
    ) -> Result<Vec<Vec<u8>>, String> {
        use ot_mcp_gate_outbound::opcua::protocol::{CHUNK_FINAL, CHUNK_INTERMEDIATE};

        let mut full_body = ot_mcp_gate_outbound::opcua::codec::ByteWriter::new();
        full_body
            .write_node_id(&UaNodeId::numeric(0, resp_node_id))
            .map_err(|e| e.to_string())?;
        full_body.write_bytes(resp_body);
        let full_slice = full_body.as_slice();

        if cfg.multi_chunk_read && input.svc_id == NODE_READ_REQUEST && full_slice.len() > 8 {
            let mid = full_slice.len() / 2;
            let (first_slice, second_slice) = full_slice
                .split_at_checked(mid)
                .ok_or_else(|| "multi-chunk split failed".to_owned())?;
            let f1 = wrap_chunk(
                cfg,
                server_keys,
                CHUNK_INTERMEDIATE,
                input.server_seq,
                input.req_id,
                first_slice,
            )?;
            let f2 = wrap_chunk(
                cfg,
                server_keys,
                CHUNK_FINAL,
                input.server_seq.saturating_add(1),
                input.req_id,
                second_slice,
            )?;
            return Ok(vec![f1, f2]);
        }

        let mut frame = wrap_chunk(
            cfg,
            server_keys,
            CHUNK_FINAL,
            input.server_seq,
            input.req_id,
            full_slice,
        )?;
        if cfg.tamper_msg_mac && input.svc_id == NODE_READ_REQUEST {
            let last = frame.len().saturating_sub(1);
            if let Some(byte) = frame.get_mut(last) {
                *byte ^= 0x55;
            }
        }
        Ok(vec![frame])
    }

    fn wrap_chunk(
        cfg: &SecureMockConfig,
        server_keys: &ot_mcp_gate_outbound::opcua::security::SymmetricKeys,
        chunk_type: u8,
        seq: u32,
        req_id: u32,
        body: &[u8],
    ) -> Result<Vec<u8>, String> {
        use ot_mcp_gate_outbound::opcua::security::{
            SymmetricChunkHeader, protect_symmetric_chunk,
        };

        let mut sb = ot_mcp_gate_outbound::opcua::codec::ByteWriter::new();
        sb.write_u32(seq);
        sb.write_u32(req_id);
        sb.write_bytes(body);
        protect_symmetric_chunk(
            cfg.policy,
            cfg.mode,
            SymmetricChunkHeader {
                msg_type: *b"MSG",
                chunk_type,
                channel_id: 99,
                token_id: 199,
            },
            sb.as_slice(),
            server_keys,
        )
        .map_err(|e| e.to_string())
    }

    fn build_secure_create_session(
        cursor: &mut ByteCursor<'_>,
        cfg: &SecureMockConfig,
        expected_url: &str,
    ) -> Result<(u32, Vec<u8>), String> {
        use ot_mcp_gate_outbound::opcua::protocol::{
            EndpointDescription, SignatureData, UserTokenPolicy, UserTokenType,
            decode_create_session_request,
        };
        use ot_mcp_gate_outbound::opcua::security::compute_session_signature;

        let req = decode_create_session_request(cursor).map_err(|e| e.to_string())?;
        let c_cert = req
            .client_certificate
            .ok_or_else(|| "CreateSession missing clientCertificate".to_owned())?;
        let c_nonce = req
            .client_nonce
            .ok_or_else(|| "CreateSession missing clientNonce".to_owned())?;
        let (alg, sig) = compute_session_signature(cfg.policy, &cfg.server_key, &c_cert, &c_nonce)
            .map_err(|e| e.to_string())?;
        let endpoints = if cfg.advertise_tokens {
            let token_policy = match &cfg.expected_auth {
                ExpectedSecureAuth::Anonymous { policy_id } => UserTokenPolicy {
                    policy_id: policy_id.clone(),
                    token_type: UserTokenType::Anonymous,
                    security_policy_uri: None,
                },
                ExpectedSecureAuth::Username { policy_id, .. } => UserTokenPolicy {
                    policy_id: policy_id.clone(),
                    token_type: UserTokenType::UserName,
                    security_policy_uri: Some(cfg.policy.as_uri().to_owned()),
                },
                ExpectedSecureAuth::X509 { policy_id } => UserTokenPolicy {
                    policy_id: policy_id.clone(),
                    token_type: UserTokenType::Certificate,
                    security_policy_uri: Some(cfg.policy.as_uri().to_owned()),
                },
            };
            vec![EndpointDescription {
                endpoint_url: expected_url.to_owned(),
                server_certificate: Some(cfg.server_cert_der.clone()),
                security_mode: cfg.mode.wire_value(),
                security_policy_uri: cfg.policy.as_uri().to_owned(),
                user_identity_tokens: vec![token_policy],
            }]
        } else {
            vec![EndpointDescription {
                endpoint_url: expected_url.to_owned(),
                server_certificate: Some(cfg.server_cert_der.clone()),
                security_mode: cfg.mode.wire_value(),
                security_policy_uri: cfg.policy.as_uri().to_owned(),
                user_identity_tokens: Vec::new(),
            }]
        };
        let resp = CreateSessionResponse {
            response_header: ResponseHeader::ok(req.header.request_handle),
            session_id: UaNodeId::numeric(1, 500),
            authentication_token: UaNodeId::numeric(1, 600),
            revised_session_timeout: 60_000.0,
            server_nonce: Some(vec![0xAA; 32]),
            server_certificate: Some(cfg.server_cert_der.clone()),
            server_endpoints: endpoints,
            server_signature: Some(SignatureData {
                algorithm: Some(alg),
                signature: Some(sig),
            }),
        };
        Ok((
            NODE_CREATE_SESSION_RESPONSE,
            resp.encode().map_err(|e| e.to_string())?,
        ))
    }

    fn build_secure_activate_session(
        cursor: &mut ByteCursor<'_>,
        cfg: &SecureMockConfig,
    ) -> Result<(u32, Vec<u8>), String> {
        use ot_mcp_gate_outbound::opcua::protocol::decode_activate_session_request_full;
        use ot_mcp_gate_outbound::opcua::security::verify_session_signature;

        let (header, client_sig, token, token_sig) =
            decode_activate_session_request_full(cursor).map_err(|e| e.to_string())?;
        let nonce = [0xAA_u8; 32];
        verify_session_signature(
            cfg.policy,
            &cfg.client_public_key,
            &cfg.server_cert_der,
            &nonce,
            client_sig.algorithm.as_deref().unwrap_or(""),
            client_sig.signature.as_deref().unwrap_or(&[]),
        )
        .map_err(|e| e.to_string())?;

        let status = verify_expected_user_identity(cfg, &nonce, &token, &token_sig)?;
        let resp_hdr = ResponseHeader {
            timestamp: 0,
            request_handle: header.request_handle,
            service_result: status,
        };
        Ok((
            NODE_ACTIVATE_SESSION_RESPONSE,
            encode_activate_session_response(&resp_hdr).map_err(|e| e.to_string())?,
        ))
    }

    fn verify_expected_user_identity(
        cfg: &SecureMockConfig,
        nonce: &[u8; 32],
        token: &ot_mcp_gate_outbound::opcua::protocol::ExtensionObject,
        token_sig: &ot_mcp_gate_outbound::opcua::protocol::SignatureData,
    ) -> Result<StatusCode, String> {
        use ot_mcp_gate_outbound::opcua::protocol::NODE_X509_IDENTITY_TOKEN;
        use ot_mcp_gate_outbound::opcua::security::{
            decrypt_username_password, verify_session_signature,
        };

        let status = match &cfg.expected_auth {
            ExpectedSecureAuth::Anonymous { policy_id } => {
                let Some(body) = &token.body else {
                    return Err("missing anon body".to_owned());
                };
                let pid = ByteCursor::new(body)
                    .read_ua_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?;
                if token.type_id == UaNodeId::numeric(0, NODE_ANONYMOUS_IDENTITY_TOKEN)
                    && pid.as_deref() == Some(policy_id.as_str())
                {
                    StatusCode::GOOD
                } else {
                    StatusCode(0x8020_0000)
                }
            }
            ExpectedSecureAuth::Username {
                policy_id,
                username,
                password,
            } => {
                let Some(body) = &token.body else {
                    return Err("missing user body".to_owned());
                };
                let mut uc = ByteCursor::new(body);
                let pid = uc
                    .read_ua_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?;
                let u = uc
                    .read_ua_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?;
                let enc_pw = uc
                    .read_ua_byte_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "missing encrypted password".to_owned())?;
                let alg = uc
                    .read_ua_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?;
                let dec = decrypt_username_password(cfg.policy, &cfg.server_key, &enc_pw, nonce);
                if token.type_id == UaNodeId::numeric(0, NODE_USERNAME_IDENTITY_TOKEN)
                    && pid.as_deref() == Some(policy_id.as_str())
                    && u.as_deref() == Some(username.as_str())
                    && alg.as_deref() == Some(cfg.policy.password_encryption_uri())
                    && dec.is_ok_and(|pw| pw.as_str() == password)
                {
                    StatusCode::GOOD
                } else {
                    StatusCode(0x8020_0000)
                }
            }
            ExpectedSecureAuth::X509 { policy_id } => {
                let Some(body) = &token.body else {
                    return Err("missing x509 body".to_owned());
                };
                let mut xc = ByteCursor::new(body);
                let pid = xc
                    .read_ua_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?;
                let cert = xc
                    .read_ua_byte_string(MAX_STRING_BYTES)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "missing X509 cert bytes".to_owned())?;
                let tok_verify = verify_session_signature(
                    cfg.policy,
                    &cfg.client_public_key,
                    &cfg.server_cert_der,
                    nonce,
                    token_sig.algorithm.as_deref().unwrap_or(""),
                    token_sig.signature.as_deref().unwrap_or(&[]),
                );
                if token.type_id == UaNodeId::numeric(0, NODE_X509_IDENTITY_TOKEN)
                    && pid.as_deref() == Some(policy_id.as_str())
                    && cert == cfg.client_cert_der
                    && tok_verify.is_ok()
                {
                    StatusCode::GOOD
                } else {
                    StatusCode(0x8020_0000)
                }
            }
        };
        Ok(status)
    }

    #[tokio::test]
    async fn secured_opcua_all_policies_modes_and_session_pooling_roundtrip() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");

        for (policy, mode) in [
            (OpcuaSecurityPolicy::Basic256Sha256, OpcuaSecurityMode::Sign),
            (
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::SignAndEncrypt,
            ),
            (
                OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
                OpcuaSecurityMode::SignAndEncrypt,
            ),
            (
                OpcuaSecurityPolicy::Aes256Sha256RsaPss,
                OpcuaSecurityMode::SignAndEncrypt,
            ),
        ] {
            let conn_counter = Arc::new(AtomicUsize::new(0));
            let (uri, srv_handle) = spawn_secure_mock_server(SecureMockConfig {
                policy,
                mode,
                server_cert_der: server.cert_der.clone(),
                server_key: server.private_key.clone(),
                client_cert_der: client.cert_der.clone(),
                client_public_key: client.private_key.to_public_key(),
                expected_auth: ExpectedSecureAuth::Anonymous {
                    policy_id: "AnonPolicy".to_owned(),
                },
                advertise_tokens: true,
                multi_chunk_read: false,
                service_fault: None,
                tamper_msg_mac: false,
                nodes: Arc::new(std::sync::Mutex::new(sample_nodes())),
                connections: Arc::clone(&conn_counter),
            })
            .await;

            let connector = OpcuaConnector::new(OpcuaConfig {
                request_timeout: Duration::from_secs(5),
                auth: OpcuaAuth::Anonymous,
                security: OpcuaSecurityConfig {
                    policy,
                    mode,
                    client_cert_bytes: Some(client.cert_der.clone()),
                    client_key_bytes: Some(zeroize::Zeroizing::new(client.key_pkcs8_der.clone())),
                    server_trust_cert_bytes: Some(server.cert_der.clone()),
                    expected_server_app_uri: Some("urn:ot-mcp-gate:server".to_owned()),
                },
            });

            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=TankLevel", DataType::Float64)
                    .await
                    .unwrap(),
                TagValue::float64(72.5).unwrap()
            );
            connector
                .write(&uri, "ns=2;s=ValveSetpoint", &TagValue::Int64(88))
                .await
                .unwrap();
            assert_eq!(
                connector
                    .read(&uri, "ns=2;s=ValveSetpoint", DataType::Int64)
                    .await
                    .unwrap(),
                TagValue::Int64(88)
            );
            assert_eq!(conn_counter.load(Ordering::SeqCst), 1);

            connector.shutdown().await;
            srv_handle.abort();
        }
    }

    #[tokio::test]
    async fn secured_opcua_encrypted_username_and_x509_dynamic_policy_ids() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");

        let (uri_user, srv_user) = spawn_secure_mock_server(SecureMockConfig {
            policy: OpcuaSecurityPolicy::Aes256Sha256RsaPss,
            mode: OpcuaSecurityMode::SignAndEncrypt,
            server_cert_der: server.cert_der.clone(),
            server_key: server.private_key.clone(),
            client_cert_der: client.cert_der.clone(),
            client_public_key: client.private_key.to_public_key(),
            expected_auth: ExpectedSecureAuth::Username {
                policy_id: "Kepware_UserName".to_owned(),
                username: "ot-op".to_owned(),
                password: "plant-password".to_owned(),
            },
            advertise_tokens: true,
            multi_chunk_read: false,
            service_fault: None,
            tamper_msg_mac: false,
            nodes: Arc::new(std::sync::Mutex::new(sample_nodes())),
            connections: Arc::new(AtomicUsize::new(0)),
        })
        .await;

        let ok_user = OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_secs(5),
            auth: OpcuaAuth::UsernamePassword {
                username: "ot-op".to_owned(),
                password: zeroize::Zeroizing::new("plant-password".to_owned()),
            },
            security: OpcuaSecurityConfig {
                policy: OpcuaSecurityPolicy::Aes256Sha256RsaPss,
                mode: OpcuaSecurityMode::SignAndEncrypt,
                client_cert_bytes: Some(client.cert_der.clone()),
                client_key_bytes: Some(zeroize::Zeroizing::new(client.key_pkcs8_der.clone())),
                server_trust_cert_bytes: Some(server.cert_der.clone()),
                expected_server_app_uri: None,
            },
        });
        assert_eq!(
            ok_user
                .read(&uri_user, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(72.5).unwrap()
        );
        ok_user.shutdown().await;
        srv_user.abort();

        let (uri_x509, srv_x509) = spawn_secure_mock_server(SecureMockConfig {
            policy: OpcuaSecurityPolicy::Basic256Sha256,
            mode: OpcuaSecurityMode::SignAndEncrypt,
            server_cert_der: server.cert_der.clone(),
            server_key: server.private_key.clone(),
            client_cert_der: client.cert_der.clone(),
            client_public_key: client.private_key.to_public_key(),
            expected_auth: ExpectedSecureAuth::X509 {
                policy_id: "Siemens_X509".to_owned(),
            },
            advertise_tokens: true,
            multi_chunk_read: false,
            service_fault: None,
            tamper_msg_mac: false,
            nodes: Arc::new(std::sync::Mutex::new(sample_nodes())),
            connections: Arc::new(AtomicUsize::new(0)),
        })
        .await;
        let ok_x509 = OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_secs(5),
            auth: OpcuaAuth::X509Certificate,
            security: OpcuaSecurityConfig {
                policy: OpcuaSecurityPolicy::Basic256Sha256,
                mode: OpcuaSecurityMode::SignAndEncrypt,
                client_cert_bytes: Some(client.cert_der.clone()),
                client_key_bytes: Some(zeroize::Zeroizing::new(client.key_pkcs8_der.clone())),
                server_trust_cert_bytes: Some(server.cert_der.clone()),
                expected_server_app_uri: None,
            },
        });
        assert_eq!(
            ok_x509
                .read(&uri_x509, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(72.5).unwrap()
        );
        ok_x509.shutdown().await;
        srv_x509.abort();
    }

    fn make_secure_anon_connector(
        client: &EphemeralIdentity,
        server_cert_der: Vec<u8>,
        policy: ot_mcp_gate_outbound::opcua::OpcuaSecurityPolicy,
        mode: ot_mcp_gate_outbound::opcua::OpcuaSecurityMode,
        expected_uri: Option<&str>,
    ) -> OpcuaConnector {
        OpcuaConnector::new(OpcuaConfig {
            request_timeout: Duration::from_secs(5),
            auth: OpcuaAuth::Anonymous,
            security: OpcuaSecurityConfig {
                policy,
                mode,
                client_cert_bytes: Some(client.cert_der.clone()),
                client_key_bytes: Some(zeroize::Zeroizing::new(client.key_pkcs8_der.clone())),
                server_trust_cert_bytes: Some(server_cert_der),
                expected_server_app_uri: expected_uri.map(str::to_owned),
            },
        })
    }

    fn base_secure_mock_cfg(
        policy: ot_mcp_gate_outbound::opcua::OpcuaSecurityPolicy,
        mode: ot_mcp_gate_outbound::opcua::OpcuaSecurityMode,
        server: &EphemeralIdentity,
        client: &EphemeralIdentity,
    ) -> SecureMockConfig {
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        SecureMockConfig {
            policy,
            mode,
            server_cert_der: server.cert_der.clone(),
            server_key: server.private_key.clone(),
            client_cert_der: client.cert_der.clone(),
            client_public_key: client.private_key.to_public_key(),
            expected_auth: ExpectedSecureAuth::Anonymous {
                policy_id: "Anon".to_owned(),
            },
            advertise_tokens: true,
            multi_chunk_read: false,
            service_fault: None,
            tamper_msg_mac: false,
            nodes: Arc::new(std::sync::Mutex::new(sample_nodes())),
            connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[tokio::test]
    async fn secured_opcua_multichunk_and_pin_uri_rejections() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");
        let wrong_server = build_ephemeral_identity("urn:ot-mcp-gate:other");

        let mut cfg = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &server,
            &client,
        );
        cfg.multi_chunk_read = true;
        let (uri_mc, srv_mc) = spawn_secure_mock_server(cfg).await;

        let conn_mc = make_secure_anon_connector(
            &client,
            server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            None,
        );
        assert_eq!(
            conn_mc
                .read(&uri_mc, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(72.5).unwrap()
        );

        let mismatched_uri_conn = make_secure_anon_connector(
            &client,
            server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            Some("urn:ot-mcp-gate:wrong"),
        );
        drop(
            mismatched_uri_conn
                .read(&uri_mc, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap_err(),
        );

        let wrong_pin_conn = make_secure_anon_connector(
            &client,
            wrong_server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            None,
        );
        drop(
            wrong_pin_conn
                .read(&uri_mc, "ns=2;s=TankLevel", DataType::Float64)
                .await
                .unwrap_err(),
        );
        conn_mc.shutdown().await;
        srv_mc.abort();
    }

    #[tokio::test]
    async fn secured_opcua_service_fault_tamper_mac_and_token_policy_rejections() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");

        let mut cfg_fault = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::Sign,
            &server,
            &client,
        );
        cfg_fault.service_fault = Some(StatusCode(0x8009_0000));
        let (uri_fault, srv_fault) = spawn_secure_mock_server(cfg_fault).await;
        let conn_fault = make_secure_anon_connector(
            &client,
            server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::Sign,
            None,
        );
        let fault_err = conn_fault
            .read(&uri_fault, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(fault_err.to_string().contains("ServiceFault"));
        assert!(fault_err.to_string().contains("0x80090000"));
        conn_fault.shutdown().await;
        srv_fault.abort();

        let mut cfg_tamper = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::Sign,
            &server,
            &client,
        );
        cfg_tamper.tamper_msg_mac = true;
        let (uri_tamper, srv_tamper) = spawn_secure_mock_server(cfg_tamper).await;
        let conn_tamper = make_secure_anon_connector(
            &client,
            server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::Sign,
            None,
        );
        let tamper_err = conn_tamper
            .read(&uri_tamper, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(tamper_err.to_string().contains("HMAC"));
        conn_tamper.shutdown().await;
        srv_tamper.abort();

        let mut cfg_no_tok = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &server,
            &client,
        );
        cfg_no_tok.advertise_tokens = false;
        let (uri_no_tok, srv_no_tok) = spawn_secure_mock_server(cfg_no_tok).await;
        let conn_no_tok = make_secure_anon_connector(
            &client,
            server.cert_der.clone(),
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            None,
        );
        let tok_err = conn_no_tok
            .read(&uri_no_tok, "ns=2;s=TankLevel", DataType::Float64)
            .await
            .unwrap_err();
        assert!(
            tok_err
                .to_string()
                .contains("matching Anonymous token policy")
        );
        conn_no_tok.shutdown().await;
        srv_no_tok.abort();
    }

    fn all_width_nodes() -> std::collections::BTreeMap<UaNodeId, Variant> {
        let mut nodes = std::collections::BTreeMap::new();
        for (node, val) in [
            ("ns=2;s=Bool", Variant::Boolean(false)),
            ("ns=2;s=SByte", Variant::SByte(-10)),
            ("ns=2;s=Byte", Variant::Byte(10)),
            ("ns=2;s=Int16", Variant::Int16(-100)),
            ("ns=2;s=UInt16", Variant::UInt16(100)),
            ("ns=2;s=Int32", Variant::Int32(-1_000)),
            ("ns=2;s=UInt32", Variant::UInt32(1_000)),
            ("ns=2;s=Int64", Variant::Int64(-10_000)),
            ("ns=2;s=UInt64", Variant::UInt64(10_000)),
            ("ns=2;s=UInt64Over", Variant::UInt64(u64::MAX)),
            ("ns=2;s=Float", Variant::Float(1.25)),
            ("ns=2;s=Double", Variant::Double(2.5)),
            ("ns=2;s=String", Variant::String(Some("init".to_owned()))),
        ] {
            drop(nodes.insert(UaNodeId::parse(node).unwrap(), val));
        }
        nodes
    }

    async fn assert_all_width_writes(
        connector: &OpcuaConnector,
        uri: &EndpointUri,
        nodes: &std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<UaNodeId, Variant>>>,
    ) {
        let cases = [
            (
                "ns=2;s=Bool",
                DataType::Bool,
                TagValue::Bool(true),
                Variant::Boolean(true),
            ),
            (
                "ns=2;s=SByte",
                DataType::Int64,
                TagValue::Int64(-128),
                Variant::SByte(-128),
            ),
            (
                "ns=2;s=Byte",
                DataType::Int64,
                TagValue::Int64(255),
                Variant::Byte(255),
            ),
            (
                "ns=2;s=Int16",
                DataType::Int64,
                TagValue::Int64(-32_000),
                Variant::Int16(-32_000),
            ),
            (
                "ns=2;s=UInt16",
                DataType::Int64,
                TagValue::Int64(65_000),
                Variant::UInt16(65_000),
            ),
            (
                "ns=2;s=Int32",
                DataType::Int64,
                TagValue::Int64(-2_000_000),
                Variant::Int32(-2_000_000),
            ),
            (
                "ns=2;s=UInt32",
                DataType::Int64,
                TagValue::Int64(3_000_000_000),
                Variant::UInt32(3_000_000_000),
            ),
            (
                "ns=2;s=Int64",
                DataType::Int64,
                TagValue::Int64(-9_000_000_000),
                Variant::Int64(-9_000_000_000),
            ),
            (
                "ns=2;s=UInt64",
                DataType::Int64,
                TagValue::Int64(i64::MAX),
                Variant::UInt64(u64::try_from(i64::MAX).unwrap()),
            ),
            (
                "ns=2;s=Float",
                DataType::Float64,
                TagValue::float64(23.5).unwrap(),
                Variant::Float(23.5),
            ),
            (
                "ns=2;s=Double",
                DataType::Float64,
                TagValue::float64(99.75).unwrap(),
                Variant::Double(99.75),
            ),
            (
                "ns=2;s=String",
                DataType::String,
                TagValue::String("run".to_owned()),
                Variant::String(Some("run".to_owned())),
            ),
        ];
        for (node, dt, val, expected_var) in cases {
            connector.write(uri, node, &val).await.unwrap();
            assert_eq!(
                nodes.lock().unwrap().get(&UaNodeId::parse(node).unwrap()),
                Some(&expected_var)
            );
            assert_eq!(connector.read(uri, node, dt).await.unwrap(), val);
        }
    }

    #[tokio::test]
    async fn reads_sbyte_byte_uint64_and_writes_strict_target_widths_plaintext() {
        let cfg = MockServerConfig::new(all_width_nodes(), None).with_strict_write_types(true);
        let nodes = std::sync::Arc::clone(&cfg.nodes);
        let (uri, srv) = spawn_mock_server(cfg).await;
        let connector = OpcuaConnector::default();

        assert_eq!(
            connector
                .read(&uri, "ns=2;s=SByte", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(-10)
        );
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Byte", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(10)
        );
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=UInt64", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(10_000)
        );
        let over_err = connector
            .read(&uri, "ns=2;s=UInt64Over", DataType::Int64)
            .await
            .unwrap_err();
        assert!(over_err.to_string().contains("exceeds i64::MAX"));

        assert_all_width_writes(&connector, &uri, &nodes).await;

        drop(
            connector
                .write(&uri, "ns=2;s=SByte", &TagValue::Int64(128))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=Byte", &TagValue::Int64(-1))
                .await
                .unwrap_err(),
        );
        drop(
            connector
                .write(&uri, "ns=2;s=Float", &TagValue::Int64(5))
                .await
                .unwrap_err(),
        );
        connector
            .write(&uri, "ns=2;s=Int32", &TagValue::Int64(777))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "ns=2;s=Int32", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(777)
        );

        connector.shutdown().await;
        srv.abort();
    }

    #[tokio::test]
    async fn writes_strict_target_widths_over_secured_basic256sha256_channel() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");
        let mut cfg = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &server,
            &client,
        );
        cfg.nodes = std::sync::Arc::new(std::sync::Mutex::new(all_width_nodes()));
        let nodes = std::sync::Arc::clone(&cfg.nodes);
        let (uri, srv) = spawn_secure_mock_server(cfg).await;
        let connector = make_secure_anon_connector(
            &client,
            server.cert_der,
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            None,
        );

        assert_all_width_writes(&connector, &uri, &nodes).await;
        connector.shutdown().await;
        srv.abort();
    }

    async fn serve_connection_dropping_after_svc(
        mut stream: tokio::net::TcpStream,
        config: MockServerConfig,
        drop_svc: u32,
        drop_armed: std::sync::Arc<std::sync::atomic::AtomicBool>,
        observed_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> Result<(), String> {
        use super::{
            MOCK_CHANNEL_ID, MOCK_TOKEN_ID, SymmetricHeader, decode_symmetric_prefix,
            encode_opn_frame, encode_symmetric_frame, handle_service,
        };
        use std::sync::atomic::Ordering;
        use tokio::io::AsyncWriteExt;

        let (hel_hdr, hel_body) = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
        if hel_hdr.msg_type != MessageType::Hel {
            return Err("expected HEL".to_owned());
        }
        let hel = HelloMessage::decode_body(&hel_body).map_err(|e| e.to_string())?;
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

        let (_opn_hdr, _opn_body) = read_frame(&mut stream).await.map_err(|e| e.to_string())?;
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

        while let Ok((hdr, body)) = read_frame(&mut stream).await {
            if hdr.msg_type != MessageType::Msg {
                break;
            }
            let (_ch, _tok, seq, req_id, msg_svc, offset) =
                decode_symmetric_prefix(&body).map_err(|e| e.to_string())?;
            if msg_svc == drop_svc {
                observed_count.fetch_add(1, Ordering::SeqCst);
                if drop_armed.swap(false, Ordering::SeqCst) {
                    drop(stream);
                    return Ok(());
                }
            }
            let (resp_node_id, resp_body) =
                handle_service(msg_svc, &body[offset..], &config, &hel.endpoint_url)?;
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
            if msg_svc == NODE_CLOSE_SESSION_REQUEST {
                break;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn post_send_write_drop_returns_outcome_unknown_while_read_drop_retries() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener_w = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri_w =
            EndpointUri::parse(&format!("opcua://{}", listener_w.local_addr().unwrap())).unwrap();
        let drop_w = Arc::new(AtomicBool::new(true));
        let writes_seen = Arc::new(AtomicUsize::new(0));
        let cfg_w = MockServerConfig::new(sample_nodes(), None);
        let write_drop_flag = Arc::clone(&drop_w);
        let writes_seen_srv = Arc::clone(&writes_seen);
        let srv_w = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener_w.accept().await else {
                    break;
                };
                let _res = serve_connection_dropping_after_svc(
                    stream,
                    cfg_w.clone(),
                    NODE_WRITE_REQUEST,
                    Arc::clone(&write_drop_flag),
                    Arc::clone(&writes_seen_srv),
                )
                .await;
            }
        });

        let connector_w = OpcuaConnector::new(OpcuaConfig::default());
        assert_eq!(
            connector_w
                .read(&uri_w, "ns=2;s=ValveSetpoint", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(10)
        );
        let err = connector_w
            .write(&uri_w, "ns=2;s=ValveSetpoint", &TagValue::Int64(55))
            .await
            .unwrap_err();
        assert!(
            matches!(err, GateError::WriteOutcomeUnknown { .. }),
            "expected WriteOutcomeUnknown, got {err:?}"
        );
        assert_eq!(writes_seen.load(Ordering::SeqCst), 1);
        connector_w.shutdown().await;
        srv_w.abort();

        let listener_r = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri_r =
            EndpointUri::parse(&format!("opcua://{}", listener_r.local_addr().unwrap())).unwrap();
        let drop_r = Arc::new(AtomicBool::new(false));
        let reads_seen = Arc::new(AtomicUsize::new(0));
        let cfg_r = MockServerConfig::new(sample_nodes(), None);
        let read_drop_flag = Arc::clone(&drop_r);
        let reads_seen_srv = Arc::clone(&reads_seen);
        let srv_r = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener_r.accept().await else {
                    break;
                };
                let _res = serve_connection_dropping_after_svc(
                    stream,
                    cfg_r.clone(),
                    NODE_READ_REQUEST,
                    Arc::clone(&read_drop_flag),
                    Arc::clone(&reads_seen_srv),
                )
                .await;
            }
        });

        let connector_r = OpcuaConnector::new(OpcuaConfig::default());
        assert_eq!(
            connector_r
                .read(&uri_r, "ns=2;s=ValveSetpoint", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(10)
        );
        drop_r.store(true, Ordering::SeqCst);
        assert_eq!(
            connector_r
                .read(&uri_r, "ns=2;s=ValveSetpoint", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(10)
        );
        assert_eq!(reads_seen.load(Ordering::SeqCst), 3);
        connector_r.shutdown().await;
        srv_r.abort();
    }

    fn make_ns_array(entries: &[Option<&str>]) -> Variant {
        Variant::StringArray(entries.iter().map(|opt| opt.map(str::to_owned)).collect())
    }

    fn sample_nsu_nodes() -> std::collections::BTreeMap<UaNodeId, Variant> {
        let mut nodes = std::collections::BTreeMap::new();
        drop(nodes.insert(
            UaNodeId::numeric(
                0,
                ot_mcp_gate_outbound::opcua::protocol::NODE_SERVER_NAMESPACE_ARRAY,
            ),
            make_ns_array(&[
                Some("http://opcfoundation.org/UA/"),
                Some("urn:server"),
                Some("urn:plant:filler"),
            ]),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;s=Line1;Tag=Speed").unwrap(),
            Variant::Float(12.5),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;s=ValveSP").unwrap(),
            Variant::Int32(10),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;i=1001").unwrap(),
            Variant::UInt32(250),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;g=72962b91-fa75-4ae6-8d28-b404dc7daf63").unwrap(),
            Variant::Int64(404),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;b=AQIDBA==").unwrap(),
            Variant::Double(19.5),
        ));
        nodes
    }

    #[tokio::test]
    async fn nsu_roundtrips_all_id_forms_embedded_semicolon_and_strict_widths() {
        let cfg = MockServerConfig::new(sample_nsu_nodes(), None).with_strict_write_types(true);
        let (uri, server) = spawn_mock_server(cfg).await;
        let connector = OpcuaConnector::default();

        connector
            .write(
                &uri,
                "nsu=urn:plant:filler;s=Line1;Tag=Speed",
                &TagValue::float64(88.25).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(
                    &uri,
                    "nsu=urn:plant:filler;s=Line1;Tag=Speed",
                    DataType::Float64
                )
                .await
                .unwrap(),
            TagValue::float64(88.25).unwrap()
        );

        connector
            .write(&uri, "nsu=urn:plant:filler;s=ValveSP", &TagValue::Int64(42))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=ValveSP", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(42)
        );

        connector
            .write(&uri, "nsu=urn:plant:filler;i=1001", &TagValue::Int64(900))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;i=1001", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(900)
        );

        let guid = "nsu=urn:plant:filler;g=72962b91-fa75-4ae6-8d28-b404dc7daf63";
        connector
            .write(&uri, guid, &TagValue::Int64(505))
            .await
            .unwrap();
        assert_eq!(
            connector.read(&uri, guid, DataType::Int64).await.unwrap(),
            TagValue::Int64(505)
        );

        let opaque = "nsu=urn:plant:filler;b=AQIDBA==";
        connector
            .write(&uri, opaque, &TagValue::float64(25.75).unwrap())
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, opaque, DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(25.75).unwrap()
        );

        connector.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn nsu_re_resolves_after_shutdown_when_namespace_array_reorders() {
        use ot_mcp_gate_outbound::opcua::protocol::NODE_SERVER_NAMESPACE_ARRAY;

        let mut nodes = std::collections::BTreeMap::new();
        let ns_node = UaNodeId::numeric(0, NODE_SERVER_NAMESPACE_ARRAY);
        drop(nodes.insert(
            ns_node.clone(),
            make_ns_array(&[
                Some("http://opcfoundation.org/UA/"),
                Some("urn:server"),
                Some("urn:plant:filler"),
            ]),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=2;s=SharedTag").unwrap(),
            Variant::Int32(222),
        ));
        drop(nodes.insert(
            UaNodeId::parse("ns=3;s=SharedTag").unwrap(),
            Variant::Float(333.5),
        ));

        let cfg = MockServerConfig::new(nodes, None).with_strict_write_types(true);
        let shared = std::sync::Arc::clone(&cfg.nodes);
        let (uri, server) = spawn_mock_server(cfg).await;
        let connector = OpcuaConnector::default();

        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=SharedTag", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(222)
        );
        connector
            .write(
                &uri,
                "nsu=urn:plant:filler;s=SharedTag",
                &TagValue::Int64(225),
            )
            .await
            .unwrap();
        connector.shutdown().await;

        drop(shared.lock().unwrap().insert(
            ns_node,
            make_ns_array(&[
                Some("http://opcfoundation.org/UA/"),
                Some("urn:server"),
                Some("urn:other"),
                Some("urn:plant:filler"),
            ]),
        ));

        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=SharedTag", DataType::Float64)
                .await
                .unwrap(),
            TagValue::float64(333.5).unwrap()
        );
        connector
            .write(
                &uri,
                "nsu=urn:plant:filler;s=SharedTag",
                &TagValue::float64(444.25).unwrap(),
            )
            .await
            .unwrap();

        connector.shutdown().await;
        server.abort();

        let store = shared.lock().unwrap();
        assert_eq!(
            store.get(&UaNodeId::parse("ns=2;s=SharedTag").unwrap()),
            Some(&Variant::Int32(225))
        );
        assert_eq!(
            store.get(&UaNodeId::parse("ns=3;s=SharedTag").unwrap()),
            Some(&Variant::Float(444.25))
        );
        drop(store);
    }

    #[tokio::test]
    async fn nsu_fail_closed_invalid_namespace_tables_perform_zero_writes() {
        use ot_mcp_gate_outbound::opcua::protocol::NODE_SERVER_NAMESPACE_ARRAY;

        let ns_node = UaNodeId::numeric(0, NODE_SERVER_NAMESPACE_ARRAY);
        let invalid_cases: Vec<(Option<Variant>, &str)> = vec![
            (None, "0x80340000"),
            (
                Some(make_ns_array(&[Some("http://opcfoundation.org/UA/")])),
                "not found",
            ),
            (
                Some(make_ns_array(&[Some("http://opcfoundation.org/UA/"), None])),
                "null entry",
            ),
            (Some(make_ns_array(&[])), "empty"),
            (Some(make_ns_array(&[Some("urn:bad uri")])), "malformed URI"),
            (
                Some(make_ns_array(&[
                    Some("http://opcfoundation.org/UA/"),
                    Some("urn:dup"),
                    Some("urn:dup"),
                ])),
                "ambiguous duplicate URI",
            ),
        ];

        for (ns_entry, expected_fragment) in invalid_cases {
            let mut nodes = sample_nodes();
            if let Some(variant) = ns_entry {
                drop(nodes.insert(ns_node.clone(), variant));
            }
            let cfg = MockServerConfig::new(nodes, None).with_strict_write_types(true);
            let shared = std::sync::Arc::clone(&cfg.nodes);
            let (uri, server) = spawn_mock_server(cfg).await;
            let connector = OpcuaConnector::default();

            let err = connector
                .write(
                    &uri,
                    "nsu=urn:missing;s=ValveSetpoint",
                    &TagValue::Int64(999),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, GateError::ConnectorError { ref reason } if reason.contains(expected_fragment)),
                "expected `{expected_fragment}`, got {err:?}"
            );
            assert_eq!(
                shared
                    .lock()
                    .unwrap()
                    .get(&UaNodeId::parse("ns=2;s=ValveSetpoint").unwrap()),
                Some(&Variant::Int64(10))
            );
            connector.shutdown().await;
            server.abort();
        }
    }

    #[tokio::test]
    async fn nsu_roundtrips_over_secured_basic256sha256_channel() {
        use ot_mcp_gate_outbound::opcua::{OpcuaSecurityMode, OpcuaSecurityPolicy};

        let client = build_ephemeral_identity("urn:ot-mcp-gate:client");
        let server = build_ephemeral_identity("urn:ot-mcp-gate:server");
        let mut cfg = base_secure_mock_cfg(
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            &server,
            &client,
        );
        cfg.nodes = std::sync::Arc::new(std::sync::Mutex::new(sample_nsu_nodes()));
        let (uri, srv) = spawn_secure_mock_server(cfg).await;
        let connector = make_secure_anon_connector(
            &client,
            server.cert_der,
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityMode::SignAndEncrypt,
            None,
        );

        connector
            .write(&uri, "nsu=urn:plant:filler;s=ValveSP", &TagValue::Int64(77))
            .await
            .unwrap();
        assert_eq!(
            connector
                .read(&uri, "nsu=urn:plant:filler;s=ValveSP", DataType::Int64)
                .await
                .unwrap(),
            TagValue::Int64(77)
        );
        connector.shutdown().await;
        srv.abort();
    }

    #[tokio::test]
    async fn nsu_post_send_write_drop_returns_outcome_unknown_without_retry() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let uri =
            EndpointUri::parse(&format!("opcua://{}", listener.local_addr().unwrap())).unwrap();
        let drop_armed = Arc::new(AtomicBool::new(true));
        let writes_seen = Arc::new(AtomicUsize::new(0));
        let cfg = MockServerConfig::new(sample_nsu_nodes(), None).with_strict_write_types(true);
        let drop_srv = Arc::clone(&drop_armed);
        let writes_srv = Arc::clone(&writes_seen);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let _res = serve_connection_dropping_after_svc(
                    stream,
                    cfg.clone(),
                    NODE_WRITE_REQUEST,
                    Arc::clone(&drop_srv),
                    Arc::clone(&writes_srv),
                )
                .await;
            }
        });

        let connector = OpcuaConnector::default();
        let err = connector
            .write(&uri, "nsu=urn:plant:filler;s=ValveSP", &TagValue::Int64(55))
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::WriteOutcomeUnknown { .. }));
        assert_eq!(writes_seen.load(Ordering::SeqCst), 1);
        connector.shutdown().await;
        srv.abort();
    }
}
