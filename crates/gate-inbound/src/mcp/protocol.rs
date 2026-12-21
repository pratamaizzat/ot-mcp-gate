//! Strict JSON-RPC 2.0 parsing and MCP `2025-03-26` method dispatch.

use std::sync::Arc;

use ot_mcp_gate_core::ports::inbound::GateInbound;
use serde_json::{Map, Value, json};

use crate::mcp::tools;

/// Required JSON-RPC protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// Supported Model Context Protocol revision string.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// Server name reported in `initialize` responses.
pub const SERVER_NAME: &str = "ot-mcp-gate";

/// Default logical client identifier when none is negotiated.
pub const DEFAULT_CLIENT_ID: &str = "mcp-client";

/// JSON-RPC 2.0 parse error code.
pub const ERR_PARSE_ERROR: i64 = -32700;

/// JSON-RPC 2.0 invalid request error code.
pub const ERR_INVALID_REQUEST: i64 = -32600;

/// JSON-RPC 2.0 method not found error code.
pub const ERR_METHOD_NOT_FOUND: i64 = -32601;

/// JSON-RPC 2.0 invalid params error code.
pub const ERR_INVALID_PARAMS: i64 = -32602;

/// Outcome of dispatching a single parsed JSON-RPC message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOutcome {
    /// JSON-RPC response or error object, or `None` for notifications.
    pub response: Option<Value>,
    /// Whether this message succeeded as an `initialize` handshake.
    pub is_initialize: bool,
    /// Client identifier extracted from `params.clientInfo.name` on `initialize`.
    pub initialized_client_id: Option<String>,
}

/// Parses raw UTF-8 JSON bytes into a [`Value`], returning a `-32700` error object on failure.
///
/// # Errors
///
/// Returns a JSON-RPC `-32700` parse error object when `bytes` is invalid UTF-8
/// or malformed JSON.
pub fn parse_jsonrpc_bytes(bytes: &[u8]) -> Result<Value, Value> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        error_response(
            Value::Null,
            ERR_PARSE_ERROR,
            &format!("invalid UTF-8: {err}"),
        )
    })?;
    serde_json::from_str::<Value>(text)
        .map_err(|err| error_response(Value::Null, ERR_PARSE_ERROR, &format!("parse error: {err}")))
}

/// Constructs a JSON-RPC 2.0 success response object.
#[must_use]
pub fn success_response(id: Value, result: Value) -> Value {
    let mut obj = Map::new();
    drop(obj.insert(
        "jsonrpc".to_owned(),
        Value::String(JSONRPC_VERSION.to_owned()),
    ));
    drop(obj.insert("id".to_owned(), id));
    drop(obj.insert("result".to_owned(), result));
    Value::Object(obj)
}

/// Constructs a JSON-RPC 2.0 error response object.
#[must_use]
pub fn error_response(id: Value, code: i64, message: &str) -> Value {
    let mut err_obj = Map::new();
    drop(err_obj.insert("code".to_owned(), Value::from(code)));
    drop(err_obj.insert("message".to_owned(), Value::String(message.to_owned())));
    let mut obj = Map::new();
    drop(obj.insert(
        "jsonrpc".to_owned(),
        Value::String(JSONRPC_VERSION.to_owned()),
    ));
    drop(obj.insert("id".to_owned(), id));
    drop(obj.insert("error".to_owned(), Value::Object(err_obj)));
    Value::Object(obj)
}

/// Dispatches a parsed JSON-RPC 2.0 message against `gate`.
pub async fn dispatch_message(
    message: Value,
    gate: Arc<dyn GateInbound>,
    server_version: &str,
    client_id: &str,
) -> DispatchOutcome {
    let envelope = match parse_envelope(message) {
        Ok(env) => env,
        Err(err_resp) => {
            return DispatchOutcome {
                response: Some(err_resp),
                is_initialize: false,
                initialized_client_id: None,
            };
        }
    };

    let Some(id) = envelope.id else {
        return DispatchOutcome {
            response: None,
            is_initialize: false,
            initialized_client_id: None,
        };
    };

    match envelope.method.as_str() {
        "initialize" => handle_initialize(id, envelope.params, server_version),
        "ping" => simple_outcome(success_response(id, json!({}))),
        "tools/list" => handle_tools_list(id, envelope.params),
        "tools/call" => handle_tools_call(id, envelope.params, gate, client_id).await,
        other => simple_outcome(error_response(
            id,
            ERR_METHOD_NOT_FOUND,
            &format!("method not found: {other}"),
        )),
    }
}

struct ParsedEnvelope {
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

fn parse_envelope(message: Value) -> Result<ParsedEnvelope, Value> {
    let Value::Object(mut obj) = message else {
        return Err(error_response(
            Value::Null,
            ERR_INVALID_REQUEST,
            "request must be a JSON object",
        ));
    };

    let id = match obj.remove("id") {
        None => None,
        Some(candidate) => {
            if is_valid_id(&candidate) {
                Some(candidate)
            } else {
                return Err(error_response(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    "request id must be a string, number, or null",
                ));
            }
        }
    };

    let error_id = id.clone().unwrap_or(Value::Null);

    let version_ok = obj
        .remove("jsonrpc")
        .and_then(|val| val.as_str().map(str::to_owned))
        .is_some_and(|ver| ver == JSONRPC_VERSION);
    if !version_ok {
        return Err(error_response(
            error_id,
            ERR_INVALID_REQUEST,
            "jsonrpc version must be \"2.0\"",
        ));
    }

    let Some(Value::String(method)) = obj.remove("method") else {
        return Err(error_response(
            error_id,
            ERR_INVALID_REQUEST,
            "method must be a non-empty string",
        ));
    };
    if method.is_empty() {
        return Err(error_response(
            error_id,
            ERR_INVALID_REQUEST,
            "method must be a non-empty string",
        ));
    }

    let params = match obj.remove("params") {
        None => None,
        Some(val) if val.is_object() || val.is_array() => Some(val),
        Some(_) => {
            return Err(error_response(
                error_id,
                ERR_INVALID_REQUEST,
                "params must be an object or array when present",
            ));
        }
    };

    Ok(ParsedEnvelope { id, method, params })
}

const fn is_valid_id(value: &Value) -> bool {
    matches!(value, Value::String(_) | Value::Number(_) | Value::Null)
}

fn simple_outcome(response: Value) -> DispatchOutcome {
    DispatchOutcome {
        response: Some(response),
        is_initialize: false,
        initialized_client_id: None,
    }
}

fn handle_initialize(id: Value, params: Option<Value>, server_version: &str) -> DispatchOutcome {
    let client_id = match extract_client_id(params) {
        Ok(name) => name,
        Err(msg) => return simple_outcome(error_response(id, ERR_INVALID_PARAMS, &msg)),
    };

    let result = json!({
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "capabilities": {
            "tools": {},
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": server_version,
        },
    });
    DispatchOutcome {
        response: Some(success_response(id, result)),
        is_initialize: true,
        initialized_client_id: Some(client_id),
    }
}

fn extract_client_id(params: Option<Value>) -> Result<String, String> {
    let Some(value) = params else {
        return Ok(DEFAULT_CLIENT_ID.to_owned());
    };
    let Value::Object(obj) = value else {
        return Err("initialize params must be an object".to_owned());
    };
    let Some(client_info) = obj.get("clientInfo") else {
        return Ok(DEFAULT_CLIENT_ID.to_owned());
    };
    let Some(name_value) = client_info.as_object().and_then(|map| map.get("name")) else {
        return Ok(DEFAULT_CLIENT_ID.to_owned());
    };
    let Some(name) = name_value.as_str() else {
        return Ok(DEFAULT_CLIENT_ID.to_owned());
    };
    let trimmed = name.trim();
    if trimmed.is_empty() {
        Ok(DEFAULT_CLIENT_ID.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn handle_tools_list(id: Value, params: Option<Value>) -> DispatchOutcome {
    if let Some(val) = params {
        if !val.is_object() {
            return simple_outcome(error_response(
                id,
                ERR_INVALID_PARAMS,
                "tools/list params must be an object",
            ));
        }
    }
    simple_outcome(success_response(
        id,
        json!({
            "tools": tools::tool_descriptors(),
        }),
    ))
}

async fn handle_tools_call(
    id: Value,
    params: Option<Value>,
    gate: Arc<dyn GateInbound>,
    client_id: &str,
) -> DispatchOutcome {
    let (tool_name, arguments) = match parse_tool_call_params(params) {
        Ok(parsed) => parsed,
        Err(msg) => return simple_outcome(error_response(id, ERR_INVALID_PARAMS, &msg)),
    };

    match tools::call_tool(gate, &tool_name, arguments, client_id).await {
        Ok(result) => simple_outcome(success_response(id, result)),
        Err(msg) => simple_outcome(error_response(id, ERR_INVALID_PARAMS, &msg)),
    }
}

fn parse_tool_call_params(params: Option<Value>) -> Result<(String, Map<String, Value>), String> {
    let Some(Value::Object(mut obj)) = params else {
        return Err("tools/call params must be an object".to_owned());
    };
    let Some(Value::String(name)) = obj.remove("name") else {
        return Err("tools/call requires a string `name` parameter".to_owned());
    };
    if name.trim().is_empty() {
        return Err("tools/call `name` parameter must not be empty".to_owned());
    }
    let arguments = match obj.remove("arguments") {
        None => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err("tools/call `arguments` parameter must be an object".to_owned());
        }
    };
    Ok((name, arguments))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest};
    use ot_mcp_gate_core::domain::isa95::{Isa95Path, Isa95Prefix};
    use ot_mcp_gate_core::domain::policy::{
        AssetHealth, AssetSummary, Policy, PolicyMode, TagSummary,
    };
    use ot_mcp_gate_core::ports::future::BoxFuture;
    use ot_mcp_gate_core::ports::inbound::{
        ApproveWriteRequest, GateInbound, ReadTagItem, ReadTagRequest, ReadTagsRequest,
        RejectWriteRequest, SetPolicyModeRequest, UpdatePolicyRequest, WriteTagOutcome,
        WriteTagRequest,
    };
    use ot_mcp_gate_core::ports::ot_connector::ReadOutcome;
    use serde_json::json;

    use super::{
        DEFAULT_CLIENT_ID, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
        ERR_PARSE_ERROR, MCP_PROTOCOL_VERSION, SERVER_NAME, dispatch_message, parse_jsonrpc_bytes,
    };

    struct StubGate;

    impl GateInbound for StubGate {
        fn list_assets(
            &self,
            _p: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_tags(&self, _a: Isa95Path) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn read_tag(&self, _r: ReadTagRequest) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn read_tags(
            &self,
            _r: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn write_tag(
            &self,
            _r: WriteTagRequest,
        ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn get_approval_status(
            &self,
            _i: ApprovalId,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn approve_write(
            &self,
            _r: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn reject_write(
            &self,
            _r: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn update_policy(
            &self,
            _r: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn set_policy_mode(
            &self,
            _r: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }
        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }
        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[test]
    fn parse_jsonrpc_bytes_rejects_invalid_utf8_and_json() {
        let bad_utf8 = parse_jsonrpc_bytes(&[0xff, 0xfe]).unwrap_err();
        assert_eq!(bad_utf8["error"]["code"], ERR_PARSE_ERROR);

        let bad_json = parse_jsonrpc_bytes(b"{not-json").unwrap_err();
        assert_eq!(bad_json["error"]["code"], ERR_PARSE_ERROR);
    }

    #[tokio::test]
    async fn initialize_ping_notification_and_tools_list() {
        let gate: Arc<dyn GateInbound> = Arc::new(StubGate);

        let init = dispatch_message(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "clientInfo": { "name": "  scada-ai  " } }
            }),
            Arc::clone(&gate),
            "0.1.0",
            DEFAULT_CLIENT_ID,
        )
        .await;
        assert!(init.is_initialize);
        assert_eq!(init.initialized_client_id.as_deref(), Some("scada-ai"));
        let resp = init.response.unwrap();
        assert_eq!(resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(resp["result"]["capabilities"], json!({ "tools": {} }));
        assert_eq!(resp["result"]["serverInfo"]["name"], SERVER_NAME);
        assert_eq!(resp["result"]["serverInfo"]["version"], "0.1.0");

        let init_default = dispatch_message(
            json!({ "jsonrpc": "2.0", "id": "a", "method": "initialize" }),
            Arc::clone(&gate),
            "0.1.0",
            DEFAULT_CLIENT_ID,
        )
        .await;
        assert_eq!(
            init_default.initialized_client_id.as_deref(),
            Some(DEFAULT_CLIENT_ID)
        );

        let notif = dispatch_message(
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            Arc::clone(&gate),
            "0.1.0",
            DEFAULT_CLIENT_ID,
        )
        .await;
        assert!(notif.response.is_none());
        assert!(!notif.is_initialize);

        let ping = dispatch_message(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
            Arc::clone(&gate),
            "0.1.0",
            DEFAULT_CLIENT_ID,
        )
        .await;
        assert_eq!(ping.response.unwrap()["result"], json!({}));

        let list = dispatch_message(
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
            gate,
            "0.1.0",
            DEFAULT_CLIENT_ID,
        )
        .await;
        let tools = list.response.unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(tools.len(), 6);
    }

    #[tokio::test]
    async fn invalid_envelope_and_unknown_method_fail_closed() {
        let gate: Arc<dyn GateInbound> = Arc::new(StubGate);
        let cases = [
            (json!([]), ERR_INVALID_REQUEST),
            (
                json!({ "jsonrpc": "2.0", "id": true, "method": "ping" }),
                ERR_INVALID_REQUEST,
            ),
            (
                json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }),
                ERR_INVALID_REQUEST,
            ),
            (json!({ "jsonrpc": "2.0", "id": 1 }), ERR_INVALID_REQUEST),
            (
                json!({ "jsonrpc": "2.0", "id": 1, "method": "" }),
                ERR_INVALID_REQUEST,
            ),
            (
                json!({ "jsonrpc": "2.0", "id": 1, "method": "ping", "params": "nope" }),
                ERR_INVALID_REQUEST,
            ),
            (
                json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }),
                ERR_METHOD_NOT_FOUND,
            ),
        ];
        assert_eq!(ERR_PARSE_ERROR, -32700);
        assert_eq!(ERR_INVALID_REQUEST, -32600);
        assert_eq!(ERR_METHOD_NOT_FOUND, -32601);
        assert_eq!(ERR_INVALID_PARAMS, -32602);
        for (payload, expected_code) in cases {
            let out = dispatch_message(payload, Arc::clone(&gate), "0.1.0", "c").await;
            assert_eq!(out.response.unwrap()["error"]["code"], expected_code);
        }
    }

    #[tokio::test]
    async fn invalid_method_params_and_blank_client_name_fail_closed() {
        let gate: Arc<dyn GateInbound> = Arc::new(StubGate);
        for params in [
            json!({}),
            json!({ "clientInfo": "not-object" }),
            json!({ "clientInfo": { "name": 42 } }),
            json!({ "clientInfo": { "name": "   " } }),
        ] {
            let out = dispatch_message(
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": params
                }),
                Arc::clone(&gate),
                "0.1.0",
                "c",
            )
            .await;
            assert_eq!(
                out.initialized_client_id.as_deref(),
                Some(DEFAULT_CLIENT_ID)
            );
        }

        let bad_cases = [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": [] }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": [] }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call" }),
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {} }),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "   " }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "list_assets", "arguments": "bad" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "write_raw_plc" }
            }),
        ];
        for payload in bad_cases {
            let out = dispatch_message(payload, Arc::clone(&gate), "0.1.0", "c").await;
            assert_eq!(out.response.unwrap()["error"]["code"], ERR_INVALID_PARAMS);
        }

        let ok_call = dispatch_message(
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "list_assets" }
            }),
            gate,
            "0.1.0",
            "c",
        )
        .await;
        assert_eq!(ok_call.response.unwrap()["result"]["isError"], false);
    }
}
