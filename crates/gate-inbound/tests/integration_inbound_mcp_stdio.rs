//! Integration tests for the newline-delimited JSON-RPC 2.0 `stdio` MCP transport.

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::hitl::{ApprovalId, HitlRequest, OperatorId};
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
    use ot_mcp_gate_inbound::mcp::protocol::{ERR_PARSE_ERROR, MCP_PROTOCOL_VERSION};
    use ot_mcp_gate_inbound::mcp::{McpError, serve_stdio_io};
    use serde_json::Value;

    struct RecordingGate {
        clients: Mutex<Vec<String>>,
    }

    impl RecordingGate {
        fn new() -> Self {
            Self {
                clients: Mutex::new(Vec::new()),
            }
        }

        fn clients(&self) -> Vec<String> {
            self.clients.lock().unwrap().clone()
        }
    }

    impl GateInbound for RecordingGate {
        fn list_assets(
            &self,
            _prefix: Option<Isa95Prefix>,
        ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn list_tags(
            &self,
            _asset_path: Isa95Path,
        ) -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn read_tag(
            &self,
            _request: ReadTagRequest,
        ) -> BoxFuture<'_, Result<ReadOutcome, GateError>> {
            Box::pin(async {
                Err(GateError::UnknownAsset {
                    path: "a/b".to_owned(),
                })
            })
        }

        fn read_tags(
            &self,
            _request: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn write_tag(
            &self,
            request: WriteTagRequest,
        ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
            self.clients.lock().unwrap().push(request.client.client_id);
            Box::pin(async move {
                Ok(WriteTagOutcome {
                    approval_id: ApprovalId::new("apr_stdio"),
                    operator_id: OperatorId::parse("op_stdio").unwrap(),
                    value: request.value,
                    executed_at_utc_ms: 99,
                })
            })
        }

        fn get_approval_status(
            &self,
            approval_id: ApprovalId,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: approval_id.as_str().to_owned(),
                })
            })
        }

        fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn approve_write(
            &self,
            _request: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async {
                Err(GateError::ApprovalNotFound {
                    approval_id: "x".to_owned(),
                })
            })
        }

        fn reject_write(
            &self,
            _request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async {
                Err(GateError::ApprovalNotFound {
                    approval_id: "x".to_owned(),
                })
            })
        }

        fn update_policy(
            &self,
            _request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn set_policy_mode(
            &self,
            _request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            Box::pin(async { Ok(PolicyMode::ReadOnly) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[tokio::test]
    async fn stdio_handles_blank_lines_parse_errors_notifications_and_session_client_id() {
        let gate = Arc::new(RecordingGate::new());
        let gate_clone = Arc::clone(&gate);
        let gate_dyn: Arc<dyn GateInbound> = gate_clone;
        let mut input = Vec::new();
        input.extend_from_slice(b"\n   \r\n");
        input.extend_from_slice(b"{not-valid-json\n");
        input.extend_from_slice(&[0xff, 0xfe, b'\n']);
        input.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"cli-agent"}}}"#,
        );
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
        input.push(b'\n');
        input.extend_from_slice(br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#);
        input.push(b'\n');
        input.extend_from_slice(
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_tag","arguments":{"asset_path":"acme/plant1","tag":"sp","value":25}}}"#,
        );
        input.push(b'\n');

        let mut output = Vec::new();
        serve_stdio_io(
            Cursor::new(input),
            &mut output,
            gate_dyn,
            "initial-client".to_owned(),
        )
        .await
        .unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6);

        let parse_err_json: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parse_err_json["error"]["code"], ERR_PARSE_ERROR);

        let parse_err_utf8: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(parse_err_utf8["error"]["code"], ERR_PARSE_ERROR);

        let init: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

        let ping: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(ping["id"], 2);
        assert_eq!(ping["result"], serde_json::json!({}));

        let tools: Value = serde_json::from_str(lines[4]).unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 6);

        let write: Value = serde_json::from_str(lines[5]).unwrap();
        assert_eq!(write["result"]["isError"], false);
        assert_eq!(gate.clients(), vec!["cli-agent".to_owned()]);
    }

    #[tokio::test]
    async fn stdio_returns_ok_on_empty_eof_and_propagates_writer_error() {
        let gate: Arc<dyn GateInbound> = Arc::new(RecordingGate::new());
        let mut output = Vec::new();
        serve_stdio_io(
            Cursor::new(Vec::<u8>::new()),
            &mut output,
            Arc::clone(&gate),
            "c".to_owned(),
        )
        .await
        .unwrap();
        assert_eq!(output, Vec::<u8>::new());

        let (reader, writer) = tokio::io::duplex(64);
        drop(reader);
        let input = Cursor::new(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#.to_vec());
        let err = serve_stdio_io(input, writer, gate, "c".to_owned())
            .await
            .unwrap_err();
        assert!(matches!(err, McpError::Io(_)));
    }
}
