//! Newline-delimited JSON-RPC 2.0 `stdio` transport for the MCP driving adapter.

use std::sync::Arc;

use ot_mcp_gate_core::ports::inbound::GateInbound;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::mcp::McpError;
use crate::mcp::protocol::{DEFAULT_CLIENT_ID, dispatch_message, parse_jsonrpc_bytes};

/// Serves newline-delimited JSON-RPC 2.0 MCP frames over process `stdin`/`stdout`.
///
/// # Errors
///
/// Returns [`McpError::Io`] on underlying `stdin`/`stdout` read, write, or
/// flush failures.
pub async fn serve_stdio(gate: Arc<dyn GateInbound>) -> Result<(), McpError> {
    let reader = BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    serve_stdio_io(reader, writer, gate, DEFAULT_CLIENT_ID.to_owned()).await
}

/// Serves newline-delimited JSON-RPC 2.0 MCP frames over generic async I/O.
///
/// Empty and whitespace-only lines are skipped. Malformed UTF-8 or JSON lines
/// emit a compact `-32700` parse-error frame without aborting the stream.
/// Returns `Ok(())` cleanly on EOF.
///
/// # Errors
///
/// Returns [`McpError::Io`] on underlying reader, writer, or flush failures.
pub async fn serve_stdio_io<R, W>(
    mut reader: R,
    mut writer: W,
    gate: Arc<dyn GateInbound>,
    mut client_id: String,
) -> Result<(), McpError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let server_version = env!("CARGO_PKG_VERSION");
    let mut line_buf = Vec::new();
    loop {
        line_buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut line_buf)
            .await
            .map_err(McpError::Io)?;
        if bytes_read == 0 {
            return Ok(());
        }

        let trimmed = trim_ascii_whitespace(&line_buf);
        if trimmed.is_empty() {
            continue;
        }

        let response = match parse_jsonrpc_bytes(trimmed) {
            Err(err_resp) => Some(err_resp),
            Ok(message) => {
                let outcome =
                    dispatch_message(message, Arc::clone(&gate), server_version, &client_id).await;
                if outcome.is_initialize {
                    if let Some(new_client_id) = outcome.initialized_client_id {
                        client_id = new_client_id;
                    }
                }
                outcome.response
            }
        };

        if let Some(payload) = response {
            let mut encoded = serde_json::to_vec(&payload).map_err(|err| {
                McpError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, err))
            })?;
            encoded.push(b'\n');
            writer.write_all(&encoded).await.map_err(McpError::Io)?;
            writer.flush().await.map_err(McpError::Io)?;
        }
    }
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |idx| idx.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::process::{Command, Stdio};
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

    use super::{serve_stdio, trim_ascii_whitespace};

    struct DummyGate;

    impl GateInbound for DummyGate {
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
            Box::pin(async { Err(GateError::ReadOnlyMode) })
        }

        fn read_tags(
            &self,
            _request: ReadTagsRequest,
        ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn write_tag(
            &self,
            _request: WriteTagRequest,
        ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>> {
            Box::pin(async { Err(GateError::ReadOnlyMode) })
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
            request: ApproveWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: request.approval_id.as_str().to_owned(),
                })
            })
        }

        fn reject_write(
            &self,
            request: RejectWriteRequest,
        ) -> BoxFuture<'_, Result<HitlRequest, GateError>> {
            Box::pin(async move {
                Err(GateError::ApprovalNotFound {
                    approval_id: request.approval_id.as_str().to_owned(),
                })
            })
        }

        fn update_policy(
            &self,
            request: UpdatePolicyRequest,
        ) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async move { Ok(request.policy) })
        }

        fn set_policy_mode(
            &self,
            request: SetPolicyModeRequest,
        ) -> BoxFuture<'_, Result<PolicyMode, GateError>> {
            Box::pin(async move { Ok(request.mode) })
        }

        fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>> {
            Box::pin(async { Ok(Policy::default()) })
        }

        fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    #[test]
    fn trim_ascii_whitespace_handles_empty_and_padded_slices() {
        assert_eq!(trim_ascii_whitespace(b""), b"");
        assert_eq!(trim_ascii_whitespace(b"  \t\r\n "), b"");
        assert_eq!(trim_ascii_whitespace(b"  {\"a\":1}\r\n"), b"{\"a\":1}");
        assert_eq!(trim_ascii_whitespace(b"x"), b"x");
    }

    #[tokio::test]
    async fn serve_stdio_roundtrips_ping_over_process_stdio() {
        if std::env::var_os("GATE_INBOUND_STDIO_CHILD").is_some() {
            serve_stdio(Arc::new(DummyGate)).await.unwrap();
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "mcp::stdio::tests::serve_stdio_roundtrips_ping_over_process_stdio",
                "--nocapture",
            ])
            .env("GATE_INBOUND_STDIO_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}\n")
            .unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let parsed = stdout
            .lines()
            .find_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .expect("child stdout must contain JSON-RPC ping response");
        assert_eq!(parsed["id"], 7);
        assert_eq!(parsed["result"], serde_json::json!({}));
    }
}
