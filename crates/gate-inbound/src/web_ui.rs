//! Embedded offline-first operator Web UI driving adapter.
//!
//! Serves a self-contained browser interface and strict JSON/SSE API backed
//! exclusively by [`ot_mcp_gate_core::ports::inbound::GateInbound`] and narrow
//! companion ports for policy YAML encoding, audit querying, and live event
//! broadcasting.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::Policy;
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::inbound::GateInbound;
use serde::{Deserialize, Serialize};

mod api;
mod assets;
mod auth;
mod router;
mod sse;

pub use router::{bind_and_serve, build_web_ui_router};
pub use sse::{WebUiEventHub, WebUiSseEvent};

/// Default loopback port for the embedded operator Web UI.
pub const DEFAULT_WEB_UI_PORT: u16 = 8787;

/// Errors returned while validating configuration, binding, or serving the Web UI.
#[derive(Debug)]
pub enum WebUiError {
    /// Refused to bind a non-loopback interface without a non-empty auth token.
    NonLoopbackAuthRequired,
    /// Failed to bind the configured TCP listener socket.
    BindFailed {
        /// Configured socket address that failed to bind.
        addr: SocketAddr,
        /// Underlying operating-system bind error.
        source: std::io::Error,
    },
    /// Failed during an auxiliary listener I/O operation.
    Io(std::io::Error),
    /// Failed while running the HTTP server accept/serve loop.
    Serve(std::io::Error),
}

impl fmt::Display for WebUiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackAuthRequired => f.write_str(
                "non-loopback Web UI bind requires a non-empty auth_token before binding",
            ),
            Self::BindFailed { addr, source } => {
                write!(f, "failed to bind Web UI listener at {addr}: {source}")
            }
            Self::Io(source) => write!(f, "Web UI listener I/O error: {source}"),
            Self::Serve(source) => write!(f, "Web UI HTTP server error: {source}"),
        }
    }
}

impl std::error::Error for WebUiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NonLoopbackAuthRequired => None,
            Self::BindFailed { source, .. } | Self::Io(source) | Self::Serve(source) => {
                Some(source)
            }
        }
    }
}

/// Configuration for the embedded operator Web UI HTTP listener and metadata.
#[derive(Clone)]
pub struct WebUiConfig {
    /// Socket address on which the Web UI listens (defaults to `127.0.0.1:8787`).
    pub bind_addr: SocketAddr,
    /// Optional operator bearer token required on API routes (mandatory on non-loopback binds).
    pub auth_token: Option<String>,
    /// Display label summarizing the MCP HTTP bind endpoint.
    pub mcp_bind_summary: String,
    /// Whether the MCP stdio transport is enabled.
    pub stdio_enabled: bool,
    /// Configured HITL approval timeout in seconds.
    pub hitl_timeout_secs: u64,
    /// Display label for the active policy file path.
    pub policy_path_label: String,
    /// Server version string displayed in the UI utility bar and overview API.
    pub server_version: String,
}

impl fmt::Debug for WebUiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token_state = if self.normalized_auth_token().is_some() {
            Some("<redacted>")
        } else {
            None
        };
        f.debug_struct("WebUiConfig")
            .field("bind_addr", &self.bind_addr)
            .field("auth_token", &token_state)
            .field("mcp_bind_summary", &self.mcp_bind_summary)
            .field("stdio_enabled", &self.stdio_enabled)
            .field("hitl_timeout_secs", &self.hitl_timeout_secs)
            .field("policy_path_label", &self.policy_path_label)
            .field("server_version", &self.server_version)
            .finish()
    }
}

impl Default for WebUiConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_WEB_UI_PORT),
            auth_token: None,
            mcp_bind_summary: "127.0.0.1:8788".to_owned(),
            stdio_enabled: false,
            hitl_timeout_secs: 120,
            policy_path_label: "policy.yaml".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

impl WebUiConfig {
    /// Validates fail-closed binding invariants before opening a TCP socket.
    ///
    /// # Errors
    ///
    /// Returns [`WebUiError::NonLoopbackAuthRequired`] when `bind_addr` is not
    /// loopback and `auth_token` is absent or whitespace-only.
    pub fn validate(&self) -> Result<(), WebUiError> {
        if !self.bind_addr.ip().is_loopback() && self.normalized_auth_token().is_none() {
            return Err(WebUiError::NonLoopbackAuthRequired);
        }
        Ok(())
    }

    pub(crate) fn normalized_auth_token(&self) -> Option<&str> {
        self.auth_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }
}

/// Companion boundary trait for parsing and serializing allowlist policy YAML.
pub trait PolicyYamlCodec: Send + Sync {
    /// Parses and validates a raw YAML policy document.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when the YAML syntax or policy
    /// invariants fail validation.
    fn parse_yaml(&self, raw: &str) -> Result<Policy, GateError>;

    /// Serializes a validated policy into canonical YAML text.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when serialization fails.
    fn serialize_yaml(&self, policy: &Policy) -> Result<String, GateError>;
}

/// Operator-facing audit record projection served by the Web UI API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecordView {
    /// Monotonic audit sequence number.
    pub seq: u64,
    /// UTC epoch timestamp in milliseconds.
    pub timestamp_utc_ms: u64,
    /// Coarse event category label (`ALLOW`, `DENY`, `HITL`, `TRIP`, `POLICY`).
    pub category: String,
    /// Specific event type string recorded in the audit log.
    pub event_type: String,
    /// Gate decision label for the event.
    pub decision: String,
    /// Affected ISA-95 asset/tag path or policy target.
    pub target: String,
    /// Optional operator sign-off identifier.
    pub operator_id: Option<String>,
    /// Hex-encoded SHA-256 hash chaining this record.
    pub entry_hash: String,
    /// Whether this record verified cleanly against its predecessor hash.
    pub chain_ok: bool,
    /// Concise human-readable event detail summary.
    pub detail: String,
}

/// Aggregate SHA-256 hash-chain verification status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainStatus {
    /// Whether the entire inspected audit chain verified without tampering.
    pub verified: bool,
    /// Total number of verified audit entries.
    pub verified_entries: u64,
    /// Last sequence number observed in the audit log.
    pub last_seq: u64,
    /// Hash of the latest verified entry (or genesis hash when empty).
    pub last_entry_hash: String,
    /// First sequence number where verification failed, if any.
    pub failing_seq: Option<u64>,
    /// First 1-based JSONL line number where verification failed, if any.
    pub failing_line: Option<u64>,
    /// Diagnostic error message describing the integrity failure, if any.
    pub error: Option<String>,
}

/// Snapshot combining a tail slice of audit entries with chain status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTailSnapshot {
    /// Tail entries ordered by the audit query implementation.
    pub entries: Vec<AuditRecordView>,
    /// Hash-chain verification status matching the queried log.
    pub chain: AuditChainStatus,
}

/// Companion boundary trait for read-only audit tail queries and verification.
pub trait AuditLogQuery: Send + Sync {
    /// Returns up to `limit` recent audit entries together with chain status.
    fn tail(&self, limit: usize) -> BoxFuture<'_, Result<AuditTailSnapshot, GateError>>;

    /// Performs a full hash-chain verification over the persisted audit log.
    fn verify_chain(&self) -> BoxFuture<'_, Result<AuditChainStatus, GateError>>;
}

/// Bundle of port trait objects required by the embedded Web UI router.
#[derive(Clone)]
pub struct WebUiServices {
    /// Primary inbound gate port handling reads, HITL actions, and policy mutations.
    pub gate: Arc<dyn GateInbound>,
    /// YAML codec used by policy read, dry-run validation, and save endpoints.
    pub yaml_codec: Arc<dyn PolicyYamlCodec>,
    /// Read-only audit log query and chain verifier port.
    pub audit_query: Arc<dyn AuditLogQuery>,
    /// Broadcast hub fan-out powering Server-Sent Events (`/api/events`).
    pub event_hub: Arc<WebUiEventHub>,
}

impl fmt::Debug for WebUiServices {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebUiServices")
            .field("event_hub", &self.event_hub)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

    use super::{
        AuditChainStatus, AuditLogQuery, AuditTailSnapshot, DEFAULT_WEB_UI_PORT, PolicyYamlCodec,
        WebUiConfig, WebUiError, WebUiEventHub, WebUiServices,
    };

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

    struct DummyCodec;

    impl PolicyYamlCodec for DummyCodec {
        fn parse_yaml(&self, _raw: &str) -> Result<Policy, GateError> {
            Ok(Policy::default())
        }

        fn serialize_yaml(&self, _policy: &Policy) -> Result<String, GateError> {
            Ok(String::new())
        }
    }

    struct DummyAudit;

    impl AuditLogQuery for DummyAudit {
        fn tail(&self, _limit: usize) -> BoxFuture<'_, Result<AuditTailSnapshot, GateError>> {
            Box::pin(async {
                Ok(AuditTailSnapshot {
                    entries: Vec::new(),
                    chain: AuditChainStatus {
                        verified: true,
                        verified_entries: 0,
                        last_seq: 0,
                        last_entry_hash: "0".repeat(64),
                        failing_seq: None,
                        failing_line: None,
                        error: None,
                    },
                })
            })
        }

        fn verify_chain(&self) -> BoxFuture<'_, Result<AuditChainStatus, GateError>> {
            Box::pin(async {
                Ok(AuditChainStatus {
                    verified: true,
                    verified_entries: 0,
                    last_seq: 0,
                    last_entry_hash: "0".repeat(64),
                    failing_seq: None,
                    failing_line: None,
                    error: None,
                })
            })
        }
    }

    #[test]
    fn default_config_binds_loopback_and_validates() {
        let cfg = WebUiConfig::default();
        assert_eq!(
            cfg.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_WEB_UI_PORT)
        );
        assert!(cfg.auth_token.is_none());
        assert_eq!(cfg.hitl_timeout_secs, 120);
        assert!(!cfg.stdio_enabled);
        assert_eq!(cfg.mcp_bind_summary, "127.0.0.1:8788");
        assert_eq!(cfg.policy_path_label, "policy.yaml");
        cfg.validate().unwrap();
    }

    #[test]
    fn validate_rejects_non_loopback_without_non_empty_token() {
        let mut cfg = WebUiConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8787),
            auth_token: None,
            ..WebUiConfig::default()
        };
        assert!(matches!(
            cfg.validate(),
            Err(WebUiError::NonLoopbackAuthRequired)
        ));

        cfg.auth_token = Some("   \t\n ".to_owned());
        assert!(matches!(
            cfg.validate(),
            Err(WebUiError::NonLoopbackAuthRequired)
        ));

        cfg.bind_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8787);
        assert!(matches!(
            cfg.validate(),
            Err(WebUiError::NonLoopbackAuthRequired)
        ));

        cfg.auth_token = Some("secret-token".to_owned());
        cfg.validate().unwrap();

        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-token"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn error_display_and_source_behave_consistently() {
        let auth_err = WebUiError::NonLoopbackAuthRequired;
        assert!(auth_err.source().is_none());
        assert!(auth_err.to_string().contains("non-loopback"));

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
        let bind_err = WebUiError::BindFailed {
            addr,
            source: std::io::Error::new(std::io::ErrorKind::AddrInUse, "in use"),
        };
        assert!(bind_err.source().is_some());
        assert!(bind_err.to_string().contains("8787"));

        let io_err = WebUiError::Io(std::io::Error::other("io"));
        assert!(io_err.source().is_some());
        assert!(io_err.to_string().contains("I/O"));

        let serve_err = WebUiError::Serve(std::io::Error::other("serve"));
        assert!(serve_err.source().is_some());
        assert!(serve_err.to_string().contains("server"));
    }

    #[test]
    fn services_debug_includes_struct_name_and_event_hub() {
        let services = WebUiServices {
            gate: Arc::new(DummyGate),
            yaml_codec: Arc::new(DummyCodec),
            audit_query: Arc::new(DummyAudit),
            event_hub: Arc::new(WebUiEventHub::default()),
        };
        let formatted = format!("{services:?}");
        assert!(formatted.contains("WebUiServices"));
        assert!(formatted.contains("event_hub"));
    }
}
