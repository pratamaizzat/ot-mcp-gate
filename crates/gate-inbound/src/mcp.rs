//! MCP JSON-RPC 2.0 driving adapter supporting Streamable HTTP and `stdio`.
//!
//! Exposes the six security-gated MCP tools strictly through
//! [`ot_mcp_gate_core::ports::inbound::GateInbound`] without importing any sibling
//! adapter or outbound connector crate.

pub mod http;
pub mod protocol;
pub mod stdio;
pub mod tools;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub use http::{bind_and_serve_http, build_mcp_router, build_mcp_router_with_shutdown};
pub use stdio::{serve_stdio, serve_stdio_io};

/// Default loopback TCP port for the Streamable HTTP MCP transport.
pub const DEFAULT_MCP_HTTP_PORT: u16 = 8788;

/// Configuration for the Streamable HTTP MCP driving adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpHttpConfig {
    /// Socket address on which the HTTP server binds (`/mcp`).
    pub bind_addr: SocketAddr,
    /// Optional bearer token required on all `/mcp` requests.
    ///
    /// Required whenever `bind_addr` is non-loopback.
    pub auth_token: Option<String>,
    /// Server version advertised during MCP `initialize`.
    pub server_version: String,
}

impl Default for McpHttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MCP_HTTP_PORT),
            auth_token: None,
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

impl McpHttpConfig {
    /// Validates fail-closed binding and authentication rules.
    ///
    /// # Errors
    ///
    /// Returns [`McpError::NonLoopbackAuthRequired`] if `bind_addr` is not a
    /// loopback address and `auth_token` is absent or whitespace-only.
    pub fn validate(&self) -> Result<(), McpError> {
        if !self.bind_addr.ip().is_loopback() && self.normalized_auth_token().is_none() {
            return Err(McpError::NonLoopbackAuthRequired {
                bind_addr: self.bind_addr,
            });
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

/// Errors produced by the MCP HTTP and `stdio` transports.
#[derive(Debug)]
pub enum McpError {
    /// Non-loopback HTTP bind requested without a non-empty bearer token.
    NonLoopbackAuthRequired {
        /// Rejected socket address.
        bind_addr: SocketAddr,
    },
    /// Binding the TCP listener for the HTTP transport failed.
    BindFailed {
        /// Target socket address.
        bind_addr: SocketAddr,
        /// Underlying OS bind error.
        source: std::io::Error,
    },
    /// An I/O error occurred while reading or writing `stdio` frames.
    Io(std::io::Error),
    /// The Axum HTTP server terminated with an error.
    Serve(std::io::Error),
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackAuthRequired { bind_addr } => write!(
                f,
                "MCP HTTP bind on non-loopback address {bind_addr} requires a non-empty bearer auth token"
            ),
            Self::BindFailed { bind_addr, source } => {
                write!(
                    f,
                    "failed to bind MCP HTTP listener on {bind_addr}: {source}"
                )
            }
            Self::Io(err) => write!(f, "MCP stdio I/O error: {err}"),
            Self::Serve(err) => write!(f, "MCP HTTP server error: {err}"),
        }
    }
}

impl std::error::Error for McpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NonLoopbackAuthRequired { .. } => None,
            Self::BindFailed { source, .. } => Some(source),
            Self::Io(err) | Self::Serve(err) => Some(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::{DEFAULT_MCP_HTTP_PORT, McpError, McpHttpConfig};

    #[test]
    fn default_config_binds_loopback_8788() {
        let cfg = McpHttpConfig::default();
        assert_eq!(
            cfg.bind_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MCP_HTTP_PORT)
        );
        assert_eq!(cfg.auth_token, None);
        assert_eq!(cfg.server_version, env!("CARGO_PKG_VERSION"));
        cfg.validate().unwrap();
    }

    #[test]
    fn validate_allows_loopback_ipv4_and_ipv6_without_token() {
        let v6 = McpHttpConfig {
            bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8788),
            auth_token: Some("   ".to_owned()),
            server_version: "0.1.0".to_owned(),
        };
        v6.validate().unwrap();
        assert_eq!(v6.normalized_auth_token(), None);
    }

    #[test]
    fn validate_rejects_non_loopback_without_token() {
        for addr in ["0.0.0.0:8788", "10.0.0.5:8788", "[::]:8788"] {
            for token in [None, Some(String::new()), Some(" \t\n ".to_owned())] {
                let cfg = McpHttpConfig {
                    bind_addr: addr.parse().unwrap(),
                    auth_token: token,
                    server_version: "0.1.0".to_owned(),
                };
                let err = cfg.validate().unwrap_err();
                assert!(matches!(err, McpError::NonLoopbackAuthRequired { .. }));
                assert!(err.source().is_none());
                assert!(err.to_string().contains(addr));
            }
        }
    }

    #[test]
    fn validate_accepts_non_loopback_with_trimmed_token() {
        let cfg = McpHttpConfig {
            bind_addr: "0.0.0.0:8788".parse().unwrap(),
            auth_token: Some("  secret-token  ".to_owned()),
            server_version: "0.1.0".to_owned(),
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.normalized_auth_token(), Some("secret-token"));
    }

    #[test]
    fn error_display_and_source_cover_all_variants() {
        let bind_addr: SocketAddr = "127.0.0.1:8788".parse().unwrap();
        let bind_err = McpError::BindFailed {
            bind_addr,
            source: io::Error::new(io::ErrorKind::AddrInUse, "in use"),
        };
        assert!(bind_err.to_string().contains("127.0.0.1:8788"));
        assert!(bind_err.source().is_some());

        let io_err = McpError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"));
        assert!(io_err.to_string().contains("pipe"));
        assert!(io_err.source().is_some());

        let serve_err = McpError::Serve(io::Error::other("stopped"));
        assert!(serve_err.to_string().contains("stopped"));
        assert!(serve_err.source().is_some());
    }
}
