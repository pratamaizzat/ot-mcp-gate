//! MBAPS (Modbus/TCP Security) pure-Rust TLS 1.2/1.3 transport helpers.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use ot_mcp_gate_core::domain::error::GateError;
use rustls::crypto::ring;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

/// TLS configuration for Modbus/TCP Security (`modbuss://` / `modbus+tls://`).
#[derive(Clone)]
pub struct ModbusTlsConfig {
    /// Required root CA certificate bundle in PEM format.
    pub ca_cert_pem: Vec<u8>,
    /// Optional PEM client certificate chain for mutual TLS.
    pub client_cert_pem: Option<Vec<u8>>,
    /// Optional PEM client private key for mutual TLS (redacted in `Debug`).
    pub client_key_pem: Option<Zeroizing<Vec<u8>>>,
    /// Optional TLS SNI server name override for certificate verification.
    pub server_name: Option<String>,
}

impl fmt::Debug for ModbusTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModbusTlsConfig")
            .field("ca_cert_len", &self.ca_cert_pem.len())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("has_client_key", &self.client_key_pem.is_some())
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl ModbusTlsConfig {
    /// Validates fail-closed MBAPS TLS settings before network I/O.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] when CA PEM is empty, client cert/key
    /// pairing is incomplete, or `server_name` is empty/whitespace.
    pub fn validate(&self) -> Result<(), GateError> {
        if self.ca_cert_pem.is_empty() {
            return Err(GateError::ConnectorError {
                reason: "MBAPS TLS ca_cert_pem must not be empty".to_owned(),
            });
        }
        if self.client_cert_pem.is_some() != self.client_key_pem.is_some() {
            return Err(GateError::ConnectorError {
                reason: "MBAPS mTLS requires both client_cert_pem and client_key_pem".to_owned(),
            });
        }
        if let Some(name) = &self.server_name
            && name.trim().is_empty()
        {
            return Err(GateError::ConnectorError {
                reason: "MBAPS TLS server_name must not be empty when set".to_owned(),
            });
        }
        Ok(())
    }
}

/// Builds a fail-closed `rustls::ClientConfig` trusting only `tls.ca_cert_pem`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] if CA or client credentials fail parsing.
pub(crate) fn build_modbus_tls_config(
    tls: &ModbusTlsConfig,
) -> Result<Arc<ClientConfig>, GateError> {
    tls.validate()?;
    let mut root_store = RootCertStore::empty();
    let mut added = 0_usize;
    for entry in CertificateDer::pem_slice_iter(&tls.ca_cert_pem) {
        let cert = entry.map_err(|err| GateError::ConnectorError {
            reason: format!("invalid PEM certificate in MBAPS ca_cert_pem: {err}"),
        })?;
        root_store
            .add(cert)
            .map_err(|err| GateError::ConnectorError {
                reason: format!("failed to add MBAPS root CA certificate: {err}"),
            })?;
        added = added.saturating_add(1);
    }
    if added == 0 {
        return Err(GateError::ConnectorError {
            reason: "MBAPS ca_cert_pem did not contain any root CA certificates".to_owned(),
        });
    }
    #[expect(
        deprecated,
        reason = "Cargo.toml configures rustls with the ring crypto provider only"
    )]
    let provider = Arc::new(ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to configure MBAPS TLS versions: {err}"),
        })?
        .with_root_certificates(root_store);

    let config = match (&tls.client_cert_pem, &tls.client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => {
            let mut certs = Vec::new();
            for item in CertificateDer::pem_slice_iter(cert_pem) {
                certs.push(item.map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid MBAPS client certificate PEM: {err}"),
                })?);
            }
            if certs.is_empty() {
                return Err(GateError::ConnectorError {
                    reason: "MBAPS client certificate PEM contained no certificates".to_owned(),
                });
            }
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_slice()).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("invalid MBAPS client private key PEM: {err}"),
                }
            })?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid MBAPS client certificate/key pair: {err}"),
                })?
        }
        (None, None) => builder.with_no_client_auth(),
        (Some(_), None) | (None, Some(_)) => {
            return Err(GateError::ConnectorError {
                reason: "MBAPS mTLS requires both client_cert_pem and client_key_pem".to_owned(),
            });
        }
    };
    Ok(Arc::new(config))
}

/// Establishes a verified MBAPS TLS TCP connection to `addr`.
///
/// # Errors
///
/// Returns [`GateError::ConnectorError`] on TLS config, TCP connect, SNI, or handshake failure.
pub(crate) async fn connect_modbus_tls(
    addr: SocketAddr,
    host: &str,
    tls: &ModbusTlsConfig,
) -> Result<TlsStream<TcpStream>, GateError> {
    let client_cfg = build_modbus_tls_config(tls)?;
    let sni_host = tls.server_name.as_deref().unwrap_or(host);
    let server_name =
        ServerName::try_from(sni_host.to_owned()).map_err(|err| GateError::ConnectorError {
            reason: format!("invalid MBAPS TLS server name `{sni_host}`: {err}"),
        })?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MBAPS TCP connect to `{addr}` failed: {err}"),
        })?;
    TlsConnector::from(client_cfg)
        .connect(server_name, tcp)
        .await
        .map_err(|err| GateError::ConnectorError {
            reason: format!("MBAPS TLS handshake with `{addr}` failed: {err}"),
        })
}

#[cfg(test)]
mod tests {
    use super::{ModbusTlsConfig, build_modbus_tls_config};

    #[test]
    fn tls_config_validation_redacts_secrets_and_fails_closed() {
        let missing_pair = ModbusTlsConfig {
            ca_cert_pem: b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec(),
            client_cert_pem: Some(b"cert".to_vec()),
            client_key_pem: None,
            server_name: None,
        };
        let rendered = format!("{missing_pair:?}");
        assert!(rendered.contains("has_client_cert: true"));
        assert!(rendered.contains("has_client_key: false"));
        drop(build_modbus_tls_config(&missing_pair).unwrap_err());

        let empty_ca = ModbusTlsConfig {
            ca_cert_pem: Vec::new(),
            client_cert_pem: None,
            client_key_pem: None,
            server_name: None,
        };
        drop(build_modbus_tls_config(&empty_ca).unwrap_err());

        let bad_pem = ModbusTlsConfig {
            ca_cert_pem: b"not a pem".to_vec(),
            client_cert_pem: None,
            client_key_pem: None,
            server_name: None,
        };
        drop(build_modbus_tls_config(&bad_pem).unwrap_err());
    }
}
