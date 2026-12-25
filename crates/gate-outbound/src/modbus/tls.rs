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
    use super::{ModbusTlsConfig, build_modbus_tls_config, connect_modbus_tls};

    fn test_pem_pair() -> (Vec<u8>, Vec<u8>) {
        use rsa::pkcs8::EncodePrivateKey;
        use sha2::Sha256;
        use std::str::FromStr;
        use std::time::Duration;
        use x509_cert::builder::{Builder, CertificateBuilder, profile};
        use x509_cert::der::EncodePem;
        use x509_cert::der::pem::{LineEnding, encode_string};
        use x509_cert::name::Name;
        use x509_cert::serial_number::SerialNumber;
        use x509_cert::time::Validity;

        let mut rng = getrandom::SysRng;
        let priv_key = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
        let sign_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key.clone());
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&priv_key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=mbaps-test,O=OT-MCP-Gate,C=US").unwrap();
        let serial = SerialNumber::from(11_u32);
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let builder = CertificateBuilder::new(
            profile::cabf::Root::new(false, subject).unwrap(),
            serial,
            validity,
            spki,
        )
        .unwrap();
        let cert_pem = builder
            .build(&sign_key)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes();
        let key_der = priv_key.to_pkcs8_der().unwrap();
        let key_pem = encode_string("PRIVATE KEY", LineEnding::LF, key_der.as_bytes())
            .unwrap()
            .into_bytes();
        (cert_pem, key_pem)
    }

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
        drop(missing_pair.validate().unwrap_err());
        drop(build_modbus_tls_config(&missing_pair).unwrap_err());

        let empty_ca = ModbusTlsConfig {
            ca_cert_pem: Vec::new(),
            client_cert_pem: None,
            client_key_pem: None,
            server_name: None,
        };
        drop(empty_ca.validate().unwrap_err());

        let empty_sni = ModbusTlsConfig {
            ca_cert_pem: b"ca".to_vec(),
            client_cert_pem: None,
            client_key_pem: None,
            server_name: Some("   ".to_owned()),
        };
        drop(empty_sni.validate().unwrap_err());

        let (cert_pem, key_pem) = test_pem_pair();
        let valid_mtls = ModbusTlsConfig {
            ca_cert_pem: cert_pem.clone(),
            client_cert_pem: Some(cert_pem.clone()),
            client_key_pem: Some(zeroize::Zeroizing::new(key_pem.clone())),
            server_name: Some("plc.ot.local".to_owned()),
        };
        valid_mtls.validate().unwrap();
        drop(build_modbus_tls_config(&valid_mtls).unwrap());

        let no_certs_in_ca = ModbusTlsConfig {
            ca_cert_pem: b"plain text without pem blocks".to_vec(),
            client_cert_pem: None,
            client_key_pem: None,
            server_name: None,
        };
        drop(build_modbus_tls_config(&no_certs_in_ca).unwrap_err());

        let empty_client_cert = ModbusTlsConfig {
            ca_cert_pem: cert_pem.clone(),
            client_cert_pem: Some(b"no pem here".to_vec()),
            client_key_pem: Some(zeroize::Zeroizing::new(key_pem)),
            server_name: None,
        };
        drop(build_modbus_tls_config(&empty_client_cert).unwrap_err());

        let bad_client_key = ModbusTlsConfig {
            ca_cert_pem: cert_pem.clone(),
            client_cert_pem: Some(cert_pem),
            client_key_pem: Some(zeroize::Zeroizing::new(b"bad key".to_vec())),
            server_name: None,
        };
        drop(build_modbus_tls_config(&bad_client_key).unwrap_err());
    }

    #[tokio::test]
    async fn connect_modbus_tls_rejects_bad_sni_and_unreachable_peer() {
        let (cert_pem, _) = test_pem_pair();
        let cfg = ModbusTlsConfig {
            ca_cert_pem: cert_pem,
            client_cert_pem: None,
            client_key_pem: None,
            server_name: Some("invalid host name".to_owned()),
        };
        let addr: std::net::SocketAddr = "127.0.0.1:802".parse().unwrap();
        let sni_err = connect_modbus_tls(addr, "127.0.0.1", &cfg)
            .await
            .unwrap_err();
        assert!(
            sni_err
                .to_string()
                .contains("invalid MBAPS TLS server name")
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);
        let plain_cfg = ModbusTlsConfig {
            server_name: Some("localhost".to_owned()),
            ..cfg
        };
        let conn_err = connect_modbus_tls(closed_addr, "127.0.0.1", &plain_cfg)
            .await
            .unwrap_err();
        assert!(conn_err.to_string().contains("MBAPS TCP connect"));
    }

    #[test]
    fn tls_builder_rejects_corrupt_pem_mismatched_key_and_unpaired_key() {
        let (cert_a, _key_a) = test_pem_pair();
        let (_cert_b, key_b) = test_pem_pair();

        for bad_cfg in [
            ModbusTlsConfig {
                ca_cert_pem: b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n"
                    .to_vec(),
                client_cert_pem: None,
                client_key_pem: None,
                server_name: None,
            },
            ModbusTlsConfig {
                ca_cert_pem: cert_a.clone(),
                client_cert_pem: Some(
                    b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n".to_vec(),
                ),
                client_key_pem: Some(zeroize::Zeroizing::new(key_b.clone())),
                server_name: None,
            },
            ModbusTlsConfig {
                ca_cert_pem: cert_a.clone(),
                client_cert_pem: Some(cert_a.clone()),
                client_key_pem: Some(zeroize::Zeroizing::new(key_b.clone())),
                server_name: None,
            },
            ModbusTlsConfig {
                ca_cert_pem: cert_a,
                client_cert_pem: None,
                client_key_pem: Some(zeroize::Zeroizing::new(key_b)),
                server_name: None,
            },
        ] {
            drop(build_modbus_tls_config(&bad_cfg).unwrap_err());
        }
    }
}
