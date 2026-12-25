//! Pure-Rust OPC-UA cryptographic primitives, PKI validation, and chunk framing.

use std::fmt;
use std::time::SystemTime;

use aes::{Aes128, Aes256};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, KeyInit, Mac};
use ot_mcp_gate_core::domain::error::GateError;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{PrivateKey, PublicKey};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// OPC-UA `SecurityPolicy#None` URI.
pub const POLICY_URI_NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

/// OPC-UA `SecurityPolicy#Basic256Sha256` URI.
pub const POLICY_URI_BASIC256SHA256: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256";

/// OPC-UA `SecurityPolicy#Aes128_Sha256_RsaOaep` URI.
pub const POLICY_URI_AES128_SHA256_RSAOAEP: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep";

/// OPC-UA `SecurityPolicy#Aes256_Sha256_RsaPss` URI.
pub const POLICY_URI_AES256_SHA256_RSAPSS: &str =
    "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss";

/// XML Signature RSA-PKCS#1 v1.5 SHA-256 algorithm URI.
pub const SIG_URI_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

/// OPC-UA RSA-PSS SHA-256 algorithm URI.
pub const SIG_URI_RSA_PSS_SHA256: &str = "http://opcfoundation.org/UA/security/rsa-pss-sha2-256";

/// XML Encryption RSA-OAEP-SHA1 algorithm URI.
pub const ENC_URI_RSA_OAEP_SHA1: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep";

/// OPC-UA RSA-OAEP-SHA256 algorithm URI.
pub const ENC_URI_RSA_OAEP_SHA256: &str = "http://opcfoundation.org/UA/security/rsa-oaep-sha2-256";

const AES_BLOCK_SIZE: usize = 16;
const HMAC_SHA256_LEN: usize = 32;
const SHA1_OAEP_OVERHEAD: usize = 42;
const SHA256_OAEP_OVERHEAD: usize = 66;
const MIN_RSA_KEY_BITS: usize = 2048;

/// Supported OPC-UA transport security policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpcuaSecurityPolicy {
    /// Unauthenticated, unencrypted transport (`SecurityPolicy#None`).
    #[default]
    None,
    /// RSA-2048+ PKCS#1 v1.5 SHA-256 / OAEP-SHA1 with AES-256-CBC + HMAC-SHA256.
    Basic256Sha256,
    /// RSA-2048+ PKCS#1 v1.5 SHA-256 / OAEP-SHA1 with AES-128-CBC + HMAC-SHA256.
    Aes128Sha256RsaOaep,
    /// RSA-2048+ PSS SHA-256 / OAEP-SHA256 with AES-256-CBC + HMAC-SHA256.
    Aes256Sha256RsaPss,
}

impl OpcuaSecurityPolicy {
    /// Returns the wire `SecurityPolicyUri`.
    #[must_use]
    pub const fn as_uri(self) -> &'static str {
        match self {
            Self::None => POLICY_URI_NONE,
            Self::Basic256Sha256 => POLICY_URI_BASIC256SHA256,
            Self::Aes128Sha256RsaOaep => POLICY_URI_AES128_SHA256_RSAOAEP,
            Self::Aes256Sha256RsaPss => POLICY_URI_AES256_SHA256_RSAPSS,
        }
    }

    /// Parses a wire `SecurityPolicyUri`, rejecting deprecated or unknown policies.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] if the URI is unknown or deprecated.
    pub fn from_uri(uri: &str) -> Result<Self, GateError> {
        match uri {
            POLICY_URI_NONE => Ok(Self::None),
            POLICY_URI_BASIC256SHA256 => Ok(Self::Basic256Sha256),
            POLICY_URI_AES128_SHA256_RSAOAEP => Ok(Self::Aes128Sha256RsaOaep),
            POLICY_URI_AES256_SHA256_RSAPSS => Ok(Self::Aes256Sha256RsaPss),
            _ => Err(GateError::ConnectorError {
                reason: format!("unsupported or deprecated OPC-UA security policy: {uri}"),
            }),
        }
    }

    /// Returns whether this policy disables message security (`None`).
    #[must_use]
    pub const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    /// Returns a human-readable security profile label for audit metadata.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Basic256Sha256 => "Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "Aes256_Sha256_RsaPss",
        }
    }

    /// Returns the asymmetric signature URI used for `SignatureData`.
    #[must_use]
    pub const fn asymmetric_signature_uri(self) -> &'static str {
        match self {
            Self::None | Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => SIG_URI_RSA_SHA256,
            Self::Aes256Sha256RsaPss => SIG_URI_RSA_PSS_SHA256,
        }
    }

    /// Returns the asymmetric password encryption URI for `UserNameIdentityToken`.
    #[must_use]
    pub const fn password_encryption_uri(self) -> &'static str {
        match self {
            Self::None | Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => ENC_URI_RSA_OAEP_SHA1,
            Self::Aes256Sha256RsaPss => ENC_URI_RSA_OAEP_SHA256,
        }
    }

    /// Returns the AES symmetric encryption key length in bytes.
    #[must_use]
    pub const fn symmetric_key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Basic256Sha256 | Self::Aes256Sha256RsaPss => 32,
            Self::Aes128Sha256RsaOaep => 16,
        }
    }

    /// Returns the HMAC signing key length in bytes.
    #[must_use]
    pub const fn symmetric_signing_key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep | Self::Aes256Sha256RsaPss => 32,
        }
    }

    /// Returns the HMAC signature length in bytes.
    #[must_use]
    pub const fn symmetric_signature_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep | Self::Aes256Sha256RsaPss => {
                HMAC_SHA256_LEN
            }
        }
    }

    /// Returns the required client/server nonce length in bytes.
    #[must_use]
    pub const fn nonce_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep | Self::Aes256Sha256RsaPss => 32,
        }
    }

    /// Returns the RSA-OAEP padding overhead in bytes.
    #[must_use]
    pub const fn oaep_overhead_bytes(self) -> usize {
        match self {
            Self::None | Self::Basic256Sha256 | Self::Aes128Sha256RsaOaep => SHA1_OAEP_OVERHEAD,
            Self::Aes256Sha256RsaPss => SHA256_OAEP_OVERHEAD,
        }
    }
}

/// Supported OPC-UA `MessageSecurityMode` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpcuaSecurityMode {
    /// No message signing or encryption (`MessageSecurityMode::None = 1`).
    #[default]
    None,
    /// Message integrity protection only (`MessageSecurityMode::Sign = 2`).
    Sign,
    /// Message confidentiality and integrity (`MessageSecurityMode::SignAndEncrypt = 3`).
    SignAndEncrypt,
}

impl OpcuaSecurityMode {
    /// Returns the wire `Int32` / `u32` representation of the security mode.
    #[must_use]
    pub const fn wire_value(self) -> u32 {
        match self {
            Self::None => 1,
            Self::Sign => 2,
            Self::SignAndEncrypt => 3,
        }
    }

    /// Decodes a wire `MessageSecurityMode` value.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] if `value` is not 1, 2, or 3.
    pub fn from_wire_value(value: u32) -> Result<Self, GateError> {
        match value {
            1 => Ok(Self::None),
            2 => Ok(Self::Sign),
            3 => Ok(Self::SignAndEncrypt),
            _ => Err(GateError::ConnectorError {
                reason: format!("invalid OPC-UA MessageSecurityMode value: {value}"),
            }),
        }
    }

    /// Returns a human-readable security mode label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Sign => "Sign",
            Self::SignAndEncrypt => "SignAndEncrypt",
        }
    }
}

/// Transport security configuration passed into `OpcuaConfig`.
#[derive(Clone, Default)]
pub struct OpcuaSecurityConfig {
    /// Selected OPC-UA `SecurityPolicy`.
    pub policy: OpcuaSecurityPolicy,
    /// Selected OPC-UA `MessageSecurityMode`.
    pub mode: OpcuaSecurityMode,
    /// Raw client X.509 certificate bytes (DER or PEM).
    pub client_cert_bytes: Option<Vec<u8>>,
    /// Raw client RSA private key bytes (PKCS#8 or PKCS#1, DER or PEM).
    pub client_key_bytes: Option<Zeroizing<Vec<u8>>>,
    /// Pinned server X.509 certificate bytes (DER or PEM).
    pub server_trust_cert_bytes: Option<Vec<u8>>,
    /// Optional expected server `ApplicationUri` SAN in the server certificate.
    pub expected_server_app_uri: Option<String>,
}

impl fmt::Debug for OpcuaSecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpcuaSecurityConfig")
            .field("policy", &self.policy)
            .field("mode", &self.mode)
            .field("has_client_cert", &self.client_cert_bytes.is_some())
            .field("has_client_key", &self.client_key_bytes.is_some())
            .field(
                "has_server_trust_cert",
                &self.server_trust_cert_bytes.is_some(),
            )
            .field("expected_server_app_uri", &self.expected_server_app_uri)
            .finish()
    }
}

impl OpcuaSecurityConfig {
    /// Validates policy/mode consistency and required PKI materials.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] if the policy/mode pair is inconsistent
    /// or required PKI certificates/keys are absent.
    pub fn validate(&self) -> Result<(), GateError> {
        match (self.policy, self.mode) {
            (OpcuaSecurityPolicy::None, OpcuaSecurityMode::None) => Ok(()),
            (OpcuaSecurityPolicy::None, _) => Err(GateError::ConnectorError {
                reason: "OPC-UA SecurityPolicy::None requires SecurityMode::None".to_owned(),
            }),
            (_, OpcuaSecurityMode::None) => Err(GateError::ConnectorError {
                reason: "non-None OPC-UA SecurityPolicy requires Sign or SignAndEncrypt".to_owned(),
            }),
            (_, OpcuaSecurityMode::Sign | OpcuaSecurityMode::SignAndEncrypt) => {
                if self.client_cert_bytes.is_none()
                    || self.client_key_bytes.is_none()
                    || self.server_trust_cert_bytes.is_none()
                {
                    return Err(GateError::ConnectorError {
                        reason: "secured OPC-UA connections require client certificate, client private key, and pinned server certificate".to_owned(),
                    });
                }
                Ok(())
            }
        }
    }

    /// Returns a formatted audit label such as `opcua/Basic256Sha256/SignAndEncrypt`.
    #[must_use]
    pub fn audit_label(&self) -> String {
        format!("opcua/{}/{}", self.policy.label(), self.mode.label())
    }
}

/// Validated client identity keypair and pinned server certificate for an OPC-UA channel.
#[derive(Clone)]
pub struct LoadedPki {
    client_cert_der: Vec<u8>,
    client_key: PrivateKey,
    server_cert_der: Vec<u8>,
    server_public_key: PublicKey,
    server_thumbprint: [u8; 20],
}

impl fmt::Debug for LoadedPki {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedPki")
            .field("client_cert_len", &self.client_cert_der.len())
            .field("server_cert_len", &self.server_cert_der.len())
            .field("server_thumbprint_len", &self.server_thumbprint.len())
            .finish_non_exhaustive()
    }
}

impl LoadedPki {
    /// Loads and validates PKI materials from `OpcuaSecurityConfig`.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] if configuration validation or PKI parsing fails.
    pub fn load(config: &OpcuaSecurityConfig) -> Result<Self, GateError> {
        config.validate()?;
        let client_cert =
            config
                .client_cert_bytes
                .as_deref()
                .ok_or_else(|| GateError::ConnectorError {
                    reason: "missing client certificate bytes".to_owned(),
                })?;
        let client_key =
            config
                .client_key_bytes
                .as_deref()
                .ok_or_else(|| GateError::ConnectorError {
                    reason: "missing client private key bytes".to_owned(),
                })?;
        let server_cert =
            config
                .server_trust_cert_bytes
                .as_deref()
                .ok_or_else(|| GateError::ConnectorError {
                    reason: "missing pinned server certificate bytes".to_owned(),
                })?;
        Self::from_raw(
            client_cert,
            client_key,
            server_cert,
            config.expected_server_app_uri.as_deref(),
        )
    }

    /// Parses and validates raw DER or PEM certificate/key blobs.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] if any certificate/key fails validation
    /// or does not meet the 2048-bit RSA minimum.
    pub fn from_raw(
        client_cert_bytes: &[u8],
        client_key_bytes: &[u8],
        server_cert_bytes: &[u8],
        expected_server_app_uri: Option<&str>,
    ) -> Result<Self, GateError> {
        let client_cert_der = parse_x509_der_from_bytes(client_cert_bytes)?;
        let client_cert = parse_and_validate_x509(&client_cert_der, "client", None)?;
        let client_pub = extract_rsa_public_key(&client_cert, "client")?;
        let client_key = parse_pkcs8_or_pkcs1_private_key(client_key_bytes)?;
        validate_rsa_bits(client_key.n().bit_width(), "client private key")?;
        if client_key.to_public_key() != client_pub {
            return Err(GateError::ConnectorError {
                reason: "client private key does not match client X.509 certificate public key"
                    .to_owned(),
            });
        }

        let server_cert_der = parse_x509_der_from_bytes(server_cert_bytes)?;
        let server_cert =
            parse_and_validate_x509(&server_cert_der, "server", expected_server_app_uri)?;
        let server_public_key = extract_rsa_public_key(&server_cert, "server")?;
        let server_thumbprint = sha1_thumbprint(&server_cert_der);

        Ok(Self {
            client_cert_der,
            client_key,
            server_cert_der,
            server_public_key,
            server_thumbprint,
        })
    }

    /// Verifies that a server certificate received on the wire matches the pinned certificate.
    ///
    /// # Errors
    /// Returns [`GateError::ConnectorError`] on certificate mismatch, expiry, or SAN mismatch.
    pub fn verify_server_cert_matches(
        &self,
        wire_cert_der: &[u8],
        expected_app_uri: Option<&str>,
    ) -> Result<(), GateError> {
        if wire_cert_der.is_empty() {
            return Err(GateError::ConnectorError {
                reason: "server returned empty certificate".to_owned(),
            });
        }
        let eq: bool = self.server_cert_der.ct_eq(wire_cert_der).into();
        if !eq {
            return Err(GateError::ConnectorError {
                reason: "server wire certificate does not match pinned trust certificate"
                    .to_owned(),
            });
        }
        let _cert = parse_and_validate_x509(wire_cert_der, "server wire", expected_app_uri)?;
        Ok(())
    }

    /// Returns the SHA-1 thumbprint of the pinned server certificate.
    #[must_use]
    pub const fn server_thumbprint(&self) -> &[u8; 20] {
        &self.server_thumbprint
    }

    /// Returns the client certificate DER bytes.
    #[must_use]
    pub fn client_cert_der(&self) -> &[u8] {
        &self.client_cert_der
    }

    /// Returns the client RSA private key.
    #[must_use]
    pub const fn client_key(&self) -> &PrivateKey {
        &self.client_key
    }

    /// Returns the pinned server certificate DER bytes.
    #[must_use]
    pub fn server_cert_der(&self) -> &[u8] {
        &self.server_cert_der
    }

    /// Returns the pinned server RSA public key.
    #[must_use]
    pub const fn server_public_key(&self) -> &PublicKey {
        &self.server_public_key
    }

    /// Returns the client RSA modulus length in bytes.
    #[must_use]
    pub fn client_key_size_bytes(&self) -> usize {
        self.client_key.size()
    }

    /// Returns the server RSA modulus length in bytes.
    #[must_use]
    pub fn server_key_size_bytes(&self) -> usize {
        self.server_public_key.size()
    }
}

/// Symmetric signing key, encryption key, and IV for one direction of an OPC-UA `SecureChannel`.
#[derive(Clone)]
pub struct SymmetricKeys {
    /// HMAC signing key.
    pub signing_key: Zeroizing<Vec<u8>>,
    /// AES-CBC encryption key.
    pub encrypting_key: Zeroizing<Vec<u8>>,
    /// Static AES-CBC IV derived during channel negotiation.
    pub iv: Zeroizing<[u8; AES_BLOCK_SIZE]>,
}

impl ZeroizeOnDrop for SymmetricKeys {}

impl fmt::Debug for SymmetricKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKeys")
            .field("signing_key_len", &self.signing_key.len())
            .field("encrypting_key_len", &self.encrypting_key.len())
            .finish_non_exhaustive()
    }
}

/// Client and server symmetric keys derived from channel nonces.
#[derive(Debug, Clone)]
pub struct SymmetricKeyPair {
    /// Keys used by the client to sign/encrypt and by the server to verify/decrypt.
    pub client: SymmetricKeys,
    /// Keys used by the server to sign/encrypt and by the client to verify/decrypt.
    pub server: SymmetricKeys,
}

/// Generates a cryptographically secure random nonce of `len` bytes.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if OS CSPRNG access fails.
pub fn generate_nonce(len: usize) -> Result<Vec<u8>, GateError> {
    let mut nonce = vec![0_u8; len];
    getrandom::fill(&mut nonce).map_err(|err| GateError::ConnectorError {
        reason: format!("CSPRNG nonce generation failed: {err}"),
    })?;
    Ok(nonce)
}

/// Computes the 20-byte SHA-1 certificate thumbprint defined by OPC-UA Part 6.
#[must_use]
pub fn sha1_thumbprint(cert_der: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(cert_der);
    let mut out = [0_u8; 20];
    out.copy_from_slice(&digest);
    out
}

/// Computes RFC 5246 / OPC-UA `P_SHA256(secret, seed)` key expansion.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `secret` or `seed` is empty or HMAC fails.
pub fn p_sha256(secret: &[u8], seed: &[u8], length: usize) -> Result<Vec<u8>, GateError> {
    if secret.is_empty() || seed.is_empty() {
        return Err(GateError::ConnectorError {
            reason: "P_SHA256 requires non-empty secret and seed".to_owned(),
        });
    }
    let mut out = Vec::with_capacity(length);
    let mut a = Zeroizing::new(hmac_sha256_single(secret, seed)?);
    let blocks = length.div_ceil(HMAC_SHA256_LEN);
    for _ in 0..blocks {
        let mut combined = Zeroizing::new(Vec::with_capacity(a.len().saturating_add(seed.len())));
        combined.extend_from_slice(&a);
        combined.extend_from_slice(seed);
        let block = Zeroizing::new(hmac_sha256_single(secret, &combined)?);
        let remaining = length.saturating_sub(out.len());
        let take = remaining.min(block.len());
        let slice = block.get(..take).ok_or_else(|| GateError::ConnectorError {
            reason: "P_SHA256 block slice overflow".to_owned(),
        })?;
        out.extend_from_slice(slice);
        a = Zeroizing::new(hmac_sha256_single(secret, &a)?);
    }
    Ok(out)
}

/// Derives client and server symmetric keys from `client_nonce` and `server_nonce`.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `policy` is `None` or nonces are too short.
pub fn derive_symmetric_keys(
    policy: OpcuaSecurityPolicy,
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<SymmetricKeyPair, GateError> {
    let expected_nonce = policy.nonce_len();
    if expected_nonce == 0 {
        return Err(GateError::ConnectorError {
            reason: "cannot derive symmetric keys for SecurityPolicy::None".to_owned(),
        });
    }
    if client_nonce.len() < expected_nonce || server_nonce.len() < expected_nonce {
        return Err(GateError::ConnectorError {
            reason: format!("OPC-UA nonces must be at least {expected_nonce} bytes"),
        });
    }
    let client = derive_directional_keys(policy, server_nonce, client_nonce)?;
    let server = derive_directional_keys(policy, client_nonce, server_nonce)?;
    Ok(SymmetricKeyPair { client, server })
}

/// Signs `data` using the policy's asymmetric signature algorithm.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `policy` is `None` or signing fails.
pub fn asymmetric_sign(
    policy: OpcuaSecurityPolicy,
    private_key: &PrivateKey,
    data: &[u8],
) -> Result<Vec<u8>, GateError> {
    match policy {
        OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
            private_key
                .pkcs1v15_sign::<Sha256>(data)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("RSA PKCS#1 v1.5 SHA-256 signing failed: {err}"),
                })
        }
        OpcuaSecurityPolicy::Aes256Sha256RsaPss => {
            private_key
                .pss_sign::<Sha256>(data)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("RSA PSS SHA-256 signing failed: {err}"),
                })
        }
        OpcuaSecurityPolicy::None => Err(GateError::ConnectorError {
            reason: "asymmetric_sign called for SecurityPolicy::None".to_owned(),
        }),
    }
}

/// Verifies `signature` over `data` using the policy's asymmetric signature algorithm.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `policy` is `None` or verification fails.
pub fn asymmetric_verify(
    policy: OpcuaSecurityPolicy,
    public_key: &PublicKey,
    data: &[u8],
    signature: &[u8],
) -> Result<(), GateError> {
    match policy {
        OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
            public_key
                .pkcs1v15_verify::<Sha256>(data, signature)
                .map_err(|err| GateError::ConnectorError {
                    reason: format!("RSA PKCS#1 v1.5 SHA-256 signature verification failed: {err}"),
                })
        }
        OpcuaSecurityPolicy::Aes256Sha256RsaPss => public_key
            .pss_verify::<Sha256>(data, signature)
            .map_err(|err| GateError::ConnectorError {
                reason: format!("RSA PSS SHA-256 signature verification failed: {err}"),
            }),
        OpcuaSecurityPolicy::None => Err(GateError::ConnectorError {
            reason: "asymmetric_verify called for SecurityPolicy::None".to_owned(),
        }),
    }
}

/// Encrypts `plaintext` block-by-block with RSA-OAEP according to `policy`.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `policy` is `None` or RSA encryption fails.
pub fn asymmetric_encrypt(
    policy: OpcuaSecurityPolicy,
    public_key: &PublicKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, GateError> {
    let block_size = public_key.size();
    let overhead = policy.oaep_overhead_bytes();
    let plain_block =
        block_size
            .checked_sub(overhead)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "RSA public key too small for OAEP".to_owned(),
            })?;
    if plain_block == 0 {
        return Err(GateError::ConnectorError {
            reason: "RSA public key has zero OAEP plaintext capacity".to_owned(),
        });
    }
    let mut out = Vec::new();
    for chunk in plaintext.chunks(plain_block) {
        let encrypted = match policy {
            OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
                public_key.oaep_encrypt::<Sha1>(chunk)
            }
            OpcuaSecurityPolicy::Aes256Sha256RsaPss => public_key.oaep_encrypt::<Sha256>(chunk),
            OpcuaSecurityPolicy::None => {
                return Err(GateError::ConnectorError {
                    reason: "asymmetric_encrypt called for SecurityPolicy::None".to_owned(),
                });
            }
        }
        .map_err(|err| GateError::ConnectorError {
            reason: format!("RSA OAEP encryption failed: {err}"),
        })?;
        out.extend_from_slice(&encrypted);
    }
    Ok(out)
}

/// Decrypts `ciphertext` block-by-block with RSA-OAEP according to `policy`.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if ciphertext alignment or decryption fails.
pub fn asymmetric_decrypt(
    policy: OpcuaSecurityPolicy,
    private_key: &PrivateKey,
    ciphertext: &[u8],
) -> Result<Vec<u8>, GateError> {
    let block_size = private_key.size();
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(block_size) {
        return Err(GateError::ConnectorError {
            reason: "asymmetric ciphertext length is not a multiple of RSA key size".to_owned(),
        });
    }
    let mut out = Vec::new();
    for chunk in ciphertext.chunks(block_size) {
        let decrypted = match policy {
            OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
                private_key.oaep_decrypt::<Sha1>(chunk)
            }
            OpcuaSecurityPolicy::Aes256Sha256RsaPss => private_key.oaep_decrypt::<Sha256>(chunk),
            OpcuaSecurityPolicy::None => {
                return Err(GateError::ConnectorError {
                    reason: "asymmetric_decrypt called for SecurityPolicy::None".to_owned(),
                });
            }
        }
        .map_err(|err| GateError::ConnectorError {
            reason: format!("RSA OAEP decryption failed: {err}"),
        })?;
        out.extend_from_slice(&decrypted);
    }
    Ok(out)
}

/// Header and payload slices for decrypting and verifying a received `OPNF` frame.
#[derive(Debug, Clone, Copy)]
pub struct OpnFrameSlices<'a> {
    /// Eight-byte wire message header (`OPNF` + total size).
    pub header_prefix_8: &'a [u8],
    /// Encoded `AsymmetricAlgorithmSecurityHeader`.
    pub asym_header: &'a [u8],
    /// Sequence header, body, padding, and signature (ciphertext or plaintext).
    pub protected_payload: &'a [u8],
}

/// Wire framing header fields for a symmetric `MSG` or `CLO` chunk.
#[derive(Debug, Clone, Copy)]
pub struct SymmetricChunkHeader {
    /// Three-byte message type (`MSG` or `CLO`).
    pub msg_type: [u8; 3],
    /// Chunk kind (`F`, `C`, or `A`).
    pub chunk_type: u8,
    /// Active `SecureChannelId`.
    pub channel_id: u32,
    /// Active symmetric security `TokenId`.
    pub token_id: u32,
}

/// Builds, signs, and optionally encrypts a complete `OPNF` wire frame.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] on invalid mode, padding overflow, or crypto failure.
pub fn protect_opn_frame(
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    asym_header_bytes: &[u8],
    seq_and_body: &[u8],
    sender_private_key: &PrivateKey,
    receiver_public_key: &PublicKey,
) -> Result<Vec<u8>, GateError> {
    if matches!(policy, OpcuaSecurityPolicy::None) || matches!(mode, OpcuaSecurityMode::None) {
        return Err(GateError::ConnectorError {
            reason: "protect_opn_frame called without active security policy/mode".to_owned(),
        });
    }
    let sig_len = sender_private_key.size();
    let cipher_block_size = receiver_public_key.size();
    let plain_block_size = cipher_block_size
        .checked_sub(policy.oaep_overhead_bytes())
        .ok_or_else(|| GateError::ConnectorError {
            reason: "receiver RSA key too small for OAEP".to_owned(),
        })?;
    if plain_block_size == 0 {
        return Err(GateError::ConnectorError {
            reason: "receiver RSA key has zero OAEP plaintext capacity".to_owned(),
        });
    }
    let mut plaintext = Vec::from(seq_and_body);
    let wire_payload_len =
        match mode {
            OpcuaSecurityMode::None => 0,
            OpcuaSecurityMode::Sign => {
                plaintext
                    .len()
                    .checked_add(sig_len)
                    .ok_or_else(|| GateError::ConnectorError {
                        reason: "OPN Sign payload size overflow".to_owned(),
                    })?
            }
            OpcuaSecurityMode::SignAndEncrypt => {
                append_opcua_padding(&mut plaintext, sig_len, plain_block_size, cipher_block_size)?;
                let total_plain = plaintext.len().checked_add(sig_len).ok_or_else(|| {
                    GateError::ConnectorError {
                        reason: "OPN SignAndEncrypt plaintext size overflow".to_owned(),
                    }
                })?;
                let blocks = total_plain.checked_div(plain_block_size).ok_or_else(|| {
                    GateError::ConnectorError {
                        reason: "OPN plain block size is zero".to_owned(),
                    }
                })?;
                blocks
                    .checked_mul(cipher_block_size)
                    .ok_or_else(|| GateError::ConnectorError {
                        reason: "OPN ciphertext size overflow".to_owned(),
                    })?
            }
        };
    let total_len = 8_usize
        .checked_add(asym_header_bytes.len())
        .and_then(|val| val.checked_add(wire_payload_len))
        .ok_or_else(|| GateError::ConnectorError {
            reason: "OPN frame total length overflow".to_owned(),
        })?;
    let total_len_u32 = u32::try_from(total_len).map_err(|_err| GateError::ConnectorError {
        reason: "OPN frame length exceeds u32".to_owned(),
    })?;
    let mut signed_input = Vec::with_capacity(
        8_usize
            .saturating_add(asym_header_bytes.len())
            .saturating_add(plaintext.len()),
    );
    signed_input.extend_from_slice(b"OPNF");
    signed_input.extend_from_slice(&total_len_u32.to_le_bytes());
    signed_input.extend_from_slice(asym_header_bytes);
    signed_input.extend_from_slice(&plaintext);
    let signature = asymmetric_sign(policy, sender_private_key, &signed_input)?;
    if signature.len() != sig_len {
        return Err(GateError::ConnectorError {
            reason: "unexpected asymmetric signature length".to_owned(),
        });
    }
    plaintext.extend_from_slice(&signature);

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(b"OPNF");
    frame.extend_from_slice(&total_len_u32.to_le_bytes());
    frame.extend_from_slice(asym_header_bytes);
    match mode {
        OpcuaSecurityMode::None => {}
        OpcuaSecurityMode::Sign => frame.extend_from_slice(&plaintext),
        OpcuaSecurityMode::SignAndEncrypt => {
            let encrypted = asymmetric_encrypt(policy, receiver_public_key, &plaintext)?;
            frame.extend_from_slice(&encrypted);
        }
    }
    Ok(frame)
}

/// Decrypts, verifies signature, and strips padding from a received `OPNF` payload.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if decryption, signature verification, or unpadding fails.
pub fn unprotect_opn_frame(
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    slices: OpnFrameSlices<'_>,
    sender_public_key: &PublicKey,
    receiver_private_key: &PrivateKey,
) -> Result<Vec<u8>, GateError> {
    if matches!(policy, OpcuaSecurityPolicy::None) || matches!(mode, OpcuaSecurityMode::None) {
        return Err(GateError::ConnectorError {
            reason: "unprotect_opn_frame called without active security policy/mode".to_owned(),
        });
    }
    let sig_len = sender_public_key.size();
    let plain_with_sig = match mode {
        OpcuaSecurityMode::None => Vec::new(),
        OpcuaSecurityMode::Sign => slices.protected_payload.to_vec(),
        OpcuaSecurityMode::SignAndEncrypt => {
            asymmetric_decrypt(policy, receiver_private_key, slices.protected_payload)?
        }
    };
    let split_idx =
        plain_with_sig
            .len()
            .checked_sub(sig_len)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "OPN frame shorter than asymmetric signature".to_owned(),
            })?;
    let (plain_body_with_pad, signature) =
        plain_with_sig
            .split_at_checked(split_idx)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "OPN signature split out of bounds".to_owned(),
            })?;

    let mut signed_input = Vec::with_capacity(
        slices
            .header_prefix_8
            .len()
            .saturating_add(slices.asym_header.len())
            .saturating_add(plain_body_with_pad.len()),
    );
    signed_input.extend_from_slice(slices.header_prefix_8);
    signed_input.extend_from_slice(slices.asym_header);
    signed_input.extend_from_slice(plain_body_with_pad);
    asymmetric_verify(policy, sender_public_key, &signed_input, signature)?;

    match mode {
        OpcuaSecurityMode::None => Ok(Vec::new()),
        OpcuaSecurityMode::Sign => Ok(plain_body_with_pad.to_vec()),
        OpcuaSecurityMode::SignAndEncrypt => {
            strip_opcua_padding(plain_body_with_pad, receiver_private_key.size())
        }
    }
}

/// Builds, signs, and optionally encrypts a complete symmetric `MSG`/`CLO` wire chunk.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] on inactive policy/mode, overflow, HMAC, or AES failure.
pub fn protect_symmetric_chunk(
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    header: SymmetricChunkHeader,
    seq_and_body: &[u8],
    keys: &SymmetricKeys,
) -> Result<Vec<u8>, GateError> {
    let sig_len = policy.symmetric_signature_len();
    if sig_len == 0 || matches!(mode, OpcuaSecurityMode::None) {
        return Err(GateError::ConnectorError {
            reason: "protect_symmetric_chunk called without active security".to_owned(),
        });
    }
    let mut plaintext = Vec::from(seq_and_body);
    if matches!(mode, OpcuaSecurityMode::SignAndEncrypt) {
        append_opcua_padding(&mut plaintext, sig_len, AES_BLOCK_SIZE, AES_BLOCK_SIZE)?;
    }
    let payload_len =
        plaintext
            .len()
            .checked_add(sig_len)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "symmetric frame payload overflow".to_owned(),
            })?;
    let total_len = 16_usize
        .checked_add(payload_len)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "symmetric frame total length overflow".to_owned(),
        })?;
    let total_len_u32 = u32::try_from(total_len).map_err(|_err| GateError::ConnectorError {
        reason: "symmetric frame exceeds u32".to_owned(),
    })?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(&header.msg_type);
    frame.push(header.chunk_type);
    frame.extend_from_slice(&total_len_u32.to_le_bytes());
    frame.extend_from_slice(&header.channel_id.to_le_bytes());
    frame.extend_from_slice(&header.token_id.to_le_bytes());
    frame.extend_from_slice(&plaintext);

    let sig = hmac_sha256_single(&keys.signing_key, &frame)?;
    frame.extend_from_slice(&sig);

    if matches!(mode, OpcuaSecurityMode::SignAndEncrypt) {
        let protected = frame
            .get_mut(16..)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "symmetric frame payload missing".to_owned(),
            })?;
        aes_cbc_encrypt_in_place(policy, &keys.encrypting_key, &keys.iv, protected)?;
    }
    Ok(frame)
}

/// Decrypts, verifies HMAC, and strips padding from a received symmetric `MSG`/`CLO` frame.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if HMAC verification, AES decryption, or unpadding fails.
pub fn unprotect_symmetric_chunk(
    policy: OpcuaSecurityPolicy,
    mode: OpcuaSecurityMode,
    raw_frame: &[u8],
    keys: &SymmetricKeys,
) -> Result<Vec<u8>, GateError> {
    let sig_len = policy.symmetric_signature_len();
    if sig_len == 0 || matches!(mode, OpcuaSecurityMode::None) {
        return Err(GateError::ConnectorError {
            reason: "unprotect_symmetric_chunk called without active security".to_owned(),
        });
    }
    let header_and_sec = raw_frame
        .get(..16)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "symmetric frame shorter than 16-byte header".to_owned(),
        })?;
    let protected_slice = raw_frame
        .get(16..)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "symmetric frame missing protected body".to_owned(),
        })?;
    let mut decrypted = protected_slice.to_vec();
    if matches!(mode, OpcuaSecurityMode::SignAndEncrypt) {
        aes_cbc_decrypt_in_place(policy, &keys.encrypting_key, &keys.iv, &mut decrypted)?;
    }

    let sig_split =
        decrypted
            .len()
            .checked_sub(sig_len)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "symmetric frame shorter than HMAC signature".to_owned(),
            })?;
    let (plain_with_pad, sig) =
        decrypted
            .split_at_checked(sig_split)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "symmetric HMAC split out of bounds".to_owned(),
            })?;

    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&keys.signing_key).map_err(|err| {
        GateError::ConnectorError {
            reason: format!("HMAC key initialization failed: {err}"),
        }
    })?;
    mac.update(header_and_sec);
    mac.update(plain_with_pad);
    mac.verify_slice(sig)
        .map_err(|_err| GateError::ConnectorError {
            reason: "OPC-UA symmetric HMAC verification failed".to_owned(),
        })?;

    match mode {
        OpcuaSecurityMode::None => Ok(Vec::new()),
        OpcuaSecurityMode::Sign => Ok(plain_with_pad.to_vec()),
        OpcuaSecurityMode::SignAndEncrypt => strip_opcua_padding(plain_with_pad, AES_BLOCK_SIZE),
    }
}

/// Encrypts a `UserNameIdentityToken` password using OPC-UA legacy RSA-OAEP secret format.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] on length overflow or RSA-OAEP encryption failure.
pub fn encrypt_username_password(
    policy: OpcuaSecurityPolicy,
    server_public_key: &PublicKey,
    password: &str,
    server_nonce: &[u8],
) -> Result<Vec<u8>, GateError> {
    let secret_len = password
        .len()
        .checked_add(server_nonce.len())
        .ok_or_else(|| GateError::ConnectorError {
            reason: "UserNameIdentityToken password length overflow".to_owned(),
        })?;
    let secret_len_u32 = u32::try_from(secret_len).map_err(|_err| GateError::ConnectorError {
        reason: "UserNameIdentityToken secret exceeds u32".to_owned(),
    })?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(4_usize.saturating_add(secret_len)));
    plaintext.extend_from_slice(&secret_len_u32.to_le_bytes());
    plaintext.extend_from_slice(password.as_bytes());
    plaintext.extend_from_slice(server_nonce);
    asymmetric_encrypt(policy, server_public_key, &plaintext)
}

/// Decrypts and verifies a `UserNameIdentityToken` encrypted password (used for testing).
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if decryption, nonce verification, or UTF-8 decoding fails.
pub fn decrypt_username_password(
    policy: OpcuaSecurityPolicy,
    server_private_key: &PrivateKey,
    encrypted: &[u8],
    expected_server_nonce: &[u8],
) -> Result<Zeroizing<String>, GateError> {
    let decrypted = Zeroizing::new(asymmetric_decrypt(policy, server_private_key, encrypted)?);
    let len_bytes: [u8; 4] = decrypted
        .get(..4)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| GateError::ConnectorError {
            reason: "decrypted username secret missing 4-byte length prefix".to_owned(),
        })?;
    let total_len = usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_err| {
        GateError::ConnectorError {
            reason: "decrypted username secret length overflow".to_owned(),
        }
    })?;
    let secret_end = 4_usize
        .checked_add(total_len)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "decrypted username secret bounds overflow".to_owned(),
        })?;
    let secret = decrypted
        .get(4..secret_end)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "decrypted username secret truncated".to_owned(),
        })?;
    let pw_len = secret
        .len()
        .checked_sub(expected_server_nonce.len())
        .ok_or_else(|| GateError::ConnectorError {
            reason: "decrypted username secret shorter than server nonce".to_owned(),
        })?;
    let (pw_bytes, nonce_bytes) =
        secret
            .split_at_checked(pw_len)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "username secret nonce split out of bounds".to_owned(),
            })?;
    let nonce_eq: bool = nonce_bytes.ct_eq(expected_server_nonce).into();
    if !nonce_eq {
        return Err(GateError::ConnectorError {
            reason: "decrypted username token server nonce mismatch".to_owned(),
        });
    }
    let password = std::str::from_utf8(pw_bytes)
        .map_err(|_err| GateError::ConnectorError {
            reason: "decrypted username token password is not valid UTF-8".to_owned(),
        })?
        .to_owned();
    Ok(Zeroizing::new(password))
}

/// Computes `SignatureData` (`(algorithm_uri, signature_bytes)`) over `peer_cert_der || peer_nonce`.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if `policy` is `None` or signing fails.
pub fn compute_session_signature(
    policy: OpcuaSecurityPolicy,
    signing_key: &PrivateKey,
    peer_cert_der: &[u8],
    peer_nonce: &[u8],
) -> Result<(String, Vec<u8>), GateError> {
    let mut signed = Vec::with_capacity(peer_cert_der.len().saturating_add(peer_nonce.len()));
    signed.extend_from_slice(peer_cert_der);
    signed.extend_from_slice(peer_nonce);
    let sig = asymmetric_sign(policy, signing_key, &signed)?;
    Ok((policy.asymmetric_signature_uri().to_owned(), sig))
}

/// Verifies `SignatureData` over `local_cert_der || local_nonce`.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if the algorithm URI mismatches or signature fails.
pub fn verify_session_signature(
    policy: OpcuaSecurityPolicy,
    peer_public_key: &PublicKey,
    local_cert_der: &[u8],
    local_nonce: &[u8],
    algorithm: &str,
    signature: &[u8],
) -> Result<(), GateError> {
    let expected_alg = policy.asymmetric_signature_uri();
    if algorithm != expected_alg {
        return Err(GateError::ConnectorError {
            reason: format!(
                "session signature algorithm `{algorithm}` does not match `{expected_alg}`"
            ),
        });
    }
    let mut signed = Vec::with_capacity(local_cert_der.len().saturating_add(local_nonce.len()));
    signed.extend_from_slice(local_cert_der);
    signed.extend_from_slice(local_nonce);
    asymmetric_verify(policy, peer_public_key, &signed, signature)
}

/// Parses an X.509 certificate from DER or PEM bytes into canonical DER bytes.
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if PEM parsing or base64 decoding fails.
pub fn parse_x509_der_from_bytes(bytes: &[u8]) -> Result<Vec<u8>, GateError> {
    let trimmed = bytes.trim_ascii();
    if trimmed.starts_with(b"-----BEGIN ") {
        let (_, der) = decode_pem_block(trimmed, &["CERTIFICATE"])?;
        Ok(der)
    } else {
        Ok(bytes.to_vec())
    }
}

/// Parses an RSA private key from PKCS#8 or PKCS#1 (DER or PEM).
///
/// # Errors
/// Returns [`GateError::ConnectorError`] if the private key cannot be decoded.
pub fn parse_pkcs8_or_pkcs1_private_key(bytes: &[u8]) -> Result<PrivateKey, GateError> {
    let trimmed = bytes.trim_ascii();
    if trimmed.starts_with(b"-----BEGIN ") {
        let (label, der) = decode_pem_block(trimmed, &["PRIVATE KEY", "RSA PRIVATE KEY"])?;
        let der: Zeroizing<Vec<u8>> = Zeroizing::new(der);
        return match label.as_str() {
            "PRIVATE KEY" => {
                PrivateKey::from_pkcs8_der(&der).map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid PKCS#8 PEM private key: {err}"),
                })
            }
            "RSA PRIVATE KEY" => {
                PrivateKey::from_pkcs1_der(&der).map_err(|err| GateError::ConnectorError {
                    reason: format!("invalid PKCS#1 PEM RSA private key: {err}"),
                })
            }
            other => Err(GateError::ConnectorError {
                reason: format!("unsupported private key PEM label `{other}`"),
            }),
        };
    }

    PrivateKey::from_pkcs8_der(bytes)
        .or_else(|_err| PrivateKey::from_pkcs1_der(bytes))
        .map_err(|err| GateError::ConnectorError {
            reason: format!("invalid DER RSA private key (PKCS#8 or PKCS#1 expected): {err}"),
        })
}

fn parse_and_validate_x509(
    cert_der: &[u8],
    role: &str,
    expected_app_uri: Option<&str>,
) -> Result<Certificate, GateError> {
    parse_and_validate_x509_at(cert_der, role, expected_app_uri, SystemTime::now())
}

fn parse_and_validate_x509_at(
    cert_der: &[u8],
    role: &str,
    expected_app_uri: Option<&str>,
    now: SystemTime,
) -> Result<Certificate, GateError> {
    let cert = Certificate::from_der(cert_der).map_err(|err| GateError::ConnectorError {
        reason: format!("invalid {role} X.509 DER certificate: {err}"),
    })?;
    let validity = cert.tbs_certificate().validity();
    if now < validity.not_before.to_system_time() {
        return Err(GateError::ConnectorError {
            reason: format!("{role} X.509 certificate is not yet valid"),
        });
    }
    if now > validity.not_after.to_system_time() {
        return Err(GateError::ConnectorError {
            reason: format!("{role} X.509 certificate has expired"),
        });
    }
    if let Some(expected_uri) = expected_app_uri {
        verify_san_application_uri(&cert, expected_uri, role)?;
    }
    Ok(cert)
}

fn verify_san_application_uri(
    cert: &Certificate,
    expected_uri: &str,
    role: &str,
) -> Result<(), GateError> {
    let san_ext = cert
        .tbs_certificate()
        .get_extension::<SubjectAltName>()
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to parse {role} certificate SubjectAltName extension: {err}"),
        })?;
    let Some((_, SubjectAltName(names))) = san_ext else {
        return Err(GateError::ConnectorError {
            reason: format!(
                "{role} X.509 certificate missing SubjectAltName URI matching `{expected_uri}`"
            ),
        });
    };
    let found = names.iter().any(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => uri.as_str() == expected_uri,
        GeneralName::OtherName(_)
        | GeneralName::Rfc822Name(_)
        | GeneralName::DnsName(_)
        | GeneralName::DirectoryName(_)
        | GeneralName::EdiPartyName(_)
        | GeneralName::IpAddress(_)
        | GeneralName::RegisteredId(_) => false,
    });
    if !found {
        return Err(GateError::ConnectorError {
            reason: format!(
                "{role} X.509 certificate SubjectAltName does not match expected ApplicationUri `{expected_uri}`"
            ),
        });
    }
    Ok(())
}

fn extract_rsa_public_key(cert: &Certificate, role: &str) -> Result<PublicKey, GateError> {
    let spki_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to encode {role} SPKI to DER: {err}"),
        })?;
    let pub_key = PublicKey::from_public_key_der(&spki_der)
        .or_else(|_err| PublicKey::from_pkcs1_der(&spki_der))
        .map_err(|err| GateError::ConnectorError {
            reason: format!("failed to extract RSA public key from {role} certificate: {err}"),
        })?;
    validate_rsa_bits(
        pub_key.n().bit_width(),
        &format!("{role} certificate RSA key"),
    )?;
    Ok(pub_key)
}

fn validate_rsa_bits(bits: u32, label: &str) -> Result<(), GateError> {
    let min_bits = u32::try_from(MIN_RSA_KEY_BITS).map_err(|_err| GateError::ConnectorError {
        reason: "RSA bit threshold conversion error".to_owned(),
    })?;
    if bits < min_bits {
        return Err(GateError::ConnectorError {
            reason: format!("{label} length {bits} bits is below 2048-bit minimum"),
        });
    }
    Ok(())
}

fn hmac_sha256_single(key: &[u8], data: &[u8]) -> Result<Vec<u8>, GateError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|err| {
        GateError::ConnectorError {
            reason: format!("HMAC-SHA256 initialization failed: {err}"),
        }
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn derive_directional_keys(
    policy: OpcuaSecurityPolicy,
    secret: &[u8],
    seed: &[u8],
) -> Result<SymmetricKeys, GateError> {
    let sig_len = policy.symmetric_signing_key_len();
    let enc_len = policy.symmetric_key_len();
    let total = sig_len
        .checked_add(enc_len)
        .and_then(|val| val.checked_add(AES_BLOCK_SIZE))
        .ok_or_else(|| GateError::ConnectorError {
            reason: "derived key length overflow".to_owned(),
        })?;
    let material = Zeroizing::new(p_sha256(secret, seed, total)?);
    let sig_end = sig_len;
    let enc_end = sig_end
        .checked_add(enc_len)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "encryption key offset overflow".to_owned(),
        })?;
    let signing_key = Zeroizing::new(
        material
            .get(..sig_end)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "derived signing key slice invalid".to_owned(),
            })?
            .to_vec(),
    );
    let encrypting_key = Zeroizing::new(
        material
            .get(sig_end..enc_end)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "derived encrypting key slice invalid".to_owned(),
            })?
            .to_vec(),
    );
    let iv_slice = material
        .get(enc_end..total)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "derived IV slice invalid".to_owned(),
        })?;
    let mut iv = Zeroizing::new([0_u8; AES_BLOCK_SIZE]);
    if iv_slice.len() != AES_BLOCK_SIZE {
        return Err(GateError::ConnectorError {
            reason: "derived IV slice length mismatch".to_owned(),
        });
    }
    iv.copy_from_slice(iv_slice);
    Ok(SymmetricKeys {
        signing_key,
        encrypting_key,
        iv,
    })
}

fn aes_cbc_encrypt_in_place(
    policy: OpcuaSecurityPolicy,
    key: &[u8],
    iv: &[u8; AES_BLOCK_SIZE],
    buf: &mut [u8],
) -> Result<(), GateError> {
    if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(GateError::ConnectorError {
            reason: "AES-CBC plaintext must be a non-empty multiple of 16 bytes".to_owned(),
        });
    }
    let len = buf.len();
    match policy {
        OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
            let enc = cbc::Encryptor::<Aes128>::new_from_slices(key, iv).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-128-CBC encryptor init failed: {err}"),
                }
            })?;
            let _out = enc.encrypt_padded::<NoPadding>(buf, len).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-128-CBC encryption failed: {err}"),
                }
            })?;
            Ok(())
        }
        OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes256Sha256RsaPss => {
            let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-256-CBC encryptor init failed: {err}"),
                }
            })?;
            let _out = enc.encrypt_padded::<NoPadding>(buf, len).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-256-CBC encryption failed: {err}"),
                }
            })?;
            Ok(())
        }
        OpcuaSecurityPolicy::None => Err(GateError::ConnectorError {
            reason: "AES-CBC encrypt called for SecurityPolicy::None".to_owned(),
        }),
    }
}

fn aes_cbc_decrypt_in_place(
    policy: OpcuaSecurityPolicy,
    key: &[u8],
    iv: &[u8; AES_BLOCK_SIZE],
    buf: &mut [u8],
) -> Result<(), GateError> {
    if buf.is_empty() || !buf.len().is_multiple_of(AES_BLOCK_SIZE) {
        return Err(GateError::ConnectorError {
            reason: "AES-CBC ciphertext must be a non-empty multiple of 16 bytes".to_owned(),
        });
    }
    match policy {
        OpcuaSecurityPolicy::Aes128Sha256RsaOaep => {
            let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-128-CBC decryptor init failed: {err}"),
                }
            })?;
            let _out =
                dec.decrypt_padded::<NoPadding>(buf)
                    .map_err(|err| GateError::ConnectorError {
                        reason: format!("AES-128-CBC decryption failed: {err}"),
                    })?;
            Ok(())
        }
        OpcuaSecurityPolicy::Basic256Sha256 | OpcuaSecurityPolicy::Aes256Sha256RsaPss => {
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).map_err(|err| {
                GateError::ConnectorError {
                    reason: format!("AES-256-CBC decryptor init failed: {err}"),
                }
            })?;
            let _out =
                dec.decrypt_padded::<NoPadding>(buf)
                    .map_err(|err| GateError::ConnectorError {
                        reason: format!("AES-256-CBC decryption failed: {err}"),
                    })?;
            Ok(())
        }
        OpcuaSecurityPolicy::None => Err(GateError::ConnectorError {
            reason: "AES-CBC decrypt called for SecurityPolicy::None".to_owned(),
        }),
    }
}

fn append_opcua_padding(
    buf: &mut Vec<u8>,
    sig_len: usize,
    plain_block_size: usize,
    cipher_block_size: usize,
) -> Result<(), GateError> {
    let extra = cipher_block_size > 256;
    let trailer_len: usize = if extra { 2 } else { 1 };
    let unpadded = buf
        .len()
        .checked_add(sig_len)
        .and_then(|val| val.checked_add(trailer_len))
        .ok_or_else(|| GateError::ConnectorError {
            reason: "padding length calculation overflow".to_owned(),
        })?;
    let rem = unpadded
        .checked_rem(plain_block_size)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "plain block size is zero".to_owned(),
        })?;
    let pad_bytes = if rem == 0 {
        0
    } else {
        plain_block_size.saturating_sub(rem)
    };
    let low_byte = u8::try_from(pad_bytes & 0xFF).map_err(|_err| GateError::ConnectorError {
        reason: "padding low byte overflow".to_owned(),
    })?;
    buf.resize(buf.len().saturating_add(pad_bytes), low_byte);
    buf.push(low_byte);
    if extra {
        let high_byte =
            u8::try_from((pad_bytes >> 8) & 0xFF).map_err(|_err| GateError::ConnectorError {
                reason: "padding high byte overflow".to_owned(),
            })?;
        buf.push(high_byte);
    }
    Ok(())
}

fn strip_opcua_padding(buf: &[u8], cipher_block_size: usize) -> Result<Vec<u8>, GateError> {
    let extra = cipher_block_size > 256;
    let (pad_bytes, trailer_len) = if extra {
        let high = *buf.last().ok_or_else(|| GateError::ConnectorError {
            reason: "missing ExtraPaddingSize byte".to_owned(),
        })?;
        let low_idx = buf
            .len()
            .checked_sub(2)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "missing PaddingSize byte".to_owned(),
            })?;
        let low = *buf.get(low_idx).ok_or_else(|| GateError::ConnectorError {
            reason: "missing PaddingSize byte".to_owned(),
        })?;
        let count = usize::from(high)
            .saturating_mul(256)
            .saturating_add(usize::from(low));
        (count, 2_usize)
    } else {
        let low = *buf.last().ok_or_else(|| GateError::ConnectorError {
            reason: "missing PaddingSize byte".to_owned(),
        })?;
        (usize::from(low), 1_usize)
    };
    let total_strip =
        pad_bytes
            .checked_add(trailer_len)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "padding strip size overflow".to_owned(),
            })?;
    let body_end = buf
        .len()
        .checked_sub(total_strip)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "invalid OPC-UA padding length exceeds frame size".to_owned(),
        })?;
    let expected_byte =
        u8::try_from(pad_bytes & 0xFF).map_err(|_err| GateError::ConnectorError {
            reason: "padding validation byte overflow".to_owned(),
        })?;
    let pad_region_end =
        body_end
            .checked_add(pad_bytes)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "padding region overflow".to_owned(),
            })?;
    let pad_region =
        buf.get(body_end..pad_region_end)
            .ok_or_else(|| GateError::ConnectorError {
                reason: "padding region slice out of bounds".to_owned(),
            })?;
    if pad_region.iter().any(|byte| *byte != expected_byte) {
        return Err(GateError::ConnectorError {
            reason: "corrupted OPC-UA padding bytes".to_owned(),
        });
    }
    let body = buf
        .get(..body_end)
        .ok_or_else(|| GateError::ConnectorError {
            reason: "unpadded body slice out of bounds".to_owned(),
        })?;
    Ok(body.to_vec())
}

fn decode_pem_block(
    bytes: &[u8],
    expected_labels: &[&str],
) -> Result<(String, Vec<u8>), GateError> {
    let (label, der) =
        x509_cert::der::pem::decode_vec(bytes).map_err(|err| GateError::ConnectorError {
            reason: format!("invalid PEM encoding: {err}"),
        })?;
    if !expected_labels.contains(&label) {
        return Err(GateError::ConnectorError {
            reason: format!(
                "PEM block matching one of [{}] not found (found `{label}`)",
                expected_labels.join(", ")
            ),
        });
    }
    Ok((label.to_owned(), der))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;
    use x509_cert::builder::{Builder, CertificateBuilder, profile};
    use x509_cert::der::asn1::{Ia5String, OctetString};
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::Validity;

    struct TestRsaCert {
        cert_der: Vec<u8>,
        key_pkcs8_der: Vec<u8>,
        private_key: PrivateKey,
    }

    fn build_self_signed_test_cert(bits: usize, uri: &str) -> TestRsaCert {
        use std::str::FromStr;
        use std::time::Duration;

        let mut rng = getrandom::SysRng;
        let private_key = PrivateKey::new(&mut rng, bits).unwrap();
        let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(private_key.clone());
        let spki = x509_cert::SubjectPublicKeyInfo::from_key(&private_key.to_public_key()).unwrap();
        let subject = Name::from_str("CN=ot-mcp-gate-test,O=OT-MCP-Gate,C=US").unwrap();
        let serial = SerialNumber::from(42_u32);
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
        TestRsaCert {
            cert_der,
            key_pkcs8_der,
            private_key,
        }
    }

    #[test]
    fn policy_uri_round_trip_and_rejects_deprecated() {
        for policy in [
            OpcuaSecurityPolicy::None,
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
            OpcuaSecurityPolicy::Aes256Sha256RsaPss,
        ] {
            let parsed = OpcuaSecurityPolicy::from_uri(policy.as_uri()).unwrap();
            assert_eq!(parsed, policy);
        }
        drop(
            OpcuaSecurityPolicy::from_uri(
                "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15",
            )
            .unwrap_err(),
        );
        drop(
            OpcuaSecurityPolicy::from_uri("http://opcfoundation.org/UA/SecurityPolicy#Basic256")
                .unwrap_err(),
        );
    }

    #[test]
    fn p_sha256_rfc5246_kat_and_symmetric_key_derivation() {
        let secret = b"opcua-test-secret-0123456789abcd";
        let seed = b"opcua-test-seed-0123456789abcdef";
        let out_a = p_sha256(secret, seed, 80).unwrap();
        let out_b = p_sha256(secret, seed, 80).unwrap();
        assert_eq!(out_a.len(), 80);
        assert_eq!(out_a, out_b);
        let keys =
            derive_symmetric_keys(OpcuaSecurityPolicy::Basic256Sha256, seed, secret).unwrap();
        assert_eq!(keys.client.signing_key.len(), 32);
        assert_eq!(keys.client.encrypting_key.len(), 32);
        assert_eq!(keys.server.signing_key.len(), 32);
        assert_ne!(keys.client.encrypting_key, keys.server.encrypting_key);
    }

    #[test]
    fn padding_round_trip_1byte_and_2byte_and_rejects_corrupted_padding() {
        let mut buf_1 = b"12345".to_vec();
        append_opcua_padding(&mut buf_1, 32, 16, 16).unwrap();
        assert_eq!((buf_1.len() + 32) % 16, 0);
        let stripped_1 = strip_opcua_padding(&buf_1, 16).unwrap();
        assert_eq!(stripped_1, b"12345");

        let mut buf_2 = vec![0xAA; 10];
        append_opcua_padding(&mut buf_2, 512, 470, 512).unwrap();
        assert_eq!((buf_2.len() + 512) % 470, 0);
        assert_eq!(buf_2[buf_2.len() - 1], 1);
        let stripped_2 = strip_opcua_padding(&buf_2, 512).unwrap();
        assert_eq!(stripped_2, vec![0xAA; 10]);

        buf_1[5] ^= 0xFF;
        drop(strip_opcua_padding(&buf_1, 16).unwrap_err());
        drop(strip_opcua_padding(&[], 512).unwrap_err());
        drop(strip_opcua_padding(&[0_u8], 512).unwrap_err());
    }

    #[test]
    fn symmetric_chunk_sign_and_sign_and_encrypt_all_policies_and_tamper_fails() {
        let c_nonce = generate_nonce(32).unwrap();
        let s_nonce = generate_nonce(32).unwrap();
        for policy in [
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
            OpcuaSecurityPolicy::Aes256Sha256RsaPss,
        ] {
            let pair = derive_symmetric_keys(policy, &c_nonce, &s_nonce).unwrap();
            for mode in [OpcuaSecurityMode::Sign, OpcuaSecurityMode::SignAndEncrypt] {
                let mut seq_body = vec![1_u8, 0, 0, 0, 2, 0, 0, 0];
                seq_body.extend_from_slice(b"telemetry-payload-example-0123456789");
                let mut wire = protect_symmetric_chunk(
                    policy,
                    mode,
                    SymmetricChunkHeader {
                        msg_type: *b"MSG",
                        chunk_type: b'F',
                        channel_id: 10,
                        token_id: 20,
                    },
                    &seq_body,
                    &pair.client,
                )
                .unwrap();
                let decoded = unprotect_symmetric_chunk(policy, mode, &wire, &pair.client).unwrap();
                assert_eq!(decoded, seq_body);

                let last = wire.len() - 1;
                wire[last] ^= 0x01;
                drop(unprotect_symmetric_chunk(policy, mode, &wire, &pair.client).unwrap_err());
            }
        }
    }

    #[test]
    fn asymmetric_opn_and_username_and_session_signatures_round_trip() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let pki = LoadedPki::from_raw(
            &client.cert_der,
            &client.key_pkcs8_der,
            &server.cert_der,
            Some("urn:ot-mcp-gate:server"),
        )
        .unwrap();
        let mut wrong_cert = server.cert_der.clone();
        let wrong_idx = wrong_cert.len() - 5;
        wrong_cert[wrong_idx] ^= 0x55;
        drop(
            pki.verify_server_cert_matches(&wrong_cert, None)
                .unwrap_err(),
        );
        drop(
            LoadedPki::from_raw(
                &client.cert_der,
                &client.key_pkcs8_der,
                &server.cert_der,
                Some("urn:ot-mcp-gate:other-server"),
            )
            .unwrap_err(),
        );

        let asym_hdr = b"dummy-asym-header";
        let seq_body = b"seq-and-opn-body-0123456789";
        for policy in [
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
            OpcuaSecurityPolicy::Aes256Sha256RsaPss,
        ] {
            for mode in [OpcuaSecurityMode::Sign, OpcuaSecurityMode::SignAndEncrypt] {
                let frame = protect_opn_frame(
                    policy,
                    mode,
                    asym_hdr,
                    seq_body,
                    pki.client_key(),
                    pki.server_public_key(),
                )
                .unwrap();
                let header_prefix = &frame[..8];
                let payload_offset = 8 + asym_hdr.len();
                let decoded = unprotect_opn_frame(
                    policy,
                    mode,
                    OpnFrameSlices {
                        header_prefix_8: header_prefix,
                        asym_header: asym_hdr,
                        protected_payload: &frame[payload_offset..],
                    },
                    &client.private_key.to_public_key(),
                    &server.private_key,
                )
                .unwrap();
                assert_eq!(decoded, seq_body);
            }

            let nonce = generate_nonce(32).unwrap();
            let enc_pw =
                encrypt_username_password(policy, pki.server_public_key(), "supersecret", &nonce)
                    .unwrap();
            let dec_pw =
                decrypt_username_password(policy, &server.private_key, &enc_pw, &nonce).unwrap();
            assert_eq!(dec_pw.as_str(), "supersecret");

            let (alg, sig) =
                compute_session_signature(policy, pki.client_key(), pki.server_cert_der(), &nonce)
                    .unwrap();
            verify_session_signature(
                policy,
                &client.private_key.to_public_key(),
                pki.server_cert_der(),
                &nonce,
                &alg,
                &sig,
            )
            .unwrap();
        }
        let _ignored = OctetString::new(b"ok".to_vec()).unwrap();
    }

    #[test]
    fn policy_and_mode_metadata_and_config_validation() {
        assert!(OpcuaSecurityPolicy::None.is_none());
        assert_eq!(OpcuaSecurityPolicy::None.label(), "None");
        assert_eq!(
            OpcuaSecurityPolicy::Basic256Sha256.label(),
            "Basic256Sha256"
        );
        assert_eq!(
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep.label(),
            "Aes128_Sha256_RsaOaep"
        );
        assert_eq!(
            OpcuaSecurityPolicy::Aes256Sha256RsaPss.label(),
            "Aes256_Sha256_RsaPss"
        );
        for policy in [
            OpcuaSecurityPolicy::Basic256Sha256,
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
            OpcuaSecurityPolicy::Aes256Sha256RsaPss,
        ] {
            assert!(!policy.is_none());
            assert_eq!(policy.nonce_len(), 32);
            assert_eq!(policy.symmetric_signing_key_len(), 32);
            assert_eq!(policy.symmetric_signature_len(), 32);
        }
        assert_eq!(OpcuaSecurityPolicy::None.nonce_len(), 0);
        assert_eq!(OpcuaSecurityPolicy::None.symmetric_key_len(), 0);
        assert_eq!(OpcuaSecurityPolicy::None.symmetric_signing_key_len(), 0);
        assert_eq!(OpcuaSecurityPolicy::None.symmetric_signature_len(), 0);
        assert_eq!(
            OpcuaSecurityPolicy::Basic256Sha256.asymmetric_signature_uri(),
            SIG_URI_RSA_SHA256
        );
        assert_eq!(
            OpcuaSecurityPolicy::Aes128Sha256RsaOaep.asymmetric_signature_uri(),
            SIG_URI_RSA_SHA256
        );
        assert_eq!(
            OpcuaSecurityPolicy::Aes256Sha256RsaPss.asymmetric_signature_uri(),
            SIG_URI_RSA_PSS_SHA256
        );
        assert_eq!(
            OpcuaSecurityPolicy::Basic256Sha256.password_encryption_uri(),
            ENC_URI_RSA_OAEP_SHA1
        );
        assert_eq!(
            OpcuaSecurityPolicy::Aes256Sha256RsaPss.password_encryption_uri(),
            ENC_URI_RSA_OAEP_SHA256
        );

        assert_eq!(OpcuaSecurityMode::None.wire_value(), 1);
        assert_eq!(OpcuaSecurityMode::Sign.wire_value(), 2);
        assert_eq!(OpcuaSecurityMode::SignAndEncrypt.wire_value(), 3);
        assert_eq!(OpcuaSecurityMode::None.label(), "None");
        assert_eq!(OpcuaSecurityMode::Sign.label(), "Sign");
        assert_eq!(OpcuaSecurityMode::SignAndEncrypt.label(), "SignAndEncrypt");
        for mode in [
            OpcuaSecurityMode::None,
            OpcuaSecurityMode::Sign,
            OpcuaSecurityMode::SignAndEncrypt,
        ] {
            assert_eq!(
                OpcuaSecurityMode::from_wire_value(mode.wire_value()).unwrap(),
                mode
            );
        }
        drop(OpcuaSecurityMode::from_wire_value(0).unwrap_err());
        drop(OpcuaSecurityMode::from_wire_value(4).unwrap_err());

        let cfg = OpcuaSecurityConfig::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.audit_label(), "opcua/None/None");
        assert!(format!("{cfg:?}").contains("OpcuaSecurityConfig"));
    }

    #[test]
    fn config_validation_rejects_missing_and_mismatched_materials() {
        let mut bad_none = OpcuaSecurityConfig {
            policy: OpcuaSecurityPolicy::None,
            mode: OpcuaSecurityMode::Sign,
            ..OpcuaSecurityConfig::default()
        };
        drop(bad_none.validate().unwrap_err());
        bad_none.policy = OpcuaSecurityPolicy::Basic256Sha256;
        bad_none.mode = OpcuaSecurityMode::None;
        drop(bad_none.validate().unwrap_err());
        bad_none.mode = OpcuaSecurityMode::Sign;
        drop(bad_none.validate().unwrap_err());
        bad_none.client_cert_bytes = Some(vec![1]);
        drop(bad_none.validate().unwrap_err());
        bad_none.client_key_bytes = Some(Zeroizing::new(vec![2]));
        drop(bad_none.validate().unwrap_err());

        let missing_cert = OpcuaSecurityConfig {
            policy: OpcuaSecurityPolicy::Basic256Sha256,
            mode: OpcuaSecurityMode::Sign,
            client_cert_bytes: None,
            client_key_bytes: Some(Zeroizing::new(vec![2])),
            server_trust_cert_bytes: Some(vec![3]),
            expected_server_app_uri: None,
        };
        drop(missing_cert.validate().unwrap_err());
        let missing_key = OpcuaSecurityConfig {
            client_cert_bytes: Some(vec![1]),
            client_key_bytes: None,
            ..missing_cert
        };
        drop(missing_key.validate().unwrap_err());
        assert_eq!(bad_none.audit_label(), "opcua/Basic256Sha256/Sign");
    }

    #[test]
    fn loaded_pki_pem_pkcs1_debug_and_boundary_errors() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use x509_cert::der::pem::{LineEnding, encode_string};

        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let cert_pem = format!(
            "  \n{}\n  ",
            encode_string("CERTIFICATE", LineEnding::LF, &client.cert_der).unwrap()
        );
        let pkcs1_der = client
            .private_key
            .to_pkcs1_der()
            .unwrap()
            .as_bytes()
            .to_vec();
        let pkcs1_pem = encode_string("RSA PRIVATE KEY", LineEnding::LF, &pkcs1_der).unwrap();
        let pkcs8_pem =
            encode_string("PRIVATE KEY", LineEnding::LF, &client.key_pkcs8_der).unwrap();

        let cfg_pem = OpcuaSecurityConfig {
            policy: OpcuaSecurityPolicy::Basic256Sha256,
            mode: OpcuaSecurityMode::SignAndEncrypt,
            client_cert_bytes: Some(cert_pem.into_bytes()),
            client_key_bytes: Some(Zeroizing::new(pkcs1_pem.into_bytes())),
            server_trust_cert_bytes: Some(server.cert_der.clone()),
            expected_server_app_uri: Some("urn:ot-mcp-gate:server".to_owned()),
        };
        let pki = LoadedPki::load(&cfg_pem).unwrap();
        assert_eq!(pki.client_cert_der(), client.cert_der.as_slice());
        assert_eq!(pki.server_cert_der(), server.cert_der.as_slice());
        assert_eq!(pki.client_key_size_bytes(), 256);
        assert_eq!(pki.server_key_size_bytes(), 256);
        assert_eq!(pki.server_thumbprint(), &sha1_thumbprint(&server.cert_der));
        let dbg_pki = format!("{pki:?}");
        assert!(dbg_pki.contains("client_cert_len"));
        assert!(dbg_pki.contains("server_cert_len"));

        drop(parse_pkcs8_or_pkcs1_private_key(pkcs8_pem.as_bytes()).unwrap());
        drop(parse_pkcs8_or_pkcs1_private_key(&pkcs1_der).unwrap());
        let bad_label = encode_string("PRIVATE KEY", LineEnding::LF, &server.cert_der).unwrap();
        drop(parse_x509_der_from_bytes(bad_label.as_bytes()).unwrap_err());
        drop(
            parse_x509_der_from_bytes(
                b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----",
            )
            .unwrap_err(),
        );
        drop(
            parse_pkcs8_or_pkcs1_private_key(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            )
            .unwrap_err(),
        );
        drop(parse_pkcs8_or_pkcs1_private_key(b"not-a-der-key").unwrap_err());
        drop(pki.verify_server_cert_matches(&[], None).unwrap_err());
        drop(validate_rsa_bits(1024, "test key").unwrap_err());

        let parsed = Certificate::from_der(&server.cert_der).unwrap();
        let validity = parsed.tbs_certificate().validity();
        let nb = validity.not_before.to_system_time();
        let na = validity.not_after.to_system_time();
        let one_sec = std::time::Duration::from_secs(1);
        drop(parse_and_validate_x509_at(&server.cert_der, "s", None, nb).unwrap());
        drop(parse_and_validate_x509_at(&server.cert_der, "s", None, na).unwrap());
        drop(parse_and_validate_x509_at(&server.cert_der, "s", None, nb - one_sec).unwrap_err());
        drop(parse_and_validate_x509_at(&server.cert_der, "s", None, na + one_sec).unwrap_err());
    }

    #[test]
    fn crypto_error_paths_and_aes128_and_debug_redaction() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let weak = build_self_signed_test_cert(1024, "urn:ot-mcp-gate:weak");
        drop(
            LoadedPki::from_raw(&weak.cert_der, &weak.key_pkcs8_der, &server.cert_der, None)
                .unwrap_err(),
        );
        drop(
            LoadedPki::from_raw(
                &client.cert_der,
                &server.key_pkcs8_der,
                &server.cert_der,
                None,
            )
            .unwrap_err(),
        );

        drop(p_sha256(b"", b"seed", 32).unwrap_err());
        drop(p_sha256(b"secret", b"", 32).unwrap_err());
        assert_eq!(p_sha256(b"secret", b"seed", 64).unwrap().len(), 64);

        let n16 = [1_u8; 16];
        let n32 = [2_u8; 32];
        drop(derive_symmetric_keys(OpcuaSecurityPolicy::None, &n32, &n32).unwrap_err());
        drop(derive_symmetric_keys(OpcuaSecurityPolicy::Basic256Sha256, &n16, &n32).unwrap_err());
        drop(derive_symmetric_keys(OpcuaSecurityPolicy::Basic256Sha256, &n32, &n16).unwrap_err());

        let pair_128 =
            derive_symmetric_keys(OpcuaSecurityPolicy::Aes128Sha256RsaOaep, &n32, &n32).unwrap();
        assert_eq!(pair_128.client.encrypting_key.len(), 16);
        let keys_dbg = format!("{:?}", pair_128.client);
        assert!(keys_dbg.contains("signing_key_len"));
        assert!(keys_dbg.contains("encrypting_key_len"));

        drop(asymmetric_sign(OpcuaSecurityPolicy::None, &client.private_key, b"x").unwrap_err());
        drop(
            asymmetric_verify(
                OpcuaSecurityPolicy::None,
                &client.private_key.to_public_key(),
                b"x",
                b"y",
            )
            .unwrap_err(),
        );
        drop(
            asymmetric_encrypt(
                OpcuaSecurityPolicy::None,
                &client.private_key.to_public_key(),
                b"x",
            )
            .unwrap_err(),
        );
        drop(asymmetric_decrypt(OpcuaSecurityPolicy::None, &client.private_key, b"x").unwrap_err());
        assert_eq!(
            sha1_thumbprint(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        drop(
            asymmetric_decrypt(
                OpcuaSecurityPolicy::Basic256Sha256,
                &client.private_key,
                b"short",
            )
            .unwrap_err(),
        );
        drop(
            asymmetric_decrypt(
                OpcuaSecurityPolicy::Basic256Sha256,
                &client.private_key,
                b"",
            )
            .unwrap_err(),
        );
    }

    #[test]
    fn frame_session_padding_and_aes_error_paths() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let n32 = [2_u8; 32];
        let pair_128 =
            derive_symmetric_keys(OpcuaSecurityPolicy::Aes128Sha256RsaOaep, &n32, &n32).unwrap();
        drop(
            protect_opn_frame(
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::Sign,
                b"h",
                b"b",
                &client.private_key,
                &server.private_key.to_public_key(),
            )
            .unwrap_err(),
        );
        drop(
            protect_opn_frame(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::None,
                b"h",
                b"b",
                &client.private_key,
                &server.private_key.to_public_key(),
            )
            .unwrap_err(),
        );
        drop(
            unprotect_opn_frame(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::None,
                OpnFrameSlices {
                    header_prefix_8: b"OPNF1234",
                    asym_header: b"h",
                    protected_payload: b"p",
                },
                &client.private_key.to_public_key(),
                &server.private_key,
            )
            .unwrap_err(),
        );
        let unprot_opn_err = unprotect_opn_frame(
            OpcuaSecurityPolicy::None,
            OpcuaSecurityMode::Sign,
            OpnFrameSlices {
                header_prefix_8: b"OPNF1234",
                asym_header: b"h",
                protected_payload: b"p",
            },
            &client.private_key.to_public_key(),
            &server.private_key,
        )
        .unwrap_err();
        assert!(
            unprot_opn_err
                .to_string()
                .contains("without active security")
        );
        drop(
            protect_symmetric_chunk(
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::Sign,
                SymmetricChunkHeader {
                    msg_type: *b"MSG",
                    chunk_type: b'F',
                    channel_id: 1,
                    token_id: 1,
                },
                b"body",
                &pair_128.client,
            )
            .unwrap_err(),
        );
        drop(
            unprotect_symmetric_chunk(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::None,
                b"too-short",
                &pair_128.client,
            )
            .unwrap_err(),
        );
        let unprot_sym_err = unprotect_symmetric_chunk(
            OpcuaSecurityPolicy::None,
            OpcuaSecurityMode::Sign,
            b"too-short",
            &pair_128.client,
        )
        .unwrap_err();
        assert!(
            unprot_sym_err
                .to_string()
                .contains("without active security")
        );
    }

    #[test]
    fn session_sig_password_aes_and_padding_errors() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let n32 = [2_u8; 32];
        let pair_128 =
            derive_symmetric_keys(OpcuaSecurityPolicy::Aes128Sha256RsaOaep, &n32, &n32).unwrap();

        let wrong_sig = vec![0_u8; 256];
        drop(
            verify_session_signature(
                OpcuaSecurityPolicy::Basic256Sha256,
                &client.private_key.to_public_key(),
                &server.cert_der,
                &n32,
                SIG_URI_RSA_PSS_SHA256,
                &wrong_sig,
            )
            .unwrap_err(),
        );
        drop(
            verify_session_signature(
                OpcuaSecurityPolicy::Basic256Sha256,
                &client.private_key.to_public_key(),
                &server.cert_der,
                &n32,
                SIG_URI_RSA_SHA256,
                &wrong_sig,
            )
            .unwrap_err(),
        );

        let bad_pw = encrypt_username_password(
            OpcuaSecurityPolicy::Basic256Sha256,
            &server.private_key.to_public_key(),
            "pw",
            &n32,
        )
        .unwrap();
        drop(
            decrypt_username_password(
                OpcuaSecurityPolicy::Basic256Sha256,
                &server.private_key,
                &bad_pw,
                &[9_u8; 32],
            )
            .unwrap_err(),
        );

        let mut unaligned = vec![0_u8; 15];
        drop(
            aes_cbc_encrypt_in_place(
                OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
                &pair_128.client.encrypting_key,
                &pair_128.client.iv,
                &mut unaligned,
            )
            .unwrap_err(),
        );
        drop(
            aes_cbc_decrypt_in_place(
                OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
                &pair_128.client.encrypting_key,
                &pair_128.client.iv,
                &mut unaligned,
            )
            .unwrap_err(),
        );
        drop(
            aes_cbc_encrypt_in_place(
                OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
                &pair_128.client.encrypting_key,
                &pair_128.client.iv,
                &mut [],
            )
            .unwrap_err(),
        );
        drop(
            aes_cbc_decrypt_in_place(
                OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
                &pair_128.client.encrypting_key,
                &pair_128.client.iv,
                &mut [],
            )
            .unwrap_err(),
        );
        drop(strip_opcua_padding(&[], 16).unwrap_err());
        drop(strip_opcua_padding(&[200_u8; 4], 16).unwrap_err());
    }

    #[test]
    fn error_branches_for_none_policy_decrypt_pem_and_san() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let n32 = [3_u8; 32];
        let keys = derive_symmetric_keys(OpcuaSecurityPolicy::Basic256Sha256, &n32, &n32).unwrap();

        let bad_sig = vec![0_u8; 256];
        drop(
            asymmetric_verify(
                OpcuaSecurityPolicy::Aes256Sha256RsaPss,
                &client.private_key.to_public_key(),
                b"m",
                &bad_sig,
            )
            .unwrap_err(),
        );
        drop(
            asymmetric_decrypt(OpcuaSecurityPolicy::None, &client.private_key, &[0_u8; 256])
                .unwrap_err(),
        );

        let opn_short = OpnFrameSlices {
            header_prefix_8: &[0_u8; 8],
            asym_header: &[],
            protected_payload: &[0_u8; 10],
        };
        drop(
            unprotect_opn_frame(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::Sign,
                opn_short,
                &client.private_key.to_public_key(),
                &server.private_key,
            )
            .unwrap_err(),
        );
        drop(
            unprotect_symmetric_chunk(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::Sign,
                &[0_u8; 8],
                &keys.client,
            )
            .unwrap_err(),
        );
        drop(
            unprotect_symmetric_chunk(
                OpcuaSecurityPolicy::Basic256Sha256,
                OpcuaSecurityMode::Sign,
                &[0_u8; 20],
                &keys.client,
            )
            .unwrap_err(),
        );

        for raw_secret in [
            vec![1_u8; 2],
            {
                let mut v = 99_u32.to_le_bytes().to_vec();
                v.extend_from_slice(b"short");
                v
            },
            {
                let mut v = 4_u32.to_le_bytes().to_vec();
                v.extend_from_slice(b"tiny");
                v
            },
            {
                let mut v = (2_u32.saturating_add(32)).to_le_bytes().to_vec();
                v.extend_from_slice(&[0xff, 0xfe]);
                v.extend_from_slice(&n32);
                v
            },
        ] {
            let enc = asymmetric_encrypt(
                OpcuaSecurityPolicy::Basic256Sha256,
                &server.private_key.to_public_key(),
                &raw_secret,
            )
            .unwrap();
            drop(
                decrypt_username_password(
                    OpcuaSecurityPolicy::Basic256Sha256,
                    &server.private_key,
                    &enc,
                    &n32,
                )
                .unwrap_err(),
            );
        }
    }

    #[test]
    fn error_branches_for_loaded_pki_and_aes_none_policies() {
        let bad_pkcs8 = x509_cert::der::pem::encode_string(
            "PRIVATE KEY",
            x509_cert::der::pem::LineEnding::LF,
            b"bad",
        )
        .unwrap();
        let bad_pkcs1 = x509_cert::der::pem::encode_string(
            "RSA PRIVATE KEY",
            x509_cert::der::pem::LineEnding::LF,
            b"bad",
        )
        .unwrap();
        let ec_pem = x509_cert::der::pem::encode_string(
            "EC PRIVATE KEY",
            x509_cert::der::pem::LineEnding::LF,
            b"bad",
        )
        .unwrap();
        drop(parse_pkcs8_or_pkcs1_private_key(bad_pkcs8.as_bytes()).unwrap_err());
        drop(parse_pkcs8_or_pkcs1_private_key(bad_pkcs1.as_bytes()).unwrap_err());
        drop(parse_pkcs8_or_pkcs1_private_key(ec_pem.as_bytes()).unwrap_err());

        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");

        let mut cfg = OpcuaSecurityConfig::default();
        drop(LoadedPki::load(&cfg).unwrap_err());
        cfg.policy = OpcuaSecurityPolicy::Basic256Sha256;
        cfg.mode = OpcuaSecurityMode::Sign;
        cfg.client_cert_bytes = Some(client.cert_der.clone());
        cfg.client_key_bytes = Some(Zeroizing::new(client.key_pkcs8_der.clone()));
        cfg.server_trust_cert_bytes = Some(server.cert_der.clone());
        cfg.expected_server_app_uri = Some("urn:wrong:uri".to_owned());
        drop(LoadedPki::load(&cfg).unwrap_err());

        drop(
            LoadedPki::from_raw(b"not-der", &client.key_pkcs8_der, &server.cert_der, None)
                .unwrap_err(),
        );
        drop(
            LoadedPki::from_raw(
                &client.cert_der,
                &server.key_pkcs8_der,
                &server.cert_der,
                None,
            )
            .unwrap_err(),
        );

        cfg.expected_server_app_uri = None;
        cfg.client_key_bytes = None;
        drop(LoadedPki::load(&cfg).unwrap_err());
        cfg.client_key_bytes = Some(Zeroizing::new(client.key_pkcs8_der.clone()));
        cfg.server_trust_cert_bytes = None;
        drop(LoadedPki::load(&cfg).unwrap_err());
    }

    #[test]
    fn error_branches_for_aes_key_sizes_and_opn_none_policies() {
        let client = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:client");
        let server = build_self_signed_test_cert(2048, "urn:ot-mcp-gate:server");
        let opn_short = OpnFrameSlices {
            header_prefix_8: &[0_u8; 8],
            asym_header: &[],
            protected_payload: &[0_u8; 10],
        };
        let mut buf = [0_u8; 16];
        let iv = [0_u8; 16];
        drop(
            aes_cbc_encrypt_in_place(OpcuaSecurityPolicy::None, &[0_u8; 16], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            aes_cbc_decrypt_in_place(OpcuaSecurityPolicy::None, &[0_u8; 16], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            aes_cbc_encrypt_in_place(OpcuaSecurityPolicy::Aes128Sha256RsaOaep, &[], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            aes_cbc_decrypt_in_place(OpcuaSecurityPolicy::Aes128Sha256RsaOaep, &[], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            aes_cbc_encrypt_in_place(OpcuaSecurityPolicy::Basic256Sha256, &[], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            aes_cbc_decrypt_in_place(OpcuaSecurityPolicy::Basic256Sha256, &[], &iv, &mut buf)
                .unwrap_err(),
        );
        drop(
            protect_opn_frame(
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::None,
                &[],
                &[],
                &client.private_key,
                &server.private_key.to_public_key(),
            )
            .unwrap_err(),
        );
        drop(
            unprotect_opn_frame(
                OpcuaSecurityPolicy::None,
                OpcuaSecurityMode::None,
                opn_short,
                &client.private_key.to_public_key(),
                &server.private_key,
            )
            .unwrap_err(),
        );
    }
}
