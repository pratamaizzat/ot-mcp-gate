//! Host-only OT connection profile configuration, secret resolution, and cert path jailing.

pub(crate) mod egress;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{
    ConnectionProfileName, EndpointUri, Policy, ProtocolScheme,
};
use ot_mcp_gate_outbound::modbus::address::{is_reserved_unit_id, parse_modbus_endpoint_full};
use ot_mcp_gate_outbound::modbus::{ModbusConfig, ModbusTlsConfig};
use ot_mcp_gate_outbound::mqtt::{
    MqttAuth, MqttMinTlsVersion, MqttProtocolVersion, parse_mqtt_endpoint,
};
use ot_mcp_gate_outbound::opcua::{
    OpcuaAuth, OpcuaConfig, OpcuaSecurityConfig, OpcuaSecurityMode, OpcuaSecurityPolicy,
    parse_opcua_endpoint,
};
use yaml_rust2::yaml::Hash as YamlHash;
use yaml_rust2::{Yaml, YamlLoader};
use zeroize::Zeroizing;

use self::egress::{EgressPolicy, IpNet};

const OT_SECRET_ENV_PREFIX: &str = "OT_MCP_GATE_OT_";
const DEFAULT_OPCUA_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MQTT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MODBUS_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MQTT_MAX_PAYLOAD_AGE_MS: u64 = 60_000;

const TOP_KEYS: &[&str] = &["egress", "profiles"];
const EGRESS_KEYS: &[&str] = &["allow_loopback", "allowed_cidrs"];
const COMMON_PROFILE_KEYS: &[&str] = &[
    "protocol",
    "allowed_endpoints",
    "allow_insecure_plaintext",
    "request_timeout_ms",
];
const OPCUA_EXTRA_KEYS: &[&str] = &[
    "security_policy",
    "security_mode",
    "client_cert_path",
    "client_key_path",
    "server_trust_cert_path",
    "expected_server_app_uri",
    "auth",
];
const MQTT_EXTRA_KEYS: &[&str] = &[
    "protocol_version",
    "client_id",
    "max_payload_age_ms",
    "tls",
    "auth",
];
const MODBUS_EXTRA_KEYS: &[&str] = &["tls", "allow_broadcast_unit_id", "allow_reserved_unit_ids"];
const OPCUA_AUTH_KEYS: &[&str] = &["type", "username", "password_env"];
const MQTT_AUTH_KEYS: &[&str] = &["type", "username", "password_env"];
const MQTT_TLS_KEYS: &[&str] = &[
    "ca_cert_path",
    "client_cert_path",
    "client_key_path",
    "server_name",
    "min_tls_version",
];
const MODBUS_TLS_KEYS: &[&str] = &["ca_cert_path", "client_cert_path", "client_key_path"];

/// OPC-UA channel security policy identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpcuaSecurityPolicyKind {
    None,
    Basic256Sha256,
    Aes128Sha256RsaOaep,
    Aes256Sha256RsaPss,
}

impl OpcuaSecurityPolicyKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Basic256Sha256 => "basic256sha256",
            Self::Aes128Sha256RsaOaep => "aes128_sha256_rsaoaep",
            Self::Aes256Sha256RsaPss => "aes256_sha256_rsapss",
        }
    }

    pub(crate) const fn to_connector_policy(self) -> OpcuaSecurityPolicy {
        match self {
            Self::None => OpcuaSecurityPolicy::None,
            Self::Basic256Sha256 => OpcuaSecurityPolicy::Basic256Sha256,
            Self::Aes128Sha256RsaOaep => OpcuaSecurityPolicy::Aes128Sha256RsaOaep,
            Self::Aes256Sha256RsaPss => OpcuaSecurityPolicy::Aes256Sha256RsaPss,
        }
    }
}

/// OPC-UA channel message security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpcuaSecurityModeKind {
    None,
    Sign,
    SignAndEncrypt,
}

impl OpcuaSecurityModeKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sign => "sign",
            Self::SignAndEncrypt => "sign_and_encrypt",
        }
    }

    pub(crate) const fn to_connector_mode(self) -> OpcuaSecurityMode {
        match self {
            Self::None => OpcuaSecurityMode::None,
            Self::Sign => OpcuaSecurityMode::Sign,
            Self::SignAndEncrypt => OpcuaSecurityMode::SignAndEncrypt,
        }
    }
}

/// Minimum TLS protocol version for MQTTS connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum MinTlsVersion {
    #[default]
    Tls12,
    Tls13,
}

impl MinTlsVersion {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }

    pub(crate) const fn to_mqtt_min_version(self) -> MqttMinTlsVersion {
        match self {
            Self::Tls12 => MqttMinTlsVersion::Tls12,
            Self::Tls13 => MqttMinTlsVersion::Tls13,
        }
    }
}

/// Resolved OPC-UA authentication configuration (secrets redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ResolvedOpcuaAuth {
    Anonymous,
    UsernamePassword {
        username: String,
        password: Zeroizing<String>,
    },
    X509Certificate,
}

impl ResolvedOpcuaAuth {
    const fn label(&self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::UsernamePassword { .. } => "username_password",
            Self::X509Certificate => "x509",
        }
    }

    pub(crate) fn to_connector_auth(&self) -> OpcuaAuth {
        match self {
            Self::Anonymous => OpcuaAuth::Anonymous,
            Self::UsernamePassword { username, password } => OpcuaAuth::UsernamePassword {
                username: username.clone(),
                password: password.clone(),
            },
            Self::X509Certificate => OpcuaAuth::X509Certificate,
        }
    }
}

impl fmt::Debug for ResolvedOpcuaAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::UsernamePassword { username, .. } => f
                .debug_struct("UsernamePassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::X509Certificate => f.write_str("X509Certificate"),
        }
    }
}

/// Resolved MQTT authentication configuration (secrets redacted in `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ResolvedMqttAuth {
    Anonymous,
    UsernamePassword {
        username: String,
        password: Zeroizing<String>,
    },
}

impl ResolvedMqttAuth {
    const fn label(&self) -> &'static str {
        match self {
            Self::Anonymous => "anonymous",
            Self::UsernamePassword { .. } => "username_password",
        }
    }

    pub(crate) fn to_connector_auth(&self) -> MqttAuth {
        match self {
            Self::Anonymous => MqttAuth::Anonymous,
            Self::UsernamePassword { username, password } => MqttAuth::UsernamePassword {
                username: username.clone(),
                password: password.clone(),
            },
        }
    }
}

impl fmt::Debug for ResolvedMqttAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("Anonymous"),
            Self::UsernamePassword { username, .. } => f
                .debug_struct("UsernamePassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

/// Loaded OPC-UA profile material (key bytes redacted in `Debug`).
#[derive(Clone)]
pub(crate) struct OpcuaProfileSettings {
    pub(crate) security_policy: OpcuaSecurityPolicyKind,
    pub(crate) security_mode: OpcuaSecurityModeKind,
    pub(crate) client_cert_bytes: Option<Vec<u8>>,
    pub(crate) client_key_bytes: Option<Zeroizing<Vec<u8>>>,
    pub(crate) server_trust_cert_bytes: Option<Vec<u8>>,
    pub(crate) expected_server_app_uri: Option<String>,
    pub(crate) auth: ResolvedOpcuaAuth,
    pub(crate) request_timeout: Duration,
}

impl OpcuaProfileSettings {
    pub(crate) fn to_connector_config(&self) -> OpcuaConfig {
        OpcuaConfig {
            request_timeout: self.request_timeout,
            auth: self.auth.to_connector_auth(),
            security: OpcuaSecurityConfig {
                policy: self.security_policy.to_connector_policy(),
                mode: self.security_mode.to_connector_mode(),
                client_cert_bytes: self.client_cert_bytes.clone(),
                client_key_bytes: self.client_key_bytes.clone(),
                server_trust_cert_bytes: self.server_trust_cert_bytes.clone(),
                expected_server_app_uri: self.expected_server_app_uri.clone(),
            },
        }
    }
}

impl fmt::Debug for OpcuaProfileSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpcuaProfileSettings")
            .field("security_policy", &self.security_policy)
            .field("security_mode", &self.security_mode)
            .field("has_client_cert", &self.client_cert_bytes.is_some())
            .field("has_client_key", &self.client_key_bytes.is_some())
            .field(
                "has_server_trust_cert",
                &self.server_trust_cert_bytes.is_some(),
            )
            .field("expected_server_app_uri", &self.expected_server_app_uri)
            .field("auth", &self.auth)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

/// Loaded MQTT/MQTTS profile material (key bytes redacted in `Debug`).
#[derive(Clone)]
pub(crate) struct MqttProfileSettings {
    pub(crate) is_tls: bool,
    pub(crate) protocol_version: MqttProtocolVersion,
    pub(crate) client_id: Option<String>,
    pub(crate) max_payload_age: Option<Duration>,
    pub(crate) request_timeout: Duration,
    pub(crate) ca_cert_pem: Option<Vec<u8>>,
    pub(crate) client_cert_pem: Option<Vec<u8>>,
    pub(crate) client_key_pem: Option<Zeroizing<Vec<u8>>>,
    pub(crate) server_name: Option<String>,
    pub(crate) min_tls_version: MinTlsVersion,
    pub(crate) auth: ResolvedMqttAuth,
}

impl fmt::Debug for MqttProfileSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MqttProfileSettings")
            .field("is_tls", &self.is_tls)
            .field("protocol_version", &self.protocol_version)
            .field("client_id", &self.client_id)
            .field("max_payload_age", &self.max_payload_age)
            .field("request_timeout", &self.request_timeout)
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("has_client_key", &self.client_key_pem.is_some())
            .field("server_name", &self.server_name)
            .field("min_tls_version", &self.min_tls_version)
            .field("auth", &self.auth)
            .finish()
    }
}

/// Loaded Modbus/MBAPS profile material (key bytes redacted in `Debug`).
#[derive(Clone)]
pub(crate) struct ModbusProfileSettings {
    pub(crate) is_tls: bool,
    pub(crate) request_timeout: Duration,
    pub(crate) allow_broadcast_unit_id: bool,
    pub(crate) allow_reserved_unit_ids: bool,
    pub(crate) ca_cert_pem: Option<Vec<u8>>,
    pub(crate) client_cert_pem: Option<Vec<u8>>,
    pub(crate) client_key_pem: Option<Zeroizing<Vec<u8>>>,
}

impl ModbusProfileSettings {
    pub(crate) fn to_connector_config(&self) -> Result<ModbusConfig, GateError> {
        let tls = if self.is_tls {
            let ca_cert_pem =
                self.ca_cert_pem
                    .clone()
                    .ok_or_else(|| GateError::ConnectorError {
                        reason: "modbuss profile missing ca_cert_pem".to_owned(),
                    })?;
            Some(ModbusTlsConfig {
                ca_cert_pem,
                client_cert_pem: self.client_cert_pem.clone(),
                client_key_pem: self.client_key_pem.clone(),
                server_name: None,
            })
        } else {
            None
        };
        Ok(ModbusConfig {
            request_timeout: self.request_timeout,
            allow_broadcast_unit_id: self.allow_broadcast_unit_id,
            allow_reserved_unit_ids: self.allow_reserved_unit_ids,
            tls,
        })
    }
}

impl fmt::Debug for ModbusProfileSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModbusProfileSettings")
            .field("is_tls", &self.is_tls)
            .field("request_timeout", &self.request_timeout)
            .field("allow_broadcast_unit_id", &self.allow_broadcast_unit_id)
            .field("allow_reserved_unit_ids", &self.allow_reserved_unit_ids)
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("has_client_cert", &self.client_cert_pem.is_some())
            .field("has_client_key", &self.client_key_pem.is_some())
            .finish()
    }
}

/// Protocol-specific validated connection profile settings.
#[derive(Debug, Clone)]
pub(crate) enum ProtocolProfile {
    Opcua(OpcuaProfileSettings),
    Mqtt(MqttProfileSettings),
    Modbus(ModbusProfileSettings),
}

/// Host-only named outbound OT connection profile.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionProfile {
    pub(crate) protocol: ProtocolScheme,
    pub(crate) allowed_endpoints: BTreeSet<EndpointUri>,
    pub(crate) settings: ProtocolProfile,
}

impl ConnectionProfile {
    /// Returns a non-secret summary label for JSONL audit records.
    #[must_use]
    pub(crate) fn security_label(&self) -> String {
        match &self.settings {
            ProtocolProfile::Opcua(cfg) => format!(
                "opcua:{}:{}:{}",
                cfg.security_policy.as_str(),
                cfg.security_mode.as_str(),
                cfg.auth.label()
            ),
            ProtocolProfile::Mqtt(cfg) => {
                if cfg.is_tls {
                    let client_auth = if cfg.client_cert_pem.is_some() {
                        "mtls"
                    } else {
                        "tls"
                    };
                    format!(
                        "mqtts:tls{}:{client_auth}:{}",
                        cfg.min_tls_version.as_str(),
                        cfg.auth.label()
                    )
                } else {
                    format!("mqtt:plaintext_opted_in:{}", cfg.auth.label())
                }
            }
            ProtocolProfile::Modbus(cfg) => {
                if cfg.is_tls {
                    if cfg.client_cert_pem.is_some() {
                        "modbuss:mtls".to_owned()
                    } else {
                        "modbuss:tls".to_owned()
                    }
                } else {
                    "modbus:plaintext_opted_in".to_owned()
                }
            }
        }
    }
}

/// Host-only DMZ connection profiles and outbound egress policy.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectionsConfig {
    pub(crate) egress: EgressPolicy,
    pub(crate) profiles: BTreeMap<ConnectionProfileName, ConnectionProfile>,
}

impl ConnectionsConfig {
    /// Loads and validates a host-side `connections.yaml` file.
    pub(crate) fn load_file(path: &Path, certs_dir: Option<&Path>) -> Result<Self, String> {
        let raw = fs::read_to_string(path).map_err(|err| {
            format!(
                "failed to read connections file `{}`: {err}",
                path.display()
            )
        })?;
        let resolver = EnvAndCertResolver::new(certs_dir)?;
        Self::parse_with_resolver(&raw, &resolver)
    }

    #[cfg(test)]
    pub(crate) fn parse_for_test(
        yaml: &str,
        certs_dir: Option<&Path>,
        env_overrides: BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let mut resolver = EnvAndCertResolver::new(certs_dir)?;
        resolver.env_overrides = Some(env_overrides);
        Self::parse_with_resolver(yaml, &resolver)
    }

    fn parse_with_resolver(yaml: &str, resolver: &EnvAndCertResolver) -> Result<Self, String> {
        let docs = YamlLoader::load_from_str(yaml)
            .map_err(|err| format!("invalid connections YAML: {err}"))?;
        let [doc] = docs.as_slice() else {
            return Err("connections YAML must contain exactly one document".to_owned());
        };
        let root = expect_hash(doc, "connections root")?;
        reject_unknown_keys(root, TOP_KEYS, "connections root")?;

        let egress = match get_field(root, "egress") {
            Some(node) => parse_egress(node)?,
            None => EgressPolicy::default(),
        };
        let profiles = match get_field(root, "profiles") {
            Some(node) => parse_profiles(node, resolver)?,
            None => BTreeMap::new(),
        };
        Ok(Self { egress, profiles })
    }

    /// Verifies every asset in `policy` against loaded profiles and literal egress rules.
    pub(crate) fn validate_against_policy(&self, policy: &Policy) -> Result<(), GateError> {
        for asset in policy.assets.values() {
            if asset.endpoint.scheme() == ProtocolScheme::Sim {
                continue;
            }
            let mut resolved_profile: Option<&ConnectionProfile> = None;
            if let Some(profile_name) = &asset.connection.profile {
                let profile = self.profiles.get(profile_name).ok_or_else(|| {
                    GateError::PolicyInvalid {
                        reason: format!(
                            "asset `{}` references unknown connection_profile `{profile_name}` (configure it in --connections)",
                            asset.path
                        ),
                    }
                })?;
                if profile.protocol != asset.endpoint.scheme() {
                    return Err(GateError::PolicyInvalid {
                        reason: format!(
                            "asset `{}` endpoint scheme `{}` does not match profile `{profile_name}` protocol `{}`",
                            asset.path,
                            asset.endpoint.scheme(),
                            profile.protocol
                        ),
                    });
                }
                if !profile.allowed_endpoints.contains(&asset.endpoint) {
                    return Err(GateError::PolicyInvalid {
                        reason: format!(
                            "asset `{}` endpoint `{}` is not in profile `{profile_name}` allowed_endpoints",
                            asset.path, asset.endpoint
                        ),
                    });
                }
                resolved_profile = Some(profile);
            }
            validate_modbus_unit_id(&asset.path, &asset.endpoint, resolved_profile)?;
            let host = extract_host_for_egress(&asset.endpoint)?;
            self.egress
                .validate_literal_host(&host)
                .map_err(|err| GateError::PolicyInvalid {
                    reason: format!("asset `{}` egress check failed: {err}", asset.path),
                })?;
        }
        Ok(())
    }

    /// Resolves and authorizes an asset target profile, if configured.
    pub(crate) fn resolve_profile(
        &self,
        profile_name: &ConnectionProfileName,
        endpoint: &EndpointUri,
    ) -> Result<&ConnectionProfile, GateError> {
        let profile = self
            .profiles
            .get(profile_name)
            .ok_or_else(|| GateError::ConnectorError {
                reason: format!(
                    "connection_profile `{profile_name}` is not configured in --connections"
                ),
            })?;
        if profile.protocol != endpoint.scheme() {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "connection_profile `{profile_name}` protocol `{}` does not match `{}`",
                    profile.protocol,
                    endpoint.scheme()
                ),
            });
        }
        if !profile.allowed_endpoints.contains(endpoint) {
            return Err(GateError::ConnectorError {
                reason: format!(
                    "endpoint `{endpoint}` is not permitted by connection_profile `{profile_name}`"
                ),
            });
        }
        Ok(profile)
    }
}

fn validate_modbus_unit_id(
    asset_path: &impl fmt::Display,
    endpoint: &EndpointUri,
    profile: Option<&ConnectionProfile>,
) -> Result<(), GateError> {
    if !matches!(
        endpoint.scheme(),
        ProtocolScheme::Modbus | ProtocolScheme::Modbuss
    ) {
        return Ok(());
    }
    let parsed = parse_modbus_endpoint_full(endpoint)?;
    if !is_reserved_unit_id(parsed.unit_id) {
        return Ok(());
    }
    let opted_in = matches!(
        profile.map(|p| &p.settings),
        Some(ProtocolProfile::Modbus(cfg)) if cfg.allow_reserved_unit_ids
    );
    if opted_in {
        return Ok(());
    }
    Err(GateError::PolicyInvalid {
        reason: format!(
            "asset `{asset_path}` endpoint `{endpoint}` uses reserved unit ID {} without allow_reserved_unit_ids enabled in connection_profile",
            parsed.unit_id
        ),
    })
}

fn extract_host_for_egress(endpoint: &EndpointUri) -> Result<String, GateError> {
    match endpoint.scheme() {
        ProtocolScheme::Sim => Ok(String::new()),
        ProtocolScheme::Opcua => parse_opcua_endpoint(endpoint).map(|(host, _port)| host),
        ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
            parse_mqtt_endpoint(endpoint).map(|(_tls, host, _port)| host)
        }
        ProtocolScheme::Modbus | ProtocolScheme::Modbuss => {
            parse_modbus_endpoint_full(endpoint).map(|parsed| parsed.host)
        }
    }
}

struct EnvAndCertResolver {
    certs_dir_canon: Option<PathBuf>,
    env_overrides: Option<BTreeMap<String, String>>,
}

impl EnvAndCertResolver {
    fn new(certs_dir: Option<&Path>) -> Result<Self, String> {
        let certs_dir_canon = match certs_dir {
            Some(dir) => {
                let canon = fs::canonicalize(dir).map_err(|err| {
                    format!(
                        "failed to canonicalize --certs-dir `{}`: {err}",
                        dir.display()
                    )
                })?;
                if !canon.is_dir() {
                    return Err(format!(
                        "--certs-dir `{}` is not a directory",
                        dir.display()
                    ));
                }
                Some(canon)
            }
            None => None,
        };
        Ok(Self {
            certs_dir_canon,
            env_overrides: None,
        })
    }

    fn resolve_secret_env(
        &self,
        var_name: &str,
        context: &str,
    ) -> Result<Zeroizing<String>, String> {
        if !var_name.starts_with(OT_SECRET_ENV_PREFIX) {
            return Err(format!(
                "{context}: password_env `{var_name}` must start with `{OT_SECRET_ENV_PREFIX}`"
            ));
        }
        let val = if let Some(overrides) = &self.env_overrides {
            overrides
                .get(var_name)
                .cloned()
                .ok_or_else(|| format!("{context}: environment variable `{var_name}` is not set"))?
        } else {
            std::env::var(var_name).map_err(|err| {
                format!("{context}: environment variable `{var_name}` unavailable: {err}")
            })?
        };
        if val.is_empty() {
            return Err(format!(
                "{context}: environment variable `{var_name}` must not be empty"
            ));
        }
        Ok(Zeroizing::new(val))
    }

    fn read_cert_bytes(&self, rel: &str, context: &str) -> Result<Vec<u8>, String> {
        let base = self.certs_dir_canon.as_ref().ok_or_else(|| {
            format!("{context}: --certs-dir must be configured when certificate paths are set")
        })?;
        let rel_path = Path::new(rel);
        if rel_path.is_absolute() {
            return Err(format!(
                "{context}: certificate path `{rel}` must be relative to --certs-dir"
            ));
        }
        if rel_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        }) {
            return Err(format!(
                "{context}: certificate path `{rel}` must not contain parent/root components"
            ));
        }
        let joined = base.join(rel_path);
        let canon = fs::canonicalize(&joined)
            .map_err(|err| format!("{context}: failed to access certificate `{rel}`: {err}"))?;
        if !canon.starts_with(base) {
            return Err(format!(
                "{context}: certificate `{rel}` escapes --certs-dir via symlink"
            ));
        }
        fs::read(&canon)
            .map_err(|err| format!("{context}: failed to read certificate `{rel}`: {err}"))
    }
}

fn parse_egress(node: &Yaml) -> Result<EgressPolicy, String> {
    let map = expect_hash(node, "egress")?;
    reject_unknown_keys(map, EGRESS_KEYS, "egress")?;
    let allow_loopback = match get_field(map, "allow_loopback") {
        Some(raw) => expect_bool(raw, "egress.allow_loopback")?,
        None => false,
    };
    let mut allowed_cidrs = Vec::new();
    if let Some(raw) = get_field(map, "allowed_cidrs") {
        let list = expect_array(raw, "egress.allowed_cidrs")?;
        for (idx, item) in list.iter().enumerate() {
            let s = expect_str(item, &format!("egress.allowed_cidrs[{idx}]"))?;
            allowed_cidrs.push(IpNet::parse(s)?);
        }
    }
    Ok(EgressPolicy {
        allow_loopback,
        allowed_cidrs,
    })
}

fn parse_profiles(
    node: &Yaml,
    resolver: &EnvAndCertResolver,
) -> Result<BTreeMap<ConnectionProfileName, ConnectionProfile>, String> {
    let map = expect_hash(node, "profiles")?;
    let mut profiles = BTreeMap::new();
    for (key, val) in map {
        let name_str = expect_str(key, "profiles key")?;
        let name = ConnectionProfileName::parse(name_str).map_err(|err| err.to_string())?;
        let ctx = format!("profiles.{name}");
        let prof_map = expect_hash(val, &ctx)?;
        let profile = parse_single_profile(prof_map, &ctx, resolver)?;
        drop(profiles.insert(name, profile));
    }
    Ok(profiles)
}

fn parse_single_profile(
    map: &YamlHash,
    ctx: &str,
    resolver: &EnvAndCertResolver,
) -> Result<ConnectionProfile, String> {
    let proto_str = expect_str(
        require_field(map, "protocol", ctx)?,
        &format!("{ctx}.protocol"),
    )?;
    let protocol = ProtocolScheme::parse(proto_str).map_err(|err| err.to_string())?;
    if protocol == ProtocolScheme::Sim {
        return Err(format!("{ctx}: sim:// does not use connection profiles"));
    }

    let allowed_keys: Vec<&str> = match protocol {
        ProtocolScheme::Opcua => COMMON_PROFILE_KEYS
            .iter()
            .chain(OPCUA_EXTRA_KEYS.iter())
            .copied()
            .collect(),
        ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => COMMON_PROFILE_KEYS
            .iter()
            .chain(MQTT_EXTRA_KEYS.iter())
            .copied()
            .collect(),
        ProtocolScheme::Modbus | ProtocolScheme::Modbuss => COMMON_PROFILE_KEYS
            .iter()
            .chain(MODBUS_EXTRA_KEYS.iter())
            .copied()
            .collect(),
        ProtocolScheme::Sim => Vec::new(),
    };
    reject_unknown_keys(map, &allowed_keys, ctx)?;

    let allowed_endpoints = parse_allowed_endpoints(map, protocol, ctx)?;
    let allow_insecure_plaintext = match get_field(map, "allow_insecure_plaintext") {
        Some(raw) => expect_bool(raw, &format!("{ctx}.allow_insecure_plaintext"))?,
        None => false,
    };
    let timeout_override =
        optional_positive_u64(map, "request_timeout_ms", ctx)?.map(Duration::from_millis);

    let settings = match protocol {
        ProtocolScheme::Opcua => ProtocolProfile::Opcua(parse_opcua_profile(
            map,
            ctx,
            allow_insecure_plaintext,
            timeout_override.unwrap_or(DEFAULT_OPCUA_TIMEOUT),
            resolver,
        )?),
        ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
            let is_tls = protocol == ProtocolScheme::Mqtts;
            ProtocolProfile::Mqtt(parse_mqtt_profile(
                map,
                ctx,
                is_tls,
                allow_insecure_plaintext,
                timeout_override.unwrap_or(DEFAULT_MQTT_TIMEOUT),
                resolver,
            )?)
        }
        ProtocolScheme::Modbus | ProtocolScheme::Modbuss => {
            let is_tls = protocol == ProtocolScheme::Modbuss;
            ProtocolProfile::Modbus(parse_modbus_profile(
                map,
                ctx,
                is_tls,
                allow_insecure_plaintext,
                timeout_override.unwrap_or(DEFAULT_MODBUS_TIMEOUT),
                resolver,
            )?)
        }
        ProtocolScheme::Sim => return Err(format!("{ctx}: invalid protocol")),
    };

    Ok(ConnectionProfile {
        protocol,
        allowed_endpoints,
        settings,
    })
}

fn parse_allowed_endpoints(
    map: &YamlHash,
    protocol: ProtocolScheme,
    ctx: &str,
) -> Result<BTreeSet<EndpointUri>, String> {
    let raw = require_field(map, "allowed_endpoints", ctx)?;
    let list = expect_array(raw, &format!("{ctx}.allowed_endpoints"))?;
    if list.is_empty() {
        return Err(format!("{ctx}.allowed_endpoints must not be empty"));
    }
    let mut out = BTreeSet::new();
    for (idx, item) in list.iter().enumerate() {
        let ep_str = expect_str(item, &format!("{ctx}.allowed_endpoints[{idx}]"))?;
        let uri = EndpointUri::parse(ep_str).map_err(|err| err.to_string())?;
        if uri.scheme() != protocol {
            return Err(format!(
                "{ctx}.allowed_endpoints[{idx}]: `{uri}` scheme `{}` does not match profile protocol `{protocol}`",
                uri.scheme()
            ));
        }
        drop(extract_host_for_egress(&uri).map_err(|err| format!("{ctx}: {err}"))?);
        let _inserted: bool = out.insert(uri);
    }
    Ok(out)
}

fn parse_opcua_profile(
    map: &YamlHash,
    ctx: &str,
    allow_insecure_plaintext: bool,
    request_timeout: Duration,
    resolver: &EnvAndCertResolver,
) -> Result<OpcuaProfileSettings, String> {
    let policy_str = expect_str(
        require_field(map, "security_policy", ctx)?,
        &format!("{ctx}.security_policy"),
    )?;
    let security_policy = match policy_str {
        "none" => OpcuaSecurityPolicyKind::None,
        "basic256sha256" => OpcuaSecurityPolicyKind::Basic256Sha256,
        "aes128_sha256_rsaoaep" => OpcuaSecurityPolicyKind::Aes128Sha256RsaOaep,
        "aes256_sha256_rsapss" => OpcuaSecurityPolicyKind::Aes256Sha256RsaPss,
        other => {
            return Err(format!(
                "{ctx}: unsupported OPC-UA security_policy `{other}`"
            ));
        }
    };
    let mode_str = expect_str(
        require_field(map, "security_mode", ctx)?,
        &format!("{ctx}.security_mode"),
    )?;
    let security_mode = match mode_str {
        "none" => OpcuaSecurityModeKind::None,
        "sign" => OpcuaSecurityModeKind::Sign,
        "sign_and_encrypt" => OpcuaSecurityModeKind::SignAndEncrypt,
        other => return Err(format!("{ctx}: unsupported OPC-UA security_mode `{other}`")),
    };

    validate_opcua_policy_mode(
        ctx,
        security_policy,
        security_mode,
        allow_insecure_plaintext,
    )?;

    let client_cert_bytes = optional_cert(map, "client_cert_path", ctx, resolver)?;
    let client_key_bytes =
        optional_cert(map, "client_key_path", ctx, resolver)?.map(Zeroizing::new);
    let server_trust_cert_bytes = optional_cert(map, "server_trust_cert_path", ctx, resolver)?;
    if client_cert_bytes.is_some() != client_key_bytes.is_some() {
        return Err(format!(
            "{ctx}: client_cert_path and client_key_path must be paired together"
        ));
    }
    if security_policy != OpcuaSecurityPolicyKind::None
        && (client_cert_bytes.is_none() || server_trust_cert_bytes.is_none())
    {
        return Err(format!(
            "{ctx}: secure OPC-UA policy requires client_cert_path, client_key_path, and server_trust_cert_path"
        ));
    }

    let expected_server_app_uri = match get_field(map, "expected_server_app_uri") {
        Some(raw) => Some(expect_non_empty_str(
            raw,
            &format!("{ctx}.expected_server_app_uri"),
        )?),
        None => None,
    };
    let auth = match get_field(map, "auth") {
        Some(node) => parse_opcua_auth(node, ctx, resolver)?,
        None => ResolvedOpcuaAuth::Anonymous,
    };
    if matches!(auth, ResolvedOpcuaAuth::X509Certificate) && client_cert_bytes.is_none() {
        return Err(format!(
            "{ctx}: x509 auth requires client_cert_path and client_key_path"
        ));
    }

    Ok(OpcuaProfileSettings {
        security_policy,
        security_mode,
        client_cert_bytes,
        client_key_bytes,
        server_trust_cert_bytes,
        expected_server_app_uri,
        auth,
        request_timeout,
    })
}

fn validate_opcua_policy_mode(
    ctx: &str,
    policy: OpcuaSecurityPolicyKind,
    mode: OpcuaSecurityModeKind,
    allow_insecure_plaintext: bool,
) -> Result<(), String> {
    match (policy, mode) {
        (OpcuaSecurityPolicyKind::None, OpcuaSecurityModeKind::None) => {
            if !allow_insecure_plaintext {
                return Err(format!(
                    "{ctx}: OPC-UA security_policy=none / security_mode=none requires allow_insecure_plaintext: true"
                ));
            }
            Ok(())
        }
        (OpcuaSecurityPolicyKind::None, _) | (_, OpcuaSecurityModeKind::None) => Err(format!(
            "{ctx}: mismatched OPC-UA security_policy `{}` and security_mode `{}`",
            policy.as_str(),
            mode.as_str()
        )),
        (_, _) if allow_insecure_plaintext => Err(format!(
            "{ctx}: allow_insecure_plaintext: true is invalid with secure OPC-UA policy `{}`",
            policy.as_str()
        )),
        (_, _) => Ok(()),
    }
}

fn parse_opcua_auth(
    node: &Yaml,
    parent_ctx: &str,
    resolver: &EnvAndCertResolver,
) -> Result<ResolvedOpcuaAuth, String> {
    let ctx = format!("{parent_ctx}.auth");
    let map = expect_hash(node, &ctx)?;
    reject_unknown_keys(map, OPCUA_AUTH_KEYS, &ctx)?;
    let kind = expect_str(require_field(map, "type", &ctx)?, &format!("{ctx}.type"))?;
    match kind {
        "anonymous" => Ok(ResolvedOpcuaAuth::Anonymous),
        "x509" => Ok(ResolvedOpcuaAuth::X509Certificate),
        "username_password" => {
            let username = expect_non_empty_str(
                require_field(map, "username", &ctx)?,
                &format!("{ctx}.username"),
            )?;
            let env_name = expect_str(
                require_field(map, "password_env", &ctx)?,
                &format!("{ctx}.password_env"),
            )?;
            let password = resolver.resolve_secret_env(env_name, &ctx)?;
            Ok(ResolvedOpcuaAuth::UsernamePassword { username, password })
        }
        other => Err(format!("{ctx}: unsupported OPC-UA auth type `{other}`")),
    }
}

fn parse_mqtt_profile(
    map: &YamlHash,
    ctx: &str,
    is_tls: bool,
    allow_insecure_plaintext: bool,
    request_timeout: Duration,
    resolver: &EnvAndCertResolver,
) -> Result<MqttProfileSettings, String> {
    if is_tls && allow_insecure_plaintext {
        return Err(format!(
            "{ctx}: allow_insecure_plaintext: true is invalid for mqtts"
        ));
    }
    if !is_tls && !allow_insecure_plaintext {
        return Err(format!(
            "{ctx}: plain mqtt profile requires allow_insecure_plaintext: true (prefer mqtts)"
        ));
    }

    let protocol_version = match get_field(map, "protocol_version") {
        Some(raw) => match expect_str(raw, &format!("{ctx}.protocol_version"))? {
            "v311" => MqttProtocolVersion::V311,
            "v5" => MqttProtocolVersion::V5,
            other => {
                return Err(format!(
                    "{ctx}: unsupported MQTT protocol_version `{other}`"
                ));
            }
        },
        None => MqttProtocolVersion::V5,
    };
    let client_id = match get_field(map, "client_id") {
        Some(raw) => Some(expect_non_empty_str(raw, &format!("{ctx}.client_id"))?),
        None => None,
    };
    let max_payload_age = match optional_positive_u64(map, "max_payload_age_ms", ctx)? {
        Some(ms) => Some(Duration::from_millis(ms)),
        None => Some(Duration::from_millis(DEFAULT_MQTT_MAX_PAYLOAD_AGE_MS)),
    };

    let (ca_cert_pem, client_cert_pem, client_key_pem, server_name, min_tls_version) =
        parse_mqtt_tls_block(map, ctx, is_tls, resolver)?;

    let auth = match get_field(map, "auth") {
        Some(node) => parse_mqtt_auth(node, ctx, resolver)?,
        None => ResolvedMqttAuth::Anonymous,
    };

    Ok(MqttProfileSettings {
        is_tls,
        protocol_version,
        client_id,
        max_payload_age,
        request_timeout,
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
        server_name,
        min_tls_version,
        auth,
    })
}

type ParsedMqttTls = (
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Zeroizing<Vec<u8>>>,
    Option<String>,
    MinTlsVersion,
);

fn parse_mqtt_tls_block(
    map: &YamlHash,
    parent_ctx: &str,
    is_tls: bool,
    resolver: &EnvAndCertResolver,
) -> Result<ParsedMqttTls, String> {
    let Some(tls_node) = get_field(map, "tls") else {
        if is_tls {
            return Err(format!("{parent_ctx}: mqtts profile requires `tls` block"));
        }
        return Ok((None, None, None, None, MinTlsVersion::Tls12));
    };
    if !is_tls {
        return Err(format!(
            "{parent_ctx}: `tls` block is invalid for plaintext mqtt profile"
        ));
    }
    let ctx = format!("{parent_ctx}.tls");
    let tls_map = expect_hash(tls_node, &ctx)?;
    reject_unknown_keys(tls_map, MQTT_TLS_KEYS, &ctx)?;

    let ca_cert_rel = expect_str(
        require_field(tls_map, "ca_cert_path", &ctx)?,
        &format!("{ctx}.ca_cert_path"),
    )?;
    let ca_cert_pem = Some(resolver.read_cert_bytes(ca_cert_rel, &ctx)?);
    let client_cert_pem = optional_cert(tls_map, "client_cert_path", &ctx, resolver)?;
    let client_key_pem =
        optional_cert(tls_map, "client_key_path", &ctx, resolver)?.map(Zeroizing::new);
    if client_cert_pem.is_some() != client_key_pem.is_some() {
        return Err(format!(
            "{ctx}: client_cert_path and client_key_path must be paired together"
        ));
    }
    let server_name = match get_field(tls_map, "server_name") {
        Some(raw) => Some(expect_non_empty_str(raw, &format!("{ctx}.server_name"))?),
        None => None,
    };
    let min_tls_version = match get_field(tls_map, "min_tls_version") {
        Some(raw) => match expect_str(raw, &format!("{ctx}.min_tls_version"))? {
            "1.2" => MinTlsVersion::Tls12,
            "1.3" => MinTlsVersion::Tls13,
            other => return Err(format!("{ctx}: unsupported min_tls_version `{other}`")),
        },
        None => MinTlsVersion::Tls12,
    };
    Ok((
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
        server_name,
        min_tls_version,
    ))
}

fn parse_mqtt_auth(
    node: &Yaml,
    parent_ctx: &str,
    resolver: &EnvAndCertResolver,
) -> Result<ResolvedMqttAuth, String> {
    let ctx = format!("{parent_ctx}.auth");
    let map = expect_hash(node, &ctx)?;
    reject_unknown_keys(map, MQTT_AUTH_KEYS, &ctx)?;
    let kind = expect_str(require_field(map, "type", &ctx)?, &format!("{ctx}.type"))?;
    match kind {
        "anonymous" => Ok(ResolvedMqttAuth::Anonymous),
        "username_password" => {
            let username = expect_non_empty_str(
                require_field(map, "username", &ctx)?,
                &format!("{ctx}.username"),
            )?;
            let env_name = expect_str(
                require_field(map, "password_env", &ctx)?,
                &format!("{ctx}.password_env"),
            )?;
            let password = resolver.resolve_secret_env(env_name, &ctx)?;
            Ok(ResolvedMqttAuth::UsernamePassword { username, password })
        }
        other => Err(format!("{ctx}: unsupported MQTT auth type `{other}`")),
    }
}

fn parse_modbus_profile(
    map: &YamlHash,
    ctx: &str,
    is_tls: bool,
    allow_insecure_plaintext: bool,
    request_timeout: Duration,
    resolver: &EnvAndCertResolver,
) -> Result<ModbusProfileSettings, String> {
    if is_tls && allow_insecure_plaintext {
        return Err(format!(
            "{ctx}: allow_insecure_plaintext: true is invalid for modbuss"
        ));
    }
    if !is_tls && !allow_insecure_plaintext {
        return Err(format!(
            "{ctx}: plain modbus profile requires allow_insecure_plaintext: true (prefer modbuss)"
        ));
    }
    let allow_broadcast_unit_id = match get_field(map, "allow_broadcast_unit_id") {
        Some(raw) => expect_bool(raw, &format!("{ctx}.allow_broadcast_unit_id"))?,
        None => false,
    };
    let allow_reserved_unit_ids = match get_field(map, "allow_reserved_unit_ids") {
        Some(raw) => expect_bool(raw, &format!("{ctx}.allow_reserved_unit_ids"))?,
        None => false,
    };

    let (ca_cert_pem, client_cert_pem, client_key_pem) = if is_tls {
        let tls_ctx = format!("{ctx}.tls");
        let tls_node = require_field(map, "tls", ctx)?;
        let tls_map = expect_hash(tls_node, &tls_ctx)?;
        reject_unknown_keys(tls_map, MODBUS_TLS_KEYS, &tls_ctx)?;
        let ca_rel = expect_str(
            require_field(tls_map, "ca_cert_path", &tls_ctx)?,
            &format!("{tls_ctx}.ca_cert_path"),
        )?;
        let ca_cert_pem = Some(resolver.read_cert_bytes(ca_rel, &tls_ctx)?);
        let client_cert_pem = optional_cert(tls_map, "client_cert_path", &tls_ctx, resolver)?;
        let client_key_pem =
            optional_cert(tls_map, "client_key_path", &tls_ctx, resolver)?.map(Zeroizing::new);
        if client_cert_pem.is_some() != client_key_pem.is_some() {
            return Err(format!(
                "{tls_ctx}: client_cert_path and client_key_path must be paired together"
            ));
        }
        (ca_cert_pem, client_cert_pem, client_key_pem)
    } else {
        if get_field(map, "tls").is_some() {
            return Err(format!(
                "{ctx}: `tls` block is invalid for plaintext modbus profile"
            ));
        }
        (None, None, None)
    };

    Ok(ModbusProfileSettings {
        is_tls,
        request_timeout,
        allow_broadcast_unit_id,
        allow_reserved_unit_ids,
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
    })
}

fn optional_cert(
    map: &YamlHash,
    key: &str,
    ctx: &str,
    resolver: &EnvAndCertResolver,
) -> Result<Option<Vec<u8>>, String> {
    let Some(raw) = get_field(map, key) else {
        return Ok(None);
    };
    let rel = expect_non_empty_str(raw, &format!("{ctx}.{key}"))?;
    resolver
        .read_cert_bytes(&rel, &format!("{ctx}.{key}"))
        .map(Some)
}

fn reject_unknown_keys(map: &YamlHash, allowed: &[&str], context: &str) -> Result<(), String> {
    for key in map.keys() {
        let key_str = match key {
            Yaml::String(s) => s.as_str(),
            Yaml::Real(_)
            | Yaml::Integer(_)
            | Yaml::Boolean(_)
            | Yaml::Array(_)
            | Yaml::Hash(_)
            | Yaml::Alias(_)
            | Yaml::Null
            | Yaml::BadValue => return Err(format!("{context}: mapping keys must be strings")),
        };
        if !allowed.contains(&key_str) {
            return Err(format!("unknown {context} key `{key_str}`"));
        }
    }
    Ok(())
}

fn get_field<'a>(map: &'a YamlHash, key: &str) -> Option<&'a Yaml> {
    map.get(&Yaml::String(key.to_owned()))
}

fn require_field<'a>(map: &'a YamlHash, key: &str, context: &str) -> Result<&'a Yaml, String> {
    get_field(map, key).ok_or_else(|| format!("{context}: missing required key `{key}`"))
}

fn expect_hash<'a>(node: &'a Yaml, context: &str) -> Result<&'a YamlHash, String> {
    match node {
        Yaml::Hash(map) => Ok(map),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(format!("{context} must be a mapping")),
    }
}

fn expect_array<'a>(node: &'a Yaml, context: &str) -> Result<&'a [Yaml], String> {
    match node {
        Yaml::Array(items) => Ok(items.as_slice()),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(format!("{context} must be a list")),
    }
}

fn expect_str<'a>(node: &'a Yaml, context: &str) -> Result<&'a str, String> {
    match node {
        Yaml::String(text) => Ok(text.as_str()),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(format!("{context} must be a string")),
    }
}

fn expect_non_empty_str(node: &Yaml, context: &str) -> Result<String, String> {
    let val = expect_str(node, context)?.trim();
    if val.is_empty() {
        return Err(format!("{context} must not be empty"));
    }
    Ok(val.to_owned())
}

fn expect_bool(node: &Yaml, context: &str) -> Result<bool, String> {
    match node {
        Yaml::Boolean(val) => Ok(*val),
        Yaml::Real(_)
        | Yaml::Integer(_)
        | Yaml::String(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => Err(format!("{context} must be a boolean")),
    }
}

fn optional_positive_u64(map: &YamlHash, key: &str, context: &str) -> Result<Option<u64>, String> {
    let Some(node) = get_field(map, key) else {
        return Ok(None);
    };
    let field_ctx = format!("{context}.{key}");
    let raw = match node {
        Yaml::Integer(val) => *val,
        Yaml::Real(_)
        | Yaml::String(_)
        | Yaml::Boolean(_)
        | Yaml::Array(_)
        | Yaml::Hash(_)
        | Yaml::Alias(_)
        | Yaml::Null
        | Yaml::BadValue => return Err(format!("{field_ctx} must be an integer")),
    };
    let val = u64::try_from(raw)
        .map_err(|err| format!("{field_ctx} must be a non-negative integer: {err}"))?;
    if val == 0 {
        return Err(format!("{field_ctx} must be greater than 0"));
    }
    Ok(Some(val))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use ot_mcp_gate_core::domain::policy::{ConnectionProfileName, EndpointUri};
    use ot_mcp_gate_outbound::policy_store::parse_policy_yaml;
    use tempfile::tempdir;

    use super::ConnectionsConfig;

    #[test]
    fn parses_secure_profiles_resolves_jailed_certs_and_redacts_secrets() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(certs_dir.join("client")).unwrap();
        fs::create_dir_all(certs_dir.join("trusted")).unwrap();
        fs::create_dir_all(certs_dir.join("ca")).unwrap();
        fs::write(certs_dir.join("client/gate.der"), b"CLIENT_CERT").unwrap();
        fs::write(certs_dir.join("client/gate.key"), b"PRIVATE_KEY_SECRET").unwrap();
        fs::write(certs_dir.join("trusted/plc.der"), b"SERVER_CERT").unwrap();
        fs::write(certs_dir.join("ca/root.pem"), b"CA_CERT").unwrap();

        let yaml = r#"
egress:
  allow_loopback: false
  allowed_cidrs:
    - "10.20.0.0/16"
profiles:
  line1-opcua:
    protocol: opcua
    allowed_endpoints:
      - "opc.tcp://10.20.1.10:4840"
    security_policy: aes256_sha256_rsapss
    security_mode: sign_and_encrypt
    client_cert_path: "client/gate.der"
    client_key_path: "client/gate.key"
    server_trust_cert_path: "trusted/plc.der"
    expected_server_app_uri: "urn:plc:server"
    auth:
      type: username_password
      username: "ot-reader"
      password_env: "OT_MCP_GATE_OT_LINE1_PASS"
  plant-mqtts:
    protocol: mqtts
    allowed_endpoints:
      - "mqtts://10.20.1.20:8883"
    tls:
      ca_cert_path: "ca/root.pem"
      min_tls_version: "1.3"
"#;
        let mut envs = BTreeMap::new();
        drop(envs.insert(
            "OT_MCP_GATE_OT_LINE1_PASS".to_owned(),
            "super-secret-ot-pass".to_owned(),
        ));
        let cfg = ConnectionsConfig::parse_for_test(yaml, Some(&certs_dir), envs).unwrap();

        let opc_name = ConnectionProfileName::parse("line1-opcua").unwrap();
        let opc_ep = EndpointUri::parse("opc.tcp://10.20.1.10:4840").unwrap();
        let opc = cfg.resolve_profile(&opc_name, &opc_ep).unwrap();
        assert_eq!(
            opc.security_label(),
            "opcua:aes256_sha256_rsapss:sign_and_encrypt:username_password"
        );
        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("super-secret-ot-pass"));
        assert!(!debug_str.contains("PRIVATE_KEY_SECRET"));

        let mq_name = ConnectionProfileName::parse("plant-mqtts").unwrap();
        let mq_ep = EndpointUri::parse("mqtts://10.20.1.20:8883").unwrap();
        assert_eq!(
            cfg.resolve_profile(&mq_name, &mq_ep)
                .unwrap()
                .security_label(),
            "mqtts:tls1.3:tls:anonymous"
        );
        assert_eq!(cfg.egress.allowed_cidrs.len(), 1);
    }

    #[test]
    fn rejects_secret_prefix_escape_path_traversal_and_insecure_defaults() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(dir.path().join("outside.pem"), b"OUTSIDE").unwrap();

        let mut envs = BTreeMap::new();
        drop(envs.insert("OT_MCP_GATE_MCP_TOKEN".to_owned(), "leak".to_owned()));

        let bad_env_yaml = r#"
profiles:
  p1:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://10.20.0.5:4840"]
    allow_insecure_plaintext: true
    security_policy: none
    security_mode: none
    auth:
      type: username_password
      username: "u"
      password_env: "OT_MCP_GATE_MCP_TOKEN"
"#;
        let err = ConnectionsConfig::parse_for_test(bad_env_yaml, Some(&certs_dir), envs.clone())
            .unwrap_err();
        assert!(err.contains("OT_MCP_GATE_OT_"));

        let traversal_yaml = r#"
profiles:
  p1:
    protocol: mqtts
    allowed_endpoints: ["mqtts://10.20.0.6:8883"]
    tls:
      ca_cert_path: "../outside.pem"
"#;
        assert!(
            ConnectionsConfig::parse_for_test(traversal_yaml, Some(&certs_dir), envs.clone())
                .unwrap_err()
                .contains("parent/root")
        );

        let insecure_opcua = r#"
profiles:
  p1:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://10.20.0.5:4840"]
    security_policy: none
    security_mode: none
"#;
        assert!(
            ConnectionsConfig::parse_for_test(insecure_opcua, Some(&certs_dir), envs)
                .unwrap_err()
                .contains("allow_insecure_plaintext")
        );
    }

    #[test]
    fn validate_against_policy_blocks_unauthorized_endpoint_redirection() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();

        let conn_yaml = r#"
egress:
  allowed_cidrs: ["10.20.0.0/16"]
profiles:
  plant-mqtts:
    protocol: mqtts
    allowed_endpoints: ["mqtts://10.20.1.20:8883"]
    tls:
      ca_cert_path: "ca.pem"
"#;
        let cfg = ConnectionsConfig::parse_for_test(conn_yaml, Some(&certs_dir), BTreeMap::new())
            .unwrap();

        let hijacked_policy = parse_policy_yaml(
            "
assets:
  - path: acme/line1
    endpoint: mqtts://10.20.1.99:8883
    connection_profile: plant-mqtts
    max_polls_per_second: 1
    tags: []
",
        )
        .unwrap();
        let err = cfg.validate_against_policy(&hijacked_policy).unwrap_err();
        assert!(err.to_string().contains("allowed_endpoints"));
    }

    #[test]
    fn covers_all_protocols_connector_conversions_debug_and_labels() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY_SECRET").unwrap();

        let yaml = r#"
egress:
  allow_loopback: true
profiles:
  opc-x509:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://127.0.0.1:4840"]
    security_policy: basic256sha256
    security_mode: sign
    client_cert_path: "client.pem"
    client_key_path: "client.key"
    server_trust_cert_path: "ca.pem"
    auth:
      type: x509
  opc-128:
    protocol: opcua
    allowed_endpoints: ["opcua://127.0.0.1:4840"]
    security_policy: aes128_sha256_rsaoaep
    security_mode: sign_and_encrypt
    client_cert_path: "client.pem"
    client_key_path: "client.key"
    server_trust_cert_path: "ca.pem"
  opc-plain:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://127.0.0.1:4841"]
    allow_insecure_plaintext: true
    security_policy: none
    security_mode: none
  mq-plain:
    protocol: mqtt
    allowed_endpoints: ["mqtt://127.0.0.1:1883"]
    allow_insecure_plaintext: true
    protocol_version: v311
    client_id: "gate-v3"
    max_payload_age_ms: 5000
    request_timeout_ms: 2500
    auth:
      type: username_password
      username: "mq"
      password_env: "OT_MCP_GATE_OT_MQ"
  mq-mtls:
    protocol: mqtts
    allowed_endpoints: ["mqtts://127.0.0.1:8883"]
    tls:
      ca_cert_path: "ca.pem"
      client_cert_path: "client.pem"
      client_key_path: "client.key"
      server_name: "broker.local"
      min_tls_version: "1.2"
  mb-plain:
    protocol: modbus
    allowed_endpoints: ["modbus://127.0.0.1:502/1"]
    allow_insecure_plaintext: true
    allow_broadcast_unit_id: true
  mb-mtls:
    protocol: modbuss
    allowed_endpoints: ["modbuss://127.0.0.1:802/1"]
    tls:
      ca_cert_path: "ca.pem"
      client_cert_path: "client.pem"
      client_key_path: "client.key"
  mb-tls:
    protocol: modbuss
    allowed_endpoints: ["modbuss://127.0.0.1:803/1"]
    tls:
      ca_cert_path: "ca.pem"
"#;
        let conn_path = dir.path().join("connections.yaml");
        fs::write(&conn_path, yaml).unwrap();

        let mut envs = BTreeMap::new();
        drop(envs.insert("OT_MCP_GATE_OT_MQ".to_owned(), "secret-mq".to_owned()));
        let cfg = ConnectionsConfig::parse_for_test(yaml, Some(&certs_dir), envs).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("secret-mq"));
        assert!(!dbg.contains("KEY_SECRET"));
        assert!(dbg.contains("OpcuaProfileSettings"));
        assert!(dbg.contains("MqttProfileSettings"));
        assert!(dbg.contains("ModbusProfileSettings"));
        assert!(dbg.contains("has_client_key: true"));
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("X509Certificate"));
        assert!(cfg.egress.allow_loopback);
        assert_resolved_profiles(&cfg);
        let err_load =
            ConnectionsConfig::load_file(&dir.path().join("missing.yaml"), None).unwrap_err();
        assert!(err_load.contains("failed to read"));
    }

    #[test]
    fn resolved_auth_debug_formats_anonymous_variants() {
        assert!(format!("{:?}", super::ResolvedOpcuaAuth::Anonymous).contains("Anonymous"));
        assert!(format!("{:?}", super::ResolvedMqttAuth::Anonymous).contains("Anonymous"));
    }

    fn assert_resolved_profiles(cfg: &ConnectionsConfig) {
        use ot_mcp_gate_outbound::modbus::ModbusConfig;
        use ot_mcp_gate_outbound::mqtt::config::MqttAuth;
        use ot_mcp_gate_outbound::opcua::client::OpcuaAuth;

        let cases = [
            (
                "opc-x509",
                "opc.tcp://127.0.0.1:4840",
                "opcua:basic256sha256:sign:x509",
            ),
            (
                "opc-128",
                "opcua://127.0.0.1:4840",
                "opcua:aes128_sha256_rsaoaep:sign_and_encrypt:anonymous",
            ),
            (
                "opc-plain",
                "opc.tcp://127.0.0.1:4841",
                "opcua:none:none:anonymous",
            ),
            (
                "mq-plain",
                "mqtt://127.0.0.1:1883",
                "mqtt:plaintext_opted_in:username_password",
            ),
            (
                "mq-mtls",
                "mqtts://127.0.0.1:8883",
                "mqtts:tls1.2:mtls:anonymous",
            ),
            (
                "mb-plain",
                "modbus://127.0.0.1:502/1",
                "modbus:plaintext_opted_in",
            ),
            ("mb-mtls", "modbuss://127.0.0.1:802/1", "modbuss:mtls"),
            ("mb-tls", "modbuss://127.0.0.1:803/1", "modbuss:tls"),
        ];
        for (name, ep, expected_label) in cases {
            let prof_name = ConnectionProfileName::parse(name).unwrap();
            let ep_uri = EndpointUri::parse(ep).unwrap();
            let resolved = cfg.resolve_profile(&prof_name, &ep_uri).unwrap();
            assert_eq!(resolved.security_label(), expected_label);
            match &resolved.settings {
                super::ProtocolProfile::Opcua(o) => {
                    let c = o.to_connector_config();
                    if name == "opc-x509" {
                        assert_eq!(c.auth, OpcuaAuth::X509Certificate);
                    }
                }
                super::ProtocolProfile::Modbus(m) => {
                    let mc: ModbusConfig = m.to_connector_config().unwrap();
                    assert_eq!(mc.tls.is_some(), name != "mb-plain");
                }
                super::ProtocolProfile::Mqtt(q) => {
                    let auth = q.auth.to_connector_auth();
                    if name == "mq-plain" {
                        assert!(matches!(auth, MqttAuth::UsernamePassword { .. }));
                    } else {
                        assert_eq!(auth, MqttAuth::Anonymous);
                    }
                    let _min = q.min_tls_version.to_mqtt_min_version();
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_profiles_missing_certs_dir_symlinks_and_mismatches() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY").unwrap();

        for (label, bad_yaml) in [
            (
                "plain-mqtt-no-optin",
                "profiles:\n  p:\n    protocol: mqtt\n    allowed_endpoints: [\"mqtt://10.0.0.1:1883\"]\n",
            ),
            (
                "plain-mqtt-with-tls",
                "profiles:\n  p:\n    protocol: mqtt\n    allowed_endpoints: [\"mqtt://10.0.0.1:1883\"]\n    allow_insecure_plaintext: true\n    tls:\n      ca_cert_path: \"ca.pem\"\n",
            ),
            (
                "plain-modbus-no-optin",
                "profiles:\n  p:\n    protocol: modbus\n    allowed_endpoints: [\"modbus://10.0.0.1:502/1\"]\n",
            ),
            (
                "plain-modbus-with-tls",
                "profiles:\n  p:\n    protocol: modbus\n    allowed_endpoints: [\"modbus://10.0.0.1:502/1\"]\n    allow_insecure_plaintext: true\n    tls:\n      ca_cert_path: \"ca.pem\"\n",
            ),
            (
                "mqtt-zero-age",
                "profiles:\n  p:\n    protocol: mqtt\n    allowed_endpoints: [\"mqtt://10.0.0.1:1883\"]\n    allow_insecure_plaintext: true\n    max_payload_age_ms: 0\n",
            ),
            (
                "mqtt-bad-ver",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    protocol_version: v9\n    tls:\n      ca_cert_path: \"ca.pem\"\n",
            ),
            (
                "opcua-missing-server-cert",
                "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: sign\n    client_cert_path: \"client.pem\"\n    client_key_path: \"client.key\"\n",
            ),
            (
                "opcua-secure-with-insecure-flag",
                "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    allow_insecure_plaintext: true\n    security_policy: basic256sha256\n    security_mode: sign\n    client_cert_path: \"client.pem\"\n    client_key_path: \"client.key\"\n    server_trust_cert_path: \"ca.pem\"\n",
            ),
            (
                "unknown-profile-key",
                "profiles:\n  p:\n    protocol: modbus\n    allowed_endpoints: [\"modbus://10.0.0.1:502/1\"]\n    allow_insecure_plaintext: true\n    bogus_key: true\n",
            ),
            (
                "opcua-empty-endpoints",
                "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: []\n    allow_insecure_plaintext: true\n    security_policy: none\n    security_mode: none\n",
            ),
            (
                "sim-profile",
                "profiles:\n  p:\n    protocol: sim\n    allowed_endpoints: [\"sim://demo\"]\n",
            ),
            (
                "abs-cert-path",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"/etc/ca.pem\"\n",
            ),
            (
                "empty-env-secret",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n    auth:\n      type: username_password\n      username: \"u\"\n      password_env: \"OT_MCP_GATE_OT_EMPTY\"\n",
            ),
        ] {
            let mut envs = BTreeMap::new();
            drop(envs.insert("OT_MCP_GATE_OT_EMPTY".to_owned(), String::new()));
            let err = ConnectionsConfig::parse_for_test(bad_yaml, Some(&certs_dir), envs)
                .expect_err(label);
            assert_ne!(err, "");
        }

        let no_certs_dir_yaml = "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n";
        drop(
            ConnectionsConfig::parse_for_test(no_certs_dir_yaml, None, BTreeMap::new())
                .unwrap_err(),
        );
    }

    #[test]
    fn rejects_policy_mismatches_unknown_auth_and_yaml_type_errors() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        let file_not_dir = dir.path().join("plain.txt");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(&file_not_dir, b"x").unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY").unwrap();

        drop(ConnectionsConfig::load_file(&dir.path().join("missing.yaml"), None).unwrap_err());
        drop(
            ConnectionsConfig::parse_for_test(
                "",
                Some(&dir.path().join("no_dir")),
                BTreeMap::new(),
            )
            .unwrap_err(),
        );
        drop(
            ConnectionsConfig::parse_for_test("", Some(&file_not_dir), BTreeMap::new())
                .unwrap_err(),
        );

        for bad_doc in [
            "",
            "[]",
            "unknown_top: true\n",
            "{1: 2}\n",
            "egress: []\n",
            "egress:\n  allowed_cidrs: \"nope\"\n",
            "egress:\n  allowed_cidrs: [123]\n",
            "egress:\n  allow_loopback: \"yes\"\n",
            "profiles:\n  p:\n    protocol: \"\"\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    allow_insecure_plaintext: true\n    security_policy: none\n    security_mode: none\n    keep_alive_secs: -1\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    allow_insecure_plaintext: true\n    security_policy: none\n    security_mode: none\n    keep_alive_secs: \"ten\"\n",
        ] {
            drop(
                ConnectionsConfig::parse_for_test(bad_doc, Some(&certs_dir), BTreeMap::new())
                    .unwrap_err(),
            );
        }

        let cfg = ConnectionsConfig::parse_for_test(
            "egress:\n  allow_loopback: false\nprofiles:\n  opc:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: sign_and_encrypt\n    client_cert_path: \"client.pem\"\n    client_key_path: \"client.key\"\n    server_trust_cert_path: \"ca.pem\"\n",
            Some(&certs_dir),
            BTreeMap::new(),
        ).unwrap();

        let sim_pol = parse_policy_yaml("assets:\n  - path: acme/line1\n    endpoint: sim://demo\n    max_polls_per_second: 1\n    tags: []\n").unwrap();
        cfg.validate_against_policy(&sim_pol).unwrap();

        let unk_ep = EndpointUri::parse("opc.tcp://10.0.0.2:4840").unwrap();
        drop(
            cfg.resolve_profile(&ConnectionProfileName::parse("missing").unwrap(), &unk_ep)
                .unwrap_err(),
        );
        drop(
            cfg.resolve_profile(
                &ConnectionProfileName::parse("opc").unwrap(),
                &EndpointUri::parse("mqtt://10.0.0.1:1883").unwrap(),
            )
            .unwrap_err(),
        );
        drop(
            cfg.resolve_profile(&ConnectionProfileName::parse("opc").unwrap(), &unk_ep)
                .unwrap_err(),
        );

        for bad_policy_yaml in [
            "assets:\n  - path: acme/line1\n    endpoint: opc.tcp://10.0.0.1:4840\n    connection_profile: missing\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/line1\n    endpoint: mqtt://10.0.0.1:1883\n    connection_profile: opc\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/line1\n    endpoint: opc.tcp://10.0.0.99:4840\n    connection_profile: opc\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/line1\n    endpoint: opc.tcp://127.0.0.1:4840\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
        ] {
            let p = parse_policy_yaml(bad_policy_yaml).unwrap();
            drop(cfg.validate_against_policy(&p).unwrap_err());
        }
    }

    #[test]
    fn rejects_protocol_tls_and_auth_misconfigurations() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY").unwrap();

        for (label, bad_yaml) in [
            (
                "opc-incompat",
                "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: none\n    security_mode: sign\n    allow_insecure_plaintext: true\n",
            ),
            (
                "opc-bad-auth",
                "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    allow_insecure_plaintext: true\n    security_policy: none\n    security_mode: none\n    auth:\n      type: bogus\n",
            ),
            (
                "mqtts-insec",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    allow_insecure_plaintext: true\n    tls:\n      ca_cert_path: \"ca.pem\"\n",
            ),
            (
                "mqtts-no-tls",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n",
            ),
            (
                "mqtts-unpair",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n      client_cert_path: \"client.pem\"\n",
            ),
            (
                "mqtts-bad-tls",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n      min_tls_version: \"1.0\"\n",
            ),
            (
                "mqtts-bad-auth",
                "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n    auth:\n      type: kerberos\n",
            ),
            (
                "mbs-insec",
                "profiles:\n  p:\n    protocol: modbuss\n    allowed_endpoints: [\"modbuss://10.0.0.1:802/1\"]\n    allow_insecure_plaintext: true\n    tls:\n      ca_cert_path: \"ca.pem\"\n",
            ),
            (
                "mbs-no-tls",
                "profiles:\n  p:\n    protocol: modbuss\n    allowed_endpoints: [\"modbuss://10.0.0.1:802/1\"]\n",
            ),
            (
                "mbs-unpair",
                "profiles:\n  p:\n    protocol: modbuss\n    allowed_endpoints: [\"modbuss://10.0.0.1:802/1\"]\n    tls:\n      ca_cert_path: \"ca.pem\"\n      client_key_path: \"client.key\"\n",
            ),
        ] {
            let err =
                ConnectionsConfig::parse_for_test(bad_yaml, Some(&certs_dir), BTreeMap::new())
                    .expect_err(label);
            assert_ne!(err, "");
        }

        let valid_v5 = ConnectionsConfig::parse_for_test(
            "profiles:\n  opc_anon:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    allow_insecure_plaintext: true\n    security_policy: none\n    security_mode: none\n    auth:\n      type: anonymous\n  opc_256:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: aes256_sha256_rsapss\n    security_mode: sign\n    client_cert_path: \"client.pem\"\n    client_key_path: \"client.key\"\n    server_trust_cert_path: \"ca.pem\"\n    auth:\n      type: username_password\n      username: \"op\"\n      password_env: \"OT_MCP_GATE_OT_PASS\"\n  mq_v5:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    protocol_version: v5\n    tls:\n      ca_cert_path: \"ca.pem\"\n      min_tls_version: \"1.3\"\n    auth:\n      type: anonymous\n",
            Some(&certs_dir),
            BTreeMap::from([("OT_MCP_GATE_OT_PASS".to_owned(), "pw".to_owned())]),
        ).unwrap();
        assert_eq!(valid_v5.profiles.len(), 3);
        if let Some(super::ProtocolProfile::Opcua(o)) = valid_v5
            .profiles
            .get(&ConnectionProfileName::parse("opc_256").unwrap())
            .map(|p| &p.settings)
        {
            drop(o.to_connector_config());
        }
        if let Some(super::ProtocolProfile::Mqtt(m)) = valid_v5
            .profiles
            .get(&ConnectionProfileName::parse("mq_v5").unwrap())
            .map(|p| &p.settings)
        {
            assert_eq!(
                m.min_tls_version.to_mqtt_min_version(),
                ot_mcp_gate_outbound::mqtt::config::MqttMinTlsVersion::Tls13
            );
        }

        for extra_bad in [
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"mqtt://10.0.0.1:1883\"]\n    allow_insecure_plaintext: true\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic128rsa15\n    security_mode: sign\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: encrypt_only\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: sign\n    client_cert_path: \"client.pem\"\n    server_trust_cert_path: \"ca.pem\"\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: sign\n    server_trust_cert_path: \"ca.pem\"\n    auth:\n      type: x509\n",
            "profiles:\n  p:\n    protocol: opcua\n    allowed_endpoints: [\"opc.tcp://10.0.0.1:4840\"]\n    security_policy: basic256sha256\n    security_mode: sign\n    client_cert_path: \"client.pem\"\n    client_key_path: \"client.key\"\n    server_trust_cert_path: \"ca.pem\"\n    auth:\n      type: username_password\n      username: \"u\"\n      password_env: \"OT_MCP_GATE_OT_UNSET\"\n",
        ] {
            drop(
                ConnectionsConfig::parse_for_test(extra_bad, Some(&certs_dir), BTreeMap::new())
                    .unwrap_err(),
            );
        }
    }

    #[test]
    fn rejects_missing_cert_files_and_symlinks_escaping_certs_dir() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        let missing_yaml = "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"missing.pem\"\n";
        let missing_err =
            ConnectionsConfig::parse_for_test(missing_yaml, Some(&certs_dir), BTreeMap::new())
                .unwrap_err();
        assert!(missing_err.contains("failed to access certificate"));

        #[cfg(unix)]
        {
            let outside = dir.path().join("outside.pem");
            fs::write(&outside, b"OUTSIDE").unwrap();
            std::os::unix::fs::symlink(&outside, certs_dir.join("escape.pem")).unwrap();
            let sym_yaml = "profiles:\n  p:\n    protocol: mqtts\n    allowed_endpoints: [\"mqtts://10.0.0.1:8883\"]\n    tls:\n      ca_cert_path: \"escape.pem\"\n";
            let sym_err =
                ConnectionsConfig::parse_for_test(sym_yaml, Some(&certs_dir), BTreeMap::new())
                    .unwrap_err();
            assert!(sym_err.contains("escapes --certs-dir"));
        }
    }

    #[test]
    fn validates_modbus_reserved_unit_ids_and_strict_opt_in_key() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();

        let bad_type_yaml = "profiles:\n  p:\n    protocol: modbus\n    allowed_endpoints: [\"modbus://10.0.0.1:502/248\"]\n    allow_insecure_plaintext: true\n    allow_reserved_unit_ids: \"yes\"\n";
        let bad_type_err =
            ConnectionsConfig::parse_for_test(bad_type_yaml, Some(&certs_dir), BTreeMap::new())
                .unwrap_err();
        assert!(bad_type_err.contains("allow_reserved_unit_ids"));

        let cfg = ConnectionsConfig::parse_for_test(
            "\
egress:
  allow_loopback: true
profiles:
  mb-default:
    protocol: modbus
    allowed_endpoints:
      - \"modbus://10.0.0.1:502/0\"
      - \"modbus://10.0.0.1:502/247\"
      - \"modbus://10.0.0.1:502/248\"
      - \"modbus://10.0.0.1:502/255\"
    allow_insecure_plaintext: true
  mb-reserved:
    protocol: modbus
    allowed_endpoints:
      - \"modbus://10.0.0.2:502/248\"
      - \"modbus://10.0.0.2:502/255\"
    allow_insecure_plaintext: true
    allow_reserved_unit_ids: true
  mbs-default:
    protocol: modbuss
    allowed_endpoints:
      - \"modbuss://10.0.0.3:802/248\"
    tls:
      ca_cert_path: \"ca.pem\"
  mbs-reserved:
    protocol: modbuss
    allowed_endpoints:
      - \"modbuss://10.0.0.4:802/255\"
    allow_reserved_unit_ids: true
    tls:
      ca_cert_path: \"ca.pem\"
",
            Some(&certs_dir),
            BTreeMap::new(),
        )
        .unwrap();

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("allow_reserved_unit_ids: false"));
        assert!(dbg.contains("allow_reserved_unit_ids: true"));

        let default_prof = &cfg.profiles[&ConnectionProfileName::parse("mb-default").unwrap()];
        let reserved_prof = &cfg.profiles[&ConnectionProfileName::parse("mb-reserved").unwrap()];
        match (&default_prof.settings, &reserved_prof.settings) {
            (super::ProtocolProfile::Modbus(d), super::ProtocolProfile::Modbus(r)) => {
                assert!(!d.to_connector_config().unwrap().allow_reserved_unit_ids);
                assert!(r.to_connector_config().unwrap().allow_reserved_unit_ids);
            }
            _ => panic!("expected Modbus profiles"),
        }

        for ok_policy in [
            "assets:\n  - path: acme/p247\n    endpoint: modbus://10.0.0.1:502/247\n    connection_profile: mb-default\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p247-plain\n    endpoint: modbus://10.0.0.9:502/247\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p0-default\n    endpoint: modbus://10.0.0.1:502/0\n    connection_profile: mb-default\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p0-plain\n    endpoint: modbus://10.0.0.9:502/0\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p248-opt\n    endpoint: modbus://10.0.0.2:502/248\n    connection_profile: mb-reserved\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p255-opt\n    endpoint: modbus://10.0.0.2:502/255\n    connection_profile: mb-reserved\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/mbs255-opt\n    endpoint: modbuss://10.0.0.4:802/255\n    connection_profile: mbs-reserved\n    max_polls_per_second: 1\n    tags: []\n",
        ] {
            let p = parse_policy_yaml(ok_policy).unwrap();
            cfg.validate_against_policy(&p).unwrap();
        }

        for bad_policy in [
            "assets:\n  - path: acme/p248-def\n    endpoint: modbus://10.0.0.1:502/248\n    connection_profile: mb-default\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p255-def\n    endpoint: modbus://10.0.0.1:502/255\n    connection_profile: mb-default\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/mbs248-def\n    endpoint: modbuss://10.0.0.3:802/248\n    connection_profile: mbs-default\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p248-plain\n    endpoint: modbus://10.0.0.9:502/248\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
            "assets:\n  - path: acme/p255-plain\n    endpoint: modbus://10.0.0.9:502/255\n    allow_insecure_plaintext: true\n    max_polls_per_second: 1\n    tags: []\n",
        ] {
            let p = parse_policy_yaml(bad_policy).unwrap();
            let err = cfg.validate_against_policy(&p).unwrap_err();
            assert!(
                err.to_string().contains("reserved unit ID")
                    && err.to_string().contains("allow_reserved_unit_ids"),
                "unexpected error for policy {bad_policy}: {err}"
            );
        }
    }
}
