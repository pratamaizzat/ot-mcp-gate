//! Composite outbound OT connector enforcing connection profiles and egress policy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{
    AssetConnectionPolicy, ConnectionProfileName, EndpointUri, Policy, ProtocolScheme,
};
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::{AssetTarget, OtConnector};
use ot_mcp_gate_outbound::modbus::ModbusConnector;
use ot_mcp_gate_outbound::modbus::address::parse_modbus_endpoint_full;
use ot_mcp_gate_outbound::mqtt::{
    MqttAuth, MqttConnector, MqttConnectorConfig, MqttMinTlsVersion, MqttProtocolVersion, MqttQos,
    parse_mqtt_endpoint,
};
use ot_mcp_gate_outbound::opcua::{OpcuaConnector, parse_opcua_endpoint};
use ot_mcp_gate_outbound::sim::SimConnector;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::connections::{ConnectionsConfig, ProtocolProfile};

/// Byte length of the per-process CSPRNG MQTT instance ID (40 bits, 10 hex chars).
pub(crate) const MQTT_INSTANCE_ID_BYTES: usize = 5;

const DEFAULT_MQTT_KEEP_ALIVE: Duration = Duration::from_secs(30);
const DEFAULT_MQTT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MQTT_MAX_AGE: Duration = Duration::from_secs(60);

type MqttClientKey = (EndpointUri, Option<ConnectionProfileName>);

/// Multiplexes OT connectors per asset/profile behind [`OtConnector`],
/// enforcing host-only connection profiles and DMZ egress guardrails.
#[derive(Debug)]
pub(crate) struct CompositeOtConnector {
    sim: Arc<SimConnector>,
    connections: Arc<ConnectionsConfig>,
    mqtt_instance_id: [u8; MQTT_INSTANCE_ID_BYTES],
    mqtt_clients: Mutex<BTreeMap<MqttClientKey, Arc<MqttConnector>>>,
    opcua_clients: Mutex<BTreeMap<Option<ConnectionProfileName>, Arc<OpcuaConnector>>>,
    policy_topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>>,
}

impl CompositeOtConnector {
    /// Creates a new [`CompositeOtConnector`] seeded with allowlisted MQTT topics
    /// and a per-process CSPRNG MQTT instance ID.
    #[must_use]
    pub(crate) fn new(
        sim: Arc<SimConnector>,
        initial_policy: &Policy,
        connections: Arc<ConnectionsConfig>,
        mqtt_instance_id: [u8; MQTT_INSTANCE_ID_BYTES],
    ) -> Self {
        Self {
            sim,
            connections,
            mqtt_instance_id,
            mqtt_clients: Mutex::new(BTreeMap::new()),
            opcua_clients: Mutex::new(BTreeMap::new()),
            policy_topics: Arc::new(RwLock::new(extract_mqtt_topics(initial_policy))),
        }
    }

    /// Returns a shared handle to the policy topic map for tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn policy_topics(&self) -> Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>> {
        Arc::clone(&self.policy_topics)
    }

    /// Returns whether no cached MQTT connectors are currently active.
    #[cfg(test)]
    pub(crate) async fn mqtt_clients_is_empty(&self) -> bool {
        self.mqtt_clients.lock().await.is_empty()
    }

    /// Updates `policy_topics` and refreshes live cached MQTT connectors in place
    /// under the `mqtt_clients` lock so policy saves cannot race with lazy connects.
    ///
    /// Connectors whose endpoint is removed or has no remaining topics have their
    /// allowlist and cache cleared, are evicted from `mqtt_clients`, and are shut
    /// down only when no concurrent caller still holds an `Arc`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the `policy_topics` lock is poisoned.
    pub(crate) async fn sync_mqtt_topics(
        &self,
        next_topics: BTreeMap<EndpointUri, BTreeSet<String>>,
    ) -> Result<(), GateError> {
        let mut guard = self.mqtt_clients.lock().await;
        {
            let mut topics_guard =
                self.policy_topics
                    .write()
                    .map_err(|_poison| GateError::InternalLockPoisoned {
                        context: "mqtt_policy_topics",
                    })?;
            *topics_guard = next_topics.clone();
        }
        let mut evicted_keys = Vec::new();
        let mut join_set = tokio::task::JoinSet::new();
        for (key, client) in guard.iter() {
            let desired = next_topics.get(&key.0).cloned().unwrap_or_default();
            if desired.is_empty() {
                evicted_keys.push(key.clone());
            }
            let endpoint = key.0.clone();
            let client = Arc::clone(client);
            drop(join_set.spawn(async move { (endpoint, client.update_topics(desired).await) }));
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_endpoint, Ok(()))) => {}
                Ok((endpoint, Err(err))) => {
                    tracing::warn!(
                        endpoint = %endpoint,
                        error = %err,
                        "live MQTT topic refresh failed; policy remains persisted and removed topics evicted"
                    );
                }
                Err(err) => {
                    tracing::warn!(error = %err, "live MQTT topic refresh task failed");
                }
            }
        }
        for key in evicted_keys {
            if let Some(client) = guard.remove(&key)
                && let Ok(owned) = Arc::try_unwrap(client)
            {
                owned.shutdown().await;
            }
        }
        Ok(())
    }

    /// Gracefully shuts down all lazily established MQTT and OPC-UA connections.
    pub(crate) async fn shutdown(&self) {
        let mqtt_clients: Vec<Arc<MqttConnector>> = {
            let mut guard = self.mqtt_clients.lock().await;
            let drained = std::mem::take(&mut *guard);
            drained.into_values().collect()
        };
        for client in mqtt_clients {
            client.shutdown().await;
        }
        let opcua_clients: Vec<Arc<OpcuaConnector>> = {
            let mut guard = self.opcua_clients.lock().await;
            let drained = std::mem::take(&mut *guard);
            drained.into_values().collect()
        };
        for client in opcua_clients {
            client.shutdown().await;
        }
    }

    async fn read_target(
        &self,
        endpoint: &EndpointUri,
        connection: &AssetConnectionPolicy,
        node: &str,
        expected_type: DataType,
    ) -> Result<TagValue, GateError> {
        if endpoint.scheme() == ProtocolScheme::Sim {
            return self.sim.read(endpoint, node, expected_type).await;
        }
        let profile = self
            .authorize_and_check_egress(endpoint, connection)
            .await?;
        match endpoint.scheme() {
            ProtocolScheme::Sim => self.sim.read(endpoint, node, expected_type).await,
            ProtocolScheme::Modbus | ProtocolScheme::Modbuss => {
                let connector = build_modbus_connector(profile)?;
                connector.read(endpoint, node, expected_type).await
            }
            ProtocolScheme::Opcua => {
                let connector = self
                    .get_or_create_opcua(connection.profile.as_ref(), profile)
                    .await?;
                connector.read(endpoint, node, expected_type).await
            }
            ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
                let client = self
                    .get_or_connect_mqtt(endpoint, connection.profile.as_ref(), profile)
                    .await?;
                client.read(endpoint, node, expected_type).await
            }
        }
    }

    async fn write_target(
        &self,
        endpoint: &EndpointUri,
        connection: &AssetConnectionPolicy,
        node: &str,
        value: &TagValue,
    ) -> Result<(), GateError> {
        if endpoint.scheme() == ProtocolScheme::Sim {
            return self.sim.write(endpoint, node, value).await;
        }
        let profile = self
            .authorize_and_check_egress(endpoint, connection)
            .await?;
        match endpoint.scheme() {
            ProtocolScheme::Sim => self.sim.write(endpoint, node, value).await,
            ProtocolScheme::Modbus | ProtocolScheme::Modbuss => {
                let connector = build_modbus_connector(profile)?;
                connector.write(endpoint, node, value).await
            }
            ProtocolScheme::Opcua => {
                let connector = self
                    .get_or_create_opcua(connection.profile.as_ref(), profile)
                    .await?;
                connector.write(endpoint, node, value).await
            }
            ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
                let client = self
                    .get_or_connect_mqtt(endpoint, connection.profile.as_ref(), profile)
                    .await?;
                client.write(endpoint, node, value).await
            }
        }
    }

    async fn authorize_and_check_egress(
        &self,
        endpoint: &EndpointUri,
        connection: &AssetConnectionPolicy,
    ) -> Result<Option<&crate::connections::ConnectionProfile>, GateError> {
        let profile = if let Some(profile_name) = &connection.profile {
            Some(self.connections.resolve_profile(profile_name, endpoint)?)
        } else {
            if matches!(
                endpoint.scheme(),
                ProtocolScheme::Mqtts | ProtocolScheme::Modbuss
            ) || !connection.allow_insecure_plaintext
            {
                return Err(GateError::ConnectorError {
                    reason: format!(
                        "refusing outbound connection to `{endpoint}` without connection_profile or explicit allow_insecure_plaintext"
                    ),
                });
            }
            None
        };
        let (host, port) = resolve_host_port(endpoint)?;
        self.connections
            .egress
            .validate_host_port(&host, port)
            .await?;
        Ok(profile)
    }

    async fn get_or_create_opcua(
        &self,
        profile_name: Option<&ConnectionProfileName>,
        profile: Option<&crate::connections::ConnectionProfile>,
    ) -> Result<Arc<OpcuaConnector>, GateError> {
        let key = profile_name.cloned();
        let mut guard = self.opcua_clients.lock().await;
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let connector = Arc::new(build_opcua_connector(profile)?);
        drop(guard.insert(key, Arc::clone(&connector)));
        Ok(connector)
    }

    async fn get_or_connect_mqtt(
        &self,
        endpoint: &EndpointUri,
        profile_name: Option<&ConnectionProfileName>,
        profile: Option<&crate::connections::ConnectionProfile>,
    ) -> Result<Arc<MqttConnector>, GateError> {
        let key = (endpoint.clone(), profile_name.cloned());
        let mut guard = self.mqtt_clients.lock().await;
        if let Some(existing) = guard.get(&key) {
            return Ok(Arc::clone(existing));
        }
        let allowlisted_topics = {
            let topics_guard =
                self.policy_topics
                    .read()
                    .map_err(|_poison| GateError::InternalLockPoisoned {
                        context: "mqtt_policy_topics",
                    })?;
            topics_guard.get(endpoint).cloned().unwrap_or_default()
        };
        if allowlisted_topics.is_empty() {
            return Err(GateError::ConnectorError {
                reason: format!("no allowlisted MQTT topics configured for `{endpoint}`"),
            });
        }
        let config = build_mqtt_config(
            endpoint,
            allowlisted_topics,
            profile_name,
            profile,
            self.mqtt_instance_id,
        )?;
        let connector = Arc::new(MqttConnector::connect(config).await?);
        drop(guard.insert(key, Arc::clone(&connector)));
        Ok(connector)
    }
}

fn build_modbus_connector(
    profile: Option<&crate::connections::ConnectionProfile>,
) -> Result<ModbusConnector, GateError> {
    let Some(prof) = profile else {
        return Ok(ModbusConnector::default());
    };
    let ProtocolProfile::Modbus(cfg) = &prof.settings else {
        return Err(GateError::ConnectorError {
            reason: "connection profile is not a Modbus profile".to_owned(),
        });
    };
    Ok(ModbusConnector::new(cfg.to_connector_config()?))
}

fn build_opcua_connector(
    profile: Option<&crate::connections::ConnectionProfile>,
) -> Result<OpcuaConnector, GateError> {
    let Some(prof) = profile else {
        return Ok(OpcuaConnector::default());
    };
    let ProtocolProfile::Opcua(cfg) = &prof.settings else {
        return Err(GateError::ConnectorError {
            reason: "connection profile is not an OPC-UA profile".to_owned(),
        });
    };
    Ok(OpcuaConnector::new(cfg.to_connector_config()))
}

fn build_mqtt_config(
    endpoint: &EndpointUri,
    allowlisted_topics: BTreeSet<String>,
    profile_name: Option<&ConnectionProfileName>,
    profile: Option<&crate::connections::ConnectionProfile>,
    mqtt_instance_id: [u8; MQTT_INSTANCE_ID_BYTES],
) -> Result<MqttConnectorConfig, GateError> {
    let default_client_id = || default_mqtt_client_id(mqtt_instance_id, endpoint, profile_name);
    let Some(prof) = profile else {
        return Ok(MqttConnectorConfig {
            endpoint: endpoint.clone(),
            client_id: default_client_id(),
            protocol_version: MqttProtocolVersion::V311,
            allowlisted_topics,
            publish_qos: MqttQos::AtLeastOnce,
            publish_retain: false,
            keep_alive: DEFAULT_MQTT_KEEP_ALIVE,
            request_timeout: DEFAULT_MQTT_TIMEOUT,
            max_payload_age: Some(DEFAULT_MQTT_MAX_AGE),
            tls_ca_pem: None,
            tls_client_cert_pem: None,
            tls_client_key_pem: None,
            tls_server_name: None,
            tls_min_version: MqttMinTlsVersion::default(),
            auth: MqttAuth::Anonymous,
        });
    };
    let ProtocolProfile::Mqtt(cfg) = &prof.settings else {
        return Err(GateError::ConnectorError {
            reason: "connection profile is not an MQTT profile".to_owned(),
        });
    };
    Ok(MqttConnectorConfig {
        endpoint: endpoint.clone(),
        client_id: cfg.client_id.clone().unwrap_or_else(default_client_id),
        protocol_version: cfg.protocol_version,
        allowlisted_topics,
        publish_qos: MqttQos::AtLeastOnce,
        publish_retain: false,
        keep_alive: DEFAULT_MQTT_KEEP_ALIVE,
        request_timeout: cfg.request_timeout,
        max_payload_age: cfg.max_payload_age,
        tls_ca_pem: cfg.ca_cert_pem.clone(),
        tls_client_cert_pem: cfg.client_cert_pem.clone(),
        tls_client_key_pem: cfg.client_key_pem.clone(),
        tls_server_name: cfg.server_name.clone(),
        tls_min_version: cfg.min_tls_version.to_mqtt_min_version(),
        auth: cfg.auth.to_connector_auth(),
    })
}

fn default_mqtt_client_id(
    instance_id: [u8; MQTT_INSTANCE_ID_BYTES],
    endpoint: &EndpointUri,
    profile_name: Option<&ConnectionProfileName>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(endpoint.as_str().as_bytes());
    hasher.update([0_u8]);
    match profile_name {
        Some(name) => {
            hasher.update([1_u8]);
            hasher.update(name.as_str().as_bytes());
        }
        None => {
            hasher.update([0_u8]);
        }
    }
    let digest = hasher.finalize();
    let target_hash = digest.get(..4).unwrap_or(digest.as_slice());
    format!(
        "otmg{}{}",
        encode_lower_hex(&instance_id),
        encode_lower_hex(target_hash)
    )
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        if let Some(high) = char::from_digit(u32::from(byte >> 4), 16) {
            out.push(high);
        }
        if let Some(low) = char::from_digit(u32::from(byte & 0x0f), 16) {
            out.push(low);
        }
    }
    out
}

fn resolve_host_port(endpoint: &EndpointUri) -> Result<(String, u16), GateError> {
    match endpoint.scheme() {
        ProtocolScheme::Sim => Ok((String::new(), 0)),
        ProtocolScheme::Opcua => parse_opcua_endpoint(endpoint),
        ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
            parse_mqtt_endpoint(endpoint).map(|(_tls, host, port)| (host, port))
        }
        ProtocolScheme::Modbus | ProtocolScheme::Modbuss => {
            let parsed = parse_modbus_endpoint_full(endpoint)?;
            Ok((parsed.host, parsed.port))
        }
    }
}

impl OtConnector for CompositeOtConnector {
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move {
            if endpoint.scheme() == ProtocolScheme::Sim {
                return self.sim.read(endpoint, node, expected_type).await;
            }
            Err(GateError::ConnectorError {
                reason: format!(
                    "direct read to `{endpoint}` without AssetTarget is forbidden; use read_asset"
                ),
            })
        })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            if endpoint.scheme() == ProtocolScheme::Sim {
                return self.sim.write(endpoint, node, value).await;
            }
            Err(GateError::ConnectorError {
                reason: format!(
                    "direct write to `{endpoint}` without AssetTarget is forbidden; use write_asset"
                ),
            })
        })
    }

    fn read_asset<'a>(
        &'a self,
        target: &'a AssetTarget<'a>,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move {
            self.read_target(target.endpoint, target.connection, node, expected_type)
                .await
        })
    }

    fn write_asset<'a>(
        &'a self,
        target: &'a AssetTarget<'a>,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            self.write_target(target.endpoint, target.connection, node, value)
                .await
        })
    }

    fn transport_security_label(&self, target: &AssetTarget<'_>) -> Option<String> {
        if target.endpoint.scheme() == ProtocolScheme::Sim {
            return Some("sim:in_memory".to_owned());
        }
        if let Some(profile_name) = &target.connection.profile
            && let Ok(profile) = self
                .connections
                .resolve_profile(profile_name, target.endpoint)
        {
            return Some(profile.security_label());
        }
        if target.connection.allow_insecure_plaintext {
            return Some(format!("{}:plaintext_opted_in", target.endpoint.scheme()));
        }
        None
    }
}

/// Extracts exact per-endpoint MQTT/MQTTS topic allowlists from a [`Policy`].
#[must_use]
pub(crate) fn extract_mqtt_topics(policy: &Policy) -> BTreeMap<EndpointUri, BTreeSet<String>> {
    let mut map: BTreeMap<EndpointUri, BTreeSet<String>> = BTreeMap::new();
    for asset in policy.assets.values() {
        if matches!(
            asset.endpoint.scheme(),
            ProtocolScheme::Mqtt | ProtocolScheme::Mqtts
        ) {
            let entry = map.entry(asset.endpoint.clone()).or_default();
            for tag in asset.tags.values() {
                let _inserted: bool = entry.insert(tag.node.clone());
            }
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::Arc;

    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetConnectionPolicy, AssetPolicy, ConnectionProfileName, EndpointUri,
        Policy, PolicyMode, TagAccess, TagPolicy,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::ot_connector::{AssetTarget, OtConnector};
    use ot_mcp_gate_outbound::sim::SimConnector;
    use tempfile::tempdir;

    use super::{CompositeOtConnector, extract_mqtt_topics};
    use crate::config::demo_policy;
    use crate::connections::ConnectionsConfig;
    use crate::connections::egress::EgressPolicy;

    fn loopback_connections() -> Arc<ConnectionsConfig> {
        Arc::new(ConnectionsConfig {
            egress: EgressPolicy {
                allow_loopback: true,
                allowed_cidrs: Vec::new(),
            },
            profiles: BTreeMap::new(),
        })
    }

    #[tokio::test]
    async fn routes_sim_read_and_write_and_fails_closed_on_missing_mqtt_topics() {
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let policy = demo_policy().unwrap();
        let composite = CompositeOtConnector::new(
            sim,
            &policy,
            loopback_connections(),
            [0x01, 0x23, 0x45, 0x67, 0x89],
        );

        let sim_ep = EndpointUri::parse("sim://reactor-1").unwrap();
        let pv = composite
            .read(&sim_ep, "pv_temp", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(pv, TagValue::float64(20.0).unwrap());

        composite
            .write(&sim_ep, "sp_temp", &TagValue::float64(55.0).unwrap())
            .await
            .unwrap();
        let sp = composite
            .read(&sim_ep, "sp_temp", DataType::Float64)
            .await
            .unwrap();
        assert_eq!(sp, TagValue::float64(55.0).unwrap());

        let mqtt_ep = EndpointUri::parse("mqtt://127.0.0.1:1").unwrap();
        let path = Isa95Path::parse("acme/site-1").unwrap();
        let insecure = AssetConnectionPolicy::insecure_plaintext();
        let mqtt_target = AssetTarget {
            asset_path: &path,
            endpoint: &mqtt_ep,
            connection: &insecure,
        };
        let mqtt_err = composite
            .read_asset(&mqtt_target, "topic/a", DataType::Float64)
            .await
            .unwrap_err();
        assert!(mqtt_err.to_string().contains("allowlisted MQTT topics"));

        let tls_broker_ep = EndpointUri::parse("mqtts://127.0.0.1:8883").unwrap();
        let tls_target = AssetTarget {
            asset_path: &path,
            endpoint: &tls_broker_ep,
            connection: &insecure,
        };
        let tls_err = composite
            .write_asset(&tls_target, "topic/a", &TagValue::Bool(true))
            .await
            .unwrap_err();
        assert!(tls_err.to_string().contains("connection_profile"));

        composite.shutdown().await;
    }

    #[test]
    fn extract_mqtt_topics_collects_only_mqtt_and_mqtts_nodes() {
        let mqtt_asset = AssetPolicy::from_tags_with_connection(
            Isa95Path::parse("acme/site-1").unwrap(),
            EndpointUri::parse("mqtt://broker:1883").unwrap(),
            AssetConnectionPolicy::insecure_plaintext(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("speed").unwrap(),
                node: "acme/site-1/speed".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let sim_asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/site-2").unwrap(),
            EndpointUri::parse("sim://reactor-1").unwrap(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("temp").unwrap(),
                node: "pv_temp".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy =
            Policy::from_assets(PolicyMode::ReadOnly, None, vec![mqtt_asset, sim_asset]).unwrap();
        let topics = extract_mqtt_topics(&policy);
        assert_eq!(topics.len(), 1);
        let ep = EndpointUri::parse("mqtt://broker:1883").unwrap();
        assert!(topics[&ep].contains("acme/site-1/speed"));
    }

    #[tokio::test]
    async fn routes_modbus_opcua_and_mqtt_with_allowlisted_topics_to_connectors() {
        let mqtt_asset = AssetPolicy::from_tags_with_connection(
            Isa95Path::parse("acme/site-1").unwrap(),
            EndpointUri::parse("mqtt://127.0.0.1:1").unwrap(),
            AssetConnectionPolicy::insecure_plaintext(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("speed").unwrap(),
                node: "acme/site-1/speed".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Write,
                approval: ApprovalMode::HitlRequired,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::HitlWrites, None, vec![mqtt_asset]).unwrap();
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let composite = CompositeOtConnector::new(
            sim,
            &policy,
            loopback_connections(),
            [0x01, 0x23, 0x45, 0x67, 0x89],
        );
        let topics_handle = composite.policy_topics();
        let mqtt_ep = EndpointUri::parse("mqtt://127.0.0.1:1").unwrap();
        assert!(topics_handle.read().unwrap().contains_key(&mqtt_ep));

        let path = Isa95Path::parse("acme/site-1").unwrap();
        let insecure = AssetConnectionPolicy::insecure_plaintext();

        let modbus_ep = EndpointUri::parse("modbus://127.0.0.1:1/1").unwrap();
        let modbus_target = AssetTarget {
            asset_path: &path,
            endpoint: &modbus_ep,
            connection: &insecure,
        };
        let _m_read = composite
            .read_asset(&modbus_target, "holding:0", DataType::Int64)
            .await
            .unwrap_err();
        let _m_write = composite
            .write_asset(&modbus_target, "holding:0", &TagValue::Int64(1))
            .await
            .unwrap_err();

        let opcua_ep = EndpointUri::parse("opcua://127.0.0.1:1").unwrap();
        let opcua_target = AssetTarget {
            asset_path: &path,
            endpoint: &opcua_ep,
            connection: &insecure,
        };
        let _o_read = composite
            .read_asset(&opcua_target, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap_err();
        let _o_write = composite
            .write_asset(
                &opcua_target,
                "ns=2;s=Temp",
                &TagValue::float64(1.0).unwrap(),
            )
            .await
            .unwrap_err();

        let mqtt_target = AssetTarget {
            asset_path: &path,
            endpoint: &mqtt_ep,
            connection: &insecure,
        };
        let _q_read = composite
            .read_asset(&mqtt_target, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        topics_handle.write().unwrap().clear();
        let cleared_err = composite
            .read_asset(&mqtt_target, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        assert!(cleared_err.to_string().contains("allowlisted MQTT topics"));
        composite.shutdown().await;
    }

    #[tokio::test]
    async fn shutdown_clears_lazily_connected_mqtt_client() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 256];
            let _connect_n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();
            let _sub_n = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(&[0x90, 0x03, 0x00, 0x01, 0x01])
                .await
                .unwrap();
            let _disc_n = stream.read(&mut buf).await;
        });

        let endpoint_str = format!("mqtt://{addr}");
        let mqtt_ep = EndpointUri::parse(&endpoint_str).unwrap();
        let path = Isa95Path::parse("acme/site-1").unwrap();
        let insecure = AssetConnectionPolicy::insecure_plaintext();
        let asset = AssetPolicy::from_tags_with_connection(
            path.clone(),
            mqtt_ep.clone(),
            insecure.clone(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("speed").unwrap(),
                node: "acme/site-1/speed".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
        let sim = Arc::new(SimConnector::new());
        let composite = CompositeOtConnector::new(
            sim,
            &policy,
            loopback_connections(),
            [0x01, 0x23, 0x45, 0x67, 0x89],
        );
        let target = AssetTarget {
            asset_path: &path,
            endpoint: &mqtt_ep,
            connection: &insecure,
        };

        let err = composite
            .read_asset(&target, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no cached MQTT payload"));
        assert!(!composite.mqtt_clients.lock().await.is_empty());

        composite.shutdown().await;
        assert!(composite.mqtt_clients.lock().await.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn mqtts_profile_wires_tls_ca_and_egress_blocks_loopback_by_default() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(
            certs_dir.join("ca.pem"),
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();

        let conn_yaml = r#"
egress:
  allow_loopback: false
profiles:
  broker-tls:
    protocol: mqtts
    allowed_endpoints: ["mqtts://127.0.0.1:8883"]
    tls:
      ca_cert_path: "ca.pem"
"#;
        let cfg = Arc::new(
            ConnectionsConfig::parse_for_test(conn_yaml, Some(&certs_dir), BTreeMap::new())
                .unwrap(),
        );
        let mqtt_ep = EndpointUri::parse("mqtts://127.0.0.1:8883").unwrap();
        let prof_name = ConnectionProfileName::parse("broker-tls").unwrap();
        let path = Isa95Path::parse("acme/site-1").unwrap();
        let conn_policy = AssetConnectionPolicy::profile(prof_name);
        let asset = AssetPolicy::from_tags_with_connection(
            path.clone(),
            mqtt_ep.clone(),
            conn_policy.clone(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("speed").unwrap(),
                node: "acme/site-1/speed".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
        let sim = Arc::new(SimConnector::new());
        let composite =
            CompositeOtConnector::new(sim, &policy, cfg, [0x01, 0x23, 0x45, 0x67, 0x89]);
        let target = AssetTarget {
            asset_path: &path,
            endpoint: &mqtt_ep,
            connection: &conn_policy,
        };
        assert_eq!(
            composite.transport_security_label(&target),
            Some("mqtts:tls1.2:tls:anonymous".to_owned())
        );
        let err = composite
            .read_asset(&target, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    #[tokio::test]
    async fn direct_read_write_builder_helpers_and_security_labels() {
        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY").unwrap();

        let conn_yaml = r#"
egress:
  allow_loopback: true
profiles:
  opc-p:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://127.0.0.1:4840"]
    security_policy: basic256sha256
    security_mode: sign_and_encrypt
    client_cert_path: "client.pem"
    client_key_path: "client.key"
    server_trust_cert_path: "ca.pem"
  mb-p:
    protocol: modbuss
    allowed_endpoints: ["modbuss://127.0.0.1:802/1"]
    tls:
      ca_cert_path: "ca.pem"
  mq-p:
    protocol: mqtts
    allowed_endpoints: ["mqtts://127.0.0.1:8883"]
    client_id: "custom-mq"
    max_payload_age_ms: 9000
    tls:
      ca_cert_path: "ca.pem"
      min_tls_version: "1.3"
"#;
        let cfg = Arc::new(
            ConnectionsConfig::parse_for_test(conn_yaml, Some(&certs_dir), BTreeMap::new())
                .unwrap(),
        );
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let policy = demo_policy().unwrap();
        let composite =
            CompositeOtConnector::new(sim, &policy, cfg, [0x01, 0x23, 0x45, 0x67, 0x89]);

        let path = Isa95Path::parse("acme/site-1").unwrap();
        let sim_ep = EndpointUri::parse("sim://reactor-1").unwrap();
        let sim_target = AssetTarget {
            asset_path: &path,
            endpoint: &sim_ep,
            connection: &AssetConnectionPolicy::default(),
        };
        assert_eq!(
            composite.transport_security_label(&sim_target),
            Some("sim:in_memory".to_owned())
        );

        let opc_ep = EndpointUri::parse("opc.tcp://127.0.0.1:4840").unwrap();
        let opc_prof = ConnectionProfileName::parse("opc-p").unwrap();
        let opc_target = AssetTarget {
            asset_path: &path,
            endpoint: &opc_ep,
            connection: &AssetConnectionPolicy::profile(opc_prof),
        };
        assert_eq!(
            composite.transport_security_label(&opc_target),
            Some("opcua:basic256sha256:sign_and_encrypt:anonymous".to_owned())
        );

        let missing_prof = ConnectionProfileName::parse("missing").unwrap();
        let missing_target = AssetTarget {
            asset_path: &path,
            endpoint: &opc_ep,
            connection: &AssetConnectionPolicy::profile(missing_prof),
        };
        assert_eq!(composite.transport_security_label(&missing_target), None);

        let plain_target = AssetTarget {
            asset_path: &path,
            endpoint: &opc_ep,
            connection: &AssetConnectionPolicy::insecure_plaintext(),
        };
        assert_eq!(
            composite.transport_security_label(&plain_target),
            Some("opcua:plaintext_opted_in".to_owned())
        );

        drop(
            composite
                .read(&opc_ep, "ns=2;s=Temp", DataType::Float64)
                .await
                .unwrap_err(),
        );
        drop(
            composite
                .write(&opc_ep, "ns=2;s=Temp", &TagValue::Int64(1))
                .await
                .unwrap_err(),
        );
    }

    #[tokio::test]
    async fn profile_builders_wire_opcua_and_modbus_settings() {
        use ot_mcp_gate_outbound::opcua::security::OpcuaSecurityPolicy;

        let dir = tempdir().unwrap();
        let certs_dir = dir.path().join("certs");
        fs::create_dir_all(&certs_dir).unwrap();
        fs::write(certs_dir.join("ca.pem"), b"CA").unwrap();
        fs::write(certs_dir.join("client.pem"), b"CERT").unwrap();
        fs::write(certs_dir.join("client.key"), b"KEY").unwrap();

        let conn_yaml = r#"
egress:
  allow_loopback: true
profiles:
  opc-p:
    protocol: opcua
    allowed_endpoints: ["opc.tcp://127.0.0.1:4840"]
    security_policy: basic256sha256
    security_mode: sign_and_encrypt
    client_cert_path: "client.pem"
    client_key_path: "client.key"
    server_trust_cert_path: "ca.pem"
  mb-p:
    protocol: modbuss
    allowed_endpoints: ["modbuss://127.0.0.1:802/1"]
    tls:
      ca_cert_path: "ca.pem"
"#;
        let cfg = Arc::new(
            ConnectionsConfig::parse_for_test(conn_yaml, Some(&certs_dir), BTreeMap::new())
                .unwrap(),
        );
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let policy = demo_policy().unwrap();
        let composite =
            CompositeOtConnector::new(sim, &policy, cfg, [0x01, 0x23, 0x45, 0x67, 0x89]);

        let opc_ep = EndpointUri::parse("opc.tcp://127.0.0.1:4840").unwrap();
        let opc_prof_ref = composite
            .connections
            .resolve_profile(&ConnectionProfileName::parse("opc-p").unwrap(), &opc_ep)
            .unwrap();
        let opc_built = super::build_opcua_connector(Some(opc_prof_ref)).unwrap();
        assert_eq!(
            opc_built.config().security.policy,
            OpcuaSecurityPolicy::Basic256Sha256
        );
        let cached_opc = composite
            .get_or_create_opcua(
                Some(&ConnectionProfileName::parse("opc-p").unwrap()),
                Some(opc_prof_ref),
            )
            .await
            .unwrap();
        assert_eq!(
            cached_opc.config().security.policy,
            OpcuaSecurityPolicy::Basic256Sha256
        );

        let mb_ep = EndpointUri::parse("modbuss://127.0.0.1:802/1").unwrap();
        let mb_prof_ref = composite
            .connections
            .resolve_profile(&ConnectionProfileName::parse("mb-p").unwrap(), &mb_ep)
            .unwrap();
        let mb_built = super::build_modbus_connector(Some(mb_prof_ref)).unwrap();
        assert!(mb_built.config().tls.is_some());
        drop(super::build_modbus_connector(Some(opc_prof_ref)).unwrap_err());
        drop(super::build_opcua_connector(Some(mb_prof_ref)).unwrap_err());
    }

    #[test]
    fn build_mqtt_config_assigns_unique_default_client_ids_and_preserves_explicit() {
        use std::collections::BTreeSet;

        let conn_yaml = r#"
egress:
  allow_loopback: true
profiles:
  mq-a:
    protocol: mqtt
    allow_insecure_plaintext: true
    allowed_endpoints: ["mqtt://127.0.0.1:1883"]
  mq-b:
    protocol: mqtt
    allow_insecure_plaintext: true
    allowed_endpoints: ["mqtt://127.0.0.1:1883"]
  mq-explicit:
    protocol: mqtt
    allow_insecure_plaintext: true
    allowed_endpoints: ["mqtt://127.0.0.1:1883"]
    client_id: "custom-mq"
"#;
        let cfg = ConnectionsConfig::parse_for_test(conn_yaml, None, BTreeMap::new()).unwrap();
        let ep1 = EndpointUri::parse("mqtt://127.0.0.1:1883").unwrap();
        let ep2 = EndpointUri::parse("mqtt://127.0.0.1:1884").unwrap();
        let topics = BTreeSet::from(["plant/temp".to_owned()]);

        let alpha_name = ConnectionProfileName::parse("mq-a").unwrap();
        let beta_name = ConnectionProfileName::parse("mq-b").unwrap();
        let explicit_name = ConnectionProfileName::parse("mq-explicit").unwrap();
        let alpha_prof = cfg.resolve_profile(&alpha_name, &ep1).unwrap();
        let beta_prof = cfg.resolve_profile(&beta_name, &ep1).unwrap();
        let explicit_prof = cfg.resolve_profile(&explicit_name, &ep1).unwrap();

        let instance_a = [0x01, 0x23, 0x45, 0x67, 0x89];
        let instance_b = [0xab, 0xcd, 0xef, 0x01, 0x23];

        let id_no_prof_ep1 = super::build_mqtt_config(&ep1, topics.clone(), None, None, instance_a)
            .unwrap()
            .client_id;
        let id_no_prof_ep1_repeat =
            super::build_mqtt_config(&ep1, topics.clone(), None, None, instance_a)
                .unwrap()
                .client_id;
        let id_no_prof_ep1_other_proc =
            super::build_mqtt_config(&ep1, topics.clone(), None, None, instance_b)
                .unwrap()
                .client_id;
        let id_no_prof_ep2 = super::build_mqtt_config(&ep2, topics.clone(), None, None, instance_a)
            .unwrap()
            .client_id;
        let id_prof_alpha = super::build_mqtt_config(
            &ep1,
            topics.clone(),
            Some(&alpha_name),
            Some(alpha_prof),
            instance_a,
        )
        .unwrap()
        .client_id;
        let id_prof_beta = super::build_mqtt_config(
            &ep1,
            topics.clone(),
            Some(&beta_name),
            Some(beta_prof),
            instance_a,
        )
        .unwrap()
        .client_id;
        let id_explicit = super::build_mqtt_config(
            &ep1,
            topics,
            Some(&explicit_name),
            Some(explicit_prof),
            instance_a,
        )
        .unwrap()
        .client_id;

        assert_eq!(id_no_prof_ep1, id_no_prof_ep1_repeat);
        assert_ne!(id_no_prof_ep1, id_no_prof_ep1_other_proc);
        assert_ne!(id_no_prof_ep1, id_no_prof_ep2);
        assert_ne!(id_prof_alpha, id_prof_beta);
        assert_ne!(id_no_prof_ep1, id_prof_alpha);
        assert_eq!(id_explicit, "custom-mq");
        for id in [
            id_no_prof_ep1,
            id_no_prof_ep1_other_proc,
            id_no_prof_ep2,
            id_prof_alpha,
            id_prof_beta,
        ] {
            assert_eq!(id.len(), 22);
            assert!(id.len() <= ot_mcp_gate_outbound::mqtt::DEFAULT_MQTT_CLIENT_ID_MAX_BYTES);
            let hex = id
                .strip_prefix("otmg")
                .expect("default id must start with otmg");
            assert_eq!(hex.len(), 18);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "expected lowercase hex suffix, got `{id}`"
            );
        }
    }

    #[tokio::test]
    async fn sync_mqtt_topics_tolerates_stopped_cached_connector() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 256];
            let _connect_n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();
            let _sub_n = stream.read(&mut buf).await.unwrap();
            stream
                .write_all(&[0x90, 0x03, 0x00, 0x01, 0x01])
                .await
                .unwrap();
            let _disc_n = stream.read(&mut buf).await;
        });

        let endpoint = EndpointUri::parse(&format!("mqtt://{addr}")).unwrap();
        let path = Isa95Path::parse("acme/site-1").unwrap();
        let insecure = AssetConnectionPolicy::insecure_plaintext();
        let asset = AssetPolicy::from_tags_with_connection(
            path.clone(),
            endpoint.clone(),
            insecure.clone(),
            1,
            None,
            0,
            vec![TagPolicy {
                name: TagName::parse("speed").unwrap(),
                node: "acme/site-1/speed".to_owned(),
                data_type: DataType::Float64,
                access: TagAccess::Read,
                approval: ApprovalMode::None,
                units: None,
                bounds: ValueBounds::default(),
                history: false,
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
        let composite = CompositeOtConnector::new(
            Arc::new(SimConnector::new()),
            &policy,
            loopback_connections(),
            [0x11, 0x22, 0x33, 0x44, 0x55],
        );
        let target = AssetTarget {
            asset_path: &path,
            endpoint: &endpoint,
            connection: &insecure,
        };
        let _err = composite
            .read_asset(&target, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        {
            let guard = composite.mqtt_clients.lock().await;
            let client = guard.values().next().unwrap();
            client.shutdown().await;
        }
        let mut next_topics = BTreeMap::new();
        let mut set = std::collections::BTreeSet::new();
        let _ins = set.insert("acme/site-1/other".to_owned());
        let _prev = next_topics.insert(endpoint.clone(), set);
        composite.sync_mqtt_topics(next_topics).await.unwrap();
        assert_eq!(
            composite.policy_topics().read().unwrap().get(&endpoint),
            Some(&std::collections::BTreeSet::from([
                "acme/site-1/other".to_owned()
            ]))
        );
        composite.shutdown().await;
        server.await.unwrap();
    }
}
