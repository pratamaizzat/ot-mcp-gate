//! Composite outbound OT connector routing strictly by URI scheme.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, Policy, ProtocolScheme};
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;
use ot_mcp_gate_outbound::modbus::ModbusConnector;
use ot_mcp_gate_outbound::mqtt::{
    MqttConnector, MqttConnectorConfig, MqttProtocolVersion, MqttQos,
};
use ot_mcp_gate_outbound::opcua::OpcuaConnector;
use ot_mcp_gate_outbound::sim::SimConnector;
use tokio::sync::Mutex;

const DEFAULT_MQTT_KEEP_ALIVE: Duration = Duration::from_secs(30);
const DEFAULT_MQTT_TIMEOUT: Duration = Duration::from_secs(5);

/// Multiplexes `sim://`, `modbus://`, `opcua://`, `mqtt://`, and `mqtts://`
/// behind a single [`OtConnector`] trait object with lazy MQTT connection reuse.
#[derive(Debug)]
pub(crate) struct CompositeOtConnector {
    sim: Arc<SimConnector>,
    modbus: ModbusConnector,
    opcua: OpcuaConnector,
    mqtt_clients: Mutex<BTreeMap<EndpointUri, Arc<MqttConnector>>>,
    policy_topics: Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>>,
}

impl CompositeOtConnector {
    /// Creates a new [`CompositeOtConnector`] seeded with allowlisted MQTT topics.
    #[must_use]
    pub(crate) fn new(sim: Arc<SimConnector>, initial_policy: &Policy) -> Self {
        Self {
            sim,
            modbus: ModbusConnector::default(),
            opcua: OpcuaConnector::default(),
            mqtt_clients: Mutex::new(BTreeMap::new()),
            policy_topics: Arc::new(RwLock::new(extract_mqtt_topics(initial_policy))),
        }
    }

    /// Returns a shared handle to the policy topic map for live sync on saves.
    #[must_use]
    pub(crate) fn policy_topics(&self) -> Arc<RwLock<BTreeMap<EndpointUri, BTreeSet<String>>>> {
        Arc::clone(&self.policy_topics)
    }

    /// Gracefully shuts down all lazily established MQTT connections.
    pub(crate) async fn shutdown(&self) {
        let clients: Vec<Arc<MqttConnector>> = {
            let mut guard = self.mqtt_clients.lock().await;
            let drained = std::mem::take(&mut *guard);
            drained.into_values().collect()
        };
        for client in clients {
            client.shutdown().await;
        }
    }

    async fn get_or_connect_mqtt(
        &self,
        endpoint: &EndpointUri,
    ) -> Result<Arc<MqttConnector>, GateError> {
        let mut guard = self.mqtt_clients.lock().await;
        if let Some(existing) = guard.get(endpoint) {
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
        let config = MqttConnectorConfig {
            endpoint: endpoint.clone(),
            client_id: format!("ot-mcp-gate-{}", endpoint.scheme().as_str()),
            protocol_version: MqttProtocolVersion::V311,
            allowlisted_topics,
            publish_qos: MqttQos::AtLeastOnce,
            publish_retain: false,
            keep_alive: DEFAULT_MQTT_KEEP_ALIVE,
            request_timeout: DEFAULT_MQTT_TIMEOUT,
            max_payload_age: None,
            tls_ca_pem: None,
        };
        let connector = Arc::new(MqttConnector::connect(config).await?);
        drop(guard.insert(endpoint.clone(), Arc::clone(&connector)));
        Ok(connector)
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
            match endpoint.scheme() {
                ProtocolScheme::Sim => self.sim.read(endpoint, node, expected_type).await,
                ProtocolScheme::Modbus => self.modbus.read(endpoint, node, expected_type).await,
                ProtocolScheme::Opcua => self.opcua.read(endpoint, node, expected_type).await,
                ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
                    let client = self.get_or_connect_mqtt(endpoint).await?;
                    client.read(endpoint, node, expected_type).await
                }
            }
        })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            match endpoint.scheme() {
                ProtocolScheme::Sim => self.sim.write(endpoint, node, value).await,
                ProtocolScheme::Modbus => self.modbus.write(endpoint, node, value).await,
                ProtocolScheme::Opcua => self.opcua.write(endpoint, node, value).await,
                ProtocolScheme::Mqtt | ProtocolScheme::Mqtts => {
                    let client = self.get_or_connect_mqtt(endpoint).await?;
                    client.write(endpoint, node, value).await
                }
            }
        })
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
    use std::sync::Arc;

    use ot_mcp_gate_core::domain::isa95::Isa95Path;
    use ot_mcp_gate_core::domain::policy::{
        ApprovalMode, AssetPolicy, EndpointUri, Policy, PolicyMode, TagAccess, TagPolicy,
    };
    use ot_mcp_gate_core::domain::tag::{DataType, TagName, TagValue, ValueBounds};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;
    use ot_mcp_gate_outbound::sim::SimConnector;

    use super::{CompositeOtConnector, extract_mqtt_topics};
    use crate::config::demo_policy;

    #[tokio::test]
    async fn routes_sim_read_and_write_and_fails_closed_on_missing_mqtt_topics() {
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let policy = demo_policy().unwrap();
        let composite = CompositeOtConnector::new(sim, &policy);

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
        let mqtt_err = composite
            .read(&mqtt_ep, "topic/a", DataType::Float64)
            .await
            .unwrap_err();
        assert!(mqtt_err.to_string().contains("allowlisted MQTT topics"));

        let tls_broker_ep = EndpointUri::parse("mqtts://127.0.0.1:8883").unwrap();
        let tls_err = composite
            .write(&tls_broker_ep, "topic/a", &TagValue::Bool(true))
            .await
            .unwrap_err();
        assert!(tls_err.to_string().contains("allowlisted MQTT topics"));

        composite.shutdown().await;
    }

    #[test]
    fn extract_mqtt_topics_collects_only_mqtt_and_mqtts_nodes() {
        let mqtt_asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/site-1").unwrap(),
            EndpointUri::parse("mqtt://broker:1883").unwrap(),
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
        let mqtt_asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/site-1").unwrap(),
            EndpointUri::parse("mqtt://127.0.0.1:1").unwrap(),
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
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::HitlWrites, None, vec![mqtt_asset]).unwrap();
        let sim = Arc::new(SimConnector::demo_plant().unwrap());
        let composite = CompositeOtConnector::new(sim, &policy);
        let topics_handle = composite.policy_topics();
        let mqtt_ep = EndpointUri::parse("mqtt://127.0.0.1:1").unwrap();
        assert!(topics_handle.read().unwrap().contains_key(&mqtt_ep));

        let modbus_ep = EndpointUri::parse("modbus://127.0.0.1:1/1").unwrap();
        let _m_read = composite
            .read(&modbus_ep, "holding:0", DataType::Int64)
            .await
            .unwrap_err();
        let _m_write = composite
            .write(&modbus_ep, "holding:0", &TagValue::Int64(1))
            .await
            .unwrap_err();

        let opcua_ep = EndpointUri::parse("opcua://127.0.0.1:1").unwrap();
        let _o_read = composite
            .read(&opcua_ep, "ns=2;s=Temp", DataType::Float64)
            .await
            .unwrap_err();
        let _o_write = composite
            .write(&opcua_ep, "ns=2;s=Temp", &TagValue::float64(1.0).unwrap())
            .await
            .unwrap_err();

        let _q_read = composite
            .read(&mqtt_ep, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        topics_handle.write().unwrap().clear();
        let cleared_err = composite
            .read(&mqtt_ep, "acme/site-1/speed", DataType::Float64)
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
        let asset = AssetPolicy::from_tags(
            Isa95Path::parse("acme/site-1").unwrap(),
            mqtt_ep.clone(),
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
            }],
        )
        .unwrap();
        let policy = Policy::from_assets(PolicyMode::ReadOnly, None, vec![asset]).unwrap();
        let sim = Arc::new(SimConnector::new());
        let composite = CompositeOtConnector::new(sim, &policy);

        let err = composite
            .read(&mqtt_ep, "acme/site-1/speed", DataType::Float64)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no cached MQTT payload"));
        assert!(!composite.mqtt_clients.lock().await.is_empty());

        composite.shutdown().await;
        assert!(composite.mqtt_clients.lock().await.is_empty());
        server.await.unwrap();
    }
}
