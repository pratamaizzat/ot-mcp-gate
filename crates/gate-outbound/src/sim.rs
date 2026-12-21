//! Deterministic in-memory plant simulator outbound connector adapter.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use ot_mcp_gate_core::domain::error::GateError;
use ot_mcp_gate_core::domain::policy::{EndpointUri, ProtocolScheme};
use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
use ot_mcp_gate_core::ports::future::BoxFuture;
use ot_mcp_gate_core::ports::ot_connector::OtConnector;

const DEMO_ENDPOINT: &str = "sim://reactor-1";
const DEMO_STEP_RATIO: f64 = 0.25;

#[derive(Debug)]
struct SetpointLink {
    endpoint: String,
    pv_node: String,
    sp_node: String,
    step_ratio: f64,
}

#[derive(Debug, Default)]
struct SimState {
    nodes: BTreeMap<(String, String), TagValue>,
    links: Vec<SetpointLink>,
}

/// Deterministic in-memory OT simulator supporting `sim://` endpoints.
#[derive(Debug, Default)]
pub struct SimConnector {
    state: Mutex<SimState>,
}

impl SimConnector {
    /// Creates an empty [`SimConnector`] with no registered nodes or links.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or replaces a node value under a `sim://` endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnsupportedProtocol`] for non-`sim://` endpoints,
    /// [`GateError::ConnectorError`] for empty or whitespace-only node names,
    /// or [`GateError::InternalLockPoisoned`] if the internal mutex is poisoned.
    pub fn register_node(
        &self,
        endpoint: &EndpointUri,
        node: impl Into<String>,
        value: TagValue,
    ) -> Result<(), GateError> {
        ensure_sim_endpoint(endpoint)?;
        let node_name = node.into();
        ensure_valid_node(&node_name)?;
        let mut state = self.lock_state()?;
        drop(
            state
                .nodes
                .insert((endpoint.as_str().to_owned(), node_name), value),
        );
        Ok(())
    }

    /// Links a process variable (`pv_node`) to track a setpoint (`sp_node`) on each [`Self::tick`].
    ///
    /// # Errors
    ///
    /// Returns [`GateError::UnsupportedProtocol`] for non-`sim://` endpoints,
    /// [`GateError::NonFiniteFloat`] if `step_ratio` is `NaN` or infinite,
    /// [`GateError::ConnectorError`] if `step_ratio` is outside `(0.0, 1.0]`,
    /// a node name is empty/whitespace, or either node is missing,
    /// [`GateError::TypeMismatch`] if either node is not [`DataType::Float64`],
    /// or [`GateError::InternalLockPoisoned`] if the internal mutex is poisoned.
    pub fn link_setpoint_tracker(
        &self,
        endpoint: &EndpointUri,
        pv_node: impl Into<String>,
        sp_node: impl Into<String>,
        step_ratio: f64,
    ) -> Result<(), GateError> {
        ensure_sim_endpoint(endpoint)?;
        ensure_valid_step_ratio(step_ratio)?;
        let pv_name = pv_node.into();
        let sp_name = sp_node.into();
        ensure_valid_node(&pv_name)?;
        ensure_valid_node(&sp_name)?;
        let endpoint_key = endpoint.as_str();
        let mut state = self.lock_state()?;
        let _pv = lookup_float64(&state.nodes, endpoint_key, &pv_name)?;
        let _sp = lookup_float64(&state.nodes, endpoint_key, &sp_name)?;
        state.links.push(SetpointLink {
            endpoint: endpoint_key.to_owned(),
            pv_node: pv_name,
            sp_node: sp_name,
            step_ratio,
        });
        Ok(())
    }

    /// Advances every linked process variable one deterministic step toward its setpoint.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::ConnectorError`] if a linked node is missing,
    /// [`GateError::TypeMismatch`] if a linked node is no longer [`DataType::Float64`],
    /// [`GateError::NonFiniteFloat`] if the computed next value is not finite,
    /// or [`GateError::InternalLockPoisoned`] if the internal mutex is poisoned.
    pub fn tick(&self) -> Result<(), GateError> {
        let mut state = self.lock_state()?;
        let mut updates = Vec::with_capacity(state.links.len());
        for link in &state.links {
            let pv = lookup_float64(&state.nodes, &link.endpoint, &link.pv_node)?;
            let sp = lookup_float64(&state.nodes, &link.endpoint, &link.sp_node)?;
            let next_val = TagValue::float64(pv + (sp - pv) * link.step_ratio)?;
            updates.push(((link.endpoint.clone(), link.pv_node.clone()), next_val));
        }
        for (key, value) in updates {
            drop(state.nodes.insert(key, value));
        }
        Ok(())
    }

    /// Constructs a pre-populated deterministic reactor plant under `sim://reactor-1`.
    ///
    /// # Errors
    ///
    /// Returns a [`GateError`] if demo node registration or setpoint linking fails.
    pub fn demo_plant() -> Result<Self, GateError> {
        let sim = Self::new();
        let endpoint = EndpointUri::parse(DEMO_ENDPOINT)?;
        sim.register_node(&endpoint, "pv_temp", TagValue::float64(20.0)?)?;
        sim.register_node(&endpoint, "sp_temp", TagValue::float64(25.0)?)?;
        sim.register_node(&endpoint, "pv_pressure", TagValue::float64(1.2)?)?;
        sim.register_node(&endpoint, "sp_pressure", TagValue::float64(1.5)?)?;
        sim.register_node(&endpoint, "pump_running", TagValue::Bool(false))?;
        sim.register_node(&endpoint, "batch_count", TagValue::Int64(0))?;
        sim.register_node(&endpoint, "mode", TagValue::String("auto".to_owned()))?;
        sim.link_setpoint_tracker(&endpoint, "pv_temp", "sp_temp", DEMO_STEP_RATIO)?;
        sim.link_setpoint_tracker(&endpoint, "pv_pressure", "sp_pressure", DEMO_STEP_RATIO)?;
        Ok(sim)
    }

    fn lock_state(&self) -> Result<MutexGuard<'_, SimState>, GateError> {
        self.state
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "sim_connector",
            })
    }
}

impl OtConnector for SimConnector {
    fn read<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        expected_type: DataType,
    ) -> BoxFuture<'a, Result<TagValue, GateError>> {
        Box::pin(async move {
            ensure_sim_endpoint(endpoint)?;
            let state = self.lock_state()?;
            let key = (endpoint.as_str().to_owned(), node.to_owned());
            let Some(value) = state.nodes.get(&key) else {
                return Err(GateError::ConnectorError {
                    reason: format!("unconfigured simulator node `{node}` on `{endpoint}`"),
                });
            };
            if value.data_type() != expected_type {
                return Err(GateError::TypeMismatch {
                    expected: expected_type.as_str(),
                    actual: value.data_type().as_str(),
                });
            }
            Ok(value.clone())
        })
    }

    fn write<'a>(
        &'a self,
        endpoint: &'a EndpointUri,
        node: &'a str,
        value: &'a TagValue,
    ) -> BoxFuture<'a, Result<(), GateError>> {
        Box::pin(async move {
            ensure_sim_endpoint(endpoint)?;
            let mut state = self.lock_state()?;
            let key = (endpoint.as_str().to_owned(), node.to_owned());
            let Some(slot) = state.nodes.get_mut(&key) else {
                return Err(GateError::ConnectorError {
                    reason: format!("unconfigured simulator node `{node}` on `{endpoint}`"),
                });
            };
            if slot.data_type() != value.data_type() {
                return Err(GateError::TypeMismatch {
                    expected: slot.data_type().as_str(),
                    actual: value.data_type().as_str(),
                });
            }
            *slot = value.clone();
            Ok(())
        })
    }
}

fn ensure_sim_endpoint(endpoint: &EndpointUri) -> Result<(), GateError> {
    if endpoint.scheme() != ProtocolScheme::Sim {
        return Err(GateError::UnsupportedProtocol {
            scheme: endpoint.scheme().to_string(),
        });
    }
    Ok(())
}

fn ensure_valid_node(node: &str) -> Result<(), GateError> {
    if node.trim().is_empty() {
        return Err(GateError::ConnectorError {
            reason: "simulator node identifier must not be empty".to_owned(),
        });
    }
    Ok(())
}

fn ensure_valid_step_ratio(step_ratio: f64) -> Result<(), GateError> {
    if !step_ratio.is_finite() {
        return Err(GateError::NonFiniteFloat);
    }
    if step_ratio <= 0.0 || step_ratio > 1.0 {
        return Err(GateError::ConnectorError {
            reason: format!("step_ratio must be in (0.0, 1.0], got {step_ratio}"),
        });
    }
    Ok(())
}

fn lookup_float64(
    nodes: &BTreeMap<(String, String), TagValue>,
    endpoint: &str,
    node: &str,
) -> Result<f64, GateError> {
    let key = (endpoint.to_owned(), node.to_owned());
    let Some(value) = nodes.get(&key) else {
        return Err(GateError::ConnectorError {
            reason: format!("unconfigured simulator node `{node}` on `{endpoint}`"),
        });
    };
    match value {
        TagValue::Float64(num) => Ok(num.value()),
        TagValue::Bool(_) | TagValue::Int64(_) | TagValue::String(_) => {
            Err(GateError::TypeMismatch {
                expected: DataType::Float64.as_str(),
                actual: value.data_type().as_str(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use ot_mcp_gate_core::domain::error::GateError;
    use ot_mcp_gate_core::domain::policy::EndpointUri;
    use ot_mcp_gate_core::domain::tag::{DataType, TagValue};
    use ot_mcp_gate_core::ports::ot_connector::OtConnector;

    use super::{DEMO_ENDPOINT, DEMO_STEP_RATIO, SimConnector};

    fn demo_endpoint() -> EndpointUri {
        EndpointUri::parse(DEMO_ENDPOINT).unwrap()
    }

    #[tokio::test]
    async fn demo_plant_reads_writes_and_ticks_deterministically() {
        let sim = SimConnector::demo_plant().unwrap();
        let ep = demo_endpoint();

        assert_eq!(
            sim.read(&ep, "pv_temp", DataType::Float64).await,
            Ok(TagValue::float64(20.0).unwrap())
        );
        assert_eq!(
            sim.read(&ep, "sp_temp", DataType::Float64).await,
            Ok(TagValue::float64(25.0).unwrap())
        );
        assert_eq!(
            sim.read(&ep, "pv_pressure", DataType::Float64).await,
            Ok(TagValue::float64(1.2).unwrap())
        );
        assert_eq!(
            sim.read(&ep, "sp_pressure", DataType::Float64).await,
            Ok(TagValue::float64(1.5).unwrap())
        );
        assert_eq!(
            sim.read(&ep, "pump_running", DataType::Bool).await,
            Ok(TagValue::Bool(false))
        );
        assert_eq!(
            sim.read(&ep, "batch_count", DataType::Int64).await,
            Ok(TagValue::Int64(0))
        );
        assert_eq!(
            sim.read(&ep, "mode", DataType::String).await,
            Ok(TagValue::String("auto".to_owned()))
        );

        let target_sp = TagValue::float64(60.0).unwrap();
        assert_eq!(sim.write(&ep, "sp_temp", &target_sp).await, Ok(()));
        assert_eq!(
            sim.read(&ep, "sp_temp", DataType::Float64).await,
            Ok(target_sp)
        );

        let expected_first_temp = 20.0 + (60.0 - 20.0) * DEMO_STEP_RATIO;
        assert_eq!(sim.tick(), Ok(()));
        assert_eq!(
            sim.read(&ep, "pv_temp", DataType::Float64).await,
            Ok(TagValue::float64(expected_first_temp).unwrap())
        );

        let mut prev_gap = (60.0 - expected_first_temp).abs();
        for _ in 0..8 {
            assert_eq!(sim.tick(), Ok(()));
            let TagValue::Float64(current) =
                sim.read(&ep, "pv_temp", DataType::Float64).await.unwrap()
            else {
                panic!("expected Float64 for pv_temp");
            };
            let next_gap = (60.0 - current.value()).abs();
            assert!(next_gap < prev_gap);
            prev_gap = next_gap;
        }
        assert!(prev_gap < 5.0);
    }

    #[tokio::test]
    async fn unconfigured_nodes_and_type_mismatches_fail_closed() {
        let sim = SimConnector::demo_plant().unwrap();
        let ep = demo_endpoint();

        assert!(matches!(
            sim.read(&ep, "missing_tag", DataType::Float64).await,
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            sim.write(&ep, "missing_tag", &TagValue::Bool(true)).await,
            Err(GateError::ConnectorError { .. })
        ));

        assert!(matches!(
            sim.read(&ep, "pv_temp", DataType::Int64).await,
            Err(GateError::TypeMismatch {
                expected: "int64",
                actual: "float64",
            })
        ));
        assert!(matches!(
            sim.write(&ep, "pump_running", &TagValue::Int64(1)).await,
            Err(GateError::TypeMismatch {
                expected: "bool",
                actual: "int64",
            })
        ));
    }

    #[tokio::test]
    async fn wrong_protocol_scheme_and_invalid_inputs_fail_closed() {
        let sim = SimConnector::demo_plant().unwrap();
        let modbus = EndpointUri::parse("modbus://127.0.0.1:502/1").unwrap();
        let ep = demo_endpoint();

        assert!(matches!(
            sim.register_node(&modbus, "n1", TagValue::Bool(false)),
            Err(GateError::UnsupportedProtocol { .. })
        ));
        assert!(matches!(
            sim.link_setpoint_tracker(&modbus, "pv_temp", "sp_temp", 0.5),
            Err(GateError::UnsupportedProtocol { .. })
        ));
        assert!(matches!(
            sim.read(&modbus, "pv_temp", DataType::Float64).await,
            Err(GateError::UnsupportedProtocol { .. })
        ));
        assert!(matches!(
            sim.write(&modbus, "pv_temp", &TagValue::float64(1.0).unwrap())
                .await,
            Err(GateError::UnsupportedProtocol { .. })
        ));

        assert!(matches!(
            sim.register_node(&ep, "   ", TagValue::Bool(false)),
            Err(GateError::ConnectorError { .. })
        ));

        sim.link_setpoint_tracker(&ep, "pv_temp", "sp_temp", 1.0)
            .unwrap();
        for bad_ratio in [0.0, -0.5, 1.5] {
            assert!(matches!(
                sim.link_setpoint_tracker(&ep, "pv_temp", "sp_temp", bad_ratio),
                Err(GateError::ConnectorError { .. })
            ));
        }
        for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                sim.link_setpoint_tracker(&ep, "pv_temp", "sp_temp", non_finite),
                Err(GateError::NonFiniteFloat)
            );
        }

        assert!(matches!(
            sim.link_setpoint_tracker(&ep, "missing", "sp_temp", 0.5),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            sim.link_setpoint_tracker(&ep, "pv_temp", "missing", 0.5),
            Err(GateError::ConnectorError { .. })
        ));
        assert!(matches!(
            sim.link_setpoint_tracker(&ep, "pump_running", "sp_temp", 0.5),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "bool",
            })
        ));
        assert!(matches!(
            sim.link_setpoint_tracker(&ep, "pv_temp", "batch_count", 0.5),
            Err(GateError::TypeMismatch {
                expected: "float64",
                actual: "int64",
            })
        ));
    }
}
