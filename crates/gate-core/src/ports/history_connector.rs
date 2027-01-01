//! Outbound read-only historian connector boundary port.
//!
//! Historian access is intentionally decoupled from live PLC [`crate::ports::ot_connector::OtConnector`]
//! sessions so historical queries never share budgets or connections with
//! real-time control traffic. This port is read-only by construction and
//! exposes no write, annotate, update, or delete operations.

use crate::domain::error::GateError;
use crate::domain::history::{
    AggregateBucket, HistoryAggregate, HistoryInterval, HistorySeries, MaxPoints, TimeWindow,
};
use crate::domain::policy::{AssetConnectionPolicy, EndpointUri};
use crate::ports::future::BoxFuture;

/// Outbound historian target metadata passed to [`HistoryConnector`].
///
/// Mirrors [`crate::ports::ot_connector::AssetTarget`] without coupling
/// historian endpoints to a single live PLC asset path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryTarget<'a> {
    /// Configured historian endpoint URI.
    pub endpoint: &'a EndpointUri,
    /// Historian- or asset-level connection profile reference or plaintext opt-in.
    pub connection: &'a AssetConnectionPolicy,
}

/// Per-node sequence of aggregated historical buckets returned by [`HistoryConnector::read_processed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessedSeries {
    /// Protocol-specific node, register, or topic address matching the query entry.
    pub node: String,
    /// Ordered aggregate buckets returned for this node.
    pub buckets: Vec<AggregateBucket>,
    /// `true` if the node's processed response was capped or truncated by server or client limits.
    pub truncated: bool,
}

/// Outbound read-only boundary trait for historical time-series adapters.
///
/// This trait is intentionally read-only by construction: it provides no write,
/// annotate, update, or delete methods.
///
/// # Implementation Contract
///
/// - **Client-side `max_points` enforcement:** Implementations of
///   [`HistoryConnector::read_raw`] **must** enforce `max_points` client-side
///   even if the upstream historian server ignores or exceeds the requested
///   limit, capping [`HistorySeries::samples`] to at most `max_points.value()`.
/// - **Truncation signaling:** Implementations **must** set
///   [`HistorySeries::truncated`] (and [`ProcessedSeries::truncated`] when
///   processed results are capped or truncated) to `true` whenever additional
///   samples or buckets were omitted due to server or client limits.
/// - **Fail-closed errors:** Upstream protocol, transport, or policy errors
///   must be returned as `Err(GateError::...)` rather than silently returning
///   partial unflagged data.
/// - **Session isolation:** Historian adapters must never share sessions,
///   connections, or rate budgets with live PLC reads.
///
/// # Examples
///
/// A `Send + Sync` implementation compiles cleanly and dispatches through
/// `Arc<dyn HistoryConnector>`:
///
/// ```
/// use std::sync::Arc;
/// use ot_mcp_gate_core::domain::error::GateError;
/// use ot_mcp_gate_core::domain::history::{
///     HistoryAggregate, HistoryInterval, HistorySeries, MaxPoints, TimeWindow,
/// };
/// use ot_mcp_gate_core::ports::future::BoxFuture;
/// use ot_mcp_gate_core::ports::history_connector::{
///     HistoryConnector, HistoryTarget, ProcessedSeries,
/// };
///
/// struct StubHistory;
///
/// impl HistoryConnector for StubHistory {
///     fn read_raw<'a>(
///         &'a self,
///         _target: &'a HistoryTarget<'a>,
///         _node: &'a str,
///         _window: TimeWindow,
///         _max_points: MaxPoints,
///     ) -> BoxFuture<'a, Result<HistorySeries, GateError>> {
///         Box::pin(async {
///             Ok(HistorySeries {
///                 samples: Vec::new(),
///                 truncated: false,
///             })
///         })
///     }
///
///     fn read_processed<'a>(
///         &'a self,
///         _target: &'a HistoryTarget<'a>,
///         _nodes: &'a [&'a str],
///         _window: TimeWindow,
///         _interval: HistoryInterval,
///         _aggregates: &'a [HistoryAggregate],
///     ) -> BoxFuture<'a, Result<Vec<ProcessedSeries>, GateError>> {
///         Box::pin(async { Ok(Vec::new()) })
///     }
/// }
///
/// let _port: Arc<dyn HistoryConnector> = Arc::new(StubHistory);
/// ```
///
/// A non-`Send` future holding `std::rc::Rc` across an await point in a
/// [`HistoryConnector`] implementation is rejected at compile time:
///
/// ```compile_fail
/// use std::rc::Rc;
/// use ot_mcp_gate_core::domain::error::GateError;
/// use ot_mcp_gate_core::domain::history::{
///     HistoryAggregate, HistoryInterval, HistorySeries, MaxPoints, TimeWindow,
/// };
/// use ot_mcp_gate_core::ports::future::BoxFuture;
/// use ot_mcp_gate_core::ports::history_connector::{
///     HistoryConnector, HistoryTarget, ProcessedSeries,
/// };
///
/// struct NonSendHistory;
///
/// impl HistoryConnector for NonSendHistory {
///     fn read_raw<'a>(
///         &'a self,
///         _target: &'a HistoryTarget<'a>,
///         _node: &'a str,
///         _window: TimeWindow,
///         _max_points: MaxPoints,
///     ) -> BoxFuture<'a, Result<HistorySeries, GateError>> {
///         Box::pin(async {
///             let rc = Rc::new(());
///             std::future::ready(()).await;
///             drop(rc);
///             Ok(HistorySeries {
///                 samples: Vec::new(),
///                 truncated: false,
///             })
///         })
///     }
///
///     fn read_processed<'a>(
///         &'a self,
///         _target: &'a HistoryTarget<'a>,
///         _nodes: &'a [&'a str],
///         _window: TimeWindow,
///         _interval: HistoryInterval,
///         _aggregates: &'a [HistoryAggregate],
///     ) -> BoxFuture<'a, Result<Vec<ProcessedSeries>, GateError>> {
///         Box::pin(async { Ok(Vec::new()) })
///     }
/// }
/// ```
pub trait HistoryConnector: Send + Sync {
    /// Reads bounded raw historical samples for a single `node` within `window`.
    ///
    /// Implementations **must** enforce `max_points` client-side even if the
    /// upstream historian server ignores it, capping
    /// [`HistorySeries::samples`] to at most `max_points.value()` and setting
    /// [`HistorySeries::truncated`] to `true` whenever samples were omitted.
    fn read_raw<'a>(
        &'a self,
        target: &'a HistoryTarget<'a>,
        node: &'a str,
        window: TimeWindow,
        max_points: MaxPoints,
    ) -> BoxFuture<'a, Result<HistorySeries, GateError>>;

    /// Reads aggregated historical buckets for one or more `nodes` over `window`.
    ///
    /// Implementations return one [`ProcessedSeries`] per node and **must**
    /// set [`ProcessedSeries::truncated`] to `true` whenever the server or
    /// client caps or truncates the returned buckets.
    fn read_processed<'a>(
        &'a self,
        target: &'a HistoryTarget<'a>,
        nodes: &'a [&'a str],
        window: TimeWindow,
        interval: HistoryInterval,
        aggregates: &'a [HistoryAggregate],
    ) -> BoxFuture<'a, Result<Vec<ProcessedSeries>, GateError>>;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    use super::{HistoryConnector, HistoryTarget, ProcessedSeries};
    use crate::domain::error::GateError;
    use crate::domain::history::{
        AggregateBucket, HistoryAggregate, HistoryInterval, HistoryQuality, HistorySample,
        HistorySeries, MaxPoints, TimeWindow,
    };
    use crate::domain::policy::{AssetConnectionPolicy, ConnectionProfileName, EndpointUri};
    use crate::domain::tag::TagValue;
    use crate::ports::future::BoxFuture;

    struct DummyHistoryConnector;

    impl HistoryConnector for DummyHistoryConnector {
        fn read_raw<'a>(
            &'a self,
            target: &'a HistoryTarget<'a>,
            node: &'a str,
            window: TimeWindow,
            max_points: MaxPoints,
        ) -> BoxFuture<'a, Result<HistorySeries, GateError>> {
            if target.endpoint.as_str() == "opc.tcp://err" {
                return Box::pin(async move {
                    Err(GateError::ConnectorError {
                        reason: format!("history read failed for {node}"),
                    })
                });
            }
            let total_samples = 3_usize;
            let sample_count = total_samples.min(max_points.value());
            let truncated = total_samples > max_points.value();
            let start = window.start_utc_ms();
            let samples = (0..sample_count)
                .map(|idx| HistorySample {
                    timestamp_utc_ms: start.saturating_add(u64::try_from(idx).unwrap_or(0)),
                    value: TagValue::String(format!("{}:{node}", target.endpoint.as_str())),
                    quality: HistoryQuality::Good,
                })
                .collect();
            Box::pin(async move { Ok(HistorySeries { samples, truncated }) })
        }

        fn read_processed<'a>(
            &'a self,
            target: &'a HistoryTarget<'a>,
            nodes: &'a [&'a str],
            window: TimeWindow,
            interval: HistoryInterval,
            aggregates: &'a [HistoryAggregate],
        ) -> BoxFuture<'a, Result<Vec<ProcessedSeries>, GateError>> {
            if target.endpoint.as_str() == "opc.tcp://err" {
                return Box::pin(async {
                    Err(GateError::ConnectorError {
                        reason: "processed read failed".to_owned(),
                    })
                });
            }
            let series = nodes
                .iter()
                .map(|node| {
                    let buckets = aggregates
                        .iter()
                        .map(|agg| AggregateBucket {
                            window,
                            aggregate: *agg,
                            value: TagValue::String(format!(
                                "{}:{node}:{}:{interval}",
                                target.endpoint.as_str(),
                                agg.as_str()
                            )),
                            sample_count: 5,
                            quality: HistoryQuality::Good,
                            truncated: false,
                        })
                        .collect();
                    ProcessedSeries {
                        node: (*node).to_owned(),
                        buckets,
                        truncated: false,
                    }
                })
                .collect();
            Box::pin(async move { Ok(series) })
        }
    }

    fn poll_ready<T>(fut: &mut BoxFuture<'_, T>) -> Option<T> {
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => Some(val),
            Poll::Pending => None,
        }
    }

    #[test]
    fn history_target_is_copy_and_preserves_endpoint_and_connection() {
        let endpoint = EndpointUri::parse("opc.tcp://hist.example:4840").unwrap();
        let profile = ConnectionProfileName::parse("hist-tls").unwrap();
        let connection = AssetConnectionPolicy::profile(profile);
        let target = HistoryTarget {
            endpoint: &endpoint,
            connection: &connection,
        };
        let copied = target;
        assert_eq!(target, copied);
        assert_eq!(copied.endpoint, &endpoint);
        assert_eq!(copied.connection, &connection);
        assert_ne!(format!("{copied:?}"), "");
    }

    #[test]
    fn dyn_history_connector_dispatches_raw_and_processed_and_propagates_errors() {
        let endpoint = EndpointUri::parse("opc.tcp://hist.example:4840").unwrap();
        let connection = AssetConnectionPolicy::default();
        let target = HistoryTarget {
            endpoint: &endpoint,
            connection: &connection,
        };
        let nodes = ["ns=2;s=Temp", "ns=2;s=Press"];
        let aggregates = [HistoryAggregate::Average, HistoryAggregate::Maximum];
        let window = TimeWindow::new(1_000, 2_000).unwrap();
        let interval = HistoryInterval::from_millis(500).unwrap();
        let max_two = MaxPoints::new(2).unwrap();

        let connector: Arc<dyn HistoryConnector> = Arc::new(DummyHistoryConnector);

        let mut raw_fut = connector.read_raw(&target, "ns=2;s=Temp", window, max_two);
        let raw = poll_ready(&mut raw_fut).unwrap().unwrap();
        assert_eq!(raw.samples.len(), 2);
        assert!(raw.truncated);
        assert_eq!(raw.samples[0].timestamp_utc_ms, 1_000);
        assert_eq!(
            raw.samples[0].value,
            TagValue::String("opc.tcp://hist.example:4840:ns=2;s=Temp".to_owned())
        );

        let mut proc_fut = connector.read_processed(&target, &nodes, window, interval, &aggregates);
        let processed = poll_ready(&mut proc_fut).unwrap().unwrap();
        assert_eq!(processed.len(), 2);
        assert_eq!(processed[0].node, "ns=2;s=Temp");
        assert_eq!(processed[0].buckets.len(), 2);
        assert!(!processed[0].truncated);
        assert_eq!(processed[1].node, "ns=2;s=Press");
        assert_eq!(
            processed[1].buckets[1].value,
            TagValue::String("opc.tcp://hist.example:4840:ns=2;s=Press:maximum:500ms".to_owned())
        );

        let mut empty_fut = connector.read_processed(&target, &[], window, interval, &[]);
        let empty = poll_ready(&mut empty_fut).unwrap().unwrap();
        assert_eq!(empty, Vec::<ProcessedSeries>::new());

        let err_endpoint = EndpointUri::parse("opc.tcp://err").unwrap();
        let err_target = HistoryTarget {
            endpoint: &err_endpoint,
            connection: &connection,
        };
        let mut raw_err = connector.read_raw(&err_target, "ns=2;s=Bad", window, max_two);
        assert!(matches!(
            poll_ready(&mut raw_err).unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
        let mut proc_err =
            connector.read_processed(&err_target, &nodes, window, interval, &aggregates);
        assert!(matches!(
            poll_ready(&mut proc_err).unwrap(),
            Err(GateError::ConnectorError { .. })
        ));
    }

    #[test]
    fn borrowed_target_and_slices_with_longer_lifetimes_coerce() {
        fn call_with_shorter_self(
            connector: &dyn HistoryConnector,
            target: &HistoryTarget<'_>,
            nodes: &[&str],
            aggregates: &[HistoryAggregate],
        ) {
            let window = TimeWindow::new(10, 20).unwrap();
            let interval = HistoryInterval::from_millis(10).unwrap();
            let max_five = MaxPoints::new(5).unwrap();

            let mut raw = connector.read_raw(target, nodes[0], window, max_five);
            let series = poll_ready(&mut raw).unwrap().unwrap();
            assert_eq!(series.samples.len(), 3);
            assert!(!series.truncated);

            let mut processed =
                connector.read_processed(target, nodes, window, interval, aggregates);
            let result = poll_ready(&mut processed).unwrap().unwrap();
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].buckets.len(), 1);
        }

        let endpoint = EndpointUri::parse("opc.tcp://hist.example:4840").unwrap();
        let connection = AssetConnectionPolicy::default();
        let target = HistoryTarget {
            endpoint: &endpoint,
            connection: &connection,
        };
        let nodes = ["ns=2;s=Flow"];
        let aggregates = [HistoryAggregate::Count];
        let local_connector = DummyHistoryConnector;
        call_with_shorter_self(&local_connector, &target, &nodes, &aggregates);
    }
}
