//! Server-Sent Events (SSE) broadcast hub and handler for live UI updates.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use futures_core::Stream;
use tokio::sync::{broadcast, watch};
use tokio_stream::wrappers::{BroadcastStream, WatchStream};

use super::router::AppState;

/// Default bounded capacity for the SSE broadcast ring buffer.
pub(super) const DEFAULT_EVENT_HUB_CAPACITY: usize = 256;

/// Keep-alive comment interval emitted on idle SSE connections.
const SSE_KEEP_ALIVE_SECS: u64 = 15;

/// Typed event pushed over the embedded Web UI `/api/events` SSE stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebUiSseEvent {
    /// A new HITL write request entered the pending queue.
    HitlRequested(String),
    /// An existing HITL write request changed lifecycle state.
    HitlStateChanged(String),
    /// A per-asset circuit breaker transitioned state.
    BreakerStateChanged(String),
    /// The global policy mode changed.
    PolicyModeChanged(String),
    /// A new entry was appended to the tamper-evident audit log.
    AuditRecorded(String),
}

impl WebUiSseEvent {
    /// Returns the wire SSE `event:` name for this variant.
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::HitlRequested(_) => "hitl_requested",
            Self::HitlStateChanged(_) => "hitl_state_changed",
            Self::BreakerStateChanged(_) => "breaker_state_changed",
            Self::PolicyModeChanged(_) => "policy_mode_changed",
            Self::AuditRecorded(_) => "audit_recorded",
        }
    }

    /// Returns the serialized JSON payload placed in the SSE `data:` frame.
    #[must_use]
    pub fn payload(&self) -> &str {
        match self {
            Self::HitlRequested(data)
            | Self::HitlStateChanged(data)
            | Self::BreakerStateChanged(data)
            | Self::PolicyModeChanged(data)
            | Self::AuditRecorded(data) => data.as_str(),
        }
    }
}

/// Thread-safe broadcast hub fanning out [`WebUiSseEvent`] frames to SSE clients.
#[derive(Debug)]
pub struct WebUiEventHub {
    sender: broadcast::Sender<WebUiSseEvent>,
    shutdown_tx: watch::Sender<bool>,
}

impl Default for WebUiEventHub {
    fn default() -> Self {
        Self::new(DEFAULT_EVENT_HUB_CAPACITY)
    }
}

impl WebUiEventHub {
    /// Creates a new bounded broadcast hub with at least one slot.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            sender,
            shutdown_tx,
        }
    }

    /// Publishes an event to all currently connected SSE subscribers.
    ///
    /// Publishing with zero active subscribers is a no-op.
    pub fn publish(&self, event: WebUiSseEvent) {
        drop(self.sender.send(event));
    }

    /// Signals all active and future SSE streams on this hub to close immediately.
    pub fn close(&self) {
        let _ignored = self.shutdown_tx.send(true);
    }

    /// Subscribes a new receiver to future events published on this hub.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<WebUiSseEvent> {
        self.sender.subscribe()
    }

    /// Subscribes to the shutdown notification channel for this hub.
    pub(crate) fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Returns the number of currently active SSE subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

struct WebUiSseStream {
    events: BroadcastStream<WebUiSseEvent>,
    shutdown: WatchStream<bool>,
}

impl Stream for WebUiSseStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.shutdown).poll_next(cx) {
                Poll::Ready(Some(false)) => {}
                Poll::Ready(Some(true) | None) => return Poll::Ready(None),
                Poll::Pending => break,
            }
        }
        loop {
            match Pin::new(&mut self.events).poll_next(cx) {
                Poll::Ready(Some(Ok(event))) => {
                    return Poll::Ready(Some(Ok(Event::default()
                        .event(event.event_name())
                        .data(event.payload()))));
                }
                Poll::Ready(Some(Err(_lagged))) => {}
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub(crate) async fn events_handler(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = WebUiSseStream {
        events: BroadcastStream::new(state.services.event_hub.subscribe()),
        shutdown: WatchStream::new(state.services.event_hub.subscribe_shutdown()),
    };
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(SSE_KEEP_ALIVE_SECS))
            .text("keep-alive"),
    )
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_EVENT_HUB_CAPACITY, WebUiEventHub, WebUiSseEvent};

    #[test]
    fn event_names_and_payloads_match_contract() {
        let cases = [
            (
                WebUiSseEvent::HitlRequested("{\"id\":\"1\"}".to_owned()),
                "hitl_requested",
                "{\"id\":\"1\"}",
            ),
            (
                WebUiSseEvent::HitlStateChanged("{\"id\":\"2\"}".to_owned()),
                "hitl_state_changed",
                "{\"id\":\"2\"}",
            ),
            (
                WebUiSseEvent::BreakerStateChanged("{\"state\":\"open\"}".to_owned()),
                "breaker_state_changed",
                "{\"state\":\"open\"}",
            ),
            (
                WebUiSseEvent::PolicyModeChanged("{\"mode\":\"read_only\"}".to_owned()),
                "policy_mode_changed",
                "{\"mode\":\"read_only\"}",
            ),
            (
                WebUiSseEvent::AuditRecorded("{\"seq\":1}".to_owned()),
                "audit_recorded",
                "{\"seq\":1}",
            ),
        ];

        for (event, name, payload) in cases {
            assert_eq!(event.event_name(), name);
            assert_eq!(event.payload(), payload);
        }
    }

    #[tokio::test]
    async fn hub_broadcasts_and_handles_zero_subscribers() {
        assert_eq!(DEFAULT_EVENT_HUB_CAPACITY, 256);
        let hub = WebUiEventHub::default();
        assert_eq!(hub.subscriber_count(), 0);
        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":0}".to_owned()));

        let mut rx_a = hub.subscribe();
        let mut rx_b = hub.subscribe();
        assert_eq!(hub.subscriber_count(), 2);

        let sent = WebUiSseEvent::HitlRequested("{\"approval_id\":\"req-1\"}".to_owned());
        hub.publish(sent.clone());
        let received_a = tokio::time::timeout(std::time::Duration::from_millis(250), rx_a.recv())
            .await
            .expect("subscriber A should receive published event promptly")
            .unwrap();
        let received_b = tokio::time::timeout(std::time::Duration::from_millis(250), rx_b.recv())
            .await
            .expect("subscriber B should receive published event promptly")
            .unwrap();
        assert_eq!(received_a, sent);
        assert_eq!(received_b, sent);

        let zero_hub = WebUiEventHub::new(0);
        let mut rx = zero_hub.subscribe();
        let evt = WebUiSseEvent::PolicyModeChanged("{\"mode\":\"hitl_writes\"}".to_owned());
        zero_hub.publish(evt.clone());
        let received_zero = tokio::time::timeout(std::time::Duration::from_millis(250), rx.recv())
            .await
            .expect("zero-capacity hub should clamp to 1 and deliver promptly")
            .unwrap();
        assert_eq!(received_zero, evt);
    }

    #[tokio::test]
    async fn sse_stream_delivers_skips_lag_and_closes_on_hub_close() {
        use std::future::poll_fn;
        use std::pin::Pin;

        use futures_core::Stream;
        use tokio_stream::wrappers::{BroadcastStream, WatchStream};

        let hub = WebUiEventHub::new(1);
        let mut stream = super::WebUiSseStream {
            events: BroadcastStream::new(hub.subscribe()),
            shutdown: WatchStream::new(hub.subscribe_shutdown()),
        };

        let pending =
            poll_fn(|cx| std::task::Poll::Ready(Pin::new(&mut stream).poll_next(cx))).await;
        assert!(matches!(pending, std::task::Poll::Pending));

        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":1}".to_owned()));
        hub.publish(WebUiSseEvent::AuditRecorded("{\"seq\":2}".to_owned()));
        let next = poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await;
        assert!(matches!(next, Some(Ok(_))));

        hub.close();
        let closed = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)),
        )
        .await
        .expect("stream should close promptly after hub.close()");
        assert!(closed.is_none());

        let mut after_close = super::WebUiSseStream {
            events: BroadcastStream::new(hub.subscribe()),
            shutdown: WatchStream::new(hub.subscribe_shutdown()),
        };
        let immediate_eof = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            poll_fn(|cx| Pin::new(&mut after_close).poll_next(cx)),
        )
        .await
        .expect("new stream after hub.close() should close immediately");
        assert!(immediate_eof.is_none());
    }
}
