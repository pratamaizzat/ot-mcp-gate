//! Deterministic wall-clock, monotonic timestamp, and async timer port.

use crate::domain::circuit_breaker::MonotonicMillis;
use crate::ports::future::BoxFuture;

/// Abstract clock and async deadline timer boundary.
pub trait Clock: Send + Sync {
    /// Returns the current wall-clock UTC epoch timestamp in milliseconds.
    fn now_utc_ms(&self) -> u64;

    /// Returns a non-decreasing monotonic domain timestamp.
    fn monotonic_now(&self) -> MonotonicMillis;

    /// Returns a future resolving once `monotonic_now() >= deadline`.
    fn sleep_until(&self, deadline: MonotonicMillis) -> BoxFuture<'_, ()>;
}
