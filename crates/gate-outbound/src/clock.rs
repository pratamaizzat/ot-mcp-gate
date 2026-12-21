//! System wall-clock, monotonic timestamp, and async deadline timer adapter.

use std::time::{Duration, Instant, SystemTime, SystemTimeError, UNIX_EPOCH};

use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
use ot_mcp_gate_core::ports::clock::Clock;
use ot_mcp_gate_core::ports::future::BoxFuture;

/// OS wall-clock, monotonic timestamp, and Tokio async deadline adapter.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Creates a new [`SystemClock`] anchored at the current monotonic instant.
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

fn duration_to_utc_ms(result: Result<Duration, SystemTimeError>) -> u64 {
    match result {
        Ok(duration) => u64::try_from(duration.as_millis()).unwrap_or(u64::MAX),
        Err(_pre_epoch) => 0,
    }
}

impl Clock for SystemClock {
    fn now_utc_ms(&self) -> u64 {
        duration_to_utc_ms(SystemTime::now().duration_since(UNIX_EPOCH))
    }

    fn monotonic_now(&self) -> MonotonicMillis {
        let elapsed_ms = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        MonotonicMillis::new(elapsed_ms)
    }

    fn sleep_until(&self, deadline: MonotonicMillis) -> BoxFuture<'_, ()> {
        let remaining_ms = deadline
            .as_u64()
            .saturating_sub(self.monotonic_now().as_u64());
        Box::pin(async move {
            if remaining_ms == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(remaining_ms)).await;
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant, UNIX_EPOCH};

    use ot_mcp_gate_core::domain::circuit_breaker::MonotonicMillis;
    use ot_mcp_gate_core::ports::clock::Clock;

    use super::{SystemClock, duration_to_utc_ms};

    #[test]
    fn wall_clock_is_positive_and_monotonic_is_non_decreasing() {
        let clock = SystemClock::default();
        assert!(clock.now_utc_ms() > 1_700_000_000_000);
        let first = clock.monotonic_now();
        let second = clock.monotonic_now();
        assert!(second >= first);
    }

    #[test]
    fn duration_to_utc_ms_handles_pre_epoch_and_overflow() {
        let future_epoch = UNIX_EPOCH.checked_add(Duration::from_secs(1)).unwrap();
        let pre_epoch_err = UNIX_EPOCH.duration_since(future_epoch);
        assert_eq!(duration_to_utc_ms(pre_epoch_err), 0);
        assert_eq!(duration_to_utc_ms(Ok(Duration::MAX)), u64::MAX);
        assert_eq!(duration_to_utc_ms(Ok(Duration::from_millis(42))), 42);
    }

    #[tokio::test]
    async fn sleep_until_handles_past_and_future_deadlines() {
        let clock = SystemClock::new();
        let past = MonotonicMillis::new(0);
        clock.sleep_until(past).await;

        let start = Instant::now();
        let target = clock
            .monotonic_now()
            .saturating_add_duration(Duration::from_millis(10));
        clock.sleep_until(target).await;
        assert!(clock.monotonic_now() >= target);
        assert!(start.elapsed() >= Duration::from_millis(8));
    }
}
