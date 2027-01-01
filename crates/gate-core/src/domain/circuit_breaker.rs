//! Deterministic monotonic clock value, rate limiter, and circuit breaker.

use std::time::Duration;

use super::error::GateError;

/// Milli-token scaling factor (1 poll token = 1,000 integer milli-tokens).
const MILLI_TOKENS_PER_POLL: u64 = 1_000;

/// Pure domain monotonic timestamp measured in milliseconds since clock origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MonotonicMillis(u64);

impl MonotonicMillis {
    /// Constructs a [`MonotonicMillis`] timestamp.
    #[must_use]
    pub const fn new(ms: u64) -> Self {
        Self(ms)
    }

    /// Returns the raw millisecond count.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Adds a [`Duration`] using saturating arithmetic (rounded up on sub-ms remainder).
    #[must_use]
    pub fn saturating_add_duration(self, duration: Duration) -> Self {
        let whole_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        let extra = u64::from(duration.subsec_nanos() % 1_000_000 != 0);
        Self(self.0.saturating_add(whole_ms).saturating_add(extra))
    }

    /// Computes elapsed [`Duration`] from an earlier timestamp (`Duration::ZERO` if earlier > self).
    #[must_use]
    pub const fn elapsed_since(self, earlier: Self) -> Duration {
        Duration::from_millis(self.0.saturating_sub(earlier.0))
    }
}

/// Internal state of a per-asset PLC fault circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Normal operation allowing calls and counting consecutive failures.
    Closed {
        /// Number of consecutive failures since the last success.
        consecutive_failures: u32,
    },
    /// Fast-fail state blocking OT calls until cooldown elapses.
    Open {
        /// Monotonic timestamp when the circuit opened.
        opened_at: MonotonicMillis,
    },
    /// Post-cooldown state allowing strictly one probe call at a time.
    HalfOpen {
        /// Whether a single probe call is currently in flight.
        probe_in_flight: bool,
    },
}

impl BreakerState {
    /// Returns the canonical lowercase state label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed { .. } => "closed",
            Self::Open { .. } => "open",
            Self::HalfOpen { .. } => "half_open",
        }
    }
}

/// Permit returned when a call is admitted by [`CircuitBreaker::begin_call`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallPermit {
    /// Standard call admitted while `Closed`.
    Normal,
    /// Single probe call admitted after cooldown elapsed in `Open`.
    HalfOpenProbe,
}

/// Outcome returned when recording a connector failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureOutcome {
    /// Breaker remained `Closed` below `failure_threshold`.
    StillClosed,
    /// Breaker transitioned to `Open` (either from `Closed` or `HalfOpen`).
    TrippedToOpen,
}

/// Read-only snapshot of circuit breaker status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerStatusSnapshot {
    /// Current breaker state.
    pub state: BreakerState,
    /// Configured consecutive failure threshold.
    pub failure_threshold: u32,
    /// Configured cooldown duration.
    pub cooldown_duration: Duration,
}

impl BreakerStatusSnapshot {
    /// Returns consecutive failures while `Closed`, or `failure_threshold` when `Open`/`HalfOpen`.
    #[must_use]
    pub const fn consecutive_failures(self) -> u32 {
        match self.state {
            BreakerState::Closed {
                consecutive_failures,
            } => consecutive_failures,
            BreakerState::Open { .. } | BreakerState::HalfOpen { .. } => self.failure_threshold,
        }
    }
}

/// Per-asset `Closed -> Open -> HalfOpen` fault circuit breaker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_duration: Duration,
    state: BreakerState,
}

impl CircuitBreaker {
    /// Creates a new `Closed` circuit breaker.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when `failure_threshold == 0` or
    /// `cooldown_duration` is zero.
    pub fn new(failure_threshold: u32, cooldown_duration: Duration) -> Result<Self, GateError> {
        if failure_threshold == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "failure_threshold must be greater than 0".to_owned(),
            });
        }
        if cooldown_duration.is_zero() {
            return Err(GateError::PolicyInvalid {
                reason: "cooldown_duration must be non-zero".to_owned(),
            });
        }
        Ok(Self {
            failure_threshold,
            cooldown_duration,
            state: BreakerState::Closed {
                consecutive_failures: 0,
            },
        })
    }

    /// Returns a read-only snapshot of this breaker.
    #[must_use]
    pub const fn snapshot(&self) -> BreakerStatusSnapshot {
        BreakerStatusSnapshot {
            state: self.state,
            failure_threshold: self.failure_threshold,
            cooldown_duration: self.cooldown_duration,
        }
    }

    /// Returns the current [`BreakerState`].
    #[must_use]
    pub const fn state(&self) -> BreakerState {
        self.state
    }

    /// Returns `true` if a new call would be blocked at `now` without mutating state.
    #[must_use]
    pub fn is_blocked_at(&self, now: MonotonicMillis) -> bool {
        match self.state {
            BreakerState::Closed { .. } => false,
            BreakerState::Open { opened_at } => {
                now.elapsed_since(opened_at) < self.cooldown_duration
            }
            BreakerState::HalfOpen { probe_in_flight } => probe_in_flight,
        }
    }

    /// Attempts to admit a single OT connector call at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::BreakerOpen`] when `Open` within cooldown or when a
    /// `HalfOpen` probe is already in flight.
    pub fn begin_call(
        &mut self,
        asset: &str,
        now: MonotonicMillis,
    ) -> Result<CallPermit, GateError> {
        match self.state {
            BreakerState::Closed { .. } => Ok(CallPermit::Normal),
            BreakerState::Open { opened_at } => {
                if now.elapsed_since(opened_at) >= self.cooldown_duration {
                    self.state = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(CallPermit::HalfOpenProbe)
                } else {
                    Err(GateError::BreakerOpen {
                        asset: asset.to_owned(),
                    })
                }
            }
            BreakerState::HalfOpen { probe_in_flight } => {
                if probe_in_flight {
                    Err(GateError::BreakerOpen {
                        asset: asset.to_owned(),
                    })
                } else {
                    self.state = BreakerState::HalfOpen {
                        probe_in_flight: true,
                    };
                    Ok(CallPermit::HalfOpenProbe)
                }
            }
        }
    }

    /// Records a successful OT connector call and resets the breaker to `Closed`.
    pub const fn record_success(&mut self, _permit: CallPermit) {
        self.state = BreakerState::Closed {
            consecutive_failures: 0,
        };
    }

    /// Records a failed or timed-out OT connector call.
    pub fn record_failure(&mut self, permit: CallPermit, now: MonotonicMillis) -> FailureOutcome {
        match permit {
            CallPermit::HalfOpenProbe => {
                self.state = BreakerState::Open { opened_at: now };
                FailureOutcome::TrippedToOpen
            }
            CallPermit::Normal => {
                let next_count = match self.state {
                    BreakerState::Closed {
                        consecutive_failures,
                    } => consecutive_failures.saturating_add(1),
                    BreakerState::Open { .. } | BreakerState::HalfOpen { .. } => {
                        self.failure_threshold
                    }
                };
                if next_count >= self.failure_threshold {
                    self.state = BreakerState::Open { opened_at: now };
                    FailureOutcome::TrippedToOpen
                } else {
                    self.state = BreakerState::Closed {
                        consecutive_failures: next_count,
                    };
                    FailureOutcome::StillClosed
                }
            }
        }
    }

    /// Updates breaker tuning parameters without resetting active fault state.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] when `failure_threshold == 0` or
    /// `cooldown_duration` is zero.
    pub fn reconfigure(
        &mut self,
        failure_threshold: u32,
        cooldown_duration: Duration,
    ) -> Result<(), GateError> {
        if failure_threshold == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "failure_threshold must be greater than 0".to_owned(),
            });
        }
        if cooldown_duration.is_zero() {
            return Err(GateError::PolicyInvalid {
                reason: "cooldown_duration must be non-zero".to_owned(),
            });
        }
        self.failure_threshold = failure_threshold;
        self.cooldown_duration = cooldown_duration;
        Ok(())
    }
}

/// Deterministic integer milli-token bucket rate limiter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimiter {
    max_polls_per_second: u32,
    capacity_milli: u64,
    tokens_milli: u64,
    last_refill: Option<MonotonicMillis>,
}

impl RateLimiter {
    /// Creates a rate limiter initialized at full burst capacity.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if `max_polls_per_second == 0` or
    /// `burst == 0`.
    pub fn new(max_polls_per_second: u32, burst: u32) -> Result<Self, GateError> {
        if max_polls_per_second == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "max_polls_per_second must be greater than 0".to_owned(),
            });
        }
        if burst == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "burst must be greater than 0".to_owned(),
            });
        }
        let capacity_milli = u64::from(burst).saturating_mul(MILLI_TOKENS_PER_POLL);
        Ok(Self {
            max_polls_per_second,
            capacity_milli,
            tokens_milli: capacity_milli,
            last_refill: None,
        })
    }

    /// Refills elapsed tokens at `now` and attempts to consume one poll token.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::RateLimitExceeded`] when fewer than one full token
    /// is available.
    pub fn try_acquire(&mut self, asset: &str, now: MonotonicMillis) -> Result<(), GateError> {
        if let Some(last) = self.last_refill {
            let elapsed_ms = now.as_u64().saturating_sub(last.as_u64());
            let refill = elapsed_ms.saturating_mul(u64::from(self.max_polls_per_second));
            self.tokens_milli = self
                .tokens_milli
                .saturating_add(refill)
                .min(self.capacity_milli);
            if now >= last {
                self.last_refill = Some(now);
            }
        } else {
            self.last_refill = Some(now);
        }

        if let Some(remaining) = self.tokens_milli.checked_sub(MILLI_TOKENS_PER_POLL) {
            self.tokens_milli = remaining;
            Ok(())
        } else {
            Err(GateError::RateLimitExceeded {
                asset: asset.to_owned(),
            })
        }
    }

    /// Updates rate and burst parameters, clamping existing tokens to the new capacity.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::PolicyInvalid`] if `max_polls_per_second == 0` or
    /// `burst == 0`.
    pub fn reconfigure(&mut self, max_polls_per_second: u32, burst: u32) -> Result<(), GateError> {
        if max_polls_per_second == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "max_polls_per_second must be greater than 0".to_owned(),
            });
        }
        if burst == 0 {
            return Err(GateError::PolicyInvalid {
                reason: "burst must be greater than 0".to_owned(),
            });
        }
        self.max_polls_per_second = max_polls_per_second;
        self.capacity_milli = u64::from(burst).saturating_mul(MILLI_TOKENS_PER_POLL);
        self.tokens_milli = self.tokens_milli.min(self.capacity_milli);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        BreakerState, BreakerStatusSnapshot, CallPermit, CircuitBreaker, FailureOutcome,
        MonotonicMillis, RateLimiter,
    };
    use crate::domain::error::GateError;

    #[test]
    fn circuit_breaker_rejects_invalid_config_and_resets_below_threshold() {
        assert!(matches!(
            CircuitBreaker::new(0, Duration::from_secs(5)),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert!(matches!(
            CircuitBreaker::new(3, Duration::ZERO),
            Err(GateError::PolicyInvalid { .. })
        ));

        let mut breaker = CircuitBreaker::new(3, Duration::from_millis(5_000)).unwrap();
        let t0 = MonotonicMillis::new(1_000);
        let p1 = breaker.begin_call("a/b", t0).unwrap();
        assert_eq!(breaker.record_failure(p1, t0), FailureOutcome::StillClosed);
        let p2 = breaker.begin_call("a/b", t0).unwrap();
        assert_eq!(breaker.record_failure(p2, t0), FailureOutcome::StillClosed);
        assert_eq!(
            breaker.state(),
            BreakerState::Closed {
                consecutive_failures: 2
            }
        );
        breaker.record_success(p2);
        assert_eq!(
            breaker.state(),
            BreakerState::Closed {
                consecutive_failures: 0
            }
        );
    }

    #[test]
    fn circuit_breaker_trips_enforces_cooldown_and_probes_half_open() {
        let mut breaker = CircuitBreaker::new(3, Duration::from_millis(5_000)).unwrap();
        let t0 = MonotonicMillis::new(1_000);
        for _ in 0..2 {
            let p = breaker.begin_call("a/b", t0).unwrap();
            assert_eq!(breaker.record_failure(p, t0), FailureOutcome::StillClosed);
        }
        let p3 = breaker.begin_call("a/b", t0).unwrap();
        assert_eq!(
            breaker.record_failure(p3, t0),
            FailureOutcome::TrippedToOpen
        );
        assert_eq!(breaker.state().as_str(), "open");
        assert!(breaker.is_blocked_at(MonotonicMillis::new(5_999)));
        assert!(matches!(
            breaker.begin_call("a/b", MonotonicMillis::new(5_999)),
            Err(GateError::BreakerOpen { .. })
        ));

        assert!(!breaker.is_blocked_at(MonotonicMillis::new(6_000)));
        let probe = breaker
            .begin_call("a/b", MonotonicMillis::new(6_000))
            .unwrap();
        assert_eq!(probe, CallPermit::HalfOpenProbe);
        assert_eq!(breaker.state().as_str(), "half_open");
        assert!(breaker.is_blocked_at(MonotonicMillis::new(6_000)));
        assert!(matches!(
            breaker.begin_call("a/b", MonotonicMillis::new(6_000)),
            Err(GateError::BreakerOpen { .. })
        ));

        assert_eq!(
            breaker.record_failure(probe, MonotonicMillis::new(6_000)),
            FailureOutcome::TrippedToOpen
        );
        assert!(matches!(
            breaker.begin_call("a/b", MonotonicMillis::new(10_999)),
            Err(GateError::BreakerOpen { .. })
        ));

        let probe2 = breaker
            .begin_call("a/b", MonotonicMillis::new(11_000))
            .unwrap();
        breaker.record_success(probe2);
        assert_eq!(
            breaker.state(),
            BreakerState::Closed {
                consecutive_failures: 0
            }
        );
    }

    #[test]
    fn rate_limiter_burst_and_exact_refill_edges() {
        assert!(matches!(
            RateLimiter::new(0, 1),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert!(matches!(
            RateLimiter::new(5, 0),
            Err(GateError::PolicyInvalid { .. })
        ));

        let mut limiter = RateLimiter::new(5, 2).unwrap();
        assert_eq!(limiter.try_acquire("a/b", MonotonicMillis::new(0)), Ok(()));
        assert_eq!(limiter.try_acquire("a/b", MonotonicMillis::new(0)), Ok(()));
        assert!(matches!(
            limiter.try_acquire("a/b", MonotonicMillis::new(0)),
            Err(GateError::RateLimitExceeded { .. })
        ));
        assert!(matches!(
            limiter.try_acquire("a/b", MonotonicMillis::new(199)),
            Err(GateError::RateLimitExceeded { .. })
        ));
        assert_eq!(
            limiter.try_acquire("a/b", MonotonicMillis::new(200)),
            Ok(())
        );
        assert!(matches!(
            limiter.try_acquire("a/b", MonotonicMillis::new(200)),
            Err(GateError::RateLimitExceeded { .. })
        ));
    }

    #[test]
    fn monotonic_millis_sub_ms_addition_and_elapsed() {
        let base = MonotonicMillis::new(10);
        assert_eq!(
            base.saturating_add_duration(Duration::from_micros(1)),
            MonotonicMillis::new(11)
        );
        assert_eq!(
            base.saturating_add_duration(Duration::from_millis(25)),
            MonotonicMillis::new(35)
        );
        assert_eq!(
            MonotonicMillis::new(5).elapsed_since(MonotonicMillis::new(10)),
            Duration::ZERO
        );
    }

    #[test]
    fn reconfigure_updates_limits_and_rejects_zeros() {
        let mut breaker = CircuitBreaker::new(3, Duration::from_secs(5)).unwrap();
        assert!(matches!(
            breaker.reconfigure(0, Duration::from_secs(5)),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert!(matches!(
            breaker.reconfigure(2, Duration::ZERO),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert_eq!(breaker.reconfigure(1, Duration::from_secs(2)), Ok(()));
        let t0 = MonotonicMillis::new(100);
        let p = breaker.begin_call("a/b", t0).unwrap();
        assert_eq!(breaker.record_failure(p, t0), FailureOutcome::TrippedToOpen);
        assert!(breaker.is_blocked_at(MonotonicMillis::new(2_099)));
        assert!(!breaker.is_blocked_at(MonotonicMillis::new(2_100)));

        let mut limiter = RateLimiter::new(5, 5).unwrap();
        assert!(matches!(
            limiter.reconfigure(0, 1),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert!(matches!(
            limiter.reconfigure(1, 0),
            Err(GateError::PolicyInvalid { .. })
        ));
        assert_eq!(limiter.reconfigure(1, 1), Ok(()));
        assert_eq!(limiter.try_acquire("a/b", MonotonicMillis::new(0)), Ok(()));
        assert!(matches!(
            limiter.try_acquire("a/b", MonotonicMillis::new(0)),
            Err(GateError::RateLimitExceeded { .. })
        ));
    }

    #[test]
    fn snapshot_consecutive_failures_reports_closed_count_or_threshold() {
        let closed = BreakerStatusSnapshot {
            state: BreakerState::Closed {
                consecutive_failures: 2,
            },
            failure_threshold: 5,
            cooldown_duration: Duration::from_secs(10),
        };
        assert_eq!(closed.consecutive_failures(), 2);

        let open = BreakerStatusSnapshot {
            state: BreakerState::Open {
                opened_at: MonotonicMillis::new(100),
            },
            failure_threshold: 5,
            cooldown_duration: Duration::from_secs(10),
        };
        assert_eq!(open.consecutive_failures(), 5);

        let half_open = BreakerStatusSnapshot {
            state: BreakerState::HalfOpen {
                probe_in_flight: true,
            },
            failure_threshold: 5,
            cooldown_duration: Duration::from_secs(10),
        };
        assert_eq!(half_open.consecutive_failures(), 5);
    }
}
