//! Read-only in-flight request coalescer and short-window cache.
//!
//! Writes must never pass through [`ReadCoalescer`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use crate::domain::circuit_breaker::MonotonicMillis;
use crate::domain::error::GateError;
use crate::domain::isa95::Isa95Path;
use crate::domain::tag::{TagName, TagValue};
use crate::ports::ot_connector::ReadOutcome;

type ReadKey = (Isa95Path, TagName);

#[derive(Debug, Clone)]
struct CacheEntry {
    value: TagValue,
    fetched_at_mono: MonotonicMillis,
    timestamp_utc_ms: u64,
}

#[derive(Debug)]
struct InFlightState {
    result: Option<Result<ReadOutcome, GateError>>,
    wakers: Vec<Waker>,
}

#[derive(Debug, Default)]
struct CoalescerInner {
    cache: BTreeMap<ReadKey, CacheEntry>,
    in_flight: BTreeMap<ReadKey, Arc<Mutex<InFlightState>>>,
}

/// Decision returned when attempting to acquire a read slot from [`ReadCoalescer`].
#[derive(Debug)]
pub enum CoalesceDecision {
    /// Bypass coalescing completely (`coalesce_window_ms == 0`).
    Bypass,
    /// Fresh cached value within `coalesce_window_ms` (`coalesced = true`).
    CacheHit(ReadOutcome),
    /// Caller shares an active in-flight PLC read.
    Follower(InFlightFuture),
    /// Caller must execute the PLC read and finalize via [`LeaderGuard`].
    Leader(LeaderGuard),
}

/// Future awaited by followers joining an active in-flight read.
#[derive(Debug)]
pub struct InFlightFuture {
    slot: Arc<Mutex<InFlightState>>,
}

impl Future for InFlightFuture {
    type Output = Result<ReadOutcome, GateError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Ok(mut state) = self.slot.lock() else {
            return Poll::Ready(Err(GateError::InternalLockPoisoned {
                context: "read_coalescer_slot",
            }));
        };
        if let Some(result) = &state.result {
            return Poll::Ready(result.clone());
        }
        state.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

/// Guard held by the leader of an in-flight read.
///
/// Dropping this guard without finalizing wakes any followers with an error so
/// callers cannot hang indefinitely.
#[derive(Debug)]
pub struct LeaderGuard {
    inner: Arc<Mutex<CoalescerInner>>,
    key: ReadKey,
    slot: Arc<Mutex<InFlightState>>,
    completed: bool,
}

impl LeaderGuard {
    /// Publishes a successful PLC read to the cache and wakes all followers.
    pub fn complete_ok(
        mut self,
        value: TagValue,
        fetched_at_mono: MonotonicMillis,
        timestamp_utc_ms: u64,
    ) {
        self.completed = true;
        let follower_outcome = ReadOutcome {
            value: value.clone(),
            coalesced: true,
            timestamp_utc_ms,
        };
        if let Ok(mut inner) = self.inner.lock() {
            drop(inner.in_flight.remove(&self.key));
            drop(inner.cache.insert(
                self.key.clone(),
                CacheEntry {
                    value,
                    fetched_at_mono,
                    timestamp_utc_ms,
                },
            ));
        }
        notify_slot(&self.slot, Ok(follower_outcome));
    }

    /// Publishes a failed PLC read to followers without poisoning the cache.
    pub fn complete_err(mut self, err: GateError) {
        self.completed = true;
        if let Ok(mut inner) = self.inner.lock() {
            drop(inner.in_flight.remove(&self.key));
        }
        notify_slot(&self.slot, Err(err));
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if let Ok(mut inner) = self.inner.lock() {
            drop(inner.in_flight.remove(&self.key));
        }
        notify_slot(
            &self.slot,
            Err(GateError::ConnectorError {
                reason: "coalesced read leader was dropped before completion".to_owned(),
            }),
        );
    }
}

fn notify_slot(slot: &Arc<Mutex<InFlightState>>, result: Result<ReadOutcome, GateError>) {
    let wakers = {
        let Ok(mut state) = slot.lock() else {
            return;
        };
        state.result = Some(result);
        std::mem::take(&mut state.wakers)
    };
    for waker in wakers {
        waker.wake();
    }
}

/// Pure-`std` in-flight read coalescer and short-window read cache.
#[derive(Debug, Clone, Default)]
pub struct ReadCoalescer {
    inner: Arc<Mutex<CoalescerInner>>,
}

impl ReadCoalescer {
    /// Creates an empty [`ReadCoalescer`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires a coalescer decision for a read of `(asset_path, tag_name)`.
    ///
    /// Returns [`CoalesceDecision::Bypass`] immediately when `window_ms == 0`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InternalLockPoisoned`] if the internal lock is poisoned.
    pub fn acquire(
        &self,
        asset_path: &Isa95Path,
        tag_name: &TagName,
        window_ms: u64,
        now_mono: MonotonicMillis,
    ) -> Result<CoalesceDecision, GateError> {
        if window_ms == 0 {
            return Ok(CoalesceDecision::Bypass);
        }
        let key = (asset_path.clone(), tag_name.clone());
        let window = Duration::from_millis(window_ms);
        let mut inner = self
            .inner
            .lock()
            .map_err(|_poison| GateError::InternalLockPoisoned {
                context: "read_coalescer",
            })?;

        if let Some(entry) = inner.cache.get(&key) {
            if now_mono.elapsed_since(entry.fetched_at_mono) < window {
                return Ok(CoalesceDecision::CacheHit(ReadOutcome {
                    value: entry.value.clone(),
                    coalesced: true,
                    timestamp_utc_ms: entry.timestamp_utc_ms,
                }));
            }
        }

        if let Some(slot) = inner.in_flight.get(&key) {
            return Ok(CoalesceDecision::Follower(InFlightFuture {
                slot: Arc::clone(slot),
            }));
        }

        let slot = Arc::new(Mutex::new(InFlightState {
            result: None,
            wakers: Vec::new(),
        }));
        drop(inner.in_flight.insert(key.clone(), Arc::clone(&slot)));
        Ok(CoalesceDecision::Leader(LeaderGuard {
            inner: Arc::clone(&self.inner),
            key,
            slot,
            completed: false,
        }))
    }

    /// Removes any cached reading for `(asset_path, tag_name)` after a successful write.
    pub fn invalidate(&self, asset_path: &Isa95Path, tag_name: &TagName) {
        if let Ok(mut inner) = self.inner.lock() {
            drop(inner.cache.remove(&(asset_path.clone(), tag_name.clone())));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    use super::{CoalesceDecision, ReadCoalescer};
    use crate::domain::circuit_breaker::MonotonicMillis;
    use crate::domain::error::GateError;
    use crate::domain::isa95::Isa95Path;
    use crate::domain::tag::{TagName, TagValue};

    fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(fut).poll(&mut cx)
    }

    #[test]
    fn bypass_when_window_is_zero() {
        let coalescer = ReadCoalescer::new();
        let asset = Isa95Path::parse("acme/p1").unwrap();
        let tag = TagName::parse("pv").unwrap();
        assert!(matches!(
            coalescer
                .acquire(&asset, &tag, 0, MonotonicMillis::new(0))
                .unwrap(),
            CoalesceDecision::Bypass
        ));
    }

    #[test]
    fn cache_window_boundaries_and_invalidation() {
        let coalescer = ReadCoalescer::new();
        let asset = Isa95Path::parse("acme/p1").unwrap();
        let tag = TagName::parse("pv").unwrap();

        let CoalesceDecision::Leader(leader) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(0))
            .unwrap()
        else {
            panic!("expected leader");
        };
        let CoalesceDecision::Follower(mut follower) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(0))
            .unwrap()
        else {
            panic!("expected follower");
        };
        assert_eq!(poll_once(&mut follower), Poll::Pending);

        leader.complete_ok(TagValue::Int64(42), MonotonicMillis::new(0), 1_000);
        match poll_once(&mut follower) {
            Poll::Ready(Ok(out)) => {
                assert_eq!(out.value, TagValue::Int64(42));
                assert!(out.coalesced);
            }
            other @ (Poll::Ready(Err(_)) | Poll::Pending) => {
                panic!("unexpected follower poll: {other:?}")
            }
        }

        match coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(249))
            .unwrap()
        {
            CoalesceDecision::CacheHit(out) => {
                assert_eq!(out.value, TagValue::Int64(42));
                assert!(out.coalesced);
            }
            other @ (CoalesceDecision::Bypass
            | CoalesceDecision::Follower(_)
            | CoalesceDecision::Leader(_)) => {
                panic!("expected cache hit at 249ms, got {other:?}")
            }
        }

        assert!(matches!(
            coalescer
                .acquire(&asset, &tag, 250, MonotonicMillis::new(250))
                .unwrap(),
            CoalesceDecision::Leader(_)
        ));

        coalescer.invalidate(&asset, &tag);
        assert!(matches!(
            coalescer
                .acquire(&asset, &tag, 250, MonotonicMillis::new(10))
                .unwrap(),
            CoalesceDecision::Leader(_)
        ));
    }

    #[test]
    fn failed_read_does_not_poison_cache_and_drop_wakes_follower() {
        let coalescer = ReadCoalescer::new();
        let asset = Isa95Path::parse("acme/p1").unwrap();
        let tag = TagName::parse("pv").unwrap();

        let CoalesceDecision::Leader(leader) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(0))
            .unwrap()
        else {
            panic!("expected leader");
        };
        let CoalesceDecision::Follower(mut err_follower) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(0))
            .unwrap()
        else {
            panic!("expected follower");
        };
        leader.complete_err(GateError::ConnectorError {
            reason: "timeout".to_owned(),
        });
        assert_eq!(
            poll_once(&mut err_follower),
            Poll::Ready(Err(GateError::ConnectorError {
                reason: "timeout".to_owned(),
            }))
        );
        assert!(matches!(
            coalescer
                .acquire(&asset, &tag, 250, MonotonicMillis::new(50))
                .unwrap(),
            CoalesceDecision::Leader(_)
        ));

        let CoalesceDecision::Leader(dropped_leader) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(60))
            .unwrap()
        else {
            panic!("expected leader");
        };
        let CoalesceDecision::Follower(mut follower) = coalescer
            .acquire(&asset, &tag, 250, MonotonicMillis::new(60))
            .unwrap()
        else {
            panic!("expected follower");
        };
        drop(dropped_leader);
        assert!(matches!(
            poll_once(&mut follower),
            Poll::Ready(Err(GateError::ConnectorError { .. }))
        ));
    }
}
