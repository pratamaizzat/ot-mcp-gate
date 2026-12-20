//! Outbound policy persistence boundary port.

use crate::domain::error::GateError;
use crate::domain::policy::Policy;
use crate::ports::future::BoxFuture;

/// Outbound boundary trait for loading and atomically saving allowlist policies.
pub trait PolicyStore: Send + Sync {
    /// Loads and validates the persisted [`Policy`].
    fn load(&self) -> BoxFuture<'_, Result<Policy, GateError>>;

    /// Persists a validated [`Policy`] atomically.
    fn save<'a>(&'a self, policy: &'a Policy) -> BoxFuture<'a, Result<(), GateError>>;
}
