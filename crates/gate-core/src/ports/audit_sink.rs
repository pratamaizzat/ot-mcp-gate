//! Outbound fail-closed audit sink boundary port.

use crate::domain::audit::{AuditEvent, AuditReceipt};
use crate::domain::error::GateError;
use crate::ports::future::BoxFuture;

/// Outbound append-only audit persistence trait.
///
/// Any `Err` returned by [`AuditSink::append`] must cause the calling gate
/// operation to fail closed.
pub trait AuditSink: Send + Sync {
    /// Durably appends a structured [`AuditEvent`] and returns its receipt.
    fn append(&self, event: AuditEvent) -> BoxFuture<'_, Result<AuditReceipt, GateError>>;
}
