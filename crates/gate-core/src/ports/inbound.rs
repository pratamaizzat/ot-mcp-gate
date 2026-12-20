//! Inbound driving boundary port trait and request/outcome models.

use crate::domain::error::GateError;
use crate::domain::hitl::{ApprovalId, ClientMetadata, HitlRequest, OperatorId};
use crate::domain::isa95::{Isa95Path, Isa95Prefix};
use crate::domain::policy::{AssetHealth, AssetSummary, Policy, PolicyMode, TagSummary};
use crate::domain::tag::{TagName, TagValue};
use crate::ports::future::BoxFuture;
use crate::ports::ot_connector::ReadOutcome;

/// Request to read a single allowlisted tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTagRequest {
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target allowlisted tag name.
    pub tag_name: TagName,
}

/// Request to read a bounded batch of allowlisted tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTagsRequest {
    /// Individual tag read requests evaluated independently.
    pub items: Vec<ReadTagRequest>,
}

/// Per-tag outcome entry returned by `read_tags`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadTagItem {
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target tag name.
    pub tag_name: TagName,
    /// Individual gate result for this tag.
    pub result: Result<ReadOutcome, GateError>,
}

/// Request proposing a HITL-gated write or setpoint change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTagRequest {
    /// Requesting MCP client metadata.
    pub client: ClientMetadata,
    /// Target ISA-95 asset path.
    pub asset_path: Isa95Path,
    /// Target allowlisted tag name.
    pub tag_name: TagName,
    /// Proposed strongly typed value.
    pub value: TagValue,
    /// Optional agent justification presented to operators.
    pub reason: Option<String>,
}

/// Outcome returned to the blocked caller once a HITL write resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTagOutcome {
    /// Assigned approval identifier.
    pub approval_id: ApprovalId,
    /// Approving operator identifier.
    pub operator_id: OperatorId,
    /// Written strongly typed value.
    pub value: TagValue,
    /// Completion UTC epoch milliseconds.
    pub executed_at_utc_ms: u64,
}

/// Operator request to approve a pending HITL write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproveWriteRequest {
    /// Target approval identifier.
    pub approval_id: ApprovalId,
    /// Mandatory operator sign-off identifier.
    pub operator_id: OperatorId,
    /// Optional operator note recorded in the audit log.
    pub note: Option<String>,
}

/// Operator request to reject a pending HITL write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectWriteRequest {
    /// Target approval identifier.
    pub approval_id: ApprovalId,
    /// Mandatory operator sign-off identifier.
    pub operator_id: OperatorId,
    /// Optional rejection reason recorded in the audit log.
    pub reason: Option<String>,
}

/// Operator request replacing the active policy atomically.
#[derive(Debug, Clone, PartialEq)]
pub struct UpdatePolicyRequest {
    /// Candidate replacement policy.
    pub policy: Policy,
    /// Mandatory operator sign-off identifier.
    pub operator_id: OperatorId,
}

/// Operator request toggling the global policy master mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetPolicyModeRequest {
    /// Desired global mode (`read_only` or `hitl_writes`).
    pub mode: PolicyMode,
    /// Mandatory operator sign-off identifier.
    pub operator_id: OperatorId,
}

/// Object-safe inbound port trait exposed to driving adapters (`mcp`, `web_ui`).
pub trait GateInbound: Send + Sync {
    /// Lists allowlisted assets matching an optional ISA-95 prefix filter.
    fn list_assets(
        &self,
        prefix: Option<Isa95Prefix>,
    ) -> BoxFuture<'_, Result<Vec<AssetSummary>, GateError>>;

    /// Lists allowlisted tags for an asset.
    fn list_tags(&self, asset_path: Isa95Path)
    -> BoxFuture<'_, Result<Vec<TagSummary>, GateError>>;

    /// Reads a single allowlisted tag through the full gate pipeline.
    fn read_tag(&self, request: ReadTagRequest) -> BoxFuture<'_, Result<ReadOutcome, GateError>>;

    /// Reads a bounded batch of tags, evaluating each individually.
    fn read_tags(
        &self,
        request: ReadTagsRequest,
    ) -> BoxFuture<'_, Result<Vec<ReadTagItem>, GateError>>;

    /// Proposes a HITL-gated write and blocks until approved, rejected, or expired.
    fn write_tag(
        &self,
        request: WriteTagRequest,
    ) -> BoxFuture<'_, Result<WriteTagOutcome, GateError>>;

    /// Returns a read-only snapshot of an approval request's current state.
    fn get_approval_status(
        &self,
        approval_id: ApprovalId,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>>;

    /// Lists all currently pending HITL write requests.
    fn list_pending_approvals(&self) -> BoxFuture<'_, Result<Vec<HitlRequest>, GateError>>;

    /// Approves and executes a pending HITL write request.
    fn approve_write(
        &self,
        request: ApproveWriteRequest,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>>;

    /// Rejects a pending HITL write request.
    fn reject_write(
        &self,
        request: RejectWriteRequest,
    ) -> BoxFuture<'_, Result<HitlRequest, GateError>>;

    /// Validates, persists, audits, and activates a replacement policy.
    fn update_policy(
        &self,
        request: UpdatePolicyRequest,
    ) -> BoxFuture<'_, Result<Policy, GateError>>;

    /// Validates, persists, audits, and activates a new global policy mode.
    fn set_policy_mode(
        &self,
        request: SetPolicyModeRequest,
    ) -> BoxFuture<'_, Result<PolicyMode, GateError>>;

    /// Returns a read-only snapshot of the currently active policy.
    fn current_policy(&self) -> BoxFuture<'_, Result<Policy, GateError>>;

    /// Returns deterministic per-asset rate budget and circuit breaker snapshots.
    fn asset_health(&self) -> BoxFuture<'_, Result<Vec<AssetHealth>, GateError>>;
}
