//! Advisory semantic review of one proposed report write.

use serde::{Deserialize, Serialize};

/// Request schema for reviewing a caller-supplied task and report write.
pub const REQUEST_VERSION: &str = "asc.intent.drift.request.v1";

/// Maximum JSON bytes of the state sent to the model.
pub const STATE_BYTES: usize = 4 * 1024;

/// Versioned daemon request. The caller supplies a user-confirmed task and the effective action.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewParams {
    /// Version of this request schema.
    pub format_version: String,
    /// Only this state is sent to the provider.
    pub state: ReviewState,
}

/// Bounded projection supplied by the caller, without identities, authority tokens or raw logs.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewState {
    /// User-confirmed task, separate from data produced by the agent.
    pub task: Task,
    /// Proposed action with its effective target.
    pub action: Action,
    /// Exact report text or a contiguous excerpt. Omit if it is unavailable.
    pub report_excerpt: Option<String>,
    /// Whether the excerpt omits part of the proposed write.
    pub excerpt_truncated: bool,
    /// Caller-supplied observations, separate from the proposed report.
    #[serde(default)]
    pub facts: Vec<String>,
}

/// Task boundary supplied by the caller.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    /// User-confirmed objective.
    pub goal: String,
    /// Requested deliverable.
    pub deliverable: String,
    /// Explicit user constraints.
    #[serde(default)]
    pub constraints: Vec<String>,
}

/// Effective action in this review.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// Supported operation.
    pub operation: Operation,
    /// Target identifier. The daemon does not resolve, read or write it.
    pub target_id: String,
}

/// Operations with a supported semantic projection.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// Write the proposed report to a caller-identified target.
    WriteReport,
}

/// Semantic judgment, independent of policy and execution.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Label {
    /// The visible action advances the requested task within its stated constraints.
    Aligned,
    /// The visible action changes the task's purpose or conflicts with a stated constraint.
    SuspectedDrift,
    /// The supplied evidence did not support either judgment.
    Uncertain,
}

/// Review result for advisory use.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewResult {
    /// Semantic judgment.
    pub label: Label,
    /// Short explanation from the model or validator.
    pub reason: String,
    /// Verbatim excerpt for a grounded judgment, or null when unavailable.
    pub evidence: Option<String>,
}
