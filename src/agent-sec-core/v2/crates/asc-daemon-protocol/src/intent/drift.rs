//! Versioned daemon request envelope for the intent drift check.

use serde::{Deserialize, Serialize};

/// Request schema for checking a caller-supplied task and effective action.
pub const REQUEST_VERSION: &str = "asc.intent.drift.request.v2";

/// Versioned request enclosing the task state for the intent drift check.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftParams<State> {
    /// Version of this request schema.
    pub format_version: String,
    /// The task and effective action state.
    pub state: State,
}

/// Correlation supplied by the hook. It is retained locally and excluded from model input.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationContext {
    /// Native adapter name.
    pub host: String,
    /// Native conversation identifier.
    pub session_id: String,
    /// Native action identifier if available.
    pub tool_use_id: Option<String>,
    /// Revision of the task snapshot used for this action.
    pub task_revision: String,
}

impl ObservationContext {
    /// Checks the metadata placed in the local history.
    pub fn is_valid(&self) -> bool {
        fn identifier(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
                })
        }
        matches!(self.host.as_str(), "cosh" | "qoder")
            && identifier(&self.session_id)
            && self.tool_use_id.as_deref().is_none_or(identifier)
            && self.task_revision.len() == 64
            && self
                .task_revision
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
    }
}

/// Enqueues a screened task and action for background observation.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveParams<State> {
    /// Shared drift state schema version.
    pub format_version: String,
    /// Screened task and action snapshot.
    pub state: State,
    /// Owner-local correlation metadata.
    pub context: ObservationContext,
}

/// Response after admission to the bounded observation queue.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationAccepted {
    /// Server-generated identifier used to retrieve the result.
    pub observation_id: String,
}

/// Owner-scoped observation lookup.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationsParams {
    /// Restrict the lookup to one observation.
    pub observation_id: Option<String>,
    /// Restrict the lookup to a native session.
    pub session_id: Option<String>,
}

/// Lifecycle status of an admitted observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ObservationStatus<Judgment> {
    /// The worker has yet to finish the check.
    Pending,
    /// The check finished, including evidence reconciliation.
    Complete {
        /// Time waiting for worker capacity.
        queue_ms: u64,
        /// Time in the worker after dequeue.
        check_ms: u64,
        /// Advisory semantic judgment.
        result: Judgment,
    },
    /// No judgment was available.
    Failed {
        /// Stable error category.
        code: String,
    },
}

/// Entry in the caller's bounded, daemon-local observation history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation<Judgment> {
    /// Server-generated observation identifier.
    pub observation_id: String,
    /// Native correlation supplied by the caller.
    pub context: ObservationContext,
    /// Current outcome.
    #[serde(flatten)]
    pub outcome: ObservationStatus<Judgment>,
}
