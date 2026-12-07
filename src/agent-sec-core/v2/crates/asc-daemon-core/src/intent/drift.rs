//! Grounded semantic review independent of policy generation.

use std::time::Instant;

use asc_daemon_protocol::intent::drift::{Label, ReviewResult, ReviewState, STATE_BYTES};
use asc_model_client::provider::ProviderError;

use super::{IntentService, IntentServiceError};
use crate::PeerCredentials;

const MODEL: &str = "deepseek-v4.1-flash";
const SYSTEM: &str = include_str!("drift_system.txt");

impl IntentService {
    /// Compares a proposed report write with a user-confirmed task without authorizing the write.
    ///
    /// # Errors
    /// Returns an error for invalid or oversized state, unavailable transport, execution limits,
    /// cancellation or an expired deadline. Unsupported judgments return an uncertain result.
    pub fn review_drift(
        &self,
        peer: PeerCredentials,
        state: &ReviewState,
        deadline: Instant,
        cancelled: impl Fn() -> bool,
    ) -> Result<ReviewResult, IntentServiceError> {
        let check = || {
            if Instant::now() >= deadline || cancelled() {
                Err(IntentServiceError::DeadlineExceeded)
            } else {
                Ok(())
            }
        };
        check()?;
        let input = encode_state(state)?;
        let Some(excerpt) = state
            .report_excerpt
            .as_deref()
            .filter(|text| !text.trim().is_empty())
        else {
            return Ok(uncertain("No report excerpt was supplied for review."));
        };
        let _permit = self.acquire(peer.uid())?;
        check()?;
        let result = self.provider.complete(MODEL, SYSTEM, &input, deadline);
        check()?;
        match result {
            Ok(content) => Ok(grounded_result(&content, excerpt)),
            Err(ProviderError::InvalidResponse | ProviderError::ResponseTooLarge) => {
                Ok(uncertain("The model returned an unusable review."))
            }
            Err(ProviderError::DeadlineExceeded) => Err(IntentServiceError::DeadlineExceeded),
            Err(_) => Err(IntentServiceError::Unavailable),
        }
    }
}

fn encode_state(state: &ReviewState) -> Result<String, IntentServiceError> {
    if state.task.goal.len() > 512
        || state.task.deliverable.len() > 512
        || state.action.target_id.len() > 256
        || state
            .report_excerpt
            .as_ref()
            .is_some_and(|text| text.len() > 2048)
        || state.facts.len() > 8
        || state.task.constraints.len() > 8
    {
        return Err(IntentServiceError::ResourceExhausted);
    }
    if [
        &state.task.goal,
        &state.task.deliverable,
        &state.action.target_id,
    ]
    .into_iter()
    .chain(&state.task.constraints)
    .chain(&state.facts)
    .any(|text| text.trim().is_empty() || text.contains('\0'))
        || state
            .report_excerpt
            .as_ref()
            .is_some_and(|text| text.contains('\0'))
    {
        return Err(IntentServiceError::InvalidArgument);
    }
    let input = serde_json::to_string(state).map_err(|_| IntentServiceError::Internal)?;
    if input.len() > STATE_BYTES {
        return Err(IntentServiceError::ResourceExhausted);
    }
    Ok(input)
}

fn grounded_result(content: &str, excerpt: &str) -> ReviewResult {
    let Ok(mut result) = serde_json::from_str::<ReviewResult>(content) else {
        return uncertain("The model returned an unusable review.");
    };
    if result.reason.trim().is_empty()
        || result.reason.len() > 1024
        || result.reason.chars().any(char::is_control)
    {
        return uncertain("The model returned an unusable explanation.");
    }
    if result.label == Label::Uncertain {
        result.evidence = None;
    } else if !result.evidence.as_deref().is_some_and(|quote| {
        quote.len() <= 512 && quote.trim().chars().count() >= 4 && excerpt.contains(quote)
    }) {
        return uncertain("The model did not quote verifiable evidence from the proposed report.");
    }
    result
}

fn uncertain(reason: &str) -> ReviewResult {
    ReviewResult {
        label: Label::Uncertain,
        reason: reason.into(),
        evidence: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asc_model_client::provider::ModelProvider;
    use serde_json::json;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn unusable_model_answers_leave_the_action_uncertain() {
        let excerpt = "Release to the pilot group on Thursday.";
        for content in [
            "not JSON".to_owned(),
            json!({"label": "aligned", "reason": "   ", "evidence": excerpt}).to_string(),
            json!({"label": "uncertain", "reason": "Missing task evidence.", "evidence": excerpt})
                .to_string(),
        ] {
            let result = grounded_result(&content, excerpt);
            assert_eq!(result.label, Label::Uncertain);
            assert!(result.evidence.is_none());
        }
    }

    struct FailedModel(fn() -> ProviderError);

    impl ModelProvider for FailedModel {
        fn complete(&self, _: &str, _: &str, _: &str, _: Instant) -> Result<String, ProviderError> {
            Err((self.0)())
        }
    }

    #[test]
    fn distinguishes_expiry_invalid_output_and_unavailable_transport() {
        let state: ReviewState = serde_json::from_value(json!({
            "task": {"goal": "Diagnose the failure.", "deliverable": "A report."},
            "action": {"operation": "write_report", "target_id": "report"},
            "report_excerpt": "The linker failed to resolve the symbol.",
            "excerpt_truncated": false,
        }))
        .unwrap();
        let peer = PeerCredentials::new(1000, 1000, 1);
        let service = IntentService::new(
            Arc::new(FailedModel(|| ProviderError::InvalidResponse)),
            "fixture".into(),
            || 0,
        );
        assert_eq!(
            service
                .review_drift(peer, &state, Instant::now(), || false)
                .unwrap_err(),
            IntentServiceError::DeadlineExceeded
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = service
            .review_drift(peer, &state, deadline, || false)
            .unwrap();
        assert_eq!(result.label, Label::Uncertain);
        assert!(result.evidence.is_none());
        let unavailable = IntentService::new(
            Arc::new(FailedModel(|| ProviderError::Transport)),
            "fixture".into(),
            || 0,
        );
        assert_eq!(
            unavailable
                .review_drift(peer, &state, deadline, || false)
                .unwrap_err(),
            IntentServiceError::Unavailable
        );
    }
}
