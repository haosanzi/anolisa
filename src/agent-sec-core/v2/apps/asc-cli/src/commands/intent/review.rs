//! CLI entry point for advisory semantic drift review.

use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use asc_daemon_protocol::{
    DaemonRequest, DaemonResponse, error_code,
    intent::{
        INTENT_REQUEST_BYTES,
        drift::{REQUEST_VERSION, ReviewParams, ReviewResult, ReviewState},
    },
    method::INTENT_REVIEW_DRIFT,
};
use clap::Args;

use super::{IntentFailure, check_interrupt, read_bounded_source};

#[derive(Debug, Args)]
pub(crate) struct ReviewDrift {
    /// Review state as JSON, from a file or - for stdin. Submit only redacted task and report data.
    #[arg(long, value_name = "FILE")]
    input: String,
}

impl ReviewDrift {
    pub(crate) fn run(
        &self,
        socket: &Path,
        timeout: Duration,
        interrupted: &AtomicBool,
    ) -> Result<u8, IntentFailure> {
        check_interrupt(interrupted)?;
        let raw = read_bounded_source(&self.input, INTENT_REQUEST_BYTES)
            .map_err(|_| IntentFailure::ReviewInput("cannot read input as UTF-8"))?;
        if raw.len() > INTENT_REQUEST_BYTES {
            return Err(IntentFailure::Limit);
        }
        let state: ReviewState = serde_json::from_str(&raw)
            .map_err(|_| IntentFailure::ReviewInput("expected a report review state as JSON"))?;
        let request = DaemonRequest {
            method: INTENT_REVIEW_DRIFT.into(),
            params: serde_json::to_value(ReviewParams {
                format_version: REQUEST_VERSION.into(),
                state,
            })
            .map_err(|_| IntentFailure::Response)?,
            trace_context: None,
            compatibility: None,
        };
        if serde_json::to_vec(&request)
            .map_err(|_| IntentFailure::Response)?
            .len()
            >= INTENT_REQUEST_BYTES
        {
            return Err(IntentFailure::Limit);
        }
        writeln!(
            io::stderr(),
            "Review data may be sent to the configured cloud model and may incur charges."
        )?;
        let response = asc_daemon_client::call_interruptible(socket, &request, timeout, || {
            interrupted.load(Ordering::Relaxed)
        })
        .map_err(|error| match error {
            asc_daemon_client::ClientError::Interrupted => IntentFailure::Interrupted,
            _ => IntentFailure::Transport,
        })?;
        check_interrupt(interrupted)?;
        let result: ReviewResult = match response {
            DaemonResponse::Success(response) => {
                serde_json::from_value(response.result).map_err(|_| IntentFailure::Response)?
            }
            DaemonResponse::Error(response) => {
                let hint = match response.error.code.as_str() {
                    error_code::UNAVAILABLE => "; check the daemon's cloud intent configuration",
                    error_code::UNKNOWN_METHOD => {
                        "; use a daemon that supports intent.review_drift"
                    }
                    _ => "",
                };
                return Err(IntentFailure::Daemon {
                    code: response.error.code,
                    hint: hint.into(),
                });
            }
        };
        let mut output = io::stdout().lock();
        serde_json::to_writer(&mut output, &result).map_err(|_| IntentFailure::Output)?;
        writeln!(output)?;
        output.flush()?;
        Ok(0)
    }
}
