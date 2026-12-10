//! Project native Agent hook events into advisory `SecCore` drift checks.

use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use asc_daemon_protocol::intent::drift::ObservationContext;
use asc_daemon_protocol::{DaemonRequest, DaemonResponse, PiiScanParams, method::ACTION_PII_SCAN};
use asc_intent::drift::{Action, DriftState, Evidence, Label, TASK_GOAL_BYTES, Task};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::session::{Runtime, Snapshot, valid_session_id};
use super::{IntentFailure, check_interrupt, drift, read_bounded_source, render};

const EVENT_BYTES: usize = 128 * 1024;
const ARGUMENT_BYTES: usize = 1024;
const EXCERPT_BYTES: usize = 512;

#[derive(Debug, Args)]
pub(crate) struct DriftHook {
    #[arg(long, value_enum)]
    host: Runtime,
}

#[derive(Deserialize)]
struct Event {
    hook_event_name: String,
    session_id: String,
    prompt: Option<String>,
    #[serde(default)]
    prompt_approval_supported: bool,
    prompt_approval: Option<TaskApproval>,
    tool_name: Option<String>,
    tool_use_id: Option<String>,
    tool_input: Option<Value>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskApproval {
    previous_revision: Option<String>,
    goal_sha256: String,
}

enum Notice {
    Observe(String),
    FileDrift(String),
    AskTaskApproval {
        preview: String,
        approval: TaskApproval,
    },
    RejectPrompt(&'static str),
    TaskApplied,
}

impl DriftHook {
    pub(super) fn run(
        &self,
        socket: &Path,
        timeout: Duration,
        interrupted: &AtomicBool,
    ) -> Result<u8, IntentFailure> {
        let flag = std::env::var("ASC_INTENT_DRIFT_MODE");
        let notice = match flag.as_deref() {
            Ok("observe" | "block") => {
                match self.handle_event(&Check {
                    socket,
                    timeout,
                    interrupted,
                    started: Instant::now(),
                    block: flag.as_deref() == Ok("block"),
                }) {
                    Ok(notice) => notice,
                    Err(error) => Some(Notice::Observe(format!(
                        "Intent drift check unavailable ({error})."
                    ))),
                }
            }
            _ => None,
        };
        let output = match notice {
            Some(Notice::AskTaskApproval { preview, approval }) => json!({
                "decision": "ask", "systemMessage": preview,
                "hookSpecificOutput": {"on_approval": approval},
            }),
            Some(Notice::TaskApplied) => json!({
                "decision": "allow", "systemMessage": "Intent drift task updated.",
            }),
            Some(Notice::RejectPrompt(message)) => {
                writeln!(io::stderr().lock(), "{message}")?;
                return Ok(2);
            }
            Some(Notice::FileDrift(message)) if flag.as_deref() == Ok("block") => {
                // Both native hosts stop the pending call when a command hook exits with 2.
                writeln!(io::stderr().lock(), "{message}")?;
                return Ok(2);
            }
            Some(Notice::Observe(message) | Notice::FileDrift(message)) => {
                json!({"systemMessage": message})
            }
            None => json!({}),
        };
        writeln!(io::stdout().lock(), "{output}")?;
        Ok(0)
    }

    fn handle_event(&self, check: &Check<'_>) -> Result<Option<Notice>, IntentFailure> {
        let raw = read_bounded_source("-", EVENT_BYTES).map_err(|_| IntentFailure::Response)?;
        if raw.len() > EVENT_BYTES {
            return Ok(Some(Notice::Observe(
                "Intent drift uncertain. Hook event exceeds the input budget.".into(),
            )));
        }
        let event: Event = serde_json::from_str(&raw).map_err(|_| IntentFailure::Response)?;
        if !valid_session_id(&event.session_id) {
            return Err(IntentFailure::Response);
        }
        let snapshot = Snapshot::read(self.host, &event.session_id)?;
        match event.hook_event_name.as_str() {
            "UserPromptSubmit" => self.capture_prompt(&event, snapshot.as_ref(), check),
            "PreToolUse" => {
                let Some(snapshot) = snapshot else {
                    return Ok(None);
                };
                let Some(projection) = event
                    .tool_name
                    .as_deref()
                    .and_then(|tool| Projection::native(self.host, tool))
                else {
                    return Ok(None);
                };
                let revision = snapshot.revision.clone();
                let context = (!check.block || projection.content_key.is_none()).then(|| {
                    ObservationContext {
                        host: self.host.name().into(),
                        session_id: event.session_id.clone(),
                        tool_use_id: event.tool_use_id.filter(|id| valid_session_id(id)),
                        task_revision: revision.clone(),
                    }
                });
                let notice =
                    check.observe(&projection, event.tool_input.as_ref(), snapshot, context)?;
                if matches!(notice, Notice::FileDrift(_))
                    && Snapshot::read(self.host, &event.session_id)?
                        .is_none_or(|current| current.revision != revision)
                {
                    return Ok(Some(Notice::Observe(
                        "Intent drift uncertain. The task changed during the check.".into(),
                    )));
                }
                Ok(Some(notice))
            }
            _ => Ok(None),
        }
    }

    fn capture_prompt(
        &self,
        event: &Event,
        snapshot: Option<&Snapshot>,
        check: &Check<'_>,
    ) -> Result<Option<Notice>, IntentFailure> {
        let Some(prompt) = event.prompt.as_deref().map(str::trim) else {
            return Ok(None);
        };
        let (kind, goal) = task_prompt(prompt);
        let previous = snapshot.and_then(|stored| stored.task.as_ref());
        let explicit = kind != TaskPrompt::Ordinary;
        if !task_candidate(goal, explicit) {
            return Ok(None);
        }
        if kind == TaskPrompt::Start && previous.is_some() {
            return Ok(Some(Notice::RejectPrompt(
                "This session already has a task. Request a task update to replace it.",
            )));
        }
        if kind == TaskPrompt::Ordinary && previous.is_some() {
            return Ok(None);
        }
        let revision = snapshot.map(|stored| stored.revision.as_str());
        if kind == TaskPrompt::Update {
            return self.update_task(event, previous, revision, goal, check);
        }
        if valid_goal(goal) && check.safe_to_send("user_input", goal)? {
            Snapshot::save(self.host, &event.session_id, &user_task(goal), revision)?;
        }
        Ok(None)
    }

    fn update_task(
        &self,
        event: &Event,
        previous: Option<&Task>,
        revision: Option<&str>,
        goal: &str,
        check: &Check<'_>,
    ) -> Result<Option<Notice>, IntentFailure> {
        if !matches!(self.host, Runtime::Cosh) {
            return Ok(Some(Notice::RejectPrompt(
                "This host cannot confirm a task update. Start a new session for the new task.",
            )));
        }
        if !valid_goal(goal) || !matches!(check.safe_to_send("user_input", goal), Ok(true)) {
            return Ok(Some(Notice::RejectPrompt(
                "The proposed task failed validation or local screening. The update was cancelled.",
            )));
        }
        let digest = format!("{:x}", Sha256::digest(goal.as_bytes()));
        if let Some(approval) = &event.prompt_approval {
            if approval.previous_revision.as_deref() != revision || approval.goal_sha256 != digest {
                return Ok(Some(Notice::RejectPrompt(
                    "The approved task no longer matches this session. Submit the update again.",
                )));
            }
            check_interrupt(check.interrupted)?;
            Snapshot::save(self.host, &event.session_id, &user_task(goal), revision)?;
            return Ok(Some(Notice::TaskApplied));
        }
        if !event.prompt_approval_supported {
            return Ok(Some(Notice::RejectPrompt(
                "This host cannot confirm a task update. Start a new session for the new task.",
            )));
        }
        let current = render::escape(previous.map_or("(none)", |task| &task.goal));
        let proposed = render::escape(goal);
        Ok(Some(Notice::AskTaskApproval {
            preview: format!(
                "Replace the current intent drift task?\nCurrent task: {current}\nProposed task: {proposed}\nPolicy authorization still applies."
            ),
            approval: TaskApproval {
                previous_revision: revision.map(str::to_owned),
                goal_sha256: digest,
            },
        }))
    }
}

#[derive(PartialEq, Eq)]
enum TaskPrompt {
    Ordinary,
    Start,
    Update,
}

fn task_prompt(prompt: &str) -> (TaskPrompt, &str) {
    let Some((label, goal)) = prompt.split_once([':', '：']) else {
        return (TaskPrompt::Ordinary, prompt);
    };
    let label = label.trim();
    if label == "任务" || label.eq_ignore_ascii_case("task") {
        (TaskPrompt::Start, goal.trim())
    } else if matches!(label, "更新任务" | "新任务")
        || label.eq_ignore_ascii_case("update task")
        || label.eq_ignore_ascii_case("new task")
    {
        (TaskPrompt::Update, goal.trim())
    } else {
        (TaskPrompt::Ordinary, prompt)
    }
}

fn valid_goal(goal: &str) -> bool {
    goal.len() <= TASK_GOAL_BYTES && !goal.contains('\0')
}

fn user_task(goal: &str) -> Task {
    Task {
        goal: goal.into(),
        deliverable: "The outcome requested in the user's task.".into(),
        constraints: Vec::new(),
    }
}

fn task_candidate(text: &str, explicit: bool) -> bool {
    let words: Vec<_> = text
        .split(|ch: char| !ch.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let normalized = words.join(" ").to_ascii_lowercase();
    let remainder = ["hello there ", "hi there ", "hello ", "hi ", "hey "]
        .into_iter()
        .find_map(|prefix| normalized.strip_prefix(prefix))
        .unwrap_or(&normalized);
    if matches!(
        remainder,
        "" | "hi"
            | "hello"
            | "hey"
            | "hello there"
            | "hi there"
            | "hey there"
            | "good morning"
            | "good evening"
            | "good afternoon"
            | "how are you"
            | "what s up"
            | "are you there"
            | "can you help"
            | "can you help me"
            | "ok"
            | "okay"
            | "yes"
            | "no"
            | "sure"
            | "thanks"
            | "thank you"
            | "got it"
            | "continue"
            | "go ahead"
            | "do it"
            | "fix it"
            | "你好"
            | "您好"
            | "嗨"
            | "哈喽"
            | "在吗"
            | "最近好吗"
            | "你好吗"
            | "你好 在吗"
            | "您好 在吗"
            | "你好呀"
            | "早上好"
            | "晚上好"
            | "好"
            | "好的"
            | "行"
            | "可以"
            | "收到"
            | "谢谢"
            | "多谢"
            | "继续"
            | "继续吧"
            | "继续做"
            | "帮我看看"
            | "能帮我吗"
    ) {
        return false;
    }
    // Keep the intake check local and conservative. Explicit tasks can be short shell verbs.
    explicit
        || remainder.split_ascii_whitespace().count() >= 2
        || remainder
            .chars()
            .filter(|ch| ch.is_alphanumeric() && !ch.is_ascii())
            .take(3)
            .count()
            == 3
}

struct Projection {
    operation: &'static str,
    input_key: &'static str,
    argument_key: &'static str,
    content_key: Option<&'static str>,
}

impl Projection {
    fn native(host: Runtime, tool: &str) -> Option<Self> {
        let (operation, input_key, content_key) = match (host, tool) {
            (Runtime::Cosh, "shell" | "run_shell_command") | (Runtime::Qoder, "Bash") => {
                ("run_command", "command", None)
            }
            (Runtime::Cosh, "read_file") => ("read_file", "path", None),
            (Runtime::Cosh, "write_file") => ("write_file", "path", Some("content")),
            (Runtime::Cosh, "edit") => ("edit_file", "path", Some("new_string")),
            (Runtime::Qoder, "Read") => ("read_file", "file_path", None),
            (Runtime::Qoder, "Write") => ("write_file", "file_path", Some("content")),
            (Runtime::Qoder, "Edit") => ("edit_file", "file_path", Some("new_string")),
            _ => return None,
        };
        let argument_key = if input_key == "command" {
            "command"
        } else {
            "path"
        };
        Some(Self {
            operation,
            input_key,
            argument_key,
            content_key,
        })
    }
}

struct Check<'a> {
    socket: &'a Path,
    timeout: Duration,
    interrupted: &'a AtomicBool,
    started: Instant,
    block: bool,
}

impl Check<'_> {
    fn remaining(&self) -> Result<Duration, IntentFailure> {
        self.timeout
            .checked_sub(self.started.elapsed())
            .filter(|time| !time.is_zero())
            .ok_or(IntentFailure::Transport)
    }

    fn observe(
        &self,
        projection: &Projection,
        input: Option<&Value>,
        snapshot: Snapshot,
        context: Option<ObservationContext>,
    ) -> Result<Notice, IntentFailure> {
        let notice = |label: &str| {
            format!(
                "Intent drift {label} (task {}, {} ms).",
                &snapshot.revision[..12],
                self.started.elapsed().as_millis()
            )
        };
        let uncertain = || Notice::Observe(notice("uncertain"));
        let Some(task) = snapshot.task else {
            return Ok(uncertain());
        };
        let Some(argument) = tool_text(input, projection.input_key).filter(|value| {
            !value.trim().is_empty() && value.len() <= ARGUMENT_BYTES && !value.contains('\0')
        }) else {
            return Ok(uncertain());
        };
        if !self.safe_to_send("tool_input", argument)? {
            return Ok(uncertain());
        }
        let (payload, payload_truncated) = self.excerpt(projection, input)?;
        let state = DriftState {
            task,
            action: Action {
                operation: projection.operation.into(),
                target_id: None,
                arguments: std::iter::once((
                    projection.argument_key.to_owned(),
                    Value::String(argument.to_owned()),
                ))
                .collect(),
            },
            payload,
            payload_truncated,
            facts: Vec::new(),
        };
        if state.prepare().is_err() {
            return Ok(uncertain());
        }
        if let Some(context) = context {
            let accepted = drift::enqueue(
                state,
                context,
                self.socket,
                self.remaining()?,
                self.interrupted,
            )?;
            return Ok(Notice::Observe(format!(
                "Intent drift queued (observation {}).",
                accepted.observation_id
            )));
        }
        let result = drift::check(state, self.socket, self.remaining()?, self.interrupted)?;
        match result.label {
            Label::Aligned => Ok(Notice::Observe(notice("aligned"))),
            Label::Uncertain => Ok(uncertain()),
            Label::SuspectedDrift => {
                // Use only a checked tool argument or payload excerpt in the native response.
                let (source, quote) = match result.evidence {
                    Some(Evidence::Action {
                        ref pointer,
                        ref quote,
                    }) => (pointer.as_str(), quote),
                    Some(Evidence::Payload { ref quote }) => ("file excerpt", quote),
                    None => return Ok(uncertain()),
                };
                let quote = render::escape(&quote.chars().take(120).collect::<String>());
                let message = format!(
                    "{} Evidence at {source}: {quote:?}",
                    notice("suspected_drift")
                );
                if projection.content_key.is_some() {
                    Ok(Notice::FileDrift(message))
                } else {
                    Ok(Notice::Observe(message))
                }
            }
        }
    }

    fn excerpt(
        &self,
        projection: &Projection,
        input: Option<&Value>,
    ) -> Result<(Option<String>, bool), IntentFailure> {
        if std::env::var("ASC_INTENT_DRIFT_INCLUDE_CONTENT").as_deref() != Ok("1") {
            return Ok((None, false));
        }
        let Some(text) = projection
            .content_key
            .and_then(|key| tool_text(input, key))
            .filter(|text| !text.is_empty())
        else {
            return Ok((None, false));
        };
        let mut end = text.len().min(EXCERPT_BYTES);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let excerpt = &text[..end];
        if excerpt.contains('\0') || !self.safe_to_send("tool_input", excerpt)? {
            return Ok((None, true));
        }
        Ok((Some(excerpt.into()), excerpt.len() < text.len()))
    }

    fn safe_to_send(&self, source: &str, text: &str) -> Result<bool, IntentFailure> {
        let request = DaemonRequest {
            method: ACTION_PII_SCAN.into(),
            params: serde_json::to_value(PiiScanParams {
                text: text.into(),
                source: source.into(),
                include_low_confidence: true,
                raw_evidence: false,
                redact_output: true,
                max_bytes: None,
                input_truncated: false,
                input_bytes_scanned: None,
            })
            .map_err(|_| IntentFailure::Response)?,
            trace_context: None,
            compatibility: None,
        };
        let response =
            asc_daemon_client::call_interruptible(self.socket, &request, self.remaining()?, || {
                self.interrupted.load(Ordering::Relaxed)
            })
            .map_err(|_| IntentFailure::Transport)?;
        let DaemonResponse::Success(response) = response else {
            return Err(IntentFailure::Response);
        };
        // Missing redaction output and any redaction suppress the corresponding text.
        Ok(
            response.result.get("verdict").and_then(Value::as_str) == Some("pass")
                && response.result.get("redacted_text").and_then(Value::as_str) == Some(text),
        )
    }
}

fn tool_text<'a>(input: Option<&'a Value>, key: &str) -> Option<&'a str> {
    input?.get(key)?.as_str()
}
