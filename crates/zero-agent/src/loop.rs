//! Agent loop (SES-11, AR-01): tool dispatch, turn accounting, cancellation, and
//! journaled side effects.
//!
//! Every tool call is journaled before dispatch. A call that began but never
//! recorded a result is reported as uncertain on the next run and is never
//! executed twice.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zero_model::{
    Capabilities, CompletionRequest, Control, EventSink, Message, Provider, ProviderEvent,
    RetryPolicy, Role as ModelRole, StopReason, ToolCall, ToolSchema, Usage,
};
use zero_store::journal::{ApplyOutcome, CommandJournal};
use zero_store::session::{Entry, Role, SessionLog, ToolCall as SessionToolCall};
use zero_policy::{Action, ActionClass, Actor, Permit, PolicyEngine};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::id::Clock;

use crate::compaction::{self, CompactionConfig};
use crate::queue::MessageQueue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub call_id: String,
    pub name: String,
    pub ok: bool,
    pub output: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRecord {
    pub turn: u32,
    pub model: String,
    pub usage: Usage,
    pub latency_ms: u64,
    pub stop: String,
    pub tool_calls: usize,
    pub retries: u32,
    #[serde(default)]
    pub policy_version: u64,
    /// Bytes of model reasoning captured for this turn. The full text is a
    /// durable `thinking` entry in the session log.
    #[serde(default)]
    pub thinking_bytes: usize,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RunOutcome {
    pub turns: Vec<TurnRecord>,
    pub tool_results: Vec<ToolResult>,
    pub final_text: String,
    pub uncertain: Vec<String>,
    pub cancelled: bool,
    pub usage: Usage,
    /// P0-6: set when the convergence guard stopped the run (consecutive
    /// byte-identical tool calls) rather than the model finishing.
    pub stopped_early: bool,
}

pub trait Tool {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn parameters(&self) -> serde_json::Value;
    fn call(&mut self, args: &serde_json::Value) -> Result<String>;
    /// The policy class this tool dispatches as. Defaults to a read.
    fn action_class(&self) -> ActionClass {
        ActionClass::Read
    }
    fn tags(&self) -> Vec<String> {
        Vec::new()
    }
    fn examples(&self) -> Vec<String> {
        Vec::new()
    }
    fn read_only(&self) -> bool {
        self.action_class() == ActionClass::Read
    }
    /// Deferred tools are omitted from the wire until search or context activates them.
    fn deferrable(&self) -> bool {
        false
    }
    fn namespace(&self) -> Option<&str> {
        None
    }
    fn version(&self) -> &str {
        "1"
    }
}

pub struct ToolEntry {
    pub tool: Box<dyn Tool>,
    pub meta: crate::tools::ToolMeta,
}

#[derive(Default)]
pub struct ToolRegistry {
    tools: std::collections::BTreeMap<String, ToolEntry>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, tool: Box<dyn Tool>) {
        self.register_with(crate::tools::ToolSource::Native, tool);
    }

    pub fn register_with(&mut self, source: crate::tools::ToolSource, tool: Box<dyn Tool>) {
        let meta = crate::tools::ToolMeta::from_tool(&*tool, source);
        self.tools.insert(meta.name.clone(), ToolEntry { tool, meta });
    }

    pub fn entries(&self) -> impl Iterator<Item = &ToolEntry> {
        self.tools.values()
    }

    /// Registry lint: incomplete metadata or a duplicate description.
    pub fn lint(&self) -> Vec<String> {
        let mut problems = Vec::new();
        for entry in self.tools.values() {
            if entry.meta.name.is_empty() || entry.meta.description.is_empty() {
                problems.push(format!("tool `{}` has incomplete metadata", entry.meta.name));
            }
            if !entry.meta.schema.is_object() {
                problems.push(format!("tool `{}` has a non-object schema", entry.meta.name));
            }
        }
        problems.extend(crate::tools::hygiene(self));
        problems
    }

    pub fn names(&self) -> Vec<&str> {
        self.tools.keys().map(|s| s.as_str()).collect()
    }

    pub fn schemas(&self) -> Vec<ToolSchema> {
        self.tools.values().map(|entry| entry.meta.to_schema()).collect()
    }

    pub(crate) fn call_internal(&mut self, name: &str, args: &serde_json::Value) -> Result<String> {
        let entry = self.tools.get_mut(name).ok_or_else(|| {
            ZeroError::new(ErrorCode::NotFound, format!("unknown tool `{name}`"))
        })?;
        entry.tool.call(args)
    }

    pub fn class_of(&self, name: &str) -> ActionClass {
        self.tools.get(name).map(|entry| entry.meta.action_class).unwrap_or(ActionClass::Read)
    }

    /// The only public dispatch used by the agent loop. The permit must have been
    /// minted for exactly this action.
    pub fn call_with_permit(
        &mut self,
        permit: &Permit,
        action: &Action,
        name: &str,
        args: &serde_json::Value,
    ) -> Result<String> {
        if permit.hash() != action.hash() || permit.class() != action.class {
            return Err(ZeroError::new(
                ErrorCode::PolicyDenied,
                "the permit does not match this action; dispatch refused",
            ));
        }
        self.call_internal(name, args)
    }
}

/// Echo tool: returns the `text` argument.
pub struct EchoTool;

impl Tool for EchoTool {
    fn name(&self) -> &str {
        "echo"
    }
    fn description(&self) -> &str {
        "Echo the text argument back."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"type":"object","properties":{"text":{"type":"string"}},"required":["text"]})
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        args.get("text")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "echo requires a string `text`"))
    }
    fn tags(&self) -> Vec<String> {
        vec!["test".into(), "echo".into()]
    }
}

/// Read-only file tool with a size cap. Policy gating arrives in M2.
pub struct ReadFileTool {
    pub max_bytes: usize,
}

impl Default for ReadFileTool {
    fn default() -> Self {
        Self { max_bytes: 64 * 1024 }
    }
}

impl Tool for ReadFileTool {
    fn name(&self) -> &str {
        "read_file"
    }
    fn description(&self) -> &str {
        "Read a UTF-8 text file, capped at 64 KiB."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]})
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "read_file requires `path`"))?;
        let bytes = std::fs::read(path)?;
        if bytes.len() > self.max_bytes {
            return Err(ZeroError::new(
                ErrorCode::LimitExceeded,
                format!("file is {} bytes, limit is {}", bytes.len(), self.max_bytes),
            ));
        }
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }
    fn tags(&self) -> Vec<String> {
        vec!["file".into(), "read".into()]
    }
    fn read_only(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
    pub fn reset(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

struct LoopSink {
    cancel: CancelToken,
    text: String,
    cancelled: bool,
    /// Milliseconds since the run started at the last provider event. The
    /// watchdog reads this to distinguish a slow stream from a dead call.
    progress: Arc<std::sync::atomic::AtomicU64>,
    started: std::time::Instant,
}

impl EventSink for LoopSink {
    fn event(&mut self, event: ProviderEvent) -> Control {
        self.progress
            .store(self.started.elapsed().as_millis() as u64, Ordering::SeqCst);
        if self.cancel.is_cancelled() {
            self.cancelled = true;
            return Control::Cancel;
        }
        if let ProviderEvent::TextDelta { text } = event {
            self.text.push_str(&text);
        }
        Control::Continue
    }
}

/// Cancels a provider call that stops making progress. Dropping the guard stops
/// the monitor thread, so every early return from `run` cleans up.
struct Watchdog {
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    #[allow(clippy::too_many_arguments)]
    fn start(
        timeout_ms: u64,
        progress: Arc<std::sync::atomic::AtomicU64>,
        cancel: CancelToken,
        timed_out: Arc<AtomicBool>,
        active: Arc<AtomicBool>,
        started: std::time::Instant,
    ) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let done_thread = done.clone();
        let handle = std::thread::spawn(move || {
            while !done_thread.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(250));
                if done_thread.load(Ordering::SeqCst) {
                    break;
                }
                // Tools and local work may legitimately run for a long time;
                // only a live provider call is subject to the stall timeout.
                if !active.load(Ordering::SeqCst) {
                    continue;
                }
                let last = progress.load(Ordering::SeqCst);
                let now = started.elapsed().as_millis() as u64;
                if now.saturating_sub(last) > timeout_ms {
                    timed_out.store(true, Ordering::SeqCst);
                    cancel.cancel();
                    break;
                }
            }
        });
        Self { done, handle: Some(handle) }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn calls_digest(calls: &[SessionToolCall]) -> Option<u64> {
    if calls.is_empty() {
        return None;
    }
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    for call in calls {
        for line in [&call.name, &serde_json::to_string(&call.arguments).unwrap_or_default()] {
            for byte in line.bytes() {
                digest ^= u64::from(byte);
                digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
            }
            // Separate fields so ("ab","c") != ("a","bc").
            digest ^= 0xff;
            digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    Some(digest)
}

#[derive(Debug, Clone)]
pub struct LoopConfig {
    pub model: String,
    pub max_turns: u32,
    pub system: Option<String>,
    pub retry: RetryPolicy,
    /// Sleep between retries. Tests disable it; production leaves it on.
    pub retry_sleep: bool,
    /// Cap on one provider response, in tokens. `None` leaves the adapter's
    /// default. A tight cap keeps a 2 tok/s model from emitting for an hour.
    pub max_output_tokens: Option<u32>,
    /// Transcript budget in tokens. The loop estimates the transcript before
    /// every request and compacts older turns when it is over budget. `0`
    /// disables automatic compaction.
    pub context_budget_tokens: usize,
    /// Cut-point rules for automatic compaction (how many recent messages to
    /// keep verbatim, and the minimum number of removed messages).
    pub compaction: CompactionConfig,
    /// Pin the active goal as the last system message on every request and in
    /// every compaction summary. Keeps a short-context model on objective.
    pub pin_goal: bool,
    /// Cap one tool result before it enters the log, in bytes. `0` disables
    /// the cap. Large results are truncated with a visible marker.
    pub tool_output_cap_bytes: usize,
    /// How many times a stalled turn may be recovered with a fresh directive
    /// before the run stops. `0` stops at the first stall.
    pub max_recoveries: u32,
    /// Append a structured checkpoint every N turns. `0` disables checkpoints.
    pub checkpoint_every: u32,
    /// If a provider call makes no progress for this many milliseconds, the
    /// watchdog cancels it and the loop recovers. `0` disables the watchdog.
    pub stall_timeout_ms: u64,
    /// Stop the run after this many total tokens (input + output). `0` is off.
    pub max_total_tokens: u64,
    /// Stop the run after this many wall-clock milliseconds. `0` is off.
    pub max_wall_ms: u64,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self {
            model: String::new(),
            max_turns: 64,
            system: None,
            retry: RetryPolicy::default(),
            retry_sleep: false,
            max_output_tokens: None,
            context_budget_tokens: 0,
            compaction: CompactionConfig::default(),
            pin_goal: true,
            tool_output_cap_bytes: 0,
            max_recoveries: 0,
            checkpoint_every: 0,
            stall_timeout_ms: 0,
            max_total_tokens: 0,
            max_wall_ms: 0,
        }
    }
}

impl LoopConfig {
    /// Full-scale SWE factory preset: a long turn ceiling, a wide transcript
    /// budget, generous recent context, capped-but-large tool results, and
    /// recovery/checkpointing enabled. This is tuned for a slow local model
    /// without making it dumb: it keeps the objective, the recent work, and the
    /// plan in view, and the harness absorbs stalls instead of shrinking them.
    pub fn swe_factory(model: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            max_turns: 128,
            max_output_tokens: Some(4_096),
            // Expand, do not minimise: compact only when a 2 tok/s model's
            // transcript gets genuinely large, and keep a deep recent tail.
            context_budget_tokens: 48_000,
            compaction: CompactionConfig { keep_recent_messages: 24, min_removed: 8 },
            pin_goal: true,
            tool_output_cap_bytes: 64 * 1024,
            max_recoveries: 3,
            checkpoint_every: 10,
            // 2 tok/s at ~4 KiB output can take ~35 minutes; allow a wide
            // margin before the watchdog assumes a stall.
            stall_timeout_ms: 900_000,
            max_total_tokens: 0,
            max_wall_ms: 0,
            ..Self::default()
        }
    }
}

pub struct AgentLoop {
    pub provider: Box<dyn Provider>,
    pub tools: ToolRegistry,
    pub journal: CommandJournal,
    pub log: SessionLog,
    pub queue: Option<MessageQueue>,
    pub cancel: CancelToken,
    pub config: LoopConfig,
    pub engine: PolicyEngine,
    /// Optional capability gate (P0-8): when present, checked before EVERY
    /// provider request, never once at construction — a mode that expires or
    /// is revoked stops the next turn. The loop holds the `zero_types::ModeGate`
    /// seam; a higher layer supplies the Halcyon implementation.
    pub mode_gate: Option<std::sync::Arc<dyn zero_types::ModeGate>>,
    clock: Arc<dyn Clock>,
}

impl AgentLoop {
    // The collaborators are explicit by design; there is no ambient runtime.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider: Box<dyn Provider>,
        tools: ToolRegistry,
        journal: CommandJournal,
        log: SessionLog,
        queue: Option<MessageQueue>,
        config: LoopConfig,
        engine: PolicyEngine,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            provider,
            tools,
            journal,
            log,
            queue,
            cancel: CancelToken::new(),
            config,
            engine,
            mode_gate: None,
            clock,
        }
    }

    /// Require an active mode gate for every provider request (P0-8). The
    /// loop refuses the turn — before any socket — while the gate is
    /// inactive; the refusal is typed by the gate itself and recorded.
    pub fn with_mode_gate(mut self, gate: std::sync::Arc<dyn zero_types::ModeGate>) -> Self {
        self.mode_gate = Some(gate);
        self
    }

    /// Change mode, persist it, and return the new policy version.
    pub fn set_mode(&mut self, mode: zero_policy::Mode) -> Result<u64> {
        let version = self.engine.policy.set_mode(mode);
        let state = zero_policy::ModeState {
            mode,
            headless_ended: false,
            version,
            running_calls: 0,
        };
        let now = self.now();
        zero_policy::persist_mode(&state, &mut self.log, now)?;
        Ok(version)
    }

    fn capabilities(&self) -> Capabilities {
        self.provider.capabilities()
    }

    fn now(&self) -> i64 {
        self.clock.now().millis()
    }

    fn transcript(&self, extra_system: &mut Vec<Message>) -> Result<Vec<Message>> {
        let mut messages = Vec::new();
        if let Some(system) = &self.config.system {
            messages.push(Message::system(system.clone()));
        }
        let records = self.log.visible_records()?;
        // Read the active goal before consuming the records. Compaction keeps
        // every `state` entry, so the goal survives every cut.
        let pinned_goal = if self.config.pin_goal {
            crate::autonomy::load_goal(&records)
                .filter(|goal| goal.state == crate::autonomy::GoalState::Active)
                .map(|goal| goal.objective)
        } else {
            None
        };
        for record in records {
            match record.entry {
                Entry::Message { role, text, tool_calls, tool_call_id } => {
                    let role = match role {
                        Role::System => ModelRole::System,
                        Role::User => ModelRole::User,
                        Role::Assistant => ModelRole::Assistant,
                        Role::Tool => ModelRole::Tool,
                    };
                    messages.push(Message {
                        role,
                        content: text,
                        tool_calls: tool_calls
                            .into_iter()
                            .map(|c| ToolCall { id: c.id, name: c.name, arguments: c.arguments })
                            .collect(),
                        tool_call_id,
                    });
                }
                Entry::Compaction { summary, .. } => {
                    messages.push(Message::system(format!("Session compacted. Summary:\n{summary}")));
                }
                Entry::BranchSummary { summary } => {
                    messages.push(Message::system(format!("Resumed branch summary:\n{}", summary.render())));
                }
                _ => {}
            }
        }
        // Pin the goal last: a short-context model attends to the most recent
        // instruction, so the objective comes after the stale turns.
        if let Some(goal) = pinned_goal {
            messages.push(Message::system(format!(
                "Pinned final goal (keep working toward it, never drift):\n{goal}"
            )));
        }
        messages.append(extra_system);
        Ok(messages)
    }

    /// Persist the final goal. `autonomy::save_goal` writes a retained `state`
    /// entry, so compaction and resume keep it.
    pub fn set_goal(&mut self, objective: &str) -> Result<()> {
        let now = self.now();
        crate::autonomy::start_goal(&mut self.log, "factory", objective, now)?;
        Ok(())
    }

    /// Persist the task under the goal, retained through compaction.
    pub fn set_task(&mut self, task: &str) -> Result<()> {
        self.log.append(
            self.now(),
            Entry::State {
                key: compaction::TASK_STATE_KEY.into(),
                value: serde_json::json!(task),
            },
        )?;
        Ok(())
    }

    /// Compact before a request when the estimated transcript is over budget.
    /// The summary is deterministic (no provider turn) and always carries the
    /// goal and the current task. If a single entry is still too large after
    /// the cut, [`Self::cap_tool_output`] bounds tool results at the source.
    fn maybe_compact(&mut self) -> Result<()> {
        if self.config.context_budget_tokens == 0 {
            return Ok(());
        }
        let estimate = compaction::estimate_tokens(&self.preview_messages()?);
        if estimate <= self.config.context_budget_tokens {
            return Ok(());
        }

        let records = self.log.records()?;
        let goal = crate::autonomy::load_goal(&records)
            .filter(|goal| goal.state == crate::autonomy::GoalState::Active)
            .map(|goal| goal.objective);
        let task = compaction::latest_state(&records, compaction::TASK_STATE_KEY)
            .and_then(|value| value.as_str().map(str::to_string));
        let recent: Vec<String> = records
            .iter()
            .rev()
            .filter_map(|record| record.entry.message_text())
            .take(6)
            .map(|text| compaction::cap_bytes(text, 200))
            .collect();
        let summary = compaction::render_summary(&compaction::SummaryInput {
            goal: goal.as_deref(),
            task: task.as_deref(),
            recent: &recent,
        });

        let now = self.now();
        let outcome = compaction::compact(
            &mut self.log,
            &summary,
            self.config.compaction,
            &mut [],
            now,
        )?;
        if outcome.compacted {
            self.log.append(
                self.now(),
                Entry::Info {
                    text: format!(
                        "auto-compacted at about {estimate} tokens: removed {} messages, kept {}",
                        outcome.removed_entries, outcome.kept_messages
                    ),
                },
            )?;
        }
        Ok(())
    }

    fn cap_tool_output(&self, output: String) -> String {
        compaction::cap_bytes(&output, self.config.tool_output_cap_bytes)
    }

    /// Log a stall and, when recoveries remain, append a deterministic recovery
    /// directive that restates the goal and demands a changed approach.
    /// Returns true when the loop should continue.
    fn recover_from_stall(
        &mut self,
        reason: &crate::harness::StallReason,
        recoveries: &mut u32,
    ) -> Result<bool> {
        let now = self.now();
        self.log.append(
            now,
            Entry::Custom { name: "stall".into(), data: serde_json::to_value(reason)? },
        )?;
        if *recoveries >= self.config.max_recoveries {
            self.log.append(now, Entry::Status { state: "no_progress".into() })?;
            self.log.append(
                now,
                Entry::Info {
                    text: format!(
                        "stall not recovered after {} attempt(s): {}. Stopping instead of spinning to the turn limit.",
                        recoveries,
                        reason.describe()
                    ),
                },
            )?;
            return Ok(false);
        }
        *recoveries += 1;
        let records = self.log.visible_records()?;
        let goal = crate::autonomy::load_goal(&records)
            .filter(|goal| goal.state == crate::autonomy::GoalState::Active)
            .map(|goal| goal.objective);
        let task = compaction::latest_state(&records, compaction::TASK_STATE_KEY)
            .and_then(|value| value.as_str().map(str::to_string));
        let prompt = crate::harness::recovery_prompt(reason, goal.as_deref(), task.as_deref());
        self.log.append(
            now,
            Entry::Custom {
                name: "recovery".into(),
                data: serde_json::json!({"attempt": *recoveries, "reason": reason}),
            },
        )?;
        self.log.append(
            now,
            Entry::Message {
                role: Role::System,
                text: prompt,
                tool_calls: vec![],
                tool_call_id: None,
            },
        )?;
        Ok(true)
    }

    /// Append a structured checkpoint so a crash or stall can be diagnosed from
    /// the durable log alone.
    fn checkpoint(&mut self, turn: u32, outcome: &RunOutcome, elapsed_ms: u64) -> Result<()> {
        if self.config.checkpoint_every == 0
            || (turn + 1) % self.config.checkpoint_every != 0
        {
            return Ok(());
        }
        let records = self.log.visible_records()?;
        let goal = crate::autonomy::load_goal(&records)
            .filter(|goal| goal.state == crate::autonomy::GoalState::Active)
            .map(|goal| goal.objective);
        self.log.append(
            self.now(),
            Entry::Custom {
                name: "run.checkpoint".into(),
                data: serde_json::json!({
                    "turn": turn,
                    "elapsed_ms": elapsed_ms,
                    "turns_completed": outcome.turns.len(),
                    "input_tokens": outcome.usage.input_tokens,
                    "output_tokens": outcome.usage.output_tokens,
                    "goal": goal,
                }),
            },
        )?;
        Ok(())
    }

    fn deliver_boundary(&mut self) -> Result<bool> {
        let Some(queue) = self.queue.as_mut() else {
            return Ok(false);
        };
        let outcome = queue.apply_at_boundary(false)?;
        for item in &outcome.delivered {
            self.log.append(self.now(), Entry::Message {
                role: Role::User,
                text: item.text.clone(),
                tool_calls: vec![],
                tool_call_id: None,
            })?;
        }
        Ok(outcome.interrupt)
    }

    /// Run one user prompt to completion (or cancellation / max turns).
    pub fn run(&mut self, prompt: &str) -> Result<RunOutcome> {
        let mut outcome = RunOutcome::default();
        if !prompt.is_empty() {
            self.log.append(self.now(), Entry::Message {
                role: Role::User,
                text: prompt.to_string(),
                tool_calls: vec![],
                tool_call_id: None,
            })?;
        }
        if !self.log.records()?.iter().any(|r| matches!(r.entry, Entry::ModelChange { .. })) {
            let model = if self.config.model.is_empty() {
                "unknown".to_string()
            } else {
                self.config.model.clone()
            };
            self.log.append(self.now(), Entry::ModelChange {
                provider: self.provider.id().to_string(),
                model,
            })?;
        }

        let started = std::time::Instant::now();
        let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let provider_active = Arc::new(AtomicBool::new(false));
        let timed_out = Arc::new(AtomicBool::new(false));
        let _watchdog = (self.config.stall_timeout_ms > 0).then(|| {
            Watchdog::start(
                self.config.stall_timeout_ms,
                progress.clone(),
                self.cancel.clone(),
                timed_out.clone(),
                provider_active.clone(),
                started,
            )
        });

        let mut final_text = String::new();
        // Harness-level stall detection across consecutive turns. A stall is
        // recovered with a fresh directive instead of shrinking the budget.
        let mut detector = crate::harness::StallDetector::default();
        let mut recoveries = 0u32;
        for turn in 0..self.config.max_turns {
            if self.cancel.is_cancelled() && !timed_out.load(Ordering::SeqCst) {
                outcome.cancelled = true;
                break;
            }
            let elapsed_ms = started.elapsed().as_millis() as u64;
            if self.config.max_wall_ms > 0 && elapsed_ms >= self.config.max_wall_ms {
                self.log
                    .append(self.now(), Entry::Status { state: "wall_budget".into() })?;
                outcome.stopped_early = true;
                break;
            }
            if self.config.max_total_tokens > 0
                && outcome.usage.total_tokens() >= self.config.max_total_tokens
            {
                self.log
                    .append(self.now(), Entry::Status { state: "token_budget".into() })?;
                outcome.stopped_early = true;
                break;
            }
            // Expand rather than minimise: compact only when the transcript
            // genuinely exceeds the configured budget.
            self.maybe_compact()?;
            // P0-8: the gate is checked before EVERY request, so a mode that
            // expires or is revoked stops the next turn.
            if let Some(gate) = &self.mode_gate {
                if let Err(error) = gate.require_active() {
                    self.log.append(
                        self.now(),
                        Entry::Info { text: format!("mode gate `{}` refused the turn", gate.label()) },
                    )?;
                    return Err(error);
                }
            }
            if self.deliver_boundary()? {
                self.cancel.cancel();
                self.log.append(self.now(), Entry::Status { state: "interrupted".into() })?;
                outcome.cancelled = true;
                break;
            }

            let mut extra = Vec::new();
            let messages = self.transcript(&mut extra)?;
            let tools = if self.capabilities().tool_calls {
                crate::tools::wire_schemas(&self.tools, &std::collections::BTreeSet::new())
            } else {
                Vec::new()
            };
            let mut request = CompletionRequest::new(
                if self.config.model.is_empty() { "auto" } else { &self.config.model },
                messages,
            );
            request.tools = tools;
            request.max_tokens = self.config.max_output_tokens;

            progress.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
            let mut sink = LoopSink {
                cancel: self.cancel.clone(),
                text: String::new(),
                cancelled: false,
                progress: progress.clone(),
                started,
            };
            let mut retries = 0u32;
            let mut failures = Vec::new();
            enum Attempt {
                Ok(zero_model::ProviderResponse),
                TimedOut,
                Failed(ZeroError),
            }
            provider_active.store(true, Ordering::SeqCst);
            let attempt = loop {
                match self.provider.complete(&request, &mut sink) {
                    Ok(response) => {
                        break if timed_out.load(Ordering::SeqCst) {
                            Attempt::TimedOut
                        } else {
                            Attempt::Ok(response)
                        };
                    }
                    Err(e) => {
                        if timed_out.load(Ordering::SeqCst) {
                            break Attempt::TimedOut;
                        }
                        let class = self.provider.classify(&e);
                        failures.push(format!("{}: {}", e.code().as_str(), e.message()));
                        if class == zero_model::RetryClass::Safe
                            && retries + 1 < self.config.retry.max_attempts
                        {
                            let delay = self.config.retry.delay_ms(retries);
                            retries += 1;
                            self.log.append(self.now(), Entry::Info {
                                text: format!(
                                    "provider retry {}/{} after {}: {}",
                                    retries,
                                    self.config.retry.max_attempts,
                                    e.code().as_str(),
                                    e.message()
                                ),
                            })?;
                            if self.config.retry_sleep {
                                std::thread::sleep(std::time::Duration::from_millis(delay));
                            }
                            progress.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
                            continue;
                        }
                        break Attempt::Failed(e);
                    }
                }
            };
            provider_active.store(false, Ordering::SeqCst);

            let response = match attempt {
                Attempt::Ok(response) => response,
                Attempt::TimedOut => {
                    let reason = crate::harness::StallReason::WatchdogTimeout {
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    };
                    timed_out.store(false, Ordering::SeqCst);
                    self.cancel.reset();
                    progress.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
                    if self.recover_from_stall(&reason, &mut recoveries)? {
                        detector.reset();
                        continue;
                    }
                    outcome.stopped_early = true;
                    break;
                }
                Attempt::Failed(error) => {
                    self.log.append(self.now(), Entry::Info {
                        text: format!(
                            "provider failed after {} attempt(s): {}",
                            retries + 1,
                            failures.join("; ")
                        ),
                    })?;
                    return Err(error);
                }
            };

            outcome.usage.input_tokens += response.usage.input_tokens;
            outcome.usage.output_tokens += response.usage.output_tokens;
            outcome.usage.cache_read_tokens += response.usage.cache_read_tokens;
            outcome.usage.cache_write_tokens += response.usage.cache_write_tokens;
            outcome.usage.cost_micros += response.usage.cost_micros;
            if !response.text.is_empty() {
                final_text.push_str(&response.text);
            }

            let session_calls: Vec<SessionToolCall> = response
                .tool_calls
                .iter()
                .map(|c| SessionToolCall {
                    id: c.id.clone(),
                    name: c.name.clone(),
                    arguments: c.arguments.clone(),
                })
                .collect();

            // P0-6 plus harness recovery: repeated identical calls or text mean
            // the model is spinning. Inject a recovery directive and continue
            // while recoveries remain; otherwise stop with a diagnosis.
            let digest = calls_digest(&session_calls);
            if let Some(reason) = detector.observe(&response.text, digest) {
                if self.recover_from_stall(&reason, &mut recoveries)? {
                    detector.reset();
                    progress.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
                    continue;
                }
                outcome.stopped_early = true;
                break;
            }

            // Keep the model's reasoning in the durable log next to the answer.
            // It is never replayed into the transcript, but it is invaluable
            // when auditing a slow local model's decisions.
            if !response.thinking.is_empty() {
                self.log.append(self.now(), Entry::Custom {
                    name: "thinking".into(),
                    data: serde_json::json!({
                        "turn": turn,
                        "model": response.model,
                        "text": response.thinking,
                        "bytes": response.thinking.len(),
                    }),
                })?;
            }

            self.log.append(self.now(), Entry::Message {
                role: Role::Assistant,
                text: response.text.clone(),
                tool_calls: session_calls,
                tool_call_id: None,
            })?;

            let record = TurnRecord {
                turn,
                model: response.model.clone(),
                usage: response.usage,
                latency_ms: response.latency_ms,
                stop: format!("{:?}", response.stop),
                tool_calls: response.tool_calls.len(),
                retries,
                policy_version: self.engine.policy.version,
                thinking_bytes: response.thinking.len(),
            };
            self.log.append(self.now(), Entry::Custom {
                name: "turn".into(),
                data: serde_json::to_value(&record)?,
            })?;
            outcome.turns.push(record);
            progress.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
            self.checkpoint(turn, &outcome, started.elapsed().as_millis() as u64)?;

            if sink.cancelled || response.stop == StopReason::Cancelled {
                if timed_out.load(Ordering::SeqCst) {
                    let reason = crate::harness::StallReason::WatchdogTimeout {
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    };
                    timed_out.store(false, Ordering::SeqCst);
                    self.cancel.reset();
                    if self.recover_from_stall(&reason, &mut recoveries)? {
                        detector.reset();
                        continue;
                    }
                    outcome.stopped_early = true;
                    break;
                }
                outcome.cancelled = true;
                break;
            }
            if response.tool_calls.is_empty() {
                break;
            }

            for call in &response.tool_calls {
                if self.cancel.is_cancelled() {
                    outcome.cancelled = true;
                    break;
                }
                let digest = blake3::hash(call.arguments.to_string().as_bytes()).to_hex().to_string();
                let now = self.now();
                let class = self.tools.class_of(&call.name);
                let mut action = Action::new(class, call.name.clone(), Actor::Agent)
                    .with_arguments(call.arguments.clone());
                if let Some(path) = call.arguments.get("path").and_then(|v| v.as_str()) {
                    action = action.with_target(path);
                }
                // The evaluator is the only way to obtain a permit. A denial or an
                // ask is reported to the model and never dispatched.
                let permit = match self.engine.authorize(&action, now) {
                    Ok(permit) => permit,
                    Err(e) => {
                        let output = self.cap_tool_output(format!(
                            "blocked: {} ({})",
                            e.message(),
                            e.code().as_str()
                        ));
                        self.log.append(now, Entry::Info {
                            text: format!("tool call `{}` ({}) was not dispatched: {}", call.id, call.name, e.message()),
                        })?;
                        outcome.tool_results.push(ToolResult {
                            call_id: call.id.clone(),
                            name: call.name.clone(),
                            ok: false,
                            output: output.clone(),
                        });
                        self.log.append(now, Entry::Message {
                            role: Role::Tool,
                            text: output,
                            tool_calls: vec![],
                            tool_call_id: Some(call.id.clone()),
                        })?;
                        continue;
                    }
                };
                // Journal is a field; tools is a different field, so the two
                // mutable borrows are disjoint.
                let journal = &mut self.journal;
                let tools = &mut self.tools;
                let result = journal.apply_once(&call.id, &call.name, &digest, now, || {
                    tools
                        .call_with_permit(&permit, &action, &call.name, &call.arguments)
                        .map(serde_json::Value::String)
                });
                let (ok, output, uncertain) = match result {
                    Ok(ApplyOutcome::Applied(v)) | Ok(ApplyOutcome::Replayed(v)) => {
                        (true, value_to_string(v), false)
                    }
                    Err(e) if e.code() == ErrorCode::CommandUncertain => {
                        (false, format!("uncertain: {} (not replayed)", e.message()), true)
                    }
                    Err(e) => (false, e.to_string(), false),
                };
                let output = self.cap_tool_output(output);
                if uncertain {
                    outcome.uncertain.push(call.id.clone());
                    self.log.append(now, Entry::Info {
                        text: format!("tool call `{}` ({}) has an uncertain outcome; not replayed", call.id, call.name),
                    })?;
                }
                outcome.tool_results.push(ToolResult {
                    call_id: call.id.clone(),
                    name: call.name.clone(),
                    ok,
                    output: output.clone(),
                });
                self.log.append(now, Entry::Message {
                    role: Role::Tool,
                    text: output,
                    tool_calls: vec![],
                    tool_call_id: Some(call.id.clone()),
                })?;
            }
        }

        let elapsed_ms = started.elapsed().as_millis() as u64;
        if outcome.turns.len() >= self.config.max_turns as usize {
            self.log.append(self.now(), Entry::Status { state: "max_turns".into() })?;
        }
        self.log.append(
            self.now(),
            Entry::Custom {
                name: "run.summary".into(),
                data: serde_json::json!({
                    "turns": outcome.turns.len(),
                    "input_tokens": outcome.usage.input_tokens,
                    "output_tokens": outcome.usage.output_tokens,
                    "cache_read_tokens": outcome.usage.cache_read_tokens,
                    "cache_write_tokens": outcome.usage.cache_write_tokens,
                    "cost_micros": outcome.usage.cost_micros,
                    "elapsed_ms": elapsed_ms,
                    "cancelled": outcome.cancelled,
                    "stopped_early": outcome.stopped_early,
                    "recoveries": recoveries,
                    "uncertain": outcome.uncertain.len(),
                    "thinking_bytes": outcome.turns.iter().map(|t| t.thinking_bytes).sum::<usize>(),
                    "final_text_bytes": final_text.len(),
                }),
            },
        )?;
        outcome.final_text = final_text;
        Ok(outcome)
    }

    /// The exact message list the next turn would send. Used by resume tests to
    /// prove a branch summary and compaction summary are present.
    pub fn preview_messages(&self) -> Result<Vec<Message>> {
        let mut extra = Vec::new();
        self.transcript(&mut extra)
    }

    /// Cancel from another thread or a UI action.
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }
}

fn value_to_string(value: serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;
    use zero_model::{ScriptTurn, ScriptedProvider};
    use zero_store::session::{SessionMeta, ENTRY_SCHEMA_VERSION};
    use zero_types::id::FakeClock;

    fn setup(dir: &std::path::Path, turns: Vec<ScriptTurn>) -> AgentLoop {
        let log = SessionLog::create(
            dir.join("s.jsonl"),
            SessionMeta {
                schema: ENTRY_SCHEMA_VERSION,
                generation: 1,
                created_ts: 0,
                name: "loop".into(),
                project: None,
                parent: None,
            },
        )
        .unwrap();
        let journal = CommandJournal::open(dir.join("journal.jsonl")).unwrap();
        let mut tools = ToolRegistry::new();
        tools.register(Box::new(EchoTool));
        AgentLoop::new(
            Box::new(ScriptedProvider::new(turns)),
            tools,
            journal,
            log,
            None,
            LoopConfig { model: "scripted-1".into(), retry_sleep: false, ..LoopConfig::default() },
            zero_policy::PolicyEngine::new(zero_policy::Policy::new(
                zero_policy::Mode::Auto,
                zero_types::protected::ProtectedPaths::for_current(),
            )),
            Arc::new(FakeClock::at(1_700_000_000_000)),
        )
    }

    fn call(id: &str, text: &str) -> ToolCall {
        ToolCall { id: id.into(), name: "echo".into(), arguments: serde_json::json!({"text": text}) }
    }

    // ------------------------------------------------------------------
    // P0-8: the mode gate refuses the loop's turns while inactive, and the
    // refusal is typed and recorded; an active gate lets the turn through.
    // ------------------------------------------------------------------

    struct DenyGate;

    impl zero_types::ModeGate for DenyGate {
        fn require_active(&self) -> zero_types::error::Result<()> {
            Err(zero_types::error::ZeroError::new(
                zero_types::error::ErrorCode::PolicyDenied,
                "the mode is not active for this project",
            ))
        }
        fn label(&self) -> String {
            "denied-gate".into()
        }
    }

    struct AllowGate;

    impl zero_types::ModeGate for AllowGate {
        fn require_active(&self) -> zero_types::error::Result<()> {
            Ok(())
        }
        fn label(&self) -> String {
            "allow-gate".into()
        }
    }

    #[test]
    fn an_inactive_mode_gate_refuses_every_turn_before_the_provider() {
        let dir = tempfile::tempdir().unwrap();
        // The scripted provider would answer; the gate stops the FIRST turn,
        // so a call-counting provider proves no request was ever issued.
        let turns = vec![ScriptTurn::text("should never be reached")];
        let mut agent = setup(dir.path(), turns);
        agent = AgentLoop::new(
            agent.provider,
            agent.tools,
            agent.journal,
            agent.log,
            agent.queue,
            LoopConfig { model: "scripted-1".into(), retry_sleep: false, ..LoopConfig::default() },
            agent.engine,
            Arc::new(FakeClock::at(1_700_000_000_000)),
        )
        .with_mode_gate(Arc::new(DenyGate));

        let error = agent.run("gated work").unwrap_err();
        assert_eq!(error.code(), zero_types::error::ErrorCode::PolicyDenied);
        assert!(error.message().contains("not active"), "{error}");
        // The refusal is recorded in the log.
        let records = agent.log.records().unwrap();
        assert!(
            records.iter().any(|record| matches!(
                &record.entry,
                Entry::Info { text } if text.contains("denied-gate")
            )),
            "the gate refusal is in the log"
        );
    }

    #[test]
    fn an_active_mode_gate_lets_the_turn_through() {
        let dir = tempfile::tempdir().unwrap();
        let turns = vec![
            ScriptTurn::tool_call(call("c1", "hi")).with_usage(Usage::default()),
            ScriptTurn::text("done").with_usage(Usage::default()),
        ];
        let mut agent = setup(dir.path(), turns);
        agent = AgentLoop::new(
            agent.provider,
            agent.tools,
            agent.journal,
            agent.log,
            agent.queue,
            LoopConfig { model: "scripted-1".into(), retry_sleep: false, ..LoopConfig::default() },
            agent.engine,
            Arc::new(FakeClock::at(1_700_000_000_000)),
        )
        .with_mode_gate(Arc::new(AllowGate));
        let outcome = agent.run("gated work").unwrap();
        assert_eq!(outcome.turns.len(), 2);
        assert_eq!(outcome.final_text, "done");
    }

    #[test]
    fn model_thinking_is_written_to_the_session_log_and_turn_record() {
        let dir = tempfile::tempdir().unwrap();
        let reasoning = "I should inspect the file before editing it.";
        let turns = vec![
            ScriptTurn::text("done")
                .with_thinking(reasoning)
                .with_usage(Usage::default()),
        ];
        let mut agent = setup(dir.path(), turns);
        let outcome = agent.run("think first").unwrap();
        assert_eq!(outcome.final_text, "done");
        assert_eq!(outcome.turns.len(), 1);
        assert_eq!(outcome.turns[0].thinking_bytes, reasoning.len());

        let records = agent.log.records().unwrap();
        let thinking = records
            .iter()
            .find_map(|record| match &record.entry {
                Entry::Custom { name, data } if name == "thinking" => Some(data.clone()),
                _ => None,
            })
            .expect("a thinking entry is logged");
        assert_eq!(thinking["turn"], 0);
        assert_eq!(thinking["text"], reasoning);
        assert_eq!(thinking["bytes"], reasoning.len());

        let summary = records
            .iter()
            .find_map(|record| match &record.entry {
                Entry::Custom { name, data } if name == "run.summary" => Some(data.clone()),
                _ => None,
            })
            .expect("a run summary is logged");
        assert_eq!(summary["thinking_bytes"], reasoning.len());
        assert!(
            records.iter().all(|record| match &record.entry {
                Entry::Message { text, .. } => text != reasoning,
                _ => true,
            }),
            "reasoning is not replayed as assistant text"
        );
    }

    // ------------------------------------------------------------------
    // P0-6: the convergence guard stops a spinning loop with a diagnosis.
    // ------------------------------------------------------------------

    #[test]
    fn repeated_identical_tool_calls_stop_the_loop_with_a_no_progress_status() {
        let dir = tempfile::tempdir().unwrap();
        // The same byte-identical call, over and over: a model spinning in a
        // loop. The guard must stop it before `max_turns` and say why.
        let spinning: Vec<ScriptTurn> = (0..10)
            .map(|_| ScriptTurn::tool_call(call("c1", "same")).with_usage(Usage::default()))
            .collect();
        let mut agent = setup(dir.path(), spinning);
        agent.config.max_turns = 10;
        // Default recovery is off; with it off the P0-6 guard must stop.
        agent.config.max_recoveries = 0;
        let outcome = agent.run("spin").unwrap();

        assert!(
            outcome.stopped_early,
            "the convergence guard stopped the spin: {:?}",
            outcome.turns.len()
        );
        assert!(outcome.turns.len() < 10, "stopped before the turn limit");
        let records = agent.log.records().unwrap();
        assert!(
            records.iter().any(|record| matches!(
                &record.entry,
                Entry::Status { state } if state == "no_progress"
            )),
            "the log records the no_progress status"
        );
        assert!(
            records.iter().any(|record| matches!(
                &record.entry,
                Entry::Info { text } if text.contains("the same tool calls repeated")
            )),
            "the log carries the diagnosis"
        );
    }

    #[test]
    fn distinct_calls_never_trip_the_convergence_guard() {
        let dir = tempfile::tempdir().unwrap();
        let turns = vec![
            ScriptTurn::tool_call(call("c1", "first")).with_usage(Usage::default()),
            ScriptTurn::tool_call(call("c2", "second")).with_usage(Usage::default()),
            ScriptTurn::tool_call(call("c3", "third")).with_usage(Usage::default()),
            ScriptTurn::text("finished naturally").with_usage(Usage::default()),
        ];
        let mut agent = setup(dir.path(), turns);
        let outcome = agent.run("progress normally").unwrap();
        assert!(!outcome.stopped_early, "distinct calls are progress");
        assert_eq!(outcome.final_text, "finished naturally");
    }

    #[test]
    fn scripted_three_turn_fixture_runs_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let turns = vec![
            ScriptTurn::tool_call(call("c1", "first")).with_usage(Usage { input_tokens: 10, output_tokens: 2, ..Usage::default() }),
            ScriptTurn::tool_call(call("c2", "second")).with_usage(Usage { input_tokens: 20, output_tokens: 3, ..Usage::default() }),
            ScriptTurn::text("all done").with_usage(Usage { input_tokens: 30, output_tokens: 4, ..Usage::default() }),
        ];
        let mut agent = setup(dir.path(), turns);
        let outcome = agent.run("please work").unwrap();

        assert_eq!(outcome.turns.len(), 3, "one provider turn per script turn");
        assert_eq!(outcome.tool_results.len(), 2);
        assert_eq!(outcome.tool_results[0].output, "first");
        assert_eq!(outcome.tool_results[1].output, "second");
        assert_eq!(outcome.final_text, "all done");
        assert_eq!(outcome.usage.input_tokens, 60);
        assert_eq!(outcome.usage.output_tokens, 9);
        assert!(!outcome.cancelled);
        assert!(outcome.uncertain.is_empty());

        // Turn accounting is in the log, and tool results are transcript entries.
        let records = agent.log.records().unwrap();
        let turn_entries = records
            .iter()
            .filter(|r| matches!(&r.entry, Entry::Custom { name, .. } if name == "turn"))
            .count();
        assert_eq!(turn_entries, 3);
        let tool_entries = records
            .iter()
            .filter(|r| matches!(&r.entry, Entry::Message { role: Role::Tool, .. }))
            .count();
        assert_eq!(tool_entries, 2);
    }

    #[test]
    fn cancellation_stops_before_the_next_tool() {
        let dir = tempfile::tempdir().unwrap();
        let turns = vec![
            ScriptTurn::tool_call(call("c1", "first")),
            ScriptTurn::text("should not run"),
        ];
        let mut agent = setup(dir.path(), turns);
        agent.cancel.cancel();
        let outcome = agent.run("go").unwrap();
        assert!(outcome.cancelled);
        assert!(outcome.tool_results.is_empty());
        assert_eq!(outcome.turns.len(), 0);
    }

    /// A tool that counts calls, to prove an uncertain call is not re-executed.
    struct CountingTool(Rc<Cell<u32>>);
    impl Tool for CountingTool {
        fn name(&self) -> &str {
            "echo"
        }
        fn description(&self) -> &str {
            "counting echo"
        }
        fn parameters(&self) -> serde_json::Value {
            serde_json::json!({"type":"object"})
        }
        fn call(&mut self, _args: &serde_json::Value) -> Result<String> {
            self.0.set(self.0.get() + 1);
            Ok("ran".into())
        }
    }

    // ------------------------------------------------------------------
    // Full-scale harness: expand the budget, pin the goal, cap only one tool
    // result, and recover from stalls instead of making the model dumber.
    // ------------------------------------------------------------------

    #[test]
    fn swe_factory_preset_expands_the_budget_and_enables_recovery() {
        let preset = LoopConfig::swe_factory("local-1");
        assert_eq!(preset.model, "local-1");
        assert!(preset.max_turns >= 64, "a full SWE task needs many turns");
        assert!(preset.context_budget_tokens >= 32_000, "do not shrink the context");
        assert!(preset.compaction.keep_recent_messages >= 24, "keep a deep recent tail");
        assert!(preset.max_output_tokens.unwrap_or(0) >= 2_048);
        assert!(preset.pin_goal);
        assert!(preset.tool_output_cap_bytes >= 32 * 1024);
        assert!(preset.max_recoveries > 0);
        assert!(preset.checkpoint_every > 0);
        assert!(preset.stall_timeout_ms > 0);
    }

    #[test]
    fn the_goal_is_pinned_as_the_last_system_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut agent = setup(dir.path(), vec![ScriptTurn::text("ok")]);
        agent.set_goal("ship the delta factory").unwrap();
        agent.set_task("wire the ollama provider").unwrap();

        let messages = agent.preview_messages().unwrap();
        let last = messages.last().unwrap();
        assert_eq!(last.role, ModelRole::System);
        assert!(last.content.contains("ship the delta factory"), "{}", last.content);
        assert!(last.content.contains("never drift"), "{}", last.content);
    }

    #[test]
    fn oversized_transcripts_compact_before_the_request_and_keep_the_goal() {
        let dir = tempfile::tempdir().unwrap();
        let mut agent = setup(dir.path(), vec![ScriptTurn::text("continued")]);
        agent.config.context_budget_tokens = 120;
        agent.config.compaction = CompactionConfig { keep_recent_messages: 4, min_removed: 2 };
        agent.set_goal("finish the factory").unwrap();
        for i in 0..40 {
            let role = if i % 2 == 0 { Role::User } else { Role::Assistant };
            agent
                .log
                .append(i, Entry::Message {
                    role,
                    text: format!("old message {i} with enough text to exceed the budget"),
                    tool_calls: vec![],
                    tool_call_id: None,
                })
                .unwrap();
        }

        let outcome = agent.run("keep going").unwrap();
        assert_eq!(outcome.final_text, "continued");

        let records = agent.log.records().unwrap();
        assert!(
            records.iter().any(|r| matches!(r.entry, Entry::Compaction { .. })),
            "the loop compacted an over-budget transcript"
        );
        assert!(
            records.iter().any(|r| matches!(
                &r.entry,
                Entry::Info { text } if text.contains("auto-compacted")
            )),
            "the compaction is reported in the log"
        );

        // Compaction retained the goal, and the goal is still pinned last.
        let messages = agent.preview_messages().unwrap();
        assert_eq!(messages.last().unwrap().role, ModelRole::System);
        assert!(messages.last().unwrap().content.contains("finish the factory"));
        assert!(
            messages.iter().any(|m| m.content.contains("Session compacted")),
            "the summary is part of the next transcript"
        );
    }

    #[test]
    fn tool_output_is_capped_before_it_enters_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let big = "x".repeat(2_000);
        let turns = vec![
            ScriptTurn::tool_call(call("c1", &big)).with_usage(Usage::default()),
            ScriptTurn::text("done").with_usage(Usage::default()),
        ];
        let mut agent = setup(dir.path(), turns);
        agent.config.tool_output_cap_bytes = 200;

        let outcome = agent.run("use the big result").unwrap();
        assert_eq!(outcome.final_text, "done");
        assert!(
            outcome.tool_results[0].output.len() < 400,
            "the tool result is bounded: {} bytes",
            outcome.tool_results[0].output.len()
        );
        assert!(outcome.tool_results[0].output.contains("truncated"));

        let records = agent.log.records().unwrap();
        let logged = records
            .iter()
            .find_map(|r| match &r.entry {
                Entry::Message { role: Role::Tool, text, .. } => Some(text.clone()),
                _ => None,
            })
            .expect("a tool result was logged");
        assert!(logged.contains("truncated"));
        assert!(logged.len() < 400, "the log stores the bounded result: {} bytes", logged.len());
    }

    #[test]
    fn a_stalled_loop_is_recovered_with_a_directive_and_keeps_going() {
        let dir = tempfile::tempdir().unwrap();
        let mut turns: Vec<ScriptTurn> = (0..6)
            .map(|_| ScriptTurn::tool_call(call("c1", "same")).with_usage(Usage::default()))
            .collect();
        turns.push(ScriptTurn::text("recovered").with_usage(Usage::default()));
        let mut agent = setup(dir.path(), turns);
        agent.config.max_turns = 16;
        agent.config.max_recoveries = 2;
        agent.config.stall_timeout_ms = 0;
        agent.set_goal("finish the task").unwrap();

        let outcome = agent.run("go").unwrap();
        assert_eq!(outcome.final_text, "recovered");
        assert!(!outcome.stopped_early, "the harness recovered the stall");

        let records = agent.log.records().unwrap();
        let count = |name: &str| {
            records
                .iter()
                .filter(|r| matches!(&r.entry, Entry::Custom { name: n, .. } if n.as_str() == name))
                .count()
        };
        assert_eq!(count("stall"), 2, "two stalls were detected");
        assert_eq!(count("recovery"), 2, "two recovery directives were injected");
        assert!(
            records.iter().any(|r| matches!(
                &r.entry,
                Entry::Message { role: Role::System, text, .. }
                    if text.contains("HARNESS RECOVERY") && text.contains("finish the task")
            )),
            "the directive restates the goal in the transcript"
        );
    }

    #[test]
    fn an_unrecoverable_stall_stops_with_a_no_progress_status() {
        let dir = tempfile::tempdir().unwrap();
        let turns: Vec<ScriptTurn> = (0..12)
            .map(|_| ScriptTurn::tool_call(call("c1", "same")).with_usage(Usage::default()))
            .collect();
        let mut agent = setup(dir.path(), turns);
        agent.config.max_turns = 12;
        agent.config.max_recoveries = 1;

        let outcome = agent.run("spin").unwrap();
        assert!(outcome.stopped_early);

        let records = agent.log.records().unwrap();
        let count = |name: &str| {
            records
                .iter()
                .filter(|r| matches!(&r.entry, Entry::Custom { name: n, .. } if n.as_str() == name))
                .count()
        };
        assert_eq!(count("recovery"), 1, "only the configured recovery ran");
        assert!(
            records.iter().any(|r| matches!(
                &r.entry,
                Entry::Status { state } if state == "no_progress"
            )),
            "exhaustion records the no_progress status"
        );
    }

    #[test]
    fn checkpoints_and_the_run_summary_are_logged() {
        let dir = tempfile::tempdir().unwrap();
        let turns = vec![
            ScriptTurn::tool_call(call("c1", "one")).with_usage(Usage {
                input_tokens: 5,
                output_tokens: 2,
                ..Usage::default()
            }),
            ScriptTurn::text("done").with_usage(Usage {
                input_tokens: 7,
                output_tokens: 3,
                ..Usage::default()
            }),
        ];
        let mut agent = setup(dir.path(), turns);
        agent.config.checkpoint_every = 1;

        let outcome = agent.run("log it").unwrap();
        assert_eq!(outcome.final_text, "done");

        let records = agent.log.records().unwrap();
        let checkpoints = records
            .iter()
            .filter(|r| matches!(&r.entry, Entry::Custom { name, .. } if name == "run.checkpoint"))
            .count();
        assert_eq!(checkpoints, 2, "one checkpoint per completed turn");

        let summary = records
            .iter()
            .find_map(|r| match &r.entry {
                Entry::Custom { name, data } if name == "run.summary" => Some(data.clone()),
                _ => None,
            })
            .expect("the run summary is logged");
        assert_eq!(summary["turns"], 2);
        assert_eq!(summary["input_tokens"], 12);
        assert_eq!(summary["output_tokens"], 5);
        assert!(summary["elapsed_ms"].is_number());
        assert_eq!(summary["recoveries"], 0);
    }

    #[test]
    fn the_watchdog_cancels_a_provider_call_that_makes_no_progress() {
        let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cancel = CancelToken::new();
        let timed_out = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(true));
        let _watchdog = Watchdog::start(
            40,
            progress,
            cancel.clone(),
            timed_out.clone(),
            active,
            std::time::Instant::now(),
        );
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(timed_out.load(Ordering::SeqCst), "the watchdog fired");
        assert!(cancel.is_cancelled(), "the provider call was cancelled");
    }

    #[test]
    fn the_watchdog_ignores_tool_time_when_no_provider_call_is_active() {
        let progress = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let cancel = CancelToken::new();
        let timed_out = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicBool::new(false));
        let _watchdog = Watchdog::start(
            40,
            progress,
            cancel.clone(),
            timed_out.clone(),
            active,
            std::time::Instant::now(),
        );
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!timed_out.load(Ordering::SeqCst), "an idle watchdog does not fire");
        assert!(!cancel.is_cancelled());
    }

    #[test]
    fn crash_mid_turn_resumes_without_duplicating_the_side_effect() {
        let dir = tempfile::tempdir().unwrap();
        let log = SessionLog::create(
            dir.path().join("s.jsonl"),
            SessionMeta {
                schema: ENTRY_SCHEMA_VERSION,
                generation: 1,
                created_ts: 0,
                name: "crash".into(),
                project: None,
                parent: None,
            },
        )
        .unwrap();
        let journal_path = dir.path().join("journal.jsonl");
        // Simulate the previous process: side effect happened, journal Begin is
        // durable, and the result was never recorded.
        std::fs::write(dir.path().join("effect.txt"), b"once\n").unwrap();
        {
            let mut writer = zero_store::jsonl::JsonlWriter::open(&journal_path).unwrap();
            writer
                .append(&zero_store::journal::JournalEntry::Begin {
                    key: "c1".into(),
                    action: "echo".into(),
                    args_digest: "d".into(),
                    ts: 0,
                })
                .unwrap();
        }
        let journal = CommandJournal::open(&journal_path).unwrap();
        let effects = Rc::new(Cell::new(0));
        let mut tools = ToolRegistry::new();
        tools.register(Box::new(CountingTool(effects.clone())));
        let mut agent = AgentLoop::new(
            Box::new(ScriptedProvider::new(vec![
                ScriptTurn::tool_call(call("c1", "again")),
                ScriptTurn::text("done"),
            ])),
            tools,
            journal,
            log,
            None,
            LoopConfig { model: "m".into(), ..LoopConfig::default() },
            zero_policy::PolicyEngine::new(zero_policy::Policy::new(
                zero_policy::Mode::Auto,
                zero_types::protected::ProtectedPaths::for_current(),
            )),
            Arc::new(FakeClock::at(0)),
        );
        let outcome = agent.run("resume").unwrap();
        assert_eq!(outcome.uncertain, vec!["c1"]);
        assert_eq!(effects.get(), 0, "the uncertain side effect is not re-executed");
        assert_eq!(std::fs::read_to_string(dir.path().join("effect.txt")).unwrap().lines().count(), 1);
        assert!(outcome.tool_results[0].output.contains("uncertain"));
        assert_eq!(outcome.turns.len(), 2, "the loop continues after reporting uncertainty");
    }
}
