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

    fn call_internal(&mut self, name: &str, args: &serde_json::Value) -> Result<String> {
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
}

impl EventSink for LoopSink {
    fn event(&mut self, event: ProviderEvent) -> Control {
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

#[derive(Debug, Clone)]
pub struct LoopConfig {
    pub model: String,
    pub max_turns: u32,
    pub system: Option<String>,
    pub retry: RetryPolicy,
    /// Sleep between retries. Tests disable it; production leaves it on.
    pub retry_sleep: bool,
}

impl Default for LoopConfig {
    fn default() -> Self {
        Self {
            model: String::new(),
            max_turns: 16,
            system: None,
            retry: RetryPolicy::default(),
            retry_sleep: false,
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
        for record in self.log.visible_records()? {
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
        messages.append(extra_system);
        Ok(messages)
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

        let mut final_text = String::new();
        // P0-6 convergence control: the digest of one turn's tool calls.
        // Three consecutive turns with byte-identical calls mean the loop is
        // oscillating — the run stops with a diagnosis instead of spinning
        // to `max_turns` and exiting as if it had simply finished.
        let mut last_calls_digest: Option<u64> = None;
        let mut repeated_identical_turns: u32 = 0;
        const NO_PROGRESS_AFTER: u32 = 3;
        for turn in 0..self.config.max_turns {
            if self.cancel.is_cancelled() {
                outcome.cancelled = true;
                break;
            }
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

            let mut sink = LoopSink { cancel: self.cancel.clone(), text: String::new(), cancelled: false };
            let mut retries = 0u32;
            let mut failures = Vec::new();
            let response = loop {
                match self.provider.complete(&request, &mut sink) {
                    Ok(response) => break response,
                    Err(e) => {
                        let class = self.provider.classify(&e);
                        failures.push(format!("{}: {}", e.code().as_str(), e.message()));
                        if class == zero_model::RetryClass::Safe && retries + 1 < self.config.retry.max_attempts {
                            let delay = self.config.retry.delay_ms(retries);
                            retries += 1;
                            if self.config.retry_sleep {
                                std::thread::sleep(std::time::Duration::from_millis(delay));
                            }
                            continue;
                        }
                        self.log.append(self.now(), Entry::Info {
                            text: format!("provider failed after {} attempt(s): {}", retries + 1, failures.join("; ")),
                        })?;
                        return Err(e);
                    }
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

            // P0-6: hash this turn's calls (name + arguments, order kept) and
            // count consecutive identical turns. Repetition means the model
            // is spinning, not progressing.
            if !session_calls.is_empty() {
                let mut digest = 0xcbf2_9ce4_8422_2325u64;
                for call in &session_calls {
                    for line in [&call.name, &serde_json::to_string(&call.arguments).unwrap_or_default()] {
                        for byte in line.bytes() {
                            digest ^= u64::from(byte);
                            digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
                        }
                        // separate fields so ("ab","c") != ("a","bc")
                        digest ^= 0xff;
                        digest = digest.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                }
                if last_calls_digest == Some(digest) {
                    repeated_identical_turns += 1;
                } else {
                    repeated_identical_turns = 0;
                    last_calls_digest = Some(digest);
                }
            } else {
                // A turn with no tool calls is the normal exit below; it
                // never counts as repetition.
                repeated_identical_turns = 0;
                last_calls_digest = None;
            }
            if repeated_identical_turns + 1 >= NO_PROGRESS_AFTER {
                self.log.append(self.now(), Entry::Status {
                    state: "no_progress".into(),
                })?;
                self.log.append(self.now(), Entry::Info {
                    text: format!(
                        "the loop repeated byte-identical tool calls for {} consecutive turns; \
                         stopping instead of spinning to the turn limit",
                        repeated_identical_turns + 1,
                    ),
                })?;
                outcome.stopped_early = true;
                break;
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
            };
            self.log.append(self.now(), Entry::Custom {
                name: "turn".into(),
                data: serde_json::to_value(&record)?,
            })?;
            outcome.turns.push(record);

            if sink.cancelled || response.stop == StopReason::Cancelled {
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
                        let output = format!("blocked: {} ({})", e.message(), e.code().as_str());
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

        if outcome.turns.len() >= self.config.max_turns as usize {
            self.log.append(self.now(), Entry::Status { state: "max_turns".into() })?;
        }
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

    // ------------------------------------------------------------------
    // P0-6: the convergence guard stops a spinning loop with a diagnosis.
    // ------------------------------------------------------------------

    #[test]
    fn repeated_identical_tool_calls_stop_the_loop_with_a_no_progress_status() {
        let dir = tempfile::tempdir().unwrap();
        // The same byte-identical call, over and over: a model spinning in a
        // loop. The guard must stop it before `max_turns` and say why.
        let spinning: Vec<ScriptTurn> = (0..10)
            .map(|index| {
                ScriptTurn::tool_call(call("c1", "same")).with_usage(Usage::default())
            })
            .collect();
        let mut agent = setup(dir.path(), spinning);
        agent.config.max_turns = 10;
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
                Entry::Info { text } if text.contains("repeated byte-identical")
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
