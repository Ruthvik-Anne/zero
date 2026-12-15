//! Subagent delegation (context isolation for slow, short-context models).
//!
//! A parent loop working on a long task accumulates transcript it will never
//! need again. The `delegate` tool runs a focused child [`AgentLoop`] in a
//! fresh [`SessionLog`] with its own journal, so the child pays for the
//! exploration and the parent receives only a bounded summary. The child
//! session is durable on disk, so its full transcript is inspectable later
//! without weighting the parent's context or wall clock.
//!
//! The tool dispatches as [`ActionClass::Subagent`], so the parent's policy
//! evaluator decides whether a child may run at all. A live provider is
//! supplied by a [`ProviderFactory`]; the agent crate does not own provider
//! construction or credentials.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use zero_model::Provider;
use zero_policy::dispatch::PolicyEngine;
use zero_policy::{Mode, Policy};
use zero_store::journal::CommandJournal;
use zero_store::session::{SessionLog, SessionMeta, ENTRY_SCHEMA_VERSION};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::id::Clock;
use zero_types::protected::ProtectedPaths;

use crate::compaction::cap_bytes;
use crate::{AgentLoop, LoopConfig, Tool};

/// Builds one provider for one child loop. The factory is called per child so
/// each subagent owns a fresh adapter (and its own connections, budget, and
/// cancellation state).
pub trait ProviderFactory: Send + Sync {
    fn spawn(&self) -> Result<Box<dyn Provider>>;
}

/// How a delegated child is composed.
#[derive(Debug, Clone)]
pub struct DelegateConfig {
    /// Provider model id passed to the child loop.
    pub model: String,
    /// Directory that holds child session logs and journals.
    pub sessions_dir: PathBuf,
    /// Workspace the child's kernel and file tools operate in.
    pub workspace: PathBuf,
    /// Mode the child inherits. The parent's evaluator has already allowed the
    /// subagent action; the child still runs under this mode's matrix.
    pub mode: Mode,
    /// Protected paths for the child's tool policy.
    pub protected: ProtectedPaths,
    /// Parent session name recorded on the child's metadata.
    pub parent: Option<String>,
    /// Default turn ceiling for a child.
    pub max_turns: u32,
    /// Bytes of the child's final text returned to the parent.
    pub summary_bytes: usize,
}

/// Run a child agent in an isolated session and return only a bounded result.
pub struct DelegateTool {
    factory: Arc<dyn ProviderFactory>,
    config: DelegateConfig,
    clock: Arc<dyn Clock>,
    children: AtomicU64,
}

impl DelegateTool {
    pub fn new(
        factory: Arc<dyn ProviderFactory>,
        config: DelegateConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self { factory, config, clock, children: AtomicU64::new(0) }
    }

    /// Spawn one child loop. Public so the factory can compose its own runner
    /// with a different registry if a deployment needs one.
    pub fn run_child(&self, task: &str, max_turns: Option<u32>) -> Result<ChildRun> {
        let now = self.clock.now().millis();
        let seq = self.children.fetch_add(1, Ordering::SeqCst);
        let name = format!("sub-{now}-{seq}");
        let log_name = name.clone();
        let dir = self.config.sessions_dir.join("subagents");
        std::fs::create_dir_all(&dir)?;

        let mut log = SessionLog::create(
            dir.join(format!("{name}.jsonl")),
            SessionMeta {
                schema: ENTRY_SCHEMA_VERSION,
                generation: 1,
                created_ts: now,
                name: name.clone(),
                project: Some(self.config.workspace.display().to_string()),
                parent: self.config.parent.clone(),
            },
        )?;
        // The subagent's task is its goal: pinning it lets the child compact
        // its own exploration without losing the objective.
        crate::autonomy::start_goal(&mut log, "subagent", task, now)?;

        let journal = CommandJournal::open(dir.join(format!("{name}.journal.jsonl")))?;
        let mut tools = crate::registry_with(
            Vec::new(),
            zero_web::egress::NetworkPolicy::Restricted,
            self.config.protected.clone(),
            self.config.workspace.join(".zero-kernel"),
        );
        crate::workspace_tools::register_workspace_tools(&mut tools, &self.config.workspace)?;
        let engine = PolicyEngine::new(Policy::new(
            self.config.mode,
            self.config.protected.clone(),
        ));
        let mut config = LoopConfig::swe_factory(self.config.model.clone());
        config.max_turns = max_turns.unwrap_or(self.config.max_turns);
        config.system = Some(crate::factory::factory_system_prompt(&self.config.workspace));

        let mut child = AgentLoop::new(
            self.factory.spawn()?,
            tools,
            journal,
            log,
            None,
            config,
            engine,
            self.clock.clone(),
        );
        let outcome = child.run(task)?;
        Ok(ChildRun {
            name,
            session: dir.join(format!("{log_name}.jsonl")),
            outcome,
            workspace: self.config.workspace.clone(),
        })
    }
}

/// The durable result of one delegated child.
#[derive(Debug, Clone)]
pub struct ChildRun {
    pub name: String,
    /// Durable child session log path, relative to the parent data directory.
    pub session: PathBuf,
    pub outcome: crate::RunOutcome,
    pub workspace: PathBuf,
}

impl ChildRun {
    /// A bounded, machine-readable summary for the parent transcript.
    pub fn summary(&self, cap: usize) -> serde_json::Value {
        serde_json::json!({
            "child": self.name,
            "session": self.session.display().to_string(),
            "summary": cap_bytes(&self.outcome.final_text, cap),
            "turns": self.outcome.turns.len(),
            "stopped_early": self.outcome.stopped_early,
            "cancelled": self.outcome.cancelled,
            "uncertain": self.outcome.uncertain,
            "input_tokens": self.outcome.usage.input_tokens,
            "output_tokens": self.outcome.usage.output_tokens,
        })
    }
}

impl Tool for DelegateTool {
    fn name(&self) -> &str {
        "delegate"
    }

    fn description(&self) -> &str {
        "Run a focused subagent in a fresh, isolated context and return only its \
         bounded result. Use this for exploration or a self-contained subtask so \
         the parent context stays small. The child's full session is saved."
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "task": {
                    "type": "string",
                    "description": "A self-contained task, including the goal and what to report."
                },
                "max_turns": {
                    "type": "integer",
                    "description": "Optional turn ceiling for the child."
                }
            },
            "required": ["task"]
        })
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let task = args
            .get("task")
            .and_then(|value| value.as_str())
            .map(str::trim)
            .filter(|task| !task.is_empty())
            .ok_or_else(|| {
                ZeroError::new(ErrorCode::InvalidInput, "delegate requires a non-empty `task`")
            })?;
        let max_turns = args
            .get("max_turns")
            .and_then(|value| value.as_u64())
            .map(|turns| turns.clamp(1, 64) as u32);
        let child = self.run_child(task, max_turns)?;
        Ok(child.summary(self.config.summary_bytes).to_string())
    }

    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::Subagent
    }

    fn tags(&self) -> Vec<String> {
        vec!["subagent".into(), "delegate".into(), "context".into()]
    }

    fn examples(&self) -> Vec<String> {
        vec!["delegate a self-contained search and report only the result".into()]
    }
}

/// A test and development factory that hands out scripted children in order.
#[derive(Default)]
pub struct ScriptedFactory {
    scripts: Mutex<VecDeque<Vec<zero_model::ScriptTurn>>>,
}

impl ScriptedFactory {
    pub fn new(scripts: Vec<Vec<zero_model::ScriptTurn>>) -> Self {
        Self { scripts: Mutex::new(scripts.into()) }
    }
}

impl ProviderFactory for ScriptedFactory {
    fn spawn(&self) -> Result<Box<dyn Provider>> {
        let mut scripts = self.scripts.lock().map_err(|_| {
            ZeroError::new(ErrorCode::Internal, "the scripted child factory lock is poisoned")
        })?;
        let turns = scripts.pop_front().ok_or_else(|| {
            ZeroError::new(ErrorCode::Unavailable, "no scripted child turn is left")
        })?;
        Ok(Box::new(zero_model::ScriptedProvider::new(turns)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_model::ScriptTurn;

    fn config(dir: &std::path::Path) -> DelegateConfig {
        DelegateConfig {
            model: "scripted-child".into(),
            sessions_dir: dir.join("sessions"),
            workspace: dir.to_path_buf(),
            mode: Mode::Auto,
            protected: ProtectedPaths::for_current(),
            parent: Some("parent".into()),
            max_turns: 4,
            summary_bytes: 64,
        }
    }

    #[test]
    fn a_child_runs_in_its_own_session_and_only_a_bounded_summary_returns() {
        let dir = tempfile::tempdir().unwrap();
        let factory = Arc::new(ScriptedFactory::new(vec![vec![
            ScriptTurn::text("explored the module and found the entry point"),
            ScriptTurn::text("second turn should not run"),
        ]]));
        let clock = Arc::new(zero_types::id::FakeClock::at(1_700_000_000_000));
        let mut tool = DelegateTool::new(factory, config(dir.path()), clock);

        let output = tool
            .call(&serde_json::json!({"task": "find the entry point and report it"}))
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();

        assert_eq!(parsed["turns"], 1);
        let summary = parsed["summary"].as_str().unwrap();
        assert!(summary.contains("explored the module"));
        assert!(parsed["input_tokens"].is_number());

        // The child's own session is durable, and it is not the parent's.
        let child = parsed["child"].as_str().unwrap();
        let log_path = dir.path().join("sessions/subagents").join(format!("{child}.jsonl"));
        assert!(log_path.exists(), "child session is saved to {}", log_path.display());
        let session = std::fs::read_to_string(&log_path).unwrap();
        assert!(session.contains("subagent"), "the child records its goal");
        assert!(session.contains("find the entry point"));
    }

    #[test]
    fn the_summary_is_capped_for_a_slow_model() {
        let dir = tempfile::tempdir().unwrap();
        let long = "y".repeat(1_000);
        let factory = Arc::new(ScriptedFactory::new(vec![vec![ScriptTurn::text(long)]]));
        let clock = Arc::new(zero_types::id::FakeClock::at(0));
        let mut tool = DelegateTool::new(factory, config(dir.path()), clock);

        let output = tool.call(&serde_json::json!({"task": "summarise"})).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        let summary = parsed["summary"].as_str().unwrap();
        assert!(summary.len() < 200, "summary is bounded: {} bytes", summary.len());
        assert!(summary.contains("truncated"));
    }

    #[test]
    fn an_empty_task_is_refused_before_a_child_is_spawned() {
        let dir = tempfile::tempdir().unwrap();
        let factory = Arc::new(ScriptedFactory::new(Vec::new()));
        let clock = Arc::new(zero_types::id::FakeClock::at(0));
        let mut tool = DelegateTool::new(factory, config(dir.path()), clock);

        let error = tool.call(&serde_json::json!({"task": "   "})).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput);
    }

    #[test]
    fn the_tool_dispatches_as_a_subagent_action() {
        let dir = tempfile::tempdir().unwrap();
        let factory = Arc::new(ScriptedFactory::new(Vec::new()));
        let clock = Arc::new(zero_types::id::FakeClock::at(0));
        let tool = DelegateTool::new(factory, config(dir.path()), clock);
        assert_eq!(tool.action_class(), zero_policy::ActionClass::Subagent);
        assert_eq!(tool.name(), "delegate");
    }
}
