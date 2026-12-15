//! Runnable SWE factory: an [`AgentLoop`] wired to a local Ollama model with
//! workspace file/shell tools and subagent delegation.
//!
//! This module owns the composition the CLI `zero factory` verb uses: provider
//! discovery (tool support is probed, not assumed), workspace tools, the
//! `delegate` tool backed by a per-child Ollama provider factory, durable
//! session/journal/summary artifacts, and the pinned goal/task state.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use zero_model::{OllamaConfig, OllamaProvider, Provider};
use zero_policy::{Mode, Policy};
use zero_policy::dispatch::PolicyEngine;
use zero_store::journal::CommandJournal;
use zero_store::session::{Entry, SessionLog, SessionMeta, ENTRY_SCHEMA_VERSION};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::id::{Clock, SystemClock};
use zero_types::protected::ProtectedPaths;

use crate::delegate::{DelegateConfig, DelegateTool, ProviderFactory};
use crate::r#loop::{AgentLoop, LoopConfig, RunOutcome};
use crate::workspace_tools::register_workspace_tools;

/// Default model id for the local factory (the local MoE coder).
pub const DEFAULT_FACTORY_MODEL: &str = "kat-coder:35b";
/// Default Ollama base URL.
pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434";
/// Default per-request provider timeout: long enough for a 2 tok/s model to
/// stream a 4096-token answer (about 35 minutes) plus prefill.
pub const DEFAULT_PROVIDER_TIMEOUT_MS: u64 = 3_600_000;
/// Turn ceiling for delegated children.
pub const DEFAULT_CHILD_TURNS: u32 = 32;
/// Bytes of a child's final answer returned to the parent.
pub const DEFAULT_CHILD_SUMMARY_BYTES: usize = 8 * 1024;

/// A [`ProviderFactory`] that spawns fresh local [`OllamaProvider`] instances.
#[derive(Debug, Clone)]
pub struct OllamaProviderFactory {
    base_url: String,
    model: String,
    timeout_ms: u64,
    tool_support: bool,
}

impl OllamaProviderFactory {
    /// Build a factory from already-validated settings (used by tests and by
    /// [`Self::connect`] after a successful probe).
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        timeout_ms: u64,
        tool_support: bool,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            model: model.into(),
            timeout_ms,
            tool_support,
        }
    }

    /// Probe `POST /api/show` and refuse a model that does not advertise tool
    /// support, so the factory fails at startup rather than mid-task.
    pub fn connect(
        base_url: impl Into<String>,
        model: impl Into<String>,
        timeout_ms: u64,
    ) -> Result<Self> {
        let base_url = base_url.into();
        let model = model.into();
        if timeout_ms == 0 {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                "provider timeout must be greater than zero",
            ));
        }
        let mut probe = OllamaProvider::new(OllamaConfig {
            base_url: base_url.clone(),
            model: model.clone(),
            timeout_ms: 15_000,
            tool_support: false,
        })?;
        let support = probe.probe_tools()?;
        if !support.supported {
            return Err(ZeroError::new(
                ErrorCode::ProviderNoTools,
                format!("model `{model}` cannot run the factory: {}", support.reason),
            ));
        }
        Ok(Self::new(base_url, model, timeout_ms, true))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn model(&self) -> &str {
        &self.model
    }
}

impl ProviderFactory for OllamaProviderFactory {
    fn spawn(&self) -> Result<Box<dyn Provider>> {
        let provider = OllamaProvider::new(OllamaConfig {
            base_url: self.base_url.clone(),
            model: self.model.clone(),
            timeout_ms: self.timeout_ms,
            tool_support: self.tool_support,
        })?;
        Ok(Box::new(provider))
    }
}

/// Inputs for one factory run.
#[derive(Debug, Clone)]
pub struct FactoryOptions {
    /// Workspace root the file/shell tools are confined to.
    pub workspace: PathBuf,
    /// Final goal, pinned on every request and kept across compaction.
    pub goal: String,
    /// Current task (defaults to the goal when empty).
    pub task: String,
    /// Local Ollama model id.
    pub model: String,
    /// Ollama base URL.
    pub base_url: String,
    /// Per-request provider timeout in milliseconds.
    pub timeout_ms: u64,
    /// Turn ceiling (the preset default is 128).
    pub max_turns: u32,
    /// Optional tighter output-token cap; `None` keeps the preset's 4096.
    pub max_output_tokens: Option<u32>,
    /// Optional wall-clock budget in milliseconds (`0` is off).
    pub max_wall_ms: u64,
    /// Optional total-token budget (`0` is off).
    pub max_total_tokens: u64,
    /// Policy mode the loop and its subagents run under.
    pub mode: Mode,
    /// Root for sessions, journals, and run summaries.
    pub data_dir: PathBuf,
    /// Optional fixed session name.
    pub session_name: Option<String>,
    /// Resume an existing session log with `session_name` instead of failing.
    pub resume: bool,
    /// Register the `delegate` subagent tool.
    pub delegate: bool,
}

impl FactoryOptions {
    /// Options with the local factory defaults (no delegate, Auto mode).
    pub fn new(workspace: impl Into<PathBuf>, goal: &str) -> Self {
        Self {
            workspace: workspace.into(),
            goal: goal.to_string(),
            task: goal.to_string(),
            model: DEFAULT_FACTORY_MODEL.to_string(),
            base_url: DEFAULT_OLLAMA_URL.to_string(),
            timeout_ms: DEFAULT_PROVIDER_TIMEOUT_MS,
            max_turns: LoopConfig::swe_factory(DEFAULT_FACTORY_MODEL).max_turns,
            max_output_tokens: None,
            max_wall_ms: 0,
            max_total_tokens: 0,
            mode: Mode::Auto,
            data_dir: zero_types::paths::current(zero_types::paths::PathKind::Data),
            session_name: None,
            resume: false,
            delegate: true,
        }
    }
}

/// Outcome of a completed factory run plus where its durable artifacts live.
#[derive(Debug, Clone)]
pub struct FactoryRun {
    pub name: String,
    pub session_path: PathBuf,
    pub summary_path: PathBuf,
    pub elapsed_ms: u64,
    pub outcome: RunOutcome,
}

/// The system prompt for the factory loop. It is intentionally explicit about
/// the tools and the verification loop: a 2 tok/s model benefits from a short,
/// concrete procedure more than from a broad prompt.
pub fn factory_system_prompt(workspace: &Path) -> String {
    format!(
        "You are Zero's software-engineering factory agent working in the repository at {workspace}.\n\
         You have tools: read_file, write_file, edit_file, run_command, delegate, and the core tool set.\n\
         Procedure:\n\
         1. Inspect the relevant files before changing anything (`read_file`, or `run_command` with rg/git grep).\n\
         2. Make the smallest change that satisfies the task. Prefer `edit_file` for surgical edits; use `write_file` for new files.\n\
         3. After code changes, run the project's own build and tests with `run_command` (for example `cargo test`). Read the real output; never claim a check passed without running it.\n\
         4. If a test fails, diagnose from the actual error and fix the cause. Do not repeat an identical failed action; change approach.\n\
         5. Do not weaken, disable, or delete tests. Test directories are protected by policy; keep existing tests green and put any new inline tests in a non-test source file only when appropriate.\n\
         6. Use `delegate` for a self-contained exploration or verification subtask when it would otherwise flood your context; the child returns a bounded summary and its session is saved.\n\
         7. Keep the final goal and current task in view. When the task is complete, reply with a concise summary: files changed, commands run with results, and any remaining risks.\n\
         All paths passed to file tools are relative to {workspace}.",
        workspace = workspace.display()
    )
}

/// Compose and run one factory loop.
pub fn run_factory(options: &FactoryOptions) -> Result<FactoryRun> {
    let goal = options.goal.trim();
    if goal.is_empty() {
        return Err(ZeroError::new(ErrorCode::InvalidInput, "a factory run needs a non-empty goal"));
    }
    let goal = goal.to_string();
    let task = {
        let task = options.task.trim();
        if task.is_empty() { goal.clone() } else { task.to_string() }
    };
    if options.max_turns == 0 {
        return Err(ZeroError::new(ErrorCode::InvalidInput, "max_turns must be at least 1"));
    }

    let factory = Arc::new(OllamaProviderFactory::connect(
        options.base_url.clone(),
        options.model.clone(),
        options.timeout_ms,
    )?);
    let workspace = std::fs::canonicalize(&options.workspace).map_err(|error| {
        ZeroError::new(
            ErrorCode::InvalidInput,
            format!("workspace `{}` is not accessible: {error}", options.workspace.display()),
        )
    })?;
    if !workspace.is_dir() {
        return Err(ZeroError::new(
            ErrorCode::InvalidInput,
            format!("workspace `{}` is not a directory", workspace.display()),
        ));
    }

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now().millis();
    let sessions_dir = options.data_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir)?;
    let name = match options.session_name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => name.to_string(),
        None => format!("factory-{now}"),
    };
    let session_path = sessions_dir.join(format!("{name}.jsonl"));
    let log = if options.resume && session_path.exists() {
        SessionLog::open(&session_path)?
    } else {
        SessionLog::create(
            &session_path,
            SessionMeta {
                schema: ENTRY_SCHEMA_VERSION,
                generation: 1,
                created_ts: now,
                name: name.clone(),
                project: Some(workspace.display().to_string()),
                parent: None,
            },
        )?
    };
    let journal = CommandJournal::open(sessions_dir.join(format!("{name}.journal.jsonl")))?;

    let protected = ProtectedPaths::for_current();
    let mut tools = crate::registry_with(
        Vec::new(),
        zero_web::egress::NetworkPolicy::Restricted,
        protected.clone(),
        workspace.join(".zero-kernel"),
    );
    register_workspace_tools(&mut tools, &workspace)?;
    if options.delegate {
        let delegate = DelegateTool::new(
            factory.clone(),
            DelegateConfig {
                model: options.model.clone(),
                sessions_dir: sessions_dir.clone(),
                workspace: workspace.clone(),
                mode: options.mode,
                protected: protected.clone(),
                parent: Some(name.clone()),
                max_turns: DEFAULT_CHILD_TURNS,
                summary_bytes: DEFAULT_CHILD_SUMMARY_BYTES,
            },
            clock.clone(),
        );
        tools.register(Box::new(delegate));
    }

    let mut config = LoopConfig::swe_factory(options.model.clone());
    config.system = Some(factory_system_prompt(&workspace));
    config.max_turns = options.max_turns;
    config.retry_sleep = true;
    if let Some(cap) = options.max_output_tokens {
        config.max_output_tokens = Some(cap);
    }
    config.max_wall_ms = options.max_wall_ms;
    config.max_total_tokens = options.max_total_tokens;

    let engine = PolicyEngine::new(Policy::new(options.mode, protected));
    let started = Instant::now();
    let mut agent = AgentLoop::new(
        factory.spawn()?,
        tools,
        journal,
        log,
        None,
        config,
        engine,
        clock,
    );
    let existing_goal = {
        let records = agent.log.records()?;
        crate::autonomy::load_goal(&records)
            .filter(|g| g.state == crate::autonomy::GoalState::Active && g.objective == goal)
            .is_some()
    };
    if !existing_goal {
        agent.set_goal(&goal)?;
    }
    agent.set_task(&task)?;
    let tool_names: Vec<String> = agent.tools.names().into_iter().map(str::to_string).collect();
    agent.log.append(
        now,
        Entry::Custom {
            name: "factory.start".into(),
            data: json!({
                "workspace": workspace.display().to_string(),
                "goal": goal,
                "task": task,
                "model": options.model,
                "base_url": options.base_url,
                "mode": options.mode.as_str(),
                "max_turns": options.max_turns,
                "delegate": options.delegate,
                "tools": tool_names,
                "resume": options.resume,
            }),
        },
    )?;

    let outcome = agent.run(&task)?;
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let runs_dir = options.data_dir.join("runs");
    std::fs::create_dir_all(&runs_dir)?;
    let summary_path = runs_dir.join(format!("{name}.json"));
    let summary = json!({
        "name": name,
        "session": session_path.display().to_string(),
        "workspace": workspace.display().to_string(),
        "goal": goal,
        "task": task,
        "model": options.model,
        "base_url": options.base_url,
        "mode": options.mode.as_str(),
        "elapsed_ms": elapsed_ms,
        "turns": outcome.turns,
        "input_tokens": outcome.usage.input_tokens,
        "output_tokens": outcome.usage.output_tokens,
        "cache_read_tokens": outcome.usage.cache_read_tokens,
        "cache_write_tokens": outcome.usage.cache_write_tokens,
        "cost_micros": outcome.usage.cost_micros,
        "cancelled": outcome.cancelled,
        "stopped_early": outcome.stopped_early,
        "uncertain": outcome.uncertain,
        "tool_results": outcome.tool_results.len(),
        "thinking_bytes": outcome.turns.iter().map(|t| t.thinking_bytes).sum::<usize>(),
        "final_text": outcome.final_text,
    });
    zero_fs::atomic_write(&summary_path, serde_json::to_string_pretty(&summary)?.as_bytes())?;

    Ok(FactoryRun {
        name,
        session_path,
        summary_path,
        elapsed_ms,
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_prompt_names_the_workspace_and_verification_loop() {
        let prompt = factory_system_prompt(Path::new("/tmp/project"));
        assert!(prompt.contains("/tmp/project"));
        assert!(prompt.contains("read_file"));
        assert!(prompt.contains("run_command"));
        assert!(prompt.contains("Do not weaken, disable, or delete tests"));
        assert!(prompt.contains("never claim a check passed without running it"));
    }

    #[test]
    fn factory_options_default_to_the_local_ollama_factory() {
        let options = FactoryOptions::new("/tmp/project", "ship it");
        assert_eq!(options.model, DEFAULT_FACTORY_MODEL);
        assert_eq!(options.base_url, DEFAULT_OLLAMA_URL);
        assert_eq!(options.timeout_ms, DEFAULT_PROVIDER_TIMEOUT_MS);
        assert_eq!(options.max_turns, LoopConfig::swe_factory("m").max_turns);
        assert_eq!(options.mode, Mode::Auto);
        assert!(options.delegate);
    }

    #[test]
    fn factory_refuses_empty_goal_before_touching_the_provider() {
        let mut options = FactoryOptions::new("/tmp/project", "  ");
        options.base_url = "http://127.0.0.1:9".into();
        let error = run_factory(&options).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput);
    }

    #[test]
    fn provider_factory_spawns_providers_pinned_to_its_model() {
        let factory = OllamaProviderFactory::new("http://127.0.0.1:9", "m", 1_000, true);
        let provider = factory.spawn().unwrap();
        assert_eq!(provider.id(), "ollama");
        assert!(provider.capabilities().tool_calls);
        assert_eq!(factory.model(), "m");
    }
}
