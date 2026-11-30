//! `zero doctor --opencode-serve`: prove the gated free-model path.
//!
//! The provider in `zero-model` accepts only documented free OpenCode models
//! and requires an active Halcyon mode on every call. This command is the
//! operator-facing proof: it resolves the mode gate from the workspace, the
//! pinned keys, and the project identity, then either lists the free models the
//! local `opencode serve` instance offers (`GET /api/info`, `GET /api/model`) or
//! runs one real turn with `--prompt`.
//!
//! Failure messages carry the typed error code and the remediation; they never
//! include the server password, the mode signature, or the prompt.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use zero_halcyon::{HalcyonGate, PinSet, TrustedRoots};
use zero_model::{
    free_model_ids, Collector, CompletionRequest, Message, OpencodeServeConfig,
    OpencodeServeProvider, Provider, DEFAULT_BASE_URL,
};
use zero_types::error::{ErrorCode, ZeroError};
use zero_types::paths::{self, PathKind};

/// Password environment variable shared with `opencode serve`.
pub const PASSWORD_ENV: &str = "OPENCODE_SERVER_PASSWORD";
/// Project identity override for the mode binding.
pub const PROJECT_ENV: &str = "ZERO_HALCYON_PROJECT_ID";

#[derive(Debug, Default)]
struct Options {
    url: Option<String>,
    model: Option<String>,
    prompt: Option<String>,
    project_id: Option<String>,
    pins: Option<PathBuf>,
    workspace: Option<PathBuf>,
    trust_workspace: bool,
    allow_remote: bool,
    json: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, ZeroError> {
        let mut options = Options::default();
        let mut index = 0;
        while index < args.len() {
            let arg = args[index].as_str();
            let (name, inline) = match arg.split_once('=') {
                Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
                _ => (arg, None),
            };
            let mut value = |name: &str| -> Result<String, ZeroError> {
                if let Some(value) = inline.clone() {
                    return Ok(value);
                }
                index += 1;
                args.get(index).cloned().ok_or_else(|| {
                    ZeroError::new(
                        ErrorCode::InvalidInput,
                        format!("{name} needs a value"),
                    )
                })
            };
            match name {
                "--opencode-serve" => {
                    // The URL is optional; default to the documented address.
                    if let Some(url) = inline.clone() {
                        options.url = Some(url);
                    } else if let Some(next) = args.get(index + 1).filter(|next| !next.starts_with("--")) {
                        options.url = Some(next.clone());
                        index += 1;
                    } else {
                        options.url = Some(DEFAULT_BASE_URL.to_string());
                    }
                }
                "--model" => options.model = Some(value("--model")?),
                "--prompt" => options.prompt = Some(value("--prompt")?),
                "--project-id" => options.project_id = Some(value("--project-id")?),
                "--pins" => options.pins = Some(PathBuf::from(value("--pins")?)),
                "--workspace" => options.workspace = Some(PathBuf::from(value("--workspace")?)),
                // Accepted and ignored: the global flag is parsed by the CLI shell.
                "--data-dir" => {
                    let _ = value("--data-dir")?;
                }
                "--trust-workspace" => options.trust_workspace = true,
                "--allow-remote" => options.allow_remote = true,
                "--json" => options.json = true,
                other => {
                    return Err(ZeroError::new(
                        ErrorCode::InvalidInput,
                        format!("unknown option `{other}` for --opencode-serve"),
                    ))
                }
            }
            index += 1;
        }
        Ok(options)
    }
}

/// Run the check and return a process exit code.
pub fn check(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            ExitCode::FAILURE
        }
    }
}

fn report(error: &ZeroError) {
    eprintln!("error {}: {}", error.code().as_str(), error.message());
    eprintln!("  {}", error.code().remediation());
}

fn run(args: &[String]) -> Result<(), ZeroError> {
    let options = Options::parse(args)?;
    let workspace = match options.workspace.clone() {
        Some(workspace) => workspace,
        None => std::env::current_dir().map_err(|error| {
            ZeroError::new(ErrorCode::Io, format!("cannot read the working directory: {error}"))
        })?,
    };
    let project_id = options
        .project_id
        .clone()
        .or_else(|| std::env::var(PROJECT_ENV).ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            ZeroError::new(
                ErrorCode::InvalidInput,
                format!(
                    "no project identity: pass --project-id or set {PROJECT_ENV}; \
                     the signed mode document must be bound to this project"
                ),
            )
        })?;

    let pins_path = options
        .pins
        .clone()
        .unwrap_or_else(|| paths::current(PathKind::Config).join("halcyon-pins.json"));
    let pins = PinSet::load(&pins_path).map_err(|error| {
        ZeroError::new(
            error.code(),
            format!(
                "cannot load pinned Halcyon keys from {}: {}; pin the signing key first \
                 (see docs/halcyon.md)",
                pins_path.display(),
                error.message()
            ),
        )
    })?;

    let trusted = if options.trust_workspace {
        TrustedRoots::new([workspace.clone()])
    } else {
        TrustedRoots::new(Vec::<PathBuf>::new())
    };
    let gate = HalcyonGate::new(
        workspace.clone(),
        home_dir(),
        trusted,
        pins,
        project_id.clone(),
    );

    let model = options.model.clone().unwrap_or_else(default_free_model);
    let mut config = OpencodeServeConfig::new(model.clone());
    config.base_url = options.url.clone().unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    config.allow_remote = options.allow_remote;
    config.password = std::env::var(PASSWORD_ENV).ok().filter(|value| !value.is_empty());
    let mut provider = OpencodeServeProvider::new(config, Arc::new(gate))?;

    match options.prompt.as_deref() {
        Some(prompt) => {
            let request = CompletionRequest::new(model.clone(), vec![Message::user(prompt)]);
            let mut sink = Collector::default();
            let response = provider.complete(&request, &mut sink)?;
            if options.json {
                let value = serde_json::json!({
                    "provider": provider.id(),
                    "model": model,
                    "base_url": options.url.unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
                    "mode": "active",
                    "project_id": project_id,
                    "text": response.text,
                    "usage": {
                        "input_tokens": response.usage.input_tokens,
                        "output_tokens": response.usage.output_tokens,
                        "cost_micros": response.usage.cost_micros,
                    },
                    "latency_ms": response.latency_ms,
                });
                println!("{value}");
            } else {
                println!(
                    "opencode-serve: {} via `{}` ({} input / {} output tokens, {} us)",
                    provider.id(),
                    model,
                    response.usage.input_tokens,
                    response.usage.output_tokens,
                    response.usage.cost_micros
                );
                println!("gated by an active Halcyon mode for project `{project_id}`");
                println!("{}", response.text);
            }
        }
        None => {
            let probe = provider.probe()?;
            if options.json {
                let value = serde_json::json!({
                    "provider": provider.id(),
                    "base_url": options.url.unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
                    "mode": "active",
                    "project_id": project_id,
                    "server_version": probe.version,
                    "free_models": probe.free_models,
                    "allowed_models": provider.allowed_models(),
                });
                println!("{value}");
            } else {
                println!("gate: active Halcyon mode for project `{project_id}`");
                match probe.version.as_deref() {
                    Some(version) => println!("server: opencode serve {version}"),
                    None => println!("server: opencode serve (version not reported)"),
                }
                println!(
                    "free models offered by this server and allowed by Zero: {}",
                    if probe.free_models.is_empty() {
                        "none".to_string()
                    } else {
                        probe.free_models.join(", ")
                    }
                );
                println!(
                    "documented free models in the model table: {}",
                    provider.allowed_models().join(", ")
                );
            }
        }
    }
    Ok(())
}

fn default_free_model() -> String {
    let free = free_model_ids();
    if free.contains("big-pickle") {
        "big-pickle".to_string()
    } else {
        free.into_iter().next().unwrap_or_default()
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}
