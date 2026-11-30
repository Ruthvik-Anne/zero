//! Provider wiring for the daemon (T-PUB-01, T-PUB-05, PUB-13).
//!
//! `--provider scripted` runs the deterministic [`ScriptedProvider`] (the
//! self-test and test harness); `--provider opencode-serve` runs the gated
//! free-model provider: [`OpencodeServeProvider`] behind a [`HalcyonGate`]
//! that pins the project identity, the workspace, the pinned key set, and the
//! explicit workspace-trust decision.
//!
//! The factory refuses to start when the gate cannot be constructed: an
//! unreadable or empty pinned-key set, a missing project identity, or a model
//! that is not a documented free OpenCode model is a startup failure, never a
//! per-turn surprise. Every turn then re-checks the gate inside
//! `OpencodeServeProvider::complete`, before the first socket call, so a mode
//! that expired or was revoked since the last turn stops the next one.

use std::path::PathBuf;

use zero_halcyon::{HalcyonGate, PinSet, TrustedRoots};
use zero_model::{
    free_model_ids, OpencodeServeConfig, OpencodeServeProvider, ScriptTurn, ScriptedProvider,
    DEFAULT_BASE_URL,
};
use zero_types::error::{ErrorCode, Result, ZeroError};

/// Password environment variable shared with `opencode serve`.
pub const OPENCODE_SERVER_PASSWORD_ENV: &str = "OPENCODE_SERVER_PASSWORD";

/// Base-URL environment variable; unset means the documented loopback default.
pub const OPENCODE_SERVE_URL_ENV: &str = "OPENCODE_SERVE_URL";

/// Project identity override for the mode binding.
pub const HALCYON_PROJECT_ENV: &str = "ZERO_HALCYON_PROJECT_ID";

/// The reply the scripted daemon provider gives; it names itself honestly.
pub const SCRIPTED_REPLY: &str = "the scripted daemon provider replied; run with \
     `--provider opencode-serve` (and an active Halcyon mode) for a live model";

/// One configured provider choice.
#[derive(Debug, Clone)]
pub enum ProviderChoice {
    /// The deterministic provider used by the self-test and development.
    Scripted { model: String },
    /// The gated free-model provider behind a local `opencode serve`.
    /// Boxed: the options carry paths and a pin set, and the `Scripted`
    /// variant is one `String`, so an unboxed variant would inflate every
    /// `ProviderChoice` (`clippy::large_enum_variant`).
    OpencodeServe(Box<OpencodeServeOptions>),
}

/// Everything needed to construct the gated provider and its gate.
#[derive(Debug, Clone)]
pub struct OpencodeServeOptions {
    /// A documented free model id; anything else is refused.
    pub model: String,
    /// Base URL; usually from [`OPENCODE_SERVE_URL_ENV`].
    pub base_url: String,
    /// `OPENCODE_SERVER_PASSWORD`, when the server enables basic auth.
    pub password: Option<String>,
    /// Allow a non-loopback server (trusted networks only).
    pub allow_remote: bool,
    /// The workspace the Halcyon mode is discovered in.
    pub workspace: PathBuf,
    /// Optional home directory for mode discovery.
    pub home: Option<PathBuf>,
    /// The user's pinned Halcyon key set.
    pub pins: PinSet,
    /// The explicit workspace-trust decision; false means fail closed.
    pub trust_workspace: bool,
    /// The project identity the signed mode document must carry.
    pub project_id: String,
}

impl OpencodeServeOptions {
    /// Resolve every option from flags and the environment. A missing project
    /// identity or base URL is a typed refusal, not a default.
    pub fn from_flags(
        model: Option<String>,
        workspace: PathBuf,
        home: Option<PathBuf>,
        pins: PinSet,
        trust_workspace: bool,
        project_id: Option<String>,
        allow_remote: bool,
    ) -> Result<Self> {
        let model = model.unwrap_or_else(default_free_model);
        let project_id = project_id
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                ZeroError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "no project identity: pass --project-id or set {HALCYON_PROJECT_ENV}; \
                         the signed mode document must be bound to this project"
                    ),
                )
            })?;
        let base_url = std::env::var(OPENCODE_SERVE_URL_ENV)
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
        let password = std::env::var(OPENCODE_SERVER_PASSWORD_ENV)
            .ok()
            .filter(|value| !value.is_empty());
        Ok(Self {
            model,
            base_url,
            password,
            allow_remote,
            workspace,
            home,
            pins,
            trust_workspace,
            project_id,
        })
    }

    /// Build the gate exactly as `zero doctor --opencode-serve` does.
    pub fn gate(&self) -> HalcyonGate {
        let trusted = if self.trust_workspace {
            TrustedRoots::new([self.workspace.clone()])
        } else {
            TrustedRoots::new(Vec::<PathBuf>::new())
        };
        HalcyonGate::new(
            self.workspace.clone(),
            self.home.clone(),
            trusted,
            self.pins.clone(),
            self.project_id.clone(),
        )
    }
}

/// Build the configured provider together with the model id every turn uses.
pub fn build(choice: &ProviderChoice) -> Result<(Box<dyn zero_model::Provider + Send>, String)> {
    match choice {
        ProviderChoice::Scripted { model } => {
            let model = if model.trim().is_empty() { "scripted-1".to_string() } else { model.clone() };
            let provider = ScriptedProvider::new(vec![ScriptTurn::text(SCRIPTED_REPLY)])
                .with_model(model.clone());
            Ok((Box::new(provider), model))
        }
        ProviderChoice::OpencodeServe(options) => {
            // The gate is constructed once here; the provider re-checks it on
            // every turn. Any construction failure refuses startup.
            let gate = options.gate();
            let mut config = OpencodeServeConfig::new(options.model.clone());
            config.base_url = options.base_url.clone();
            config.password = options.password.clone();
            config.allow_remote = options.allow_remote;
            let provider = OpencodeServeProvider::new(config, std::sync::Arc::new(gate))?;
            let model = provider.model_id().to_string();
            Ok((Box::new(provider), model))
        }
    }
}

/// Load the pinned-key set from its file, with the same error shape as the
/// doctor command.
pub fn load_pins(path: &std::path::Path) -> Result<PinSet> {
    PinSet::load(path).map_err(|error| {
        ZeroError::new(
            error.code(),
            format!(
                "cannot load pinned Halcyon keys from {}: {}; pin the signing key first \
                 (see docs/halcyon.md)",
                path.display(),
                error.message()
            ),
        )
    })
}

/// The default free model for the daemon, matching the doctor's default.
pub fn default_free_model() -> String {
    let free = free_model_ids();
    if free.contains("big-pickle") {
        "big-pickle".to_string()
    } else {
        free.into_iter().next().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_halcyon::keys::{Actor, KeyPair as HalcyonKeyPair};
    use zero_model::{CompletionRequest, Message};
    use zero_types::ModeGate;

    fn pins() -> PinSet {
        let keypair = HalcyonKeyPair::keygen(Actor::User).expect("keygen");
        PinSet::new(vec![keypair.pinned_key()]).expect("pins")
    }

    fn options(workspace: &std::path::Path) -> OpencodeServeOptions {
        OpencodeServeOptions {
            model: "big-pickle".into(),
            base_url: DEFAULT_BASE_URL.into(),
            password: None,
            allow_remote: false,
            workspace: workspace.to_path_buf(),
            home: None,
            pins: pins(),
            trust_workspace: true,
            project_id: "prj_daemon_test".into(),
        }
    }

    #[test]
    fn the_scripted_choice_builds_a_provider_with_the_requested_model() {
        let (provider, model) = build(&ProviderChoice::Scripted {
            model: "scripted-daemon".into(),
        })
        .expect("the scripted provider builds");
        assert_eq!(model, "scripted-daemon");
        assert_eq!(provider.id(), "scripted");
    }

    #[test]
    fn opencode_serve_fails_closed_without_an_active_mode_and_touches_no_socket() {
        // A real provider with a real gate over an empty workspace: the gate
        // cannot pass, so the turn must be refused before any socket call. A
        // gate that passed would instead fail to connect and answer `io`.
        let workspace = tempfile::tempdir().expect("tempdir");
        let (mut provider, model) =
            build(&ProviderChoice::OpencodeServe(Box::new(options(workspace.path()))))
            .expect("construction succeeds without a socket call");
        let request = CompletionRequest::new(model, vec![Message::user("hello")]);
        let mut sink = zero_model::Collector::default();
        let error = provider
            .complete(&request, &mut sink)
            .expect_err("the gate refuses the turn");
        assert_eq!(error.code(), ErrorCode::PolicyDenied, "{error}");
        assert!(error.message().contains("Halcyon"), "{error}");
        assert!(error.message().contains("not active"), "{error}");
    }

    #[test]
    fn an_undocumented_model_refuses_construction() {
        let mut bad = options(std::path::Path::new("."));
        bad.model = "claude-sonnet-4".into();
        let error = match build(&ProviderChoice::OpencodeServe(Box::new(bad))) {
            Ok(_) => panic!("a non-free model cannot ride this path"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::PolicyDenied, "{error}");
    }

    #[test]
    fn a_missing_project_identity_is_refused_before_any_socket() {
        let error = OpencodeServeOptions::from_flags(
            None,
            std::path::Path::new(".").to_path_buf(),
            None,
            pins(),
            true,
            None,
            false,
        )
        .expect_err("the project identity is required");
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        assert!(error.message().contains("project"), "{error}");
    }

    #[test]
    fn an_inactive_gate_is_reported_through_the_shared_seam() {
        // The daemon's gate label names the project, so a refusal is
        // attributable without leaking keys.
        let workspace = tempfile::tempdir().expect("tempdir");
        let gate = options(workspace.path()).gate();
        assert_eq!(gate.project_id(), "prj_daemon_test");
        assert!(gate.require_active().is_err());
        assert!(gate.label().contains("prj_daemon_test"));
    }
}
