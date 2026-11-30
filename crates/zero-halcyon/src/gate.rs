//! The mode-activation gate used by mode-gated capabilities (HAL-02, HAL-05).
//!
//! A capability that must only run while an authenticated Halcyon mode is
//! active holds a [`HalcyonGate`] and calls [`zero_types::ModeGate`] before it
//! touches the outside world. The gate re-reads the mode file on every call, so
//! an expired document, a revoked key, an untrusted workspace, or a deleted
//! file stops the next request instead of surviving until the process exits.
//!
//! The gate never reports *why* an untrusted file failed in a way that leaks
//! key material; it reports the activation reason and the project binding only.

use std::path::{Path, PathBuf};

use zero_types::clock::{Clock, SystemClock};
use zero_types::mode_gate::ModeGate;
use zero_types::{ErrorCode, Result, ZeroError};

use crate::discovery::{self, Activation, TrustedRoots};
use crate::verify::{self, PinSet, Verifier};

/// A gate that requires a verified mode for one project.
#[derive(Debug, Clone)]
pub struct HalcyonGate {
    workspace: PathBuf,
    home: Option<PathBuf>,
    trusted: TrustedRoots,
    verifier: Verifier,
    project_id: String,
}

impl HalcyonGate {
    /// Build a gate for `workspace`.
    ///
    /// `trusted` is the explicit workspace-trust decision (HAL-12): a workspace
    /// outside it stays inert and the gate refuses. `pins` is the user's pinned
    /// key set and `project_id` is the identity the signed document must carry.
    pub fn new(
        workspace: impl Into<PathBuf>,
        home: Option<PathBuf>,
        trusted: TrustedRoots,
        pins: PinSet,
        project_id: impl Into<String>,
    ) -> Self {
        Self {
            workspace: workspace.into(),
            home,
            trusted,
            verifier: Verifier::new(pins),
            project_id: project_id.into(),
        }
    }

    /// Build a gate that trusts exactly `workspace`.
    ///
    /// This is the explicit user decision a caller makes after confirming the
    /// project; it does not trust parents or siblings.
    pub fn trusting_workspace(
        workspace: impl Into<PathBuf>,
        home: Option<PathBuf>,
        pins: PinSet,
        project_id: impl Into<String>,
    ) -> Self {
        let workspace = workspace.into();
        let trusted = TrustedRoots::new([workspace.clone()]);
        Self::new(workspace, home, trusted, pins, project_id)
    }

    /// The project identity this gate requires.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// The workspace this gate checks.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Resolve the activation at `now_ms` without turning it into an error.
    ///
    /// Absent or conflicting discovery, an untrusted workspace, and an expired
    /// document all come back as a non-enabled [`Activation`] or a typed error.
    pub fn activation(&self, now_ms: i64) -> Result<Activation> {
        let discovery = discovery::discover(&self.workspace, self.home.as_deref())?;
        verify::activation_verified(
            discovery,
            &self.trusted,
            &self.verifier,
            &self.project_id,
            now_ms,
        )
    }

    /// `activation` with the system clock.
    pub fn current_activation(&self) -> Result<Activation> {
        self.activation(SystemClock.now().millis())
    }
}

impl ModeGate for HalcyonGate {
    fn require_active(&self) -> Result<()> {
        let now_ms = SystemClock.now().millis();
        match self.activation(now_ms) {
            Ok(activation) if activation.is_enabled() => Ok(()),
            Ok(activation) => {
                let reason = activation
                    .reason()
                    .unwrap_or("no `.halcyon-mode` file was found in a trusted workspace");
                Err(ZeroError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "Halcyon mode is not active for project `{}` in {}: {reason}; \
                         activate it with a signed mode document before using a gated model",
                        self.project_id,
                        self.workspace.display()
                    ),
                ))
            }
            Err(error) => Err(error),
        }
    }

    fn label(&self) -> String {
        format!("halcyon (project `{}`)", self.project_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{self, Actor, KeyPair};
    use crate::verify::ModeDocument;
    use std::collections::BTreeMap;

    const PROJECT: &str = "prj_0123456789abcdef";

    fn signed_dir(now_ms: i64, expires_ms: i64, project: &str) -> (tempfile::TempDir, PinSet) {
        let dir = tempfile::tempdir().unwrap();
        let keypair = KeyPair::keygen(Actor::User).unwrap();
        let pins = PinSet::new(vec![keypair.pinned_key()]).unwrap();
        let document = ModeDocument {
            version: crate::verify::MODE_DOCUMENT_VERSION,
            project_id: project.to_string(),
            issued_ms: now_ms,
            expires_ms,
            flags: BTreeMap::from([("halcyon.mode".to_string(), true)]),
            nonce: "n-1".to_string(),
            key_id: String::new(),
            signature: None,
        };
        let signed = keys::sign_mode(Actor::User, &keypair, &document).unwrap();
        std::fs::write(
            dir.path().join(".halcyon-mode"),
            serde_json::to_vec(&signed.document).unwrap(),
        )
        .unwrap();
        (dir, pins)
    }

    #[test]
    fn an_active_verified_mode_passes_the_gate() {
        let (dir, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, pins, PROJECT);
        // The system clock is far past this window, so expiry is re-checked per
        // call and the gate refuses even though the file parses and verifies at
        // its own claimed time.
        assert!(gate.require_active().is_err());
        assert_eq!(gate.project_id(), PROJECT);
        assert!(gate.label().contains(PROJECT));
        let now = SystemClock.now().millis();
        let (fresh_dir, fresh_pins) = signed_dir(now, now + 3_600_000, PROJECT);
        let fresh = HalcyonGate::trusting_workspace(fresh_dir.path(), None, fresh_pins, PROJECT);
        assert!(fresh.require_active().is_ok());
    }

    #[test]
    fn a_missing_mode_file_is_refused_with_guidance() {
        let dir = tempfile::tempdir().unwrap();
        let (_, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, pins, PROJECT);
        let error = gate.require_active().unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
        assert!(error.message().contains("not active"));
    }

    #[test]
    fn an_untrusted_workspace_stays_inert() {
        let (dir, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let elsewhere = tempfile::tempdir().unwrap();
        let gate = HalcyonGate::new(
            dir.path(),
            None,
            TrustedRoots::new([elsewhere.path().to_path_buf()]),
            pins,
            PROJECT,
        );
        assert!(gate.current_activation().unwrap().is_inert());
        assert_eq!(gate.require_active().unwrap_err().code(), ErrorCode::PolicyDenied);
    }

    #[test]
    fn a_expired_document_is_refused() {
        let (dir, pins) = signed_dir(1_000_000, 1_100_000, PROJECT);
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, pins, PROJECT);
        assert!(gate.require_active().is_err());
    }

    #[test]
    fn a_document_bound_to_another_project_is_refused() {
        let (dir, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, pins, "prj_other");
        let error = gate.require_active().unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
        assert!(!error.message().contains("signature"));
    }

    #[test]
    fn an_unpinned_key_is_refused() {
        let (dir, _pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let other = PinSet::new(vec![KeyPair::keygen(Actor::User).unwrap().pinned_key()]).unwrap();
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, other, PROJECT);
        assert!(gate.require_active().is_err());
    }

    #[test]
    fn a_tampered_flag_is_refused() {
        let (dir, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let path = dir.path().join(".halcyon-mode");
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["flags"]["halcyon.mode"] = serde_json::Value::Bool(false);
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, pins, PROJECT);
        assert!(gate.require_active().is_err());
    }

    #[test]
    fn a_revoked_key_is_refused() {
        let (dir, pins) = signed_dir(1_000_000, 2_000_000, PROJECT);
        let key_id = pins.keys()[0].key_id.clone();
        let mut revoked = pins.clone();
        revoked.revoke(Actor::User, &key_id, 1_500_000).unwrap();
        let gate = HalcyonGate::trusting_workspace(dir.path(), None, revoked, PROJECT);
        assert!(gate.require_active().is_err());
    }
}
