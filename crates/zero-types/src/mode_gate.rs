//! A gate a provider must pass before it may use a mode-gated capability
//! (PUB-04, HAL-05).
//!
//! Some backends are only allowed while an authenticated Halcyon mode is
//! active for the current project. The provider layer must not depend on the
//! Halcyon crate: it depends on this trait, and a higher layer supplies the
//! implementation that reaches `zero-halcyon`.
//!
//! The contract is deliberately small and object-safe:
//!
//! - [`ModeGate::require_active`] is called **before every request**, not once
//!   at construction, so a mode that expires or is revoked stops the next call.
//! - A refusal is a [`ZeroError`] with a stable code and guidance, and must not
//!   contain a token, a secret, or a model prompt.

use crate::error::Result;

/// A capability gate backed by the workspace mode.
pub trait ModeGate: Send + Sync {
    /// Return `Ok(())` only while a verified mode is active for this call.
    ///
    /// Implementations must fail closed: a missing file, an untrusted
    /// workspace, a bad signature, an expired document, and a conflicting
    /// discovery all produce an error rather than a default allow.
    fn require_active(&self) -> Result<()>;

    /// A short label for diagnostics, for example `halcyon (prj_1234)`. It is
    /// shown to the user and must never include key material.
    fn label(&self) -> String {
        "mode gate".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Allow;

    impl ModeGate for Allow {
        fn require_active(&self) -> Result<()> {
            Ok(())
        }
    }

    struct Deny;

    impl ModeGate for Deny {
        fn require_active(&self) -> Result<()> {
            Err(crate::error::ZeroError::new(
                crate::error::ErrorCode::PolicyDenied,
                "mode is not active",
            ))
        }
    }

    #[test]
    fn the_gate_is_object_safe_and_composable() {
        let gates: Vec<Box<dyn ModeGate>> = vec![Box::new(Allow), Box::new(Deny)];
        assert!(gates[0].require_active().is_ok());
        assert!(gates[1].require_active().is_err());
        assert!(!gates[0].label().is_empty());
    }
}
