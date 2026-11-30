//! Live checks against a real `opencode serve` instance.
//!
//! These are `#[ignore]`d so CI stays deterministic. Run them against a server
//! on this machine after starting one:
//!
//! ```text
//! opencode serve --hostname 127.0.0.1 --port 4199
//! # copy the printed password
//! $env:OPENCODE_SERVE_URL="http://127.0.0.1:4199"
//! $env:OPENCODE_SERVER_PASSWORD="<printed password>"
//! cargo test -p zero-cli --test opencode_serve_live -- --ignored --nocapture
//! ```
//!
//! The probe check needs only the server. The prompt check additionally needs
//! the server to have an OpenCode credential with a free model available; when
//! it does not, the command must fail with a typed provider error, never with a
//! panic or a leaked password, and that is what the test asserts.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use zero_halcyon::keys::{sign_mode, Actor, KeyPair};
use zero_halcyon::{ModeDocument, PinSet, MODE_DOCUMENT_VERSION};

const PROJECT: &str = "prj_live_test";

fn base_url() -> String {
    std::env::var("OPENCODE_SERVE_URL").unwrap_or_else(|_| "http://127.0.0.1:4096".to_string())
}

fn password() -> Option<String> {
    std::env::var("OPENCODE_SERVER_PASSWORD")
        .ok()
        .filter(|value| !value.is_empty())
}

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let keypair = KeyPair::keygen(Actor::User).unwrap();
    let pins = PinSet::new(vec![keypair.pinned_key()]).unwrap();
    let pins_path = dir.path().join("pins.json");
    std::fs::write(&pins_path, serde_json::to_vec(&pins).unwrap()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let document = ModeDocument {
        version: MODE_DOCUMENT_VERSION,
        project_id: PROJECT.to_string(),
        issued_ms: now - 1_000,
        expires_ms: now + 600_000,
        flags: BTreeMap::from([("halcyon.mode".to_string(), true)]),
        nonce: "live".to_string(),
        key_id: String::new(),
        signature: None,
    };
    let signed = sign_mode(Actor::User, &keypair, &document).unwrap();
    std::fs::write(
        dir.path().join(".halcyon-mode"),
        serde_json::to_vec(&signed.document).unwrap(),
    )
    .unwrap();
    (dir, pins_path)
}

fn run(workspace: &std::path::Path, pins: &std::path::Path, extra: &[&str]) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zero"));
    command
        .arg("doctor")
        .arg("--opencode-serve")
        .arg(base_url())
        .arg("--workspace")
        .arg(workspace)
        .arg("--project-id")
        .arg(PROJECT)
        .arg("--pins")
        .arg(pins)
        .arg("--trust-workspace")
        .arg("--json")
        .args(extra);
    command.env_remove("OPENCODE_SERVER_PASSWORD");
    if let Some(password) = password() {
        command.env("OPENCODE_SERVER_PASSWORD", password);
    } else {
        command.env_remove("OPENCODE_SERVER_PASSWORD");
    }
    let output = command.output().expect("run zero");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
#[ignore = "requires a running opencode serve (see the module docs)"]
fn the_real_server_answers_the_gated_probe() {
    let (dir, pins) = fixture();
    let (ok, stdout, stderr) = run(dir.path(), &pins, &[]);
    println!("stdout: {stdout}");
    println!("stderr: {stderr}");
    assert!(ok, "stderr={stderr}");
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(value["mode"], "active");
    assert!(value["server_version"].as_str().is_some(), "server version: {value}");
    assert!(
        value["allowed_models"]
            .as_array()
            .unwrap()
            .iter()
            .any(|model| model == "big-pickle"),
        "the documented free models are still in the table"
    );
    if let Some(password) = password() {
        assert!(!stdout.contains(&password));
        assert!(!stderr.contains(&password));
    }
}

#[test]
#[ignore = "requires a running opencode serve with a credentialed free model"]
fn a_real_turn_is_typed_when_the_server_has_no_credential() {
    let (dir, pins) = fixture();
    let (ok, stdout, stderr) = run(
        dir.path(),
        &pins,
        &["--model", "big-pickle", "--prompt", "Reply with exactly: pong"],
    );
    println!("stdout: {stdout}");
    println!("stderr: {stderr}");
    if ok {
        let value: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(value["model"], "big-pickle");
        assert!(value["text"].as_str().is_some_and(|text| !text.is_empty()));
    } else {
        // No server credential (or the model is unavailable): the failure must be
        // a typed provider error, never a panic.
        assert!(stderr.contains("error zero.prv."), "{stderr}");
    }
    assert!(!stderr.contains("panicked"));
}
