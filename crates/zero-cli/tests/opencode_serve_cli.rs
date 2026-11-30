//! End-to-end checks for `zero doctor --opencode-serve` (PUB-04).
//!
//! The free-model path must be unusable without an active, trusted, correctly
//! bound Halcyon mode, and usable with one. The server is a loopback stub, so
//! these tests exercise the real CLI process, the real gate, and the real
//! provider without a model or network.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use zero_halcyon::keys::{sign_mode, Actor, KeyPair};
use zero_halcyon::{ModeDocument, PinSet, MODE_DOCUMENT_VERSION};

const PROJECT: &str = "prj_cli_test";

struct Fixture {
    dir: tempfile::TempDir,
    pins_path: PathBuf,
}

impl Fixture {
    fn new(signed: bool, project: &str) -> Self {
        // B-21: the workspace must live inside the home boundary the Halcyon
        // mode discovery enforces. On Linux CI the system temp dir is /tmp,
        // outside $HOME, so the temp workspace goes under the home directory
        // (the mode document pins the path; nothing outside it is touched).
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = tempfile::Builder::new()
            .prefix("zero-cli-mode-")
            .tempdir_in(home)
            .unwrap();
        let keypair = KeyPair::keygen(Actor::User).unwrap();
        let pins = PinSet::new(vec![keypair.pinned_key()]).unwrap();
        let pins_path = dir.path().join("pins.json");
        std::fs::write(&pins_path, serde_json::to_vec(&pins).unwrap()).unwrap();
        if signed {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            let document = ModeDocument {
                version: MODE_DOCUMENT_VERSION,
                project_id: project.to_string(),
                issued_ms: now - 1_000,
                expires_ms: now + 600_000,
                flags: BTreeMap::from([("halcyon.mode".to_string(), true)]),
                nonce: "cli-test".to_string(),
                key_id: String::new(),
                signature: None,
            };
            let signed = sign_mode(Actor::User, &keypair, &document).unwrap();
            std::fs::write(
                dir.path().join(".halcyon-mode"),
                serde_json::to_vec(&signed.document).unwrap(),
            )
            .unwrap();
        }
        Self { dir, pins_path }
    }

    fn workspace(&self) -> &Path {
        self.dir.path()
    }

    fn base_args(&self, url: Option<&str>) -> Vec<String> {
        let mut args = vec![
            "doctor".to_string(),
            "--opencode-serve".to_string(),
            "--workspace".to_string(),
            self.workspace().display().to_string(),
            "--project-id".to_string(),
            PROJECT.to_string(),
            "--pins".to_string(),
            self.pins_path.display().to_string(),
            "--json".to_string(),
        ];
        if let Some(url) = url {
            args.insert(2, url.to_string());
        }
        args
    }
}

struct Stub {
    addr: String,
    requests: Arc<AtomicUsize>,
}

impl Stub {
    fn start(responses: Vec<(u16, String)>, count: usize) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&requests);
        std::thread::spawn(move || {
            for _ in 0..count {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    return;
                }
                let mut length = 0usize;
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).is_err() || header.trim().is_empty() {
                        break;
                    }
                    let lower = header.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; length];
                let _ = reader.read_exact(&mut body);
                let index = counter.fetch_add(1, Ordering::SeqCst);
                let (status, payload) = responses
                    .get(index)
                    .cloned()
                    .unwrap_or((500, "{}".to_string()));
                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        Self { addr, requests }
    }
}

fn run(args: &[String], env: &[(&str, &str)]) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zero"));
    command.args(args);
    // A stray password or project variable from the host must not change a test.
    command.env_remove("OPENCODE_SERVER_PASSWORD");
    command.env_remove("ZERO_HALCYON_PROJECT_ID");
    for (key, value) in env {
        command.env(key, value);
    }
    let output = command.output().expect("run zero");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

#[test]
fn a_missing_mode_refuses_before_any_request() {
    let fixture = Fixture::new(false, PROJECT);
    // A server that would fail the test if it were contacted.
    let stub = Stub::start(vec![], 0);
    let args = fixture.base_args(Some(&stub.addr));
    let (ok, stdout, stderr) = run(&args, &[]);
    assert!(!ok, "stdout={stdout} stderr={stderr}");
    assert!(stderr.contains("Halcyon mode is not active"), "{stderr}");
    assert!(stdout.trim().is_empty(), "no success output: {stdout}");
    assert_eq!(stub.requests.load(Ordering::SeqCst), 0);
}

#[test]
fn a_signed_mode_in_an_untrusted_workspace_is_inert() {
    let fixture = Fixture::new(true, PROJECT);
    let stub = Stub::start(vec![], 0);
    // No --trust-workspace: a correctly signed document is still not enough,
    // because the workspace trust decision (HAL-12) has not been made.
    let args = fixture.base_args(Some(&stub.addr));
    let (ok, _, stderr) = run(&args, &[]);
    assert!(!ok, "{stderr}");
    assert!(stderr.contains("not active"), "{stderr}");
    assert_eq!(stub.requests.load(Ordering::SeqCst), 0);
}

#[test]
fn a_missing_pin_file_is_reported_with_guidance() {
    let fixture = Fixture::new(true, PROJECT);
    let mut args = fixture.base_args(None);
    let pins_position = args.iter().position(|arg| arg == "--pins").unwrap() + 1;
    args[pins_position] = fixture.workspace().join("missing.json").display().to_string();
    let (ok, _, stderr) = run(&args, &[]);
    assert!(!ok);
    assert!(stderr.contains("pin"), "{stderr}");
}

#[test]
fn an_active_mode_lists_only_free_models_offered_by_the_server() {
    let fixture = Fixture::new(true, PROJECT);
    let info = serde_json::json!({"version": "9.9.9", "pid": 7}).to_string();
    let models = serde_json::json!({
        "location": {},
        "data": [
            {"id": "big-pickle", "providerID": "opencode"},
            {"id": "iceman-free", "providerID": "opencode"},
            {"id": "claude-sonnet-4", "providerID": "anthropic"}
        ]
    })
    .to_string();
    let stub = Stub::start(vec![(200, info), (200, models)], 2);
    let mut args = fixture.base_args(Some(&stub.addr));
    args.push("--trust-workspace".to_string());
    let (ok, stdout, stderr) = run(&args, &[]);
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("json output");
    assert_eq!(value["mode"], "active");
    assert_eq!(value["server_version"], "9.9.9");
    assert_eq!(value["free_models"], serde_json::json!(["big-pickle", "iceman-free"]));
    assert_eq!(value["project_id"], PROJECT);
    assert!(!stdout.contains("claude-sonnet-4"));
}

#[test]
fn an_active_mode_runs_one_gated_free_model_turn() {
    let fixture = Fixture::new(true, PROJECT);
    let session = serde_json::json!({"data": {"id": "ses_cli"}}).to_string();
    let assistant = serde_json::json!({
        "data": [{
            "type": "assistant",
            "finish": "stop",
            "time": {"created": 1, "completed": 2},
            "content": [{"type": "text", "text": "free-model answer"}],
            "tokens": {"input": 3, "output": 4, "reasoning": 0, "cache": {"read": 0, "write": 0}},
            "cost": 0.0
        }],
        "cursor": {}
    })
    .to_string();
    let stub = Stub::start(
        vec![
            (200, session),
            (200, "{}".to_string()),
            (200, "{}".to_string()),
            (200, assistant),
            (200, "{}".to_string()),
        ],
        5,
    );
    let mut args = fixture.base_args(Some(&stub.addr));
    args.push("--trust-workspace".to_string());
    args.push("--model".to_string());
    args.push("big-pickle".to_string());
    args.push("--prompt".to_string());
    args.push("say hi".to_string());
    let (ok, stdout, stderr) = run(&args, &[]);
    assert!(ok, "stdout={stdout} stderr={stderr}");
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("json output");
    assert_eq!(value["text"], "free-model answer");
    assert_eq!(value["model"], "big-pickle");
    assert_eq!(value["usage"]["cost_micros"], 0);
    assert_eq!(stub.requests.load(Ordering::SeqCst), 5);
}

#[test]
fn a_paid_model_is_refused_even_with_an_active_mode() {
    let fixture = Fixture::new(true, PROJECT);
    let stub = Stub::start(vec![], 0);
    let mut args = fixture.base_args(Some(&stub.addr));
    args.push("--trust-workspace".to_string());
    args.push("--model".to_string());
    args.push("claude-sonnet-4".to_string());
    let (ok, _, stderr) = run(&args, &[]);
    assert!(!ok);
    assert!(stderr.contains("free"), "{stderr}");
    assert_eq!(stub.requests.load(Ordering::SeqCst), 0);
}
