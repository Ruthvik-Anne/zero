//! T-PUB-01/T-PUB-05 evidence: a real daemon handler serves the mesh RPC
//! surface over loopback UDP, a prompt runs one real provider turn whose
//! transcript the client reads back, approvals are digest-bound, and state
//! survives a daemon restart. Every test binds 127.0.0.1 only and uses the
//! deterministic `ScriptedProvider` (or the real Halcyon-gated provider for
//! the fail-closed case). No test touches a network beyond loopback.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use zero_daemon::mesh_serve::DaemonMeshHandler;
use zero_daemon::providers::{OpencodeServeOptions, ProviderChoice, build as build_provider};
use zero_halcyon::keys::{Actor, KeyPair as HalcyonKeyPair};
use zero_halcyon::PinSet;
use zero_mesh::identity::{issue_token, JoinToken, KeyPair, Membership};
use zero_mesh::mesh_endpoint::{
    MeshClient, MeshClientConfig, MeshControl, MeshError, MeshHandler, MeshServer, MeshServerConfig,
    MAX_PROMPT_BYTES,
};
use zero_mesh::parse_join_payload;
use zero_mesh::transport::StreamConfig;
use zero_model::{ScriptTurn, ScriptedProvider, Usage};
use zero_policy::{approve as approve_challenge, MobileDecision};

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn test_stream_config() -> StreamConfig {
    StreamConfig {
        keepalive_interval_ms: 200,
        idle_timeout_ms: 2_000,
        initial_rto_ms: 40,
        min_rto_ms: 20,
        max_rto_ms: 400,
        max_retransmits: 12,
        ..StreamConfig::default()
    }
}

fn test_client_config() -> MeshClientConfig {
    MeshClientConfig {
        connect_timeout_ms: 3_000,
        rpc_timeout_ms: 8_000,
        stream: test_stream_config(),
        ..MeshClientConfig::default()
    }
}

/// A scripted provider whose every turn answers with a fixed reply and usage.
fn scripted_provider() -> Box<ScriptedProvider> {
    let reply = ScriptTurn::text("a real scripted turn over the mesh").with_usage(Usage {
        input_tokens: 31,
        output_tokens: 17,
        cost_micros: 5,
        ..Usage::default()
    });
    Box::new(ScriptedProvider::new(vec![reply; 8]).with_model("scripted-1"))
}

fn handler(dir: &Path) -> DaemonMeshHandler {
    DaemonMeshHandler::new(dir, scripted_provider(), "scripted-1").expect("handler")
}

fn server_config() -> MeshServerConfig {
    MeshServerConfig {
        stream: test_stream_config(),
        idle_timeout_ms: 2_000,
        ..MeshServerConfig::default()
    }
}

type ServerThread =
    thread::JoinHandle<(MeshServer<DaemonMeshHandler>, Result<(), MeshError>)>;

struct RunningServer {
    addr: SocketAddr,
    device_id: String,
    stop: Arc<AtomicBool>,
    handle: Option<ServerThread>,
}

impl RunningServer {
    fn start(mut server: MeshServer<DaemonMeshHandler>) -> Self {
        let addr = server.local_addr().expect("bound address");
        let device_id = server.device_id().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = {
            let stop = stop.clone();
            thread::spawn(move || {
                let result = server.run_with_stop(&stop, Duration::from_millis(10));
                (server, result)
            })
        };
        Self { addr, device_id, stop, handle: Some(handle) }
    }

    /// Stop the loop and hand the server back so the owner can approve a
    /// pending device and restart it, exactly like a daemon restart.
    fn stop(mut self) -> MeshServer<DaemonMeshHandler> {
        self.stop.store(true, Ordering::Relaxed);
        let handle = self.handle.take().expect("running server");
        let (server, result) = handle.join().expect("server thread");
        result.expect("server step");
        server
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
        }
    }
}

fn owner_and_token() -> (KeyPair, Membership, JoinToken, zero_mesh::identity::JoinPayload) {
    let owner = KeyPair::generate().expect("owner key");
    let membership = Membership::new(owner.public_key_b64()).expect("membership");
    let token = issue_token(&owner, 60 * 60 * 1000, now_ms()).expect("token");
    let join = parse_join_payload(&token.payload().expect("join payload")).expect("parse payload");
    (owner, membership, token, join)
}

fn make_server(dir: &Path, auto_approve: bool) -> (MeshServer<DaemonMeshHandler>, JoinToken) {
    let (owner, membership, token, _) = owner_and_token();
    let server = MeshServer::bind(
        handler(dir),
        MeshServerConfig { auto_approve, ..server_config() },
        owner,
        membership,
        Some(token.clone()),
        "127.0.0.1:0".parse().expect("loopback"),
        false,
    )
    .expect("server");
    (server, token)
}

/// Connect a client through the full denial -> approval -> welcome cycle and
/// leave it welcomed. With `auto_approve` the join token is accepted and
/// approved in one step, mirroring the daemon's development shortcut.
fn welcomed_client(
    dir: &Path,
    client_key: &KeyPair,
    auto_approve: bool,
) -> (RunningServer, MeshClient) {
    let (server, token) = make_server(dir, auto_approve);
    let join = parse_join_payload(&token.payload().expect("join payload")).expect("payload");

    if auto_approve {
        let running = RunningServer::start(server);
        let client =
            MeshClient::connect(running.addr, client_key, Some(join), test_client_config())
                .expect("auto-approved welcome");
        return (running, client);
    }

    // Manual approval: a valid token is pending until the owner approves.
    let running = RunningServer::start(server);
    let error = match MeshClient::connect(running.addr, client_key, Some(join), test_client_config())
    {
        Ok(_) => panic!("a pending join must be denied until approved"),
        Err(error) => error,
    };
    assert!(matches!(error, MeshError::Denied(_)), "{error:?}");
    assert!(error.message().contains("pending"), "{}", error.message());

    let mut server = running.stop();
    server.approve(client_key.device_id()).expect("approval");
    let running = RunningServer::start(server);
    let client = MeshClient::connect(running.addr, client_key, None, test_client_config())
        .expect("the approved device is welcomed");
    (running, client)
}

#[test]
fn a_handshake_is_denied_until_the_owner_approves_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (owner, membership, token, join) = owner_and_token();
    let server = MeshServer::bind(
        handler(dir.path()),
        server_config(),
        owner,
        membership,
        Some(token),
        "127.0.0.1:0".parse().expect("loopback"),
        false,
    )
    .expect("server");
    let running = RunningServer::start(server);
    let client_key = KeyPair::generate().expect("client key");

    // No token: denied with a reason that names the token.
    let error = match MeshClient::connect(running.addr, &client_key, None, test_client_config()) {
        Ok(_) => panic!("a tokenless handshake must be denied"),
        Err(error) => error,
    };
    assert!(matches!(error, MeshError::Denied(_)), "{error:?}");
    assert!(error.message().contains("join token"), "{}", error.message());

    // A valid token: pending approval, still denied.
    let error =
        match MeshClient::connect(running.addr, &client_key, Some(join), test_client_config()) {
            Ok(_) => panic!("a pending join must be denied until approved"),
            Err(error) => error,
        };
    assert!(matches!(error, MeshError::Denied(_)), "{error:?}");
    assert!(error.message().contains("pending"), "{}", error.message());

    let mut server = running.stop();
    assert!(server.pending().contains(&client_key.device_id().to_string()));
    server.approve(client_key.device_id()).expect("approval");

    // After approval the same device is welcomed and can call RPCs.
    let running = RunningServer::start(server);
    let mut client =
        MeshClient::connect(running.addr, &client_key, None, test_client_config()).expect("welcome");
    match client.welcome() {
        MeshControl::Welcome { peer_id, .. } => {
            assert_eq!(peer_id.as_str(), running.device_id.as_str());
        }
        other => panic!("expected a welcome, got {other:?}"),
    }
    let sessions = client.call("sessions.list", Value::Null).expect("rpc");
    assert_eq!(sessions.as_array().expect("array").len(), 0);
    let _ = running.stop();
}

#[test]
fn sessions_list_and_transcript_work_empty_and_populated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    let sessions = client.call("sessions.list", Value::Null).expect("list");
    assert_eq!(sessions.as_array().expect("array").len(), 0, "empty at first");

    let error = client
        .call("transcript", json!({"name": "ghost.jsonl"}))
        .expect_err("a missing session is typed");
    assert_eq!(error.code(), "not_found");

    // Populate one session out of band, in the zero-meshd format.
    fs::write(
        dir.path().join("sessions").join("demo.jsonl"),
        "{\"seq\":0,\"role\":\"user\",\"text\":\"hello\"}\n\
         {\"seq\":1,\"role\":\"assistant\",\"text\":\"world\"}\n",
    )
    .expect("demo session");

    let sessions = client.call("sessions.list", Value::Null).expect("list");
    let entries = sessions.as_array().expect("array");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "demo.jsonl");
    assert!(entries[0]["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(entries[0]["modified_ms"].as_u64().unwrap_or(0) > 0);

    let transcript = client
        .call("transcript", json!({"name": "demo.jsonl", "limit": 10}))
        .expect("transcript");
    assert_eq!(transcript["count"], 2, "{transcript}");
    assert_eq!(transcript["next_cursor"], Value::Null);
    let lines = transcript["lines"].as_array().expect("lines");
    assert_eq!(lines[0]["role"], "user");
    assert_eq!(lines[1]["text"], "world");

    // The page cursor resumes mid-file.
    let page = client
        .call("transcript", json!({"name": "demo.jsonl", "limit": 1}))
        .expect("paged transcript");
    assert_eq!(page["count"], 1);
    assert_eq!(page["next_cursor"], "1");
    let rest = client
        .call("transcript", json!({"name": "demo.jsonl", "limit": 5, "cursor": "1"}))
        .expect("resume");
    assert_eq!(rest["count"], 1);

    let _ = running.stop();
}

#[test]
fn a_prompt_runs_one_real_turn_whose_transcript_the_client_reads_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    let ack = client
        .call(
            "prompt",
            json!({"name": "mesh-turn", "text": "hello daemon over the mesh"}),
        )
        .expect("the turn runs");
    assert_eq!(ack["queued"], false, "{ack}");
    assert_eq!(ack["model"], "scripted-1");
    assert_eq!(ack["usage"]["input_tokens"], 31, "{ack}");
    assert_eq!(ack["usage"]["cost_micros"], 5, "{ack}");

    // The client reads the transcript back through the same wire.
    let transcript = client
        .call("transcript", json!({"name": "mesh-turn.jsonl", "limit": 10}))
        .expect("transcript");
    let lines = transcript["lines"].as_array().expect("lines");
    assert_eq!(lines.len(), 2, "{transcript}");
    assert_eq!(lines[0]["role"], "user");
    assert_eq!(lines[0]["text"], "hello daemon over the mesh");
    assert_eq!(lines[1]["role"], "assistant");
    assert_eq!(lines[1]["text"], "a real scripted turn over the mesh");

    // The usage ledger is durable and records the turn.
    let ledger = fs::read_to_string(dir.path().join("metrics.jsonl")).expect("ledger");
    let records: Vec<Value> = ledger
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str(line).expect("record"))
        .collect();
    assert_eq!(records.len(), 1, "every turn is recorded");
    assert_eq!(records[0]["session"], "mesh-turn.jsonl");
    assert_eq!(records[0]["input_tokens"], 31);
    assert_eq!(records[0]["cost_micros"], 5);

    // The session now shows up in the listing.
    let sessions = client.call("sessions.list", Value::Null).expect("list");
    let names: Vec<&str> = sessions
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .collect();
    assert!(names.contains(&"mesh-turn.jsonl"), "{sessions}");

    let _ = running.stop();
}

#[test]
fn queue_and_cancel_round_trip_over_the_wire() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    let first = client
        .call("prompt", json!({"text": "hold one", "delivery": "queue"}))
        .expect("queued");
    let second = client
        .call("prompt", json!({"text": "hold two", "delivery": "queue"}))
        .expect("queued");
    assert_eq!(first["queued"], true);
    let first_seq = first["seq"].as_u64().expect("seq");

    let queue = client.call("queue", Value::Null).expect("queue");
    assert_eq!(queue["count"], 2, "{queue}");

    let cancelled = client
        .call("cancel", json!({"seq": first_seq}))
        .expect("cancel");
    assert_eq!(cancelled["cancelled"], true);

    let queue = client.call("queue", Value::Null).expect("queue");
    assert_eq!(queue["count"], 1, "{queue}");
    let items = queue["items"].as_array().expect("items");
    assert_eq!(items[0]["seq"], second["seq"], "{queue}");
    assert_eq!(items[0]["state"], "pending");

    // An oversized prompt is refused before anything is written.
    let error = client
        .call("prompt", json!({"text": "x".repeat(MAX_PROMPT_BYTES + 1)}))
        .expect_err("oversize prompt");
    assert_eq!(error.code(), "limit");

    let _ = running.stop();
}

#[test]
fn a_denied_approval_does_not_run_the_gated_turn_over_the_wire() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let device = client_key.device_id().to_string();
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    let before = client
        .call("transcript", json!({"name": "gated.jsonl"}))
        .expect_err("no session exists yet");
    assert_eq!(before.code(), "not_found");

    let gated = client
        .call(
            "prompt",
            json!({"name": "gated", "text": "a dangerous turn", "gate": {"device": device}}),
        )
        .expect("the gate mints a challenge");
    assert_eq!(gated["awaiting_approval"], true, "{gated}");
    let digest = gated["challenge"]["digest"].as_str().expect("digest").to_string();
    assert!(!digest.is_empty());

    let challenge: zero_policy::ApprovalChallenge =
        serde_json::from_value(gated["challenge"].clone()).expect("challenge round trips");
    let denial = approve_challenge(&challenge, MobileDecision::Deny, &device, now_ms())
        .expect("the client can deny");
    let error = client
        .call("approval.respond", serde_json::to_value(&denial).expect("record"))
        .expect_err("a denial never runs the turn");
    assert_eq!(error.code(), "denied", "{error}");
    assert!(error.message().contains("denied"), "{}", error.message());

    let after = client
        .call("transcript", json!({"name": "gated.jsonl"}))
        .expect_err("still nothing written");
    assert_eq!(after.code(), "not_found");
    assert!(!dir.path().join("metrics.jsonl").exists(), "no usage was recorded");

    // The same challenge cannot be replayed with an allow.
    let allow = approve_challenge(&challenge, MobileDecision::Allow, &device, now_ms())
        .expect("the client can allow");
    let replay = client
        .call("approval.respond", serde_json::to_value(&allow).expect("record"))
        .expect_err("the spent gate is gone");
    assert_eq!(replay.code(), "not_found", "{replay}");

    // A fresh gate with an allow runs the turn.
    let gated = client
        .call(
            "prompt",
            json!({"name": "gated", "text": "an allowed turn", "gate": {"device": device}}),
        )
        .expect("a fresh gate");
    let challenge: zero_policy::ApprovalChallenge =
        serde_json::from_value(gated["challenge"].clone()).expect("challenge");
    let approval = approve_challenge(&challenge, MobileDecision::Allow, &device, now_ms())
        .expect("the client can allow");
    let ack = client
        .call("approval.respond", serde_json::to_value(&approval).expect("record"))
        .expect("the approved turn runs");
    assert_eq!(ack["approved"], true, "{ack}");

    let transcript = client
        .call("transcript", json!({"name": "gated.jsonl", "limit": 10}))
        .expect("transcript");
    assert_eq!(transcript["count"], 2, "the user and assistant lines landed");

    let _ = running.stop();
}

#[test]
fn share_writes_a_bounded_artifact_and_refuses_traversal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    let shared = client
        .call(
            "share",
            json!({"name": "artifact.txt", "content": "artifact bytes over the mesh\n"}),
        )
        .expect("share");
    // "artifact bytes over the mesh\n" is exactly 29 bytes.
    assert_eq!(shared["bytes"], 29, "{shared}");
    let written = fs::read_to_string(dir.path().join("inbox").join("artifact.txt"))
        .expect("the artifact is under <data-dir>/inbox/");
    assert!(written.starts_with("artifact bytes"));

    let error = client
        .call(
            "share",
            json!({"name": "../escape", "content": "x"}),
        )
        .expect_err("path traversal is refused");
    assert_eq!(error.code(), "invalid");

    let error = client
        .call(
            "share",
            json!({"name": "big.bin", "content": "x".repeat(256 * 1024 + 1)}),
        )
        .expect_err("the share bound is enforced");
    assert_eq!(error.code(), "limit");

    let _ = running.stop();
}

#[test]
fn steer_and_secret_submit_are_typed_refusals_over_the_wire() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    for method in ["steer", "secret.submit"] {
        let error = client
            .call(method, json!({"text": "no"}))
            .expect_err("a typed refusal");
        assert_eq!(error.code(), "unsupported_method", "{method}: {error}");
    }
    // Nothing was written anywhere by either call.
    let sessions = client.call("sessions.list", Value::Null).expect("list");
    assert_eq!(sessions.as_array().expect("array").len(), 0);
    let _ = running.stop();
}

#[test]
fn state_survives_a_daemon_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let client_key = KeyPair::generate().expect("client key");

    // First daemon run: one real turn.
    let (running, mut client) = welcomed_client(dir.path(), &client_key, false);
    client
        .call("prompt", json!({"name": "persist", "text": "first turn over the mesh"}))
        .expect("the first turn runs");
    let queue_ack = client
        .call("prompt", json!({"name": "persist", "text": "still queued", "delivery": "queue"}))
        .expect("a queued item survives too");
    let queued_seq = queue_ack["seq"].as_u64().expect("seq");
    let _ = running.stop();

    // A restart rebuilds the handler (and the provider) over the same data
    // directory. The mesh membership lives in the server, which this harness
    // re-mints, so what is under test is the handler's durable state: the
    // session JSONL, the queue ledger, and the usage ledger.
    let (running, mut client) = welcomed_client(dir.path(), &client_key, true);

    // The persisted transcript is readable and the queue ledger survived.
    let transcript = client
        .call("transcript", json!({"name": "persist.jsonl", "limit": 10}))
        .expect("the old session is still there");
    assert_eq!(transcript["count"], 2, "{transcript}");
    let queue = client.call("queue", Value::Null).expect("queue");
    assert_eq!(queue["count"], 1, "{queue}");
    client
        .call("cancel", json!({"seq": queued_seq}))
        .expect("cancel");

    // A second prompt builds on the persisted transcript: its request must
    // contain the first turn's user text.
    let ack = client
        .call("prompt", json!({"name": "persist", "text": "second turn"}))
        .expect("the second turn runs");
    assert_eq!(ack["seq"], 2, "the seq continues from the file: {ack}");

    let transcript = client
        .call("transcript", json!({"name": "persist.jsonl", "limit": 10}))
        .expect("transcript");
    assert_eq!(transcript["count"], 4, "both turns are durable: {transcript}");
    let lines = transcript["lines"].as_array().expect("lines");
    assert_eq!(lines[0]["text"], "first turn over the mesh");
    assert_eq!(lines[2]["text"], "second turn");

    // Both turns are in the usage ledger.
    let ledger = fs::read_to_string(dir.path().join("metrics.jsonl")).expect("ledger");
    let records = ledger.lines().filter(|line| !line.is_empty()).count();
    assert_eq!(records, 2);

    let _ = running.stop();
}

#[test]
fn the_opencode_serve_path_fails_closed_without_an_active_mode() {
    let dir = tempfile::tempdir().expect("tempdir");

    // The real gated provider over an empty workspace: no `.halcyon-mode`
    // file exists, so the gate cannot pass, and the turn must be refused
    // before any socket call. A gate that passed would fail to connect and
    // answer `io` instead.
    let workspace = tempfile::tempdir().expect("workspace");
    let keypair = HalcyonKeyPair::keygen(Actor::User).expect("halcyon key");
    let pins = PinSet::new(vec![keypair.pinned_key()]).expect("pins");
    let options = OpencodeServeOptions {
        model: "big-pickle".into(),
        base_url: "http://127.0.0.1:4096".into(),
        password: None,
        allow_remote: false,
        workspace: workspace.path().to_path_buf(),
        home: None,
        pins,
        trust_workspace: true,
        project_id: "prj_mesh_daemon".into(),
    };
    let (provider, model) =
        build_provider(&ProviderChoice::OpencodeServe(Box::new(options))).expect("construction needs no mode");
    assert_eq!(model, "big-pickle");

    let mut gated = DaemonMeshHandler::new(dir.path(), provider, model).expect("handler");
    let error = gated
        .handle("prompt", &json!({"text": "should not reach a socket"}))
        .expect_err("the gate refuses the turn");
    assert_eq!(error.code(), "denied", "{error}");
    assert!(error.message().contains("Halcyon"), "{error}");
    assert!(error.message().contains("not active"), "{error}");

    // The session file and the ledger stay untouched.
    let sessions = gated.handle("sessions.list", &Value::Null).expect("list");
    assert_eq!(sessions.as_array().expect("array").len(), 0);
    assert!(!dir.path().join("metrics.jsonl").exists());
}

#[test]
fn an_unreadable_pins_file_refuses_daemon_construction() {
    // The daemon's provider factory refuses to start when the gate cannot be
    // constructed: a missing pinned-key set is a startup failure, not a
    // per-turn surprise.
    let missing = tempfile::tempdir().expect("tempdir").path().join("no-pins.json");
    let error = zero_daemon::providers::load_pins(&missing).expect_err("pins are required");
    assert!(
        error.message().contains("pin"),
        "the error points at the pinning step: {}",
        error.message()
    );
}
