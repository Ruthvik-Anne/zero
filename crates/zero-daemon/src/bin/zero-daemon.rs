//! `zero-daemon` — the real daemon behind the mesh RPC contract (T-PUB-01).
//!
//! It serves the ZMST handshake and the JSON RPC surface from
//! [`zero_mesh::mesh_endpoint`] with [`zero_daemon::mesh_serve::DaemonMeshHandler`]:
//! sessions under `<data-dir>/sessions/`, one real provider turn per `prompt`
//! (`--provider scripted` or the Halcyon-gated `opencode-serve` free models),
//! a durable queue, digest-bound approvals, share artifacts under
//! `<data-dir>/inbox/`, and a usage ledger in `<data-dir>/metrics.jsonl`.
//!
//! The default bind is loopback; `--lan` is the explicit opt-in for LAN
//! pairing, exactly like `zero-meshd`. The daemon writes a heartbeat to
//! `<data-dir>/daemon.json` every second and exits when
//! `<data-dir>/daemon.stop` appears, which is what `zero service status` and
//! `zero service stop` read. `--self-test` runs the whole loopback flow and
//! prints it as evidence.
//!
//! Limitations, stated in `docs/daemon.md`: one synchronous turn blocks the
//! server loop (no background worker yet), `steer` and `secret.submit` are
//! typed refusals, and the transport stays plaintext UDP until mesh crypto.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use zero_daemon::mesh_serve::DaemonMeshHandler;
use zero_daemon::providers::{self, ProviderChoice};
use zero_mesh::identity::{issue_token, JoinToken, KeyPair, Membership};
use zero_mesh::mesh_endpoint::{
    MeshClient, MeshClientConfig, MeshError, MeshServer, MeshServerConfig, MESH_PROTOCOL,
};
use zero_mesh::transport::StreamConfig;
use zero_mesh::{parse_join_payload, JoinPayload};
use zero_policy::{approve as approve_challenge, MobileDecision};
use zero_types::paths::{self, PathKind};
use zero_model::{ScriptTurn, ScriptedProvider, Usage};

#[derive(Debug, Clone)]
struct Args {
    bind: String,
    port: u16,
    data_dir: PathBuf,
    owner_key: Option<PathBuf>,
    token: Option<PathBuf>,
    lan: bool,
    auto_approve: bool,
    provider: String,
    model: Option<String>,
    workspace: Option<PathBuf>,
    project_id: Option<String>,
    pins: Option<PathBuf>,
    trust_workspace: bool,
    allow_remote: bool,
    self_test: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 0,
            data_dir: PathBuf::from(".zero-daemon"),
            owner_key: None,
            token: None,
            lan: false,
            auto_approve: false,
            provider: "scripted".into(),
            model: None,
            workspace: None,
            project_id: None,
            pins: None,
            trust_workspace: false,
            allow_remote: false,
            self_test: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct OwnerFile {
    seed_b64: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Heartbeat {
    pid: u32,
    port: u16,
    bind: String,
    provider: String,
    model: String,
    state: String,
    ts_ms: u64,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zero-daemon: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    if args.self_test {
        return self_test(&args);
    }
    serve(&args)
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args::default();
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--bind" => args.bind = next_value(&mut iter, "--bind")?,
            "--port" => {
                args.port = next_value(&mut iter, "--port")?
                    .parse()
                    .map_err(|error| format!("--port: {error}"))?;
            }
            "--data-dir" => args.data_dir = PathBuf::from(next_value(&mut iter, "--data-dir")?),
            "--owner-key" => {
                args.owner_key = Some(PathBuf::from(next_value(&mut iter, "--owner-key")?))
            }
            "--token" => args.token = Some(PathBuf::from(next_value(&mut iter, "--token")?)),
            "--lan" => args.lan = true,
            "--auto-approve" => args.auto_approve = true,
            "--provider" => args.provider = next_value(&mut iter, "--provider")?,
            "--model" => args.model = Some(next_value(&mut iter, "--model")?),
            "--workspace" => {
                args.workspace = Some(PathBuf::from(next_value(&mut iter, "--workspace")?))
            }
            "--project-id" => args.project_id = Some(next_value(&mut iter, "--project-id")?),
            "--pins" => args.pins = Some(PathBuf::from(next_value(&mut iter, "--pins")?),
            ),
            "--trust-workspace" => args.trust_workspace = true,
            "--allow-remote" => args.allow_remote = true,
            "--self-test" => args.self_test = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`; try --help")),
        }
    }
    if args.provider != "scripted" && args.provider != "opencode-serve" {
        return Err(format!(
            "unknown provider `{}`; expected `scripted` or `opencode-serve`",
            args.provider
        ));
    }
    Ok(args)
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next().ok_or_else(|| format!("{flag} needs a value"))
}

fn print_help() {
    println!(
        "zero-daemon — the Zero mesh daemon\n\
         \n\
         --data-dir <path>        state, sessions, queue, inbox, and ledger directory\n\
         --bind <ip>              bind address (default 127.0.0.1; loopback only)\n\
         --port <u16>             UDP port (default 0 = OS assigned)\n\
         --owner-key <path>       owner key JSON (created if absent)\n\
         --token <path>           signed join-token JSON (created if absent/expired)\n\
         --lan                    allow a non-loopback bind (LAN pairing opt-in)\n\
         --provider <name>        scripted (default) or opencode-serve\n\
         --model <id>             model id for the configured provider\n\
         --workspace <path>       Halcyon mode workspace (opencode-serve; default cwd)\n\
         --project-id <id>        project identity for the mode document (opencode-serve)\n\
         --pins <path>            pinned Halcyon keys (opencode-serve)\n\
         --trust-workspace        trust exactly the workspace for mode discovery\n\
         --allow-remote           allow a non-loopback opencode serve (trusted networks)\n\
         --auto-approve           approve a valid pending join automatically (dev only)\n\
         --self-test              run a loopback end-to-end smoke test and exit"
    );
}

fn owner_key_path(args: &Args) -> PathBuf {
    args.owner_key
        .clone()
        .unwrap_or_else(|| args.data_dir.join("owner-key.json"))
}

fn token_path(args: &Args) -> PathBuf {
    args.token
        .clone()
        .unwrap_or_else(|| args.data_dir.join("join-token.json"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn load_or_create_owner(path: &Path) -> Result<KeyPair, String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let file: OwnerFile = serde_json::from_str(&text)
            .map_err(|error| format!("{}: invalid owner key JSON: {error}", path.display()))?;
        let seed = B64
            .decode(file.seed_b64.trim())
            .map_err(|error| format!("{}: invalid base64 seed: {error}", path.display()))?;
        let seed: [u8; 32] = seed
            .as_slice()
            .try_into()
            .map_err(|_| format!("{}: seed must be 32 bytes", path.display()))?;
        return Ok(KeyPair::from_seed(&seed));
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|error| format!("cannot read random bytes: {error}"))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let file = OwnerFile { seed_b64: B64.encode(seed) };
    let text = serde_json::to_string_pretty(&file).map_err(|error| error.to_string())?;
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(KeyPair::from_seed(&seed))
}

fn load_or_create_token(path: &Path, owner: &KeyPair, now: i64) -> Result<JoinToken, String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if let Ok(token) = serde_json::from_str::<JoinToken>(&text) {
            if now <= token.expires_ms && token.used < token.max_uses {
                return Ok(token);
            }
        }
    }
    let token = issue_token(owner, 60 * 60 * 1000, now)
        .map_err(|error| format!("cannot mint a join token: {}", error.message()))?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(&token).map_err(|error| error.to_string())?;
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(token)
}

fn load_or_create_membership(path: &Path, owner: &KeyPair) -> Result<Membership, String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        let membership: Membership = serde_json::from_str(&text)
            .map_err(|error| format!("{}: invalid membership JSON: {error}", path.display()))?;
        if membership.owner_public_key_b64 != owner.public_key_b64() {
            return Err(format!(
                "{} belongs to a different owner key; restore the matching owner key or remove it",
                path.display()
            ));
        }
        return Ok(membership);
    }
    let membership = Membership::new(owner.public_key_b64())
        .map_err(|error| format!("cannot create membership: {}", error.message()))?;
    save_membership(path, &membership)?;
    Ok(membership)
}

fn save_membership(path: &Path, membership: &Membership) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| format!("{}: {error}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(membership).map_err(|error| error.to_string())?;
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(())
}

fn bind_addr(args: &Args) -> Result<SocketAddr, String> {
    format!("{}:{}", args.bind, args.port)
        .parse()
        .map_err(|error| format!("invalid bind address: {error}"))
}

/// Build the configured provider. The opencode-serve path refuses to start
/// when the gate cannot be constructed (pinned keys, project identity, or a
/// non-free model), so a misconfigured daemon never answers a prompt with a
/// half-built provider.
fn build_provider(args: &Args) -> Result<(Box<dyn zero_model::Provider + Send>, String), String> {
    match args.provider.as_str() {
        "scripted" => {
            let model = args.model.clone().unwrap_or_else(|| "scripted-1".to_string());
            let choice = ProviderChoice::Scripted { model };
            providers::build(&choice).map_err(|error| error.message().to_string())
        }
        "opencode-serve" => {
            let workspace = match args.workspace.clone() {
                Some(workspace) => workspace,
                None => std::env::current_dir()
                    .map_err(|error| format!("cannot read the working directory: {error}"))?,
            };
            let pins_path = args.pins.clone().unwrap_or_else(|| {
                paths::current(PathKind::Config).join("halcyon-pins.json")
            });
            let pins = providers::load_pins(&pins_path).map_err(|error| error.message().to_string())?;
            let project_id = args
                .project_id
                .clone()
                .or_else(|| std::env::var(providers::HALCYON_PROJECT_ENV).ok());
            let options = providers::OpencodeServeOptions::from_flags(
                args.model.clone(),
                workspace,
                home_dir(),
                pins,
                args.trust_workspace,
                project_id,
                args.allow_remote,
            )
            .map_err(|error| error.message().to_string())?;
            providers::build(&ProviderChoice::OpencodeServe(Box::new(options)))
                .map_err(|error| error.message().to_string())
        }
        other => Err(format!(
            "unknown provider `{other}`; expected `scripted` or `opencode-serve`"
        )),
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn print_pairing(
    addr: SocketAddr,
    device_id: &str,
    public_key_b64: &str,
    token: &JoinToken,
    provider: &str,
    model: &str,
) -> Result<(), String> {
    let payload = token
        .payload()
        .map_err(|error| format!("cannot render the join payload: {}", error.message()))?;
    let host = addr.ip().to_string();
    let offer = json!({
        "host": host,
        "port": addr.port(),
        "peer_id": device_id,
        "join_payload": payload,
        "public_key_b64": public_key_b64,
        "protocol": MESH_PROTOCOL,
    });
    println!("zero-daemon listening on {addr} (provider {provider}, model {model})");
    println!("peer id: {device_id}");
    println!("public key: {public_key_b64}");
    println!("join payload: {payload}");
    println!("qr: zero-mesh:v1:{host}:{}:{device_id}:{payload}", addr.port());
    println!("pairing json: {offer}");
    Ok(())
}

fn write_heartbeat(
    args: &Args,
    addr: &SocketAddr,
    provider: &str,
    model: &str,
    state: &str,
) -> Result<(), String> {
    let heartbeat = Heartbeat {
        pid: std::process::id(),
        port: addr.port(),
        bind: args.bind.clone(),
        provider: provider.to_string(),
        model: model.to_string(),
        state: state.to_string(),
        ts_ms: now_ms() as u64,
    };
    let text = serde_json::to_string_pretty(&heartbeat).map_err(|error| error.to_string())?;
    let path = args.data_dir.join("daemon.json");
    let tmp = args.data_dir.join("daemon.json.tmp");
    fs::write(&tmp, text).map_err(|error| format!("{}: {error}", tmp.display()))?;
    // Windows refuses `rename` over an existing file, so the previous
    // heartbeat is removed first; a torn state only ever loses freshness.
    let _ = fs::remove_file(&path);
    fs::rename(&tmp, &path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(())
}

fn serve(args: &Args) -> Result<(), String> {
    fs::create_dir_all(&args.data_dir)
        .map_err(|error| format!("{}: {error}", args.data_dir.display()))?;
    let owner = load_or_create_owner(&owner_key_path(args))?;
    let membership = load_or_create_membership(&args.data_dir.join("membership.json"), &owner)?;
    let token = load_or_create_token(&token_path(args), &owner, now_ms())?;
    let (provider, model) = build_provider(args)?;
    let handler = DaemonMeshHandler::new(&args.data_dir, provider, model.clone())
        .map_err(|error| format!("cannot prepare the daemon handler: {error}"))?;
    let config = MeshServerConfig {
        auto_approve: args.auto_approve,
        ..MeshServerConfig::default()
    };
    let mut server = MeshServer::bind(
        handler,
        config,
        owner,
        membership,
        Some(token.clone()),
        bind_addr(args)?,
        args.lan,
    )
    .map_err(|error| format!("cannot bind the mesh server: {error}"))?;

    let addr = server
        .local_addr()
        .map_err(|error| format!("cannot read the bound address: {error}"))?;
    print_pairing(addr, server.device_id(), &server.public_key_b64(), &token, &args.provider, &model)?;
    write_heartbeat(args, &addr, &args.provider, &model, "running")?;
    if args.auto_approve {
        eprintln!("warning: --auto-approve is a development shortcut, not an approval policy");
    }
    println!(
        "heartbeat: {} (zero service status reads this file)",
        args.data_dir.join("daemon.json").display()
    );

    let stop_file = args.data_dir.join("daemon.stop");
    let mut last_beat = Instant::now();
    loop {
        if let Err(error) = server.step(Duration::from_millis(50)) {
            eprintln!("zero-daemon: step failed: {error}");
            break;
        }
        if last_beat.elapsed() >= Duration::from_secs(1) {
            last_beat = Instant::now();
            let _ = write_heartbeat(args, &addr, &args.provider, &model, "running");
            let _ = save_membership(&args.data_dir.join("membership.json"), server.membership());
        }
        if stop_file.exists() {
            let _ = fs::remove_file(&stop_file);
            println!("zero-daemon: stop requested through the heartbeat file");
            break;
        }
    }
    let _ = write_heartbeat(args, &addr, &args.provider, &model, "stopped");
    let _ = save_membership(&args.data_dir.join("membership.json"), server.membership());
    Ok(())
}

fn client_config() -> MeshClientConfig {
    MeshClientConfig {
        connect_timeout_ms: 5_000,
        rpc_timeout_ms: 5_000,
        stream: StreamConfig {
            keepalive_interval_ms: 500,
            idle_timeout_ms: 5_000,
            ..StreamConfig::default()
        },
        ..MeshClientConfig::default()
    }
}

/// One scripted turn the self-test provider replays.
fn self_test_provider() -> Box<ScriptedProvider> {
    let turns = vec![
        ScriptTurn::text("the daemon ran one real turn over the mesh").with_usage(Usage {
            input_tokens: 21,
            output_tokens: 13,
            cost_micros: 0,
            ..Usage::default()
        }),
        ScriptTurn::text("the approved turn ran after the digest-bound approval").with_usage(
            Usage {
                input_tokens: 9,
                output_tokens: 5,
                cost_micros: 0,
                ..Usage::default()
            },
        ),
    ];
    Box::new(ScriptedProvider::new(turns).with_model("scripted-1"))
}

fn self_test(args: &Args) -> Result<(), String> {
    // A fresh scratch directory keeps the printed evidence deterministic.
    let data_dir = args.data_dir.join("self-test");
    if data_dir.exists() {
        fs::remove_dir_all(&data_dir).map_err(|error| format!("{}: {error}", data_dir.display()))?;
    }
    fs::create_dir_all(&data_dir).map_err(|error| format!("{}: {error}", data_dir.display()))?;

    let owner = KeyPair::generate().map_err(|error| error.message().to_string())?;
    let client_key = KeyPair::generate().map_err(|error| error.message().to_string())?;
    let membership = Membership::new(owner.public_key_b64())
        .map_err(|error| error.message().to_string())?;
    let token = issue_token(&owner, 60 * 60 * 1000, now_ms())
        .map_err(|error| error.message().to_string())?;
    let join: JoinPayload = parse_join_payload(
        &token.payload().map_err(|error| error.message().to_string())?,
    )
    .map_err(|error| error.message().to_string())?;

    let handler = DaemonMeshHandler::new(&data_dir, self_test_provider(), "scripted-1")
        .map_err(|error| format!("cannot prepare the handler: {error}"))?;
    let config = MeshServerConfig {
        stream: StreamConfig {
            keepalive_interval_ms: 500,
            idle_timeout_ms: 5_000,
            ..StreamConfig::default()
        },
        idle_timeout_ms: 5_000,
        ..MeshServerConfig::default()
    };
    let mut server = MeshServer::bind(
        handler,
        config,
        owner,
        membership,
        Some(token.clone()),
        "127.0.0.1:0".parse::<SocketAddr>().map_err(|error| error.to_string())?,
        false,
    )
    .map_err(|error| format!("cannot bind the self-test server: {error}"))?;
    let addr = server
        .local_addr()
        .map_err(|error| format!("cannot read the bound address: {error}"))?;
    print_pairing(addr, server.device_id(), &server.public_key_b64(), &token, "scripted", "scripted-1")?;

    // First handshake: a valid token records a pending join and is denied.
    let stop = Arc::new(AtomicBool::new(false));
    let running = {
        let stop = stop.clone();
        thread::spawn(move || {
            let result = server.run_with_stop(&stop, Duration::from_millis(20));
            (server, result)
        })
    };
    let device = client_key.device_id().to_string();
    match MeshClient::connect(addr, &client_key, Some(join), client_config()) {
        Ok(_) => println!("unexpected: the first handshake was welcomed before approval"),
        Err(MeshError::Denied(reason)) => println!("first handshake denied (expected): {reason}"),
        Err(error) => println!("first handshake error: {error}"),
    }
    stop.store(true, Ordering::Relaxed);
    let (mut server, _) = running.join().map_err(|_| "server thread panicked".to_string())?;
    println!("pending after first handshake: {:?}", server.pending());
    server
        .approve(client_key.device_id())
        .map_err(|error| format!("approval failed: {error}"))?;
    println!("approved device: {device}");

    // Second handshake: the approved device is welcomed.
    let stop = Arc::new(AtomicBool::new(false));
    let running = {
        let stop = stop.clone();
        thread::spawn(move || {
            let result = server.run_with_stop(&stop, Duration::from_millis(20));
            (server, result)
        })
    };
    let mut client = MeshClient::connect(addr, &client_key, None, client_config())
        .map_err(|error| format!("second handshake failed: {error}"))?;
    println!("second handshake: welcome");
    match client.welcome() {
        zero_mesh::mesh_endpoint::MeshControl::Welcome { peer_id, .. } => {
            println!("welcome peer: {peer_id}")
        }
        _ => println!("welcome peer: <not welcome>"),
    }

    let sessions = client
        .call("sessions.list", Value::Null)
        .map_err(|error| format!("sessions.list failed: {error}"))?;
    println!("sessions.list -> {sessions}");

    // One real turn: the scripted provider completes the transcript and the
    // daemon appends the user and assistant lines.
    let prompt = client
        .call(
            "prompt",
            json!({"name": "self-test", "text": "hello daemon over the mesh", "role": "user"}),
        )
        .map_err(|error| format!("prompt failed: {error}"))?;
    println!("prompt -> {prompt}");
    assert_eq!(prompt["queued"], false, "the turn ran synchronously: {prompt}");
    assert_eq!(prompt["usage"]["input_tokens"], 21, "{prompt}");

    let transcript = client
        .call("transcript", json!({"name": "self-test.jsonl", "limit": 10}))
        .map_err(|error| format!("transcript failed: {error}"))?;
    println!("transcript -> {transcript}");
    assert_eq!(transcript["count"], 2, "the user and assistant lines are readable: {transcript}");

    // The durable queue and cancellation.
    let queued = client
        .call(
            "prompt",
            json!({"name": "self-test", "text": "hold this for later", "delivery": "queue"}),
        )
        .map_err(|error| format!("queued prompt failed: {error}"))?;
    println!("queued prompt -> {queued}");
    let queue = client
        .call("queue", json!({"name": "self-test.jsonl"}))
        .map_err(|error| format!("queue failed: {error}"))?;
    println!("queue -> {queue}");
    let seq = queued["seq"].as_u64().unwrap_or(0);
    let cancelled = client
        .call("cancel", json!({"seq": seq}))
        .map_err(|error| format!("cancel failed: {error}"))?;
    println!("cancel -> {cancelled}");
    let queue = client
        .call("queue", json!({"name": "self-test.jsonl"}))
        .map_err(|error| format!("queue failed: {error}"))?;
    println!("queue after cancel -> {queue}");

    // A digest-bound approval: a denied decision never runs the turn, an
    // allowed one does.
    let gated = client
        .call(
            "prompt",
            json!({"name": "self-test", "text": "a gated turn", "gate": {"device": device}}),
        )
        .map_err(|error| format!("gated prompt failed: {error}"))?;
    println!("gated prompt -> {gated}");
    let challenge: zero_policy::ApprovalChallenge = serde_json::from_value(gated["challenge"].clone())
        .map_err(|error| format!("the challenge does not round trip: {error}"))?;
    let denial = approve_challenge(&challenge, MobileDecision::Deny, &device, now_ms())
        .map_err(|error| error.message().to_string())?;
    match client.call(
        "approval.respond",
        serde_json::to_value(&denial).map_err(|error| error.to_string())?,
    ) {
        Ok(value) => println!("a denial unexpectedly succeeded: {value}"),
        Err(error) => println!(
            "denied approval (expected): code={} message={}",
            error.code(),
            error.message()
        ),
    }

    let gated = client
        .call(
            "prompt",
            json!({"name": "self-test", "text": "an allowed gated turn", "gate": {"device": device}}),
        )
        .map_err(|error| format!("gated prompt failed: {error}"))?;
    let challenge: zero_policy::ApprovalChallenge = serde_json::from_value(gated["challenge"].clone())
        .map_err(|error| format!("the challenge does not round trip: {error}"))?;
    let approval = approve_challenge(&challenge, MobileDecision::Allow, &device, now_ms())
        .map_err(|error| error.message().to_string())?;
    let approved = client
        .call(
            "approval.respond",
            serde_json::to_value(&approval).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("approval.respond failed: {error}"))?;
    println!("approval.respond -> {approved}");
    assert_eq!(approved["approved"], true, "{approved}");

    // Share, and the two typed refusals.
    let shared = client
        .call(
            "share",
            json!({"name": "self-test.txt", "content": "artifact bytes over the mesh\n"}),
        )
        .map_err(|error| format!("share failed: {error}"))?;
    println!("share -> {shared}");
    for method in ["steer", "secret.submit"] {
        match client.call(method, json!({"text": "not implemented"})) {
            Ok(value) => println!("{method} unexpectedly succeeded: {value}"),
            Err(error) => println!(
                "{method} error (expected): code={} message={}",
                error.code(),
                error.message()
            ),
        }
    }

    // The usage ledger is durable on disk.
    let ledger = fs::read_to_string(data_dir.join("metrics.jsonl"))
        .map_err(|error| format!("cannot read the usage ledger: {error}"))?;
    let last = ledger.trim().lines().next_back().unwrap_or("");
    println!("metrics.jsonl tail -> {last}");

    let stats = client.stats();
    println!(
        "last rpc stats: retransmits={} dropped_corrupt={} rtt_ms={} cwnd={}",
        stats.retransmits, stats.dropped_corrupt, stats.rtt_ms, stats.cwnd
    );
    println!(
        "carrier: sends={} received={} dropped={} duplicated={} corrupted={}",
        client.carrier_mut().sends(),
        client.carrier_mut().received(),
        client.carrier_mut().dropped(),
        client.carrier_mut().duplicated(),
        client.carrier_mut().corrupted()
    );

    let _ = client.disconnect();
    stop.store(true, Ordering::Relaxed);
    let (server, _) = running.join().map_err(|_| "server thread panicked".to_string())?;
    println!("peers welcomed: {}", server.peers().len());
    println!("self-test complete");
    Ok(())
}
