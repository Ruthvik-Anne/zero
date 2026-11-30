//! `zero-meshd` — a loopback-first UDP mesh daemon.
//!
//! It serves the ZMST handshake and JSON RPC surface from
//! [`zero_mesh::mesh_endpoint`] with a minimal, model-free file handler:
//!
//! - `sessions.list` reads `<data-dir>/sessions/*.jsonl`
//! - `transcript` reads one session file
//! - `prompt` appends to `<data-dir>/.zero/queue/inbox.jsonl`
//! - `queue` lists queued prompts and `cancel` marks one cancelled
//! - `share` writes an artifact under `<data-dir>/.zero/inbox/`
//!
//! It opens no outbound connection and makes no model call. The default bind is
//! loopback; `--lan` is the explicit opt-in for LAN pairing.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use zero_mesh::identity::{issue_token, JoinToken, KeyPair, Membership};
use zero_mesh::mesh_endpoint::{
    FileMeshHandler, MeshClient, MeshClientConfig, MeshError, MeshServer, MeshServerConfig,
    MESH_PROTOCOL,
};
use zero_mesh::transport::StreamConfig;

#[derive(Debug, Clone)]
struct Args {
    bind: String,
    port: u16,
    data_dir: PathBuf,
    owner_key: Option<PathBuf>,
    token: Option<PathBuf>,
    lan: bool,
    auto_approve: bool,
    self_test: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".into(),
            port: 0,
            data_dir: PathBuf::from(".zero-meshd"),
            owner_key: None,
            token: None,
            lan: false,
            auto_approve: false,
            self_test: false,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct OwnerFile {
    seed_b64: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("zero-meshd: {error}");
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
            "--owner-key" => args.owner_key = Some(PathBuf::from(next_value(&mut iter, "--owner-key")?)),
            "--token" => args.token = Some(PathBuf::from(next_value(&mut iter, "--token")?)),
            "--lan" => args.lan = true,
            "--auto-approve" => args.auto_approve = true,
            "--self-test" => args.self_test = true,
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument `{other}`; try --help")),
        }
    }
    Ok(args)
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn print_help() {
    println!(
        "zero-meshd — UDP mesh daemon\n\
         \n\
         --bind <ip>          bind address (default 127.0.0.1; loopback only)\n\
         --port <u16>         UDP port (default 0 = OS assigned)\n\
         --data-dir <path>    state, sessions, queue, and inbox directory\n\
         --owner-key <path>   owner key JSON (created if absent)\n\
         --token <path>       signed join-token JSON (created if absent/expired)\n\
         --lan                allow a non-loopback bind (LAN pairing opt-in)\n\
         --auto-approve       approve a valid pending join automatically (dev only)\n\
         --self-test          run a loopback end-to-end smoke test and exit"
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
    let file = OwnerFile {
        seed_b64: B64.encode(seed),
    };
    let text = serde_json::to_string_pretty(&file).map_err(|error| error.to_string())?;
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(KeyPair::from_seed(&seed))
}

fn load_or_create_token(
    path: &Path,
    owner: &KeyPair,
    now_ms: i64,
) -> Result<JoinToken, String> {
    if path.exists() {
        let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
        if let Ok(token) = serde_json::from_str::<JoinToken>(&text) {
            if now_ms <= token.expires_ms && token.used < token.max_uses {
                return Ok(token);
            }
        }
    }
    let token = issue_token(owner, 60 * 60 * 1000, now_ms)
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

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn bind_addr(args: &Args) -> Result<SocketAddr, String> {
    format!("{}:{}", args.bind, args.port)
        .parse()
        .map_err(|error| format!("invalid bind address: {error}"))
}

/// Render the one-line QR pairing string:
/// `zero-mesh:v1:<host>:<port>:<peer_id>:zero-join:v1:<id>:<secret_b64>`.
///
/// The Android `MeshPairingCodec` parses this exact shape (see
/// `docs/android.md`, "Cross-language E2E"), so the grammar is a shared
/// contract; the fixture test below and the Kotlin fixture test assert the
/// same literal so the two cannot drift.
fn qr_string(addr: SocketAddr, device_id: &str, join_payload: &str) -> String {
    format!(
        "zero-mesh:v1:{}:{}:{device_id}:{join_payload}",
        addr.ip(),
        addr.port(),
    )
}

/// Render the `pairing json:` offer line. Keys serialise alphabetically
/// (serde_json's default map), which the Kotlin parser treats as
/// order-independent JSON.
fn pairing_offer_json(
    addr: SocketAddr,
    device_id: &str,
    public_key_b64: &str,
    join_payload: &str,
) -> Result<String, String> {
    let offer = json!({
        "host": addr.ip().to_string(),
        "port": addr.port(),
        "peer_id": device_id,
        "join_payload": join_payload,
        "public_key_b64": public_key_b64,
        "protocol": MESH_PROTOCOL,
    });
    serde_json::to_string(&offer).map_err(|error| error.to_string())
}

fn print_pairing(
    addr: SocketAddr,
    device_id: &str,
    public_key_b64: &str,
    token: &JoinToken,
) -> Result<(), String> {
    let payload = token
        .payload()
        .map_err(|error| format!("cannot render the join payload: {}", error.message()))?;
    println!("zero-meshd listening on {addr}");
    println!("peer id: {device_id}");
    println!("public key: {public_key_b64}");
    println!("join payload: {payload}");
    println!("qr: {}", qr_string(addr, device_id, &payload));
    println!(
        "pairing json: {}",
        pairing_offer_json(addr, device_id, public_key_b64, &payload)?,
    );
    Ok(())
}

fn serve(args: &Args) -> Result<(), String> {
    fs::create_dir_all(&args.data_dir)
        .map_err(|error| format!("{}: {error}", args.data_dir.display()))?;
    let owner = load_or_create_owner(&owner_key_path(args))?;
    let membership = load_or_create_membership(&args.data_dir.join("membership.json"), &owner)?;
    let token = load_or_create_token(&token_path(args), &owner, now_ms())?;
    let handler = FileMeshHandler::new(&args.data_dir)
        .map_err(|error| format!("cannot prepare the file handler: {error}"))?;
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

    print_pairing(
        server.local_addr().map_err(|error| error.to_string())?,
        server.device_id(),
        &server.public_key_b64(),
        &token,
    )?;
    if args.auto_approve {
        eprintln!("warning: --auto-approve is a development shortcut, not an approval policy");
    }

    let mut last_save = std::time::Instant::now();
    loop {
        if let Err(error) = server.step(Duration::from_millis(50)) {
            eprintln!("zero-meshd: step failed: {error}");
            break;
        }
        if last_save.elapsed() >= Duration::from_secs(2) {
            last_save = std::time::Instant::now();
            let _ = save_membership(&args.data_dir.join("membership.json"), server.membership());
        }
    }
    Ok(())
}

fn self_test(args: &Args) -> Result<(), String> {
    let data_dir = args.data_dir.clone();
    fs::create_dir_all(&data_dir).map_err(|error| format!("{}: {error}", data_dir.display()))?;
    fs::create_dir_all(data_dir.join("sessions"))
        .map_err(|error| format!("cannot create sessions: {error}"))?;
    let demo = data_dir.join("sessions").join("demo.jsonl");
    if !demo.exists() {
        let lines = [
            json!({"seq": 0, "role": "user", "text": "hello over the mesh"}),
            json!({"seq": 1, "role": "assistant", "text": "a model-free reply"}),
        ];
        let text = lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&demo, format!("{text}\n"))
            .map_err(|error| format!("{}: {error}", demo.display()))?;
    }

    let owner = KeyPair::generate().map_err(|error| error.message().to_string())?;
    let client_key = KeyPair::generate().map_err(|error| error.message().to_string())?;
    let mut membership = Membership::new(owner.public_key_b64())
        .map_err(|error| error.message().to_string())?;
    let token = issue_token(&owner, 60 * 60 * 1000, now_ms())
        .map_err(|error| error.message().to_string())?;
    let join = token
        .payload()
        .map_err(|error| error.message().to_string())?;
    let join_payload = zero_mesh::identity::parse_join_payload(&join)
        .map_err(|error| error.message().to_string())?;

    let handler = FileMeshHandler::new(&data_dir).map_err(|error| error.to_string())?;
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
        config.clone(),
        owner,
        membership.clone(),
        Some(token.clone()),
        bind_addr(args)?,
        false,
    )
    .map_err(|error| format!("cannot bind the self-test server: {error}"))?;
    let addr = server.local_addr().map_err(|error| error.to_string())?;
    print_pairing(addr, server.device_id(), &server.public_key_b64(), &token)?;
    let offer = server.offer().map_err(|error| error.to_string())?;
    println!("offer: {}", serde_json::to_string(&offer).map_err(|e| e.to_string())?);

    // First handshake: a valid token records a pending join and is denied.
    let stop = Arc::new(AtomicBool::new(false));
    let running = {
        let stop = stop.clone();
        thread::spawn(move || {
            let result = server.run_with_stop(&stop, Duration::from_millis(20));
            (server, result)
        })
    };
    let first = MeshClient::connect(addr, &client_key, Some(join_payload.clone()), client_config());
    match first {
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
    membership = server.membership().clone();
    save_membership(&data_dir.join("membership.json"), &membership)?;
    println!("approved device: {}", client_key.device_id());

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
    println!(
        "welcome peer: {}",
        match client.welcome() {
            zero_mesh::mesh_endpoint::MeshControl::Welcome { peer_id, .. } => peer_id.as_str(),
            _ => "<not welcome>",
        }
    );

    let sessions = client
        .call("sessions.list", Value::Null)
        .map_err(|error| format!("sessions.list failed: {error}"))?;
    println!("sessions.list -> {sessions}");

    let transcript = client
        .call("transcript", json!({"name": "demo.jsonl", "limit": 10}))
        .map_err(|error| format!("transcript failed: {error}"))?;
    println!("transcript -> {transcript}");

    let prompt = client
        .call(
            "prompt",
            json!({"text": "self-test prompt consumed by a daemon later", "role": "user"}),
        )
        .map_err(|error| format!("prompt failed: {error}"))?;
    println!("prompt -> {prompt}");

    let queue = client
        .call("queue", Value::Null)
        .map_err(|error| format!("queue failed: {error}"))?;
    println!("queue -> {queue}");

    let share = client
        .call(
            "share",
            json!({"name": "self-test.txt", "content": "artifact bytes over the mesh\n"}),
        )
        .map_err(|error| format!("share failed: {error}"))?;
    println!("share -> {share}");

    let unknown = client.call("steer", json!({"text": "not implemented"}));
    match unknown {
        Ok(value) => println!("steer unexpectedly succeeded: {value}"),
        Err(error) => println!("steer error (expected): code={} message={}", error.code(), error.message()),
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixed pairing fixture shared with the Android client
    /// (`MeshPairingCodec` and `ZeroMeshdPairingFixtureTest`). Both sides
    /// assert this exact literal, so a change to the QR grammar or the join
    /// payload fails at least one of the two suites.
    const FIXTURE_QR: &str = "zero-mesh:v1:127.0.0.1:47654:\
        abababababababababababababababababababababababababababababababab:\
        zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA==";
    const FIXTURE_PEER_ID: &str =
        "abababababababababababababababababababababababababababababababab";
    const FIXTURE_JOIN_PAYLOAD: &str =
        "zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA==";

    fn fixture_token() -> JoinToken {
        JoinToken {
            id: "0123456789abcdef".to_string(),
            // 16 zero bytes: standard padded base64 is 24 characters.
            secret_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_string(),
            issued_ms: 1_700_000_000_000,
            expires_ms: 1_700_000_000_000 + 60 * 60 * 1000,
            max_uses: 1,
            used: 0,
            signature_b64: String::new(),
        }
    }

    #[test]
    fn the_qr_fixture_matches_the_android_parser() {
        let token = fixture_token();
        let payload = token.payload().expect("fixture payload");
        assert_eq!(payload, FIXTURE_JOIN_PAYLOAD);

        let addr: SocketAddr = "127.0.0.1:47654".parse().expect("fixture address");
        let qr = qr_string(addr, FIXTURE_PEER_ID, &payload);
        assert_eq!(qr, FIXTURE_QR);

        // The join payload splits on the first colon after the prefix, exactly
        // like `identity::parse_join_payload` and the Kotlin `MeshJoinPayload`.
        let parsed = zero_mesh::identity::parse_join_payload(&payload).expect("parse payload");
        assert_eq!(parsed.id, "0123456789abcdef");
        assert_eq!(parsed.secret_b64, "AAAAAAAAAAAAAAAAAAAAAA==");
    }

    #[test]
    fn the_pairing_json_fixture_carries_the_qr_fields() {
        // The same public key bytes the Android fixture test carries, so the
        // two literal lines are byte-identical across the languages.
        let fixture_public_key_b64 = "cHVia2V5LWI2NA==";
        let addr: SocketAddr = "127.0.0.1:47654".parse().expect("fixture address");
        let offer = pairing_offer_json(
            addr,
            FIXTURE_PEER_ID,
            fixture_public_key_b64,
            FIXTURE_JOIN_PAYLOAD,
        )
        .expect("pairing json");
        let value: Value = serde_json::from_str(&offer).expect("pairing json parses");
        // Alphabetical key order is serde_json's default map order; the Android
        // parser reads the object as JSON, so the order is not a contract, but
        // the field set is.
        assert_eq!(value["host"], "127.0.0.1");
        assert_eq!(value["port"], 47654u64);
        assert_eq!(value["peer_id"], FIXTURE_PEER_ID);
        assert_eq!(value["join_payload"], FIXTURE_JOIN_PAYLOAD);
        assert_eq!(value["public_key_b64"], fixture_public_key_b64);
        assert_eq!(value["protocol"], MESH_PROTOCOL);
        assert_eq!(
            offer,
            "{\"host\":\"127.0.0.1\",\"join_payload\":\
             \"zero-join:v1:0123456789abcdef:AAAAAAAAAAAAAAAAAAAAAA==\",\
             \"peer_id\":\"abababababababababababababababababababababababababababababababab\",\
             \"port\":47654,\"protocol\":1,\"public_key_b64\":\"cHVia2V5LWI2NA==\"}"
        );
    }

    #[test]
    fn the_fixture_peer_id_is_sixty_four_hex_characters() {
        assert_eq!(FIXTURE_PEER_ID.len(), 64);
        assert_eq!(FIXTURE_PEER_ID, "ab".repeat(32));
        assert!(FIXTURE_PEER_ID.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
}

