//! `zero` CLI shell (FND-11, ACT-10).
//!
//! The command line is limited to the product verbs: `resume`, `login`,
//! `logout`, `doctor`, plus `install`, `update`, `uninstall`, `service`, and
//! completion. Anything else prints the closest action name and exits non-zero.

mod line;
mod opencode_serve;
mod login;
mod factory_cmd;

use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zero_store::sqlite::SqliteStore;
use zero_types::ErrorCode;
use zero_types::paths::{self, PathKind};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROTOCOL: u16 = zero_types::proto::PROTOCOL_VERSION;

const VERBS: &[&str] = &[
    "resume",
    "login",
    "logout",
    "doctor",
    "factory",
    "install",
    "update",
    "uninstall",
    "service",
    "completion",
];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("zero {VERSION} (protocol {PROTOCOL})");
        return ExitCode::SUCCESS;
    }
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "help" {
        print_help();
        return ExitCode::SUCCESS;
    }

    let verb = args[0].as_str();
    let rest = &args[1..];
    match verb {
        "resume" => resume(rest),
        "login" => login::login(rest),
        "logout" => login::logout(rest),
        "doctor" => doctor(rest),
        "factory" => factory_cmd::factory(rest, data_root(rest)),
        "install" => install(rest),
        "update" => update(rest),
        "uninstall" => uninstall(rest),
        "service" => service(rest),
        "completion" => completion(rest),
        other => {
            match closest(other) {
                Some(action) => {
                    eprintln!("unknown verb `{other}`; the matching action is `{action}`");
                }
                None => {
                    eprintln!("unknown verb `{other}`; no matching action");
                }
            }
            eprintln!("run `zero --help` for the permitted verbs");
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "zero {VERSION} — the action registry owns every command.

usage: zero <verb> [options]

verbs:
  resume [--list] [--session ID]   resume or list sessions
  resume --line --script FILE      test-only line client (no terminal)
  login <provider>                 sign in to a provider
  logout <provider>                remove a provider's credentials
  doctor [--json]                  diagnose this installation
  doctor --opencode-serve [URL]    check gated free models (Halcyon mode required)
  factory --workspace DIR --goal TEXT  run the SWE factory loop with local Ollama
  install [--non-interactive]      install binaries and services
  update [--check]                 apply or check a signed update
  uninstall [--purge]              remove Zero; offer to trash its data
  service <status|start|stop> [--data-dir DIR] [--port P] [--provider scripted|opencode-serve] manage the zero-daemon
  completion <shell>               print shell completion

global: --data-dir DIR, --version"
    );
}

fn take_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn data_root(args: &[String]) -> PathBuf {
    match take_value(args, "--data-dir") {
        Some(d) => PathBuf::from(d),
        None => paths::current(PathKind::Data),
    }
}

fn resume(args: &[String]) -> ExitCode {
    let root = data_root(args);
    let sessions = root.join("sessions");
    let list = args.iter().any(|a| a == "--list") || args.is_empty();
    if list {
        let mut found = 0;
        if sessions.exists() {
            if let Ok(entries) = std::fs::read_dir(&sessions) {
                for entry in entries.flatten() {
                    if entry.path().extension().and_then(|e| e.to_str()) == Some("jsonl") {
                        println!("{}", entry.path().display());
                        found += 1;
                    }
                }
            }
        }
        if found == 0 {
            println!("no saved sessions in {}", sessions.display());
        }
        return ExitCode::SUCCESS;
    }
    let Some(id) = take_value(args, "--session") else {
        if args.iter().any(|a| a == "--line") {
            return line::line_mode(args);
        }
        eprintln!("resume: pass --session ID or --list");
        return ExitCode::from(2);
    };
    if args.iter().any(|a| a == "--line") {
        return line::line_mode(args);
    }
    let log = sessions.join(format!("{id}.jsonl"));
    if !log.exists() {
        report_error(ErrorCode::SessionNotFound, &format!("session `{id}` at {}", log.display()));
        return ExitCode::FAILURE;
    }
    println!("resuming {} (attach arrives with the worker supervisor)", log.display());
    ExitCode::SUCCESS
}

fn doctor(args: &[String]) -> ExitCode {
    // The gated free-model check is a diagnostic in its own right; it resolves
    // the Halcyon mode gate before touching the server (PUB-04).
    if args.iter().any(|a| a == "--opencode-serve" || a.starts_with("--opencode-serve=")) {
        return opencode_serve::check(args);
    }
    let json = args.iter().any(|a| a == "--json");
    let data = data_root(args);
    let config = match take_value(args, "--data-dir") {
        Some(_) => data.join("config"),
        None => paths::current(PathKind::Config),
    };
    let state = match take_value(args, "--data-dir") {
        Some(_) => data.join("state"),
        None => paths::current(PathKind::State),
    };
    let cache = match take_value(args, "--data-dir") {
        Some(_) => data.join("cache"),
        None => paths::current(PathKind::Cache),
    };

    let mut checks: Vec<(String, Result<String, String>)> = Vec::new();
    for (name, dir) in [
        ("data_dir", &data),
        ("config_dir", &config),
        ("state_dir", &state),
        ("cache_dir", &cache),
    ] {
        checks.push((name.into(), probe_dir(dir)));
    }
    checks.push(("store".into(), probe_store(&data.join("store").join("zero.db"))));
    checks.push((
        "offline".into(),
        Ok("local operation does not require a network".into()),
    ));

    let failed = checks.iter().filter(|(_, r)| r.is_err()).count();
    if json {
        let rows: Vec<serde_json::Value> = checks
            .iter()
            .map(|(name, r)| {
                serde_json::json!({
                    "check": name,
                    "status": if r.is_ok() { "ok" } else { "fail" },
                    "detail": match r { Ok(d) => d.clone(), Err(e) => e.clone() },
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&serde_json::json!({"checks": rows})).unwrap());
    } else {
        println!("doctor: {} checks, {} failed", checks.len(), failed);
        for (name, result) in &checks {
            match result {
                Ok(detail) => println!("  ok    {name}: {detail}"),
                Err(detail) => println!("  FAIL  {name}: {detail}"),
            }
        }
        println!("versions: zero {VERSION}, protocol {PROTOCOL}, os {}", std::env::consts::OS);
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn probe_dir(dir: &PathBuf) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let probe = dir.join(".zero-write-probe");
    std::fs::write(&probe, b"ok").map_err(|e| format!("not writable: {e}"))?;
    let _ = std::fs::remove_file(&probe);
    Ok(dir.display().to_string())
}

fn probe_store(path: &PathBuf) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let store = SqliteStore::open(path).map_err(|e| e.to_string())?;
    let version = store.schema_version().map_err(|e| e.to_string())?;
    Ok(format!("schema {version}, journal {}, {}", store.journal_mode().unwrap_or_default(), path.display()))
}

fn install(args: &[String]) -> ExitCode {
    let non_interactive = args.iter().any(|a| a == "--non-interactive");
    println!("install: verified installer wiring lands with the release milestone");
    println!("  mode: {}", if non_interactive { "non-interactive" } else { "interactive" });
    ExitCode::SUCCESS
}

fn update(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--check") {
        println!("update: no signed release channel is configured in this build");
        return ExitCode::SUCCESS;
    }
    println!("update: nothing to apply (unsigned development build)");
    ExitCode::SUCCESS
}

fn uninstall(args: &[String]) -> ExitCode {
    let purge = args.iter().any(|a| a == "--purge");
    println!(
        "uninstall: remove services and PATH entries; user data {}",
        if purge { "will be offered for trash after confirmation" } else { "is kept" }
    );
    ExitCode::SUCCESS
}

fn service(args: &[String]) -> ExitCode {
    // T-PUB-01: the verb manages the zero-daemon background service. The
    // unit rendering in the library stays the install-time contract; here
    // the verbs drive the daemon's heartbeat file, and the one process spawn
    // lives in this shell because the service module is execution-free.
    let verb = args.first().map(String::as_str);
    let rest: &[String] = if args.is_empty() { &[] } else { &args[1..] };
    match verb {
        Some("status") => {
            let data = data_root(rest);
            match zero_cli::service::read_daemon_heartbeat(&data) {
                Ok(None) => {
                    println!("service: not installed");
                    ExitCode::SUCCESS
                }
                Ok(Some(beat)) => {
                    let now = now_ms_u64();
                    let label = if beat.is_running(now) {
                        "running"
                    } else if beat.state == "stopped" {
                        "stopped"
                    } else {
                        "unresponsive"
                    };
                    println!(
                        "service: {label} (pid {}, port {}, bind {})",
                        beat.pid, beat.port, beat.bind
                    );
                    println!("  provider {} model {}", beat.provider, beat.model);
                    println!("  last seen {} ms ago at {}", now.saturating_sub(beat.ts_ms), beat.ts_ms);
                    ExitCode::SUCCESS
                }
                Err(error) => {
                    eprintln!("service: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("start") => service_start(rest),
        Some("stop") => service_stop(rest),
        _ => {
            eprintln!("service: expected status, start, or stop");
            eprintln!("  zero service status                 report the daemon heartbeat");
            eprintln!("  zero service start [flags]          start the zero-daemon");
            eprintln!("  zero service stop                   stop it through the heartbeat file");
            eprintln!("  start flags: --data-dir DIR --port P --provider scripted|opencode-serve --model ID --lan");
            ExitCode::from(2)
        }
    }
}

fn now_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// `zero service start`: resolve the flags, refuse a duplicate start, spawn
/// `zero-daemon`, and wait for it to confirm through the heartbeat file.
fn service_start(rest: &[String]) -> ExitCode {
    let data = data_root(rest);
    let port: u16 = match take_value(rest, "--port") {
        Some(value) => match value.parse() {
            Ok(port) => port,
            Err(error) => {
                eprintln!("service: --port: {error}");
                return ExitCode::FAILURE;
            }
        },
        None => 0,
    };
    let provider = take_value(rest, "--provider")
        .unwrap_or_else(|| zero_cli::service::DAEMON_PROVIDER_SCRIPTED.to_string());
    let model = match take_value(rest, "--model") {
        Some(model) => model,
        None => match zero_cli::service::default_daemon_model(&provider) {
            Ok(model) => model,
            Err(error) => {
                eprintln!("service: {error}");
                return ExitCode::FAILURE;
            }
        },
    };
    let lan = rest.iter().any(|arg| arg == "--lan");
    let args = match zero_cli::service::daemon_start_args(&data, port, &provider, &model, lan) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("service: {error}");
            return ExitCode::FAILURE;
        }
    };
    let command = zero_cli::service::render_daemon_start_command(&data, port, &provider, &model, lan)
        .expect("validated above");

    match zero_cli::service::read_daemon_heartbeat(&data) {
        Ok(Some(beat)) if beat.is_running(now_ms_u64()) => {
            println!(
                "service: already running (pid {}, port {})",
                beat.pid, beat.port
            );
            return ExitCode::SUCCESS;
        }
        Ok(_) => {}
        Err(error) => {
            eprintln!("service: {error}");
            return ExitCode::FAILURE;
        }
    }

    // The daemon binary ships next to the CLI binary.
    let bin = match std::env::current_exe() {
        Ok(exe) => exe
            .parent()
            .map(|dir| dir.join(format!("zero-daemon{}", std::env::consts::EXE_SUFFIX)))
            .unwrap_or_else(|| PathBuf::from(format!("zero-daemon{}", std::env::consts::EXE_SUFFIX))),
        Err(error) => {
            eprintln!("service: cannot locate this executable: {error}");
            println!("run the daemon directly instead:  {command}");
            return ExitCode::FAILURE;
        }
    };
    if !bin.exists() {
        eprintln!(
            "service: the zero-daemon binary is not next to the zero CLI (looked at {})",
            bin.display()
        );
        println!("run the daemon directly instead:  {command}");
        return ExitCode::FAILURE;
    }

    let spawn = Command::new(&bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match spawn {
        Ok(child) => child,
        Err(error) => {
            eprintln!("service: cannot start {}: {error}", bin.display());
            println!("run the daemon directly instead:  {command}");
            return ExitCode::FAILURE;
        }
    };
    let pid = child.id();

    // The daemon confirms by writing a live heartbeat; a provider that
    // refuses to start (for example an unconstructible Halcyon gate) exits
    // immediately and is reported honestly here.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            eprintln!(
                "service: the daemon exited during startup ({}); check the provider flags",
                status.code().unwrap_or(-1)
            );
            println!("command: {command}");
            return ExitCode::FAILURE;
        }
        if let Ok(Some(beat)) = zero_cli::service::read_daemon_heartbeat(&data) {
            if beat.is_running(now_ms_u64()) && beat.pid == pid {
                println!("service: started (pid {}, port {})", beat.pid, beat.port);
                println!("  {command}");
                return ExitCode::SUCCESS;
            }
        }
        if Instant::now() >= deadline {
            eprintln!("service: the daemon did not report a heartbeat within 10 s");
            println!("command: {command}");
            let _ = child.kill();
            let _ = child.wait();
            return ExitCode::FAILURE;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `zero service stop`: write the stop file the daemon polls for and wait
/// for its heartbeat to confirm.
fn service_stop(rest: &[String]) -> ExitCode {
    let data = data_root(rest);
    let beat = match zero_cli::service::read_daemon_heartbeat(&data) {
        Ok(Some(beat)) => beat,
        Ok(None) => {
            report_error(
                ErrorCode::Unavailable,
                "no daemon heartbeat is installed; nothing to stop",
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("service: {error}");
            return ExitCode::FAILURE;
        }
    };
    if !beat.is_running(now_ms_u64()) {
        println!(
            "service: the daemon is not running (last state {}, {} ms ago)",
            beat.state,
            now_ms_u64().saturating_sub(beat.ts_ms)
        );
        return ExitCode::SUCCESS;
    }
    if let Err(error) = zero_cli::service::write_daemon_stop(&data) {
        eprintln!("service: {error}");
        return ExitCode::FAILURE;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match zero_cli::service::read_daemon_heartbeat(&data) {
            Ok(Some(beat)) if !beat.is_running(now_ms_u64()) => {
                println!("service: stopped (pid {})", beat.pid);
                return ExitCode::SUCCESS;
            }
            // A torn read while the daemon rewrites its heartbeat: retry.
            Ok(_) => {}
            Err(_) => {}
        }
        if Instant::now() >= deadline {
            eprintln!(
                "service: stop requested, but the daemon has not confirmed within 10 s (pid {})",
                beat.pid
            );
            return ExitCode::FAILURE;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn completion(args: &[String]) -> ExitCode {
    let shell = args.first().map(String::as_str).unwrap_or("");
    match shell {
        "bash" => println!(
            "complete -W \"{}\" zero",
            VERBS.join(" ")
        ),
        "zsh" => println!(
            "#compdef zero\n_arguments '1:verb:({})'",
            VERBS.join(" ")
        ),
        "fish" => {
            for v in VERBS {
                println!("complete -c zero -f -a {v}");
            }
        }
        "powershell" => {
            println!(
                "Register-ArgumentCompleter -Native -CommandName zero -ScriptBlock {{ param($wordToComplete) '{}' -split ' ' | Where-Object {{ $_ -like \"$wordToComplete*\" }} }}",
                VERBS.join(" ")
            );
        }
        _ => {
            eprintln!("completion: expected bash, zsh, fish, or powershell");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn report_error(code: ErrorCode, message: &str) {
    eprintln!("error {}: {message}", code.as_str());
    eprintln!("  {}", code.remediation());
}

/// Closest permitted verb, or None when nothing is close enough.
fn closest(input: &str) -> Option<&'static str> {
    let mut best: Option<(&'static str, usize)> = None;
    for verb in VERBS {
        let d = levenshtein(input, verb);
        if d <= 3 && best.map(|(_, bd)| d < bd).unwrap_or(true) {
            best = Some((verb, d));
        }
    }
    best.map(|(v, _)| v)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}
