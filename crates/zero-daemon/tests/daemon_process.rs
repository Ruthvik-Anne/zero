//! T-PUB-01 process evidence: the real `zero-daemon` binary starts, writes the
//! heartbeat `zero service status` reads, stops through the heartbeat file,
//! and its `--self-test` prints the whole loopback flow and exits zero.
//! All waits are bounded; the only network is loopback.

use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn daemon_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_zero-daemon"))
}

fn wait_until(deadline_ms: u64, mut probe: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_millis(deadline_ms);
    loop {
        if probe() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn heartbeat(dir: &Path) -> Option<serde_json::Value> {
    let text = fs::read_to_string(dir.join("daemon.json")).ok()?;
    serde_json::from_str(&text).ok()
}

#[test]
fn the_daemon_runs_stops_through_the_heartbeat_file_and_reports_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child: Child = daemon_bin()
        .arg("--data-dir")
        .arg(dir.path())
        .arg("--port")
        .arg("0")
        .arg("--provider")
        .arg("scripted")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn the daemon");
    let pid = child.id();

    // The heartbeat appears within the start budget and names the process.
    let appeared = wait_until(10_000, || {
        heartbeat(dir.path())
            .map(|beat| beat["pid"].as_u64() == Some(u64::from(pid)) && beat["port"].as_u64().unwrap_or(0) > 0)
            .unwrap_or(false)
    });
    assert!(appeared, "the daemon never wrote a live heartbeat");
    let beat = heartbeat(dir.path()).expect("heartbeat");
    assert_eq!(beat["state"], "running", "{beat}");
    assert_eq!(beat["provider"], "scripted");
    assert_eq!(beat["model"], "scripted-1");

    // Stop through the heartbeat file, as `zero service stop` does.
    fs::write(dir.path().join("daemon.stop"), b"stop").expect("stop file");
    let stopped = wait_until(10_000, || {
        heartbeat(dir.path())
            .map(|beat| beat["state"] == "stopped")
            .unwrap_or(false)
    });
    assert!(stopped, "the daemon never confirmed the stop");
    let exited = wait_until(10_000, || matches!(child.try_wait(), Ok(Some(_))));
    assert!(exited, "the daemon process never exited");
    let status = child.wait().expect("reap the daemon");
    assert!(status.success(), "a graceful stop exits zero: {status}");
    assert!(!dir.path().join("daemon.stop").exists(), "the consumed stop file is removed");
}

#[test]
fn the_self_test_prints_the_whole_loopback_flow_and_exits_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let output = daemon_bin()
        .arg("--self-test")
        .arg("--data-dir")
        .arg(dir.path())
        .output()
        .expect("run the self-test");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for marker in [
        "first handshake denied (expected)",
        "approved device",
        "second handshake: welcome",
        "sessions.list -> []",
        "prompt ->",
        "transcript ->",
        "denied approval (expected)",
        "approval.respond ->",
        "share ->",
        "steer error (expected)",
        "secret.submit error (expected)",
        "metrics.jsonl tail ->",
        "self-test complete",
    ] {
        assert!(
            stdout.contains(marker),
            "the self-test output is missing `{marker}`:\n{stdout}"
        );
    }
    // The usage ledger landed under the self-test scratch directory.
    let ledger = fs::read_to_string(dir.path().join("self-test").join("metrics.jsonl"))
        .expect("the self-test wrote a usage ledger");
    assert!(ledger.contains("\"input_tokens\":21"), "{ledger}");
}
