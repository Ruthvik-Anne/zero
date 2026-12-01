//! KRN-01, KRN-03, KRN-04, KRN-05 evidence against a real ipykernel.
//! Skips with a reason when ipykernel/pyzmq are not installed.

use std::time::Duration;
use zero_kernel::jupyter::{default_python, kernel_available, KernelClient};

fn start(dir: &std::path::Path) -> Option<KernelClient> {
    if !kernel_available() {
        println!("skipped: ipykernel/pyzmq are not installed");
        return None;
    }
    Some(KernelClient::start(&default_python(), dir).expect("start ipykernel"))
}

#[test]
fn real_ipykernel_execute_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let out = client.execute("print('hello'); 2+2", Duration::from_secs(20)).unwrap();
    assert!(out.stdout.contains("hello"), "{out:?}");
    assert_eq!(out.result.as_deref(), Some("4"), "{out:?}");
    assert!(out.error.is_none());
    assert!(!out.timed_out);
    client.stop();
}

#[test]
fn state_survives_a_kill_and_rehydrate_reports_the_lost_cell() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    client.execute("x = 41", Duration::from_secs(10)).unwrap();
    let out = client.execute("print(x)", Duration::from_secs(10)).unwrap();
    assert!(out.stdout.contains("41"));

    // Kill mid-cell: the call times out and is recorded as lost.
    let lost = client
        .execute("import time; time.sleep(30)", Duration::from_millis(500))
        .unwrap();
    assert!(lost.timed_out, "{lost:?}");
    assert!(client.last_lost.as_deref().unwrap_or("").contains("sleep(30)"));

    // The next call restarts and replays the successful history.
    let out = client.execute_after_restart("print(x)", Duration::from_secs(30)).unwrap();
    assert!(out.stdout.contains("41"), "{out:?}");
    assert!(out.replayed >= 1, "replayed {}", out.replayed);
    client.stop();
}

#[test]
fn an_output_flood_is_capped_and_the_kernel_stays_usable() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    client.max_output_bytes = 2000;
    let out = client
        .execute("for i in range(10000): print('x' * 100)", Duration::from_secs(30))
        .unwrap();
    assert!(!out.timed_out);
    assert!(out.stdout.len() <= 2200, "output {} bytes", out.stdout.len());
    assert!(out.stdout.contains("[output truncated]"));
    let out = client.execute("6*7", Duration::from_secs(10)).unwrap();
    assert_eq!(out.result.as_deref(), Some("42"));
    client.stop();
}

#[test]
fn percent_cd_persists_and_the_preloaded_namespace_exists() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let sub = dir.path().join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    client
        .execute(&format!("%cd {}", sub.display()), Duration::from_secs(10))
        .unwrap();
    let out = client.execute("import os; print(os.getcwd())", Duration::from_secs(10)).unwrap();
    assert!(out.stdout.contains("sub"), "{out:?}");
    let out = client
        .execute(
            "print(hasattr(zero,'trash'), hasattr(zero,'web_search'), hasattr(zero,'tool_search'))",
            Duration::from_secs(10),
        )
        .unwrap();
    assert!(out.stdout.contains("True True True"), "{out:?}");
    client.stop();
}

#[test]
fn a_process_spawn_flood_is_bounded_and_the_kernel_stays_usable() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let code = r#"
import subprocess, sys
spawned = []
for _ in range(100):
    try:
        spawned.append(subprocess.Popen([sys.executable, "-c", "pass"]))
    except PermissionError:
        break
for p in spawned:
    p.wait()
print("SPAWNED", len(spawned))
"#;
    let out = client.execute(code, Duration::from_secs(30)).unwrap();
    assert!(out.stdout.contains("SPAWNED"), "{out:?}");
    let count: u32 = out
        .stdout
        .split("SPAWNED")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(999);
    assert!(count <= 8, "process limit not enforced: {count}");
    let out = client.execute("1+1", Duration::from_secs(10)).unwrap();
    assert_eq!(out.result.as_deref(), Some("2"));
    client.stop();
}

#[cfg(unix)]
#[test]
fn bash_cell_state_does_not_leak_into_python() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let out = client
        .execute("%%bash\nexport ZERO_LEAK_TEST=1", Duration::from_secs(10))
        .unwrap();
    if out.error.is_some() {
        println!("skipped: %%bash is unavailable: {:?}", out.error);
        return;
    }
    let out = client
        .execute("import os; print(os.environ.get('ZERO_LEAK_TEST'))", Duration::from_secs(10))
        .unwrap();
    assert!(out.stdout.trim().is_empty() || out.stdout.contains("None"), "{out:?}");
    client.stop();
}

// ---------------------------------------------------------------------------
// KRN-05: with the host bridge attached, the preloaded `zero.*` tools perform
// REAL host requests through the policy gate. The search backends are a test
// seam (the composition root injects the real ones); the wire, the gate, and
// the effects are real.

use std::sync::Mutex;
use zero_kernel::HostServices;
use zero_policy::dispatch::PolicyEngine;
use zero_policy::{Mode, Policy};
use zero_types::protected::ProtectedPaths;

struct RecordingServices {
    queries: Mutex<Vec<(String, String)>>,
}

impl HostServices for RecordingServices {
    fn web_search(&self, query: &str) -> zero_types::error::Result<serde_json::Value> {
        self.queries
            .lock()
            .unwrap()
            .push(("web_search".into(), query.to_string()));
        Ok(serde_json::json!({
            "results": [
                {"title": "stubbed search hit", "url": "https://example.test/stub", "source": "test"}
            ]
        }))
    }

    fn tool_search(&self, query: &str) -> zero_types::error::Result<serde_json::Value> {
        self.queries
            .lock()
            .unwrap()
            .push(("tool_search".into(), query.to_string()));
        Ok(serde_json::json!({
            "tools": [
                {"name": "bash", "description": "run a shell command", "score": 1.0},
                {"name": "web_search", "description": "search the web", "score": 0.7}
            ]
        }))
    }
}

fn auto_engine() -> PolicyEngine {
    PolicyEngine::new(Policy::new(Mode::Auto, ProtectedPaths::for_current()))
}

fn plan_engine() -> PolicyEngine {
    PolicyEngine::new(Policy::new(Mode::Plan, ProtectedPaths::for_current()))
}

#[test]
fn a_preloaded_tool_search_performs_a_real_host_request() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let services = std::sync::Arc::new(RecordingServices { queries: Mutex::new(Vec::new()) });
    client.attach_host(auto_engine(), services.clone()).expect("attach the bridge");

    // The kernel calls zero.tool_search; the real host dispatch answers.
    let out = client
        .execute(
            r#"result = zero.tool_search("shell")"#,
            Duration::from_secs(20),
        )
        .unwrap();
    assert!(out.error.is_none(), "the preloaded call ran: {out:?}");

    // Python state persists across cells: the result object is still there.
    let out = client
        .execute(
            r#"import json; print(json.dumps(result))"#,
            Duration::from_secs(10),
        )
        .unwrap();
    assert!(out.stdout.contains("bash"), "the host's tool answer reached the kernel: {out:?}");
    let logged = services.queries.lock().unwrap();
    assert!(
        logged.iter().any(|(tool, query)| tool == "tool_search" && query == "shell"),
        "the host really received the search: {logged:?}"
    );
    client.stop();
}

#[test]
fn a_preloaded_web_search_performs_a_real_host_request() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let services = std::sync::Arc::new(RecordingServices { queries: Mutex::new(Vec::new()) });
    client.attach_host(auto_engine(), services.clone()).expect("attach the bridge");

    let out = client
        .execute(
            r#"hits = zero.web_search("zero factory"); print(hits["results"][0]["url"])"#,
            Duration::from_secs(20),
        )
        .unwrap();
    assert!(out.error.is_none(), "{out:?}");
    assert!(
        out.stdout.contains("https://example.test/stub"),
        "the host's search answer reached the kernel: {out:?}"
    );
    let logged = services.queries.lock().unwrap();
    assert!(
        logged.iter().any(|(tool, query)| tool == "web_search" && query == "zero factory"),
        "the host really received the search: {logged:?}"
    );
    client.stop();
}

#[test]
fn a_preloaded_trash_moves_a_real_file_and_the_namespace_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let services = std::sync::Arc::new(RecordingServices { queries: Mutex::new(Vec::new()) });
    client.attach_host(auto_engine(), services).expect("attach the bridge");

    // A real effect: the preloaded call trashes a real file through the
    // policy gate and the OS trash service.
    let target = dir.path().join("kernel-notes.txt");
    std::fs::write(&target, b"trash me").unwrap();
    let code = format!("zero.trash({:?})", target.display().to_string());
    let out = client.execute(&code, Duration::from_secs(20)).unwrap();
    assert!(out.error.is_none(), "the preloaded trash ran: {out:?}");
    assert!(
        !target.exists(),
        "an allowed preloaded delete really removed the file (to the OS trash)"
    );

    // KRN-03: a restart re-runs the preload, so the `zero` namespace survives
    // and the bridge still answers afterwards.
    client.execute("marker = 'kept'", Duration::from_secs(10)).unwrap();
    client.restart().expect("restart");
    let out = client
        .execute("print(hasattr(zero, 'trash'), marker)", Duration::from_secs(20))
        .unwrap();
    assert!(out.stdout.contains("True"), "the zero namespace survived the restart: {out:?}");
    assert!(out.stdout.contains("kept"), "history replay worked: {out:?}");

    let second = dir.path().join("kernel-notes-2.txt");
    std::fs::write(&second, b"trash me too").unwrap();
    let code = format!("zero.trash({:?})", second.display().to_string());
    let out = client.execute(&code, Duration::from_secs(20)).unwrap();
    assert!(out.error.is_none(), "the bridge answers after a restart: {out:?}");
    assert!(!second.exists());
    client.stop();
}

#[test]
fn a_preloaded_trash_is_denied_in_plan_mode_and_the_file_stays() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut client) = start(dir.path()) else { return };
    let services = std::sync::Arc::new(RecordingServices { queries: Mutex::new(Vec::new()) });
    client.attach_host(plan_engine(), services).expect("attach the bridge");

    let target = dir.path().join("plan-keeps-me.txt");
    std::fs::write(&target, b"staying").unwrap();
    let code = format!("zero.trash({:?})", target.display().to_string());
    let out = client.execute(&code, Duration::from_secs(20)).unwrap();
    assert!(
        out.error.is_some(),
        "plan mode denies the preloaded delete through the bridge: {out:?}"
    );
    assert!(
        out.error.as_deref().unwrap_or("").contains("refused"),
        "the refusal is typed and surfaces in the kernel: {out:?}"
    );
    assert!(target.exists(), "a denied preloaded delete runs no effect");
    client.stop();
}
