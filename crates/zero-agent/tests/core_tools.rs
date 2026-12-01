//! T-TOOL-07 (failure-modes audit P0-1): the core tool set is real. One
//! AgentLoop turn dispatches all five core tools — `ipython`, `tool_search`,
//! `trash`, `web_search`, and `web_fetch` — through `call_with_permit`, and
//! every one performs its real effect. The scripted provider plays the
//! model; the tools are the real implementations.
//!
//! Removing any of the five from the registry fails this file's assertions,
//! which is the task's "fails if any of the five is removed" clause.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use serde_json::json;
use zero_agent::{registry_with, AgentLoop, LoopConfig};
use zero_model::provider::ToolCall;
use zero_model::{ScriptTurn, ScriptedProvider, Usage};
use zero_policy::dispatch::PolicyEngine;
use zero_policy::{Mode, Policy};
use zero_store::journal::CommandJournal;
use zero_store::session::{SessionLog, SessionMeta, ENTRY_SCHEMA_VERSION};
use zero_types::id::FakeClock;
use zero_types::protected::ProtectedPaths;
use zero_web::egress::NetworkPolicy;
use zero_web::search::{SearchEngine, SearchHit};

/// A deterministic search engine: proves the real fusion code ran.
struct StubEngine {
    name: &'static str,
}

impl SearchEngine for StubEngine {
    fn name(&self) -> &str {
        self.name
    }
    fn search(&self, query: &str, limit: usize) -> zero_types::error::Result<Vec<SearchHit>> {
        Ok(vec![SearchHit {
            title: format!("stub hit for {query}"),
            url: format!("https://example.test/{}", query.replace(' ', "-")),
            snippet: format!("from {}", self.name),
            published: None,
        }]
        .into_iter()
        .take(limit.max(1))
        .collect())
    }
}

/// A tiny loopback HTTP server: proves the real egress-guarded fetch ran.
fn serve_once(body: &'static str) -> std::io::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            // Windows: accepted sockets inherit the listener's non-blocking
            // mode (the B-15 trap).
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    Ok(address)
}

fn tool_call(id: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall { id: id.into(), name: name.into(), arguments }
}

#[test]
fn the_core_tool_set_is_real_and_each_tool_is_callable_in_one_turn() {
    let dir = tempfile::tempdir().unwrap();
    let fetch_addr = serve_once(
        "<html><head><title>Zero fetch fixture</title></head><body><p>hello from the fixture page</p></body></html>",
    )
    .expect("bind the fetch fixture");
    let fetch_url = format!("http://{}/page", fetch_addr);
    let trash_target = dir.path().join("to-trash.txt");
    std::fs::write(&trash_target, b"trash me").unwrap();

    let kernel_workdir = dir.path().join("kernel-home");
    let engines: Vec<Arc<dyn SearchEngine>> = vec![
        Arc::new(StubEngine { name: "stub-a" }),
        Arc::new(StubEngine { name: "stub-b" }),
    ];
    // `Full` allows the loopback fetch fixture; production uses Restricted.
    let tools = registry_with(
        engines,
        NetworkPolicy::Full,
        ProtectedPaths::for_current(),
        kernel_workdir,
    );

    // Removing any of the five fails here.
    let names = tools.names();
    for expected in ["ipython", "tool_search", "trash", "web_search", "web_fetch"] {
        assert!(
            names.contains(&expected),
            "the registry must contain `{expected}`; removing it fails this test"
        );
    }

    let log = SessionLog::create(
        dir.path().join("s.jsonl"),
        SessionMeta {
            schema: ENTRY_SCHEMA_VERSION,
            generation: 1,
            created_ts: 0,
            name: "core-tools".into(),
            project: None,
            parent: None,
        },
    )
    .unwrap();
    let journal = CommandJournal::open(dir.path().join("journal.jsonl")).unwrap();

    let ipython_available = zero_kernel::jupyter::kernel_available();
    let ipython_code = if ipython_available {
        "print('kernel lives'); 2+2"
    } else {
        // Without Python the tool must still answer honestly with the typed
        // unavailable error — that is the real effect of the real registry.
        "print('unreachable')"
    };

    let turns = vec![
        ScriptTurn::tool_call(tool_call("c1", "ipython", json!({"code": ipython_code})))
            .with_usage(Usage { input_tokens: 5, output_tokens: 1, ..Usage::default() }),
        ScriptTurn::tool_call(tool_call("c2", "tool_search", json!({"query": "delete safely"})))
            .with_usage(Usage { input_tokens: 5, output_tokens: 1, ..Usage::default() }),
        ScriptTurn::tool_call(tool_call(
            "c3",
            "trash",
            json!({"path": trash_target.display().to_string()}),
        ))
        .with_usage(Usage { input_tokens: 5, output_tokens: 1, ..Usage::default() }),
        ScriptTurn::tool_call(tool_call("c4", "web_search", json!({"query": "zero factory"})))
            .with_usage(Usage { input_tokens: 5, output_tokens: 1, ..Usage::default() }),
        ScriptTurn::tool_call(tool_call("c5", "web_fetch", json!({"url": fetch_url})))
            .with_usage(Usage { input_tokens: 5, output_tokens: 1, ..Usage::default() }),
        ScriptTurn::text("all five tools ran").with_usage(Usage {
            input_tokens: 5,
            output_tokens: 2,
            ..Usage::default()
        }),
    ];

    let mut agent = AgentLoop::new(
        Box::new(ScriptedProvider::new(turns)),
        tools,
        journal,
        log,
        None,
        LoopConfig { model: "scripted-1".into(), retry_sleep: false, ..LoopConfig::default() },
        PolicyEngine::new(Policy::new(Mode::Auto, ProtectedPaths::for_current())),
        Arc::new(FakeClock::at(1_700_000_000_000)),
    );
    let outcome = agent.run("run the core set").expect("the turn completes");

    assert_eq!(outcome.turns.len(), 6, "one provider turn per tool call plus the final text");
    assert_eq!(outcome.tool_results.len(), 5, "{:?}", outcome.tool_results);
    let result = |id: &str| {
        outcome
            .tool_results
            .iter()
            .find(|entry| entry.call_id == id)
            .unwrap_or_else(|| panic!("missing result for {id}: {:?}", outcome.tool_results))
    };

    // ipython: a real kernel really ran the cell.
    let ipython = result("c1");
    if ipython_available {
        assert!(
            ipython.output.contains("kernel lives"),
            "the real kernel executed the cell: {ipython:?}"
        );
    } else {
        assert!(
            ipython.output.contains("unavailable") || ipython.output.contains("cannot start"),
            "without Python the tool answers honestly: {ipython:?}"
        );
    }

    // tool_search: real BM25 over the composed registry.
    let search = result("c2");
    assert!(
        search.output.contains("trash"),
        "the BM25 index includes the trash tool: {search:?}"
    );

    // trash: the file really moved to the OS trash.
    let trash = result("c3");
    assert!(trash.output.contains("trashed"), "{trash:?}");
    assert!(
        !trash_target.exists(),
        "an allowed trash call really removed the file from its location"
    );

    // web_search: real engines ran and the RRF fusion answered.
    let web = result("c4");
    assert!(
        web.output.contains("zero factory") && web.output.contains("stub-a"),
        "both real engines ran and fused: {web:?}"
    );

    // web_fetch: the egress-guarded fetch really hit the loopback fixture.
    let fetch = result("c5");
    assert!(
        fetch.output.contains("hello from the fixture page")
            || fetch.output.contains("Zero fetch fixture"),
        "the real fetch and reader extraction answered: {fetch:?}"
    );

    // The final text turn closes the loop.
    assert_eq!(outcome.final_text, "all five tools ran");
    assert_eq!(outcome.usage.input_tokens, 30);
    assert_eq!(outcome.usage.output_tokens, 7);
}
