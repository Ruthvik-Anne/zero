//! End-to-end factory test against a local mock Ollama HTTP server.
//!
//! Proves the composition: `/api/show` tool probe, streaming `/api/chat`,
//! workspace `write_file` dispatch through the policy engine, durable session
//! and run summary artifacts, and the pinned goal/task state.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use zero_agent::factory::{run_factory, FactoryOptions};
use zero_policy::Mode;

struct MockOllama {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockOllama {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = std::net::TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn start_mock(tool_support: bool) -> MockOllama {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = stop.clone();
    let handle = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut chat_calls = 0usize;
        while !stop_thread.load(Ordering::SeqCst) {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(10));
                    continue;
                }
                Err(_) => break,
            };
            let _ = stream.set_nonblocking(false);
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n").map(|pos| pos + 4)
            else {
                continue;
            };
            let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = raw[header_end..].to_vec();
            while body.len() < content_length {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&buf[..n]),
                }
            }
            let request_line = headers.lines().next().unwrap_or("");
            let path = request_line.split_whitespace().nth(1).unwrap_or("");
            let (content_type, payload) = if path == "/api/show" {
                let capabilities = if tool_support {
                    serde_json::json!({"capabilities": ["completion", "tools"]})
                } else {
                    serde_json::json!({"capabilities": ["completion"]})
                };
                ("application/json", capabilities.to_string())
            } else if path == "/api/chat" {
                chat_calls += 1;
                if chat_calls == 1 {
                    let call = serde_json::json!({
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [{
                                "function": {
                                    "name": "write_file",
                                    "arguments": {"path": "hello.txt", "content": "hi from the factory\n"}
                                }
                            }]
                        },
                        "done": false
                    });
                    let done = serde_json::json!({
                        "message": {"role": "assistant", "content": ""},
                        "done": true,
                        "done_reason": "stop",
                        "prompt_eval_count": 12,
                        "eval_count": 4
                    });
                    ("application/x-ndjson", format!("{call}\n{done}\n"))
                } else {
                    let answer = serde_json::json!({
                        "message": {"role": "assistant", "content": "done: wrote hello.txt"},
                        "done": false
                    });
                    let done = serde_json::json!({
                        "message": {"role": "assistant", "content": ""},
                        "done": true,
                        "done_reason": "stop",
                        "prompt_eval_count": 20,
                        "eval_count": 6
                    });
                    ("application/x-ndjson", format!("{answer}\n{done}\n"))
                }
            } else {
                ("application/json", serde_json::json!({"error": "not found"}).to_string())
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    MockOllama {
        url: format!("http://{addr}"),
        stop,
        handle: Some(handle),
    }
}

#[test]
fn factory_probe_tool_call_write_and_summary_work_end_to_end() {
    let server = start_mock(true);
    let workspace = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let mut options = FactoryOptions::new(workspace.path(), "ship a verified fix");
    options.task = "write hello.txt".into();
    options.base_url = server.url.clone();
    options.model = "mock-local".into();
    options.timeout_ms = 5_000;
    options.mode = Mode::Auto;
    options.data_dir = data.path().to_path_buf();
    options.session_name = Some("unit".into());
    options.delegate = false;
    options.max_turns = 4;

    let run = run_factory(&options).expect("factory run");
    assert_eq!(run.outcome.turns.len(), 2, "{:?}", run.outcome.turns);
    assert_eq!(run.outcome.usage.input_tokens, 32);
    assert_eq!(run.outcome.usage.output_tokens, 10);
    assert!(run.outcome.final_text.contains("wrote hello.txt"));
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("hello.txt")).unwrap(),
        "hi from the factory\n"
    );

    assert!(run.session_path.exists());
    let session = std::fs::read_to_string(&run.session_path).unwrap();
    assert!(session.contains("factory.start"), "{session}");
    assert!(session.contains("ship a verified fix"), "goal persisted");
    assert!(session.contains("write hello.txt"), "task persisted");
    assert!(session.contains("run.summary"), "run summary logged");
    assert!(session.contains("\"turn\":0"), "turn record logged");

    let summary: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&run.summary_path).unwrap()).unwrap();
    assert_eq!(summary["goal"], "ship a verified fix");
    assert_eq!(summary["task"], "write hello.txt");
    assert_eq!(summary["final_text"], "done: wrote hello.txt");
    assert_eq!(summary["input_tokens"], 32);
    assert_eq!(summary["output_tokens"], 10);
    assert_eq!(summary["turns"].as_array().unwrap().len(), 2);
}

#[test]
fn factory_refuses_a_model_without_tool_support_at_startup() {
    let server = start_mock(false);
    let workspace = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let mut options = FactoryOptions::new(workspace.path(), "test refusal");
    options.base_url = server.url.clone();
    options.model = "mock-no-tools".into();
    options.timeout_ms = 5_000;
    options.data_dir = data.path().to_path_buf();
    let error = run_factory(&options).unwrap_err();
    assert_eq!(error.code(), zero_types::ErrorCode::ProviderNoTools);
    assert!(error.message().contains("mock-no-tools"), "{}", error.message());
}
