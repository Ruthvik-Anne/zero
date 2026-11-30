//! `zero login` / `zero logout` CLI evidence.
//!
//! Every network interaction is served by a loopback `TcpListener` HTTP stub.
//! No real OpenCode Console endpoint is contacted.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

use zero_secrets::credentials::EncryptedStore;

const STORE_FILE: &str = "credentials.enc";

struct Reply {
    status: u16,
    body: String,
}

fn reply(status: u16, body: impl Into<String>) -> Reply {
    Reply { status, body: body.into() }
}

/// A one-thread HTTP stub. `routes` maps a path to a queue of replies; the
/// server stops after the queues are exhausted, so no request is invented or
/// silently dropped.
struct Stub {
    base: String,
    _handle: std::thread::JoinHandle<()>,
}

fn stub(routes: Vec<(&str, Vec<Reply>)>) -> Stub {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback");
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mut routes: Vec<(String, Vec<Reply>)> = routes
        .into_iter()
        .map(|(path, replies)| (path.to_string(), replies))
        .collect();
    let total: usize = routes.iter().map(|(_, replies)| replies.len()).sum();
    let handle = std::thread::spawn(move || {
        for _ in 0..total {
            let (mut stream, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(_) => return,
            };
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 2048];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                    Err(_) => break,
                }
                if request_complete(&buffer) || buffer.len() > 128 * 1024 {
                    break;
                }
            }
            let head_end = find(&buffer, b"\r\n\r\n").unwrap_or(buffer.len());
            let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
            let target = head
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let path = target.split('?').next().unwrap_or(target);
            let chosen = routes
                .iter_mut()
                .find(|(route, _)| route == path)
                .and_then(|(_, queue)| {
                    if queue.is_empty() {
                        None
                    } else {
                        Some(queue.remove(0))
                    }
                })
                .unwrap_or_else(|| reply(404, r#"{"error":"unexpected_route"}"#));
            let reason = match chosen.status {
                200 => "OK",
                400 => "Bad Request",
                404 => "Not Found",
                _ => "Error",
            };
            let response = format!(
                "HTTP/1.1 {} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                chosen.status,
                chosen.body.len(),
                chosen.body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    Stub { base, _handle: handle }
}

fn request_complete(buffer: &[u8]) -> bool {
    let Some(head_end) = find(buffer, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).to_ascii_lowercase();
    let length = head
        .lines()
        .find_map(|line| {
            line.strip_prefix("content-length:")
                .map(|value| value.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    buffer.len() >= head_end + 4 + length
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

fn zero(args: &[&str], data_dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zero"))
        .args(args)
        .arg("--data-dir")
        .arg(data_dir)
        .output()
        .expect("run zero")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn device_code(expires_in: i64) -> String {
    format!(
        r#"{{"device_code":"device-code-never-printed","user_code":"ABCD-EFGH","verification_uri":"/device?user_code=ABCD-EFGH","expires_in":{expires_in},"interval":1}}"#
    )
}

fn stored_value(store_path: &Path, account: &str) -> serde_json::Value {
    let mut store = EncryptedStore::open(store_path, None).expect("reopen store");
    let encoded = store
        .get("opencode", account)
        .expect("read credential")
        .expect("credential exists");
    serde_json::from_str(&encoded).expect("stored value is JSON")
}

#[test]
fn login_stores_a_token_status_reports_it_refresh_rotates_it_and_logout_removes_it() {
    let dir = tempfile::tempdir().unwrap();
    let stub = stub(vec![
        ("/auth/device/code", vec![reply(200, device_code(600))]),
        (
            "/auth/device/token",
            vec![
                reply(
                    200,
                    r#"{"access_token":"test-access-token","refresh_token":"test-refresh-token","expires_in":3600}"#,
                ),
                reply(
                    200,
                    r#"{"access_token":"rotated-access-token","refresh_token":"rotated-refresh-token","expires_in":3600}"#,
                ),
            ],
        ),
    ]);

    // 1. Sign in through the real device flow.
    let out = zero(
        &["login", "opencode", "--no-browser", "--json", "--base", &stub.base],
        dir.path(),
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let login_stdout = stdout(&out);
    let login_stderr = stderr(&out);
    assert!(login_stdout.contains("\"provider\":\"opencode\""), "{login_stdout}");
    assert!(login_stdout.contains("\"account\":\"default\""), "{login_stdout}");
    assert!(login_stdout.contains("\"stored\":true"), "{login_stdout}");
    assert!(login_stderr.contains("ABCD-EFGH"), "user code missing: {login_stderr}");
    assert!(
        login_stderr.contains("http://127.0.0.1:"),
        "verification URL missing: {login_stderr}"
    );
    assert!(!login_stdout.contains("test-access-token"), "{login_stdout}");
    assert!(!login_stderr.contains("test-access-token"), "{login_stderr}");
    assert!(!login_stderr.contains("test-refresh-token"), "{login_stderr}");
    assert!(
        !login_stdout.contains("device-code-never-printed"),
        "the device code must never be printed: {login_stdout}"
    );

    // 2. The token is on disk only inside the encrypted envelope.
    let store_path = dir.path().join(STORE_FILE);
    let raw = std::fs::read_to_string(&store_path).expect("store file");
    assert!(!raw.contains("test-access-token"), "plaintext token on disk");
    assert!(!raw.contains("test-refresh-token"), "plaintext refresh token on disk");
    let saved = stored_value(&store_path, "default");
    assert_eq!(saved["access_token"], "test-access-token");
    assert_eq!(saved["refresh_token"], "test-refresh-token");
    assert!(saved["expires_at_ms"].as_i64().unwrap() > 0);

    // 3. Status reports the account and expiry without the secret.
    let out = zero(&["login", "opencode", "--status", "--json"], dir.path());
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let status: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(status["provider"], "opencode");
    assert_eq!(status["account"], "default");
    assert_eq!(status["stored"], true);
    assert!(status["expires_at_ms"].as_i64().unwrap() > 0);
    assert!(!stdout(&out).contains("test-access-token"));
    let text = zero(&["login", "opencode", "--status"], dir.path());
    assert!(text.status.success());
    assert!(stdout(&text).contains("stored"), "{}", stdout(&text));
    assert!(stdout(&text).contains("default"), "{}", stdout(&text));
    assert!(!stdout(&text).contains("test-access-token"));

    // 4. Refresh rotates the stored token.
    let out = zero(
        &["login", "opencode", "--refresh", "--json", "--base", &stub.base],
        dir.path(),
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("rotated-access-token"));
    let rotated = stored_value(&store_path, "default");
    assert_eq!(rotated["access_token"], "rotated-access-token");
    assert_eq!(rotated["refresh_token"], "rotated-refresh-token");

    // 5. Logout removes the provider entry.
    let out = zero(&["logout", "opencode"], dir.path());
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("signed out"), "{}", stdout(&out));
    let store = EncryptedStore::open(&store_path, None).unwrap();
    assert!(store.accounts("opencode").is_empty());

    let out = zero(&["login", "opencode", "--status", "--json"], dir.path());
    let status: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(status["stored"], false);
    assert!(status["account"].is_null());

    // 6. Refresh after logout fails closed, without a token and without a request.
    let out = zero(
        &["login", "opencode", "--refresh", "--no-browser", "--base", &stub.base],
        dir.path(),
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("run `zero login opencode`"), "{}", stderr(&out));
}

#[test]
fn login_reports_an_expired_device_code_and_exits_non_zero() {
    let dir = tempfile::tempdir().unwrap();
    let stub = stub(vec![
        ("/auth/device/code", vec![reply(200, device_code(1))]),
        (
            "/auth/device/token",
            vec![reply(200, r#"{"error":"expired_token","error_description":"the code expired"}"#)],
        ),
    ]);
    let out = zero(
        &["login", "opencode", "--no-browser", "--base", &stub.base],
        dir.path(),
    );
    assert!(!out.status.success());
    let stderr = stderr(&out);
    assert!(stderr.contains("expired_token"), "{stderr}");
    assert!(stderr.contains("zero.prv.auth"), "{stderr}");
    assert!(!dir.path().join(STORE_FILE).exists(), "nothing is stored on failure");
}

#[test]
fn login_slow_down_is_respected_and_the_flow_still_completes() {
    let dir = tempfile::tempdir().unwrap();
    let stub = stub(vec![
        ("/auth/device/code", vec![reply(200, device_code(30))]),
        (
            "/auth/device/token",
            vec![
                reply(200, r#"{"error":"slow_down"}"#),
                reply(
                    200,
                    r#"{"access_token":"slow-access-token","refresh_token":"slow-refresh-token","expires_in":3600}"#,
                ),
            ],
        ),
    ]);
    let out = zero(
        &["login", "opencode", "--no-browser", "--json", "--base", &stub.base],
        dir.path(),
    );
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let saved = stored_value(&dir.path().join(STORE_FILE), "default");
    assert_eq!(saved["access_token"], "slow-access-token");
}

#[test]
fn login_status_on_an_empty_data_dir_reports_not_stored_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = zero(&["login", "opencode", "--status", "--json"], dir.path());
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let status: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(status["stored"], false);
    assert_eq!(status["provider"], "opencode");
    assert!(status["account"].is_null());
    assert!(status["expires_at_ms"].is_null());
    assert!(!dir.path().join(STORE_FILE).exists(), "status must not create a store");
}

#[test]
fn login_logout_all_removes_the_whole_store() {
    let dir = tempfile::tempdir().unwrap();
    let store_path = dir.path().join(STORE_FILE);
    {
        let mut store = EncryptedStore::open(&store_path, None).unwrap();
        store.set("opencode", "default", r#"{"access_token":"one"}"#).unwrap();
        store.set("openai", "work", r#"{"access_token":"two"}"#).unwrap();
    }
    assert!(store_path.exists());
    let out = zero(&["logout", "--all"], dir.path());
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    assert!(!store_path.exists(), "the credential store is removed");
    assert!(
        !dir.path().join("credentials.machine").exists(),
        "the machine key is removed with the store"
    );
}
