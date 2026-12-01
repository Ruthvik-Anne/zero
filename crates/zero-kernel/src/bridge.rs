//! The kernel host bridge (KRN-05, failure-modes audit P0-2): the preloaded
//! `zero.web_search` / `zero.tool_search` / `zero.trash` call REAL host
//! effects through a loopback HTTP seam instead of raising
//! `PermissionError`.
//!
//! The bridge gives the kernel **no ambient authority**: every bridged call
//! is a typed [`HostRequest`] evaluated by the live policy engine
//! (`execute_host_request`), exactly like the other kernel effects. `trash`
//! routes through the same gated OS-trash path as `KernelHost::delete_file`
//! (EDT-06). The search implementations are injected by the composition
//! root through [`HostServices`] — the kernel only ever sees policy-gated
//! results, and the layering stays intact (`zero-web` and the tool registry
//! live above this crate).
//!
//! Transport: a loopback `127.0.0.1` listener with a per-bridge random
//! token. The token identifies the bridge to the kernel, which already knows
//! it; it is not the security boundary — the policy engine is. Loopback-only
//! binding keeps other processes from reaching the listener, and requests
//! are bounded in size and duration.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use zero_fs::trash::{TrashOutcome, TrashService};
use zero_policy::dispatch::{execute_host_request, FileOp, HostRequest, PolicyEngine};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::protected::ProtectedPaths;

/// Bounded request body; a bridged call is a query, never a payload dump.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// One bridged call's socket budget.
const BRIDGE_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// The host's real implementations behind the bridge. Implemented by the
/// composition root: the agent wires `zero-web`'s search and its live tool
/// registry here (TOOL-02). The kernel never sees the implementations.
pub trait HostServices: Send + Sync {
    fn web_search(&self, query: &str) -> Result<serde_json::Value>;
    fn tool_search(&self, query: &str) -> Result<serde_json::Value>;
}

/// A running loopback bridge: the URL the kernel preload calls, its token,
/// and the server thread. Dropping stops the server.
pub struct HostBridge {
    port: u16,
    token: String,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl HostBridge {
    pub fn start(engine: PolicyEngine, services: Arc<dyn HostServices>) -> Result<Self> {
        let protected: ProtectedPaths = engine.policy.protected.clone();
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|error| {
            ZeroError::new(ErrorCode::Io, format!("cannot bind the kernel host bridge: {error}"))
        })?;
        let port = listener
            .local_addr()
            .map_err(|error| ZeroError::new(ErrorCode::Io, format!("no bridge address: {error}")))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|error| ZeroError::new(ErrorCode::Io, format!("cannot set nonblocking: {error}")))?;
        let mut token_seed = [0u8; 32];
        getrandom::getrandom(&mut token_seed)
            .map_err(|error| ZeroError::new(ErrorCode::Internal, format!("no bridge token: {error}")))?;
        let token: String = token_seed.iter().map(|byte| format!("{byte:02x}")).collect();

        let running = Arc::new(AtomicBool::new(true));
        let dispatch = Arc::new(Mutex::new(Dispatch {
            engine,
            trash: TrashService::new(protected),
            services,
        }));
        let thread = {
            let running = running.clone();
            let token = token.clone();
            let dispatch = dispatch.clone();
            std::thread::spawn(move || accept_loop(listener, running, &token, dispatch))
        };
        Ok(Self { port, token, running, thread: Some(thread) })
    }

    /// The loopback URL the kernel preload calls.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    pub fn token(&self) -> &str {
        &self.token
    }
}

impl Drop for HostBridge {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Dispatch {
    engine: PolicyEngine,
    trash: TrashService,
    services: Arc<dyn HostServices>,
}

fn accept_loop(
    listener: TcpListener,
    running: Arc<AtomicBool>,
    token: &str,
    dispatch: Arc<Mutex<Dispatch>>,
) {
    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                // Windows: an accepted socket inherits the listener's
                // non-blocking mode; the handler does blocking, timeout-bounded
                // reads, so put it back before use.
                let _ = stream.set_nonblocking(false);
                let dispatch = dispatch.clone();
                let token = token.to_string();
                std::thread::spawn(move || {
                    let _ = handle(stream, &token, dispatch);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

fn handle(mut stream: TcpStream, token: &str, dispatch: Arc<Mutex<Dispatch>>) -> Result<()> {
    let _ = stream.set_read_timeout(Some(BRIDGE_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(BRIDGE_IO_TIMEOUT));
    let request = read_http_request(&mut stream)?;
    let Some((headers, body)) = request else {
        let _ = write_response(&mut stream, 400, r#"{"ok":false,"message":"malformed request"}"#);
        return Ok(());
    };
    if !authorized(&headers, token) {
        let _ = write_response(&mut stream, 403, r#"{"ok":false,"message":"bridge token rejected"}"#);
        return Ok(());
    }
    let answer = route(&body, &dispatch);
    let payload = match answer {
        Ok(value) => serde_json::json!({ "ok": true, "result": value }).to_string(),
        Err(error) => serde_json::json!({
            "ok": false,
            "code": error.code().as_str(),
            "message": error.message(),
        })
        .to_string(),
    };    write_response(&mut stream, 200, &payload)
}

/// One bridged kernel call: parse, dispatch through the policy gate, answer.
fn route(body: &str, dispatch: &Mutex<Dispatch>) -> Result<serde_json::Value> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|error| ZeroError::new(ErrorCode::InvalidInput, format!("bad bridge request: {error}")))?;
    let tool = value
        .get("tool")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "bridge request needs `tool`"))?;
    let args = value.get("args").cloned().unwrap_or(serde_json::Value::Null);
    let now = now_ms();
    let mut dispatch = dispatch.lock().map_err(|_| {
        ZeroError::new(ErrorCode::Internal, "the bridge dispatch thread died")
    })?;
    match tool {
        "web_search" => {
            let query = argument(&args, "query")?;
            let services = dispatch.services.clone();
            let request = HostRequest::Search { query: query.clone() };
            execute_host_request(&mut dispatch.engine, &request, now, move || {
                services.web_search(&query)
            })
        }
        "tool_search" => {
            let query = argument(&args, "query")?;
            let services = dispatch.services.clone();
            let request = HostRequest::ToolSearch { query: query.clone() };
            execute_host_request(&mut dispatch.engine, &request, now, move || {
                services.tool_search(&query)
            })
        }
        "trash" => {
            let path = argument(&args, "path")?;
            let path = std::path::PathBuf::from(path);
            let trash = dispatch.trash.clone();
            let request = HostRequest::File { op: FileOp::Delete, path: path.clone() };
            execute_host_request(&mut dispatch.engine, &request, now, move || {
                match trash.trash(&path)? {
                    TrashOutcome::Trashed { path } => Ok(serde_json::json!({ "trashed": path.to_string_lossy() })),
                    TrashOutcome::Refused { reason, kind, .. } => Err(ZeroError::new(
                        ErrorCode::PolicyDenied,
                        format!("the trash service refused the delete ({kind}): {reason}"),
                    )),
                }
            })
        }
        other => Err(ZeroError::new(
            ErrorCode::InvalidInput,
            format!("unknown bridge tool `{other}`"),
        )),
    }
}

fn argument(args: &serde_json::Value, name: &str) -> Result<String> {
    args.get(name)
        .and_then(serde_json::Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| {
            ZeroError::new(ErrorCode::InvalidInput, format!("the bridge request needs `{name}`"))
        })
}

fn authorized(headers: &str, token: &str) -> bool {
    headers
        .lines()
        .any(|line| line.trim_end().eq_ignore_ascii_case(&format!("x-zero-token: {token}")))
}

/// Read headers + Content-Length-bounded body. `None` when malformed.
fn read_http_request(stream: &mut TcpStream) -> Result<Option<(String, String)>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(at) = find_header_end(&buffer) {
            break at;
        }
        if buffer.len() > 16 * 1024 {
            return Ok(None);
        }
        let read = match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(_) => return Ok(None),
        };
        buffer.extend_from_slice(&chunk[..read]);
    };
    let headers = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BYTES {
        return Ok(None);
    }
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(_) => return Ok(None),
        };
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Some((headers, String::from_utf8_lossy(&body).into_owned())))
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n").map(|at| at + 4)
}

fn write_response(stream: &mut TcpStream, status: u16, body: &str) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}
