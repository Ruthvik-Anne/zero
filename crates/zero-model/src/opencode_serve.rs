//! OpenCode `serve` provider (PUB-04): use the documented free models through a
//! locally running `opencode serve` instance, but only while an authenticated
//! Halcyon mode is active.
//!
//! `opencode serve` is not an OpenAI-compatible chat endpoint: it is the
//! agent server, so a Zero turn maps to one short-lived OpenCode session:
//!
//! 1. the gate must pass ([`zero_types::ModeGate`]) — checked before every
//!    request, not once at construction;
//! 2. the model must be one of the free OpenCode rows in the model table, so a
//!    paid model cannot ride this path;
//! 3. `POST /api/session`, `POST /api/session/{id}/model`, and
//!    `POST /api/session/{id}/prompt` start the turn;
//! 4. `GET /api/session/{id}/message` is polled until the assistant message has
//!    a finish reason, then `DELETE /api/session/{id}` cleans up.
//!
//! The API used here is documented in `docs/opencode-serve.md` against
//! <https://opencode.ai/docs/api> (checked 2026-11-26). The server defaults to
//! `127.0.0.1:4096`; a non-loopback address requires an explicit opt-in because
//! the API can run shell commands. Set `OPENCODE_SERVER_PASSWORD` on the server
//! and pass the same value here to enable HTTP basic auth (username `opencode`).
//!
//! Limits, stated plainly: this path has no streaming (the server returns whole
//! messages), no Zero tool forwarding (OpenCode runs its own tools), and no
//! per-request cost below the server's own report. Those are capability
//! declarations in [`OpencodeServeProvider::capabilities`], not silent drops.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::ModeGate;

use crate::errors::{malformed_body, map_reqwest, map_status, retry_after};
use crate::pool::seed_default;
use crate::provider::{
    Capabilities, CompletionRequest, EventSink, Provider, ProviderEvent, ProviderResponse,
    StopReason, Usage,
};

/// Default `opencode serve` address.
pub const DEFAULT_BASE_URL: &str = "http://127.0.0.1:4096";
/// Basic-auth username the server expects; only the password is configurable.
pub const SERVER_USERNAME: &str = "opencode";
/// Provider id shared with the model table.
pub const PROVIDER_ID: &str = "opencode";

/// Configuration for one free model behind a local `opencode serve`.
#[derive(Clone, Deserialize)]
pub struct OpencodeServeConfig {
    /// Server base URL, for example `http://127.0.0.1:4096`.
    pub base_url: String,
    /// `OPENCODE_SERVER_PASSWORD` value, when the server enables basic auth.
    pub password: Option<String>,
    /// Model id to use, for example `big-pickle`.
    pub model_id: String,
    /// Per-request HTTP timeout.
    pub timeout_ms: u64,
    /// Total time allowed for one turn, including polling.
    pub turn_timeout_ms: u64,
    /// Delay between message polls.
    pub poll_interval_ms: u64,
    /// Allow a non-loopback server. Off by default: the API can run commands.
    pub allow_remote: bool,
}

impl std::fmt::Debug for OpencodeServeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpencodeServeConfig")
            .field("base_url", &self.base_url)
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("model_id", &self.model_id)
            .field("timeout_ms", &self.timeout_ms)
            .field("turn_timeout_ms", &self.turn_timeout_ms)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("allow_remote", &self.allow_remote)
            .finish()
    }
}

impl OpencodeServeConfig {
    /// A loopback configuration for one model with conservative timeouts.
    pub fn new(model_id: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            password: None,
            model_id: model_id.into(),
            timeout_ms: 30_000,
            turn_timeout_ms: 120_000,
            poll_interval_ms: 250,
            allow_remote: false,
        }
    }
}

/// What the server reports, filtered to the models Zero may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeProbe {
    /// Server version string, when reported.
    pub version: Option<String>,
    /// Model ids the model table marks free and the server actually offers.
    pub free_models: Vec<String>,
}

/// A provider that speaks to `opencode serve` for documented free models.
pub struct OpencodeServeProvider {
    config: OpencodeServeConfig,
    client: reqwest::blocking::Client,
    gate: Arc<dyn ModeGate>,
    free_models: BTreeSet<String>,
    context_limit: u64,
    output_limit: u64,
}

impl std::fmt::Debug for OpencodeServeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpencodeServeProvider")
            .field("config", &self.config)
            .field("gate", &self.gate.label())
            .field("free_models", &self.free_models.len())
            .finish()
    }
}

impl OpencodeServeProvider {
    /// Build a provider, refusing an unsafe endpoint or a non-free model.
    pub fn new(config: OpencodeServeConfig, gate: Arc<dyn ModeGate>) -> Result<Self> {
        validate_base_url(&config.base_url, config.allow_remote)?;
        if config.poll_interval_ms == 0 {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                "poll_interval_ms must be at least 1",
            ));
        }
        let free_models = free_model_ids();
        if !free_models.contains(&config.model_id) {
            return Err(ZeroError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "`{}` is not a documented free OpenCode model; gated free-model access allows only: {}",
                    config.model_id,
                    free_models.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
            ));
        }
        let (context_limit, output_limit) = limits_for(&config.model_id);
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_millis(config.timeout_ms.max(1)))
            .build()
            .map_err(|error| map_reqwest(&error))?;
        Ok(Self {
            config,
            client,
            gate,
            free_models,
            context_limit,
            output_limit,
        })
    }

    /// The model this provider is configured for.
    pub fn model_id(&self) -> &str {
        &self.config.model_id
    }

    /// Every free model Zero will accept through this path.
    pub fn allowed_models(&self) -> Vec<String> {
        self.free_models.iter().cloned().collect()
    }

    /// Read `GET /api/info` and `GET /api/model`, keeping only free models.
    ///
    /// The gate is checked first: probing still spends the workspace's mode and
    /// touches a server that can run shell commands.
    pub fn probe(&self) -> Result<ServeProbe> {
        self.gate.require_active()?;
        let info = self.request(Method::Get, "/api/info", None)?;
        let version = info
            .get("version")
            .and_then(|value| value.as_str())
            .map(str::to_string);
        let listed = self.request(Method::Get, "/api/model", None)?;
        let mut free = Vec::new();
        if let Some(data) = listed.get("data").and_then(|value| value.as_array()) {
            for entry in data {
                let id = entry
                    .get("id")
                    .and_then(|value| value.as_str())
                    .or_else(|| entry.get("modelID").and_then(|value| value.as_str()));
                if let Some(id) = id {
                    if self.free_models.contains(id) && !free.iter().any(|seen| seen == id) {
                        free.push(id.to_string());
                    }
                }
            }
        }
        free.sort();
        Ok(ServeProbe {
            version,
            free_models: free,
        })
    }

    fn request(&self, method: Method, path: &str, body: Option<serde_json::Value>) -> Result<serde_json::Value> {
        let url = format!("{}{path}", self.config.base_url.trim_end_matches('/'));
        let mut request = match method {
            Method::Get => self.client.get(url),
            Method::Post => self.client.post(url).json(&body.unwrap_or(serde_json::Value::Null)),
            Method::Delete => self.client.delete(url),
        };
        if let Some(password) = self.config.password.as_deref() {
            request = request.basic_auth(SERVER_USERNAME, Some(password));
        }
        let response = request.send().map_err(|error| map_reqwest(&error))?;
        let status = response.status().as_u16();
        let retry = retry_after(response.headers());
        let text = response.text().map_err(|error| map_reqwest(&error))?;
        if !(200..300).contains(&status) {
            return Err(map_status(status, &text, retry));
        }
        if text.trim().is_empty() {
            return Ok(serde_json::Value::Null);
        }
        serde_json::from_str(&text).map_err(|error| malformed_body(&error.to_string()))
    }

    fn create_session(&self) -> Result<String> {
        let body = serde_json::json!({
            "title": "zero turn",
            "model": { "providerID": PROVIDER_ID, "id": self.config.model_id },
        });
        let created = self.request(Method::Post, "/api/session", Some(body))?;
        created
            .get("data")
            .and_then(|data| data.get("id"))
            .and_then(|id| id.as_str())
            .map(str::to_string)
            .ok_or_else(|| malformed_body("session create returned no `data.id`"))
    }

    fn select_model(&self, session: &str) -> Result<()> {
        let body = serde_json::json!({
            "model": { "providerID": PROVIDER_ID, "id": self.config.model_id },
        });
        let path = format!("/api/session/{session}/model");
        self.request(Method::Post, &path, Some(body)).map(|_| ())
    }

    fn send_prompt(&self, session: &str, text: &str) -> Result<()> {
        let body = serde_json::json!({ "text": text });
        let path = format!("/api/session/{session}/prompt");
        self.request(Method::Post, &path, Some(body)).map(|_| ())
    }

    fn messages(&self, session: &str) -> Result<serde_json::Value> {
        let path = format!("/api/session/{session}/message?type=assistant&order=asc");
        self.request(Method::Get, &path, None)
    }

    fn delete_session(&self, session: &str) {
        let path = format!("/api/session/{session}");
        // Cleanup is best effort: a leaked empty session is not worth failing a
        // turn that already produced an answer.
        let _ = self.request(Method::Delete, &path, None);
    }

    fn wait_for_assistant(&self, session: &str) -> Result<AssistantTurn> {
        let deadline = Instant::now() + Duration::from_millis(self.config.turn_timeout_ms.max(1));
        loop {
            if let Some(turn) = latest_finished_assistant(&self.messages(session)?)? {
                return Ok(turn);
            }
            if Instant::now() >= deadline {
                return Err(ZeroError::new(
                    ErrorCode::ProviderTimeout,
                    format!(
                        "opencode serve did not finish the turn for `{}` within {} ms",
                        self.config.model_id, self.config.turn_timeout_ms
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(self.config.poll_interval_ms));
        }
    }
}

impl Provider for OpencodeServeProvider {
    fn id(&self) -> &str {
        "opencode-serve"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            streaming: false,
            tool_calls: false,
            vision: false,
            context_limit: self.context_limit,
            output_limit: self.output_limit,
        }
    }

    fn complete(
        &mut self,
        request: &CompletionRequest,
        sink: &mut dyn EventSink,
    ) -> Result<ProviderResponse> {
        let started = Instant::now();
        // The gate is checked before the first socket call on every turn, so a
        // mode that was revoked since the last turn stops this one.
        self.gate.require_active()?;
        if !request.model.is_empty() && request.model != self.config.model_id {
            return Err(ZeroError::new(
                ErrorCode::PolicyDenied,
                format!(
                    "this provider is pinned to the free model `{}`; `{}` is refused",
                    self.config.model_id, request.model
                ),
            ));
        }
        if !request.tools.is_empty() {
            return Err(ZeroError::new(
                ErrorCode::ProviderNoTools,
                "the opencode serve bridge runs OpenCode's own tools and does not forward Zero tool schemas",
            ));
        }
        let prompt = render_prompt(&request.messages);
        if prompt.trim().is_empty() {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                "a turn needs at least one non-empty message",
            ));
        }

        let session = self.create_session()?;
        let result = (|| {
            self.select_model(&session)?;
            self.send_prompt(&session, &prompt)?;
            self.wait_for_assistant(&session)
        })();
        self.delete_session(&session);
        let turn = result?;

        sink.event(ProviderEvent::TextDelta {
            text: turn.text.clone(),
        });
        sink.event(ProviderEvent::Usage { usage: turn.usage });
        sink.event(ProviderEvent::Done { stop: turn.stop });
        Ok(ProviderResponse {
            model: self.config.model_id.clone(),
            text: turn.text,
            thinking: String::new(),
            tool_calls: Vec::new(),
            usage: turn.usage,
            stop: turn.stop,
            latency_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Method {
    Get,
    Post,
    Delete,
}

struct AssistantTurn {
    text: String,
    usage: Usage,
    stop: StopReason,
}

/// The last finished assistant message, if there is one.
fn latest_finished_assistant(response: &serde_json::Value) -> Result<Option<AssistantTurn>> {
    let Some(data) = response.get("data").and_then(|value| value.as_array()) else {
        return Ok(None);
    };
    for message in data.iter().rev() {
        if message.get("type").and_then(|value| value.as_str()) != Some("assistant") {
            continue;
        }
        let finished = message
            .get("finish")
            .and_then(|value| value.as_str())
            .is_some()
            || message
                .get("time")
                .and_then(|time| time.get("completed"))
                .is_some();
        if !finished {
            continue;
        }
        let finish = message
            .get("finish")
            .and_then(|value| value.as_str())
            .unwrap_or("stop");
        // A finished message is not automatically a successful one. The server
        // reports provider failures on the assistant message itself (for
        // example, a free model that needs a privacy opt-in), and turning those
        // into an empty "success" hides the reason from the user.
        if finish == "error" || message.get("error").is_some() {
            return Err(assistant_error(message));
        }
        let mut text = String::new();
        if let Some(parts) = message.get("content").and_then(|value| value.as_array()) {
            for part in parts {
                if part.get("type").and_then(|value| value.as_str()) == Some("text") {
                    if let Some(chunk) = part.get("text").and_then(|value| value.as_str()) {
                        text.push_str(chunk);
                    }
                }
            }
        }
        if text.trim().is_empty() {
            return Err(ZeroError::new(
                ErrorCode::ProviderProtocol,
                format!(
                    "opencode serve finished the turn for `{}` with no text (finish `{finish}`)",
                    "the pinned free model"
                ),
            ));
        }
        return Ok(Some(AssistantTurn {
            text,
            usage: usage_from(message),
            stop: stop_from(finish),
        }));
    }
    Ok(None)
}

/// Turn a server-side assistant `error` object into a typed provider error.
fn assistant_error(message: &serde_json::Value) -> ZeroError {
    let error = message.get("error");
    let detail = error
        .and_then(|error| error.get("message"))
        .and_then(|value| value.as_str())
        .unwrap_or("opencode serve reported an error for this turn");
    // T-PUB-29/B-08: the free-endpoint training refusal must name the exact
    // Console path, so the organisation owner knows precisely what to enable
    // instead of hunting for "the console".
    let detail = if detail.contains("train on request data") {
        format!(
            "{detail} Enable it in the OpenCode Console: organisation Settings -> Privacy -> \
             \"Allow free endpoints that train on request data\" (organisation owner decision, \
             see docs/opencode-serve.md)."
        )
    } else {
        detail.to_string()
    };
    let status = error
        .and_then(|error| error.get("status"))
        .and_then(|value| value.as_u64())
        .unwrap_or(0) as u16;
    if status != 0 {
        return map_status(status, &detail, None);
    }
    ZeroError::new(
        ErrorCode::ProviderProtocol,
        format!("opencode serve: {detail}"),
    )
}

fn usage_from(message: &serde_json::Value) -> Usage {
    let tokens = message.get("tokens");
    let count = |name: &str| {
        tokens
            .and_then(|tokens| tokens.get(name))
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    };
    let cache = |name: &str| {
        tokens
            .and_then(|tokens| tokens.get("cache"))
            .and_then(|cache| cache.get(name))
            .and_then(|value| value.as_u64())
            .unwrap_or(0)
    };
    let cost_micros = message
        .get("cost")
        .and_then(|value| value.as_f64())
        .map(|usd| (usd * 1_000_000.0).round() as u64)
        .unwrap_or(0);
    Usage {
        input_tokens: count("input"),
        output_tokens: count("output"),
        cache_read_tokens: cache("read"),
        cache_write_tokens: cache("write"),
        cost_micros,
    }
}

fn stop_from(finish: &str) -> StopReason {
    match finish {
        "length" => StopReason::MaxTokens,
        "content-filter" => StopReason::ContentFilter,
        _ => StopReason::EndTurn,
    }
}

fn render_prompt(messages: &[crate::provider::Message]) -> String {
    let mut out = String::new();
    for message in messages {
        let role = match message.role {
            crate::provider::Role::System => "system",
            crate::provider::Role::User => "user",
            crate::provider::Role::Assistant => "assistant",
            crate::provider::Role::Tool => "tool",
        };
        if message.content.trim().is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(role);
        out.push_str(": ");
        out.push_str(message.content.trim());
    }
    out
}

/// Model ids marked free (zero input+output cost) and servable in the table.
pub fn free_model_ids() -> BTreeSet<String> {
    let seed = seed_default();
    seed.models
        .iter()
        .filter(|entry| {
            entry.provider == PROVIDER_ID
                && entry.cost.combined_micros_per_mtok() == 0
                && entry.availability.servable()
        })
        .map(|entry| entry.model.clone())
        .collect()
}

fn limits_for(model_id: &str) -> (u64, u64) {
    seed_default()
        .models
        .iter()
        .find(|entry| entry.provider == PROVIDER_ID && entry.model == model_id)
        .map(|entry| (entry.context_tokens, entry.output_tokens))
        .unwrap_or((128_000, 8_192))
}

fn validate_base_url(base: &str, allow_remote: bool) -> Result<()> {
    let url = reqwest::Url::parse(base).map_err(|error| {
        ZeroError::new(
            ErrorCode::InvalidInput,
            format!("`{base}` is not a valid server URL: {error}"),
        )
    })?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ZeroError::new(
            ErrorCode::InvalidInput,
            "the opencode serve URL must use http or https",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ZeroError::new(
            ErrorCode::PolicyDenied,
            "put the server password in the password setting, not in the URL",
        ));
    }
    let host = url.host_str().unwrap_or_default();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if !loopback && !allow_remote {
        return Err(ZeroError::new(
            ErrorCode::PolicyDenied,
            "refusing a non-loopback opencode serve endpoint: the API can run commands; \
             pass allow_remote only on a trusted network",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{Collector, Message};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    struct Deny;

    impl ModeGate for Deny {
        fn require_active(&self) -> Result<()> {
            Err(ZeroError::new(
                ErrorCode::PolicyDenied,
                "Halcyon mode is not active",
            ))
        }
    }

    struct Allow(Arc<AtomicUsize>);

    impl ModeGate for Allow {
        fn require_active(&self) -> Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Clone)]
    struct Recorded {
        method: String,
        path: String,
        body: String,
        authorization: Option<String>,
    }

    struct Scripted {
        addr: String,
        seen: Arc<Mutex<Vec<Recorded>>>,
        requests: Arc<AtomicUsize>,
    }

    impl Scripted {
        /// Serve `count` requests in order, replying with `responses`.
        fn start(responses: Vec<(u16, String)>, count: usize) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = format!("http://{}", listener.local_addr().unwrap());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let requests = Arc::new(AtomicUsize::new(0));
            let seen_thread = Arc::clone(&seen);
            let requests_thread = Arc::clone(&requests);
            std::thread::spawn(move || {
                for _ in 0..count {
                    let Ok((stream, _)) = listener.accept() else {
                        return;
                    };
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        return;
                    }
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let path = parts.next().unwrap_or("").to_string();
                    let mut content_length = 0usize;
                    let mut authorization = None;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                            break;
                        }
                        let lower = line.to_ascii_lowercase();
                        if let Some(value) = lower.strip_prefix("content-length:") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                        if lower.starts_with("authorization:") {
                            authorization = line.split_once(':').map(|(_, value)| value.trim().to_string());
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    let _ = reader.read_exact(&mut body);
                    seen_thread.lock().unwrap().push(Recorded {
                        method,
                        path,
                        body: String::from_utf8_lossy(&body).to_string(),
                        authorization,
                    });
                    let index = requests_thread.fetch_add(1, Ordering::SeqCst);
                    let (status, payload) = responses
                        .get(index)
                        .cloned()
                        .unwrap_or((500, "{}".to_string()));
                    let mut stream = stream;
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            });
            Self {
                addr,
                seen,
                requests,
            }
        }

        fn base_url(&self) -> String {
            self.addr.clone()
        }

        fn seen(&self) -> Vec<Recorded> {
            self.seen.lock().unwrap().clone()
        }
    }

    fn session_payload() -> String {
        serde_json::json!({"data": {"id": "ses_1"}}).to_string()
    }

    fn assistant_payload() -> String {
        serde_json::json!({
            "data": [
                {"type": "user", "text": "hi"},
                {
                    "type": "assistant",
                    "finish": "stop",
                    "time": {"created": 1, "completed": 2},
                    "content": [{"type": "text", "text": "hello from a free model"}],
                    "tokens": {"input": 7, "output": 5, "reasoning": 0, "cache": {"read": 0, "write": 0}},
                    "cost": 0.0
                }
            ],
            "cursor": {}
        })
        .to_string()
    }

    fn provider(server: &Scripted, gate: Arc<dyn ModeGate>, model: &str) -> OpencodeServeProvider {
        let mut config = OpencodeServeConfig::new(model);
        config.base_url = server.base_url();
        config.poll_interval_ms = 1;
        config.turn_timeout_ms = 5_000;
        OpencodeServeProvider::new(config, gate).unwrap()
    }

    fn turn(provider: &mut OpencodeServeProvider) -> Result<ProviderResponse> {
        let request = CompletionRequest::new(
            provider.model_id().to_string(),
            vec![Message::user("hello")],
        );
        let mut sink = Collector::default();
        provider.complete(&request, &mut sink)
    }

    #[test]
    fn an_inactive_mode_gate_blocks_before_any_request() {
        let server = Scripted::start(vec![], 0);
        let mut provider = provider(&server, Arc::new(Deny), "big-pickle");
        let error = turn(&mut provider).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
        assert!(error.message().contains("Halcyon"));
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn an_active_gate_runs_a_free_model_turn_and_cleans_up() {
        let server = Scripted::start(
            vec![
                (200, session_payload()),
                (200, "{}".to_string()),
                (200, "{}".to_string()),
                (200, assistant_payload()),
                (200, "{}".to_string()),
            ],
            5,
        );
        let gate = Arc::new(Allow(Arc::new(AtomicUsize::new(0))));
        let mut provider = provider(&server, gate.clone(), "big-pickle");
        let response = turn(&mut provider).unwrap();
        assert_eq!(response.text, "hello from a free model");
        assert_eq!(response.usage.input_tokens, 7);
        assert_eq!(response.usage.output_tokens, 5);
        assert_eq!(response.usage.cost_micros, 0);
        assert_eq!(response.stop, StopReason::EndTurn);
        assert!(!provider.capabilities().streaming);
        assert!(!provider.capabilities().tool_calls);

        let seen = server.seen();
        assert_eq!(seen.len(), 5);
        assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("POST", "/api/session"));
        assert!(seen[0].body.contains("\"big-pickle\""));
        assert_eq!(seen[1].path, "/api/session/ses_1/model");
        assert!(seen[1].body.contains("\"providerID\":\"opencode\""));
        assert_eq!(seen[2].path, "/api/session/ses_1/prompt");
        assert!(seen[2].body.contains("hello"));
        assert!(seen[3].path.starts_with("/api/session/ses_1/message"));
        assert_eq!((seen[4].method.as_str(), seen[4].path.as_str()), ("DELETE", "/api/session/ses_1"));
    }

    #[test]
    fn only_documented_free_models_are_accepted() {
        let server = Scripted::start(vec![], 0);
        let mut config = OpencodeServeConfig::new("gpt-5.1");
        config.base_url = server.base_url();
        let error = OpencodeServeProvider::new(config, Arc::new(Deny)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
        assert!(error.message().contains("free"));

        // A free model that is pinned cannot be swapped at call time either.
        let server = Scripted::start(vec![(200, session_payload())], 1);
        let mut provider = provider(&server, Arc::new(Allow(Arc::new(AtomicUsize::new(0)))), "big-pickle");
        let request = CompletionRequest::new("deepseek-v4.1-flash-free", vec![Message::user("hi")]);
        let error = provider.complete(&request, &mut Collector::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
    }

    #[test]
    fn a_remote_endpoint_needs_an_explicit_opt_in() {
        let mut config = OpencodeServeConfig::new("big-pickle");
        config.base_url = "http://192.0.2.10:4096".to_string();
        let error = OpencodeServeProvider::new(config, Arc::new(Deny)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
        assert!(error.message().contains("non-loopback"));

        let mut config = OpencodeServeConfig::new("big-pickle");
        config.base_url = "http://192.0.2.10:4096".to_string();
        config.allow_remote = true;
        assert!(OpencodeServeProvider::new(config, Arc::new(Deny)).is_ok());

        let mut config = OpencodeServeConfig::new("big-pickle");
        config.base_url = "http://user:pass@127.0.0.1:4096".to_string();
        assert!(OpencodeServeProvider::new(config, Arc::new(Deny)).is_err());
    }

    #[test]
    fn basic_auth_is_sent_only_when_a_password_is_configured() {
        let server = Scripted::start(
            vec![
                (200, session_payload()),
                (200, "{}".to_string()),
                (200, "{}".to_string()),
                (200, assistant_payload()),
                (200, "{}".to_string()),
            ],
            5,
        );
        let mut config = OpencodeServeConfig::new("big-pickle");
        config.base_url = server.base_url();
        config.poll_interval_ms = 1;
        config.password = Some("secret-pass".to_string());
        let mut provider =
            OpencodeServeProvider::new(config, Arc::new(Allow(Arc::new(AtomicUsize::new(0))))).unwrap();
        assert!(!format!("{provider:?}").contains("secret-pass"));
        turn(&mut provider).unwrap();
        let seen = server.seen();
        assert!(seen.iter().all(|request| request.authorization.is_some()));
        assert!(seen[0]
            .authorization
            .as_deref()
            .unwrap()
            .starts_with("Basic "));
    }

    #[test]
    fn tools_are_refused_instead_of_silently_dropped() {
        let server = Scripted::start(vec![], 0);
        let mut provider = provider(&server, Arc::new(Allow(Arc::new(AtomicUsize::new(0)))), "big-pickle");
        let mut request = CompletionRequest::new("big-pickle", vec![Message::user("hi")]);
        request.tools.push(crate::provider::ToolSchema {
            name: "read".to_string(),
            description: "read a file".to_string(),
            parameters: serde_json::json!({"type": "object"}),
        });
        let error = provider.complete(&request, &mut Collector::default()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProviderNoTools);
        assert_eq!(server.requests.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_server_error_maps_to_a_typed_code_and_never_leaks_the_password() {
        let server = Scripted::start(vec![(401, "{\"error\":\"unauthorized\"}".to_string())], 1);
        let mut config = OpencodeServeConfig::new("big-pickle");
        config.base_url = server.base_url();
        config.password = Some("super-secret".to_string());
        config.poll_interval_ms = 1;
        let mut provider =
            OpencodeServeProvider::new(config, Arc::new(Allow(Arc::new(AtomicUsize::new(0))))).unwrap();
        let error = turn(&mut provider).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProviderAuth);
        assert!(!error.message().contains("super-secret"));
    }

    #[test]
    fn probing_filters_the_server_list_to_free_models() {
        let info = serde_json::json!({"version": "1.2.3", "pid": 1}).to_string();
        let models = serde_json::json!({
            "location": {},
            "data": [
                {"id": "big-pickle", "providerID": "opencode"},
                {"id": "claude-sonnet-4", "providerID": "anthropic"},
                {"id": "iceman-free", "providerID": "opencode"}
            ]
        })
        .to_string();
        let server = Scripted::start(vec![(200, info), (200, models)], 2);
        let provider = provider(&server, Arc::new(Allow(Arc::new(AtomicUsize::new(0)))), "big-pickle");
        let probe = provider.probe().unwrap();
        assert_eq!(probe.version.as_deref(), Some("1.2.3"));
        assert_eq!(probe.free_models, vec!["big-pickle".to_string(), "iceman-free".to_string()]);
    }

    #[test]
    fn a_finished_error_message_is_typed_instead_of_an_empty_success() {
        // This is the real shape `opencode serve` 2.4.1 returns when a free
        // model needs a console privacy opt-in: finish=error with a message.
        let error_payload = serde_json::json!({
            "data": [{
                "type": "assistant",
                "finish": "error",
                "time": {"created": 1, "completed": 2},
                "content": [],
                "error": {
                    "type": "provider.invalid-request",
                    "message": "Free models may train on request data. Enable it in the console.",
                    "status": 400
                }
            }],
            "cursor": {}
        })
        .to_string();
        let server = Scripted::start(
            vec![
                (200, session_payload()),
                (200, "{}".to_string()),
                (200, "{}".to_string()),
                (200, error_payload),
                (200, "{}".to_string()),
            ],
            5,
        );
        let mut provider = provider(&server, Arc::new(Allow(Arc::new(AtomicUsize::new(0)))), "big-pickle");
        let error = turn(&mut provider).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProviderBadRequest);
        assert!(error.message().contains("train"), "{}", error.message());
        // T-PUB-29/B-08: the refusal names the exact Console path so the
        // organisation owner knows what to enable.
        assert!(
            error.message().contains("Allow free endpoints that train on request data"),
            "the refusal must name the toggle: {}",
            error.message()
        );
        assert!(
            error.message().contains("Privacy"),
            "the refusal must name the settings path: {}",
            error.message()
        );
        // Cleanup still happens after a failed turn.
        assert_eq!(server.seen().last().unwrap().method, "DELETE");
    }

    #[test]
    fn an_empty_finished_message_is_a_protocol_error() {
        let empty = serde_json::json!({
            "data": [{
                "type": "assistant",
                "finish": "stop",
                "time": {"created": 1, "completed": 2},
                "content": []
            }],
            "cursor": {}
        })
        .to_string();
        let server = Scripted::start(
            vec![
                (200, session_payload()),
                (200, "{}".to_string()),
                (200, "{}".to_string()),
                (200, empty),
                (200, "{}".to_string()),
            ],
            5,
        );
        let mut provider = provider(&server, Arc::new(Allow(Arc::new(AtomicUsize::new(0)))), "big-pickle");
        let error = turn(&mut provider).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ProviderProtocol);
        assert!(error.message().contains("no text"));
    }

    #[test]
    fn the_free_model_set_comes_from_the_table_with_zero_cost() {
        let free = free_model_ids();
        assert!(free.contains("big-pickle"));
        assert!(free.contains("deepseek-v4.1-flash-free"));
        assert!(!free.contains("claude-sonnet-4"));
        assert!(limits_for("big-pickle").0 > 0);
    }
}
