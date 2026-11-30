//! Daemon mesh handler (T-PUB-01, T-PUB-05): the real agent-turn RPC surface.
//!
//! [`FileMeshHandler`](zero_mesh::mesh_endpoint::FileMeshHandler) in
//! `zero-meshd` proves the wire; this handler is the daemon behind the same
//! contract. It serves the mesh RPC surface from a data directory and runs a
//! real model turn for every `prompt`:
//!
//! | Method | Behaviour |
//! |---|---|
//! | `sessions.list` | `<data-dir>/sessions/*.jsonl` summaries, sorted by name |
//! | `transcript` | paged lines of one session by cursor, bounded |
//! | `prompt` | one real turn: the configured [`Provider`] completes the transcript, the user + assistant lines are appended, and usage lands in `<data-dir>/metrics.jsonl` |
//! | `queue` / `cancel` | a bounded in-memory queue persisted to `<data-dir>/queue.jsonl` |
//! | `approval.respond` | digest-bound, device-bound, single-use approval via `zero-policy` before the gated turn runs |
//! | `share` | an artifact under `<data-dir>/inbox/`, size-bounded |
//! | `steer`, `secret.submit` | typed `unsupported_method` (see `docs/daemon.md`) |
//!
//! A prompt may instead ask for a durable queue slot (`delivery: "queue"`) or
//! for an approval gate (`gate: {"device": "…"}`). A gated prompt mints a
//! [`MobileAction`] and an [`ApprovalChallenge`] and runs nothing until
//! `approval.respond` returns a decision bound to the exact action digest; a
//! denied decision never runs the turn.
//!
//! Every bound is enforced before the turn: prompt text, session size, ledger
//! size, queue size, pending approvals, share size, transcript page. No panic
//! is reachable from network input: every failure is a typed [`MeshError`]
//! with the mesh error codes. State on disk is the session JSONL (the same
//! one-JSON-object-per-line `role`/`text`/`seq` format `zero-meshd` reads), the
//! queue ledger, and the usage ledger, so a restarted daemon resumes from the
//! same data directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use zero_mesh::mesh_endpoint::{
    MeshError, MeshHandler, MAX_PROMPT_BYTES, MAX_SESSIONS, MAX_SHARE_BYTES, MAX_TRANSCRIPT_BYTES,
    MAX_TRANSCRIPT_LINES,
};
use zero_model::{Collector, CompletionRequest, Message, Provider};
use zero_policy::{
    challenge as mint_challenge, ActionClass, ApprovalChallenge, MobileAction, MobileApproval,
    MobileApprovalStore, MAX_ID_CHARS,
};
use zero_types::error::{ErrorCode, ZeroError};

/// Largest number of pending queue items.
pub const MAX_QUEUE_ITEMS: usize = 256;

/// Largest `queue.jsonl` read from disk, in bytes.
pub const MAX_QUEUE_BYTES: usize = 256 * 1024;

/// Largest `metrics.jsonl`, in bytes. A turn is refused before it runs when
/// the ledger is at this bound, so every recorded turn has its usage.
pub const MAX_METRICS_BYTES: u64 = 4 * 1024 * 1024;

/// Largest number of simultaneously pending approval gates.
pub const MAX_PENDING_GATES: usize = 64;

/// How long a minted approval challenge stays approvable, in milliseconds.
pub const APPROVAL_TTL_MS: i64 = 5 * 60 * 1000;

/// Session used when a prompt names none.
pub const DEFAULT_SESSION: &str = "default.jsonl";

/// Largest heartbeat-free JSON line accepted from a session file, in bytes.
/// A single line above this bound is refused rather than read into memory.
const MAX_LINE_BYTES: usize = 512 * 1024;

/// The daemon's mesh RPC surface, backed by a data directory and a provider.
pub struct DaemonMeshHandler {
    data_dir: PathBuf,
    provider: Box<dyn Provider + Send>,
    model_id: String,
    next_seq: u64,
    cancelled: BTreeSet<u64>,
    pending_queue: BTreeMap<u64, QueuedItem>,
    queue_overflow: bool,
    gates: BTreeMap<String, PendingGate>,
    approvals: MobileApprovalStore,
}

/// One durable queued prompt, loaded from `queue.jsonl`.
#[derive(Debug, Clone)]
struct QueuedItem {
    session: String,
    text: String,
}

/// One approval gate: the action the daemon built, the challenge it minted,
/// and the device the approval must come from.
#[derive(Clone)]
struct PendingGate {
    action: MobileAction,
    challenge: ApprovalChallenge,
    device: String,
    session: String,
    text: String,
}

impl fmt::Debug for DaemonMeshHandler {
    /// The provider may hold a credential behind its gate, so it is never
    /// printed; only the identity of the surface is.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonMeshHandler")
            .field("data_dir", &self.data_dir)
            .field("model_id", &self.model_id)
            .field("pending_queue", &self.pending_queue.len())
            .field("pending_gates", &self.gates.len())
            .finish_non_exhaustive()
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Map a typed Zero error onto the mesh error codes. The mesh code set is
/// coarse, so provider backend failures surface as `io` with the full
/// provider message kept intact; policy refusals are `denied`.
pub fn mesh_error(error: ZeroError) -> MeshError {
    let message = error.message().to_string();
    match error.code() {
        ErrorCode::PolicyDenied
        | ErrorCode::ApprovalExpired
        | ErrorCode::ApprovalResolved
        | ErrorCode::PermissionDenied => MeshError::Denied(message),
        ErrorCode::InvalidInput | ErrorCode::ConfigInvalid | ErrorCode::Serialization => {
            MeshError::Invalid(message)
        }
        ErrorCode::LimitExceeded | ErrorCode::ContextTooLarge => MeshError::Limit(message),
        ErrorCode::SessionNotFound | ErrorCode::NotFound => MeshError::NotFound(message),
        ErrorCode::Timeout | ErrorCode::ProviderTimeout => MeshError::Timeout(message),
        ErrorCode::Io
        | ErrorCode::Offline
        | ErrorCode::Unavailable
        | ErrorCode::ProviderAuth
        | ErrorCode::ProviderRateLimited
        | ErrorCode::ProviderOverloaded
        | ErrorCode::ProviderBadRequest
        | ErrorCode::ProviderContextLength
        | ErrorCode::ProviderContentFilter
        | ErrorCode::ProviderNoTools
        | ErrorCode::ProviderProtocol
        | ErrorCode::ProviderStreamBroken
        | ErrorCode::ProviderUnavailable => MeshError::Io(message),
        _ => MeshError::Internal(message),
    }
}

impl DaemonMeshHandler {
    /// Prepare the data directory and load the persisted queue state.
    ///
    /// The handler never fails because a persisted queue is malformed: the
    /// queue methods then answer a typed `limit` error instead, and every
    /// other method keeps working.
    pub fn new(
        data_dir: impl Into<PathBuf>,
        provider: Box<dyn Provider + Send>,
        model_id: impl Into<String>,
    ) -> Result<Self, MeshError> {
        let data_dir = data_dir.into();
        fs::create_dir_all(data_dir.join("sessions"))?;
        fs::create_dir_all(data_dir.join("inbox"))?;
        let mut cancelled = BTreeSet::new();
        let mut pending_queue = BTreeMap::new();
        let mut next_seq = 1u64;
        let mut queue_overflow = false;
        for record in load_queue_records(&data_dir.join("queue.jsonl"))? {
            match record {
                QueueRecord::Queued { seq, session, text } => {
                    pending_queue.insert(seq, QueuedItem { session, text });
                    next_seq = next_seq.max(seq.saturating_add(1));
                }
                QueueRecord::Cancel { seq } => {
                    pending_queue.remove(&seq);
                    cancelled.insert(seq);
                    next_seq = next_seq.max(seq.saturating_add(1));
                }
                QueueRecord::Overflow => queue_overflow = true,
            }
        }
        let approvals = MobileApprovalStore::new(4096)
            .map_err(|error| MeshError::Internal(error.message().to_string()))?;
        Ok(Self {
            data_dir,
            provider,
            model_id: model_id.into(),
            next_seq,
            cancelled,
            pending_queue,
            queue_overflow,
            gates: BTreeMap::new(),
            approvals,
        })
    }

    /// The model id every turn is requested with.
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    fn sessions_dir(&self) -> PathBuf {
        self.data_dir.join("sessions")
    }

    fn queue_file(&self) -> PathBuf {
        self.data_dir.join("queue.jsonl")
    }

    fn metrics_file(&self) -> PathBuf {
        self.data_dir.join("metrics.jsonl")
    }

    fn session_path(&self, name: &str) -> PathBuf {
        self.sessions_dir().join(name)
    }

    fn list_sessions(&self) -> Result<Value, MeshError> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(self.sessions_dir())? {
            if entries.len() >= MAX_SESSIONS {
                break;
            }
            let entry = entry?;
            if entry.file_type()?.is_symlink() {
                continue;
            }
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let metadata = entry.metadata()?;
            entries.push(json!({
                "name": name,
                "bytes": metadata.len(),
                "modified_ms": metadata
                    .modified()
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|duration| duration.as_millis() as u64)
                    .unwrap_or(0),
            }));
        }
        entries.sort_by(|left, right| {
            left.get("name")
                .and_then(Value::as_str)
                .cmp(&right.get("name").and_then(Value::as_str))
        });
        Ok(Value::Array(entries))
    }

    fn transcript(&self, params: &Value) -> Result<Value, MeshError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("transcript needs `name`".into()))?;
        validate_file_name(name)?;
        let cursor = parse_cursor(params.get("cursor"))?;
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(2_000)
            .min(MAX_TRANSCRIPT_LINES as u64) as usize;
        let lines = self.read_session_lines(name)?;
        let total = lines.len();
        let start = (cursor as usize).min(total);
        let end = start.saturating_add(limit).min(total);
        let mut page = Vec::with_capacity(end - start);
        for line in &lines[start..end] {
            page.push(serde_json::from_str::<Value>(line)
                .unwrap_or_else(|_| Value::String(line.clone())));
        }
        let next_cursor = if end < total {
            Value::String(end.to_string())
        } else {
            Value::Null
        };
        Ok(json!({
            "name": name,
            "count": page.len(),
            "total": total,
            "lines": page,
            "next_cursor": next_cursor,
        }))
    }

    /// Read one session file as bounded UTF-8 lines.
    fn read_session_lines(&self, name: &str) -> Result<Vec<String>, MeshError> {
        let path = self.session_path(name);
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| MeshError::NotFound(format!("cannot stat session `{name}`: {error}")))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(MeshError::Invalid(format!(
                "session `{name}` must be a regular file"
            )));
        }
        let mut bytes = Vec::new();
        fs::File::open(&path)
            .map_err(|error| MeshError::NotFound(format!("cannot open session `{name}`: {error}")))?
            .take(MAX_TRANSCRIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_TRANSCRIPT_BYTES {
            return Err(MeshError::Limit(format!(
                "session `{name}` exceeds {MAX_TRANSCRIPT_BYTES} bytes"
            )));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| MeshError::Invalid("session file is not UTF-8".into()))?;
        Ok(text.lines().map(ToString::to_string).collect())
    }

    fn prompt(&mut self, params: &Value) -> Result<Value, MeshError> {
        let name = session_name(params)?;
        let text = params
            .get("text")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("prompt needs `text`".into()))?;
        if text.trim().is_empty() {
            return Err(MeshError::Invalid("prompt text is empty".into()));
        }
        if text.len() > MAX_PROMPT_BYTES {
            return Err(MeshError::Limit(format!(
                "prompt is {} bytes; the limit is {MAX_PROMPT_BYTES}",
                text.len()
            )));
        }
        if let Some(role) = params.get("role").and_then(Value::as_str) {
            if role != "user" {
                return Err(MeshError::Invalid(
                    "a daemon turn is a user turn; `role` may only be `user`".into(),
                ));
            }
        }
        // The Android client sends the delivery under `mode` (`run`, `queue`,
        // `follow_up`, `steer`); the CLI and the wire tests use `delivery`.
        // Accept both so one contract serves every client. `follow_up` is a
        // plain user turn here (the daemon runs one synchronous turn), and
        // `steer` keeps its typed refusal.
        let delivery = params
            .get("delivery")
            .or_else(|| params.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("run");
        match delivery {
            "run" | "follow_up" => {}
            "queue" => return self.queue_prompt(&name, text),
            "steer" => {
                return Err(MeshError::Unsupported(
                    "the daemon does not steer a running turn yet: it executes one synchronous turn \
                     per prompt; send a follow-up prompt instead"
                        .into(),
                ))
            }
            other => {
                return Err(MeshError::Invalid(format!(
                    "delivery `{other}` is not one of `run` or `queue`"
                )))
            }
        }
        if let Some(gate) = params.get("gate") {
            return self.gate_prompt(&name, text, gate);
        }
        self.run_turn(&name, text)
    }

    /// Append one durable queue record and acknowledge it.
    fn queue_prompt(&mut self, session: &str, text: &str) -> Result<Value, MeshError> {
        if self.queue_overflow {
            return Err(MeshError::Limit(format!(
                "queue.jsonl exceeds {MAX_QUEUE_BYTES} bytes; consume or archive it"
            )));
        }
        if self.pending_queue.len() >= MAX_QUEUE_ITEMS {
            return Err(MeshError::Limit(format!(
                "the queue holds {} of at most {MAX_QUEUE_ITEMS} items",
                self.pending_queue.len()
            )));
        }
        let file = self.queue_file();
        let existing = fs::symlink_metadata(&file).map(|metadata| metadata.len()).unwrap_or(0);
        let seq = self.next_seq;
        let record = json!({
            "type": "queued",
            "seq": seq,
            "session": session,
            "text": text,
            "at_ms": now_ms(),
        });
        let line = encode_line(&record)?;
        if existing + line.len() as u64 + 1 > MAX_QUEUE_BYTES as u64 {
            return Err(MeshError::Limit(format!(
                "queue.jsonl is at {} of {MAX_QUEUE_BYTES} bytes",
                existing
            )));
        }
        append_line(&file, &line)?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.pending_queue
            .insert(seq, QueuedItem { session: session.to_string(), text: text.to_string() });
        Ok(json!({"session": session, "queued": true, "seq": seq}))
    }

    /// Mint a digest-bound approval challenge for one turn and run nothing.
    fn gate_prompt(&mut self, session: &str, text: &str, gate: &Value) -> Result<Value, MeshError> {
        let device = gate
            .get("device")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("gate needs the approving `device` id".into()))?;
        validate_identity("approving device", device)?;
        if self.gates.len() >= MAX_PENDING_GATES {
            return Err(MeshError::Limit(format!(
                "{} approval gates are pending; the bound is {MAX_PENDING_GATES}",
                self.gates.len()
            )));
        }
        let action = MobileAction::new(
            "mesh.prompt",
            ActionClass::Read,
            session,
            json!({"text": text, "delivery": "run"}),
        )
        .map_err(mesh_error)?;
        let challenge = mint_challenge(&action, APPROVAL_TTL_MS, now_ms());
        let response = json!({
            "session": session,
            "queued": true,
            "awaiting_approval": true,
            "challenge": {
                "id": challenge.id,
                "digest": challenge.digest.as_str(),
                "created_ms": challenge.created_ms,
                "expires_ms": challenge.expires_ms,
                "nonce": challenge.nonce,
            },
        });
        self.gates.insert(
            challenge.id.clone(),
            PendingGate {
                action,
                challenge,
                device: device.to_string(),
                session: session.to_string(),
                text: text.to_string(),
            },
        );
        Ok(response)
    }

    /// Verify one approval and run the turn it gates. The daemon recomputes
    /// the digest from its own copy of the action, so a changed argument can
    /// never ride an old approval, and the consumed-nonce set makes every
    /// approval single-use.
    fn approval_respond(&mut self, params: &Value) -> Result<Value, MeshError> {
        let approval: MobileApproval = serde_json::from_value(params.clone())
            .map_err(|error| MeshError::Invalid(format!("invalid approval record: {error}")))?;
        let gate = self
            .gates
            .get(&approval.challenge_id)
            .cloned()
            .ok_or_else(|| {
                MeshError::NotFound(format!(
                    "no pending approval challenge `{}`; it was consumed, denied, expired, or the daemon restarted",
                    approval.challenge_id
                ))
            })?;
        let result = self
            .approvals
            .verify(&approval, &gate.action, &gate.device, now_ms());
        // The gate is spent either way: a denial or a consumed approval cannot
        // be replayed against the same challenge.
        self.gates.remove(&gate.challenge.id);
        let () = result.map_err(|error| {
            let message = format!(
                "approval {} for digest {} was not accepted: {}",
                approval.challenge_id,
                gate.challenge.digest.short(),
                error.message()
            );
            match error.code() {
                ErrorCode::PolicyDenied => MeshError::Denied(message),
                ErrorCode::ApprovalExpired => MeshError::Denied(message),
                ErrorCode::ApprovalResolved => MeshError::Denied(message),
                _ => mesh_error(ZeroError::new(error.code(), message)),
            }
        })?;
        let mut ack = self.run_turn(&gate.session, &gate.text)?;
        // The app decodes an `ApprovalReceipt` (`accepted`, `resolved_ms`);
        // keep the turn ack fields alongside for the CLI.
        ack["approved"] = Value::Bool(true);
        ack["accepted"] = Value::Bool(true);
        ack["resolved_ms"] = Value::Number(now_ms().into());
        Ok(ack)
    }

    /// Run one real turn: build the messages from the transcript plus the new
    /// user text, complete with the configured provider, append the user and
    /// assistant lines, and record usage in the ledger. Nothing is written
    /// before the provider succeeds, so a failed turn leaves the session and
    /// the ledger untouched.
    fn run_turn(&mut self, session: &str, text: &str) -> Result<Value, MeshError> {
        let path = self.session_path(session);
        let (existing_bytes, session_exists) = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(MeshError::Invalid(
                    "refusing to append through a symlinked session".into(),
                ));
            }
            Ok(metadata) if !metadata.is_file() => {
                return Err(MeshError::Invalid(format!(
                    "session `{session}` must be a regular file"
                )));
            }
            Ok(metadata) => (metadata.len(), true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (0, false),
            Err(error) => return Err(MeshError::Io(error.to_string())),
        };
        if existing_bytes >= MAX_TRANSCRIPT_BYTES as u64 {
            return Err(MeshError::Limit(format!(
                "session `{session}` is {existing_bytes} bytes; the bound is {MAX_TRANSCRIPT_BYTES}"
            )));
        }
        let ledger_bytes = fs::symlink_metadata(self.metrics_file())
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        if ledger_bytes >= MAX_METRICS_BYTES {
            return Err(MeshError::Limit(format!(
                "the usage ledger is at {ledger_bytes} of {MAX_METRICS_BYTES} bytes; a turn is refused rather than recorded partially — archive metrics.jsonl"
            )));
        }

        let lines = if session_exists {
            self.read_session_lines(session)?
        } else {
            Vec::new()
        };
        let mut messages = Vec::with_capacity(lines.len() + 1);
        for line in &lines {
            if line.len() > MAX_LINE_BYTES {
                return Err(MeshError::Limit(format!(
                    "session `{session}` holds a line above {MAX_LINE_BYTES} bytes"
                )));
            }
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                return Err(MeshError::Invalid(format!(
                    "session `{session}` holds a line that is not one JSON object"
                )));
            };
            let role = value.get("role").and_then(Value::as_str).unwrap_or("");
            let content = value.get("text").and_then(Value::as_str).unwrap_or("");
            match role {
                "user" => messages.push(Message::user(content)),
                "assistant" => messages.push(Message::assistant(content)),
                "system" => messages.push(Message::system(content)),
                // Tool rows and unknown roles are not part of a plain turn's
                // message list; the transcript keeps them for the client.
                _ => continue,
            }
        }
        messages.push(Message::user(text));

        let request = CompletionRequest::new(self.model_id.clone(), messages);
        let mut sink = Collector::default();
        let response = self
            .provider
            .complete(&request, &mut sink)
            .map_err(mesh_error)?;

        let at = now_ms();
        let seq = lines.len() as u64;
        let user_line = json!({"seq": seq, "role": "user", "text": text, "at_ms": at});
        let assistant_line = json!({
            "seq": seq.saturating_add(1),
            "role": "assistant",
            "text": response.text,
            "at_ms": at,
        });
        append_line(&path, &encode_line(&user_line)?)?;
        append_line(&path, &encode_line(&assistant_line)?)?;

        let metrics = json!({
            "at_ms": at,
            "session": session,
            "provider": self.provider.id(),
            "model": response.model,
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "cost_micros": response.usage.cost_micros,
            "latency_ms": response.latency_ms,
        });
        append_line(&self.metrics_file(), &encode_line(&metrics)?)?;

        Ok(json!({
            "session": session,
            "queued": false,
            "seq": seq,
            "text_chars": text.chars().count(),
            "model": response.model,
            "usage": {
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "cost_micros": response.usage.cost_micros,
            },
            "latency_ms": response.latency_ms,
        }))
    }

    fn queue(&self, params: &Value) -> Result<Value, MeshError> {
        if self.queue_overflow {
            return Err(MeshError::Limit(format!(
                "queue.jsonl exceeds {MAX_QUEUE_BYTES} bytes; consume or archive it"
            )));
        }
        let session = params
            .get("name")
            .or_else(|| params.get("session"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut items = Vec::new();
        for (seq, item) in &self.pending_queue {
            if let Some(session) = &session {
                if &item.session != session {
                    continue;
                }
            }
            items.push(json!({
                // The Android `QueuedItemView` requires a stable host-side id.
                "id": seq.to_string(),
                "seq": seq,
                "session": item.session,
                "text": item.text,
                "state": "pending"
            }));
            if items.len() >= MAX_QUEUE_ITEMS {
                break;
            }
        }
        Ok(json!({"count": items.len(), "items": items}))
    }

    fn cancel(&mut self, params: &Value) -> Result<Value, MeshError> {
        let seq = params
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| MeshError::Invalid("cancel needs `seq`".into()))?;
        if !self.cancelled.contains(&seq) && !self.pending_queue.contains_key(&seq) {
            // Idempotent like the file handler: cancelling an unknown or
            // already-consumed item still reports the requested state.
            return Ok(json!({"cancelled": true, "seq": seq}));
        }
        let record = json!({"type": "cancel", "seq": seq, "at_ms": now_ms()});
        append_line(&self.queue_file(), &encode_line(&record)?)?;
        self.pending_queue.remove(&seq);
        self.cancelled.insert(seq);
        Ok(json!({"cancelled": true, "seq": seq}))
    }

    fn share(&self, params: &Value) -> Result<Value, MeshError> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("share needs `name`".into()))?;
        validate_file_name(name)?;
        let content = params
            .get("content")
            .and_then(Value::as_str)
            .ok_or_else(|| MeshError::Invalid("share needs `content`".into()))?;
        if content.len() > MAX_SHARE_BYTES {
            return Err(MeshError::Limit(format!(
                "shared artifact is {} bytes; the limit is {MAX_SHARE_BYTES}",
                content.len()
            )));
        }
        let path = self.data_dir.join("inbox").join(name);
        if let Ok(metadata) = fs::symlink_metadata(&path) {
            if metadata.file_type().is_symlink() {
                return Err(MeshError::Invalid(
                    "refusing to write through a symlink".into(),
                ));
            }
        }
        fs::write(&path, content.as_bytes())?;
        Ok(json!({"path": path.to_string_lossy(), "bytes": content.len()}))
    }
}

impl MeshHandler for DaemonMeshHandler {
    fn handle(&mut self, method: &str, params: &Value) -> Result<Value, MeshError> {
        match method {
            "sessions.list" => self.list_sessions(),
            "transcript" => self.transcript(params),
            "prompt" => self.prompt(params),
            "queue" => self.queue(params),
            "cancel" => self.cancel(params),
            "approval.respond" => self.approval_respond(params),
            "share" => self.share(params),
            "steer" => Err(MeshError::Unsupported(
                "the daemon does not steer a running turn yet: it executes one synchronous turn per \
                 prompt; send a follow-up prompt instead"
                    .into(),
            )),
            "secret.submit" => Err(MeshError::Unsupported(
                "the daemon does not accept secrets over the mesh yet: no credential store is wired \
                 to the mesh handler, so nothing is stored and nothing is logged"
                    .into(),
            )),
            other => Err(MeshError::Unsupported(format!(
                "unknown mesh method `{other}`"
            ))),
        }
    }
}

/// One parsed `queue.jsonl` record.
enum QueueRecord {
    Queued { seq: u64, session: String, text: String },
    Cancel { seq: u64 },
    /// The file was above the read bound; queue methods answer `limit`.
    Overflow,
}

fn load_queue_records(path: &Path) -> Result<Vec<QueueRecord>, MeshError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(MeshError::Invalid(
                "refusing to read a symlinked queue file".into(),
            ));
        }
    }
    let Ok(file) = fs::File::open(path) else {
        return Ok(Vec::new());
    };
    let mut bytes = Vec::new();
    file.take(MAX_QUEUE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_QUEUE_BYTES {
        return Ok(vec![QueueRecord::Overflow]);
    }
    let text =
        String::from_utf8(bytes).map_err(|_| MeshError::Invalid("queue file is not UTF-8".into()))?;
    let mut records = Vec::new();
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let seq = value.get("seq").and_then(Value::as_u64).unwrap_or(0);
        match value.get("type").and_then(Value::as_str) {
            Some("queued") => {
                let session = value
                    .get("session")
                    .and_then(Value::as_str)
                    .unwrap_or(DEFAULT_SESSION);
                let text = value.get("text").and_then(Value::as_str).unwrap_or("");
                records.push(QueueRecord::Queued {
                    seq,
                    session: session.to_string(),
                    text: text.to_string(),
                });
            }
            Some("cancel") => records.push(QueueRecord::Cancel { seq }),
            _ => continue,
        }
    }
    Ok(records)
}

fn session_name(params: &Value) -> Result<String, MeshError> {
    let raw = params
        .get("name")
        .or_else(|| params.get("session"))
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_SESSION);
    let name = if raw.ends_with(".jsonl") {
        raw.to_string()
    } else {
        format!("{raw}.jsonl")
    };
    validate_file_name(&name)?;
    Ok(name)
}

fn validate_file_name(name: &str) -> Result<(), MeshError> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(MeshError::Invalid("a file name is required".into()));
    }
    if name.len() > 255 || name.chars().any(char::is_control) {
        return Err(MeshError::Invalid("the file name is not usable".into()));
    }
    if Path::new(name).file_name().and_then(|value| value.to_str()) != Some(name) {
        return Err(MeshError::Invalid(format!(
            "`{name}` must be a plain file name, not a path"
        )));
    }
    Ok(())
}

fn validate_identity(field: &str, value: &str) -> Result<(), MeshError> {
    if value.trim().is_empty() {
        return Err(MeshError::Invalid(format!("a {field} must not be empty")));
    }
    if value.chars().count() > MAX_ID_CHARS {
        return Err(MeshError::Invalid(format!(
            "a {field} may be at most {MAX_ID_CHARS} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(MeshError::Invalid(format!(
            "a {field} must not contain control characters"
        )));
    }
    Ok(())
}

fn parse_cursor(value: Option<&Value>) -> Result<u64, MeshError> {
    let Some(value) = value else {
        return Ok(0);
    };
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    if let Some(text) = value.as_str() {
        return text.parse::<u64>().map_err(|_| {
            MeshError::Invalid("transcript `cursor` must be a line index".into())
        });
    }
    Err(MeshError::Invalid(
        "transcript `cursor` must be a line index".into(),
    ))
}

fn encode_line(value: &Value) -> Result<String, MeshError> {
    serde_json::to_string(value)
        .map_err(|error| MeshError::Internal(format!("cannot encode a JSONL record: {error}")))
}

fn append_line(path: &Path, line: &str) -> Result<(), MeshError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(MeshError::Invalid(
                "refusing to append through a symlink".into(),
            ));
        }
    }
    let mut file = fs::OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zero_model::{ScriptTurn, ScriptedProvider, Usage};
    use zero_policy::{approve as approve_challenge, MobileDecision};
    use zero_types::error::ErrorCode;

    fn scripted_provider() -> Box<ScriptedProvider> {
        let turn = ScriptTurn::text("a scripted reply over the mesh")
            .with_usage(Usage { input_tokens: 11, output_tokens: 7, cost_micros: 42, ..Usage::default() });
        Box::new(ScriptedProvider::new(vec![turn, ScriptTurn::text("second")]))
    }

    fn handler(dir: &Path) -> DaemonMeshHandler {
        DaemonMeshHandler::new(dir, scripted_provider(), "scripted-1").expect("handler")
    }

    fn read_metrics(dir: &Path) -> Vec<Value> {
        let text = fs::read_to_string(dir.join("metrics.jsonl")).expect("metrics");
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).expect("a metrics record"))
            .collect()
    }

    #[test]
    fn a_prompt_runs_one_real_turn_and_records_usage() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());

        let ack = handler
            .handle("prompt", &json!({"name": "s1", "text": "hello daemon"}))
            .expect("the turn runs");
        assert_eq!(ack["queued"], false, "{ack}");
        assert_eq!(ack["model"], "scripted-1");
        assert_eq!(ack["usage"]["input_tokens"], 11);
        assert_eq!(ack["usage"]["cost_micros"], 42);

        let transcript = handler
            .handle("transcript", &json!({"name": "s1.jsonl"}))
            .expect("transcript");
        let lines = transcript["lines"].as_array().expect("lines");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["role"], "user");
        assert_eq!(lines[0]["text"], "hello daemon");
        assert_eq!(lines[1]["role"], "assistant");
        assert_eq!(lines[1]["text"], "a scripted reply over the mesh");

        let metrics = read_metrics(dir.path());
        assert_eq!(metrics.len(), 1, "every turn is recorded");
        assert_eq!(metrics[0]["session"], "s1.jsonl");
        assert_eq!(metrics[0]["input_tokens"], 11);
        assert_eq!(metrics[0]["cost_micros"], 42);

        let sessions = handler.handle("sessions.list", &Value::Null).expect("list");
        let entries = sessions.as_array().expect("array");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "s1.jsonl");
        assert!(entries[0]["bytes"].as_u64().unwrap_or(0) > 0);
    }

    #[test]
    fn the_android_mode_field_selects_delivery_and_steer_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());

        // The Android client sends `mode`, not `delivery` (T-PUB-23): the two
        // spellings are one contract.
        let ack = handler
            .handle("prompt", &json!({"session": "app", "text": "queue me", "mode": "queue"}))
            .expect("the queue alias works");
        assert_eq!(ack["queued"], true, "{ack}");
        let queue = handler
            .handle("queue", &json!({"session": "app.jsonl"}))
            .expect("queue view");
        assert_eq!(queue["count"], 1, "{queue}");

        // `follow_up` is a plain user turn in the one-turn-per-prompt daemon.
        let ack = handler
            .handle("prompt", &json!({"session": "app", "text": "a follow up", "mode": "follow_up"}))
            .expect("a follow-up runs like any turn");
        assert_eq!(ack["queued"], false, "{ack}");

        // `steer` through the mode field keeps the method-level refusal.
        let error = handler
            .handle("prompt", &json!({"session": "app", "text": "steer me", "mode": "steer"}))
            .expect_err("steer is refused");
        assert_eq!(error.code(), "unsupported_method", "{error}");
        assert!(error.message().contains("does not steer"), "{error}");
    }

    #[test]
    fn a_failing_provider_appends_nothing_and_answers_a_typed_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let failing = ScriptTurn::failing(ZeroError::new(
            ErrorCode::ProviderAuth,
            "the scripted provider refused",
        ));
        let mut handler = DaemonMeshHandler::new(
            dir.path(),
            Box::new(ScriptedProvider::new(vec![failing])),
            "scripted-1",
        )
        .expect("handler");

        let error = handler
            .handle("prompt", &json!({"text": "hi"}))
            .expect_err("the turn fails");
        assert_eq!(error.code(), "io", "provider failures keep their message: {error}");
        assert!(error.message().contains("refused"), "{error}");

        let sessions = handler.handle("sessions.list", &Value::Null).expect("list");
        assert_eq!(sessions.as_array().expect("array").len(), 0, "no session was created");
        assert!(!dir.path().join("metrics.jsonl").exists(), "no usage was recorded");
    }

    #[test]
    fn the_transcript_pages_by_cursor_and_bounds_its_page() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sessions")).expect("sessions");
        let mut text = String::new();
        for seq in 0..5 {
            text.push_str(
                &format!("{{\"seq\":{seq},\"role\":\"user\",\"text\":\"line {seq}\"}}\n"),
            );
        }
        fs::write(dir.path().join("sessions").join("page.jsonl"), text).expect("session");
        let mut handler = handler(dir.path());

        let first = handler
            .handle("transcript", &json!({"name": "page.jsonl", "limit": 2}))
            .expect("first page");
        assert_eq!(first["count"], 2);
        assert_eq!(first["total"], 5);
        assert_eq!(first["next_cursor"], "2");

        let second = handler
            .handle(
                "transcript",
                &json!({"name": "page.jsonl", "limit": 2, "cursor": "2"}),
            )
            .expect("second page");
        assert_eq!(second["count"], 2);
        assert_eq!(second["next_cursor"], "4");

        let last = handler
            .handle(
                "transcript",
                &json!({"name": "page.jsonl", "limit": 10, "cursor": 4}),
            )
            .expect("last page");
        assert_eq!(last["count"], 1);
        assert_eq!(last["next_cursor"], Value::Null);

        let missing = handler
            .handle("transcript", &json!({"name": "ghost.jsonl"}))
            .expect_err("a missing session is typed");
        assert_eq!(missing.code(), "not_found");

        let traversal = handler
            .handle("transcript", &json!({"name": "../escape.jsonl"}))
            .expect_err("path traversal is refused");
        assert_eq!(traversal.code(), "invalid");
    }

    #[test]
    fn queue_cancel_round_trip_survives_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut daemon = handler(dir.path());
        let first = daemon
            .handle("prompt", &json!({"text": "hold one", "delivery": "queue"}))
            .expect("queued");
        let second = daemon
            .handle("prompt", &json!({"text": "hold two", "delivery": "queue"}))
            .expect("queued");
        let first_seq = first["seq"].as_u64().expect("seq");
        let second_seq = second["seq"].as_u64().expect("seq");

        let queue = daemon.handle("queue", &Value::Null).expect("queue");
        assert_eq!(queue["count"], 2);

        daemon
            .handle("cancel", &json!({"seq": first_seq}))
            .expect("cancel");
        let queue = daemon.handle("queue", &Value::Null).expect("queue");
        assert_eq!(queue["count"], 1, "{queue}");
        assert_eq!(queue["items"][0]["seq"], second_seq);

        // A restart reloads the ledger: the cancelled item stays cancelled.
        let mut restarted = handler(dir.path());
        let queue = restarted.handle("queue", &Value::Null).expect("queue");
        assert_eq!(queue["count"], 1);
        assert_eq!(queue["items"][0]["text"], "hold two");
        assert_eq!(queue["items"][0]["state"], "pending");
    }

    #[test]
    fn a_denied_approval_does_not_run_the_gated_turn() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());
        let device = "device-a";

        let gated = handler
            .handle(
                "prompt",
                &json!({"name": "gated", "text": "dangerous turn", "gate": {"device": device}}),
            )
            .expect("the gate mints a challenge");
        assert_eq!(gated["awaiting_approval"], true, "{gated}");
        let challenge_value = gated["challenge"].clone();
        let challenge: ApprovalChallenge =
            serde_json::from_value(challenge_value).expect("the challenge round trips");

        let denial = approve_challenge(&challenge, MobileDecision::Deny, device, now_ms())
            .expect("the client can deny");
        let error = handler
            .handle("approval.respond", &serde_json::to_value(&denial).expect("record"))
            .expect_err("a denial is refused");
        assert_eq!(error.code(), "denied", "{error}");

        let transcript = handler
            .handle("transcript", &json!({"name": "gated.jsonl"}))
            .expect_err("nothing was written");
        assert_eq!(transcript.code(), "not_found");
        assert!(
            !dir.path().join("metrics.jsonl").exists(),
            "a denied turn records no usage"
        );

        // The spent gate cannot be replayed, even with a fresh allow.
        let allow = approve_challenge(&challenge, MobileDecision::Allow, device, now_ms())
            .expect("the client can allow");
        let replay = handler
            .handle("approval.respond", &serde_json::to_value(&allow).expect("record"))
            .expect_err("the gate is gone");
        assert_eq!(replay.code(), "not_found", "{replay}");
    }

    #[test]
    fn an_allowed_approval_runs_the_gated_turn_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());
        let device = "device-b";

        let gated = handler
            .handle(
                "prompt",
                &json!({"text": "approved turn", "gate": {"device": device}}),
            )
            .expect("the gate mints a challenge");
        let challenge: ApprovalChallenge =
            serde_json::from_value(gated["challenge"].clone()).expect("the challenge");

        let approval = approve_challenge(&challenge, MobileDecision::Allow, device, now_ms())
            .expect("the client can allow");
        let ack = handler
            .handle("approval.respond", &serde_json::to_value(&approval).expect("record"))
            .expect("the gated turn runs");
        assert_eq!(ack["approved"], true, "{ack}");
        // The Android `ApprovalReceipt` decodes `accepted` and `resolved_ms`;
        // keep the CLI fields alongside so one response serves both clients.
        assert_eq!(ack["accepted"], true, "{ack}");
        assert!(ack["resolved_ms"].as_u64().unwrap_or(0) > 0, "{ack}");
        assert_eq!(ack["session"], "default.jsonl");

        let transcript = handler
            .handle("transcript", &json!({"name": "default.jsonl"}))
            .expect("transcript");
        assert_eq!(transcript["count"], 2, "the user and assistant lines landed");

        // The same approval cannot gate a second turn: the nonce is consumed.
        let error = handler
            .handle("approval.respond", &serde_json::to_value(&approval).expect("record"))
            .expect_err("approvals are single use");
        assert_eq!(error.code(), "not_found");

        // A different device cannot approve the daemon's challenge.
        let gated = handler
            .handle(
                "prompt",
                &json!({"text": "other device", "gate": {"device": device}}),
            )
            .expect("a second gate");
        let challenge: ApprovalChallenge =
            serde_json::from_value(gated["challenge"].clone()).expect("the challenge");
        let stranger = approve_challenge(&challenge, MobileDecision::Allow, "device-c", now_ms())
            .expect("the client can allow");
        let error = handler
            .handle("approval.respond", &serde_json::to_value(&stranger).expect("record"))
            .expect_err("the device binding is enforced");
        assert_eq!(error.code(), "denied", "{error}");
    }

    #[test]
    fn share_is_bounded_and_traversal_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());

        let shared = handler
            .handle("share", &json!({"name": "note.txt", "content": "artifact bytes"}))
            .expect("share");
        assert_eq!(shared["bytes"], 14);
        assert!(dir.path().join("inbox").join("note.txt").exists());

        let oversized = handler
            .handle("share", &json!({"name": "big.txt", "content": "x".repeat(MAX_SHARE_BYTES + 1)}))
            .expect_err("oversize share is refused");
        assert_eq!(oversized.code(), "limit");

        let escape = handler
            .handle("share", &json!({"name": "../escape", "content": "x"}))
            .expect_err("path traversal is refused");
        assert_eq!(escape.code(), "invalid");
    }

    #[test]
    fn steer_and_secrets_are_typed_refusals_and_store_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());
        for method in ["steer", "secret.submit"] {
            let error = handler
                .handle(method, &json!({"text": "no"}))
                .expect_err("a typed refusal");
            assert_eq!(error.code(), "unsupported_method", "{method}");
        }
        let unknown = handler
            .handle("bogus.method", &Value::Null)
            .expect_err("unknown methods are typed");
        assert_eq!(unknown.code(), "unsupported_method");
        // Nothing was written anywhere.
        let sessions = handler.handle("sessions.list", &Value::Null).expect("list");
        assert_eq!(sessions.as_array().expect("array").len(), 0);
    }

    #[test]
    fn prompt_input_is_bounded_and_validated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut handler = handler(dir.path());

        let empty = handler
            .handle("prompt", &json!({"text": "   "}))
            .expect_err("empty text");
        assert_eq!(empty.code(), "invalid");

        let oversized = handler
            .handle("prompt", &json!({"text": "x".repeat(MAX_PROMPT_BYTES + 1)}))
            .expect_err("oversize text");
        assert_eq!(oversized.code(), "limit");

        let role = handler
            .handle("prompt", &json!({"text": "hi", "role": "system"}))
            .expect_err("only user turns run");
        assert_eq!(role.code(), "invalid");

        let delivery = handler
            .handle("prompt", &json!({"text": "hi", "delivery": "later"}))
            .expect_err("an unknown delivery is refused");
        assert_eq!(delivery.code(), "invalid");

        let gate = handler
            .handle("prompt", &json!({"text": "hi", "gate": {}}))
            .expect_err("a gate needs a device");
        assert_eq!(gate.code(), "invalid");
    }

    #[test]
    fn a_session_at_the_size_bound_refuses_new_turns() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("sessions")).expect("sessions");
        let big = "x".repeat(64 * 1024);
        let mut text = String::new();
        for seq in 0..80 {
            text.push_str(&format!("{{\"seq\":{seq},\"role\":\"user\",\"text\":\"{big}\"}}\n"));
        }
        fs::write(dir.path().join("sessions").join("big.jsonl"), text).expect("big session");
        let mut handler = handler(dir.path());

        let error = handler
            .handle("prompt", &json!({"name": "big", "text": "one more"}))
            .expect_err("the session is at its bound");
        assert_eq!(error.code(), "limit", "{error}");
    }

    #[test]
    fn a_second_handler_reads_the_persisted_session() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut first = handler(dir.path());
        first
            .handle("prompt", &json!({"name": "persist", "text": "first turn"}))
            .expect("the first turn runs");

        // A restart rebuilds the handler over the same data directory.
        let mut second = handler(dir.path());
        let ack = second
            .handle("prompt", &json!({"name": "persist", "text": "second turn"}))
            .expect("the second turn runs");
        assert_eq!(ack["seq"], 2, "the seq continues from the persisted file: {ack}");

        let transcript = second
            .handle("transcript", &json!({"name": "persist.jsonl", "limit": 10}))
            .expect("transcript");
        assert_eq!(transcript["count"], 4, "both turns are durable");
        assert_eq!(read_metrics(dir.path()).len(), 2, "both turns are in the ledger");
    }
}
