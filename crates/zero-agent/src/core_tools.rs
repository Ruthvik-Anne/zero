//! The core tool set (TOOL-02, failure-modes audit P0-1): `ipython`,
//! `tool_search`, `trash`, `web_search`, and `web_fetch`, every one a real
//! effect dispatched through the policy permit — not a stub.
//!
//! - `ipython` runs a cell in a real Jupyter kernel (zero-kernel).
//! - `tool_search` runs the shared BM25 over a snapshot of the composed
//!   registry, so it can search what was registered without borrowing the
//!   live registry.
//! - `trash` moves a path to the OS trash through the same trash service the
//!   rest of Zero uses (EDT-06: recoverable, never raw).
//! - `web_search` runs the real engine fan-out + RRF fusion (zero-web); the
//!   engines are injected — with none configured the tool answers honestly
//!   instead of pretending to search.
//! - `web_fetch` guards the URL through the egress resolver, pins the
//!   addresses, fetches with bounded size, and extracts reader-mode Markdown.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use zero_fs::trash::{TrashOutcome, TrashService};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::protected::ProtectedPaths;
use zero_web::egress::{EgressGuard, NetworkPolicy};
use zero_web::reader::{self, DocumentFormat, ReaderLimits};
use zero_web::search::{search as fuse_search, SearchEngine, SearchResponse};

use crate::tools::{search_metas, ToolMeta, ToolSource};
use crate::Tool;

/// Cap on one fetched document, matching the reader's default budget.
const FETCH_INPUT_CAP_BYTES: u64 = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// ipython
// ---------------------------------------------------------------------------

/// Run Python in a real Jupyter kernel. The kernel starts lazily on the
/// first call and is reused across calls; state persists like any kernel
/// session. When Python or ipykernel is unavailable the tool answers with a
/// typed `Unavailable` — it never fabricates an execution result.
pub struct IpythonTool {
    workdir: PathBuf,
    kernel: Option<zero_kernel::jupyter::KernelClient>,
    timeout_ms: u64,
}

impl IpythonTool {
    pub fn new(workdir: impl Into<PathBuf>) -> Self {
        Self { workdir: workdir.into(), kernel: None, timeout_ms: 60_000 }
    }

    fn ensure_kernel(&mut self) -> Result<&mut zero_kernel::jupyter::KernelClient> {
        if self.kernel.is_none() {
            let python = zero_kernel::jupyter::default_python();
            let client = zero_kernel::jupyter::KernelClient::start(&python, &self.workdir)
                .map_err(|error| {
                    ZeroError::new(
                        error.code(),
                        format!("cannot start the ipython kernel: {}", error.message()),
                    )
                })?;
            self.kernel = Some(client);
        }
        Ok(self.kernel.as_mut().expect("just started"))
    }
}

impl Tool for IpythonTool {
    fn name(&self) -> &str {
        "ipython"
    }
    fn description(&self) -> &str {
        "Run one Python cell in a persistent Jupyter kernel. State (variables, imports, cwd) persists across calls."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "code": { "type": "string", "description": "the Python code to run" }
            },
            "required": ["code"]
        })
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::ShellMutating
    }
    fn tags(&self) -> Vec<String> {
        vec!["python".into(), "kernel".into(), "code".into()]
    }
    fn examples(&self) -> Vec<String> {
        vec!["ipython(code=\"print('hello from the kernel')\")".into()]
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let code = args
            .get("code")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "ipython requires `code`"))?
            .to_string();
        let timeout = Duration::from_millis(self.timeout_ms);
        let client = self.ensure_kernel()?;
        let execution = client.execute(&code, timeout).map_err(|error| {
            ZeroError::new(
                error.code(),
                format!("the kernel execution failed: {}", error.message()),
            )
        })?;
        let mut out = String::new();
        if !execution.stdout.is_empty() {
            out.push_str(execution.stdout.trim_end());
        }
        if let Some(result) = &execution.result {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(result);
        }
        if let Some(error) = &execution.error {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(error);
        }
        Ok(out)
    }
}

impl Drop for IpythonTool {
    fn drop(&mut self) {
        if let Some(mut kernel) = self.kernel.take() {
            kernel.stop();
        }
    }
}

// ---------------------------------------------------------------------------
// tool_search
// ---------------------------------------------------------------------------

/// BM25 search over a snapshot of the composed registry. The snapshot is
/// taken at composition time (in [`crate::tool_registry_with_core`]) so the
/// tool can search what was registered without borrowing the live registry.
pub struct ToolSearchTool {
    metas: Vec<ToolMeta>,
}

impl ToolSearchTool {
    /// Build the search index from the metas of everything else already
    /// registered, plus this tool itself.
    pub fn over(existing: &[ToolMeta]) -> Self {
        let mut metas = existing.to_vec();
        let self_meta = ToolMeta::from_tool(&ToolSearchTool { metas: Vec::new() }, ToolSource::Native);
        metas.push(self_meta);
        Self { metas }
    }
}

impl Tool for ToolSearchTool {
    fn name(&self) -> &str {
        "tool_search"
    }
    fn description(&self) -> &str {
        "Search the available tools by keyword and get their names, descriptions, and schemas."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "what to do, in plain words" },
                "limit": { "type": "integer", "description": "maximum hits (default 5)" }
            },
            "required": ["query"]
        })
    }
    fn tags(&self) -> Vec<String> {
        vec!["search".into(), "discovery".into()]
    }
    fn examples(&self) -> Vec<String> {
        vec!["tool_search(query=\"delete a file safely\")".into()]
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let query = args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "tool_search requires `query`"))?;
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(5)
            .min(50) as usize;
        let refs: Vec<&ToolMeta> = self.metas.iter().collect();
        let hits = search_metas(&refs, query, limit);
        let rendered: Vec<serde_json::Value> = hits
            .iter()
            .map(|hit| {
                let meta = self
                    .metas
                    .iter()
                    .find(|meta| meta.name == hit.name)
                    .expect("the hit came from the snapshot");
                json!({
                    "name": meta.name,
                    "description": meta.description,
                    "score": (hit.score * 100.0).round() / 100.0,
                })
            })
            .collect();
        Ok(json!({ "query": query, "results": rendered }).to_string())
    }
}

// ---------------------------------------------------------------------------
// trash
// ---------------------------------------------------------------------------

/// Move a file to the OS trash (EDT-06): recoverable, never a raw delete.
/// Protected paths are refused by the trash service itself, independently of
/// the policy permit.
pub struct TrashTool {
    service: TrashService,
}

impl TrashTool {
    pub fn new(protected: ProtectedPaths) -> Self {
        Self { service: TrashService::new(protected) }
    }
}

impl Tool for TrashTool {
    fn name(&self) -> &str {
        "trash"
    }
    fn description(&self) -> &str {
        "Move a file or directory to the operating system trash. Nothing is ever permanently deleted by this tool."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "the path to trash" }
            },
            "required": ["path"]
        })
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::Delete
    }
    fn tags(&self) -> Vec<String> {
        vec!["delete".into(), "trash".into(), "files".into()]
    }
    fn examples(&self) -> Vec<String> {
        vec!["trash(path=\"notes/old-draft.txt\")".into()]
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "trash requires `path`"))?;
        match self.service.trash(path)? {
            TrashOutcome::Trashed { path } => {
                Ok(json!({ "trashed": path.to_string_lossy() }).to_string())
            }
            TrashOutcome::Refused { path, reason, kind } => {
                Err(ZeroError::new(
                    ErrorCode::PolicyDenied,
                    format!("refused to trash {} ({}): {}", path.display(), kind, reason),
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// web_search
// ---------------------------------------------------------------------------

/// Real multi-engine search with RRF fusion (zero-web). The engines are
/// injected by the configuration; with none configured the tool answers
/// honestly that the search stack is not configured — it never fabricates
/// results.
pub struct WebSearchTool {
    engines: Vec<Arc<dyn SearchEngine>>,
}

impl WebSearchTool {
    /// A search over the configured engines.
    pub fn new(engines: Vec<Arc<dyn SearchEngine>>) -> Self {
        Self { engines }
    }

    fn render(&self, response: &SearchResponse) -> String {
        let results: Vec<serde_json::Value> = response
            .results
            .iter()
            .map(|result| {
                json!({
                    "title": result.title,
                    "url": result.url,
                    "snippet": result.snippet,
                    "score": result.score,
                    "sources": result.sources.iter().map(|rank| json!({"engine": rank.engine, "rank": rank.rank})).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({
            "query": response.query,
            "results": results,
            "failed": response.failed.iter().map(|f| json!({"engine": f.engine, "reason": f.message})).collect::<Vec<_>>(),
            "engines_configured": self.engines.len(),
        })
        .to_string()
    }
}

impl Tool for WebSearchTool {
    fn name(&self) -> &str {
        "web_search"
    }
    fn description(&self) -> &str {
        "Search the web through the configured engines and return fused, deduplicated results."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "query": { "type": "string", "description": "the search query" },
                "limit": { "type": "integer", "description": "maximum results (default 8)" }
            },
            "required": ["query"]
        })
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::NetworkRead
    }
    fn tags(&self) -> Vec<String> {
        vec!["web".into(), "search".into()]
    }
    fn examples(&self) -> Vec<String> {
        vec!["web_search(query=\"rust async cancellation\")".into()]
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let query = args
            .get("query")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "web_search requires `query`"))?;
        let limit = args
            .get("limit")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(8)
            .min(50) as usize;
        if self.engines.is_empty() {
            // Fail honestly: an unconfigured search stack must not pretend.
            return Err(ZeroError::new(
                ErrorCode::Unavailable,
                "no search engines are configured; add engines to the web search tool at composition",
            ));
        }
        let engines: Vec<&dyn SearchEngine> = self.engines.iter().map(|arc| arc.as_ref()).collect();
        let response = fuse_search(&engines, query, limit.max(1));
        Ok(self.render(&response))
    }
}

// ---------------------------------------------------------------------------
// web_fetch
// ---------------------------------------------------------------------------

/// Egress-guarded HTTP fetch with reader-mode extraction: the URL is checked
/// and address-pinned by `EgressGuard`, then fetched with a size cap and
/// extracted to bounded Markdown. Redirects are not followed automatically;
/// a redirect answers with the target so the caller decides.
pub struct WebFetchTool {
    policy: NetworkPolicy,
    limits: ReaderLimits,
}

impl WebFetchTool {
    pub fn new(policy: NetworkPolicy) -> Self {
        Self { policy, limits: ReaderLimits::default() }
    }
}

impl Tool for WebFetchTool {
    fn name(&self) -> &str {
        "web_fetch"
    }
    fn description(&self) -> &str {
        "Fetch one URL through the egress guard and extract reader-mode Markdown, with a bounded size."
    }
    fn parameters(&self) -> serde_json::Value {
        json!({
            "type": "object",
            "properties": {
                "url": { "type": "string", "description": "the absolute http(s) URL to fetch" }
            },
            "required": ["url"]
        })
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::NetworkRead
    }
    fn tags(&self) -> Vec<String> {
        vec!["web".into(), "fetch".into(), "read".into()]
    }
    fn examples(&self) -> Vec<String> {
        vec!["web_fetch(url=\"https://example.com/article\")".into()]
    }

    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let url = args
            .get("url")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "web_fetch requires `url`"))?;

        // 1. Guard: scheme, address class, and per-request pinning. This can
        //    refuse loopback/private/metadata targets before any socket.
        let guard = EgressGuard::system(self.policy);
        let pinned = guard.check_url(url)?;
        let addresses: Vec<std::net::SocketAddr> = pinned
            .addresses()
            .iter()
            .map(|address| std::net::SocketAddr::new(*address, pinned.port()))
            .collect();

        // 2. Fetch through the pinned addresses only. The client's DNS is
        //    overridden with the guard's resolved addresses, so the request
        //    cannot be redirected to a different host by a stale resolution.
        let mut builder = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(30));
        if !addresses.is_empty() {
            builder = builder.resolve_to_addrs(pinned.host(), &addresses);
        }
        let client = builder.build().map_err(|error| {
            ZeroError::new(ErrorCode::Io, format!("cannot build the fetch client: {error}"))
        })?;
        let response = client.get(url).send().map_err(|error| {
            ZeroError::new(ErrorCode::Io, format!("the fetch failed: {error}"))
        })?;
        if !response.status().is_success() {
            if let Some(location) = response.headers().get("location").and_then(|value| value.to_str().ok()) {
                return Err(ZeroError::new(
                    ErrorCode::ProviderProtocol,
                    format!("the URL redirected to {location}; fetch it directly"),
                ));
            }
            return Err(ZeroError::new(
                ErrorCode::ProviderProtocol,
                format!("the server answered {}", response.status()),
            ));
        }
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let bytes = response
            .bytes()
            .map_err(|error| {
                ZeroError::new(ErrorCode::Io, format!("the fetch body failed: {error}"))
            })?;
        let bytes = &bytes[..bytes.len().min(FETCH_INPUT_CAP_BYTES as usize)];

        // 3. Extract reader-mode Markdown.
        let format = content_type
            .as_deref()
            .and_then(reader::DocumentFormat::from_content_type)
            .or_else(|| {
                let detected = reader::detect_format(bytes, None);
                (detected != DocumentFormat::Unknown).then_some(detected)
            })
            .unwrap_or(DocumentFormat::Text);
        let document = reader::read(bytes, format, &self.limits)?;
        Ok(json!({
            "url": url,
            "title": document.title,
            "truncated": document.truncated,
            "bytes_in": document.bytes_in,
            "markdown": document.markdown,
        })
        .to_string())
    }
}
