//! Workspace-scoped file and shell tools for the SWE factory.
//!
//! The loop's bundled tools are read-only or Python-kernel based. A real
//! software factory needs to inspect, edit, create, and test files in one
//! project directory. Every tool here resolves paths against a single
//! workspace root, refuses paths that escape it (including through symlinks),
//! writes atomically through `zero-fs`, and dispatches under the same policy
//! classes as the rest of Zero (`Read`, `Write`, `ShellMutating`).

use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zero_types::error::{ErrorCode, Result, ZeroError};

use crate::r#loop::{Tool, ToolRegistry};

/// Default maximum lines returned by one `read_file` call.
pub const DEFAULT_READ_LINES: usize = 400;
/// Hard cap on lines returned by one `read_file` call.
pub const MAX_READ_LINES: usize = 2_000;
/// Default byte cap for one `read_file` response.
pub const DEFAULT_READ_BYTES: usize = 64 * 1024;
/// Default timeout for one `run_command` call.
pub const DEFAULT_COMMAND_TIMEOUT_MS: u64 = 600_000;
/// Hard cap for one `run_command` call.
pub const MAX_COMMAND_TIMEOUT_MS: u64 = 1_800_000;
/// Maximum captured bytes per output stream; the loop also caps total output.
pub const COMMAND_OUTPUT_CAP_BYTES: usize = 48 * 1024;

/// Canonicalised workspace root shared by the workspace tools.
#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    /// Create (if needed) and canonicalise the workspace root.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        let root = std::fs::canonicalize(&root).map_err(|error| {
            ZeroError::new(
                ErrorCode::InvalidInput,
                format!("workspace `{}` is not accessible: {error}", root.display()),
            )
        })?;
        if !root.is_dir() {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                format!("workspace `{}` is not a directory", root.display()),
            ));
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a model-supplied path to a canonical path inside the workspace.
    /// Absolute paths are accepted only when they point inside the root.
    fn resolve(&self, raw: &str, allow_missing: bool) -> Result<PathBuf> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(ZeroError::new(ErrorCode::InvalidInput, "path must not be empty"));
        }
        let candidate = {
            let path = Path::new(raw);
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                self.root.join(path)
            }
        };
        let normalized = normalize(&candidate);
        if !normalized.starts_with(&self.root) {
            return Err(ZeroError::new(
                ErrorCode::PolicyDenied,
                format!("path `{raw}` escapes the workspace root `{}`", self.root.display()),
            ));
        }
        if let Ok(canonical) = std::fs::canonicalize(&normalized) {
            if !canonical.starts_with(&self.root) {
                return Err(ZeroError::new(
                    ErrorCode::PolicyDenied,
                    format!("path `{raw}` resolves outside the workspace root"),
                ));
            }
            return Ok(canonical);
        }
        if !allow_missing {
            return Err(ZeroError::new(
                ErrorCode::NotFound,
                format!("file `{raw}` does not exist in {}", self.root.display()),
            ));
        }
        // Find the nearest existing ancestor so a symlinked directory cannot
        // smuggle a new file outside the workspace.
        let mut ancestor = normalized.parent().map(Path::to_path_buf);
        while let Some(path) = ancestor {
            if path.exists() {
                let canonical = std::fs::canonicalize(&path)?;
                if !canonical.starts_with(&self.root) {
                    return Err(ZeroError::new(
                        ErrorCode::PolicyDenied,
                        format!("path `{raw}` resolves outside the workspace root"),
                    ));
                }
                break;
            }
            if path == self.root {
                break;
            }
            ancestor = path.parent().map(Path::to_path_buf);
        }
        Ok(normalized)
    }

    /// Read a resolved file as UTF-8, with an optional line window.
    fn read_text(&self, raw: &str, start_line: usize, max_lines: usize) -> Result<String> {
        let path = self.resolve(raw, false)?;
        let bytes = std::fs::read(&path)?;
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = text.lines().collect();
        if lines.is_empty() {
            return Ok(String::new());
        }
        let start = start_line.max(1).min(lines.len());
        let want = max_lines.clamp(1, MAX_READ_LINES);
        let end = (start + want - 1).min(lines.len());
        let mut out = lines[start - 1..end].join("\n");
        if end < lines.len() {
            out.push_str(&format!(
                "\n[truncated: showing lines {start}-{end} of {}; pass start_line={} to continue]",
                lines.len(),
                end + 1
            ));
        }
        if out.len() > DEFAULT_READ_BYTES {
            let mut cut = DEFAULT_READ_BYTES;
            while cut > 0 && !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push_str("\n[truncated: response byte cap reached]");
        }
        Ok(out)
    }

    /// Atomically write a file, creating parent directories inside the root.
    fn write_text(&self, raw: &str, content: &str) -> Result<PathBuf> {
        let path = self.resolve(raw, true)?;
        if path == self.root {
            return Err(ZeroError::new(ErrorCode::InvalidInput, "path must name a file"));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            let canonical_parent = std::fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&self.root) {
                return Err(ZeroError::new(
                    ErrorCode::PolicyDenied,
                    format!("path `{raw}` resolves outside the workspace root"),
                ));
            }
        }
        zero_fs::atomic_write(&path, content.as_bytes())?;
        Ok(path)
    }

    /// Replace one exact substring (or all substrings) in a workspace file.
    fn edit_text(&self, raw: &str, old: &str, new: &str, replace_all: bool) -> Result<(PathBuf, usize)> {
        if old.is_empty() {
            return Err(ZeroError::new(ErrorCode::InvalidInput, "old text must not be empty"));
        }
        let path = self.resolve(raw, false)?;
        let original = std::fs::read_to_string(&path)?;
        let count = original.matches(old).count();
        if count == 0 {
            return Err(ZeroError::new(
                ErrorCode::NotFound,
                format!("old text was not found in `{raw}`; read the file again for exact text"),
            ));
        }
        if count > 1 && !replace_all {
            return Err(ZeroError::new(
                ErrorCode::InvalidInput,
                format!(
                    "old text occurs {count} times in `{raw}`; provide more context or set replace_all=true"
                ),
            ));
        }
        let updated = if replace_all {
            original.replace(old, new)
        } else {
            original.replacen(old, new, 1)
        };
        zero_fs::atomic_write(&path, updated.as_bytes())?;
        Ok((path, if replace_all { count } else { 1 }))
    }
}

/// Lexically normalise `.` and `..` without touching the filesystem. Does not
/// resolve symlinks; callers canonicalise existing paths separately.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Workspace-scoped `read_file` (replaces the unrestricted loop default).
pub struct WorkspaceReadFileTool {
    workspace: Workspace,
}

impl Tool for WorkspaceReadFileTool {
    fn name(&self) -> &str {
        "read_file"
    }
    fn description(&self) -> &str {
        "Read a UTF-8 text file inside the workspace. Use start_line (1-based) and max_lines to page large files."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative file path."},
                "start_line": {"type": "integer", "description": "1-based first line (default 1)."},
                "max_lines": {"type": "integer", "description": "Maximum lines to return (default 400, max 2000)."}
            },
            "required": ["path"]
        })
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "read_file requires `path`"))?;
        let start_line = args.get("start_line").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        let max_lines = args
            .get("max_lines")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize)
            .unwrap_or(DEFAULT_READ_LINES);
        self.workspace.read_text(path, start_line, max_lines)
    }
    fn tags(&self) -> Vec<String> {
        vec!["file".into(), "read".into(), "workspace".into()]
    }
    fn read_only(&self) -> bool {
        true
    }
}

/// Workspace-scoped `write_file`: create or replace a file atomically.
pub struct WorkspaceWriteFileTool {
    workspace: Workspace,
}

impl Tool for WorkspaceWriteFileTool {
    fn name(&self) -> &str {
        "write_file"
    }
    fn description(&self) -> &str {
        "Create or overwrite a UTF-8 file inside the workspace. Parent directories are created; the write is atomic."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative file path."},
                "content": {"type": "string", "description": "Full file content."}
            },
            "required": ["path", "content"]
        })
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "write_file requires `path`"))?;
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "write_file requires `content`"))?;
        let written = self.workspace.write_text(path, content)?;
        Ok(format!(
            "wrote {} bytes to {}",
            content.len(),
            written.strip_prefix(&self.workspace.root).unwrap_or(&written).display()
        ))
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::Write
    }
    fn tags(&self) -> Vec<String> {
        vec!["file".into(), "write".into(), "workspace".into()]
    }
}

/// Workspace-scoped `edit_file`: replace exact text in an existing file.
pub struct WorkspaceEditFileTool {
    workspace: Workspace,
}

impl Tool for WorkspaceEditFileTool {
    fn name(&self) -> &str {
        "edit_file"
    }
    fn description(&self) -> &str {
        "Replace exact text in an existing workspace file. `old` must occur exactly once unless replace_all=true; read the file first for exact text."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative file path."},
                "old": {"type": "string", "description": "Exact existing text to replace."},
                "new": {"type": "string", "description": "Replacement text."},
                "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)."}
            },
            "required": ["path", "old", "new"]
        })
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let path = args
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "edit_file requires `path`"))?;
        let old = args
            .get("old")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "edit_file requires `old`"))?;
        let new = args
            .get("new")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "edit_file requires `new`"))?;
        let replace_all = args.get("replace_all").and_then(|v| v.as_bool()).unwrap_or(false);
        let (edited, count) = self.workspace.edit_text(path, old, new, replace_all)?;
        Ok(format!(
            "edited {}: replaced {count} occurrence(s)",
            edited.strip_prefix(&self.workspace.root).unwrap_or(&edited).display()
        ))
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::Write
    }
    fn tags(&self) -> Vec<String> {
        vec!["file".into(), "edit".into(), "workspace".into()]
    }
}

/// Workspace-scoped `run_command`: run a shell command with a bounded timeout.
pub struct WorkspaceRunCommandTool {
    workspace: Workspace,
    default_timeout_ms: u64,
    max_timeout_ms: u64,
    output_cap_bytes: usize,
}

impl WorkspaceRunCommandTool {
    pub fn new(workspace: Workspace) -> Self {
        Self {
            workspace,
            default_timeout_ms: DEFAULT_COMMAND_TIMEOUT_MS,
            max_timeout_ms: MAX_COMMAND_TIMEOUT_MS,
            output_cap_bytes: COMMAND_OUTPUT_CAP_BYTES,
        }
    }
}

impl Tool for WorkspaceRunCommandTool {
    fn name(&self) -> &str {
        "run_command"
    }
    fn description(&self) -> &str {
        "Run a shell command in the workspace root and return exit code, stdout, and stderr. Use it for builds, tests, and git status/diff."
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Shell command to run in the workspace root."},
                "timeout_ms": {"type": "integer", "description": "Optional timeout in milliseconds (capped at 1800000)."}
            },
            "required": ["command"]
        })
    }
    fn call(&mut self, args: &serde_json::Value) -> Result<String> {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|command| !command.is_empty())
            .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "run_command requires `command`"))?;
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(self.default_timeout_ms)
            .clamp(1_000, self.max_timeout_ms);

        let mut process = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.args(["/C", command]);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", command]);
            cmd
        };
        process
            .current_dir(&self.workspace.root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .env("CARGO_TERM_COLOR", "never");
        let mut child = process.spawn().map_err(|error| {
            ZeroError::new(
                ErrorCode::Unavailable,
                format!("cannot start `{command}`: {error}"),
            )
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            ZeroError::new(ErrorCode::Internal, "run_command captured no stdout pipe")
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            ZeroError::new(ErrorCode::Internal, "run_command captured no stderr pipe")
        })?;
        let cap = self.output_cap_bytes;
        let out_thread = std::thread::spawn(move || read_capped(stdout, cap));
        let err_thread = std::thread::spawn(move || read_capped(stderr, cap));

        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            }
            if Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let (stdout_bytes, stdout_total, stdout_truncated) = out_thread
            .join()
            .map_err(|_| ZeroError::new(ErrorCode::Internal, "stdout reader thread panicked"))?;
        let (stderr_bytes, stderr_total, stderr_truncated) = err_thread
            .join()
            .map_err(|_| ZeroError::new(ErrorCode::Internal, "stderr reader thread panicked"))?;

        let mut out = String::new();
        match status {
            Some(status) => {
                out.push_str(&format!("exit_code: {}\n", status.code().unwrap_or(-1)));
            }
            None if timed_out => {
                out.push_str(&format!("timed_out_after_ms: {timeout_ms}\n"));
            }
            None => out.push_str("exit_code: unknown\n"),
        }
        out.push_str("stdout:\n");
        out.push_str(&String::from_utf8_lossy(&stdout_bytes));
        if stdout_truncated {
            out.push_str(&format!(
                "\n[stdout truncated: {} bytes total, showing {}]\n",
                stdout_total,
                stdout_bytes.len()
            ));
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("stderr:\n");
        out.push_str(&String::from_utf8_lossy(&stderr_bytes));
        if stderr_truncated {
            out.push_str(&format!(
                "\n[stderr truncated: {} bytes total, showing {}]\n",
                stderr_total,
                stderr_bytes.len()
            ));
        }
        Ok(out)
    }
    fn action_class(&self) -> zero_policy::ActionClass {
        zero_policy::ActionClass::ShellMutating
    }
    fn tags(&self) -> Vec<String> {
        vec!["shell".into(), "command".into(), "workspace".into()]
    }
}

fn read_capped<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, usize, bool) {
    let mut kept = Vec::new();
    let mut total = 0usize;
    let mut buf = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
            Err(_) => break,
        }
    }
    (kept, total, total > cap)
}

/// Register `read_file`, `write_file`, `edit_file`, and `run_command` bound to
/// one workspace root. Existing tools with those names are replaced.
pub fn register_workspace_tools(registry: &mut ToolRegistry, root: impl Into<PathBuf>) -> Result<()> {
    let workspace = Workspace::new(root)?;
    registry.register(Box::new(WorkspaceReadFileTool { workspace: workspace.clone() }));
    registry.register(Box::new(WorkspaceWriteFileTool { workspace: workspace.clone() }));
    registry.register(Box::new(WorkspaceEditFileTool { workspace: workspace.clone() }));
    registry.register(Box::new(WorkspaceRunCommandTool::new(workspace)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(dir: &Path) -> ToolRegistry {
        let mut registry = ToolRegistry::new();
        register_workspace_tools(&mut registry, dir).unwrap();
        registry
    }

    fn call(registry: &mut ToolRegistry, name: &str, args: serde_json::Value) -> Result<String> {
        registry.call_internal(name, &args)
    }

    #[test]
    fn write_read_edit_round_trip_and_line_paging() {
        let dir = tempfile::tempdir().unwrap();
        let mut tools = registry(dir.path());
        let written = call(
            &mut tools,
            "write_file",
            serde_json::json!({"path": "src/lib.rs", "content": "one\ntwo\nthree\n"}),
        )
        .unwrap();
        assert!(written.contains("src/lib.rs"), "{written}");
        let read = call(&mut tools, "read_file", serde_json::json!({"path": "src/lib.rs"})).unwrap();
        assert_eq!(read, "one\ntwo\nthree");
        let page = call(
            &mut tools,
            "read_file",
            serde_json::json!({"path": "src/lib.rs", "start_line": 2, "max_lines": 1}),
        )
        .unwrap();
        assert!(page.starts_with("two"), "{page}");
        assert!(page.contains("truncated: showing lines 2-2 of 3"), "{page}");
        let edited = call(
            &mut tools,
            "edit_file",
            serde_json::json!({"path": "src/lib.rs", "old": "two", "new": "TWO"}),
        )
        .unwrap();
        assert!(edited.contains("replaced 1 occurrence"), "{edited}");
        let read = call(&mut tools, "read_file", serde_json::json!({"path": "src/lib.rs"})).unwrap();
        assert_eq!(read, "one\nTWO\nthree");
    }

    #[test]
    fn edit_refuses_ambiguous_or_missing_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let mut tools = registry(dir.path());
        call(
            &mut tools,
            "write_file",
            serde_json::json!({"path": "a.txt", "content": "x x\n"}),
        )
        .unwrap();
        let error = call(
            &mut tools,
            "edit_file",
            serde_json::json!({"path": "a.txt", "old": "x", "new": "y"}),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidInput);
        assert!(error.message().contains("occurs 2 times"), "{}", error.message());
        let all = call(
            &mut tools,
            "edit_file",
            serde_json::json!({"path": "a.txt", "old": "x", "new": "y", "replace_all": true}),
        )
        .unwrap();
        assert!(all.contains("replaced 2 occurrence"), "{all}");
        let missing = call(
            &mut tools,
            "edit_file",
            serde_json::json!({"path": "a.txt", "old": "zzz", "new": "q"}),
        )
        .unwrap_err();
        assert_eq!(missing.code(), ErrorCode::NotFound);
    }

    #[test]
    fn paths_cannot_escape_the_workspace_or_follow_symlinks_out() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "outside").unwrap();
        let mut tools = registry(dir.path());
        let escape = call(&mut tools, "read_file", serde_json::json!({"path": "../outside"}));
        assert_eq!(escape.unwrap_err().code(), ErrorCode::PolicyDenied);
        let absolute = call(
            &mut tools,
            "write_file",
            serde_json::json!({"path": outside.path().join("x.txt").to_string_lossy(), "content": "no"}),
        );
        assert_eq!(absolute.unwrap_err().code(), ErrorCode::PolicyDenied);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
            let via_link = call(
                &mut tools,
                "write_file",
                serde_json::json!({"path": "link/new.txt", "content": "no"}),
            );
            assert_eq!(via_link.unwrap_err().code(), ErrorCode::PolicyDenied);
        }
    }

    #[test]
    fn run_command_reports_exit_output_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let mut tools = registry(dir.path());
        let ok = call(
            &mut tools,
            "run_command",
            serde_json::json!({"command": "printf hello; printf oops >&2"}),
        )
        .unwrap();
        assert!(ok.contains("exit_code: 0"), "{ok}");
        assert!(ok.contains("hello"), "{ok}");
        assert!(ok.contains("oops"), "{ok}");
        let fail = call(
            &mut tools,
            "run_command",
            serde_json::json!({"command": "exit 3"}),
        )
        .unwrap();
        assert!(fail.contains("exit_code: 3"), "{fail}");
        let timeout = call(
            &mut tools,
            "run_command",
            serde_json::json!({"command": "sleep 5", "timeout_ms": 1000}),
        )
        .unwrap();
        assert!(timeout.contains("timed_out_after_ms: 1000"), "{timeout}");
    }

    #[test]
    fn tool_classes_match_the_policy_matrix() {
        let dir = tempfile::tempdir().unwrap();
        let tools = registry(dir.path());
        assert_eq!(tools.class_of("read_file"), zero_policy::ActionClass::Read);
        assert_eq!(tools.class_of("write_file"), zero_policy::ActionClass::Write);
        assert_eq!(tools.class_of("edit_file"), zero_policy::ActionClass::Write);
        assert_eq!(tools.class_of("run_command"), zero_policy::ActionClass::ShellMutating);
        assert!(tools.lint().is_empty(), "{:?}", tools.lint());
    }
}
