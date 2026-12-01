//! Kernel host-request gate (KRN-02): every file, shell, and network effect is a
//! typed request evaluated by the live policy. There is no ambient authority.
//!
//! T-KRN-02 (failure-modes audit P0-2): `shell` and `delete_file` are real
//! effects now, not `Ok(())` placeholders.
//!
//! - After a policy **allow**, `shell` still passes the command through the
//!   deletion guard (DEL-01..03) — a permit never bypasses the destructive
//!   corpus — then runs it under the resource governor with bounded output
//!   and a wall-clock kill, and returns the command's **real exit status and
//!   output**. A denied request runs no effect, as before.
//! - After a policy **allow**, `delete_file` routes to the OS trash (EDT-06:
//!   agent deletes are recoverable, never raw): the original location no
//!   longer holds the file, and the trash service independently refuses
//!   protected paths.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zero_fs::trash::{TrashOutcome, TrashService};
use zero_policy::delete::{check as guard_command, Shell};
use zero_policy::dispatch::{execute_host_request, FileOp, HostRequest, PolicyEngine};
use zero_types::error::{ErrorCode, Result, ZeroError};
use zero_types::limits::{Governor, ResourceLimits};

/// Bounded stdout/stderr capture per shell call, each (T-KRN-04 budget).
const SHELL_OUTPUT_CAP_BYTES: u64 = 64 * 1024;
/// Wall-clock budget for one kernel shell call; the child is killed at the
/// deadline and the outcome reports `timed_out`.
const SHELL_TIMEOUT_MS: u64 = 30_000;

/// The real result of one kernel shell call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShellOutcome {
    /// The command's real exit status; `None` when killed at the deadline.
    pub exit_code: Option<i32>,
    /// Bounded stdout, truncated at the cap.
    pub stdout: String,
    /// Bounded stderr, truncated at the cap.
    pub stderr: String,
    /// True when the wall-clock budget killed the child.
    pub timed_out: bool,
}

pub struct KernelHost {
    pub engine: PolicyEngine,
    trash: TrashService,
    limits: ResourceLimits,
}

impl KernelHost {
    pub fn new(engine: PolicyEngine) -> Self {
        let protected = engine.policy.protected.clone();
        Self {
            engine,
            trash: TrashService::new(protected),
            limits: ResourceLimits::default(),
        }
    }

    /// Override the resource budget for shell calls.
    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn read_file(&mut self, path: impl Into<PathBuf>, now_ms: i64) -> Result<Vec<u8>> {
        let request = HostRequest::File { op: FileOp::Read, path: path.into() };
        execute_host_request(&mut self.engine, &request, now_ms, || {
            if let HostRequest::File { path, .. } = &request {
                return std::fs::read(path).map_err(Into::into);
            }
            unreachable!()
        })
    }

    pub fn write_file(&mut self, path: impl Into<PathBuf>, bytes: &[u8], now_ms: i64) -> Result<()> {
        let request = HostRequest::File { op: FileOp::Write, path: path.into() };
        let expected = bytes.to_vec();
        let mut written = false;
        execute_host_request(&mut self.engine, &request, now_ms, || {
            if let HostRequest::File { path, .. } = &request {
                std::fs::write(path, &expected)?;
                written = true;
            }
            Ok(())
        })?;
        debug_assert!(written);
        Ok(())
    }

    /// Delete a file. After a policy allow the file moves to the OS trash
    /// (EDT-06): the original location is vacated and the file stays
    /// recoverable. A denied request runs no effect; a protected path is
    /// refused by the trash service itself, independently of the policy.
    pub fn delete_file(&mut self, path: impl Into<PathBuf>, now_ms: i64) -> Result<()> {
        let request = HostRequest::File { op: FileOp::Delete, path: path.into() };
        let trash = self.trash.clone();
        execute_host_request(&mut self.engine, &request, now_ms, || {
            if let HostRequest::File { path, .. } = &request {
                return match trash.trash(path)? {
                    TrashOutcome::Trashed { .. } => Ok(()),
                    TrashOutcome::Refused { reason, kind, .. } => Err(ZeroError::new(
                        ErrorCode::PolicyDenied,
                        format!("the trash service refused the delete ({kind}): {reason}"),
                    )),
                };
            }
            unreachable!()
        })
    }

    /// Run one shell command and report its **real exit status and output**.
    /// The policy permit is checked first (a denied request runs no effect);
    /// an allowed command still passes the deletion guard (DEL-01..03), runs
    /// under the resource governor, and is killed at the wall-clock deadline.
    pub fn shell(&mut self, command: &str, now_ms: i64) -> Result<ShellOutcome> {
        let request = HostRequest::Shell { command: command.into() };
        let limits = self.limits.clone();
        execute_host_request(&mut self.engine, &request, now_ms, move || {
            let shell_kind = platform_shell();
            // The permit came from the policy; the deletion guard is an
            // independent corpus check an allowed action cannot bypass.
            let report = guard_command(command, shell_kind);
            if !report.allowed {
                let blocked: Vec<String> =
                    report.findings.iter().map(|finding| finding.command.clone()).collect();
                return Err(ZeroError::new(
                    ErrorCode::PolicyDenied,
                    format!(
                        "the deletion guard blocked the command even though the policy allowed it: {}",
                        blocked.join(", ")
                    ),
                ));
            }
            run_shell(command, limits)
        })
    }
}

fn platform_shell() -> Shell {
    if cfg!(windows) {
        Shell::PowerShell
    } else {
        Shell::Posix
    }
}

fn run_shell(command: &str, limits: ResourceLimits) -> Result<ShellOutcome> {
    let mut governor = Governor::new(limits);
    // The output capture counts against the memory budget up front: a
    // flooding child cannot grow the host past the cap.
    governor.reserve_memory(SHELL_OUTPUT_CAP_BYTES * 2)?;
    let slot = governor.spawn_process()?;
    let started = Instant::now();

    let mut child = build_shell_command(command)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| ZeroError::new(ErrorCode::Io, format!("cannot spawn the kernel shell: {error}")))?;

    // Capped reads: `take` stops at the cap, so an endless stream is
    // truncated rather than buffered.
    let stdout = read_capped(child.stdout.take(), SHELL_OUTPUT_CAP_BYTES);
    let stderr = read_capped(child.stderr.take(), SHELL_OUTPUT_CAP_BYTES);

    let deadline = started + Duration::from_millis(SHELL_TIMEOUT_MS);
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                timed_out = true;
                break child.wait().map_err(|error| {
                    ZeroError::new(ErrorCode::Io, format!("cannot reap the killed shell: {error}"))
                })?;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(error) => {
                return Err(ZeroError::new(
                    ErrorCode::Io,
                    format!("cannot poll the kernel shell: {error}"),
                ))
            }
        }
    };
    drop(slot);
    governor.release_process();
    // CPU accounting is reported, not swallowed; the outcome is already
    // captured, so an exhausted budget surfaces after the fact.
    governor.account_cpu(started.elapsed().as_millis() as u64)?;
    Ok(ShellOutcome {
        exit_code: status.code(),
        stdout,
        stderr,
        timed_out,
    })
}

/// The OS shell the deletion guard validated against, so the guard and the
/// executor can never disagree.
fn build_shell_command(command: &str) -> Command {
    if cfg!(windows) {
        let mut command_line = Command::new("powershell");
        command_line
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-Command")
            .arg(command);
        command_line
    } else {
        let mut command_line = Command::new("/bin/sh");
        command_line.arg("-c").arg(command);
        command_line
    }
}

fn read_capped<R: Read>(pipe: Option<R>, cap: u64) -> String {
    let Some(pipe) = pipe else {
        return String::new();
    };
    let mut bytes = Vec::new();
    let mut capped = pipe.take(cap);
    let _ = capped.read_to_end(&mut bytes);
    String::from_utf8_lossy(&bytes).into_owned()
}
