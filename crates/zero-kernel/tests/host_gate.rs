//! KRN-02 evidence: kernel effects go through the policy host gate and, once
//! allowed, actually happen (failure-modes audit P0-2). Plan mode denies a
//! file write even when the request bypasses the edit tool; an allowed shell
//! reports the command's real exit status and output; an allowed delete moves
//! the file to the OS trash; and the deletion guard blocks a destructive
//! command even after a policy allow.

use zero_kernel::{KernelHost, ShellOutcome};
use zero_policy::{Mode, Policy, PolicyEngine};
use zero_types::protected::ProtectedPaths;

fn gate(mode: Mode) -> KernelHost {
    KernelHost::new(PolicyEngine::new(Policy::new(mode, ProtectedPaths::for_current())))
}

#[test]
fn a_kernel_file_write_is_denied_in_plan_mode() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("generated.py");
    let mut host = gate(Mode::Plan);
    let err = host.write_file(&target, b"print('nope')", 0).unwrap_err();
    assert_eq!(err.code(), zero_types::ErrorCode::PolicyDenied);
    assert!(!target.exists(), "the effect never ran");

    let mut host = gate(Mode::Auto);
    host.write_file(&target, b"print('ok')", 1).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "print('ok')");
}

#[test]
fn reads_shell_and_delete_obey_the_live_mode() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("data.txt");
    std::fs::write(&file, b"readable").unwrap();
    let mut host = gate(Mode::Plan);
    assert_eq!(host.read_file(&file, 0).unwrap(), b"readable");
    let err = host.shell("echo hi", 1).unwrap_err();
    assert_eq!(err.code(), zero_types::ErrorCode::PolicyDenied);
    let err = host.delete_file(&file, 2).unwrap_err();
    assert_eq!(err.code(), zero_types::ErrorCode::PolicyDenied);
    assert!(file.exists(), "a denied delete runs no effect");
}

#[test]
fn an_allowed_shell_returns_the_real_exit_status_and_output() {
    let mut host = gate(Mode::Auto);
    // P0-2: before the fix, `shell` returned Ok(()) without running anything.
    let outcome = host.shell("echo hi", 1).unwrap();
    assert_eq!(outcome.exit_code, Some(0), "the command really ran: {outcome:?}");
    assert!(
        outcome.stdout.trim().contains("hi"),
        "the command's real stdout is reported: {outcome:?}"
    );
    assert!(outcome.stderr.is_empty(), "{outcome:?}");
    assert!(!outcome.timed_out);

    // A failing command reports its real non-zero status, not success.
    let outcome = host.shell("exit 3", 2).unwrap();
    assert_eq!(outcome.exit_code, Some(3), "the real failure status surfaces: {outcome:?}");
}

#[test]
fn a_destructive_command_is_blocked_even_after_a_policy_allow() {
    // Defense in depth: the policy allowed the shell action, but the deletion
    // guard (DEL-01..03) still refuses the destructive corpus. The command
    // never runs.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("keep.txt");
    std::fs::write(&target, b"still here").unwrap();

    let mut host = gate(Mode::Auto);
    let command = if cfg!(windows) {
        // PowerShell arm of the corpus.
        "Remove-Item -Recurse -Force keep.txt"
    } else {
        "rm -rf keep.txt"
    };
    let err = host.shell(command, 1).unwrap_err();
    assert_eq!(err.code(), zero_types::ErrorCode::PolicyDenied, "{err:?}");
    assert!(err.message().contains("deletion guard"), "{err:?}");
    assert!(target.exists(), "the blocked command never ran");
}

#[test]
fn an_allowed_delete_moves_the_file_to_trash() {
    // P0-2: before the fix, `delete_file` returned Ok(()) while the file
    // stayed. Now an allowed delete really removes it from its location — via
    // the OS trash, so it is recoverable (EDT-06).
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("temp-notes.txt");
    std::fs::write(&target, b"bye").unwrap();

    let mut host = gate(Mode::Auto);
    host.delete_file(&target, 1).unwrap();
    assert!(
        !target.exists(),
        "an allowed delete really removes the file from its location"
    );
}

#[test]
fn the_shell_outcome_serializes_for_telemetry() {
    let outcome = ShellOutcome {
        exit_code: Some(0),
        stdout: "hi".into(),
        stderr: String::new(),
        timed_out: false,
    };
    let text = serde_json::to_string(&outcome).unwrap();
    assert!(text.contains("\"exit_code\":0"), "{text}");
}
