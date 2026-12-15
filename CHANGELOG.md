# Changelog

All notable changes to Zero are recorded here. The workspace version is the
release version; the protocol version is independent.

## 1.0.0 — 2026-12-14

### Full-scale SWE factory harness

- **Expanded, not minimised.** `LoopConfig::swe_factory` raises the ceiling to
  128 turns and a 48,000-token transcript budget, keeps a deep 24-message
  recent tail, caps one tool result at 64 KiB, and caps one provider response
  at 4,096 tokens. The harness absorbs the model's limits; it does not shrink
  the task.
- **Pinned final goal.** `AgentLoop::set_goal` stores the objective as a durable
  `state` entry; every request ends with a pinned system message naming it.
  `AgentLoop::set_task` records the current task the same way.
- **Goal-aware compaction.** Over-budget transcripts compact automatically with
  a deterministic summary (no provider turn) that always carries the final
  goal, the current task, and the recent messages. Compaction retains every
  `state` entry, so the goal survives repeated cuts and resumes.
- **Token and wall budgets.** Optional `max_total_tokens` and `max_wall_ms` stop
  a run with a typed `token_budget` or `wall_budget` status instead of silently
  running forever.

### Multiple agents and less context load

- **Subagent delegation.** The new `delegate` tool runs a focused child
  `AgentLoop` in a fresh `SessionLog` with its own journal and policy engine.
  The parent receives only a bounded JSON summary (final text, turns, tokens,
  child session path); the child's full transcript stays on disk. The tool
  dispatches as `ActionClass::Subagent`, so the central evaluator decides
  whether a child may run.
- **Stall detection.** Consecutive repeated tool calls and repeated prose (with
  no action) are detected across turns.
- **Automatic recovery.** A stall injects a deterministic recovery directive
  that restates the goal and task, names the repeated action, and demands a
  different, smaller next step plus verification. Recovery is bounded by
  `max_recoveries`; exhaustion ends with a `no_progress` status.
- **Watchdog.** A stalled provider call (no stream event and no turn progress)
  is cancelled after `stall_timeout_ms` and recovered. Tool execution is not
  subject to the provider watchdog.
- **Checkpoints and run logging.** Every `checkpoint_every` turns records a
  `run.checkpoint` entry (turn, elapsed, tokens, goal); every run ends with a
  `run.summary` entry (turns, input/output/cache tokens, cost, elapsed,
  cancellations, early stops, recoveries, uncertain effects, final-text size).
  Stall and recovery events are durable `stall` and `recovery` entries.

### Runnable factory

- **`zero factory`.** New CLI verb composes the factory loop against a local
  Ollama model: probes `/api/show` for tool support at startup, injects a
  concise SWE system prompt, registers workspace-scoped `read_file`,
  `write_file`, `edit_file`, and `run_command` tools (path-escape and symlink
  confinement, atomic writes, bounded command timeouts and output caps), and
  optionally registers the `delegate` subagent tool backed by per-child Ollama
  providers.
- **Durable factory artifacts.** Each run writes `<data-dir>/sessions/<name>.jsonl`
  and `<name>.journal.jsonl` plus `<data-dir>/runs/<name>.json` (goal, task,
  turns, token usage, elapsed time, final text, early-stop flags).
- **Reasoning is logged.** The Ollama provider already parsed the model's
  `thinking` stream; the loop now writes it as a durable `thinking` entry
  (`turn`, `model`, full `text`, `bytes`) before the assistant message. Turn
  records and the run summary carry `thinking_bytes`.
- **Second-wise cross-references.** Every session record now carries `ts`
  (epoch ms) and a derived `ts_iso` UTC timestamp, so thoughts, tool calls,
  turn records, and run summaries share one clock.
- **Ollama chat-template compatibility.** System notes appended after the first
  message (pinned goal, compaction summary) are delivered as user reminders so
  Qwen/KAT-Coder chat templates accept the request instead of returning HTTP
  500.

### Release and installation

- Workspace version moves to **1.0.0**.
- New root `install.sh`: downloads a GitHub release archive, verifies its
  SHA-256 (archive and binary), installs atomically through a lock without
  administrator rights, supports `--version`, `--prefix`, `--repo`,
  `--base-url`, `--force`, `--plain`, `--update-path`, `--no-path`, and
  `--uninstall`, and fails closed on a checksum mismatch.
- New `scripts/package-release.sh` reproduces the CLI release payload locally:
  archive, archive checksum, binary checksum, manifest inputs, SBOM, installer.
- `release.yml` publishes the archive checksum, copies `install.sh`, and
  defaults to version `1.0.0`.
- Android `versionName` defaults to `1.0.0`; the release tag still supplies
  `ZERO_VERSION_CODE`.

### Verification

- `cargo test -p zero-agent` — library tests and all integration suites pass,
  including goal pinning, compaction, tool caps, delegation, stall recovery,
  recovery exhaustion, checkpoints, run summaries, the watchdog, workspace
  tools, and an end-to-end factory run against a mock Ollama server.
- `cargo test -p zero-model --lib` — includes Ollama chat-template compatibility
  tests for trailing system reminders.
- `cargo test --workspace` and `cargo check --workspace --all-targets` — pass.
- `cargo run -q -p xtask -- check-docs` — traceability and architecture OK.
- `sh scripts/test-install.sh` — fresh install, idempotent reinstall, checksum
  refusal, manifest refusal, and uninstall keeping data all pass.
