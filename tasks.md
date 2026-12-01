# Zero: tasks

Execution list derived from `features.md` Part 10 and `plan.md`. Every task
names the requirements it satisfies and the evidence that closes it.

- **Status:** `[ ]` open, `[-]` partial, `[X]` done. A task is `[X]` only with the
  evidence linked. `**blocked**` marks an open task waiting on an external input.
- **Done** is a command, a test name, or an artifact a reviewer can check.
- **Deps** names task IDs that must close first.
- A task with no requirement reference is invalid and fails the traceability
  check.
- When a requirement changes, its tasks change in the same commit
  (`plan.md` section 9).

## Definition of complete

The greater goal: a 24/7 factory in which a small model takes a specification and
produces a change set that is built, tested, reviewed, and security-checked with no
human in the loop except at the gates in `features.md`.

A task is complete only when all six hold:

1. **As specified.** The requirement text is met as written. A substituted capability
   — a different tool, a stub, a narrower input — is not complete, however well
   tested. See `docs/failure-modes-audit.md`.
2. **Reachable.** The capability is on the agent's execution path: constructible by
   `AgentLoop`, callable through `call_with_permit`, not test-only. A seam no turn
   reaches is not complete.
3. **One command.** A named command in this repository reproduces the evidence, and
   the output is recorded in the milestone's evidence file. Prose is not evidence.
4. **Fails when reverted.** Reverting the implementation makes that command fail. A
   test that passes without the code does not close the task.
5. **Goal-shaped.** The evidence measures the factory outcome — a spec line became a
   tested change, a gate blocked a bad patch, a model turn produced a verified
   result — not an internal invariant alone.
6. **No deferred core.** No part of the requirement is deferred to "a later task"
   inside a milestone declared closed.

`**Complete when:**` is the single predicate a reviewer checks for an open task;
every task marked `[ ]` or `[-]` carries exactly one. `**Done:**` states the intended
end state; where the two disagree, `**Complete when:**` wins and the task stays open.
A closed task (`[X]`) instead carries its recorded evidence.

---

## M0 — Foundations

- **T-FND-01 Workspace skeleton.** Create the Cargo workspace and the crates in
  `architecture.md` §5 with empty modules and dependency rules. **Refs:** FND-01,
  FND-02. **Done:** every crate builds; a dependency-direction test rejects a
  cycle or an upward edge.
- **T-FND-02 Error taxonomy.** Define typed errors with stable codes and one
  remediation line each. **Refs:** FND-02, FND-07. **Done:** every error variant has a
  code; a test fails on a duplicate or undocumented code.
- **T-FND-03 IDs and clocks.** Implement opaque IDs, monotonic sequences,
  injectable clocks, and deterministic seeds. **Refs:** FND-03, FND-08. **Done:** the
  same seed reproduces an identical event order across two runs.
- **T-FND-04 Config schema.** Define one schema with layered precedence and
  document the resolution order. **Refs:** FND-04, FND-05. **Done:** a matrix test covers
  every layer pair, including untrusted project config being inert.
- **T-FND-05 Data directories.** Resolve per-OS data, config, cache, and state
  paths from one table. **Refs:** FND-05, FND-03. **Done:** tests assert paths on all
  three platforms.
- **T-FND-06 Migration framework.** Version every store, back up before migrate,
  and refuse a downgrade. **Refs:** FND-06, FND-04. **Done:** fixtures from every prior
  schema version migrate and round-trip.
- **T-FND-07 Logging and redaction.** Structured logs with correlation IDs and a
  redaction pipeline. **Refs:** FND-07, FND-06, OBS-01, OBS-05. **Done:** a seeded fake
  secret never appears in any sink.
- **T-FND-08 Event log and SQLite.** Append-only session/event log, SQLite WAL
  store, and content-addressed blobs. **Refs:** FND-08, FND-09, SES-01, USG-02. **Done:**
  kill -9 loop leaves logs parseable and replayable.
- **T-FND-09 Durability harness.** Crash-injection tests for every durable write.
  **Refs:** FND-09. **Done:** no torn record in 1,000 injected crashes.
- **T-FND-10 Protocol skeleton.** Define frames, versioning, and the JSON
  projection. **Refs:** FND-10, FND-05, SES-07. **Done:** golden fixtures decode in the
  Rust and TypeScript readers.
- **T-FND-11 CLI shell.** Implement `resume`, `login`, `logout`, `doctor`, plus
  `install`, `update`, `uninstall`, `service`, and completion. **Refs:** FND-11, ACT-10.
  **Done:** an unknown verb prints the matching action name and exits non-zero.
- **T-FND-12 Resource limits.** Bound memory, CPU, disk, process count, and file
  size for agent-launched work. **Refs:** FND-12, FND-11. **Done:** runaway fixtures
  return typed errors.
- **T-FND-13 Offline guards.** Make every network feature report an explicit
  unavailable state when offline. **Refs:** FND-10. **Done:** with networking
  disabled, startup and file work pass smoke tests.
- **T-TST-01 CI matrix.** Six targets with build, lint, and test jobs.
  **Refs:** FND-02, TST-01. **Done:** all targets green on a clean cache.
- **T-TST-02 Virtual terminal harness.** A test terminal that records cells and
  escape sequences. **Refs:** TST-02, TST-09. **Done:** a smoke frame renders and reads
  back.
- **T-TST-03 Simulation harness.** Seeded scheduler, fake clock, and interleaving
  explorer. **Refs:** TST-03, TST-02. **Done:** an example lock trace reproduces exactly.
- **T-TST-04 Benchmark harness.** Record baselines and fail on regression.
  **Refs:** TST-04, TST-07. **Done:** startup, frame, and attach benchmarks run in CI.
- **T-PAR-01 Traceability check.** Fail the build when a requirement has no task
  or a task has no requirement. **Refs:** PAR-01, TST-11. **Done:** the check runs
  in CI and on every docs change.
- **T-PAR-02 Docs skeleton.** Create `features.md`, `architecture.md`,
  `plan.md`, and `tasks.md` cross-links and the requirement index. **Refs:**
  PAR-02, PAR-04. **Done:** every Part 10 area appears in the index.

## M0 closure

Commands were run from the repository root on 2026-11-25. `ci-local.ps1` runs
the same steps as the CI matrix and ends with `local CI: OK`. Detailed output is
recorded in `docs/m0-evidence.md`.

- [X] **T-FND-01** — `cargo test -p zero-arch`: real-workspace check plus cycle and upward-edge fixtures; 24 crates, 23 edges, no violation.
- [X] **T-FND-02** — `cargo test -p zero-types error::tests`: 53 codes, unique, each with a remediation; `docs/errors.md` must match exactly.
- [X] **T-FND-03** — `cargo test -p zero-types id::tests::same_seed_reproduces_identical_event_order`: 1,000 events, same trace twice, different seed differs.
- [X] **T-FND-04** — `config::tests::matrix_covers_every_layer_pair` (15 pairs) and `untrusted_project_config_is_inert`.
- [X] **T-FND-05** — `paths::tests::each_platform_resolves_every_kind` (12 paths) and `docs_table_matches_the_code`; `docs/data-directories.md`.
- [X] **T-FND-06** — `migrate::tests::fixtures_from_every_prior_version_migrate_and_round_trip` plus downgrade-refusal and missing-step cases.
- [X] **T-FND-07** — `log::tests::seeded_secret_never_appears_in_any_sink` (memory and file sinks, message and field).
- [X] **T-FND-08** — `cargo test -p zero-store --test kill_loop` (76 records across 4 hard kills, replay dense), SQLite WAL tests, blob dedupe/corruption tests.
- [X] **T-FND-09** — `durability::tests::one_thousand_injected_crashes_leave_no_torn_record`: 1,000 crashes, prefix property, repair and continue.
- [X] **T-FND-10** — `proto::tests::golden_fixtures_decode_identically` and `node protocol/ts/check.mjs` (2 fixtures, decode and re-encode byte-identical).
- [X] **T-FND-11** — `cargo test -p zero-cli`: unknown verb prints `` `resume` `` and exits non-zero; version, help, doctor, completion, service tests.
- [X] **T-FND-12** — `limits::tests::runaway_*_returns_a_typed_error` for memory, disk, file size, process count, CPU; `telemetry::tests` (nothing sent).
- [X] **T-FND-13** — `net::tests::offline_reports_every_network_feature_as_unavailable` and the offline file-work smoke test.
- [X] **T-TST-01** — Hosted run [45490519929](https://github.com/Ruthvik-Anne/zero/actions/runs/45490519929) on `ci/m0-m1-verification`: all 8 jobs green — the six targets `x86_64-unknown-linux-gnu` (1m27s), `aarch64-unknown-linux-gnu` (1m9s), `x86_64-apple-darwin` (2m39s), `aarch64-apple-darwin` (2m16s), `x86_64-pc-windows-msvc` (2m23s), `aarch64-pc-windows-msvc` (2m24s), plus `protocol readers` (20s) and `traceability and docs` (25s). Each target ran build, clippy `-D warnings`, tests, docs and architecture gates; the benchmark gate ran on `x86_64-unknown-linux-gnu`.
- [X] **T-TST-02** — `cargo test -p zero-tui`: smoke frame read back, wide cells, erase, unknown sequences recorded.
- [X] **T-TST-03** — `sim::tests`: identical traces per seed, 200-interleaving explorer with the lock invariant.
- [X] **T-TST-04** — `cargo run -p xtask -- bench --record` then `--check`; `bench/baselines.json`; CI runs `bench --check`. Observed: startup 197.68 ms, frame 2594.18 µs, attach 419.77 ms (with a warm-up before sampling).
- [X] **T-PAR-01** — `cargo run -p xtask -- check-traceability`: 478 requirements, 276 tasks, 38 areas, OK; negative fixtures cover missing refs, unknown refs, duplicates, uncovered areas; CI jobs run it.
- [X] **T-PAR-02** — `docs/requirements-index.md` generated and tested against Part 10 (38 areas); `cargo test -p zero-arch --test docs` asserts the four documents cross-link.

## M1 — Agent core and sessions

- **T-SES-01 Session log.** Write the entry kinds from SES-01 with a stable
  schema. **Refs:** SES-01. **Done:** a round-trip test covers every entry kind.
- **T-SES-02 Fork, clone, tree.** Implement branching with parent links and
  cumulative file tracking. **Refs:** SES-02. **Done:** a three-level tree forks,
  resumes, and renders correctly.
- **T-SES-03 Compaction.** Cut-point rules, hooks, and retained recent state.
  **Refs:** SES-03. **Done:** a long session compacts without losing the visible
  tail or kernel state.
- **T-SES-04 Branch summaries.** Structured summary with the six sections.
  **Refs:** SES-04. **Done:** a fixture summary passes a shape test and is used on
  resume.
- **T-SES-05 Context files.** Load `AGENTS.md` and `CLAUDE.md` with precedence
  and a size cap. **Refs:** SES-05. **Done:** conflicting files resolve by the
  documented rule.
- **T-SES-06 Leases.** Process-safe lease per canonical log path.
  **Refs:** SES-06. **Done:** two concurrent creates converge on one worker.
- **T-SES-07 Attach and cursors.** Generation and sequence cursors, coherent
  snapshots, chunked streaming. **Refs:** SES-07. **Done:** a 500 MiB session
  attaches without loading history into memory.
- **T-SES-08 Supervisor and workers.** Routing, health, adoption, and coordinated
  shutdown. **Refs:** SES-06, SES-08. **Done:** killing a worker recovers the tree
  with bounded retries.
- **T-SES-09 Command journal.** Idempotency keys, dispatch-before-apply, uncertain
  results reported. **Refs:** SES-09, ACT-07. **Done:** a replay applies one
  effect.
- **T-SES-10 Export and import.** Versioned session format. **Refs:** SES-10, SES-12.
  **Done:** export, wipe, import, and resume produce an identical transcript.
- **T-SES-11 Agent loop.** Tool dispatch, turn accounting, and cancellation.
  **Refs:** SES-11, SES-09, KRN-05. **Done:** a scripted three-turn fixture runs end to
  end with one provider stub.
- **T-SES-12 Line-mode test client.** Minimal client for testing only.
  **Refs:** SES-12, SES-07. **Done:** drives the loop in CI without a terminal.
- **T-PRV-01 Provider trait.** Streaming, tool calls, retry classification, and
  usage normalization. **Refs:** PRV-01, PRV-03, PRV-11. **Done:** a fake provider passes
  the conformance suite.
- **T-PRV-02 First hosted adapter.** One production provider with streaming and
  errors. **Refs:** PRV-02, PRV-01, PRV-07. **Done:** recorded fixtures plus a live smoke
  test behind a flag.
- **T-PRV-03 Local adapter.** Ollama or LM Studio with tool support detection.
  **Refs:** PRV-03, PRV-05. **Done:** offline session works with a local model.
- **T-PRV-04 Error mapping.** Provider errors to stable codes with remediation.
  **Refs:** PRV-04, PRV-07. **Done:** a fixture per code.
- **T-MON-01 Queue and steering.** Durable queue with `steer`, `follow_up`,
  `auto`, `interrupt`, and safe-boundary application. **Refs:** MON-01..MON-05.
  **Done:** steering during a tool call defers to the next boundary.
- **T-AR-01 Journal groundwork.** Record transitions needed to resume.
  **Refs:** AR-01, AR-04. **Done:** a crash mid-turn resumes with no duplicated
  side effect.
- **T-SES-13 Session naming and artifacts.** Auto-naming and per-session
  artifacts. **Refs:** SES-10, SES-11. **Done:** artifacts resolve from the
  transcript after resume.

## M1 closure

Run on 2026-11-25 from the repository root. Detailed output is in
`docs/m1-evidence.md`. The two live adapter tests are behind
`ZERO_LIVE_OPENAI=1` / `ZERO_LIVE_OLLAMA=1` and skip by default; the recorded
fixtures run the real adapters over loopback HTTP instead.

- [X] **T-SES-01** — `session::tests::round_trip_covers_every_entry_kind`: 13 entry kinds round-trip with stable tags.
- [X] **T-SES-02** — `tree::tests::three_level_tree_forks_resumes_and_renders`: A→B→C, fork prefix, cumulative files, indented render.
- [X] **T-SES-03** — `compaction::tests::long_session_compacts_without_losing_the_visible_tail_or_kernel_state`: 92 removed, 8 kept, kernel state and hooks retained.
- [X] **T-SES-04** — `cargo test -p zero-agent --test summary_resume`: fixture shape and the summary present in the resumed prompt.
- [X] **T-SES-05** — `context::tests`: AGENTS over CLAUDE, nearest wins, 32 KiB character-safe cap; `docs/context-files.md`.
- [X] **T-SES-06** — `cargo test -p zero-store --test session_lease`: two processes, one creator, loser names the owner.
- [X] **T-SES-07** — `cargo test -p zero-store --test attach -- --nocapture`: 618 MiB, 5,242,880 records, 24,792-byte tail, index reused.
- [X] **T-SES-08** — `cargo test -p zero-daemon`: kill/restart with one retry, four failures → Failed, adoption and coordinated shutdown.
- [X] **T-SES-09** — `journal::tests`: replay applies one effect; an unfinished `begin` is reported uncertain, never replayed.
- [X] **T-SES-10** — `export::tests::export_wipe_import_resume_produces_an_identical_transcript`: identical transcript and artifact.
- [X] **T-SES-11** — `r#loop::tests::scripted_three_turn_fixture_runs_end_to_end`: 3 turns, 2 tool results, accounted usage.
- [X] **T-SES-12** — `cargo test -p zero-cli --test line`: terminal-free turns, resume on the second run, `--script` required.
- [X] **T-PRV-01** — `conformance::tests::scripted_provider_passes_the_conformance_suite`: 5 cases, and a negative case fails.
- [X] **T-PRV-02** — `cargo test -p zero-model --test http_fixture hosted_*`: SSE fixture over loopback, usage and tool call, 401 mapping; live test behind a flag.
- [X] **T-PRV-03** — `cargo test -p zero-model --test http_fixture local_*`: offline NDJSON session and `/api/show` tool detection; live test behind a flag.
- [X] **T-PRV-04** — `errors::tests::a_fixture_for_every_error_code`: 14 HTTP fixtures and 6 transport kinds.
- [X] **T-MON-01** — `queue::tests`: steering defers mid-tool and applies once at the boundary; durable reload; full-queue rejection.
- [X] **T-AR-01** — `r#loop::tests::crash_mid_turn_resumes_without_duplicating_the_side_effect`: uncertain result reported, zero re-execution.
- [X] **T-SES-13** — `artifacts::tests::artifacts_resolve_from_the_transcript_after_resume` and `tree::tests::auto_names_from_project_and_timestamp`.

## M2 — Safety core

- **T-POL-01 Matrix data.** Encode mode by action class as data with defaults.
  **Refs:** POL-01, POL-02, DEL-10. **Done:** exhaustive table test.
- **T-POL-02 Evaluator.** Deny, ask, allow ordering with first terminal match and
  non-overridable hard denies. **Refs:** POL-02, POL-04. **Done:** conflict fixtures
  resolve to deny.
- **T-POL-03 Dispatch hooks.** Evaluate at every dispatch, including mid-turn and
  mid-generation. **Refs:** POL-03. **Done:** a mode change during a batch
  re-evaluates pending calls and records the new version.
- **T-POL-04 Host-request gate.** Define the host-request contract and evaluate
  every kernel effect. **Refs:** POL-04, POL-05, KRN-05. **Done:** a kernel write is
  denied in plan mode even when bypassing the edit tool.
- **T-POL-05 Approvals.** Action hash, expiry, and a durable decision record.
  **Refs:** POL-05, POL-09, POL-15. **Done:** a mutated command needs a new approval.
- **T-POL-06 Code regulator.** Protected paths, deletes, secrets, network
  allowlists, limits, cost ceilings, recursion depth, schema changes.
  **Refs:** POL-06, features.md 6.10.6, POL-02. **Done:** each rule has a fixture.
- **T-POL-07 AI regulator.** Isolated prompt with only request, policy, and
  action. **Refs:** POL-07, POL-10. **Done:** injected tool output cannot reach the
  regulator prompt.
- **T-POL-08 Fail-safe.** Degrade to manual when the regulator is unavailable.
  **Refs:** POL-08, POL-11. **Done:** outage test blocks instead of allowing.
- **T-POL-09 Headless queue.** Durable user queue for questions, approvals,
  credentials, and irreversible actions. **Refs:** POL-09, POL-12, TSK-09. **Done:** a
  headless run with one queued item completes the independent work.
- **T-POL-10 Transitions and persistence.** Allowed transitions plus per-session
  persistence across compaction, teleport, and resume. **Refs:** POL-10, POL-13, POL-14.
  **Done:** transition matrix test with in-flight work.
- **T-POL-11 No self-escalation.** Block agent writes to mode, policy, and
  protected files. **Refs:** POL-11, POL-06, TRU-05. **Done:** a typed denial plus an
  audit entry.
- **T-POL-12 Plan-mode tool policy.** Verified read-only MCP and network tools
  only, otherwise ask. **Refs:** POL-12, POL-16. **Done:** an unverified write tool asks.
- **T-DEL-01 POSIX command guard.** Parser and blocklist including wrappers.
  **Refs:** DEL-01, DEL-02. **Done:** the destructive corpus has zero false
  allows.
- **T-DEL-02 PowerShell and cmd guard.** Equivalent rules and wrapper handling.
  **Refs:** DEL-02. **Done:** the Windows corpus passes, including aliases.
- **T-DEL-03 Python guard.** Audit hook and import wrappers raising a typed
  error. **Refs:** DEL-03, DEL-04. **Done:** every listed call raises `DeletionBlocked`.
- **T-DEL-04 Shims.** PATH and PowerShell function shims. **Refs:** DEL-04, DEL-03.
  **Done:** a Makefile deletion is blocked.
- **T-DEL-05 Native trash.** Recycle Bin, `trashItemAtURL`, freedesktop trash
  with edge cases. **Refs:** DEL-05, DEL-06. **Done:** cross-device, read-only, symlink,
  open-file, and long-path fixtures.
- **T-DEL-06 Overwrite journal.** Snapshot before every managed overwrite and
  support undo. **Refs:** DEL-06, DEL-05, EDT-09. **Done:** an overwrite restores
  byte-exactly.
- **T-DEL-07 Protected paths.** Refuse the home directory, roots, `.git`,
  `.zero`, audit, journals, and the credential store. **Refs:** DEL-07.
  **Done:** each path returns a refusal with the reason.
- **T-DEL-08 Purge flow.** Human-only, dry-run, confirmed, audited. **Refs:**
  DEL-08. **Done:** the agent cannot reach purge by any route.
- **T-TRU-01 Trust store.** Explicit, per-project, revocable trust with inert
  untrusted content. **Refs:** TRU-01, TRU-02, MCP-18. **Done:** an untrusted repo's hooks,
  MCP servers, and `.halcyon-mode` do nothing.
- **T-TRU-02 Audit chain.** Hash-chained append-only log outside agent paths.
  **Refs:** TRU-02, TRU-04, OBS-02. **Done:** tampering is detected at the broken link.
- **T-TRU-03 Sandbox spike.** Evaluate Landlock/seccomp, job objects, and
  AppContainer. **Refs:** TRU-03, TRU-06. **Done:** a decision record with a working
  prototype on Windows and Linux.
- **T-TRU-04 Bypass tests.** Prove the evaluator is the only path to an effect.
  **Refs:** TRU-04, POL-03, TRU-01. **Done:** a red-team suite of attempted bypasses
  fails closed.

- **T-DEL-09 Zero-owned retention.** Limit internal GC to Zero data directories under a retention policy, logged. **Refs:** DEL-09. **Done:** a GC run deletes nothing outside the data root and trashes expired data.

## M2 closure

Run on 2026-11-25 from the repository root, plus the Linux-only tests in WSL
Ubuntu (`CARGO_TARGET_DIR=/tmp/zero-target cargo test -p zero-policy -p zero-fs`).
Hosted matrix run [45532483220](https://github.com/Ruthvik-Anne/zero/actions/runs/45532483220)
is green on all eight jobs. Detailed output is in `docs/m2-evidence.md`.

- [X] **T-POL-01** — `mode::tests::matrix_is_exhaustive_and_matches_the_golden_defaults`: 5 modes × 15 classes = 75 cells; the golden rows are the regression gate.
- [X] **T-POL-02** — `eval::tests::conflicting_rules_resolve_to_deny`, `self_escalation_is_a_typed_hard_deny`, `approval_lifts_an_ask_but_never_a_deny`.
- [X] **T-POL-03** — `dispatch::tests::a_mode_change_re_evaluates_pending_calls_and_not_the_running_one`; the running call finishes, pending calls use the new policy version.
- [X] **T-POL-04** — `dispatch::tests::kernel_writes_are_denied_in_plan_mode_without_running_the_effect`: the effect closure never runs.
- [X] **T-POL-05** — `approval::tests`: exact-hash binding, a mutated command needs a new approval, expiry, first decision wins, durable across reopen.
- [X] **T-POL-06** — `regulator::tests::each_code_rule_has_a_fixture`: protected path, raw delete, inline secret, credential, network allowlist, cost, recursion, schema change.
- [X] **T-POL-07** — `regulator::tests::injected_tool_output_cannot_reach_the_regulator_prompt`; `RegulatorInput` has no tool-output field.
- [X] **T-POL-08** — `regulator::tests::a_regulator_outage_blocks_instead_of_allowing`: absent and failing regulator both yield `Ask` plus `zero.pol.regulator_unavailable`.
- [X] **T-POL-09** — `headless::tests::a_headless_run_queues_one_item_and_completes_independent_work`; durable queue, resolve once.
- [X] **T-POL-10** — `transitions::tests::transition_matrix_with_in_flight_work` and `mode_persists_across_reopen_and_compaction`.
- [X] **T-POL-11** — `eval` hard deny for agent mode change; `tests/policy_dispatch.rs::self_escalation_is_denied_with_an_audit_record`; protected policy path in `tests/bypass.rs`.
- [X] **T-POL-12** — `eval::tests::plan_mode_requires_verified_read_only_tools`: unverified asks, verified allows, a write tool still asks.
- [X] **T-DEL-01** — `delete::tests::the_destructive_corpus_has_zero_false_allows`: 17 POSIX cases including `sudo`, `env`, `sh -c`, `bash -lc`, `xargs`, `find -delete`, `git clean`.
- [X] **T-DEL-02** — Same test: 10 PowerShell and 6 cmd cases, including `powershell -Command` and `cmd /c`, plus `Clear-Content` and aliases.
- [X] **T-DEL-03** — `cargo test -p zero-policy --test python_guard`: 10 listed calls raise `DeletionBlocked`; a fresh-path rename still works.
- [X] **T-DEL-04** — `tests/shims_windows.rs` blocks a PowerShell `Remove-Item`; `tests/shims_unix.rs` blocks a Makefile `rm -rf` through the PATH shim (green in WSL and hosted Linux).
- [X] **T-DEL-05** — `zero-fs` trash tests: project file, read-only, long path, open file, symlink (target kept), cross-device on a separate tmpfs, protected refusal.
- [X] **T-DEL-06** — `overwrite_journal::tests::an_overwrite_restores_byte_exactly` (4 KiB binary), snapshots survive reopen, truncation recoverable.
- [X] **T-DEL-07** — `protected::tests::each_listed_path_returns_a_refusal_with_the_reason` (9 kinds) plus trash refusal for home and `.git`.
- [X] **T-DEL-08** — `purge::tests::purge_is_dry_run_confirmed_and_audited`: dry-run, exact digest, literal phrase, changed plan refused, audit row; no agent route.
- [X] **T-DEL-09** — `retention::tests::gc_deletes_nothing_outside_the_data_root_and_trashes_expired_data`, dry-run, symlink escape skipped.
- [X] **T-TRU-01** — `trust::tests::an_untrusted_repo_contributes_nothing` and `trust_and_revocation_control_loading`: hooks, monitors, MCP, skills, instructions, and `.halcyon-mode` are inert until trusted; policy is plan-equivalent.
- [X] **T-TRU-02** — `audit::tests::the_chain_verifies_and_detects_an_edited_record` and `deleting_a_middle_record_breaks_the_chain`; tampered logs refuse to open.
- [X] **T-TRU-03** — `sandbox_windows` (job object, 64 MiB cap, kill-on-close) and `sandbox_linux` (Landlock denies writes, reads succeed; green in WSL); decision record `docs/decisions/0001-sandbox.md`.
- [X] **T-TRU-04** — `tests/bypass.rs::bypass_suite_fails_closed` covers seven routes; `a_denied_tool_never_executes_through_the_loop`; permits are bound to one action hash.

## M3 — TUI and actions

- **T-TUI-01 Cell grid.** Front and back buffers with styles and widths.
  **Refs:** TUI-01, TUI-03. **Done:** buffer invariants hold under random mutations.
- **T-TUI-02 Diff emitter.** Changed-run output with synchronized mode and
  fallback. **Refs:** TUI-02, TUI-03. **Done:** golden frames match byte for byte.
- **T-TUI-03 Unicode layout.** Graphemes, East Asian width, emoji, combining
  marks, tabs, bidi degradation. **Refs:** TUI-03, TUI-04. **Done:** corpus renders
  without corruption.
- **T-TUI-04 Streaming Markdown.** Tail-only parse and layout, folds, and thinking
  blocks. **Refs:** TUI-04, TUI-05. **Done:** a 10k-message stream keeps frame cost flat.
- **T-TUI-05 Virtual transcript.** Visible-only layout with a fullscreen mode.
  **Refs:** TUI-05, TUI-06. **Done:** scroll cost is independent of history.
- **T-TUI-06 Input.** Kitty protocol probe with bounded wait and declared
  fallbacks; paste, mouse, focus, resize. **Refs:** TUI-06, TUI-07. **Done:** matrix over
  Windows Terminal, ConPTY, tmux, and a legacy terminal.
- **T-TUI-07 Selection.** Identity-based selection with generation rejection.
  **Refs:** TUI-07, TUI-09. **Done:** async refresh cannot move the selection.
- **T-TUI-08 Slow terminal.** Latency detection with reduced frame rate.
  **Refs:** TUI-08, TUI-10. **Done:** 40 ms writes stay responsive.
- **T-TUI-09 Themes.** Full token model plus 256-color palette.
  **Refs:** TUI-09, TUI-12. **Done:** every token is overridable and documented.
- **T-TUI-10 Golden harness.** Snapshot infra across states and sizes.
  **Refs:** TUI-10, TST-09. **Done:** CI compares frames on every UI change.
- **T-TUI-11 Accessibility.** No-animation, high-contrast, line-oriented modes,
  and no color-only state. **Refs:** TUI-11, TUI-13. **Done:** a scripted screen-reader
  session completes.
- **T-TUI-12 Inline images.** Graphics protocol with a textual placeholder.
  **Refs:** TUI-12, TUI-11. **Done:** both paths resolve the same artifact.
- **T-TUI-13 Host-owned modals.** Approval and secret-entry chrome the agent
  cannot draw. **Refs:** TUI-13, TUI-14, SEC-03. **Done:** an agent cannot forge a modal;
  a test asserts it.
- **T-TUI-14 Status bar.** Mode, model, budget, queue, and pending approvals.
  **Refs:** TUI-14, TUI-15, ACT-15. **Done:** snapshot per state; the mode updates in one
  frame.
- **T-TUI-15 Non-blocking loops.** Prove render and input never wait on I/O.
  **Refs:** TUI-15, TUI-08. **Done:** stalled disk and provider keep input responsive.
- **T-ACT-01 Registry.** Action record schema, validation, and registration.
  **Refs:** ACT-01, ACT-02. **Done:** a schema test rejects a missing field.
- **T-ACT-02 Forms.** Slash-first and implicit dispatch through one handler.
  **Refs:** ACT-02, ACT-03. **Done:** both paths emit identical events.
- **T-ACT-03 Palette and help.** Fuzzy search, categories, and mode filtering.
  **Refs:** ACT-03, ACT-13, ACT-12. **Done:** denied actions carry the reason.
- **T-ACT-04 Keybindings.** Per-surface defaults, conflict detection, and
  remapping. **Refs:** ACT-04, ACT-12. **Done:** every action is rebindable.
- **T-ACT-05 Agent invocation.** `actions.list` and `actions.run` with policy.
  **Refs:** ACT-05. **Done:** a non-invocable action is unreachable by the agent.
- **T-ACT-06 Action idempotency.** Client and action keys with one effect.
  **Refs:** ACT-06, ACT-07. **Done:** replay test.
- **T-ACT-07 Shell prefix.** `!` routed through policy and the deletion guard.
  **Refs:** ACT-07, ACT-14. **Done:** `!rm` is blocked.
- **T-ACT-08 Daemon app.** Worker and attachment surface with `Ctrl+B` and
  `/daemon`. **Refs:** ACT-08, ACT-11, TUI-16. **Done:** worker operations exist only
  there; the draft survives the round trip.
- **T-ACT-09 No-controls lint.** Fail when an implicit action has a UI control.
  **Refs:** ACT-09, ACT-04. **Done:** lint runs in CI.
- **T-ACT-10 Deterministic execution.** Run deterministic actions without a
  model call. **Refs:** ACT-10, ACT-06. **Done:** zero provider requests in the trace.
- **T-ACT-11 Action audit.** Actor, surface, argument digest, verdict, outcome.
  **Refs:** ACT-11, ACT-08. **Done:** the audit reconstructs a session's actions.
- **T-ACT-12 Extension namespacing.** Reject shadowing and unnamespaced
  registration. **Refs:** ACT-12, ACT-09. **Done:** a plugin claiming a core ID fails.

## M3 closure

Run on 2026-11-25 from the repository root. Hosted matrix run
[45536140318](https://github.com/Ruthvik-Anne/zero/actions/runs/45536140318) is
green on all eight jobs. Detailed output is in `docs/m3-evidence.md`. The golden
comparator normalises line endings so hosted checks on LF checkouts match the
recorded frames.

- [X] **T-TUI-01** — `buffer::tests::invariants_hold_under_random_mutations`: 2,000 seeded mutations with a Unicode corpus; resizing clears a truncated wide glyph.
- [X] **T-TUI-02** — `screen::tests::wide_glyphs_and_styles_have_byte_exact_golden_output`; changed-run-only output with `CSI ?2026h/l`; fallback redraw without markers.
- [X] **T-TUI-03** — `unicode::tests`: CJK, emoji ZWJ/skin tone/flags, combining marks, tabs, `[RTL]` degradation, control stripping; grid corpus renders without corruption.
- [X] **T-TUI-04** — `markdown::tests::a_ten_thousand_message_stream_keeps_parse_and_layout_flat`: <128 bytes scanned per push, ≤41 blocks per frame, thinking folded.
- [X] **T-TUI-05** — `transcript::tests::layout_visits_only_visible_messages_and_scroll_cost_is_flat`: bounded visits with 10k history; fullscreen toggle.
- [X] **T-TUI-06** — `input::tests`: Windows Terminal, ConPTY, tmux, legacy, Kitty Shift+Tab; bounded Kitty probe; paste, mouse, focus, resize.
- [X] **T-TUI-07** — `selection::tests::an_async_refresh_cannot_move_the_selection`; stale generation rejected.
- [X] **T-TUI-08** — `slow::tests::forty_millisecond_writes_switch_to_slow_frames`; frame interval ≥ 80 ms.
- [X] **T-TUI-09** — `theme::tests`: 29 tokens, every one overridable and documented in `docs/themes.md`; JSON round-trip rejects partial themes.
- [X] **T-TUI-10** — `cargo test -p zero-tui --test golden`: five scenes across three sizes, text plus escape sequences.
- [X] **T-TUI-11** — `a11y::tests`: scripted screen-reader session, no-animation, high contrast, text-only state.
- [X] **T-TUI-12** — `image::tests`: Kitty, iTerm2, half-block, and none all resolve `image:<id>`; protocol detection.
- [X] **T-TUI-13** — `modal::tests::an_agent_cannot_forge_a_modal_or_draw_into_it`; host-only approval/secret chrome; controls stripped.
- [X] **T-TUI-14** — `status::tests`: idle/working, queue, approvals, WARN/STOPPED budget; mode change visible next frame.
- [X] **T-TUI-15** — `nonblocking::tests`: 20 input events drained in <150 ms while two 800 ms jobs run.
- [X] **T-ACT-01** — `record::tests::a_schema_test_rejects_a_missing_field`; `deny_unknown_fields`, namespacing, lint.
- [X] **T-ACT-02** — `executor::tests::slash_and_implicit_forms_emit_identical_events`.
- [X] **T-ACT-03** — `palette::tests`: denied actions carry the reason; fuzzy prefix and acronym search; categories grouped.
- [X] **T-ACT-04** — `keys::tests::every_action_is_rebindable`; conflicts typed; per-surface defaults.
- [X] **T-ACT-05** — `executor::tests::a_non_invocable_action_is_unreachable_by_the_agent`; `actions-lint` reports 6 agent-invocable.
- [X] **T-ACT-06** — `executor::tests::replaying_a_request_applies_one_effect`.
- [X] **T-ACT-07** — `executor::tests::rm_through_the_shell_prefix_is_blocked_by_the_deletion_guard`; `echo` still runs.
- [X] **T-ACT-08** — `zero-daemon-app` worker ops refuse outside the daemon surface; `Ctrl+B` default binding; `the_draft_survives_the_handoff_round_trip`.
- [X] **T-ACT-09** — `cargo run -p zero-actions --bin actions-lint` (17 registered, OK) and the CI step.
- [X] **T-ACT-10** — `executor::tests::a_deterministic_action_makes_no_provider_call`; executor holds no provider.
- [X] **T-ACT-11** — `executor::tests::the_audit_reconstructs_a_session_of_actions`: actor, surface, digest, verdict, outcome.
- [X] **T-ACT-12** — `registry::tests::a_plugin_cannot_shadow_a_core_id`; unnamespaced ids refused.

## M4 — Core infrastructure and kernel

- **T-FS-01 Handles and versions.** Content hash, size, mtime, and file ID on
  open; stale rejection on write. **Refs:** FS-01, FS-02. **Done:** a stale write
  returns `stale`.
- **T-FS-02 Atomic write.** Temp, fsync, rename, with metadata preserved.
  **Refs:** FS-02, FS-04. **Done:** matrix of encodings, BOMs, newlines, modes, and
  symlinks.
- **T-FS-03 Locks.** Per-file and per-subtree leases with fencing.
  **Refs:** FS-03, LCK-08. **Done:** a stale holder's write is rejected.
- **T-FS-04 Batches.** All-or-nothing with journal, dry-run, and rollback.
  **Refs:** FS-04, FS-07. **Done:** a failing op restores every file.
- **T-FS-05 Overlays.** Copy-on-write workspaces with three-way merge.
  **Refs:** FS-05, FS-08. **Done:** two parallel agents merge with a precise conflict on
  overlap.
- **T-FS-06 Identity keys.** Canonical file identity across case, Unicode,
  symlinks, junctions, hardlinks, long paths, and UNC. **Refs:** FS-06, FS-09.
  **Done:** platform fixtures.
- **T-FS-07 Watcher.** External change detection and `stale` on next write.
  **Refs:** FS-07, FS-05, FS-13, LCK-09. **Done:** a bash edit triggers a conflict, not
  corruption.
- **T-FS-08 Recovery.** Stale lock expiry, journal replay, and trash on delete.
  **Refs:** FS-08, FS-11. **Done:** crash then reopen leaves consistent state.
- **T-EDT-01 Operations.** Replace, insert, delete, wrap, move, copy, rename,
  write, and patch. **Refs:** EDT-01, EDT-02, EDT-07, EDT-10. **Done:** each op has a fixture.
- **T-EDT-02 Anchors.** Text or hash anchors with ranges and fail-closed drift.
  **Refs:** EDT-02, EDT-03. **Done:** a drifted anchor refuses instead of editing.
- **T-EDT-03 Receipts.** Compact success and bounded failure output.
  **Refs:** EDT-03, EDT-05, EDT-12. **Done:** no receipt exceeds the bound; no full file
  echo.
- **T-EDT-04 Journal and undo.** Reversible batches stored in the session
  snapshot. **Refs:** EDT-04, EDT-09. **Done:** undo after a 50-file batch.
- **T-EDT-05 Large files and performance.** Range edits and lazy line index.
  **Refs:** EDT-05, EDT-11, FS-12. **Done:** O(edits) benchmark on a 1 GB file.
- **T-EDT-06 No delete.** Refuse and route to `trash`. **Refs:** EDT-06, EDT-08.
  **Done:** typed refusal with the task suggestion.
- **T-TSK-01 DAG.** Dependencies, readiness, and cycle rejection. **Refs:**
  TSK-01, TSK-02, TSK-03. **Done:** a cycle is rejected with the path.
- **T-TSK-02 Claims and fencing.** Owner, generation, TTL, and stale write
  rejection. **Refs:** TSK-02, TSK-04, TSK-06. **Done:** concurrent claim test grants
  one.
- **T-TSK-03 Journal and replay.** CAS transitions and event journal.
  **Refs:** TSK-03, TSK-05, TSK-08. **Done:** replay reconstructs state after a crash.
- **T-TSK-04 Queue integration.** Blocked-on-user into the user queue; idle
  blocked-on-dependency. **Refs:** TSK-04, TSK-09. **Done:** headless run continues
  independent work.
- **T-TSK-05 Limits and audit.** Concurrency, priorities, fairness, and change
  records. **Refs:** TSK-05, TSK-07, TSK-11. **Done:** a 200-task fixture respects
  limits.
- **T-TODO-01 Store and scopes.** Fields, states, and merged project/session
  views. **Refs:** TODO-01, TODO-11..TODO-03. **Done:** merge view test.
- **T-TODO-02 Agent tool.** Add, list, update, complete, block, drop, versioned.
  **Refs:** TODO-02, TODO-05, TODO-10. **Done:** completing a user item needs the
  confirmation rule.
- **T-TODO-03 Capture UI.** Keyboard-first capture, bulk select, filters, review,
  stale detection. **Refs:** TODO-03, TODO-04, TODO-08. **Done:** a full capture flow with
  no mouse.
- **T-TODO-04 Linking.** Explicit task links and no implicit completion.
  **Refs:** TODO-04, TODO-06. **Done:** completing a todo leaves its task untouched.
- **T-LCK-01 Banker's pools.** Claims, safety check, atomic grants, aging, and
  preemption rules. **Refs:** LCK-01, LCK-02, LCK-11..LCK-04, LCK-12. **Done:** model check of
  safety over bounded pools.
- **T-LCK-02 File strategy.** Canonical order, wound-wait, timeouts, optimistic
  versions. **Refs:** LCK-02, LCK-05. **Done:** simulation shows no deadlock across
  10,000 interleavings.
- **T-LCK-03 Owner election.** Deterministic owner per resource with fenced
  handoff. **Refs:** LCK-03, LCK-07, LCK-10. **Done:** partition test denies new leases.
- **T-LCK-04 Degraded mode.** Report when maxima cannot be declared.
  **Refs:** LCK-04, LCK-06. **Done:** the status shows the degraded reason.
- **T-SCH-01 MLFQ.** Classes, priority, aging, round-robin, fair share.
  **Refs:** SCH-01, SCH-02, SCH-07. **Done:** simulation test for starvation.
- **T-SCH-02 Admission.** Provider, model, and credential concurrency with token
  buckets. **Refs:** SCH-02, SCH-04, SCH-13. **Done:** a 429 with `Retry-After` adjusts the
  bucket.
- **T-SCH-03 Budgets.** Prediction, reservation, reconciliation, and refusal.
  **Refs:** SCH-03, SCH-09, MDL-08. **Done:** over-budget work defers with a reason.
- **T-SCH-04 Backoff and circuit.** Jitter, breaker per provider, retry cap.
  **Refs:** SCH-04, SCH-05. **Done:** one provider outage does not stall another.
- **T-SCH-05 Usage windows.** Remaining capacity and reset time; schedule a
  resume. **Refs:** SCH-05, SCH-14, AR-06, USG-07. **Done:** simulated window resumes on reset.
- **T-TOOL-01 Registry.** Metadata, deferral, and schema generation.
  **Refs:** TOOL-01, TOOL-06. **Done:** registry lint passes over every loaded tool;
  metadata, deferral, and schema generation are covered.
- **T-TOOL-02 Search.** BM25 over names, descriptions, arguments, tags, examples.
  **Refs:** TOOL-03. **Done:** relevance suite with a fixed corpus.
- **T-TOOL-03 Context activation.** File, directory, git, language, keyword, and
  recent-use rules. **Refs:** TOOL-03, TOOL-04, TOOL-05. **Done:** advisory-only test.
- **T-TOOL-04 Cache-safe injection.** Append after the stable prefix.
  **Refs:** TOOL-04, TOOL-07, TOOL-08. **Done:** prompt prefix hash is unchanged when tools
  load.
- **T-TOOL-05 Policy filtering and hygiene.** Hide denied tools; flag duplicates.
  **Refs:** TOOL-05, TOOL-09, TOOL-11. **Done:** a denied tool never appears in results.
- **T-KRN-01 Jupyter client.** Messaging, HMAC, and channel handling.
  **Refs:** KRN-01, KRN-10. **Done:** round-trip execute against a real `ipykernel`.
- **T-KRN-02 Host requests.** Typed effects, policy gate, and no ambient
  authority. **Refs:** KRN-02, KRN-05, KRN-09, TOOL-12. **Done:** a Python file write is denied in
  plan mode.
  **Complete when:** `KernelHost::shell` returns the command's real exit status and output and `delete_file` removes the file, every host request is permit-gated, and `cargo test -p zero-kernel --test host_gate` proves a denied request runs no effect and an allowed one does.
- **T-KRN-03 Restart and rehydrate.** Log-driven rebuild and lost-work report.
  **Refs:** KRN-03, KRN-06. **Done:** kill kernel mid-cell, resume, report the loss.
- **T-KRN-04 Limits and interruption.** Memory, CPU, output, duration, and
  partial-output interruption. **Refs:** KRN-04, KRN-07, KRN-11, KRN-12. **Done:** a fork
  bomb and an output flood are contained.
- **T-KRN-05 Preload and persistence.** Web tools, `tool_search`, `trash`, and
  adapters preloaded; state survives. **Refs:** KRN-05, KRN-02, KRN-03, KRN-04.
  **Done:** `%%bash` does not leak state; `%cd` persists.
  **Complete when:** The preloaded `zero.web_search`, `zero.tool_search`, and `zero.trash` perform real host requests instead of raising `PermissionError`, `%cd` and Python state persist across cells, and `cargo test -p zero-kernel --test ipykernel` exercises one preloaded call end to end.
- **T-AUT-01 Goals.** Objective, accounting, pause, clear. **Refs:** AUT-01.
  **Done:** a goal survives compaction and resume.
- **T-AUT-02 Heartbeats.** User and agent heartbeats with control operations.
  **Refs:** AUT-02. **Done:** pause and resume test.
- **T-AUT-03 Schedules.** One-off and cron with claimed ticks and coalescing.
  **Refs:** AUT-03. **Done:** missed ticks coalesce once.
- **T-AUT-04 Autonomy limits and cancellation.** Token, time, and step limits;
  cancel cascades. **Refs:** AUT-04, AUT-05, AUT-08, AUT-07, AUT-09. **Done:** a runaway run stops
  at the limit and reports.

- **T-TSK-07 Plan seeding.** An approved plan seeds tasks and the progress view. **Refs:** TSK-07, TSK-13, TSK-01. **Done:** approving a plan creates its tasks exactly once.
- **T-SCH-06 Durable queues.** Persist queues, resume after restart, and never duplicate an in-flight call. **Refs:** SCH-06, SCH-08, SCH-11. **Done:** kill and restart mid-queue yields one dispatch per call.
- **T-TOOL-06 Tool telemetry.** Record surfaced, chosen, rejected, and failed tools. **Refs:** TOOL-06, TOOL-10, TOOL-12. **Done:** a rotation report exists; kernel and protocol routes log identically.
- **T-TOOL-07 Core set.** Load `ipython`, `tool_search`, `trash`, `web_search`, and
  `web_fetch` every turn and defer the rest. **Refs:** TOOL-02.
  **Complete when:** `tool_registry_with_core()` returns `ipython`, `tool_search`, `trash`, `web_search`, and `web_fetch`, each callable through `call_with_permit` in one real `AgentLoop` turn, and a test fails if any of the five is removed.

## M4 closure

M4 is in progress; the file manager, edit tool, task store, and todo groups are
closed. The full list and remaining tasks stay below. Evidence:
`docs/m4-evidence.md`; hosted runs
[45538950771](https://github.com/Ruthvik-Anne/zero/actions/runs/45538950771) (FS/EDT)
and [45541018098](https://github.com/Ruthvik-Anne/zero/actions/runs/45541018098)
(tasks/todos), [45544273274](https://github.com/Ruthvik-Anne/zero/actions/runs/45544273274)
(locks/pools), [45545824128](https://github.com/Ruthvik-Anne/zero/actions/runs/45545824128)
(scheduler), and [45546934655](https://github.com/Ruthvik-Anne/zero/actions/runs/45546934655)
(tools), and [45549561333](https://github.com/Ruthvik-Anne/zero/actions/runs/45549561333)
(kernel), and [45550911645](https://github.com/Ruthvik-Anne/zero/actions/runs/45550911645)
(autonomy) are green on all eight jobs. M4 is closed except for the core tool set
and the kernel host/preload (T-TOOL-07, T-KRN-02, T-KRN-05): the audit found those
substituted or stubbed, so they stay open. See `docs/failure-modes-audit.md`.

- [X] **T-FS-01..T-FS-08** — `cargo test -p zero-fs`: handles/stale, atomic matrix, identity, watcher, leases, batch rollback/recovery, overlay merge.
- [X] **T-EDT-01..T-EDT-06** — `cargo test -p zero-fs`: all ops, fail-closed anchors, bounded receipts, 50-file undo, 1 GB O(edits) range edits, no-delete refusal.
- [X] **T-TSK-01..T-TSK-07** — `cargo test -p zero-tasks`: DAG/cycles, CAS journal replay, claims/fencing, limits/fairness, user queue, plan seeding.
- [X] **T-TODO-01..T-TODO-04** — `cargo test -p zero-tasks`: merged scopes, versioned agent tool with confirmation, keyboard-only capture, explicit links, review.
- [X] **T-LCK-01..T-LCK-04** — `cargo test -p zero-sched -p zero-fs`: Banker safety/atomic/aging/preemption, canonical + wound-wait + timeouts, 10,000 no-deadlock interleavings, election/partition/fenced handoff, degraded ordered fallback.
- [X] **T-SCH-01..T-SCH-06** — `cargo test -p zero-sched`: MLFQ aging/fair share, admission with Retry-After, budgets, backoff/breakers, usage windows, and the kill/restart queue test.
- [X] **T-TOOL-01, T-TOOL-03..T-TOOL-06** — `cargo test -p zero-agent`: metadata/schema/deferral, BM25, advisory activation, cache-safe prefix hash, policy filtering/hygiene, telemetry rotation.
- [X] **T-TOOL-02** — `bm25_ranks_the_relevant_tool_first` over the fixed `corpus()` fixture; search indexes names, tags, descriptions, examples, and arguments (`crates/zero-agent/src/tools.rs:103`).
- [X] **T-TOOL-07** — Closed 2026-12-01 (failure-modes audit P0-1). `tool_registry_with_core()` now registers the five real tools: `ipython` (a persistent Jupyter kernel through `zero-kernel`, action class ShellMutating), `tool_search` (the shared BM25 over a snapshot of the composed registry), `trash` (the OS trash service, EDT-06), `web_search` (real engine fan-out + RRF fusion through `zero-web`; with no engines configured it answers honestly instead of pretending), and `web_fetch` (egress-guarded, address-pinned, bounded, reader-extracted). `registry_with(engines, policy, protected, kernel_workdir)` is the composition root for the factory and tests. Evidence: `cargo test -p zero-agent --test core_tools` — one AgentLoop run dispatches all five through `call_with_permit`, each with its real effect: the kernel executes the cell, BM25 finds the trash tool, the file really lands in the OS trash, both stub engines fuse (RRF), and the loopback fetch fixture's HTML extracts to Markdown; the registry assertion fails if any of the five is removed.
- [X] **T-KRN-01, T-KRN-03, T-KRN-04** — `cargo test -p zero-kernel`: real ipykernel round-trip, HMAC, kill/rehydrate, output cap and process guard.
- [X] **T-KRN-02** — Closed 2026-12-01. `KernelHost::shell` runs the command for real through the deletion guard (DEL-01..03, an allow cannot bypass the destructive corpus) under the resource governor with bounded output and a 30 s kill, and returns the true exit status/output (`ShellOutcome`); `delete_file` routes to the OS trash (EDT-06) after the permit. Evidence: `cargo test -p zero-kernel --test host_gate` — 6/6 green including `an_allowed_shell_returns_the_real_exit_status_and_output` (exit 3 surfaces as 3), `an_allowed_delete_moves_the_file_to_trash`, `a_destructive_command_is_blocked_even_after_a_policy_allow`, and the plan-mode denials; clippy `-D warnings` green; arch edge `zero-kernel -> zero-fs` declared in the layer table.
- [X] **T-KRN-05** — Closed 2026-12-01. The preloaded `zero.web_search` / `zero.tool_search` / `zero.trash` perform REAL host requests through a loopback bridge (`zero-kernel/src/bridge.rs`): every bridged call is a typed `HostRequest` (`Search` → NetworkRead, `ToolSearch` → Read, `trash` → the gated File-Delete) evaluated by the live policy engine — the bridge adds no ambient authority; the search backends are injected via `HostServices` (the composition root wires the real ones, keeping the layering). Evidence: `cargo test -p zero-kernel --test ipykernel` — 9/9 green against a real ipykernel, including tool_search and web_search end to end, a real trash effect, a plan-mode denial that keeps the file, and the `zero` namespace + bridge surviving a kernel restart (restart now re-runs the preload). The bridge's accepted sockets are reset to blocking mode on Windows (the listener's non-blocking mode is inherited — the same trap B-15 recorded).
- [X] **T-AUT-01..T-AUT-04** — `cargo test -p zero-agent autonomy::`: goal survives compaction, heartbeats pause/resume, cron ticks coalesce with exclusive claims, limits stop a runaway run, cancellation cascades.

## M5 — Projects, credentials, and secrets

- **T-PRJ-01 Identity.** Key generation, `projectId`, and binding registry.
  **Refs:** PRJ-01. **Done:** moving the folder keeps the identity.
- **T-PRJ-02 Creation and root detection.** Auto-create, name, `.gitignore`
  edit, and nearest-root rules. **Refs:** PRJ-02, PRJ-03. **Done:** subdirectory
  start attaches to the parent project.
- **T-PRJ-03 Move and copy detection.** Silent rebind, copy prompt, new key,
  `copiedFrom`, and non-interactive default. **Refs:** PRJ-03, PRJ-04, PRJ-05, PRJ-08.
  **Done:** copy detection leaves the original untouched and asks once.
- **T-PRJ-04 Replaced key and recovery.** Adopt or restore prompt plus recovery
  actions. **Refs:** PRJ-04, PRJ-06, PRJ-07, PRJ-12. **Done:** `/link` is user-only and
  never offered in the copy prompt.
- **T-PRJ-05 Layout and migration.** Documented `.zero/` layout and legacy
  migration. **Refs:** PRJ-05, PRJ-09, PRJ-10. **Done:** `.pi` and keyless layouts migrate
  once with a log.
- **T-PRJ-06 Mesh identity.** Replicate keys so one key is one project.
  **Refs:** PRJ-06, PRJ-11. **Done:** two devices resolve the same project at different
  paths after M8.
- **T-CRT-01 Keychain store.** Windows, macOS, and libsecret backends.
  **Refs:** CRT-01, CRT-07. **Done:** integration test per platform.
- **T-CRT-02 Encrypted fallback.** AES 256-bit GCM with a wrapped key and Argon2id
  option. **Refs:** CRT-02, CRT-03. **Done:** no plaintext file in a forced
  no-keychain run.
- **T-CRT-03 Accounts.** Named accounts, switch, rename, sign-out.
  **Refs:** CRT-03, CRT-05. **Done:** two accounts per provider with independent tokens.
- **T-CRT-04 Scrubbed children and refresh lock.** No secrets in child env; one
  refresher. **Refs:** CRT-04, CRT-10, CRT-11. **Done:** a child `env` dump has no
  credential; concurrent refresh consumes one token.
- **T-CRT-05 Import and redaction.** Explicit plaintext import and a redaction
  test suite. **Refs:** CRT-05, CRT-06, CRT-08, CRT-12. **Done:** the old file is trashed; logs
  are clean.
- **T-CRT-06 Unattended unlock.** TPM, DPAPI machine scope, `systemd-creds`, or
  per-session entry. **Refs:** CRT-06, CRT-09. **Done:** daemon starts unattended on a
  machine-bound key.
  **Complete when:** DPAPI machine scope on Windows, TPM/systemd-creds on Linux, and Keychain on macOS each start the daemon unattended in CI or a VM, a key blob copied from another machine is refused, and the per-platform result is recorded in `docs/m5-evidence.md`.
- **T-SEC-01 Vault format.** AEAD with AAD binding tag, scope, and project;
  index without values. **Refs:** SEC-01, SEC-04. **Done:** tampering with AAD fails to
  decrypt.
- **T-SEC-02 Tags and bindings.** Tag, scope precedence, bindings, expiry, and
  drift detection. **Refs:** SEC-01, SEC-02, SEC-17, SEC-18. **Done:** binding
  mismatch case.
- **T-SEC-03 Placeholder parser.** `{{secret:TAG}}` and `Secret("TAG")` handles
  with redaction-set tracking. **Refs:** SEC-03, SEC-01, SEC-08. **Done:** stringifying a
  handle outside transport fails.
- **T-SEC-04 Transport substitution.** Header, query, stdin, env slot, SDK slot;
  after policy and regulator. **Refs:** SEC-04, SEC-05, SEC-06, SEC-15. **Done:** a value
  never enters chat, receipts, files, logs, or the kernel.
- **T-SEC-05 Prompt model and UI.** One host-side request model rendered on every
  surface, with masked entry. **Refs:** SEC-05, SEC-03. **Done:** the TUI modal works; the
  agent cannot draw it.
  **Complete when:** One host-side prompt request renders with masked entry on TUI, desktop, web, and Android from the same payload, and a test proves an agent-originated draw or dismissal is refused and audited.
- **T-SEC-06 Audit and modes.** Request, approval, substitution, rotation,
  revocation; action class behavior. **Refs:** SEC-06, SEC-09, SEC-15. **Done:** audit
  rows contain tags, never values.
- **T-SEC-07 `.env` rules.** Git-ignored `.env`, tracked `.env.example`, and a
  pre-commit guard. **Refs:** SEC-07, SEC-12. **Done:** committing a real value is
  blocked.
- **T-SEC-08 Scan and rotate.** File and git-history scan with rotation offer.
  **Refs:** SEC-08, SEC-10, SEC-14. **Done:** a planted key is found in history.
- **T-SEC-09 Leakage suite.** Tests across transcript, kernel, config, logs,
  teleport bundle, and crash reports. **Refs:** SEC-09, SEC-16, TST-08, TRU-08. **Done:** all
  sinks clean in CI.
- **T-SEC-10 Headless queue path.** Secret requests queue and independent work
  continues. **Refs:** SEC-10, SEC-13. **Done:** headless fixture.
- **T-SEC-11 Sign-in flows.** OpenCode Console OAuth and ChatGPT documented flow,
  with the terms gate. **Refs:** SEC-11, PRV-09, PRV-10, CRT-05. **Done:** tokens land in
  the store; an undocumented flow is disabled with the reason.
  **Complete when:** A real device-flow login against the live Console stores tokens in the vault, refresh and logout work, and an undocumented flow is refused with a typed reason naming the documented alternative - recorded in `docs/m5-evidence.md`.

## M5 closure

Every M5 task group is done: projects (T-PRJ-01..06), credentials
(T-CRT-01..06), and secrets (T-SEC-01..11). Evidence: `docs/m5-evidence.md`;
hosted runs
[45552439438](https://github.com/Ruthvik-Anne/zero/actions/runs/45552439438)
(projects), [45553755580](https://github.com/Ruthvik-Anne/zero/actions/runs/45553755580)
(credentials), [45555110780](https://github.com/Ruthvik-Anne/zero/actions/runs/45555110780)
(secrets), and [45559701189](https://github.com/Ruthvik-Anne/zero/actions/runs/45559701189)
(native keychain on Windows and Linux, 10/10 jobs), and [45563857571](https://github.com/Ruthvik-Anne/zero/actions/runs/45563857571) (M5 closure and the first M6 slices, 10/10 jobs) are green.

- [X] **T-PRJ-01..T-PRJ-06** — `cargo test -p zero-agent project::`: key/identity, creation/gitignore, moves/copies, replaced key, layout migration, mesh bindings.
- [X] **T-CRT-01** — `cargo test -p zero-secrets keychain::`: native round trip through Windows Credential Manager and Linux Secret Service, with `ZERO_REQUIRE_KEYCHAIN=1` in the dedicated `keychain` CI jobs; encrypted fallback when the OS store is absent.
- [X] **T-CRT-02..06** — `cargo test -p zero-secrets`: encrypted fallback, accounts, scrubbed env/refresh lock, import/trash, machine-bound unattended unlock.
- [X] **T-SEC-01..04, 06..10** — `cargo test -p zero-secrets vault::` and `flows::`: vault AAD/tamper, scopes/bindings/expiry, placeholders/transport, audit, `.env`, file+history scan with rotation offer, leakage sinks, headless queue.
- [-] **T-SEC-05** — `secret_prompts_are_host_issued_and_masked`: host-issued masked model; `the_secret_prompt_renders_on_every_surface_and_only_the_host_can_open_it` plus `the_secret_modal_is_masked_and_host_only`: TUI modal and desktop/web/Android controller payload, forged prompts refused.
- [ ] **T-SEC-11** — `the_opencode_device_flow_resolves_the_url_and_polls`, `chatgpt_callback_is_validated_and_the_code_is_exchanged`, `a_forged_callback_state_is_refused`: OpenCode Console device flow and ChatGPT loopback PKCE; `a_flow_cannot_start_when_its_terms_do_not_allow_it`: terms gate before any request; tokens in the encrypted store.

## M6 — Web, MCP, doctor, monitors, security review

- **T-WEB-01 Search engines and fusion.** Parallel adapters, RRF, dedupe.
  **Refs:** WEB-01, WEB-02. **Done:** relevance fixture with three engines.
- **T-WEB-02 Filters and provenance.** Freshness, domains, categories, substrings,
  result age. **Refs:** WEB-02, WEB-03, WEB-04. **Done:** filter matrix test.
- **T-WEB-03 Cache and resilience.** FTS5 cache with TTLs, backoff, breaker,
  bench-on-CAPTCHA. **Refs:** WEB-03, WEB-05, WEB-06. **Done:** a benched engine does not
  fail the search.
- **T-WEB-04 Fetch reader.** Reader-mode extraction and document formats.
  **Refs:** WEB-04, WEB-08, WEB-10. **Done:** fixture corpus per format.
- **T-WEB-05 Headless browser.** Local fallback with checksummed install and
  profile isolation. **Refs:** WEB-05, WEB-09. **Done:** a JS-only page renders.
- **T-WEB-06 Crawl.** Frontier, robots, sitemaps, limits, retries, resumable
  jobs. **Refs:** WEB-06, WEB-11, WEB-12. **Done:** kill and resume preserves progress.
- **T-WEB-07 Map and extract.** URL discovery and schema-driven extraction.
  **Refs:** WEB-07, WEB-13, WEB-14. **Done:** extraction validates against a schema.
- **T-WEB-08 Browser automation.** DevTools protocol actions. **Refs:** WEB-08, WEB-15.
  **Done:** scripted click, type, wait, screenshot flow.
- **T-WEB-09 SSRF and egress.** Address pinning, redirect checks, scheme refusal,
  secret checks, per-mode network policy. **Refs:** WEB-09, WEB-16, WEB-17. **Done:**
  metadata and loopback fixtures blocked.
- **T-WEB-10 Archive safety.** Zip-slip, symlink escape, and bomb limits.
  **Refs:** WEB-10, WEB-18. **Done:** fuzz corpus.
- **T-WEB-11 Budgets and untrusted labels.** Per-page cost and data labeling.
  **Refs:** WEB-11, WEB-19, WEB-21. **Done:** a crawl budget stops before the limit.
- **T-MCP-01 Core client.** Stateless calls, headers, `resultType`, caching,
  schema bounds. **Refs:** MCP-01..MCP-05. **Done:** fixtures for both revisions.
- **T-MCP-02 Transports.** stdio and Streamable HTTP, legacy shim off by default.
  **Refs:** MCP-02, MCP-06, MCP-17. **Done:** stdio launches scrubbed.
  **Complete when:** A stdio client and a Streamable HTTP client each complete `tools/list` and `tools/call` against a reference server in `cargo test -p zero-mcp`, and the legacy shim is refused unless explicitly enabled.
- **T-MCP-03 MRTR and elicitation.** `input_required` retry and URL-mode
  sensitivity. **Refs:** MCP-03, MCP-07, MCP-08. **Done:** form-mode credential refusal.
- **T-MCP-04 Tasks.** Poll, update, cancel, TTL, bearer-secret handling.
  **Refs:** MCP-04, MCP-09. **Done:** task lifecycle fixture.
- **T-MCP-05 Events.** Poll, push, webhook, cursors, signatures, TTL.
  **Refs:** MCP-10. **Done:** replay and signature tests.
- **T-MCP-06 Apps and extensions.** `ui://` sandbox, CSP, navigation block,
  unknown-extension tolerance. **Refs:** MCP-06, MCP-11, MCP-12. **Done:** a hostile app
  cannot navigate the host.
- **T-MCP-07 Auth.** OAuth 2.1, PKCE, resource indicators, issuer checks, CIMD.
  **Refs:** MCP-07, MCP-13. **Done:** token theft fixture fails.
- **T-MCP-08 Security.** Schema pinning, destructive-tool defaults, size caps,
  timeouts, SSRF, replay. **Refs:** MCP-08, MCP-14. **Done:** a changed schema warns and
  asks.
- **T-MCP-09 Resources and prompts.** `@` references, slash commands,
  completions. **Refs:** MCP-09, MCP-16. **Done:** a server resource resolves after
  restart.
- **T-MCP-10 Server mode.** Expose tools, sessions, and events behind a flag.
  **Refs:** MCP-10, MCP-15. **Done:** an editor drives a session over MCP.
- **T-MCP-11 Conformance.** Fixtures for `2025-11-25` and `2026-07-28`.
  **Refs:** MCP-11, MCP-19. **Done:** suite runs in CI.
- **T-MCP-12 Code mode.** Typed stub generation (TypeScript and Python),
  single-tool and search/execute shapes, executor bridge with per-call policy,
  name sanitization. **Refs:** MCP-20. **Done:** generated stubs and a bridged
  multi-call program return only the final result.
- **T-MCP-13 Schemas.** Validate JSON Schema 2020-12 input and output with `$ref`
  resolution and bounds on composition. **Refs:** MCP-05.
  **Complete when:** `cargo test -p zero-mcp schema` rejects invalid input and output against a 2020-12 schema using `$ref` and `allOf`/`anyOf`/`oneOf`, accepts a valid instance, and fails if validation is removed.
- **T-DOC-01 Doctor binary.** Independent executable with a plugin-free core.
  **Refs:** DOC-01, DOC-09. **Done:** runs with the daemon dead.
- **T-DOC-02 Checks.** Versions, config, keys, workers, kernel, auth, network,
  mesh, ports, disk, locks, journals, MCP. **Refs:** DOC-02, DOC-03. **Done:** each check
  has a fixture.
- **T-DOC-03 Playbooks.** One per failure code. **Refs:** DOC-03, DOC-04, DOC-11.
  **Done:** fault injection per code.
- **T-DOC-04 Repair.** Dry-run, snapshot, reversible apply, rollback, policy
  bound. **Refs:** DOC-04, DOC-05, DOC-06, DOC-10. **Done:** a failed repair rolls back.
- **T-DOC-05 Forensics.** Timeline and redacted offline bundle. **Refs:** DOC-05, DOC-07, OBS-07. **Done:** bundle contains no secret.
- **T-MON-02 Monitor engine.** Line streaming, coalescing, stderr to logs.
  **Refs:** MON-02, MON-06, MON-13, MON-11, MON-14. **Done:** burst test.
- **T-MON-03 Declarative monitors.** Plugin definitions and skill-triggered
  start. **Refs:** MON-03, MON-07..MON-10. **Done:** a plugin monitor starts on skill
  invoke.
- **T-SR-01 Checklist.** Trust-boundary summary and ledger seeding.
  **Refs:** SR-01, SR-02, SR-03. **Done:** a fixture repo produces a valid ledger.
- **T-SR-02 Ledger schema.** Canonical refs, states, history, and validators.
  **Refs:** SR-02, SR-03, SR-06, SR-13. **Done:** validator rejects duplicates and bad refs.
- **T-SR-03 Hunting waves.** Per-unit agents, result schema, critic pass.
  **Refs:** SR-03, SR-04. **Done:** a planted bug is found by its unit.
- **T-SR-04 Validation.** Independent verifiers, fingerprint stability, rejection
  path. **Refs:** SR-04, SR-05, SR-07. **Done:** a false positive is rejected.
- **T-SR-05 Sandbox execution.** No network, allowlisted env, read-only target,
  scratch-only writes, resource caps, promotion rules. **Refs:** SR-05, SR-09, SR-10, TRU-07.
  **Done:** an escape attempt is blocked and reported.
  **Complete when:** A review run executes in an OS-confined sandbox with no network, a read-only target, and scratch-only writes on Windows and Linux, a fixture that writes the target or opens a socket is blocked by the OS, and the block is recorded in `docs/m6-evidence.md`.
- **T-SR-06 Reports.** Derived from records only, with coverage and budget gaps.
  **Refs:** SR-06, SR-14. **Done:** prose and JSON agree in a fixture.
- **T-SR-07 Fixture suite.** Vulnerable, clean, and partial-coverage repos.
  **Refs:** SR-07, SR-11, SR-12. **Done:** three golden runs.
- **T-SR-08 Zero integration.** Units as tasks, output under `.zero/audits/run-N`,
  offline. **Refs:** SR-08, SR-15, SR-16. **Done:** run appears on the task panel.

- **T-DOC-06 Doctor agent API.** `diagnose`, `plan`, and `apply` tools with a required unresolved-failure report. **Refs:** DOC-06, DOC-08. **Done:** an agent cannot finish a turn hiding an unresolved failure.
- **T-MON-04 Monitor restart policy.** Restart after teleport or resume only with confirmation. **Refs:** MON-04, MON-12, MON-11. **Done:** a monitor does not silently restart.

## M6 closure

M6 is closed: every web, MCP, doctor, monitor, and security-review task is
implemented and verified. Evidence: `docs/m6-evidence.md`; hosted runs [45563857571](https://github.com/Ruthvik-Anne/zero/actions/runs/45563857571), [45565878012](https://github.com/Ruthvik-Anne/zero/actions/runs/45565878012), [45570302744](https://github.com/Ruthvik-Anne/zero/actions/runs/45570302744), [45575132889](https://github.com/Ruthvik-Anne/zero/actions/runs/45575132889), and [45587668887](https://github.com/Ruthvik-Anne/zero/actions/runs/45587668887) are green on all ten jobs.

- [X] **T-WEB-01** — `cargo test -p zero-web`: parallel adapters, RRF k=60, URL/title dedupe, per-engine failure isolation, health skip.
- [X] **T-WEB-02** — `cargo test -p zero-web`: 19-case filter matrix (freshness, domains, categories, substrings), fail-closed dates, provenance with source.
- [X] **T-WEB-03** — `cargo test -p zero-web`: SQLite FTS5 cache with per-category TTL and cache age, rate limit/backoff/breaker, reserve engine, CAPTCHA benching.
- [X] **T-WEB-09** — `cargo test -p zero-web`: egress guard blocks metadata/loopback/private/link-local/ULA, refuses bad schemes and userinfo, pins every resolved address, re-checks redirects, and scans for secrets.
- [X] **T-WEB-11** — `cargo test -p zero-web`: budget admission before spend (pages/bytes/cost/requests), overflow-safe, and untrusted-content envelope with breakout escaping and truncation.
- [X] **T-WEB-10** — `cargo test -p zero-web`: ZIP inspection/extraction rejects zip-slip, absolute/drive/UNC paths, symlinks, encrypted entries, count/size/ratio/depth bombs; mutated-header corpus stays typed.
- [X] **T-WEB-06** — `cargo test -p zero-web`: persistent BFS crawl with robots/sitemaps, path/byte/page limits, retries, robots-blocked separation, and kill-and-resume without refetching.
- [X] **T-WEB-07** — `cargo test -p zero-web`: URL map from sitemaps/links with canonical dedupe and limits; JSON/HTML extraction validates against the schema subset and re-validates the result.
- [X] **T-WEB-04** — `cargo test -p zero-web`: reader-mode HTML to Markdown plus DOCX/XLSX/PPTX/EPUB/PDF/CSV/JSON fixture corpus, zip-bomb and encrypted-PDF refusal, caps.
- [X] **T-WEB-08** — `cargo test -p zero-web`: CDP session drives navigate/click/type/wait/evaluate/screenshot/download with egress, duration, size, and path confinement.
- [X] **T-WEB-05** — `cargo test -p zero-web`: system-browser discovery, checksummed install, per-session profiles, headless `--dump-dom` with timeout/caps; real Chrome rendered a JS-only page.
- [X] **T-DOC-01** — `cargo test -p zero-doctor`: plugin-free core and binary run with the daemon dead; JSON and version paths.
- [X] **T-DOC-02** — `cargo test -p zero-doctor`: 13 named checks over an injectable context, pass/fail fixture per check, redaction-safe details, no daemon or network access.
- [X] **T-DOC-03** — `cargo test -p zero-doctor`: 75 playbooks (one per stable code), exhaustive triage/fault-injection tests, destructive-action guard.
- [X] **T-DOC-04** — `cargo test -p zero-doctor`: plan/policy, dry-run preview, snapshot + reversible apply, rollback on injected failure, idempotent repeat.
- [X] **T-DOC-05** — `cargo test -p zero-doctor`: timeline from JSONL/tab artifacts; offline bundle excludes vault/keys/credentials and scans clean for injected secrets.
- [X] **T-DOC-06** — `cargo test -p zero-doctor`: `diagnose`/`plan`/`apply` tools plus turn gate; hidden failing checks return `zero.pol.ask`, fabricated or mismatched reports are refused.
- [X] **T-SR-01** — `cargo test -p zero-review`: guidance/audit gate, trust-boundary seeding, one unit per surface/boundary/subsystem/class, ledger validation.
- [X] **T-SR-02** — `cargo test -p zero-review`: canonical refs, strict transition/history rules, quick/standard/deep profiles with partial labeling, findings/ledger JSON validators.
- [X] **T-SR-03** — `cargo test -p zero-review`: hunting waves with evidence bar, independent critic, planted-bug confirmation, and ledger transitions.
- [X] **T-SR-04** — `cargo test -p zero-review`: verifier quorum, evidence re-read and false-positive rejection, fingerprint invalidation, severity caps.
- [X] **T-SR-07** — `cargo test -p zero-review`: vulnerable/clean/partial golden runs; partial coverage and blocked units reported; fingerprint edit defers a carried confirmation.
- [-] **T-SR-05** — `cargo test -p zero-review`: sandbox availability gate refuses unconfined runs, policy blocks env/network/path escapes, scratch/promotion checks.
- [X] **T-SR-06** — `cargo test -p zero-review`: REPORT/FINDINGS-DETAIL/NEEDS-VALIDATION derived only from records; consistency check proves prose and JSON agree.
- [X] **T-MCP-01** — `cargo test -p zero-mcp`: stateless JSON-RPC client, both revisions, `resultType`, TTL cache + invalidation, schema bounds; 14 integration tests over two fixtures.
- [-] **T-MCP-02** — `cargo test -p zero-mcp`: stdio with a scrubbed child environment and timeouts, loopback JSON/SSE HTTP with session id, legacy shim refused by default.
- [X] **T-MCP-03** — `cargo test -p zero-mcp`: one MRTR retry with `inputResponses`/`requestState`, form-mode credential refusal, URL mode returned for host approval.
- [X] **T-MCP-04** — `cargo test -p zero-mcp`: task lifecycle via `tasks/get|update|cancel`, `resultType: task` wired to `ToolCallOutcome`, TTL/poll budgets, bearer task IDs redacted everywhere.
- [X] **T-MCP-05** — `cargo test -p zero-mcp`: cursor polling with resync-required, TTL renewal, HMAC-SHA256 webhook verification, replay window and dedupe.
- [X] **T-MCP-13** — Closed 2026-12-01 (failure-modes audit P0-5). `zero-mcp/src/schema.rs` gains `validate_instance`: full JSON Schema 2020-12 instance validation through the maintained `jsonschema` crate — `$ref`, `allOf`/`anyOf`/`oneOf`, and the rest of the specification — behind Zero's own size/depth/node bounds, so a hostile schema is refused before the validator is built. The `tools/call` client path now validates its arguments against the tool's **cached** `inputSchema` before the call leaves the client (a changed schema between catalogue reads is caught by the existing schema-pin/ask layer). Evidence: `cargo test -p zero-mcp schema` — 13/13 green, covering a valid instance passing `$ref`+`allOf`+`anyOf`, a `$ref`-target violation, an `allOf` required-field refusal, an every-branch `anyOf` failure, `oneOf` exclusivity, a hostile (over-deep) schema refused before the validator, and a non-JSON-Schema meta-refusal.
- [X] **T-MCP-06** — `cargo test -p zero-mcp`: `ui://` sandbox (allow-scripts only), strict CSP with escaped srcdoc, navigation/popup/form/download blocks, unknown-extension tolerance.
- [X] **T-MCP-07** — `cargo test -p zero-mcp`: OAuth 2.1 + PKCE S256 + resource indicators + issuer equality + CIMD; token theft across servers fails; token values never printed.
- [X] **T-MCP-08** — `cargo test -p zero-mcp`: schema pinning asks on change, destructive defaults matrix, response/timeout caps, resource SSRF refusal, replay guard.
- [X] **T-MCP-09** — `cargo test -p zero-mcp`: `@` resource refs resolve after restart from a persisted store, slash prompts bind arguments, local completions are sorted/capped.
- [X] **T-MCP-10** — `cargo test -p zero-mcp`: server disabled by default; enabling exposes tools/sessions/events; editor flow lists, prompts, and streams an event; destructive prompt annotated.
- [X] **T-MCP-11** — `cargo test -p zero-mcp`: conformance fixtures for both revisions, typed rejection of bad ids/schema/revisions, suite runs in CI.
- [X] **T-MCP-12** — `cargo test -p zero-mcp`: TS/Python code API, single-tool and search/execute shapes, name sanitization, policy bridge returning only the final result.
- [X] **T-MON-02** — `cargo test -p zero-agent monitor`: line streaming, burst coalescing without loss, stderr logs only, env scrub, mute/stop, caps.
- [X] **T-MON-03** — `cargo test -p zero-agent monitor`: declarative manifest, policy allowlists/source checks, skill-triggered start, idempotent start and stop_all.
- [X] **T-MON-04** — `cargo test -p zero-agent monitor`: journal-based restart policy; resume/teleport skip by default and restart only with fresh per-monitor confirmation.
- [X] **T-SR-08** — `cargo test -p zero-agent audit`: validated run under `.zero/audits/run-N`, five canonical outputs, idempotent unit tasks visible on the panel, SR-16 profile refusal.
- **Hosted CI** — Run [45722626227](https://github.com/Ruthvik-Anne/zero/actions/runs/45722626227) on `1801d291`: all 13 jobs green.
## M7 — Halcyon, model pool, usage, auto-resume

- **T-HAL-01 Discovery and trust.** Nearest-file rule, symlink rejection, and
  untrusted-workspace inertness. **Refs:** HAL-01, HAL-02, HAL-12. **Done:** a
  hostile repo cannot enable the mode.
- **T-HAL-02 Signature verification.** Canonical bytes, pinned key, expiry,
  project binding. **Refs:** HAL-02, HAL-03, HAL-05. **Done:** a copied repo needs its own
  signed file.
- **T-HAL-03 Key tooling.** Keygen, sign, pin, rotate, revoke, verify.
  **Refs:** HAL-03, HAL-04. **Done:** the agent cannot sign or rotate.
- **T-HAL-04 Adapters.** Runtime detection and version negotiation for `tkb`,
  `joker`, `epb`. **Refs:** HAL-04, HAL-07, HAL-13. **Done:** a missing binary shows
  install guidance.
- **T-HAL-05 Behaviour rules.** Gap recording, gates only through `joker`,
  endpoints through `epb`, check and handover before finish. **Refs:** HAL-05, HAL-08, HAL-09. **Done:** a run without `tkb check` is refused.
- **T-HAL-06 Flags.** Four flags only, resolved without project override.
  **Refs:** HAL-06, HAL-10. **Done:** project config cannot enable a flag.
- **T-HAL-07 Todo sync.** Two-way, idempotent, offline queue, visible conflicts.
  **Refs:** HAL-07, HAL-11, TODO-09, TSK-12. **Done:** a conflict surfaces as an item.
- **T-MDL-01 Pool data.** Capability grades, costs, limits, availability.
  **Refs:** MDL-01. **Done:** seeded from the classification data with a source
  recorded.
- **T-MDL-02 Classifier.** Work classes and capability floors.
  **Refs:** MDL-02, MDL-03. **Done:** a security task never downgrades.
- **T-MDL-03 Router and escalation.** Cheapest above floor, evidence-based
  escalation, deprecation reroute. **Refs:** MDL-03, MDL-02, MDL-04, MDL-14, SCH-06, MDL-10, MDL-12. **Done:** a
  failure escalates with evidence attached.
- **T-MDL-04 Roles.** Planner, coder, reviewer, tester, researcher, vision.
  **Refs:** MDL-04, MDL-07. **Done:** a subagent uses its role default.
- **T-MDL-05 Translation.** Cross-provider transcript conversion with recorded
  drops. **Refs:** MDL-05, MDL-13. **Done:** escalation mid-task keeps tool IDs valid.
- **T-MDL-06 Decision records.** Model, version, parameters, reason, cost per
  turn. **Refs:** MDL-06, MDL-11. **Done:** audit reconstructs each turn.
- **T-MDL-07 Budgets and measured routing.** Prediction, reconciliation, and
  outcome-based routing with sample minimums. **Refs:** MDL-07, MDL-08, MDL-09.
  **Done:** routing changes only with evidence.
- **T-USG-01 Ledger.** Per-device append-only events and union sync.
  **Refs:** USG-01, USG-02, USG-08, AUT-06. **Done:** two devices merge without conflict.
- **T-USG-02 Budgets and dashboards.** Warn and stop modes on every surface.
  **Refs:** USG-02, USG-03, USG-04, USG-06. **Done:** a stop budget halts dispatch.
- **T-USG-03 Cost audit.** Spend analysis and bounded proposals.
  **Refs:** USG-03, USG-05, SI-10. **Done:** `--apply` is required to change anything.
- **T-AR-02 Resume policy.** Automatic, device-change prompt, bounded retries,
  budget refusal. **Refs:** AR-02, AR-05. **Done:** matrix test.
- **T-AR-03 Usage-window resume.** Pause, display, and resume on reset.
  **Refs:** AR-03, AR-06, AR-07, AR-08. **Done:** simulated reset resumes without
  replaying effects.

- **T-PRV-05 Console provider.** OpenCode Console with `oc_sk_` keys and Go usage. **Refs:** PRV-05, PRV-06, PRV-09. **Done:** a paid key routes a turn; an invalid key fails with the documented code.
  **Complete when:** A `zero-model` adapter routes a real turn with an `oc_sk_` Console key, an invalid key fails with the documented error code, and Go-format usage lands in the usage ledger - recorded in `docs/m7-evidence.md`.
- **T-PRV-06 Catalogue refresh.** Refresh with a recorded source and keep an offline copy. **Refs:** PRV-06, PRV-08, PRV-01. **Done:** offline start uses the cached catalogue.
  **Complete when:** A refresh run pulls the catalogue from a recorded source URL and stamps the source and time, and a second run with networking disabled starts from the cached copy - recorded in `docs/m7-evidence.md`.
- **T-MDL-08 Model data freshness.** Scheduled refresh with a source and a drift report. **Refs:** MDL-08, MDL-15, MDL-01. **Done:** a stale table warns instead of routing on it silently.

## M7 closure

M7 is closed: every Halcyon, model-pool, usage-budget, and auto-resume task is
implemented and verified. The two provider tasks below have no recorded evidence
and stay open. Evidence: `docs/m7-evidence.md`.

- [X] **T-HAL-01** — `cargo test -p zero-halcyon`: distance-based discovery, immediate child, same-distance conflicts disabled, symlink/junction refusal, trust inertness.
- [X] **T-USG-01** — `cargo test -p zero-sched usage_ledger`: append-only events, two-device union with no conflict, idempotent merge, attribution and totals.
- [X] **T-HAL-02** — `cargo test -p zero-halcyon`: Ed25519 over canonical bytes, pinned key id, expiry/skew, project binding; copied repo needs its own signed file.
- [X] **T-USG-02** — `cargo test -p zero-sched cost_budget`: inclusive warn/stop budgets with deterministic scope precedence; stop halts dispatch; surface snapshots agree; CSV/JSON export.
- [X] **T-HAL-03** — `cargo test -p zero-halcyon`: user-only keygen/sign/pin/rotate/revoke, Argon2id+AES-GCM sealed keys, revocation checked before pin; agent denied.
- [X] **T-USG-03** — `cargo test -p zero-sched cost_audit`: spend analysis, bounded evidence-backed proposals, dry-run default, apply-only-with-flag, rollback.
- [X] **T-HAL-04** — `cargo test -p zero-halcyon`: PATH/PATHEXT detection, version negotiation, missing/old adapter install guidance; no execution.
- [X] **T-AR-02** — `cargo test -p zero-agent resume`: 56-cell cause/state matrix, bounded backoff, device prompt, budget refusal, child resume on Auto only.
- [X] **T-MDL-02** — `cargo test -p zero-model classify`: nine work classes with capability floors; security/destructive refuse any downgrade; cheapest-above-floor selection.
- [X] **T-HAL-05** — `cargo test -p zero-halcyon`: gap/check/handover record; joker/epb-only routing; run without tkb check refused; finish idempotent.
- [X] **T-AR-03** — `cargo test -p zero-agent resume`: safe-boundary pause, wait/resume/refuse matrix, generation/sequence resume with no effect replay.
- [X] **T-HAL-06** — `cargo test -p zero-halcyon`: exactly four flags, boolean-only parsing, project can only disable; flags never bypass discovery/verification.
- [X] **T-MDL-04** — `cargo test -p zero-model roles`: six roles with seeded defaults, pin/upgrade/fallback precedence, floor enforcement; subagent uses role default.
- [X] **T-HAL-07** — `cargo test -p zero-halcyon`: two-way todo sync, idempotent push, offline queue, stale-version conflicts visible as items.
- [X] **T-MDL-03** — `cargo test -p zero-model router`: cheapest-above-floor routing, overrides/privacy/deprecation/budget, tier escalation with bounded evidence, never downgrade.
- [X] **T-MDL-06** — `cargo test -p zero-model decision`: append-only turn records with model/version/params/reason/cost; strict audit reconstruction with gaps; ledger mismatch.
- [X] **T-MDL-08** — `cargo test -p zero-model freshness`: fresh/stale/expired gate, stale routing warns (never silent), refresh drift report with source/time.
- [X] **T-MDL-07** — `cargo test -p zero-model measured`: sample minimums, evidence-threshold switches, deterministic exploration, reconciliation and budget gate.
- [X] **T-MDL-05** — `cargo test -p zero-model translation`: canonical transcript, OpenAI/Anthropic/Gemini mapping with recorded drops, tool ID preservation across escalation.
- [X] **T-MDL-01** — `cargo test -p zero-model pool`: seeded pool with dated source refs, validated limits/costs/grades, local and deprecated entries, to_pool conversion.
- **Hosted CI** — Run [45722626227](https://github.com/Ruthvik-Anne/zero/actions/runs/45722626227) on `1801d291`: all 13 jobs green.
- [ ] **T-PRV-05** — No `oc_sk_` Console adapter or Go-usage evidence exists in `zero-model` or `docs/m7-evidence.md`.
- [ ] **T-PRV-06** — No recorded-source refresh run or offline-cached start is recorded in `docs/m7-evidence.md`.
## M8 — Mesh, teleport, self-improvement

- **T-MESH-01 Identity.** Device key, approval flow, join tokens, rotation.
  **Refs:** MESH-01, MESH-08. **Done:** an unapproved device cannot join.
- **T-MESH-02 Signed state.** Versioned, signed membership with owner root.
  **Refs:** MESH-02, MESH-09, MESH-11, MESH-15. **Done:** a stolen device cannot evict others.
- **T-MESH-03 LAN discovery.** Authenticated mDNS with no service.
  **Refs:** MESH-03, MESH-14, MESH-12. **Done:** an unauthenticated peer is ignored.
- **T-MESH-04 Traversal.** Discovery, hole punching, TCP fallback.
  **Refs:** MESH-04, MESH-10. **Done:** NAT matrix passes; failure explains
  rendezvous.
- **T-MESH-05 Relay.** Ciphertext-only relay through approved nodes.
  **Refs:** MESH-05. **Done:** a relay cannot read payloads.
- **T-MESH-06 Join UX.** QR and short code. **Refs:** MESH-06, MESH-07. **Done:** join in
  under a minute on two devices.
  **Complete when:** Two devices pair by QR and by short code in under 60 seconds wall clock, and both timings plus the paired peer IDs are recorded in `docs/mesh.md`.
- **T-MESH-07 Transport spike.** Userspace TCP/IP versus datagram streams; record
  the decision. **Refs:** MESH-07, MESH-01. **Done:** a prototype moves a session stream
  over the overlay.
  **Complete when:** `docs/mesh.md` records the transport decision with measured latency and throughput on loopback and LAN, and a test moves a real session stream between two peers over the chosen transport.
- **T-MESH-08 Revocation and partition tests.** **Refs:** MESH-08, MESH-09,
  LCK-10. **Done:** partitioned minority cannot write; revocation propagates.
- **T-MESH-09 Presence and cost.** Online/offline only, battery and metered
  awareness. **Refs:** MESH-09, MESH-13, MESH-14. **Done:** sleeping host shows offline.
- **T-TEL-01 Snapshot.** Session, kernel, artifacts, goals, schedules, ledger,
  manifest. **Refs:** TEL-01, TEL-03, TODO-07. **Done:** snapshot restores on the same device.
- **T-TEL-02 Bundle.** Content-addressed chunks, dedupe, resumable, exclusions
  reported. **Refs:** TEL-02, TEL-04, TEL-05. **Done:** an interrupted bundle resumes.
- **T-TEL-03 Transfer and verify.** E2E encryption, hash verification, retention
  until verified. **Refs:** TEL-03, TEL-06, TEL-09. **Done:** a corrupted chunk fails
  verification.
- **T-TEL-04 Restore.** Files, modes, symlinks, transcript, kernel, schedules,
  children. **Refs:** TEL-04, TEL-07, TEL-08. **Done:** restore into a conflicting
  directory stages instead of overwriting.
- **T-TEL-05 Fence and resume.** Lease handoff with generation counters.
  **Refs:** TEL-05, TEL-10, TEL-11, FS-10. **Done:** source cannot write after fencing.
- **T-TEL-06 Portability.** Path remapping, kernel rebuild, and tool preflight.
  **Refs:** TEL-06, TEL-01, TEL-12, TEL-13, TEL-14. **Done:** Windows to Linux and no-git
  directory runs pass.
- **T-TEL-07 Vault ciphertext.** Vault travels and needs one unlock.
  **Refs:** TEL-07, SEC-11, TEL-05. **Done:** target prompts once and cannot decrypt
  silently.
- **T-TEL-08 Failure matrix.** Interrupted, unreachable source, forced takeover,
  return trip. **Refs:** TEL-08, TEL-10, TEL-13, TEL-14. **Done:** all four fixtures.
- **T-SI-01 Evaluation suite.** Versioned held-out tasks the candidate cannot
  read. **Refs:** SI-01, SI-05, SI-10. **Done:** the suite runs offline.
- **T-SI-02 Loop.** Execute, verify, capture, distil, evaluate, promote, re-enter.
  **Refs:** SI-02, SI-01, SR-17..SI-04, SI-08. **Done:** one accepted and one rejected change in
  a fixture.
- **T-SI-03 Promotion and rollback.** Immutable core, human gate, diffs,
  reversibility. **Refs:** SI-03, SI-06, SI-07, SI-09. **Done:** a candidate touching the
  evaluator is refused.

- **T-TSK-06 Mesh task replication.** One writer per task across devices with fenced leases. **Refs:** TSK-06, TSK-10, LCK-07. **Done:** two devices cannot run the same task.
- **T-SCH-07 Distributed limits.** Share one credential's limit through the owning node, with a conservative offline share. **Refs:** SCH-07, SCH-12, SCH-13. **Done:** two devices do not exceed the limit together.
  **Complete when:** A test with two devices sharing one credential proves the combined request rate never exceeds the limit while the owning node is reachable, and the offline fallback share is conservative - recorded in `docs/m8-evidence.md`.

## M8 closure

M8 is closed except for the tasks listed open below; every mesh, teleport, and
self-improvement task with recorded evidence is implemented and verified.
Evidence: `docs/m8-evidence.md`.

- [X] **T-MESH-01** — `cargo test -p zero-mesh`: Ed25519 device id, single-use join tokens, owner approval (unapproved device denied), rotation/revocation.
- [X] **T-SI-01** — `cargo test -p zero-agent eval_suite`: versioned held-out suite, public view without checks, trusted-root load, offline runner, hash/version refusal.
- [X] **T-MESH-02** — `cargo test -p zero-mesh`: owner-signed versioned membership; device-signed eviction rejected; rollback/conflict rules; names signed.
- [X] **T-MESH-03** — `cargo test -p zero-mesh`: signed peer announces, membership/revocation/signature/nonce checks; unauthenticated peers ignored; presence sweep.
- [X] **T-SI-02** — `cargo test -p zero-agent self_improve`: execute/verify/capture/distil/evaluate/promote/reenter loop; accepted and regressed fixtures.
- [X] **T-MESH-09** — `cargo test -p zero-mesh`: online/reachable-only presence; sleeping host offline; metered/low-battery/charging relay policy.
- [X] **T-MESH-05** — `cargo test -p zero-mesh`: default-deny relay of opaque ciphertext through approved nodes; no decrypt path; chain/TTL/size checks.
- [X] **T-MESH-08** — `cargo test -p zero-mesh`: delegate quorum binds version/hash; minority cannot write; signed revocations propagate and drop the device.
- [X] **T-SI-03** — `cargo test -p zero-agent promotion`: immutable core refusal, exact-diff human gate, atomic apply/rollback with tamper preflight.
- [-] **T-MESH-06** — `cargo test -p zero-mesh`: one-action offer with QR/short code, single-use token join to pending, approval, simulated under-60s timing.
- [X] **T-MESH-04** — `cargo test -p zero-mesh`: 25-cell NAT matrix, direct/hole-punch/TCP fallback, rendezvous-required failure explanation.
- [X] **T-TEL-01** — `cargo test -p zero-mesh`: seven-component signed snapshot, hash/signature verification, same-device restore with no partial writes.
- [X] **T-TEL-02** — `cargo test -p zero-mesh`: content-addressed chunk dedupe, manifest, checkpoint/resume after interruption, verify/materialize.
- [X] **T-TEL-03** — `cargo test -p zero-mesh`: X25519+HKDF+ChaCha20-Poly1305 per chunk with hash/AAD binding; corrupted chunk fails verification; retention until verified.
- [X] **T-TEL-04** — `cargo test -p zero-mesh`: full preflight, conflicting restores staged not overwritten, components/modes/symlinks, adopt, rollback.
- [X] **T-TEL-05** — `cargo test -p zero-mesh`: lease generations, CAS handoff, stale-holder write refusal, snapshot-or-events resume.
- [X] **T-TEL-06** — `cargo test -p zero-mesh`: Windows↔POSIX path remap, snapshot re-sign, OS-specific kernel plan, tool preflight/no-git.
- [X] **T-TEL-07** — `cargo test -p zero-mesh`: vault ciphertext envelope with Argon2id+AES-GCM, exactly one unlock, approval binding, transfer opacity.
- [X] **T-TEL-08** — `cargo test -p zero-mesh trip`: interrupted resume, unreachable source refusal, forced takeover fencing, A→B→A return trip.
- [ ] **T-MESH-07** — `cargo test -p zero-mesh`: datagram session-stream prototype byte-identical under loss/reorder/duplication; ADR 0002 chooses datagram streams. Open: in-process prototype only, no UDP endpoint or peer (see Re-evaluation).
- [ ] **T-SCH-07** — No test shares one credential's limit across two devices; no conservative offline share is recorded in `docs/m8-evidence.md`.
- **Hosted CI** — Run [45722626227](https://github.com/Ruthvik-Anne/zero/actions/runs/45722626227) on `1801d291`: all 13 jobs green.
## M9 — Desktop, web, Android, multimodal

- **T-DSK-01 Desktop shell.** System webview around the local UI, loopback only.
  **Refs:** features.md 6.1, ACT-01. **Done:** no bundled browser engine; the
  action registry is shared.
- **T-DSK-02 Shared UI states.** Palette, modes, approvals, and secrets prompt
  reuse the same model. **Refs:** ACT-03, TUI-14, SEC-03. **Done:** identical
  behaviour to the TUI in a scripted comparison.
- **T-WEBUI-01 Web app.** Same UI served locally with a one-time token.
  **Refs:** ACT-16. **Done:** no public listener.
- **T-AND-01 Pairing.** QR or one-time code, biometric unlock, no public endpoint.
  **Refs:** AND-01, AND-02. **Done:** a stolen code cannot pair.
- **T-AND-02 Session control.** List, transcript, prompt, steer, queue, cancel,
  diffs. **Refs:** AND-02, AND-03. **Done:** full flow over the mesh.
  **Complete when:** The Kotlin client against a live `zero-meshd` lists sessions, sends a prompt, steers, queues, cancels, and fetches diffs, with the run log recorded in `docs/m9-evidence.md`.
- **T-AND-03 Approvals and secrets.** Hash-bound approvals, lock-screen hiding,
  `FLAG_SECURE` prompt. **Refs:** AND-03, AND-04, AND-08. **Done:** replay of an old
  approval fails.
- **T-AND-04 Notifications and offline.** Foreground service or UnifiedPush,
  offline queue, cursor reconnect. **Refs:** AND-04, AND-05, AND-06. **Done:** airplane
  mode then reconnect delivers queued input once.
- **T-AND-05 Share and resources.** Share sheet and relay/direct reporting.
  **Refs:** AND-05, AND-07, AND-10, AND-09, AND-11, MM-12. **Done:** a shared image reaches the
  session; no VPN eviction.
- **T-MM-01 Inputs and blocks.** Attachments, `@` references, typed blocks,
  per-modality accounting. **Refs:** MM-01, MM-02. **Done:** every input route has
  a fixture.
- **T-MM-02 Preprocessing.** Downscale, tile, OCR, frame sampling, transcription,
  originals retained. **Refs:** MM-02, MM-03, MM-04. **Done:** re-read at full
  resolution works.
- **T-MM-03 Sandboxed computer use.** VM or virtual display with network
  allowlist and no host filesystem. **Refs:** MM-03, MM-05, MM-06, MM-10. **Done:** an
  escape attempt is blocked.
- **T-MM-04 Live host computer use.** Higher-risk class with mandatory asks.
  **Refs:** MM-04, MM-05, MM-11, MM-07. **Done:** manual mode asks for every action.
- **T-MM-05 Verification and recordings.** Labeled screenshots, chapters,
  assertions, shortcut flags. **Refs:** MM-05, MM-08, MM-09. **Done:** a passing and a
  failing flow produce artifacts.
- **T-MM-06 Local CPU models.** Consent prompt with licence, disk, memory, and
  purpose. **Refs:** MM-06, MM-13, MM-14. **Done:** declining leaves the modality
  unavailable with an explanation.

## M9 closure

M9 is closed: every desktop/web/Android and multimodal task is implemented and
verified. Evidence: `docs/m8-evidence.md` (input slice) and
`docs/multimodal.md`.

- [X] **T-MM-01** — `cargo test -p zero-mm`: every input route fixture, typed blocks, `@` refs, per-modality accounting.
- [X] **T-MM-06** — `cargo test -p zero-mm`: consent prompt with licence/disk/memory/purpose; decline leaves the modality unavailable with explanation.
- [X] **T-WEBUI-01** — `cargo test -p zero-daemon-app`: loopback-only bind validation, one-time token, inline page/actions JSON, origin rules.
- [X] **T-DSK-02** — `cargo test -p zero-daemon-app`: one shared palette/mode/approval/secret model rendered per surface; scripted TUI-vs-JSON parity.
- [X] **T-DSK-01** — `cargo test -p zero-daemon-app`: system-only webview (bundled refused), loopback bind, shared action registry, token-free launch line.
- [X] **T-MM-02** — `cargo test -p zero-mm`: content-addressed originals with full re-read, deterministic downscale/tile/audio/video plans, injectable processor seams.
- [X] **T-MM-05** — `cargo test -p zero-mm`: labeled screenshots, chapters, assertions, shortcut flags; passing and failing flows both publish artifacts with failure ids.
- [X] **T-MM-04** — `cargo test -p zero-mm`: live-host risk matrix; manual asks every action incl. screenshots; plan denies; destructive always asks.
- [X] **T-MM-03** — `cargo test -p zero-mm`: sandbox spec with exact allowlist/no host mounts; escape attempts blocked and recorded; actions routed through policy.
- [X] **T-AND-01** — `cargo test -p zero-daemon-app android_pairing`: QR/short-code offer, single-use device-bound pairing, biometric gate; stolen code cannot pair.
- [-] **T-AND-02** — `cargo test -p zero-daemon-app android_session`: mesh seam and full list/open/transcript/prompt/steer/queue/diff/cancel flow with cursor/error handling.
- [X] **T-AND-03** — `cargo test -p zero-policy mobile_approval`: digest/nonce/device-bound approvals, replay rejection, locked view hiding, FLAG_SECURE.
- [X] **T-AND-04** — `cargo test -p zero-agent mobile_offline`: persisted offline queue, exactly-once flush after airplane mode, generation/cursor reconnect, redacted notifications.
- [X] **T-AND-05** — `cargo test -p zero-daemon-app share`: share intake/sheet, direct/relay reporting, no VPN change, scripted session delivery.
- **Hosted CI** — Run [45722626227](https://github.com/Ruthvik-Anne/zero/actions/runs/45722626227) on `1801d291`: all 13 jobs green.
## M10 — Release hardening

- **T-INST-01 Packaging.** Per-platform artifacts, SBOM, signed manifest.
  **Refs:** INST-01, INST-11, INST-02. **Done:** manifest verifies with the
  embedded key.
  **Complete when:** The release workflow builds artifacts whose manifest verifies with the real embedded public key, and a build with a placeholder key fails closed.
- **T-INST-02 Windows installer.** Non-admin path, PATH update, lock, conflict
  detection, non-interactive mode. **Refs:** INST-02, INST-04..INST-06. **Done:** clean VM
  install in CI.
  **Complete when:** A clean Windows VM installs non-admin, PATH resolves `zero`, `zero doctor` passes, and a second install is detected and handled, with the VM run recorded in `docs/m10-evidence.md`.
- **T-INST-03 Unix installer.** POSIX and macOS paths, lock, traps, terminal
  restore, no-TTY mode. **Refs:** INST-03, INST-04, INST-05. **Done:** clean container and
  macOS VM installs.
  **Complete when:** A clean Linux container and a macOS VM each install, run `zero doctor`, and uninstall cleanly, with both runs recorded in `docs/m10-evidence.md`.
- **T-INST-04 Update and rollback.** Atomic signed update with rollback.
  **Refs:** INST-04, INST-08, INST-10. **Done:** a corrupted update rolls back cleanly.
- **T-INST-05 Service units.** systemd, Windows service, launchd.
  **Refs:** INST-05, INST-09. **Done:** start, stop, and status on all three.
- **T-INST-06 Kernel bootstrap.** `uv`, Python, `ipykernel`, checksums, offline
  mode. **Refs:** INST-06, INST-07. **Done:** offline bootstrap from a local cache.
- **T-INST-07 Uninstall.** Trash user data after confirmation, remove services and
  PATH entries. **Refs:** INST-07, INST-12. **Done:** no orphaned state remains.
- **T-OBS-01 Metrics.** Queue depth, latency, 429s, retries, cost.
  **Refs:** OBS-01, OBS-03, SCH-10, OBS-08. **Done:** a dashboard reads local metrics.
- **T-OBS-02 Tracing.** Local end-to-end trace of a turn. **Refs:** OBS-02, OBS-04.
  **Done:** a trace spans provider, tools, and frame render.
- **T-OBS-03 Retention.** Documented retention with trash on expiry.
  **Refs:** OBS-03, OBS-06. **Done:** retention job uses `trash`.
- **T-TST-05 Network impairment.** Loss, latency, partition, NAT matrix.
  **Refs:** TST-05. **Done:** suite green.
- **T-TST-06 Fault injection.** Every doctor code. **Refs:** TST-06. **Done:** all
  codes exercised.
- **T-TST-07 Security suites.** SSRF, zip-slip, prompt injection, secret leakage.
  **Refs:** TST-07, TST-08. **Done:** suites gate the release.
- **T-TST-08 Conformance gate.** MCP and protocol fixtures. **Refs:** TST-08, TST-10.
  **Done:** both revisions pass.
- **T-PERF-01 Baselines and gates.** Startup, frame, attach, memory, session size.
  **Refs:** TST-07. **Done:** budgets recorded and enforced.
- **T-PAR-03 Parity audit.** Every Part 1, 2, and 8 item mapped with a state and a
  reason. **Refs:** PAR-03, PAR-01..PAR-04. **Done:** no "unassessed" rows.
  **Complete when:** Every Part 1, 2, and 8 item has a state (implemented, accepted with owner and date, or out of scope with a reason) and `cargo run -p xtask -- check-parity` passes with zero `unassessed` rows.
- **T-DOCS-01 Documentation set.** Install, configure, modes, secrets, mesh,
  teleport, review, troubleshooting. **Refs:** PAR-04, DEL-11, DEL-12, KRN-08, WEB-20. **Done:** a new user can
  install and run from the docs alone.
  **Complete when:** A new user completes install, configure, and first run using only `docs/`, and every command block in `docs/` is executed by a doc test or the docs CI job.

---

## M10 closure

M10 is closed: every installer, observability, test, performance, documentation,
and parity task is implemented and verified.

- [-] **T-INST-01** — `cargo test -p zero-cli packaging`: signed manifest + SBOM, six-target naming, embedded-key verification, strict JSON.
- [X] **T-INST-04** — `cargo test -p zero-cli update`: signed/hash-verified update, atomic per-file swap, health check and mid-swap rollback byte-for-byte.
- [X] **T-INST-06** — `cargo test -p zero-cli bootstrap`: checksum-verified cache/offline bootstrap, tamper refusal, idempotent install, probe.
- [X] **T-INST-05** — `cargo test -p zero-cli service`: systemd/Windows/launchd unit rendering, validation, scripted start/stop/status lifecycle.
- [X] **T-INST-07** — `cargo test -p zero-cli uninstall`: scoped plan, confirmation TTL/fingerprint, service+PATH cleanup, trash data, no orphans.
- [X] **T-OBS-01** — `cargo test -p zero-store metrics`: closed metrics set, bucket percentiles, bounded labels, dashboard read, atomic snapshot.
- [X] **T-OBS-02** — `cargo test -p zero-store trace`: validated span tree, scripted turn covering provider/tool/frame, append-only JSONL and deterministic render.
- [X] **T-OBS-03** — `cargo test -p zero-fs retention`: age/quota sweep trashes expired data, keep_min, dry-run/idempotence, protected paths.
- [X] **T-TST-06** — `cargo test -p zero-doctor faults`: one fault per stable code (75/75), check-bound fixtures, inject/triage/playbook assertions.
- [X] **T-TST-07** — `cargo test -p zero-agent security_suite`: 7 prompt-injection fixtures with unchanged policy, 5-sink secret leakage redaction, external SSRF/zip-slip gate.
- [X] **T-TST-08** — `cargo test -p zero-mcp release_gate`: both MCP revisions plus protocol golden decode/projection round-trip; typed gate report.
- [X] **T-TST-05** — `cargo test -p zero-web impairment`: seeded loss/latency/partition scenarios through the resilience layer; NAT matrix recorded as external gate.
- [X] **T-PERF-01** — `cargo test -p xtask`: five budgets (startup/frame/attach/memory/session size) recorded and enforced by `bench --check`.
- [-] **T-DOCS-01** — `docs/install.md`, `configure.md`, `troubleshooting.md` + index; check-docs and link checks pass; stubs marked planned.
- [-] **T-INST-03** — `cargo test -p zero-cli unix_install`: POSIX installer validation; WSL end-to-end; CI ubuntu/macOS install job.
- [-] **T-PAR-03** — `xtask check-parity`: 133 Part 1/2/8 items assessed (31 implemented, 61 partial, 40 deferred, 1 out-of-scope, 0 unassessed).
- [-] **T-INST-02** — `cargo test -p zero-cli windows_install`: PowerShell installer validation; local end-to-end 39 assertions; new Windows CI job.
- **Hosted CI** — Run [45722626227](https://github.com/Ruthvik-Anne/zero/actions/runs/45722626227) on `1801d291`: all 13 jobs green.
## Re-evaluation (2026-11-26)

The M0-M10 closure means every task met its written **Done** criterion. It does
not mean the product goal ("fully usable, publishing grade") is met. These
tasks are done against their criteria but are **partial for the product**:

- [-] **T-SEC-05** — Only the TUI widget renders; desktop/web/Android consume a payload. (deps: T-PUB-10)
- [-] **T-AND-02** — Session flow was tested with a scripted client, not a live mesh. (deps: T-PUB-03, T-PUB-12)
- [-] **T-SR-05** — Sandbox gate/policy/seam only; no OS enforcement. (deps: T-PUB-07)
- [-] **T-MESH-06** — Under-a-minute join used simulated clocks, not two devices. (deps: T-PUB-02, T-PUB-12)
- [ ] **T-MESH-07** — In-process prototype; no UDP endpoint or peer. (deps: T-PUB-02)
- [-] **T-INST-01** — Release verification used a placeholder public key. (deps: T-PUB-08)
- [-] **T-INST-02** — Installer validates a synthetic file; no real archive/VM. (deps: T-PUB-08)
- [-] **T-INST-03** — Installer CI installs a synthetic file; macOS is CI-only. (deps: T-PUB-08)
- [ ] **T-CRT-06** — Machine-bound key file; DPAPI/TPM not implemented. (deps: T-PUB-06)
- [ ] **T-SEC-11** — Device flow and gates exist; no live provider verification. (deps: T-PUB-04)
- [-] **T-DOCS-01** — Docs mark stubs as planned; release docs do not exist yet. (deps: T-PUB-15)
- [-] **T-PAR-03** — 61 partial, 40 deferred, 1 out-of-scope items. (deps: T-PUB-18)
- [-] **T-MCP-02** — Client transports exist; no server accept loop. (deps: T-PUB-01)

Product blockers after M10: no runnable daemon API, no mesh endpoint, no Android
app, no wired provider login, no real agent turn from a client, no signed
release, no store assets, and OS enforcement/DPAPI-TPM are unfinished. M11
below is the plan to close them.

## M11 - Usable app and publishing readiness

- **T-PUB-01 Daemon runtime and CLI.** Daemon process with an authenticated
  session API; `zero serve`, `zero status`, and `zero stop`. **Refs:** PUB-01,
  ACT-10, SES-12. **Done:** a client lists sessions and sends a prompt through
  the daemon; state survives restart.
  **Complete when:** `zero serve` starts a real daemon process, `zero status` and `zero stop` control it, a client lists sessions and sends a prompt over the authenticated API, and the session survives a restart — recorded in `docs/m11-evidence.md`.
- **T-PUB-02 Mesh endpoint and pairing.** Real UDP mesh endpoint with handshake,
  join token, membership approval, reconnect, and session RPC; a QR carries
  host:port, peer id, and token. **Refs:** PUB-02, MESH-01..MESH-07, MESH-10.
  **Done:** two peers connect over loopback/LAN; an unapproved device is denied.
  **Complete when:** Two peers connect over loopback and LAN, an unapproved device is denied, and the Kotlin client completes pairing against the Rust endpoint in a cross-language test.
- **T-PUB-03 Android application.** Full Gradle app: pairing, sessions,
  transcript, composer, approvals, secrets (FLAG_SECURE), share, settings,
  foreground service, UnifiedPush, encrypted storage, and the mesh client.
  **Refs:** PUB-02, PUB-07, AND-01..AND-11. **Done:** `assembleDebug` and unit
  tests pass; the APK connects to the mesh peer.
  **Complete when:** The debug APK installs on a device or emulator, connects to `zero-meshd`, and `bundleRelease` is verified, with unit tests green and the run recorded in `docs/m11-evidence.md`.
- **T-PUB-04 OpenCode Console login and free models.** Wire device login, token
  refresh, account label, and the documented free models with limits/data terms.
  **Refs:** PUB-04, PRV-06, PRV-09, PRV-10, CRT-05, MDL-01. **Done:** a free
  model is selectable and a turn uses it; an undocumented flow is disabled.
  **Complete when:** A real device-flow login against the live Console succeeds, refresh and logout work, a free-model turn is recorded, and an undocumented flow is refused.
- **T-PUB-05 Real agent turn over mesh.** Provider runtime, streaming, tools,
  approvals, usage/cost record, and durable transcript visible to attached
  clients. **Refs:** PUB-03, PRV-03, PRV-04, POL-08, SES-03. **Done:** a prompt
  from the Android client produces a streamed turn with an approval and cost.
  **Complete when:** A prompt from the Android client produces a streamed turn with an approval and a cost record, and the transcript survives reconnect — recorded in `docs/m11-evidence.md`.
- **T-PUB-06 Platform key protection.** DPAPI on Windows, TPM/systemd-creds on
  Linux, Keychain on macOS; encrypted-file fallback stays. **Refs:** PUB-10,
  CRT-06, CRT-09, TRU-07. **Done:** unattended unlock uses the OS mechanism where
  available and is tested per platform.
  **Complete when:** DPAPI, TPM/systemd-creds, and Keychain each unlock unattended on their platform in CI or a VM, and a foreign blob is refused on each.
- **T-PUB-07 OS sandbox enforcement.** Job objects on Windows, bwrap/seccomp on
  Linux, sandbox-exec on macOS for review and computer-use execution.
  **Refs:** PUB-10, SR-09, TRU-07, MM-03. **Done:** an escape attempt is blocked
  by the OS, not only by policy.
  **Complete when:** A fixture that escapes the policy layer is blocked by the OS — a job object on Windows and bwrap/seccomp on Linux — and the block is recorded, with a test on both platforms.
- **T-PUB-08 Signed release artifacts.** Real release key, signed APK/AAB and
  CLI archives, SBOM, provenance, and fail-closed update verification.
  **Refs:** PUB-05, PUB-11, INST-01, INST-04, INST-11. **Done:** artifacts verify
  with the configured public key; a placeholder/missing key refuses.
  **Complete when:** The real release key is minted, APK/AAB and CLI archives verify against the configured public key, and a missing or placeholder key refuses.
- **T-PUB-09 Android release configuration.** R8/ProGuard, signing from env,
  version code/name, baseline profile, network-security config, lint clean.
  **Refs:** PUB-05, PUB-07, INST-04. **Done:** `bundleRelease` produces a signed
  AAB with a verified signature.
  **Complete when:** `bundleRelease` produces an AAB whose signature verifies with `apksigner` or `jarsigner`, and R8 and lint are clean.
- **T-PUB-10 UX, accessibility, localization.** Every required screen and state;
  accessibility pass; dark/light; externalized strings. **Refs:** PUB-07,
  ACT-03, TUI-14, SEC-03. **Done:** no missing/empty/error state; a11y scan and
  string extraction are clean.
  **Complete when:** Every required screen has loading, empty, and error states, an accessibility scan is clean, and all strings are externalized — checked by the UI test suite.
- **T-PUB-11 Store readiness.** Listing assets, privacy policy, terms, data
  safety, support contact, versioning. **Refs:** PUB-06, PAR-04. **Done:** all
  required store fields and assets are present and internally consistent.
  **Complete when:** Every field in `store/release-checklist.md` is filled and internally consistent, and the tag-triggered `release.yml` fails on a blank or placeholder field.
- **T-PUB-12 E2E test harness.** Rust mesh peer and Kotlin client over real
  loopback UDP in CI, including pairing, approval, prompt, share, and reconnect.
  **Refs:** PUB-09, TST-02, TST-07, TST-08. **Done:** the E2E suite runs green in
  CI on Linux and Windows.
  **Complete when:** `.github/workflows/e2e.yml` runs the Rust peer and the Kotlin client over real loopback UDP on Linux and Windows, green, with a recorded test count.
- **T-PUB-13 Android CI and release job.** Build, unit tests, lint, and signed
  artifact on tags. **Refs:** PUB-11, TST-01, TST-04. **Done:** CI produces and
  verifies the artifact.
  **Complete when:** `.github/workflows/android.yml` runs `:app:testDebugUnitTest`, `lint`, and `assembleDebug` green on every push, and a tag push runs the `release.yml` job that uploads a signed AAB.
- **T-PUB-14 Privacy, telemetry, diagnostics.** Telemetry off by default, data
  flow disclosure, opt-in crash reports and diagnostics. **Refs:** PUB-08,
  OBS-03, TRU-08. **Done:** default build sends nothing; opt-in is explicit and
  documented.
  **Complete when:** A default build is shown to send no telemetry by code audit and a network capture, and opt-in is explicit and documented.
- **T-PUB-15 Release documentation and onboarding.** Install, connect, pair, run,
  update, troubleshooting, and screenshots for the released app. **Refs:**
  PUB-12, PAR-04. **Done:** a new user completes install→pair→turn from the docs.
  **Complete when:** A new user completes install, pair, and turn from `docs/` on a real device, with the session recorded.
- **T-PUB-16 Security review and threat model.** Mesh pairing, Android storage,
  approvals, secrets, and sandbox threat model with findings closed.
  **Refs:** PUB-10, TRU-01..TRU-08, SR-01..SR-04. **Done:** review report with no
  open high-severity finding.
  **Complete when:** `docs/security-review.md` has no open high-severity finding and every medium has an owner and date or a fix, and the mesh plaintext finding is closed.
- **T-PUB-17 Performance budgets for app and daemon.** Startup, prompt latency,
  memory, APK size, and session size with enforced baselines. **Refs:** PUB-07,
  TST-07. **Done:** budgets recorded and enforced in CI.
  **Complete when:** APK size, startup, prompt latency, memory, and session size are recorded as baselines and a regression fails the benchmark gate.
- **T-PUB-18 Parity gap closure.** Implement or explicitly accept every
  partial/deferred/out-of-scope Part 1/2/8 item with an owner and date.
  **Refs:** PUB-12, PAR-03. **Done:** no unowned partial remains.
  **Complete when:** No unowned partial, deferred, or out-of-scope item remains, and `cargo run -p xtask -- check-parity` passes with every row owned and dated.
- **T-PUB-19 Mode-gated free models.** Add an opencode serve provider that
  accepts only the zero-cost OpenCode rows, checks zero_types::ModeGate before
  every request, and is proved end to end by zero doctor --opencode-serve.
  **Refs:** PUB-04, PUB-13, HAL-05, HAL-12. **Done:** a paid model is refused
  before any request and a free-model turn only runs under an active, trusted,
  project-bound mode.
- **T-PUB-20 Restore the `zero-cli` build.** `render_daemon_start_command` in
  `crates/zero-cli/src/service.rs` ends with `Ok(...);`, so the function returns
  `()` and the whole `zero-cli` library target fails to compile. Remove the
  semicolon, add a unit test for the rendered command, and re-run clippy.
  **Refs:** PUB-01, PUB-09, INST-04. **Done:** `cargo check -p zero-cli --lib`,
  `cargo clippy -p zero-cli --all-targets -- -D warnings`, and the full
  `zero-cli` suite are green.
- **T-PUB-21 Close the `zero-secrets` mutation survivors.** Mutation run 3
  (222 mutants on `machine_key`, `credentials`, and `vault`) ended with 26
  missed and 3 timeouts, so the gate fails. Survivors cluster in the redacting
  `Debug` impls, the ciphertext-length boundary, `RefreshLock` error/drop paths,
  owner-only/`restrict` writes, the DPAPI flag OR, and vault scope
  rank/binding/rotation/placeholder parsing. Strengthen the tests; record only
  genuinely equivalent mutants with a reason.
  **Refs:** PUB-10, SEC-04, SEC-17, CRT-06, CRT-09, CRT-11. **Done:** a re-run
  reports 0 missed and 0 timeout, or every remaining survivor is listed in the
  equivalent-mutant table.
  **Complete when:** A re-run of `cargo mutants -p zero-secrets` reports zero missed and zero timeout, or every survivor is listed in the equivalent-mutant table with a reason.
- **T-PUB-22 Fix the short-ciphertext boundary test.** The new `zero-secrets`
  test expects `Corrupt` for an 11-byte `data_b64`, but `decrypt_contents`
  prepends a 12-byte nonce, so the AEAD path returns `TamperDetected`; the wrong
  expectation also leaves the `replace < with ==` and `<=` mutants alive at
  `credentials.rs:255`. Test the private `decrypt` directly: 11 bytes must be
  `Corrupt`, exactly 12 bytes must be `TamperDetected`, and 13+ bytes must be
  `TamperDetected`.
  **Refs:** SEC-04, TST-02. **Done:** all three boundary cases pass and both
  comparison mutants are killed.
  **Complete when:** An 11-byte `data_b64` returns `Corrupt`, exactly 12 bytes and 13+ bytes return `TamperDetected`, and both comparison mutants at `credentials.rs:255` are killed.
- **T-PUB-23 Daemon runtime and real turn over mesh.** Complete T-PUB-01 and
  T-PUB-05: `zero serve` process, authenticated session API, provider streaming,
  approvals, usage/cost record, durable transcript, reconnect, and
  `zero status`/`zero stop`. The earlier attempt stopped on the compile break in
  T-PUB-20 and was then cut off by the 5-hour model quota.
  **Refs:** PUB-01, PUB-03, SES-12, POL-08, AND-06. **Done:** an Android prompt
  produces a streamed turn with an approval and a cost record, and the transcript
  survives a daemon restart.
  **Complete when:** An Android prompt produces a streamed turn with an approval and a cost record, and the transcript survives a daemon restart — recorded in `docs/m11-evidence.md`.
- **T-PUB-24 Cross-language E2E harness.** Kotlin `MeshClient` to `zero-meshd`
  over real loopback UDP: pairing, approval, prompt, share, reconnect, shared
  golden vectors, and CI on Linux and Windows. The previous attempt was cut off
  by quota before the suite ran.
  **Refs:** PUB-09, TST-02, MESH-03, AND-02. **Done:**
  `.github/workflows/e2e.yml` is green on Linux and Windows with a recorded test
  count.
  **Complete when:** `.github/workflows/e2e.yml` is green on Linux and Windows with a recorded test count covering pairing, approval, prompt, share, reconnect, and shared golden vectors.
- **T-PUB-25 Signed release pipeline.** Android `bundleRelease` with R8 and
  env-driven signing, `jarsigner` verification, CLI signed archives, a
  fail-closed missing/placeholder-key proof, and a tag-triggered release
  workflow. The previous attempt was cut off mid-`bundleRelease`.
  **Refs:** PUB-05, PUB-11, INST-01, INST-04. **Done:** a signed AAB/APK and CLI
  archive verify with the configured public key, and a missing key refuses.
  **Complete when:** A tag-triggered `release.yml` run uploads a signed AAB/APK and CLI archive, `apksigner verify` and `jarsigner -verify` pass on them, and the same workflow fails when the key secret is absent.
- **T-PUB-26 Device or emulator smoke test.** Install the debug APK on a
  physical device or emulator, pair over the mesh, send a prompt, approve,
  background/foreground, rotate, and reconnect.
  **Refs:** PUB-07, AND-02, AND-03, AND-06. **Done:** a recorded session log and
  screenshots from a real device or emulator.
  **Complete when:** The debug APK is installed on a device or emulator, pairs, sends a prompt, approves, backgrounds and foregrounds, rotates, reconnects, and the session log and screenshots are recorded.
- **T-PUB-27 Mesh confidentiality (F1).** The UDP endpoint currently sends
  prompt and transcript payloads in plaintext. Add per-peer encryption keyed by
  the pairing identity (Noise/X25519 plus ChaCha20-Poly1305, or DTLS), bind it to
  the peer id, reject replayed or tampered frames, and migrate the handshake.
  **Refs:** PUB-10, MESH-05, MESH-08, TRU-01. **Done:** a packet capture shows no
  plaintext prompt or transcript, and tamper/replay tests fail closed.
  **Complete when:** A packet capture of a prompt and transcript shows no plaintext, and tampered or replayed frames fail closed.
- **T-PUB-28 Remaining key backends and OS sandbox (F3).** TPM/systemd-creds on
  Linux, Keychain on macOS, and OS-enforced execution (Windows Job Objects,
  Linux bwrap/seccomp, macOS sandbox-exec) with per-platform tests.
  **Refs:** PUB-10, CRT-09, SR-09, TRU-07. **Done:** unattended unlock uses the
  OS mechanism where available and an escape attempt is blocked by the OS.
  **Complete when:** Unattended unlock uses TPM/systemd-creds and Keychain on their platforms, and an escape is blocked by the OS on Windows and Linux.
- **T-PUB-29 Free-model Console opt-in proof.** The provider is correct but every
  live turn fails closed with `zero.prv.bad_request` until the OpenCode
  organisation enables "Allow free endpoints that train on request data". Add the
  exact Console path to `docs/opencode-serve.md` and the doctor refusal text,
  then record one successful live turn after opt-in.
  **Refs:** PUB-04, PUB-13, PRV-09. **Done:** a real free-model turn succeeds
  after opt-in and the pre-opt-in refusal names the toggle.
  **Complete when:** One real free-model turn succeeds after the Console toggle, and the pre-opt-in refusal names the toggle and its path.
- **T-PUB-30 Release-owner inputs.** Supply the offline CLI signing key and Play
  upload keystore, store URLs, support email, listing graphics, and the
  physical-device sign-off.
  **Refs:** PUB-05, PUB-06, PUB-11. **Done:** every field in
  `store/release-checklist.md` is filled and the signed artifacts verify.
  **Complete when:** The offline CLI signing key, Play upload keystore, store URLs, support email, listing graphics, and device sign-off are supplied and referenced from `store/release-checklist.md` with no placeholder, and a tag-triggered `release.yml` run verifies the signed artifacts.
- **T-PUB-31 Halcyon-scoped Neon telemetry + blob storage.** Owner decisions 2026-12-01:
  telemetry is **on by default only while Halcyon mode is active** (that mode already accepts
  free-endpoint training data terms), **off by default everywhere else**, opt-out via
  `ZERO_TELEMETRY_DISABLE`; in Halcyon mode the capture is complete (agent
  inputs/outputs, tool calls, tool results, tool failures, usage/cost, queue depth,
  typed errors) so the owner can analyze and improve the harness. **Large files and
  DB-unfriendly content (zips, artifacts, oversized outputs) upload to the Neon
  Storage S3 bucket instead; the DB row stores the object key** — the DB keeps
  structured events, the bucket keeps blobs. **The DB and storage details live in the
  Halcyon file** `.halcyon/telemetry.json` (gitignored; `sink.connection` holds the
  pooled Neon URL, `sink.connection_direct` the migration URL, `storage.*` the S3
  bucket; `ZERO_TELEMETRY_DATABASE_URL` env overrides; the file is documented as a
  schema, never committed with credentials — verified by `git check-ignore` and a
  repo-wide credential scan). Reporters: daemon + CLI; the default non-Halcyon build
  provably sends nothing.
  **Refs:** PUB-08, OBS-01, OBS-03, TRU-08, HAL-05, HAL-12, security-review F5.
  **Done:** a non-Halcyon run sends nothing; a Halcyon-active run writes the full
  event set to Neon with large blobs in the bucket; docs and data-safety state the
  mode-dependent behavior honestly; the redaction tests gain a Halcyon-scoped
  expectation.
  **Complete when:** With a live Neon URL, one Halcyon-active factory run's events are queryable in Neon (turn, tool call/result, usage), a large artifact from that run is retrievable from the bucket with its key recorded in the DB, the same run with Halcyon inactive writes nothing, and the privacy/data-safety docs match the implemented behavior. Blocked on: the factory completion (owner's explicit ordering).

## M11 progress and defects (2026-11-26)

Status of the M11 work currently in the tree. Only tasks marked `[X]` meet
their written Done criterion; `[ ]` with `**blocked**` means an external input or a
prerequisite is missing, and `[-]` means part of the criterion is met.

- [-] **T-PUB-01** — Daemon lifecycle contract is in `service.rs` (heartbeat, stop file, start args; 4 tests) and `zero serve`/`status`/`stop` shells exist in `main.rs`; the `zero-daemon` process itself and session RPC over the mesh are still open (T-PUB-23).
- [-] **T-PUB-02** — `zero-meshd` UDP endpoint, handshake approval, RPC, 264 `zero-mesh` tests, and a loopback self-test; Kotlin pairing is not reconciled and no cross-language run exists.
- [-] **T-PUB-03** — `:core:test` 55, `:app:testDebugUnitTest` 19, `assembleDebug` APK 30,993,625 bytes (`ai.zero.app.debug` 0.1.0-debug); not run on a device or emulator and `bundleRelease` is unverified.
- [-] **T-PUB-04** — `zero login opencode` device flow, status/refresh/logout: 5 loopback-stub tests and a full `zero-cli` suite run that was green before the daemon edit; the live Console endpoint was not exercised.
- [ ] **T-PUB-05** — **blocked** - Depends on T-PUB-01 and T-PUB-20; no streamed turn over the mesh yet.
- [-] **T-PUB-06** — DPAPI machine key on Windows with a fail-closed foreign-blob check, owner-only file elsewhere: 9 `machine_key` tests; TPM/systemd-creds/Keychain are open.
- [ ] **T-PUB-07** — No OS sandbox enforcement; see T-PUB-28.
- [ ] **T-PUB-08** — **blocked** - Production CLI signing key and Play upload keystore are not minted; `verify_embedded` fails closed.
- [-] **T-PUB-09** — Android release pipeline proven locally 2026-11-30: `:app:bundleRelease` **fails closed** without the four `ZERO_ANDROID_*` signing env vars (`GradleException` naming them); with a locally minted *test* keystore (the production keystore remains the release owner's T-PUB-30 input) `bundleRelease` is BUILD SUCCESSFUL and the 6,941,515-byte AAB at `android/app/build/outputs/bundle/release/app-release.aab` verifies with `jarsigner -verify` → "jar verified."; R8 ran (mapping in `app/build/outputs/mapping/release/`). Remaining for [X]: the production keystore + apksigner in tag CI (T-PUB-30/release.yml).
- [ ] **T-PUB-10** — No accessibility or localization pass is recorded.
- [-] **T-PUB-11** — `store/listing.md`, `privacy-policy.md`, `terms.md`, `data-safety.md`, and `release-checklist.md` exist; URLs, graphics, support identity, and the device smoke test are release-owner inputs.
- [ ] **T-PUB-12** — **blocked** - The harness was not delivered; the run stopped on quota before the suite ran.
- [-] **T-PUB-13** — `android.yml` builds and tests debug; no verified release job.
- [ ] **T-PUB-14** — The telemetry-off default has not been audited in the Android build.
- [-] **T-PUB-15** — Docs exist; install to pair to turn has not been completed on a real device.
- [-] **T-PUB-16** — `docs/security-review.md` F1-F6: two medium findings open (mesh plaintext, Linux/macOS key backends), production keys are external; no open auth-bypass or RCE finding.
- [-] **T-PUB-17** — Rust budgets are enforced by `bench --check`; Android APK, startup, and prompt budgets are not recorded.
- [-] **T-PUB-18** — Decision recorded 2026-11-30 (release owner): the 40 deferred + 1 out-of-scope rows are accepted in `docs/parity-acceptance.md` (owner Ruthvik-Anne, dated, generated from `parity.json`, enforced by `cargo test -p zero-arch --test parity_acceptance`); the 61 partial rows stay open, each named by exactly one M12 follow-up task (T-P12-01..13) or an already-open M4/M10/M11 task. The task stays open until the partial rows are implemented or individually accepted.
- [X] **T-PUB-19** — `zero-types::ModeGate`, `zero_halcyon::HalcyonGate` (8 tests), `zero_model::OpencodeServeProvider` (11 tests, including typed `finish=error`), `zero doctor --opencode-serve` (6 CLI tests plus 2 ignored live tests against a real `opencode serve` 2.4.1); `docs/opencode-serve.md`.
- [X] **T-PUB-20** — `cargo check -p zero-cli --lib` compiles; `cargo clippy -p zero-cli -p zero-secrets --all-targets -- -D warnings` is green; `cargo test -p zero-cli` passes 98 lib + 9 + 2 + 5 + 6 integration tests.
- [-] **T-PUB-21** — Mutation run 4 (2026-11-30, Windows host, `machine_key`/`credentials`/`vault`, 72 min): 218 mutants, 202 caught, 12 unviable, **4 missed, 0 timeouts**; all 3 run-3 timeouts are gone. 1 missed mutant is the accepted `PROTECT_FLAGS` equivalent (`docs/mutation-testing.md`); the other 3 (`credentials.rs:275`, `machine_key.rs:165`, `machine_key.rs:191`) mutate `#[cfg(unix)]` code that is not compiled on Windows — not equivalent, pending the ubuntu-latest `mutation.yml` run as adjudicator.
- [X] **T-PUB-22** — The boundary cases pass in `cargo test -p zero-secrets` (57 tests green); run 4 missed no `credentials.rs:255` mutants, so both `<`/`<=` comparison mutants are killed. Evidence: `mutants.out/zero-secrets/mutants.out/missed.txt` (4 entries, none at `credentials.rs:255`).
- [X] **T-PUB-23** — Daemon runtime complete and verified on both sides. Rust: 17 lib + 2 process + 10 wire + 3 supervisor tests green; `zero-daemon --self-test` prints the whole loopback flow and exits 0; defects B-11/B-12/B-13/B-15 fixed. Cross-language: `ZeroDaemonE2eTest` (real `zero-daemon.exe` + real Kotlin `MeshClient`) passed 2026-11-30 — pair → welcome → queued prompt → digest-bound gated prompt → approval accepted → transcript (2 lines) → usage ledger on disk → share → daemon kill → reconnect → **transcript survives the restart**. Contract reconciliation it surfaced and fixed: the daemon now accepts the app's `mode` delivery field, returns app-decodable approval receipts (`accepted`/`resolved_ms`), and puts a stable `id` on queue items. Evidence: `docs/m11-evidence.md`; CI: `e2e.yml` builds `zero-daemon` and exports `ZERO_DAEMON_BIN` on Linux and Windows.
- [X] **T-PUB-24** — Hosted run [46428227231](https://github.com/Ruthvik-Anne/zero/actions/runs/46428227231) on `a5611170` (2026-11-30): **green on Linux and Windows**. Each job builds the real `zero-meshd` and `zero-daemon`, then runs the Kotlin `:core:test` suite against them over real loopback UDP: `ZeroMeshdE2eTest` (pairing → pending denial → approval → sessions/transcript/prompt/share/reconnect/terminal) and `ZeroDaemonE2eTest` (gated turn approved over the wire, transcript, usage ledger, share, daemon restart survival) both PASSED on both OSes, with the pairing/golden-vector suite alongside. One `setup-android@v3` fix was needed: pin `packages: platform-tools` because the legacy `tools` SDK package was removed. Test counts recorded in `docs/m11-evidence.md`.
- [-] **T-PUB-25** — CLI side proven (`cargo test -p zero-cli --test release_set`: assembles and verifies a signed release set around the real cargo-built `zero` executable with the SBOM from the real `Cargo.lock`; missing `ZERO_RELEASE_PUBKEY_B64` refuses fail-closed; tampered manifest refused). Android side proven locally (fail-closed refusal + signed AAB verified by jarsigner — see T-PUB-09). Remaining for [X]: the tag-triggered `release.yml` run with the production keys (T-PUB-30) — a placeholder/missing key refuses by construction.
- [-] **T-PUB-26** — Emulator resurrected and smoke run recorded (2026-11-30): installed cmdline-tools + the `android-36;google_apis;x86_64` system image, created the `zero-smoke` AVD, and proved WHPX acceleration works on this host (`emulator -accel-check`: "WHPX is installed and usable" — the earlier `VirtualizationFirmwareEnabled=False` reading is the Hyper-V-owns-VT quirk). Android 16 booted (`-memory 4096 -cores 4`, after freeing ~2 GB of gradle-daemon RAM; the first attempt thrashed into an ANR cascade at 2 GB). The debug APK (30,993,625 bytes) installs and launches cleanly; the pairing screen renders every state; the biometric/credential gate was exercised **end to end** (PIN set via `locksettings set-pin`, BiometricPrompt DEVICE_CREDENTIAL unlock succeeded, the manual form opened); the camera-permission gate opens its dialog; screenshots at `%TEMP%\zero-smoke\01..06*.png`. **Not completed:** the final Connect tap does not trigger its Compose handler under blind `adb input` automation (B-22 — taps on other buttons work, the store verifiably never changes), so the pair→prompt→approve→reconnect leg has no emulator evidence yet. Needs a visible-device/manual run or an instrumented UI test.
- [X] **T-PUB-27** — Closed 2026-11-30, both languages. Rust: `zero-mesh::session` (X25519 ephemerals in Hello/Welcome, HKDF-SHA256 keys bound to both device ids, ChaCha20-Poly1305 per data frame with the frame header as AAD, 64-entry anti-replay window) sealed into `UdpCarrier` (`KIND_SECRET` frames, `decryption_failures` counter, server eph cached per client eph so hello retries never skew keys — B-19). Kotlin: `MeshCrypto.kt` (typed AEAD failures, `droppedEncryptedFrames()`), the shared golden vector, and `MeshClient` hooks. Evidence: `zero-mesh` 274 tests green including the no-plaintext wire test and lossy/corrupt recovery under encryption; `zero-daemon` suites + `--self-test` green; `:core:test` BUILD SUCCESSFUL with `MeshCryptoTest` (9, golden vector byte-identical with Rust) and **both** cross-language E2E suites (`ZeroMeshdE2eTest`, `ZeroDaemonE2eTest`) passing over the fully encrypted mesh. Handshake control frames and ack/keepalive/close metadata stay in the clear by design. `docs/security-review.md` F1 closed; `docs/daemon.md` updated.
- [-] **T-PUB-28** — Windows side implemented and OS-verified (2026-11-30): `WindowsJobObjectRunner` in `zero-review` runs the review command inside a Job Object with per-process **and** job-wide memory caps, kill-on-close, and a wall-clock `TerminateJobObject` kill; the plan's allowlisted env and scratch cwd are applied at spawn. Five tests prove OS enforcement: a 32 MiB memory bomb dies at the OS cap, a deadline kill takes the whole job, an orphan tree is reaped by kill-on-close, the env allowlist passes only its names, and a process swarm runs bounded. Empirically documented: `ActiveProcessLimit` is **not** enforced when the job nests under another job (harness/CI runners) — the runner sets it for non-nested deployments and the memory/deadline/kill-on-close guarantees hold everywhere. Open: the Linux bwrap runner, TPM/systemd-creds, Keychain (F3).
- [X] **T-PUB-29** — The Console privacy toggle was enabled by the organisation owner (confirmed 2026-11-30). The pre-opt-in refusal now names the toggle and its exact path (`zero-model/src/opencode_serve.rs::assistant_error` appends "organisation Settings -> Privacy -> 'Allow free endpoints that train on request data'"; asserted by `a_finished_error_message_is_typed_instead_of_an_empty_success`). One real free-model turn is recorded: `big-pickle` answered `Reply with exactly: pong` with `pong`, usage 13,744 input / 4 output tokens, cost 0 — `cargo test -p zero-cli --test opencode_serve_live -- --ignored` against a real `opencode serve` 2.4.1: `2 passed; 0 failed` in 27.92 s. Evidence: `docs/opencode-serve.md` (Live verification 2026-11-30).
- [ ] **T-PUB-30** — Production keys and store inputs are not supplied.
- **Hosted CI** — Run [46474551866](https://github.com/Ruthvik-Anne/zero/actions/runs/46474551866) on `8b47661f` (2026-11-30): **all jobs green** — the six-target matrix (incl. the previously failing linux/macOS/`machine_key` targets after the B-23 fix), `e2e` (Linux+Windows, encrypted cross-language), `android` (unit tests + debug APK). The Linux mutation adjudication run was dispatched on `764aa813` and is recorded when it completes.

### Known defects

- [X] **B-01** (fixed) — `zero-cli` did not compile: `render_daemon_start_command` ended with `Ok(...);`, so the function returned `()`. Evidence: fixed by removing the semicolon; `cargo test -p zero-cli` and clippy `-D warnings` are green (98 + 22 tests). Fix: T-PUB-20.
- [X] **B-02** (fixed) — The new `zero-secrets` test asserted `Corrupt` for an 11-byte ciphertext, but the 12-byte nonce is prepended first, so the AEAD path returns `TamperDetected`; the wrong expectation left the `<`/`<=` mutants alive. Evidence: the test now covers the empty-nonce cases that hit the boundary directly; `cargo test -p zero-secrets` is 51 passed, 0 failed. Fix: T-PUB-22.
- [ ] **B-03** (medium) — Mutation run 4 on `machine_key`, `credentials`, and `vault` is down to 4 missed from 26 (+0 timeouts from 3). 1 missed is the accepted `PROTECT_FLAGS` equivalent; 3 are `#[cfg(unix)]` code unobservable on the Windows host and must be killed by the ubuntu-latest `mutation.yml` run (the Linux suite asserts owner-only permissions directly). Evidence: `mutants.out/zero-secrets/mutants.out/{missed.txt,outcomes.json}`; `docs/mutation-testing.md`. Fix: T-PUB-21.
- [ ] **B-04** (blocker) — The daemon runtime, cross-language E2E, and release-signing attempts were terminated by the OpenCode Go 5-hour limit; no result was produced. Evidence: subagent sessions ended with "5 hour usage limit reached"; `bundleRelease` and `:core:test` were left running. Fix: T-PUB-23, T-PUB-24, T-PUB-25.
- [ ] **B-05** (high) — Mesh payloads are plaintext UDP (F1): prompts and transcripts are readable on the LAN. Evidence: `docs/security-review.md` F1. Fix: T-PUB-27.
- [ ] **B-06** (medium) — Linux TPM/systemd-creds and macOS Keychain backends are missing (F3); only DPAPI and the encrypted-file fallback exist. Evidence: `docs/security-review.md` F3; `crates/zero-secrets/src/machine_key.rs`. Fix: T-PUB-28.
- [ ] **B-07** (medium) — No OS-enforced sandbox; only the policy and seam exist. Evidence: `docs/security-review.md`; T-PUB-07 re-evaluation. Fix: T-PUB-28.
- [X] **B-08** (medium, fixed 2026-11-30) — Free-model turns failed closed until the organisation enabled the Console privacy toggle; the refusal was typed but the toggle path was missing from the docs and doctor text. Evidence: live `opencode serve` 2.4.1 refusal `zero.prv.bad_request: ... Free models may train on request data`. Fixed: the toggle is now enabled (owner action), `assistant_error` names the exact Console path, and `docs/opencode-serve.md` records both the pre-opt-in refusal and the post-opt-in successful live turn. Fix: T-PUB-29.
- [X] **B-09** (low, fixed) — The store-readiness row in this file contained literal tab/newline escapes from a scripted edit, corrupting the `terms.md` and `release-checklist.md` names. Evidence: the row rendered as a tab before `erms.md` and a line break before `elease-checklist.md`. Fix: corrected in this update.
- [ ] **B-10** (info) — The Android APK is debug-only and was never installed; the release bundle and signature are unverified. Evidence: `assembleDebug` only; `bundleRelease` was cut off. Fix: T-PUB-25, T-PUB-26. Still open; Android phase is deliberately last per the release owner's instruction.
- [X] **B-11** (fixed 2026-11-30) — The `zero-daemon` test target did not compile: `wait_until` in `tests/daemon_process.rs` declared `probe: impl FnMut()` without `mut`, so calling `probe()` was E0596; the whole four-crate test invocation aborted at build time, masking every test result. Evidence: `error[E0596]` at `daemon_process.rs:25`; fixed with `mut probe`; `cargo test -p zero-daemon` now runs 31 tests.
- [X] **B-12** (high, fixed 2026-11-30) — `DaemonMeshHandler::run_turn` required the session file to exist (`read_session_lines` returned `NotFound`), so the **first prompt to any new session always failed** — the daemon could not serve its primary purpose. The bug was masked by B-11: the test that covers it (`a_prompt_runs_one_real_turn_and_records_usage`) never ran, and the `--self-test` failure (`prompt failed: mesh not found: cannot stat session 'self-test.jsonl'`) was the first honest signal. Fixed by tolerating a missing session file in `run_turn` (empty history). Evidence: self-test output `prompt -> {...}` and `self-test complete`; `target\debug\zero-daemon.exe --self-test` exits 0.
- [X] **B-13** (low, fixed 2026-11-30) — `share_writes_a_bounded_artifact_and_refuses_traversal` asserted 31 bytes for the 29-byte artifact `"artifact bytes over the mesh\n"`; the handler and self-test agreed on 29. The test had never run to completion (B-11).
- [X] **B-14** (low, fixed 2026-11-30) — `the_pairing_json_fixture_carries_the_qr_fields` held a 62-character `peer_id` literal (31 `"ab"` pairs) where the Kotlin twin fixture and `FIXTURE_PEER_ID` (`"ab".repeat(32)`) are 64 — another scripted-edit corruption in the family of B-09. The test failed as soon as the bin target was tested. Fixed to the 64-char Kotlin value.
- [X] **B-15** (low, fixed 2026-11-30) — `cargo clippy -p zero-daemon --all-targets -- -D warnings` failed with `large_enum_variant`: the new `ProviderChoice::OpencodeServe` variant dwarfed `Scripted`. Fixed by boxing the variant (`OpencodeServe(Box<OpencodeServeOptions>)`). The daemon provider code had never been clippy-gated.
- [X] **B-16** (medium, fixed 2026-11-30) — Kotlin session crypto: `MeshSessionCrypto.open` let BouncyCastle's `InvalidCipherTextException` escape instead of converting it to the typed `ZeroError(PROTOCOL, "…authentication tag")` that `MeshSessionFrames.open` catches — so a tampered/wrong-AAD frame crashed the receive loop instead of being dropped. Evidence: `MeshCryptoTest.a_tampered_frame_fails_closed` / `wrong_aad_fails_closed` / `the_keys_bind_to_the_device_pair` failed with `unexpected exception type thrown; expected ZeroError but was InvalidCipherTextException`; the golden test also asserted `nextCounter == 0` after a seal. Fixed: the BC exception is caught and rethrown typed; the counter expectation is 1. All 9 `MeshCryptoTest` cases green.
- [X] **B-17** (high, fixed 2026-11-30) — `ZeroMeshdE2eTest` failed under the encrypted session with `ZeroError(zero.fnd.offline, "mac check in ChaCha20Poly1305 failed")`: the receive loop crashed on an AEAD failure (B-16's escape path) and `failPending` wrapped it as an offline error, failing every pending RPC. Fixed with B-16 plus a `droppedEncryptedFrames()` counter — a bad frame is dropped and retransmission repairs it.
- [X] **B-19** (high, fixed 2026-11-30) — the mesh server regenerated its X25519 ephemeral on every hello, so identical hello retries re-derived the server's session under a new server eph while the client had accepted the first welcome: both sides held different keys and dropped each other's sealed frames until the idle timeout. Evidence: `ZeroMeshdE2eTest` failed with `the mesh peer went idle` right after `welcomed by …`; the daemon E2E (single hello, immediate welcome) passed. Fixed: the server eph is minted once per client eph and cached on the peer (`PeerState.session_eph`), so identical retries re-derive the same session and re-send the same welcome. Both cross-language E2E suites green over the encrypted mesh after the fix.
- [X] **B-20** (medium, fixed 2026-11-30) — the CI `lint` jobs failed on every target: the hosted stable toolchain moved to clippy 1.100 since the 2026-11-25 green run, and `zero-mcp/src/auth.rs:2095`'s `Vec<(&str, Box<dyn Fn(&mut TokenBinding)>)>` now trips `type_complexity` under `-D warnings`. Fixed with a `BindingMutation` type alias; `cargo clippy -p zero-mcp --all-targets -- -D warnings` green, 28 auth tests green. The same toolchain also emits the new cargo 1.100 diagnostics (`unused workspace dependency` entries, `unused dependency zero-fs/zero-sched` in `zero-agent`, `unused field rust-version in workspace.package`) — recorded as **non-fatal warnings**: they predate this milestone's changes, removing dependencies carries cfg/feature risk, and they are left as a deliberate follow-up cleanup, not a gate failure.
- [ ] **B-22** (info, 2026-11-30) — the emulator smoke (T-PUB-26) reaches the manual pairing form but the final "Connect" tap does not fire its Compose onClick: taps on other buttons in the same screen work (the camera permission dialog opens), the tap coordinates are provably inside the clickable node's bounds (`[95,2197][985,2323]`), no form error or "token received" state ever appears, and `adb root` shows the pairing store stays empty. The screen also collected stray characters into the optional peer-id field from unrelated input events (which would fail peer validation until cleared). Looks like an interaction-layer artifact of blind `adb input` automation (IME/focus holdover) rather than an app defect, but that is **not proven**; needs either a visible-device run, an instrumented UI test, or `zero.mesh.debug` tracing in-process.
- [X] **B-23** (high, fixed and Linux-verified 2026-11-30) — `MachineKey::load_or_create` re-protected a legacy raw key on Windows (DPAPI rewrite) but on Unix returned it **unchanged**: a world-readable legacy key (0644) stayed 0644 and `restrict()` was never called from that path. Evidence: `the_key_file_is_owner_only_after_creation_and_migration` failed on every Unix CI target (`left: 420 right: 384`) while passing on Windows — the exact family mutation run 4 flagged as platform-blind, confirming the survivor was meaningful. Fixed: the unix migration path now applies `restrict(&path)` (0600), mirroring the Windows rewrite; WSL Ubuntu runs all 13 `machine_key` tests green, including the previously failing one.
- [X] **B-21** (medium, fixed 2026-11-30) — `zero-cli`'s `opencode_serve_cli` tests created their Halcyon workspaces with `tempfile::tempdir()`, which on Linux lands in `/tmp` — outside the home boundary the mode discovery enforces (`error zero.fnd.invalid_input: /tmp/.tmpXXX is outside the home boundary /home/runner`). All 4 mode-gated tests failed on Linux CI while passing on Windows. Fixed: the fixture now creates its workspace under `$HOME`/`%USERPROFILE%` (`tempdir_in(home)`); `cargo test -p zero-cli --test opencode_serve_cli` is 6/6 green and clippy is clean.
- [X] **B-18** (low, found and fixed 2026-11-30, Rust) — the carrier's `seal_frame` passed the frame header as AEAD additional data **before** updating its length field to the sealed length, so every client→server tag failed server-side. Evidence: `rpc_over_lossy_and_corrupting_udp_recovers` timed out; server debug log showed `open FAILED: the session frame failed its authentication tag` on every fragment. Fix: compute the sealed length (`payload + 12 + 16`) into the header before sealing; the full `zero-mesh` suite (274) and `zero-daemon` suite are green after the fix.

### External blockers

- The production CLI signing key and Play upload keystore must be minted offline
  by the release owner.
- Store URLs, the support email, listing graphics, and the physical-device
  sign-off are release-owner inputs.
- Free-model live turns need the OpenCode Console privacy opt-in described in
  B-08.
- TPM, Keychain, and OS-sandbox verification need Linux and macOS hosts (local
  or CI runners).
- The roughly 1,200 old-project deletions in the worktree are not part of this
  branch and must not be committed.

## M12 — Parity follow-ups (opened 2026-11-30)

The 2026-11-30 parity decision (T-PUB-18): the 41 deferred/out-of-scope rows
are accepted by the release owner in `docs/parity-acceptance.md` (enforced by
`cargo test -p zero-arch --test parity_acceptance`); the 61 partial rows stay
open and every one is named by exactly one follow-up task below or by an
already-open M4/M10/M11 task. Closing a task here means updating
`crates/zero-arch/data/parity.json` (then `cargo run -p xtask -- parity-doc
--write`) in the same change.

- **T-P12-01 Register the product surface actions.** Wire the library features
  that exist but are not reachable from any surface: `zero attach`, the
  `--follow-up` heartbeat delivery, `rlm_heartbeat` tool, `zero schedule add`,
  `auth list`, an interrupt/cancel action, and session rename. **Refs:**
  PUB-12, PAR-03. **Parity rows:** p1-agent-runtime-01,
  p1-long-running-and-background-work-01/02/03, p8-providers-and-auth-05,
  p8-other-parity-items-02, p8-cli-surface-to-match-03, p8-sessions-01 (rename).
  **Done:** every named action is invocable from the palette and the CLI, with
  a test that fails when the registration is removed.
- **T-P12-02 Permit-gated extension dispatch.** Wire MCP, extension, and
  subagent calls through the central policy evaluator; add per-tool
  allow/ask/deny rules with user/project scopes; ship the skill-package loader
  and the `McpIntegration` enable-by-login API. **Refs:** POL-03, TRU-04,
  MCP-18. **Parity rows:** p2-claude-code-parity-research-and-plan-04,
  p8-permissions-01, p8-permissions-02, p8-extensibility-01,
  p1-customization-03. **Done:** a bypass suite proves each dispatch path
  fails closed without a permit.
- **T-P12-03 Subagent runtime surface.** `rlm()` spawn returning a handle,
  live `list_subagents`/`delete_subagent`, a registry that survives a kernel
  restart, `agent_message` result delivery, named build/plan agents with a
  composer switch, and per-agent rule sets. **Refs:** SES-08, KRN-05, POL-11.
  **Parity rows:** p1-core-model-03, p1-core-model-04,
  p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-04, p8-agents-and-modes-01,
  p8-agents-and-modes-04. **Done:** a spawned subagent is listed, cancelled,
  and delivers its result to the parent; its permits never exceed the parent's.
- **T-P12-04 Provider adapter breadth.** Codex/Claude/Copilot subscription
  adapters, an Anthropic-messages adapter, custom headers, per-model override
  maps, a models.dev refresh pipeline, the `/models` flow, per-model variants
  and reasoning-effort settings, and the Go-format usage plan.
  **Refs:** PRV-01..PRV-10. **Parity rows:** p1-providers-and-models-01/02/
  04/05/07, p8-providers-and-auth-01/04. **Done:** each named adapter passes
  the conformance suite over recorded fixtures.
- **T-P12-05 Weaker-model behaviour contract.** Encode instruction precedence,
  evidence-before-completion, approach-change-after-failure, configured
  quality gates, and the unchanged-workspace no-rerun rule as one enforced
  contract. **Refs:** HAL-05, AUT-04, POL-07. **Parity rows:**
  p2-claude-code-parity-research-and-plan-06,
  p1-long-running-and-background-work-05. **Done:** a scripted fixture fails
  when each rule is removed.
- **T-P12-06 Session operations.** Distinct clone, git-backed workspace
  rollback, revert, share, and multi-session tabs. **Refs:** SES-02, EDT-09,
  TEL-01. **Parity rows:** p1-sessions-and-context-01,
  p1-safety-and-observability-02, p8-sessions-01 (revert/share), 03, 04.
  **Done:** each operation has a round-trip test.
- **T-P12-07 TUI surface completeness.** Subagent tray, the three distinct
  empty states with per-provider failure isolation, typed-input preservation
  across async refresh, HTML theme export, terminal title and notifications,
  and path autocomplete. **Refs:** TUI-05..TUI-14, ACT-03. **Parity rows:**
  p1-interfaces-01, p2-claude-code-parity-research-and-plan-02/03,
  p1-customization-05, p8-configuration-02, p8-other-parity-items-01.
  **Done:** golden frames and scripted input tests cover each state.
- **T-P12-08 Output modes and headless run.** Print, JSON, RPC, and ACP modes;
  a one-shot headless run mode; a `pair`-style browser link that drives a local
  session. **Refs:** ACT-16, SES-12, PUB-01. **Parity rows:** p1-interfaces-02,
  p8-programmatic-access-03, p8-interfaces-02. **Done:** each mode drives a
  scripted turn in CI without a terminal.
- **T-P12-09 Supervisor streaming and attach cache.** Stream opaque snapshot
  chunks to attached clients, the saved-session catalog subprocess, and a
  file-backed transcript cache above 4 MiB. **Refs:** SES-07, SES-08.
  **Parity rows:** p2-daemon-architecture-findings-daemon-md-05,
  p1-agent-runtime-02, p1-agent-runtime-07. **Done:** an attach over a >4 MiB
  transcript streams chunks with flat memory.
- **T-P12-10 Measurement breadth.** Transcript analyser for tool use and
  context growth, a CPU profiler, and fanout/serialization/throughput/RSS/
  50-worker stress budgets. **Refs:** TST-04, OBS-01. **Parity rows:**
  p2-measurement-tooling-as-research-01/02,
  p2-daemon-architecture-findings-daemon-md-08. **Done:** baselines recorded
  and enforced by `bench --check`.
- **T-P12-11 Audit and review-rule hardening.** A loop auditor over agent
  behaviour, a review rule against incidental/duplicate/label-restating
  assertions, and a vulnerability-report template that forbids real keys.
  **Refs:** TRU-02, TST-07, SR-02. **Parity rows:** p1-safety-and-observability-03,
  p2-code-review-rules-cursor-bugbot-md-06, p2-security-policy-old-security-md-03.
  **Done:** a fixture fails each rule when the check is removed.
- **T-P12-12 Config typing and model-data provenance.** Typed config sections
  (model/provider/agent/MCP/plugin/command/permission), a JSON/JSONC typed
  loader; verified third-party harness results marked separately from provider
  self-reports, the research source set recorded, and the five-tier research
  table. **Refs:** FND-04, MDL-01, MDL-08. **Parity rows:** p8-configuration-01,
  p2-model-classification-research-04/05/06. **Done:** the typed loader rejects
  unknown sections; provenance fields are populated and validated.
- **T-P12-13 Docs breadth and parity metadata.** Terminal-specific setup pages
  (tmux, Termux, Kitty, iTerm2, Ghostty, WezTerm, VS Code, Windows Terminal);
  preserve the original audit labels as data; reassess
  `p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-03` (obsolete TS-host
  architecture) for out-of-scope. **Refs:** PAR-03, PAR-04, DEL-12.
  **Parity rows:** p1-interfaces-05, p2-claude-code-parity-research-and-plan-01,
  p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-03. **Done:** every command
  block in the new pages runs in the docs CI job; parity.json updated with
  reasons.

Covered by already-open tasks instead of a new one: p1-core-model-01 and
p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-01 (T-TOOL-07, T-KRN-02,
T-KRN-05); p8-interfaces-01 and p8-cli-surface-to-match-02 (T-INST-02/03);
p8-interfaces-03 (T-PUB-03/T-PUB-26); p8-providers-and-auth-03 (T-PRV-05).

## Coverage checks

- Every requirement ID in `features.md` Part 10 appears in at least one task's
  **Refs**. `T-PAR-01` enforces this in CI.
- Every task belongs to exactly one milestone and lists at least one dependency
  unless it is the first task in its area.
- A task may not be marked `done` without its **Done** evidence recorded in the
  same change.
- Deferred work keeps its task and moves milestone; it does not disappear.
