# M11 evidence

Recorded 2026-11-30 on the Windows development host (branch
`ci/m0-m1-verification`) unless a command names another host. Every entry is a
command a reviewer can re-run; `[-]` entries name what is still open.

## T-PUB-20/23 — daemon runtime and real turns

- `cargo test -p zero-daemon`: 17 lib tests (including
  `a_prompt_runs_one_real_turn_and_records_usage`,
  `an_allowed_approval_runs_the_gated_turn_once`,
  `the_android_mode_field_selects_delivery_and_steer_is_refused`),
  2 process tests (`the_daemon_runs_stops_through_the_heartbeat_file_and_reports_it`,
  `the_self_test_prints_the_whole_loopback_flow_and_exits_zero`), 10 wire tests
  (`a_prompt_runs_one_real_turn_whose_transcript_the_client_reads_back`,
  `state_survives_a_daemon_restart`, …), 3 supervisor tests — all green.
- `target\debug\zero-daemon.exe --self-test` exits 0 and prints the whole
  loopback flow: pairing QR + JSON, first handshake denied pending owner
  approval, approval, welcome, `sessions.list`, a real scripted turn with usage
  (`input_tokens 21 / output_tokens 13`), transcript read-back, queue + cancel,
  a digest-bound gate denied then allowed, share, and the usage ledger tail.
  Defects found and fixed while producing this evidence: B-11 (test target did
  not compile), B-12 (`run_turn` refused the first prompt to a new session —
  the daemon could not serve any new session), B-13, B-15.
- Cross-language Android clause (2026-11-30, `BUILD SUCCESSFUL in 35s`):
  `ZERO_DAEMON_BIN=<repo>\target\debug\zero-daemon.exe .\gradlew.bat :core:test
  --tests ai.zero.core.e2e.ZeroDaemonE2eTest` — pair from the daemon's real
  `qr:`/`pairing json:` output → welcome → queued prompt → digest-bound gated
  prompt → `respondApproval` accepted (`resolvedMs=1796044630613`) → transcript
  (user + scripted reply) → usage ledger row for `e2e.jsonl` on disk → share
  artifact under `<data-dir>/inbox/` → daemon killed → client `Reconnecting` →
  relaunch → **transcript survived the restart (2 lines)** → terminal state.
  The harness surfaced and fixed three real contract gaps between the Kotlin
  client and the daemon: the `mode` delivery field was ignored (a queued prompt
  would have run), the approval receipt lacked the app's `accepted`/
  `resolved_ms` fields, and queue items lacked the required `id`.
  CI: `.github/workflows/e2e.yml` builds `zero-daemon` and exports
  `ZERO_DAEMON_BIN` on Linux and Windows.

## T-PUB-21/22 — mutation gate

- Run 4 (2026-11-30, Windows host, 72 min):
  `cargo mutants -p zero-secrets -f crates/zero-secrets/src/machine_key.rs -f crates/zero-secrets/src/credentials.rs -f crates/zero-secrets/src/vault.rs --jobs 6 --no-shuffle --output mutants.out/zero-secrets`
  → `218 mutants tested in 72m: 4 missed, 202 caught, 12 unviable` and **zero
  timeouts** (run 3 had 3). Footer evidence in
  `mutants.out/zero-secrets/mutants.out/{missed.txt,outcomes.json}`.
- Of the 4 misses: `machine_key.rs:248` (`PROTECT_FLAGS` `|`→`^`) is accepted
  as equivalent with its reason in `docs/mutation-testing.md`; the other 3
  (`credentials.rs:275`, `machine_key.rs:165`, `machine_key.rs:191`) mutate
  `#[cfg(unix)]` code that is not compiled on a Windows host — recorded as
  platform-blind, **not** equivalent, with the ubuntu-latest `mutation.yml`
  run as the adjudicator (the Linux suite asserts owner-only permissions
  directly).
- `cargo test -p zero-secrets`: 57 passed, 0 failed (boundary cases 11/12/13
  bytes; no `credentials.rs:255` mutant survives run 4, so both comparison
  mutants are killed) — T-PUB-22 closed.

## T-PUB-25 — signed CLI release set

- `cargo test -p zero-cli --test release_set -- --nocapture`:
  `a_real_release_set_signs_verifies_and_fails_closed_without_a_key` — assembles
  a signed release set around the **real cargo-built `zero` executable** with
  the SBOM from the **repository's real `Cargo.lock`**, verifies through the
  fail-closed `verify_embedded` path, survives a save/reload round trip,
  refuses a tampered manifest, and proves the missing-key refusal
  (`Unavailable` naming `ZERO_RELEASE_PUBKEY_B64`). 1 passed.
- The signing key in the test is a deterministic test seed; the production key
  is the release owner's offline input (T-PUB-30).

## T-PUB-29 — free-model opt-in proof

- The organisation's "Allow free endpoints that train on request data"
  toggle was enabled by the release owner (2026-11-30).
- `opencode serve --hostname 127.0.0.1 --port 4199` (v2.4.1) plus
  `$env:OPENCODE_SERVE_URL` / `$env:OPENCODE_SERVER_PASSWORD`:
  `cargo test -p zero-cli --test opencode_serve_live -- --ignored --nocapture`
  → `2 passed; 0 failed` in 27.92 s.
  - Probe: `mode: active`, `server_version 2.4.1`, exactly the ten documented
    free models.
  - **A real free-model turn**: `big-pickle` answered `Reply with exactly: pong`
    with `pong`, `latency_ms 27232`, usage 13,744 input / 4 output tokens,
    `cost_micros 0`.
- The pre-opt-in refusal now names the exact Console path:
  `zero-model`'s `assistant_error` appends it (asserted by
  `a_finished_error_message_is_typed_instead_of_an_empty_success`);
  `docs/opencode-serve.md` records both the refusal and the success.

## T-PUB-18 — parity acceptance

- Decision (release owner, 2026-11-30): accept the 40 deferred + 1 out-of-scope
  rows; keep the 61 partial rows open with named follow-ups.
- `docs/parity-acceptance.md` lists all 41 accepted rows with owner
  (Ruthvik-Anne) and date; enforced by
  `cargo test -p zero-arch --test parity_acceptance` → `3 passed; 0 failed`
  (missing-row, unknown-row, and no-blanket-partial-acceptance checks).
- The 61 partial rows are each named by exactly one M12 task (`T-P12-01`..`13`)
  or an already-open M4/M10/M11 task in `tasks.md`.

## Regression gates re-run after the fixes

- `cargo test -p zero-secrets` 57, `-p zero-mesh` 265 + 3 meshd-bin,
  `-p zero-cli` 98 lib + 22 integration + `release_set` 1, `-p zero-daemon`
  17+2+10+3 — all green.
- `cargo clippy -p zero-daemon -p zero-mesh -p zero-cli -p zero-secrets
  -p zero-model -p zero-arch --all-targets -- -D warnings` green.
- `cargo run -p xtask -- check-docs` (traceability 492/309/39 + docs),
  `check-arch` (24 crates, 23 edges), `check-parity` (133 items, 0 unassessed),
  `bench --check` (startup 715.34 ms, frame 3595.55 µs, attach 316.06 ms,
  memory 16.39 MB, session 184,890 B) — all OK.
