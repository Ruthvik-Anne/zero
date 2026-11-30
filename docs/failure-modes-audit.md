# Failure-mode audit: Zero against the SML checklist

**Checklist:** [`docs/sml-problems.md`](sml-problems.md) — "Exhaustive Failure Modes
Checklist for Small Language Models in Autonomous Software Engineering", 10 sections,
71 items.

**Scope:** the agent/model layer of the whole `zero` system: the loop, tool surface,
kernel bridge, policy path, model layer, review/verification, and the task/evidence
process that claims those are done.

**Method:** every checklist item was mapped to (a) a normative requirement in
`features.md` Part 10, (b) an architecture section, and (c) code. A status is only
"covered" if a mechanism exists *and* is reachable from the agent's execution path.
Documentation claims were checked against code, not accepted.

**Audit date:** 2026-11-28. Repo state: branch `ci/m0-m1-verification`, 24 crates,
297 `.rs` files, 186,647 LOC, ~2,270 tests, 279 task IDs.

**In one paragraph.** Zero has a strong safety harness wrapped around an agent that
cannot act. The policy evaluator, permits, deletion guard, journal, secrets handling,
review validation and scheduler are real and tested. But the agent's entire tool set
is `echo` and `read_file`; the kernel bridge is a stub that raises; two kernel effects
return success without doing anything; no tool argument is validated; and the task
ledger marks requirements done when the shipped code implements something else. The
checklist measures model behaviour on real work, and the system cannot yet do real
work, so 42 of 71 items are absent and the other 29 are partial. The first fix is not
a guardrail — it is a tool surface.

---

## Verdict

| | Count |
|---|---|
| **Covered** (mechanism exists, tested, reachable from the agent path) | **0 / 71** |
| **Partial** (a control exists but is a seam, a bound without a diagnosis, or not wired to the agent) | **29 / 71** |
| **Absent** (no requirement, no mechanism, or the mechanism is a stub) | **42 / 71** |

Zero is not weak because it lacks engineering. It is weak because **the engineering
is aimed at a system that does not exist yet**: a harness that safely gates effects
which the agent has no tools to request, and a task ledger that marks requirements
done when the shipped code does something else.

The five findings below are not checklist items; they are the reasons the checklist
scores the way it does.

---

## P0 findings

### P0-1. The agent cannot act. The "core tool set" is `echo` and `read_file`.

`features.md:3824` is unambiguous:

> **TOOL-02 Core set.** MUST load `ipython`, `tool_search`, `trash`, `web_search`,
> and `web_fetch` every turn and defer the rest.

The shipped core set is:

```rust
// crates/zero-agent/src/lib.rs:129-135
/// The core tool set loaded by the loop: echo and read-only file access.
pub fn tool_registry_with_core() -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    registry.register(Box::new(EchoTool));
    registry.register(Box::new(ReadFileTool::default()));
    registry
}
```

A full-repo scan for `impl Tool for` returns six implementations: `EchoTool`,
`ReadFileTool`, `CountingTool` (test), `FakeTool` (test), and two `WriteTool`s that
exist only inside `tests/`. There is **no** write, edit, patch, shell, test-runner,
trash, web, MCP, or Halcyon tool. `zero-kernel`, `zero-mcp`, `zero-web`, `zero-fs`,
and `zero-review` are not adapters to the `Tool` trait.

There is also no production composition root: `AgentLoop::new` is constructed only in
`crates/zero-agent/tests/*` and in `crates/zero-cli/src/line.rs`, which describes
itself as "Test-only". `zero-daemon` declares `zero-agent` as a dependency but never
imports it; its `prompt` RPC does one provider completion with no tools and no loop
(`crates/zero-daemon/src/mesh_serve.rs:12, 494-573`).

**Impact.** Every checklist item that depends on the agent changing a repository is
unreachable — not because the control is missing, but because the action is. A
small-model factory that can only echo and read cannot exhibit, or be protected
from, any of the failure modes in sections 1-9.

**And the ledger says it is done.** `tasks.md:530` marks `T-TOOL-01..T-TOOL-06`
**done**, and `docs/m4-evidence.md:72` gives the evidence as: *"core echo/read_file
load with metadata."* The requirement says five specific tools; the evidence names
two different ones; the task is closed.

### P0-2. The kernel bridge is a stub, and two kernel effects silently do nothing.

`KRN-02` (`features.md:3130`) says the kernel MUST preload web tools, `tool_search`,
`trash`, and Halcyon adapters. `crates/zero-kernel/src/jupyter.rs:276-303` preloads:

```python
def _zero_host(*args, **kwargs):
    raise PermissionError("host bridge unavailable in this kernel")
zero.web_search = lambda *a, **k: _zero_host("web_search", *a, **k)
zero.tool_search = lambda *a, **k: _zero_host("tool_search", *a, **k)
zero.trash = lambda *a, **k: _zero_host("trash", *a, **k)
```

Every preloaded tool raises. `docs/kernel.md:44-48` admits this ("raise a typed
permission error until a host bridge is installed"), which is honest — but
`tasks.md:531` still marks `T-KRN-01..T-KRN-05` **done**, with "preload" as evidence.

Worse, the host gate itself has two faux effects:

```rust
// crates/zero-kernel/src/host.rs:40-52
pub fn delete_file(&mut self, path: impl Into<PathBuf>, now_ms: i64) -> Result<()> {
    let request = HostRequest::File { op: FileOp::Delete, path: path.into() };
    execute_host_request(&mut self.engine, &request, now_ms, || Ok(()))   // <- does nothing
}

pub fn shell(&mut self, command: &str, now_ms: i64) -> Result<()> {
    let request = HostRequest::Shell { command: command.into() };
    execute_host_request(&mut self.engine, &request, now_ms, || Ok(()))   // <- does nothing
}
```

After a policy *allow*, `shell` returns `Ok(())` without running the command and
`delete_file` returns `Ok(())` without deleting. `read_file` and `write_file` do real
I/O; the other two report success. An agent (or a caller) that trusts the return value
believes an effect happened. This is the checklist's "Convincing Rationalizations"
failure, implemented in Rust.

`KernelHost` is used only by `crates/zero-kernel/tests/host_gate.rs`; `KernelClient`
only by `crates/zero-kernel/tests/ipykernel.rs`. Neither is wired to the agent.

### P0-3. The kernel is not confined, and one trust table says it is.

`crates/zero-kernel/src/jupyter.rs:242-257` spawns `python -m ipykernel_launcher`
with no `pre_exec`, no Landlock, no job object, no AppContainer, no network
namespace. A search for `landlock|job|appcontainer|sandbox|creation_flags` in that
file returns only `create_dir_all(workdir)`. The only confinement in the preload is a
counter that caps `subprocess.Popen` at eight concurrent children
(`jupyter.rs:285-298`); `os.system`, `open()`, `socket`, and direct `_zero_sp.Popen`
are all still available.

`docs/trust.md:11` says:

> | Kernel / shell | host requests only, no ambient authority | untrusted code |

That is false for the code as shipped. `docs/kernel.md:41-42` and
`docs/decisions/0001-sandbox.md` are honest ("the kernel does not claim more than it
enforces"; prototypes only), so the repo contradicts itself, and the security-relevant
table is the wrong one.

### P0-4. The traceability gate cannot detect a substituted requirement.

`crates/zero-arch/src/traceability.rs:244` (`check`) parses `features.md` and
`tasks.md` and verifies only that every task's `**Refs:**` tokens are valid IDs and
that every requirement ID appears in *some* task. It does not read the requirement
text, the task text, or the evidence.

Consequences, all confirmed:

| Requirement | Requirement says | Code does | Task state |
|---|---|---|---|
| `MCP-05` | Validate JSON Schema 2020-12 with `$ref` (`features.md:3360`) | Bounds + hash only; header says full validation "belongs to a later task" (`crates/zero-mcp/src/schema.rs:5-7`) | `T-MCP-05` is "Events" and is marked done (`tasks.md:747`) |
| `TOOL-02` | Load `ipython`, `tool_search`, `trash`, `web_search`, `web_fetch` | Loads `echo`, `read_file` (`lib.rs:129-135`) | `T-TOOL-01..06` done (`tasks.md:530`) |
| `KRN-02` | Preload web/`tool_search`/`trash`/Halcyon | Preloads stubs that raise (`jupyter.rs:276-303`) | `T-KRN-01..05` done (`tasks.md:531`) |
| `TST-11` | Fail a release that claims a feature without a passing AC | No AC is executed by any gate | "docs: close M6-M10 with the green 12-job run" |

This is the checklist's **Premature Disengagement** and **Convincing Rationalizations**
at project level. The gate that should catch it is string matching.

### P0-5. No tool argument is validated anywhere. MCP-05 is the one place it was specified.

No crate depends on `jsonschema`, `schemars`, `valico`, or `boon`. Tool arguments
arrive as `serde_json::Value` and each `Tool::call` parses them ad hoc:

```rust
// crates/zero-agent/src/loop.rs:178-183
args.get("text").and_then(|v| v.as_str()).map(str::to_string)
    .ok_or_else(|| ZeroError::new(ErrorCode::InvalidInput, "echo requires a string `text`"))
```

`call_with_permit` (`loop.rs:148-162`) checks the permit hash and class, then calls
`call_internal`, which calls the tool. No schema check sits between the model and the
handler. MCP server schemas get size/depth/node bounds and an FNV hash
(`zero-mcp/src/schema.rs`), not validation.

`class_of` also fails open: an unknown tool name is classified `ActionClass::Read`
(`loop.rs:142-144`), so policy sees a read and the call then 404s. No effect escapes,
but the audit row is wrong, and any future dispatch that trusts the class inherits it.

This is the checklist's highest-frequency model failure — "parsed, plausible, wrong",
key drift, negation inversion — landing directly in hand-written parsers.

### P0-6. There is no convergence control and no progress signal.

The loop bound is `for turn in 0..self.config.max_turns` (`loop.rs:418`), default 16
(`loop.rs:283`). `autonomy::Limits` adds 1,000,000 tokens, 10,000 steps, and 1 hour
(`autonomy.rs:399-403`), with no cost cap. A search for `oscillat` / `no_progress`
returns nothing. There is no repeated-call hash, no diff-hash oscillation check, no
"workspace unchanged" counter, and no success metric.

A run ends when the model emits no tool calls (`loop.rs:513`) or when turns run out
(`loop.rs:593-594`), which logs `Status{state:"max_turns"}` with no diagnosis.
**Declaring done after partial scaffolding is accepted by construction** — the
checklist's "Premature Disengagement" is the loop's normal exit.

### P0-7. Test integrity is unprotected in the main path, and patch verification is self-improvement only.

`crates/zero-types/src/protected.rs` protects home, drive roots, system dirs, `.git`,
`.zero`, audit, journal, credential store, and policy/trust files. **It does not
protect tests.** The agent can delete `tests/`, weaken assertions, or rewrite
`#[test]` bodies, and no audit row records it.

The one genuinely strong anti-reward-hacking control — `eval_suite.rs` + `self_improve.rs`
— applies only to a self-improvement candidate: type-level key separation (the public
task type has no `checks` field), a BLAKE3 suite hash, a trusted root, and a
no-regression delta. The main coding loop has none of it.

Patch verification has the same shape: `promotion.rs` has `MAX_CHANGE_FILES`,
`MAX_CHANGE_BYTES`, `ImmutableCore`, diff hashing, and rollback — for SI promotions.
Nothing in the agent path requires a failing-then-passing test, a root-cause
statement, or a mutation check on the patch's own tests.

### P0-8 (context). Halcyon mode, as implemented, cannot gate the agent.

Since the devtools (`tkb`, `epb`, `joker`, `marauder`, `gauntlet`) are tools *inside*
Zero, the question is whether Zero can host and gate them. It cannot:

- `zero-halcyon::adapters::ALL` detects three binaries (`tkb`, `joker`, `epb`) —
  not `marauder` or `gauntlet` (`adapters.rs:73`).
- There is no `Tool` implementation for any of them, and `zero-agent` does not depend
  on `zero-halcyon`.
- `behaviour.rs` can record a gate request (`request_gate`, `:327`), refuse a direct
  route, and refuse completion (`can_finish`, `:450`), but nothing in the loop calls
  `can_finish`. The only production use of `zero-halcyon` is `HalcyonGate` in
  `zero-daemon/src/providers.rs` and `zero-cli/src/opencode_serve.rs`, i.e. the
  free-model document check.

So "Halcyon mode on" today unlocks a provider path. It does not add tools, does not
gate completion, and does not touch the loop.

---

## The documented test/build stack is partly fictional

`architecture.md:366-367` states the stack as:

> `clippy`, `rustfmt`, `nextest`, `proptest`, `loom`, `miri`, `cargo-fuzz`,
> `criterion`, `cargo-deny`, and an SBOM

Present: `clippy`, `rustfmt` (CI), a hand-written SBOM in `release.yml:103`, and a
custom `xtask bench --check` gate.

Absent: `nextest` (CI runs `cargo test`), `proptest`, `quickcheck`, `loom`, `miri`,
`cargo-fuzz` (no `fuzz/` directory, no libFuzzer target), `criterion` (no dependency),
and `cargo-deny` (no `deny.toml`, no CI invocation). `docs/web.md:538` describes a
"fuzz-style loop" that mutates 256 bytes inside a ZIP central directory — a
deterministic test, not a fuzzer.

`architecture.md:7` still says "No implementation exists" next to a 186k-LOC tree.

None of this is fatal on its own. Together with P0-4 it means the architecture
document is not a reliable description of the build.

---

## Checklist matrix

Legend — **C** covered, **P** partial, **A** absent. "Reach" = reachable from the
agent loop as shipped.

### 1. Specification & planning

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 1.1 | Silent Spec Omission | A | No spec-clause→test mapping. `check_traceability` matches IDs only. Requirements are prose in `features.md` Part 10. | no |
| 1.2 | Ambiguity Hallucination | A | "unknown beats a guess" is a principle (`architecture.md:31`), not an AC. No open-question ledger, no contradiction detector. | no |
| 1.3 | Business Logic Inversion | A | No domain-rule oracle. `zero-review` checks security evidence, not semantics. | no |
| 1.4 | Non-Functional Requirement Blindness | P | Real harness budgets: `zero-sched::budget`, `zero-web` per-page cost, `autonomy::Limits`, `zero-types::limits`. Nothing requires *generated* code to meet an NFR. | partly |
| 1.5 | Dependency Ordering Inversion | A | `zero-tasks::store` has a DAG with cycle detection, but no ordering rule ("lock core types before UI"). | no |
| 1.6 | Scope Creep | A | `MAX_CHANGE_FILES`/`MAX_CHANGE_BYTES` exist only in `self_improve.rs`. No unrequested-file detector in the main path. | no |
| 1.7 | Monolithic One-Shot Collapse | A | Per-request `max_tokens` only; no per-patch file/byte cap, no placeholder detector (`// TODO`, `... existing code ...`). | no |
| 1.8 | Improper Task Granularity | P | `TaskLimits` exists in `zero-tasks`; no size heuristic, no reasoning-depth estimate. | no |

### 2. Fault localisation

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 2.1 | Early-Stage Fault Localisation Collapse | A | No stack-trace→file mapping, no "read the failing module first" requirement, no test-output localiser. `ReadFileTool` is the only inspection tool. | no |
| 2.2 | Identifier & Key Confusion | A | No key/ID registry, no external-vs-internal ID distinction, no cross-check. | no |
| 2.3 | Conditional Oversimplification | A | Mutation testing runs on Zero's own crates, not on agent patches. | no |
| 2.4 | Variable Scope Mismanagement | A | Rust's borrow checker covers part of this; no control for Go/TS output. | no |
| 2.5 | Cloud-Pattern Vestige Pollution | P | `zero-model::classify` grades models and enforces per-class floors (`MDL-04`); routing refuses a below-floor model for security/destructive work. This is real, but it constrains model choice, not prompt/architecture assumptions. | no |

### 3. Cross-stack & architectural drift

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 3.1 | Wire-Contract Drift | P | Genuine for Zero's own protocol: `protocol/golden/v1-*.json|bin`, `protocol/ts/reader.mjs` + `check.mjs`, CI `protocol-readers` job. Nothing for generated Rust/Go/React contracts. | partly |
| 3.2 | Error Semantics Mismatch | A | `zero-types::error` is rich for Zero; no cross-language error contract check. | no |
| 3.3 | Cross-Boundary State Desync | A | No shared-rule registry; business rules are not centralised. | no |
| 3.4 | DB Schema & Migration Neglect | P | `zero-store` has its own migrations and crash tests; nothing inspects generated schemas or index coverage. | no |
| 3.5 | FFI / IPC / Serialization Bottlenecks | A | No IPC cost model, no round-trip budget. | no |
| 3.6 | Environment & Build-Graph Fragility | P | `zero-arch::{deps,layers,manifest}` enforce Zero's own crate layering in CI. No hardcoded-path/port/dev-URL check on generated code. | no |
| 3.7 | Polyglot Idiom Bleed | A | No per-language idiom linter for output. | no |

### 4. Language-specific

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 4.1 | Rust: Panic Shortcuts | A | 669 `.unwrap()`/`.expect()` outside tests (338/331), 142 `panic!`, 9 `unreachable!`. No `clippy.toml`, no `#![deny(clippy::unwrap_used)]` anywhere. CI runs `-D warnings` only, which does not include restriction lints. | n/a |
| 4.2 | Rust: Borrow-Checker Thrashing | A | No clone/`Arc<Mutex>` density metric, no lint. | n/a |
| 4.3 | Rust: Async Runtime Deadlocks | P | `zero-types::sim` has a seeded interleaving explorer and a 10k-interleaving deadlock test; `zero-sched::locks` has lock tests. No `await_holding_lock` lint in CI. | n/a |
| 4.4 | Rust: Unsafe Escape Hatches | P | 62 `unsafe` occurrences (top: `zero-policy/src/sandbox.rs` 7, `xtask` 5, `zero-secrets/machine_key.rs` 4). No `#![deny(unsafe_code)]`, no `cargo-geiger`, no miri. | n/a |
| 4.5 | Go: Goroutine & Channel Leaks | A | No Go toolchain integration; no `go vet`/`-race` gate. | no |
| 4.6 | Go: Data Races on Maps/Slices | A | Same; no `-race`. | no |
| 4.7 | Go: Swallowed/Wrapped-Out Errors | A | No `errcheck`/`errors.Is` gate. | no |
| 4.8 | Go: Nil Interface & Pointer Traps | A | No gate. | no |
| 4.9 | React: Type-System Escape Hatches | A | No `tsc --noEmit`/eslint gate for generated TS; no `as any` detector. | no |
| 4.10 | React: `useEffect` Loops & Stale Closures | A | No React lint/eval. | no |
| 4.11 | React: Partial State Reconciliation | A | No UI state invariant tests. | no |
| 4.12 | React: Presentation & Spatial Grounding | A | No screenshot/DOM check for generated UI. (`zero-mm` has recording/computer-use slices, but they are unwired.) | no |
| 4.13 | React: Unvalidated Payloads / Silent Fallback | A | No runtime response validation in generated clients. | no |
| 4.14 | React: Happy-Path-Only UI | A | No loading/empty/error-state requirement. | no |

### 5. Structured output, reasoning, context

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 5.1 | Parsed, Plausible, Wrong | A | No schema validation at any tool boundary (P0-5); handlers hand-parse `Value`. | yes, unguarded |
| 5.2 | Format Compliance & Key Drift | P | Provider responses are parsed strictly and fail as `ProviderProtocol` (`zero-model/src/errors.rs:56`); tool calls become typed `ToolCall`. No repair loop, no diff-format validation, no key check. | yes |
| 5.3 | Token-Level Emphasis & Negation | A | No negative-constraint reinforcement; policy is the only "do not". No negation-inversion test. | no |
| 5.4 | Analysis Paralysis (Thinking Loops) | P | `max_tokens`, `Limits.max_tokens`, `max_time_ms` bound the spend; nothing detects repetition or forces a diff. | yes |
| 5.5 | Effective Context Collapse / Bleed | P | `compaction.rs`, `resume_window.rs`, `TOOL-06` lifetime exist; no check that architectural invariants survive compaction. | yes |
| 5.6 | Quantization Precision Degradation | P | Capability grades + floors (`classify.rs`, `MDL-04`) can refuse a low-grade model for sensitive classes. No quantization-specific eval. | no |
| 5.7 | Premature Disengagement | A | Loop ends on empty `tool_calls` (`loop.rs:513`); no build/test evidence required before done. | yes, by design |
| 5.8 | Rogue Batched Tool Calls | P | `DispatchBatch` re-evaluates pending calls on a mode change and leaves running calls alone (`dispatch.rs`). No barrier forcing result inspection before the next batch. | no |
| 5.9 | Reasoning Budget Mismatch | A | Flat `max_tokens`; no per-task thinking budget despite `classify.rs` task classes. | no |

### 6. Code modification & repo hygiene

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 6.1 | Diff Corruption & Truncation | A | No unified-diff parser/validator. `promotion.rs` applies a path-checked change set for SI, not model diffs. | no |
| 6.2 | Silent Regression Cascade | P | Workspace tests + weekly mutation run catch regressions in Zero's own code; no caller-graph analysis for a patch. | no |
| 6.3 | File-Scale Degradation | A | `ReadFileTool` caps at 64 KiB; no symbol index, no repo-size-aware retrieval. | no |
| 6.4 | Compounding Micro-Bugs | A | No property/invariant suite for generated code. | no |
| 6.5 | Dependency & Version Hallucination | P | `zero-model::pool` + `freshness` validate the *model* catalogue and refuse an expired snapshot. Nothing validates crate/npm versions. | no |
| 6.6 | Stale World-State Reasoning | P | `CommandJournal` journals before dispatch and reports `uncertain`; review ledger fingerprints re-read targets (`validate.rs:1-25`). Real, but only on paths that use them. | partly |

### 7. Algorithmic, performance, scale

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 7.1 | Asymptotic Complexity Blindness | A | No complexity lint, no load test, no N+1 detector. | no |
| 7.2 | Unbounded Memory & Buffer Growth | P | Strong harness caps: kernel output, monitor line/queue, web body, attach size, queue bytes. Not applied to generated code. | no |
| 7.3 | Missing Timeouts, Retries, Backpressure | P | Strong at harness level: provider retry policy, `zero-sched` backoff/breaker/admission, bounded queues. Not applied to generated code. | no |
| 7.4 | Toy-Input Overfitting | A | No fuzzer, no property corpus, no non-ASCII/timezone/large-payload fixtures for generated code. | no |

### 8. Verification, testing, reward hacking

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 8.1 | Test Cheating / Assertion Weakening | A | No test-path protection in `protected.rs`; no test-delta audit. SI holdout is protected; the main loop is not. | yes, unguarded |
| 8.2 | Tautological & Under-Specified Tests | P | `cargo-mutants` on `zero-secrets`, `zero-policy`, `zero-model`, weekly + on config change, fails on a missed mutant (`mutation.yml`). Excellent for Zero's own tests; not run on agent output. | no |
| 8.3 | Flaky Concurrency & Timing Tests | P | Deterministic interleaving explorer; but 57 `sleep` calls, including a 400 ms sleep to "give the kernel a moment to bind its sockets" (`jupyter.rs:255`). | n/a |
| 8.4 | Convincing Rationalizations | A | No control, and the repo exhibits it: three requirements marked done against different code (P0-4). | n/a |

### 9. Exploit patching & security

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 9.1 | High Baseline Vulnerability Density | P | `zero-review` is genuinely strong: hunt → independent verifier quorum → fingerprint stability → severity cap → coverage ledger (`validate.rs`, `ledger.rs`, `hunt.rs`). It validates *findings*, not generated-code density, and is not wired to the loop. | no |
| 9.2 | Missing Auth Hardening & Session Controls | P | Real for Zero: DPAPI machine key, keychain, credential tags, device-flow login, signed mesh membership. Absent for generated apps. | no |
| 9.3 | Symptom-Only Patching | A | Nothing requires a root cause or a fail-before/pass-after test. `self_improve` requires evidence refs; the main loop does not. | no |
| 9.4 | Incomplete Attack-Surface Coverage | P | `zero-review/ledger` has coverage units and an evidence bar; `security_suite::REQUIRED_EXTERNAL_SUITES` refuses a release without recorded SSRF/zip-slip suites. Coverage *of review*, not of parallel code paths. | no |
| 9.5 | Patch-Induced DoS | A | No malformed-input test requirement, no fuzzer, no panic-freedom gate on patches. | no |
| 9.6 | Trust-Boundary Confusion | P | Single policy evaluator with hash-bound permits (`call_with_permit`), secrets as tags, explicit workspace trust. Two concrete defects: `class_of` fails open to `Read`, and `trust.md:11` claims the kernel has no ambient authority (P0-3). | partly |
| 9.7 | Secret & Unsafe-Default Leakage | P | `RedactionEngine`, secret tags with transport substitution, `zero-web` secret checks, `security_suite` sink renderings. No scan of generated code for fallback secrets, `CORS *`, or disabled TLS verification. | no |

### 10. 24/7 factory & operations

| # | Item | S | Evidence | Reach |
|---|---|---|---|---|
| 10.1 | Unproductive Trajectory Spiral | A | No progress metric; only `max_turns` and `Limits`. | yes |
| 10.2 | Diff Oscillation | A | Zero hits for `oscillat` / `no_progress`; no patch-hash history. | yes |
| 10.3 | Model & Sampling Drift | P | Pins, per-role floors, model+version+params recorded per call, `freshness` drift report, `measured` outcome routing. Cannot pin weights/quantization; no behavioural regression eval for the coding loop. | no |
| 10.4 | State Drift Across Parallel Workers | P | `zero-sched` leases, fencing, owner election, banker's algorithm; `zero-tasks` claims + journal. No per-file lock or snapshot rebase. | no |
| 10.5 | Tool-Surface Overload | P | BM25 search, deferral, policy filtering, hygiene, telemetry all implemented and tested (`tools.rs`, `TOOL-01..12`). Exercised on 2-6 tools; no selection-accuracy eval; core set does not match `TOOL-02`. | yes |
| 10.6 | Sandbox Escape / Dirty Workspace | P | `zero-review` sandbox fails closed when detection fails; `monitor.rs` kills and reaps children; decisions/0001 has Landlock + job-object prototypes only, no network confinement. Kernel unconfined (P0-3). | partly |
| 10.7 | Prompt Injection via Untrusted Artifacts | P | `security_suite.rs`: fixed untrusted envelope, `assert_not_instruction`, policy-invariance check, redaction across sinks; `zero-web` labels fetched data. It is a seam — the loop consumes no web/MCP content. | no |

---

## What is genuinely strong

This is not a nihilistic repo. The following are real, tested, and better than most
production systems:

1. **One policy evaluator, hash-bound permits.** `Permit` is minted only by
   `PolicyEngine::authorize`; `call_with_permit` refuses a permit whose hash or class
   differs from the action (`loop.rs:148-162`); `call_internal` is private. The
   red-team suite (`tests/bypass.rs`) covers direct dispatch, kernel writes, and mode
   escalation.
2. **Deletion guard.** Parser-based, unwraps `sudo`/`env`/`sh -c`/`cmd /c`/PowerShell
   `-Command` to a bounded depth, errs toward blocking, and has POSIX/PowerShell/cmd
   coverage.
3. **Secrets as tags.** Values are substituted at the transport, never handed to the
   model; `security_suite` proves seeded values are removed before each sink shape.
4. **Journal-before-dispatch.** `CommandJournal` + `uncertain` reporting + resume
   windows is the right durability model, and `zero-store` has 1,000-injected-crash
   and hard-kill tests.
5. **Review validation.** Independent verifier quorum, fingerprint stability, and a
   severity cap are exactly the anti-rubber-stamp design the checklist asks for in
   §8/§9 — applied to security review.
6. **Mutation testing.** Weekly `cargo-mutants` on the three highest-risk crates,
   failing on a missed mutant, is a stronger test-integrity control than most repos
   have.
7. **Model routing with evidence.** Per-role floors, pins, measured routing with
   `min_samples`, cost preflight, and drift reporting on refresh.
8. **Scheduler safety.** Leases, fencing, owner election, banker's algorithm, cost
   budgets, and usage windows.
9. **CI breadth.** Six targets, `clippy -D warnings`, workspace tests, `xtask
   check-docs` / `check-arch` / `bench --check`, plus keychain, installer,
   protocol-reader, and docs jobs.
10. **Honest failure.** `sandbox.rs` fails closed; `review` refuses to run unconfined;
    `docs/trust.md` has a "What the sandbox does not do" section.

The asymmetry is the finding: **the harness safety layer is strong; the model-behaviour
quality layer — the subject of the checklist — is thin to absent.**

---

## Prioritised remediation

Ordered by what actually changes the factory's behaviour. Each item names the
requirement or task it closes.

1. **Ship a real tool surface through the existing permit path.** `write`, `edit`,
   `apply_patch`, `shell` (with the deletion guard), `run_tests`, `trash`,
   `web_fetch`, and MCP call. Until this exists, every §1-§9 control is theoretical.
   Closes `TOOL-02`; unblocks `TST-11` evidence.
2. **Make the kernel honest.** Either implement the host bridge or delete the preload
   and the `KRN-02` claim. Make `KernelHost::shell`/`delete_file` execute or return
   `Unavailable` — never `Ok(())` with no effect. Correct `trust.md:11`. Closes
   `KRN-02`, `KRN-05`; removes a faux-effect class.
3. **Validate arguments once, at `call_with_permit`.** Add `jsonschema` and validate
   `args` against `entry.meta.schema` before `call_internal`; do the same for MCP
   results. This closes `MCP-05` and every native tool in one edit. Fix `class_of` to
   return an error, not `Read`, for unknown names.
4. **Make traceability mean something.** `check_traceability` must parse the
   requirement text, reject a task ID reused for a different requirement, and require
   each done task's evidence to name a test that exists and passes in the same run.
   Fail on "belongs to a later task" inside a closed milestone. Closes the P0-4 class
   and `TST-11`.
5. **Add a convergence controller.** Track a hash of `(tool, args)` and of the
   workspace diff; on the third repeat or second diff flip, stop with a typed
   `no_progress` status and a diagnosis. Require a verification artifact before
   `Done`. Closes checklist 10.1, 10.2, 5.7.
6. **Protect tests and audit test deltas.** Add `tests/`, `*_test.rs`, `*.spec.*`,
   `*.test.*` to `ProtectedKind`; require an approval for any test-file write and
   record the diff in the audit. Closes 8.1.
7. **Panic discipline.** `clippy.toml` + `#![deny(clippy::unwrap_used,
   clippy::expect_used, clippy::panic)]` for non-test code, with per-module
   `#[allow]` and a reason. Closes 4.1.
8. **Spec→AC→test for generated work.** One AC ID per requirement line, one test per
   AC, and a CI gate that fails when an AC has no test. Closes 1.1, 1.2, and gives
   `TST-11` something to check.
9. **Wire the devtools as tools, not as detection.** Add `Tool` impls for `tkb`,
   `epb`, `joker`, `marauder`, `gauntlet` with `ActionClass` and output caps; route
   gates through `joker` and endpoints through `epb` as `behaviour.rs` already models;
   call `can_finish` from the loop. Closes `HAL-04`, `HAL-05`, and the user's intent
   that these are tools inside Zero.
10. **Fix the documentation drift.** `architecture.md:7` ("No implementation exists")
    and the seven-tool build stack at `architecture.md:366-367` are false. Either
    implement or delete.

---

## Limits of this audit

- No Halcyon adapter was used. `tkb`, `joker`, `epb`, `marauder`, and `gauntlet` are
  tools *inside* Zero, not scanners of it; `epb` was not run against Zero. The
  findings above come from source, tests, and docs only.
- "Reachable" was judged from `AgentLoop::new` construction sites and `impl Tool for`
  implementations. If a branch outside this checkout wires the loop, the reach column
  changes; the missing tools do not.
- Line numbers are from this checkout and will drift.
- The checklist's Go and React sections are scored against Zero's *output* capability.
  Zero contains no Go or React, so those items are absent by construction, not by
  regression.
- Test counts (~2,270) and LOC (186,647) are as reported by the tree at audit time,
  not independently re-run.

## Reproduce

```powershell
# core tool set vs TOOL-02
Select-String crates/zero-agent/src/lib.rs -Pattern 'tool_registry_with_core' -Context 0,6

# every Tool implementation
Get-ChildItem crates -Recurse -Include *.rs |
  Select-String 'impl Tool for'

# no production loop construction
Get-ChildItem crates -Recurse -Include *.rs |
  Select-String 'AgentLoop::new'

# MCP-05 admission
Get-Content crates/zero-mcp/src/schema.rs -TotalCount 8
Get-Content docs/mcp.md | Select-Object -Skip 2001 -First 4

# faux kernel effects
Get-Content crates/zero-kernel/src/host.rs | Select-Object -Skip 38 -First 16

# panic density (production only, pre-#[cfg(test)])
# and the missing lints
Get-ChildItem crates -Recurse -Include *.rs |
  Select-String '\.unwrap\(\)|\.expect\(' | Measure-Object

# no schema validator anywhere
Get-ChildItem crates -Recurse -Filter Cargo.toml |
  Select-String 'jsonschema|schemars|valico'

# no convergence detector
Get-ChildItem crates -Recurse -Include *.rs |
  Select-String 'oscillat|no_progress'
```
