# Parity acceptance ledger (T-PUB-18)

Generated from `crates/zero-arch/data/parity.json`: every Part 1/2/8 item whose
state is **Deferred** or **OutOfScope** is accepted by the release owner with a
date, per the 2026-11-30 decision. Partial rows are NOT accepted here; they stay
open and are tracked by the named follow-up tasks in `tasks.md` (M12).

Enforced by `cargo test -p zero-arch --test parity_acceptance`: the test
fails when a deferred/out-of-scope row is missing from this ledger, when a
row lacks the owner or the date, or when this ledger names an unknown item.

Acceptance means: the gap is a deliberate product decision for this release,
recorded by the owner below. Any item can be reopened by moving it back to
Partial (or Implemented) in `parity.json` with an updated reason and a task.

Owner: **Ruthvik-Anne** (repository and release owner). Date: **2026-11-30**.

| ID | State | Accepted | Reason recorded at acceptance |
|---|---|---|---|| `p1-agent-runtime-08` | Deferred | 2026-11-30 Ruthvik-Anne | No per-attachment event queue or backpressure: the supervisor has no client event stream yet, so a blocked client cannot be isolated. |
| `p1-agent-runtime-09` | Deferred | 2026-11-30 Ruthvik-Anne | No two-phase prepare/validate/commit path for updates across workers; `zero update` swaps files atomically but does not coordinate a live daemon tree. |
| `p1-core-model-02` | Deferred | 2026-11-30 Ruthvik-Anne | No `/refine`, durable supplemental-prompt/memory store, or snapshot rollback for harness updates. zero-agent::self_improve is the narrower evaluate/promote loop, not the Continual Harness. |
| `p1-customization-01` | Deferred | 2026-11-30 Ruthvik-Anne | No SKILL.md loader or Python-backed skill installation. Monitor definitions can name a skill trigger, but no skill executor exists. |
| `p1-customization-02` | Deferred | 2026-11-30 Ruthvik-Anne | The action registry supports namespaced extension actions only; there is no extension lifecycle, renderer/widget/editor API, or session-navigation extension surface. |
| `p1-customization-04` | Deferred | 2026-11-30 Ruthvik-Anne | No npm/git/local package installer, convention directories, dependency resolution, filtering, or enable/disable. |
| `p1-customization-07` | Deferred | 2026-11-30 Ruthvik-Anne | No project/user prompt-template store, argument binding, or loading rules. |
| `p1-interfaces-03` | Deferred | 2026-11-30 Ruthvik-Anne | No JS/TS SDK, `AgentSession`/`ResourceLoader` API, or in-process run mode. |
| `p1-interfaces-04` | OutOfScope | 2026-11-30 Ruthvik-Anne | Deliberately replaced by the four product verbs plus machine-level lifecycle (features.md Part 8, CLI surface); the old broad verb list becomes actions, and most replacement actions are not registered yet. |
| `p1-long-running-and-background-work-06` | Deferred | 2026-11-30 Ruthvik-Anne | No `agent_message.list_agents/send`, delivery receipts, size/rate limits, or family broadcast. The local MessageQueue covers steer/follow-up for one session only. |
| `p1-providers-and-models-03` | Deferred | 2026-11-30 Ruthvik-Anne | No Azure OpenAI, Bedrock, or Vertex adapters; an OpenAI-compatible endpoint can be configured manually where the vendor exposes one. |
| `p2-claude-code-parity-research-and-plan-08` | Deferred | 2026-11-30 Ruthvik-Anne | No feature-flag gate: Vim mode, suggestions, voice input, per-shell backgrounding, status scripts, agent teams, worktree orchestration, and computer use are absent; the Android remote control is M9 todo. |
| `p2-code-review-rules-cursor-bugbot-md-01` | Deferred | 2026-11-30 Ruthvik-Anne | No migration-scaffolding lint; zero-review covers security review findings, not this code-review rule. |
| `p2-code-review-rules-cursor-bugbot-md-02` | Deferred | 2026-11-30 Ruthvik-Anne | No lint for options or constants with one legal value at every call site. |
| `p2-code-review-rules-cursor-bugbot-md-03` | Deferred | 2026-11-30 Ruthvik-Anne | No dead-export check for symbols, fields, or methods with zero non-test consumers. |
| `p2-code-review-rules-cursor-bugbot-md-04` | Deferred | 2026-11-30 Ruthvik-Anne | No duplicate-condition or equivalent-predicate lint. |
| `p2-code-review-rules-cursor-bugbot-md-05` | Deferred | 2026-11-30 Ruthvik-Anne | No comment lint; comment style is review-only and not enforced. |
| `p2-daemon-architecture-findings-daemon-md-04` | Deferred | 2026-11-30 Ruthvik-Anne | The protocol has event frames, not compact start/delta/end payloads, and there is no worker-to-supervisor delta stream. |
| `p2-daemon-architecture-findings-daemon-md-06` | Deferred | 2026-11-30 Ruthvik-Anne | No per-attachment backpressure; there is no attachment event stream to bound. |
| `p2-daemon-architecture-findings-daemon-md-07` | Deferred | 2026-11-30 Ruthvik-Anne | Signed updates verify and swap atomically, but there is no non-destructive prepare/validate aggregate before stopping workers. |
| `p2-measurement-tooling-as-research-03` | Deferred | 2026-11-30 Ruthvik-Anne | No installer render test at multiple terminal sizes; the installer scripts themselves are T-INST-02/03 todo. |
| `p2-measurement-tooling-as-research-04` | Deferred | 2026-11-30 Ruthvik-Anne | No browser-bundle smoke check; the web UI is server-rendered and has no bundled client to smoke-test. |
| `p2-model-classification-research-01` | Deferred | 2026-11-30 Ruthvik-Anne | The model pool seeds per-axis grades but does not compute the 50/40/10 coding/reasoning/instruction rubric. |
| `p2-model-classification-research-02` | Deferred | 2026-11-30 Ruthvik-Anne | No relative percentile binning over a score distribution; tiers are cost bands. |
| `p2-model-classification-research-03` | Deferred | 2026-11-30 Ruthvik-Anne | No coding-exceeds-reasoning demotion rule. |
| `p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-01` | Deferred | 2026-11-30 Ruthvik-Anne | The agent exposes a deferred native tool catalogue (BM25 search/activation), not one model-facing `ipython` tool. |
| `p2-rlm-runtime-findings-rlm-md-rlm-runtime-md-02` | Deferred | 2026-11-30 Ruthvik-Anne | No subagent admission/spawn API returning a handle. |
| `p2-security-policy-old-security-md-01` | Deferred | 2026-11-30 Ruthvik-Anne | No SECURITY.md or private vulnerability-disclosure policy exists in the rewrite. |
| `p2-security-policy-old-security-md-02` | Deferred | 2026-11-30 Ruthvik-Anne | No vulnerability-report template or required impact/reproduction fields. |
| `p2-security-policy-old-security-md-04` | Deferred | 2026-11-30 Ruthvik-Anne | No release support policy stating which branches and versions receive fixes. |
| `p8-agents-and-modes-02` | Deferred | 2026-11-30 Ruthvik-Anne | No general-purpose subagent or mention invocation. |
| `p8-agents-and-modes-03` | Deferred | 2026-11-30 Ruthvik-Anne | Roles exist for model assignment, but there is no user-defined agent with its own prompt, tools, and permissions. |
| `p8-configuration-03` | Deferred | 2026-11-30 Ruthvik-Anne | Config resolves arbitrary keys; there are no typed model/provider/agent/MCP/plugin/command/permission sections. |
| `p8-extensibility-02` | Deferred | 2026-11-30 Ruthvik-Anne | No LSP client, formatter integration, or diagnostics collection. |
| `p8-other-parity-items-05` | Deferred | 2026-11-30 Ruthvik-Anne | No localisation layer or message catalogue; user-facing strings are English literals. |
| `p8-other-parity-items-07` | Deferred | 2026-11-30 Ruthvik-Anne | No GitHub issue or pull-request integration. |
| `p8-other-parity-items-08` | Deferred | 2026-11-30 Ruthvik-Anne | No Dockerfile or container deployment; packaging is T-INST-02/03 todo. |
| `p8-programmatic-access-01` | Deferred | 2026-11-30 Ruthvik-Anne | No `serve` HTTP API or OpenAPI description; the web UI is loopback-only. |
| `p8-programmatic-access-02` | Deferred | 2026-11-30 Ruthvik-Anne | No JS/TS or Python SDK and no ACP stdio server. |
| `p8-programmatic-access-04` | Deferred | 2026-11-30 Ruthvik-Anne | No VS Code, JetBrains, or Zed/ACP integration. |
| `p8-sessions-05` | Deferred | 2026-11-30 Ruthvik-Anne | No share links or local share/pair flow; the loopback web UI is not a share mechanism. |
