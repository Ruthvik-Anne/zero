# The zero daemon

`zero-daemon` is the runnable daemon behind the Zero mesh RPC contract
(T-PUB-01, PUB-01, PUB-03). The `zero-meshd` binary in `zero-mesh` proves the
wire with a model-free file handler; `zero-daemon` is the real one: it owns a
data directory, runs one real model turn per `prompt`, records usage and cost
in a ledger, gates turns behind digest-bound mobile approvals, and exposes
start/stop/status through the `zero` CLI. This document is the operator
contract: architecture, data layout, provider configuration, gate semantics,
CLI verbs, the exact RPC surface, self-test evidence, and the honest
limitations.

## Architecture

```text
 Android / MeshClient                zero CLI                    operator
      |  ZMST over UDP                   |                          |
      v                                  v                          v
 +---------+  hello/welcome   +---------------------+      zero service start/stop/status
 | zero-   |<---------------->| MeshServer          |               |
 | daemon  |   (zero-mesh)     |  + DaemonMeshHandler|      spawn / heartbeat file
 | (this   |                  |  |  sessions/*.jsonl |               |
 |  crate) |  JSON RPC streams |  |  queue.jsonl     |               v
 +---------+----------------->|  |  metrics.jsonl    |      <data-dir>/daemon.json
      |                       +---------------------+        <data-dir>/daemon.stop
      v                                  |
 Provider::complete                     v
  - ScriptedProvider (deterministic)     Heartbeat every ~1 s;
  - OpencodeServeProvider + HalcyonGate  stop poll every step (~50 ms)
```

- **Transport**: the daemon binds a `zero_mesh::mesh_endpoint::MeshServer`
  over the loopback-first [`UdpCarrier`]. The handshake, join-token, and
  approval flow, the ZMST framing, and the JSON RPC envelope are owned by
  `zero-mesh`; see `docs/mesh.md` for the wire contract and the security
  boundary (session frames are sealed with `zero_mesh::session` — X25519 +
  HKDF + ChaCha20-Poly1305 — while handshake control frames and ack
  metadata stay in the clear; non-loopback bind is an explicit `--lan`
  opt-in).
- **Handler**: `zero_daemon::mesh_serve::DaemonMeshHandler` implements the
  `MeshHandler` trait over the data directory. It is synchronous: one `step`
  of the server loop serves one datagram, and one `prompt` runs one provider
  turn inside that step.
- **Providers**: `zero_daemon::providers` builds the configured provider —
  the deterministic `ScriptedProvider`, or the real
  `OpencodeServeProvider` behind a `HalcyonGate` for the documented free
  OpenCode models.
- **CLI**: `zero service start/status/stop` in `crates/zero-cli` drives the
  daemon through its heartbeat file; the service unit rendering (INST-05) is
  unchanged and still available for install-time use.

## Data layout

Everything the daemon owns lives under `--data-dir` (default `.zero-daemon`):

| Path | Contents | Bound |
|---|---|---|
| `sessions/<name>.jsonl` | one JSON object per line: `seq`, `role`, `text`, `at_ms` — the same format `zero-meshd` reads; created on demand by the first prompt | 4 MiB read bound; a session at the bound refuses new turns |
| `queue.jsonl` | durable queue ledger: `{"type":"queued","seq",…}` and `{"type":"cancel","seq",…}` records, replayed at startup | 256 KiB read, 256 pending items |
| `metrics.jsonl` | usage ledger, one record per turn: `at_ms`, `session`, `provider`, `model`, `input_tokens`, `output_tokens`, `cost_micros`, `latency_ms` | 4 MiB; a turn is refused before it runs when the ledger is full, so every recorded turn has its usage |
| `inbox/<name>` | artifacts from `share` | 256 KiB per artifact |
| `owner-key.json` | the owner Ed25519 seed (base64), the same file format `zero-meshd` uses | created if absent |
| `membership.json` | approved and pending devices | saved periodically |
| `join-token.json` | the single-use join token | re-minted when expired or used up |
| `daemon.json` | the heartbeat `zero service status` reads: `pid`, `port`, `bind`, `provider`, `model`, `state` (`running`/`stopped`), `ts_ms` | rewritten every ~1 s |
| `daemon.stop` | the stop request `zero service stop` writes; the daemon removes it and exits | — |

A restart rebuilds the handler from exactly these files: sessions, the queue,
and the ledger survive. Approval challenges are in-memory by design (see
[approvals](#approvalrespond) below).

## Provider configuration

```
zero-daemon --data-dir DIR [--bind IP] [--port P] [--lan]
           [--provider scripted|opencode-serve] [--model ID]
           [--owner-key PATH] [--token PATH] [--auto-approve]
           # opencode-serve only:
           [--workspace PATH] [--project-id ID] [--pins PATH]
           [--trust-workspace] [--allow-remote]
           [--self-test]
```

- `scripted` (default): `zero_model::ScriptedProvider`, model
  `scripted-1` unless `--model` overrides. It always answers with a fixed
  reply and names itself in that reply. Use it for the self-test, the test
  harness, and development.
- `opencode-serve`: the real free-model provider. The base URL comes from
  `OPENCODE_SERVE_URL` (default `http://127.0.0.1:4096`) and the basic-auth
  password from `OPENCODE_SERVER_PASSWORD`; a non-loopback server needs
  `--allow-remote` because that API can run shell commands.

### Gate semantics (PUB-13)

The opencode-serve provider is constructed together with a
`zero_halcyon::HalcyonGate` bound to:

- **the pinned key set** — `--pins PATH`, default
  `<config dir>/halcyon-pins.json`; an unreadable or invalid file refuses
  startup;
- **the project identity** — `--project-id` or `ZERO_HALCYON_PROJECT_ID`;
  missing is a typed startup refusal;
- **the workspace** — `--workspace`, default the working directory;
- **the workspace-trust decision** — `--trust-workspace` trusts exactly that
  directory; without it the gate is constructed with an empty trust set and
  fails closed.

The daemon refuses to start when the gate cannot be constructed (pins,
project identity, or a model that is not a documented free OpenCode model).
Every turn then re-checks the gate inside
`OpencodeServeProvider::complete`, before the first socket call, so a mode
that expired or was revoked since the last turn stops the next one and the
failure surfaces as the mesh `denied` code with the gate's reason. The gate
cannot be bypassed from the daemon crate: the provider owns the check.

## CLI verbs

```
zero service status                 # pid, port, bind, provider, model, last seen
zero service start [--data-dir DIR] [--port P] [--provider scripted|opencode-serve]
                   [--model ID] [--lan]
zero service stop                   # writes the stop file, waits for confirmation
```

- `status` reads `<data-dir>/daemon.json`. No file: `service: not
  installed`. A stale or `stopped` heartbeat is reported as such. A
  heartbeat is treated as live for 10 seconds.
- `start` validates the flags, refuses a duplicate start, resolves
  `zero-daemon` next to the `zero` executable, spawns it detached, and waits
  up to 10 s for the heartbeat to confirm. When the binary is missing or the
  spawn fails it prints the exact command to run instead — honestly, without
  pretending the service started. A provider that refuses to start (for
  example an unconstructible Halcyon gate) makes the daemon exit at startup,
  which `start` reports.
- `stop` requires a live heartbeat, writes `<data-dir>/daemon.stop`, and
  waits up to 10 s for the daemon's `stopped` confirmation. With no
  heartbeat it answers `zero.fnd.unavailable`.
- The start/stop/status logic that touches files lives in
  `zero_cli::service` and stays execution-free (its own test enforces that);
  the single process spawn lives in the CLI shell.

## The RPC contract

The wire is exactly the one in `docs/mesh.md`: the ZMST frame, the
hello/welcome/denied handshake with a single-use join token and owner
approval, and the `{"id","method","params"}` JSON envelope. `zero-meshd` and
`zero-daemon` speak the same envelope; the method behaviours below are this
daemon's contract. Error codes are the mesh codes (`denied`, `invalid`,
`limit`, `not_found`, `timeout`, `io`, `unsupported_method`, `internal`).

- **ZeroError mapping**: policy refusals (including approval denials,
  expiries, and replays) are `denied`; provider backend failures keep their
  message under `io`; timeouts are `timeout`. The mesh code set is coarse —
  the message text always carries the provider or gate reason verbatim.

### `sessions.list`

Params: `null`. Returns an array of `{name, bytes, modified_ms}` for every
`sessions/*.jsonl`, sorted by name, capped at 1024 entries.

### `transcript`

Params: `{"name": "s.jsonl", "cursor": "4"?, "limit": 2000?}` — `cursor` is
the line index to resume from (number or numeric string), `limit` is the page
size, capped at 10 000. Returns
`{"name", "count", "total", "lines": [<JSON objects>], "next_cursor"}` where
`next_cursor` is the next line index or `null` at the end of the file. A
missing session is `not_found`; a session above 4 MiB is `limit`.

### `prompt`

Params:

```json
{"name": "s"?, "text": "…", "role": "user"?,
 "delivery": "run"|"queue"?, "gate": {"device": "<device id>"}?}
```

- `name` (or `session`) defaults to `default.jsonl`; a plain file name, with
  `.jsonl` appended when missing; created on demand. `role` may only be
  `user` — the daemon runs user turns.
- `delivery: "run"` (default) runs **one real turn**: the transcript is read
  back as messages (`user`/`assistant`/`system` lines; other roles are kept
  for the client but not sent), the new user text is appended to the message
  list, and the configured `Provider::complete` is called with the
  configured model id. On success the user and assistant lines are appended
  to the session file and one usage record lands in `metrics.jsonl`. Nothing
  is written when the provider fails — a failed turn leaves the session and
  the ledger untouched. The ack:

```json
{"session": "s.jsonl", "queued": false, "seq": <user line seq>,
 "text_chars": 17, "model": "…",
 "usage": {"input_tokens": 31, "output_tokens": 17, "cost_micros": 5},
 "latency_ms": 12}
```

  The client reads the assistant text back with `transcript`; there is no
  streaming to the client (see limitations).
- `delivery: "queue"` appends a durable queue record and returns
  `{"session", "queued": true, "seq"}`. Bounds: 256 pending items, 256 KiB of
  ledger; over either, `limit`.
- `gate` mints a digest-bound approval challenge and runs nothing; see
  below.

Prompt text is bounded to 64 KiB; a session at the 4 MiB bound refuses new
turns; a full usage ledger refuses the turn before it runs.

### `queue` / `cancel`

`queue` (optional `name`/`session` filter) returns
`{"count", "items": [{"seq", "session", "text", "state": "pending"}]}` from
the persisted ledger, in queue order. `cancel {"seq"}` marks the item
cancelled, appends the cancel record, and is idempotent.

### `approval.respond`

A gated prompt (`gate: {"device": …}`) builds a `zero-policy` `MobileAction`
(`action_id: "mesh.prompt"`, class `read`, the session, and the text in the
arguments), mints an `ApprovalChallenge` (5-minute TTL), stores it, and
answers:

```json
{"session": "s.jsonl", "queued": true, "awaiting_approval": true,
 "challenge": {"id": "ma-…", "digest": "<blake3 hex>",
               "created_ms": …, "expires_ms": …, "nonce": "…"}}
```

The client approves or denies with `zero_policy::approve` (the same function
the Android app uses) and sends the resulting `MobileApproval` record as the
`approval.respond` params. The daemon verifies it with
`MobileApprovalStore::verify` against **its own** copy of the action:

- the digest is recomputed from the daemon's action, so a changed argument
  cannot ride an old approval;
- the decision must be `allow` — a denial returns `denied` and never runs the
  turn;
- the approval's `device_binding` must equal the device the gate was minted
  for;
- the nonce is consumed on success, so every approval is single-use;
- an expired challenge is `denied`.

On success the gated turn runs exactly like `delivery: "run"` and the ack
carries `"approved": true`. The gate is spent either way: a denial or a
consumed approval cannot be replayed (`not_found`).

**Honest gaps**: the daemon's turn engine does not yet gate *policy classes*
of tool calls (there is no tool execution yet), so the gated prompt is the
demonstration of the approval semantics; the action class is labelled `read`
as the least-privileged tag. Challenges live in memory: a daemon restart
drops pending gates (their TTL was minutes anyway). The consumed-nonce set
is in-memory per daemon lifetime, matching `mobile_approval`'s design.

### `share`

Params: `{"name": "note.txt", "content": "…"}` writes `<data-dir>/inbox/…`,
bounded to 256 KiB. Symlinks and path traversal are refused with `invalid`.

### `steer` — not implemented

Returns `unsupported_method`: the daemon executes one synchronous turn per
prompt and has no running-turn boundary to steer at yet. Send a follow-up
prompt instead. This will change when turns move to a background worker.

### `secret.submit` — not implemented

Returns `unsupported_method`: no credential store is wired to the mesh
handler, so nothing is stored **and nothing is logged**. Wire the
credential store before enabling this method; do not accept secrets into a
daemon whose peer has not negotiated a session (a client that offers no
ephemeral still rides plaintext).

## Self-test

```
zero-daemon --self-test [--data-dir DIR]
```

Runs the whole loopback flow against a fresh `<data-dir>/self-test` scratch
directory with the scripted provider and prints every step as evidence:
handshake denial, owner approval, welcome, `sessions.list`, one real `prompt`
(with usage), `transcript` read-back, queue/cancel, a denied then an allowed
digest-bound approval, `share`, the `steer`/`secret.submit` typed refusals,
the `metrics.jsonl` tail, and the transport stats. The process test in
`crates/zero-daemon/tests/daemon_process.rs` runs it as a subprocess and
asserts the markers, so the printed output is part of the contract. Example
output (loopback, abridged):

```text
zero-daemon listening on 127.0.0.1:53743 (provider scripted, model scripted-1)
join payload: zero-join:v1:…:…
first handshake denied (expected): device `…` is pending owner approval on the host
approved device: …
second handshake: welcome
sessions.list -> []
prompt -> {"session":"self-test.jsonl","queued":false,…,"usage":{"input_tokens":21,…}}
transcript -> {"name":"self-test.jsonl","count":2,…}
denied approval (expected): code=denied message=approval … was not accepted: …
approval.respond -> {"session":"self-test.jsonl","approved":true,…}
share -> {"path":"…\\inbox\\self-test.txt","bytes":31}
steer error (expected): code=unsupported_method …
metrics.jsonl tail -> {"at_ms":…,"session":"self-test.jsonl","input_tokens":21,…}
self-test complete
```

## Limitations (honest)

1. **No tool execution yet.** A turn is one provider completion; the agent
   loop, tools, and policy classes are not wired into the mesh handler. The
   approval gate therefore demonstrates mobile-approval semantics, not tool
   gating.
2. **`steer` and `secret.submit` are typed refusals**, as documented above.
3. **Session frames are encrypted; handshake metadata is not (2026-11-30).**
   Both endpoints now run `zero_mesh::session`: the handshake carries one
   X25519 ephemeral per side, HKDF derives keys bound to both device ids,
   and every data fragment travels as a sealed `KIND_SECRET`
   ChaCha20-Poly1305 frame with a 64-entry anti-replay window. What stays in
   the clear by design: the hello/welcome/denied control frames and the
   ack/keepalive/close metadata (stream ids and fragment indexes, never
   prompt or transcript content). A client that offers no ephemeral still
   pairs in plaintext, which keeps the legacy loopback peer working.
4. **No streaming to the client.** A turn completes inside one RPC; the
   client re-reads the transcript. Multi-minute turns block the single
   server loop, so keepalives from other peers are not answered while a
   turn runs.
5. **Approval challenges are in-memory** and the consumed-nonce set resets
   on restart, as noted above.
6. **The mesh handler has no peer context.** `MeshHandler::handle` receives
   only the method and params, so the device binding of a gate is the id the
   requesting client declared in `gate.device`; the digest binding and the
   handshake membership still constrain who can call at all. When
   `zero-mesh` grows per-peer handler context, the binding should use it.
7. **One prompt per session file per turn** — no compaction, no branching;
   the 4 MiB bound refuses growth rather than truncating history.
8. **`--auto-approve` is a development shortcut**, not an approval policy;
   the daemon prints a warning when it is set.
