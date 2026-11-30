# OpenCode `serve` free-model provider

Zero can use the free OpenCode models through a locally running
`opencode serve` instance. The path is deliberately narrow:

- **only** models the model table marks free (zero input and output price) are
  accepted;
- **only** while an authenticated Halcyon mode is active for the workspace, with
  an explicit workspace-trust decision, a pinned signing key, and a document
  bound to the project identity;
- the gate is checked **before every request**, so an expired or revoked mode
  stops the next turn;
- the endpoint is **loopback by default** and needs an explicit opt-in to leave
  the machine.

This is the implementation of PUB-04's “free models” side. `zero login opencode`
(see `docs/login.md`) stores Console credentials for the server; this provider
consumes the server's model catalogue.

## Why `opencode serve` and not an API key

The free models are served by OpenCode's own agent runtime. `opencode serve`
exposes that runtime over HTTP, so Zero does not need a second provider key or a
second model client: the server already authenticates to OpenCode and exposes
the models it can serve. The cost is that the request shape is OpenCode's agent
API, not an OpenAI-style chat call, and that OpenCode runs its own tools.

## Gate (required)

A turn fails closed unless all of these hold:

| Check | Where | Failure |
|---|---|---|
| A unique nearest `.halcyon-mode` exists | `zero-halcyon::discovery` | `zero.pol.denied` |
| The workspace is trusted | `TrustedRoots` (HAL-12); the CLI trusts only with `--trust-workspace` | `zero.pol.denied` |
| The document signature verifies against a pinned key id | `PinSet` + `verify` | `zero.pol.denied` |
| The document is bound to the expected project id | `verify` step 5 | `zero.pol.denied` |
| The issuance/expiry window is valid at call time | `verify` step 6 | `zero.pol.denied` |
| The model is a free row in `crates/zero-model/data/models.json` | provider construction and per turn | `zero.pol.denied` |

The gate lives in `crates/zero-halcyon/src/gate.rs` (`HalcyonGate`) and
implements `zero_types::ModeGate`. The provider in
`crates/zero-model/src/opencode_serve.rs` depends only on the trait, so the
provider crate cannot weaken the check by reaching around it.

## Model whitelist

`OpencodeServeProvider::new` reads the embedded model table and accepts only
rows where `provider == "opencode"`, the combined input+output price is zero, and
the row is servable. The current set (checked 2026-11-26, see
`docs/routing.md`) is:

`big-pickle`, `deepseek-v4.1-flash-free`, `mimo-v2.6-flash-free`,
`nemotron-3.5-lightning-free`, `nemotron-3.5-super-vl-free`, `beam-free`,
`flint-40b-free`, `hy4-flash-free`, `iceman-free`, `tidepool-alpha-free`.

Anything else — a paid model, a model id the table does not list, or a model the
server offers but Zero has not documented — is refused before a request.

## Wire flow

Source: <https://opencode.ai/docs/api> (OpenAPI 3.1 document), checked
2026-11-26. One Zero turn is one short-lived server session:

| Step | Request | Purpose |
|---|---|---|
| 1 | `POST /api/session` with `{"title","model":{"providerID":"opencode","id":...}}` | create the turn's session |
| 2 | `POST /api/session/{id}/model` with `{"model":{...}}` | pin the free model explicitly |
| 3 | `POST /api/session/{id}/prompt` with `{"text":...}` | send the rendered prompt |
| 4 | `GET /api/session/{id}/message?type=assistant&order=asc` (poll) | wait for an assistant message with `finish` or `time.completed` |
| 5 | `DELETE /api/session/{id}` | clean up, best effort |

The response text is the concatenation of the assistant message's `text` parts.
Token counts come from the message's `tokens` object; cost comes from its `cost`
(in USD, converted to micros) and is zero for free rows.

`probe()` calls `GET /api/info` and `GET /api/model` and keeps only the free
models the server actually offers. It is also gated.

## CLI

```bash
# list the free models this server offers, after the gate passes
zero doctor --opencode-serve http://127.0.0.1:4096 \
  --workspace . --project-id prj_0123456789abcdef \
  --pins ~/.config/zero/halcyon-pins.json --trust-workspace

# run one gated turn with a free model
zero doctor --opencode-serve \
  --model big-pickle --prompt "Summarise the open TODOs" \
  --workspace . --project-id prj_0123456789abcdef \
  --pins ~/.config/zero/halcyon-pins.json --trust-workspace --json
```

Options: `--model` (default `big-pickle`), `--prompt`, `--workspace`,
`--project-id` (or `ZERO_HALCYON_PROJECT_ID`), `--pins`, `--trust-workspace`,
`--allow-remote`, `--json`. The server password is read from
`OPENCODE_SERVER_PASSWORD` and sent as HTTP basic auth with username `opencode`.

Expected refusal when no mode is active:

```
error zero.pol.denied: Halcyon mode is not active for project `prj_…` in …:
no `.halcyon-mode` file was found in a trusted workspace; activate it with a
signed mode document before using a gated model
```

## Security notes

- The API can run shell commands on the server's host. Loopback is the default;
  `--allow-remote` is a deliberate operator decision, and the server should set
  `OPENCODE_SERVER_PASSWORD` whenever it is not loopback-only.
- The gate is evaluated before the first socket call of every turn, so revoking
  the mode or letting it expire takes effect on the next request.
- Passwords never appear in `Debug`, errors, or JSON output. Prompt text is sent
  to the server by design; it is never logged by this crate.
- Sessions are deleted after each turn so the server does not accumulate Zero
  prompts.
- Tools are refused (`zero.prv.no_tools`) rather than silently dropped: OpenCode
  runs its own tool loop, and a caller that expected Zero's tool contract must
  not believe it was honoured.

## Limits

- No streaming: the server returns whole messages, so the sink receives one
  `TextDelta` per turn. `Capabilities::streaming` is `false`.
- No Zero tool forwarding: `Capabilities::tool_calls` is `false`.
- No per-request price control beyond the server's own report; free rows report
  zero.
- The server's model list is authoritative for availability. A free model Zero
  documents but the server does not list simply does not appear in `probe()`.
- `zero login opencode` stores Console tokens for the server's account; the
  provider does not read them itself.

## Live verification (2026-11-26, opencode 2.4.1)

Against a real `opencode serve --hostname 127.0.0.1 --port 4199` on this
machine, with the server's generated basic-auth password:

- `probe` passed under an active mode and the server listed **exactly the ten
  documented free models**, no more: `beam-free`, `big-pickle`,
  `deepseek-v4.1-flash-free`, `flint-40b-free`, `hy4-flash-free`,
  `iceman-free`, `mimo-v2.6-flash-free`, `nemotron-3.5-lightning-free`,
  `nemotron-3.5-super-vl-free`, `tidepool-alpha-free`.
- A real prompt turn was refused by the Console **until the organisation enables
  "Allow free endpoints that train on request data"** in its privacy settings
  (OpenCode Console → organisation Settings → Privacy). The server reports this
  on the assistant message as `finish: "error"` with an HTTP-400-shaped body;
  Zero maps it to `zero.prv.bad_request` and — since B-08 — appends the exact
  Console path to the refusal text instead of inventing an empty answer. Using
  a free row is therefore an explicit data-terms decision by the organisation
  owner, which is consistent with the per-model terms recorded in
  `docs/routing.md`.

## Live verification (2026-11-30, opencode 2.4.1, after the opt-in)

With the organisation's "Allow free endpoints that train on request data"
toggle enabled by the release owner, the same live suite now records one
successful free-model turn:

- `big-pickle` answered the pinned prompt `Reply with exactly: pong` with
  exactly `pong` in 27.2 s;
- usage landed in the ledger shape: 13,744 input tokens, 4 output tokens,
  `cost_micros: 0`;
- the probe still lists exactly the ten documented free models and reports
  `server_version 2.4.1`, `mode: active`.

Both checks are the `#[ignore]`d tests in
`crates/zero-cli/tests/opencode_serve_live.rs`; run them with a local
`opencode serve` and its printed password:

```text
opencode serve --hostname 127.0.0.1 --port 4199
$env:OPENCODE_SERVE_URL="http://127.0.0.1:4199"
$env:OPENCODE_SERVER_PASSWORD="<printed password>"
cargo test -p zero-cli --test opencode_serve_live -- --ignored --nocapture
```

The 2026-11-30 run: `test result: ok. 2 passed; 0 failed` in 27.92 s.

These checks live in `crates/zero-cli/tests/opencode_serve_live.rs` and are
`#[ignore]`d by default (they need a running server and its password):
`cargo test -p zero-cli --test opencode_serve_live -- --ignored --nocapture`.

## Tests

- `crates/zero-halcyon/src/gate.rs`: active, missing, untrusted, expired,
  wrong-project, unpinned-key, tampered-flag, and revoked-key cases (8 tests).
- `crates/zero-model/src/opencode_serve.rs`: gate-before-socket, full turn over
  a loopback stub (session/model/prompt/messages/delete order), paid-model
  refusal, remote opt-in, basic auth, typed HTTP errors, tool refusal, probe
  filtering (9 tests).
- `crates/zero-cli/tests/opencode_serve_cli.rs`: the real binary refuses without
  a mode, refuses an untrusted workspace, reports a missing pin file, lists free
  models with an active mode, runs one gated turn, and refuses a paid model
  (6 tests).
