# Security review and threat model

Review date: 2026-11-26 (M11 in progress). Scope: the Android app, the mesh
transport and endpoint, the credential store, the OpenCode free-model path, and
the release-signing flow. Findings are stated with their current status; anything
still being built says so instead of claiming protection it does not have.

## Assets and attackers

| Asset | Who wants it |
|---|---|
| Provider tokens and secrets | anyone with the data dir or a LAN position |
| Prompts, transcripts, shared files | LAN peers, a stolen device, the model provider |
| Approvals (what the phone allows) | a malicious LAN peer, a confused user |
| The host itself (the daemon can run turns) | anyone who can reach the mesh port |
| Release artifacts | a supply-chain attacker |

## D1 Pairing and join

- The QR carries host, port, peer id, and a **single-use** join token
  (`zero-join:v1:…`). A pending device is **denied** until the owner approves it
  on the host; approval state is persisted, not just in memory.
- Token single-use is enforced by the endpoint; replay of a spent token is
  refused. Status: **implemented and tested** (`zero-mesh` mesh endpoint tests,
  `zero-meshd --self-test`).
- Finding **F1 (closed, 2026-11-30)**: the Rust endpoints now seal
  every session frame. The handshake carries one X25519 ephemeral per side
  (`Hello`/`Welcome` `eph_pub_b64`); HKDF-SHA256 derives two direction keys
  bound to **both device ids** (`zero-mesh::session`), and every data fragment
  travels as a `KIND_SECRET` ChaCha20-Poly1305 frame whose AEAD additional data
  is the frame header (no stream/index/length splicing). A 64-entry
  anti-replay window rejects duplicated or stale nonces; tampered frames fail
  the tag. The server ephemeral is cached per client ephemeral, so hello
  retries re-derive the same session instead of skewing keys. The Kotlin
  client (`MeshCrypto.kt`) implements the mirror with a shared golden vector,
  so Android↔host traffic is encrypted too. Evidence: `zero-mesh` 274 tests
  including `the_wire_carries_no_plaintext_and_tampering_replays_fail_closed`
  and the lossy/corrupting RPC recovery under encryption; both cross-language
  E2E suites (`ZeroMeshdE2eTest`, `ZeroDaemonE2eTest`) green over the
  encrypted mesh. Still in the clear by design: hello/welcome/denied control
  frames and ack/keepalive/close metadata (stream ids and fragment indexes,
  never prompt or transcript content).

## D2 Device approval authority

- The **host** decides approvals; the phone only signs its decision with a
  digest-bound record. The client-side verifier (`android/core/…/ApprovalVerifier.kt`)
  refuses stale, replayed, or non-bound approvals, and `zero-policy` enforces
  digest/nonce/device binding and spend-once on the host side. Status:
  **implemented and tested** (7 Kotlin tests; `zero-policy` suite).
- Finding **F2 (accepted, low)**: the phone is not an authority by design; a
  compromised host can lie about what it executed. The approval screen shows the
  digest prefix, which the user can compare on the host. Documented in
  `docs/android.md`.

## D3 Credential storage (host)

- Machine-bound key: DPAPI machine scope on Windows (blob refuses to load on
  another OS or when tampered), owner-only 0600 file on Unix. The envelope is
  AES-256-GCM with AAD binding the salt, wrapped key, nonce, and data; any
  mutated field fails closed. Status: **implemented and tested** (machine_key 9
  tests, envelope mutation tests, foreign-envelope refusal).
- Finding **F3 (open, medium)**: Linux and macOS still use the raw owner-file
  backend; TPM/systemd-creds/Keychain are planned (T-PUB-06). Until then a
  root-compromised host can read the machine key file, same as it could read
  everything else on that host.

## D4 Android on-device storage

- Paired peer, endpoint, join token, device seed, and push endpoint live in
  Keystore AES-256-GCM `SecurePrefs`; nothing secret is in plain SharedPreferences.
  `allowBackup=false`, `dataExtractionRules` excludes secrets, `usesCleartextTraffic=false`
  with a network security config that permits cleartext only on loopback.
  Approvals and secrets screens set `FLAG_SECURE`; secrets are never logged, put
  in notifications, or saved in UI state. Status: **implemented, compile-verified
  only** (no device run yet — see `docs/android.md` limits).
- Finding **F4 (open, low)**: no emulator/instrumented run has exercised biometric
  gating, FLAG_SECURE behaviour, or the notification permission flow on a real
  device. Owner: T-PUB-03 device pass.

## D5 The gated free-model path

- Only documented zero-cost OpenCode rows are accepted; anything else is refused
  before a socket call. The Halcyon gate (discovery, trust, pinned signature,
  project binding, expiry) is checked **before every request** in the provider,
  and the provider crate cannot reach the gate implementation to weaken it
  (dependency direction: `zero-model` → trait in `zero-types`).
- Live verification against `opencode serve` 2.4.1: the Console blocks free-model
  turns until the organisation opts into training on request data, and Zero
  surfaces that as a typed `zero.prv.bad_request` with the server's guidance —
  never a fabricated empty answer. Status: **implemented and tested** (unit +
  CLI + live).
- Finding **F5 (accepted, informational)**: free models may train on request data
  by policy; the per-model terms are recorded in `docs/routing.md` and the opt-in
  belongs to the organisation owner.

## D6 The `opencode serve` API surface

- The API can run shell commands on the server host. Zero therefore refuses a
  non-loopback server unless `--allow-remote` is passed, refuses credentials in
  the URL, and expects `OPENCODE_SERVER_PASSWORD` to be set on any exposed
  server. Sessions are deleted after each turn. Status: **implemented and
  tested** (remote-refusal tests in `zero-model`).

## D7 Release integrity

- Update verification fails closed without `ZERO_RELEASE_PUBKEY_B64`; a
  placeholder key can no longer verify anything. Android release signing is
  being wired to fail closed without the four signing env vars (no debug-key
  fallback). Status: **CLI side implemented and tested; Android side in
  progress** (T-PUB-08/T-PUB-09).
- Finding **F6 (open, blocker for publishing)**: the production private keys
  (CLI signing key, Play upload keystore) do not exist yet; they must be minted
  offline by the release owner and never committed. Zero can verify only with
  public inputs.

## D8 Test strength

- A mutation-testing gate now exists (`.cargo/mutants.toml`,
  `scripts/mutation.*`, `mutation.yml` CI). The baseline already exposed a real
  Windows bug (accepted callback sockets inherit non-blocking mode from the
  listener, `os error 10035`) and two surviving mutants in `zero-secrets`, all
  fixed with regression tests. Run 4 (2026-11-30, Windows host): 218 mutants,
  202 caught, 12 unviable, **4 missed, 0 timeouts**; one missed mutant is the
  accepted `PROTECT_FLAGS` equivalent, the other three are `#[cfg(unix)]` code
  unobservable on a Windows host with the ubuntu-latest mutation run as the
  adjudicator. Full policy, equivalent table, and results live in
  `docs/mutation-testing.md`.

## Summary

| Finding | Severity | Status |
|---|---|---|
| F1 plaintext UDP payloads | medium | **closed (2026-11-30)** — both languages encrypt every session frame (X25519+HKDF+ChaCha20-Poly1305, replay window, header AAD, shared golden vector); both cross-language E2E suites pass over the encrypted mesh |
| F2 phone is not the approval authority | low | accepted by design, documented |
| F3 Linux/macOS key backends + OS sandbox | medium | open — DPAPI is done; TPM/systemd-creds/Keychain and the Linux bwrap runner remain (T-PUB-28). The Windows Job Object runner is implemented and OS-verified: memory caps, deadline kill, kill-on-close of the whole tree; the active-process limit is documented as unenforced under nested jobs |
| F4 no device/instrumented run yet | low | open — T-PUB-03 device pass |
| F5 free-model data terms | informational | accepted; opt-in recorded 2026-11-30, one live free-model turn succeeded (`docs/opencode-serve.md`) |
| F6 production keys missing | blocker (publishing) | open — release owner must mint keys offline |

No remote-code-execution or auth-bypass finding is open in the reviewed scope.
The two medium items (F1, F3) are the priority order for the next security work.
