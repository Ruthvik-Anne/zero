# Zero Android

Zero Android is the phone client for the Zero mesh. It pairs with a LAN host by
QR or manual `host:port` plus join token, keeps a UDP mesh session alive from a
foreground service, and exposes sessions, a streaming transcript, approvals,
secret prompts, sharing, and settings.

There is no HTTP client, no web UI, and no VPN code or VPN permission in this
module. The transport is the shared Zero mesh datagram protocol implemented in
`zero-mesh` and mirrored byte-for-byte by `:core`.

- Package: `ai.zero.app` (debug builds install as `ai.zero.app.debug`)
- Min SDK: 26, compile/target SDK: 36
- Language/UI: Kotlin, Jetpack Compose, Material 3, Navigation Compose
- Build: Gradle 9.4.1, AGP 9.2.1 (built-in Kotlin 2.2.10)

---

## Module layout

```text
android/
├── settings.gradle.kts
├── build.gradle.kts
├── gradle/libs.versions.toml
├── local.properties                 # not committed; sdk.dir only
├── core/                            # pure JVM, no Android APIs
│   └── src/main/kotlin/ai/zero/core/
│       ├── mesh/
│       │   ├── MeshFrame.kt          # ZMST codec, FrameKind, BLAKE3
│       │   ├── Fragments.kt          # fragmenter + bounded reassembler
│       │   ├── MeshClient.kt         # UDP connection, handshake, RPC, retry
│       │   ├── MeshIdentity.kt       # Ed25519 identity, backoff
│       │   ├── OfflineQueue.kt       # durable, atomic, bounded queue
│       │   └── RpcCodec.kt           # JSON request/result/error/event
│       ├── model/Models.kt           # wire models + ConnectionState/MeshEvent
│       ├── pairing/Pairing.kt        # QR formats, endpoint, token rules
│       ├── security/ApprovalVerifier.kt
│       ├── security/Redaction.kt
│       └── share/ShareValidation.kt  # attachment limits and validation
└── app/
    ├── build.gradle.kts
    └── src/main/kotlin/ai/zero/app/
        ├── ZeroApplication.kt        # container, channels, WorkManager, UnifiedPush
        ├── AppContainer.kt           # manual dependency graph
        ├── MainActivity.kt           # single activity, edge-to-edge, nav host
        ├── data/
        │   ├── SecurePrefs.kt        # Keystore AES-256-GCM wrapper
        │   ├── PairingStore.kt       # paired host + token + Ed25519 seed
        │   └── SettingsStore.kt      # theme, notifications, account label
        ├── mesh/
        │   ├── ZeroGateway.kt        # the only surface the UI sees
        │   ├── MeshController.kt     # repository; owns the MeshClient
        │   └── Notifier.kt           # approval/secret alerts
        ├── service/
        │   ├── SessionService.kt     # foreground service, persistent notification
        │   └── QueueRetryWorker.kt   # WorkManager queue retry
        ├── push/ZeroPushService.kt   # UnifiedPush receiver + registration
        ├── share/                    # ACTION_SEND ingest, view model, activity
        └── ui/
            ├── navigation/ZeroNavHost.kt
            ├── pairing/              # QR scanner (CameraX + ZXing), biometric gate
            ├── sessions/             # list, pull-to-refresh
            ├── transcript/           # paged/streamed transcript + composer
            ├── approvals/            # digest, countdown, allow/deny
            ├── secrets/              # masked one-shot entry
            ├── settings/             # endpoint, label, notifications, theme, sign-out
            ├── components/           # banner, secure screen, biometric helper
            ├── state/                # pure state machines (unit tested)
            └── theme/                # light/dark Material 3 theme
```

`local.properties` is ignored and must contain only:

```properties
sdk.dir=C\:\\Users\\ruthvikanne\\AppData\\Local\\Android\\Sdk
```

---

## Architecture

```text
Compose screens
      │  observe StateFlow / call suspend actions
      ▼
ZeroGateway  ◄──────────────►  MeshController (process singleton)
      │                              │
      │                              ├── MeshClient (UDP, handshake, ack/retry)
      │                              ├── OfflineQueue (filesDir JSON, atomic rename)
      │                              ├── ApprovalVerifier
      │                              └── PairingStore / SecurePrefs
      ▼
SessionService (FGS) ── starts/stops the controller, owns the notification
QueueRetryWorker (WorkManager) ── asks the controller to flush when connected
ZeroPushService (UnifiedPush) ── wakes SessionService (WorkManager fallback)
```

Rules enforced by the layout:

1. No composable or ViewModel opens a socket. Only `MeshController` creates a
   `MeshClient`, and `SessionService` drives its lifecycle.
2. ViewModels depend on `ZeroGateway`, never on `MeshClient`.
3. The join token is read only by `MeshController.start()` and `PairingStore`.
   It is never placed in a `StateFlow`, `SavedStateHandle`, UI state, log, or
   notification.
4. WorkManager touches only the durable queue, through the same repository.

---

## Mesh protocol (as implemented)

### Datagram frame

All integers are big-endian. Header is 24 bytes:

```text
offset  size  field
0       4     magic "ZMST" (5a 4d 53 54)
4       1     version = 1
5       1     kind (0 data, 1 ack, 2 keepalive, 3 close, 4 control)
6       8     stream id (unsigned 64-bit; control uses 0)
14      4     fragment index (0-based)
18      4     total fragments
22      2     payload length (unsigned 16)
24      N     payload
24+N    16    BLAKE3(header || payload)[0..16]
```

Constants from `MeshWire`:

| Constant | Value |
|---|---|
| `HEADER_BYTES` | 24 |
| `HASH_BYTES` | 16 |
| `DEFAULT_FRAGMENT_BYTES` | 512 |
| `MAX_FRAGMENT_BYTES` | 1200 |
| `MAX_FRAGMENTS` | 16384 |
| `MAX_STREAM_BYTES` | 8 MiB |
| `CONTROL_STREAM_ID` | 0 |

Kind rules: data frames need a non-empty payload; ack/keepalive/close carry no
payload; control frames are a single datagram on stream 0 with `index=0` and
`total=1`. Any magic/version/length/hash mismatch is dropped, not repaired.
Reassembly is bounded (64 open streams, 8 MiB per stream). A completed stream is
remembered in a bounded set so a late duplicate cannot reopen it.

### Golden vectors

These are asserted byte-for-byte by `MeshGoldenVectorTest` on the Kotlin side
and by `golden_frames_match_the_android_vectors` in `zero-mesh/src/transport.rs`
on the Rust side, so the two codecs cannot drift. Hex is lowercase, no
separators. Control, keepalive, and close frames carry `index = 0` and
`total = 0` on the shared wire (they are single datagrams, not fragments) —
mirroring `zero_mesh::transport::{encode_control, encode_keepalive,
encode_close, decode_frame}`.

Control `hello` probe frame (`{"type":"hello"}`, stream 0, index 0, total 0,
length 16):

```text
header  = 5a4d53540104000000000000000000000000000000000010
frame   = 5a4d535401040000000000000000000000000000000000107b2274797065223a2268656c6c6f227dbc041328dd95539a50857654152298de
trailer = bc041328dd95539a50857654152298de
body32  = bc041328dd95539a50857654152298def6b059055cf6d3a9f3d938498d6da1bb
frame32 = daf9fd4230daaf4121737d76f6c0420b1034b7201841ee2f7ef24a81b03e138b
```

Data frame (`"zero"`, stream 1, index 0, total 1, length 4):

```text
header  = 5a4d53540100000000000000000100000000000000010004
frame   = 5a4d535401000000000000000001000000000000000100047a65726f1ac0d5c6e31b77ffccffbb5d3f3e253a
trailer = 1ac0d5c6e31b77ffccffbb5d3f3e253a
body32  = 1ac0d5c6e31b77ffccffbb5d3f3e253a1c3824f6b7bf9c3524cbb3e286886333
frame32 = 916f17bb50f85ed08518d13b9895334e560a68fd7e6890ae0a59239e49bb0a58
```

`body32` is BLAKE3 over `header || payload` (32 bytes); `frame32` is BLAKE3 over
the whole datagram including the 16-byte trailer; `trailer` is the first 16
bytes of `body32`.

### Handshake

One control frame carries UTF-8 JSON, in the shape the Rust
`zero-meshd`/`mesh_endpoint` host defines (the wire source of truth):

```json
{"type":"hello","device_id":"<64-hex blake3 of the public key>",
 "device_pubkey":"<base64 Ed25519 public key>",
 "join_token":{"id":"<16-hex token id>","secret_b64":"<base64 16-byte secret>"},
 "nonce":"<32-hex>","protocol":1}
```

`join_token` is present when the configured token parses as a
`zero-join:v1:<id>:<secret_b64>` payload (what the host QR or pairing JSON
carries); otherwise it is omitted and the host answers a typed denial. The
hello is retransmitted every 1.5 s until the 8 s handshake deadline. A
`welcome` answers `{"type":"welcome","device_id","device_pubkey","nonce",
"protocol","peer_id"}`; the client checks the echoed nonce when present and a
pinned `peer_id` mismatch is fatal (`zero.mesh.peer_mismatch`). A `denied`
answers `{"type":"denied","code","reason","nonce","protocol"}`; a reason naming
"pending owner approval" (the Rust host's sentence for a valid but unapproved
join) maps to `ConnectionState.WaitingForApproval`, which the pairing screen
renders as "waiting for owner approval" and retries every 3 s. Legacy short
codes `pending_approval` / `pending` map to the same state. Any other denial
is fatal (`zero.mesh.denied`). This client never invents a connected state
when the host is absent.

A session epoch change clears resume cursors and emits
`MeshEvent.SnapshotRequired`.

### Fragments and reliability

* Data messages are split into 512-byte fragments by default.
* Every data fragment is acked by the receiver; unacked fragments are resent
  after 250 ms, up to 5 rounds, then the RPC fails with `zero.fnd.timeout`.
* Keepalive frames are sent every 5 s while idle; 30 s without inbound traffic
  closes the stream as idle.
* Endpoints fail over round-robin with exponential full-jitter backoff
  (500 ms base, 30 s cap).
* Reconnect starts the handshake again; offline input stays queued.

### JSON RPC inside data streams

```json
{"id":"rpc-…","method":"sessions.list","params":{…}}
{"id":"rpc-…","result":{…}}
{"id":"rpc-…","error":{"code":"zero.pol.denied","message":"…"}}
{"event":"transcript.entry","params":{…}}
```

Methods used by the app: `sessions.list`, `transcript`, `queue`, `diff`,
`prompt`, `cancel`, `approval.respond`, `secret.submit`, `share`.

Events consumed: `transcript.entry`, `approval.request`, `secret.prompt`,
`notification`, `snapshot.required`.

Delivery modes on `prompt`: `steer`, `follow_up`, `queue` (serialized as
`steer` / `follow_up` / `queue`).

---

## Pairing flow

Accepted payloads:

```text
zero-mesh-pair:v1:<peer_id>?host=<host>&port=<port>&token=<token>
zero-mesh-pair:v1:<peer_id>:<host>:<port>:<token>
zero-android-pair:v2:<peer_id>?host=…&port=…&token=…
zero-android-pair:v1:<offer_id>:<secret>     # legacy; endpoint typed by hand
```

`?token=` and `?secret=` are both accepted. A 64-hex token is normalized to
lowercase; a base64 join token must be at least 22 characters. A 16-character
Crockford short code is a human reference only and is never accepted as a
credential.

States shown by the pairing screen:

| Gateway state | Screen |
|---|---|
| `Idle` / `Disconnected` | ready to scan or enter details |
| `Connecting` / `Handshaking` | "Connecting…" |
| `WaitingForApproval` | "Waiting for the owner to approve this device…" |
| `Connected` | navigates to Sessions |
| `Failed(DENIED_BY_PEER/PEER_MISMATCH)` | denied message |
| other `Failed` | error text with the host error |

The manual form is locked until `BiometricPrompt` succeeds. Allowed
authenticators are `BIOMETRIC_WEAK | DEVICE_CREDENTIAL`; if neither is enrolled,
the form stays locked and the screen explains how to fix it. The token field is
masked and is not `rememberSaveable`: it is lost on rotation by design. QR
scanning uses CameraX `ImageAnalysis` plus ZXing `MultiFormatReader` on the
luminance plane; no ML Kit dependency is used.

After save, the token, peer id, and endpoint go to Keystore-encrypted prefs,
UnifiedPush registration is attempted, and `SessionService` is started. The
service performs the handshake; the pairing screen only observes
`ConnectionState`.

Sign out clears the paired host, token, push endpoint, stops the service, and
unregisters UnifiedPush. The Ed25519 device seed is retained so the device id is
stable across re-pairing.

---

## Screens and states

### Sessions

- Pull-to-refresh (`PullToRefreshBox`), loading, empty, and error states.
- Connection banner for connecting, waiting, reconnecting, denied, offline.
- Badge with pending approval count; settings action.
- Reloads automatically when a connection arrives after an error.

### Transcript

- Initial page plus "load earlier" using the host `next_cursor`.
- Live entries from `transcript.entry` appended and deduplicated by cursor/id.
- `snapshot.required` reloads the page.
- Connection banner; offline hint above the composer.
- Composer action rules (`ComposerActions`):
  - **Prompt** (`follow_up`) and **Steer**: enabled only when connected, text is
    non-blank, and no send is in flight.
  - **Queue**: enabled offline with text; uses the durable queue.
  - **Cancel**: enabled only when connected and idle.
  - All disabled while a send is in flight.

### Approvals

- `FLAG_SECURE` for the whole screen.
- Digest prefix (12 hex), title, risk, session, countdown (`m:ss` or `h:mm:ss`).
- Allow requires confirmation; deny is immediate.
- Terminal states: `Expired` and `Already handled` (disabled chips/buttons).
- Buttons also require a connected mesh.
- A successful allow consumes the local nonce only after the host accepts;
  `zero.pol.approval_resolved` marks the challenge handled.

### Secrets

- `FLAG_SECURE`.
- Masked field with show/hide, tag/handle/session, warning text.
- Value lives only in a plain `remember` and is cleared before submission.
- No `rememberSaveable`, no logging, no state flow, no notification content.
- Submission goes through `secret.submit`; on success the prompt is dismissed.

### Settings

- Read-only endpoint and peer id.
- Account label (plain prefs, max 64 chars) used as `approved_by`.
- Notification toggle; on Android 13+ it requests `POST_NOTIFICATIONS` at the
  moment it is enabled, and reverts if denied.
- Theme: System / Light / Dark, applied immediately without recreating.
- UnifiedPush endpoint display (last known).
- Sign out with confirmation.

### Share target

`ShareActivity` is exported for `ACTION_SEND` with `text/*`, `image/*`, and
`application/*`. It:

1. reads `EXTRA_TEXT` or the single `EXTRA_STREAM`;
2. detects http(s) text as a link share;
3. caps reads before validation (images 20 MiB, text 64 KiB, files 64 MiB, and
   6 MiB for any single mesh stream);
4. validates with `ShareValidator`;
5. starts `SessionService` if paired, waits up to 5 s for a live connection,
   lists sessions, and forwards with `share`;
6. sets `FLAG_SECURE` and finishes after success.

Attachments are **not** put in the offline queue: a share requires a live
connection (honest limitation, below).

---

## Foreground service and UnifiedPush

`SessionService` (`.service.SessionService`, `exported=false`,
`foregroundServiceType="dataSync"`):

- starts the `MeshClient` and keeps it alive with a `START_STICKY` service;
- shows an ongoing, silent notification in channel `zero_session` with the live
  state and a Stop action;
- exposes state through `MeshController.connection`; the UI never connects;
- stops the client in `onDestroy` and when the Stop action is used.

`QueueRetryWorker` runs every 15 minutes with a `CONNECTED` constraint, plus a
one-shot fallback when a background FGS start is refused. It asks
`QueueRetryPolicy` whether there is work, starts the repository, and flushes up
to 64 queued inputs (`prompt`, `steer`, `cancel`) in order. `Result.retry()`
uses exponential backoff; after 6 attempts it yields until the next period.

`ZeroPushService` extends `org.unifiedpush.android.connector.MessagingReceiver`
and is exported so a distributor can deliver wake events. It subscribes to the
five connector actions (`MESSAGE`, `UNREGISTERED`, `NEW_ENDPOINT`,
`REGISTRATION_FAILED`, `TEMP_UNAVAILABLE`). Message content is ignored; it only
starts the service. The endpoint URL is stored encrypted for display. There is
no bundled distributor, and no embedded distributor receiver.

Registration is best effort (`UnifiedPush.tryUseCurrentOrDefaultDistributor`
then `register(instance="zero-mesh")`). Android 12+ can still refuse a
background FGS start; the WorkManager fallback covers queue delivery.

---

## Security

- **Tokens**: join token, peer id, endpoint, device seed, and push endpoint live
  in `SharedPreferences` only as Keystore AES-256-GCM ciphertext
  (`base64(iv):base64(ciphertext)`, fresh IV per write). A value that cannot be
  decrypted is removed, never returned as garbage.
- **Device key**: Ed25519 seed (32 bytes) generated once and stored encrypted;
  the device id is the BLAKE3 hash of the public key, matching `zero-mesh`.
- **No secret logging**: `MeshClient` debug tracing is opt-in with
  `-Dzero.mesh.debug=true` and never includes payload text. There is no payload,
  token, or secret in logcat code paths. Secret values are never put in a
  `StateFlow`, saved state, notification, or URL.
- **FLAG_SECURE**: approvals, secrets, and the share sheet. The rest of the app
  is not screenshotted-proof so the transcript remains shareable; this is a
  deliberate trade-off.
- **Backup**: `allowBackup=false`, `fullBackupContent=false`, and
  `data_extraction_rules` exclude all shared preferences, DataStore, and
  `zero-offline-queue.json` from cloud backup and device transfer.
- **Exported components**: `MainActivity` must be exported for the launcher;
  `ShareActivity` and `ZeroPushService` are exported by function. Everything
  this module declares is otherwise `exported=false`. Dependency components are
  protected by system permissions (`BIND_JOB_SERVICE`, `DUMP`) or are required
  by the libraries.
- **No VPN**: no VPN permission, service, or code anywhere in the manifest or
  sources.
- **Network policy**: `usesCleartextTraffic=false` and a base network-security
  config that refuses cleartext. Loopback and the emulator host alias
  (`localhost`, `127.0.0.1`, `10.0.2.2`) are allowed for local diagnostics only.
  The mesh itself is UDP, so this file cannot weaken the transport.
- **Approvals**: the client verifies digest shape, nonce binding, device id,
  expiry, and replay before an allow leaves the phone; the host remains the
  authority and re-derives the digest. A local verification is not a substitute
  for host policy.

---

## Build, run, test

Windows (verified environment):

```powershell
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
$env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
cd android

# core only
.\gradlew.bat :core:test --stacktrace

# app unit tests
.\gradlew.bat :app:testDebugUnitTest

# debug APK
.\gradlew.bat :app:assembleDebug
```

APK (debug): `android/app/build/outputs/apk/debug/app-debug.apk`.

Install and run on a device reachable on the same LAN as the host:

```powershell
adb install -r android\app\build\outputs\apk\debug\app-debug.apk
adb shell am start -n ai.zero.app.debug/ai.zero.app.MainActivity
```

The host endpoint must be a UDP mesh listener; HTTP URLs are rejected by the
pairing parser. For an emulator, `10.0.2.2` is the host loopback alias.

### Verified results on 2026-11-26

```text
> Task :core:test
BUILD SUCCESSFUL
ai.zero.core.mesh.FragmentationTest          tests=5  failures=0
ai.zero.core.mesh.MeshClientTest             tests=9  failures=0
ai.zero.core.mesh.MeshFrameTest              tests=8  failures=0
ai.zero.core.mesh.MeshGoldenVectorTest       tests=2  failures=0
ai.zero.core.mesh.OfflineQueueTest           tests=9  failures=0
ai.zero.core.pairing.PairingTest             tests=8  failures=0
ai.zero.core.security.ApprovalVerifierTest   tests=7  failures=0
ai.zero.core.share.ShareValidationTest       tests=7  failures=0
                                             55 tests, 0 failures
```

```text
> Task :app:testDebugUnitTest
BUILD SUCCESSFUL
ApprovalActionStateTest        tests=5  failures=0
ComposerActionStateTest        tests=5  failures=0
ConnectionPresentationTest     tests=6  failures=0
QueueRetryPolicyTest           tests=3  failures=0
                               19 tests, 0 failures
```

```text
> Task :app:assembleDebug
BUILD SUCCESSFUL

app\build\outputs\apk\debug\app-debug.apk   30,993,625 bytes
```

(`Get-ChildItem -Recurse android\app\build\outputs\apk` on the final build shows
`app-debug.apk` at 30,993,625 bytes plus `output-metadata.json`.)

### What the tests cover

- Frame encode/decode, BLAKE3 empty vector and golden frames.
- Fragmenter/reassembler bounds, out-of-order assembly, duplicate suppression.
- Loopback UDP client tests: handshake, denied/pending approval, fragmentation,
  ack/retransmit, failover, reconnect, offline queue flush, RPC timeout.
- Pairing parser: all formats, token normalization, IPv6, short code rules.
- Offline queue: ordering, dedupe, persistence, caps, delivered ledger.
- Approval verifier: replay, expiry, nonce, digest, deny never authorizes.
- Share validation: mime/kind mismatch, caps, links, names, base64.
- App state machines: connection-to-banner mapping, pairing stage mapping,
  composer enablement, approval countdown/terminal states, queue retry policy.

Not covered: instrumented Compose UI tests, CameraX on a physical camera,
biometric prompts, real UnifiedPush delivery, and a real Rust peer. Those are
manual/integration checks.

---

## Changes made to `:core` while finishing this app

These were required by real test failures, not cosmetic refactors:

1. **`RpcCodec.parse` now recognizes requests.** It previously parsed
   result/error/event only, so the loopback fake peer never saw a
   `RpcMessage.Request`, and every RPC test timed out. A request is identified
   by `id` + `method` + `params`.
2. **`FrameReassembler` remembers completed streams.** A late duplicate after
   completion reopened a partial stream (and `openStreams()` grew). Completed
   ids are now kept in a bounded 256-entry set and late fragments are dropped.
3. **Transport tracing is opt-in and payload-free.** The old `dbg()` wrote
   payload text to a hardcoded Windows path, which could leak prompts and
   secrets. It now requires `-Dzero.mesh.debug=true`, writes to the system temp
   directory, and never logs payload content.
4. **One fragmentation assertion was incorrect.** It asserted that every
   fragment of a completed stream produces an assembled message. It now asserts
   null, null, assembled, and that a late duplicate is ignored.

---

## Honest limitations

- **The Rust peer is `zero-meshd`.** Until that listener ships and implements
  the handshake above, the app will report connecting/timeout/offline. It never
  fakes a connected state.
- **No HTTP, no web UI.** There is no REST endpoint and no browser transport.
  `networkSecurityConfig` exists only as a guard against accidental HTTP.
- **No model calls.** The app can display sessions and transcripts and submit
  prompts, but the daemon/agent track that turns a prompt into model work is not
  part of this module. There is no local inference.
- **No attachment queue.** Shares need a live connection; prompts/steers/cancels
  are queued offline, attachments are not.
- **Single-stream attachment cap (6 MiB).** Chunked upload is a later mesh
  feature; larger files are refused rather than silently truncated.
- **Approval consumption is local-on-success.** The phone consumes the nonce
  only after the host accepts. If the host accepted but the ack was lost, a
  retry is refused by the host as already resolved; the UI then marks it
  handled.
- **The Keystore key is not user-auth-bound.** AES-GCM keys are usable while the
  device is unlocked; biometrics gate pairing UX, not at-rest decryption.
- **UnifiedPush is best effort.** No distributor is bundled; background FGS
  starts can be refused on Android 12+. WorkManager still retries queued input,
  but a true push wake is only as reliable as the distributor.
- **Theme changes in place** rather than recreating the activity; some OEM
  system bars may not recolor until the next launch.
- **Debug only.** The release build is unminified and unsigned; no signing
  config, Play policy metadata, or release hardening has been added.
- **Test boundary.** The app tests exercise pure state machines and the core
  loopback protocol. No Compose UI, camera, biometric, or notification test has
  run on a device in this environment.

---

## CI

`.github/workflows/android.yml` runs on pushes to `main` and `ci/**` and on pull
requests:

1. `actions/checkout`
2. `actions/setup-java@v4` (Temurin 21)
3. `android-actions/setup-android@v3`
4. `gradle/actions/setup-gradle@v4` (dependency/build cache)
5. `./gradlew :core:test`
6. `./gradlew :app:testDebugUnitTest`
7. `./gradlew :app:assembleDebug`
8. upload `android/app/build/outputs/apk/debug/*.apk` as `zero-android-debug`

The workflow runs from `android/`, uses the checked-in wrapper, and fails if the
APK is missing (`if-no-files-found: error`).
