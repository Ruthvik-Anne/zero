# Signing in with `zero login`

`zero login opencode` runs the OpenCode Console **device authorization** flow
(OAuth 2.0 device grant) and writes the resulting tokens to the encrypted
credential store. `zero logout opencode` removes them.

This document covers the credential flow. The free-model route that consumes it
is zero doctor --opencode-serve (see docs/opencode-serve.md); it is gated on
an active Halcyon mode. A daemon-driven agent turn still needs the agent loop
(see [Limitations](#limitations)).

## Prerequisites

- Network access to `https://opencode.ai/console` (override with `--base` for a
  test server only).
- A terminal. A browser is optional: the code can be entered on any device.
- The data directory must be writable:
  - Windows: `%LOCALAPPDATA%\Zero\data`
  - macOS: `~/Library/Application Support/Zero/data`
  - Linux / other Unix: `$XDG_DATA_HOME/zero` (default `~/.local/share/zero`)
- On Windows the machine key is protected with **DPAPI in machine scope**
  (`CRYPTPROTECT_LOCAL_MACHINE`). On other platforms the key is a 32-byte
  owner-only file. No key is ever printed.

## The device flow

```text
$ zero login opencode
Open https://opencode.ai/console/device?user_code=ABCD-EFGH in a browser and enter the code ABCD-EFGH.
Waiting for approval; the code expires in 600s.
signed in to `opencode` as `default`; credential stored at .../credentials.enc
  10 OpenCode free models are listed in the model table
```

1. `POST /auth/device/code` returns a user code, verification URL, lifetime, and
   polling interval. The CLI prints the URL and user code (never the
   `device_code`) and, only when stdin is a terminal, opens the browser.
2. The CLI polls `POST /auth/device/token` every `interval` seconds, honoring
   `authorization_pending`, `slow_down` (adds 5 seconds), and the code lifetime.
3. On approval the token response is stored under provider `opencode` with the
   account label from the response, or `default`.

Useful options:

| Option | Effect |
| --- | --- |
| `--no-browser` | Never open a browser; just print the URL and code |
| `--base URL` | Override the console base URL (loopback tests, staging) |
| `--data-dir DIR` | Use `DIR/credentials.enc` instead of the default data dir |
| `--json` | Print one JSON object on stdout; instructions stay on stderr |
| `--passphrase-stdin` | Read one line from stdin and use it as the store passphrase |

`--json` sign-in succeeds with:

```json
{"provider":"opencode","account":"default","expires_at_ms":1790000000000,"stored":true,"path":"...credentials.enc","opencode_free_models":10}
```

## Where the tokens live

The store is `<data-dir>/credentials.enc`, an AES-256-GCM envelope. The data key
is wrapped either by Argon2id (when a passphrase is used) or by a machine-bound
key in `<data-dir>/credentials.machine`:

- **Windows:** the machine key is a DPAPI (machine-scope) blob. Any process in
  the same Windows installation can read it; the store is not portable to
  another machine or another Windows installation.
- **macOS / Linux:** the key is a 32-byte owner-only file (mode 0600). Protect
  the data directory with filesystem permissions.

The plaintext token JSON never touches disk. The stored value is a `TokenSet`
(`access_token`, optional `refresh_token`, `id_token`, `scopes`,
`expires_in_s`, `org_id`) plus an absolute `expires_at_ms` used by `--status`.

Never share `credentials.enc` or `credentials.machine`: together they are the
credential.

## Refresh

```text
zero login opencode --refresh
```

`--refresh` reads the active `opencode` entry, calls the console refresh
endpoint with the stored refresh token, and replaces the entry in place. The
account label and store path are preserved.

It **fails closed** when:

- no credential is stored,
- the stored credential has no refresh token,
- the endpoint rejects the refresh token (`zero.prv.auth`).

There is no fallback to an access token that may already be expired. Sign in
again with `zero login opencode`.

Refresh never prints access or refresh token values.

## Status

```text
zero login --status
zero login opencode --status
zero login opencode --status --json
```

Text output names the account and the remaining lifetime. JSON output has a
stable shape and never contains a token:

```json
{"provider":"opencode","account":"default","expires_at_ms":1790000000000,"stored":true}
```

When nothing is stored: `account` and `expires_at_ms` are `null` and `stored` is
`false`. `--status` never creates the store file.

## Logout

```text
zero logout opencode
```

Deletes every account stored under provider `opencode` and leaves other
providers alone.

```text
zero logout --all
```

Deletes `credentials.enc`, `credentials.machine`, and any temporary store file,
which clears **every** provider. There is no undo. The next `zero login` creates
a fresh store and machine key.

## Troubleshooting

| Symptom | Meaning / fix |
| --- | --- |
| `zero.prv.auth` with `expired_token` | The user code expired before approval. Run `zero login opencode` again. |
| Polling seems slow after `slow_down` | The server asked for a longer interval; the CLI adds 5 seconds. This is normal. |
| `zero.fnd.offline` / `zero.prv.unavailable` | The console is unreachable. Check proxy/VPN and DNS, then retry. |
| `zero.prv.protocol` | The console returned a shape this build does not understand. Update Zero. |
| `zero.tru.tamper` / `zero.fnd.corrupt` | The store or envelope was modified, or the machine key belongs to another installation. Move the old files aside and sign in again. |
| `a passphrase is required to unlock` | The store was created with `--passphrase-stdin`. Pass the same passphrase again with `--passphrase-stdin`. |
| `this store unlocks with a machine key` | A passphrase was supplied for a machine-bound store. Drop `--passphrase-stdin`. |
| Copying `credentials.enc` to another machine fails | The machine key is per installation (DPAPI on Windows). Sign in on the target machine. |
| Status says `stored` but turns fail | Login is not routing. See below. |

## Limitations

- **Model routing is not wired by this command.** `zero login opencode` only
  proves the credential flow and stores a usable token. Running a real turn
  still requires the provider pool wiring and the daemon; without those,
  `zero resume` reports that attach arrives with the worker supervisor.
- The free-model count printed after login is read from the shipped
  `crates/zero-model/data/models.json` table, not from a live entitlement call.
  Free-tier availability, quotas, and data terms are set by OpenCode and can
  change without a Zero release.
- Only provider `opencode` has a real sign-in flow. Other provider names return
  `zero.fnd.unavailable` rather than a fake success.
- The store protects data at rest on this machine. It does not defend against a
  process already running as the same user.
