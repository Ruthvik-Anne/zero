# Zero privacy policy

_Last updated: 2026-11-26. This policy describes the Zero Android app
(`ai.zero.app`) and the Zero daemon it connects to._

## Summary

Zero is a remote control for an agent you run on hardware you control. We do not
operate a service that receives your prompts, files, transcripts, or credentials.
The app talks directly to your daemon over your network.

## What the app stores on your device

| Data | Why | Where |
|---|---|---|
| Paired peer address (`host:port`) and peer id | Reconnect without scanning again | App-private storage, encrypted with a key held in the Android Keystore |
| Single-use join token | Complete pairing once | Deleted after the host accepts the device |
| App settings (theme, notification toggle, last session) | Remember your choices | App-private storage |
| Screenshot-protected screens | Approvals and secret entry | Held in memory only; never written to disk |

The app does **not** store your prompts or transcripts on the device; the
transcript is read from the daemon and kept in memory for the open session. If
you share a file, the app streams it to the daemon and does not keep a copy.

## What the app sends

- To your daemon, over the paired mesh link: the commands you issue (prompt,
  steer, queue, cancel), approvals and denials, secret values you type, and files
  you explicitly share.
- To us: **nothing.** There is no analytics, crash reporting, advertising, or
  telemetry endpoint in the app, and no account system.

## What the daemon does

The daemon runs on your computer and is covered by the policy you accept for that
installation. It may contact the model providers you configure. Those requests
go from your computer to the provider you chose, under your own account and that
provider's terms. They are not routed through us.

## Permissions

| Permission | Use |
|---|---|
| Internet | Reach the paired daemon on your network |
| Camera | Scan the pairing QR code; only while the pairing screen is open |
| Notifications | Show a foreground-service status and new-approval alerts (Android 13+ asks at runtime) |
| Use biometric | Unlock the app before revealing pairing or approval actions |
| Foreground service | Keep the session connection alive while the app is backgrounded |

The app does not request location, contacts, microphone, SMS, or broad storage
access.

## Security

Pairing tokens are single use and can be revoked by the host. Payloads are
protected on the local link only to the extent the current mesh transport
provides; see `docs/mutation-testing.md` and `docs/android.md` for the exact
state of transport encryption. Treat an untrusted local network accordingly.

## Children

The app is a developer tool and is not directed at children under 13.

## Changes

Material changes to this policy are published with a new app version and noted in
the release notes.

## Contact

support@zero.example (replace with the project support address before
publishing).
