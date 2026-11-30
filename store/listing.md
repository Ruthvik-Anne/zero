# Store listing copy

Play Store fields for `ai.zero.app`. Keep this file and the app's `strings.xml`
in sync; the release checklist checks both.

## Identity

| Field | Value |
|---|---|
| App name | Zero |
| Package | `ai.zero.app` |
| Category | Productivity |
| Contact email | support@zero.example (replace before publishing) |
| Privacy policy URL | https://zero.example/privacy (replace before publishing) |
| Terms URL | https://zero.example/terms (replace before publishing) |
| Content rating | Everyone |
| Ads | None |

## Short description (80 characters max)

> Drive your own Zero agent from your phone over a private mesh link.

## Full description (4000 characters max)

> Zero is a client for a Zero agent that you run on your own computer.
>
> Pair once by scanning a code shown by your Zero daemon, then start and steer
> sessions from your phone. You keep the model keys, the workspace, and the
> transcript on the machine you control; the phone is a remote control.
>
> **What you can do**
> - Start a prompt, steer a running turn, or queue the next instruction.
> - Read a session transcript as it streams.
> - Approve or deny an action after checking its digest.
> - Type a secret into a screen that is protected against screenshots and
>   recents previews.
> - Share text, links, or files from other apps straight into a session.
>
> **How it connects**
> Zero pairs over your local network using a UDP mesh link, not a cloud
> account. The pairing code carries the peer address and a one-time join token;
> the owner approves the device on the host. Nothing is proxied through us.
>
> **What it does not do**
> - No ads, no analytics, no third-party trackers.
> - No cloud account and no upload of your prompts, files, or transcripts.
> - No access to your contacts, location, microphone, or photos beyond the file
>   you explicitly share.
>
> Zero is for people who already run the Zero daemon. Without a paired host the
> app shows setup instructions and does nothing else.

## Graphics to produce

Screenshots and the feature graphic are captured from the debug build and stored
under `store/assets/`:

| Asset | Size | Source |
|---|---|---|
| App icon | 512×512 PNG, 32-bit | `android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml` render |
| Feature graphic | 1024×500 PNG | `store/assets/feature.png` |
| Phone screenshots | 1080×1920 or larger, 2–8 | pairing, sessions, transcript, approvals, share |
| 7-inch tablet | optional | sessions |
| 10-inch tablet | optional | transcript |

Rules for screenshots: no real tokens, session ids, secrets, or personal data;
use the demo peer and the sample workspace. Every screenshot must show the
current build (no pre-release UI).
