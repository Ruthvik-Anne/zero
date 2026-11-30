# Play Console data safety answers

These answers describe the default `ai.zero.app` build. If a build adds an SDK
that collects data, update this form before shipping that build.

## Overview

| Question | Answer |
|---|---|
| Does your app collect or share any of the required user data types? | **No.** The app stores data locally; it does not transmit data to the developer or to third parties. |
| Is all of the user data collected by your app encrypted in transit? | Not applicable — nothing is collected by us. Local-link transport is between your phone and your own daemon. |
| Do you provide a way for users to request that their data be deleted? | Yes — uninstall, or sign out in Settings, removes local data. Daemon data is under the user's control. |
| Data collected | None |
| Data shared | None |
| Committed to the Play Families policy | No (not a children's app) |
| Independent security review | No |

## Data types — all "not collected / not shared"

| Category | Types | Answer |
|---|---|---|
| Location | Approximate, precise | Not collected |
| Personal info | Name, email, address, phone, race/ethnicity, political or religious beliefs, sexual orientation, other | Not collected |
| Financial info | Payment, credit, other | Not collected |
| Health and fitness | Health, fitness | Not collected |
| Messages | Emails, SMS/MMS, in-app messages, other | Not collected |
| Photos and videos | Photos, videos | Not collected (files are forwarded to the user's own daemon only when shared) |
| Audio | Voice/sound recordings, music | Not collected |
| Files and docs | Files and docs | Not collected (user-initiated transfer to their own daemon) |
| Calendar | Calendar events | Not collected |
| Contacts | Contacts | Not collected |
| App activity | Page views, in-app search history, installed apps, other user-generated content, other actions | Not collected |
| Web browsing | Web browsing history | Not collected |
| App info and performance | Crash logs, diagnostics, other app performance data | Not collected |
| Device or other IDs | Device or other IDs | Not collected |

## Justifications

- **User-initiated transfer.** When a user shares a file or text, the app sends
  it to the daemon the user paired. It is not sent to the developer or any third
  party, and it is not stored on the device.
- **Secrets.** Values typed on the secrets screen go to the user's daemon; they
  are never logged, never written to app storage, and the screen is protected
  with `FLAG_SECURE`.
- **No ads or analytics SDKs.** The dependency set is checked in the release
  checklist; adding an SDK with data collection requires updating this file.
- **Permissions.** Camera is used only for QR pairing; notifications only for the
  foreground service and approval alerts; biometric only to unlock the app.

## Store listing declarations

| Declaration | Answer |
|---|---|
| Contains ads | No |
| In-app purchases | No |
| Target audience | 18+ (developer tool) |
| News app | No |
| COVID-19 app | No |
| Data deletion request URL | https://zero.example/delete (replace before publishing) |
