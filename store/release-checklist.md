# Release checklist (store)

Run this before every published build. Each line needs evidence: a command, a
file, or a screenshot. Do not tick a line that you did not verify.

## 1. Versioning

- [ ] `android/app/build.gradle.kts` `versionCode` is strictly greater than the
      uploaded build, and `versionName` matches the release tag (for example
      `0.1.0`).
- [ ] `Cargo.toml` `workspace.package.version` matches the Android
      `versionName` for a coordinated release.
- [ ] `CHANGELOG.md` has a section for the version.

## 2. Signing

- [ ] The release keystore exists only outside the repository (path from
      `ZERO_ANDROID_KEYSTORE`, password from CI secrets). `git status` shows no
      keystore, `.jks`, or `keystore.properties`.
- [ ] `ZERO_RELEASE_PUBKEY_B64` is set for the CLI/daemon build; the release
      archive verifies against it (see `docs/packaging.md`).
- [ ] `assembleRelease` / `bundleRelease` output is signed:
      `apksigner verify --print-certs <aab|apk>` and the certificate digest is
      recorded in the release notes.
- [ ] The update path refuses a manifest signed with any other key.

## 3. Build quality

- [ ] `:core:test`, `:app:testDebugUnitTest`, `:core:lint`, `:app:lintRelease`
      are green; no `NewApi`, `UnsafeOptInUsageError`, or `MissingPermission`
      warnings.
- [ ] R8 is enabled for release, the mapping file is uploaded with the build,
      and the app runs from the R8 build (pair, list sessions, send a prompt).
- [ ] APK/AAB size is recorded and compared with the previous release.
- [ ] No `android:debuggable`, no `StrictMode` logging, no `Log.d` of payloads,
      secrets, or tokens (`grep -rn "Log\.[dvi](" android/app/src/main`).
- [ ] `FLAG_SECURE` is set on approvals and secrets; the recents thumbnail is
      blank for those screens.

## 4. Privacy and data safety

- [ ] `store/data-safety.md` matches the shipped dependency set. Confirm with
      `./gradlew :app:dependencies` that no analytics, ads, or crash SDK was
      added.
- [ ] The app makes no network request unless a peer is paired (check with a
      proxy or `tcpdump` on a fresh install).
- [ ] Telemetry is off by default; the settings screen has no hidden upload
      toggle.
- [ ] `store/privacy-policy.md` and `store/terms.md` are published at the URLs in
      `store/listing.md`, and the URLs resolve.

## 5. Listing

- [ ] Short description ≤ 80 characters; full description ≤ 4000 characters.
- [ ] 512×512 icon, 1024×500 feature graphic, and at least 2 phone screenshots
      from the current build.
- [ ] Screenshots contain no real tokens, session ids, secrets, or personal data.
- [ ] Contact email and support URL answer.

## 6. Functional smoke test on a physical device

- [ ] Fresh install → pairing screen → scan the daemon's QR → host shows the
      device as pending → approve → sessions list appears.
- [ ] A denied pairing shows the "waiting for owner approval" state and retries.
- [ ] Send a prompt; the transcript streams; the connection banner shows
      reconnecting when the daemon stops and recovers when it returns.
- [ ] Approve one action and deny another; the digest prefix shown matches the
      host log.
- [ ] Type a secret; screenshot and recents are blocked; the value never appears
      in `adb logcat`.
- [ ] Share a text and a file from another app; both arrive in the session.
- [ ] Kill the app; the foreground service notification persists while a turn is
      running and the queued input is delivered on reconnect.
- [ ] Notification permission denial leaves the app usable.

## 7. Post-release

- [ ] Tag the commit, attach the AAB, mapping file, SBOM, and signature digest.
- [ ] Verify the staged rollout percentage and the crash-free rate for 24 hours.
- [ ] Keep the previous version's artifacts for rollback.

## Current status

_Not yet release-ready:_ the checklist is written, but signing keys, the
published URLs, listing graphics, and the physical-device smoke test require the
release owner. See `docs/mutation-testing.md` and `docs/android.md` for the code
state.
