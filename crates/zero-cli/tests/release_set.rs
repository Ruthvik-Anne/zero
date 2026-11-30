//! T-PUB-25 evidence: a real signed CLI release set. The executable is the
//! `zero` binary cargo just built for this test run, the SBOM comes from the
//! repository's real `Cargo.lock`, and the manifest is signed, saved,
//! reloaded, and re-verified through the same fail-closed
//! `verify_embedded` path the installer uses (INST-02, PUB-05).
//!
//! The signing key is a deterministic test seed, not a release key: the
//! production key is minted offline by the release owner (T-PUB-30). What this
//! test proves is the pipeline shape — real exe, real SBOM, real signature,
//! and the missing-key refusal — not the production key itself.
//!
//! One command reproduces everything:
//! `cargo test -p zero-cli --test release_set -- --nocapture`

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use ed25519_dalek::SigningKey;
use std::path::Path;
use zero_cli::packaging::{
    assemble_release_set, load_signed, save_signed, verify_embedded, PackagingErrorKind,
    ReleaseSetRequest, SignedRelease, RELEASE_PUBKEY_ENV,
};

/// Deterministic test seed. It is not a release key and is only reachable
/// through the `ZERO_RELEASE_PUBKEY_B64` variable this test sets for its own
/// process; the compile-time embedded-key path (`option_env!`) still wins in a
/// real release build.
const TEST_SEED: [u8; 32] = [0x5a; 32];

/// The commit this working tree claims to release. Any 7-64 lowercase hex
/// string validates; a release build stamps the real commit.
const GIT_SHA: &str = "0f12265786dfbc3a9f9a4a83c0d0e1a2b3c4d5e6";

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&TEST_SEED)
}

fn lock_text() -> String {
    // Forward slashes so the path resolves on POSIX CI hosts too.
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let text = std::fs::read_to_string(path).expect("the repository Cargo.lock");
    assert!(text.contains("zero-cli"), "the SBOM source must be the real lock file");
    text
}

fn request<'a>(exe_path: &'a Path, lock: &'a str) -> ReleaseSetRequest<'a> {
    ReleaseSetRequest {
        target: "x86_64-pc-windows-msvc",
        version: env!("CARGO_PKG_VERSION"),
        git_sha: GIT_SHA,
        channel: "stable",
        now_ms: 1_767_139_200_000,
        exe_path,
        lock_text: lock,
    }
}

#[test]
fn a_real_release_set_signs_verifies_and_fails_closed_without_a_key() {
    let exe_path = Path::new(env!("CARGO_BIN_EXE_zero"));
    let exe_bytes = std::fs::read(exe_path).expect("the built zero executable");
    assert!(!exe_bytes.is_empty(), "the release executable is real and non-empty");
    let lock = lock_text();
    let key = signing_key();
    let encoded = B64.encode(key.verifying_key().as_bytes());

    // 1. Fail closed first (PUB-05): with no configured release public key
    //    nothing is assembled, and the error names the variable to set.
    //    This test build has no compile-time key, so clearing the runtime
    //    variable leaves the process unconfigured.
    std::env::remove_var(RELEASE_PUBKEY_ENV);
    let error = assemble_release_set(&request(exe_path, &lock), &key)
        .expect_err("no configured key means no release set");
    assert_eq!(error.kind(), PackagingErrorKind::Unavailable);
    assert!(
        error.message().contains(RELEASE_PUBKEY_ENV),
        "the refusal names the variable: {error}"
    );

    // 2. Configure the test key's public half and assemble for real. The
    //    artifact digest and size must match the executable cargo built.
    std::env::set_var(RELEASE_PUBKEY_ENV, &encoded);
    let set = assemble_release_set(&request(exe_path, &lock), &key)
        .expect("the real release set assembles and verifies");
    assert_eq!(set.exe_bytes, exe_bytes.len() as u64);
    let expected_archive =
        zero_cli::packaging::artifact_name("x86_64-pc-windows-msvc", env!("CARGO_PKG_VERSION"))
            .expect("the archive name is valid");
    assert_eq!(set.archive_name, expected_archive);
    let artifact = &set.signed.manifest.artifacts[0];
    assert_eq!(artifact.bytes, exe_bytes.len() as u64);
    assert_eq!(artifact.sha256, sha256_hex(&exe_bytes));

    // The SBOM was derived from the real Cargo.lock, so it names real
    // dependencies of this workspace, not the fixture lock from the unit
    // tests.
    let names: Vec<&str> = set
        .signed
        .manifest
        .sbom
        .iter()
        .map(|component| component.name.as_str())
        .collect();
    for expected in ["zero-cli", "serde", "ed25519-dalek"] {
        assert!(
            names.contains(&expected),
            "the SBOM names `{expected}` (has: {names:?})"
        );
    }

    // 3. The signed manifest verifies through the embedded-key path — the
    //    same one the installer runs — and survives a save/reload round trip.
    verify_embedded(&set.signed).expect("the configured key verifies the set");
    let directory = tempfile::tempdir().expect("tempdir");
    let manifest_path = directory.path().join("zero-cli-0.1.0.signed.json");
    save_signed(&manifest_path, &set.signed).expect("the signed manifest is written");
    let reloaded: SignedRelease = load_signed(&manifest_path).expect("the signed manifest loads");
    verify_embedded(&reloaded).expect("the reloaded set still verifies");

    // A tampered manifest must be refused: corrupt one byte of the reloaded
    // file and expect a typed packaging error from the strict parser.
    let raw = std::fs::read(&manifest_path).expect("raw manifest bytes");
    let mut tampered = raw.clone();
    let position = tampered
        .iter()
        .rposition(|byte| *byte == b'"')
        .expect("a quote byte to corrupt");
    tampered[position] = b' ';
    std::fs::write(&manifest_path, tampered).expect("the tampered manifest");
    let error = load_signed(&manifest_path).expect_err("a corrupted manifest is refused");
    assert!(
        matches!(
            error.kind(),
            PackagingErrorKind::InvalidManifest | PackagingErrorKind::Json
        ),
        "the refusal is typed: {error}"
    );

    std::env::remove_var(RELEASE_PUBKEY_ENV);
}

/// Lowercase hex SHA-256, matching the digest the packager records.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
