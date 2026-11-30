//! Machine-bound key protection (CRT-06, CRT-09, T-PUB-06).
//!
//! The encrypted credential fallback needs a key that survives an unattended
//! daemon restart without a passphrase. On Windows the key is protected with
//! DPAPI in machine scope (`CryptProtectData` with
//! `CRYPTPROTECT_LOCAL_MACHINE`); on other platforms it is stored as a
//! 32-byte owner-only file. A file with the DPAPI prefix is refused on a
//! non-Windows host instead of being silently treated as raw key material.
//!
//! Public interface:
//!
//! - [`MachineKey::load_or_create`] reads the protected key or mints a new one.
//! - [`MachineKey::as_bytes`] returns the 32-byte secret for key derivation.
//! - The key never appears in `Debug`.
//!
//! This is the DPAPI/file backend. TPM, systemd-creds, and Keychain backends can
//! replace the file backend without changing callers.

use std::path::{Path, PathBuf};

use zero_types::error::{ErrorCode, Result, ZeroError};

/// Length of a machine key.
pub const MACHINE_KEY_BYTES: usize = 32;

/// Prefix identifying a DPAPI-protected blob.
pub const DPAPI_PREFIX: &[u8] = b"ZDPAPI1";

/// A 32-byte machine-bound key.
pub struct MachineKey {
    key: [u8; MACHINE_KEY_BYTES],
    path: PathBuf,
}

impl std::fmt::Debug for MachineKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MachineKey")
            .field("path", &self.path)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl MachineKey {
    /// Load the protected key at `path`, creating one when it does not exist.
    ///
    /// A legacy raw 32-byte file is accepted and, on Windows, migrated to a
    /// DPAPI-protected file.
    pub fn load_or_create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        match std::fs::read(&path) {
            Ok(bytes) => {
                let (key, legacy_raw) = decode(&path, &bytes)?;
                if cfg!(windows) && legacy_raw {
                    // A legacy raw key is re-protected in place (DPAPI
                    // machine scope) so the plaintext never survives a load.
                    write_protected(&path, &key)?;
                }
                if cfg!(unix) && legacy_raw {
                    // B-23: the migration must keep the key owner-only on
                    // unix too — a world-readable legacy key (0644) is
                    // restricted to 0600 here, mirroring the Windows rewrite.
                    restrict(&path)?;
                }
                Ok(Self { key, path })
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut key = [0u8; MACHINE_KEY_BYTES];
                getrandom::getrandom(&mut key)
                    .map_err(|e| ZeroError::new(ErrorCode::Internal, e.to_string()))?;
                write_protected(&path, &key)?;
                Ok(Self { key, path })
            }
            Err(error) => Err(error.into()),
        }
    }

    /// The raw key bytes for key derivation.
    pub fn as_bytes(&self) -> &[u8; MACHINE_KEY_BYTES] {
        &self.key
    }

    /// Where the protected key is stored.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn decode(path: &Path, bytes: &[u8]) -> Result<([u8; MACHINE_KEY_BYTES], bool)> {
    if bytes.starts_with(DPAPI_PREFIX) {
        #[cfg(windows)]
        {
            let plaintext = dpapi::unprotect(&bytes[DPAPI_PREFIX.len()..]).map_err(|error| {
                ZeroError::new(
                    ErrorCode::TamperDetected,
                    format!("{}: the DPAPI machine key could not be unprotected: {error}", path.display()),
                )
            })?;
            return array(&plaintext, path, false);
        }
        #[cfg(not(windows))]
        {
            return Err(ZeroError::new(
                ErrorCode::Unavailable,
                format!(
                    "{} is a DPAPI-protected machine key; this platform needs its own OS key backend",
                    path.display()
                ),
            ));
        }
    }
    array(bytes, path, true)
}

fn array(
    bytes: &[u8],
    path: &Path,
    legacy_raw: bool,
) -> Result<([u8; MACHINE_KEY_BYTES], bool)> {
    if bytes.len() != MACHINE_KEY_BYTES {
        return Err(ZeroError::new(
            ErrorCode::Corrupt,
            format!(
                "{} holds {} bytes; a machine key is {} bytes",
                path.display(),
                bytes.len(),
                MACHINE_KEY_BYTES
            ),
        ));
    }
    let mut key = [0u8; MACHINE_KEY_BYTES];
    key.copy_from_slice(bytes);
    Ok((key, legacy_raw))
}

fn write_protected(path: &Path, key: &[u8; MACHINE_KEY_BYTES]) -> Result<()> {
    let bytes = encode(key)?;
    let tmp = path.with_extension("machine.tmp");
    let _ = std::fs::remove_file(&tmp);
    write_owner_only(&tmp, &bytes)?;
    std::fs::rename(&tmp, path)?;
    restrict(path)?;
    Ok(())
}

fn encode(key: &[u8; MACHINE_KEY_BYTES]) -> Result<Vec<u8>> {
    #[cfg(windows)]
    {
        let protected = dpapi::protect(key).map_err(|error| {
            ZeroError::new(
                ErrorCode::Unavailable,
                format!("DPAPI could not protect the machine key: {error}"),
            )
        })?;
        let mut bytes = Vec::with_capacity(DPAPI_PREFIX.len() + protected.len());
        bytes.extend_from_slice(DPAPI_PREFIX);
        bytes.extend_from_slice(&protected);
        Ok(bytes)
    }
    #[cfg(not(windows))]
    {
        Ok(key.to_vec())
    }
}

#[cfg(unix)]
fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn restrict(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
mod dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            data_in: *const DataBlob,
            description: *const u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
        fn CryptUnprotectData(
            data_in: *const DataBlob,
            description_out: *mut *mut u16,
            entropy: *const DataBlob,
            reserved: *mut c_void,
            prompt: *mut c_void,
            flags: u32,
            data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;
    const CRYPTPROTECT_LOCAL_MACHINE: u32 = 0x4;

    /// Flags used for protection. Machine scope is a security property: a
    /// per-user blob would not unlock for the daemon after a service restart
    /// under another account, so the value is asserted by a test rather than
    /// left implicit in the call.
    pub(crate) const PROTECT_FLAGS: u32 = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;

    pub fn protect(bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = DataBlob {
            cb_data: bytes.len() as u32,
            pb_data: bytes.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                PROTECT_FLAGS,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("CryptProtectData failed".into());
        }
        let result = copy_and_free(&output);
        Ok(result)
    }

    pub fn unprotect(bytes: &[u8]) -> Result<Vec<u8>, String> {
        let input = DataBlob {
            cb_data: bytes.len() as u32,
            pb_data: bytes.as_ptr() as *mut u8,
        };
        let mut output = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        if ok == 0 {
            return Err("CryptUnprotectData failed".into());
        }
        Ok(copy_and_free(&output))
    }

    fn copy_and_free(blob: &DataBlob) -> Vec<u8> {
        let bytes = unsafe { std::slice::from_raw_parts(blob.pb_data, blob.cb_data as usize) }.to_vec();
        unsafe {
            LocalFree(blob.pb_data as *mut c_void);
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    #[test]
    fn a_machine_key_round_trips_and_is_not_raw_on_windows() {
        let dir = dir();
        let path = dir.path().join("keys").join("credentials.machine");
        let first = MachineKey::load_or_create(&path).expect("create");
        let again = MachineKey::load_or_create(&path).expect("reload");
        assert_eq!(first.as_bytes(), again.as_bytes());
        assert!(!format!("{first:?}").contains(&hex(first.as_bytes())));
        let raw = std::fs::read(&path).expect("read");
        #[cfg(windows)]
        {
            assert!(raw.starts_with(DPAPI_PREFIX));
            assert!(!contains(&raw, first.as_bytes()));
        }
        #[cfg(not(windows))]
        {
            assert_eq!(raw.len(), MACHINE_KEY_BYTES);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
    }

    #[test]
    fn a_tampered_machine_key_is_refused_or_changes_the_key() {
        let dir = dir();
        let path = dir.path().join("credentials.machine");
        let key = MachineKey::load_or_create(&path).expect("create");
        let mut raw = std::fs::read(&path).expect("read");
        if raw.len() > 1 {
            let last = raw.len() - 1;
            raw[last] ^= 0xff;
            std::fs::write(&path, &raw).unwrap();
            #[cfg(windows)]
            {
                // DPAPI authenticates the blob: a flipped byte must fail closed.
                let error = MachineKey::load_or_create(&path).expect_err("tamper refused");
                assert!(matches!(
                    error.code(),
                    ErrorCode::TamperDetected | ErrorCode::Unavailable | ErrorCode::Corrupt
                ));
            }
            #[cfg(not(windows))]
            {
                // A raw key file has no integrity tag; changing a byte yields a
                // different key and existing credentials then fail to decrypt.
                // The business invariant is tested through EncryptedStore below.
                let changed = MachineKey::load_or_create(&path).expect("still 32 bytes");
                assert_ne!(changed.as_bytes(), key.as_bytes());
            }
        }
        assert_ne!(key.as_bytes(), &[0u8; MACHINE_KEY_BYTES]);
    }

    #[test]
    fn a_changed_raw_key_cannot_open_the_old_credentials() {
        let dir = dir();
        let store_path = dir.path().join("c.enc");
        let machine = dir.path().join("c.machine");
        {
            let mut store = crate::credentials::EncryptedStore::open(&store_path, None).unwrap();
            store.set("openai", "default", "sk-secret").unwrap();
        }
        // On Unix the machine key is a raw file; corrupting it changes key
        // material, and the existing envelope must fail closed.
        #[cfg(not(windows))]
        {
            let mut raw = std::fs::read(&machine).unwrap();
            raw[0] ^= 0x01;
            std::fs::write(&machine, raw).unwrap();
            let error = crate::credentials::EncryptedStore::open(&store_path, None)
                .expect_err("a changed machine key cannot decrypt");
            assert_eq!(error.code(), ErrorCode::TamperDetected);
        }
        // On Windows DPAPI rejects the tampered key file itself; opening the
        // store must also fail closed.
        #[cfg(windows)]
        {
            let mut raw = std::fs::read(&machine).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 0x01;
            std::fs::write(&machine, raw).unwrap();
            let error = crate::credentials::EncryptedStore::open(&store_path, None)
                .expect_err("a tampered DPAPI key cannot decrypt");
            assert!(matches!(
                error.code(),
                ErrorCode::TamperDetected | ErrorCode::Unavailable | ErrorCode::Corrupt
            ));
        }
    }

    #[test]
    fn a_legacy_raw_key_is_accepted() {
        let dir = dir();
        let path = dir.path().join("legacy.machine");
        let raw = [7u8; MACHINE_KEY_BYTES];
        std::fs::write(&path, raw).unwrap();
        let key = MachineKey::load_or_create(&path).expect("legacy");
        assert_eq!(key.as_bytes(), &raw);
    }

    #[test]
    fn two_machine_keys_are_independent() {
        let dir = dir();
        let first = MachineKey::load_or_create(dir.path().join("one.machine")).unwrap();
        let second = MachineKey::load_or_create(dir.path().join("two.machine")).unwrap();
        // A constant or zeroed key would make every store decryptable by every
        // other store on the machine.
        assert_ne!(first.as_bytes(), second.as_bytes());
        assert_ne!(first.as_bytes(), &[0u8; MACHINE_KEY_BYTES]);
        assert_ne!(first.as_bytes(), &[1u8; MACHINE_KEY_BYTES]);
    }

    #[test]
    fn the_key_reports_where_it_lives() {
        let dir = dir();
        let path = dir.path().join("keys").join("credentials.machine");
        let key = MachineKey::load_or_create(&path).unwrap();
        assert_eq!(key.path(), path.as_path());
    }

    #[test]
    fn loading_an_existing_protected_key_does_not_rewrite_it() {
        let dir = dir();
        let path = dir.path().join("credentials.machine");
        let _ = MachineKey::load_or_create(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let _ = MachineKey::load_or_create(&path).unwrap();
        let after = std::fs::read(&path).unwrap();
        // Re-protecting a blob mints fresh DPAPI randomness, so an unchanged
        // file proves the load path did not take the create/migrate branch.
        assert_eq!(before, after);
    }

    #[test]
    fn key_files_of_the_wrong_length_are_refused() {
        let dir = dir();
        for length in [0usize, 1, MACHINE_KEY_BYTES - 1, MACHINE_KEY_BYTES + 1] {
            let path = dir.path().join(format!("short-{length}.machine"));
            std::fs::write(&path, vec![9u8; length]).unwrap();
            let error = MachineKey::load_or_create(&path).expect_err("wrong length refused");
            assert_eq!(error.code(), ErrorCode::Corrupt, "length {length}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_uses_machine_scope_without_ui() {
        // 0x1 = CRYPTPROTECT_UI_FORBIDDEN, 0x4 = CRYPTPROTECT_LOCAL_MACHINE.
        // Machine scope is what lets an unattended daemon read the store after a
        // restart; dropping it silently binds the key to one user profile.
        assert_eq!(super::dpapi::PROTECT_FLAGS, 0x1 | 0x4);
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Windows-only: the DPAPI blob must never contain the raw key bytes.
    #[cfg(windows)]
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    #[test]
    fn debug_renders_the_shape_and_never_the_key() {
        let dir = dir();
        let path = dir.path().join("credentials.machine");
        let key = MachineKey::load_or_create(&path).unwrap();
        let rendered = format!("{key:?}");
        assert!(rendered.contains("MachineKey"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
        assert!(rendered.contains("credentials.machine"), "{rendered}");
        assert!(!rendered.contains(&hex(key.as_bytes())));
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_key_file_is_refused_and_never_overwritten() {
        use std::os::unix::fs::PermissionsExt;

        let dir = dir();
        let path = dir.path().join("locked.machine");
        std::fs::write(&path, [7u8; MACHINE_KEY_BYTES]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // The read failure must surface; the implementation must not respond by
        // minting a fresh key over the unreadable one, which would orphan every
        // credential encrypted under it.
        let error = MachineKey::load_or_create(&path).expect_err("unreadable key refused");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw, vec![7u8; MACHINE_KEY_BYTES], "the key file was overwritten");
    }

    #[test]
    fn a_failed_read_never_leaves_a_temporary_key_behind() {
        let dir = dir();
        // A directory where the key should be fails the read for a reason other
        // than absence on every platform. The failure must surface without an
        // attempted mint, which would leave a stray `*.machine.tmp` file next to
        // a key store the caller cannot read.
        let path = dir.path().join("blocked.machine");
        std::fs::create_dir(&path).unwrap();
        let error = MachineKey::load_or_create(&path).expect_err("a blocked key path is refused");
        assert!(
            !error.message().is_empty(),
            "the read failure is reported, not swallowed"
        );
        assert!(
            !dir.path().join("blocked.machine.tmp").exists(),
            "no temporary key file may be written when the read failed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_key_file_is_owner_only_after_creation_and_migration() {
        use std::os::unix::fs::PermissionsExt;

        let dir = dir();
        let path = dir.path().join("perm.machine");
        MachineKey::load_or_create(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "a minted key is owner-only");

        // A legacy raw key is migrated; the replacement stays owner-only.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, [7u8; MACHINE_KEY_BYTES]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        MachineKey::load_or_create(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "a migrated key is owner-only again");
    }
}
