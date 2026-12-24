// SPDX-License-Identifier: MIT OR Apache-2.0
//! Keys at rest (board 735, ruled A): the account key and every role's keys are stored wrapped by
//! the operating system, never as plain PEM.
//!
//! * **Windows:** DPAPI (`CryptProtectData`), bound to the current user on this machine.
//! * **Unix:** AES-256-GCM under a wrap key kept in a file OUTSIDE the key folder (see [`wrap_key_path`]),
//!   created owner-only on first use.
//!
//! In both, a key folder copied to another account or another machine does not load: the wrap secret
//! does not travel with it. **This does not stop malware that runs as the same OS account**, which can
//! call the same OS function or read the same wrap file. There is no passphrase mode.
//!
//! The stored form is text, so a stray reader fails loudly instead of misparsing it:
//! `SYNAPSE-PROTECTED-KEY v1 <scheme>` on the first line, then one line of base64.

use std::io;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

/// First word of a protected file. A file that does not start with it is plaintext PEM (to migrate).
pub const MAGIC: &str = "SYNAPSE-PROTECTED-KEY v1";

#[derive(Debug, PartialEq, Eq)]
pub enum ProtectError {
    /// Not a protected file at all.
    NotProtected,
    /// Protected, but not for this user or machine, or damaged.
    CannotUnwrap,
    /// The operating system's protection could not be used.
    Unavailable(io::ErrorKind),
}

/// Whether `text` is a protected file (as opposed to plaintext PEM).
pub fn is_protected(text: &[u8]) -> bool {
    text.starts_with(MAGIC.as_bytes())
}

/// Wrap `plain` for this user and machine. `context` names the item and is bound into the wrapping,
/// so a protected account key cannot be passed off as a role key.
pub fn protect(plain: &[u8], context: &str) -> Result<Vec<u8>, ProtectError> {
    let (scheme, blob) = os::wrap(plain, context.as_bytes())?;
    Ok(format!("{MAGIC} {scheme}\n{}\n", B64.encode(blob)).into_bytes())
}

/// Undo [`protect`]. Fails with `CannotUnwrap` for a file from another user or machine.
pub fn unprotect(stored: &[u8], context: &str) -> Result<Vec<u8>, ProtectError> {
    let text = std::str::from_utf8(stored).map_err(|_| ProtectError::NotProtected)?;
    let mut lines = text.lines();
    let head = lines.next().ok_or(ProtectError::NotProtected)?;
    let scheme = head
        .strip_prefix(MAGIC)
        .ok_or(ProtectError::NotProtected)?
        .trim();
    if scheme != os::SCHEME {
        // A file wrapped by a different scheme than this platform's cannot be opened here.
        return Err(ProtectError::CannotUnwrap);
    }
    let blob = B64
        .decode(lines.next().unwrap_or("").trim())
        .map_err(|_| ProtectError::CannotUnwrap)?;
    os::unwrap(&blob, context.as_bytes())
}

/// Overwrite `path` with zeros of the same length and flush it, before the caller replaces it. Best
/// effort: a copy-on-write disk or a backup can still hold the old bytes.
pub fn scrub(path: &Path) -> io::Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(path)?.len() as usize;
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(&vec![0u8; len])?;
    file.sync_all()
}

#[cfg(windows)]
mod os {
    use super::ProtectError;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };

    pub const SCHEME: &str = "dpapi";

    fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: bytes.len() as u32,
            pbData: bytes.as_ptr() as *mut u8,
        }
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        // SAFETY: the OS filled `out` with `cbData` bytes it allocated; we copy and free them once.
        unsafe {
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as _);
            bytes
        }
    }

    pub fn wrap(plain: &[u8], context: &[u8]) -> Result<(&'static str, Vec<u8>), ProtectError> {
        let input = blob(plain);
        let entropy = blob(context);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: both blobs point at live slices for the call; `out` is written by the OS.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(ProtectError::Unavailable(std::io::ErrorKind::Other));
        }
        Ok((SCHEME, take(out)))
    }

    pub fn unwrap(stored: &[u8], context: &[u8]) -> Result<Vec<u8>, ProtectError> {
        let input = blob(stored);
        let entropy = blob(context);
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `wrap`; no description pointer is requested.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            return Err(ProtectError::CannotUnwrap);
        }
        Ok(take(out))
    }
}

#[cfg(not(windows))]
mod os {
    use super::ProtectError;
    use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    use ring::rand::{SecureRandom, SystemRandom};
    use std::io;
    use std::path::PathBuf;

    pub const SCHEME: &str = "aes256gcm-file";

    /// Where the wrap key lives: `SYNAPSE_KEY_WRAP_FILE`, else `$XDG_CONFIG_HOME/synapse/key-wrap.key`,
    /// else `$HOME/.config/synapse/key-wrap.key`. Never inside the key folder, so copying that folder
    /// does not copy the secret that opens it.
    pub fn wrap_key_path() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("SYNAPSE_KEY_WRAP_FILE") {
            return Some(PathBuf::from(path));
        }
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
        Some(base.join("synapse").join("key-wrap.key"))
    }

    fn unavailable(kind: io::ErrorKind) -> ProtectError {
        ProtectError::Unavailable(kind)
    }

    /// The wrap key: read from its file, or created owner-only if absent and `create` is set.
    fn wrap_key(create: bool) -> Result<[u8; 32], ProtectError> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let path = wrap_key_path().ok_or(unavailable(io::ErrorKind::NotFound))?;
        match std::fs::read(&path) {
            Ok(bytes) => {
                let mode = std::fs::metadata(&path)
                    .map_err(|e| unavailable(e.kind()))?
                    .permissions()
                    .mode();
                if mode & 0o077 != 0 {
                    return Err(unavailable(io::ErrorKind::PermissionDenied));
                }
                <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| ProtectError::CannotUnwrap)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && create => {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir).map_err(|e| unavailable(e.kind()))?;
                }
                let mut key = [0u8; 32];
                SystemRandom::new()
                    .fill(&mut key)
                    .map_err(|_| unavailable(io::ErrorKind::Other))?;
                let made = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path);
                match made {
                    Ok(mut file) => {
                        use std::io::Write;
                        file.write_all(&key).map_err(|e| unavailable(e.kind()))?;
                        file.sync_all().map_err(|e| unavailable(e.kind()))?;
                        Ok(key)
                    }
                    // A racing process made it first: its key is the one.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => wrap_key(false),
                    Err(e) => Err(unavailable(e.kind())),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Err(ProtectError::CannotUnwrap),
            Err(e) => Err(unavailable(e.kind())),
        }
    }

    fn sealing_key(key: &[u8; 32]) -> Result<LessSafeKey, ProtectError> {
        UnboundKey::new(&AES_256_GCM, key)
            .map(LessSafeKey::new)
            .map_err(|_| unavailable(io::ErrorKind::Other))
    }

    pub fn wrap(plain: &[u8], context: &[u8]) -> Result<(&'static str, Vec<u8>), ProtectError> {
        let key = sealing_key(&wrap_key(true)?)?;
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| unavailable(io::ErrorKind::Other))?;
        let mut data = plain.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context),
            &mut data,
        )
        .map_err(|_| unavailable(io::ErrorKind::Other))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&data);
        Ok((SCHEME, out))
    }

    pub fn unwrap(stored: &[u8], context: &[u8]) -> Result<Vec<u8>, ProtectError> {
        if stored.len() < NONCE_LEN {
            return Err(ProtectError::CannotUnwrap);
        }
        let key = sealing_key(&wrap_key(false)?)?;
        let (nonce, body) = stored.split_at(NONCE_LEN);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| ProtectError::CannotUnwrap)?;
        let mut data = body.to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(context), &mut data)
            .map_err(|_| ProtectError::CannotUnwrap)?;
        Ok(plain.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_protected_value_round_trips_and_is_not_plaintext() {
        let secret = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let stored = protect(secret, "account key").expect("protect");
        assert!(is_protected(&stored));
        assert!(
            !stored.windows(10).any(|w| w == b"PRIVATE KE"),
            "the stored form holds no plaintext"
        );
        assert_eq!(
            unprotect(&stored, "account key").expect("unprotect"),
            secret
        );
    }

    #[test]
    fn a_value_wrapped_for_one_item_does_not_open_as_another() {
        let stored = protect(b"secret", "account key").unwrap();
        assert_eq!(
            unprotect(&stored, "role signing key"),
            Err(ProtectError::CannotUnwrap)
        );
        // Control: the right context opens it.
        assert!(unprotect(&stored, "account key").is_ok());
    }

    #[test]
    fn damaged_or_foreign_text_is_refused() {
        assert_eq!(
            unprotect(b"-----BEGIN", "x"),
            Err(ProtectError::NotProtected)
        );
        let mut stored = protect(b"secret", "x").unwrap();
        let last = stored.len() - 3;
        stored[last] = if stored[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(unprotect(&stored, "x"), Err(ProtectError::CannotUnwrap));
    }
}
