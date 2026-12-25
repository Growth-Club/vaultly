//! Windows Credential Manager backend. An entry is encrypted for the user's
//! logon and stays on this computer. As with the Linux Secret Service, every
//! program of the same user can read it.

use std::ptr::null_mut;

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_MAX_CREDENTIAL_BLOB_SIZE,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};
use zeroize::Zeroizing;

use super::{no_scope, op, scope, KeychainError, KeychainResult, ACCOUNT_NAME, SERVICE_NAME};
use crate::platform::{check, wide};

const PLATFORM_SERVICE: &str = "vaultly-platform-token";
const HUMAN_APPROVAL_SERVICE: &str = "vaultly-human-approval";

/// The name of this store's entry for `service`.
fn target(service: &str) -> KeychainResult<Vec<u16>> {
    let scope = scope().ok_or_else(no_scope)?;
    wide(format!("{service}/{scope}")).map_err(|e| op("Credential Manager name", e))
}

/// The error of a failed call, with "there is no such entry" apart.
fn failure(context: &'static str, error: std::io::Error) -> KeychainError {
    if error.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
        KeychainError::Absent
    } else {
        op(context, error)
    }
}

fn store(service: &str, secret: &str) -> KeychainResult<()> {
    if secret.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        return Err(KeychainError::Operational(format!(
            "Credential Manager takes at most {CRED_MAX_CREDENTIAL_BLOB_SIZE} bytes"
        )));
    }
    let mut target = target(service)?;
    let mut account = wide(ACCOUNT_NAME).map_err(|e| op("Credential Manager name", e))?;
    let mut blob = Zeroizing::new(secret.as_bytes().to_vec());
    let entry = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: account.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: every pointer in `entry` outlives the call, the strings end with
    // a NUL, and the blob is as long as it says.
    check(unsafe { CredWriteW(&entry, 0) })
        .map_err(|e| failure("Credential Manager write failed", e))?;
    if read(service)?.as_str() != secret {
        return Err(KeychainError::Operational(
            "Credential Manager read-back mismatch".to_string(),
        ));
    }
    Ok(())
}

fn read(service: &str) -> KeychainResult<Zeroizing<String>> {
    let target = target(service)?;
    let mut entry: *mut CREDENTIALW = null_mut();
    // SAFETY: the name ends with a NUL. On success `entry` points to an entry
    // whose blob is as long as it says; it is copied, wiped and freed once.
    let bytes = unsafe {
        check(CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut entry))
            .map_err(|e| failure("Credential Manager read failed", e))?;
        let (blob, length) = ((*entry).CredentialBlob, (*entry).CredentialBlobSize);
        let mut copy = Zeroizing::new(Vec::new());
        if !blob.is_null() {
            let blob = std::slice::from_raw_parts_mut(blob, length as usize);
            copy.extend_from_slice(blob);
            zeroize::Zeroize::zeroize(blob);
        }
        CredFree(entry.cast_const().cast());
        copy
    };
    if bytes.is_empty() {
        return Err(KeychainError::Absent);
    }
    std::str::from_utf8(&bytes)
        .map(|text| Zeroizing::new(text.to_owned()))
        .map_err(|e| op("credential is not valid UTF-8", e))
}

fn delete(service: &str) -> KeychainResult<()> {
    let target = target(service)?;
    // SAFETY: the name ends with a NUL.
    check(unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) })
        .map_err(|e| failure("Credential Manager deletion failed", e))
}

/// A session without a logon of its own, such as one over SSH, has none.
pub(super) fn available() -> bool {
    let mut entry: *mut CREDENTIALW = null_mut();
    let Ok(probe) = wide("vaultly-availability-probe") else {
        return false;
    };
    // SAFETY: the name ends with a NUL, and an entry that exists is freed.
    unsafe {
        match check(CredReadW(probe.as_ptr(), CRED_TYPE_GENERIC, 0, &mut entry)) {
            Ok(()) => {
                CredFree(entry.cast_const().cast());
                true
            }
            Err(e) => e.raw_os_error() == Some(ERROR_NOT_FOUND as i32),
        }
    }
}

pub(super) fn store_result(password: &str) -> KeychainResult<()> {
    store(SERVICE_NAME, password)
}

pub(super) fn get_result() -> KeychainResult<String> {
    read(SERVICE_NAME).map(|password| password.to_string())
}

pub(super) fn exists_result() -> KeychainResult<bool> {
    match read(SERVICE_NAME) {
        Ok(_) => Ok(true),
        Err(KeychainError::Absent) => Ok(false),
        Err(e) => Err(e),
    }
}

pub(super) fn delete_result() -> KeychainResult<()> {
    delete(SERVICE_NAME)
}

pub(super) fn platform_store_result(token: &str) -> KeychainResult<()> {
    store(PLATFORM_SERVICE, token)
}

pub(super) fn platform_get_result() -> KeychainResult<String> {
    read(PLATFORM_SERVICE).map(|token| token.to_string())
}

pub(super) fn platform_delete_result() -> KeychainResult<()> {
    delete(PLATFORM_SERVICE)
}

pub(super) fn human_approval_store_result(token: &str) -> KeychainResult<()> {
    store(HUMAN_APPROVAL_SERVICE, token)
}

pub(super) fn human_approval_get_result() -> KeychainResult<String> {
    read(HUMAN_APPROVAL_SERVICE).map(|token| token.to_string())
}

pub(super) fn human_approval_delete_result() -> KeychainResult<()> {
    delete(HUMAN_APPROVAL_SERVICE)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs alone, because it sets variables of this process.
    #[test]
    #[ignore = "opt-in test creates and removes one synthetic, temporary-store Credential Manager entry"]
    fn windows_credential_manager_roundtrip() {
        struct Cleanup;
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = delete_result();
            }
        }
        const VALUE: &str = "synthetic-vaultly-windows-backend-check";
        let (root, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        std::env::set_var("VAULTLY_DIR", root.path());
        let _cleanup = Cleanup;
        assert!(available());
        assert_eq!(get_result(), Err(KeychainError::Absent));
        store_result(VALUE).unwrap();
        assert!(exists_result().unwrap());
        assert_eq!(get_result().unwrap(), VALUE);
        // Another store does not see it, and neither does another purpose.
        std::env::set_var("VAULTLY_DIR", other.path());
        assert_eq!(get_result(), Err(KeychainError::Absent));
        std::env::set_var("VAULTLY_DIR", root.path());
        assert_eq!(platform_get_result(), Err(KeychainError::Absent));
        let long = "x".repeat(CRED_MAX_CREDENTIAL_BLOB_SIZE as usize + 1);
        assert!(store_result(&long).is_err());
        delete_result().unwrap();
        assert!(!exists_result().unwrap());
        assert_eq!(delete_result(), Err(KeychainError::Absent));
    }
}
