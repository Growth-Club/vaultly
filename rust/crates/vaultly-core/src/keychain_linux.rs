//! Linux Secret Service backend. Passwords travel in an encrypted D-Bus
//! session, never in subprocess arguments or plaintext configuration files.
//! Credential identity is scoped by the canonical vault-store directory.
use super::{no_scope, op, scope, KeychainError, KeychainResult, ACCOUNT_NAME, SERVICE_NAME};
use secret_service::{blocking::SecretService, EncryptionType};
use std::collections::HashMap;
use zeroize::Zeroizing;

fn run<T: Send + 'static>(work: impl FnOnce() -> Option<T> + Send + 'static) -> Option<T> {
    // CLI/MCP callers can already be inside Tokio. Keep the blocking D-Bus
    // runtime on a dedicated thread, outside that async runtime.
    std::thread::spawn(work).join().ok().flatten()
}

fn run_result<T: Send + 'static>(
    work: impl FnOnce() -> KeychainResult<T> + Send + 'static,
) -> KeychainResult<T> {
    match std::thread::spawn(work).join() {
        Ok(result) => result,
        Err(_) => Err(KeychainError::Operational(
            "credential-store worker panicked".to_string(),
        )),
    }
}

fn attributes(scope: &str) -> HashMap<&str, &str> {
    HashMap::from([
        ("service", SERVICE_NAME),
        ("account", ACCOUNT_NAME),
        ("vaultly-store", scope),
    ])
}

pub(super) fn available() -> bool {
    run(|| SecretService::connect(EncryptionType::Dh).ok().map(|_| ())).is_some()
}

pub(super) fn store_result(password: &str) -> KeychainResult<()> {
    let scope = scope().ok_or_else(no_scope)?;
    let password = Zeroizing::new(password.to_owned());
    run_result(move || {
        let service = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let collection = service
            .get_default_collection()
            .map_err(|e| op("default collection lookup failed", e))?;
        // Only the owner-facing store command calls this; it may show the
        // desktop's native keyring unlock prompt. Agent reads never unlock it.
        collection
            .ensure_unlocked()
            .map_err(|e| op("keyring unlock failed", e))?;
        let item = collection
            .create_item(
                "Vaultly master password",
                attributes(&scope),
                password.as_bytes(),
                true,
                "text/plain",
            )
            .map_err(|e| op("Secret Service item creation failed", e))?;
        let stored = Zeroizing::new(
            item.get_secret()
                .map_err(|e| op("Secret Service read-back failed", e))?,
        );
        if stored.as_slice() != password.as_bytes() {
            return Err(KeychainError::Operational(
                "Secret Service read-back mismatch".to_string(),
            ));
        }
        Ok(())
    })
}

pub(super) fn get_result() -> KeychainResult<String> {
    let scope = scope().ok_or_else(no_scope)?;
    run_result(move || {
        let service = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let items = service
            .search_items(attributes(&scope))
            .map_err(|e| op("Secret Service search failed", e))?;
        // Refuse ambiguous records and locked entries. Do not prompt, choose
        // another store's password, or weaken protection as a fallback.
        if !items.locked.is_empty() {
            return Err(KeychainError::Operational(
                "the credential entry is locked".to_string(),
            ));
        }
        match items.unlocked.len() {
            0 => Err(KeychainError::Absent),
            1 => {
                let bytes = Zeroizing::new(
                    items.unlocked[0]
                        .get_secret()
                        .map_err(|e| op("Secret Service secret read failed", e))?,
                );
                let value = std::str::from_utf8(&bytes)
                    .map_err(|e| op("credential is not valid UTF-8", e))?;
                if value.is_empty() {
                    Err(KeychainError::Absent)
                } else {
                    Ok(value.to_owned())
                }
            }
            _ => Err(KeychainError::Operational(
                "multiple credential entries match this vault store".to_string(),
            )),
        }
    })
}

pub(super) fn exists_result() -> KeychainResult<bool> {
    let scope = scope().ok_or_else(no_scope)?;
    run_result(move || {
        let service = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let items = service
            .search_items(attributes(&scope))
            .map_err(|e| op("Secret Service search failed", e))?;
        Ok(!items.unlocked.is_empty() || !items.locked.is_empty())
    })
}

/// Deletes every credential item for this vault store. Locked entries and
/// per-item deletion failures are reported as operational errors so killswitch
/// callers can tell "nothing to clear" from "could not clear".
pub(super) fn remove_result() -> KeychainResult<()> {
    let scope = scope().ok_or_else(no_scope)?;
    run_result(move || {
        let service = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let items = service
            .search_items(attributes(&scope))
            .map_err(|e| op("Secret Service search failed", e))?;
        if !items.locked.is_empty() {
            return Err(KeychainError::Operational(
                "the credential entry is locked".to_string(),
            ));
        }
        if items.unlocked.is_empty() {
            return Err(KeychainError::Absent);
        }
        for item in items.unlocked {
            item.delete()
                .map_err(|e| op("Secret Service item deletion failed", e))?;
        }
        Ok(())
    })
}

const PLATFORM_SERVICE: &str = "vaultly-platform-token";
const PLATFORM_ACCOUNT: &str = "default";

fn platform_attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([("service", PLATFORM_SERVICE), ("account", PLATFORM_ACCOUNT)])
}

pub(super) fn platform_store(token: &str) -> bool {
    let token = Zeroizing::new(token.to_owned());
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let collection = service.get_default_collection().ok()?;
        collection.ensure_unlocked().ok()?;
        let item = collection
            .create_item(
                "Vaultly platform token",
                platform_attributes(),
                token.as_bytes(),
                true,
                "text/plain",
            )
            .ok()?;
        let stored = Zeroizing::new(item.get_secret().ok()?);
        Some(stored.as_slice() == token.as_bytes())
    })
    .unwrap_or(false)
}

pub(super) fn platform_get() -> Option<String> {
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let items = service.search_items(platform_attributes()).ok()?;
        if !items.locked.is_empty() || items.unlocked.len() != 1 {
            return None;
        }
        let bytes = Zeroizing::new(items.unlocked[0].get_secret().ok()?);
        let value = std::str::from_utf8(&bytes).ok()?;
        if value.is_empty() {
            None
        } else {
            Some(value.to_owned())
        }
    })
}

pub(super) fn platform_remove() -> bool {
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let items = service.search_items(platform_attributes()).ok()?;
        if !items.locked.is_empty() {
            return None;
        }
        for item in items.unlocked {
            item.delete().ok()?;
        }
        Some(true)
    })
    .unwrap_or(false)
}

const HUMAN_APPROVAL_SERVICE: &str = "vaultly-human-approval";
const HUMAN_APPROVAL_ACCOUNT: &str = "default";

fn human_approval_attributes() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("service", HUMAN_APPROVAL_SERVICE),
        ("account", HUMAN_APPROVAL_ACCOUNT),
    ])
}

pub(super) fn human_approval_store(token: &str) -> bool {
    let token = Zeroizing::new(token.to_owned());
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let collection = service.get_default_collection().ok()?;
        collection.ensure_unlocked().ok()?;
        let item = collection
            .create_item(
                "Vaultly human approval",
                human_approval_attributes(),
                token.as_bytes(),
                true,
                "text/plain",
            )
            .ok()?;
        let stored = Zeroizing::new(item.get_secret().ok()?);
        Some(stored.as_slice() == token.as_bytes())
    })
    .unwrap_or(false)
}

pub(super) fn human_approval_get() -> Option<String> {
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let items = service.search_items(human_approval_attributes()).ok()?;
        if !items.locked.is_empty() || items.unlocked.len() != 1 {
            return None;
        }
        let bytes = Zeroizing::new(items.unlocked[0].get_secret().ok()?);
        let value = std::str::from_utf8(&bytes).ok()?;
        if value.is_empty() {
            None
        } else {
            Some(value.to_owned())
        }
    })
}

pub(super) fn human_approval_remove() -> bool {
    run(move || {
        let service = SecretService::connect(EncryptionType::Dh).ok()?;
        let items = service.search_items(human_approval_attributes()).ok()?;
        if !items.locked.is_empty() {
            return None;
        }
        for item in items.unlocked {
            item.delete().ok()?;
        }
        Some(true)
    })
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::scope_for;

    #[test]
    fn different_vault_stores_have_different_credential_identities() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        assert_ne!(scope_for(first.path()), scope_for(second.path()));
        assert_eq!(scope_for(first.path()), scope_for(first.path()));
    }

    #[test]
    fn symlink_aliases_resolve_to_the_same_store() {
        let root = tempfile::tempdir().unwrap();
        let actual = root.path().join("actual");
        std::fs::create_dir(&actual).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&actual, &alias).unwrap();
        assert_eq!(scope_for(&actual), scope_for(&alias));
    }

    #[test]
    fn attributes_include_the_canonical_scope() {
        let attrs = attributes("deadbeef");
        assert_eq!(attrs.get("service"), Some(&SERVICE_NAME));
        assert_eq!(attrs.get("account"), Some(&ACCOUNT_NAME));
        assert_eq!(attrs.get("vaultly-store"), Some(&"deadbeef"));
    }

    #[test]
    #[ignore = "opt-in test creates and removes one synthetic, temporary-store keyring entry"]
    fn linux_secret_service_roundtrip() {
        let root = tempfile::tempdir().unwrap();
        let previous_dir = std::env::var_os("VAULTLY_DIR");
        let previous_allow = std::env::var_os("VAULTLY_ALLOW_KEYCHAIN");
        std::env::set_var("VAULTLY_DIR", root.path());
        std::env::set_var("VAULTLY_ALLOW_KEYCHAIN", "1");
        struct Cleanup(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = remove_result();
                for (key, value) in [
                    ("VAULTLY_DIR", &self.0),
                    ("VAULTLY_ALLOW_KEYCHAIN", &self.1),
                ] {
                    match value {
                        Some(value) => std::env::set_var(key, value),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }
        let _cleanup = Cleanup(previous_dir, previous_allow);
        assert!(available());
        assert!(store_result("synthetic-vaultly-linux-backend-check").is_ok());
        assert!(exists_result().unwrap_or(false));
        assert_eq!(
            get_result().ok().as_deref(),
            Some("synthetic-vaultly-linux-backend-check")
        );
        // Another vault directory cannot obtain this record.
        let other = tempfile::tempdir().unwrap();
        std::env::set_var("VAULTLY_DIR", other.path());
        assert!(get_result().is_err());
        std::env::set_var("VAULTLY_DIR", root.path());
        assert!(remove_result().is_ok());
        assert!(!exists_result().unwrap_or(false));
    }
}
