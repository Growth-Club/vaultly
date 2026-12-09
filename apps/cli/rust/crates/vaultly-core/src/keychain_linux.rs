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
const HUMAN_APPROVAL_SERVICE: &str = "vaultly-human-approval";
const HUMAN_APPROVAL_ACCOUNT: &str = "default";

/// Attributes of a per-store item (platform token, owner approval). The
/// canonical store scope keeps one store's items away from every other store.
fn scoped_attributes<'a>(
    service: &'a str,
    account: &'a str,
    scope: &'a str,
) -> HashMap<&'a str, &'a str> {
    HashMap::from([
        ("service", service),
        ("account", account),
        ("vaultly-store", scope),
    ])
}

/// Attributes of items written before per-store scoping. Secret Service
/// matches attribute subsets, so results must be filtered with
/// [`is_unscoped`] to exclude scoped items of every store.
fn legacy_attributes<'a>(service: &'a str, account: &'a str) -> HashMap<&'a str, &'a str> {
    HashMap::from([("service", service), ("account", account)])
}

fn is_unscoped(item: &secret_service::blocking::Item<'_>) -> bool {
    item.get_attributes()
        .map(|attrs| !attrs.contains_key("vaultly-store"))
        .unwrap_or(false)
}

fn store_item(
    service: &'static str,
    account: &'static str,
    label: &'static str,
    secret: &str,
) -> KeychainResult<()> {
    let scope = scope().ok_or_else(no_scope)?;
    let secret = Zeroizing::new(secret.to_owned());
    run_result(move || {
        let service_conn = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let collection = service_conn
            .get_default_collection()
            .map_err(|e| op("default collection lookup failed", e))?;
        collection
            .ensure_unlocked()
            .map_err(|e| op("keyring unlock failed", e))?;
        let item = collection
            .create_item(
                label,
                scoped_attributes(service, account, &scope),
                secret.as_bytes(),
                true,
                "text/plain",
            )
            .map_err(|e| op("Secret Service item creation failed", e))?;
        let stored = Zeroizing::new(
            item.get_secret()
                .map_err(|e| op("Secret Service read-back failed", e))?,
        );
        if stored.as_slice() != secret.as_bytes() {
            return Err(KeychainError::Operational(
                "Secret Service read-back mismatch".to_string(),
            ));
        }
        Ok(())
    })
}

/// Read this store's item; with `legacy_fallback`, an unscoped item from
/// before per-store scoping is accepted (default store only, by the caller).
fn get_item(
    service: &'static str,
    account: &'static str,
    legacy_fallback: bool,
) -> KeychainResult<String> {
    let scope = scope().ok_or_else(no_scope)?;
    run_result(move || {
        let conn = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let items = conn
            .search_items(scoped_attributes(service, account, &scope))
            .map_err(|e| op("Secret Service search failed", e))?;
        if !items.locked.is_empty() {
            return Err(KeychainError::Operational(
                "the credential entry is locked".to_string(),
            ));
        }
        let unlocked: Vec<_> = if items.unlocked.is_empty() && legacy_fallback {
            let legacy = conn
                .search_items(legacy_attributes(service, account))
                .map_err(|e| op("Secret Service search failed", e))?;
            if legacy.locked.iter().any(is_unscoped) {
                return Err(KeychainError::Operational(
                    "the credential entry is locked".to_string(),
                ));
            }
            legacy.unlocked.into_iter().filter(is_unscoped).collect()
        } else {
            items.unlocked
        };
        match unlocked.len() {
            0 => Err(KeychainError::Absent),
            1 => {
                let bytes = Zeroizing::new(
                    unlocked[0]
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

/// Delete this store's items (plus unscoped legacy items when
/// `include_legacy`). `Absent` when nothing matched; `Operational` when an
/// item is locked or a delete fails, so callers never report a failed
/// revocation as "nothing to revoke".
fn remove_items(
    service: &'static str,
    account: &'static str,
    include_legacy: bool,
) -> KeychainResult<()> {
    let scope = scope().ok_or_else(no_scope)?;
    run_result(move || {
        let conn = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let scoped = conn
            .search_items(scoped_attributes(service, account, &scope))
            .map_err(|e| op("Secret Service search failed", e))?;
        let (mut locked, mut unlocked) = (scoped.locked, scoped.unlocked);
        if include_legacy {
            let legacy = conn
                .search_items(legacy_attributes(service, account))
                .map_err(|e| op("Secret Service search failed", e))?;
            locked.extend(legacy.locked.into_iter().filter(is_unscoped));
            unlocked.extend(legacy.unlocked.into_iter().filter(is_unscoped));
        }
        if !locked.is_empty() {
            return Err(KeychainError::Operational(
                "the credential entry is locked; unlock the keyring and retry".to_string(),
            ));
        }
        if unlocked.is_empty() {
            return Err(KeychainError::Absent);
        }
        for item in unlocked {
            item.delete()
                .map_err(|e| op("Secret Service item deletion failed", e))?;
        }
        Ok(())
    })
}

fn default_store() -> bool {
    super::is_default_store()
}

pub(super) fn platform_store(token: &str) -> KeychainResult<()> {
    store_item(
        PLATFORM_SERVICE,
        PLATFORM_ACCOUNT,
        "Vaultly platform token",
        token,
    )?;
    if default_store() {
        // Retire a pre-scoping token now that the scoped copy exists.
        match remove_legacy_only(PLATFORM_SERVICE, PLATFORM_ACCOUNT) {
            Ok(()) | Err(KeychainError::Absent) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn remove_legacy_only(service: &'static str, account: &'static str) -> KeychainResult<()> {
    run_result(move || {
        let conn = SecretService::connect(EncryptionType::Dh)
            .map_err(|e| op("Secret Service connect failed", e))?;
        let legacy = conn
            .search_items(legacy_attributes(service, account))
            .map_err(|e| op("Secret Service search failed", e))?;
        let items: Vec<_> = legacy.unlocked.into_iter().filter(is_unscoped).collect();
        if items.is_empty() {
            return Err(KeychainError::Absent);
        }
        for item in items {
            item.delete()
                .map_err(|e| op("Secret Service item deletion failed", e))?;
        }
        Ok(())
    })
}

pub(super) fn platform_get() -> KeychainResult<String> {
    get_item(PLATFORM_SERVICE, PLATFORM_ACCOUNT, default_store())
}

pub(super) fn platform_remove() -> KeychainResult<()> {
    remove_items(PLATFORM_SERVICE, PLATFORM_ACCOUNT, default_store())
}

pub(super) fn human_approval_store(token: &str) -> KeychainResult<()> {
    store_item(
        HUMAN_APPROVAL_SERVICE,
        HUMAN_APPROVAL_ACCOUNT,
        "Vaultly human approval",
        token,
    )
}

/// Scoped only: an approval for another store (or a legacy machine-wide
/// approval) never authorizes this one.
pub(super) fn human_approval_get() -> KeychainResult<String> {
    get_item(HUMAN_APPROVAL_SERVICE, HUMAN_APPROVAL_ACCOUNT, false)
}

/// Revocation removes this store's approval and any legacy machine-wide one.
pub(super) fn human_approval_remove() -> KeychainResult<()> {
    remove_items(HUMAN_APPROVAL_SERVICE, HUMAN_APPROVAL_ACCOUNT, true)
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
    fn platform_and_approval_items_are_scoped_per_store() {
        let attrs = scoped_attributes(PLATFORM_SERVICE, PLATFORM_ACCOUNT, "abc");
        assert_eq!(attrs.get("vaultly-store"), Some(&"abc"));
        let attrs = scoped_attributes(HUMAN_APPROVAL_SERVICE, HUMAN_APPROVAL_ACCOUNT, "abc");
        assert_eq!(attrs.get("service"), Some(&HUMAN_APPROVAL_SERVICE));
        assert_eq!(attrs.get("vaultly-store"), Some(&"abc"));
        assert!(
            !legacy_attributes(PLATFORM_SERVICE, PLATFORM_ACCOUNT).contains_key("vaultly-store")
        );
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
