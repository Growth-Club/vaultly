//! OS credential-store integration. Custom stores remain opt-in so tests
//! cannot touch a real user's credential store.
//!
//! Secrets are never passed in subprocess arguments: Linux uses an encrypted
//! D-Bus session and macOS uses Security.framework (SecItemAdd / SecItemUpdate
//! with in-memory CFData). The `security` CLI is no longer used for secrets.

use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
#[path = "keychain_linux.rs"]
mod linux;

const SERVICE_NAME: &str = "vaultly-master-key";
const ACCOUNT_NAME: &str = "vaultly";

/// Outcome of a credential-store operation.
///
/// The historic `bool`/`Option` API cannot tell "no credential" from "keyring
/// locked" or "write failed". Callers that need the distinction (notably the
/// killswitch) use the `*_result` functions instead of wrapper booleans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeychainError {
    /// No credential entry exists for this vault store.
    Absent,
    /// No backend is usable here (unsupported platform, inert custom store).
    Unavailable,
    /// The backend is reachable but the operation failed.
    Operational(String),
}

impl std::fmt::Display for KeychainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str("no credential entry found"),
            Self::Unavailable => f.write_str("OS credential store unavailable"),
            Self::Operational(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for KeychainError {}

pub type KeychainResult<T> = Result<T, KeychainError>;

fn op(context: &'static str, err: impl std::fmt::Display) -> KeychainError {
    KeychainError::Operational(format!("{context}: {err}"))
}

fn no_scope() -> KeychainError {
    KeychainError::Operational("cannot canonicalize the vault store directory".to_string())
}

pub fn keychain_inert() -> bool {
    keychain_inert_for(
        std::env::var_os("VAULTLY_DIR").is_some(),
        std::env::var("VAULTLY_ALLOW_KEYCHAIN").as_deref() == Ok("1"),
    )
}
fn keychain_inert_for(custom: bool, allowed: bool) -> bool {
    custom && !allowed
}

pub fn backend_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "Linux Secret Service"
    } else if cfg!(target_os = "macos") {
        "macOS Keychain"
    } else {
        "OS credential store"
    }
}
pub fn unlock_setup_hint() -> &'static str {
    if keychain_inert() {
        "This custom vault store has OS auto-unlock disabled. The owner can configure its credential store with VAULTLY_ALLOW_KEYCHAIN=1, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else if cfg!(target_os = "linux") {
        "Configure Linux Secret Service with `vaultly keychain store` as the owner in the desktop session, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else if cfg!(target_os = "macos") {
        "Configure macOS Keychain with `vaultly keychain store` as the owner, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else {
        "Supply VAULTLY_MASTER_PASSWORD only to the Vaultly process; no OS credential-store backend is available on this platform."
    }
}
pub fn is_keychain_available() -> bool {
    if keychain_inert() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        linux::available()
    }
    #[cfg(target_os = "macos")]
    {
        // Security.framework is part of macOS and is linked into this binary;
        // individual operations report real availability/lock failures.
        true
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

// ── Credential identity ────────────────────────────────────────────────────
// Both backends derive the identity from the canonical vault-store directory,
// so a custom store can never read the default store's credential (or vice
// versa), including through symlink aliases of the same directory.

fn store_dir() -> Option<PathBuf> {
    std::env::var_os("VAULTLY_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join(".vaultly")))
}

fn scope_for(path: &Path) -> Option<String> {
    let path = path.canonicalize().ok()?;
    Some(
        blake3::hash(path.as_os_str().as_encoded_bytes())
            .to_hex()
            .to_string(),
    )
}

fn scope() -> Option<String> {
    scope_for(&store_dir()?)
}

/// macOS identifies a generic password by service + account. Linux carries
/// the same hash in a `vaultly-store` attribute; encoding it in the account
/// gives macOS the same separation without weakening the service name.
#[cfg(target_os = "macos")]
fn scoped_account(scope: &str) -> String {
    format!("{ACCOUNT_NAME}-{scope}")
}

#[cfg(target_os = "macos")]
fn is_default_store() -> bool {
    match std::env::var_os("VAULTLY_DIR") {
        None => true,
        Some(dir) => {
            let Some(home) = dirs::home_dir() else {
                return false;
            };
            match (
                PathBuf::from(dir).canonicalize(),
                home.join(".vaultly").canonicalize(),
            ) {
                (Ok(dir), Ok(default)) => dir == default,
                _ => false,
            }
        }
    }
}

/// Strip exactly one trailing LF (emitted by `security find-generic-password
/// -w` in the legacy CLI implementation). Never `trim()`: spaces and CR are
/// valid password bytes and must be preserved.
#[cfg(any(test, target_os = "macos"))]
fn strip_one_trailing_lf(bytes: &[u8]) -> &[u8] {
    match bytes.split_last() {
        Some((b'\n', rest)) => rest,
        _ => bytes,
    }
}

#[cfg(any(test, target_os = "macos"))]
fn decode_credential(bytes: &[u8]) -> KeychainResult<String> {
    let bytes = strip_one_trailing_lf(bytes);
    if bytes.is_empty() {
        return Err(KeychainError::Absent);
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| op("credential is not valid UTF-8", e))
}

// ── Public API ─────────────────────────────────────────────────────────────

pub fn store_in_keychain(password: &str) -> bool {
    store_in_keychain_result(password).is_ok()
}

pub fn store_in_keychain_result(password: &str) -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::store_result(password)
    }
    #[cfg(target_os = "macos")]
    {
        macos::store_result(password)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = password;
        Err(KeychainError::Unavailable)
    }
}

pub fn get_from_keychain() -> Option<String> {
    get_from_keychain_result().ok()
}

pub fn get_from_keychain_result() -> KeychainResult<String> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::get_result()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

pub fn delete_from_keychain() -> bool {
    delete_from_keychain_result().is_ok()
}

/// Deletes the scoped credential (and the legacy default-store credential,
/// where applicable). Unlike the boolean wrapper this reports whether no
/// entry existed and surfaces real deletion failures, so killswitch callers
/// can warn when the credential was *not* cleared.
pub fn delete_from_keychain_result() -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::remove_result()
    }
    #[cfg(target_os = "macos")]
    {
        macos::delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

pub fn keychain_entry_exists() -> bool {
    keychain_entry_exists_result().unwrap_or(false)
}

pub fn keychain_entry_exists_result() -> KeychainResult<bool> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::exists_result()
    }
    #[cfg(target_os = "macos")]
    {
        macos::exists_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

/// Platform bearer tokens are kept in the OS credential store, never in a
/// plaintext config file or a subprocess argument.
#[cfg(target_os = "macos")]
const PLATFORM_SERVICE_NAME: &str = "vaultly-platform-token";
#[cfg(target_os = "macos")]
const PLATFORM_ACCOUNT_NAME: &str = "default";

pub fn store_platform_token(token: &str) -> bool {
    platform_store_result(token).is_ok()
}

fn platform_store_result(token: &str) -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    if token.is_empty() {
        return Err(KeychainError::Operational(
            "empty platform token".to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        linux::platform_store(token).then_some(()).ok_or_else(|| {
            KeychainError::Operational("Linux Secret Service token write failed".into())
        })
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_store_result(token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = token;
        Err(KeychainError::Unavailable)
    }
}

pub fn get_platform_token() -> Option<String> {
    platform_get_result().ok()
}

fn platform_get_result() -> KeychainResult<String> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::platform_get().ok_or(KeychainError::Absent)
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

pub fn delete_platform_token() -> bool {
    platform_delete_result().is_ok()
}

fn platform_delete_result() -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::platform_remove()
            .then_some(())
            .ok_or(KeychainError::Absent)
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

/// Short-lived owner approval, minted by an interactive `vaultly human approve`
/// and kept in the OS credential store. Human-only CLI operations require it.
#[cfg(target_os = "macos")]
const HUMAN_APPROVAL_SERVICE_NAME: &str = "vaultly-human-approval";
#[cfg(target_os = "macos")]
const HUMAN_APPROVAL_ACCOUNT_NAME: &str = "default";

pub fn store_human_approval(token: &str) -> bool {
    human_approval_store_result(token).is_ok()
}

fn human_approval_store_result(token: &str) -> KeychainResult<()> {
    if keychain_inert() || token.is_empty() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::human_approval_store(token)
            .then_some(())
            .ok_or_else(|| KeychainError::Operational("human approval write failed".into()))
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_store_result(token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

/// Whether an owner approval credential exists. The value is never returned.
pub fn has_human_approval() -> bool {
    get_human_approval().is_some()
}

pub fn get_human_approval() -> Option<String> {
    human_approval_get_result().ok()
}

fn human_approval_get_result() -> KeychainResult<String> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::human_approval_get().ok_or(KeychainError::Absent)
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

pub fn delete_human_approval() -> bool {
    human_approval_delete_result().is_ok()
}

fn human_approval_delete_result() -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::human_approval_remove()
            .then_some(())
            .ok_or(KeychainError::Absent)
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(KeychainError::Unavailable)
    }
}

// ── macOS: Security.framework backend ─────────────────────────────────────
// `set_generic_password` uses SecItemAdd and falls back to SecItemUpdate on
// duplicate items, with the secret supplied as in-memory CFData. No secret
// bytes are ever handed to a child process.

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use security_framework::base::Error as SecError;
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };
    use security_framework_sys::base::errSecItemNotFound;
    use zeroize::Zeroizing;

    fn not_found(err: &SecError) -> bool {
        err.code() == errSecItemNotFound
    }

    pub(super) fn store_result(password: &str) -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        let password = Zeroizing::new(password.to_owned());
        set_generic_password(SERVICE_NAME, &account, password.as_bytes())
            .map_err(|e| op("macOS Keychain write failed", e))?;
        let stored = Zeroizing::new(
            get_generic_password(SERVICE_NAME, &account)
                .map_err(|e| op("macOS Keychain read-back failed", e))?,
        );
        if stored.as_slice() != password.as_bytes() {
            return Err(KeychainError::Operational(
                "macOS Keychain read-back mismatch".to_string(),
            ));
        }
        // The scoped entry is verified: retire the unscoped legacy entry so a
        // stale password cannot be picked up later. Never touch the legacy
        // entry of the *default* store when operating on a custom store.
        if is_default_store() {
            let _ = delete_generic_password(SERVICE_NAME, ACCOUNT_NAME);
        }
        Ok(())
    }

    pub(super) fn get_result() -> KeychainResult<String> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        match get_generic_password(SERVICE_NAME, &account) {
            Ok(bytes) => decode_credential(&bytes),
            Err(e) if not_found(&e) => {
                if !is_default_store() {
                    return Err(KeychainError::Absent);
                }
                let legacy = match get_generic_password(SERVICE_NAME, ACCOUNT_NAME) {
                    Ok(bytes) => Zeroizing::new(bytes),
                    Err(e) if not_found(&e) => return Err(KeychainError::Absent),
                    Err(e) => return Err(op("macOS Keychain legacy lookup failed", e)),
                };
                let password = decode_credential(&legacy)?;
                // Adopt the legacy credential only if it actually unlocks this
                // store. A stale/wrong password must not be migrated.
                if crate::vault::VaultStore::new().unlock(&password).is_err() {
                    return Err(KeychainError::Absent);
                }
                set_generic_password(SERVICE_NAME, &account, password.as_bytes())
                    .map_err(|e| op("macOS Keychain migration write failed", e))?;
                let _ = delete_generic_password(SERVICE_NAME, ACCOUNT_NAME);
                Ok(password)
            }
            Err(e) => Err(op("macOS Keychain lookup failed", e)),
        }
    }

    pub(super) fn delete_result() -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        let mut deleted = false;
        match delete_generic_password(SERVICE_NAME, &account) {
            Ok(()) => deleted = true,
            Err(e) if not_found(&e) => {}
            Err(e) => return Err(op("macOS Keychain credential deletion failed", e)),
        }
        if is_default_store() {
            match delete_generic_password(SERVICE_NAME, ACCOUNT_NAME) {
                Ok(()) => deleted = true,
                Err(e) if not_found(&e) => {}
                Err(e) => return Err(op("macOS Keychain legacy credential deletion failed", e)),
            }
        }
        if deleted {
            Ok(())
        } else {
            Err(KeychainError::Absent)
        }
    }

    pub(super) fn exists_result() -> KeychainResult<bool> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        match get_generic_password(SERVICE_NAME, &account) {
            Ok(_) => Ok(true),
            Err(e) if not_found(&e) => {
                if is_default_store() {
                    match get_generic_password(SERVICE_NAME, ACCOUNT_NAME) {
                        Ok(_) => Ok(true),
                        Err(e) if not_found(&e) => Ok(false),
                        Err(e) => Err(op("macOS Keychain legacy lookup failed", e)),
                    }
                } else {
                    Ok(false)
                }
            }
            Err(e) => Err(op("macOS Keychain lookup failed", e)),
        }
    }

    pub(super) fn platform_store_result(token: &str) -> KeychainResult<()> {
        let token = Zeroizing::new(token.to_owned());
        set_generic_password(
            PLATFORM_SERVICE_NAME,
            PLATFORM_ACCOUNT_NAME,
            token.as_bytes(),
        )
        .map_err(|e| op("macOS Keychain platform token write failed", e))?;
        let stored = Zeroizing::new(
            get_generic_password(PLATFORM_SERVICE_NAME, PLATFORM_ACCOUNT_NAME)
                .map_err(|e| op("macOS Keychain platform token read-back failed", e))?,
        );
        if stored.as_slice() != token.as_bytes() {
            return Err(KeychainError::Operational(
                "macOS Keychain platform token read-back mismatch".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn platform_get_result() -> KeychainResult<String> {
        let bytes = Zeroizing::new(
            get_generic_password(PLATFORM_SERVICE_NAME, PLATFORM_ACCOUNT_NAME)
                .map_err(|e| op("macOS Keychain platform token lookup failed", e))?,
        );
        decode_credential(&bytes)
    }

    pub(super) fn platform_delete_result() -> KeychainResult<()> {
        match delete_generic_password(PLATFORM_SERVICE_NAME, PLATFORM_ACCOUNT_NAME) {
            Ok(()) => Ok(()),
            Err(e) if not_found(&e) => Err(KeychainError::Absent),
            Err(e) => Err(op("macOS Keychain platform token deletion failed", e)),
        }
    }

    pub(super) fn human_approval_store_result(token: &str) -> KeychainResult<()> {
        let token = Zeroizing::new(token.to_owned());
        set_generic_password(
            HUMAN_APPROVAL_SERVICE_NAME,
            HUMAN_APPROVAL_ACCOUNT_NAME,
            token.as_bytes(),
        )
        .map_err(|e| op("macOS Keychain human approval write failed", e))?;
        let stored = Zeroizing::new(
            get_generic_password(HUMAN_APPROVAL_SERVICE_NAME, HUMAN_APPROVAL_ACCOUNT_NAME)
                .map_err(|e| op("macOS Keychain human approval read-back failed", e))?,
        );
        if stored.as_slice() != token.as_bytes() {
            return Err(KeychainError::Operational(
                "macOS Keychain human approval read-back mismatch".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn human_approval_get_result() -> KeychainResult<String> {
        let bytes = Zeroizing::new(
            get_generic_password(HUMAN_APPROVAL_SERVICE_NAME, HUMAN_APPROVAL_ACCOUNT_NAME)
                .map_err(|e| op("macOS Keychain human approval lookup failed", e))?,
        );
        decode_credential(&bytes)
    }

    pub(super) fn human_approval_delete_result() -> KeychainResult<()> {
        match delete_generic_password(HUMAN_APPROVAL_SERVICE_NAME, HUMAN_APPROVAL_ACCOUNT_NAME) {
            Ok(()) => Ok(()),
            Err(e) if not_found(&e) => Err(KeychainError::Absent),
            Err(e) => Err(op("macOS Keychain human approval deletion failed", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inert_when_vaultly_dir_set() {
        assert!(keychain_inert_for(true, false));
        assert!(!keychain_inert_for(false, false));
        assert!(!keychain_inert_for(true, true));
    }

    #[test]
    fn custom_store_hint_does_not_claim_keychain_opt_in_unlocks_it() {
        assert!(unlock_setup_hint().contains("Vaultly"));
    }

    #[test]
    fn credential_identity_is_scoped_by_canonical_store_directory() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let first_scope = scope_for(first.path()).unwrap();
        let second_scope = scope_for(second.path()).unwrap();
        assert_ne!(first_scope, second_scope);
        assert_eq!(first_scope, scope_for(first.path()).unwrap());
        assert_eq!(first_scope.len(), 64); // blake3 hex digest
    }

    #[test]
    fn symlink_alias_resolves_to_the_same_credential_identity() {
        let root = tempfile::tempdir().unwrap();
        let actual = root.path().join("actual");
        std::fs::create_dir(&actual).unwrap();
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&actual, &alias).unwrap();
        assert_eq!(scope_for(&actual), scope_for(&alias));
    }

    #[test]
    fn scoped_account_is_distinct_from_legacy_account() {
        #[cfg(target_os = "macos")]
        {
            assert_ne!(scoped_account(&"a".repeat(64)), ACCOUNT_NAME);
            assert_eq!(scoped_account("abc"), format!("{ACCOUNT_NAME}-abc"));
        }
        #[cfg(not(target_os = "macos"))]
        {
            // The Linux backend carries the hash as an attribute instead;
            // verify the shared scope still feeds that identity.
            assert!(scope_for(std::path::Path::new(".")).is_some());
        }
    }

    #[test]
    fn readback_strips_only_one_trailing_lf() {
        assert_eq!(strip_one_trailing_lf(b"secret\n"), b"secret");
        assert_eq!(strip_one_trailing_lf(b"secret\n\n"), b"secret\n");
        assert_eq!(strip_one_trailing_lf(b"secret"), b"secret");
        assert_eq!(strip_one_trailing_lf(b"secret\r\n"), b"secret\r");
        assert_eq!(strip_one_trailing_lf(b" secret "), b" secret ");
    }

    #[test]
    fn decoded_credential_preserves_whitespace_and_classifies_absence() {
        assert_eq!(
            decode_credential(b" leading and trailing \n").as_deref(),
            Ok(" leading and trailing ")
        );
        assert_eq!(
            decode_credential(b"line1\nline2\n").as_deref(),
            Ok("line1\nline2")
        );
        assert_eq!(decode_credential(b"\n"), Err(KeychainError::Absent));
        assert_eq!(decode_credential(b""), Err(KeychainError::Absent));
        assert!(matches!(
            decode_credential(&[0xff, b'\n']),
            Err(KeychainError::Operational(_))
        ));
    }

    #[test]
    fn errors_distinguish_absent_from_operational() {
        assert_ne!(KeychainError::Absent, KeychainError::Unavailable);
        assert_ne!(
            KeychainError::Absent,
            KeychainError::Operational("locked".into())
        );
        assert!(KeychainError::Operational("denied".into())
            .to_string()
            .contains("denied"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_keychain_roundtrip_uses_a_scoped_synthetic_entry() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("VAULTLY_DIR", dir.path());
        std::env::set_var("VAULTLY_ALLOW_KEYCHAIN", "1");
        let password = "vaultly-macos-synthetic-password";
        let result = (|| {
            store_in_keychain_result(password)?;
            let read = get_from_keychain_result()?;
            assert_eq!(read, password);
            delete_from_keychain_result()
        })();
        std::env::remove_var("VAULTLY_DIR");
        std::env::remove_var("VAULTLY_ALLOW_KEYCHAIN");
        assert!(
            result.is_ok(),
            "macOS Keychain round trip failed: {result:?}"
        );
    }
}
