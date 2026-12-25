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

#[cfg(windows)]
#[path = "keychain_windows.rs"]
mod other;

/// Systems without a credential store that Vaultly can use.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod other {
    use super::{KeychainError, KeychainResult};

    pub(super) fn available() -> bool {
        false
    }

    macro_rules! unavailable {
        ($($name:ident($($argument:ty)?) -> $result:ty;)*) => {
            $(pub(super) fn $name($(_: $argument)?) -> KeychainResult<$result> {
                Err(KeychainError::Unavailable)
            })*
        };
    }

    unavailable! {
        store_result(&str) -> ();
        get_result() -> String;
        exists_result() -> bool;
        delete_result() -> ();
        platform_store_result(&str) -> ();
        platform_get_result() -> String;
        platform_delete_result() -> ();
        human_approval_store_result(&str) -> ();
        human_approval_get_result() -> String;
        human_approval_delete_result() -> ();
    }
}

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
    } else if cfg!(windows) {
        "Windows Credential Manager"
    } else {
        "OS credential store"
    }
}
pub fn unlock_setup_hint() -> &'static str {
    if keychain_inert() {
        "This custom vault store has OS auto-unlock disabled. The owner can configure its credential store with VAULTLY_ALLOW_KEYCHAIN=1, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else if cfg!(target_os = "linux") {
        "Linux Secret Service auto-unlock is an explicit owner opt-in: run `VAULTLY_HUMAN_MODE=1 vaultly keychain store` in the desktop session and confirm the same-user readability warning, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else if cfg!(target_os = "macos") {
        "Configure macOS Keychain with `vaultly keychain store` as the owner, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
    } else if cfg!(windows) {
        "Unlocking from Windows Credential Manager is an explicit owner opt-in: run `vaultly keychain store` at a console with VAULTLY_HUMAN_MODE=1 set and confirm the same-user readability warning, or supply VAULTLY_MASTER_PASSWORD only to Vaultly."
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
        other::available()
    }
}

// ── Credential identity ────────────────────────────────────────────────────
// Both backends derive the identity of every Vaultly item (master password,
// platform token, owner approval) from the canonical vault-store directory,
// so a custom store can never read the default store's items (or vice versa),
// including through symlink aliases of the same directory. Items written by
// releases before this scoping are "legacy": they are migrated (default store
// only, after verification) or deleted, never trusted for another store.

fn store_dir() -> Option<PathBuf> {
    std::env::var_os("VAULTLY_DIR")
        .map(PathBuf::from)
        .or_else(|| crate::platform::home_dir().map(|home| home.join(".vaultly")))
}

fn scope_for(path: &Path) -> Option<String> {
    let path = crate::platform::canonicalize(path).ok()?;
    Some(
        blake3::hash(path.as_os_str().as_encoded_bytes())
            .to_hex()
            .to_string(),
    )
}

fn scope() -> Option<String> {
    scope_for(&store_dir()?)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn default_store_dir() -> Option<PathBuf> {
    crate::platform::home_dir().map(|home| home.join(".vaultly"))
}

/// Whether the selected store is the user's default `~/.vaultly`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_default_store() -> bool {
    match std::env::var_os("VAULTLY_DIR") {
        None => true,
        Some(dir) => {
            let Some(default) = default_store_dir() else {
                return false;
            };
            match (PathBuf::from(dir).canonicalize(), default.canonicalize()) {
                (Ok(dir), Ok(default)) => dir == default,
                _ => false,
            }
        }
    }
}

// ── Auto-unlock opt-in on Linux and Windows ────────────────────────────────
// Secret Service has no per-application access control: while the login
// keyring is unlocked, every process of the same user on the session bus can
// read the stored master password, including build scripts that a deploy runs.
// Reading it for non-interactive (agent/MCP) unlock is therefore an explicit
// owner decision, recorded by human-mode `vaultly keychain store` after a plain
// warning, and bound to the canonical store directory.

const AUTO_UNLOCK_MARKER: &str = "keychain-auto-unlock.json";

/// Plain-language warning shown before an owner opts in.
#[cfg(not(windows))]
pub const SAME_USER_WARNING: &str = "Linux Secret Service has no per-application access control. While your login keyring is unlocked, ANY process running as your user (including build and deploy scripts, and commands an agent starts) can read this master password and decrypt every vault offline. Enable this only where agents and untrusted build code run as a different user or in a sandbox without access to your session bus.";
#[cfg(windows)]
pub const SAME_USER_WARNING: &str = "Windows Credential Manager has no per-application access control. While you are signed in, ANY process running as your user (including build and deploy scripts, and commands an agent starts) can read this master password and decrypt every vault offline. Enable this only where agents and untrusted build code run as a different user.";

/// Whether this platform requires the owner's explicit opt-in before the
/// stored master password is used for non-interactive unlock.
pub fn auto_unlock_requires_opt_in() -> bool {
    cfg!(any(target_os = "linux", windows))
}

fn auto_unlock_marker_path() -> Option<PathBuf> {
    store_dir().map(|dir| dir.join(AUTO_UNLOCK_MARKER))
}

/// Whether the owner opted this store into credential-store auto-unlock.
/// Always true where no opt-in is required (macOS Keychain has per-app ACLs).
pub fn auto_unlock_opted_in() -> bool {
    if !auto_unlock_requires_opt_in() {
        return true;
    }
    let (Some(path), Some(scope)) = (auto_unlock_marker_path(), scope()) else {
        return false;
    };
    marker_matches(&path, &scope)
}

fn marker_matches(path: &Path, scope: &str) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    if !matches!(crate::platform::writable_by_others(path), Ok(None)) {
        return false;
    }
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v.get("store").and_then(|s| s.as_str()).map(str::to_owned))
        .map(|stored| stored == scope)
        .unwrap_or(false)
}

/// Record (or withdraw) the owner's auto-unlock opt-in for this store. Only
/// human-mode `keychain store`/`init` set it; remove and kill clear it.
pub fn set_auto_unlock_opt_in(enabled: bool) -> KeychainResult<()> {
    let path = auto_unlock_marker_path().ok_or_else(no_scope)?;
    if !enabled {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(op("cannot remove the auto-unlock opt-in", e)),
        };
    }
    let scope = scope().ok_or_else(no_scope)?;
    write_marker(&path, &scope)
}

fn write_marker(path: &Path, scope: &str) -> KeychainResult<()> {
    use std::io::Write as _;
    let body = serde_json::json!({
        "backend": backend_name(),
        "store": scope,
        "acknowledged": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "warning": SAME_USER_WARNING,
    });
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let result = (|| -> std::io::Result<()> {
        let mut file = crate::platform::open_private(&tmp, crate::platform::Private::New)?;
        file.write_all(body.to_string().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(|e| op("cannot record the auto-unlock opt-in", e))
}

/// Whether agents and the MCP server may unlock from the OS credential store:
/// a backend is usable and (on Linux) the owner opted in.
pub fn auto_unlock_enabled() -> bool {
    is_keychain_available() && auto_unlock_opted_in()
}

/// macOS identifies a generic password by service + account. Linux carries
/// the same hash in a `vaultly-store` attribute; encoding it in the account
/// gives macOS the same separation without weakening the service name.
#[cfg(target_os = "macos")]
fn scoped_account(scope: &str) -> String {
    format!("{ACCOUNT_NAME}-{scope}")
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

/// Decode an item written by the current code: returned verbatim (a password
/// that really ends in LF must survive the round trip).
#[cfg(any(test, target_os = "macos"))]
fn decode_credential(bytes: &[u8]) -> KeychainResult<String> {
    if bytes.is_empty() {
        return Err(KeychainError::Absent);
    }
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|e| op("credential is not valid UTF-8", e))
}

/// Candidate passwords for a legacy unscoped item: the raw bytes first, then
/// the form without one trailing LF (the legacy CLI round trip added one).
/// The caller proves a candidate by verifying it against the store.
#[cfg(any(test, target_os = "macos"))]
fn legacy_candidates(bytes: &[u8]) -> Vec<zeroize::Zeroizing<String>> {
    let mut out: Vec<zeroize::Zeroizing<String>> = Vec::new();
    for candidate in [bytes, strip_one_trailing_lf(bytes)] {
        if let Ok(text) = decode_credential(candidate) {
            if !out.iter().any(|existing| existing.as_str() == text) {
                out.push(zeroize::Zeroizing::new(text));
            }
        }
    }
    out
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
        other::store_result(password)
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
        // Never read the Linux item unless the owner opted this store in.
        if !auto_unlock_opted_in() {
            return Err(KeychainError::Unavailable);
        }
        linux::get_result()
    }
    #[cfg(target_os = "macos")]
    {
        macos::get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // Never read the entry unless the owner opted this store in.
        if !auto_unlock_opted_in() {
            return Err(KeychainError::Unavailable);
        }
        other::get_result()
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
        // Withdraw the opt-in together with the credential.
        let marker = set_auto_unlock_opt_in(false);
        let removed = linux::remove_result();
        marker.and(removed)
    }
    #[cfg(target_os = "macos")]
    {
        macos::delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        // Withdraw the opt-in together with the credential.
        let marker = set_auto_unlock_opt_in(false);
        let removed = other::delete_result();
        marker.and(removed)
    }
}

pub fn keychain_entry_exists() -> bool {
    keychain_entry_exists_result().unwrap_or(false)
}

/// Whether an unscoped master-password item from before per-store scoping is
/// still present (macOS: `security add-generic-password -A` items that any
/// application could read). Reported by `doctor` and `keychain status`.
pub fn legacy_master_item_present() -> KeychainResult<bool> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "macos")]
    {
        macos::legacy_master_item_present()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(false)
    }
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
        other::exists_result()
    }
}

/// Platform bearer tokens are kept in the OS credential store, never in a
/// plaintext config file or a subprocess argument. Scoped per store.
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
        linux::platform_store(token)
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_store_result(token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::platform_store_result(token)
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
        linux::platform_get()
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::platform_get_result()
    }
}

pub fn delete_platform_token() -> bool {
    platform_delete_result().is_ok()
}

/// Like [`delete_platform_token`], but tells "nothing to delete" (`Absent`,
/// `Unavailable`) apart from a real failure (`Operational`).
pub fn delete_platform_token_result() -> KeychainResult<()> {
    platform_delete_result()
}

/// Delete this store's platform token. `Absent` means nothing was stored;
/// `Operational` means a token may remain (locked item, failed delete).
pub fn platform_delete_result() -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::platform_remove()
    }
    #[cfg(target_os = "macos")]
    {
        macos::platform_delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::platform_delete_result()
    }
}

/// Owner approval, minted by an interactive `vaultly human approve` (master
/// password typed at the terminal) and kept in the OS credential store. The
/// stored token carries its own expiry (default 15 minutes) and a MAC keyed
/// from the vault key; the CLI checks the expiry before granting owner mode
/// and the MAC after unlock. Human-only CLI operations require it.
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
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_store_result(token)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::human_approval_store_result(token)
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
        linux::human_approval_get()
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_get_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::human_approval_get_result()
    }
}

pub fn delete_human_approval() -> bool {
    human_approval_delete_result().is_ok()
}

/// Revoke the owner approval of this store (and any legacy machine-wide
/// approval). `Absent` means none existed; `Operational` means an approval
/// may remain and the caller must report failure.
pub fn human_approval_delete_result() -> KeychainResult<()> {
    if keychain_inert() {
        return Err(KeychainError::Unavailable);
    }
    #[cfg(target_os = "linux")]
    {
        linux::human_approval_remove()
    }
    #[cfg(target_os = "macos")]
    {
        macos::human_approval_delete_result()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        other::human_approval_delete_result()
    }
}

// ── macOS: Security.framework backend ─────────────────────────────────────
// Items are never updated in place: an existing item is deleted and a fresh
// one is added with SecItemAdd, so an item another process pre-created with a
// permissive ACL can never end up holding a Vaultly secret. The fresh item gets
// the legacy keychain's default ACL, which trusts only the creating binary
// (other applications such as `/usr/bin/security` must prompt the user). The
// secret is supplied as in-memory CFData; no bytes reach a child process.

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use core_foundation::data::CFData;
    use security_framework::base::Error as SecError;
    use security_framework::item::{ItemAddOptions, ItemAddValue, ItemClass};
    use security_framework::passwords::{delete_generic_password, get_generic_password};
    use security_framework_sys::base::{errSecDuplicateItem, errSecItemNotFound};
    use zeroize::Zeroizing;

    fn not_found(err: &SecError) -> bool {
        err.code() == errSecItemNotFound
    }

    fn scoped_platform_account(scope: &str) -> String {
        format!("{PLATFORM_ACCOUNT_NAME}-{scope}")
    }

    fn scoped_approval_account(scope: &str) -> String {
        format!("{HUMAN_APPROVAL_ACCOUNT_NAME}-{scope}")
    }

    /// Delete `service`/`account` if present. `Ok(true)` when deleted.
    fn delete_item(service: &str, account: &str, what: &'static str) -> KeychainResult<bool> {
        match delete_generic_password(service, account) {
            Ok(()) => Ok(true),
            Err(e) if not_found(&e) => Ok(false),
            Err(e) => Err(op(what, e)),
        }
    }

    fn add_once(service: &str, account: &str, secret: &[u8], label: &str) -> Result<(), SecError> {
        let mut options = ItemAddOptions::new(ItemAddValue::Data {
            class: ItemClass::generic_password(),
            data: CFData::from_buffer(secret),
        });
        options
            .set_service(service)
            .set_account_name(account)
            .set_label(label);
        options.add()
    }

    /// Replace an item: delete, then add a fresh one, then verify by reading
    /// it back. A duplicate during the add means another process raced us;
    /// it is deleted and the add retried once, never updated.
    fn replace_item(
        service: &str,
        account: &str,
        secret: &[u8],
        label: &str,
        what: &'static str,
    ) -> KeychainResult<()> {
        delete_item(service, account, what)?;
        match add_once(service, account, secret, label) {
            Ok(()) => {}
            Err(e) if e.code() == errSecDuplicateItem => {
                delete_item(service, account, what)?;
                add_once(service, account, secret, label).map_err(|e| op(what, e))?;
            }
            Err(e) => return Err(op(what, e)),
        }
        let stored =
            Zeroizing::new(get_generic_password(service, account).map_err(|e| op(what, e))?);
        if stored.as_slice() != secret {
            return Err(KeychainError::Operational(format!(
                "{what}: read-back mismatch"
            )));
        }
        Ok(())
    }

    fn read_item(
        service: &str,
        account: &str,
        what: &'static str,
    ) -> KeychainResult<Zeroizing<Vec<u8>>> {
        match get_generic_password(service, account) {
            Ok(bytes) => Ok(Zeroizing::new(bytes)),
            Err(e) if not_found(&e) => Err(KeychainError::Absent),
            Err(e) => Err(op(what, e)),
        }
    }

    /// Resolve the legacy unscoped master-password item, whatever store is
    /// selected: if it verifies against the default store, move it to that
    /// store's scoped account (unless one exists already); then delete it.
    /// Never deletes a legacy item that still unlocks the default store
    /// without first migrating it.
    fn retire_legacy_master_item() -> KeychainResult<()> {
        let legacy = match read_item(
            SERVICE_NAME,
            ACCOUNT_NAME,
            "macOS Keychain legacy lookup failed",
        ) {
            Ok(bytes) => bytes,
            Err(KeychainError::Absent) => return Ok(()),
            Err(e) => return Err(e),
        };
        if let Some(default_dir) = default_store_dir() {
            let store = crate::vault::VaultStore::with_dir(default_dir.clone());
            if store.is_initialized() {
                let verified = legacy_candidates(&legacy)
                    .into_iter()
                    .find(|candidate| store.password_matches(candidate).unwrap_or(false));
                match (verified, scope_for(&default_dir)) {
                    (Some(password), Some(scope)) => {
                        let account = scoped_account(&scope);
                        match read_item(SERVICE_NAME, &account, "macOS Keychain lookup failed") {
                            Ok(_) => {}
                            Err(KeychainError::Absent) => replace_item(
                                SERVICE_NAME,
                                &account,
                                password.as_bytes(),
                                "Vaultly master password",
                                "macOS Keychain migration write failed",
                            )?,
                            Err(e) => return Err(e),
                        }
                    }
                    (Some(_), None) => {
                        // Cannot compute the default store's identity: keep
                        // the item rather than lose the only copy.
                        return Err(no_scope());
                    }
                    (None, _) => {}
                }
            }
        }
        delete_item(
            SERVICE_NAME,
            ACCOUNT_NAME,
            "macOS Keychain legacy credential deletion failed",
        )?;
        Ok(())
    }

    pub(super) fn legacy_master_item_present() -> KeychainResult<bool> {
        match read_item(
            SERVICE_NAME,
            ACCOUNT_NAME,
            "macOS Keychain legacy lookup failed",
        ) {
            Ok(_) => Ok(true),
            Err(KeychainError::Absent) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn store_result(password: &str) -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        let password = Zeroizing::new(password.to_owned());
        replace_item(
            SERVICE_NAME,
            &account,
            password.as_bytes(),
            "Vaultly master password",
            "macOS Keychain write failed",
        )?;
        // The scoped entry is verified: retire the unscoped legacy entry,
        // migrating it to the default store first when it belongs there.
        retire_legacy_master_item()
    }

    pub(super) fn get_result() -> KeychainResult<String> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        match read_item(SERVICE_NAME, &account, "macOS Keychain lookup failed") {
            Ok(bytes) => decode_credential(&bytes),
            Err(KeychainError::Absent) => {
                if !is_default_store() {
                    return Err(KeychainError::Absent);
                }
                let legacy = read_item(
                    SERVICE_NAME,
                    ACCOUNT_NAME,
                    "macOS Keychain legacy lookup failed",
                )?;
                // Adopt the legacy credential only if it actually verifies
                // against this store (raw bytes first, then without one
                // trailing LF). A stale/wrong password must not be migrated.
                let store = crate::vault::VaultStore::new();
                let Some(password) = legacy_candidates(&legacy)
                    .into_iter()
                    .find(|candidate| store.password_matches(candidate).unwrap_or(false))
                else {
                    return Err(KeychainError::Absent);
                };
                replace_item(
                    SERVICE_NAME,
                    &account,
                    password.as_bytes(),
                    "Vaultly master password",
                    "macOS Keychain migration write failed",
                )?;
                delete_item(
                    SERVICE_NAME,
                    ACCOUNT_NAME,
                    "macOS Keychain legacy credential deletion failed",
                )?;
                Ok(password.to_string())
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn delete_result() -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        let had_legacy = legacy_master_item_present()?;
        let deleted = delete_item(
            SERVICE_NAME,
            &account,
            "macOS Keychain credential deletion failed",
        )?;
        // Remove/kill retire the legacy item for every store type (migrating
        // it to the default store first when it unlocks that store).
        retire_legacy_master_item()?;
        if deleted || (had_legacy && is_default_store()) {
            Ok(())
        } else {
            Err(KeychainError::Absent)
        }
    }

    pub(super) fn exists_result() -> KeychainResult<bool> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_account(&scope);
        match read_item(SERVICE_NAME, &account, "macOS Keychain lookup failed") {
            Ok(_) => Ok(true),
            Err(KeychainError::Absent) if is_default_store() => legacy_master_item_present(),
            Err(KeychainError::Absent) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn platform_store_result(token: &str) -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let token = Zeroizing::new(token.to_owned());
        replace_item(
            PLATFORM_SERVICE_NAME,
            &scoped_platform_account(&scope),
            token.as_bytes(),
            "Vaultly platform token",
            "macOS Keychain platform token write failed",
        )?;
        if is_default_store() {
            delete_item(
                PLATFORM_SERVICE_NAME,
                PLATFORM_ACCOUNT_NAME,
                "macOS Keychain legacy platform token deletion failed",
            )?;
        }
        Ok(())
    }

    pub(super) fn platform_get_result() -> KeychainResult<String> {
        let scope = scope().ok_or_else(no_scope)?;
        let account = scoped_platform_account(&scope);
        match read_item(
            PLATFORM_SERVICE_NAME,
            &account,
            "macOS Keychain platform token lookup failed",
        ) {
            Ok(bytes) => decode_credential(&bytes),
            // Tokens from before per-store scoping belong to the default store
            // only; move them to its scoped account on first use.
            Err(KeychainError::Absent) if is_default_store() => {
                let legacy = read_item(
                    PLATFORM_SERVICE_NAME,
                    PLATFORM_ACCOUNT_NAME,
                    "macOS Keychain platform token lookup failed",
                )?;
                let token = decode_credential(&legacy)?;
                platform_store_result(&token)?;
                Ok(token)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn platform_delete_result() -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let mut deleted = delete_item(
            PLATFORM_SERVICE_NAME,
            &scoped_platform_account(&scope),
            "macOS Keychain platform token deletion failed",
        )?;
        if is_default_store() {
            deleted |= delete_item(
                PLATFORM_SERVICE_NAME,
                PLATFORM_ACCOUNT_NAME,
                "macOS Keychain legacy platform token deletion failed",
            )?;
        }
        if deleted {
            Ok(())
        } else {
            Err(KeychainError::Absent)
        }
    }

    pub(super) fn human_approval_store_result(token: &str) -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let token = Zeroizing::new(token.to_owned());
        replace_item(
            HUMAN_APPROVAL_SERVICE_NAME,
            &scoped_approval_account(&scope),
            token.as_bytes(),
            "Vaultly human approval",
            "macOS Keychain human approval write failed",
        )
    }

    pub(super) fn human_approval_get_result() -> KeychainResult<String> {
        // Scoped only: an approval minted for another store (or a legacy
        // machine-wide approval) never authorizes this one.
        let scope = scope().ok_or_else(no_scope)?;
        let bytes = read_item(
            HUMAN_APPROVAL_SERVICE_NAME,
            &scoped_approval_account(&scope),
            "macOS Keychain human approval lookup failed",
        )?;
        decode_credential(&bytes)
    }

    pub(super) fn human_approval_delete_result() -> KeychainResult<()> {
        let scope = scope().ok_or_else(no_scope)?;
        let scoped = delete_item(
            HUMAN_APPROVAL_SERVICE_NAME,
            &scoped_approval_account(&scope),
            "macOS Keychain human approval deletion failed",
        )?;
        // Revocation also removes any legacy machine-wide approval.
        let legacy = delete_item(
            HUMAN_APPROVAL_SERVICE_NAME,
            HUMAN_APPROVAL_ACCOUNT_NAME,
            "macOS Keychain legacy human approval deletion failed",
        )?;
        if scoped || legacy {
            Ok(())
        } else {
            Err(KeychainError::Absent)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::testing::{expose, is_private, symlink};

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
        symlink(&actual, &alias);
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
    fn decoded_credential_is_verbatim_and_classifies_absence() {
        // Items written by the current code round-trip exactly, including a
        // password that really ends in LF (2.7).
        assert_eq!(
            decode_credential(b" leading and trailing \n").as_deref(),
            Ok(" leading and trailing \n")
        );
        assert_eq!(
            decode_credential(b"line1\nline2").as_deref(),
            Ok("line1\nline2")
        );
        assert_eq!(decode_credential(b""), Err(KeychainError::Absent));
        assert!(matches!(
            decode_credential(&[0xff, b'\n']),
            Err(KeychainError::Operational(_))
        ));
    }

    #[test]
    fn legacy_candidates_try_raw_bytes_first_then_without_one_lf() {
        let candidates = legacy_candidates(b"secret\n");
        let texts: Vec<&str> = candidates.iter().map(|c| c.as_str()).collect();
        assert_eq!(texts, vec!["secret\n", "secret"]);
        let candidates = legacy_candidates(b"secret");
        assert_eq!(candidates.len(), 1);
        assert!(legacy_candidates(b"\n").iter().all(|c| c.as_str() == "\n"));
        assert!(legacy_candidates(b"").is_empty());
    }

    #[test]
    fn linux_opt_in_marker_is_bound_to_the_store_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUTO_UNLOCK_MARKER);
        let scope = scope_for(dir.path()).unwrap();
        assert!(!marker_matches(&path, &scope));
        write_marker(&path, &scope).unwrap();
        assert!(marker_matches(&path, &scope));
        // Another store's scope does not match.
        assert!(!marker_matches(&path, &"0".repeat(64)));
        assert!(is_private(&path), "marker must be private");
        expose(&path);
        assert!(
            !marker_matches(&path, &scope),
            "a marker that others can write is ignored"
        );
        std::fs::remove_file(&path).unwrap();
        // A symlink is never followed.
        let real = dir.path().join("real.json");
        write_marker(&real, &scope).unwrap();
        symlink(&real, &path);
        assert!(!marker_matches(&path, &scope));
        assert!(SAME_USER_WARNING.contains("same") || SAME_USER_WARNING.contains("ANY process"));
        assert_eq!(
            auto_unlock_requires_opt_in(),
            cfg!(any(target_os = "linux", windows))
        );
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

    /// Opt-in only (11.1): writes one synthetic, temp-store-scoped item to
    /// the login keychain. Run with
    /// `cargo test -p vaultly-core -- --ignored macos_keychain_roundtrip`.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "opt-in test creates and removes one synthetic, temporary-store keychain entry"]
    fn macos_keychain_roundtrip_uses_a_scoped_synthetic_entry() {
        // Declared before the guard so the guard drops first: scope_for()
        // canonicalizes the directory, which must still exist for cleanup.
        let dir = tempfile::tempdir().unwrap();
        struct Cleanup(Option<std::ffi::OsString>, Option<std::ffi::OsString>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = macos::delete_result();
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
        let _cleanup = Cleanup(
            std::env::var_os("VAULTLY_DIR"),
            std::env::var_os("VAULTLY_ALLOW_KEYCHAIN"),
        );
        std::env::set_var("VAULTLY_DIR", dir.path());
        std::env::set_var("VAULTLY_ALLOW_KEYCHAIN", "1");
        let password = "vaultly-macos-synthetic-password\n";
        store_in_keychain_result(password).expect("store");
        assert_eq!(get_from_keychain_result().as_deref(), Ok(password));
        delete_from_keychain_result().expect("delete");
        assert_eq!(get_from_keychain_result(), Err(KeychainError::Absent));
    }
}
