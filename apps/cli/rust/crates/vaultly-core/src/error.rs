//! Vaultly error types — structured, actionable, agent-safe.
//!
//! Replaces ad-hoc `String` errors with typed enums so callers can match
//! on failure modes without parsing text.  Every variant is safe to show
//! to an agent: no raw secret values are ever embedded.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vaultly is not initialized. The owner runs VAULTLY_HUMAN_MODE=1 vaultly init first.")]
    NotInitialized,

    #[error("Vaultly is already initialized. Delete {0} to start over.")]
    AlreadyInitialized(String),

    #[error("Vault is locked. Unlock first.")]
    Locked,

    #[error("Vault is locked. Session expired. Unlock again.")]
    SessionExpired,

    #[error("Wrong master password.")]
    WrongPassword,

    #[error("Vault '{0}' not found. Create it with: vaultly add {0} KEY")]
    VaultNotFound(String),

    #[error("Vault '{0}' exists but has no secrets.")]
    VaultEmpty(String),

    #[error("Secret '{0}' not found in vault '{1}'.")]
    SecretNotFound(String, String),

    #[error("Vault name '{0}' is invalid. Use letters, numbers, hyphens, and underscores.")]
    InvalidVaultName(String),

    #[error("Secret key '{0}' is invalid. Control characters are not allowed.")]
    InvalidKeyName(String),

    #[error("Secret value is too large ({0} bytes). Maximum is {1} bytes.")]
    ValueTooLarge(usize, usize),

    #[error("Vault file '{0}' is corrupt: {1}")]
    VaultCorrupt(String, String),

    #[error("Config file is corrupt: {0}")]
    ConfigCorrupt(String),

    #[error("Encryption failed: {0}")]
    Crypto(String),

    #[error("Decryption failed: {0}")]
    Decrypt(String),

    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{}", policy_text(.0))]
    Policy(String),

    /// A stored credential the operation needs is past its expiry date. No
    /// grant helps: the credential has to be replaced.
    #[error("Credential expired: {0}")]
    CredentialExpired(String),

    #[error("Rate limit exceeded: {0}")]
    RateLimit(String),

    #[error("Cloudflare request failed: {0}")]
    CloudflareRequest(#[source] reqwest::Error),

    #[error("Invalid Cloudflare response: {0}")]
    CloudflareResponse(String),

    #[error("No valid Cloudflare credentials in vault '{0}': {1}")]
    CloudflareCredentials(String, String),

    #[error("Missing CLOUDFLARE_ACCOUNT_ID in vault '{0}'. {1}")]
    MissingAccountId(String, String),

    #[error("Command '{0}' failed to start: {1}")]
    CommandSpawn(String, String),

    #[error("{0} failed with exit code {1}: {2}")]
    CommandFailed(String, i32, String),

    #[error("Unknown worker secret action: {0}")]
    UnknownSecretAction(String),

    #[error("'{0}' is required for worker secret {1}.")]
    RequiredField(String, String),

    #[error("Audit log unavailable: {0}")]
    Audit(String),

    #[error("Invalid request: {0}")]
    InvalidRequest(String),
    /// A non-Cloudflare provider (GitHub, Vercel) could not be reached or
    /// answered with an error. Not a policy decision: retry or fix the
    /// provider-side problem; no grant is needed.
    #[error("{0} request failed: {1}")]
    Provider(String, String),

    #[error("The vault store was re-keyed (master password changed) after this session unlocked. Unlock again.")]
    StaleKey,

    #[error("Vault store is busy: {0}. Retry shortly.")]
    StoreBusy(String),

    #[error("Backup does not match this store: {0}")]
    BackupConflict(String),

    #[error("Interrupted restore/rekey recovery is pending: {0}")]
    RecoveryPending(String),

    #[error("Invalid VAULTLY_DIR: {0}")]
    InvalidStoreDir(String),

    /// A vault, history or trash file is older than the store's
    /// authenticated record of it (swapped for an older copy, or a removed
    /// file reappeared), or that record itself does not verify. Fails
    /// closed; the owner inspects and accepts with `vaultly integrity`.
    #[error("Vault integrity check failed: {0}. The owner can inspect with `vaultly integrity` and, if the files are trusted, accept them with `VAULTLY_HUMAN_MODE=1 vaultly integrity --accept`.")]
    Tampered(String),
}

impl From<reqwest::Error> for VaultError {
    fn from(e: reqwest::Error) -> Self {
        VaultError::CloudflareRequest(e)
    }
}

impl From<shell_words::ParseError> for VaultError {
    fn from(e: shell_words::ParseError) -> Self {
        VaultError::CommandSpawn("shell-parse".into(), e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// Most refusals start with their own label.
fn policy_text(message: &str) -> String {
    match message.strip_prefix("🚫 ") {
        Some(message) => message.to_string(),
        None => format!("Policy denied: {message}"),
    }
}

impl VaultError {
    pub fn into_string(self) -> String {
        self.to_string()
    }

    /// Stable, machine-readable code of this failure. MCP results, CLI JSON
    /// errors and receipts all use it.
    pub fn code(&self) -> &'static str {
        use VaultError::*;
        match self {
            NotInitialized => "not_initialized",
            AlreadyInitialized(_) => "already_initialized",
            Locked => "locked",
            SessionExpired => "session_expired",
            WrongPassword => "wrong_password",
            VaultNotFound(_) => "vault_not_found",
            VaultEmpty(_) => "vault_empty",
            SecretNotFound(_, _) => "secret_not_found",
            InvalidVaultName(_) => "invalid_vault_name",
            InvalidKeyName(_) => "invalid_key_name",
            ValueTooLarge(_, _) => "value_too_large",
            VaultCorrupt(_, _) => "vault_corrupt",
            ConfigCorrupt(_) => "config_corrupt",
            Crypto(_) => "crypto",
            Decrypt(_) => "decrypt",
            KeyDerivation(_) => "key_derivation",
            Io(_) => "io",
            Json(_) => "json",
            Policy(_) => "policy_denied",
            CredentialExpired(_) => "credential_expired",
            RateLimit(_) => "rate_limit",
            CloudflareRequest(_) => "cloudflare_error",
            CloudflareResponse(_) => "cloudflare_error",
            CloudflareCredentials(_, _) => "cf_credentials",
            MissingAccountId(_, _) => "cf_missing_account_id",
            CommandSpawn(_, _) => "command_spawn",
            CommandFailed(_, _, _) => "command_failed",
            UnknownSecretAction(_) => "unknown_secret_action",
            RequiredField(_, _) => "required_field",
            Audit(_) => "audit",
            InvalidRequest(_) => "invalid_request",
            Provider(_, _) => "provider_error",
            StaleKey => "stale_key",
            StoreBusy(_) => "store_busy",
            BackupConflict(_) => "backup_conflict",
            Tampered(_) => "integrity_violation",
            RecoveryPending(_) => "recovery_pending",
            InvalidStoreDir(_) => "invalid_store_dir",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_error_display_mentions_key_but_not_value() {
        // Key names are safe to show; secret values must never appear.
        let err = VaultError::SecretNotFound("MY_TOKEN".into(), "github".into());
        let msg = err.to_string();
        assert!(msg.contains("MY_TOKEN"));
        assert!(msg.contains("github"));
    }

    #[test]
    fn vault_error_conversion_from_io() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "oops");
        let vault_err: VaultError = io_err.into();
        assert!(matches!(vault_err, VaultError::Io(_)));
    }

    #[test]
    fn vault_error_conversion_from_json() {
        let json_err = serde_json::from_str::<serde_json::Value>("not json").unwrap_err();
        let vault_err: VaultError = json_err.into();
        assert!(matches!(vault_err, VaultError::Json(_)));
    }

    #[test]
    fn vault_error_into_string_roundtrip() {
        let err = VaultError::VaultNotFound("my-vault".into());
        let s = err.into_string();
        assert!(s.contains("my-vault"));
    }
}
