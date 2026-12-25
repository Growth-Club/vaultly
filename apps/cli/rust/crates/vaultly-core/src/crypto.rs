//! Vaultly Crypto
//! AES-256-GCM authenticated encryption with PBKDF2-SHA256 key derivation.
//!
//! On-disk formats: 16-byte GCM nonce, hex encoding and camelCase JSON shapes
//! as in the original TypeScript implementation. Format 4 (current) binds every
//! ciphertext to its context with AES-GCM associated data: the file kind, the
//! vault name and every header field that is stored in plaintext (`label`,
//! `updatedAt`, `generation`), or the export domain. So a history/trash file
//! cannot decrypt as a vault, one vault cannot be moved under another name, a
//! label cannot be edited, and vault ciphertext cannot be passed off as an
//! encrypted export. The per-file `generation` lets the store detect a file
//! swapped for an older copy (see `vault.rs`, vault-set seal). Format 3 (kind
//! and name only) and legacy formats 1/2 (no associated data) are read only
//! by a store that has not been migrated past them yet; each migration
//! re-encrypts everything under a fresh salt, so older material can never be
//! replayed into a migrated store.
use crate::error::{Result, VaultError};
use aes_gcm::aead::consts::U16;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::Aes256;
use aes_gcm::{AesGcm, Nonce};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LENGTH: usize = 32; // 256 bits
pub const IV_LENGTH: usize = 16; // must match TS (node crypto allows 16)
pub const SALT_LENGTH: usize = 32;
/// Production PBKDF2-SHA256 iteration count (OWASP 2023). Stores and exports
/// without a recorded `kdf` descriptor use exactly this count.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
pub const AUTH_TAG_LENGTH: usize = 16;

/// The only supported KDF algorithm identifier.
pub const KDF_PBKDF2_SHA256: &str = "pbkdf2-sha256";

/// Iteration count recorded in newly created stores and exports. Only the
/// test-only `insecure-test-kdf` feature (and vaultly-core's own unit tests)
/// lower it; see vaultly-core/Cargo.toml.
pub const NEW_KDF_ITERATIONS: u32 = if cfg!(any(test, feature = "insecure-test-kdf")) {
    1_000
} else {
    PBKDF2_ITERATIONS
};

/// Lowest iteration count a store or export may declare. A normal build
/// refuses anything below the production count, so a weak test store (or a
/// tampered config) fails loudly instead of unlocking.
pub const MIN_KDF_ITERATIONS: u32 = NEW_KDF_ITERATIONS;

/// Upper bound so a crafted descriptor cannot make unlock spin for hours.
pub const MAX_KDF_ITERATIONS: u32 = 50_000_000;

/// Current on-disk vault format version. v1 = bare string per secret; v2 =
/// per-secret `SecretEntry` objects carrying created/updated/expiry metadata;
/// v3 = v2 payload encrypted with associated data binding kind + name;
/// v4 = v3 plus the plaintext header fields (`label`, `updatedAt`,
/// `generation`) in the associated data.
pub const FORMAT_VERSION: u32 = 4;

/// Format 3: kind + name in the associated data, header unauthenticated.
pub const V3_FORMAT_VERSION: u32 = 3;

/// Highest format version written without associated data.
pub const LEGACY_FORMAT_VERSION: u32 = 2;

/// `config.version` of a store whose files are all format 4, whose verifier
/// is bound to format 4 and whose config carries a vault-set seal. Lower
/// versions are older stores that are migrated at the next successful
/// unlock.
pub const STORE_VERSION: u32 = 4;

/// Whether a store at `store_version` reads files of `file_version`. Each
/// format is accepted only until the store has been migrated past it, so an
/// attacker cannot fall back to a weaker format once a store is migrated.
pub fn file_version_accepted(file_version: u32, store_version: u32) -> bool {
    match file_version {
        FORMAT_VERSION => true,
        V3_FORMAT_VERSION => store_version < FORMAT_VERSION,
        1..=LEGACY_FORMAT_VERSION => store_version < V3_FORMAT_VERSION,
        _ => false,
    }
}

/// Which kind of encrypted file a payload belongs to (part of the AAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Vault,
    History,
    Trash,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Vault => "vault",
            FileKind::History => "history",
            FileKind::Trash => "trash",
        }
    }
}

/// Format-3 associated data for a vault, history or trash file of vault
/// `name` (the sanitized file stem).
fn file_aad_v3(kind: FileKind, name: &str) -> Vec<u8> {
    format!("vaultly/v3/{}/{}", kind.as_str(), name).into_bytes()
}

/// Format-4 associated data: a JSON array (unambiguous, injective) of the
/// domain, kind, name and every plaintext header field.
fn file_aad_v4(
    kind: FileKind,
    name: &str,
    label: Option<&str>,
    updated_at: &str,
    generation: u64,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!([
        "vaultly/v4",
        kind.as_str(),
        name,
        label,
        updated_at,
        generation
    ]))
    .expect("a JSON array of strings and numbers always serializes")
}

const VERIFIER_AAD_V3: &[u8] = b"vaultly/v3/verifier";
const VERIFIER_AAD_V4: &[u8] = b"vaultly/v4/verifier";
const EXPORT_AAD: &[u8] = b"vaultly/v3/export";
const VERIFIER_PLAINTEXT: &str = "vaultly-ok";

/// Encrypted per-secret payload: the plaintext plus metadata (created/updated
/// timestamps, optional expiry). Stored as `{"value":..,"createdAt":..,
/// "updatedAt":..,"expiresAt":..}` inside a vault's encrypted `data` blob for
/// format version 2. Format version 1 files store a bare string per key;
/// `from_value`/`to_value` bridge the two.
/// Encrypted per-secret payload. NOTE: `Debug` is manually implemented to
/// REDACT the secret `value` — never derive Debug on a type that holds
/// plaintext secrets (a `{:?}` log/panic would leak it).
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecretEntry {
    pub value: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl fmt::Debug for SecretEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEntry")
            .field("value", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// JSON type name of a decrypted value, for value-free error messages.
fn json_type_name(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

impl SecretEntry {
    pub fn new(value: &str, now: &str) -> Self {
        Self {
            value: value.to_string(),
            created_at: now.to_string(),
            updated_at: now.to_string(),
            expires_at: None,
        }
    }

    pub fn plaintext(&self) -> &str {
        &self.value
    }

    /// Whether the owner made this credential up as a trap (`engine::traps`).
    ///
    /// The mark is the letter case of the `Z` that ends the creation date.
    /// Both spellings are valid RFC 3339, so an older Vaultly reads such an
    /// entry and keeps the mark when it writes the vault again. An extra field
    /// would be dropped there, and would make the vault file longer, which an
    /// agent could notice in the size that `vault_meta` reports.
    ///
    /// Show a creation date with [`created_at_shown`](Self::created_at_shown),
    /// never as it is stored.
    pub fn is_trap(&self) -> bool {
        self.created_at.ends_with('z')
    }

    pub fn set_trap(&mut self, trap: bool) {
        if self.created_at.ends_with(['z', 'Z']) {
            self.created_at.pop();
            self.created_at.push(if trap { 'z' } else { 'Z' });
        }
    }

    /// The creation date without the mark of a trap.
    pub fn created_at_shown(&self) -> String {
        self.created_at.replace('z', "Z")
    }

    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("SecretEntry always serializes to an object")
    }

    /// Parse a single decrypted value — either a v1 bare string or a v2
    /// `SecretEntry` object. v1 strings carry no timestamps (empty strings).
    ///
    /// Errors name the key and the JSON type only: decrypted content (and
    /// serde's error text, which quotes offending values) never reaches an
    /// error message.
    pub fn from_value(key: &str, v: &serde_json::Value) -> Result<Self> {
        match v {
            serde_json::Value::String(s) => Ok(Self::new(s, "")),
            serde_json::Value::Object(_) => serde_json::from_value(v.clone()).map_err(|_| {
                VaultError::Decrypt(format!(
                    "Invalid secret entry for '{}': the stored object does not have the expected fields",
                    key
                ))
            }),
            other => Err(VaultError::Decrypt(format!(
                "Invalid secret value type for '{}': {}",
                key,
                json_type_name(other)
            ))),
        }
    }

    /// Whether the entry is expired. Fails closed: an expiry that is not
    /// valid RFC 3339 counts as expired, so a typo can never silently disable
    /// the expiry gate.
    pub fn is_expired(&self, now: &chrono::DateTime<chrono::Utc>) -> bool {
        match self.expires_at.as_deref() {
            Some(iso) => chrono::DateTime::parse_from_rfc3339(iso)
                .map(|t| t.with_timezone(&chrono::Utc) < *now)
                .unwrap_or(true),
            None => false,
        }
    }

    /// True when an expiry is stored but is not valid RFC 3339.
    pub fn expiry_invalid(&self) -> bool {
        self.expires_at
            .as_deref()
            .map(|iso| chrono::DateTime::parse_from_rfc3339(iso).is_err())
            .unwrap_or(false)
    }
}

/// Validate an RFC 3339 expiry and normalize it to UTC with millisecond
/// precision (`2030-01-01T00:00:00.000Z`). Every write path calls this.
pub fn normalize_expiry(raw: &str) -> Result<String> {
    let parsed = chrono::DateTime::parse_from_rfc3339(raw.trim()).map_err(|_| {
        VaultError::Policy(
            "invalid expiry: use an RFC 3339 timestamp such as 2030-01-31T00:00:00Z".to_string(),
        )
    })?;
    Ok(parsed
        .with_timezone(&chrono::Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

/// Agent-safe secret metadata — deliberately NO value. Returned by meta APIs
/// so agents and the TUI can surface per-secret timestamps and expiry without
/// ever seeing the plaintext.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecretMeta {
    pub key: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub expired: bool,
    /// true when the stored expiry is not valid RFC 3339; such a secret is
    /// treated as expired (fail closed) until the owner fixes its expiry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expiry_invalid: bool,
    /// true when timestamps are unknown (a v1-origin secret not yet rewritten)
    pub unknown_timestamps: bool,
}

impl SecretMeta {
    pub fn from_entry(key: &str, e: &SecretEntry, now: &chrono::DateTime<chrono::Utc>) -> Self {
        let unknown_timestamps = e.created_at.is_empty() && e.updated_at.is_empty();
        Self {
            key: key.to_string(),
            created_at: e.created_at_shown(),
            updated_at: e.updated_at.clone(),
            expires_at: e.expires_at.clone(),
            expired: e.is_expired(now),
            expiry_invalid: e.expiry_invalid(),
            unknown_timestamps,
        }
    }
}

type Aes256Gcm16 = AesGcm<Aes256, U16>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedPayload {
    pub iv: String,         // hex
    pub auth_tag: String,   // hex — serialized as authTag
    pub ciphertext: String, // hex
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultFile {
    pub version: u32,
    pub iv: String,
    pub auth_tag: String,   // serialized as authTag
    pub data: String,       // encrypted JSON, hex-encoded
    pub updated_at: String, // ISO 8601 — serialized as updatedAt
    /// Optional human-readable label for the vault (non-secret, stored in
    /// plaintext alongside the encrypted data). Absent on older vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Format 4: per-file write generation, strictly increasing for each
    /// file and recorded in the store's vault-set seal. Authenticated (part
    /// of the associated data); absent on older formats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BackupMeta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_backup_at: Option<String>,
}

/// Key-derivation descriptor recorded in config.json and in encrypted
/// exports. Absent on stores and exports from before it existed, which use
/// PBKDF2-SHA256 with [`PBKDF2_ITERATIONS`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub algorithm: String,
    pub iterations: u32,
}

impl KdfParams {
    /// Parameters for data written by this build.
    pub fn current() -> Self {
        Self {
            algorithm: KDF_PBKDF2_SHA256.to_string(),
            iterations: NEW_KDF_ITERATIONS,
        }
    }

    /// Implied parameters of a store or export without a descriptor.
    pub fn legacy() -> Self {
        Self {
            algorithm: KDF_PBKDF2_SHA256.to_string(),
            iterations: PBKDF2_ITERATIONS,
        }
    }

    /// Refuse unknown algorithms (written by a newer Vaultly) and iteration
    /// counts outside the accepted range, with an actionable message instead
    /// of a misleading "wrong password".
    pub fn validate(&self) -> Result<()> {
        if self.algorithm != KDF_PBKDF2_SHA256 {
            return Err(VaultError::KeyDerivation(format!(
                "unsupported key-derivation algorithm '{}'; this data was written by a newer Vaultly. Upgrade Vaultly.",
                self.algorithm.chars().take(40).collect::<String>()
            )));
        }
        if self.iterations < MIN_KDF_ITERATIONS || self.iterations > MAX_KDF_ITERATIONS {
            return Err(VaultError::KeyDerivation(format!(
                "PBKDF2 iteration count {} is outside the accepted range {MIN_KDF_ITERATIONS}..={MAX_KDF_ITERATIONS}",
                self.iterations
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VaultConfig {
    pub version: u32,
    pub salt: String, // hex — shared across all vaults
    pub verifier: EncryptedPayload,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupMeta>,
    /// Idle auto-lock: wipe the key after this many minutes of inactivity.
    /// `None` disables idle auto-lock (session TTL still applies).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_lock_minutes: Option<u64>,
    /// Key-derivation descriptor; `None` means legacy PBKDF2 at 600k.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    /// Format 4: the newest generation of every vault, history and trash
    /// file (and tombstones of removed ones), MACed with a key derived from
    /// the master key. Detects a single file swapped for an older copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_set: Option<VaultSetSeal>,
}

/// One file's record in the vault-set seal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SealEntry {
    pub generation: u64,
    /// The file was removed at `generation`; any copy at or below it that
    /// reappears is a resurrected old copy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
}

/// Authenticated record of the vault set, kept in config.json. Keys are
/// `<kind>/<sanitized name>` (`vault/app`, `history/app`, `trash/app`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultSetSeal {
    pub entries: BTreeMap<String, SealEntry>,
    /// Hex HMAC-SHA256 over the entries and `autoLockMinutes`.
    pub mac: String,
}

impl VaultConfig {
    /// Effective key-derivation parameters for this store.
    pub fn kdf_params(&self) -> KdfParams {
        self.kdf.clone().unwrap_or_else(KdfParams::legacy)
    }

    /// Refuse configs written by a newer Vaultly instead of failing later as
    /// a wrong password.
    pub fn check_supported(&self) -> Result<()> {
        if self.version > STORE_VERSION {
            return Err(VaultError::ConfigCorrupt(format!(
                "store format version {} was written by a newer Vaultly (this build supports up to {STORE_VERSION}). Upgrade Vaultly.",
                self.version
            )));
        }
        self.kdf_params().validate()
    }

    /// Whether this store has not been migrated to the current format yet
    /// (it still accepts older files and has no vault-set seal).
    pub fn accepts_legacy_files(&self) -> bool {
        self.version < STORE_VERSION
    }

    /// Derive the store key for `password` with this store's parameters.
    pub fn derive_key(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        self.check_supported()?;
        derive_key_with(password, &self.salt, &self.kdf_params())
    }

    /// Check a derived key against this store's verifier.
    ///
    /// The verifier is bound to the store version, so editing `version` in
    /// config.json (to reopen an older file format) fails verification.
    pub fn verify_key(&self, key: &[u8]) -> bool {
        let aad: &[u8] = match self.version {
            v if v < V3_FORMAT_VERSION => return verify_password(&self.verifier, key),
            V3_FORMAT_VERSION => VERIFIER_AAD_V3,
            _ => VERIFIER_AAD_V4,
        };
        decrypt_with_aad(&self.verifier, key, aad)
            .map(|p| p.as_str() == VERIFIER_PLAINTEXT)
            .unwrap_or(false)
    }
}

/// Cryptographically secure random hex salt
pub fn generate_salt() -> String {
    let mut bytes = [0u8; SALT_LENGTH];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Derive a 256-bit key from password + salt using PBKDF2-SHA256 at the
/// legacy/production iteration count. Prefer [`VaultConfig::derive_key`].
pub fn derive_key(password: &str, salt_hex: &str) -> Result<Zeroizing<Vec<u8>>> {
    derive_key_with(password, salt_hex, &KdfParams::legacy())
}

/// Derive a 256-bit key with explicit, validated KDF parameters.
/// Returns a `Zeroizing` buffer; the intermediate stack array is wiped too.
pub fn derive_key_with(
    password: &str,
    salt_hex: &str,
    params: &KdfParams,
) -> Result<Zeroizing<Vec<u8>>> {
    params.validate()?;
    let salt = hex::decode(salt_hex)
        .map_err(|e| VaultError::Crypto(format!("Invalid salt hex: {}", e)))?;
    if salt.len() != SALT_LENGTH {
        return Err(VaultError::Crypto(format!(
            "Invalid salt length: expected {SALT_LENGTH} bytes"
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, params.iterations, &mut *key)
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    Ok(Zeroizing::new(key.to_vec()))
}

pub(crate) fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Encrypt plaintext → EncryptedPayload (no associated data; legacy shape).
pub fn encrypt(plaintext: &str, key: &[u8]) -> Result<EncryptedPayload> {
    encrypt_with_aad(plaintext, key, b"")
}

/// Encrypt plaintext bound to `aad` (authenticated, not stored).
pub fn encrypt_with_aad(plaintext: &str, key: &[u8], aad: &[u8]) -> Result<EncryptedPayload> {
    if key.len() != KEY_LENGTH {
        return Err(VaultError::Crypto("Invalid key length".into()));
    }
    let cipher = Aes256Gcm16::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("Invalid key length".into()))?;
    let mut iv = [0u8; IV_LENGTH];
    rand::thread_rng().fill_bytes(&mut iv);

    let ciphertext = cipher
        .encrypt(
            &Nonce::<U16>::try_from(&iv[..])
                .map_err(|_| VaultError::Crypto("Invalid IV length".into()))?,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("Encryption failed".into()))?;

    let (ct, tag) = ciphertext.split_at(ciphertext.len() - AUTH_TAG_LENGTH);
    Ok(EncryptedPayload {
        iv: hex::encode(iv),
        auth_tag: hex::encode(tag),
        ciphertext: hex::encode(ct),
    })
}

/// Decrypt an EncryptedPayload → plaintext. Err if auth fails (wrong key).
pub fn decrypt(payload: &EncryptedPayload, key: &[u8]) -> Result<Zeroizing<String>> {
    decrypt_with_aad(payload, key, b"")
}

/// Decrypt a payload that was encrypted with `aad`. The plaintext is returned
/// in a wiping buffer; a non-UTF-8 plaintext is wiped before the error.
pub fn decrypt_with_aad(
    payload: &EncryptedPayload,
    key: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<String>> {
    if key.len() != KEY_LENGTH {
        return Err(VaultError::Crypto("Invalid key length".into()));
    }
    let cipher = Aes256Gcm16::new_from_slice(key)
        .map_err(|_| VaultError::Crypto("Invalid key length".into()))?;
    let iv = hex::decode(&payload.iv).map_err(|_| VaultError::Crypto("Invalid IV".into()))?;
    if iv.len() != IV_LENGTH {
        return Err(VaultError::Crypto("Invalid IV length".into()));
    }
    let mut ct = hex::decode(&payload.ciphertext)
        .map_err(|_| VaultError::Crypto("Invalid ciphertext".into()))?;
    let tag = hex::decode(&payload.auth_tag)
        .map_err(|_| VaultError::Crypto("Invalid auth tag".into()))?;
    if tag.len() != AUTH_TAG_LENGTH {
        return Err(VaultError::Crypto("Invalid auth tag length".into()));
    }
    ct.extend_from_slice(&tag);

    let plaintext = cipher
        .decrypt(
            &Nonce::<U16>::try_from(&iv[..])
                .map_err(|_| VaultError::Crypto("Invalid IV length".into()))?,
            Payload {
                msg: ct.as_slice(),
                aad,
            },
        )
        .map_err(|_| VaultError::Decrypt("Decryption failed (wrong key)".into()))?;
    match String::from_utf8(plaintext) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            e.into_bytes().zeroize();
            Err(VaultError::Decrypt("Decrypted data is not UTF-8".into()))
        }
    }
}

/// Which encrypted file a [`VaultFile`] is: its kind and sanitized vault name.
#[derive(Debug, Clone, Copy)]
pub struct FileContext<'a> {
    pub kind: FileKind,
    pub name: &'a str,
}

impl<'a> FileContext<'a> {
    pub fn vault(name: &'a str) -> Self {
        Self {
            kind: FileKind::Vault,
            name,
        }
    }
}

/// Encrypt a key-value map into a format-4 VaultFile bound to `ctx` and to
/// its header (`label`, `updatedAt`, `generation`).
pub fn encrypt_vault(
    data: &serde_json::Map<String, serde_json::Value>,
    key: &[u8],
    ctx: &FileContext<'_>,
    label: Option<&str>,
    generation: u64,
) -> Result<VaultFile> {
    let json = Zeroizing::new(serde_json::to_string(data)?);
    let updated_at = now_iso();
    let aad = file_aad_v4(ctx.kind, ctx.name, label, &updated_at, generation);
    let payload = encrypt_with_aad(&json, key, &aad)?;
    Ok(VaultFile {
        version: FORMAT_VERSION,
        iv: payload.iv,
        auth_tag: payload.auth_tag,
        data: payload.ciphertext,
        updated_at,
        label: label.map(str::to_string),
        generation: Some(generation),
    })
}

/// Encrypt a map into a format-3 VaultFile (kind + name only). Only for
/// tests and migration fixtures.
#[cfg(test)]
pub(crate) fn encrypt_vault_v3(
    data: &serde_json::Map<String, serde_json::Value>,
    key: &[u8],
    ctx: &FileContext<'_>,
) -> Result<VaultFile> {
    let payload = encrypt_with_aad(
        &serde_json::to_string(data)?,
        key,
        &file_aad_v3(ctx.kind, ctx.name),
    )?;
    Ok(VaultFile {
        version: V3_FORMAT_VERSION,
        iv: payload.iv,
        auth_tag: payload.auth_tag,
        data: payload.ciphertext,
        updated_at: now_iso(),
        label: None,
        generation: None,
    })
}

/// Encrypt a map into a legacy (format 2, no associated data) VaultFile.
/// Only for tests and migration fixtures.
#[cfg(test)]
pub(crate) fn encrypt_vault_legacy(
    data: &serde_json::Map<String, serde_json::Value>,
    key: &[u8],
) -> Result<VaultFile> {
    let payload = encrypt(&serde_json::to_string(data)?, key)?;
    Ok(VaultFile {
        version: LEGACY_FORMAT_VERSION,
        iv: payload.iv,
        auth_tag: payload.auth_tag,
        data: payload.ciphertext,
        updated_at: now_iso(),
        label: None,
        generation: None,
    })
}

/// Decrypt a VaultFile back into a key-value map. The file must match `ctx`
/// (format 3+) and its own header (format 4); older formats are accepted only
/// while `store_version` has not been migrated past them
/// ([`file_version_accepted`]). Newer formats are refused with an "upgrade"
/// message.
pub fn decrypt_vault(
    vault: &VaultFile,
    key: &[u8],
    ctx: &FileContext<'_>,
    store_version: u32,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let payload = EncryptedPayload {
        iv: vault.iv.clone(),
        auth_tag: vault.auth_tag.clone(),
        ciphertext: vault.data.clone(),
    };
    if vault.version > FORMAT_VERSION || vault.version == 0 {
        return Err(VaultError::VaultCorrupt(
            ctx.name.to_string(),
            format!(
                "file format {} was written by a newer Vaultly; upgrade Vaultly",
                vault.version
            ),
        ));
    }
    if !file_version_accepted(vault.version, store_version) {
        return Err(VaultError::VaultCorrupt(
            ctx.name.to_string(),
            format!(
                "format-{} file refused by a store migrated to format {store_version}",
                vault.version
            ),
        ));
    }
    let json = match vault.version {
        FORMAT_VERSION => {
            let Some(generation) = vault.generation else {
                return Err(VaultError::VaultCorrupt(
                    ctx.name.to_string(),
                    "format-4 file has no generation".into(),
                ));
            };
            let aad = file_aad_v4(
                ctx.kind,
                ctx.name,
                vault.label.as_deref(),
                &vault.updated_at,
                generation,
            );
            decrypt_with_aad(&payload, key, &aad)?
        }
        V3_FORMAT_VERSION => decrypt_with_aad(&payload, key, &file_aad_v3(ctx.kind, ctx.name))?,
        _ => decrypt(&payload, key)?,
    };
    // serde_json syntax errors carry only positions, never content, but keep
    // the message fixed anyway.
    match serde_json::from_str::<serde_json::Value>(&json)
        .map_err(|_| VaultError::Decrypt("Invalid decrypted JSON".into()))?
    {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(VaultError::Decrypt(
            "Decrypted vault is not an object".into(),
        )),
    }
}

/// Verifier for a store at the current format (bound to format 4).
pub fn create_verifier(key: &[u8]) -> Result<EncryptedPayload> {
    encrypt_with_aad(VERIFIER_PLAINTEXT, key, VERIFIER_AAD_V4)
}

/// Format-3 verifier. Only for tests and migration fixtures.
#[cfg(test)]
pub(crate) fn create_v3_verifier(key: &[u8]) -> Result<EncryptedPayload> {
    encrypt_with_aad(VERIFIER_PLAINTEXT, key, VERIFIER_AAD_V3)
}

/// Legacy (no associated data) verifier, as written by stores before format 3.
#[cfg(test)]
pub(crate) fn create_legacy_verifier(key: &[u8]) -> Result<EncryptedPayload> {
    encrypt(VERIFIER_PLAINTEXT, key)
}

/// Portable encrypted export blob. Self-contained: carries its own salt and
/// KDF descriptor so any vaultly instance that knows the master password used
/// at export time can import it.
/// Format: `{"version":2,"salt":<hex>,"kdf":{..},"iv":<hex>,"authTag":<hex>,"ciphertext":<hex>}`.
/// Version 2 binds the ciphertext to the export domain (vault ciphertext can
/// never be passed off as an export); version 1 (no AAD, no kdf) still imports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EncryptedExport {
    pub version: u32,
    pub salt: String, // hex
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<KdfParams>,
    #[serde(flatten)]
    pub payload: EncryptedPayload,
}

/// Format version for `EncryptedExport` written by this build.
pub const EXPORT_FORMAT_VERSION: u32 = 2;
/// Oldest export format that still imports (no AAD, implied legacy KDF).
pub const LEGACY_EXPORT_FORMAT_VERSION: u32 = 1;

impl EncryptedExport {
    /// Whether `key` (a store key for `salt` + `kdf`) can decrypt this blob
    /// without the password: true only for a version-2 export written by a
    /// store with the same salt and KDF parameters.
    pub fn matches_store(&self, config: &VaultConfig) -> bool {
        self.version == EXPORT_FORMAT_VERSION
            && self.salt == config.salt
            && self.kdf.clone().unwrap_or_else(KdfParams::legacy) == config.kdf_params()
    }
}

fn export_json(entries: &BTreeMap<String, SecretEntry>) -> Result<Zeroizing<String>> {
    serde_json::to_string(entries)
        .map(Zeroizing::new)
        .map_err(|_| VaultError::Crypto("Export serialization failed".into()))
}

fn parse_export_json(json: &str) -> Result<BTreeMap<String, SecretEntry>> {
    // serde errors quote offending values; never surface them.
    serde_json::from_str(json)
        .map_err(|_| VaultError::Decrypt("Export payload is not a valid Vaultly secret map".into()))
}

/// Serialize secret entries into an encrypted, portable export blob under a
/// fresh random salt derived from `password`.
pub fn encrypt_export(
    entries: &BTreeMap<String, SecretEntry>,
    password: &str,
) -> Result<EncryptedExport> {
    let salt = generate_salt();
    let kdf = KdfParams::current();
    let key = derive_key_with(password, &salt, &kdf)?;
    encrypt_export_with_key(entries, &key, &salt, &kdf)
}

/// Export encrypted under an already-derived store key. The blob records the
/// store's salt and KDF so it imports anywhere with the master password, and
/// back into this store with the in-memory key alone.
pub fn encrypt_export_with_key(
    entries: &BTreeMap<String, SecretEntry>,
    key: &[u8],
    salt: &str,
    kdf: &KdfParams,
) -> Result<EncryptedExport> {
    let json = export_json(entries)?;
    let payload = encrypt_with_aad(&json, key, EXPORT_AAD)?;
    Ok(EncryptedExport {
        version: EXPORT_FORMAT_VERSION,
        salt: salt.to_string(),
        kdf: Some(kdf.clone()),
        payload,
    })
}

fn check_export_version(blob: &EncryptedExport) -> Result<()> {
    if blob.version == EXPORT_FORMAT_VERSION || blob.version == LEGACY_EXPORT_FORMAT_VERSION {
        return Ok(());
    }
    Err(VaultError::Decrypt(format!(
        "Unsupported export version {} (this build reads {LEGACY_EXPORT_FORMAT_VERSION}..={EXPORT_FORMAT_VERSION}; upgrade Vaultly for newer exports)",
        blob.version
    )))
}

/// Decrypt an `EncryptedExport` blob back into secret entries.
pub fn decrypt_export(
    blob: &EncryptedExport,
    password: &str,
) -> Result<BTreeMap<String, SecretEntry>> {
    check_export_version(blob)?;
    let kdf = if blob.version == LEGACY_EXPORT_FORMAT_VERSION {
        KdfParams::legacy()
    } else {
        blob.kdf.clone().unwrap_or_else(KdfParams::legacy)
    };
    let key = derive_key_with(password, &blob.salt, &kdf)?;
    decrypt_export_with_key(blob, &key)
}

/// Decrypt an export with an already-derived key (see
/// [`EncryptedExport::matches_store`]).
pub fn decrypt_export_with_key(
    blob: &EncryptedExport,
    key: &[u8],
) -> Result<BTreeMap<String, SecretEntry>> {
    check_export_version(blob)?;
    let json = if blob.version == LEGACY_EXPORT_FORMAT_VERSION {
        decrypt(&blob.payload, key)?
    } else {
        decrypt_with_aad(&blob.payload, key, EXPORT_AAD)?
    };
    parse_export_json(&json)
}

/// Verify the master password against a legacy (no associated data) verifier.
/// Prefer [`VaultConfig::verify_key`], which picks the right verifier format.
pub fn verify_password(verifier: &EncryptedPayload, key: &[u8]) -> bool {
    decrypt(verifier, key)
        .map(|p| p.as_str() == VERIFIER_PLAINTEXT)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key derived at the (cfg(test)) fast iteration count.
    fn fast_key(password: &str) -> Zeroizing<Vec<u8>> {
        derive_key_with(password, &generate_salt(), &KdfParams::current()).unwrap()
    }

    #[test]
    fn secret_entry_debug_redacts_value() {
        let entry = SecretEntry::new("super-secret-value-12345", "2024-01-01T00:00:00Z");
        let debug = format!("{:?}", entry);
        assert!(
            !debug.contains("super-secret-value-12345"),
            "SecretEntry Debug must not contain the secret value: {debug}"
        );
        assert!(debug.contains("[REDACTED]"));
        // Metadata should still be present.
        assert!(debug.contains("2024-01-01T00:00:00Z"));
    }

    #[test]
    fn secret_entry_debug_with_expiry() {
        let mut entry = SecretEntry::new("hidden", "2024-01-01T00:00:00Z");
        entry.expires_at = Some("2025-01-01T00:00:00Z".into());
        let debug = format!("{:?}", entry);
        assert!(!debug.contains("hidden"));
        assert!(debug.contains("2025-01-01T00:00:00Z"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = vec![7u8; 32];
        let payload = encrypt("hello vaultly", &key).unwrap();
        assert_eq!(decrypt(&payload, &key).unwrap().as_str(), "hello vaultly");
    }

    #[test]
    fn wrong_key_fails_auth() {
        let key = vec![1u8; 32];
        let other = vec![2u8; 32];
        let payload = encrypt("secret", &key).unwrap();
        assert!(decrypt(&payload, &other).is_err());
    }

    #[test]
    fn tampered_ciphertext_fails_auth() {
        let key = vec![3u8; 32];
        let mut payload = encrypt("secret-data", &key).unwrap();
        let bytes = hex::decode(&payload.ciphertext).unwrap();
        let mut new_ct = hex::encode([bytes[0] ^ 0xff]);
        new_ct.push_str(&hex::encode(&bytes[1..]));
        payload.ciphertext = new_ct;
        assert!(decrypt(&payload, &key).is_err());
    }

    #[test]
    fn iv_is_16_bytes_random() {
        let key = vec![0u8; 32];
        let a = encrypt("x", &key).unwrap();
        let b = encrypt("x", &key).unwrap();
        assert_eq!(a.iv.len(), 32); // 16 bytes hex
        assert_ne!(a.iv, b.iv);
    }

    #[test]
    fn malformed_payload_lengths_fail_without_panicking() {
        let key = vec![4u8; 32];
        let mut payload = encrypt("secret", &key).unwrap();
        payload.iv = "00".into();
        assert!(decrypt(&payload, &key).is_err());

        let mut payload = encrypt("secret", &key).unwrap();
        payload.auth_tag = "00".into();
        assert!(decrypt(&payload, &key).is_err());

        let short_key = [1u8; 8];
        assert!(encrypt("x", &short_key).is_err());
        assert!(decrypt(&encrypt("x", &key).unwrap(), &short_key).is_err());
    }

    #[test]
    fn verifier_roundtrip() {
        let key = fast_key("master-pass");
        let verifier = create_legacy_verifier(&key).unwrap();
        assert!(verify_password(&verifier, &key));
        let wrong = fast_key("wrong-pass");
        assert!(!verify_password(&verifier, &wrong));
        // The format-3 verifier is context-bound: the legacy check rejects it.
        let bound = create_verifier(&key).unwrap();
        assert!(!verify_password(&bound, &key));
    }

    #[test]
    fn derive_key_deterministic() {
        let salt = generate_salt();
        let kdf = KdfParams::current();
        let k1 = derive_key_with("pw", &salt, &kdf).unwrap();
        let k2 = derive_key_with("pw", &salt, &kdf).unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k1.len(), 32);
        let k3 = derive_key_with("pw2", &salt, &kdf).unwrap();
        assert_ne!(k1, k3);
    }

    #[test]
    fn vault_file_roundtrip() {
        let key = fast_key("pw");
        let mut map = serde_json::Map::new();
        map.insert("K1".into(), serde_json::Value::String("v1".into()));
        map.insert("K2".into(), serde_json::Value::String("v2".into()));
        let ctx = FileContext::vault("app");
        let file = encrypt_vault(&map, &key, &ctx, Some("Label"), 7).unwrap();
        assert_eq!(file.version, FORMAT_VERSION);
        assert_eq!(file.generation, Some(7));
        let back = decrypt_vault(&file, &key, &ctx, STORE_VERSION).unwrap();
        assert_eq!(back, map);
    }

    #[test]
    fn serialization_is_camel_case_compatible() {
        // TS emits {"version":1,"iv":..,"authTag":..,"data":..,"updatedAt":..}
        let key = fast_key("pw");
        let mut map = serde_json::Map::new();
        map.insert("A".into(), serde_json::Value::String("B".into()));
        let file = encrypt_vault(&map, &key, &FileContext::vault("a"), None, 1).unwrap();
        let json = serde_json::to_string(&file).unwrap();
        assert!(json.contains("\"authTag\""));
        assert!(json.contains("\"updatedAt\""));
        assert!(!json.contains("auth_tag"));
        assert!(!json.contains("updated_at"));
        // And it parses back
        let parsed: VaultFile = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, file);
    }

    #[test]
    fn encrypted_export_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "API_KEY".into(),
            SecretEntry::new("sk-live-abcdef123456", "2024-01-01T00:00:00Z"),
        );
        entries.insert(
            "TOKEN".into(),
            SecretEntry::new("ghp_xxx", "2024-02-02T00:00:00Z"),
        );

        let blob = encrypt_export(&entries, "master-pw").unwrap();
        assert_eq!(blob.version, EXPORT_FORMAT_VERSION);
        assert!(!blob.salt.is_empty());

        // Same password → decrypts.
        let decrypted = decrypt_export(&blob, "master-pw").unwrap();
        assert_eq!(decrypted, entries);

        // Wrong password → fails.
        assert!(decrypt_export(&blob, "wrong-pw").is_err());
    }

    #[test]
    fn encrypted_export_wrong_version_rejected() {
        let mut entries = BTreeMap::new();
        entries.insert("K".into(), SecretEntry::new("v", "2024-01-01T00:00:00Z"));
        let mut blob = encrypt_export(&entries, "pw").unwrap();
        blob.version = 99;
        assert!(decrypt_export(&blob, "pw").is_err());
    }

    // ── Known-answer vectors (11.7) ─────────────────────────────────────
    // Generated independently with Node's `crypto` (the original TypeScript
    // implementation's primitives): pbkdf2Sync(pw, salt, 600000, 32,
    // 'sha256') and aes-256-gcm with a 16-byte IV, setAAD for format 3.
    const KAT_PASSWORD: &str = "vaultly-known-answer-password";
    const KAT_SALT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const KAT_KEY: &str = "e38cca2f050d9b40ed08971f4387e47116eb917d6f83ef37d82662118ce5a1b5";

    fn kat_key() -> Vec<u8> {
        hex::decode(KAT_KEY).unwrap()
    }

    fn kat_payload(iv: &str, tag: &str, ct: &str) -> EncryptedPayload {
        EncryptedPayload {
            iv: iv.into(),
            auth_tag: tag.into(),
            ciphertext: ct.into(),
        }
    }

    fn kat_file(version: u32, payload: EncryptedPayload) -> VaultFile {
        VaultFile {
            version,
            iv: payload.iv,
            auth_tag: payload.auth_tag,
            data: payload.ciphertext,
            updated_at: "2024-01-01T00:00:00.000Z".into(),
            label: None,
            generation: None,
        }
    }

    /// Pins the production KDF: PRF, iteration count (600k) and output.
    /// Also the production-count test for 11.2.
    #[test]
    fn kat_pbkdf2_production_iterations() {
        assert_eq!(PBKDF2_ITERATIONS, 600_000);
        assert_eq!(KdfParams::legacy().iterations, 600_000);
        let key = derive_key_with(KAT_PASSWORD, KAT_SALT, &KdfParams::legacy()).unwrap();
        assert_eq!(hex::encode(&*key), KAT_KEY);
    }

    #[test]
    fn kat_legacy_and_v3_verifiers() {
        let key = kat_key();
        let legacy = kat_payload(
            "01010101010101010101010101010101",
            "65851f71041026137f73c52aa2afe419",
            "d16c052a750eeefcad8f",
        );
        assert!(verify_password(&legacy, &key));
        let bound = kat_payload(
            "02020202020202020202020202020202",
            "9fe2b090f967a643a94cd479d399cb72",
            "6805dd10ebff5857d59f",
        );
        let mut config = VaultConfig {
            version: V3_FORMAT_VERSION,
            salt: KAT_SALT.into(),
            verifier: bound.clone(),
            created_at: String::new(),
            backup: None,
            auto_lock_minutes: None,
            kdf: None,
            vault_set: None,
        };
        assert!(config.verify_key(&key));
        // A migrated store never accepts the legacy verifier, and a legacy
        // store never accepts the bound one.
        config.verifier = legacy.clone();
        assert!(!config.verify_key(&key));
        config.version = 2;
        assert!(config.verify_key(&key));
        // Format 4: the verifier is bound to the store version, so neither
        // the v3 verifier nor a downgraded `version` field verifies.
        let v4 = kat_payload(
            "07070707070707070707070707070707",
            "11023a79ec088eae6142d34cfc145375",
            "9baf39569f707412fcaa",
        );
        config.version = STORE_VERSION;
        config.verifier = v4.clone();
        assert!(config.verify_key(&key));
        config.verifier = bound;
        assert!(!config.verify_key(&key));
        config.verifier = v4;
        config.version = V3_FORMAT_VERSION;
        assert!(!config.verify_key(&key));
    }

    #[test]
    fn kat_legacy_v1_v2_and_v3_vault_files_decrypt() {
        let key = kat_key();
        let v2 = kat_file(2, kat_payload(
            "03030303030303030303030303030303",
            "c5b06420227e431107106e4cfedd5350",
            "b7be6ef709d5a62d25d8379a09e88995aea91b1bc2cb45c5e6753ab7785e4ae6f6113a2602295aee68dc2b97a1299b8a87f14030ca6db830d4f931c12db750f0e4b45a6bc6a47f42a6b09aa0d748eec33f94efc20144d3b824fb7801d85940da0785ab0393235de976c41e8f47c5a0ef21",
        ));
        let map = decrypt_vault(&v2, &key, &FileContext::vault("app"), 2).unwrap();
        let entry = SecretEntry::from_value("API_KEY", &map["API_KEY"]).unwrap();
        assert_eq!(entry.value, "kat-value-1");
        assert_eq!(entry.created_at, "2024-01-01T00:00:00.000Z");
        // A migrated store refuses the same legacy file.
        assert!(decrypt_vault(&v2, &key, &FileContext::vault("app"), 3).is_err());
        assert!(decrypt_vault(&v2, &key, &FileContext::vault("app"), STORE_VERSION).is_err());

        let v1 = kat_file(
            1,
            kat_payload(
                "04040404040404040404040404040404",
                "ef0f8e820e4df962ec944cf31901c042",
                "36ccf94af760367758a5bf0bae87f697b0c2eb4ca8fcc90326c5",
            ),
        );
        let map = decrypt_vault(&v1, &key, &FileContext::vault("x"), 2).unwrap();
        assert_eq!(map["TOKEN"], "kat-bare-value");

        let v3 = kat_file(3, kat_payload(
            "05050505050505050505050505050505",
            "fade2b38548e78c362f8dadc409848df",
            "b77e8ec06d38e242ffd9c5619b449ad93fdb9f0260d313f2020bead492e6c46e1ac0fbf7f1cff74513c9fe7bdc469eb4f4cd881a254b169eb9ff9aa54bd588254b7f9411f98552710b2a0954458fa614bcac1a2da728dc488a39ab87b5616d8313db4667be9b923672c9eb362cf2648f05",
        ));
        let map = decrypt_vault(&v3, &key, &FileContext::vault("app"), 3).unwrap();
        assert_eq!(
            SecretEntry::from_value("API_KEY", &map["API_KEY"])
                .unwrap()
                .value,
            "kat-value-3"
        );
        // Context binding: another name or file kind does not decrypt.
        assert!(decrypt_vault(&v3, &key, &FileContext::vault("other"), 2).is_err());
        let history = FileContext {
            kind: FileKind::History,
            name: "app",
        };
        assert!(decrypt_vault(&v3, &key, &history, 2).is_err());
        // A store migrated to format 4 refuses the format-3 file.
        assert!(decrypt_vault(&v3, &key, &FileContext::vault("app"), STORE_VERSION).is_err());
    }

    /// Format 4: the label, updatedAt and generation header fields are
    /// authenticated. Vector generated with Node's `crypto` (AAD =
    /// `JSON.stringify(["vaultly/v4","vault","app","Personal",updatedAt,gen])`).
    #[test]
    fn kat_v4_vault_file_authenticates_its_header() {
        let key = kat_key();
        let mut v4 = kat_file(4, kat_payload(
            "08080808080808080808080808080808",
            "aa57f5b2d64fab7916a220addbf53f84",
            "b3f94b32394af8c3e5c7f399ca0eef49b0fd81ea1bee32dac5116d243100d15625911ce3b53e12540f8358f65edbada8bdcb91875db4f649453c8777a3fa8220c040b7bce588df4aa44458729382a2fd23336670783fefdc0066771c15c9665f303252ad2e9040bdec408c3cad64c43284",
        ));
        v4.label = Some("Personal".into());
        v4.generation = Some(1_704_067_200_000);
        let ctx = FileContext::vault("app");
        let map = decrypt_vault(&v4, &key, &ctx, STORE_VERSION).unwrap();
        assert_eq!(
            SecretEntry::from_value("API_KEY", &map["API_KEY"])
                .unwrap()
                .value,
            "kat-value-4"
        );
        // Every plaintext header field is bound: editing any one fails.
        let mut tampered = v4.clone();
        tampered.label = Some("Work".into());
        assert!(decrypt_vault(&tampered, &key, &ctx, STORE_VERSION).is_err());
        tampered.label = None;
        assert!(decrypt_vault(&tampered, &key, &ctx, STORE_VERSION).is_err());
        let mut tampered = v4.clone();
        tampered.updated_at = "2030-01-01T00:00:00.000Z".into();
        assert!(decrypt_vault(&tampered, &key, &ctx, STORE_VERSION).is_err());
        let mut tampered = v4.clone();
        tampered.generation = Some(1_704_067_200_001);
        assert!(decrypt_vault(&tampered, &key, &ctx, STORE_VERSION).is_err());
        tampered.generation = None;
        assert!(decrypt_vault(&tampered, &key, &ctx, STORE_VERSION).is_err());
        let mut tampered = v4.clone();
        tampered.version = 3;
        assert!(decrypt_vault(&tampered, &key, &ctx, 3).is_err());
        // Context binding still holds.
        assert!(decrypt_vault(&v4, &key, &FileContext::vault("other"), STORE_VERSION).is_err());
    }

    #[test]
    fn file_version_acceptance_follows_the_store_version() {
        for (file, store, ok) in [
            (4, 4, true),
            (4, 3, true),
            (4, 2, true),
            (3, 4, false),
            (3, 3, true),
            (3, 2, true),
            (2, 4, false),
            (2, 3, false),
            (2, 2, true),
            (1, 2, true),
            (5, 4, false),
            (0, 2, false),
        ] {
            assert_eq!(
                file_version_accepted(file, store),
                ok,
                "file {file} store {store}"
            );
        }
    }

    #[test]
    fn kat_v2_export_decrypts_with_key_and_password_path_shape() {
        let blob = EncryptedExport {
            version: 2,
            salt: KAT_SALT.into(),
            kdf: Some(KdfParams::legacy()),
            payload: kat_payload(
                "06060606060606060606060606060606",
                "7ac8d7e50dfd5ad4b34b009e44745753",
                "740a257dd2dd5f806c4fc6eb091e7418c7a83667e83b8857c6a2a209f0da5ed0e6e4e93a9844fe9a53b2007d8b98bd3689386ae225ec316c301fe0bbe69877ce8cd8d05c5ede9117e174764707768003dd11c9b9312fe972f46c89fb7bbfb507f0a7d10031b90789fa93",
            ),
        };
        let entries = decrypt_export_with_key(&blob, &kat_key()).unwrap();
        assert_eq!(entries["K"].value, "kat-export");
        // The same ciphertext presented as a legacy v1 export (no AAD) fails.
        let mut legacy = blob.clone();
        legacy.version = 1;
        assert!(decrypt_export_with_key(&legacy, &kat_key()).is_err());
    }

    #[test]
    fn vault_ciphertext_never_imports_as_an_export() {
        let key = fast_key("pw");
        let mut map = serde_json::Map::new();
        map.insert(
            "K".into(),
            SecretEntry::new("v", "2024-01-01T00:00:00Z").to_value(),
        );
        let file = encrypt_vault(&map, &key, &FileContext::vault("app"), None, 1).unwrap();
        for version in [1, 2] {
            let forged = EncryptedExport {
                version,
                salt: generate_salt(),
                kdf: None,
                payload: EncryptedPayload {
                    iv: file.iv.clone(),
                    auth_tag: file.auth_tag.clone(),
                    ciphertext: file.data.clone(),
                },
            };
            assert!(decrypt_export_with_key(&forged, &key).is_err());
        }
    }

    #[test]
    fn export_with_store_key_round_trips_and_matches_store() {
        let salt = generate_salt();
        let kdf = KdfParams::current();
        let key = derive_key_with("pw", &salt, &kdf).unwrap();
        let mut entries = BTreeMap::new();
        let mut entry = SecretEntry::new("v", "2024-01-01T00:00:00Z");
        entry.expires_at = Some("2030-01-01T00:00:00.000Z".into());
        entries.insert("K".to_string(), entry);
        let blob = encrypt_export_with_key(&entries, &key, &salt, &kdf).unwrap();
        assert_eq!(blob.version, EXPORT_FORMAT_VERSION);
        assert_eq!(decrypt_export_with_key(&blob, &key).unwrap(), entries);
        assert_eq!(decrypt_export(&blob, "pw").unwrap(), entries);
        assert!(decrypt_export(&blob, "wrong").is_err());
        let config = VaultConfig {
            version: STORE_VERSION,
            salt: salt.clone(),
            verifier: create_verifier(&key).unwrap(),
            created_at: String::new(),
            backup: None,
            auto_lock_minutes: None,
            kdf: Some(kdf),
            vault_set: None,
        };
        assert!(blob.matches_store(&config));
        let other = VaultConfig {
            salt: generate_salt(),
            ..config
        };
        assert!(!blob.matches_store(&other));
    }

    #[test]
    fn kdf_descriptor_validation_and_newer_store_refusal() {
        assert!(KdfParams::current().validate().is_ok());
        assert!(KdfParams::legacy().validate().is_ok());
        let argon = KdfParams {
            algorithm: "argon2id".into(),
            iterations: 3,
        };
        let msg = argon.validate().unwrap_err().to_string();
        assert!(msg.contains("Upgrade Vaultly"), "{msg}");
        let weak = KdfParams {
            algorithm: KDF_PBKDF2_SHA256.into(),
            iterations: MIN_KDF_ITERATIONS - 1,
        };
        assert!(weak.validate().is_err());
        let huge = KdfParams {
            algorithm: KDF_PBKDF2_SHA256.into(),
            iterations: MAX_KDF_ITERATIONS + 1,
        };
        assert!(huge.validate().is_err());
        let config = VaultConfig {
            version: STORE_VERSION + 1,
            salt: generate_salt(),
            verifier: EncryptedPayload {
                iv: String::new(),
                auth_tag: String::new(),
                ciphertext: String::new(),
            },
            created_at: String::new(),
            backup: None,
            auto_lock_minutes: None,
            kdf: None,
            vault_set: None,
        };
        let msg = config.derive_key("pw").unwrap_err().to_string();
        assert!(msg.contains("Upgrade Vaultly"), "{msg}");
        // Configs without a descriptor keep parsing (format compatibility).
        let json = serde_json::json!({
            "version": 2,
            "salt": KAT_SALT,
            "verifier": {"iv": "00", "authTag": "00", "ciphertext": "00"},
            "createdAt": "2024-01-01T00:00:00Z"
        });
        let parsed: VaultConfig = serde_json::from_value(json).unwrap();
        assert_eq!(parsed.kdf_params(), KdfParams::legacy());
        assert!(!serde_json::to_string(&parsed).unwrap().contains("kdf"));
    }

    /// error.rs promises that no error embeds a raw secret value (3.10).
    #[test]
    fn decrypt_path_errors_never_embed_values() {
        let secret = "sk-live-NEVER-IN-ERRORS-1234567890";
        for bad in [
            serde_json::json!(12345678901234567u64),
            serde_json::json!(true),
            serde_json::json!([secret]),
            serde_json::json!({"value": 5, "createdAt": secret, "updatedAt": secret}),
            serde_json::json!({"value": secret, "createdAt": 7, "updatedAt": ""}),
        ] {
            let err = SecretEntry::from_value("K", &bad).unwrap_err().to_string();
            assert!(!err.contains(secret), "{err}");
            assert!(!err.contains("12345678901234567"), "{err}");
            assert!(err.contains("'K'"), "{err}");
        }
        // An export whose inner JSON is a bare string map (wrong shape).
        let key = fast_key("pw");
        let json = serde_json::json!({ "K": secret }).to_string();
        let blob = EncryptedExport {
            version: EXPORT_FORMAT_VERSION,
            salt: generate_salt(),
            kdf: None,
            payload: encrypt_with_aad(&json, &key, EXPORT_AAD).unwrap(),
        };
        let err = decrypt_export_with_key(&blob, &key)
            .unwrap_err()
            .to_string();
        assert!(!err.contains(secret), "{err}");
    }

    #[test]
    fn expiry_fails_closed_and_normalizes() {
        let now = chrono::Utc::now();
        let mut entry = SecretEntry::new("v", "");
        for bad in ["never", "2030-13-01", "tomorrow", ""] {
            entry.expires_at = Some(bad.into());
            assert!(entry.is_expired(&now), "{bad} must count as expired");
            assert!(entry.expiry_invalid());
            let meta = SecretMeta::from_entry("K", &entry, &now);
            assert!(meta.expired && meta.expiry_invalid);
        }
        entry.expires_at = Some("2999-01-01T00:00:00Z".into());
        assert!(!entry.is_expired(&now));
        assert!(!entry.expiry_invalid());
        assert_eq!(
            normalize_expiry("2030-01-01T05:30:00+05:30").unwrap(),
            "2030-01-01T00:00:00.000Z"
        );
        assert!(normalize_expiry("never").is_err());
        assert!(normalize_expiry("2030-02-30T00:00:00Z").is_err());
        // Valid metadata serializes without the flag.
        let meta = SecretMeta::from_entry("K", &entry, &now);
        assert!(!serde_json::to_string(&meta)
            .unwrap()
            .contains("expiryInvalid"));
    }

    proptest::proptest! {
        /// Arbitrary strings (incl. multi-byte unicode) must round-trip through
        /// AES-256-GCM untouched.
        #[test]
        fn proptest_encrypt_decrypt_roundtrip(s in "\\PC*") {
            let key = vec![42u8; 32];
            let payload = encrypt(&s, &key).unwrap();
            assert_eq!(decrypt(&payload, &key).unwrap().as_str(), s.as_str());
        }

        /// Ciphertext is length-preserving and never equal to the plaintext
        /// bytes for longer inputs (a no-op/echo implementation fails
        /// deterministically there). Single-byte inputs are excluded from the
        /// inequality: randomized encryption maps any given byte to itself
        /// with probability 1/256, so asserting inequality there is flaky.
        #[test]
        fn proptest_ciphertext_differs_from_plaintext(s in "[a-z0-9_]{1,96}") {
            let key = vec![9u8; 32];
            let payload = encrypt(&s, &key).unwrap();
            let ct = hex::decode(&payload.ciphertext).unwrap();
            assert_eq!(ct.len(), s.len(), "ciphertext length changed");
            if s.len() >= 16 {
                assert_ne!(ct, s.as_bytes(), "ciphertext echoes plaintext");
            }
        }

        /// SecretEntry (value + metadata) must round-trip through JSON with the
        /// value intact and the Debug/redactor never interfering.
        #[test]
        fn proptest_secret_entry_roundtrip(
            value in "[a-zA-Z0-9._~+/-]{1,120}",
            created in "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z",
            updated in "\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z",
        ) {
            let entry = SecretEntry {
                value: value.clone(),
                created_at: created.clone(),
                updated_at: updated.clone(),
                expires_at: None,
            };
            let json = serde_json::to_value(&entry).unwrap();
            let parsed: SecretEntry = serde_json::from_value(json).unwrap();
            assert_eq!(parsed.value, value);
            // Debug must never surface the value regardless of content.
            // Timestamps are non-secret metadata and ARE emitted, so a
            // substring check false-positives whenever a short value (e.g.
            // "Z", "0", "at") appears in them or in the field scaffolding.
            // Instead assert the exact redacted shape: the value may only
            // ever appear as the fixed "[REDACTED]" placeholder.
            let debug = format!("{:?}", parsed);
            assert_eq!(
                debug,
                format!(
                    "SecretEntry {{ value: \"[REDACTED]\", created_at: {:?}, updated_at: {:?}, expires_at: None }}",
                    created, updated
                ),
                "Debug output diverged from the redacted shape"
            );
        }
    }
}
