//! Vault storage — encrypted vault files on disk (~/.vaultly/).
//! Mirrors the TypeScript vault.ts exactly (paths, formats, permissions).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::crypto::{
    create_verifier, decrypt_vault, encrypt_vault, file_version_accepted, generate_salt,
    normalize_expiry, now_iso, FileContext, FileKind, KdfParams, SealEntry, SecretEntry,
    SecretMeta, VaultConfig, VaultFile, VaultSetSeal, AUTH_TAG_LENGTH, IV_LENGTH, STORE_VERSION,
};
use crate::deploy::DeploymentTarget;
use crate::error::{Result, VaultError};
use zeroize::Zeroizing;

/// A soft-deleted secret kept in the trash for recovery.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashEntry {
    pub key: String,
    pub entry: crate::crypto::SecretEntry,
    pub deleted_at: String,
}

/// How a rotation treats the credential's expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationExpiry {
    /// Keep the credential's lifetime: a secret that had an expiry gets a new
    /// one the same distance from now as its old expiry was from its last
    /// write. A secret without an expiry stays without one.
    CarryForward,
    /// Use this RFC 3339 expiry.
    At(String),
    /// Explicitly drop any expiry.
    Clear,
}

/// The expiry a carried-forward rotation gives `entry`, or why none can be
/// derived (an expiry that was not after the secret's last write).
fn carried_expiry(
    entry: &crate::crypto::SecretEntry,
    now: chrono::DateTime<chrono::Utc>,
) -> std::result::Result<Option<String>, String> {
    let Some(expires_at) = entry.expires_at.as_deref() else {
        return Ok(None);
    };
    let parse = |raw: &str| {
        chrono::DateTime::parse_from_rfc3339(raw)
            .map(|t| t.with_timezone(&chrono::Utc))
            .ok()
    };
    let (Some(expiry), Some(written)) = (parse(expires_at), parse(&entry.updated_at)) else {
        return Err("its current expiry or last-write time is not a valid timestamp".into());
    };
    let lifetime = expiry - written;
    if lifetime <= chrono::TimeDelta::zero() {
        return Err(
            "its current expiry is not after its last write, so no lifetime can be carried forward"
                .into(),
        );
    }
    now.checked_add_signed(lifetime)
        .map(|t| Some(t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
        .ok_or_else(|| "the carried-forward expiry is out of range".into())
}

pub struct VaultStore {
    dir: PathBuf,
}

// The `.write.lock` file is permanent: it is opened (never unlinked), and the
// mutual exclusion is a kernel `flock(LOCK_EX)` on its open file description.
// A crash or `SIGKILL` therefore releases the lock automatically, and no
// process can delete a lock another process still holds. An mtime-based
// "stale lock" protocol is deliberately not used: killing a live holder and
// reusing its lock file can never be distinguished from an actually stale one.
/// The lock itself: held for as long as a process uses the store.
const STORE_LOCK: &str = ".write.lock";
/// Held by the process that gets the store next, until it has it.
const QUEUE_LOCK: &str = ".queue.lock";

thread_local! {
    /// Set while this thread holds the exclusive store lock, so read helpers
    /// called from inside a write transaction do not re-lock themselves.
    static IN_WRITE_LOCK: Cell<bool> = const { Cell::new(false) };
    /// Nesting depth of shared read locks held by this thread, so an
    /// integrity alert is audited once, after the outermost one is released.
    static READ_DEPTH: Cell<usize> = const { Cell::new(0) };
}

struct ReadDepthGuard;
impl Drop for ReadDepthGuard {
    fn drop(&mut self) {
        READ_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

struct WriteFlagGuard;
impl Drop for WriteFlagGuard {
    fn drop(&mut self) {
        IN_WRITE_LOCK.with(|flag| flag.set(false));
    }
}

struct WriteLock {
    _file: fs::File,
}

impl Drop for WriteLock {
    fn drop(&mut self) {
        // SAFETY: `_file` is open until this drop ends, so its descriptor is valid.
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Shared lock for read paths. A rekey holds the exclusive lock for the whole
/// generation swap, so readers cannot observe a half-committed vault set.
struct ReadLock {
    _file: fs::File,
}

impl Drop for ReadLock {
    fn drop(&mut self) {
        // SAFETY: `_file` is open until this drop ends, so its descriptor is valid.
        unsafe {
            libc::flock(self._file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Maximum audit log size before rotation (1 MiB)
pub const AUDIT_MAX_BYTES: u64 = 1024 * 1024;

/// Number of rotated audit generations kept (`audit.log.1` … `audit.log.N`).
/// Each new generation chains to the last line of the previous one.
pub const AUDIT_GENERATIONS: usize = 5;

/// Maximum trashed entries kept per vault; the oldest are dropped first.
pub const MAX_TRASH_ENTRIES: usize = 500;

/// Maximum history versions kept per secret.
pub const MAX_HISTORY_PER_KEY: usize = 100;

/// Maximum history versions kept per vault across all keys.
pub const MAX_HISTORY_ENTRIES: usize = 2000;

/// Maximum secret value length in bytes (256 KiB).
pub const MAX_SECRET_VALUE_LENGTH: usize = 256 * 1024;

/// Largest accepted `VAULTLY_AUTO_LOCK_MINUTES` (30 days). 0 disables idle
/// auto-lock; anything above the bound is rejected at init.
pub const MAX_AUTO_LOCK_MINUTES: u64 = 30 * 24 * 60;

/// Parse `VAULTLY_AUTO_LOCK_MINUTES` for init: unset/empty/0 disables idle
/// auto-lock, 1..=MAX enables it, anything else is an error.
fn auto_lock_minutes_from_env() -> Result<Option<u64>> {
    let raw = match std::env::var("VAULTLY_AUTO_LOCK_MINUTES") {
        Ok(raw) if !raw.trim().is_empty() => raw,
        _ => return Ok(None),
    };
    match raw.trim().parse::<u64>() {
        Ok(0) => Ok(None),
        Ok(m) if m <= MAX_AUTO_LOCK_MINUTES => Ok(Some(m)),
        _ => Err(VaultError::Policy(format!(
            "VAULTLY_AUTO_LOCK_MINUTES must be a whole number of minutes from 0 (disabled) to {MAX_AUTO_LOCK_MINUTES}"
        ))),
    }
}

/// Snapshot copy of the owner policy seal, or the marker that none existed.
const POLICY_MAC_SNAPSHOT: &str = "agent-policy.json.mac";
const POLICY_MAC_SNAPSHOT_ABSENT: &str = "agent-policy.json.mac.absent";
/// The executable pin file carries its own MAC keyed from the master key, so
/// key-changing rewrites snapshot it whole (or record that there was none).
const PINS_SNAPSHOT: &str = "executable-pins.json";
const PINS_SNAPSHOT_ABSENT: &str = "executable-pins.json.absent";
const REKEY_SNAPSHOT_PREFIX: &str = ".rekey-backup-";
const RESTORE_SNAPSHOT_PREFIX: &str = ".restore-backup-";
const RESTORE_MANIFEST_HEADER: &str = "vaultly-restore-manifest v2";
const STATE_IN_PROGRESS: &str = "in_progress";
const STATE_COMMITTED: &str = "committed";
const STATE_ROLLED_BACK: &str = "rolled_back";
const AUDIT_ANCHOR_FILE: &str = "audit.anchor";
const AUDIT_ANCHOR_KEY_LABEL: &[u8] = b"vaultly-audit-anchor-key-v1";
const VAULT_SET_KEY_LABEL: &[u8] = b"vaultly/v4/vault-set-seal-key";
/// Restore snapshot copy of config.json (its vault-set seal).
const RESTORE_CONFIG_SNAPSHOT: &str = "config.json";

/// Resolve the store directory: `VAULTLY_DIR` (read with `var_os`) or
/// `~/.vaultly`. Empty, relative and non-UTF-8 values are rejected instead
/// of silently selecting the default store or the current directory. The
/// store, the CLI platform config and MCP export paths all use this helper,
/// so every component agrees on which store is in use.
pub fn resolve_store_dir() -> Result<PathBuf> {
    store_dir_from(std::env::var_os("VAULTLY_DIR"))
}

fn store_dir_from(value: Option<std::ffi::OsString>) -> Result<PathBuf> {
    match value {
        None => Ok(dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".vaultly")),
        Some(raw) => {
            let Some(text) = raw.to_str() else {
                return Err(VaultError::InvalidStoreDir(
                    "the value is not valid UTF-8".into(),
                ));
            };
            if text.is_empty() {
                return Err(VaultError::InvalidStoreDir(
                    "the value is empty; unset it or give an absolute path".into(),
                ));
            }
            let path = PathBuf::from(text);
            if !path.is_absolute() {
                return Err(VaultError::InvalidStoreDir(format!(
                    "'{text}' is not an absolute path"
                )));
            }
            Ok(path)
        }
    }
}

/// [`resolve_store_dir`] for front ends: an invalid `VAULTLY_DIR` is a fatal
/// configuration error (exit status 2), never a silent fallback.
pub fn store_dir() -> PathBuf {
    match resolve_store_dir() {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("✗ {e}");
            std::process::exit(2);
        }
    }
}

fn default_dir() -> PathBuf {
    store_dir()
}

/// How long to wait for other processes to finish with the store.
const LOCK_WAIT: Duration = Duration::from_secs(10);

fn flock(file: &fs::File, mode: libc::c_int) -> std::io::Result<()> {
    loop {
        // SAFETY: a plain system call on a descriptor that `file` keeps open.
        // SAFETY: the file is open, so its descriptor is valid.
        if unsafe { libc::flock(file.as_raw_fd(), mode) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Lock `file` in `mode`, after lining up in `queue` if there is one.
fn lock_in_turn(
    queue: Option<&fs::File>,
    file: &fs::File,
    mode: libc::c_int,
) -> std::io::Result<()> {
    if let Some(queue) = queue {
        flock(queue, libc::LOCK_EX | (mode & libc::LOCK_NB))?;
    }
    flock(file, mode)?;
    queue.map_or(Ok(()), |queue| flock(queue, libc::LOCK_UN))
}

/// Lock `file` in `mode`, waiting while other processes hold it.
///
/// A process that writes in a loop leaves the lock free only for microseconds.
/// Trying again and again misses that, so a thread waits in the kernel. But
/// the kernel only wakes it, and until it runs, the other process may have
/// taken the lock again. With the `queue` it cannot: whoever is next holds the
/// queue until it has the lock, and everybody else lines up behind. If the
/// lock comes too late, dropping the files gives both back.
fn wait_for_lock(
    queue: Option<fs::File>,
    file: fs::File,
    mode: libc::c_int,
) -> std::io::Result<fs::File> {
    match lock_in_turn(queue.as_ref(), &file, mode | libc::LOCK_NB) {
        Ok(()) => return Ok(file),
        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => return Err(e),
        Err(_) => {}
    }
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::Builder::new().spawn(move || {
        let locked = lock_in_turn(queue.as_ref(), &file, mode).map(|()| file);
        let _ = send.send(locked);
    })?;
    receive.recv_timeout(LOCK_WAIT).unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "another process is using it",
        ))
    })
}

/// Map a lock acquisition failure: a timeout is "store busy", never an
/// empty result.
fn lock_error(e: std::io::Error) -> VaultError {
    if e.kind() == std::io::ErrorKind::WouldBlock {
        VaultError::StoreBusy(e.to_string())
    } else {
        VaultError::Io(e)
    }
}

/// Create `dir` (and missing parents) with mode 0700.
fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// fsync a directory so renames and unlinks inside it are durable. Some
/// filesystems reject directory fsync (`EINVAL`/`ENOTSUP`/`ENOSYS`); that is
/// reported once as a warning instead of failing a write that already landed.
/// Real I/O errors are propagated.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    use std::sync::atomic::AtomicBool;
    static WARNED: AtomicBool = AtomicBool::new(false);
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    match fs::File::open(dir).and_then(|f| f.sync_all()) {
        Ok(()) => Ok(()),
        Err(e)
            if e.raw_os_error().is_some_and(|code| {
                [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS].contains(&code)
            }) =>
        {
            if !WARNED.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "⚠ Vaultly: this filesystem does not support directory fsync ({e}); writes are not crash-durable"
                );
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Parent directory of `path`, with `"."` for a bare file name.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Remove a file and make the removal durable.
fn remove_file_durable(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)?;
    sync_dir(parent_dir(path))
}

/// Remove a directory tree and make the removal durable.
fn remove_dir_durable(path: &Path) -> std::io::Result<()> {
    fs::remove_dir_all(path)?;
    sync_dir(parent_dir(path))
}

/// Opaque identity of a config's KDF material (salt + verifier). Snapshots
/// record it so recovery never replays ciphertext from another generation
/// (for example a restore snapshot taken before `vaultly passwd`).
fn config_generation(config: &VaultConfig) -> String {
    let verifier = serde_json::to_string(&config.verifier).unwrap_or_default();
    sha256_hex(format!("{}\n{}", config.salt, verifier).as_bytes())
}

/// Key used to MAC the audit head anchor, derived from the master key.
fn audit_anchor_key(master_key: &[u8]) -> Vec<u8> {
    hmac_sha256(master_key, AUDIT_ANCHOR_KEY_LABEL)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
        .expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn audit_anchor_mac(master_key: &[u8], head: &str) -> String {
    let key = Zeroizing::new(audit_anchor_key(master_key));
    hex::encode(hmac_sha256(&key, format!("head:{head}").as_bytes()))
}

// ─── Vault-set seal (rollback detection) ─────────────────────────────────
//
// Every format-4 file carries an authenticated `generation`. config.json
// records the newest generation of every vault, history and trash file (and
// a tombstone for each removed one), MACed with a key derived from the
// master key. A file older than its record, or a removed file that
// reappears, is reported as tampering. Generations are hybrid clocks
// (`max(previous + 1, now in ms)`), so a copy taken before any later
// re-seal (restore, `integrity --accept`) is older than every file written
// after it. Files are written before their record, so a crash in between
// leaves a file *newer* than its record, which is accepted.
//
// Limitation: replacing the whole store (config.json included) with an older
// copy cannot be detected without state kept outside the store.

/// Seal key of one file: `<kind>/<sanitized vault name>`.
fn seal_entry_key(kind: FileKind, name: &str) -> String {
    format!("{}/{}", kind.as_str(), name)
}

/// The MACed body: the entries plus the idle auto-lock setting.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct SealBody<'a> {
    auto_lock_minutes: Option<u64>,
    entries: &'a BTreeMap<String, SealEntry>,
}

fn vault_set_mac(
    master_key: &[u8],
    entries: &BTreeMap<String, SealEntry>,
    auto_lock_minutes: Option<u64>,
) -> String {
    let key = Zeroizing::new(hmac_sha256(master_key, VAULT_SET_KEY_LABEL));
    let body = serde_json::to_vec(&SealBody {
        auto_lock_minutes,
        entries,
    })
    .expect("seal body always serializes");
    hex::encode(hmac_sha256(&key, &body))
}

fn make_seal(
    master_key: &[u8],
    entries: BTreeMap<String, SealEntry>,
    auto_lock_minutes: Option<u64>,
) -> VaultSetSeal {
    VaultSetSeal {
        mac: vault_set_mac(master_key, &entries, auto_lock_minutes),
        entries,
    }
}

/// The verified seal entries of a migrated store, or `None` for a store not
/// yet migrated to the current format (it has no seal).
fn verified_seal_entries(
    config: &VaultConfig,
    master_key: &[u8],
) -> Result<Option<BTreeMap<String, SealEntry>>> {
    if config.version < STORE_VERSION {
        return Ok(None);
    }
    let Some(seal) = &config.vault_set else {
        return Err(VaultError::Tampered(
            "config.json has no vault-set seal".into(),
        ));
    };
    let expected = vault_set_mac(master_key, &seal.entries, config.auto_lock_minutes);
    if !constant_time_eq(expected.as_bytes(), seal.mac.as_bytes()) {
        return Err(VaultError::Tampered(
            "the vault-set seal in config.json does not verify (config.json was edited or replaced)"
                .into(),
        ));
    }
    Ok(Some(seal.entries.clone()))
}

/// Compare an authenticated file generation with its seal record.
fn check_generation(
    entries: &BTreeMap<String, SealEntry>,
    kind: FileKind,
    name: &str,
    file: &VaultFile,
) -> Result<()> {
    let generation = file.generation.unwrap_or(0);
    let Some(entry) = entries.get(&seal_entry_key(kind, name)) else {
        // Never recorded: a new file whose record a crash prevented.
        return Ok(());
    };
    if entry.deleted && generation <= entry.generation {
        return Err(VaultError::Tampered(format!(
            "{} file '{name}' was removed (generation {}) but an older copy (generation {generation}) reappeared",
            kind.as_str(),
            entry.generation
        )));
    }
    if !entry.deleted && generation < entry.generation {
        return Err(VaultError::Tampered(format!(
            "{} file '{name}' is generation {generation}, but the store recorded generation {}: it was replaced by an older copy",
            kind.as_str(),
            entry.generation
        )));
    }
    Ok(())
}

/// Generation in a file's header without decrypting it (0 when absent or
/// unreadable). Only used to pick a higher next generation.
fn ondisk_generation(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<VaultFile>(&raw).ok())
        .and_then(|file| file.generation)
        .unwrap_or(0)
}

fn now_millis() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// Next generation after `previous`: strictly greater, and at least the
/// current time in milliseconds.
fn next_generation_after(previous: u64) -> u64 {
    previous.saturating_add(1).max(now_millis())
}

/// An integrity violation whose `INTEGRITY_ALERT` record could not be
/// written: still a refusal, reported as an audit failure so the operator
/// sees both problems.
fn unaudited_alert(detail: &str, audit_error: VaultError) -> VaultError {
    VaultError::Audit(format!(
        "integrity violation ({detail}) could not be audited: {audit_error}"
    ))
}

/// What a [`VaultStore::rewrite_store`] transaction is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RewriteMode {
    /// `vaultly passwd`: new master password.
    Rekey,
    /// One-time migration of an older store to the current format.
    Migrate,
    /// Owner acceptance after an integrity alert: the current files become
    /// authoritative (no generation check while decoding).
    Reseal,
}

/// A leftover snapshot that recovery could not settle. `blocking` ones stop a
/// new restore or rekey from starting.
#[derive(Debug, Clone)]
struct RecoveryIssue {
    blocking: bool,
    message: String,
}

/// One entry of a restore manifest: the vault file names present before the
/// restore (`saved`, copied into the snapshot), the history/trash sidecars a
/// replace restore removes (`saved_sidecars`, copied too) and the names the
/// restore writes (`targets`). Recovery deletes only targets that were not
/// saved.
#[derive(Debug, Clone, PartialEq, Default)]
struct RestoreManifest {
    saved: Vec<String>,
    saved_sidecars: Vec<(FileKind, String)>,
    targets: Vec<String>,
}

/// Options of [`VaultStore::restore_backup`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RestoreOptions<'a> {
    /// The restored set replaces the live set: live vaults that are not in
    /// the backup are removed (with their history and trash).
    pub replace: bool,
    /// Master password of the store the backup came from, to re-encrypt a
    /// backup whose key differs from the live store's.
    pub backup_password: Option<&'a str>,
}

/// Result of a restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub restored: usize,
    /// Vaults removed by a replace restore.
    pub removed: Vec<String>,
    /// Whether the blobs were re-encrypted from the backup's key.
    pub reencrypted: bool,
    /// The restore made a new store, with the agent policy of `vaultly init`.
    pub policy_written: bool,
}

/// What a restore would do (see [`VaultStore::restore_preview`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePreview {
    pub initialized: bool,
    /// The backup's salt/verifier equal the live store's (or it has none).
    pub key_matches: bool,
    /// Live vaults a replace restore would remove.
    pub replace_removes: Vec<String>,
}

/// One decrypted vault of a restore payload.
struct RestoredVault {
    name: String,
    map: serde_json::Map<String, serde_json::Value>,
    label: Option<String>,
}

impl RestoreManifest {
    fn entry_count(&self) -> usize {
        self.saved.len() + self.saved_sidecars.len() + self.targets.len()
    }

    fn body(&self) -> String {
        let mut body = format!("{RESTORE_MANIFEST_HEADER}\n");
        for name in &self.saved {
            body.push_str(&format!("saved {name}\n"));
        }
        for (kind, name) in &self.saved_sidecars {
            body.push_str(&format!("saved-{} {name}\n", kind.as_str()));
        }
        for name in &self.targets {
            body.push_str(&format!("target {name}\n"));
        }
        body
    }

    /// Manifest text with a trailer holding the entry count and a hash of
    /// everything above it. A truncated or empty manifest never validates.
    fn render(&self) -> String {
        let body = self.body();
        format!(
            "{body}end {} {}\n",
            self.entry_count(),
            sha256_hex(body.as_bytes())
        )
    }

    fn parse(raw: &str) -> std::result::Result<Self, String> {
        let Some(trailer_start) = raw.trim_end_matches('\n').rfind('\n') else {
            return Err("manifest has no trailer".into());
        };
        let body = &raw[..trailer_start + 1];
        let trailer = raw[trailer_start + 1..].trim_end_matches('\n');
        let mut parts = trailer.split(' ');
        let (Some("end"), Some(count), Some(hash), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("manifest trailer is missing or malformed".into());
        };
        if sha256_hex(body.as_bytes()) != hash {
            return Err("manifest hash does not match its contents".into());
        }
        let mut lines = body.lines();
        if lines.next() != Some(RESTORE_MANIFEST_HEADER) {
            return Err("manifest header is missing".into());
        }
        let mut manifest = RestoreManifest::default();
        for line in lines {
            let (kind, name) = line
                .split_once(' ')
                .ok_or_else(|| format!("malformed manifest line '{line}'"))?;
            if !valid_vault_file_name(name) {
                return Err(format!("invalid vault file name '{name}' in manifest"));
            }
            match kind {
                "saved" => manifest.saved.push(name.to_string()),
                "saved-history" => manifest
                    .saved_sidecars
                    .push((FileKind::History, name.to_string())),
                "saved-trash" => manifest
                    .saved_sidecars
                    .push((FileKind::Trash, name.to_string())),
                "target" => manifest.targets.push(name.to_string()),
                _ => return Err(format!("unknown manifest entry '{kind}'")),
            }
        }
        if count.parse::<usize>().ok() != Some(manifest.entry_count()) {
            return Err("manifest entry count does not match".into());
        }
        Ok(manifest)
    }
}

/// A vault file name as the store writes it: one path component made of the
/// sanitized vault name plus `.vault`.
fn valid_vault_file_name(name: &str) -> bool {
    match name.strip_suffix(".vault") {
        Some(stem) => VaultStore::sanitize_name(stem).ok().as_deref() == Some(stem),
        None => false,
    }
}

impl VaultStore {
    pub fn new() -> Self {
        Self { dir: default_dir() }
    }

    /// Explicit directory (tests, custom setups). Bypasses VAULTLY_DIR.
    pub fn with_dir(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &PathBuf {
        &self.dir
    }

    #[cfg(test)]
    fn lock_path(&self) -> PathBuf {
        self.dir.join(STORE_LOCK)
    }

    /// Acquire the inter-process write lock. The lock file itself is
    /// persistent and is never unlinked — unlinking a lock file is the classic
    /// race where process B deletes the path process A is still guarding. The
    /// kernel owns lock lifetime via the open file description, so a crashed
    /// holder releases it. Waits in turn with the other processes, for up to
    /// `LOCK_WAIT`.
    fn acquire_lock(&self) -> std::io::Result<WriteLock> {
        let queue = self.open_lock_file(QUEUE_LOCK)?;
        let store = self.open_lock_file(STORE_LOCK)?;
        let file = wait_for_lock(Some(queue), store, libc::LOCK_EX)?;
        Ok(WriteLock { _file: file })
    }

    /// Run a complete read-modify-write transaction while holding the store
    /// lock. The guard is dropped only after `f` returns, so the kernel lock is
    /// held for the entire critical section, including audit writes.
    fn with_write_lock<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let _guard = self.acquire_lock().map_err(lock_error)?;
        IN_WRITE_LOCK.with(|flag| flag.set(true));
        let _flag_guard = WriteFlagGuard;
        let result = f();
        if let Err(VaultError::Tampered(detail)) = &result {
            // Every detected integrity violation leaves an audit record; if
            // it cannot, the caller gets an audit failure, never silence.
            if let Err(e) = self.audit_unlocked("INTEGRITY_ALERT", detail) {
                return Err(unaudited_alert(detail, e));
            }
        }
        result
    }

    /// Run `f` under the exclusive store lock, for front-end transactions
    /// over the whole store directory (the `vaultly init` reset). `f` must
    /// re-check any state it decided on before taking the lock, and must not
    /// remove the lock files.
    pub fn with_exclusive_lock<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        self.with_write_lock(f)
    }

    /// Open (or create) a persistent lock file without following a
    /// symlink, and repair a looser mode on an existing file.
    fn open_lock_file(&self, name: &str) -> std::io::Result<fs::File> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.dir.join(name);
        create_private_dir_all(parent_dir(&path))?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }

    /// Acquire a shared lock for read-only vault access. This blocks while a
    /// rekey or other write transaction is in progress. A read inside another
    /// one does not line up: it would wait for a writer that waits for the
    /// outer read.
    fn acquire_read_lock(&self, nested: bool) -> std::io::Result<ReadLock> {
        let queue = match nested {
            true => None,
            false => Some(self.open_lock_file(QUEUE_LOCK)?),
        };
        let file = wait_for_lock(queue, self.open_lock_file(STORE_LOCK)?, libc::LOCK_SH)?;
        Ok(ReadLock { _file: file })
    }

    fn with_read_lock<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        if IN_WRITE_LOCK.with(|flag| flag.get()) {
            return f();
        }
        let outermost = READ_DEPTH.with(|depth| {
            depth.set(depth.get() + 1);
            depth.get() == 1
        });
        let result = {
            let _depth = ReadDepthGuard;
            let _guard = self.acquire_read_lock(!outermost).map_err(lock_error)?;
            f()
        };
        // Audited after the shared lock is released (the audit append takes
        // the exclusive lock).
        if outermost {
            if let Err(VaultError::Tampered(detail)) = &result {
                if let Err(e) = self.try_audit("INTEGRITY_ALERT", detail) {
                    return Err(unaudited_alert(detail, e));
                }
            }
        }
        result
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("config.json")
    }

    fn vaults_dir(&self) -> PathBuf {
        self.dir.join("vaults")
    }

    fn audit_path(&self) -> PathBuf {
        self.dir.join("audit.log")
    }

    fn deployment_targets_path(&self) -> PathBuf {
        self.dir.join("deployment-targets.json")
    }

    /// Load non-secret deployment routing metadata.
    pub fn load_deployment_targets(&self) -> Result<Vec<DeploymentTarget>> {
        let path = self.deployment_targets_path();
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(path)?;
        let targets: Vec<DeploymentTarget> = serde_json::from_str(&raw)
            .map_err(|e| VaultError::ConfigCorrupt(format!("deployment targets: {e}")))?;
        for target in &targets {
            target.validate().map_err(VaultError::ConfigCorrupt)?;
        }
        Ok(targets)
    }

    /// Atomically save non-secret deployment routing metadata with 0600 mode.
    pub fn save_deployment_targets(&self, targets: &[DeploymentTarget]) -> Result<()> {
        let json = Self::render_deployment_targets(targets)?;
        self.ensure_dirs()?;
        self.with_write_lock(|| {
            Self::write_secure(&self.deployment_targets_path(), &json)?;
            Ok(())
        })
    }

    fn render_deployment_targets(targets: &[DeploymentTarget]) -> Result<String> {
        let mut ids = std::collections::HashSet::new();
        for target in targets {
            target.validate().map_err(VaultError::Policy)?;
            if !ids.insert(target.id.clone()) {
                return Err(VaultError::Policy(format!(
                    "duplicate deployment target id '{}'",
                    target.id
                )));
            }
        }
        Ok(serde_json::to_string_pretty(targets)?)
    }

    /// Transactional registry update: load, modify and save
    /// deployment-targets.json inside one store lock, so concurrent adopt,
    /// add and remove calls can never drop or resurrect a registration. A
    /// registry that fails to load is an error, never an empty list. The
    /// file is rewritten only when `f` returns `changed == true`.
    pub fn update_deployment_targets<T>(
        &self,
        f: impl FnOnce(&mut Vec<DeploymentTarget>) -> Result<(T, bool)>,
    ) -> Result<T> {
        self.ensure_dirs()?;
        self.with_write_lock(|| {
            let mut targets = self.load_deployment_targets()?;
            let (out, changed) = f(&mut targets)?;
            if changed {
                let json = Self::render_deployment_targets(&targets)?;
                Self::write_secure(&self.deployment_targets_path(), &json)?;
            }
            Ok(out)
        })
    }

    /// Public path accessor for CLI/TUI display and MCP audit tool
    pub fn audit_log_path(&self) -> PathBuf {
        self.audit_path()
    }

    fn ensure_dirs(&self) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::AtomicBool;
        static WARNED: AtomicBool = AtomicBool::new(false);
        for dir in [
            self.dir.clone(),
            self.vaults_dir(),
            self.history_dir(),
            self.trash_dir(),
        ] {
            create_private_dir_all(&dir)?;
            // An existing directory keeps its mode on create: repair it. A
            // failure leaves the store readable by others, so say so.
            if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
                if !WARNED.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "⚠ Vaultly: could not restrict '{}' to mode 0700: {e}",
                        dir.display()
                    );
                }
            }
        }
        Ok(())
    }

    fn history_dir(&self) -> PathBuf {
        self.dir.join("history")
    }

    fn history_path(&self, name: &str) -> Result<PathBuf> {
        let safe = Self::sanitize_name(name)?;
        Ok(self.history_dir().join(format!("{}.vault", safe)))
    }

    fn trash_dir(&self) -> PathBuf {
        self.dir.join("trash")
    }

    fn trash_path(&self, name: &str) -> Result<PathBuf> {
        let safe = Self::sanitize_name(name)?;
        Ok(self.trash_dir().join(format!("{}.vault", safe)))
    }

    fn sanitize_name(name: &str) -> Result<String> {
        // Reject control characters outright rather than silently mapping them:
        // silently renaming "foo\nbar" and "foo-bar" to the same file is worse.
        if name.chars().any(|c| c.is_control()) {
            return Err(VaultError::InvalidVaultName(name.to_string()));
        }
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        if safe.is_empty() || safe == "-" {
            return Err(VaultError::InvalidVaultName(name.to_string()));
        }
        Ok(safe)
    }

    /// Secret keys become map keys (and are surfaced to agents as names).
    /// Reject control characters so nothing can inject into output/JSON.
    fn validate_key_name(secret_key: &str) -> Result<()> {
        if secret_key.chars().any(|c| c.is_control()) {
            return Err(VaultError::InvalidKeyName(secret_key.to_string()));
        }
        Ok(())
    }

    fn validate_value(value: &str) -> Result<()> {
        if value.len() > MAX_SECRET_VALUE_LENGTH {
            return Err(VaultError::ValueTooLarge(
                value.len(),
                MAX_SECRET_VALUE_LENGTH,
            ));
        }
        Ok(())
    }

    fn vault_path(&self, name: &str) -> Result<PathBuf> {
        let safe = Self::sanitize_name(name)?;
        Ok(self.vaults_dir().join(format!("{}.vault", safe)))
    }

    /// config.json without taking a lock, for callers that already hold the
    /// store lock (or a read lock).
    fn read_config_raw(&self) -> Result<VaultConfig> {
        let raw = match fs::read_to_string(self.config_path()) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(VaultError::NotInitialized)
            }
            Err(e) => return Err(e.into()),
        };
        serde_json::from_str(&raw).map_err(|e| VaultError::ConfigCorrupt(e.to_string()))
    }

    /// Directory holding `kind` files.
    fn kind_dir(&self, kind: FileKind) -> PathBuf {
        match kind {
            FileKind::Vault => self.vaults_dir(),
            FileKind::History => self.history_dir(),
            FileKind::Trash => self.trash_dir(),
        }
    }

    /// Path of the `kind` file of (sanitized) vault `name`.
    fn kind_path(&self, kind: FileKind, name: &str) -> Result<PathBuf> {
        match kind {
            FileKind::Vault => self.vault_path(name),
            FileKind::History => self.history_path(name),
            FileKind::Trash => self.trash_path(name),
        }
    }

    /// The generation the next write of the `kind` file of `name` gets:
    /// above both its seal record and the file on disk. Caller holds the
    /// write lock.
    fn next_generation_unlocked(&self, kind: FileKind, name: &str) -> Result<u64> {
        let recorded = self
            .read_config_raw()?
            .vault_set
            .and_then(|seal| seal.entries.get(&seal_entry_key(kind, name)).cloned())
            .map(|entry| entry.generation)
            .unwrap_or(0);
        let ondisk = ondisk_generation(&self.kind_path(kind, name)?);
        Ok(next_generation_after(recorded.max(ondisk)))
    }

    /// Encrypt `map` as the `kind` file of vault `name` at its next
    /// generation, bound to that context and header. Caller holds the write
    /// lock.
    fn seal(
        &self,
        kind: FileKind,
        name: &str,
        map: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
        label: Option<&str>,
    ) -> Result<VaultFile> {
        let safe = Self::sanitize_name(name)?;
        let generation = self.next_generation_unlocked(kind, &safe)?;
        encrypt_vault(
            map,
            key,
            &FileContext { kind, name: &safe },
            label,
            generation,
        )
    }

    /// Seal a vault file, carrying its current (authenticated) label.
    fn seal_vault(
        &self,
        name: &str,
        map: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<VaultFile> {
        let label = self.authenticated_label(name, key)?;
        self.seal(FileKind::Vault, name, map, key, label.as_deref())
    }

    /// Record in the vault-set seal that the `kind` file of `name` is now at
    /// `generation`, or (`deleted`) was removed at it. A no-op for a store
    /// not yet migrated to the current format. Caller holds the write lock
    /// and has checked that `key` is current.
    fn record_generation_unlocked(
        &self,
        kind: FileKind,
        name: &str,
        generation: u64,
        deleted: bool,
        key: &[u8],
    ) -> Result<()> {
        let mut config = self.read_config_raw()?;
        let Some(mut entries) = verified_seal_entries(&config, key)? else {
            return Ok(());
        };
        let entry_key = seal_entry_key(kind, name);
        let previous = entries.get(&entry_key).map(|e| e.generation).unwrap_or(0);
        if deleted && !entries.contains_key(&entry_key) && generation == 0 {
            // Nothing was ever recorded and nothing is being removed.
            return Ok(());
        }
        entries.insert(
            entry_key,
            SealEntry {
                generation: if deleted {
                    generation.max(previous)
                } else {
                    generation
                },
                deleted,
            },
        );
        config.vault_set = Some(make_seal(key, entries, config.auto_lock_minutes));
        self.save_config_unlocked(&config)
    }

    /// Write a sealed file, then record its generation (file first: a crash
    /// in between leaves a file newer than its record, which is accepted).
    fn write_sealed_unlocked(
        &self,
        kind: FileKind,
        name: &str,
        file: &VaultFile,
        key: &[u8],
    ) -> Result<()> {
        let safe = Self::sanitize_name(name)?;
        self.ensure_dirs()?;
        Self::write_secure(
            &self.kind_path(kind, &safe)?,
            &serde_json::to_string_pretty(file)?,
        )?;
        self.record_generation_unlocked(kind, &safe, file.generation.unwrap_or(0), false, key)
    }

    /// Remove the `kind` file of `name` and leave a tombstone in the seal, so
    /// an old copy that reappears is detected. Caller holds the write lock.
    fn remove_sealed_unlocked(&self, kind: FileKind, name: &str, key: &[u8]) -> Result<()> {
        let safe = Self::sanitize_name(name)?;
        let path = self.kind_path(kind, &safe)?;
        let generation = ondisk_generation(&path);
        if fs::symlink_metadata(&path).is_ok() {
            remove_file_durable(&path)?;
        }
        self.record_generation_unlocked(kind, &safe, generation, true, key)
    }

    /// Decrypt the `kind` file of vault `name` under `config`: context and
    /// header bound, older formats only while the store is unmigrated, and
    /// (format 4) not older than the store's authenticated record of it.
    fn open_with(
        config: &VaultConfig,
        kind: FileKind,
        name: &str,
        file: &VaultFile,
        key: &[u8],
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let safe = Self::sanitize_name(name)?;
        // Decrypt first: a stale key fails here as a wrong key, not as a
        // seal mismatch.
        let map = decrypt_vault(
            file,
            key,
            &FileContext { kind, name: &safe },
            config.version,
        )?;
        if let Some(entries) = verified_seal_entries(config, key)? {
            check_generation(&entries, kind, &safe, file)?;
        }
        Ok(map)
    }

    /// [`VaultStore::open_with`] under the live config.
    fn open(
        &self,
        kind: FileKind,
        name: &str,
        file: &VaultFile,
        key: &[u8],
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let config = self.read_config_raw()?;
        Self::open_with(&config, kind, name, file, key)
    }

    /// Atomically replace `path` with `contents`.
    ///
    /// The temp file is unique (pid + monotonic timestamp + counter), created
    /// in the *same directory* with `create_new` + `O_NOFOLLOW` and mode 0600,
    /// so concurrent writers can never clobber each other's temp file and a
    /// pre-planted symlink can never redirect the write. Every step — including
    /// the directory fsync that makes the rename durable — is fallible and its
    /// error is propagated; the temp file is removed on any failure.
    fn write_secure(path: &Path, contents: &str) -> std::io::Result<()> {
        Self::write_secure_bytes(path, contents.as_bytes(), false)
    }

    /// Like [`VaultStore::write_secure`], but publishes the fsynced temp file
    /// with `link()`, which fails with `AlreadyExists` instead of replacing
    /// an existing file. Used where an existing file must never be clobbered
    /// (the initial config).
    fn write_secure_new(path: &Path, contents: &str) -> std::io::Result<()> {
        Self::write_secure_bytes(path, contents.as_bytes(), true)
    }

    fn write_secure_bytes(path: &Path, contents: &[u8], no_replace: bool) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        // `Path::parent` of a bare file name is "", which cannot be opened
        // for the directory fsync: use "." instead.
        let parent = parent_dir(path);
        let base = path.file_name().unwrap_or_default().to_string_lossy();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp = parent.join(format!(
            ".{base}.tmp.{}.{nanos}.{}",
            std::process::id(),
            TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));

        let mut created = false;
        let mut write = || -> std::io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            created = true;
            f.write_all(contents)?;
            f.sync_all()?;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
            drop(f);
            if no_replace {
                fs::hard_link(&tmp, path)?;
                fs::remove_file(&tmp)?;
                created = false;
            } else {
                fs::rename(&tmp, path)?;
                created = false;
            }
            // The rename is not durable until the containing directory is
            // flushed. A failed fsync must be reported, not ignored.
            sync_dir(parent)?;
            Ok(())
        };

        match write() {
            Ok(()) => Ok(()),
            Err(e) => {
                // Only clean up a temp file we actually created: if `open`
                // itself failed, `tmp` may belong to someone else.
                if created {
                    let _ = fs::remove_file(&tmp);
                }
                Err(e)
            }
        }
    }

    /// Append a fire-and-forget audit entry. Write failures are surfaced to
    /// stderr rather than silently dropped, so a broken audit trail is never
    /// mistaken for a healthy one. Use [`VaultStore::try_audit`] where the
    /// action must not proceed without its audit record.
    pub fn audit(&self, action: &str, detail: &str) {
        if let Err(e) = self.try_audit(action, detail) {
            eprintln!("⚠ Vaultly: failed to write audit entry: {e}");
        }
    }

    /// Append an audit entry and report failure to the caller.
    pub fn try_audit(&self, action: &str, detail: &str) -> Result<()> {
        // Append and rotation share the store lock with the write transaction
        // that triggered them, so the hash chain can never interleave lines
        // from two processes.
        self.with_write_lock(|| self.audit_unlocked(action, detail))
    }

    /// Audit append for callers that already hold the store lock. Must never
    /// be called without it — use [`VaultStore::audit`] instead. Mutating
    /// transactions call this *before* their commit (write-ahead) and abort
    /// when it fails, so no mutation lands without its audit record.
    fn audit_unlocked(&self, action: &str, detail: &str) -> Result<()> {
        let entry = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "action": action,
            "detail": detail,
            "caller": "cli",
        });
        self.append_audit_line_unlocked(&entry, None)?;
        Ok(())
    }

    /// Append a JSON audit entry to the chain, stamping each line with the
    /// SHA-256 of the previous line (`prevHash`). Any later modification to a
    /// line breaks the chain and is caught by `verify_audit_chain`. Returns
    /// the fully-written line. Append + rotation are serialized under the
    /// store lock. When `master_key` is the store's current key, this also
    /// moves the authenticated head anchor
    /// (`audit.anchor`, an HMAC keyed from the master key) to the new line.
    /// The anchor makes truncation, deletion and re-forging of anchored
    /// entries detectable by [`VaultStore::verify_audit_chain_keyed`].
    pub(crate) fn append_audit_line_keyed(
        &self,
        entry: &serde_json::Value,
        master_key: Option<&[u8]>,
    ) -> Result<String> {
        self.with_write_lock(|| {
            // A stale session key (after `passwd`) must not MAC the anchor:
            // the next verification with the current key would report it
            // as forged.
            let key = match master_key {
                Some(k) if self.key_is_current_unlocked(k) => Some(k),
                _ => None,
            };
            self.append_audit_line_unlocked(entry, key)
        })
    }

    /// Unlocked implementation of `append_audit_line`.
    fn append_audit_line_unlocked(
        &self,
        entry: &serde_json::Value,
        anchor_key: Option<&[u8]>,
    ) -> Result<String> {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::PermissionsExt;
        let path = self.audit_path();
        create_private_dir_all(parent_dir(&path))?;
        Self::rotate_if_needed(&path)?;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        // `mode(0o600)` only applies at creation: repair a log that already
        // exists with looser permissions before appending to it.
        f.set_permissions(fs::Permissions::from_mode(0o600))?;

        // A crash in the middle of an earlier append can leave a line
        // without its newline. Appending onto it would merge two entries;
        // quarantine the fragment and record the repair in the chain.
        let len = f.metadata()?.len();
        if len > 0 {
            let mut last = [0u8; 1];
            f.seek(SeekFrom::Start(len - 1))?;
            f.read_exact(&mut last)?;
            if last[0] != b'\n' {
                self.quarantine_torn_audit_tail(&mut f, len)?;
            }
        }

        let prev_hash = Self::audit_prev_hash(&path);
        let line = Self::stamp_audit_line(entry, &prev_hash, anchor_key.is_some());
        Self::append_whole_line(&mut f, &line)?;
        if let Some(key) = anchor_key {
            if let Err(e) = self.write_audit_anchor(key, &line) {
                eprintln!("⚠ Vaultly: failed to update the audit anchor: {e}");
            }
        }
        Ok(line)
    }

    fn stamp_audit_line(entry: &serde_json::Value, prev_hash: &str, anchored: bool) -> String {
        let mut stamped = entry.clone();
        if let Some(obj) = stamped.as_object_mut() {
            obj.insert(
                "prevHash".into(),
                serde_json::Value::String(prev_hash.to_string()),
            );
            if anchored {
                obj.insert("anchored".into(), serde_json::Value::Bool(true));
            }
        }
        stamped.to_string()
    }

    /// Write `line` plus its newline with one `write_all` and fsync it. On
    /// any error the file is truncated back to its previous length, so a
    /// failed append (ENOSPC, EFBIG, EIO) never leaves a torn line behind.
    fn append_whole_line(f: &mut fs::File, line: &str) -> Result<()> {
        let before = f.metadata()?.len();
        let mut bytes = Vec::with_capacity(line.len() + 1);
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        let written = f.write_all(&bytes).and_then(|()| f.sync_all());
        if let Err(e) = written {
            let _ = f.set_len(before);
            let _ = f.sync_all();
            return Err(VaultError::Audit(format!("append failed: {e}")));
        }
        Ok(())
    }

    /// Move a torn tail (bytes after the last newline) out of the log into
    /// `audit.log.torn-<ms>`, truncate the log back to its last complete
    /// line, and chain an `AUDIT_REPAIR` entry that records the fragment's
    /// length and hash. The repair entry is itself part of the chain.
    fn quarantine_torn_audit_tail(&self, f: &mut fs::File, len: u64) -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        let mut raw = Vec::with_capacity(len as usize);
        f.seek(SeekFrom::Start(0))?;
        f.read_to_end(&mut raw)?;
        let keep = raw.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let fragment = &raw[keep..];
        let quarantine = self.dir.join(format!(
            "audit.log.torn-{}",
            chrono::Utc::now().timestamp_millis()
        ));
        Self::write_secure_bytes(&quarantine, fragment, false)?;
        f.set_len(keep as u64)?;
        f.sync_all()?;
        let path = self.audit_path();
        let entry = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            "action": "AUDIT_REPAIR",
            "detail": format!(
                "quarantined a torn audit line ({} bytes, sha256={}) to {}",
                fragment.len(),
                sha256_hex(fragment),
                quarantine.file_name().unwrap_or_default().to_string_lossy()
            ),
            "caller": "vaultly",
        });
        let line = Self::stamp_audit_line(&entry, &Self::audit_prev_hash(&path), false);
        Self::append_whole_line(f, &line)
    }

    /// SHA-256 (hex) of the last non-empty line in `path` — the hash a new
    /// entry chains to. A fresh generation (absent or empty log) continues
    /// from the last line of the previous generation (`audit.log.1`), so a
    /// rotation never restarts the chain; only the very first entry of a
    /// store uses the all-zeros sentinel.
    fn audit_prev_hash(path: &Path) -> String {
        for candidate in [path.to_path_buf(), Self::audit_generation_path(path, 1)] {
            if let Ok(raw) = fs::read(&candidate) {
                let text = String::from_utf8_lossy(&raw);
                if let Some(last) = text.lines().rev().find(|l| !l.trim().is_empty()) {
                    return sha256_hex(last.as_bytes());
                }
            }
        }
        "0".repeat(64)
    }

    fn audit_generation_path(path: &Path, generation: usize) -> PathBuf {
        PathBuf::from(format!("{}.{generation}", path.display()))
    }

    fn audit_anchor_path(&self) -> PathBuf {
        self.dir.join(AUDIT_ANCHOR_FILE)
    }

    fn write_audit_anchor(&self, master_key: &[u8], line: &str) -> Result<()> {
        let head = sha256_hex(line.as_bytes());
        let anchor = serde_json::json!({
            "version": 1,
            "head": head,
            "mac": audit_anchor_mac(master_key, &head),
        });
        Self::write_secure(&self.audit_anchor_path(), &anchor.to_string())?;
        Ok(())
    }

    /// Re-MAC an existing anchor under a new master key (rekey). Caller holds
    /// the store lock.
    fn reanchor_audit_unlocked(&self, new_key: &[u8]) -> Result<()> {
        let path = self.audit_anchor_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Ok(());
        };
        let anchor: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| VaultError::Audit(format!("audit anchor is corrupt: {e}")))?;
        let head = anchor
            .get("head")
            .and_then(|h| h.as_str())
            .ok_or_else(|| VaultError::Audit("audit anchor has no head".into()))?;
        let anchor = serde_json::json!({
            "version": 1,
            "head": head,
            "mac": audit_anchor_mac(new_key, head),
        });
        Self::write_secure(&path, &anchor.to_string())?;
        Ok(())
    }

    /// Walk the audit chain across every retained generation (oldest first)
    /// and return every problem found. An empty result means the log is
    /// intact; each `(line_index, reason)` pinpoints tampering or damage
    /// (the reason names the file when it is a rotated generation).
    ///
    /// Without the master key this cannot authenticate the head anchor: it
    /// still reports an anchor whose head entry is missing (naive
    /// truncation) and a deleted anchor, but a same-UID process that also
    /// rewrites the anchor is only caught by
    /// [`VaultStore::verify_audit_chain_keyed`].
    pub fn verify_audit_chain(&self) -> Result<Vec<(usize, String)>> {
        self.with_read_lock(|| self.verify_audit_chain_inner(None))
    }

    /// [`VaultStore::verify_audit_chain`] plus authentication of the head
    /// anchor with a key derived from the master key, so truncation,
    /// deletion or re-forging of anchored entries is detected even when
    /// the attacker re-chains the log.
    pub fn verify_audit_chain_keyed(&self, master_key: &[u8]) -> Result<Vec<(usize, String)>> {
        self.with_read_lock(|| self.verify_audit_chain_inner(Some(master_key)))
    }

    fn verify_audit_chain_inner(&self, master_key: Option<&[u8]>) -> Result<Vec<(usize, String)>> {
        let path = self.audit_path();
        // Oldest generation first, then the live log.
        let mut generations: Vec<(usize, PathBuf)> = (1..=AUDIT_GENERATIONS)
            .rev()
            .map(|n| (n, Self::audit_generation_path(&path, n)))
            .filter(|(_, p)| p.exists())
            .collect();
        generations.push((0, path.clone()));

        let zeros = "0".repeat(64);
        let mut violations = Vec::new();
        let mut hashes = BTreeSet::new();
        let mut anchored_seen = false;
        let mut expected_prev: Option<String> = None;
        let oldest = generations.first().map(|(n, _)| *n).unwrap_or(0);
        for (generation, file) in &generations {
            let raw = match fs::read(file) {
                Ok(raw) => raw,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let label = if *generation == 0 {
                String::new()
            } else {
                format!("audit.log.{generation}: ")
            };
            let text = String::from_utf8_lossy(&raw);
            let mut first_in_file = true;
            for (i, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let line_hash = sha256_hex(line.as_bytes());
                let parsed = serde_json::from_str::<serde_json::Value>(line);
                let declared = match &parsed {
                    Ok(v) => {
                        if v.get("anchored").and_then(|a| a.as_bool()) == Some(true) {
                            anchored_seen = true;
                        }
                        v.get("prevHash")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string()
                    }
                    Err(e) => {
                        // Hash unparseable lines too, so one damaged line is
                        // one violation rather than two.
                        violations.push((i, format!("{label}unparseable line: {e}")));
                        expected_prev = Some(line_hash.clone());
                        hashes.insert(line_hash);
                        first_in_file = false;
                        continue;
                    }
                };
                let ok = match &expected_prev {
                    // The oldest retained generation may chain to one that
                    // retention already dropped; any other first line of
                    // the store must be the zero sentinel.
                    None if *generation == AUDIT_GENERATIONS && *generation == oldest => true,
                    None => declared == zeros,
                    // Generations written before chained rotation restarted
                    // from the zero sentinel; accept that only at a
                    // generation boundary.
                    Some(prev) => declared == *prev || (first_in_file && declared == zeros),
                };
                if !ok {
                    violations.push((
                        i,
                        format!(
                            "{label}prevHash mismatch: entry declares '{declared}', expected sha256(prev)='{}'",
                            expected_prev.as_deref().unwrap_or(&zeros)
                        ),
                    ));
                }
                expected_prev = Some(line_hash.clone());
                hashes.insert(line_hash);
                first_in_file = false;
            }
        }

        let last_index = usize::MAX;
        match fs::read_to_string(self.audit_anchor_path()) {
            Ok(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
                Ok(anchor) => {
                    let head = anchor.get("head").and_then(|h| h.as_str()).unwrap_or("");
                    if !hashes.contains(head) {
                        violations.push((
                            last_index,
                            "audit anchor: the anchored head entry is missing (log truncated, deleted or rewritten)".into(),
                        ));
                    }
                    if let Some(key) = master_key {
                        let mac = anchor.get("mac").and_then(|m| m.as_str()).unwrap_or("");
                        let expected = audit_anchor_mac(key, head);
                        if !constant_time_eq(mac.as_bytes(), expected.as_bytes()) {
                            violations.push((
                                last_index,
                                "audit anchor: MAC does not verify (anchor forged or written under another key)".into(),
                            ));
                        }
                    }
                }
                Err(e) => violations.push((last_index, format!("audit anchor is corrupt: {e}"))),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if anchored_seen {
                    violations.push((
                        last_index,
                        "audit anchor is missing although anchored entries exist (anchor deleted)"
                            .into(),
                    ));
                }
            }
            Err(e) => return Err(e.into()),
        }
        Ok(violations)
    }

    /// Rotate once the live log exceeds [`AUDIT_MAX_BYTES`]: shift the
    /// numbered generations up (dropping the oldest beyond
    /// [`AUDIT_GENERATIONS`]) and move the live log to `audit.log.1`. The
    /// next entry chains to the last line of `audit.log.1`.
    fn rotate_if_needed(path: &Path) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.len() > AUDIT_MAX_BYTES => {}
            _ => return Ok(()),
        }
        let oldest = Self::audit_generation_path(path, AUDIT_GENERATIONS);
        if oldest.exists() {
            fs::remove_file(&oldest)?;
        }
        for n in (1..AUDIT_GENERATIONS).rev() {
            let from = Self::audit_generation_path(path, n);
            if from.exists() {
                fs::rename(&from, Self::audit_generation_path(path, n + 1))?;
            }
        }
        let rotated = Self::audit_generation_path(path, 1);
        fs::rename(path, &rotated)?;
        let _ = fs::set_permissions(&rotated, fs::Permissions::from_mode(0o600));
        sync_dir(parent_dir(path))?;
        Ok(())
    }

    /// Whether `key` opens the store's *current* config verifier. One
    /// AES-GCM decrypt, no KDF. Caller holds a store lock.
    fn key_is_current_unlocked(&self, key: &[u8]) -> bool {
        match self.load_config() {
            Ok(config) => config.verify_key(key),
            Err(_) => false,
        }
    }

    /// Refuse a write with a session key that no longer matches the config
    /// (the store was re-keyed by `vaultly passwd` in another process).
    /// Without this, a write that *creates* a vault has nothing to decrypt
    /// and would silently encrypt it under the stale key. Caller holds the
    /// write lock.
    ///
    /// Also refuses while an interrupted restore or rekey waits to be rolled
    /// back: the next unlock would put its older files over this write.
    fn check_key_unlocked(&self, key: &[u8]) -> Result<()> {
        let config = self.load_config()?;
        if !config.verify_key(key) {
            return Err(VaultError::StaleKey);
        }
        if self
            .snapshot_dirs()
            .iter()
            .any(|dir| Self::snapshot_will_be_replayed(dir, &config))
        {
            return Err(VaultError::RecoveryPending(
                "an interrupted restore or password change has to be settled first; lock and unlock the store, then try again. Nothing was written".into(),
            ));
        }
        Ok(())
    }

    /// Whether unlocking settles this snapshot from its copies. A restore
    /// snapshot that recovery leaves in place never overwrites anything.
    fn snapshot_will_be_replayed(dir: &Path, config: &VaultConfig) -> bool {
        if Self::read_snapshot_state(dir).as_deref() != Some(STATE_IN_PROGRESS) {
            return false;
        }
        let is_rekey = dir
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(REKEY_SNAPSHOT_PREFIX));
        is_rekey
            || (fs::read_to_string(dir.join("generation"))
                .is_ok_and(|recorded| recorded.trim() == config_generation(config))
                && fs::read_to_string(dir.join("manifest.txt"))
                    .is_ok_and(|raw| RestoreManifest::parse(&raw).is_ok()))
    }

    /// Public, lock-taking form of the stale-key check for front ends.
    pub fn key_is_current(&self, key: &[u8]) -> Result<bool> {
        self.with_read_lock(|| {
            let config = self.load_config()?;
            Ok(config.verify_key(key))
        })
    }

    // ─── Config ───────────────────────────────────────────

    pub fn is_initialized(&self) -> bool {
        self.config_path().exists()
    }

    pub fn load_config(&self) -> Result<VaultConfig> {
        self.with_read_lock(|| {
            let raw = fs::read_to_string(self.config_path())?;
            serde_json::from_str(&raw).map_err(|e| VaultError::ConfigCorrupt(e.to_string()))
        })
    }

    #[cfg(test)]
    fn save_config(&self, config: &VaultConfig) -> Result<()> {
        self.with_write_lock(|| self.save_config_unlocked(config))
    }

    /// Config write for callers already holding the store lock (rekey commit,
    /// rollback, startup recovery).
    fn save_config_unlocked(&self, config: &VaultConfig) -> Result<()> {
        self.ensure_dirs()?;
        let json = serde_json::to_string_pretty(config)?;
        Self::write_secure(&self.config_path(), &json)?;
        Ok(())
    }

    /// Install the initial config without ever replacing an existing one:
    /// re-checked under the store lock and published with `link()`, which
    /// fails if a config appeared in the meantime. Caller holds the lock.
    fn create_config_unlocked(&self, config: &VaultConfig) -> Result<()> {
        if self.is_initialized() {
            return Err(VaultError::AlreadyInitialized(
                self.config_path().display().to_string(),
            ));
        }
        self.ensure_dirs()?;
        let json = serde_json::to_string_pretty(config)?;
        match Self::write_secure_new(&self.config_path(), &json) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(
                VaultError::AlreadyInitialized(self.config_path().display().to_string()),
            ),
            Err(e) => Err(e.into()),
        }
    }

    // ─── Init / Unlock ────────────────────────────────────

    /// Create a store without an owner policy: agents get the built-in
    /// default. Tests and the demo use it; people use [`Self::init_store`].
    pub fn init_vault(&self, password: &str) -> Result<()> {
        self.create_store(password, None).map(|_| ())
    }

    /// `vaultly init`: create a store whose agents start with
    /// [`new_store_policy`](crate::policy::new_store_policy). Returns false
    /// when a policy file was already there. That file stays as it is and is
    /// not sealed: whoever wrote it, the owner has to accept it.
    pub fn init_store(&self, password: &str) -> Result<bool> {
        self.create_store(password, Some(crate::policy::new_store_policy()))
    }

    fn create_store(
        &self,
        password: &str,
        policy: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Result<bool> {
        if self.is_initialized() {
            return Err(VaultError::AlreadyInitialized(
                self.config_path().display().to_string(),
            ));
        }
        let auto_lock_minutes = auto_lock_minutes_from_env()?;
        self.ensure_dirs()?;

        let salt = generate_salt();
        let kdf = KdfParams::current();
        let key = crate::crypto::derive_key_with(password, &salt, &kdf)?;
        let verifier = create_verifier(&key)?;

        let config = VaultConfig {
            version: STORE_VERSION,
            salt,
            verifier,
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            backup: None,
            auto_lock_minutes,
            kdf: Some(kdf),
            vault_set: Some(make_seal(&key, BTreeMap::new(), auto_lock_minutes)),
        };
        // Init is a single transaction: policy, config and its audit line are
        // written under one lock, so no other process can observe a
        // half-initialized store. The initialized check is repeated under the
        // lock (the one above only avoids a needless key derivation), so two
        // concurrent inits can never both succeed.
        self.with_write_lock(|| {
            if self.is_initialized() {
                return Err(VaultError::AlreadyInitialized(
                    self.config_path().display().to_string(),
                ));
            }
            let sealed = self.install_config_unlocked(&config, policy.as_ref(), &key)?;
            self.audit_unlocked(
                "INIT",
                if sealed {
                    "Vault initialized with the agent policy for new stores"
                } else {
                    "Vault initialized"
                },
            )?;
            Ok(sealed)
        })
    }

    /// Install the config of a new store and, when given, its first owner
    /// policy. Returns whether that policy was written.
    fn install_config_unlocked(
        &self,
        config: &VaultConfig,
        policy: Option<&serde_json::Map<String, serde_json::Value>>,
        key: &[u8],
    ) -> Result<bool> {
        // The policy comes first: a crash in between leaves no store that is
        // open wider than its owner was told.
        let sealed = match policy {
            Some(policy) => self.create_owner_policy_unlocked(policy, key)?,
            None => false,
        };
        if let Err(e) = self.create_config_unlocked(config) {
            if sealed {
                let _ = fs::remove_file(self.owner_policy_path());
                let _ = fs::remove_file(self.owner_policy_mac_path());
            }
            return Err(e);
        }
        Ok(sealed)
    }

    /// Write and seal the first owner policy, unless a file is already there.
    fn create_owner_policy_unlocked(
        &self,
        policy: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<bool> {
        let path = self.owner_policy_path();
        crate::policy::with_policy_lock(&path, || {
            if fs::symlink_metadata(&path).is_ok() {
                return Ok(false);
            }
            let bytes = crate::policy::policy_object_bytes(policy)?;
            let mac = crate::policy::owner_mac(key, crate::policy::POLICY_MAC_PURPOSE, &bytes);
            crate::policy::write_private_atomic(&path, &bytes)?;
            crate::policy::write_private_atomic(&self.owner_policy_mac_path(), mac.as_bytes())?;
            Ok(true)
        })
    }

    /// Unlock: derive key from password, verify, return key (Zeroizing).
    ///
    /// Before reading config, settle any restore or rekey that was
    /// interrupted by a crash (see `recover_pending_unlocked`).
    /// This is the startup-recovery point: it is reached by every normal
    /// unlock and requires no API change. The decision is made under the
    /// store lock, never from state read before it.
    ///
    /// A legacy store (format < 3, no associated data) is migrated here, once,
    /// by re-encrypting every file under a fresh salt with context-bound
    /// associated data. The fresh salt matters: material from before the
    /// migration (old config, old files) can then never decrypt again, so an
    /// attacker cannot reopen the legacy format by restoring an old config.
    pub fn unlock(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        if self.has_snapshot_dirs() {
            let issues = self.with_write_lock(|| self.recover_pending_unlocked(Some(password)))?;
            for issue in issues {
                eprintln!("⚠ Vaultly: {}", issue.message);
            }
        }
        let config = self.load_config()?;
        let key = config.derive_key(password)?;
        if !config.verify_key(&key) {
            return Err(VaultError::WrongPassword);
        }
        if config.accepts_legacy_files() {
            drop(key);
            self.rewrite_store(password, password, RewriteMode::Migrate)?;
            let config = self.load_config()?;
            let key = config.derive_key(password)?;
            if !config.verify_key(&key) {
                return Err(VaultError::WrongPassword);
            }
            return Ok(key);
        }
        self.report_integrity(&key)?;
        Ok(key)
    }

    /// Run the full vault-set check after an unlock and report (stderr and
    /// audit) anything it finds. An issue does not fail the unlock (reads
    /// of an affected file fail closed on their own, and the owner needs an
    /// unlocked session to inspect and accept), but an alert that cannot be
    /// audited does: no session opens over an unrecorded violation.
    fn report_integrity(&self, key: &[u8]) -> Result<()> {
        let issues = match self.integrity_issues(key) {
            Ok(issues) => issues,
            // Nothing was checked, so there is nothing to report.
            Err(e @ VaultError::StoreBusy(_)) => return Err(e),
            // A seal that does not verify was already audited by the lock
            // wrapper.
            Err(e) => vec![e.to_string()],
        };
        if issues.is_empty() {
            return Ok(());
        }
        for issue in &issues {
            eprintln!("⚠ Vaultly integrity: {issue}");
        }
        self.try_audit(
            "INTEGRITY_ALERT",
            &format!("{} issue(s) at unlock: {}", issues.len(), issues.join("; ")),
        )
        .map_err(|e| unaudited_alert(&issues.join("; "), e))
    }

    /// Full check of the vault set against the authenticated seal: every
    /// vault, history and trash file must decrypt in its context and be no
    /// older than its record, no removed file may reappear, and every
    /// recorded file must exist. Returns one message per problem (names and
    /// generations only). A store not yet migrated has no seal and no issues.
    pub fn integrity_issues(&self, key: &[u8]) -> Result<Vec<String>> {
        self.with_read_lock(|| {
            let config = self.read_config_raw()?;
            let Some(entries) = verified_seal_entries(&config, key)? else {
                return Ok(Vec::new());
            };
            let mut issues = Vec::new();
            let mut seen = BTreeSet::new();
            for (kind, dir) in [
                (FileKind::Vault, self.vaults_dir()),
                (FileKind::History, self.history_dir()),
                (FileKind::Trash, self.trash_dir()),
            ] {
                for path in Self::vault_files_in(&dir)? {
                    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                        issues.push(format!("{}: file name is not valid UTF-8", kind.as_str()));
                        continue;
                    };
                    let entry_key = seal_entry_key(kind, stem);
                    seen.insert(entry_key.clone());
                    let parsed = fs::read_to_string(&path)
                        .map_err(VaultError::from)
                        .and_then(|raw| {
                            serde_json::from_str::<VaultFile>(&raw).map_err(VaultError::from)
                        });
                    let file = match parsed {
                        Ok(file) => file,
                        Err(_) => {
                            issues.push(format!("{entry_key}: unreadable file"));
                            continue;
                        }
                    };
                    match Self::open_with(&config, kind, stem, &file, key) {
                        Ok(_) => {}
                        Err(VaultError::Tampered(detail)) => issues.push(detail),
                        Err(e) => issues.push(format!("{entry_key}: {e}")),
                    }
                }
            }
            for (entry_key, entry) in &entries {
                if !entry.deleted && !seen.contains(entry_key) {
                    issues.push(format!(
                        "{entry_key}: recorded at generation {} but the file is missing",
                        entry.generation
                    ));
                }
            }
            Ok(issues)
        })
    }

    /// Owner acceptance after an integrity alert: re-encrypt every current
    /// file under a fresh salt with new generations and a new seal, so the
    /// files on disk become authoritative and every older copy (including
    /// the one that triggered the alert) can never be read again. Uses the
    /// rekey transaction and snapshot protocol. The password is unchanged.
    pub fn accept_current_files(&self, password: &str) -> Result<usize> {
        self.rewrite_store(password, password, RewriteMode::Reseal)
    }

    /// Check a candidate master password without unlocking: no recovery, no
    /// format migration, nothing written. Used to decide whether a legacy
    /// credential-store item belongs to this store.
    pub fn password_matches(&self, password: &str) -> Result<bool> {
        let config = self.load_config()?;
        let key = config.derive_key(password)?;
        Ok(config.verify_key(&key))
    }

    /// Cheap pre-check (no lock): is there any snapshot directory at all?
    /// Only used to skip taking the write lock on every unlock; every
    /// decision is re-made under the lock.
    fn has_snapshot_dirs(&self) -> bool {
        !self.snapshot_dirs().is_empty()
    }

    fn snapshot_dirs(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| {
                        n.starts_with(REKEY_SNAPSHOT_PREFIX)
                            || n.starts_with(RESTORE_SNAPSHOT_PREFIX)
                    })
                    .unwrap_or(false)
            })
            .collect();
        dirs.sort();
        dirs
    }

    fn unique_snapshot_dir(&self, prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        self.dir.join(format!(
            "{prefix}{}-{}-{}",
            chrono::Utc::now().timestamp_millis(),
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn read_snapshot_state(dir: &Path) -> Option<String> {
        fs::read_to_string(dir.join("state"))
            .ok()
            .map(|s| s.trim().to_string())
    }

    fn write_snapshot_state(dir: &Path, state: &str) -> Result<()> {
        Self::write_secure(&dir.join("state"), &format!("{state}\n"))?;
        Ok(())
    }

    /// Mark a snapshot terminal (`committed` or `rolled_back`) and remove it
    /// durably. Runs before the write lock is released, so no other process
    /// can ever observe a finished transaction's snapshot as pending. If
    /// removal fails the terminal state remains, and the next recovery only
    /// deletes the directory.
    fn finish_snapshot(dir: &Path, state: &str) -> Result<()> {
        Self::write_snapshot_state(dir, state)?;
        if let Err(e) = remove_dir_durable(dir) {
            eprintln!(
                "⚠ Vaultly: could not remove finished snapshot '{}': {e}",
                dir.display()
            );
        }
        Ok(())
    }

    /// Settle every leftover `.rekey-backup-*` and `.restore-backup-*`
    /// snapshot. Caller holds the write lock for the whole call, so the
    /// marker is re-read and acted on atomically with respect to every
    /// other process (a concurrent restore or rekey cannot be mistaken for
    /// an interrupted one).
    ///
    /// - `committed` / `rolled_back`: the transaction finished; only the
    ///   directory is removed.
    /// - `in_progress` restore: rolled back from the snapshot, if its
    ///   manifest validates, every copy is readable and its recorded config
    ///   generation equals the live config.
    /// - `in_progress` rekey: rolled back when the live config is still the
    ///   snapshot's; otherwise the password decides (live config verifies:
    ///   the commit landed, discard the snapshot; old config verifies: roll
    ///   back).
    /// - No state marker: the transaction never touched live data (the
    ///   marker is written before the first live write), so the partial
    ///   snapshot is removed. A pre-1.2.4 restore snapshot (manifest but no
    ///   marker) is ambiguous and is left in place and reported.
    ///
    /// Returns the snapshots that could not be settled; nothing is guessed.
    fn recover_pending_unlocked(&self, password: Option<&str>) -> Result<Vec<RecoveryIssue>> {
        let mut issues = Vec::new();
        for dir in self.snapshot_dirs() {
            let name = dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let is_rekey = name.starts_with(REKEY_SNAPSHOT_PREFIX);
            match Self::read_snapshot_state(&dir).as_deref() {
                Some(STATE_COMMITTED) | Some(STATE_ROLLED_BACK) => {
                    remove_dir_durable(&dir)?;
                }
                Some(STATE_IN_PROGRESS) => {
                    let outcome = if is_rekey {
                        self.recover_rekey_snapshot(&dir, password)?
                    } else {
                        self.recover_restore_snapshot(&dir)?
                    };
                    if let Some(reason) = outcome {
                        issues.push(RecoveryIssue {
                            blocking: true,
                            message: format!(
                                "interrupted {} snapshot '{name}' was left in place: {reason}",
                                if is_rekey { "rekey" } else { "restore" }
                            ),
                        });
                    }
                }
                None if !is_rekey && dir.join("manifest.txt").exists() => {
                    issues.push(RecoveryIssue {
                        blocking: false,
                        message: format!(
                            "restore snapshot '{name}' from an older Vaultly version was left in place; it cannot be replayed safely. Inspect it and remove it by hand"
                        ),
                    });
                }
                None => {
                    remove_dir_durable(&dir)?;
                }
                Some(other) => issues.push(RecoveryIssue {
                    blocking: true,
                    message: format!(
                        "snapshot '{name}' has an unknown state '{other}'; left in place"
                    ),
                }),
            }
        }
        Ok(issues)
    }

    /// Run pending recovery under the caller's write lock and refuse to start
    /// a restore or rekey while an interrupted one remains unsettled.
    fn settle_pending_unlocked(&self, password: Option<&str>) -> Result<()> {
        let issues = self.recover_pending_unlocked(password)?;
        for issue in &issues {
            eprintln!("⚠ Vaultly: {}", issue.message);
        }
        if let Some(blocking) = issues.iter().find(|i| i.blocking) {
            return Err(VaultError::RecoveryPending(format!(
                "{}. Run `vaultly unlock` with the master password, or resolve it by hand",
                blocking.message
            )));
        }
        Ok(())
    }

    /// Settle an `in_progress` rekey snapshot. Returns `Some(reason)` when it
    /// cannot be decided safely.
    fn recover_rekey_snapshot(&self, dir: &Path, password: Option<&str>) -> Result<Option<String>> {
        let snap_raw = match fs::read_to_string(dir.join("config.json")) {
            Ok(raw) => raw,
            Err(e) => return Ok(Some(format!("snapshot config unreadable: {e}"))),
        };
        let Ok(snap_config) = serde_json::from_str::<VaultConfig>(&snap_raw) else {
            return Ok(Some("snapshot config is corrupt".into()));
        };
        let live_config = self.load_config()?;
        let roll_back = if config_generation(&live_config) == config_generation(&snap_config) {
            // The new config was never committed: the snapshot is
            // authoritative.
            true
        } else {
            let Some(password) = password else {
                return Ok(Some(
                    "the new config was committed; the master password is needed to decide".into(),
                ));
            };
            let live_key = live_config.derive_key(password)?;
            if live_config.verify_key(&live_key) {
                false
            } else {
                let old_key = snap_config.derive_key(password)?;
                if snap_config.verify_key(&old_key) {
                    true
                } else {
                    return Ok(Some(
                        "the password matches neither the live nor the snapshot config".into(),
                    ));
                }
            }
        };
        if roll_back {
            self.audit_unlocked(
                "RECOVERY",
                "rolling back an interrupted rekey from its snapshot",
            )?;
            self.restore_from_unlocked(dir)?;
            Self::finish_snapshot(dir, STATE_ROLLED_BACK)?;
        } else {
            self.audit_unlocked(
                "RECOVERY",
                "interrupted rekey had committed; discarding its snapshot",
            )?;
            Self::finish_snapshot(dir, STATE_COMMITTED)?;
        }
        Ok(None)
    }

    /// Settle an `in_progress` restore snapshot. Returns `Some(reason)` when
    /// it is not safe to replay.
    fn recover_restore_snapshot(&self, dir: &Path) -> Result<Option<String>> {
        let manifest = match fs::read_to_string(dir.join("manifest.txt")) {
            Ok(raw) => match RestoreManifest::parse(&raw) {
                Ok(m) => m,
                Err(e) => return Ok(Some(format!("manifest is invalid ({e})"))),
            },
            Err(e) => return Ok(Some(format!("manifest unreadable ({e})"))),
        };
        let recorded = fs::read_to_string(dir.join("generation")).unwrap_or_default();
        let live = config_generation(&self.load_config()?);
        if recorded.trim() != live {
            return Ok(Some(
                "the store was re-keyed or replaced since the snapshot was taken; replaying it would install undecryptable vaults".into(),
            ));
        }
        self.audit_unlocked(
            "RECOVERY",
            &format!(
                "rolling back an interrupted restore ({} target(s))",
                manifest.targets.len()
            ),
        )?;
        self.restore_vault_files(dir, &manifest)?;
        Self::finish_snapshot(dir, STATE_ROLLED_BACK)?;
        Ok(None)
    }

    /// Re-encrypt every vault, history sidecar and trash sidecar (and the
    /// stored verifier) under a new master password. The old password must
    /// verify first. Vault names, values, labels, history and per-secret
    /// expiry metadata are preserved.
    ///
    /// The whole transaction runs under one store lock: pending recovery is
    /// settled first, old ciphertext is snapshotted to
    /// `.rekey-backup-<id>/` before anything is replaced, and the config is
    /// committed last. On success the snapshot is marked `committed` and
    /// removed before the lock is released; on failure it is rolled back,
    /// marked `rolled_back` and removed. There is no plaintext on disk at any
    /// point. If a crash occurs mid-transaction, the next
    /// [`VaultStore::unlock`] settles the snapshot.
    pub fn rekey(&self, old_password: &str, new_password: &str) -> Result<usize> {
        self.rewrite_store(old_password, new_password, RewriteMode::Rekey)
    }

    /// Shared rekey/migration/re-seal transaction. Always writes the current
    /// format (context- and header-bound files with new generations, a new
    /// vault-set seal, current KDF descriptor, fresh salt).
    fn rewrite_store(
        &self,
        old_password: &str,
        new_password: &str,
        mode: RewriteMode,
    ) -> Result<usize> {
        let migration = mode == RewriteMode::Migrate;
        if new_password.is_empty() {
            return Err(VaultError::Policy(
                "the new master password must not be empty".to_string(),
            ));
        }
        let backup_dir = self.unique_snapshot_dir(REKEY_SNAPSHOT_PREFIX);
        self.with_write_lock(|| {
            // A pending restore snapshot would otherwise be replayed after
            // the rekey and install old-key ciphertext.
            self.settle_pending_unlocked(Some(old_password))?;
            // Re-read config and verify the old password *under the lock*: a
            // concurrent rekey may have changed the salt since we were called.
            let config = self.load_config()?;
            let old_key = config.derive_key(old_password)?;
            if !config.verify_key(&old_key) {
                return Err(VaultError::WrongPassword);
            }
            if migration && !config.accepts_legacy_files() {
                // Another process migrated the store while we waited.
                return Ok(0);
            }

            // Decrypt everything with the old key before writing anything. A
            // rekey or migration fails closed on a file that is older than
            // its seal record; only the owner's re-seal accepts it.
            let decode = |kind: FileKind, name: &str, file: &VaultFile| {
                if mode == RewriteMode::Reseal {
                    let safe = Self::sanitize_name(name)?;
                    decrypt_vault(
                        file,
                        &old_key,
                        &FileContext { kind, name: &safe },
                        config.version,
                    )
                } else {
                    Self::open_with(&config, kind, name, file, &old_key)
                }
            };
            let recorded = |kind: FileKind, name: &str| {
                config
                    .vault_set
                    .as_ref()
                    .and_then(|seal| seal.entries.get(&seal_entry_key(kind, name)))
                    .map(|entry| entry.generation)
                    .unwrap_or(0)
            };
            let names = self.try_list_vaults()?;
            #[allow(clippy::type_complexity, reason = "used once, right here")]
            let mut decoded: Vec<(String, BTreeMap<String, SecretEntry>, Option<String>, u64)> =
                Vec::with_capacity(names.len());
            for name in &names {
                let file = self.load_vault_file(name)?.ok_or_else(|| {
                    VaultError::VaultCorrupt(name.clone(), "vault vanished during rekey".into())
                })?;
                let mut entries = BTreeMap::new();
                for (k, v) in decode(FileKind::Vault, name, &file)? {
                    entries.insert(k.clone(), SecretEntry::from_value(&k, &v)?);
                }
                let previous = file
                    .generation
                    .unwrap_or(0)
                    .max(recorded(FileKind::Vault, name));
                decoded.push((name.clone(), entries, file.label.clone(), previous));
            }
            // history/ and trash/ are encrypted under the same master key.
            // Leaving them behind would make history/rollback unusable.
            #[allow(clippy::type_complexity, reason = "used once, right here")]
            let mut sidecars: Vec<(
                PathBuf,
                FileKind,
                String,
                serde_json::Map<String, serde_json::Value>,
                u64,
            )> = Vec::new();
            for (dir, kind) in [
                (self.history_dir(), FileKind::History),
                (self.trash_dir(), FileKind::Trash),
            ] {
                for path in Self::vault_files_in(&dir)? {
                    let raw = fs::read_to_string(&path)?;
                    let file: VaultFile = serde_json::from_str(&raw).map_err(|e| {
                        VaultError::VaultCorrupt(path.display().to_string(), e.to_string())
                    })?;
                    let stem = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| {
                            VaultError::VaultCorrupt(
                                path.display().to_string(),
                                "invalid sidecar file name".into(),
                            )
                        })?
                        .to_string();
                    let map = decode(kind, &stem, &file)?;
                    let previous = file.generation.unwrap_or(0).max(recorded(kind, &stem));
                    sidecars.push((path, kind, stem, map, previous));
                }
            }

            let new_salt = generate_salt();
            let kdf = KdfParams::current();
            let new_key = crate::crypto::derive_key_with(new_password, &new_salt, &kdf)?;
            let new_verifier = create_verifier(&new_key)?;
            // Seal every rewritten file at a new generation. Records of
            // removed files are not carried over: under the fresh salt no
            // older copy decrypts at all.
            let mut sealed_vaults = Vec::with_capacity(decoded.len());
            let mut seal_entries = BTreeMap::new();
            for (name, entries, label, previous) in &decoded {
                let generation = next_generation_after(*previous);
                let safe = Self::sanitize_name(name)?;
                let file = encrypt_vault(
                    &Self::encode_entries(entries),
                    &new_key,
                    &FileContext::vault(&safe),
                    label.as_deref(),
                    generation,
                )?;
                seal_entries.insert(
                    seal_entry_key(FileKind::Vault, &safe),
                    SealEntry {
                        generation,
                        deleted: false,
                    },
                );
                sealed_vaults.push((safe, file));
            }
            let mut sealed_sidecars = Vec::with_capacity(sidecars.len());
            for (path, kind, stem, map, previous) in &sidecars {
                let generation = next_generation_after(*previous);
                let file = encrypt_vault(
                    map,
                    &new_key,
                    &FileContext {
                        kind: *kind,
                        name: stem,
                    },
                    None,
                    generation,
                )?;
                seal_entries.insert(
                    seal_entry_key(*kind, stem),
                    SealEntry {
                        generation,
                        deleted: false,
                    },
                );
                sealed_sidecars.push((path.clone(), file));
            }
            let new_config = VaultConfig {
                version: STORE_VERSION,
                salt: new_salt,
                verifier: new_verifier,
                created_at: config.created_at.clone(),
                backup: config.backup.clone(),
                auto_lock_minutes: config.auto_lock_minutes,
                kdf: Some(kdf),
                vault_set: Some(make_seal(&new_key, seal_entries, config.auto_lock_minutes)),
            };

            // The state marker is written last: a partially created snapshot
            // has no marker and recovery knows nothing live was touched.
            if let Err(e) = self.snapshot_to(&backup_dir, &config) {
                let _ = remove_dir_durable(&backup_dir);
                return Err(e);
            }
            // Write-ahead audit: no re-encryption without its record.
            let audited = match mode {
                RewriteMode::Migrate => self.audit_unlocked(
                    "FORMAT_MIGRATION",
                    &format!(
                        "{} vault(s) re-encrypted into the authenticated format {STORE_VERSION}",
                        decoded.len()
                    ),
                ),
                RewriteMode::Rekey => self.audit_unlocked(
                    "REKEY",
                    &format!(
                        "{} vault(s) re-encrypted under a new master password",
                        decoded.len()
                    ),
                ),
                RewriteMode::Reseal => self.audit_unlocked(
                    "INTEGRITY_ACCEPT",
                    &format!(
                        "owner accepted the current files: {} vault(s) and {} sidecar(s) re-sealed under a fresh salt",
                        decoded.len(),
                        sidecars.len()
                    ),
                ),
            };
            if let Err(e) = audited {
                let _ = remove_dir_durable(&backup_dir);
                return Err(e);
            }

            let applied = (|| -> Result<()> {
                self.ensure_dirs()?;
                for (safe, file) in &sealed_vaults {
                    Self::write_secure(
                        &self.vault_path(safe)?,
                        &serde_json::to_string_pretty(file)?,
                    )?;
                }
                for (path, file) in &sealed_sidecars {
                    Self::write_secure(path, &serde_json::to_string_pretty(file)?)?;
                }
                // A policy file sealed under the old key is re-sealed under
                // the new one (the snapshot holds the old seal for rollback).
                self.reseal_owner_policy_unlocked(&old_key, &new_key)?;
                // So is the executable pin file; an unsealed or invalid one
                // is left as it is (re-sealing it would authorize an edit).
                crate::exec_pins::reseal(&self.dir, &old_key, &new_key)?;
                // Commit last: until this write lands the old password still
                // verifies and the snapshot is authoritative.
                self.save_config_unlocked(&new_config)
            })();

            match applied {
                Ok(()) => {
                    // The anchor MAC follows the master key.
                    if let Err(e) = self.reanchor_audit_unlocked(&new_key) {
                        eprintln!("⚠ Vaultly: could not re-anchor the audit log: {e}");
                    }
                    Self::finish_snapshot(&backup_dir, STATE_COMMITTED)?;
                    Ok(decoded.len())
                }
                // Never discard a failed rollback: a half-rekeyed store is a
                // data-loss incident and the caller needs to know both
                // failures. The in_progress snapshot then stays for the next
                // unlock to retry.
                Err(e) => match self.restore_from_unlocked(&backup_dir) {
                    Ok(()) => {
                        Self::finish_snapshot(&backup_dir, STATE_ROLLED_BACK)?;
                        Err(e)
                    }
                    Err(restore_err) => Err(VaultError::Policy(format!(
                        "rekey failed ({e}); rollback ALSO failed ({restore_err})"
                    ))),
                },
            }
        })
    }

    /// Regular `*.vault` files directly inside `dir`, sorted. Symlinks and
    /// other non-regular entries are skipped — the same rule
    /// [`VaultStore::try_list_vaults`] applies, so snapshots, rollback and
    /// listing always see the same set. A missing directory is empty; any
    /// other read error is propagated.
    fn vault_files_in(dir: &Path) -> Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry
                    .path()
                    .extension()
                    .map(|x| x == "vault")
                    .unwrap_or(false)
            {
                paths.push(entry.path());
            }
        }
        paths.sort();
        Ok(paths)
    }

    /// Snapshot config plus vaults/, history/ and trash/ under `dir`, each
    /// with private modes, record the config generation, and write the
    /// `state` marker last.
    fn snapshot_to(&self, dir: &Path, config: &VaultConfig) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        create_private_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let config_raw = fs::read_to_string(self.config_path())?;
        Self::write_secure(&dir.join("config.json"), &config_raw)?;

        for (source, target) in [
            (self.vaults_dir(), dir.join("vaults")),
            (self.history_dir(), dir.join("history")),
            (self.trash_dir(), dir.join("trash")),
        ] {
            create_private_dir_all(&target)?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
            for path in Self::vault_files_in(&source)? {
                let file_name = path
                    .file_name()
                    .ok_or_else(|| VaultError::Policy("invalid snapshot source name".into()))?;
                let raw = fs::read_to_string(&path)?;
                Self::write_secure(&target.join(file_name), &raw)?;
            }
        }
        // The owner policy seal is keyed from the master key, so a rekey
        // rewrites it: keep the old one (or record that there was none).
        match fs::read_to_string(self.owner_policy_mac_path()) {
            Ok(mac) => Self::write_secure(&dir.join(POLICY_MAC_SNAPSHOT), &mac)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::write_secure(&dir.join(POLICY_MAC_SNAPSHOT_ABSENT), "")?
            }
            Err(e) => return Err(e.into()),
        }
        match fs::read_to_string(crate::exec_pins::pins_path(&self.dir)) {
            Ok(raw) => Self::write_secure(&dir.join(PINS_SNAPSHOT), &raw)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::write_secure(&dir.join(PINS_SNAPSHOT_ABSENT), "")?
            }
            Err(e) => return Err(e.into()),
        }
        Self::write_secure(&dir.join("generation"), &config_generation(config))?;
        Self::write_snapshot_state(dir, STATE_IN_PROGRESS)?;
        sync_dir(parent_dir(dir))?;
        Ok(())
    }

    /// Restore a snapshot written by [`VaultStore::snapshot_to`]. Called on
    /// rekey rollback and from startup recovery. Every snapshotted file is
    /// read first, so a damaged snapshot fails before anything live is
    /// touched; then files created by the failed transaction that are not in
    /// the snapshot are removed, every snapshotted file is written back, and
    /// config is committed last.
    fn restore_from_unlocked(&self, dir: &Path) -> Result<()> {
        let config_raw = fs::read_to_string(dir.join("config.json"))?;
        let mut plan = Vec::new();
        for (target, source) in [
            (self.vaults_dir(), dir.join("vaults")),
            (self.history_dir(), dir.join("history")),
            (self.trash_dir(), dir.join("trash")),
        ] {
            let mut copies = Vec::new();
            for path in Self::vault_files_in(&source)? {
                let file_name = path
                    .file_name()
                    .ok_or_else(|| VaultError::Policy("invalid snapshot file name".into()))?
                    .to_os_string();
                copies.push((file_name, fs::read_to_string(&path)?));
            }
            plan.push((target, copies));
        }
        // None: a snapshot from before the seal was snapshotted; leave the
        // live seal alone.
        let policy_mac: Option<Option<String>> =
            match fs::read_to_string(dir.join(POLICY_MAC_SNAPSHOT)) {
                Ok(mac) => Some(Some(mac)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => dir
                    .join(POLICY_MAC_SNAPSHOT_ABSENT)
                    .exists()
                    .then_some(None),
                Err(e) => return Err(e.into()),
            };
        // Same shape for the executable pin file (None: an older snapshot).
        let pins: Option<Option<String>> = match fs::read_to_string(dir.join(PINS_SNAPSHOT)) {
            Ok(raw) => Some(Some(raw)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                dir.join(PINS_SNAPSHOT_ABSENT).exists().then_some(None)
            }
            Err(e) => return Err(e.into()),
        };
        for (target, copies) in &plan {
            let saved_names: BTreeSet<&std::ffi::OsString> =
                copies.iter().map(|(name, _)| name).collect();
            for path in Self::vault_files_in(target)? {
                if let Some(name) = path.file_name() {
                    if !saved_names.contains(&name.to_os_string()) {
                        fs::remove_file(&path)?;
                    }
                }
            }
            for (name, raw) in copies {
                Self::write_secure(&target.join(name), raw)?;
            }
            sync_dir(target)?;
        }
        match policy_mac {
            Some(Some(mac)) => {
                crate::policy::write_private_atomic(&self.owner_policy_mac_path(), mac.as_bytes())?
            }
            Some(None) => match fs::remove_file(self.owner_policy_mac_path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            },
            None => {}
        }
        let pins_path = crate::exec_pins::pins_path(&self.dir);
        match pins {
            Some(Some(raw)) => crate::policy::write_private_atomic(&pins_path, raw.as_bytes())?,
            Some(None) => match fs::remove_file(&pins_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            },
            None => {}
        }
        Self::write_secure(&self.config_path(), &config_raw)?;
        Ok(())
    }

    /// The owner's agent policy file (`agent-policy.json`).
    pub fn owner_policy_path(&self) -> PathBuf {
        self.dir.join("agent-policy.json")
    }

    fn owner_policy_mac_path(&self) -> PathBuf {
        crate::policy::policy_mac_path(&self.owner_policy_path())
    }

    /// Re-seal `agent-policy.json` under `new_key` when its seal verifies
    /// under `old_key` (rekey and format migration change the master key).
    /// An unsealed or invalid file is left as it is: re-sealing it would
    /// turn an edit nobody authorized into an owner grant.
    fn reseal_owner_policy_unlocked(&self, old_key: &[u8], new_key: &[u8]) -> Result<()> {
        let path = self.owner_policy_path();
        crate::policy::with_policy_lock(&path, || {
            let mac_path = crate::policy::policy_mac_path(&path);
            let (Ok(bytes), Ok(mac)) = (fs::read(&path), fs::read_to_string(&mac_path)) else {
                return Ok(());
            };
            if crate::policy::verify_owner_mac(
                old_key,
                crate::policy::POLICY_MAC_PURPOSE,
                &bytes,
                &mac,
            ) {
                let sealed =
                    crate::policy::owner_mac(new_key, crate::policy::POLICY_MAC_PURPOSE, &bytes);
                crate::policy::write_private_atomic(&mac_path, sealed.as_bytes())?;
            }
            Ok(())
        })
    }

    // ─── Vault CRUD ───────────────────────────────────────

    fn load_vault_file(&self, name: &str) -> Result<Option<VaultFile>> {
        let p = self.vault_path(name)?;
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
            // Listing, snapshots and rollback only handle regular files; a
            // symlinked vault would be rewritten as a regular file and then
            // deleted by a rollback. Refuse it with a clear error instead.
            Ok(meta) if !meta.file_type().is_file() => {
                return Err(VaultError::VaultCorrupt(
                    name.to_string(),
                    "the vault file is a symlink or not a regular file; Vaultly does not follow it"
                        .into(),
                ))
            }
            Ok(_) => {}
        }
        let raw = fs::read_to_string(&p)?;
        Ok(serde_json::from_str(&raw).map(Some)?)
    }

    /// Write a sealed vault file and record its generation. Only call from a
    /// transaction that already holds the store lock.
    fn save_vault_file_unlocked(&self, name: &str, vault: &VaultFile, key: &[u8]) -> Result<()> {
        self.write_sealed_unlocked(FileKind::Vault, name, vault, key)
    }

    /// The label of vault `name`, read from a file that decrypts (format 4
    /// authenticates the label). `None` when the vault does not exist.
    fn authenticated_label(&self, name: &str, key: &[u8]) -> Result<Option<String>> {
        match self.load_vault_file(name)? {
            Some(file) => {
                self.open(FileKind::Vault, name, &file, key)?;
                Ok(file.label)
            }
            None => Ok(None),
        }
    }

    /// Non-secret human-readable label for a vault (used for Cloudflare
    /// account aliases). `None` when unset or the vault doesn't exist. The
    /// label is authenticated with the vault's ciphertext, so the key is
    /// needed and an edited label fails as tampering.
    pub fn get_vault_label(&self, name: &str, key: &[u8]) -> Result<Option<String>> {
        self.with_read_lock(|| self.authenticated_label(name, key))
    }

    /// Set or clear a vault's label. The vault is re-sealed, because the
    /// label is part of its associated data.
    pub fn set_vault_label(&self, name: &str, label: Option<String>, key: &[u8]) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let file = self
                .load_vault_file(name)?
                .ok_or_else(|| VaultError::VaultNotFound(name.to_string()))?;
            let map = self.open(FileKind::Vault, name, &file, key)?;
            let sealed = self.seal(FileKind::Vault, name, &map, key, label.as_deref())?;
            self.save_vault_file_unlocked(name, &sealed, key)
        })
    }

    /// Get all secrets from a vault (decrypted) as plain string values.
    /// Missing vault → empty map. Values are extracted from either v1 (bare
    /// string) or v2 (`SecretEntry`) storage encoding.
    pub fn get_secrets(
        &self,
        name: &str,
        key: &[u8],
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let entries = self.get_secret_entries(name, key)?;
        let mut out = serde_json::Map::new();
        for (k, e) in entries {
            out.insert(k, serde_json::Value::String(e.value));
        }
        Ok(out)
    }

    /// Decode a vault into full `SecretEntry` objects (value + timestamps;
    /// both v1 and v2 encodings). Missing vault → empty map.
    pub fn get_secret_entries(
        &self,
        name: &str,
        key: &[u8],
    ) -> Result<BTreeMap<String, SecretEntry>> {
        self.with_read_lock(|| {
            let map = match self.load_vault_file(name)? {
                Some(file) => self.open(FileKind::Vault, name, &file, key)?,
                None => return Ok(BTreeMap::new()),
            };
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), SecretEntry::from_value(&k, &v)?);
            }
            Ok(out)
        })
    }

    /// Agent-safe per-key metadata (timestamps + expiry, no values).
    pub fn get_secret_meta(&self, name: &str, key: &[u8]) -> Result<BTreeMap<String, SecretMeta>> {
        let now = chrono::Utc::now();
        let entries = self.get_secret_entries(name, key)?;
        let mut out = BTreeMap::new();
        for (k, e) in entries {
            out.insert(k.clone(), SecretMeta::from_entry(&k, &e, &now));
        }
        Ok(out)
    }

    pub fn vault_exists(&self, name: &str) -> Result<bool> {
        Ok(self.vault_path(name)?.exists())
    }

    /// Path of the persistent killswitch marker. Present ⟹ vault operations
    /// are disabled (written by `vaultly kill`; cleared only by the owner's
    /// `vaultly unlock` re-open step).
    pub fn killswitch_path(&self) -> PathBuf {
        self.dir.join("killswitch")
    }

    pub fn is_killed(&self) -> bool {
        self.killswitch_path().exists()
    }

    /// Create the killswitch marker durably (private temp file, rename,
    /// directory fsync). Every failure is returned: a marker that was not
    /// written stops no other process.
    pub fn set_killed(&self) -> Result<()> {
        self.ensure_dirs()?;
        Self::write_secure(&self.killswitch_path(), "killswitch\n")?;
        Ok(())
    }

    pub fn clear_killed(&self) -> Result<()> {
        let p = self.killswitch_path();
        if p.exists() {
            remove_file_durable(&p)?;
        }
        Ok(())
    }

    pub fn get_secret(
        &self,
        vault_name: &str,
        secret_key: &str,
        key: &[u8],
    ) -> Result<Option<String>> {
        let secrets = self.get_secrets(vault_name, key)?;
        Ok(secrets
            .get(secret_key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()))
    }

    pub fn set_secret(
        &self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        key: &[u8],
    ) -> Result<()> {
        self.set_secret_ex(vault_name, secret_key, value, None, key)
    }

    /// Set a secret with an optional expiry (RFC 3339). Preserves `created_at`
    /// on update; bumps `updated_at`. The load/decrypt/modify/encrypt/write
    /// transaction (including history and audit) happens under one store lock.
    pub fn set_secret_ex(
        &self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        expires_at: Option<&str>,
        key: &[u8],
    ) -> Result<()> {
        // Every new expiry is validated RFC 3339 and normalized to UTC, so a
        // typo can never silently disable the expiry gate.
        let expires_at = expires_at.map(normalize_expiry).transpose()?;
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.set_secret_ex_unlocked(
                vault_name,
                secret_key,
                value,
                expires_at.as_deref(),
                false,
                key,
            )
        })
    }

    /// Store a made-up credential as a trap, in place of an earlier trap of
    /// that name. A real credential is never replaced. The caller writes the
    /// error to the audit log, so it must not say what this is about.
    pub fn add_trap(
        &self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        key: &[u8],
    ) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            if self
                .get_secret_entries(vault_name, key)?
                .get(secret_key)
                .is_some_and(|entry| !entry.is_trap())
            {
                return Err(VaultError::InvalidRequest(format!(
                    "'{secret_key}' already exists in vault '{vault_name}'"
                )));
            }
            self.remove_trap_unlocked(vault_name, secret_key, key)?;
            self.set_secret_ex_unlocked(vault_name, secret_key, value, None, true, key)
        })
    }

    /// Take the mark off every copy of a trap, current, earlier and deleted,
    /// and move the current one to the trash like any other credential. A
    /// real credential that took the name since then stays. Returns whether
    /// there was a trap.
    pub fn remove_trap(&self, vault_name: &str, secret_key: &str, key: &[u8]) -> Result<bool> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.remove_trap_unlocked(vault_name, secret_key, key)
        })
    }

    fn remove_trap_unlocked(&self, vault_name: &str, secret_key: &str, key: &[u8]) -> Result<bool> {
        let mut found = self
            .get_secret_entries(vault_name, key)?
            .get(secret_key)
            .is_some_and(SecretEntry::is_trap);
        if found {
            self.delete_secret_unlocked(vault_name, secret_key, key)?;
        }
        for kind in [FileKind::History, FileKind::Trash] {
            let mut map = self.load_sidecar_for_write(kind, vault_name, key)?;
            let mut changed = false;
            let copies = map.get_mut(secret_key).and_then(|v| v.as_array_mut());
            for item in copies.into_iter().flatten() {
                let in_trash = item.get("entry").is_some();
                let stored = if in_trash { &mut item["entry"] } else { item };
                let mut entry = SecretEntry::from_value(secret_key, stored)?;
                if entry.is_trap() {
                    entry.set_trap(false);
                    *stored = entry.to_value();
                    changed = true;
                }
            }
            if changed {
                self.save_sidecar(kind, vault_name, &map, key)?;
            }
            found |= changed;
        }
        Ok(found)
    }

    fn set_secret_ex_unlocked(
        &self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        expires_at: Option<&str>,
        trap: bool,
        key: &[u8],
    ) -> Result<()> {
        Self::validate_key_name(secret_key)?;
        Self::validate_value(value)?;
        let now = now_iso();
        let mut entries = self.get_secret_entries(vault_name, key)?;
        let (mut next, previous) = match entries.get(secret_key) {
            Some(existing) => (
                SecretEntry {
                    value: value.to_string(),
                    created_at: existing.created_at.clone(),
                    updated_at: now.clone(),
                    expires_at: expires_at.map(|s| s.to_string()),
                },
                Some(existing.clone()),
            ),
            None => (
                SecretEntry {
                    value: value.to_string(),
                    created_at: now.clone(),
                    updated_at: now.clone(),
                    expires_at: expires_at.map(|s| s.to_string()),
                },
                None,
            ),
        };
        if trap {
            next.set_trap(true);
        }
        // A lost history copy is a lost previous value: abort the write
        // rather than report success without it.
        if let Some(prev) = previous {
            self.append_secret_history_unlocked(vault_name, secret_key, &prev, key)?;
        }
        entries.insert(secret_key.to_string(), next);
        let file = self.seal_vault(vault_name, &Self::encode_entries(&entries), key)?;
        self.audit_unlocked("SET", &format!("{}/{}", vault_name, secret_key))?;
        self.save_vault_file_unlocked(vault_name, &file, key)?;
        Ok(())
    }

    /// Replace the value of an existing secret (a rotation). Unlike
    /// [`set_secret_ex`](Self::set_secret_ex) this never creates a vault or a
    /// key: a missing vault is `VaultNotFound`, a missing key
    /// `SecretNotFound`. The previous version goes to history first.
    /// Returns the expiry the rotated secret now carries.
    pub fn rotate_secret(
        &self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        expiry: &RotationExpiry,
        key: &[u8],
    ) -> Result<Option<String>> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            Self::validate_key_name(secret_key)?;
            Self::validate_value(value)?;
            if !self.vault_path(vault_name)?.exists() {
                return Err(VaultError::VaultNotFound(vault_name.to_string()));
            }
            let mut entries = self.get_secret_entries(vault_name, key)?;
            let Some(existing) = entries.get(secret_key).cloned() else {
                return Err(VaultError::SecretNotFound(
                    secret_key.to_string(),
                    vault_name.to_string(),
                ));
            };
            let now = chrono::Utc::now();
            let expires_at = match expiry {
                RotationExpiry::At(at) => Some(at.clone()),
                RotationExpiry::Clear => None,
                RotationExpiry::CarryForward => {
                    carried_expiry(&existing, now).map_err(|reason| {
                        VaultError::InvalidRequest(format!(
                            "{vault_name}/{secret_key}: {reason}; give a new expiry (CLI: --ttl, --expires or --no-expiry; MCP: ttlSeconds or expiresAt)"
                        ))
                    })?
                }
            };
            self.append_secret_history_unlocked(vault_name, secret_key, &existing, key)?;
            let stamp = now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            entries.insert(
                secret_key.to_string(),
                SecretEntry {
                    value: value.to_string(),
                    created_at: existing.created_at.clone(),
                    updated_at: stamp,
                    expires_at: expires_at.clone(),
                },
            );
            let file = self.seal_vault(vault_name, &Self::encode_entries(&entries), key)?;
            self.audit_unlocked("ROTATE", &format!("{}/{}", vault_name, secret_key))?;
            self.save_vault_file_unlocked(vault_name, &file, key)?;
            Ok(expires_at)
        })
    }

    /// Prove that [`store_rotated`](Self::store_rotated) can work, before a
    /// provider changes the credentials `names`: they exist, `key` is
    /// current, and the vault and its history can be written. Both files are
    /// written again with what they hold.
    pub fn check_rotation(&self, vault_name: &str, names: &[String], key: &[u8]) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let entries = self.get_secret_entries(vault_name, key)?;
            if let Some(missing) = names.iter().find(|name| !entries.contains_key(*name)) {
                return Err(VaultError::SecretNotFound(
                    missing.clone(),
                    vault_name.to_string(),
                ));
            }
            self.ensure_dirs()?;
            let history = self.load_sidecar_for_write(FileKind::History, vault_name, key)?;
            if !history.is_empty() {
                self.save_sidecar(FileKind::History, vault_name, &history, key)?;
            }
            let file = self.seal_vault(vault_name, &Self::encode_entries(&entries), key)?;
            self.save_vault_file_unlocked(vault_name, &file, key)
        })
    }

    /// Store values that a provider has already changed, all of them in one
    /// write. Unlike [`rotate_secret`](Self::rotate_secret) nothing that can
    /// be done without stops it, because the value exists nowhere else: a
    /// lifetime that cannot be carried forward is dropped, and a failed audit
    /// entry is reported on stderr (the caller recorded the intent before).
    pub fn store_rotated(
        &self,
        vault_name: &str,
        values: &[(String, Zeroizing<String>)],
        key: &[u8],
    ) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let mut entries = self.get_secret_entries(vault_name, key)?;
            let now = chrono::Utc::now();
            for (name, value) in values {
                Self::validate_value(value)?;
                let Some(existing) = entries.get(name).cloned() else {
                    return Err(VaultError::SecretNotFound(
                        name.clone(),
                        vault_name.to_string(),
                    ));
                };
                // An earlier attempt may have got this far.
                let history = self.get_secret_history(vault_name, name, key)?;
                if history.last() != Some(&existing) {
                    self.append_secret_history_unlocked(vault_name, name, &existing, key)?;
                }
                entries.insert(
                    name.clone(),
                    SecretEntry {
                        value: value.to_string(),
                        expires_at: carried_expiry(&existing, now).unwrap_or_default(),
                        created_at: existing.created_at,
                        updated_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                    },
                );
            }
            let file = self.seal_vault(vault_name, &Self::encode_entries(&entries), key)?;
            self.save_vault_file_unlocked(vault_name, &file, key)?;
            for (name, _) in values {
                if let Err(e) = self.audit_unlocked("ROTATE", &format!("{vault_name}/{name}")) {
                    eprintln!("⚠ Vaultly: failed to write audit entry: {e}");
                }
            }
            Ok(())
        })
    }

    pub fn delete_secret(&self, vault_name: &str, secret_key: &str, key: &[u8]) -> Result<bool> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.delete_secret_unlocked(vault_name, secret_key, key)
        })
    }

    fn delete_secret_unlocked(
        &self,
        vault_name: &str,
        secret_key: &str,
        key: &[u8],
    ) -> Result<bool> {
        let mut entries = self.get_secret_entries(vault_name, key)?;
        let removed = match entries.remove(secret_key) {
            Some(e) => e,
            None => return Ok(false),
        };
        // Preserve the deleted value in history so it can be restored.
        self.append_secret_history_unlocked(vault_name, secret_key, &removed, key)?;
        // Soft-delete: move into trash for recovery.
        let trash_entry = TrashEntry {
            key: secret_key.to_string(),
            entry: removed.clone(),
            deleted_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };
        self.trash_secret_unlocked(vault_name, &trash_entry, key)?;
        let file = self.seal_vault(vault_name, &Self::encode_entries(&entries), key)?;
        self.audit_unlocked("DELETE", &format!("{}/{}", vault_name, secret_key))?;
        self.save_vault_file_unlocked(vault_name, &file, key)?;
        Ok(true)
    }

    // ─── Secret version history ───────────────────────────

    /// Read the version history for one secret (oldest → newest). Empty if none.
    pub fn get_secret_history(
        &self,
        vault_name: &str,
        secret_key: &str,
        key: &[u8],
    ) -> Result<Vec<SecretEntry>> {
        let p = self.history_path(vault_name)?;
        // One lock for the file and its seal record: a write in between
        // would look like tampering.
        let map = self.with_read_lock(|| {
            if !p.exists() {
                return Ok(serde_json::Map::new());
            }
            let raw = fs::read_to_string(&p)?;
            let file: crate::crypto::VaultFile = serde_json::from_str(&raw)
                .map_err(|e| VaultError::ConfigCorrupt(format!("history: {e}")))?;
            self.open(FileKind::History, vault_name, &file, key)
        })?;
        let arr = match map.get(secret_key) {
            Some(serde_json::Value::Array(a)) => a.clone(),
            _ => return Ok(Vec::new()),
        };
        let mut out = Vec::new();
        for v in arr {
            if let Ok(e) = serde_json::from_value::<SecretEntry>(v) {
                out.push(e);
            }
        }
        Ok(out)
    }

    /// Append one entry to a secret's version history.
    pub fn append_secret_history(
        &self,
        vault_name: &str,
        secret_key: &str,
        entry: &SecretEntry,
        key: &[u8],
    ) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.append_secret_history_unlocked(vault_name, secret_key, entry, key)
        })
    }

    /// Load a history or trash sidecar for a write. An unreadable file is an
    /// error; a sidecar that no longer parses or decrypts with the current
    /// key (the caller has verified the key) is renamed aside as
    /// `<name>.vault.corrupt-<ms>`, reported and audited, and the write
    /// continues with an empty sidecar instead of failing forever.
    /// Caller holds the store lock.
    fn load_sidecar_for_write(
        &self,
        kind: FileKind,
        vault_name: &str,
        key: &[u8],
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let (path, label) = match kind {
            FileKind::History => (self.history_path(vault_name)?, "history"),
            FileKind::Trash => (self.trash_path(vault_name)?, "trash"),
            FileKind::Vault => {
                return Err(VaultError::Policy(
                    "a vault file is not a sidecar".to_string(),
                ))
            }
        };
        let path = path.as_path();
        let kind_label = label;
        let raw = match fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(serde_json::Map::new()),
            Err(e) => return Err(e.into()),
        };
        // Context-bound decrypt (v3 associated data): a sidecar copied from
        // another vault or kind fails here and is quarantined, never read.
        let decoded = serde_json::from_str::<VaultFile>(&raw)
            .map_err(|e| VaultError::ConfigCorrupt(format!("{kind_label}: {e}")))
            .and_then(|file| self.open(kind, vault_name, &file, key));
        match decoded {
            Ok(map) => Ok(map),
            // An older copy is tampering, not damage: fail closed instead of
            // moving it aside and carrying on.
            Err(e @ VaultError::Tampered(_)) => Err(e),
            Err(e) => {
                let aside = PathBuf::from(format!(
                    "{}.corrupt-{}",
                    path.display(),
                    chrono::Utc::now().timestamp_millis()
                ));
                fs::rename(path, &aside)?;
                sync_dir(parent_dir(path))?;
                eprintln!(
                    "⚠ Vaultly: {kind_label} sidecar '{}' is unreadable ({e}); moved aside to '{}'",
                    path.display(),
                    aside.display()
                );
                self.audit_unlocked(
                    "SIDECAR_QUARANTINE",
                    &format!(
                        "{kind_label} {} moved aside: {e}",
                        path.file_name().unwrap_or_default().to_string_lossy()
                    ),
                )?;
                Ok(serde_json::Map::new())
            }
        }
    }

    /// Write (or, when empty, remove) a history or trash sidecar, keeping
    /// the vault-set seal in step. Caller holds the write lock.
    fn save_sidecar(
        &self,
        kind: FileKind,
        vault_name: &str,
        map: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<()> {
        let nonempty = map
            .values()
            .any(|v| v.as_array().map(|a| !a.is_empty()).unwrap_or(true));
        if !nonempty {
            return self.remove_sealed_unlocked(kind, vault_name, key);
        }
        let file = self.seal(kind, vault_name, map, key, None)?;
        self.write_sealed_unlocked(kind, vault_name, &file, key)
    }

    /// Unlocked history writer; the caller must hold the store lock.
    fn append_secret_history_unlocked(
        &self,
        vault_name: &str,
        secret_key: &str,
        entry: &SecretEntry,
        key: &[u8],
    ) -> Result<()> {
        self.ensure_dirs()?;
        // Load existing history map (key -> array of entries).
        let mut map = self.load_sidecar_for_write(FileKind::History, vault_name, key)?;
        let arr = map
            .entry(secret_key.to_string())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let serde_json::Value::Array(a) = arr {
            a.push(entry.to_value());
            // Cap history per key. The oldest version is kept and the
            // second-oldest evicted, so repeated writes (e.g. by an agent with
            // `write`) can never push the original value out of history.
            while a.len() > MAX_HISTORY_PER_KEY {
                a.remove(1);
            }
        }
        Self::cap_sidecar(&mut map, MAX_HISTORY_ENTRIES, "updatedAt", true);
        self.save_sidecar(FileKind::History, vault_name, &map, key)
    }

    /// Bound the total number of entries in a sidecar map (key -> array),
    /// dropping the entry with the oldest `ts_field` first. With
    /// `keep_first` (history) each key's first (original) version is kept
    /// while it has later ones: the oldest *second* entry is evicted instead,
    /// so bulk writes cannot push an original value out of history.
    fn cap_sidecar(
        map: &mut serde_json::Map<String, serde_json::Value>,
        max: usize,
        ts_field: &str,
        keep_first: bool,
    ) {
        let total = |m: &serde_json::Map<String, serde_json::Value>| {
            m.values()
                .map(|v| v.as_array().map(Vec::len).unwrap_or(0))
                .sum::<usize>()
        };
        let pick = |map: &serde_json::Map<String, serde_json::Value>, index: usize| {
            map.iter()
                .filter_map(|(k, v)| {
                    let item = v.as_array()?.get(index)?;
                    let ts = item
                        .get(ts_field)
                        .and_then(|t| t.as_str())
                        .unwrap_or("")
                        .to_string();
                    Some((ts, k.clone()))
                })
                .min()
                .map(|(_, k)| (k, index))
        };
        let mut excess = total(map).saturating_sub(max);
        while excess > 0 {
            // Each array is oldest-first.
            let victim = if keep_first {
                pick(map, 1).or_else(|| pick(map, 0))
            } else {
                pick(map, 0)
            };
            let Some((k, index)) = victim else { break };
            if let Some(serde_json::Value::Array(a)) = map.get_mut(&k) {
                a.remove(index);
                if a.is_empty() {
                    map.remove(&k);
                }
            }
            excess -= 1;
        }
    }

    /// Every value kept in vault `vault_name`'s history and trash sidecars.
    /// Redaction input only (never returned to callers that print). Fails if
    /// a sidecar exists but cannot be decoded.
    pub fn sidecar_values(&self, vault_name: &str, key: &[u8]) -> Result<Vec<String>> {
        Ok(self
            .sidecar_items(vault_name, key)?
            .iter()
            .filter_map(|(_, entry)| entry.get("value").unwrap_or(entry).as_str())
            .map(str::to_string)
            .collect())
    }

    /// Every credential kept in the history and trash sidecars, as stored,
    /// with its name.
    pub(crate) fn sidecar_items(
        &self,
        vault_name: &str,
        key: &[u8],
    ) -> Result<Vec<(String, serde_json::Value)>> {
        self.with_read_lock(|| {
            let mut items = Vec::new();
            for (kind, path) in [
                (FileKind::History, self.history_path(vault_name)?),
                (FileKind::Trash, self.trash_path(vault_name)?),
            ] {
                if !path.exists() {
                    continue;
                }
                let raw = fs::read_to_string(&path)?;
                let file: VaultFile = serde_json::from_str(&raw).map_err(|_| {
                    VaultError::VaultCorrupt(vault_name.to_string(), "unreadable sidecar".into())
                })?;
                for (name, list) in self.open(kind, vault_name, &file, key)? {
                    for item in list.as_array().into_iter().flatten() {
                        // History items are SecretEntry objects; trash items
                        // wrap one in `entry`.
                        let entry = item.get("entry").unwrap_or(item);
                        items.push((name.clone(), entry.clone()));
                    }
                }
            }
            Ok(items)
        })
    }

    /// Restore a previous version by index (0-based) as the current value.
    /// The history read and the follow-up write are one locked transaction.
    pub fn restore_secret_version(
        &self,
        vault_name: &str,
        secret_key: &str,
        index: usize,
        key: &[u8],
    ) -> Result<bool> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let history = self.get_secret_history(vault_name, secret_key, key)?;
            let entry = match history.get(index) {
                Some(e) => e.clone(),
                None => return Ok(false),
            };
            let expires_at = restored_expiry(entry.expires_at.as_deref());
            self.set_secret_ex_unlocked(
                vault_name,
                secret_key,
                &entry.value,
                expires_at.as_deref(),
                entry.is_trap(),
                key,
            )?;
            Ok(true)
        })
    }

    /// Delete a vault together with its history and trash sidecars, so no
    /// copy of its values can be resurrected (`vault_rollback`,
    /// `vault_trash_restore`) or inherited by a vault later re-created under
    /// the same name. One locked, audited (write-ahead) transaction.
    pub fn delete_vault(&self, name: &str, key: &[u8]) -> Result<bool> {
        let p = self.vault_path(name)?;
        let history = self.history_path(name)?;
        let trash = self.trash_path(name)?;
        self.with_write_lock(|| {
            if fs::symlink_metadata(&p).is_err() {
                return Ok(false);
            }
            // The seal records the removal, so the key must be current and
            // the seal intact, before the first file is removed.
            self.check_key_unlocked(key)?;
            verified_seal_entries(&self.read_config_raw()?, key)?;
            let purged: Vec<&str> = [(&history, "history"), (&trash, "trash")]
                .into_iter()
                .filter(|(path, _)| path.exists())
                .map(|(_, kind)| kind)
                .collect();
            self.audit_unlocked(
                "DELETE_VAULT",
                &format!("{name} (sidecars purged: {})", purged.join(",")),
            )?;
            // Tombstones make a reappearing old copy detectable.
            self.remove_sealed_unlocked(FileKind::Vault, name, key)?;
            for (path, kind) in [(&history, FileKind::History), (&trash, FileKind::Trash)] {
                if path.exists() {
                    self.remove_sealed_unlocked(kind, name, key)?;
                }
            }
            Ok(true)
        })
    }

    /// Vault names, or an error when the store lock cannot be acquired or the
    /// vaults directory cannot be read. A missing directory is an empty
    /// store. Only regular `*.vault` files count (see
    /// `vault_files_in`).
    pub fn try_list_vaults(&self) -> Result<Vec<String>> {
        self.with_read_lock(|| {
            let mut names: Vec<String> = Self::vault_files_in(&self.vaults_dir())?
                .into_iter()
                .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_string))
                .map(|s| s.trim_end_matches(".vault").to_string())
                .collect();
            names.sort();
            Ok(names)
        })
    }

    /// Display-only convenience over [`VaultStore::try_list_vaults`]. An error
    /// (store busy, unreadable directory) is reported on stderr instead of
    /// being shown as "no vaults". Callers whose result must be complete
    /// (backup, rekey, redaction) use `try_list_vaults`.
    pub fn list_vaults(&self) -> Vec<String> {
        match self.try_list_vaults() {
            Ok(names) => names,
            Err(e) => {
                eprintln!("⚠ Vaultly: could not list vaults ({e}); the list below is incomplete");
                Vec::new()
            }
        }
    }

    /// Every decrypted credential value in the store — current vaults, version
    /// history and trash — for the MCP response redactor. All-or-nothing: a
    /// lock timeout, an unreadable directory or a file that fails to decrypt
    /// is an error, never a silently smaller set. Internal redaction input
    /// only; never serialized.
    pub fn all_value_strings(&self, key: &[u8]) -> Result<Vec<Zeroizing<String>>> {
        fn collect(value: &serde_json::Value, out: &mut Vec<Zeroizing<String>>) {
            match value {
                serde_json::Value::String(s) => out.push(Zeroizing::new(s.clone())),
                serde_json::Value::Array(items) => {
                    for item in items {
                        collect(item, out);
                    }
                }
                // v2 entries keep the value under `value`; trash entries wrap
                // a whole entry under `entry`. Timestamps are not values.
                serde_json::Value::Object(map) => {
                    for field in ["value", "entry"] {
                        if let Some(inner) = map.get(field) {
                            collect(inner, out);
                        }
                    }
                }
                _ => {}
            }
        }
        self.with_read_lock(|| {
            let mut out = Vec::new();
            for (kind, dir) in [
                (FileKind::Vault, self.vaults_dir()),
                (FileKind::History, self.history_dir()),
                (FileKind::Trash, self.trash_dir()),
            ] {
                // Same file set as listing, snapshots and rekey: regular
                // `*.vault` files only (a symlink is never followed).
                for path in Self::vault_files_in(&dir)? {
                    let raw = fs::read_to_string(&path)?;
                    let file: VaultFile = serde_json::from_str(&raw).map_err(|e| {
                        VaultError::VaultCorrupt(
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                            format!("unreadable vault file ({:?})", e.classify()),
                        )
                    })?;
                    // Files are bound to their kind and (sanitized) name,
                    // which is the file stem.
                    let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
                        VaultError::ConfigCorrupt("vault file name is not valid UTF-8".into())
                    })?;
                    let map = self.open(kind, stem, &file, key)?;
                    for value in map.values() {
                        collect(value, &mut out);
                    }
                }
            }
            Ok(out)
        })
    }

    /// List secret keys in a vault (names only)
    pub fn list_keys(&self, vault_name: &str, key: &[u8]) -> Result<Vec<String>> {
        let secrets = self.get_secrets(vault_name, key)?;
        let mut keys: Vec<String> = secrets.keys().cloned().collect();
        keys.sort();
        Ok(keys)
    }

    // ─── Bulk Import ──────────────────────────────────────

    pub fn import_secrets(
        &self,
        vault_name: &str,
        entries: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<usize> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.import_secrets_unlocked(vault_name, entries, key)
        })
    }

    /// Unlocked import implementation; caller holds the store lock. Every
    /// overwritten value is kept in history first, exactly like a single
    /// `set`, so an import never destroys a previous value.
    fn import_secrets_unlocked(
        &self,
        vault_name: &str,
        entries: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<usize> {
        let now = now_iso();
        let mut secrets = self.get_secret_entries(vault_name, key)?;
        let count = entries.len();
        let mut overwritten: Vec<(String, SecretEntry)> = Vec::new();
        for (k, v) in entries {
            Self::validate_key_name(k)?;
            // Non-string values are stored as their JSON text, so validate the
            // final stored string, not only string inputs (MCP rejects
            // non-string values before reaching here).
            let value = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            Self::validate_value(&value)?;
            let next = match secrets.get(k) {
                Some(existing) => {
                    // An import must not destroy the value it replaces:
                    // keep the previous version restorable via rollback.
                    if existing.value != value {
                        overwritten.push((k.clone(), existing.clone()));
                    }
                    SecretEntry {
                        value,
                        created_at: existing.created_at.clone(),
                        updated_at: now.clone(),
                        expires_at: existing.expires_at.clone(),
                    }
                }
                None => SecretEntry::new(&value, &now),
            };
            secrets.insert(k.clone(), next);
        }
        for (k, previous) in &overwritten {
            self.append_secret_history_unlocked(vault_name, k, previous, key)?;
        }
        let file = self.seal_vault(vault_name, &Self::encode_entries(&secrets), key)?;
        self.audit_unlocked(
            "IMPORT",
            &format!(
                "{} ({} secrets, {} overwritten)",
                vault_name,
                count,
                overwritten.len()
            ),
        )?;
        self.save_vault_file_unlocked(vault_name, &file, key)?;
        Ok(count)
    }

    /// Restore full entries (from an encrypted export) into a vault in one
    /// locked write. Imported entries keep their expiry; when the vault
    /// already holds the key, the stricter (earlier) expiry wins, and the
    /// previous value goes to history.
    pub fn import_entries(
        &self,
        vault_name: &str,
        entries: &BTreeMap<String, SecretEntry>,
        key: &[u8],
    ) -> Result<usize> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let now = now_iso();
            let mut secrets = self.get_secret_entries(vault_name, key)?;
            let mut overwritten: Vec<(String, SecretEntry)> = Vec::new();
            for (k, imported) in entries {
                Self::validate_key_name(k)?;
                Self::validate_value(&imported.value)?;
                // Normalized when valid; a malformed one is kept verbatim and
                // reads as expired (fails closed).
                let imported_expiry = restored_expiry(imported.expires_at.as_deref());
                let expires_at = match secrets.get(k).and_then(|e| e.expires_at.clone()) {
                    None => imported_expiry,
                    Some(existing) => Some(match &imported_expiry {
                        Some(new) => earlier_rfc3339(&existing, new),
                        None => existing,
                    }),
                };
                let next = match secrets.get(k) {
                    Some(existing) => {
                        if existing.value != imported.value {
                            overwritten.push((k.clone(), existing.clone()));
                        }
                        SecretEntry {
                            value: imported.value.clone(),
                            created_at: existing.created_at.clone(),
                            updated_at: now.clone(),
                            expires_at,
                        }
                    }
                    None => {
                        let mut entry = SecretEntry::new(&imported.value, &now);
                        entry.expires_at = expires_at;
                        entry.set_trap(imported.is_trap());
                        entry
                    }
                };
                secrets.insert(k.clone(), next);
            }
            // A lost history copy is a lost previous value: fail the import.
            for (k, previous) in &overwritten {
                self.append_secret_history_unlocked(vault_name, k, previous, key)?;
            }
            let file = self.seal_vault(vault_name, &Self::encode_entries(&secrets), key)?;
            // Write-ahead audit: no import without its record.
            self.audit_unlocked(
                "IMPORT",
                &format!(
                    "{} ({} secrets, {} overwritten)",
                    vault_name,
                    entries.len(),
                    overwritten.len()
                ),
            )?;
            self.save_vault_file_unlocked(vault_name, &file, key)?;
            Ok(entries.len())
        })
    }

    /// Encode a `SecretEntry` map into v2 object values for the encrypted blob.
    fn encode_entries(
        entries: &BTreeMap<String, SecretEntry>,
    ) -> serde_json::Map<String, serde_json::Value> {
        entries
            .iter()
            .map(|(k, e)| (k.clone(), e.to_value()))
            .collect()
    }

    // ─── Backup / Restore (raw encrypted blobs) ───────────

    /// Checked backup enumeration: return every vault's encrypted blob, or an
    /// error if the store is busy or *any* vault is unreadable or malformed.
    /// Prefer [`VaultStore::backup_snapshot`] for backups, which also captures
    /// the matching config under the same lock.
    pub fn try_get_encrypted_vaults(&self) -> Result<serde_json::Map<String, serde_json::Value>> {
        self.with_read_lock(|| {
            let mut result = serde_json::Map::new();
            for name in self.try_list_vaults()? {
                let file = self.load_vault_file(&name)?.ok_or_else(|| {
                    VaultError::VaultCorrupt(
                        name.clone(),
                        "vault vanished during enumeration".into(),
                    )
                })?;
                Self::validate_vault_file(&name, &file)?;
                result.insert(name, serde_json::to_value(&file)?);
            }
            Ok(result)
        })
    }

    /// Config and every vault blob captured under one shared lock, so a
    /// concurrent rekey can never produce a backup whose config and vaults
    /// come from different key generations.
    pub fn backup_snapshot(
        &self,
    ) -> Result<(VaultConfig, serde_json::Map<String, serde_json::Value>)> {
        self.with_read_lock(|| {
            let config = self.load_config()?;
            let vaults = self.try_get_encrypted_vaults()?;
            Ok((config, vaults))
        })
    }

    /// Backwards-compatible wrapper with the original signature. Fails closed:
    /// on any unreadable/malformed vault it returns an *empty* map (never a
    /// partial backup) with a loud diagnostic. Callers that can propagate the
    /// error should use `try_get_encrypted_vaults`.
    pub fn get_encrypted_vaults(&self) -> serde_json::Map<String, serde_json::Value> {
        match self.try_get_encrypted_vaults() {
            Ok(vaults) => vaults,
            Err(e) => {
                eprintln!(
                    "⚠ Vaultly: backup enumeration failed; refusing to return partial data: {e}"
                );
                serde_json::Map::new()
            }
        }
    }

    fn validate_vault_file(name: &str, file: &VaultFile) -> Result<()> {
        if !matches!(file.version, 1..=crate::crypto::FORMAT_VERSION) {
            return Err(VaultError::VaultCorrupt(
                name.to_string(),
                format!("unsupported file version {}", file.version),
            ));
        }
        for (label, value) in [
            ("iv", &file.iv),
            ("authTag", &file.auth_tag),
            ("data", &file.data),
        ] {
            if hex::decode(value).is_err() {
                return Err(VaultError::VaultCorrupt(
                    name.to_string(),
                    format!("{label} is not valid hex"),
                ));
            }
        }
        // A short IV or tag would panic during decrypt before authentication.
        // Reject structurally invalid payloads at the restore boundary.
        if hex::decode(&file.iv).map(|v| v.len()) != Ok(IV_LENGTH) {
            return Err(VaultError::VaultCorrupt(
                name.to_string(),
                "iv has the wrong length".into(),
            ));
        }
        if hex::decode(&file.auth_tag).map(|v| v.len()) != Ok(AUTH_TAG_LENGTH) {
            return Err(VaultError::VaultCorrupt(
                name.to_string(),
                "authTag has the wrong length".into(),
            ));
        }
        Ok(())
    }

    /// Validate a backup's vault map before touching disk: unique sanitized
    /// names and structurally valid blobs.
    fn validate_restore_payload(
        vaults: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Vec<(String, VaultFile)>> {
        let mut files: Vec<(String, VaultFile)> = Vec::with_capacity(vaults.len());
        let mut destinations = BTreeSet::new();
        for (name, value) in vaults {
            let safe = Self::sanitize_name(name)?;
            if !destinations.insert(safe.clone()) {
                return Err(VaultError::VaultCorrupt(
                    safe,
                    "duplicate sanitized destination name".into(),
                ));
            }
            let file: VaultFile = serde_json::from_value(value.clone())
                .map_err(|e| VaultError::VaultCorrupt(safe.clone(), e.to_string()))?;
            Self::validate_vault_file(&safe, &file)?;
            files.push((safe, file));
        }
        Ok(files)
    }

    /// Refuse blobs in a format the store they are read under has been
    /// migrated past: a migrated store never reads weaker files again.
    fn check_restore_formats(files: &[(String, VaultFile)], store_version: u32) -> Result<()> {
        for (safe, file) in files {
            if !file_version_accepted(file.version, store_version) {
                return Err(VaultError::VaultCorrupt(
                    safe.clone(),
                    "this backup predates the store's authenticated vault format; restore it into a fresh VAULTLY_DIR (it carries its own config) and unlock there to migrate it".into(),
                ));
            }
        }
        Ok(())
    }

    /// Restore raw vault blobs that are encrypted under this store's current
    /// key (`key`): every blob is decrypted before anything is written, then
    /// re-sealed at a new generation through the snapshot protocol. Prefer
    /// [`VaultStore::restore_backup`], which also verifies the backup's KDF
    /// material and can re-encrypt from another key.
    pub fn restore_encrypted_vaults(
        &self,
        vaults: &serde_json::Map<String, serde_json::Value>,
        key: &[u8],
    ) -> Result<usize> {
        self.ensure_dirs()?;
        // Validate the entire payload BEFORE touching disk so a corrupt or
        // tampered backup can never leave a partially-restored store.
        let files = Self::validate_restore_payload(vaults)?;
        self.with_write_lock(|| {
            self.settle_pending_unlocked(None)?;
            self.check_key_unlocked(key)?;
            let config = self.read_config_raw()?;
            Self::check_restore_formats(&files, config.version)?;
            let restored = Self::decrypt_restore_files(&files, key, config.version, false)?;
            self.restore_files_unlocked(&restored, &[], key)
        })
    }

    /// Decrypt every restore blob with the key of the store it came from.
    /// Labels are carried over (authenticated for format-4 blobs).
    fn decrypt_restore_files(
        files: &[(String, VaultFile)],
        key: &[u8],
        store_version: u32,
        foreign_key: bool,
    ) -> Result<Vec<RestoredVault>> {
        let mut restored = Vec::with_capacity(files.len());
        for (name, file) in files {
            let map = decrypt_vault(file, key, &FileContext::vault(name), store_version).map_err(
                |_| {
                    VaultError::BackupConflict(format!(
                        "vault '{name}' does not decrypt with {} key",
                        if foreign_key {
                            "the backup's"
                        } else {
                            "this store's"
                        }
                    ))
                },
            )?;
            // Decode every entry now, so a malformed blob fails before
            // anything is written.
            for (k, v) in &map {
                SecretEntry::from_value(k, v)?;
            }
            restored.push(RestoredVault {
                name: name.clone(),
                map,
                label: file.label.clone(),
            });
        }
        Ok(restored)
    }

    /// Decrypt every file of a backup and hold it against the backup's own
    /// seal, which was taken with the files under one lock: it detects a file
    /// swapped for an older copy inside the backup.
    fn open_backup_files(
        files: &[(String, VaultFile)],
        config: Option<&VaultConfig>,
        key: &[u8],
        store_version: u32,
        foreign_key: bool,
    ) -> Result<Vec<RestoredVault>> {
        Self::check_restore_formats(files, store_version)?;
        let opened = Self::decrypt_restore_files(files, key, store_version, foreign_key)?;
        let Some(config) = config else {
            return Ok(opened);
        };
        let sealed = verified_seal_entries(config, key).map_err(|e| {
            VaultError::BackupConflict(format!("the backup's config was altered ({e})"))
        })?;
        if let Some(sealed) = sealed {
            for (name, file) in files {
                check_generation(&sealed, FileKind::Vault, name, file).map_err(|e| {
                    VaultError::BackupConflict(format!("the backup was altered ({e})"))
                })?;
            }
        }
        Ok(opened)
    }

    /// Open a backup in memory the way a restore would, with the backup's own
    /// master password, and list each vault with its credential names. Writes
    /// nothing and needs no store.
    pub fn check_backup(
        config: &VaultConfig,
        vaults: &serde_json::Map<String, serde_json::Value>,
        password: &str,
    ) -> Result<BTreeMap<String, Vec<String>>> {
        let files = Self::validate_restore_payload(vaults)?;
        config.check_supported()?;
        let key = config.derive_key(password)?;
        if !config.verify_key(&key) {
            return Err(VaultError::WrongPassword);
        }
        let opened = Self::open_backup_files(&files, Some(config), &key, config.version, false)?;
        Ok(opened
            .into_iter()
            .map(|vault| (vault.name, vault.map.keys().cloned().collect()))
            .collect())
    }

    /// What a restore of this payload would do, without a password and
    /// without writing anything: whether the backup's key matches the live
    /// store (otherwise it needs re-encryption with the backup's password),
    /// and which live vaults a `--replace` restore would remove.
    pub fn restore_preview(
        &self,
        backup_config: Option<&VaultConfig>,
        vaults: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<RestorePreview> {
        let files = Self::validate_restore_payload(vaults)?;
        self.with_read_lock(|| {
            if !self.is_initialized() {
                return Ok(RestorePreview {
                    initialized: false,
                    key_matches: true,
                    replace_removes: Vec::new(),
                });
            }
            let live = self.read_config_raw()?;
            let key_matches = backup_config
                .map(|backup| config_generation(backup) == config_generation(&live))
                .unwrap_or(true);
            let names: BTreeSet<&String> = files.iter().map(|(name, _)| name).collect();
            let replace_removes = self
                .try_list_vaults()?
                .into_iter()
                .filter(|name| !names.contains(name))
                .collect();
            Ok(RestorePreview {
                initialized: true,
                key_matches,
                replace_removes,
            })
        })
    }

    /// Verified restore of a backup payload, as one locked transaction:
    ///
    /// 1. settle (or refuse on) any interrupted restore/rekey;
    /// 2. the master password must verify against the config the vaults will
    ///    live under (the live config, or for an uninitialized store the
    ///    backup's config; a backup without config cannot be restored into
    ///    an uninitialized store);
    /// 3. a backup whose salt/verifier differ from the live config (another
    ///    store, or before `vaultly passwd`) is a conflict, unless
    ///    `options.backup_password` is given and verifies against the
    ///    backup's own config: then its blobs are decrypted with the backup's
    ///    key and re-encrypted under the live key (both passwords verified
    ///    before anything is decrypted);
    /// 4. every blob must decrypt, and must not be older than the backup's
    ///    own vault-set seal (an altered backup is refused);
    /// 5. only then is a fresh store's config installed, with the agent
    ///    policy that `vaultly init` writes, and the vaults are
    ///    re-sealed at new generations through the snapshot protocol. With
    ///    `options.replace`, live vaults that are not in the backup are
    ///    removed (with their history and trash) in the same transaction, so
    ///    the restored set replaces the live set instead of merging into it.
    pub fn restore_backup(
        &self,
        backup_config: Option<&VaultConfig>,
        vaults: &serde_json::Map<String, serde_json::Value>,
        password: &str,
        options: &RestoreOptions<'_>,
    ) -> Result<RestoreOutcome> {
        let files = Self::validate_restore_payload(vaults)?;
        if let Some(backup) = backup_config {
            backup.check_supported()?;
        }
        self.ensure_dirs()?;
        self.with_write_lock(|| {
            self.settle_pending_unlocked(Some(password))?;
            let fresh = !self.is_initialized();
            let target_config = if fresh {
                backup_config.cloned().ok_or_else(|| {
                    VaultError::BackupConflict(
                        "it carries no config (salt/verifier), so it can only be restored into the initialized store it came from".into(),
                    )
                })?
            } else {
                self.read_config_raw()?
            };
            let target_key = target_config.derive_key(password)?;
            if !target_config.verify_key(&target_key) {
                return Err(VaultError::WrongPassword);
            }
            let same_generation = backup_config
                .map(|backup| config_generation(backup) == config_generation(&target_config))
                .unwrap_or(true);
            let (source_version, source_key) = if same_generation {
                (target_config.version, target_key.clone())
            } else {
                let backup = backup_config.expect("a differing generation needs a backup config");
                let Some(backup_password) = options.backup_password else {
                    return Err(VaultError::BackupConflict(
                        "it was made by another store or before the master password was changed (salt/verifier differ). Re-run the restore with --reencrypt and the backup's master password to re-encrypt it into this store's key".into(),
                    ));
                };
                let key = backup.derive_key(backup_password)?;
                if !backup.verify_key(&key) {
                    return Err(VaultError::BackupConflict(
                        "the backup's master password does not verify against the backup's own config".into(),
                    ));
                }
                (backup.version, key)
            };
            let restored = Self::open_backup_files(
                &files,
                backup_config,
                &source_key,
                source_version,
                !same_generation,
            )?;
            let removed: Vec<String> = if options.replace && !fresh {
                let names: BTreeSet<&String> = files.iter().map(|(name, _)| name).collect();
                self.try_list_vaults()?
                    .into_iter()
                    .filter(|name| !names.contains(name))
                    .collect()
            } else {
                Vec::new()
            };
            let mut policy_written = false;
            if fresh {
                let mut config = target_config.clone();
                if let Some(source) = verified_seal_entries(&config, &target_key)? {
                    // Every file the source store recorded becomes a
                    // tombstone: an old copy of it planted in the new store
                    // is detected; restored vaults get newer generations.
                    let tombstones = source
                        .into_iter()
                        .map(|(k, e)| {
                            (
                                k,
                                SealEntry {
                                    generation: e.generation,
                                    deleted: true,
                                },
                            )
                        })
                        .collect();
                    config.vault_set =
                        Some(make_seal(&target_key, tombstones, config.auto_lock_minutes));
                }
                let policy = crate::policy::new_store_policy();
                policy_written =
                    self.install_config_unlocked(&config, Some(&policy), &target_key)?;
            }
            let count = self.restore_files_unlocked(&restored, &removed, &target_key)?;
            Ok(RestoreOutcome {
                restored: count,
                removed,
                reencrypted: !same_generation,
                policy_written,
            })
        })
    }

    /// Write restored vaults (re-sealed under `key` at new generations) and
    /// remove `removed` vaults with their sidecars, through the snapshot
    /// protocol. Caller holds the write lock and has decrypt-verified
    /// everything.
    fn restore_files_unlocked(
        &self,
        restored: &[RestoredVault],
        removed: &[String],
        key: &[u8],
    ) -> Result<usize> {
        let count = restored.len();
        let config = self.read_config_raw()?;
        let backup_dir = self.unique_snapshot_dir(RESTORE_SNAPSHOT_PREFIX);
        let manifest = RestoreManifest {
            targets: restored
                .iter()
                .map(|vault| format!("{}.vault", vault.name))
                .collect(),
            ..RestoreManifest::default()
        };
        let manifest = match self.snapshot_vault_files(&backup_dir, manifest, &config, removed) {
            Ok(m) => m,
            Err(e) => {
                let _ = remove_dir_durable(&backup_dir);
                return Err(e);
            }
        };
        // Write-ahead audit: no restore without its record.
        let detail = if removed.is_empty() {
            format!("{count} vaults restored")
        } else {
            format!(
                "{count} vaults restored; replace mode removed {} vault(s): {}",
                removed.len(),
                removed.join(",")
            )
        };
        if let Err(e) = self.audit_unlocked("RESTORE", &detail) {
            let _ = remove_dir_durable(&backup_dir);
            return Err(e);
        }
        let result = (|| -> Result<()> {
            for vault in restored {
                let file = self.seal(
                    FileKind::Vault,
                    &vault.name,
                    &vault.map,
                    key,
                    vault.label.as_deref(),
                )?;
                self.save_vault_file_unlocked(&vault.name, &file, key)?;
            }
            for name in removed {
                self.remove_sealed_unlocked(FileKind::Vault, name, key)?;
                for kind in [FileKind::History, FileKind::Trash] {
                    if self.kind_path(kind, name)?.exists() {
                        self.remove_sealed_unlocked(kind, name, key)?;
                    }
                }
            }
            sync_dir(&self.vaults_dir())?;
            Ok(())
        })();
        match result {
            Ok(()) => {
                Self::finish_snapshot(&backup_dir, STATE_COMMITTED)?;
                Ok(count)
            }
            Err(e) => match self.restore_vault_files(&backup_dir, &manifest) {
                Ok(()) => {
                    Self::finish_snapshot(&backup_dir, STATE_ROLLED_BACK)?;
                    Err(e)
                }
                // The in_progress snapshot stays for the next unlock.
                Err(rollback_err) => Err(VaultError::Policy(format!(
                    "restore failed ({e}); rollback ALSO failed ({rollback_err})"
                ))),
            },
        }
    }

    /// Snapshot current vault files into `dir/vaults/`, the history and
    /// trash sidecars of vaults a replace removes into `dir/history/` and
    /// `dir/trash/`, and config.json (its vault-set seal); then durably write
    /// the manifest (pre-image names plus the restore's targets, with a
    /// count-and-hash trailer), the config generation, and finally the
    /// `in_progress` state marker. Caller holds the store lock.
    fn snapshot_vault_files(
        &self,
        dir: &Path,
        mut manifest: RestoreManifest,
        config: &VaultConfig,
        removed: &[String],
    ) -> Result<RestoreManifest> {
        use std::os::unix::fs::PermissionsExt;
        let copies = dir.join("vaults");
        create_private_dir_all(&copies)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&copies, fs::Permissions::from_mode(0o700))?;
        for path in Self::vault_files_in(&self.vaults_dir())? {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Files the store itself never writes are left alone: recovery
            // neither restores nor deletes them.
            if !valid_vault_file_name(name) {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            Self::write_secure(&copies.join(name), &raw)?;
            manifest.saved.push(name.to_string());
        }
        for name in removed {
            for kind in [FileKind::History, FileKind::Trash] {
                let source = self.kind_path(kind, name)?;
                let Ok(raw) = fs::read_to_string(&source) else {
                    continue;
                };
                let target_dir = dir.join(kind.as_str());
                create_private_dir_all(&target_dir)?;
                fs::set_permissions(&target_dir, fs::Permissions::from_mode(0o700))?;
                let file_name = format!("{name}.vault");
                Self::write_secure(&target_dir.join(&file_name), &raw)?;
                manifest.saved_sidecars.push((kind, file_name));
            }
        }
        Self::write_secure(
            &dir.join(RESTORE_CONFIG_SNAPSHOT),
            &fs::read_to_string(self.config_path())?,
        )?;
        Self::write_secure(&dir.join("manifest.txt"), &manifest.render())?;
        // The owner policy seal is keyed from the master key, so a rekey
        // rewrites it: keep the old one (or record that there was none).
        match fs::read_to_string(self.owner_policy_mac_path()) {
            Ok(mac) => Self::write_secure(&dir.join(POLICY_MAC_SNAPSHOT), &mac)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::write_secure(&dir.join(POLICY_MAC_SNAPSHOT_ABSENT), "")?
            }
            Err(e) => return Err(e.into()),
        }
        Self::write_secure(&dir.join("generation"), &config_generation(config))?;
        Self::write_snapshot_state(dir, STATE_IN_PROGRESS)?;
        sync_dir(parent_dir(dir))?;
        Ok(manifest)
    }

    /// Undo a staged restore. Every saved copy is read first, so a damaged
    /// snapshot fails before anything live is touched; then only the
    /// restore's own targets that did not exist before are deleted (never a
    /// vault merely absent from the pre-image), every saved vault and
    /// sidecar is written back, and the saved config.json (vault-set seal)
    /// is put back last. Caller holds the store lock.
    fn restore_vault_files(&self, dir: &Path, manifest: &RestoreManifest) -> Result<()> {
        let mut copies = Vec::with_capacity(manifest.saved.len());
        for name in &manifest.saved {
            copies.push((
                self.vaults_dir().join(name),
                fs::read_to_string(dir.join("vaults").join(name))?,
            ));
        }
        for (kind, name) in &manifest.saved_sidecars {
            copies.push((
                self.kind_dir(*kind).join(name),
                fs::read_to_string(dir.join(kind.as_str()).join(name))?,
            ));
        }
        // Snapshots from before the seal existed have no config copy.
        let config_raw = match fs::read_to_string(dir.join(RESTORE_CONFIG_SNAPSHOT)) {
            Ok(raw) => Some(raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let saved: BTreeSet<&String> = manifest.saved.iter().collect();
        for target in &manifest.targets {
            if saved.contains(target) {
                continue;
            }
            // A restore only ever writes regular files: anything else at a
            // target path (a directory, a socket) predates it and stays.
            let live = self.vaults_dir().join(target);
            if fs::symlink_metadata(&live).is_ok_and(|m| m.file_type().is_file()) {
                fs::remove_file(&live)?;
            }
        }
        self.ensure_dirs()?;
        for (path, raw) in copies {
            Self::write_secure(&path, &raw)?;
        }
        sync_dir(&self.vaults_dir())?;
        if let Some(raw) = config_raw {
            Self::write_secure(&self.config_path(), &raw)?;
        }
        Ok(())
    }

    pub fn get_config_for_backup(&self) -> Result<VaultConfig> {
        self.load_config()
    }

    /// Install the KDF material (salt/verifier) carried by a backup into an
    /// uninitialized store. Restoring encrypted vault blobs into a fresh
    /// VAULTLY_DIR is impossible without this: a new `init` would generate a
    /// different salt and could never derive the key that encrypted them.
    /// An existing config is never overwritten — that would orphan its
    /// vaults. The "not initialized" check is repeated under the store lock
    /// and the config is installed with a no-replace `link()`, so two
    /// concurrent restores (or a restore racing an init) cannot clobber a
    /// config. A config written by a newer Vaultly is refused up front.
    pub fn restore_config(&self, config: &VaultConfig) -> Result<()> {
        config.check_supported()?;
        if self.is_initialized() {
            return Ok(());
        }
        self.with_write_lock(|| match self.create_config_unlocked(config) {
            Err(VaultError::AlreadyInitialized(_)) => Ok(()),
            other => other,
        })
    }

    // ─── Trash (soft delete) ──────────────────────────────

    /// Append a trashed secret entry.
    pub fn trash_secret(&self, vault_name: &str, item: &TrashEntry, key: &[u8]) -> Result<()> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            self.trash_secret_unlocked(vault_name, item, key)
        })
    }

    /// Unlocked trash writer; caller holds the store lock. The trash is
    /// capped at [`MAX_TRASH_ENTRIES`] per vault (oldest dropped first).
    fn trash_secret_unlocked(&self, vault_name: &str, item: &TrashEntry, key: &[u8]) -> Result<()> {
        self.ensure_dirs()?;
        let mut map = self.load_sidecar_for_write(FileKind::Trash, vault_name, key)?;
        let arr = map
            .entry(item.key.clone())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()));
        if let serde_json::Value::Array(a) = arr {
            a.push(serde_json::to_value(item)?);
        }
        Self::cap_sidecar(&mut map, MAX_TRASH_ENTRIES, "deletedAt", false);
        self.save_sidecar(FileKind::Trash, vault_name, &map, key)
    }

    fn load_trash_map(
        &self,
        vault_name: &str,
        key: &[u8],
    ) -> Result<serde_json::Map<String, serde_json::Value>> {
        let p = self.trash_path(vault_name)?;
        // One lock for both reads, as in `get_secret_history`.
        self.with_read_lock(|| {
            if !p.exists() {
                return Ok(serde_json::Map::new());
            }
            let raw = fs::read_to_string(&p)?;
            let file: crate::crypto::VaultFile = serde_json::from_str(&raw)
                .map_err(|e| VaultError::ConfigCorrupt(format!("trash: {e}")))?;
            self.open(FileKind::Trash, vault_name, &file, key)
        })
    }

    /// List trashed secrets for a vault (key + deleted_at, no values).
    pub fn list_trash(&self, vault_name: &str, key: &[u8]) -> Result<Vec<TrashEntry>> {
        let map = self.load_trash_map(vault_name, key)?;
        let mut out = Vec::new();
        for (_k, v) in map {
            if let serde_json::Value::Array(a) = v {
                for item in a {
                    if let Ok(te) = serde_json::from_value::<TrashEntry>(item) {
                        out.push(te);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Restore a trashed secret by key (most recent trash entry) back into
    /// the vault, and remove that entry from the trash.
    pub fn restore_trash(&self, vault_name: &str, secret_key: &str, key: &[u8]) -> Result<bool> {
        self.with_write_lock(|| {
            self.check_key_unlocked(key)?;
            let mut map = self.load_trash_map(vault_name, key)?;
            let Some(serde_json::Value::Array(items)) = map.get_mut(secret_key) else {
                return Ok(false);
            };
            let Some(pos) = items
                .iter()
                .rposition(|v| serde_json::from_value::<TrashEntry>(v.clone()).is_ok())
            else {
                return Ok(false);
            };
            let item: TrashEntry = serde_json::from_value(items.remove(pos))?;
            if items.is_empty() {
                map.remove(secret_key);
            }
            let expires_at = restored_expiry(item.entry.expires_at.as_deref());
            self.set_secret_ex_unlocked(
                vault_name,
                secret_key,
                &item.entry.value,
                expires_at.as_deref(),
                item.entry.is_trap(),
                key,
            )?;
            self.save_sidecar(FileKind::Trash, vault_name, &map, key)?;
            Ok(true)
        })
    }

    /// Permanently delete all trashed secrets for a vault. The purged values
    /// are also stripped from the vault's history, so `vault_rollback` cannot
    /// resurrect a credential whose deletion was made permanent. Returns
    /// whether anything was purged.
    pub fn purge_trash(&self, vault_name: &str, key: &[u8]) -> Result<bool> {
        let trash_path = self.trash_path(vault_name)?;
        self.with_write_lock(|| {
            if !trash_path.exists() {
                return Ok(false);
            }
            self.check_key_unlocked(key)?;
            let trash = self.load_trash_map(vault_name, key)?;
            let mut purged: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for (k, v) in &trash {
                for item in v.as_array().into_iter().flatten() {
                    if let Ok(te) = serde_json::from_value::<TrashEntry>(item.clone()) {
                        purged.entry(k.clone()).or_default().insert(te.entry.value);
                    }
                }
            }
            let mut history = self.load_sidecar_for_write(FileKind::History, vault_name, key)?;
            let mut stripped = 0usize;
            for (k, values) in &purged {
                if let Some(serde_json::Value::Array(a)) = history.get_mut(k) {
                    let before = a.len();
                    a.retain(|v| {
                        let value = v
                            .get("value")
                            .and_then(|x| x.as_str())
                            .or_else(|| v.as_str());
                        !value.map(|x| values.contains(x)).unwrap_or(false)
                    });
                    stripped += before - a.len();
                    if a.is_empty() {
                        history.remove(k);
                    }
                }
            }
            self.audit_unlocked(
                "PURGE_TRASH",
                &format!(
                    "{vault_name}: {} trashed key(s) purged, {stripped} history version(s) removed",
                    purged.len()
                ),
            )?;
            self.save_sidecar(FileKind::History, vault_name, &history, key)?;
            self.remove_sealed_unlocked(FileKind::Trash, vault_name, key)?;
            Ok(true)
        })
    }

    /// Permanently delete version history for one secret (`Some(key)`) or for
    /// the whole vault (`None`). Returns the number of versions removed.
    pub fn purge_history(
        &self,
        vault_name: &str,
        secret_key: Option<&str>,
        key: &[u8],
    ) -> Result<usize> {
        let path = self.history_path(vault_name)?;
        self.with_write_lock(|| {
            if !path.exists() {
                return Ok(0);
            }
            self.check_key_unlocked(key)?;
            let mut history = self.load_sidecar_for_write(FileKind::History, vault_name, key)?;
            let count = |v: &serde_json::Value| v.as_array().map(Vec::len).unwrap_or(0);
            let removed = match secret_key {
                Some(k) => history.remove(k).map(|v| count(&v)).unwrap_or(0),
                None => {
                    let n = history.values().map(count).sum();
                    history.clear();
                    n
                }
            };
            self.audit_unlocked(
                "PURGE_HISTORY",
                &format!(
                    "{vault_name}/{}: {removed} version(s) removed",
                    secret_key.unwrap_or("*")
                ),
            )?;
            self.save_sidecar(FileKind::History, vault_name, &history, key)?;
            Ok(removed)
        })
    }

    pub fn get_vault_file_path(&self, name: &str) -> Result<PathBuf> {
        self.vault_path(name)
    }
}

/// Expiry carried over by a rollback or trash restore: normalized when valid,
/// kept verbatim otherwise (it then reads as expired, failing closed).
fn restored_expiry(stored: Option<&str>) -> Option<String> {
    stored.map(|raw| normalize_expiry(raw).unwrap_or_else(|_| raw.to_string()))
}

/// SHA-256 of `bytes`, hex-encoded.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// Legacy (checksum version 1) backup checksum over the vault map only.
/// Still accepted on restore so older backups stay restorable. It is an
/// unkeyed hash: it detects accidental corruption, not tampering.
pub fn backup_checksum(vaults: &serde_json::Map<String, serde_json::Value>) -> Result<String> {
    Ok(sha256_hex(serde_json::to_string(vaults)?.as_bytes()))
}

/// Checksum version 2: an unkeyed SHA-256 over the canonical
/// `{"config": …, "vaults": …}` object, so corruption of the bundled
/// salt/verifier is detected too. Like version 1 it detects corruption only;
/// authenticity comes from decrypting every blob with the master password at
/// restore time.
pub fn backup_checksum_v2(
    config: Option<&serde_json::Value>,
    vaults: &serde_json::Map<String, serde_json::Value>,
) -> Result<String> {
    let canonical = serde_json::json!({
        "config": config.cloned().unwrap_or(serde_json::Value::Null),
        "vaults": vaults,
    });
    Ok(sha256_hex(serde_json::to_string(&canonical)?.as_bytes()))
}

impl Default for VaultStore {
    fn default() -> Self {
        Self::new()
    }
}

/// The earlier of two RFC 3339 timestamps (an unparseable one counts as
/// earliest, so a malformed expiry never extends a credential's life).
fn earlier_rfc3339(a: &str, b: &str) -> String {
    match (
        chrono::DateTime::parse_from_rfc3339(a),
        chrono::DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(x), Ok(y)) => if x <= y { a } else { b }.to_string(),
        (Err(_), _) => a.to_string(),
        (_, Err(_)) => b.to_string(),
    }
}

// Sanitization is also useful for CLI validation
pub fn sanitize_vault_name(name: &str) -> Result<String> {
    VaultStore::sanitize_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{create_verifier, derive_key_with};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    const PASSWORD: &str = "test-master-password";

    /// Temp store directories are removed when the test ends (11.15).
    fn temp_dir() -> crate::test_support::TestDir {
        crate::test_support::test_dir("vaultly-store-test-")
    }

    fn store_with(dir: PathBuf) -> VaultStore {
        let store = VaultStore::with_dir(dir.clone());
        store.init_vault(PASSWORD).unwrap();
        store
    }

    fn key_for(store: &VaultStore) -> Vec<u8> {
        store
            .load_config()
            .unwrap()
            .derive_key(PASSWORD)
            .unwrap()
            .to_vec()
    }

    /// Turn a fresh store into a pre-format-3 (legacy, no-AAD) store: same
    /// salt, legacy verifier, config version 2.
    fn make_legacy(store: &VaultStore) -> Vec<u8> {
        let key = key_for(store);
        let mut config = store.load_config().unwrap();
        config.version = 2;
        config.verifier = crate::crypto::create_legacy_verifier(&key).unwrap();
        store.save_config(&config).unwrap();
        key
    }

    /// 10.9: `tests/fixtures/store-v4-rustcrypto-0.10` was written by the
    /// previous RustCrypto line (aes-gcm 0.10, pbkdf2 0.12, sha2 0.10,
    /// hmac 0.12) with a synthetic password. The current line must open it
    /// (key derivation, verifier, file and sidecar AAD, vault-set HMAC), and
    /// what it writes must reopen too. With the KATs this pins the format.
    #[test]
    fn store_written_by_the_previous_crypto_crates_round_trips() {
        const FIXTURE_PASSWORD: &str = "fixture-password-not-a-secret";
        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/store-v4-rustcrypto-0.10");
        let dir = temp_dir();
        let root = dir.join("store");
        for sub in ["", "vaults", "history", "trash"] {
            fs::create_dir_all(root.join(sub)).unwrap();
            fs::set_permissions(root.join(sub), fs::Permissions::from_mode(0o700)).unwrap();
        }
        for file in [
            "config.json",
            "vaults/personal.vault",
            "vaults/work.vault",
            "history/personal.vault",
            "trash/personal.vault",
        ] {
            fs::copy(src.join(file), root.join(file)).unwrap();
            fs::set_permissions(root.join(file), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let store = VaultStore::with_dir(root.clone());
        assert!(store.unlock("wrong-password").is_err());
        let key = store.unlock(FIXTURE_PASSWORD).unwrap();
        assert!(store.integrity_issues(&key).unwrap().is_empty());
        assert_eq!(
            store
                .get_secret("personal", "API_TOKEN", &key)
                .unwrap()
                .as_deref(),
            Some("fixture-value-two")
        );
        assert_eq!(
            store.get_secret("work", "OTHER", &key).unwrap().as_deref(),
            Some("fixture-other")
        );
        let history = store
            .get_secret_history("personal", "API_TOKEN", &key)
            .unwrap();
        assert!(history.iter().any(|e| e.value == "fixture-value-one"));
        let trash = store.list_trash("personal", &key).unwrap();
        assert!(trash
            .iter()
            .any(|t| t.key == "DB_URL" && t.entry.value == "fixture-db-url"));

        // Written by the current crates, read back after a fresh unlock.
        store
            .set_secret("work", "NEW", "written-now", &key)
            .unwrap();
        let store = VaultStore::with_dir(root);
        let key = store.unlock(FIXTURE_PASSWORD).unwrap();
        assert!(store.integrity_issues(&key).unwrap().is_empty());
        assert_eq!(
            store.get_secret("work", "NEW", &key).unwrap().as_deref(),
            Some("written-now")
        );
        assert_eq!(
            store.get_secret("work", "OTHER", &key).unwrap().as_deref(),
            Some("fixture-other")
        );
    }

    /// Write a vault file as-is (no seal record), to simulate a crash state
    /// or a file planted on disk.
    fn put_vault_file(store: &VaultStore, name: &str, file: &VaultFile) {
        store.ensure_dirs().unwrap();
        VaultStore::write_secure(
            &store.vault_path(name).unwrap(),
            &serde_json::to_string_pretty(file).unwrap(),
        )
        .unwrap();
    }

    fn write_legacy_file(path: &Path, map: &serde_json::Value, key: &[u8]) {
        let file = crate::crypto::encrypt_vault_legacy(map.as_object().unwrap(), key).unwrap();
        VaultStore::write_secure(path, &serde_json::to_string_pretty(&file).unwrap()).unwrap();
    }

    #[test]
    fn sanitize_rejects_control_chars() {
        assert!(VaultStore::sanitize_name("foo\u{0}bar").is_err());
        assert!(VaultStore::sanitize_name("foo\nbar").is_err());
        assert!(VaultStore::sanitize_name("").is_err());
        assert!(VaultStore::sanitize_name("..").is_ok()); // mapped to "--", no traversal
        assert_eq!(VaultStore::sanitize_name("my vault").unwrap(), "my-vault");
    }

    #[test]
    fn set_secret_rejects_control_key_and_oversize_value() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);

        let err = store
            .set_secret("github", "TOKEN\u{1}INVALID", "v", &key)
            .unwrap_err();
        assert!(matches!(err, VaultError::InvalidKeyName(_)));

        let big = "x".repeat(MAX_SECRET_VALUE_LENGTH + 1);
        let err = store.set_secret("github", "TOKEN", &big, &key).unwrap_err();
        assert!(matches!(err, VaultError::ValueTooLarge(_, _)));

        // Valid write still works.
        store.set_secret("github", "TOKEN", "fine", &key).unwrap();
        assert_eq!(
            store
                .get_secret("github", "TOKEN", &key)
                .unwrap()
                .as_deref(),
            Some("fine")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforce_file_and_dir_permissions() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v", &key).unwrap();

        // Vault dir 0700
        let vaults_dir = dir.join("vaults");
        let mode = std::fs::metadata(&vaults_dir).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o700,
            "vaults dir should be 0700, got {mode:o}"
        );

        // Vault file 0600
        let vf = store.get_vault_file_path("github").unwrap();
        let mode = std::fs::metadata(&vf).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "vault file should be 0600, got {mode:o}"
        );

        // Config 0600
        let cfg = dir.join("config.json");
        let mode = std::fs::metadata(&cfg).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "config should be 0600, got {mode:o}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn label_set_get_clear_and_preserved_across_write() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v1", &key).unwrap();

        // Unset by default.
        assert_eq!(store.get_vault_label("github", &key).unwrap(), None);

        // Set and read back.
        store
            .set_vault_label("github", Some("Personal".into()), &key)
            .unwrap();
        assert_eq!(
            store.get_vault_label("github", &key).unwrap().as_deref(),
            Some("Personal")
        );

        store.set_secret("github", "TEMP", "x", &key).unwrap();
        store.delete_secret("github", "TEMP", &key).unwrap();
        assert_eq!(
            store.get_vault_label("github", &key).unwrap().as_deref(),
            Some("Personal")
        );

        // Explicit clear works even though save_vault_file preserves labels.
        store.set_vault_label("github", None, &key).unwrap();
        assert_eq!(store.get_vault_label("github", &key).unwrap(), None);

        // Setting a label on a missing vault errors.
        assert!(store
            .set_vault_label("nope", Some("x".into()), &key)
            .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_roundtrip_preserves_secrets() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v1", &key).unwrap();

        let vaults = store.get_encrypted_vaults();
        store.delete_vault("github", &key).unwrap();
        let count = store.restore_encrypted_vaults(&vaults, &key).unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            store
                .get_secret("github", "TOKEN", &key)
                .unwrap()
                .as_deref(),
            Some("v1")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_config_into_fresh_dir_enables_unlock() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v1", &key).unwrap();
        let config = store.get_config_for_backup().unwrap();
        let vaults = store.get_encrypted_vaults();

        // Simulate a fresh VAULTLY_DIR with no config.json at all.
        let fresh_dir = dir.join("fresh");
        // with_dir does NOT initialize — that is exactly the fresh-directory
        // case the backup must support (init would generate a new salt).
        let fresh = VaultStore::with_dir(fresh_dir.clone());
        assert!(!fresh.is_initialized());
        fresh.restore_config(&config).unwrap();
        assert!(fresh.is_initialized());
        fresh.restore_encrypted_vaults(&vaults, &key).unwrap();

        // The password used in the original store derives the key from the
        // restored salt, so the restored ciphertext decrypts successfully.
        let fresh_key = key_for(&fresh);
        assert_eq!(
            fresh
                .get_secret("github", "TOKEN", &fresh_key)
                .unwrap()
                .as_deref(),
            Some("v1")
        );

        // Installing again must not overwrite an existing config.
        let mut changed = config.clone();
        changed.salt = "tampered".to_string();
        fresh.restore_config(&changed).unwrap();
        assert_eq!(fresh.load_config().unwrap().salt, config.salt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_rejects_bad_version_and_invalid_hex_before_writing() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v", &key).unwrap();

        let mut vaults = store.get_encrypted_vaults();

        // Unsupported version must be rejected and nothing written.
        let mut bad = vaults.get("github").unwrap().clone();
        bad["version"] = serde_json::json!(99);
        vaults.insert("github".into(), bad);
        assert!(store.restore_encrypted_vaults(&vaults, &key).is_err());

        // Invalid hex in the encrypted payload must be rejected.
        let mut bad2 = vaults.get("github").unwrap().clone();
        bad2["version"] = serde_json::json!(1);
        bad2["data"] = serde_json::json!("not-hex!");
        vaults.insert("github".into(), bad2);
        assert!(store.restore_encrypted_vaults(&vaults, &key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_rejects_short_iv_and_duplicate_sanitized_names() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v", &key).unwrap();
        let vaults = store.get_encrypted_vaults();
        let good = vaults.get("github").unwrap().clone();

        let mut short_iv = good.clone();
        short_iv["iv"] = serde_json::json!("00");
        let mut payload = serde_json::Map::new();
        payload.insert("github".into(), short_iv);
        assert!(store.restore_encrypted_vaults(&payload, &key).is_err());

        let mut duplicate = serde_json::Map::new();
        duplicate.insert("a b".into(), good.clone());
        duplicate.insert("a-b".into(), good);
        assert!(store.restore_encrypted_vaults(&duplicate, &key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_checksum_is_deterministic_and_content_sensitive() {
        let mut m = serde_json::Map::new();
        m.insert("a".into(), serde_json::Value::String("x".into()));
        let c1 = backup_checksum(&m).unwrap();
        assert_eq!(c1, backup_checksum(&m).unwrap());
        m.insert("b".into(), serde_json::Value::String("y".into()));
        assert_ne!(c1, backup_checksum(&m).unwrap());
    }

    #[test]
    fn audit_chain_verifies_clean_log_and_detects_tampering() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        store.audit("A", "first");
        store.audit("B", "second");
        store.audit("C", "third");
        // A clean log has no chain violations.
        assert!(store.verify_audit_chain().unwrap().is_empty());

        // Tamper with the second entry's action in place — the chain must break.
        let path = dir.join("audit.log");
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = raw.lines().map(|s| s.to_string()).collect();
        let mut entry: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        entry["action"] = serde_json::Value::String("TAMPERED".into());
        lines[1] = entry.to_string();
        std::fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let violations = store.verify_audit_chain().unwrap();
        assert!(!violations.is_empty(), "tampering must be detected");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuzz_malformed_vault_files_never_panic() {
        // Corrupt/tampered vault files (arbitrary bytes, malformed JSON, wrong
        // shapes) must yield an Err from the read path, never a panic.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("v", "K", "v", &key).unwrap();
        let path = store.get_vault_file_path("v").unwrap();

        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        for len in [0usize, 1, 2, 8, 64, 1024, 4096] {
            let mut buf = Vec::new();
            for _ in 0..len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                buf.push(seed as u8);
            }
            std::fs::write(&path, &buf).unwrap();
            let _ = store.list_keys("v", &key);
            let _ = store.get_secret("v", "K", &key);
        }

        for json in [
            "",
            "null",
            "[]",
            "{}",
            "{\"version\":99}",
            "{\"version\":1,\"data\":\"not-hex\",\"iv\":\"aa\",\"authTag\":\"bb\"}",
            "{\"version\":1,\"iv\":\"zz\",\"authTag\":\"zz\",\"data\":\"zz\"}",
            "\u{fffd}",
            "]]]]]]]",
        ] {
            std::fs::write(&path, json).unwrap();
            let _ = store.list_keys("v", &key);
            let _ = store.get_secret("v", "K", &key);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unicode_data_survives_roundtrip() {
        // Cross-platform: unicode keys/values and unicode-in-vault-names must
        // round-trip exactly; name sanitization must stay deterministic so the
        // same name always maps to the same on-disk file.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        let name = "vault-東京";
        let unicode_key = "clé_🔑";
        let unicode_val = "café-☕-值-😀";
        store
            .set_secret(name, unicode_key, unicode_val, &key)
            .unwrap();
        assert_eq!(
            store.get_secret(name, unicode_key, &key).unwrap().unwrap(),
            unicode_val
        );
        assert_eq!(store.list_keys(name, &key).unwrap(), vec![unicode_key]);
        assert_eq!(
            store.get_vault_file_path(name).unwrap(),
            store.get_vault_file_path(name).unwrap(),
            "vault-name sanitization must be deterministic"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v2_format_writes_object_entries_with_timestamps() {
        // A fresh write must persist format version 2 and store each secret as
        // a SecretEntry object carrying createdAt/updatedAt (not a bare string).
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("github", "TOKEN", "v", &key).unwrap();

        let file = store.load_vault_file("github").unwrap().unwrap();
        assert_eq!(
            file.version,
            crate::crypto::FORMAT_VERSION,
            "new writes must use the current, context-bound format"
        );

        let map =
            crate::crypto::decrypt_vault(&file, &key, &FileContext::vault("github"), STORE_VERSION)
                .unwrap();
        let entry = map.get("TOKEN").expect("TOKEN present after decrypt");
        assert!(
            entry.is_object(),
            "v2 entries must be objects, got: {entry}"
        );
        assert!(
            entry.get("createdAt").and_then(|v| v.as_str()).is_some(),
            "entry must carry createdAt"
        );
        assert!(
            entry.get("updatedAt").and_then(|v| v.as_str()).is_some(),
            "entry must carry updatedAt"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_bare_string_vault_reads_and_marks_unknown_timestamps() {
        // A v1 vault (bare string values, no per-secret metadata) must remain
        // fully readable. Its secrets surface as entries with unknown
        // timestamps until next written.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = make_legacy(&store);

        let value_map = serde_json::json!({ "TOKEN": "v1value" });
        let plaintext = serde_json::to_string(value_map.as_object().unwrap()).unwrap();
        let payload = crate::crypto::encrypt(&plaintext, &key).unwrap();
        let vf = crate::crypto::VaultFile {
            version: 1,
            iv: payload.iv,
            auth_tag: payload.auth_tag,
            data: payload.ciphertext,
            updated_at: "2020-01-01T00:00:00Z".into(),
            label: None,
            generation: None,
        };
        put_vault_file(&store, "v", &vf);

        assert_eq!(
            store.get_secret("v", "TOKEN", &key).unwrap().as_deref(),
            Some("v1value"),
            "v1 bare-string values must still be readable"
        );
        assert_eq!(store.list_keys("v", &key).unwrap(), vec!["TOKEN"]);

        let meta = store.get_secret_meta("v", &key).unwrap();
        let m = meta.get("TOKEN").expect("meta present");
        assert!(
            m.unknown_timestamps,
            "v1-origin secrets must report unknown timestamps"
        );
        assert!(!m.expired);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ttl_expiry_reported_and_update_preserves_created_at() {
        // Past expiry ⟹ expired == true; present/future expiry ⟹ false.
        // Updating a secret preserves created_at and bumps updated_at.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);

        store.set_secret("github", "K", "v1", &key).unwrap();
        let m0 = store
            .get_secret_meta("github", &key)
            .unwrap()
            .remove("K")
            .unwrap();
        assert!(!m0.expired);
        assert!(!m0.unknown_timestamps);
        let created = m0.created_at.clone();

        store
            .set_secret_ex("github", "K", "v2", Some("2000-01-01T00:00:00Z"), &key)
            .unwrap();
        let m1 = store
            .get_secret_meta("github", &key)
            .unwrap()
            .remove("K")
            .unwrap();
        assert!(m1.expired, "past expiry must report expired");
        assert_eq!(m1.created_at, created, "created_at preserved on update");
        assert_ne!(
            m1.updated_at, m0.updated_at,
            "updated_at must bump on update"
        );

        store
            .set_secret_ex("github", "K", "v3", Some("2999-01-01T00:00:00Z"), &key)
            .unwrap();
        let m2 = store
            .get_secret_meta("github", &key)
            .unwrap()
            .remove("K")
            .unwrap();
        assert!(!m2.expired, "future expiry must report not expired");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vault_exists_true_for_existing() {
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        store.init_vault(PASSWORD).unwrap();
        let key = key_for(&store);
        store.set_secret("v", "k", "val", &key).unwrap();
        assert!(store.vault_exists("v").unwrap());
    }

    #[test]
    fn vault_exists_false_for_missing() {
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        store.init_vault(PASSWORD).unwrap();
        assert!(!store.vault_exists("nope").unwrap());
    }

    #[test]
    fn audit_rotates_when_file_exceeds_max() {
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        store.init_vault(PASSWORD).unwrap();
        // Pre-write a file larger than the 1 MiB rotation threshold.
        let path = store.audit_log_path();
        let big = "x".repeat(2 * 1024 * 1024);
        std::fs::write(&path, big).unwrap();
        store.audit("TEST", "rotation check");
        assert!(path.exists());
        assert!(
            PathBuf::from(format!("{}.1", path.display())).exists(),
            "rotated backup file should exist"
        );
    }

    #[test]
    fn rekey_preserves_values_labels_and_expiry() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store
            .set_secret("app", "TOKEN", "super-secret", &key)
            .unwrap();
        store
            .set_secret_ex("app", "OLD", "expiring", Some("2099-01-01T00:00:00Z"), &key)
            .unwrap();
        store
            .set_vault_label("app", Some("App credentials".into()), &key)
            .unwrap();

        let count = store.rekey(PASSWORD, "new-master-password").unwrap();
        assert_eq!(count, 1);

        // Old password no longer opens the store.
        assert!(matches!(
            store.unlock(PASSWORD),
            Err(VaultError::WrongPassword)
        ));
        let new_key = store.unlock("new-master-password").unwrap();
        let secrets = store.get_secrets("app", &new_key).unwrap();
        assert_eq!(secrets.get("TOKEN").unwrap().as_str(), Some("super-secret"));
        assert_eq!(secrets.get("OLD").unwrap().as_str(), Some("expiring"));
        assert_eq!(
            store.get_vault_label("app", &new_key).unwrap().as_deref(),
            Some("App credentials")
        );
        let meta = store.get_secret_meta("app", &new_key).unwrap();
        assert_eq!(
            meta.get("OLD")
                .and_then(|m| m.expires_at.clone())
                .as_deref(),
            Some("2099-01-01T00:00:00.000Z")
        );

        // No plaintext rollback snapshot is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".rekey-backup-")
            })
            .collect();
        assert!(leftovers.is_empty(), "rollback snapshot must be removed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_rejects_wrong_old_password_without_touching_store() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "TOKEN", "unchanged", &key).unwrap();

        assert!(matches!(
            store.rekey("not-the-password", "new-master-password"),
            Err(VaultError::WrongPassword)
        ));
        // The original password still works and the value is intact.
        let key = store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store
                .get_secrets("app", &key)
                .unwrap()
                .get("TOKEN")
                .and_then(|v| v.as_str()),
            Some("unchanged")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_rejects_empty_new_password() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        assert!(store.rekey(PASSWORD, "").is_err());
        assert!(store.unlock(PASSWORD).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_recreate_a_missing_persistent_lock_file() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let lock = store.lock_path();
        // A store copied from another machine (see setup-vaultly-nuc.sh) may
        // not carry the lock file; read access must still work.
        std::fs::remove_file(&lock).unwrap();
        assert!(!lock.exists());
        store.load_config().unwrap();
        assert!(lock.exists(), "read access must (re)create the lock file");
        let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "lock file must stay private");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lock_is_kernel_held_and_lock_file_is_never_unlinked() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let lock = store.lock_path();
        // A stale-looking lock file (old content, arbitrary bytes) must be
        // reused, not deleted — deleting it could break a live holder.
        std::fs::write(&lock, b"keep-me").unwrap();
        store
            .with_write_lock(|| {
                let f = fs::OpenOptions::new().write(true).open(&lock).unwrap();
                let fd = f.as_raw_fd();
                // SAFETY: the file is open, so its descriptor is valid.
                let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
                assert_eq!(rc, -1, "a second fd must not acquire the lock");
                assert_eq!(
                    std::io::Error::last_os_error().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                // SAFETY: the file is open, so its descriptor is valid.
                unsafe { libc::flock(fd, libc::LOCK_UN) };
                Ok(())
            })
            .unwrap();
        assert_eq!(std::fs::read(&lock).unwrap(), b"keep-me");
        assert!(lock.exists());

        // After the RAII guard drops, a fresh fd can take the lock.
        let f = fs::OpenOptions::new().write(true).open(&lock).unwrap();
        assert_eq!(
            // SAFETY: the file is open, so its descriptor is valid.
            unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        // SAFETY: the file is open, so its descriptor is valid.
        unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_secure_is_private_unique_and_cleans_up() {
        let dir = temp_dir();
        let target = dir.join("secret.json");
        VaultStore::write_secure(&target, "hello").unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "temp file must be mode 0600");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello");

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "no temp file may survive a write");

        // Replacing a world-readable file must still yield 0600.
        std::fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        VaultStore::write_secure(&target, "second").unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "second");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_repairs_existing_log_permissions_and_rotation() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let path = store.audit_log_path();
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        store.audit("X", "detail");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "existing audit.log must be repaired");
        assert!(store.verify_audit_chain().unwrap().is_empty());

        // Rotation must leave the rotated log private too.
        std::fs::write(&path, "x".repeat(AUDIT_MAX_BYTES as usize + 1)).unwrap();
        store.audit("Y", "rotate");
        let rotated = PathBuf::from(format!("{}.1", path.display()));
        assert!(rotated.exists());
        let mode = std::fs::metadata(&rotated).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "rotated log must be mode 0600");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_reencrypts_history_and_trash_sidecars() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        store.set_secret("app", "K", "v2", &key).unwrap();
        store.set_secret("app", "GONE", "gone", &key).unwrap();
        store.delete_secret("app", "GONE", &key).unwrap();
        assert_eq!(store.get_secret_history("app", "K", &key).unwrap().len(), 1);
        assert_eq!(store.list_trash("app", &key).unwrap().len(), 1);

        store.rekey(PASSWORD, "new-pass").unwrap();
        let new_key = store.unlock("new-pass").unwrap();

        assert_eq!(
            store.get_secret_history("app", "K", &new_key).unwrap()[0].value,
            "v1"
        );
        let trash = store.list_trash("app", &new_key).unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].key, "GONE");
        // The old key can no longer read any of the re-encrypted sidecars.
        assert!(store.get_secret_history("app", "K", &key).is_err());
        assert!(store.list_trash("app", &key).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_snapshot_and_rollback_include_sidecars() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        store.set_secret("app", "K", "v2", &key).unwrap();
        store.set_secret("app", "DEL", "deleted", &key).unwrap();
        store.delete_secret("app", "DEL", &key).unwrap();

        let backup = dir.join(".rekey-backup-test");
        let config = store.load_config().unwrap();
        store.snapshot_to(&backup, &config).unwrap();
        assert!(backup.join("config.json").exists());
        assert!(backup.join("vaults/app.vault").exists());
        assert!(backup.join("history/app.vault").exists());
        assert!(backup.join("trash/app.vault").exists());
        assert_eq!(
            std::fs::read_to_string(backup.join("state")).unwrap(),
            "in_progress\n"
        );

        // Simulate a crash part-way through applying the rekey.
        std::fs::remove_file(store.history_path("app").unwrap()).unwrap();
        std::fs::write(store.get_vault_file_path("app").unwrap(), b"garbage").unwrap();
        store
            .with_write_lock(|| store.restore_from_unlocked(&backup))
            .unwrap();

        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("v2")
        );
        assert_eq!(store.get_secret_history("app", "K", &key).unwrap().len(), 1);
        assert_eq!(store.list_trash("app", &key).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_reseals_the_policy_and_rollback_restores_the_old_seal() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let policy = store.owner_policy_path();
        let mac_path = crate::policy::policy_mac_path(&policy);
        let body = br#"{"x":{"allowed_vaults":"*","allowed_operations":["list"]}}"#;
        crate::policy::write_private_atomic(&policy, body).unwrap();
        let old_mac = crate::policy::owner_mac(&key, crate::policy::POLICY_MAC_PURPOSE, body);
        crate::policy::write_private_atomic(&mac_path, old_mac.as_bytes()).unwrap();

        // Snapshot, then a half-applied rekey re-seals the policy and dies
        // before the config commit: the rollback restores the old seal.
        let backup = dir.join(".rekey-backup-test");
        let config = store.load_config().unwrap();
        store.snapshot_to(&backup, &config).unwrap();
        assert!(backup.join(POLICY_MAC_SNAPSHOT).exists());
        let new_key = derive_key_with("new-pass", &generate_salt(), &KdfParams::current()).unwrap();
        store
            .with_write_lock(|| store.reseal_owner_policy_unlocked(&key, &new_key))
            .unwrap();
        assert_ne!(std::fs::read_to_string(&mac_path).unwrap(), old_mac);
        store
            .with_write_lock(|| store.restore_from_unlocked(&backup))
            .unwrap();
        assert_eq!(std::fs::read_to_string(&mac_path).unwrap(), old_mac);
        std::fs::remove_dir_all(&backup).unwrap();

        // A committed rekey moves the seal to the new key.
        store.rekey(PASSWORD, "new-pass").unwrap();
        let new_config = store.load_config().unwrap();
        let new_key = new_config.derive_key("new-pass").unwrap();
        let mac = std::fs::read_to_string(&mac_path).unwrap();
        assert!(crate::policy::verify_owner_mac(
            &new_key,
            crate::policy::POLICY_MAC_PURPOSE,
            body,
            &mac
        ));
        assert!(!crate::policy::verify_owner_mac(
            &key,
            crate::policy::POLICY_MAC_PURPOSE,
            body,
            &mac
        ));

        // A snapshot taken without a seal removes one written afterwards.
        std::fs::remove_file(&mac_path).unwrap();
        let backup = dir.join(".rekey-backup-test2");
        store.snapshot_to(&backup, &new_config).unwrap();
        assert!(backup.join(POLICY_MAC_SNAPSHOT_ABSENT).exists());
        std::fs::write(&mac_path, "forged").unwrap();
        store
            .with_write_lock(|| store.restore_from_unlocked(&backup))
            .unwrap();
        assert!(!mac_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlock_recovers_interrupted_rekey() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("v", "K", "original", &key).unwrap();

        let backup = dir.join(".rekey-backup-test");
        let config = store.load_config().unwrap();
        store.snapshot_to(&backup, &config).unwrap();

        // Simulate a crash after the vault was re-encrypted but before the
        // new config was committed.
        let new_salt = generate_salt();
        let new_key = derive_key_with("new-pass", &new_salt, &KdfParams::current()).unwrap();
        let mut config = store.load_config().unwrap();
        config.salt = new_salt;
        config.verifier = create_verifier(&new_key).unwrap();
        config.vault_set = Some(make_seal(
            &new_key,
            BTreeMap::new(),
            config.auto_lock_minutes,
        ));
        store.save_config(&config).unwrap();
        let mut plaintext = serde_json::Map::new();
        plaintext.insert(
            "K".to_string(),
            serde_json::Value::String("half-rekeyed".to_string()),
        );
        let file = encrypt_vault(&plaintext, &new_key, &FileContext::vault("v"), None, 1).unwrap();
        put_vault_file(&store, "v", &file);

        // A normal unlock performs startup recovery.
        assert!(store.unlock(PASSWORD).is_ok());
        assert!(!backup.exists(), "recovered snapshot must be removed");
        assert_eq!(
            store.get_secret("v", "K", &key).unwrap().as_deref(),
            Some("original")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_enumeration_fails_closed_on_malformed_vault() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("good", "K", "v", &key).unwrap();
        store.set_secret("bad", "K", "v", &key).unwrap();
        std::fs::write(store.get_vault_file_path("bad").unwrap(), b"{not-json").unwrap();

        assert!(store.try_get_encrypted_vaults().is_err());
        // The legacy signature cannot propagate the error: it must return an
        // empty map rather than a partial backup.
        assert!(store.get_encrypted_vaults().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_stages_writes_and_rolls_back_on_failure() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "original", &key).unwrap();

        let mut plaintext = serde_json::Map::new();
        plaintext.insert(
            "K".to_string(),
            serde_json::Value::String("replaced".to_string()),
        );
        let replacement = serde_json::to_value(
            encrypt_vault(&plaintext, &key, &FileContext::vault("a"), None, 1).unwrap(),
        )
        .unwrap();
        let mut vaults = serde_json::Map::new();
        vaults.insert("a".to_string(), replacement.clone());
        vaults.insert("b".to_string(), replacement);

        // `b` cannot be written because a directory occupies its path.
        std::fs::create_dir(store.get_vault_file_path("b").unwrap()).unwrap();
        assert!(store.restore_encrypted_vaults(&vaults, &key).is_err());
        assert_eq!(
            store.get_secret("a", "K", &key).unwrap().as_deref(),
            Some("original"),
            "the successfully staged write must be rolled back"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_restore_recovers_and_removes_snapshot() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "original", &key).unwrap();
        let backup = dir.join(".restore-backup-manual-test");
        let config = store.load_config().unwrap();
        let manifest = RestoreManifest {
            saved_sidecars: Vec::new(),
            saved: Vec::new(),
            targets: vec!["a.vault".into(), "b.vault".into()],
        };
        store
            .snapshot_vault_files(&backup, manifest, &config, &[])
            .unwrap();

        // Simulate a crash after a partial restore: replace the live vault
        // and create a new one the restore was writing.
        let mut plaintext = serde_json::Map::new();
        plaintext.insert(
            "K".to_string(),
            serde_json::Value::String("partial".to_string()),
        );
        let replacement =
            encrypt_vault(&plaintext, &key, &FileContext::vault("a"), None, 1).unwrap();
        put_vault_file(&store, "a", &replacement);
        put_vault_file(&store, "b", &replacement);
        // A vault the restore never targeted must survive recovery. Written
        // below the check that refuses this, as an older version would.
        store
            .with_write_lock(|| {
                store.set_secret_ex_unlocked("c", "K", "untouched", None, false, &key)
            })
            .unwrap();
        assert!(backup.exists());

        store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store.get_secret("a", "K", &key).unwrap().as_deref(),
            Some("original")
        );
        assert!(
            !store.vault_exists("b").unwrap(),
            "restore-created vault removed"
        );
        assert_eq!(
            store.get_secret("c", "K", &key).unwrap().as_deref(),
            Some("untouched")
        );
        assert!(!backup.exists(), "recovery snapshot must be cleaned up");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_writers_serialize_under_one_kernel_lock() {
        let dir = temp_dir();
        let store = Arc::new(store_with(dir.clone()));
        let key = Arc::new(key_for(&store));
        let mut handles = Vec::new();
        for thread in 0..4 {
            let store = Arc::clone(&store);
            let key = Arc::clone(&key);
            handles.push(std::thread::spawn(move || {
                for i in 0..8 {
                    store
                        .set_secret("shared", &format!("k{thread}-{i}"), "v", &key)
                        .unwrap();
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(store.list_keys("shared", &key).unwrap().len(), 32);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── Authenticated format (2.4), KDF descriptor (2.5), expiry (2.8),
    //    restore_config race (2.9), auto-lock bounds (2.11) ─────────────

    #[test]
    fn new_store_records_kdf_and_current_format() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let config = store.load_config().unwrap();
        assert_eq!(config.version, STORE_VERSION);
        assert_eq!(config.kdf, Some(KdfParams::current()));
        assert!(!config.accepts_legacy_files());
        assert!(store.unlock(PASSWORD).is_ok());
        assert!(matches!(
            store.unlock("wrong-password"),
            Err(VaultError::WrongPassword)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn swapped_files_do_not_decrypt_in_another_context() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("alpha", "K", "alpha-value", &key).unwrap();
        store
            .set_secret("alpha", "K", "alpha-value-2", &key)
            .unwrap(); // history
        store.delete_secret("alpha", "K", &key).unwrap(); // trash
        store.set_secret("beta", "K", "beta-value", &key).unwrap();
        let vaults = dir.join("vaults");
        // A vault moved under another name.
        std::fs::copy(vaults.join("alpha.vault"), vaults.join("gamma.vault")).unwrap();
        // History and trash sidecars copied into vaults/.
        std::fs::copy(dir.join("history/alpha.vault"), vaults.join("alpha.vault")).unwrap();
        std::fs::copy(dir.join("trash/alpha.vault"), vaults.join("beta.vault")).unwrap();
        for name in ["alpha", "beta", "gamma"] {
            let err = store
                .get_secret_entries(name, &key)
                .unwrap_err()
                .to_string();
            for value in ["alpha-value", "beta-value"] {
                assert!(!err.contains(value), "{err}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_store_migrates_once_and_then_refuses_legacy_files() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let old_key = make_legacy(&store);
        write_legacy_file(
            &dir.join("vaults/app.vault"),
            &serde_json::json!({"K": SecretEntry::new("current", "2024-01-01T00:00:00Z").to_value()}),
            &old_key,
        );
        write_legacy_file(
            &dir.join("history/app.vault"),
            &serde_json::json!({"K": [SecretEntry::new("previous", "2023-01-01T00:00:00Z").to_value()]}),
            &old_key,
        );
        let old_config = std::fs::read_to_string(dir.join("config.json")).unwrap();
        let legacy_vault = std::fs::read_to_string(dir.join("vaults/app.vault")).unwrap();

        let key = store.unlock(PASSWORD).unwrap();
        let config = store.load_config().unwrap();
        assert_eq!(config.version, STORE_VERSION);
        assert_ne!(*key, old_key, "migration must re-key under a fresh salt");
        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("current")
        );
        let history = store.get_secret_history("app", "K", &key).unwrap();
        assert_eq!(history[0].value, "previous");
        let raw: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(dir.join("vaults/app.vault")).unwrap())
                .unwrap();
        assert_eq!(raw.version, crate::crypto::FORMAT_VERSION);
        assert!(std::fs::read_to_string(dir.join("audit.log"))
            .unwrap()
            .contains("FORMAT_MIGRATION"));

        // A legacy file planted into the migrated store is refused.
        std::fs::write(dir.join("vaults/app.vault"), &legacy_vault).unwrap();
        assert!(store.get_secret_entries("app", &key).is_err());
        // Restoring the pre-migration config reopens nothing: migrated files
        // do not decrypt under the old salt, so the forced re-migration
        // fails closed and rolls back instead of reading legacy material.
        store.set_secret("other", "K", "v", &key).unwrap();
        std::fs::write(dir.join("config.json"), &old_config).unwrap();
        assert!(store.unlock(PASSWORD).is_err());
        let old_key_again = store.load_config().unwrap().derive_key(PASSWORD).unwrap();
        assert!(store.get_secret_entries("other", &old_key_again).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_refuses_legacy_blobs_into_a_migrated_store() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        let legacy = crate::crypto::encrypt_vault_legacy(
            serde_json::json!({"K": "v"}).as_object().unwrap(),
            &key,
        )
        .unwrap();
        let mut vaults = serde_json::Map::new();
        vaults.insert("a".into(), serde_json::to_value(&legacy).unwrap());
        assert!(store.restore_encrypted_vaults(&vaults, &key).is_err());
        assert!(!store.vault_exists("a").unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_config_never_replaces_an_existing_config() {
        let source = temp_dir();
        let source_store = store_with(source.clone());
        let backup_config = source_store.load_config().unwrap();
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        store.restore_config(&backup_config).unwrap();
        assert_eq!(store.load_config().unwrap(), backup_config);
        // A second restore with different material is a no-op.
        let other = temp_dir();
        let other_config = store_with(other.clone()).load_config().unwrap();
        store.restore_config(&other_config).unwrap();
        assert_eq!(store.load_config().unwrap(), backup_config);
        // A config from a newer Vaultly is refused before anything is written.
        let fresh = temp_dir();
        let mut newer = backup_config.clone();
        newer.version = STORE_VERSION + 1;
        assert!(VaultStore::with_dir(fresh.clone())
            .restore_config(&newer)
            .is_err());
        assert!(!fresh.join("config.json").exists());
        for d in [source, dir, other, fresh] {
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    #[test]
    fn expiry_is_validated_and_normalized_on_write() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        assert!(store
            .set_secret_ex("v", "K", "x", Some("never"), &key)
            .is_err());
        store
            .set_secret_ex("v", "K", "x", Some("2999-01-01T01:00:00+01:00"), &key)
            .unwrap();
        let entries = store.get_secret_entries("v", &key).unwrap();
        assert_eq!(
            entries["K"].expires_at.as_deref(),
            Some("2999-01-01T00:00:00.000Z")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_lock_minutes_are_bounded_at_init() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let previous = std::env::var_os("VAULTLY_AUTO_LOCK_MINUTES");
        for (raw, expected) in [
            ("0", Ok(None)),
            ("15", Ok(Some(15))),
            ("", Ok(None)),
            ("-1", Err(())),
            ("abc", Err(())),
            ("99999999999999999999", Err(())),
            ("43201", Err(())),
        ] {
            std::env::set_var("VAULTLY_AUTO_LOCK_MINUTES", raw);
            let got = auto_lock_minutes_from_env().map_err(|_| ());
            assert_eq!(got, expected, "{raw}");
        }
        match previous {
            Some(v) => std::env::set_var("VAULTLY_AUTO_LOCK_MINUTES", v),
            None => std::env::remove_var("VAULTLY_AUTO_LOCK_MINUTES"),
        }
    }

    // ─── Storage & audit regression tests (section 5, 11.10) ─────────

    fn snapshot_dirs_in(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(".restore-backup-") || n.starts_with(".rekey-backup-"))
            .collect()
    }

    /// A v3 vault blob bound to vault `vault` (backup payload fixture).
    fn blob(key: &[u8], vault: &str, k: &str, v: &str) -> serde_json::Value {
        let mut plaintext = serde_json::Map::new();
        plaintext.insert(k.to_string(), serde_json::Value::String(v.to_string()));
        serde_json::to_value(
            encrypt_vault(&plaintext, key, &FileContext::vault(vault), None, 1).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn concurrent_init_never_replaces_a_config() {
        // 5.1: the initialized check is repeated under the lock and the
        // config is published with link(), so exactly one init wins.
        let dir = temp_dir();
        let results: Vec<_> = (0..4)
            .map(|_| {
                let dir = dir.clone();
                std::thread::spawn(move || VaultStore::with_dir(dir).init_vault(PASSWORD))
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(results
            .iter()
            .filter_map(|r| r.as_ref().err())
            .all(|e| matches!(e, VaultError::AlreadyInitialized(_))));
    }

    #[test]
    fn init_store_seals_the_policy_for_new_stores_and_keeps_an_existing_file() {
        let sealed = |store: &VaultStore| {
            let bytes = fs::read(store.owner_policy_path()).unwrap();
            fs::read_to_string(store.owner_policy_mac_path()).is_ok_and(|mac| {
                let purpose = crate::policy::POLICY_MAC_PURPOSE;
                crate::policy::verify_owner_mac(&key_for(store), purpose, &bytes, &mac)
            })
        };
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        assert!(store.init_store(PASSWORD).unwrap());
        assert!(sealed(&store));
        // A second init changes neither the store nor its policy.
        let before = fs::read(store.owner_policy_path()).unwrap();
        assert!(store.init_store(PASSWORD).is_err());
        assert_eq!(fs::read(store.owner_policy_path()).unwrap(), before);

        // A file that was there first never becomes the owner's grant.
        let dir = temp_dir();
        let store = VaultStore::with_dir(dir.clone());
        let planted = r#"{"*": {"allowed_operations": "*"}}"#;
        crate::policy::write_private_atomic(&store.owner_policy_path(), planted.as_bytes())
            .unwrap();
        assert!(!store.init_store(PASSWORD).unwrap());
        assert_eq!(
            fs::read_to_string(store.owner_policy_path()).unwrap(),
            planted
        );
        assert!(!sealed(&store));

        // Tests and the demo create stores without a policy.
        let dir = temp_dir();
        assert!(!store_with(dir.clone()).owner_policy_path().exists());
    }

    #[test]
    fn lock_contention_is_an_error_not_an_empty_store() {
        // 5.2: a busy store must never read as "no vaults".
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let holder = fs::OpenOptions::new()
            .write(true)
            .open(store.lock_path())
            .unwrap();
        assert_eq!(
            // SAFETY: the file is open, so its descriptor is valid.
            unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        // At the same time, because each of them waits for `LOCK_WAIT`.
        std::thread::scope(|scope| {
            let list = scope.spawn(|| store.try_list_vaults().map(|_| ()));
            let vaults = scope.spawn(|| store.try_get_encrypted_vaults().map(|_| ()));
            let backup = scope.spawn(|| store.backup_snapshot().map(|_| ()));
            // Nothing could be checked, which is not a sign of tampering.
            let integrity = scope.spawn(|| store.report_integrity(&key).map(|_| ()));
            for call in [list, vaults, backup, integrity] {
                let result = call.join().unwrap();
                assert!(
                    matches!(result, Err(VaultError::StoreBusy(_))),
                    "{result:?}"
                );
            }
        });
        // SAFETY: the file is open, so its descriptor is valid.
        unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_UN) };
        assert_eq!(store.try_list_vaults().unwrap(), vec!["app"]);
        let log = fs::read_to_string(dir.join("audit.log")).unwrap();
        assert!(!log.contains("INTEGRITY_ALERT"), "{log}");
    }

    #[test]
    fn the_next_writer_keeps_its_place_and_lets_nested_reads_pass() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let queue = store.open_lock_file(QUEUE_LOCK).unwrap();
        std::thread::scope(|scope| {
            let writer = store
                .with_read_lock(|| {
                    let writer = scope.spawn(|| store.set_secret("app", "K", "new", &key));
                    // It waits for this read, first in the queue.
                    while flock(&queue, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
                        flock(&queue, libc::LOCK_UN).unwrap();
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    // A read inside this one must not wait for that writer.
                    let value = store.get_secret("app", "K", &key)?;
                    assert_eq!(value.as_deref(), Some("v"));
                    assert!(!writer.is_finished());
                    Ok(writer)
                })
                .unwrap();
            writer.join().unwrap().unwrap();
        });
        // Nobody waits any more, so the queue is free.
        flock(&queue, libc::LOCK_EX | libc::LOCK_NB).unwrap();
    }

    #[test]
    fn a_process_that_writes_in_a_loop_does_not_starve_the_others() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "BUSY", "v", &key).unwrap();
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let busy = VaultStore::with_dir(dir.clone());
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    busy.set_secret("app", "BUSY", "v", &key).unwrap();
                }
            });
            let results: Vec<_> = (0..20)
                .map(|i| store.set_secret("app", "MINE", &i.to_string(), &key))
                .collect();
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            for result in results {
                result.unwrap();
            }
        });
    }

    #[test]
    fn backup_snapshot_pairs_config_and_vaults() {
        // 5.8: one shared lock for config and vault enumeration.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let (config, vaults) = store.backup_snapshot().unwrap();
        assert_eq!(config.salt, store.load_config().unwrap().salt);
        assert_eq!(vaults.len(), 1);
    }

    // 11.10: deletion, reordering, truncation and re-forging.

    fn anchored_store(dir: &Path) -> (VaultStore, Vec<u8>) {
        let store = store_with(dir.to_path_buf());
        let key = key_for(&store);
        for (i, action) in ["A", "B", "C", "D"].iter().enumerate() {
            let entry = serde_json::json!({"ts": format!("2026-01-0{}T00:00:00Z", i + 1), "action": action, "detail": "x", "caller": "human"});
            store.append_audit_line_keyed(&entry, Some(&key)).unwrap();
        }
        (store, key)
    }

    fn audit_lines(dir: &Path) -> Vec<String> {
        std::fs::read_to_string(dir.join("audit.log"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn write_audit_lines(dir: &Path, lines: &[String]) {
        let mut raw = lines.join("\n");
        if !raw.is_empty() {
            raw.push('\n');
        }
        std::fs::write(dir.join("audit.log"), raw).unwrap();
    }

    #[test]
    fn audit_chain_detects_deleted_middle_entry() {
        let dir = temp_dir();
        let (store, key) = anchored_store(&dir);
        assert!(store.verify_audit_chain_keyed(&key).unwrap().is_empty());
        let mut lines = audit_lines(&dir);
        lines.remove(2);
        write_audit_lines(&dir, &lines);
        assert!(!store.verify_audit_chain().unwrap().is_empty());
        assert!(!store.verify_audit_chain_keyed(&key).unwrap().is_empty());
    }

    #[test]
    fn audit_chain_detects_reordered_entries() {
        let dir = temp_dir();
        let (store, key) = anchored_store(&dir);
        let mut lines = audit_lines(&dir);
        lines.swap(1, 2);
        write_audit_lines(&dir, &lines);
        assert!(!store.verify_audit_chain_keyed(&key).unwrap().is_empty());
    }

    #[test]
    fn audit_anchor_detects_tail_truncation_and_last_line_edit() {
        let dir = temp_dir();
        let (store, key) = anchored_store(&dir);
        let lines = audit_lines(&dir);

        // Tail truncation leaves a self-consistent prefix: only the anchor
        // can tell.
        write_audit_lines(&dir, &lines[..lines.len() - 1]);
        let v = store.verify_audit_chain_keyed(&key).unwrap();
        assert!(v.iter().any(|(_, r)| r.contains("anchor")), "{v:?}");
        assert!(!store.verify_audit_chain().unwrap().is_empty());

        // Editing the last entry changes the anchored head.
        let mut edited = lines.clone();
        let mut last: serde_json::Value = serde_json::from_str(edited.last().unwrap()).unwrap();
        last["action"] = "FORGED".into();
        *edited.last_mut().unwrap() = last.to_string();
        write_audit_lines(&dir, &edited);
        assert!(!store.verify_audit_chain_keyed(&key).unwrap().is_empty());

        // Deleting the whole log.
        std::fs::remove_file(dir.join("audit.log")).unwrap();
        assert!(!store.verify_audit_chain_keyed(&key).unwrap().is_empty());
    }

    #[test]
    fn audit_anchor_detects_full_reforge_and_anchor_deletion() {
        let dir = temp_dir();
        let (store, key) = anchored_store(&dir);
        let lines = audit_lines(&dir);

        // A same-UID attacker re-chains a shortened log and rewrites the
        // anchor's head: the chain verifies, the MAC cannot.
        let zeros = "0".repeat(64);
        let mut prev = zeros;
        let mut forged = Vec::new();
        for line in &lines[..2] {
            let mut v: serde_json::Value = serde_json::from_str(line).unwrap();
            v["prevHash"] = prev.clone().into();
            let text = v.to_string();
            prev = sha256_hex(text.as_bytes());
            forged.push(text);
        }
        write_audit_lines(&dir, &forged);
        let anchor = serde_json::json!({"version": 1, "head": prev, "mac": "00"});
        std::fs::write(dir.join(AUDIT_ANCHOR_FILE), anchor.to_string()).unwrap();
        assert!(
            store.verify_audit_chain().unwrap().is_empty(),
            "keyless cannot see it"
        );
        let v = store.verify_audit_chain_keyed(&key).unwrap();
        assert!(v.iter().any(|(_, r)| r.contains("MAC")), "{v:?}");

        // Deleting the anchor while anchored entries remain is reported.
        write_audit_lines(&dir, &lines[..2]);
        std::fs::remove_file(dir.join(AUDIT_ANCHOR_FILE)).unwrap();
        let v = store.verify_audit_chain().unwrap();
        assert!(
            v.iter().any(|(_, r)| r.contains("anchor is missing")),
            "{v:?}"
        );
    }

    #[test]
    fn audit_rotation_chains_generations_and_detects_a_missing_one() {
        // 5.3: rotation keeps numbered generations and continues the chain.
        let dir = temp_dir();
        let (store, key) = anchored_store(&dir);
        let path = store.audit_log_path();
        let pad = |n: usize| {
            let mut lines = audit_lines(&dir);
            let filler = "f".repeat(AUDIT_MAX_BYTES as usize);
            for _ in 0..n {
                let prev = sha256_hex(lines.last().unwrap().as_bytes());
                let entry =
                    serde_json::json!({"action": "PAD", "detail": filler, "prevHash": prev});
                lines.push(entry.to_string());
            }
            write_audit_lines(&dir, &lines);
        };
        pad(1);
        store
            .append_audit_line_keyed(&serde_json::json!({"action": "AFTER1"}), Some(&key))
            .unwrap();
        pad(1);
        store
            .append_audit_line_keyed(&serde_json::json!({"action": "AFTER2"}), Some(&key))
            .unwrap();
        assert!(VaultStore::audit_generation_path(&path, 1).exists());
        assert!(VaultStore::audit_generation_path(&path, 2).exists());
        let first_new: serde_json::Value = serde_json::from_str(&audit_lines(&dir)[0]).unwrap();
        assert_ne!(
            first_new["prevHash"],
            "0".repeat(64),
            "chain must not restart"
        );
        assert!(store.verify_audit_chain_keyed(&key).unwrap().is_empty());

        // Removing a middle generation breaks the cross-generation chain.
        std::fs::remove_file(VaultStore::audit_generation_path(&path, 1)).unwrap();
        assert!(!store.verify_audit_chain().unwrap().is_empty());
    }

    #[test]
    fn torn_audit_tail_is_quarantined_and_chain_stays_intact() {
        // 5.24: a crash mid-append must not read as tampering forever.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        store.audit("A", "first");
        let path = store.audit_log_path();
        let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"{\"action\":\"TORN\",\"detail\":\"half")
            .unwrap();
        drop(f);
        store.audit("B", "after crash");
        assert!(store.verify_audit_chain().unwrap().is_empty());
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("AUDIT_REPAIR"));
        assert!(!raw.contains("TORN"));
        assert!(std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with("audit.log.torn-")));
    }

    #[test]
    fn one_damaged_audit_line_is_one_violation() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        store.audit("A", "1");
        store.audit("B", "2");
        let mut lines = audit_lines(&dir);
        let next = lines[2].clone();
        lines[1] = "garbage-not-json".into();
        // Re-chain the following line onto the damaged one: only the
        // damaged line itself is reported.
        let mut v: serde_json::Value = serde_json::from_str(&next).unwrap();
        v["prevHash"] = sha256_hex(b"garbage-not-json").into();
        lines[2] = v.to_string();
        write_audit_lines(&dir, &lines);
        assert_eq!(store.verify_audit_chain().unwrap().len(), 1);
    }

    #[test]
    fn stale_key_cannot_create_or_modify_vaults_after_rekey() {
        // 5.13: a session that unlocked before `passwd` must not write.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let old_key = key_for(&store);
        store.set_secret("app", "K", "v", &old_key).unwrap();
        VaultStore::with_dir(dir.to_path_buf())
            .rekey(PASSWORD, "new-master-password")
            .unwrap();
        assert!(matches!(
            store.set_secret("brand-new", "K", "v", &old_key),
            Err(VaultError::StaleKey)
        ));
        assert!(!store.vault_exists("brand-new").unwrap(), "nothing written");
        let mut entries = serde_json::Map::new();
        entries.insert("K".into(), "v".into());
        assert!(matches!(
            store.import_secrets("other", &entries, &old_key),
            Err(VaultError::StaleKey)
        ));
        assert!(!store.key_is_current(&old_key).unwrap());
    }

    #[test]
    fn failed_restore_leaves_no_snapshot_to_replay() {
        // 5.18: a rolled-back restore removes its snapshot, so a later
        // unlock cannot revert newer writes.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "original", &key).unwrap();
        let mut vaults = serde_json::Map::new();
        vaults.insert("a".into(), blob(&key, "a", "K", "replaced"));
        vaults.insert("b".into(), blob(&key, "b", "K", "replaced"));
        std::fs::create_dir(store.get_vault_file_path("b").unwrap()).unwrap();
        assert!(store.restore_encrypted_vaults(&vaults, &key).is_err());
        assert!(
            snapshot_dirs_in(&dir).is_empty(),
            "{:?}",
            snapshot_dirs_in(&dir)
        );

        std::fs::remove_dir(store.get_vault_file_path("b").unwrap()).unwrap();
        store
            .set_secret("later", "K", "written after", &key)
            .unwrap();
        store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store.get_secret("later", "K", &key).unwrap().as_deref(),
            Some("written after")
        );
    }

    #[test]
    fn a_live_session_cannot_write_until_an_interrupted_restore_is_settled() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "before", &key).unwrap();
        let config = store.load_config().unwrap();
        let manifest = RestoreManifest {
            targets: vec!["a.vault".into()],
            ..RestoreManifest::default()
        };
        store
            .snapshot_vault_files(&dir.join(".restore-backup-cut"), manifest, &config, &[])
            .unwrap();
        // The next unlock replays the snapshot, so this write would be lost.
        assert!(matches!(
            store.set_secret("a", "K", "after", &key),
            Err(VaultError::RecoveryPending(_))
        ));
        store.unlock(PASSWORD).unwrap();
        store.set_secret("a", "K", "after", &key).unwrap();
        store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store.get_secret("a", "K", &key).unwrap().as_deref(),
            Some("after")
        );
    }

    #[test]
    fn a_vault_is_not_deleted_when_the_seal_cannot_record_it() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "v", &key).unwrap();
        let mut config = store.load_config().unwrap();
        config.vault_set = None;
        store.save_config(&config).unwrap();
        assert!(matches!(
            store.delete_vault("a", &key),
            Err(VaultError::Tampered(_))
        ));
        assert!(store.vault_exists("a").unwrap());
    }

    #[test]
    fn committed_or_partial_restore_snapshots_never_revert_data() {
        // Crash after commit (snapshot still present, marked committed) and
        // crash before the in_progress marker: recovery only removes them.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "restored", &key).unwrap();
        let config = store.load_config().unwrap();
        for (name, state) in [
            (".restore-backup-committed", Some(STATE_COMMITTED)),
            (".restore-backup-partial", None),
            (".rekey-backup-partial", None),
        ] {
            let backup = dir.join(name);
            std::fs::create_dir_all(backup.join("vaults")).unwrap();
            std::fs::write(backup.join("generation"), config_generation(&config)).unwrap();
            if let Some(state) = state {
                // A committed snapshot whose manifest would delete "a".
                let manifest = RestoreManifest {
                    saved_sidecars: Vec::new(),
                    saved: Vec::new(),
                    targets: vec!["a.vault".into()],
                };
                std::fs::write(backup.join("manifest.txt"), manifest.render()).unwrap();
                std::fs::write(backup.join("state"), format!("{state}\n")).unwrap();
            }
        }
        store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store.get_secret("a", "K", &key).unwrap().as_deref(),
            Some("restored")
        );
        assert!(
            snapshot_dirs_in(&dir).is_empty(),
            "{:?}",
            snapshot_dirs_in(&dir)
        );
    }

    #[test]
    fn empty_or_truncated_manifest_is_never_acted_on() {
        // 5.20: an invalid manifest must leave live vaults and copies alone.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "live", &key).unwrap();
        let config = store.load_config().unwrap();
        let manifest = RestoreManifest {
            saved_sidecars: Vec::new(),
            saved: vec!["a.vault".into()],
            targets: vec!["a.vault".into()],
        };
        for (name, text) in [
            (".restore-backup-empty", String::new()),
            (".restore-backup-cut", manifest.render()[..20].to_string()),
            (".restore-backup-noend", manifest.body()),
        ] {
            let backup = dir.join(name);
            std::fs::create_dir_all(backup.join("vaults")).unwrap();
            std::fs::write(backup.join("manifest.txt"), text).unwrap();
            std::fs::write(backup.join("generation"), config_generation(&config)).unwrap();
            std::fs::write(backup.join("state"), "in_progress\n").unwrap();
        }
        store.unlock(PASSWORD).unwrap();
        assert_eq!(
            store.get_secret("a", "K", &key).unwrap().as_deref(),
            Some("live")
        );
        assert_eq!(snapshot_dirs_in(&dir).len(), 3, "left for manual repair");
        // A new restore refuses to start on top of them.
        assert!(matches!(
            store.restore_encrypted_vaults(&serde_json::Map::new(), &key),
            Err(VaultError::RecoveryPending(_))
        ));
    }

    #[test]
    fn manifest_with_missing_copy_fails_before_deleting_anything() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "live", &key).unwrap();
        store.set_secret("new", "K", "live", &key).unwrap();
        let manifest = RestoreManifest {
            saved_sidecars: Vec::new(),
            saved: vec!["a.vault".into()],
            targets: vec!["new.vault".into()],
        };
        let backup = dir.join(".restore-backup-x");
        std::fs::create_dir_all(backup.join("vaults")).unwrap();
        // The saved copy of "a" is missing.
        assert!(store
            .with_write_lock(|| store.restore_vault_files(&backup, &manifest))
            .is_err());
        assert!(store.vault_exists("new").unwrap(), "nothing deleted");
    }

    #[test]
    fn restore_snapshot_from_another_key_generation_is_not_replayed() {
        // 5.19: a pending restore snapshot taken before `passwd` must never be
        // written over re-encrypted vaults.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "v", &key).unwrap();
        let backup = dir.join(".restore-backup-old");
        let config = store.load_config().unwrap();
        let manifest = RestoreManifest {
            saved_sidecars: Vec::new(),
            saved: Vec::new(),
            targets: vec!["a.vault".into()],
        };
        store
            .snapshot_vault_files(&backup, manifest, &config, &[])
            .unwrap();
        // Simulate a rekey by an older build that did not settle snapshots.
        let new_salt = generate_salt();
        let new_key = derive_key_with("new-pass", &new_salt, &KdfParams::current()).unwrap();
        let mut config = store.load_config().unwrap();
        config.salt = new_salt;
        config.verifier = create_verifier(&new_key).unwrap();
        config.vault_set = Some(make_seal(
            &new_key,
            BTreeMap::new(),
            config.auto_lock_minutes,
        ));
        let file = encrypt_vault(
            &store.get_secrets("a", &key).unwrap(),
            &new_key,
            &FileContext::vault("a"),
            None,
            1,
        )
        .unwrap();
        store.save_config(&config).unwrap();
        put_vault_file(&store, "a", &file);

        let unlocked = store.unlock("new-pass").unwrap();
        assert!(store.vault_exists("a").unwrap(), "not deleted by a replay");
        assert_eq!(
            store.get_secret("a", "K", &unlocked).unwrap().as_deref(),
            Some("v")
        );
        assert!(backup.exists(), "left in place and reported");
    }

    #[test]
    fn rekey_settles_a_pending_restore_first() {
        // 5.19: rekey rolls back an interrupted restore under its own lock,
        // so no old-key snapshot survives the re-encryption.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "original", &key).unwrap();
        let config = store.load_config().unwrap();
        let backup = dir.join(".restore-backup-pending");
        let manifest = RestoreManifest {
            saved_sidecars: Vec::new(),
            saved: Vec::new(),
            targets: vec!["a.vault".into(), "b.vault".into()],
        };
        store
            .snapshot_vault_files(&backup, manifest, &config, &[])
            .unwrap();
        store
            .with_write_lock(|| {
                store.set_secret_ex_unlocked("b", "K", "half-restored", None, false, &key)
            })
            .unwrap();

        store.rekey(PASSWORD, "new-master-password").unwrap();
        let new_key = store.unlock("new-master-password").unwrap();
        assert_eq!(
            store.get_secret("a", "K", &new_key).unwrap().as_deref(),
            Some("original")
        );
        assert!(!store.vault_exists("b").unwrap());
        assert!(snapshot_dirs_in(&dir).is_empty());
    }

    #[test]
    fn interrupted_rekey_after_commit_keeps_the_new_password() {
        // Crash between the config commit and the `committed` marker: the
        // password decides. The new password keeps the new generation.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("v", "K", "value", &key).unwrap();
        let old_config = store.load_config().unwrap();
        let backup = dir.join(".rekey-backup-crash");
        store.snapshot_to(&backup, &old_config).unwrap();
        let new_salt = generate_salt();
        let new_key = derive_key_with("new-pass", &new_salt, &KdfParams::current()).unwrap();
        let file = encrypt_vault(
            &store.get_secrets("v", &key).unwrap(),
            &new_key,
            &FileContext::vault("v"),
            None,
            1,
        )
        .unwrap();
        put_vault_file(&store, "v", &file);
        let mut config = old_config.clone();
        config.salt = new_salt;
        config.verifier = create_verifier(&new_key).unwrap();
        config.vault_set = Some(make_seal(
            &new_key,
            BTreeMap::new(),
            config.auto_lock_minutes,
        ));
        store.save_config(&config).unwrap();

        let unlocked = store.unlock("new-pass").unwrap();
        assert_eq!(
            store.get_secret("v", "K", &unlocked).unwrap().as_deref(),
            Some("value")
        );
        assert!(!backup.exists());
        assert!(matches!(
            store.unlock(PASSWORD),
            Err(VaultError::WrongPassword)
        ));
    }

    #[test]
    fn concurrent_unlock_never_undoes_a_live_restore() {
        // 5.21: recovery decides under the store lock, so an unlock racing a
        // restore never sees its snapshot as interrupted.
        let dir = temp_dir();
        let store = Arc::new(store_with(dir.clone()));
        let key = key_for(&store);
        let mut payload = serde_json::Map::new();
        for i in 0..6 {
            payload.insert(
                format!("r{i}"),
                blob(&key, &format!("r{i}"), "K", "restored"),
            );
        }
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let unlocker = {
            let store = Arc::clone(&store);
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    store.unlock(PASSWORD).unwrap();
                }
            })
        };
        for _ in 0..5 {
            store.restore_encrypted_vaults(&payload, &key).unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        unlocker.join().unwrap();
        for i in 0..6 {
            assert_eq!(
                store
                    .get_secret(&format!("r{i}"), "K", &key)
                    .unwrap()
                    .as_deref(),
                Some("restored")
            );
        }
        assert!(snapshot_dirs_in(&dir).is_empty());
    }

    #[test]
    fn legacy_restore_snapshot_is_left_alone() {
        // A pre-upgrade snapshot (manifest without trailer, no state) may be
        // a leftover from a rolled-back restore: never replay it.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("live", "K", "keep", &key).unwrap();
        let legacy = dir.join(".restore-backup-1700000000000");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("manifest.txt"), "").unwrap();
        store.unlock(PASSWORD).unwrap();
        assert!(store.vault_exists("live").unwrap());
        assert!(legacy.exists());
    }

    #[test]
    fn restore_backup_verifies_generation_password_and_blobs() {
        // 5.6
        let dir = temp_dir();
        let store = store_with(dir.join("a"));
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let (config, vaults) = store.backup_snapshot().unwrap();

        // Another store (different salt) refuses the backup as a conflict.
        let other = store_with(dir.join("b"));
        let other_key = key_for(&other);
        other.set_secret("app", "K", "mine", &other_key).unwrap();
        assert!(matches!(
            other.restore_backup(Some(&config), &vaults, PASSWORD, &RestoreOptions::default()),
            Err(VaultError::BackupConflict(_))
        ));
        assert_eq!(
            other.get_secret("app", "K", &other_key).unwrap().as_deref(),
            Some("mine")
        );

        // Wrong password: nothing written.
        assert!(matches!(
            store.restore_backup(
                Some(&config),
                &vaults,
                "wrong-password",
                &RestoreOptions::default()
            ),
            Err(VaultError::WrongPassword)
        ));

        // A blob that does not decrypt with this store's key is refused.
        let mut foreign = vaults.clone();
        foreign.insert("evil".into(), blob(&other_key, "evil", "K", "x"));
        assert!(matches!(
            store.restore_backup(None, &foreign, PASSWORD, &RestoreOptions::default()),
            Err(VaultError::BackupConflict(_))
        ));
        assert!(!store.vault_exists("evil").unwrap());

        // A fresh directory needs the bundled config, and gets it.
        let fresh = VaultStore::with_dir(dir.join("fresh"));
        assert!(matches!(
            fresh.restore_backup(None, &vaults, PASSWORD, &RestoreOptions::default()),
            Err(VaultError::BackupConflict(_))
        ));
        assert!(!fresh.is_initialized());
        assert!(fresh
            .restore_backup(Some(&config), &vaults, "wrong", &RestoreOptions::default())
            .is_err());
        assert!(
            !fresh.is_initialized(),
            "no config before the password verifies"
        );
        assert_eq!(
            fresh
                .restore_backup(Some(&config), &vaults, PASSWORD, &RestoreOptions::default())
                .unwrap()
                .restored,
            1
        );
        let fresh_key = key_for(&fresh);
        assert_eq!(
            fresh.get_secret("app", "K", &fresh_key).unwrap().as_deref(),
            Some("v")
        );
    }

    #[test]
    fn checksum_v2_covers_the_config() {
        let mut vaults = serde_json::Map::new();
        vaults.insert("a".into(), "x".into());
        let config = serde_json::json!({"salt": "00", "verifier": {}});
        let mut changed = config.clone();
        changed["salt"] = "01".into();
        assert_ne!(
            backup_checksum_v2(Some(&config), &vaults).unwrap(),
            backup_checksum_v2(Some(&changed), &vaults).unwrap()
        );
        assert_eq!(
            backup_checksum_v2(Some(&config), &vaults).unwrap(),
            backup_checksum_v2(Some(&config), &vaults).unwrap()
        );
    }

    #[test]
    fn delete_vault_purges_sidecars() {
        // 5.9/5.23: nothing of a deleted vault survives for rollback or a
        // re-created vault of the same name.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        store.set_secret("app", "K", "v2", &key).unwrap();
        store.delete_secret("app", "K", &key).unwrap();
        store.set_secret("app", "OTHER", "x", &key).unwrap();
        assert!(store.delete_vault("app", &key).unwrap());
        assert!(!store.history_path("app").unwrap().exists());
        assert!(!store.trash_path("app").unwrap().exists());
        assert!(store
            .get_secret_history("app", "K", &key)
            .unwrap()
            .is_empty());
        assert!(!store.delete_vault("app", &key).unwrap());
    }

    #[test]
    fn purge_trash_strips_history_so_rollback_cannot_resurrect() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store
            .set_secret("app", "TOKEN", "deleted-value", &key)
            .unwrap();
        store.set_secret("app", "KEEP", "a", &key).unwrap();
        store.set_secret("app", "KEEP", "b", &key).unwrap();
        store.delete_secret("app", "TOKEN", &key).unwrap();
        assert_eq!(
            store
                .get_secret_history("app", "TOKEN", &key)
                .unwrap()
                .len(),
            1
        );
        assert!(store.purge_trash("app", &key).unwrap());
        assert!(store.list_trash("app", &key).unwrap().is_empty());
        assert!(store
            .get_secret_history("app", "TOKEN", &key)
            .unwrap()
            .is_empty());
        assert!(!store
            .restore_secret_version("app", "TOKEN", 0, &key)
            .unwrap());
        // Unrelated history survives.
        assert_eq!(
            store.get_secret_history("app", "KEEP", &key).unwrap().len(),
            1
        );
        assert_eq!(store.purge_history("app", Some("KEEP"), &key).unwrap(), 1);
        assert!(store
            .get_secret_history("app", "KEEP", &key)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn trash_restore_pops_the_entry_and_trash_is_capped() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        store.delete_secret("app", "K", &key).unwrap();
        assert!(store.restore_trash("app", "K", &key).unwrap());
        assert!(store.list_trash("app", &key).unwrap().is_empty());
        assert!(!store.restore_trash("app", "K", &key).unwrap());

        let mut map = serde_json::Map::new();
        let items: Vec<serde_json::Value> = (0..MAX_TRASH_ENTRIES + 5)
            .map(|i| {
                serde_json::to_value(TrashEntry {
                    key: "K".into(),
                    entry: SecretEntry::new("v", "2026-01-01T00:00:00Z"),
                    deleted_at: format!("2026-01-01T00:00:{:02}.{:03}Z", i / 1000, i % 1000),
                })
                .unwrap()
            })
            .collect();
        map.insert("K".into(), serde_json::Value::Array(items));
        VaultStore::cap_sidecar(&mut map, MAX_TRASH_ENTRIES, "deletedAt", false);
        let left = map["K"].as_array().unwrap();
        assert_eq!(left.len(), MAX_TRASH_ENTRIES);
        assert_eq!(
            left[0]["deletedAt"], "2026-01-01T00:00:00.005Z",
            "oldest dropped"
        );
    }

    #[test]
    fn corrupt_history_sidecar_is_quarantined_not_silently_lost() {
        // 5.10: history errors propagate; a corrupt sidecar is moved aside
        // and audited instead of blocking every write.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        std::fs::write(store.history_path("app").unwrap(), b"{corrupt").unwrap();
        store.set_secret("app", "K", "v2", &key).unwrap();
        assert_eq!(store.get_secret_history("app", "K", &key).unwrap().len(), 1);
        let aside = std::fs::read_dir(dir.join("history"))
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(aside);
        let log = std::fs::read_to_string(store.audit_log_path()).unwrap();
        assert!(log.contains("SIDECAR_QUARANTINE"));
    }

    #[test]
    fn import_keeps_overwritten_values_in_history() {
        // 5.22
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "before-import", &key).unwrap();
        let mut entries = serde_json::Map::new();
        entries.insert("K".into(), "after-import".into());
        entries.insert("NEW".into(), "n".into());
        store.import_secrets("app", &entries, &key).unwrap();
        let history = store.get_secret_history("app", "K", &key).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].value, "before-import");
        assert!(store.restore_secret_version("app", "K", 0, &key).unwrap());
        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("before-import")
        );
    }

    #[test]
    fn registry_update_is_transactional_and_never_wipes_on_load_error() {
        // 5.15
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let path = dir.join("deployment-targets.json");
        std::fs::write(&path, "[{\"unknown-future-format\": true}]").unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(store
            .update_deployment_targets(|targets| {
                targets.clear();
                Ok(((), true))
            })
            .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before, "registry untouched");
    }

    #[test]
    fn symlinked_vault_files_are_not_listed_or_followed() {
        // 5.28
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("real", "K", "v", &key).unwrap();
        let outside = dir.join("outside.vault");
        std::fs::copy(store.get_vault_file_path("real").unwrap(), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("vaults").join("linked.vault")).unwrap();
        assert_eq!(store.try_list_vaults().unwrap(), vec!["real"]);
        assert!(matches!(
            store.get_secret("linked", "K", &key),
            Err(VaultError::VaultCorrupt(_, _))
        ));
    }

    #[test]
    fn lock_file_is_never_followed_through_a_symlink_and_mode_is_repaired() {
        // 5.11
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let lock = store.lock_path();
        std::fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
        store.load_config().unwrap();
        let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        std::fs::remove_file(&lock).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, &lock).unwrap();
        assert!(store.load_config().is_err());
    }

    #[test]
    fn rekey_and_restore_keep_the_context_bound_format() {
        // Where the storage protocol meets format 3: snapshot-based rekey and
        // verified restore keep every file context-bound and the KDF recorded.
        let dir = temp_dir();
        let store = store_with(dir.join("a"));
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        store.set_secret("app", "K", "v2", &key).unwrap(); // history
        store.set_secret("app", "GONE", "x", &key).unwrap();
        store.delete_secret("app", "GONE", &key).unwrap(); // trash
        store.rekey(PASSWORD, "rotated-password").unwrap();
        let config = store.load_config().unwrap();
        assert_eq!(config.version, STORE_VERSION);
        assert_eq!(config.kdf, Some(KdfParams::current()));
        for sub in ["vaults", "history", "trash"] {
            let raw = std::fs::read_to_string(dir.join("a").join(sub).join("app.vault")).unwrap();
            let file: VaultFile = serde_json::from_str(&raw).unwrap();
            assert_eq!(file.version, crate::crypto::FORMAT_VERSION, "{sub}");
        }
        let new_key = store.unlock("rotated-password").unwrap();
        assert_eq!(
            store
                .get_secret_history("app", "K", &new_key)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.list_trash("app", &new_key).unwrap().len(), 1);
        assert!(store.verify_audit_chain_keyed(&new_key).unwrap().is_empty());

        let (backup_config, vaults) = store.backup_snapshot().unwrap();
        let fresh = VaultStore::with_dir(dir.join("fresh"));
        assert_eq!(
            fresh
                .restore_backup(
                    Some(&backup_config),
                    &vaults,
                    "rotated-password",
                    &RestoreOptions::default()
                )
                .unwrap()
                .restored,
            1
        );
        let fresh_config = fresh.load_config().unwrap();
        assert_eq!(fresh_config.kdf, Some(KdfParams::current()));
        assert!(!fresh_config.accepts_legacy_files());
        let fresh_key = fresh.unlock("rotated-password").unwrap();
        assert_eq!(
            fresh.get_secret("app", "K", &fresh_key).unwrap().as_deref(),
            Some("v2")
        );
        // A blob bound to another vault name is refused, not restored.
        let mut renamed = serde_json::Map::new();
        renamed.insert("other".into(), vaults["app"].clone());
        assert!(matches!(
            fresh.restore_backup(
                None,
                &renamed,
                "rotated-password",
                &RestoreOptions::default()
            ),
            Err(VaultError::BackupConflict(_))
        ));
    }

    #[test]
    fn swapped_sidecar_is_quarantined_not_read() {
        // A history sidecar copied from another vault does not open under
        // this vault's context: the next write moves it aside.
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("alpha", "K", "a1", &key).unwrap();
        store.set_secret("alpha", "K", "a2", &key).unwrap();
        store.set_secret("beta", "K", "b1", &key).unwrap();
        std::fs::copy(
            dir.join("history/alpha.vault"),
            dir.join("history/beta.vault"),
        )
        .unwrap();
        store.set_secret("beta", "K", "b2", &key).unwrap();
        let history = store.get_secret_history("beta", "K", &key).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].value, "b1");
        let log = std::fs::read_to_string(store.audit_log_path()).unwrap();
        assert!(log.contains("SIDECAR_QUARANTINE"));
    }

    #[test]
    fn store_dir_rejects_empty_relative_and_non_utf8_values() {
        // 5.27
        use std::os::unix::ffi::OsStringExt;
        assert!(store_dir_from(Some("".into())).is_err());
        assert!(store_dir_from(Some("relative/dir".into())).is_err());
        assert!(store_dir_from(Some(std::ffi::OsString::from_vec(vec![b'/', 0xff]))).is_err());
        assert_eq!(
            store_dir_from(Some("/abs/store".into())).unwrap(),
            PathBuf::from("/abs/store")
        );
        assert!(store_dir_from(None).unwrap().ends_with(".vaultly"));
        assert_eq!(parent_dir(Path::new("config.json")), Path::new("."));
    }

    // ── 2.4: header authentication (format 4) and rollback detection ────

    fn read_file(path: &Path) -> VaultFile {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn write_file(path: &Path, file: &VaultFile) {
        std::fs::write(path, serde_json::to_string_pretty(file).unwrap()).unwrap();
    }

    #[test]
    fn edited_label_or_header_fails_closed() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("cf", "TOKEN", "v", &key).unwrap();
        store
            .set_vault_label("cf", Some("Personal".into()), &key)
            .unwrap();
        let path = dir.join("vaults/cf.vault");
        let original = read_file(&path);
        assert_eq!(original.label.as_deref(), Some("Personal"));
        assert_eq!(original.version, crate::crypto::FORMAT_VERSION);

        // The label drives Cloudflare account aliases: an edit is refused by
        // every read and write, and never returned.
        let mut tampered = original.clone();
        tampered.label = Some("Production".into());
        write_file(&path, &tampered);
        assert!(store.get_vault_label("cf", &key).is_err());
        assert!(store.get_secret_entries("cf", &key).is_err());
        assert!(store.set_secret("cf", "OTHER", "x", &key).is_err());
        // Clearing the label or editing updatedAt is caught the same way.
        tampered.label = None;
        write_file(&path, &tampered);
        assert!(store.get_vault_label("cf", &key).is_err());
        let mut tampered = original.clone();
        tampered.updated_at = "2001-01-01T00:00:00.000Z".into();
        write_file(&path, &tampered);
        assert!(store.get_secret_entries("cf", &key).is_err());

        write_file(&path, &original);
        assert_eq!(
            store.get_vault_label("cf", &key).unwrap().as_deref(),
            Some("Personal")
        );
    }

    #[test]
    fn vault_file_rolled_back_to_an_older_copy_is_detected_and_audited() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store
            .set_secret("app", "TOKEN", "revoked-old", &key)
            .unwrap();
        let path = dir.join("vaults/app.vault");
        let old_copy = std::fs::read_to_string(&path).unwrap();
        store
            .rotate_secret("app", "TOKEN", "current", &RotationExpiry::Clear, &key)
            .unwrap();
        store.set_secret("other", "K", "untouched", &key).unwrap();
        assert!(store.integrity_issues(&key).unwrap().is_empty());

        // Same key, same name, valid ciphertext: only the generation shows
        // that the file is older than the store's record.
        std::fs::write(&path, &old_copy).unwrap();
        let err = store.get_secret("app", "TOKEN", &key).unwrap_err();
        assert!(matches!(err, VaultError::Tampered(_)), "{err}");
        assert!(!err.to_string().contains("revoked-old"), "{err}");
        // Writes fail closed too, and other vaults stay readable.
        assert!(matches!(
            store.set_secret("app", "NEW", "x", &key),
            Err(VaultError::Tampered(_))
        ));
        assert_eq!(
            store.get_secret("other", "K", &key).unwrap().as_deref(),
            Some("untouched")
        );
        let issues = store.integrity_issues(&key).unwrap();
        assert_eq!(issues.len(), 1, "{issues:?}");
        assert!(issues[0].contains("vault file 'app'"), "{issues:?}");
        assert!(audit_lines(&dir)
            .iter()
            .any(|line| line.contains("INTEGRITY_ALERT")));
        // Unlock reports it but still succeeds, so the owner can act.
        store.unlock(PASSWORD).unwrap();

        // A rekey refuses to launder the old copy.
        assert!(matches!(
            store.rekey(PASSWORD, "another-password"),
            Err(VaultError::Tampered(_))
        ));

        // The owner accepts the current files: re-sealed under a fresh salt
        // (same password), after which the old copy is the live value...
        let newer_copy = old_copy.clone();
        store.accept_current_files(PASSWORD).unwrap();
        let key = store.unlock(PASSWORD).unwrap();
        assert!(store.integrity_issues(&key).unwrap().is_empty());
        assert_eq!(
            store.get_secret("app", "TOKEN", &key).unwrap().as_deref(),
            Some("revoked-old")
        );
        assert!(audit_lines(&dir)
            .iter()
            .any(|line| line.contains("INTEGRITY_ACCEPT")));
        // ...and no copy from before the re-seal decrypts any more.
        std::fs::write(&path, &newer_copy).unwrap();
        assert!(store.get_secret("app", "TOKEN", &key).is_err());
    }

    #[test]
    fn removed_vault_or_sidecar_reappearing_is_detected() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store
            .set_secret("gone", "K", "deleted-value", &key)
            .unwrap();
        store.set_secret("gone", "K", "second", &key).unwrap();
        let vault_copy = std::fs::read_to_string(dir.join("vaults/gone.vault")).unwrap();
        store.delete_vault("gone", &key).unwrap();
        std::fs::write(dir.join("vaults/gone.vault"), &vault_copy).unwrap();
        assert!(matches!(
            store.get_secret_entries("gone", &key),
            Err(VaultError::Tampered(_))
        ));
        std::fs::remove_file(dir.join("vaults/gone.vault")).unwrap();

        // A purged trash file put back would let `vault_trash_restore`
        // resurrect a value the owner purged.
        store.set_secret("app", "K", "purged-value", &key).unwrap();
        store.delete_secret("app", "K", &key).unwrap();
        let trash_copy = std::fs::read_to_string(dir.join("trash/app.vault")).unwrap();
        store.purge_trash("app", &key).unwrap();
        assert!(!dir.join("trash/app.vault").exists());
        std::fs::write(dir.join("trash/app.vault"), &trash_copy).unwrap();
        assert!(matches!(
            store.list_trash("app", &key),
            Err(VaultError::Tampered(_))
        ));
        assert!(matches!(
            store.restore_trash("app", "K", &key),
            Err(VaultError::Tampered(_))
        ));
    }

    #[test]
    fn missing_recorded_file_is_reported_and_seal_edits_fail_closed() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        std::fs::rename(dir.join("vaults/app.vault"), dir.join("app.vault.bak")).unwrap();
        let issues = store.integrity_issues(&key).unwrap();
        assert!(
            issues
                .iter()
                .any(|i| i.contains("vault/app") && i.contains("missing")),
            "{issues:?}"
        );
        std::fs::rename(dir.join("app.vault.bak"), dir.join("vaults/app.vault")).unwrap();

        // Lowering a recorded generation by hand breaks the seal's MAC.
        let mut config = store.load_config().unwrap();
        let seal = config.vault_set.as_mut().unwrap();
        seal.entries.get_mut("vault/app").unwrap().generation = 1;
        store.save_config(&config).unwrap();
        assert!(matches!(
            store.get_secret_entries("app", &key),
            Err(VaultError::Tampered(_))
        ));
        // So does dropping the seal.
        let mut config = store.load_config().unwrap();
        config.vault_set = None;
        store.save_config(&config).unwrap();
        assert!(store.get_secret_entries("app", &key).is_err());
    }

    #[test]
    fn idle_auto_lock_setting_is_covered_by_the_seal() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let mut config = store.load_config().unwrap();
        config.auto_lock_minutes = Some(MAX_AUTO_LOCK_MINUTES);
        store.save_config(&config).unwrap();
        assert!(matches!(
            store.get_secret_entries("app", &key),
            Err(VaultError::Tampered(_))
        ));
    }

    #[test]
    fn downgraded_store_version_does_not_reopen_older_formats() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let mut config = store.load_config().unwrap();
        config.version = 3;
        store.save_config(&config).unwrap();
        // The verifier is bound to format 4, so the edited config does not
        // unlock (and cannot trigger a migration that would bless old files).
        assert!(matches!(
            store.unlock(PASSWORD),
            Err(VaultError::WrongPassword)
        ));
    }

    #[test]
    fn file_newer_than_its_record_is_accepted_after_a_crash() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v1", &key).unwrap();
        // A crash between the file write and the seal update.
        let mut map = serde_json::Map::new();
        map.insert(
            "K".into(),
            SecretEntry::new("v2", "2024-01-01T00:00:00.000Z").to_value(),
        );
        let file = store
            .with_write_lock(|| store.seal(FileKind::Vault, "app", &map, &key, None))
            .unwrap();
        put_vault_file(&store, "app", &file);
        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("v2")
        );
        store.set_secret("app", "K", "v3", &key).unwrap();
        assert!(store.integrity_issues(&key).unwrap().is_empty());
    }

    #[test]
    fn v3_store_migrates_to_v4_once_and_then_refuses_v3_files() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let old_key = key_for(&store);
        let mut config = store.load_config().unwrap();
        config.version = 3;
        config.verifier = crate::crypto::create_v3_verifier(&old_key).unwrap();
        config.vault_set = None;
        store.save_config(&config).unwrap();
        let mut map = serde_json::Map::new();
        map.insert(
            "K".into(),
            SecretEntry::new("v3-value", "2024-01-01T00:00:00.000Z").to_value(),
        );
        let mut v3 =
            crate::crypto::encrypt_vault_v3(&map, &old_key, &FileContext::vault("app")).unwrap();
        // Format 3 left the label unauthenticated; it is carried over once.
        v3.label = Some("Legacy label".into());
        put_vault_file(&store, "app", &v3);
        let v3_raw = std::fs::read_to_string(dir.join("vaults/app.vault")).unwrap();

        let key = store.unlock(PASSWORD).unwrap();
        let config = store.load_config().unwrap();
        assert_eq!(config.version, STORE_VERSION);
        assert!(config.vault_set.is_some());
        assert_ne!(*key, old_key);
        let file = read_file(&dir.join("vaults/app.vault"));
        assert_eq!(file.version, crate::crypto::FORMAT_VERSION);
        assert!(file.generation.is_some());
        assert_eq!(
            store.get_vault_label("app", &key).unwrap().as_deref(),
            Some("Legacy label")
        );
        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("v3-value")
        );
        // A format-3 file planted into the migrated store is refused.
        std::fs::write(dir.join("vaults/app.vault"), &v3_raw).unwrap();
        assert!(store.get_secret_entries("app", &key).is_err());
    }

    fn sample_pins() -> Vec<crate::exec_pins::ExecutablePin> {
        vec![crate::exec_pins::ExecutablePin {
            command: "npm".into(),
            path: "/usr/bin/npm".into(),
            sha256: "00".repeat(32),
            pinned_at: "2026-01-01T00:00:00Z".into(),
        }]
    }

    /// Every seal keyed from the vault key survives the v1–v3 → v4
    /// migration (which changes the key): the vault-set seal is new, and
    /// the sealed owner policy and executable pins verify under the new key
    /// only.
    #[test]
    fn migration_to_v4_reseals_the_policy_and_executable_pins() {
        for legacy in [false, true] {
            let dir = temp_dir();
            let store = store_with(dir.clone());
            let old_key = key_for(&store);
            let mut config = store.load_config().unwrap();
            let mut map = serde_json::Map::new();
            map.insert(
                "K".into(),
                SecretEntry::new("old-format-value", "2024-01-01T00:00:00.000Z").to_value(),
            );
            let file = if legacy {
                config.version = 2;
                config.verifier = crate::crypto::create_legacy_verifier(&old_key).unwrap();
                crate::crypto::encrypt_vault_legacy(&map, &old_key).unwrap()
            } else {
                config.version = 3;
                config.verifier = crate::crypto::create_v3_verifier(&old_key).unwrap();
                crate::crypto::encrypt_vault_v3(&map, &old_key, &FileContext::vault("app")).unwrap()
            };
            config.vault_set = None;
            store.save_config(&config).unwrap();
            put_vault_file(&store, "app", &file);

            let policy = store.owner_policy_path();
            let mac_path = crate::policy::policy_mac_path(&policy);
            let body = br#"{"x":{"allowed_vaults":"*","allowed_operations":["list"]}}"#;
            crate::policy::write_private_atomic(&policy, body).unwrap();
            let old_mac =
                crate::policy::owner_mac(&old_key, crate::policy::POLICY_MAC_PURPOSE, body);
            crate::policy::write_private_atomic(&mac_path, old_mac.as_bytes()).unwrap();
            crate::exec_pins::save(&dir, &old_key, &sample_pins()).unwrap();

            let key = store.unlock(PASSWORD).unwrap();
            assert_ne!(*key, old_key);
            assert_eq!(store.load_config().unwrap().version, STORE_VERSION);
            assert!(store.integrity_issues(&key).unwrap().is_empty());
            assert_eq!(
                store.get_secret("app", "K", &key).unwrap().as_deref(),
                Some("old-format-value")
            );
            let mac = std::fs::read_to_string(&mac_path).unwrap();
            assert!(crate::policy::verify_owner_mac(
                &key,
                crate::policy::POLICY_MAC_PURPOSE,
                body,
                &mac
            ));
            assert!(!crate::policy::verify_owner_mac(
                &old_key,
                crate::policy::POLICY_MAC_PURPOSE,
                body,
                &mac
            ));
            assert_eq!(
                crate::exec_pins::load(&dir, &key).unwrap(),
                crate::exec_pins::PinSet::Sealed(sample_pins())
            );
            assert_eq!(
                crate::exec_pins::load(&dir, &old_key).unwrap(),
                crate::exec_pins::PinSet::Invalid
            );
        }
    }

    /// A key-changing rewrite that dies before its config commit rolls the
    /// executable pins back with the vault set and the policy seal.
    #[test]
    fn rewrite_rollback_restores_the_executable_pins() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "v", &key).unwrap();
        let pins_path = crate::exec_pins::pins_path(&dir);
        let backup = dir.join(".rekey-backup-pins");

        // No pin file before: a pin file the failed rewrite created goes.
        let config = store.load_config().unwrap();
        store.snapshot_to(&backup, &config).unwrap();
        assert!(backup.join(PINS_SNAPSHOT_ABSENT).exists());
        crate::exec_pins::save(&dir, &key, &sample_pins()).unwrap();
        store
            .with_write_lock(|| store.restore_from_unlocked(&backup))
            .unwrap();
        assert!(!pins_path.exists());
        std::fs::remove_dir_all(&backup).unwrap();

        // A sealed pin file re-sealed under a new key is restored.
        crate::exec_pins::save(&dir, &key, &sample_pins()).unwrap();
        let before = std::fs::read_to_string(&pins_path).unwrap();
        store.snapshot_to(&backup, &config).unwrap();
        let new_key = derive_key_with("new-pass", &generate_salt(), &KdfParams::current()).unwrap();
        assert!(crate::exec_pins::reseal(&dir, &key, &new_key).unwrap());
        assert_ne!(std::fs::read_to_string(&pins_path).unwrap(), before);
        store
            .with_write_lock(|| store.restore_from_unlocked(&backup))
            .unwrap();
        assert_eq!(std::fs::read_to_string(&pins_path).unwrap(), before);
        std::fs::remove_dir_all(&backup).unwrap();

        // Committed rekey and owner acceptance both move the pins forward.
        store.rekey(PASSWORD, "new-pass").unwrap();
        let rekeyed = store.unlock("new-pass").unwrap();
        assert_eq!(
            crate::exec_pins::load(&dir, &rekeyed).unwrap(),
            crate::exec_pins::PinSet::Sealed(sample_pins())
        );
        store.accept_current_files("new-pass").unwrap();
        let accepted = store.unlock("new-pass").unwrap();
        assert_ne!(*accepted, *rekeyed);
        assert_eq!(
            crate::exec_pins::load(&dir, &accepted).unwrap(),
            crate::exec_pins::PinSet::Sealed(sample_pins())
        );
    }

    #[test]
    fn replace_restore_removes_live_vaults_not_in_the_backup() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("keep", "K", "backed-up", &key).unwrap();
        let (config, vaults) = store.backup_snapshot().unwrap();
        store.set_secret("keep", "K", "newer", &key).unwrap();
        store.set_secret("extra", "K", "one", &key).unwrap();
        store.set_secret("extra", "K", "two", &key).unwrap(); // history
        store.set_secret("extra", "T", "t", &key).unwrap();
        store.delete_secret("extra", "T", &key).unwrap(); // trash

        let preview = store.restore_preview(Some(&config), &vaults).unwrap();
        assert!(preview.key_matches);
        assert_eq!(preview.replace_removes, vec!["extra".to_string()]);

        // Merge (default) keeps the extra vault.
        let outcome = store
            .restore_backup(Some(&config), &vaults, PASSWORD, &RestoreOptions::default())
            .unwrap();
        assert!(outcome.removed.is_empty() && !outcome.reencrypted);
        assert!(store.vault_exists("extra").unwrap());

        let outcome = store
            .restore_backup(
                Some(&config),
                &vaults,
                PASSWORD,
                &RestoreOptions {
                    replace: true,
                    backup_password: None,
                },
            )
            .unwrap();
        assert_eq!(outcome.restored, 1);
        assert_eq!(outcome.removed, vec!["extra".to_string()]);
        assert_eq!(store.try_list_vaults().unwrap(), vec!["keep".to_string()]);
        assert!(!dir.join("history/extra.vault").exists());
        assert!(!dir.join("trash/extra.vault").exists());
        assert_eq!(
            store.get_secret("keep", "K", &key).unwrap().as_deref(),
            Some("backed-up")
        );
        assert!(store.integrity_issues(&key).unwrap().is_empty());
        assert!(snapshot_dirs_in(&dir).is_empty());
        assert!(audit_lines(&dir)
            .iter()
            .any(|line| line.contains("replace mode removed 1 vault(s): extra")));
    }

    #[test]
    fn interrupted_replace_restore_rolls_back_removed_vaults_and_sidecars() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("extra", "K", "one", &key).unwrap();
        store.set_secret("extra", "K", "two", &key).unwrap();
        let config = store.load_config().unwrap();
        let backup = dir.join(".restore-backup-replace");
        let manifest = store
            .with_write_lock(|| {
                store.snapshot_vault_files(
                    &backup,
                    RestoreManifest::default(),
                    &config,
                    &["extra".to_string()],
                )
            })
            .unwrap();
        assert_eq!(
            manifest.saved_sidecars,
            vec![(FileKind::History, "extra.vault".to_string())]
        );
        let raw = std::fs::read_to_string(backup.join("manifest.txt")).unwrap();
        assert_eq!(RestoreManifest::parse(&raw).unwrap(), manifest);
        // Crash after the removal step.
        store
            .with_write_lock(|| {
                store.remove_sealed_unlocked(FileKind::Vault, "extra", &key)?;
                store.remove_sealed_unlocked(FileKind::History, "extra", &key)
            })
            .unwrap();

        store.unlock(PASSWORD).unwrap();
        assert!(!backup.exists());
        assert_eq!(
            store.get_secret("extra", "K", &key).unwrap().as_deref(),
            Some("two")
        );
        assert_eq!(
            store.get_secret_history("extra", "K", &key).unwrap().len(),
            1
        );
        assert!(store.integrity_issues(&key).unwrap().is_empty());
    }

    #[test]
    fn backup_from_another_key_is_reencrypted_only_with_both_passwords() {
        let dir = temp_dir();
        let other = store_with(dir.join("other"));
        let other_key = key_for(&other);
        other
            .set_secret("moved", "K", "from-the-other-store", &other_key)
            .unwrap();
        other
            .set_vault_label("moved", Some("Moved".into()), &other_key)
            .unwrap();
        let (backup_config, vaults) = other.backup_snapshot().unwrap();

        let store = VaultStore::with_dir(dir.join("live"));
        store.init_vault("live-password").unwrap();
        let preview = store
            .restore_preview(Some(&backup_config), &vaults)
            .unwrap();
        assert!(!preview.key_matches);
        // Without the backup's password: an explicit conflict.
        assert!(matches!(
            store.restore_backup(
                Some(&backup_config),
                &vaults,
                "live-password",
                &RestoreOptions::default()
            ),
            Err(VaultError::BackupConflict(_))
        ));
        let reencrypt = |backup_password| RestoreOptions {
            replace: false,
            backup_password: Some(backup_password),
        };
        // Both passwords must verify before anything is decrypted.
        assert!(matches!(
            store.restore_backup(Some(&backup_config), &vaults, "wrong", &reencrypt(PASSWORD)),
            Err(VaultError::WrongPassword)
        ));
        assert!(matches!(
            store.restore_backup(
                Some(&backup_config),
                &vaults,
                "live-password",
                &reencrypt("wrong")
            ),
            Err(VaultError::BackupConflict(_))
        ));
        assert!(store.try_list_vaults().unwrap().is_empty());

        let outcome = store
            .restore_backup(
                Some(&backup_config),
                &vaults,
                "live-password",
                &reencrypt(PASSWORD),
            )
            .unwrap();
        assert!(outcome.reencrypted);
        let live_key = store.unlock("live-password").unwrap();
        assert_eq!(
            store
                .get_secret("moved", "K", &live_key)
                .unwrap()
                .as_deref(),
            Some("from-the-other-store")
        );
        assert_eq!(
            store
                .get_vault_label("moved", &live_key)
                .unwrap()
                .as_deref(),
            Some("Moved")
        );
        // The live config is unchanged: same salt, same password.
        assert_ne!(store.load_config().unwrap().salt, backup_config.salt);
    }

    #[test]
    fn backup_with_a_blob_swapped_for_an_older_copy_is_refused() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("app", "K", "old", &key).unwrap();
        let (_, old_vaults) = store.backup_snapshot().unwrap();
        store.set_secret("app", "K", "new", &key).unwrap();
        let (config, mut vaults) = store.backup_snapshot().unwrap();
        vaults.insert("app".into(), old_vaults["app"].clone());
        assert!(matches!(
            store.restore_backup(Some(&config), &vaults, PASSWORD, &RestoreOptions::default()),
            Err(VaultError::BackupConflict(_))
        ));
        assert_eq!(
            store.get_secret("app", "K", &key).unwrap().as_deref(),
            Some("new")
        );
    }

    #[test]
    fn fresh_restore_tombstones_files_it_did_not_restore() {
        let dir = temp_dir();
        let store = store_with(dir.clone());
        let key = key_for(&store);
        store.set_secret("a", "K", "a", &key).unwrap();
        store.set_secret("b", "K", "b", &key).unwrap();
        let b_copy = std::fs::read_to_string(dir.join("vaults/b.vault")).unwrap();
        let (config, mut vaults) = store.backup_snapshot().unwrap();
        vaults.remove("b");
        // `b` was dropped from the backup file; its config still records it.
        let fresh = VaultStore::with_dir(dir.join("fresh"));
        fresh
            .restore_backup(Some(&config), &vaults, PASSWORD, &RestoreOptions::default())
            .unwrap();
        let fresh_key = key_for(&fresh);
        assert!(fresh.integrity_issues(&fresh_key).unwrap().is_empty());
        std::fs::write(dir.join("fresh/vaults/b.vault"), &b_copy).unwrap();
        assert!(matches!(
            fresh.get_secret_entries("b", &fresh_key),
            Err(VaultError::Tampered(_))
        ));
    }
}
