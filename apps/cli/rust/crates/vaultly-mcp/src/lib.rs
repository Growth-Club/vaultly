//! Vaultly MCP Server — Agent-First Zero-Knowledge Interface.
//!
//! Hand-rolled JSON-RPC 2.0 over stdio (newline-delimited, one message per
//! line, no batches). Every operation routes through PolicyEngine →
//! VaultEngine, and every tool and resource response passes the final
//! redaction boundary in [`redact`]. NO tool returns raw secret values.
//!
//! Implements the subset of the MCP protocol a tool server needs:
//!   initialize, notifications/initialized, ping, tools/list, tools/call,
//!   resources/list and resources/read (`vaultly://policy`,
//!   `vaultly://status`; metadata only).

use std::io::IsTerminal;
use std::process::exit;

use serde_json::{json, Map, Value};
use vaultly_core::policy::Operation;
use vaultly_core::{generate, keychain, master_password, CallerContext, VaultEngine, VaultError};
use zeroize::Zeroizing;

mod redact;
use redact::{request_echoes, Redactor};

pub const SERVER_NAME: &str = "vaultly";
/// Always report the crate version so agents see the version they are
/// actually talking to (the hardcoded 1.1.0 drifted from the workspace).
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const PROTOCOL_VERSION: &str = "2025-06-18";
/// Protocol versions this server can speak, newest first. `initialize`
/// answers with the client's version when it is listed, otherwise with
/// [`PROTOCOL_VERSION`]. 2025-03-26 is deliberately absent: it requires
/// JSON-RPC batch support, which this server does not implement.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[PROTOCOL_VERSION, "2024-11-05"];
/// Largest inbound JSON-RPC line accepted (comfortably above a 256 KiB
/// credential value even when JSON-escaped).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// Largest `entriesJson` accepted by `vault_import`, and its entry cap.
const MAX_IMPORT_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_IMPORT_ENTRIES: usize = 1000;
/// How long an in-flight call may keep running after SIGTERM/SIGINT before
/// the server drops it (killing its process group), wipes the key and exits.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// The master password for importing an export written under another salt.
/// The server keeps no copy of its own: CI mode uses the captured env value
/// (wiped on lock, killswitch and session expiry by the engine), keychain
/// mode re-reads the credential store on demand.
fn master_password_on_demand() -> Option<Zeroizing<String>> {
    if let Some(pw) = master_password::env_password().filter(|pw| !pw.is_empty()) {
        return Some(pw);
    }
    if keychain::auto_unlock_enabled() {
        return keychain::get_from_keychain().map(Zeroizing::new);
    }
    None
}
pub const SESSION_TTL_MINUTES: u64 = 120;

/// Policy identity of every tool call of this server: `mcp-agent`, or the
/// owner-chosen name from `vaultly mcp --agent <name>` (fixed at startup;
/// nothing an agent sends over the protocol can change it).
static MCP_IDENTITY: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn mcp_identity() -> &'static str {
    MCP_IDENTITY
        .get()
        .map(String::as_str)
        .unwrap_or(vaultly_core::policy::MCP_AGENT)
}

fn agent_ctx() -> CallerContext {
    CallerContext::agent(mcp_identity())
}

fn ok(text: impl ToString) -> Value {
    json!({ "content": [{ "type": "text", "text": text.to_string() }] })
}

fn fail(text: impl ToString) -> Value {
    json!({ "content": [{ "type": "text", "text": format!("✗ {}", text.to_string()) }], "isError": true })
}

/// Map a structured VaultError to a stable, machine-readable error code.
fn error_code(e: &VaultError) -> &'static str {
    use vaultly_core::VaultError::*;
    match e {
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

/// Structured error response carrying a stable `code` for each engine failure.
fn fail_err(e: &VaultError) -> Value {
    json!({
        "content": [{ "type": "text", "text": format!("✗ {}", e) }],
        "isError": true,
        "code": error_code(e),
    })
}

/// Write an encrypted export without ever following a planted symlink: the
/// blob goes to a fresh `create_new` temp file (mode 0600 from creation, so
/// there is no permission window) in the same directory, then is renamed
/// over the destination (rename replaces a symlink, never writes through it).
fn write_export_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("export path has no parent"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".export-{}-{nanos}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut f = options.open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reject anything but a plain, portable file name: no separators, no drive
/// or stream syntax (`:`), no control characters, no leading dot (covers
/// `.`/`..` and hidden temp files), no trailing dot or space, and no Windows
/// reserved device names.
fn validate_export_name(raw: &str) -> Result<(), String> {
    const MSG: &str = "export file must be a plain file name (letters, digits, '.', '-', '_') inside the exports directory";
    if raw.trim().is_empty()
        || raw.len() > 255
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.ends_with(' ')
        || raw.chars().any(|c| {
            matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control()
        })
    {
        return Err(MSG.into());
    }
    let stem = raw
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        return Err(MSG.into());
    }
    Ok(())
}

/// The store directory, with the same `VAULTLY_DIR` resolution as the store
/// itself: an invalid value is an error, never a fallback.
fn exports_base() -> Result<std::path::PathBuf, String> {
    vaultly_core::vault::resolve_store_dir().map_err(|e| e.to_string())
}

/// Confine encrypted export/import to `VAULTLY_DIR/exports` and a plain file
/// name. Agents cannot use these tools to truncate or read arbitrary files.
fn safe_export_path(raw: &str) -> Result<std::path::PathBuf, String> {
    safe_export_path_in(&exports_base()?, raw)
}

/// [`safe_export_path`] against an explicit store directory (unit-testable
/// without touching the process environment).
fn safe_export_path_in(base: &std::path::Path, raw: &str) -> Result<std::path::PathBuf, String> {
    validate_export_name(raw)?;
    let exports = base.join("exports");
    if let Ok(meta) = std::fs::symlink_metadata(&exports) {
        if !meta.is_dir() {
            return Err("the exports directory must be a real directory, not a symlink".into());
        }
    }
    std::fs::create_dir_all(&exports)
        .map_err(|e| format!("cannot create exports directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exports, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot secure exports directory: {e}"))?;
    }
    let path = exports.join(raw);
    if path.parent() != Some(exports.as_path())
        || path.file_name().and_then(|n| n.to_str()) != Some(raw)
    {
        return Err("export file must stay inside the exports directory".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("export file must be a regular file, not a symlink".into());
        }
        if !meta.is_file() {
            return Err("export file must be a regular file, not a directory".into());
        }
    }
    Ok(path)
}

/// Read an encrypted export for import: opened without following a symlink,
/// size-checked on the opened file (no stat/open race), and read with a hard
/// cap. Errors never include file contents.
fn read_export_file(path: &std::path::Path, cap: u64) -> Result<String, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot open the export file ({})", e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect the export file ({})", e.kind()))?;
    if !meta.is_file() {
        return Err("export file must be a regular file".into());
    }
    if meta.len() > cap {
        return Err("Encrypted export file exceeds the 10 MiB import limit".into());
    }
    let mut raw = String::new();
    file.take(cap + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read the export file ({})", e.kind()))?;
    if raw.len() as u64 > cap {
        return Err("Encrypted export file exceeds the 10 MiB import limit".into());
    }
    Ok(raw)
}

/// Bind required string args as `&str` (ident `name` for JSON key `"KEY"`)
/// or return a `fail(...)` error Value. A present argument of the wrong type
/// is an error, never silently treated as absent. Expands to bare `let`
/// statements so the bindings are visible in the calling function scope.
macro_rules! require {
    ($args:expr, $($name:ident => $key:literal),+ $(,)?) => {
        $(
            let $name: &str = match $args.get($key) {
                Some(serde_json::Value::String(s)) if !s.is_empty() => s.as_str(),
                None | Some(serde_json::Value::Null) | Some(serde_json::Value::String(_)) => {
                    return crate::fail(concat!("Missing required argument '", $key, "'."))
                }
                Some(_) => return crate::fail(concat!("Argument '", $key, "' must be a string.")),
            };
        )+
    };
}

/// Optional string argument: absent or null → `None`; any other type is an
/// error instead of a silent fallback to a (possibly wider) default.
fn opt_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(fail(format!("Argument '{key}' must be a string."))),
    }
}

/// Optional boolean argument; a present non-boolean is an error.
fn opt_bool(args: &Value, key: &str) -> Result<Option<bool>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(fail(format!("Argument '{key}' must be a boolean."))),
    }
}

/// Optional non-negative whole number (integral floats such as `3600.0` are
/// accepted); anything else present is an error.
fn opt_u64(args: &Value, key: &str) -> Result<Option<u64>, Value> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .or_else(|| {
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 1.8e19)
                    .map(|f| f as u64)
            })
            .map(Some)
            .ok_or_else(|| {
                fail(format!(
                    "Argument '{key}' must be a non-negative whole number."
                ))
            }),
    }
}

/// Echo an agent-supplied identifier only when it is a plain, short name;
/// anything else is described instead of repeated.
fn echo_ident(raw: &str) -> String {
    if !raw.is_empty()
        && raw.len() <= 128
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        format!("'{raw}'")
    } else {
        "(invalid identifier)".to_string()
    }
}

// ─── Tool definitions ─────────────────────────────────────

struct Tool {
    name: &'static str,
    description: &'static str,
    schema: Value,
}

fn str_prop(desc: &str) -> Value {
    json!({ "type": "string", "description": desc })
}

const EXPORT_FILE_DESC: &str =
    "Plain file name (no path) inside VAULTLY_DIR/exports, e.g. backup.vaultly";

fn ttl_prop() -> Value {
    json!({ "type": "integer", "minimum": 0, "description": "Expire this many seconds from now" })
}

fn expires_prop() -> Value {
    str_prop("RFC 3339 expiry timestamp (normalized to UTC); exclusive with ttlSeconds")
}

fn length_prop() -> Value {
    json!({ "type": "integer", "minimum": 1, "maximum": 1024, "description": "Generated length (default 32)" })
}

fn tools_list() -> Vec<Tool> {
    vec![
        Tool { name: "vault_list", description: "List vault names. No values.", schema: json!({"type":"object","properties":{}}) },
        Tool { name: "vault_keys", description: "List credential key names and expiry metadata. No values.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name")},"required":["vaultName"]}) },
        Tool { name: "vault_add", description: "Write a credential into an encrypted vault. The value is never returned.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name"),"value":str_prop("Credential value"),"ttlSeconds":ttl_prop(),"expiresAt":expires_prop()},"required":["vaultName","key","value"]}) },
        Tool { name: "vault_delete", description: "Delete one credential from a vault.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name")},"required":["vaultName","key"]}) },
        Tool { name: "vault_import", description: "Import credentials as a write-only JSON object.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"entriesJson":str_prop("JSON object of credentials")},"required":["vaultName","entriesJson"]}) },
        Tool { name: "vault_export_encrypted", description: "Export an encrypted vault blob without plaintext. Needs the owner-granted export_encrypted operation; the blob can only be imported back into the same vault by agents.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"file":str_prop(EXPORT_FILE_DESC)},"required":["vaultName","file"]}) },
        Tool { name: "vault_import_encrypted", description: "Import an encrypted vault blob without exposing values. Agents may import only into the vault the blob was exported from; expiry is preserved.", schema: json!({"type":"object","properties":{"file":str_prop(EXPORT_FILE_DESC),"vaultName":str_prop("Destination vault (default: imported)")},"required":["file"]}) },
        Tool { name: "vault_generate", description: "Generate and store a credential without returning its value.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name"),"length":length_prop(),"symbols":json!({"type":"boolean"}),"ttlSeconds":ttl_prop(),"expiresAt":expires_prop()},"required":["vaultName","key"]}) },
        Tool { name: "vault_rotate", description: "Rotate one credential or all expired credentials without returning values. Without ttlSeconds/expiresAt the previous lifetime (expiresAt − updatedAt) is renewed from now; a credential without expiry stays without one.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name"),"expired":json!({"type":"boolean"}),"length":length_prop(),"symbols":json!({"type":"boolean"}),"ttlSeconds":ttl_prop(),"expiresAt":expires_prop()},"required":["vaultName"]}) },
        Tool { name: "vault_status", description: "Show lock/session status and vault names.", schema: json!({"type":"object","properties":{}}) },
        Tool { name: "vault_lock", description: "Lock Vaultly and wipe the in-memory key.", schema: json!({"type":"object","properties":{}}) },
        Tool { name: "vault_unlock", description: "Unlock through the configured OS credential store; the agent never handles the password.", schema: json!({"type":"object","properties":{}}) },
        Tool { name: "vault_audit", description: "Read the tamper-evident audit trail without values. Pass verify=true to report chain integrity only.", schema: json!({"type":"object","properties":{"lines":json!({"type":"integer","minimum":0,"description":"Newest entries to return (default 20)"}),"vault":str_prop("Exact vault name to filter by"),"caller":str_prop("human or agent"),"after":str_prop("RFC 3339 timestamp; only entries at or after it"),"verify":json!({"type":"boolean","description":"Only verify the hash chain"})}}) },
        Tool { name: "vault_meta", description: "Inspect vault metadata and credential names without values.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name")},"required":["vaultName"]}) },
        Tool { name: "vault_trash_list", description: "List soft-deleted (trashed) secrets (metadata only).", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name")},"required":["vaultName"]}) },
        Tool { name: "vault_trash_restore", description: "Restore a trashed secret by key.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name")},"required":["vaultName","key"]}) },
        Tool { name: "vault_history", description: "List version history (metadata only, no values) for one credential.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name")},"required":["vaultName","key"]}) },
        Tool { name: "vault_rollback", description: "Restore a previous version of a credential by index. Requires write policy.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Vault name"),"key":str_prop("Credential name"),"version":json!({"type":"number","description":"0-based version index from vault_history"})},"required":["vaultName","key","version"]}) },
        Tool { name: "cf_accounts", description: "List configured Cloudflare accounts and health, never credentials.", schema: json!({"type":"object","properties":{"health":json!({"type":"boolean"})}}) },
        Tool { name: "cf_account_label", description: "Read or set a non-secret Cloudflare account label.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault"),"label":str_prop("Label; omit to read, empty to clear")},"required":["vaultName"]}) },
        Tool { name: "cf_health", description: "Verify one Cloudflare credential set.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_zones", description: "List domains in a Cloudflare account.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_pages_projects", description: "List Pages projects for discovery and target adoption.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_workers_list", description: "List Workers for discovery and target adoption.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_d1_list", description: "List D1 databases (names and ids) in the vault's account. Read-only.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_r2_list", description: "List R2 buckets (names) in the vault's account. Read-only.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_kv_list", description: "List Workers KV namespaces (titles and ids) in the vault's account. Read-only.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault")},"required":["vaultName"]}) },
        Tool { name: "cf_dns_list", description: "List DNS records (id, type, name, content) in one zone. Read-only; no stored credential values.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault"),"zoneId":str_prop("Cloudflare zone id")},"required":["vaultName","zoneId"]}) },
        Tool { name: "cf_worker_versions", description: "List deployment versions of one Worker (ids and timestamps). Read-only.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault"),"scriptName":str_prop("Worker name")},"required":["vaultName","scriptName"]}) },
        Tool { name: "vercel_env_sync", description: "Copy one vault credential into a Vercel project environment variable. The vault must hold VERCEL_TOKEN; the value is never returned.", schema: json!({"type":"object","properties":{"sourceVault":str_prop("Vault holding VERCEL_TOKEN and the source credential"),"sourceKey":str_prop("Key of the source credential"),"project":str_prop("Vercel project name or id"),"env":str_prop("Environment variable name; defaults to the source key"),"target":json!({"type":"string","enum":["production","preview","development"]}),"teamId":str_prop("Optional Vercel team id")},"required":["sourceVault","sourceKey","project"]}) },
        Tool { name: "cf_secrets", description: "List/set/delete Worker secrets. Values are write-only. set/delete need the owner-granted cf_write operation.", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault"),"scriptName":str_prop("Worker name"),"action":json!({"type":"string","enum":["list","set","delete"]}),"name":str_prop("Secret name"),"value":str_prop("Secret value; write-only")},"required":["vaultName","scriptName","action"]}) },
        Tool { name: "deploy_targets", description: "List deployment targets. Metadata only.", schema: json!({"type":"object","properties":{}}) },
        Tool { name: "deploy_target_adopt", description: "Discover and idempotently adopt a Pages/Worker target from a Wrangler config in the current workspace. Account and project identity are resolved from the selected Cloudflare vault and live account inventory. Pass allowCreate=true to register a target whose resource does not exist yet; it is created on first deploy (Workers via npm run deploy, D1/R2 bootstrapped from the config's own bindings; creation is allowed only for targets adopted with allowCreate). The config must be the directory's default Wrangler config. Needs the owner-granted deploy operation. Adoption pins package.json/.npmrc/lockfile; if they later change, deploy/exec are refused until the owner re-adopts in human mode (agent re-adoption does not re-pin).", schema: json!({"type":"object","properties":{"vaultName":str_prop("Cloudflare vault; account is resolved from this vault"),"configPath":str_prop("Wrangler JSON/JSONC/TOML config inside the current workspace"),"allowCreate":json!({"type":"boolean","description":"Register even if the Cloudflare resource does not exist yet (created on first deploy)."})},"required":["vaultName","configPath"]}) },
        Tool { name: "deploy_target", description: "Deploy one approved target by ID. The agent cannot choose account, project, branch, directory, or command. Needs the owner-granted deploy operation.", schema: json!({"type":"object","properties":{"targetId":str_prop("Registered deployment target ID")},"required":["targetId"]}) },
        Tool { name: "deploy_target_preflight", description: "Read-only preflight for one approved target by ID: worker existence, worker secret names, and per-D1-database applied/pending migrations with safety verdicts. No mutations, no credential values. Needs the owner-granted deploy operation.", schema: json!({"type":"object","properties":{"targetId":str_prop("Registered deployment target ID")},"required":["targetId"]}) },
        Tool { name: "deploy_target_exec", description: "Execute one APPROVED repository maintenance script (check:migrations, backup:d1, backup:verify, migrate:apply, watchdog, smoke, purge:test-accounts) against a registered target. Script bodies come from the repo package.json (pinned at adoption), never from agent input. Every script, read-only or not, needs the human-granted run operation (default policy_denied); mutating scripts also need the typed confirm word.", schema: json!({"type":"object","properties":{"targetId":str_prop("Registered deployment target ID"),"script":str_prop("Approved script name, e.g. migrate:apply"),"confirm":str_prop("Typed confirmation for mutating scripts (APPLY, BACKUP, PURGE)")},"required":["targetId","script"]}) },
        Tool { name: "github_secret_sync", description: "Copy one vault credential into a GitHub Actions repository secret. Value travels vault -> gh only; never returned.", schema: json!({"type":"object","properties":{"sourceVault":str_prop("Vault holding the source credential"),"sourceKey":str_prop("Key of the source credential"),"repo":str_prop("Target repo as owner/name"),"secretName":str_prop("GitHub secret name (A-Z, 0-9, _)"),"environment":str_prop("Optional GitHub environment (its secrets shadow repo secrets)")},"required":["sourceVault","sourceKey","repo","secretName"]}) },
        Tool { name: "policy_info", description: "Show effective agent operation policy without secrets.", schema: json!({"type":"object","properties":{}}) },
    ]
}
// ─── Cloudflare Pages ────────────────────────────────────

async fn tool_cf_pages_projects(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName");
    let account_id = match engine.cf_account_id(vault) {
        Ok(id) => id,
        Err(e) => return fail_err(&e),
    };
    let path = format!(
        "/accounts/{}/pages/projects",
        vaultly_core::urlencode(&account_id)
    );
    match engine.cloudflare_list_all(vault, &path, 10, ctx).await {
        Ok(listed) => {
            let names: Vec<String> = listed
                .items
                .iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect();
            ok(format!(
                "Pages projects ({}){}:\n{}",
                names.len(),
                truncation_note(listed.truncated),
                names
                    .iter()
                    .map(|n| format!("  - {}", n))
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        Err(e) => fail_err(&e),
    }
}

/// Suffix for a listing cut short by Vaultly's page bound.
fn truncation_note(truncated: bool) -> &'static str {
    if truncated {
        " [TRUNCATED: more results exist than Vaultly reads]"
    } else {
        ""
    }
}

async fn tool_deploy_targets(engine: &mut VaultEngine, ctx: &CallerContext) -> Value {
    match engine.store().load_deployment_targets() {
        Ok(targets) => {
            let targets: Vec<_> = targets
                .into_iter()
                .filter(|t| engine.policy_allows(ctx, Operation::List, &t.vault))
                .collect();
            engine.audit("MCP_TARGETS", &format!("visible={}", targets.len()), ctx);
            json!({
                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&targets).unwrap_or_else(|_| "[]".into()) }],
                "targets": targets,
            })
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_deploy_target_adopt(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName", config => "configPath");
    let allow_create = match opt_bool(args, "allowCreate") {
        Ok(v) => v.unwrap_or(false),
        Err(e) => return e,
    };
    match engine
        .adopt_deployment_target(vault, std::path::Path::new(config), ctx, allow_create)
        .await
    {
        Ok(target) => json!({
            "content": [{ "type": "text", "text": serde_json::to_string(&target).unwrap_or_else(|_| "{}".into()) }],
            "status": "adopted",
            "target": target,
        }),
        Err(e) => fail_err(&e),
    }
}

async fn tool_deploy_target(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, target_id => "targetId");
    let targets = match engine.store().load_deployment_targets() {
        Ok(targets) => targets,
        Err(e) => return fail_err(&e),
    };
    let target = match targets.into_iter().find(|target| target.id == target_id) {
        Some(target) => target,
        None => {
            return fail(format!(
                "Deployment target {} was not found",
                echo_ident(target_id)
            ))
        }
    };
    match engine.deploy_target(&target, ctx).await {
        Ok(result) => json!({
            "content": [{ "type": "text", "text": serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()) }],
            "deployment": result,
        }),
        Err(e) => fail_err(&e),
    }
}

async fn tool_deploy_target_preflight(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, target_id => "targetId");
    let targets = match engine.store().load_deployment_targets() {
        Ok(targets) => targets,
        Err(e) => return fail_err(&e),
    };
    let target = match targets.into_iter().find(|target| target.id == target_id) {
        Some(target) => target,
        None => {
            return fail(format!(
                "Deployment target {} was not found",
                echo_ident(target_id)
            ))
        }
    };
    match engine.preflight_target(&target, ctx).await {
        // An inconclusive preflight is an error, never "nothing pending".
        Ok(result) if !result.complete => json!({
            "content": [{ "type": "text", "text": format!(
                "✗ Preflight inconclusive: {}\n{}",
                result.errors.join("; "),
                serde_json::to_string(&result).unwrap_or_else(|_| "{}".into())
            ) }],
            "isError": true,
            "code": "preflight_incomplete",
            "preflight": result,
        }),
        Ok(result) => json!({
            "content": [{ "type": "text", "text": serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()) }],
            "preflight": result,
        }),
        Err(e) => fail_err(&e),
    }
}

async fn tool_deploy_target_exec(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, target_id => "targetId", script => "script");
    let confirm = match opt_str(args, "confirm") {
        Ok(v) => v,
        Err(e) => return e,
    };
    let targets = match engine.store().load_deployment_targets() {
        Ok(targets) => targets,
        Err(e) => return fail_err(&e),
    };
    let target = match targets.into_iter().find(|target| target.id == target_id) {
        Some(target) => target,
        None => {
            return fail(format!(
                "Deployment target {} was not found",
                echo_ident(target_id)
            ))
        }
    };
    match engine
        .exec_target_script(&target, script, confirm, ctx)
        .await
    {
        Ok(result) => json!({
            "content": [{ "type": "text", "text": serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()) }],
            "execution": result,
        }),
        Err(e) => fail_err(&e),
    }
}

async fn tool_github_secret_sync(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, source_vault => "sourceVault", source_key => "sourceKey", repo => "repo", secret_name => "secretName");
    let environment = match opt_str(args, "environment") {
        Ok(v) => v,
        Err(e) => return e,
    };
    match engine
        .sync_github_secret(
            source_vault,
            source_key,
            repo,
            secret_name,
            environment,
            ctx,
        )
        .await
    {
        Ok(status) => ok(status),
        Err(e) => fail_err(&e),
    }
}

async fn call_tool(engine: &mut VaultEngine, name: &str, args: &Value) -> Value {
    let ctx = agent_ctx();
    match name {
        "vault_list" => tool_vault_list(engine, &ctx).await,
        "vault_keys" => tool_vault_keys(engine, args, &ctx).await,
        "vault_add" => tool_vault_add(engine, args, &ctx).await,
        "vault_delete" => tool_vault_delete(engine, args, &ctx).await,
        "vault_import" => tool_vault_import(engine, args, &ctx).await,
        "vault_export_encrypted" => tool_vault_export_encrypted(engine, args, &ctx).await,
        "vault_import_encrypted" => tool_vault_import_encrypted(engine, args, &ctx).await,
        "vault_generate" => tool_vault_generate(engine, args, &ctx).await,
        "vault_rotate" => tool_vault_rotate(engine, args, &ctx).await,
        "vault_status" => tool_vault_status(engine).await,
        "vault_lock" => tool_vault_lock(engine, &ctx).await,
        "vault_unlock" => tool_vault_unlock(engine, &ctx).await,
        "vault_audit" => tool_vault_audit(engine, args, &ctx).await,
        "vault_meta" => tool_vault_meta(engine, args, &ctx).await,
        "vault_trash_list" => tool_vault_trash_list(engine, args, &ctx).await,
        "vault_trash_restore" => tool_vault_trash_restore(engine, args, &ctx).await,
        "vault_history" => tool_vault_history(engine, args, &ctx).await,
        "vault_rollback" => tool_vault_rollback(engine, args, &ctx).await,
        "cf_accounts" => tool_cf_accounts(engine, args, &ctx).await,
        "cf_account_label" => tool_cf_account_label(engine, args, &ctx).await,
        "cf_health" => tool_cf_health(engine, args, &ctx).await,
        "cf_zones" => tool_cf_zones(engine, args, &ctx).await,
        "cf_pages_projects" => tool_cf_pages_projects(engine, args, &ctx).await,
        "cf_workers_list" => tool_cf_workers_list(engine, args, &ctx).await,
        "cf_d1_list" => tool_cf_storage_list(engine, args, &ctx, StorageKind::D1).await,
        "cf_r2_list" => tool_cf_storage_list(engine, args, &ctx, StorageKind::R2).await,
        "cf_kv_list" => tool_cf_storage_list(engine, args, &ctx, StorageKind::Kv).await,
        "cf_dns_list" => tool_cf_dns_list(engine, args, &ctx).await,
        "cf_worker_versions" => tool_cf_worker_versions(engine, args, &ctx).await,
        "vercel_env_sync" => tool_vercel_env_sync(engine, args, &ctx).await,
        "cf_secrets" => tool_cf_secrets(engine, args, &ctx).await,
        "deploy_targets" => tool_deploy_targets(engine, &ctx).await,
        "deploy_target_adopt" => tool_deploy_target_adopt(engine, args, &ctx).await,
        "deploy_target" => tool_deploy_target(engine, args, &ctx).await,
        "deploy_target_preflight" => tool_deploy_target_preflight(engine, args, &ctx).await,
        "deploy_target_exec" => tool_deploy_target_exec(engine, args, &ctx).await,
        "github_secret_sync" => tool_github_secret_sync(engine, args, &ctx).await,
        "policy_info" => tool_policy_info(engine).await,
        "vault_run" | "cf_deploy" | "cf_pages_deploy" => {
            fail("This operation is disabled for agents. Use deploy_target_adopt or a validated deployment target.")
        }
        _ => fail(
            "Unknown tool or disabled operation. Use tools/list for the supported core interface.",
        ),
    }
}

async fn tool_vault_list(engine: &mut VaultEngine, ctx: &CallerContext) -> Value {
    match engine.list_vaults(ctx) {
        Ok(vaults) => {
            if vaults.is_empty() {
                ok("No vaults. Use vault_add to create one.")
            } else {
                ok(format!(
                    "Vaults:\n{}",
                    vaults
                        .iter()
                        .map(|vault| format!("  - {}", vault))
                        .collect::<Vec<_>>()
                        .join("\n")
                ))
            }
        }
        Err(error) => fail_err(&error),
    }
}

fn expiry_from_args(args: &Value) -> Result<Option<String>, Value> {
    let ttl = match args.get("ttlSeconds") {
        None | Some(Value::Null) => None,
        Some(_) => match opt_u64(args, "ttlSeconds") {
            Ok(v) => v,
            Err(_) => {
                return Err(fail(
                    "ttlSeconds must be a non-negative whole number of seconds.",
                ))
            }
        },
    };
    let expires_at = match args.get("expiresAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => match chrono::DateTime::parse_from_rfc3339(s) {
            Ok(t) => Some(
                t.with_timezone(&chrono::Utc)
                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            ),
            Err(_) => {
                return Err(fail(
                    "expiresAt must be an RFC 3339 timestamp such as 2026-12-31T00:00:00Z.",
                ))
            }
        },
        Some(_) => return Err(fail("Argument 'expiresAt' must be a string.")),
    };
    if ttl.is_some() && expires_at.is_some() {
        return Err(fail(
            "ttlSeconds and expiresAt are mutually exclusive — pass only one.",
        ));
    }
    if let Some(seconds) = ttl {
        let seconds = i64::try_from(seconds).map_err(|_| fail("ttlSeconds is out of range."))?;
        return chrono::Duration::try_seconds(seconds)
            .and_then(|d| chrono::Utc::now().checked_add_signed(d))
            .map(|time| Some(time.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
            .ok_or_else(|| fail("ttlSeconds is out of range."));
    }
    Ok(expires_at)
}

async fn tool_vault_keys(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName");
    let metadata = match engine.list_keys_meta(vault, ctx) {
        Ok(metadata) => metadata,
        Err(error) => return fail_err(&error),
    };
    if metadata.is_empty() {
        return ok(format!("Vault '{}' is empty or doesn't exist.", vault));
    }
    let mut output = format!("Keys in '{}':\n", vault);
    for item in &metadata {
        output.push_str(&format!("  - {}\n", item.key));
    }
    output.push_str("Meta:\n");
    for item in &metadata {
        let expiry = item
            .expires_at
            .as_deref()
            .map(|value| format!("expiresAt={} expired={}", value, item.expired))
            .unwrap_or_else(|| "expiresAt=null expired=false".to_string());
        output.push_str(&format!(
            "  {}: createdAt={} updatedAt={} {}\n",
            item.key, item.created_at, item.updated_at, expiry
        ));
    }
    ok(output.trim_end())
}

async fn tool_vault_add(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", key => "key", value => "value");
    let expiry = match expiry_from_args(args) {
        Ok(expiry) => expiry,
        Err(error) => return error,
    };
    match engine.add_secret_with_expiry(vault, key, value, expiry.as_deref(), ctx) {
        Ok(()) => ok(format!(
            "✓ Stored '{}' in '{}'. Encrypted. Cannot be read back.",
            key, vault
        )),
        Err(error) => fail_err(&error),
    }
}

async fn tool_vault_delete(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", key => "key");
    match engine.delete_secret(vault, key, ctx) {
        Ok(true) => ok(format!("✓ Deleted '{}' from '{}'.", key, vault)),
        Ok(false) => fail(format!("'{}' not found in '{}'.", key, vault)),
        Err(error) => fail_err(&error),
    }
}

async fn tool_vault_status(engine: &mut VaultEngine) -> Value {
    let vaults = engine.list_vaults(&agent_ctx()).unwrap_or_default();
    ok(format!(
        "Vaultly Status:\n  Unlocked: {} (expires in {} min)\n  Vaults: {} ({})\n  Keychain: {}\n  Platform: {}",
        if engine.is_unlocked() { "yes" } else { "no" },
        engine.session_expires_in() / 60,
        vaults.len(),
        if vaults.is_empty() { "none".to_string() } else { vaults.join(", ") },
        if keychain::is_keychain_available() { "available" } else { "not available" },
        std::env::consts::OS
    ))
}

async fn tool_vault_lock(engine: &mut VaultEngine, ctx: &CallerContext) -> Value {
    engine.lock(ctx);
    ok("✓ Vault locked. Decryption key wiped from memory.")
}

async fn tool_vault_unlock(engine: &mut VaultEngine, ctx: &CallerContext) -> Value {
    if engine.store().is_killed() {
        return fail("🚨 Killswitch active — agents cannot unlock. The owner must re-open the vault with: VAULTLY_HUMAN_MODE=1 vaultly unlock");
    }
    if !keychain::auto_unlock_enabled() {
        return fail(keychain::unlock_setup_hint());
    }
    match keychain::get_from_keychain() {
        // Audited as this agent; never lifts the killswitch and never extends
        // the session the server opened at startup.
        Some(password) => match engine.unlock_as(&password, ctx) {
            Ok(()) => ok("✓ Vault unlocked."),
            Err(VaultError::WrongPassword) => {
                fail("The saved OS credential-store password was rejected for this vault.")
            }
            Err(e) => fail_err(&e),
        },
        None => {
            fail("No unique unlocked credential-store entry is available. The owner must check the desktop keyring and run `vaultly keychain store` if needed.")
        }
    }
}

async fn tool_vault_audit(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    let parsed = (|| {
        Ok::<_, Value>((
            opt_u64(args, "lines")?.unwrap_or(20).min(10_000) as usize,
            opt_str(args, "vault")?.filter(|s| !s.is_empty()),
            opt_str(args, "caller")?.filter(|s| !s.is_empty()),
            opt_str(args, "after")?.filter(|s| !s.is_empty()),
        ))
    })();
    let (lines, vault, caller, after) = match parsed {
        Ok(v) => v,
        Err(e) => return e,
    };
    let after = match after.map(chrono::DateTime::parse_from_rfc3339) {
        None => None,
        Some(Ok(t)) => Some(t.with_timezone(&chrono::Utc)),
        Some(Err(_)) => {
            return fail("after must be an RFC 3339 timestamp such as 2026-12-01T00:00:00Z.")
        }
    };

    // Agents only see entries whose structured `vault` field names a vault
    // they may list (exact match; store-wide lines only when unscoped).
    let out = match engine.audit_lines_for(ctx, lines, vault, caller, after, false) {
        Ok(out) => out,
        Err(e) => return fail_err(&e),
    };
    // Without an unlocked session there is no redaction set, so audit
    // details (which can quote provider or command text) are withheld.
    let withhold_detail = !engine.is_unlocked();
    let out: Vec<String> = out
        .into_iter()
        .map(|line| {
            if !withhold_detail {
                return line;
            }
            let Ok(mut j) = serde_json::from_str::<Value>(&line) else {
                return line;
            };
            if let Some(obj) = j.as_object_mut() {
                obj.insert(
                    "detail".into(),
                    Value::String("(withheld while locked)".into()),
                );
            }
            j.to_string()
        })
        .collect();
    // Report the integrity of the audit chain regardless of the filters, so
    // agents get tamper evidence alongside the entries themselves. The
    // unlocked server also authenticates the keyed head anchor.
    let chain_note = match engine.verify_audit_chain() {
        Ok(v) if v.is_empty() => "✓ audit chain intact".to_string(),
        Ok(v) => format!(
            "⚠ audit chain tampered at {} line(s):\n{}",
            v.len(),
            v.iter()
                .map(|(i, r)| format!("    line {i}: {r}"))
                .collect::<Vec<_>>()
                .join("\n")
        ),
        Err(e) => format!("⚠ could not verify audit chain: {e}"),
    };

    let verify_only = match opt_bool(args, "verify") {
        Ok(v) => v.unwrap_or(false),
        Err(e) => return e,
    };
    if verify_only {
        return if chain_note.starts_with('✓') {
            ok(chain_note)
        } else {
            fail(chain_note)
        };
    }

    if out.is_empty() {
        if vault.is_some() || caller.is_some() || after.is_some() {
            ok(format!(
                "No audit entries match the given filters.\n{chain_note}"
            ))
        } else {
            ok(format!("No audit entries yet.\n{chain_note}"))
        }
    } else {
        ok(format!("Audit log:\n{}\n\n{chain_note}", out.join("\n")))
    }
}

// ─── Cloudflare tools ────────────────────────────────────

async fn tool_cf_accounts(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    let health = match opt_bool(args, "health") {
        Ok(v) => v.unwrap_or(false),
        Err(e) => return e,
    };

    // Health view: verify each credential live (may hit the network).
    if health {
        return match engine.cf_accounts_health(ctx).await {
            Ok(accounts) => {
                if accounts.is_empty() {
                    return ok("No Cloudflare accounts found. Store CLOUDFLARE_API_TOKEN (or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY) in a vault to register it.");
                }
                ok(format!(
                    "Cloudflare accounts health ({}):\n{}",
                    accounts.len(),
                    accounts
                        .iter()
                        .map(|a| format!(
                            "  - {} {}: {}",
                            a.vault,
                            if a.ok { "✓" } else { "✗" },
                            a.message
                        ))
                        .collect::<Vec<_>>()
                        .join("\n")
                ))
            }
            Err(e) => fail_err(&e),
        };
    }

    match engine.list_cf_accounts(ctx) {
        Ok(accounts) => {
            if accounts.is_empty() {
                return ok("No Cloudflare accounts found. Store CLOUDFLARE_API_TOKEN (or CLOUDFLARE_EMAIL + CLOUDFLARE_API_KEY) in a vault to register it.");
            }
            ok(format!(
                "Cloudflare accounts ({}):\n{}",
                accounts.len(),
                accounts
                    .iter()
                    .map(|a| {
                        let account_id = if a.has_account_id {
                            "account-id ✓"
                        } else {
                            "no account-id"
                        };
                        let label = a
                            .label
                            .as_ref()
                            .map(|l| format!(" [{}]", l))
                            .unwrap_or_default();
                        let scope = match (a.cf_api, a.deploy) {
                            (true, true) => "cf-api+deploy",
                            (true, false) => "cf-api (read/write)",
                            (false, true) => "deploy only",
                            (false, false) => "no access",
                        };
                        format!(
                            "  - {}{} (auth: {}, {}, scope: {})",
                            a.vault, label, a.auth, account_id, scope
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_account_label(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName");
    let label = match opt_str(args, "label") {
        Ok(v) => v,
        Err(e) => return e,
    };
    match label {
        // Read current label.
        None => match engine.get_account_label(vault, ctx) {
            Ok(l) => ok(match l {
                Some(l) => format!("Label for '{}': {}", vault, l),
                None => format!("No label set for '{}'.", vault),
            }),
            Err(e) => fail_err(&e),
        },
        // Set or clear (empty string clears).
        Some(l) => {
            let clear = l.is_empty();
            match engine.set_account_label(vault, if clear { None } else { Some(l) }, ctx) {
                Ok(()) => ok(if clear {
                    format!("✓ Cleared label for '{}'.", vault)
                } else {
                    format!("✓ Set label for '{}' to: {}", vault, l)
                }),
                Err(e) => fail_err(&e),
            }
        }
    }
}

async fn tool_cf_zones(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName");
    match engine.cloudflare_list_all(vault, "/zones", 50, ctx).await {
        Ok(listed) => {
            let zones = listed.items;
            ok(format!(
                "Zones ({}){}:\n{}",
                zones.len(),
                truncation_note(listed.truncated),
                zones
                    .iter()
                    .map(|z| format!(
                        "  - {} (id: {}, status: {})",
                        z.get("name").and_then(|n| n.as_str()).unwrap_or("?"),
                        z.get("id").and_then(|i| i.as_str()).unwrap_or("?"),
                        z.get("status").and_then(|s| s.as_str()).unwrap_or("?")
                    ))
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_workers_list(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName");
    match engine.list_workers(vault, ctx).await {
        Ok((_account_id, workers)) => ok(format!(
            "Workers ({}):\n{}",
            workers.len(),
            workers
                .iter()
                .map(|w| format!("  - {}", w))
                .collect::<Vec<_>>()
                .join("\n")
        )),
        Err(e) => fail_err(&e),
    }
}

/// Which account storage inventory a `cf_*_list` call reports.
enum StorageKind {
    D1,
    R2,
    Kv,
}

impl StorageKind {
    fn label(&self) -> &'static str {
        match self {
            StorageKind::D1 => "D1 databases",
            StorageKind::R2 => "R2 buckets",
            StorageKind::Kv => "KV namespaces",
        }
    }
}

/// Read-only D1/R2/KV discovery for one Cloudflare vault. Names and ids only.
async fn tool_cf_storage_list(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
    kind: StorageKind,
) -> Value {
    require!(args, vault => "vaultName");
    let listed = match kind {
        StorageKind::D1 => engine.list_d1_databases(vault, ctx).await,
        StorageKind::R2 => engine.list_r2_buckets(vault, ctx).await,
        StorageKind::Kv => engine.list_kv_namespaces(vault, ctx).await,
    };
    match listed {
        Ok(items) => ok(format!(
            "{} ({}):\n{}",
            kind.label(),
            items.len(),
            items
                .iter()
                .map(|item| {
                    if item.id.is_empty() {
                        format!("  - {}", item.name)
                    } else {
                        format!("  - {} (id: {})", item.name, item.id)
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        )),
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_dns_list(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", zone => "zoneId");
    match engine.dns_list_all(vault, zone, ctx).await {
        Ok(listed) => {
            let records = listed.items;
            if records.is_empty() {
                return ok("No DNS records in that zone.");
            }
            ok(format!(
                "DNS records ({}){}:\n{}",
                records.len(),
                truncation_note(listed.truncated),
                records
                    .iter()
                    .map(|rec| {
                        format!(
                            "  - {} {:<6} {} -> {}{}",
                            rec.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
                            rec.get("type").and_then(|v| v.as_str()).unwrap_or("?"),
                            rec.get("name").and_then(|v| v.as_str()).unwrap_or("?"),
                            rec.get("content").and_then(|v| v.as_str()).unwrap_or(""),
                            if rec
                                .get("proxied")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                            {
                                " [proxied]"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_worker_versions(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName", script => "scriptName");
    match engine.list_worker_versions(vault, script, ctx).await {
        Ok(versions) => {
            if versions.is_empty() {
                return ok("No versions returned for that Worker.");
            }
            ok(format!(
                "Worker '{}' versions ({}):\n{}",
                script,
                versions.len(),
                versions
                    .iter()
                    .map(|v| {
                        format!(
                            "  - {}  {}  {}",
                            v.get("id").and_then(|x| x.as_str()).unwrap_or("?"),
                            v.get("created_on")
                                .or_else(|| v.get("createdOn"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("-"),
                            v.get("author_email")
                                .or_else(|| v.get("authorEmail"))
                                .and_then(|x| x.as_str())
                                .unwrap_or("-")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            ))
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_vercel_env_sync(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, source_vault => "sourceVault", source_key => "sourceKey", project => "project");
    // A wrong-typed `target` must never fall back to the widest default.
    let parsed = (|| {
        Ok::<_, Value>((
            opt_str(args, "env")?,
            opt_str(args, "target")?.unwrap_or("production"),
            opt_str(args, "teamId")?,
        ))
    })();
    let (env, target, team) = match parsed {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !matches!(target, "production" | "preview" | "development") {
        return fail("target must be one of production, preview, development.");
    }
    match engine
        .sync_vercel_env(source_vault, source_key, project, env, target, team, ctx)
        .await
    {
        Ok(status) => ok(status),
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_secrets(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", script => "scriptName", action => "action");
    if !matches!(action, "list" | "set" | "delete") {
        return fail("action must be one of list, set, delete.");
    }
    let (name, value) = match (opt_str(args, "name"), opt_str(args, "value")) {
        (Ok(name), Ok(value)) => (name, value),
        (Err(e), _) | (_, Err(e)) => return e,
    };

    if action != "list" && name.is_none() {
        return fail(format!("'name' is required for worker secret {}.", action));
    }
    if action == "set" && value.is_none() {
        return fail("'value' is required for worker secret set.");
    }

    match engine
        .worker_secrets(vault, script, action, name, value, ctx)
        .await
    {
        Ok(r) => {
            if action == "list" && !(200..300).contains(&r.status) {
                return fail(format!(
                    "Listing secrets of '{}' failed — API error HTTP {}: {}",
                    script,
                    r.status,
                    serde_json::to_string(&r.data).unwrap_or_default()
                ));
            }
            if action == "list" {
                let names: Vec<String> = r
                    .data
                    .get("result")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| {
                                s.get("name")
                                    .and_then(|n| n.as_str())
                                    .map(|n| n.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                return ok(format!(
                    "Secrets in '{}' ({}):\n{}\n\n(names only — values are never returned)",
                    script,
                    names.len(),
                    names
                        .iter()
                        .map(|n| format!("  - {}", n))
                        .collect::<Vec<_>>()
                        .join("\n")
                ));
            }
            let ok_text = if action == "set" {
                format!("✓ Set secret '{}' on '{}'", name.unwrap_or(""), script)
            } else {
                format!(
                    "✓ Deleted secret '{}' from '{}'",
                    name.unwrap_or(""),
                    script
                )
            };
            if r.status < 400 {
                ok(ok_text)
            } else {
                fail(format!(
                    "{} — API error HTTP {}: {}",
                    ok_text,
                    r.status,
                    serde_json::to_string(&r.data).unwrap_or_default()
                ))
            }
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_cf_health(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName");
    match engine.health_check(vault, ctx).await {
        Ok((true, msg)) => ok(format!("✓ {}", msg)),
        Ok((false, msg)) => fail(msg),
        Err(e) => fail_err(&e),
    }
}

// ─── Phase 3 tools ──────────────────────────────────────

async fn tool_vault_meta(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName");
    let keys = match engine.list_keys(vault, ctx) {
        Ok(k) => k,
        Err(e) => return fail_err(&e),
    };
    let exists = engine.store().list_vaults().contains(&vault.to_string());
    let path = engine
        .store()
        .get_vault_file_path(vault)
        .unwrap_or_default();
    let path_str = if path.as_os_str().is_empty() {
        "(unavailable)".to_string()
    } else {
        path.display().to_string()
    };
    let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    ok(format!(
        "Vault '{}':\n  Exists: {}\n  File: {}\n  Size: {} bytes\n  Secrets: {}\n  Keys:\n{}",
        vault,
        exists,
        path_str,
        size,
        keys.len(),
        if keys.is_empty() {
            "    (none)".to_string()
        } else {
            keys.iter()
                .map(|k| format!("    - {}", k))
                .collect::<Vec<_>>()
                .join("\n")
        }
    ))
}

async fn tool_vault_history(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", key => "key");
    match engine.secret_history(vault, key, ctx) {
        Ok(list) => {
            if list.is_empty() {
                ok(format!("No version history for {}/{}.", vault, key))
            } else {
                let lines: Vec<String> = list
                    .iter()
                    .enumerate()
                    .map(|(i, m)| {
                        format!(
                            "  [{}] created={} updated={} expired={}",
                            i, m.created_at, m.updated_at, m.expired
                        )
                    })
                    .collect();
                ok(format!(
                    "{} versions for {}/{}:\n{}",
                    list.len(),
                    vault,
                    key,
                    lines.join("\n")
                ))
            }
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_vault_rollback(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", key => "key");
    let version = match opt_u64(args, "version") {
        Ok(Some(v)) => v as usize,
        Ok(None) => return fail("Missing required argument 'version'."),
        Err(e) => return e,
    };
    match engine.rollback_secret(vault, key, version, ctx) {
        Ok(true) => ok(format!(
            "Restored {}/{} to version {}.",
            vault, key, version
        )),
        Ok(false) => fail(format!(
            "Version {} not found for {}/{}.",
            version, vault, key
        )),
        Err(e) => fail_err(&e),
    }
}

async fn tool_vault_trash_list(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName");
    match engine.list_trash(vault, ctx) {
        Ok(items) => {
            if items.is_empty() {
                ok(format!("Trash for '{}' is empty.", vault))
            } else {
                let lines: Vec<String> = items
                    .iter()
                    .map(|t| format!("  {}  deleted={}", t.key, t.deleted_at))
                    .collect();
                ok(format!(
                    "{} trashed items for '{}':\n{}",
                    items.len(),
                    vault,
                    lines.join("\n")
                ))
            }
        }
        Err(e) => fail_err(&e),
    }
}

async fn tool_vault_trash_restore(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName", key => "key");
    match engine.restore_trash(vault, key, ctx) {
        Ok(true) => ok(format!("Restored {}/{} from trash.", vault, key)),
        Ok(false) => fail(format!("No trashed secret {}/{}.", vault, key)),
        Err(e) => fail_err(&e),
    }
}

async fn tool_vault_generate(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", key => "key");
    let (length, symbols) = match gen_options(args) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let secret = match generate::try_generate_secret(length, symbols) {
        Ok(secret) => Zeroizing::new(secret),
        Err(e) => return fail(e),
    };
    let expiry = match expiry_from_args(args) {
        Ok(e) => e,
        Err(v) => return v,
    };
    match engine.add_secret_with_expiry(vault, key, &secret, expiry.as_deref(), ctx) {
        Ok(()) => ok(format!(
            "✓ Generated '{}' in '{}' ({} chars). Stored encrypted — value not shown.",
            key,
            vault,
            secret.len()
        )),
        Err(e) => fail_err(&e),
    }
}

/// `length` (1..=1024, default 32) and `symbols` for generate/rotate.
fn gen_options(args: &Value) -> Result<(usize, bool), Value> {
    let length = opt_u64(args, "length")?.unwrap_or(32);
    if !(generate::MIN_LENGTH as u64..=1024).contains(&length) {
        return Err(fail(format!(
            "length must be between {} and 1024.",
            generate::MIN_LENGTH
        )));
    }
    let symbols = opt_bool(args, "symbols")?.unwrap_or(false);
    Ok((length as usize, symbols))
}

async fn tool_vault_rotate(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName");
    let parsed = (|| {
        let (length, symbols) = gen_options(args)?;
        Ok::<_, Value>((
            length,
            symbols,
            opt_bool(args, "expired")?.unwrap_or(false),
            opt_str(args, "key")?.filter(|key| !key.is_empty()),
            expiry_from_args(args)?,
        ))
    })();
    let (length, symbols, expired_only, key, explicit_expiry) = match parsed {
        Ok(v) => v,
        Err(e) => return e,
    };
    // Rotation replaces an existing credential only: it never creates a key
    // or vault, and without an explicit expiry it keeps the credential's
    // lifetime.
    let expiry = match explicit_expiry {
        Some(at) => vaultly_core::vault::RotationExpiry::At(at),
        None => vaultly_core::vault::RotationExpiry::CarryForward,
    };

    if expired_only {
        if key.is_some() {
            return fail("pass either key or expired=true, not both");
        }
        let keys = match engine.expired_keys(vault, ctx) {
            Ok(keys) => keys,
            Err(e) => return fail_err(&e),
        };
        if keys.is_empty() {
            return ok(format!("✓ No expired credentials in '{vault}'."));
        }
        let total = keys.len();
        let mut rotated = 0;
        let mut failed: Vec<String> = Vec::new();
        for key in keys {
            let secret = Zeroizing::new(generate::generate_secret(length, symbols));
            match engine.rotate_secret(vault, &key, &secret, &expiry, ctx) {
                Ok(_) => rotated += 1,
                Err(e) => failed.push(format!("{key}: {e}")),
            }
        }
        if failed.is_empty() {
            return ok(format!(
                "✓ Rotated {rotated} expired credential(s) in '{vault}'. New values not shown."
            ));
        }
        return fail(format!(
            "Rotated {rotated} of {total} expired credential(s) in '{vault}'; {} failed: {}",
            failed.len(),
            failed.join("; ")
        ));
    }

    let Some(key) = key else {
        return fail("key is required unless expired=true");
    };
    let secret = Zeroizing::new(generate::generate_secret(length, symbols));
    match engine.rotate_secret(vault, key, &secret, &expiry, ctx) {
        Ok(new_expiry) => ok(format!(
            "✓ Rotated '{}' in '{}': {}-char new value stored, previous version kept in history{}. New value not shown.",
            key,
            vault,
            secret.len(),
            match &new_expiry {
                Some(at) => format!(", expires {at}"),
                None => String::new(),
            }
        )),
        Err(e) => fail_err(&e),
    }
}

async fn tool_vault_import(engine: &mut VaultEngine, args: &Value, ctx: &CallerContext) -> Value {
    require!(args, vault => "vaultName", entries => "entriesJson");
    if entries.len() > MAX_IMPORT_JSON_BYTES {
        return fail("entriesJson exceeds the 8 MiB import limit.");
    }
    // Never echo parser messages: they can quote the agent's input, which
    // would then pass through the redaction boundary.
    let entries: Map<String, Value> = match serde_json::from_str(entries) {
        Ok(m) => m,
        Err(e) => {
            return fail(format!(
                "entriesJson must be a JSON object of string values (parse error at line {} column {}).",
                e.line(),
                e.column()
            ))
        }
    };
    if entries.is_empty() {
        return fail("entriesJson must contain at least one key.");
    }
    if entries.len() > MAX_IMPORT_ENTRIES {
        return fail("entriesJson has more than 1000 entries; import in smaller batches.");
    }
    if entries.values().any(|v| !v.is_string()) {
        return fail("Every entriesJson value must be a string (numbers, objects, arrays and null are rejected).");
    }
    match engine.import_secrets(vault, &entries, ctx) {
        Ok(n) => ok(format!(
            "✓ Imported {} secrets into '{}'. Stored encrypted — values not shown.",
            n, vault
        )),
        Err(e) => fail_err(&e),
    }
}

/// Agent-safe encrypted export: produces a portable encrypted blob with no
/// plaintext values exposed. The blob carries its own salt and can be imported
/// by any vaultly instance with the same master password.
async fn tool_vault_export_encrypted(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, vault => "vaultName", file => "file");
    let path = match safe_export_path(file) {
        Ok(path) => path,
        Err(e) => return fail(e),
    };
    // Encrypted under the in-memory store key; no password is needed or kept.
    match engine.export_encrypted(vault, ctx) {
        Ok(blob) => {
            let json = match serde_json::to_string_pretty(&blob) {
                Ok(j) => j,
                Err(e) => return fail(format!("Serialization failed: {e}")),
            };
            if let Err(e) = write_export_file(&path, &json) {
                return fail(format!("Write failed: {}", e.kind()));
            }
            ok(format!(
                "✓ Encrypted export of '{}' → {} (AES-256-GCM, portable). No plaintext values exposed.",
                vault,
                path.display()
            ))
        }
        Err(e) => fail_err(&e),
    }
}

/// Import an encrypted export blob (from vault_export_encrypted) into a target
/// vault. The blob is decrypted with the master password + embedded salt.
async fn tool_vault_import_encrypted(
    engine: &mut VaultEngine,
    args: &Value,
    ctx: &CallerContext,
) -> Value {
    require!(args, file => "file");
    let path = match safe_export_path(file) {
        Ok(path) => path,
        Err(e) => return fail(e),
    };
    let target = match opt_str(args, "vaultName") {
        Ok(v) => v.filter(|s| !s.is_empty()).unwrap_or("imported"),
        Err(e) => return e,
    };
    let raw = match read_export_file(&path, 10 * 1024 * 1024) {
        Ok(r) => r,
        Err(e) => return fail(e),
    };
    let blob: vaultly_core::crypto::EncryptedExport = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(e) => {
            return fail(format!(
                "Not a valid encrypted export (parse error at line {} column {}).",
                e.line(),
                e.column()
            ))
        }
    };
    // Exports from this store decrypt with the in-memory key. Only a foreign
    // or older export needs the password, fetched on demand; the engine still
    // checks policy, the killswitch and the lock state before decrypting.
    let password = if engine.export_needs_password(&blob) {
        master_password_on_demand()
    } else {
        None
    };
    match engine.import_encrypted(&blob, password.as_deref().map(String::as_str), target, ctx) {
        Ok(count) => ok(format!(
            "✓ Imported {count} secrets into '{target}' from encrypted export."
        )),
        Err(e) => fail_err(&e),
    }
}

async fn tool_policy_info(engine: &VaultEngine) -> Value {
    let effective = serde_json::to_string_pretty(&engine.policy_info())
        .unwrap_or_else(|_| "unavailable".to_string());
    let owner_file = match engine.owner_policy_status() {
        vaultly_core::engine::OwnerPolicyStatus::Absent => "absent (built-in default)".to_string(),
        vaultly_core::engine::OwnerPolicyStatus::Pending => "sealed, not yet verified".to_string(),
        vaultly_core::engine::OwnerPolicyStatus::Sealed => "sealed and verified".to_string(),
        vaultly_core::engine::OwnerPolicyStatus::Unsealed => {
            "NOT sealed: it only narrows the default; the owner must run `VAULTLY_HUMAN_MODE=1 vaultly policy seal`".to_string()
        }
        vaultly_core::engine::OwnerPolicyStatus::Invalid(reason) => format!("INVALID: {reason}"),
    };
    ok(format!(
        "Vaultly agent security policy:\n  Your identity: {} (policy entry '{}', else '*')\n  Owner policy file: {}\n  Session TTL: {} min\n\n  Raw reads and arbitrary credential-injected commands are disabled.\n  Deploys, maintenance execution, provider-side Cloudflare changes (cf_write),\n  encrypted export and outbound secret sync need explicit owner grants:\n    VAULTLY_HUMAN_MODE=1 vaultly policy grant {} --op <operation> --vault <vault>\n  Every tool returns names, metadata, or safe operation status — never raw\n  secret values.\n\nEffective policy:\n{}",
        mcp_identity(),
        mcp_identity(),
        owner_file,
        SESSION_TTL_MINUTES,
        mcp_identity(),
        effective
    ))
}

fn tool_schema_list() -> Value {
    let tools: Vec<Value> = tools_list()
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "inputSchema": t.schema,
            })
        })
        .collect();
    Value::Array(tools)
}

// ─── Server loop ──────────────────────────────────────────

pub async fn start_mcp_server() {
    start_mcp_server_as(None).await
}

/// Parse the standalone `vaultly-mcp` arguments: only `--agent <name>`.
pub fn parse_server_args(args: &[String]) -> Result<Option<String>, String> {
    match args {
        [] => Ok(None),
        [flag, name] if flag == "--agent" => {
            vaultly_core::policy::validate_agent_identity(name)?;
            Ok(Some(name.clone()))
        }
        [flag] if flag.starts_with("--agent=") => {
            let name = &flag["--agent=".len()..];
            vaultly_core::policy::validate_agent_identity(name)?;
            Ok(Some(name.to_string()))
        }
        _ => Err("usage: vaultly-mcp [--agent <name>]".to_string()),
    }
}

/// Start the server under an owner-chosen policy identity (`None` =
/// `mcp-agent`). The owner sets it in the MCP client configuration
/// (`vaultly mcp install --agent <name>`); it is fixed for the process.
pub async fn start_mcp_server_as(agent: Option<&str>) {
    if let Some(name) = agent {
        if let Err(e) = vaultly_core::policy::validate_agent_identity(name) {
            eprintln!("✗ {e}");
            exit(2);
        }
        let _ = MCP_IDENTITY.set(name.to_string());
    }
    // First: capture and wipe VAULTLY_MASTER_PASSWORD from the environment
    // block, and make the process non-dumpable, before anything can spawn.
    master_password::harden_process();
    master_password::capture_env();
    let mut engine = VaultEngine::new(Some(SESSION_TTL_MINUTES));

    // Fail closed: a malformed or unsafe policy must never fall back to the
    // broad built-in default. The owner file's seal is verified at unlock;
    // until then it can only narrow the default.
    if let Err(e) = engine.load_default_policy_file() {
        eprintln!("✗ Failed to load agent policy file: {e}");
        exit(1);
    }
    // VAULTLY_AGENT_POLICY can only narrow the owner's sealed grants.
    if let Err(e) = engine.load_policy_restrictions_from_env() {
        eprintln!("✗ Failed to load VAULTLY_AGENT_POLICY: {e}");
        exit(1);
    } else if let Ok(n) = std::env::var("VAULTLY_AGENT_POLICY") {
        if !n.trim().is_empty() {
            eprintln!("✓ Loaded narrow-only agent policy restrictions from {n}");
        }
    }
    if engine.store().is_killed() {
        eprintln!("✗ Killswitch active — the owner must re-open the vault with: VAULTLY_HUMAN_MODE=1 vaultly unlock");
        exit(1);
    }
    let startup_ctx = agent_ctx();

    if !engine.is_initialized() {
        eprintln!("Vaultly not initialized. Run: vaultly init");
        exit(1);
    }

    // The CI password was captured (and wiped from the environment block)
    // above, so no child process can inherit it if a later tool spawns one.
    let env_password = master_password::env_password().filter(|pw| !pw.is_empty());

    // ─── Unlock: keychain → env var → terminal prompt ─────
    let mut unlocked = false;

    if keychain::auto_unlock_enabled() {
        if let Some(pw) = keychain::get_from_keychain().map(Zeroizing::new) {
            if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                unlocked = true;
                eprintln!("✓ Unlocked from {}", keychain::backend_name());
            } else {
                eprintln!("⚠ Keychain password invalid, falling back...");
            }
        }
    }

    if !unlocked {
        if let Some(pw) = env_password {
            if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                unlocked = true;
                eprintln!("✓ Unlocked from env var");
            } else {
                eprintln!("⚠ Env var password invalid");
            }
        }
    }

    if !unlocked {
        if std::env::var("VAULTLY_HUMAN_MODE").as_deref() == Ok("1")
            && (std::io::stdin().is_terminal() || std::path::Path::new("/dev/tty").exists())
        {
            if let Some(pw) = read_tty_password().map(Zeroizing::new) {
                if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                    unlocked = true;
                }
            }
        }
        if !unlocked {
            eprintln!(
                "Non-interactive unlock unavailable. {}",
                keychain::unlock_setup_hint()
            );
            exit(1);
        }
    }

    if let Some(warning) = engine.owner_policy_warning() {
        eprintln!("⚠ {warning}");
    }
    for warning in engine.policy_load_warnings() {
        eprintln!("⚠ {warning}");
    }
    let identity = mcp_identity();
    let has_entry = engine
        .policy_info()
        .as_array()
        .is_some_and(|a| a.iter().any(|p| p["name"] == identity));
    if !has_entry {
        eprintln!("⚠ No agent-policy entry for '{identity}': the '*' entry applies.");
    }
    eprintln!("✓ Vaultly MCP server ready (agent identity: {identity})\n");

    // ─── JSON-RPC over stdio ──────────────────────────────
    // stdin is read on a dedicated std thread (a tokio stdin read cannot be
    // cancelled and would keep the process alive after a signal), with a
    // hard per-line cap. The signal listeners are created once, before the
    // loop, so a signal that arrives during a call is never lost.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Inbound>(2);
    spawn_stdin_reader(tx);
    let stdout = tokio::io::stdout();
    let mut out = tokio::io::BufWriter::new(stdout);
    let mut redactor = Redactor::new();
    let shutdown = shutdown_signal_handler();
    tokio::pin!(shutdown);

    loop {
        let inbound = tokio::select! {
            _ = &mut shutdown => shutdown_now(&mut engine, &mut redactor, &mut out).await,
            inbound = rx.recv() => inbound,
        };
        let raw = match inbound {
            Some(Inbound::Line(raw)) => raw,
            Some(Inbound::TooLong) => {
                let response = charge_protocol_error(
                    &mut engine,
                    Value::Null,
                    "oversized_message",
                    rpc_error(
                        Value::Null,
                        -32600,
                        "Invalid Request: message exceeds the 16 MiB limit",
                    ),
                );
                write_message(&mut out, &response).await;
                continue;
            }
            Some(Inbound::Failed(e)) => {
                eprintln!("✗ Vaultly MCP server: stdin read failed ({e}); shutting down.");
                break;
            }
            // EOF with no signal is a normal client disconnect.
            Some(Inbound::Eof) | None => break,
        };
        let outcome = {
            let call = handle_message(&mut engine, &mut redactor, &raw);
            tokio::pin!(call);
            tokio::select! {
                response = &mut call => Outcome::Done(response),
                _ = &mut shutdown => {
                    eprintln!(
                        "⚠ Signal received during a call; allowing up to {} s for it to finish.",
                        SHUTDOWN_GRACE.as_secs()
                    );
                    // Dropping the call after the grace period kills any
                    // child process group it owns.
                    Outcome::Shutdown(tokio::time::timeout(SHUTDOWN_GRACE, &mut call).await.ok().flatten())
                }
            }
        };
        match outcome {
            Outcome::Done(Some(response)) => write_message(&mut out, &response).await,
            Outcome::Done(None) => {}
            Outcome::Shutdown(response) => {
                if let Some(response) = response {
                    write_message(&mut out, &response).await;
                }
                shutdown_now(&mut engine, &mut redactor, &mut out).await;
            }
        }
    }
    engine.lock(&agent_ctx());
    redactor.wipe();
}

/// One unit read from stdin by the reader thread.
enum Inbound {
    Line(Vec<u8>),
    /// A line longer than [`MAX_MESSAGE_BYTES`]; it was discarded up to the
    /// next newline.
    TooLong,
    Eof,
    Failed(std::io::Error),
}

enum Outcome {
    Done(Option<Value>),
    Shutdown(Option<Value>),
}

/// Read one newline-terminated line of raw bytes, keeping at most `cap`
/// bytes. Bytes past the cap are discarded until the next newline.
fn read_capped_line(reader: &mut impl std::io::BufRead, cap: usize) -> Inbound {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Inbound::Failed(e),
        };
        if buf.is_empty() {
            return if overflow {
                Inbound::TooLong
            } else if line.is_empty() {
                Inbound::Eof
            } else {
                Inbound::Line(line)
            };
        }
        let newline = buf.iter().position(|&b| b == b'\n');
        let used = newline.map(|i| i + 1).unwrap_or(buf.len());
        let data = &buf[..newline.unwrap_or(buf.len())];
        if !overflow {
            if line.len() + data.len() > cap {
                overflow = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(data);
            }
        }
        reader.consume(used);
        if newline.is_some() {
            return if overflow {
                Inbound::TooLong
            } else {
                Inbound::Line(line)
            };
        }
    }
}

fn spawn_stdin_reader(tx: tokio::sync::mpsc::Sender<Inbound>) {
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        loop {
            let item = read_capped_line(&mut reader, MAX_MESSAGE_BYTES);
            let last = matches!(item, Inbound::Eof | Inbound::Failed(_));
            if tx.blocking_send(item).is_err() || last {
                break;
            }
        }
    });
}

async fn write_message(out: &mut tokio::io::BufWriter<tokio::io::Stdout>, message: &Value) {
    use tokio::io::AsyncWriteExt;
    let _ = out.write_all(message.to_string().as_bytes()).await;
    let _ = out.write_all(b"\n").await;
    let _ = out.flush().await;
}

/// Graceful shutdown: wipe the key and the redaction set, flush, and exit
/// the process right away (the stdin reader thread may be blocked forever).
async fn shutdown_now(
    engine: &mut VaultEngine,
    redactor: &mut Redactor,
    out: &mut tokio::io::BufWriter<tokio::io::Stdout>,
) -> ! {
    use tokio::io::AsyncWriteExt;
    engine.lock(&agent_ctx());
    redactor.wipe();
    let _ = out.flush().await;
    eprintln!("✓ Vaultly MCP server shutting down — key wiped.");
    exit(0)
}

/// Resolves on the first SIGINT or SIGTERM. Create it once and keep it
/// pinned: the listeners are registered on first poll and buffer signals
/// that arrive while a call is running. On non-Unix platforms only SIGINT
/// (ctrl-c) is observable.
async fn shutdown_signal_handler() {
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(s) => s,
                Err(_) => {
                    std::future::pending::<()>().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// MCP request ids are strings or integers (never null, floats or objects).
fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

fn known_tool(name: &str) -> Option<&'static str> {
    tools_list()
        .into_iter()
        .map(|t| t.name)
        .find(|n| *n == name)
}

/// Tool response withheld because the redaction set could not be built.
fn withheld_result() -> Value {
    json!({
        "content": [{ "type": "text", "text": "✗ Response withheld: Vaultly could not read every vault to check this response for credentials (a vault file is unreadable, undecryptable or locked by another process). Retry shortly; if it persists, the owner should check the vault store." }],
        "isError": true,
        "code": "redaction_unavailable",
    })
}

/// Apply the final redaction boundary to a tool result: every dynamic
/// string, but never `content[].type`, `isError` or `code`. The JSON-RPC
/// envelope is built afterwards and never touched. Hits are audited.
fn finalize_tool_result(
    engine: &mut VaultEngine,
    redactor: &Redactor,
    tool: &str,
    result: &mut Value,
    echoes: &[String],
) {
    if redactor.unavailable().is_some() {
        *result = withheld_result();
        return;
    }
    if !redactor.has_snapshot() {
        return;
    }
    let mut hits = 0;
    if let Some(map) = result.as_object_mut() {
        for (field, value) in map.iter_mut() {
            match field.as_str() {
                "isError" | "code" => {}
                "content" => {
                    for item in value.as_array_mut().into_iter().flatten() {
                        match item.as_object_mut() {
                            Some(item) => {
                                for (k, v) in item.iter_mut() {
                                    if k != "type" {
                                        hits += redactor.redact_value(v, echoes);
                                    }
                                }
                            }
                            None => hits += redactor.redact_value(item, echoes),
                        }
                    }
                }
                _ => hits += redactor.redact_value(value, echoes),
            }
        }
    }
    if hits > 0 {
        engine.audit(
            "MCP_REDACT",
            &format!("{hits} credential occurrence(s) redacted from a {tool} response"),
            &agent_ctx(),
        );
    }
}

/// Handle notifications (no id, never answered). Cancellation is not
/// honored: mutating calls must not be dropped mid-flight.
fn handle_notification(_method: &str) {}

/// Fixed audit label of a protocol-level error response, `None` for any
/// other response. Built from the response the server wrote, never from the
/// agent's input.
fn protocol_error_kind(response: &Value) -> Option<&'static str> {
    let error = response.get("error")?;
    Some(match error.get("code").and_then(Value::as_i64)? {
        -32700 => "parse_error",
        -32600 => "invalid_request",
        -32601 => "method_not_found",
        -32602
            if error
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("Unknown tool")) =>
        {
            "unknown_tool"
        }
        -32602 => "invalid_params",
        -32002 => "resource_not_found",
        _ => return None,
    })
}

/// Charge a protocol error to the per-process agent rate limit and audit it
/// (7.12). Over the limit, the error is replaced by a fixed rate-limit error.
fn charge_protocol_error(
    engine: &mut VaultEngine,
    id: Value,
    kind: &str,
    response: Value,
) -> Value {
    match engine.charge_protocol_error(&agent_ctx(), kind) {
        Ok(()) => response,
        Err(_) => rpc_error(
            id,
            -32000,
            "Rate limit exceeded: too many invalid requests in the last minute. Slow down.",
        ),
    }
}

/// Process one raw JSON-RPC line and return its response, if any. Protocol
/// errors are rate-limited and audited.
async fn handle_message(
    engine: &mut VaultEngine,
    redactor: &mut Redactor,
    raw: &[u8],
) -> Option<Value> {
    let response = handle_message_inner(engine, redactor, raw).await?;
    match protocol_error_kind(&response) {
        Some(kind) => {
            let id = response.get("id").cloned().unwrap_or(Value::Null);
            Some(charge_protocol_error(engine, id, kind, response))
        }
        None => Some(response),
    }
}

async fn handle_message_inner(
    engine: &mut VaultEngine,
    redactor: &mut Redactor,
    raw: &[u8],
) -> Option<Value> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Some(rpc_error(
            Value::Null,
            -32700,
            "Parse error: message is not valid UTF-8",
        ));
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(m) => m,
        Err(_) => return Some(rpc_error(Value::Null, -32700, "Parse error")),
    };
    let obj = match msg {
        Value::Object(obj) => obj,
        Value::Array(_) => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: batch requests are not supported",
            ))
        }
        _ => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON-RPC object",
            ))
        }
    };
    // Responses (a result or error without a method) are never answered.
    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) {
        return None;
    }
    let id = obj.get("id");
    let reply_id = id.filter(|v| valid_id(v)).cloned().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: method must be a string",
        ));
    };
    match id {
        None => {
            handle_notification(method);
            return None;
        }
        Some(v) if !valid_id(v) => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: id must be a string or an integer",
            ))
        }
        Some(_) => {}
    }
    let id = reply_id;
    let empty = Value::Object(Map::new());
    let params = match obj.get("params") {
        None | Some(Value::Null) => &empty,
        Some(p @ Value::Object(_)) => p,
        Some(_) => {
            return Some(rpc_error(
                id,
                -32602,
                "Invalid params: params must be an object",
            ))
        }
    };

    // Protocol errors below never echo the agent's input (method names,
    // tool names, URIs): echoed text would pass the redaction boundary.
    let response = match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let version = requested
                .and_then(|v| SUPPORTED_PROTOCOL_VERSIONS.iter().find(|s| **s == v))
                .copied()
                .unwrap_or(PROTOCOL_VERSION);
            rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false }, "resources": { "listChanged": false } },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION }
                }),
            )
        }
        "ping" => rpc_result(id, json!({})),
        "tools/list" => rpc_result(id, json!({ "tools": tool_schema_list() })),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(
                    id,
                    -32602,
                    "Invalid params: name must be a string",
                ));
            };
            let retired = matches!(name, "vault_run" | "cf_deploy" | "cf_pages_deploy");
            let tool = match known_tool(name) {
                Some(tool) => tool,
                None if retired => "retired",
                None => {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Unknown tool. Use tools/list for the supported interface.",
                    ))
                }
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(a @ Value::Object(_)) => a.clone(),
                Some(_) => {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Invalid params: arguments must be an object",
                    ))
                }
            };
            let echoes = request_echoes(params);
            // Snapshot at call start (covers a TTL expiry mid-call), then
            // pick up values written by the call itself.
            redactor.refresh(engine);
            let mut result = call_tool(engine, name, &args).await;
            if engine.is_unlocked() {
                redactor.refresh(engine);
            }
            finalize_tool_result(engine, redactor, tool, &mut result, &echoes);
            if !engine.is_unlocked() {
                redactor.wipe();
            }
            rpc_result(id, result)
        }
        "resources/list" => rpc_result(id, json!({ "resources": resource_list() })),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_error(
                    id,
                    -32602,
                    "Invalid params: uri must be a string",
                ));
            };
            redactor.refresh(engine);
            let ctx = agent_ctx();
            let response = match read_resource(engine, uri, &ctx) {
                Ok(_) if redactor.unavailable().is_some() => rpc_error(
                    id,
                    -32603,
                    "Response withheld: Vaultly could not read every vault to check it for credentials",
                ),
                Ok(mut contents) => {
                    if redactor.has_snapshot() {
                        for item in &mut contents {
                            if let Some(text) = item.get_mut("text") {
                                redactor.redact_value(text, &[]);
                            }
                        }
                    }
                    rpc_result(id, json!({ "contents": contents }))
                }
                Err(ResourceError::NotFound) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32002, "message": "Resource not found", "data": { "uri": uri } }
                }),
                Err(ResourceError::Engine(e)) => rpc_error(id, -32603, &format!("Resource unavailable ({})", error_code(&e))),
            };
            if !engine.is_unlocked() {
                redactor.wipe();
            }
            response
        }
        _ => rpc_error(id, -32601, "Method not found"),
    };
    Some(response)
}

/// Non-secret resources exposed over MCP. Both are metadata only: agent
/// policy grants and store state. No resource ever resolves to a value.
fn resource_list() -> Value {
    json!([
        {
            "uri": "vaultly://policy",
            "name": "Agent policy",
            "description": "Effective per-agent operation grants and vault scopes.",
            "mimeType": "application/json"
        },
        {
            "uri": "vaultly://status",
            "name": "Vaultly status",
            "description": "Lock state, killswitch state, vault names, platform and version.",
            "mimeType": "application/json"
        }
    ])
}

enum ResourceError {
    NotFound,
    Engine(VaultError),
}

fn read_resource(
    engine: &mut VaultEngine,
    uri: &str,
    ctx: &CallerContext,
) -> Result<Vec<Value>, ResourceError> {
    let payload = match uri {
        "vaultly://policy" => engine.policy_info(),
        "vaultly://status" => {
            let vaults = engine.list_vaults(ctx).map_err(ResourceError::Engine)?;
            json!({
                "version": SERVER_VERSION,
                "platform": std::env::consts::OS,
                "unlocked": engine.is_unlocked(),
                "killswitch": engine.store().is_killed(),
                "vaults": vaults,
            })
        }
        _ => return Err(ResourceError::NotFound),
    };
    Ok(vec![json!({
        "uri": uri,
        "mimeType": "application/json",
        "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
    })])
}

/// Read a password from /dev/tty with echo disabled (one line only).
fn read_tty_password() -> Option<String> {
    let password = rpassword::prompt_password("🔑 Master password: ").ok()?;
    if password.is_empty() {
        None
    } else {
        Some(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "unit-test-password";
    const MARKER: &str = "sk-unit-marker-Q7w2E9r4T6y8U1i3";

    #[test]
    fn export_path_rejects_escapes_and_odd_names() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for bad in [
            "",
            " ",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "/etc/passwd",
            "C:x",
            "C:\\x",
            "file:stream",
            ".hidden",
            "trailing.",
            "trailing ",
            "nul",
            "CON.txt",
            "com1",
            "LPT9.vaultly",
            "with\nnewline",
            "q?.vaultly",
        ] {
            assert!(safe_export_path_in(base, bad).is_err(), "{bad:?} accepted");
        }
        let long = "a".repeat(256);
        assert!(safe_export_path_in(base, &long).is_err());
        let ok = safe_export_path_in(base, "blob.vaultly").unwrap();
        assert_eq!(ok, base.join("exports").join("blob.vaultly"));
        assert!(safe_export_path_in(base, "COM10").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(base.join("exports"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn export_path_rejects_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let exports = base.join("exports");
        std::fs::create_dir_all(exports.join("subdir")).unwrap();
        let err = safe_export_path_in(base, "subdir").unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        #[cfg(unix)]
        {
            let outside = base.join("outside.txt");
            std::fs::write(&outside, "keep").unwrap();
            std::os::unix::fs::symlink(&outside, exports.join("link.vaultly")).unwrap();
            let err = safe_export_path_in(base, "link.vaultly").unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            // Even if a symlink is planted after validation, the writer
            // replaces the link instead of writing through it, and the
            // reader refuses to follow it.
            let path = exports.join("link.vaultly");
            assert!(read_export_file(&path, 1024).is_err());
            write_export_file(&path, "blob").unwrap();
            assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "blob");
            assert!(!std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink());
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // An exports "directory" that is a symlink is refused outright.
        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            let base2 = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(other.path(), base2.path().join("exports")).unwrap();
            assert!(safe_export_path_in(base2.path(), "x.vaultly").is_err());
        }
    }

    #[test]
    fn export_reader_enforces_the_size_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        std::fs::write(&path, vec![b'x'; 2048]).unwrap();
        assert!(read_export_file(&path, 1024).unwrap_err().contains("limit"));
        assert_eq!(read_export_file(&path, 4096).unwrap().len(), 2048);
    }

    #[test]
    fn capped_reader_discards_oversized_lines_and_keeps_going() {
        let mut input = Vec::new();
        input.extend_from_slice(b"short\n");
        input.extend_from_slice(&[b'a'; 100]);
        input.extend_from_slice(b"\n\xff\xfe\nlast-no-newline");
        let mut reader = std::io::BufReader::with_capacity(7, &input[..]);
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Line(l) if l == b"short"));
        assert!(matches!(
            read_capped_line(&mut reader, 10),
            Inbound::TooLong
        ));
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Line(l) if l == b"\xff\xfe"));
        assert!(
            matches!(read_capped_line(&mut reader, 20), Inbound::Line(l) if l == b"last-no-newline")
        );
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Eof));
    }

    #[test]
    fn expiry_arguments_are_validated() {
        let ok_ttl = expiry_from_args(&json!({ "ttlSeconds": 3600.0 })).unwrap();
        assert!(ok_ttl.is_some());
        assert!(expiry_from_args(&json!({ "ttlSeconds": 0 }))
            .unwrap()
            .is_some());
        for bad in [
            json!({ "ttlSeconds": -5 }),
            json!({ "ttlSeconds": 1.5 }),
            json!({ "ttlSeconds": "3600" }),
            json!({ "ttlSeconds": u64::MAX }),
            json!({ "expiresAt": "never" }),
            json!({ "expiresAt": 5 }),
            json!({ "ttlSeconds": 5, "expiresAt": "2030-01-01T00:00:00Z" }),
        ] {
            assert!(expiry_from_args(&bad).is_err(), "{bad} accepted");
        }
        assert_eq!(
            expiry_from_args(&json!({ "expiresAt": "2030-01-01T02:00:00+02:00" })).unwrap(),
            Some("2030-01-01T00:00:00.000Z".to_string())
        );
        assert_eq!(expiry_from_args(&json!({})).unwrap(), None);
    }

    fn uninitialized_engine() -> (tempfile::TempDir, VaultEngine) {
        let dir = tempfile::tempdir().unwrap();
        let engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        (dir, engine)
    }

    async fn send(engine: &mut VaultEngine, redactor: &mut Redactor, raw: &str) -> Option<Value> {
        handle_message(engine, redactor, raw.as_bytes()).await
    }

    #[tokio::test]
    async fn protocol_errors_use_the_right_codes_and_ids() {
        let (_dir, mut engine) = uninitialized_engine();
        let mut r = Redactor::new();
        let e = &mut engine;

        let res = send(e, &mut r, "{nope").await.unwrap();
        assert_eq!(res["error"]["code"], -32700);
        assert!(res["id"].is_null());

        let res = handle_message(e, &mut r, b"\xff\xfe").await.unwrap();
        assert_eq!(res["error"]["code"], -32700);

        let res = send(e, &mut r, r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert!(res["id"].is_null());
        let res = send(e, &mut r, "[]").await.unwrap();
        assert_eq!(res["error"]["code"], -32600);
        let res = send(e, &mut r, "42").await.unwrap();
        assert_eq!(res["error"]["code"], -32600);

        // A readable id is always echoed back, so the client's pending
        // request is never orphaned.
        let res = send(e, &mut r, r#"{"jsonrpc":"2.0","id":52}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert_eq!(res["id"], 52);
        let res = send(e, &mut r, r#"{"jsonrpc":"1.0","id":"a","method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        assert_eq!(res["id"], "a");
        let res = send(e, &mut r, r#"{"jsonrpc":"2.0","id":7,"method":5}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        assert_eq!(res["id"], 7);
        let res = send(e, &mut r, r#"{"id":8,"method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        for bad_id in ["null", "1.5", "true", "{}", "[1]"] {
            let res = send(
                e,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":{bad_id},"method":"ping"}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["error"]["code"], -32600, "{bad_id}: {res}");
            assert!(res["id"].is_null());
        }
        let res = send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":9,"method":"ping","params":[1]}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602);

        // Responses and notifications are never answered.
        assert!(send(e, &mut r, r#"{"jsonrpc":"2.0","id":3,"result":{}}"#)
            .await
            .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"x"}}"#
        )
        .await
        .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .await
        .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
        )
        .await
        .is_none());
        assert!(send(e, &mut r, "   ").await.is_none());

        // Unknown methods, tools and resources never echo the agent's text.
        let probe = "Z9q-PROBE-unique-echo-text-4471";
        let res = send(
            e,
            &mut r,
            &format!(r#"{{"jsonrpc":"2.0","id":10,"method":"{probe}"}}"#),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32601);
        assert!(!res.to_string().contains(probe), "{res}");
        let res = send(
            e,
            &mut r,
            &format!(
                r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"{probe}"}}}}"#
            ),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602, "{res}");
        assert!(!res.to_string().contains(probe), "{res}");
        let res = send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"vault_list","arguments":"x"}}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602);
        let res = send(
            e,
            &mut r,
            &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{{"uri":"vaultly://{probe}"}}}}"#),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32002, "{res}");
        assert_eq!(res["error"]["data"]["uri"], format!("vaultly://{probe}"));
        assert!(!res["error"]["message"].as_str().unwrap().contains(probe));
    }

    #[tokio::test]
    async fn initialize_negotiates_only_supported_versions() {
        let (_dir, mut engine) = uninitialized_engine();
        let mut r = Redactor::new();
        for (asked, expected) in [
            ("2099-01-01", PROTOCOL_VERSION),
            ("2025-03-26", PROTOCOL_VERSION),
            ("2024-11-05", "2024-11-05"),
            ("2025-06-18", "2025-06-18"),
        ] {
            let res = send(
                &mut engine,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{asked}"}}}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["result"]["protocolVersion"], expected, "{asked}");
        }
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["result"]["protocolVersion"], PROTOCOL_VERSION);
    }

    fn unlocked_engine() -> (tempfile::TempDir, VaultEngine) {
        let dir = tempfile::tempdir().unwrap();
        vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
            .init_vault(PASSWORD)
            .unwrap();
        let mut engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        (dir, engine)
    }

    /// 7.12 regression: a stored value guessed correctly and a wrong guess
    /// of the same shape, echoed through every agent-input path (method,
    /// tool name, identifiers, URIs, malformed JSON, parse errors), produce
    /// byte-identical responses once the guess itself is masked.
    #[tokio::test]
    async fn correct_and_incorrect_guesses_produce_identical_responses() {
        let (_dir, mut engine) = unlocked_engine();
        // Enough budget that rate limiting never differs between the runs.
        engine.set_agent_policies([vaultly_core::AgentPolicy {
            name: vaultly_core::policy::MCP_AGENT.into(),
            max_ops_per_minute: 100_000,
            ..Default::default()
        }]);
        let ctx = agent_ctx();
        engine
            .add_secret("prod", "API_TOKEN", MARKER, &ctx)
            .unwrap();
        engine.add_secret("prod", "PIN", "4821", &ctx).unwrap();
        engine.add_secret("prod", "USER", "hunter22", &ctx).unwrap();
        let pairs = [
            (MARKER, "sk-unit-marker-Z9x8C7v6B5n4M3l2"),
            ("4821", "4822"),
            ("hunter22", "hunter23"),
            // A known prefix of the token, extended correctly and
            // incorrectly (the old oracle confirmed 16-character windows).
            (&MARKER[..20], "sk-unit-marker-Q7w2X"),
            (&MARKER[4..20], "nit-marker-Q7w2X"),
        ];
        let templates = [
            r#"{"jsonrpc":"2.0","id":1,"method":"GUESS"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"vaultly://GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy_target","arguments":{"targetId":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deploy_target_preflight","arguments":{"targetId":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"vault_keys","arguments":{"vaultName":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"vault_meta","arguments":{"vaultName":"prod","key":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"cf_secrets","arguments":{"name":"GUESS","scriptName":"GUESS","action":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"vault_import","arguments":{"vaultName":"prod","entriesJson":"{"GUESS": "}}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vault_keys","arguments":"GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"vault_history","arguments":{"vaultName":"prod","key":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":12,"method":"GUESS""#,
            r#"{"jsonrpc":"2.0","id":"GUESS","method":"nope/GUESS"}"#,
        ];
        let mut r = Redactor::new();
        for (right, wrong) in pairs {
            assert_eq!(right.len(), wrong.len());
            assert_ne!(right, wrong);
            for template in templates {
                let mut outputs = Vec::new();
                for guess in [right, wrong] {
                    let raw = template.replace("GUESS", guess);
                    let response = send(&mut engine, &mut r, &raw)
                        .await
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    assert!(!response.contains("[REDACTED]"), "{template}: {response}");
                    outputs.push(response.replace(guess, "<GUESS>"));
                }
                assert_eq!(
                    outputs[0], outputs[1],
                    "{template} differs for a correct guess"
                );
            }
        }
        // Protocol errors were audited (throttled) and charged.
        let audit = std::fs::read_to_string(engine.store().audit_log_path()).unwrap();
        assert!(audit.contains("MCP_PROTOCOL_ERROR"), "{audit}");
        assert!(audit.contains("kind=method_not_found"), "{audit}");
        assert!(audit.contains("kind=unknown_tool"), "{audit}");
        // Protocol-error entries carry fixed labels, never agent input.
        for line in audit.lines().filter(|l| l.contains("MCP_PROTOCOL_ERROR")) {
            assert!(
                !line.contains("sk-unit") && !line.contains("hunter"),
                "{line}"
            );
            assert!(!line.contains("REDACTED"), "{line}");
        }
    }

    #[tokio::test]
    async fn protocol_errors_are_rate_limited_per_process() {
        let (_dir, mut engine) = unlocked_engine();
        engine.set_agent_policies([vaultly_core::AgentPolicy {
            name: vaultly_core::policy::MCP_AGENT.into(),
            max_ops_per_minute: 5,
            ..Default::default()
        }]);
        let mut r = Redactor::new();
        for i in 0..5 {
            let res = send(
                &mut engine,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"x/{i}"}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["error"]["code"], -32601, "{res}");
        }
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":9,"method":"x"}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32000, "{res}");
        assert_eq!(res["id"], 9);
        // The same budget covers tool calls.
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vault_list"}}"#,
        )
        .await
        .unwrap();
        assert!(res["result"]["isError"].as_bool().unwrap_or(false), "{res}");
        // Valid protocol traffic is not charged.
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#,
        )
        .await
        .unwrap();
        assert!(res.get("result").is_some(), "{res}");
        let audit = std::fs::read_to_string(engine.store().audit_log_path()).unwrap();
        // One entry for the kind; the rest were counted, not written.
        assert_eq!(audit.matches("kind=method_not_found").count(), 1, "{audit}");
    }

    /// Every tool, called directly (no final redaction), against a store that
    /// holds a marker: no raw result may contain it (audit 7.11).
    #[tokio::test]
    async fn call_tool_sweep_never_returns_a_stored_value() {
        let dir = tempfile::tempdir().unwrap();
        vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
            .init_vault(PASSWORD)
            .unwrap();
        let mut engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        let ctx = agent_ctx();
        engine
            .add_secret("sweep", "MARKER_KEY", MARKER, &ctx)
            .unwrap();
        engine
            .add_secret("sweep", "MARKER_KEY", &format!("{MARKER}-v2"), &ctx)
            .unwrap();
        let args = json!({
            "vaultName": "sweep",
            "key": "MARKER_KEY",
            "sourceVault": "sweep",
            "sourceKey": "MARKER_KEY",
            "repo": "owner/repo",
            "secretName": "MARKER",
            "project": "p",
            "scriptName": "w",
            "action": "list",
            "zoneId": "z",
            "targetId": "t",
            "script": "watchdog",
            "configPath": "wrangler.jsonc",
            "version": 0,
            "lines": 100,
        });
        for tool in tools_list() {
            // Mutating tools that would replace or remove the marker run last.
            if matches!(
                tool.name,
                "vault_lock"
                    | "vault_unlock"
                    | "vault_delete"
                    | "vault_rotate"
                    | "vault_rollback"
                    | "vault_import_encrypted"
                    | "vault_export_encrypted"
            ) {
                continue;
            }
            let result = call_tool(&mut engine, tool.name, &args).await.to_string();
            assert!(!result.contains(MARKER), "{} leaked: {result}", tool.name);
        }
        for name in [
            "vault_rollback",
            "vault_rotate",
            "vault_delete",
            "vault_lock",
        ] {
            let result = call_tool(&mut engine, name, &args).await.to_string();
            assert!(!result.contains(MARKER), "{name} leaked: {result}");
        }
        // Locked: audit details are withheld (no redaction set exists).
        let result = call_tool(&mut engine, "vault_audit", &json!({ "lines": 50 }))
            .await
            .to_string();
        assert!(result.contains("withheld while locked"), "{result}");
    }
}
