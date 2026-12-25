//! Policy Engine — controls what each caller (agent or human) can do.
//! Mirrors the TypeScript policy.ts.

use crate::error::{Result, VaultError};
use crate::pause::Pause;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallerContext {
    pub caller: Caller,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Caller {
    Human,
    Agent,
}

/// The vault owner's context. Every engine operation takes an explicit
/// caller; there is no "missing context means human" default, so only code
/// that deliberately names the owner (human-mode CLI, owner tooling, tests)
/// is exempt from agent policy.
static OWNER_CONTEXT: CallerContext = CallerContext {
    caller: Caller::Human,
    agent_name: None,
    session_id: None,
};

impl CallerContext {
    /// The explicit owner marker (human mode). Use only where the caller has
    /// been established as the human owner.
    pub fn owner() -> &'static CallerContext {
        &OWNER_CONTEXT
    }

    /// An agent caller under a policy identity (`mcp-agent`, `cli-agent`, or
    /// an owner-chosen MCP identity).
    pub fn agent(name: &str) -> CallerContext {
        CallerContext {
            caller: Caller::Agent,
            agent_name: Some(name.to_string()),
            session_id: None,
        }
    }

    pub fn is_agent(&self) -> bool {
        self.caller == Caller::Agent
    }
}

/// Identity every MCP tool call runs as.
pub const MCP_AGENT: &str = "mcp-agent";
/// Identity every agent-mode CLI invocation runs as.
pub const CLI_AGENT: &str = "cli-agent";

/// Whether `name` is one of the identities Vaultly itself assigns to callers
/// (or the `*` default entry). Owner-chosen MCP identities
/// (`vaultly mcp --agent <name>`) are checked with
/// [`is_configured_agent_identity`].
pub fn is_known_agent_identity(name: &str) -> bool {
    matches!(name, "*" | MCP_AGENT | CLI_AGENT)
}

/// Longest owner-chosen agent identity.
pub const MAX_AGENT_IDENTITY_LEN: usize = 64;

/// Validate an owner-chosen MCP identity (`vaultly mcp --agent <name>`):
/// 1-64 characters from `[A-Za-z0-9_.-]`, starting with a letter or digit.
/// `*` and anything that could be read as a path, flag or pattern is refused.
pub fn validate_agent_identity(name: &str) -> std::result::Result<(), String> {
    let starts_ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let chars_ok = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if name.len() > MAX_AGENT_IDENTITY_LEN || !starts_ok || !chars_ok {
        return Err(format!(
            "invalid agent identity '{name}': use 1-{MAX_AGENT_IDENTITY_LEN} characters from [A-Za-z0-9_.-], starting with a letter or digit"
        ));
    }
    Ok(())
}

/// Owner-maintained list of MCP identities configured with
/// `vaultly mcp install --agent <name>` (inside the store directory). It
/// only drives `policy grant`/`policy list` warnings: it grants nothing.
pub const CONFIGURED_IDENTITIES_FILE: &str = "agent-identities.json";

/// Identities the owner configured for MCP servers (empty when none, or when
/// the file is unreadable or malformed).
pub fn configured_agent_identities(store_dir: &Path) -> Vec<String> {
    let path = store_dir.join(CONFIGURED_IDENTITIES_FILE);
    let Ok(raw) = std::fs::read(&path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Vec<String>>(&raw)
        .unwrap_or_default()
        .into_iter()
        .filter(|n| validate_agent_identity(n).is_ok())
        .collect()
}

/// Record an owner-configured MCP identity (idempotent).
pub fn record_configured_agent_identity(store_dir: &Path, name: &str) -> Result<()> {
    validate_agent_identity(name).map_err(VaultError::InvalidRequest)?;
    if is_known_agent_identity(name) {
        return Ok(());
    }
    let path = store_dir.join(CONFIGURED_IDENTITIES_FILE);
    with_policy_lock(&path, || {
        let mut names = configured_agent_identities(store_dir);
        if names.iter().any(|n| n == name) {
            return Ok(());
        }
        names.push(name.to_string());
        names.sort();
        let mut json = serde_json::to_string_pretty(&names)?;
        json.push('\n');
        write_private_atomic(&path, json.as_bytes())
    })
}

/// Whether a policy entry named `name` can match a caller: a built-in
/// identity, `*`, or an MCP identity the owner configured with
/// `vaultly mcp install --agent <name>`.
pub fn is_configured_agent_identity(store_dir: &Path, name: &str) -> bool {
    is_known_agent_identity(name)
        || configured_agent_identities(store_dir)
            .iter()
            .any(|n| n == name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    List,
    ReadKeys,
    #[serde(rename = "read_value")]
    ReadValue, // blocked for agents by default
    Write,
    Delete,
    DeleteVault,
    Deploy,
    Run,
    /// Read-only Cloudflare discovery (zones, Workers, D1/R2/KV listings,
    /// health, secret *names*).
    CfApi,
    /// Provider-side Cloudflare mutations with no local undo: Worker secret
    /// set/delete and DNS record upsert/delete. Not granted by default.
    CfWrite,
    GithubSync,
    /// Copy a vault credential into a non-GitHub provider (e.g. Vercel env).
    SecretSync,
    /// Reset a password at the provider that issued it and store the new one.
    /// A grant has to name the role (see
    /// [`needs_named_target`](Self::needs_named_target)).
    ProviderRotate,
    /// Copy a whole vault out as an encrypted blob (`vault_export_encrypted`).
    /// The blob holds every value, so it is not covered by `read_keys`.
    ExportEncrypted,
    Admin,
}

impl Operation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Operation::List => "list",
            Operation::ReadKeys => "read_keys",
            Operation::ReadValue => "read_value",
            Operation::Write => "write",
            Operation::Delete => "delete",
            Operation::DeleteVault => "delete_vault",
            Operation::Deploy => "deploy",
            Operation::Run => "run",
            Operation::CfApi => "cf_api",
            Operation::CfWrite => "cf_write",
            Operation::GithubSync => "github_sync",
            Operation::SecretSync => "secret_sync",
            Operation::ProviderRotate => "provider_rotate",
            Operation::ExportEncrypted => "export_encrypted",
            Operation::Admin => "admin",
        }
    }

    /// Parse an operation name from a policy grant (`vaultly policy grant`).
    pub fn parse(name: &str) -> Option<Operation> {
        Some(match name.trim() {
            "list" => Operation::List,
            "read_keys" => Operation::ReadKeys,
            "read_value" => Operation::ReadValue,
            "write" => Operation::Write,
            "delete" => Operation::Delete,
            "delete_vault" => Operation::DeleteVault,
            "deploy" => Operation::Deploy,
            "run" => Operation::Run,
            "cf_api" => Operation::CfApi,
            "cf_write" => Operation::CfWrite,
            "github_sync" => Operation::GithubSync,
            "secret_sync" => Operation::SecretSync,
            "provider_rotate" => Operation::ProviderRotate,
            "export_encrypted" => Operation::ExportEncrypted,
            "admin" => Operation::Admin,
            _ => return None,
        })
    }

    /// Every operation, in display order.
    pub const ALL: [Operation; 15] = [
        Operation::List,
        Operation::ReadKeys,
        Operation::ReadValue,
        Operation::Write,
        Operation::Delete,
        Operation::DeleteVault,
        Operation::CfApi,
        Operation::CfWrite,
        Operation::Deploy,
        Operation::Run,
        Operation::GithubSync,
        Operation::SecretSync,
        Operation::ProviderRotate,
        Operation::ExportEncrypted,
        Operation::Admin,
    ];

    /// Whether a grant counts only when it names what it is for. One token
    /// can reach every database of a company, so neither `*` nor a grant for
    /// the whole vault is enough to change passwords.
    pub fn needs_named_target(&self) -> bool {
        *self == Operation::ProviderRotate
    }

    /// Whether the owner can approve this operation case by case. Reading a
    /// stored value and administration are never available to agents, and no
    /// agent tool deletes a whole vault, so no approval exists for them. The
    /// others here are the ones a single approval can describe completely.
    pub fn is_approvable(&self) -> bool {
        matches!(
            self,
            Operation::Deploy
                | Operation::Run
                | Operation::CfWrite
                | Operation::GithubSync
                | Operation::SecretSync
                | Operation::ProviderRotate
                | Operation::ExportEncrypted
        )
    }
}

const DEFAULT_AGENT_OPS: &[Operation] = &[
    Operation::List,
    Operation::ReadKeys,
    Operation::Write,
    Operation::Delete,
    Operation::CfApi,
];
// NOTE: read_value, delete_vault, admin, deploy, run, cf_write, github_sync,
// secret_sync, provider_rotate and export_encrypted are NOT in default agent ops. Credentialed
// deploys, provider-side mutations and outbound copies must be granted
// explicitly by the owner (`vaultly policy grant`) and scoped to the vault.

/// The built-in default agent operations, in display order.
pub fn default_agent_operations() -> &'static [Operation] {
    DEFAULT_AGENT_OPS
}

/// What `vaultly init` allows agents in a new store: the built-in default
/// without `delete`.
const NEW_STORE_AGENT_OPS: &[Operation] = &[
    Operation::List,
    Operation::ReadKeys,
    Operation::Write,
    Operation::CfApi,
];

/// The operations agents may perform in a new store, in display order.
pub fn new_store_operations() -> &'static [Operation] {
    NEW_STORE_AGENT_OPS
}

/// The owner policy that `vaultly init` writes and seals. It is an ordinary
/// policy file, so that the owner can see, explain and change it. The
/// built-in default stays as it is, because stores without a policy file
/// rely on it.
pub fn new_store_policy() -> serde_json::Map<String, serde_json::Value> {
    let entry = serde_json::json!({
        "name": "*",
        "allowed_vaults": "*",
        "allowed_operations": NEW_STORE_AGENT_OPS,
        "created_at": default_created_at(),
    });
    serde_json::Map::from_iter([("*".to_string(), entry)])
}

const DEFAULT_MAX_OPS_PER_MINUTE: u32 = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicy {
    pub name: String,
    #[serde(default)]
    pub allowed_vaults: AllowedVaults, // "*" = all vaults
    #[serde(default)]
    pub allowed_operations: AllowedOperations, // "*" = all ops
    /// Per-vault grants: vault-name -> extra operations permitted on that
    /// vault only (written by `vaultly policy grant --vault`). The vault does
    /// not need to be in `allowed_vaults`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_operations: BTreeMap<String, AllowedOperations>,
    /// Named roles mapping role-name -> operations it permits. Roles let a
    /// single policy express fine-grained per-vault scoping.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub roles: BTreeMap<String, AllowedOperations>,
    /// Per-vault role assignment: vault-name -> role-name. When present, the
    /// agent's allowed operations for that vault are the *intersection* of
    /// its grants and the role's operations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vault_roles: BTreeMap<String, String>,
    #[serde(default = "default_max_ops")]
    pub max_ops_per_minute: u32,
    /// Optional extra allowlist of vault credential keys an agent may copy
    /// outward. Narrows `sync_rules`; it never grants on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sync_keys: Option<Vec<String>>,
    /// Optional extra allowlist of outbound destinations (`owner/repo`, Vercel
    /// project). Narrows `sync_rules`; it never grants on its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_sync_destinations: Option<Vec<String>>,
    /// Exact outbound copies an agent may perform with `github_sync` or
    /// `secret_sync`. An agent with no rule can sync nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_rules: Vec<SyncRule>,
    /// Refuse Cloudflare API calls, deploys and maintenance exec for this
    /// agent when the vault offers only the user-level global API key and
    /// email (no scoped `CLOUDFLARE_API_TOKEN`). The global key reaches every
    /// account of its user. Narrow-only layers can set it too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forbid_global_key: bool,
    /// Grants narrower than a whole vault: limited to named deployment
    /// targets, to a time window, or both (written by `vaultly policy grant
    /// --target/--for`). An expired grant authorizes nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scoped_grants: Vec<ScopedGrant>,
    /// Operations the owner explicitly denies, keyed by vault name or `*`
    /// (every vault). A deny rule wins over every grant and approval, and a
    /// rule in the `*` entry applies to every agent, including agents with
    /// their own entry.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub denied_operations: BTreeMap<String, AllowedOperations>,
    /// The owner paused this agent: every operation is refused, whatever is
    /// granted or approved. In the `*` entry it pauses every agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    #[serde(default = "default_created_at")]
    pub created_at: String,
}

/// One grant that covers less than a whole vault: optionally only the named
/// deployment targets, optionally only until `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedGrant {
    pub operation: Operation,
    pub vault: String,
    /// Deployment target ids the grant covers. Empty = every target of the
    /// vault (and operations that name no target).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// RFC 3339 end of validity. Absent = until revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

impl ScopedGrant {
    /// Whether the grant is about this operation, vault and target,
    /// ignoring its expiry. A target-limited grant never covers a request
    /// that names no target.
    fn is_about(&self, op: Operation, vault: &str, target: Option<&str>) -> bool {
        self.operation == op
            && self.vault == vault
            && (self.targets.is_empty()
                || target.is_some_and(|t| self.targets.iter().any(|allowed| allowed == t)))
    }

    /// Whether the grant is still valid at `now`. An unparseable expiry is
    /// refused when the file is loaded; it counts as expired here.
    pub fn is_active(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        match &self.expires_at {
            None => true,
            Some(at) => chrono::DateTime::parse_from_rfc3339(at).is_ok_and(|at| at > now),
        }
    }
}

/// Why an operation is allowed or denied, as a stable machine-readable label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionBasis {
    /// The owner (human mode) is not subject to agent policy.
    Owner,
    /// Allowed by the built-in default agent policy.
    BuiltInDefault,
    /// Allowed by an agent-wide operation in the owner's policy file.
    AgentGrant,
    /// Allowed by a grant for this vault only.
    VaultGrant,
    /// Allowed by a time- or target-limited grant.
    ScopedGrant,
    /// Allowed by an owner approval for this exact operation.
    Approval,
    /// No grant covers the operation.
    NotGranted,
    /// The operation is granted, but not on this vault.
    VaultNotAllowed,
    /// The only matching grant has expired.
    GrantExpired,
    /// The only matching grant is limited to other deployment targets.
    TargetNotCovered,
    /// The operation is granted, but no sync rule names this exact copy.
    NoSyncRule,
    /// An explicit owner deny rule.
    DenyRule,
    /// The owner blocked the agent.
    Blocked,
    /// Too many of the agent's calls were refused in a short time.
    Paused,
    /// A role assigned to the vault does not include the operation.
    Role,
    /// Narrowed by the VAULTLY_AGENT_POLICY file.
    EnvironmentRestriction,
    /// Limited by an unsealed owner policy file.
    UnsealedPolicy,
    /// Every agent operation is disabled (invalid policy seal).
    AgentsDisabled,
}

impl DecisionBasis {
    pub fn as_str(&self) -> &'static str {
        match self {
            DecisionBasis::Owner => "owner",
            DecisionBasis::BuiltInDefault => "built_in_default",
            DecisionBasis::AgentGrant => "agent_grant",
            DecisionBasis::VaultGrant => "vault_grant",
            DecisionBasis::ScopedGrant => "scoped_grant",
            DecisionBasis::Approval => "approval",
            DecisionBasis::NotGranted => "not_granted",
            DecisionBasis::VaultNotAllowed => "vault_not_allowed",
            DecisionBasis::GrantExpired => "grant_expired",
            DecisionBasis::TargetNotCovered => "target_not_covered",
            DecisionBasis::NoSyncRule => "no_sync_rule",
            DecisionBasis::DenyRule => "deny_rule",
            DecisionBasis::Blocked => "blocked",
            DecisionBasis::Paused => "paused",
            DecisionBasis::Role => "role",
            DecisionBasis::EnvironmentRestriction => "environment_restriction",
            DecisionBasis::UnsealedPolicy => "unsealed_policy",
            DecisionBasis::AgentsDisabled => "agents_disabled",
        }
    }

    /// Whether the operation is refused only because nothing grants it. An
    /// owner approval can fill that gap; deny rules, roles, narrowing layers
    /// and a broken policy seal always win over approvals.
    fn is_missing_grant(&self) -> bool {
        matches!(
            self,
            DecisionBasis::NotGranted
                | DecisionBasis::VaultNotAllowed
                | DecisionBasis::GrantExpired
                | DecisionBasis::TargetNotCovered
                | DecisionBasis::NoSyncRule
        )
    }
}

/// The answer to "may this caller do this, and why?" for one operation.
/// Holds identifiers only, never a credential value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyDecision {
    pub allowed: bool,
    pub basis: DecisionBasis,
    /// One sentence for a person or an agent. For a denial this is the text
    /// of the `policy_denied` error.
    pub reason: String,
    /// End of the grant that allows the operation, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Command the owner can run to change a denial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_command: Option<String>,
    /// Whether an approval request can authorize this operation once.
    pub approval_can_help: bool,
    /// The denial is only about a missing grant (see
    /// [`DecisionBasis::is_missing_grant`]); every other rule permits it.
    #[serde(skip)]
    pub(crate) only_grant_missing: bool,
}

impl PolicyDecision {
    fn allow(basis: DecisionBasis, reason: String, expires_at: Option<String>) -> Self {
        PolicyDecision {
            allowed: true,
            basis,
            reason,
            expires_at,
            owner_command: None,
            approval_can_help: false,
            only_grant_missing: false,
        }
    }

    /// Allowed by an owner approval for this exact operation.
    pub(crate) fn approved(id: &str, expires_at: &str) -> Self {
        Self::allow(
            DecisionBasis::Approval,
            format!("The owner approved this operation (approval '{id}')."),
            Some(expires_at.to_string()),
        )
    }

    fn deny(
        basis: DecisionBasis,
        op: Operation,
        reason: String,
        owner_command: Option<String>,
    ) -> Self {
        let only_grant_missing = basis.is_missing_grant();
        PolicyDecision {
            allowed: false,
            basis,
            reason,
            expires_at: None,
            owner_command,
            approval_can_help: only_grant_missing && op.is_approvable(),
            only_grant_missing,
        }
    }

    /// Another rule forbids the operation too, so an approval cannot help.
    fn beyond_approval(mut self) -> Self {
        self.approval_can_help = false;
        self.only_grant_missing = false;
        self
    }
}

impl Default for AgentPolicy {
    fn default() -> Self {
        AgentPolicy {
            name: String::new(),
            allowed_vaults: AllowedVaults::All,
            allowed_operations: AllowedOperations::default(),
            vault_operations: BTreeMap::new(),
            roles: BTreeMap::new(),
            vault_roles: BTreeMap::new(),
            max_ops_per_minute: default_max_ops(),
            allowed_sync_keys: None,
            allowed_sync_destinations: None,
            sync_rules: Vec::new(),
            forbid_global_key: false,
            scoped_grants: Vec::new(),
            denied_operations: BTreeMap::new(),
            blocked: false,
            created_at: default_created_at(),
        }
    }
}

/// One permitted outbound copy: source (vault, key) to destination
/// (repository or Vercel project, destination name, environment, team).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncRule {
    pub vault: String,
    pub key: String,
    /// `owner/repo` for GitHub, project name or id for Vercel. Every other
    /// service is named: `gitlab:group/project`.
    pub destination: String,
    /// Destination secret / env var name. Omitted = same as `key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// GitHub or GitLab environment, or Vercel target (`production`, `preview`,
    /// `development`). Omitted = a GitHub repository-level secret only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Vercel team id. Omitted = no team.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
}

/// One outbound copy an agent asks for (see [`SyncRule`]).
#[derive(Debug, Clone, Copy)]
pub struct SyncRequest<'a> {
    pub vault: &'a str,
    pub key: &'a str,
    pub destination: &'a str,
    pub name: &'a str,
    pub environment: Option<&'a str>,
    pub team: Option<&'a str>,
}

impl SyncRule {
    fn matches(&self, req: &SyncRequest<'_>) -> bool {
        self.vault == req.vault
            && self.key == req.key
            && self.destination == req.destination
            && self.name.as_deref().unwrap_or(&self.key) == req.name
            && self.environment.as_deref() == req.environment
            && self.team.as_deref() == req.team
    }
}

/// Does `allowed` permit `op`?
fn ops_allowed(allowed: &AllowedOperations, op: Operation) -> bool {
    match allowed {
        AllowedOperations::All => true,
        AllowedOperations::List(ops) => ops.contains(&op),
    }
}

/// Human-readable listing of allowed operations (for error messages).
fn allowed_ops_str(allowed: &AllowedOperations) -> String {
    match allowed {
        AllowedOperations::All => "*".to_string(),
        AllowedOperations::List(ops) if ops.is_empty() => "(none)".to_string(),
        AllowedOperations::List(ops) => ops
            .iter()
            .map(|o| o.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// Vault scope of an agent entry: `"*"` (every vault) or an explicit list.
/// Only `"*"` and arrays are accepted; `null` is rejected so it can never be
/// read as "everything".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum AllowedVaults {
    #[default]
    All,
    List(Vec<String>),
}

/// Operation set: `"*"` (every operation, including `read_value`, `admin`,
/// `run` and every sync) or an explicit list. `null` is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowedOperations {
    All,
    List(Vec<Operation>),
}

impl Default for AllowedOperations {
    fn default() -> Self {
        AllowedOperations::List(DEFAULT_AGENT_OPS.to_vec())
    }
}

impl Serialize for AllowedVaults {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            AllowedVaults::All => s.serialize_str("*"),
            AllowedVaults::List(v) => v.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for AllowedVaults {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) if s == "*" => Ok(AllowedVaults::All),
            serde_json::Value::Array(items) => items
                .into_iter()
                .map(|v| match v {
                    serde_json::Value::String(s) => Ok(s),
                    other => Err(D::Error::custom(format!(
                        "allowed_vaults entries must be strings, found {other}"
                    ))),
                })
                .collect::<std::result::Result<Vec<_>, _>>()
                .map(AllowedVaults::List),
            other => Err(D::Error::custom(format!(
                "allowed_vaults must be \"*\" or an array of vault names, found {other}"
            ))),
        }
    }
}

impl Serialize for AllowedOperations {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            AllowedOperations::All => s.serialize_str("*"),
            AllowedOperations::List(v) => v.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for AllowedOperations {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        use serde::de::Error;
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::String(s) if s == "*" => Ok(AllowedOperations::All),
            serde_json::Value::Array(items) => items
                .into_iter()
                .map(|v| {
                    let name = v.as_str().ok_or_else(|| {
                        D::Error::custom(format!("operation names must be strings, found {v}"))
                    })?;
                    Operation::parse(name)
                        .ok_or_else(|| D::Error::custom(format!("unknown operation '{name}'")))
                })
                .collect::<std::result::Result<Vec<_>, _>>()
                .map(AllowedOperations::List),
            other => Err(D::Error::custom(format!(
                "operation lists must be \"*\" or an array of operation names, found {other}"
            ))),
        }
    }
}

/// Default rate limit. `VAULTLY_MAX_OPS_PER_MINUTE` may only *lower* it: the
/// variable comes from the caller's environment, which an agent controls
/// when it runs the CLI. Owners raise a limit with `max_ops_per_minute` in
/// the sealed policy file.
fn default_max_ops() -> u32 {
    parse_max_ops(std::env::var("VAULTLY_MAX_OPS_PER_MINUTE").ok().as_deref())
}

/// Parse a `VAULTLY_MAX_OPS_PER_MINUTE` value: a positive integer, capped at
/// the built-in default (the variable can only lower the limit); anything
/// else is the default. Pure, so it is testable without touching the env.
fn parse_max_ops(raw: Option<&str>) -> u32 {
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(DEFAULT_MAX_OPS_PER_MINUTE))
        .unwrap_or(DEFAULT_MAX_OPS_PER_MINUTE)
}

fn default_created_at() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Every operation, in stable display order. Used when a `*` grant has to be
/// narrowed into an explicit list (e.g. revoking one operation).
pub fn all_operations() -> &'static [Operation] {
    &Operation::ALL
}

/// A vault name the store maps to itself: `[A-Za-z0-9_-]+`, not `-`. Any
/// other spelling is an alias of a different file name and is refused before
/// policy, storage and audit see it.
pub fn is_canonical_vault_name(name: &str) -> bool {
    !name.is_empty()
        && name != "-"
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Load-time validation of one entry: vault names must be canonical, and
/// every `vault_roles` value must name a defined role.
fn validate_policy(policy: &AgentPolicy, label: &str) -> Result<()> {
    let bad = |what: &str, name: &str| {
        Err(VaultError::ConfigCorrupt(format!(
            "policy file '{label}': agent '{}' {what} '{name}' is not a canonical vault name ([A-Za-z0-9_-])",
            policy.name
        )))
    };
    if let AllowedVaults::List(vaults) = &policy.allowed_vaults {
        for v in vaults {
            if !is_canonical_vault_name(v) {
                return bad("allowed_vaults entry", v);
            }
        }
    }
    for v in policy.vault_operations.keys() {
        if !is_canonical_vault_name(v) {
            return bad("vault_operations key", v);
        }
    }
    for (v, role) in &policy.vault_roles {
        if !is_canonical_vault_name(v) {
            return bad("vault_roles key", v);
        }
        if !policy.roles.contains_key(role) {
            return Err(VaultError::ConfigCorrupt(format!(
                "policy file '{label}': agent '{}' assigns undefined role '{role}' to vault '{v}'",
                policy.name
            )));
        }
    }
    for rule in &policy.sync_rules {
        if !is_canonical_vault_name(&rule.vault) {
            return bad("sync_rules vault", &rule.vault);
        }
    }
    for grant in &policy.scoped_grants {
        if !is_canonical_vault_name(&grant.vault) {
            return bad("scoped_grants vault", &grant.vault);
        }
        if let Some(at) = &grant.expires_at {
            if chrono::DateTime::parse_from_rfc3339(at).is_err() {
                return Err(VaultError::ConfigCorrupt(format!(
                    "policy file '{label}': agent '{}' has a scoped grant whose expires_at '{at}' is not an RFC 3339 timestamp",
                    policy.name
                )));
            }
        }
    }
    for vault in policy.denied_operations.keys() {
        if vault != "*" && !is_canonical_vault_name(vault) {
            return bad("denied_operations key", vault);
        }
    }
    Ok(())
}

/// Parse a policy document (array or object form) into validated entries.
pub fn parse_policy_bytes(raw: &[u8], label: &str) -> Result<Vec<AgentPolicy>> {
    parse_policy_bytes_report(raw, label).map(|(agents, _)| agents)
}

/// [`parse_policy_bytes`] that also names the entries other than `*` that
/// omit `allowed_vaults`. Such an entry is parsed with the serde default
/// (every vault); callers that install a file as grants must narrow it with
/// [`apply_missing_allowed_vaults`] instead.
pub fn parse_policy_bytes_report(
    raw: &[u8],
    label: &str,
) -> Result<(Vec<AgentPolicy>, Vec<String>)> {
    let value: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| VaultError::ConfigCorrupt(format!("policy file '{label}': {e}")))?;
    let lacks_vaults = |name: &str, obj: &serde_json::Map<String, serde_json::Value>| {
        name != "*" && !obj.contains_key("allowed_vaults")
    };
    let mut missing = Vec::new();
    let agents: Vec<AgentPolicy> = match value {
        serde_json::Value::Array(ref entries) => {
            for entry in entries {
                if let (Some(obj), Some(name)) = (
                    entry.as_object(),
                    entry.get("name").and_then(|n| n.as_str()),
                ) {
                    if lacks_vaults(name, obj) {
                        missing.push(name.to_string());
                    }
                }
            }
            serde_json::from_value(value)
                .map_err(|e| VaultError::ConfigCorrupt(format!("policy file '{label}': {e}")))?
        }
        serde_json::Value::Object(map) => {
            let mut agents = Vec::new();
            for (name, body) in map {
                if let serde_json::Value::Object(mut obj) = body {
                    if lacks_vaults(&name, &obj) {
                        missing.push(name.clone());
                    }
                    // The agent name is the map key; make it authoritative.
                    obj.insert("name".to_string(), serde_json::Value::String(name.clone()));
                    let policy: AgentPolicy =
                        serde_json::from_value(serde_json::Value::Object(obj)).map_err(|e| {
                            VaultError::ConfigCorrupt(format!(
                                "policy file '{label}': agent '{name}': {e}"
                            ))
                        })?;
                    agents.push(policy);
                } else {
                    return Err(VaultError::ConfigCorrupt(format!(
                        "policy file '{label}': policy for '{name}' must be an object"
                    )));
                }
            }
            agents
        }
        _ => {
            return Err(VaultError::ConfigCorrupt(format!(
                "policy file '{label}' must be a JSON array or object"
            )))
        }
    };
    for policy in &agents {
        validate_policy(policy, label)?;
    }
    Ok((agents, missing))
}

/// Named entries must state `allowed_vaults`. In a file installed as grants
/// (the owner's sealed file), an entry that omits it gets no vaults (its
/// per-vault `vault_operations` grants still apply) instead of the serde
/// default of every vault. Returns one warning per narrowed entry.
pub fn apply_missing_allowed_vaults(agents: &mut [AgentPolicy], missing: &[String]) -> Vec<String> {
    let mut warnings = Vec::new();
    for policy in agents.iter_mut() {
        if missing.contains(&policy.name) {
            policy.allowed_vaults = AllowedVaults::List(Vec::new());
            warnings.push(missing_allowed_vaults_warning(&policy.name));
        }
    }
    warnings
}

/// Warning for a named policy entry without `allowed_vaults`.
pub fn missing_allowed_vaults_warning(agent: &str) -> String {
    format!(
        "agent-policy entry '{agent}' does not state allowed_vaults, so it gets no vaults (only its per-vault grants apply). Add \"allowed_vaults\": [\"<vault>\", ...] (or \"*\") and run: VAULTLY_HUMAN_MODE=1 vaultly policy seal"
    )
}

/// Refuse group/other-writable policy files and symlinks. This only defends
/// against *other* local users; a process running as the owner is stopped by
/// the file's MAC seal, not by its mode.
pub fn check_policy_file_safety(path: &Path) -> Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(VaultError::Policy(format!(
            "refusing to use policy file '{}': it is a symbolic link",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(VaultError::Policy(format!(
                "refusing to use group/other-writable policy file '{}' (mode {:o}); fix with `chmod 600`",
                path.display(),
                mode & 0o777
            )));
        }
    }
    Ok(())
}

/// Load `agent-policy.json` as an object keyed by agent name. Both the object
/// and array file forms are accepted; arrays are normalized to objects so the
/// owner can grant/revoke without rewriting the file by hand. A missing file
/// yields an empty object. The content is validated like a policy load, so a
/// grant can never be written on top of a file that would not load.
pub fn load_policy_object(
    path: &std::path::Path,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(serde_json::Map::new());
    }
    check_policy_file_safety(path)?;
    let raw = std::fs::read(path)?;
    parse_policy_bytes(&raw, &path.display().to_string())?;
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| VaultError::ConfigCorrupt(format!("policy file '{}': {e}", path.display())))?;
    let mut out = serde_json::Map::new();
    match value {
        serde_json::Value::Object(map) => {
            for (name, body) in map {
                out.insert(name, body);
            }
        }
        serde_json::Value::Array(entries) => {
            for entry in entries {
                let name = entry
                    .get("name")
                    .and_then(|n| n.as_str())
                    .ok_or_else(|| {
                        VaultError::ConfigCorrupt(
                            "policy array entries must carry a name".to_string(),
                        )
                    })?
                    .to_string();
                out.insert(name, entry);
            }
        }
        _ => {
            return Err(VaultError::ConfigCorrupt(format!(
                "policy file '{}' must be a JSON array or object",
                path.display()
            )))
        }
    }
    Ok(out)
}

/// Serialize a policy object exactly as [`save_policy_object`] writes it.
pub fn policy_object_bytes(agents: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>> {
    let mut json = serde_json::to_string_pretty(agents)?;
    json.push('\n');
    Ok(json.into_bytes())
}

/// Atomically replace `path` with `bytes` (private 0600 mode). The temp file
/// is unique and created with `O_EXCL|O_NOFOLLOW`, so a planted file or
/// symlink cannot redirect the write; the directory is fsynced after the
/// rename so the replacement is durable.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let base = path.file_name().unwrap_or_default().to_string_lossy();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(
        ".{base}.tmp.{}.{nanos}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Atomically replace the owner-managed policy file with private (0600)
/// permissions. The file is written to a unique temporary sibling and renamed
/// so a crash can never leave a half-written grant set. The written file is
/// *unsealed*; owner tooling seals it afterwards
/// (`VaultEngine::save_owner_policy`).
pub fn save_policy_object(
    path: &std::path::Path,
    agents: &serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    write_private_atomic(path, &policy_object_bytes(agents)?)
}

/// Run `f` while holding an exclusive lock on `<policy>.lock`, so concurrent
/// owner commands cannot lose each other's grant or revoke.
pub fn with_policy_lock<T>(path: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let lock_path = path.with_extension("lock");
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: flock on a file descriptor we own for the whole call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let result = f();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        // SAFETY: unlocking the descriptor locked above.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    drop(file);
    result
}

// ─── Owner seal (MAC) ──────────────────────────────────────

/// Path of the MAC that seals a policy file (`agent-policy.json.mac`).
pub fn policy_mac_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".mac");
    PathBuf::from(s)
}

/// HMAC-SHA256 keyed by a purpose-specific subkey of the vault key. Only a
/// process that unlocked the vault can produce one; the subkey separates
/// policy seals from approval tokens and any other use of the vault key.
pub fn owner_mac(vault_key: &[u8], purpose: &str, data: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut sub = HmacSha256::new_from_slice(vault_key).expect("HMAC accepts any key length");
    sub.update(b"vaultly/owner-mac/v1/");
    sub.update(purpose.as_bytes());
    let subkey = sub.finalize().into_bytes();
    let mut mac = HmacSha256::new_from_slice(&subkey).expect("HMAC accepts any key length");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

/// Constant-time check of a hex MAC produced by [`owner_mac`].
pub fn verify_owner_mac(vault_key: &[u8], purpose: &str, data: &[u8], mac_hex: &str) -> bool {
    use hmac::{Hmac, KeyInit, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let Ok(expected) = hex::decode(mac_hex.trim()) else {
        return false;
    };
    let mut sub = HmacSha256::new_from_slice(vault_key).expect("HMAC accepts any key length");
    sub.update(b"vaultly/owner-mac/v1/");
    sub.update(purpose.as_bytes());
    let subkey = sub.finalize().into_bytes();
    let mut mac = HmacSha256::new_from_slice(&subkey).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(&expected).is_ok()
}

/// MAC purpose for `agent-policy.json`.
pub const POLICY_MAC_PURPOSE: &str = "agent-policy";

// ─── Grant / revoke editing ────────────────────────────────

/// The agent's entry, created from the `"*"` entry (or the built-in default)
/// when missing so an edit starts from what the agent can do today.
fn agent_entry_mut<'a>(
    agents: &'a mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
) -> &'a mut serde_json::Map<String, serde_json::Value> {
    let existed = agents.get(agent).is_some_and(|e| e.is_object());
    if !existed {
        let mut base = agents
            .get("*")
            .filter(|_| agent != "*")
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        base.insert("name".into(), serde_json::Value::String(agent.to_string()));
        // A pause or deny rule of `*` already covers this agent, and ends
        // when the owner removes it there.
        base.remove("blocked");
        base.remove("denied_operations");
        base.insert(
            "created_at".into(),
            serde_json::Value::String(default_created_at()),
        );
        agents.insert(agent.to_string(), serde_json::Value::Object(base));
    }
    let entry = agents
        .get_mut(agent)
        .and_then(|e| e.as_object_mut())
        .expect("entry is an object");
    // Named entries always state their vault scope. A new entry inherits the
    // `*` entry's scope (copied above) or the built-in default (every
    // vault); an existing entry that omitted it already loads as "no
    // vaults", and is written that way so the edit never widens it.
    if agent != "*" {
        entry.entry("allowed_vaults").or_insert_with(|| {
            if existed {
                serde_json::json!([])
            } else {
                serde_json::json!("*")
            }
        });
    }
    // Materialize the effective operation list so a later edit changes it
    // instead of silently replacing the implicit default.
    entry.entry("allowed_operations").or_insert_with(|| {
        serde_json::json!(DEFAULT_AGENT_OPS
            .iter()
            .map(|o| o.as_str())
            .collect::<Vec<_>>())
    });
    entry
}

fn ops_value_add(ops: &mut serde_json::Value, op: Operation) -> Result<bool> {
    if ops.as_str() == Some("*") {
        return Ok(false);
    }
    let list = ops.as_array_mut().ok_or_else(|| {
        VaultError::ConfigCorrupt("operation lists must be \"*\" or an array".into())
    })?;
    let name = op.as_str();
    if list.iter().any(|v| v.as_str() == Some(name)) {
        return Ok(false);
    }
    list.push(serde_json::Value::String(name.to_string()));
    Ok(true)
}

fn ops_value_remove(ops: &mut serde_json::Value, op: Operation) -> Result<bool> {
    let name = op.as_str();
    if ops.as_str() == Some("*") {
        *ops = serde_json::Value::Array(
            all_operations()
                .iter()
                .filter(|o| o.as_str() != name)
                .map(|o| serde_json::Value::String(o.as_str().to_string()))
                .collect(),
        );
        return Ok(true);
    }
    let list = ops.as_array_mut().ok_or_else(|| {
        VaultError::ConfigCorrupt("operation lists must be \"*\" or an array".into())
    })?;
    let before = list.len();
    list.retain(|v| v.as_str() != Some(name));
    Ok(list.len() != before)
}

/// Whether `agent` has an entry (other than `*`) that omits
/// `allowed_vaults` (and therefore loads with no vaults).
pub fn entry_lacks_allowed_vaults(
    agents: &serde_json::Map<String, serde_json::Value>,
    agent: &str,
) -> bool {
    agent != "*"
        && agents
            .get(agent)
            .and_then(|e| e.as_object())
            .is_some_and(|e| !e.contains_key("allowed_vaults"))
}

/// Add one operation to an agent's grants. With `vault`, the grant applies to
/// that vault only (`vault_operations`): the agent's other vaults do not gain
/// the operation and the vault does not gain the agent's other operations.
/// Without `vault`, the operation is added agent-wide (every vault in
/// `allowed_vaults`).
pub fn grant_operation(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    op: Operation,
    vault: Option<&str>,
) -> Result<()> {
    if let Some(vault) = vault {
        if !is_canonical_vault_name(vault) {
            return Err(VaultError::InvalidVaultName(vault.to_string()));
        }
    }
    let entry = agent_entry_mut(agents, agent);
    match vault {
        None => {
            let ops = entry
                .get_mut("allowed_operations")
                .expect("materialized above");
            ops_value_add(ops, op)?;
        }
        Some(vault) => {
            let scoped = entry
                .entry("vault_operations")
                .or_insert_with(|| serde_json::json!({}));
            let scoped = scoped.as_object_mut().ok_or_else(|| {
                VaultError::ConfigCorrupt("vault_operations must be an object".into())
            })?;
            let ops = scoped
                .entry(vault.to_string())
                .or_insert_with(|| serde_json::json!([]));
            ops_value_add(ops, op)?;
        }
    }
    Ok(())
}

/// Add an exact outbound-sync rule to an agent (see [`SyncRule`]).
pub fn add_sync_rule(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    rule: SyncRule,
) -> Result<()> {
    if !is_canonical_vault_name(&rule.vault) {
        return Err(VaultError::InvalidVaultName(rule.vault));
    }
    let entry = agent_entry_mut(agents, agent);
    let rules = entry
        .entry("sync_rules")
        .or_insert_with(|| serde_json::json!([]));
    let list = rules
        .as_array_mut()
        .ok_or_else(|| VaultError::ConfigCorrupt("sync_rules must be an array".into()))?;
    let value = serde_json::to_value(&rule)?;
    if !list.contains(&value) {
        list.push(value);
    }
    Ok(())
}

/// Add a target- or time-limited grant (see [`ScopedGrant`]). A grant for the
/// same operation, vault and targets replaces the earlier one, so repeating
/// the command extends or shortens the window instead of piling up entries.
pub fn add_scoped_grant(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    grant: ScopedGrant,
) -> Result<()> {
    if !is_canonical_vault_name(&grant.vault) {
        return Err(VaultError::InvalidVaultName(grant.vault));
    }
    let entry = agent_entry_mut(agents, agent);
    let grants = entry
        .entry("scoped_grants")
        .or_insert_with(|| serde_json::json!([]));
    let list = grants
        .as_array_mut()
        .ok_or_else(|| VaultError::ConfigCorrupt("scoped_grants must be an array".into()))?;
    list.retain(|existing| {
        serde_json::from_value::<ScopedGrant>(existing.clone()).map_or(true, |g| {
            !(g.operation == grant.operation
                && g.vault == grant.vault
                && g.targets == grant.targets)
        })
    });
    list.push(serde_json::to_value(&grant)?);
    Ok(())
}

/// Drop scoped grants that expired more than `keep` ago. Recently expired
/// ones stay, so a denial can say when access ended.
pub fn prune_expired_grants(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    now: chrono::DateTime<chrono::Utc>,
    keep: chrono::Duration,
) {
    for entry in agents.values_mut().filter_map(|e| e.as_object_mut()) {
        let Some(list) = entry
            .get_mut("scoped_grants")
            .and_then(|v| v.as_array_mut())
        else {
            continue;
        };
        list.retain(|g| {
            g.get("expires_at")
                .and_then(|v| v.as_str())
                .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
                .is_none_or(|at| at + keep > now)
        });
        if list.is_empty() {
            entry.remove("scoped_grants");
        }
    }
}

/// Add an explicit deny rule: `op` on `vault`, or on every vault (`None`).
/// A new entry starts from what the agent can do today, so the edit only
/// ever removes access. Returns whether the rule is new.
pub fn deny_operation(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    op: Operation,
    vault: Option<&str>,
) -> Result<bool> {
    if let Some(vault) = vault {
        if !is_canonical_vault_name(vault) {
            return Err(VaultError::InvalidVaultName(vault.to_string()));
        }
    }
    let entry = agent_entry_mut(agents, agent);
    let rules = entry
        .entry("denied_operations")
        .or_insert_with(|| serde_json::json!({}))
        .as_object_mut()
        .ok_or_else(|| VaultError::ConfigCorrupt("denied_operations must be an object".into()))?;
    let ops = rules
        .entry(vault.unwrap_or("*").to_string())
        .or_insert_with(|| serde_json::json!([]));
    ops_value_add(ops, op)
}

/// Pause or resume an agent without touching its grants. Returns whether
/// anything changed.
pub fn set_blocked(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    blocked: bool,
) -> Result<bool> {
    let is = |agents: &serde_json::Map<String, serde_json::Value>| {
        agents
            .get(agent)
            .and_then(|entry| entry.get("blocked"))
            .is_some_and(|value| value.as_bool() == Some(true))
    };
    if is(agents) == blocked {
        return Ok(false);
    }
    let entry = agent_entry_mut(agents, agent);
    if blocked {
        entry.insert("blocked".into(), serde_json::json!(true));
    } else {
        entry.remove("blocked");
    }
    Ok(true)
}

/// A starting set of permissions for a new agent identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub description: &'static str,
    pub operations: &'static [Operation],
}

/// Ready-made profiles. Outbound copies are in none of them: each copy needs
/// its own rule.
pub const PROFILES: &[Profile] = &[
    Profile {
        name: "read-only",
        description: "See names, expiry dates and cloud resources; change nothing",
        operations: &[Operation::List, Operation::ReadKeys, Operation::CfApi],
    },
    Profile {
        name: "developer",
        description: "Also store, rotate and delete credentials",
        operations: DEFAULT_AGENT_OPS,
    },
    Profile {
        name: "deployer",
        description: "Read-only, plus deploy registered targets",
        operations: &[
            Operation::List,
            Operation::ReadKeys,
            Operation::CfApi,
            Operation::Deploy,
        ],
    },
    Profile {
        name: "ci",
        description: "Deployer, plus the approved maintenance scripts",
        operations: &[
            Operation::List,
            Operation::ReadKeys,
            Operation::CfApi,
            Operation::Deploy,
            Operation::Run,
        ],
    },
];

pub fn profile(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|profile| profile.name == name)
}

/// Create an entry for `agent` with the operations of `profile` on `vaults`
/// (`None` = every vault). Never merges with an existing entry.
pub fn add_agent(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    profile: &Profile,
    vaults: Option<&[String]>,
) -> Result<()> {
    if agents.contains_key(agent) {
        return Err(VaultError::InvalidRequest(format!(
            "'{agent}' already has permissions; change them with `vaultly policy grant` and `vaultly policy revoke`"
        )));
    }
    if let Some(invalid) = vaults
        .into_iter()
        .flatten()
        .find(|vault| !is_canonical_vault_name(vault))
    {
        return Err(VaultError::InvalidVaultName(invalid.clone()));
    }
    let entry = agent_entry_mut(agents, agent);
    // Only what the profile states, nothing copied from `*`.
    entry.retain(|field, _| field == "name" || field == "created_at");
    entry.insert(
        "allowed_vaults".into(),
        vaults.map_or_else(
            || serde_json::json!("*"),
            |vaults| serde_json::json!(vaults),
        ),
    );
    entry.insert(
        "allowed_operations".into(),
        serde_json::json!(profile.operations),
    );
    Ok(())
}

/// Remove an explicit deny rule. Returns whether it existed.
pub fn remove_deny_rule(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    op: Operation,
    vault: Option<&str>,
) -> Result<bool> {
    let Some(rules) = agents
        .get_mut(agent)
        .and_then(|e| e.get_mut("denied_operations"))
        .and_then(|v| v.as_object_mut())
    else {
        return Ok(false);
    };
    let scope = vault.unwrap_or("*");
    let Some(ops) = rules.get_mut(scope) else {
        return Ok(false);
    };
    let changed = ops_value_remove(ops, op)?;
    rules.retain(|_, ops| ops.as_array().is_none_or(|a| !a.is_empty()));
    Ok(changed)
}

/// Remove one operation from an agent: agent-wide and from every per-vault
/// grant. The agent's effective operations (its entry, else the `"*"` entry,
/// else the built-in default) are written out first, so revoking an
/// inherited default operation takes effect. Returns whether anything
/// changed; when nothing did, the policy object is left untouched.
pub fn revoke_operation(
    agents: &mut serde_json::Map<String, serde_json::Value>,
    agent: &str,
    op: Operation,
) -> Result<bool> {
    let before = agents.clone();
    let entry = agent_entry_mut(agents, agent);
    let mut changed = false;
    if let Some(ops) = entry.get_mut("allowed_operations") {
        changed |= ops_value_remove(ops, op)?;
    }
    if let Some(scoped) = entry
        .get_mut("vault_operations")
        .and_then(|v| v.as_object_mut())
    {
        for ops in scoped.values_mut() {
            changed |= ops_value_remove(ops, op)?;
        }
        scoped.retain(|_, ops| ops.as_array().is_none_or(|a| !a.is_empty()));
    }
    if let Some(grants) = entry
        .get_mut("scoped_grants")
        .and_then(|v| v.as_array_mut())
    {
        let count = grants.len();
        grants.retain(|g| g.get("operation").and_then(|v| v.as_str()) != Some(op.as_str()));
        changed |= grants.len() != count;
        if grants.is_empty() {
            entry.remove("scoped_grants");
        }
    }
    if !changed {
        *agents = before;
    }
    Ok(changed)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Layer {
    /// `VAULTLY_AGENT_POLICY`: narrow-only.
    Env,
    /// An owner policy file whose seal is missing or not yet verified.
    UnverifiedOwner,
}

pub struct PolicyEngine {
    policies: HashMap<String, AgentPolicy>,
    /// Names in `policies` that came from the verified owner file, so a
    /// reload can replace exactly those entries.
    owner_names: Vec<String>,
    /// Policies that may only remove permissions. An operation must pass the
    /// base policy and every layer's matching entry (by agent name, else
    /// `*`); agents with no matching entry in a layer are unaffected by it.
    restrictions: Vec<(Layer, HashMap<String, AgentPolicy>)>,
    /// When set, every agent operation is denied with this reason (an owner
    /// policy file that is malformed or fails its seal check).
    agents_denied: Option<String>,
    /// Agents that are paused after repeated refusals (see [`crate::pause`]),
    /// or why that could not be read.
    pauses: std::result::Result<Vec<Pause>, String>,
    rate_limits: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// When set, the rate-limit window is persisted here (flock-protected)
    /// so short-lived processes (the agent-mode CLI) share one budget.
    rate_state_dir: Option<PathBuf>,
    /// Fixed time for tests; `None` uses the system clock.
    clock: Option<chrono::DateTime<chrono::Utc>>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        let mut policies = HashMap::new();
        policies.insert("*".to_string(), Self::default_entry("*"));
        Self {
            policies,
            owner_names: Vec::new(),
            restrictions: Vec::new(),
            agents_denied: None,
            pauses: Ok(Vec::new()),
            rate_limits: Mutex::new(HashMap::new()),
            rate_state_dir: None,
            clock: None,
        }
    }

    /// Evaluate time-limited grants at a fixed time instead of the system
    /// clock (tests and reproducible benchmarks).
    pub fn set_clock(&mut self, now: Option<chrono::DateTime<chrono::Utc>>) {
        self.clock = now;
    }

    pub(crate) fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.clock.unwrap_or_else(chrono::Utc::now)
    }

    fn default_entry(name: &str) -> AgentPolicy {
        AgentPolicy {
            name: name.to_string(),
            ..AgentPolicy::default()
        }
    }

    pub(crate) fn set_pauses(&mut self, pauses: std::result::Result<Vec<Pause>, String>) {
        self.pauses = pauses;
    }

    /// Whether a refusal says something about what this agent tried. It does
    /// not while every one of its calls is refused.
    pub(crate) fn counts_refusals(&self, ctx: &CallerContext) -> bool {
        self.agents_denied.is_none()
            && !self
                .deny_rule(Self::agent_name(ctx), Operation::List, "*")
                .is_some_and(|d| matches!(d.basis, DecisionBasis::Blocked | DecisionBasis::Paused))
    }

    /// Persist the rate-limit window under `dir` (shared across processes).
    pub fn set_rate_limit_state_dir(&mut self, dir: PathBuf) {
        self.rate_state_dir = Some(dir);
    }

    /// Register a specific agent policy
    pub fn register_agent(&mut self, name: &str, overrides: Option<AgentPolicy>) {
        let mut policy = overrides.unwrap_or_else(|| Self::default_entry(name));
        policy.name = name.to_string();
        self.policies.insert(name.to_string(), policy);
    }

    /// Load agent policies from a JSON policy file. Accepts either a JSON
    /// array of `AgentPolicy` objects or an object mapping agent-name ->
    /// `AgentPolicy`. Entries replace any entry for the same agent. Only for
    /// trusted input (tests, already-verified files); use
    /// [`load_restrictions`](Self::load_restrictions) for anything else.
    /// Returns the number of agents registered.
    pub fn load(&mut self, path: &str) -> Result<usize> {
        for policy in Self::parse_file(path)? {
            let name = policy.name.clone();
            self.register_agent(&name, Some(policy));
        }
        Ok(self.policies.len())
    }

    /// Load a policy file that can only narrow the policies already loaded:
    /// each entry is intersected with the base policy for that agent and
    /// never grants anything the base policy does not. Returns the number
    /// of restriction entries.
    pub fn load_restrictions(&mut self, path: &str) -> Result<usize> {
        let parsed = Self::parse_file(path)?;
        let layer = match self.restrictions.iter_mut().find(|(l, _)| *l == Layer::Env) {
            Some((_, layer)) => layer,
            None => {
                self.restrictions.push((Layer::Env, HashMap::new()));
                &mut self.restrictions.last_mut().expect("just pushed").1
            }
        };
        for policy in parsed {
            // Two entries for one agent must both apply; keep the narrower
            // by refusing duplicates outright.
            if layer.contains_key(&policy.name) {
                return Err(VaultError::ConfigCorrupt(format!(
                    "policy file '{path}': duplicate entry for agent '{}'",
                    policy.name
                )));
            }
            layer.insert(policy.name.clone(), policy);
        }
        Ok(layer.len())
    }

    fn parse_file(path: &str) -> Result<Vec<AgentPolicy>> {
        let raw = std::fs::read(path)?;
        parse_policy_bytes(&raw, path)
    }

    fn remove_owner_entries(&mut self) {
        for name in std::mem::take(&mut self.owner_names) {
            self.policies.remove(&name);
        }
        self.policies
            .entry("*".to_string())
            .or_insert_with(|| Self::default_entry("*"));
        self.restrictions
            .retain(|(layer, _)| *layer != Layer::UnverifiedOwner);
        self.agents_denied = None;
    }

    /// Install the owner's verified (sealed) policy file: its entries replace
    /// any previous owner entries and act as grants.
    pub fn set_owner_policies(&mut self, agents: Vec<AgentPolicy>) {
        self.remove_owner_entries();
        for policy in agents {
            self.owner_names.push(policy.name.clone());
            self.policies.insert(policy.name.clone(), policy);
        }
    }

    /// Install an owner policy file whose seal is missing or not yet
    /// verified: it can only narrow the built-in default, never widen it.
    pub fn set_owner_restrictions(&mut self, agents: Vec<AgentPolicy>) {
        self.remove_owner_entries();
        let layer = agents.into_iter().map(|p| (p.name.clone(), p)).collect();
        self.restrictions.push((Layer::UnverifiedOwner, layer));
    }

    /// Deny every agent operation (owner policy malformed or tampered).
    pub fn deny_all_agents(&mut self, reason: String) {
        self.remove_owner_entries();
        self.agents_denied = Some(reason);
    }

    /// Forget any owner policy file (it was deleted).
    pub fn clear_owner_policies(&mut self) {
        self.remove_owner_entries();
    }

    /// Replace the programmatic agent policy set (tests and embedders): every
    /// previously registered entry is dropped and `*` is reset to the
    /// built-in default unless `agents` defines it.
    pub fn set_agents<I: IntoIterator<Item = AgentPolicy>>(&mut self, agents: I) {
        self.policies.clear();
        self.owner_names.clear();
        self.policies
            .insert("*".to_string(), Self::default_entry("*"));
        for policy in agents {
            let name = policy.name.clone();
            self.policies.insert(name, policy);
        }
    }

    /// Check an outbound sync against the agent's sync rules. Humans pass;
    /// agents need a rule matching the full (vault, key, destination, name,
    /// environment, team) tuple, plus any legacy key/destination lists.
    pub fn sync_allowed(&self, ctx: &CallerContext, req: &SyncRequest<'_>) -> Result<()> {
        match self.sync_denial(ctx, Operation::SecretSync, req) {
            None => Ok(()),
            Some(decision) => Err(VaultError::Policy(decision.reason)),
        }
    }

    /// Complete the decision for an outbound copy: besides the operation
    /// itself, an agent needs a sync rule for this exact key and
    /// destination. A narrowing list or layer that excludes the copy, or
    /// `forbid_global_key`, puts it beyond an approval.
    pub fn decide_sync(
        &self,
        ctx: &CallerContext,
        op: Operation,
        req: &SyncRequest<'_>,
        operation: PolicyDecision,
    ) -> PolicyDecision {
        // An agent the owner keeps off the global API key cannot copy it
        // into CI either.
        if req.key == "CLOUDFLARE_API_KEY" && self.forbids_global_key(ctx) {
            return PolicyDecision::deny(
                DecisionBasis::DenyRule,
                op,
                format!(
                    "🚫 Permission denied: the owner policy forbids agent '{}' the Cloudflare global API key (forbid_global_key); it cannot be synced out of vault '{}'. Sync a scoped CLOUDFLARE_API_TOKEN instead.",
                    Self::agent_name(ctx),
                    req.vault
                ),
                None,
            );
        }
        match self.sync_denial(ctx, op, req) {
            None => operation,
            Some(denial) if operation.allowed => denial,
            Some(denial) if !denial.only_grant_missing => operation.beyond_approval(),
            Some(_) => operation,
        }
    }

    fn sync_denial(
        &self,
        ctx: &CallerContext,
        op: Operation,
        req: &SyncRequest<'_>,
    ) -> Option<PolicyDecision> {
        if ctx.caller == Caller::Human {
            return None;
        }
        let name = ctx.agent_name.as_deref().unwrap_or("unknown");
        if let Some(reason) = &self.agents_denied {
            return Some(PolicyDecision::deny(
                DecisionBasis::AgentsDisabled,
                op,
                reason.clone(),
                None,
            ));
        }
        let policy = self.base_policy(name);
        let command = format!(
            "VAULTLY_HUMAN_MODE=1 vaultly policy grant {name} --op {} --vault {} --sync-key {} --sync-dest {}{}{}",
            op.as_str(),
            req.vault,
            req.key,
            req.destination,
            if req.name != req.key { format!(" --sync-name {}", req.name) } else { String::new() },
            req.environment.map(|e| format!(" --sync-env {e}")).unwrap_or_default(),
        );
        let denied = || {
            PolicyDecision::deny(
                DecisionBasis::NoSyncRule,
                op,
                format!(
                    "🚫 Permission denied: agent '{name}' has no sync rule for vault '{}' key '{}' -> '{}' (name '{}', environment '{}'{}). The owner can add one with: {command}",
                    req.vault,
                    req.key,
                    req.destination,
                    req.name,
                    req.environment.unwrap_or("-"),
                    req.team.map(|t| format!(", team '{t}'")).unwrap_or_default(),
                ),
                Some(command.clone()),
            )
        };
        let narrowed = !Self::sync_lists_allow(policy, req)
            || self.restrictions.iter().any(|(_, layer)| {
                layer
                    .get(name)
                    .or_else(|| layer.get("*"))
                    .is_some_and(|restriction| {
                        !Self::sync_lists_allow(restriction, req)
                            || (!restriction.sync_rules.is_empty()
                                && !restriction.sync_rules.iter().any(|r| r.matches(req)))
                    })
            });
        if narrowed {
            return Some(denied().beyond_approval());
        }
        (!policy.sync_rules.iter().any(|r| r.matches(req))).then(denied)
    }

    /// Legacy narrowing lists (`allowed_sync_keys`, `allowed_sync_destinations`).
    fn sync_lists_allow(policy: &AgentPolicy, req: &SyncRequest<'_>) -> bool {
        let key_ok = policy
            .allowed_sync_keys
            .as_ref()
            .map(|list| list.iter().any(|k| k == req.key))
            .unwrap_or(true);
        let dest_ok = policy
            .allowed_sync_destinations
            .as_ref()
            .map(|list| list.iter().any(|d| d == req.destination))
            .unwrap_or(true);
        key_ok && dest_ok
    }

    /// Snapshot of the registered agent policies (agent-safe: names, op
    /// allowlists, vault/role scopes — never secret values).
    pub fn policy_summaries(&self) -> Vec<AgentPolicy> {
        let mut out: Vec<AgentPolicy> = self.policies.values().cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// The entry that decides for this caller: its own, else `*`.
    pub fn entry_for(&self, ctx: &CallerContext) -> &AgentPolicy {
        self.base_policy(Self::agent_name(ctx))
    }

    /// Why agent operations are currently denied wholesale, if they are.
    pub fn agents_denied_reason(&self) -> Option<&str> {
        self.agents_denied.as_deref()
    }

    fn base_policy(&self, agent_name: &str) -> &AgentPolicy {
        self.policies
            .get(agent_name)
            .or_else(|| self.policies.get("*"))
            .expect("the * entry always exists")
    }

    fn agent_name(ctx: &CallerContext) -> &str {
        ctx.agent_name.as_deref().unwrap_or("unknown")
    }

    /// Check if an operation is allowed and charge it to the caller's rate
    /// limit. Err if denied or throttled.
    pub fn check(&self, ctx: &CallerContext, op: Operation, vault_name: &str) -> Result<()> {
        self.authorize(ctx, op, vault_name)?;
        self.charge(ctx)
    }

    /// Side-effect-free permission check: never consumes rate-limit budget.
    /// Use it to filter lists or report capabilities.
    pub fn authorize(&self, ctx: &CallerContext, op: Operation, vault_name: &str) -> Result<()> {
        let decision = self.decide(ctx, op, vault_name, None);
        if decision.allowed {
            Ok(())
        } else {
            Err(VaultError::Policy(decision.reason))
        }
    }

    /// Evaluate one operation and explain the result. `target` is the
    /// deployment target the operation is about, when there is one: only
    /// then can a target-limited grant match. Order: owner, disabled agents,
    /// deny rules, base grants, roles, then every narrowing layer.
    pub fn decide(
        &self,
        ctx: &CallerContext,
        op: Operation,
        vault_name: &str,
        target: Option<&str>,
    ) -> PolicyDecision {
        // The owner can do everything (they have the password). Only an
        // explicit owner context gets here: there is no implicit default.
        if ctx.caller == Caller::Human {
            return PolicyDecision::allow(
                DecisionBasis::Owner,
                "The vault owner is not subject to agent policy.".into(),
                None,
            );
        }
        if let Some(reason) = &self.agents_denied {
            return PolicyDecision::deny(DecisionBasis::AgentsDisabled, op, reason.clone(), None);
        }
        let agent_name = Self::agent_name(ctx);
        let now = self.now();
        if let Some(denial) = self.deny_rule(agent_name, op, vault_name) {
            return denial;
        }
        let base = self.base_policy(agent_name);
        let mut decision = Self::check_policy(base, agent_name, op, vault_name, target, now, None);
        if decision.basis == DecisionBasis::AgentGrant && !self.owner_names.contains(&base.name) {
            decision.basis = DecisionBasis::BuiltInDefault;
        }
        for (layer, entries) in &self.restrictions {
            if let Some(restriction) = entries.get(agent_name).or_else(|| entries.get("*")) {
                let narrowed = Self::check_policy(
                    restriction,
                    agent_name,
                    op,
                    vault_name,
                    target,
                    now,
                    Some(layer),
                );
                if !narrowed.allowed {
                    return if decision.allowed {
                        narrowed
                    } else {
                        decision.beyond_approval()
                    };
                }
            }
        }
        if !decision.allowed {
            return decision;
        }
        decision.reason = format!(
            "Agent '{agent_name}' may perform '{}' on vault '{vault_name}'{} ({}).",
            op.as_str(),
            target
                .map(|t| format!(" for target '{t}'"))
                .unwrap_or_default(),
            match decision.basis {
                DecisionBasis::BuiltInDefault => "built-in default".to_string(),
                DecisionBasis::VaultGrant => "granted on this vault".to_string(),
                DecisionBasis::ScopedGrant => match &decision.expires_at {
                    Some(at) => format!("limited grant, until {at}"),
                    None => "limited grant".to_string(),
                },
                _ => "granted agent-wide".to_string(),
            }
        );
        decision
    }

    /// An explicit owner deny rule for this agent, the `*` entry, or any
    /// narrowing layer. Deny rules are checked first and always win.
    fn deny_rule(&self, agent_name: &str, op: Operation, vault: &str) -> Option<PolicyDecision> {
        let denies = |policy: &AgentPolicy| {
            [vault, "*"].iter().any(|scope| {
                policy
                    .denied_operations
                    .get(*scope)
                    .is_some_and(|ops| ops_allowed(ops, op))
            })
        };
        let owner_entries = || {
            [agent_name, "*"]
                .into_iter()
                .filter_map(|name| self.policies.get(name))
        };
        if let Some(policy) = owner_entries().find(|p| p.blocked) {
            return Some(PolicyDecision::deny(
                DecisionBasis::Blocked,
                op,
                format!(
                    "🚫 Permission denied: the owner blocked {}. No operation is possible until the owner unblocks it.",
                    if policy.name == "*" {
                        "every agent".to_string()
                    } else {
                        format!("agent '{agent_name}'")
                    }
                ),
                Some(format!(
                    "VAULTLY_HUMAN_MODE=1 vaultly agent unblock '{}'",
                    policy.name
                )),
            ));
        }
        let paused = match &self.pauses {
            Ok(pauses) => pauses
                .iter()
                .find(|p| p.agent == agent_name && p.until > self.now())
                .map(|p| {
                    format!(
                        "agent '{agent_name}' is paused until {}: {} of its calls were refused within {} minutes. Stop, and tell the owner, who can end the pause.",
                        p.until.format("%H:%M UTC"),
                        crate::pause::REFUSALS,
                        crate::pause::WINDOW_MINUTES
                    )
                }),
            Err(e) => Some(format!("the record of refused calls cannot be read ({e})")),
        };
        if let Some(reason) = paused {
            return Some(PolicyDecision::deny(
                DecisionBasis::Paused,
                op,
                format!("🚫 Permission denied: {reason}"),
                Some(format!(
                    "VAULTLY_HUMAN_MODE=1 vaultly agent unblock '{agent_name}'"
                )),
            ));
        }
        if let Some(policy) = owner_entries().find(|p| denies(p)) {
            let scoped = policy
                .denied_operations
                .get(vault)
                .is_some_and(|ops| ops_allowed(ops, op));
            return Some(PolicyDecision::deny(
                DecisionBasis::DenyRule,
                op,
                format!(
                    "🚫 Permission denied: an owner deny rule (entry '{}') forbids agent '{agent_name}' to perform '{}' on vault '{vault}'. Grants and approvals do not override it.",
                    policy.name,
                    op.as_str(),
                ),
                Some(format!(
                    "VAULTLY_HUMAN_MODE=1 vaultly policy deny '{}' --op {}{} --remove",
                    policy.name,
                    op.as_str(),
                    if scoped { format!(" --vault {vault}") } else { String::new() }
                )),
            ));
        }
        for (_, entries) in &self.restrictions {
            let mut layer = [agent_name, "*"]
                .into_iter()
                .filter_map(|name| entries.get(name));
            if layer.any(|policy| policy.blocked || denies(policy)) {
                return Some(PolicyDecision::deny(
                    DecisionBasis::DenyRule,
                    op,
                    format!(
                        "🚫 Permission denied: a deny rule in a narrowing policy layer forbids agent '{agent_name}' to perform '{}' on vault '{vault}'.",
                        op.as_str()
                    ),
                    None,
                ));
            }
        }
        None
    }

    /// May this agent list vaults at all? (`list` granted agent-wide or on
    /// at least one vault, in the base policy and every restriction.)
    pub fn authorize_listing(&self, ctx: &CallerContext) -> Result<()> {
        if ctx.caller == Caller::Human {
            return Ok(());
        }
        if let Some(reason) = &self.agents_denied {
            return Err(VaultError::Policy(reason.clone()));
        }
        let agent_name = Self::agent_name(ctx);
        if let Some(denial) = self.deny_rule(agent_name, Operation::List, "*") {
            return Err(VaultError::Policy(denial.reason));
        }
        let can_list = |p: &AgentPolicy| {
            ops_allowed(&p.allowed_operations, Operation::List)
                || p.vault_operations
                    .values()
                    .any(|ops| ops_allowed(ops, Operation::List))
                || p.scoped_grants
                    .iter()
                    .any(|g| g.operation == Operation::List && g.is_active(self.now()))
        };
        let base = self.base_policy(agent_name);
        let mut ok = can_list(base);
        for (_, entries) in &self.restrictions {
            if let Some(r) = entries.get(agent_name).or_else(|| entries.get("*")) {
                ok &= can_list(r);
            }
        }
        if ok {
            Ok(())
        } else {
            Err(VaultError::Policy(format!(
                "🚫 Permission denied: agent '{agent_name}' cannot perform 'list'. The owner can grant it with: VAULTLY_HUMAN_MODE=1 vaultly policy grant {agent_name} --op list"
            )))
        }
    }

    /// Whether the agent's vault access is limited to named vaults (in its
    /// base policy or any restriction). Unscoped agents may see global audit
    /// lines; scoped agents only lines about vaults they may list.
    pub fn is_vault_scoped(&self, ctx: &CallerContext) -> bool {
        if ctx.caller == Caller::Human {
            return false;
        }
        let agent_name = Self::agent_name(ctx);
        let scoped = |p: &AgentPolicy| {
            matches!(p.allowed_vaults, AllowedVaults::List(_)) || !p.vault_roles.is_empty()
        };
        scoped(self.base_policy(agent_name))
            || self.restrictions.iter().any(|(_, entries)| {
                entries
                    .get(agent_name)
                    .or_else(|| entries.get("*"))
                    .is_some_and(scoped)
            })
    }

    /// Whether the owner forbids this agent the global-API-key fallback
    /// (`forbid_global_key` in its entry, else `*`, or in any narrow-only
    /// layer). Always false for the owner.
    pub fn forbids_global_key(&self, ctx: &CallerContext) -> bool {
        if !ctx.is_agent() {
            return false;
        }
        let agent_name = Self::agent_name(ctx);
        self.base_policy(agent_name).forbid_global_key
            || self.restrictions.iter().any(|(_, entries)| {
                entries
                    .get(agent_name)
                    .or_else(|| entries.get("*"))
                    .is_some_and(|r| r.forbid_global_key)
            })
    }

    /// Charge one operation to the caller's rate limit (sliding 60s window).
    pub fn charge(&self, ctx: &CallerContext) -> Result<()> {
        if ctx.caller == Caller::Human {
            return Ok(());
        }
        let agent_name = Self::agent_name(ctx);
        let mut max_per_minute = self.base_policy(agent_name).max_ops_per_minute;
        for (_, entries) in &self.restrictions {
            if let Some(r) = entries.get(agent_name).or_else(|| entries.get("*")) {
                max_per_minute = max_per_minute.min(r.max_ops_per_minute);
            }
        }
        self.check_rate_limit(agent_name, max_per_minute)
    }

    /// Operation, vault, scoped-grant and per-vault role checks for one
    /// policy.
    fn check_policy(
        policy: &AgentPolicy,
        agent_name: &str,
        op: Operation,
        vault_name: &str,
        target: Option<&str>,
        now: chrono::DateTime<chrono::Utc>,
        layer: Option<&Layer>,
    ) -> PolicyDecision {
        let grant_command = format!(
            "VAULTLY_HUMAN_MODE=1 vaultly policy grant {agent_name} --op {} --vault {vault_name}{}",
            op.as_str(),
            match target {
                _ if !op.needs_named_target() => String::new(),
                Some(target) => format!(" --target {target}"),
                None => " --target neon:<project>/<branch>/<role>".into(),
            }
        );
        // A narrowing layer grants nothing, so there `*` only does not narrow.
        let must_name_target = layer.is_none() && op.needs_named_target();
        let hint = |what: &str| {
            match layer {
            None if op.is_approvable() => format!(" The owner can grant it with: {grant_command}"),
            None => format!(
                " An approval cannot allow '{}'; the owner can grant it with: {grant_command}",
                op.as_str()
            ),
            Some(Layer::Env) => format!(
                " The {what} is narrowed by the VAULTLY_AGENT_POLICY file in this process's environment."
            ),
            Some(Layer::UnverifiedOwner) => format!(
                " The {what} is limited by an unsealed agent-policy.json, which can only narrow the built-in default; the owner must run: VAULTLY_HUMAN_MODE=1 vaultly policy seal"
            ),
        }
        };
        // A denial from a narrowing layer is about that layer: no grant or
        // approval can lift it.
        let role_denial = Self::role_denial(policy, agent_name, op, vault_name);
        let deny = |basis: DecisionBasis, reason: String| match layer {
            None => {
                let decision = PolicyDecision::deny(basis, op, reason, Some(grant_command.clone()));
                match role_denial {
                    Some(_) => decision.beyond_approval(),
                    None => decision,
                }
            }
            Some(Layer::Env) => {
                PolicyDecision::deny(DecisionBasis::EnvironmentRestriction, op, reason, None)
            }
            Some(Layer::UnverifiedOwner) => PolicyDecision::deny(
                DecisionBasis::UnsealedPolicy,
                op,
                reason,
                Some("VAULTLY_HUMAN_MODE=1 vaultly policy seal".into()),
            ),
        };
        let global_op = ops_allowed(&policy.allowed_operations, op);
        let vault_listed = match &policy.allowed_vaults {
            AllowedVaults::All => true,
            AllowedVaults::List(vaults) => vaults.iter().any(|v| v == vault_name),
        };
        let vault_op = policy
            .vault_operations
            .get(vault_name)
            .is_some_and(|ops| ops_allowed(ops, op));
        let mut allowed = None;
        if global_op && vault_listed && !must_name_target {
            allowed = Some((DecisionBasis::AgentGrant, None));
        } else if vault_op && !must_name_target {
            allowed = Some((DecisionBasis::VaultGrant, None));
        } else {
            // The longest-lived matching grant decides the reported expiry.
            let mut best: Option<&ScopedGrant> = None;
            for grant in policy
                .scoped_grants
                .iter()
                .filter(|g| g.is_about(op, vault_name, target) && g.is_active(now))
                .filter(|g| !must_name_target || !g.targets.is_empty())
            {
                best = match best {
                    Some(current)
                        if current.expires_at.is_none()
                            || (grant.expires_at.is_some()
                                && grant.expires_at <= current.expires_at) =>
                    {
                        Some(current)
                    }
                    _ => Some(grant),
                };
            }
            if let Some(grant) = best {
                allowed = Some((DecisionBasis::ScopedGrant, grant.expires_at.clone()));
            }
        }
        let Some((basis, expires_at)) = allowed else {
            // Say what is wrong with a grant that almost matches before
            // falling back to the generic text.
            if let Some(expired) = policy
                .scoped_grants
                .iter()
                .filter(|g| g.is_about(op, vault_name, target) && !g.is_active(now))
                .filter_map(|g| g.expires_at.as_deref())
                .max()
            {
                return deny(
                    DecisionBasis::GrantExpired,
                    format!(
                        "🚫 Permission denied: the grant that let agent '{agent_name}' perform '{}' on vault '{vault_name}' expired at {expired}.{}",
                        op.as_str(),
                        hint("operation")
                    ),
                );
            }
            let other_targets: Vec<&str> = policy
                .scoped_grants
                .iter()
                .filter(|g| {
                    g.operation == op
                        && g.vault == vault_name
                        && !g.targets.is_empty()
                        && g.is_active(now)
                })
                .flat_map(|g| g.targets.iter().map(String::as_str))
                .collect();
            if !other_targets.is_empty() {
                return deny(
                    DecisionBasis::TargetNotCovered,
                    format!(
                        "🚫 Permission denied: agent '{agent_name}' may perform '{}' on vault '{vault_name}' only for: {}{}.{}",
                        op.as_str(),
                        other_targets.join(", "),
                        target
                            .map(|t| format!("; '{t}' is not covered"))
                            .unwrap_or_default(),
                        hint("operation")
                    ),
                );
            }
            if must_name_target {
                return deny(
                    DecisionBasis::TargetNotCovered,
                    format!(
                        "🚫 Permission denied: agent '{agent_name}' may perform '{}' only for roles that a grant names, and none names {} on vault '{vault_name}'.{}",
                        op.as_str(),
                        target.map_or("one".into(), |t| format!("'{t}'")),
                        hint("operation")
                    ),
                );
            }
            if !global_op {
                let scoped_note = policy
                    .vault_operations
                    .get(vault_name)
                    .map(|ops| format!(" (plus on '{vault_name}': {})", allowed_ops_str(ops)))
                    .unwrap_or_default();
                return deny(
                    DecisionBasis::NotGranted,
                    format!(
                        "🚫 Permission denied: agent '{}' cannot perform '{}' on vault '{}'. Allowed: {}{}.{}",
                        agent_name,
                        op.as_str(),
                        vault_name,
                        allowed_ops_str(&policy.allowed_operations),
                        scoped_note,
                        hint("operation")
                    ),
                );
            }
            let vaults = match &policy.allowed_vaults {
                AllowedVaults::List(vaults) if !vaults.is_empty() => vaults.join(", "),
                _ => "(none)".to_string(),
            };
            return deny(
                DecisionBasis::VaultNotAllowed,
                format!(
                    "🚫 Permission denied: agent '{}' cannot access vault '{}'. Allowed: {}.{}",
                    agent_name,
                    vault_name,
                    vaults,
                    hint("vault")
                ),
            );
        };

        match role_denial {
            Some(reason) => PolicyDecision::deny(DecisionBasis::Role, op, reason, None),
            None => PolicyDecision::allow(basis, String::new(), expires_at),
        }
    }

    /// Per-vault role scoping: an assigned role further narrows the ops an
    /// agent may perform on one vault. Role keys match case-insensitively, so
    /// a case variant of a role-restricted vault name (one file on
    /// case-insensitive filesystems) is narrowed too.
    fn role_denial(
        policy: &AgentPolicy,
        agent_name: &str,
        op: Operation,
        vault_name: &str,
    ) -> Option<String> {
        let role_name = policy.vault_roles.get(vault_name).or_else(|| {
            policy
                .vault_roles
                .iter()
                .find(|(v, _)| v.eq_ignore_ascii_case(vault_name))
                .map(|(_, r)| r)
        })?;
        let Some(role_ops) = policy.roles.get(role_name) else {
            return Some(format!(
                "🚫 Agent '{agent_name}' has role '{role_name}' assigned to vault '{vault_name}' but no such role is defined."
            ));
        };
        (!ops_allowed(role_ops, op)).then(|| {
            format!(
                "🚫 Permission denied: agent '{}' role '{}' cannot perform '{}' on vault '{}'. Allowed: {}",
                agent_name,
                role_name,
                op.as_str(),
                vault_name,
                allowed_ops_str(role_ops)
            )
        })
    }

    fn rate_limit_error(agent_name: &str, count: usize, max_per_minute: u32) -> VaultError {
        if max_per_minute == 0 {
            return VaultError::RateLimit(format!(
                "🚫 Rate limit: agent '{agent_name}' has max_ops_per_minute 0 and may not perform operations."
            ));
        }
        VaultError::RateLimit(format!(
            "🚫 Rate limit exceeded: agent '{}' has made {} operations in the last minute (max: {}). Slow down.",
            agent_name, count, max_per_minute
        ))
    }

    fn check_rate_limit(&self, agent_name: &str, max_per_minute: u32) -> Result<()> {
        if max_per_minute == 0 {
            return Err(Self::rate_limit_error(agent_name, 0, 0));
        }
        #[cfg(unix)]
        if let Some(dir) = &self.rate_state_dir {
            return Self::check_rate_limit_persistent(dir, agent_name, max_per_minute);
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut limits = match self.rate_limits.lock() {
            Ok(l) => l,
            // A panicked holder must not take the whole server down with a
            // poisoned-lock panic; recover and continue.
            Err(poisoned) => poisoned.into_inner(),
        };
        let hits = limits.entry(agent_name.to_string()).or_default();
        while hits
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            hits.pop_front();
        }
        if hits.len() >= max_per_minute as usize {
            return Err(Self::rate_limit_error(
                agent_name,
                hits.len(),
                max_per_minute,
            ));
        }
        hits.push_back(now);
        Ok(())
    }

    /// Sliding-window counter shared by every process using the store, kept
    /// in `<dir>/rate-limit.json` under an exclusive `flock`. Fails closed:
    /// an unreadable or unwritable counter denies the operation.
    #[cfg(unix)]
    fn check_rate_limit_persistent(
        dir: &Path,
        agent_name: &str,
        max_per_minute: u32,
    ) -> Result<()> {
        use std::io::{Read, Seek, Write};
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let path = dir.join("rate-limit.json");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| VaultError::RateLimit(format!("rate-limit state unavailable: {e}")))?;
        // SAFETY: flock on a descriptor we own for the whole critical section.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(VaultError::RateLimit(
                "rate-limit state could not be locked".into(),
            ));
        }
        let result = (|| -> Result<()> {
            let mut raw = String::new();
            file.read_to_string(&mut raw)?;
            let mut state: HashMap<String, Vec<i64>> = if raw.trim().is_empty() {
                HashMap::new()
            } else {
                serde_json::from_str(&raw).unwrap_or_default()
            };
            let now = chrono::Utc::now().timestamp_millis();
            let hits = state.entry(agent_name.to_string()).or_default();
            hits.retain(|t| now - *t < 60_000 && *t <= now);
            if hits.len() >= max_per_minute as usize {
                return Err(Self::rate_limit_error(
                    agent_name,
                    hits.len(),
                    max_per_minute,
                ));
            }
            hits.push(now);
            state.retain(|_, v| !v.is_empty());
            let json = serde_json::to_vec(&state)?;
            file.set_len(0)?;
            file.rewind()?;
            file.write_all(&json)?;
            file.sync_data()?;
            Ok(())
        })();
        // SAFETY: unlocking the descriptor locked above.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        result
    }
}

impl AgentPolicy {
    /// One-line-per-scope description of what this entry permits, for the
    /// owner's CLI output after a grant or revoke.
    pub fn describe(&self) -> Vec<String> {
        let vaults = match &self.allowed_vaults {
            AllowedVaults::All => "all vaults".to_string(),
            AllowedVaults::List(v) if v.is_empty() => "no vaults".to_string(),
            AllowedVaults::List(v) => v.join(", "),
        };
        let mut lines = Vec::new();
        if self.blocked {
            lines.push("BLOCKED: every operation is refused".to_string());
        }
        lines.push(format!(
            "{vaults}: {}",
            allowed_ops_str(&self.allowed_operations)
        ));
        for (vault, ops) in &self.vault_operations {
            lines.push(format!(
                "{vault} (this vault only): +{}",
                allowed_ops_str(ops)
            ));
        }
        for grant in &self.scoped_grants {
            lines.push(format!(
                "{} ({}{}): +{}",
                grant.vault,
                if grant.targets.is_empty() {
                    "every target".to_string()
                } else {
                    format!("only {}", grant.targets.join(", "))
                },
                match &grant.expires_at {
                    Some(at) if grant.is_active(chrono::Utc::now()) => format!(", until {at}"),
                    Some(at) => format!(", EXPIRED {at}"),
                    None => String::new(),
                },
                grant.operation.as_str()
            ));
        }
        for (vault, ops) in &self.denied_operations {
            lines.push(format!(
                "{}: DENIED {}",
                if vault == "*" { "every vault" } else { vault },
                allowed_ops_str(ops)
            ));
        }
        for (vault, role) in &self.vault_roles {
            if let Some(ops) = self.roles.get(role) {
                lines.push(format!(
                    "{vault}: narrowed by role '{role}' to {}",
                    allowed_ops_str(ops)
                ));
            }
        }
        for rule in &self.sync_rules {
            lines.push(format!(
                "sync {}/{} -> {} as {}{}{}",
                rule.vault,
                rule.key,
                rule.destination,
                rule.name.as_deref().unwrap_or(&rule.key),
                rule.environment
                    .as_deref()
                    .map(|e| format!(" (env {e})"))
                    .unwrap_or_default(),
                rule.team
                    .as_deref()
                    .map(|t| format!(" (team {t})"))
                    .unwrap_or_default(),
            ));
        }
        if self.forbid_global_key {
            lines.push(
                "Cloudflare global API key: forbidden (scoped API token required)".to_string(),
            );
        }
        lines
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(name: &str) -> CallerContext {
        CallerContext {
            caller: Caller::Agent,
            agent_name: Some(name.to_string()),
            session_id: None,
        }
    }

    #[test]
    fn humans_can_do_everything() {
        let p = PolicyEngine::new();
        let human = CallerContext {
            caller: Caller::Human,
            agent_name: None,
            session_id: None,
        };
        assert!(p.check(&human, Operation::ReadValue, "any").is_ok());
        assert!(p.check(&human, Operation::DeleteVault, "any").is_ok());
        assert!(p.check(&human, Operation::Admin, "any").is_ok());
        assert!(p
            .check(CallerContext::owner(), Operation::Admin, "any")
            .is_ok());
    }

    #[test]
    fn agents_cannot_read_values_by_default() {
        let p = PolicyEngine::new();
        assert!(p.check(&agent("a"), Operation::ReadValue, "v").is_err());
        assert!(p.check(&agent("a"), Operation::DeleteVault, "v").is_err());
        assert!(p.check(&agent("a"), Operation::Admin, "v").is_err());
        assert!(p.check(&agent("a"), Operation::List, "v").is_ok());
        assert!(p.check(&agent("a"), Operation::Write, "v").is_ok());
        assert!(p.check(&agent("a"), Operation::Run, "v").is_err());
        // Credentialed deploys and provider-side mutations need an owner grant.
        assert!(p.check(&agent("a"), Operation::Deploy, "v").is_err());
        assert!(p.check(&agent("a"), Operation::CfWrite, "v").is_err());
        assert!(p
            .check(&agent("a"), Operation::ExportEncrypted, "v")
            .is_err());
        assert!(p.check(&agent("a"), Operation::CfApi, "v").is_ok());
    }

    #[test]
    fn agent_policy_can_restrict_vaults() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "limited",
            Some(AgentPolicy {
                name: "limited".into(),
                allowed_vaults: AllowedVaults::List(vec!["github".into()]),
                allowed_operations: AllowedOperations::All,
                roles: Default::default(),
                vault_roles: Default::default(),
                max_ops_per_minute: 60,
                allowed_sync_keys: None,
                allowed_sync_destinations: None,
                created_at: String::new(),
                ..AgentPolicy::default()
            }),
        );
        assert!(p
            .check(&agent("limited"), Operation::List, "github")
            .is_ok());
        assert!(p.check(&agent("limited"), Operation::List, "aws").is_err());
    }

    #[test]
    fn per_vault_role_narrows_operations() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "deploy-bot",
            Some(AgentPolicy {
                name: "deploy-bot".into(),
                allowed_vaults: AllowedVaults::List(vec!["cf-personal".into(), "ci".into()]),
                // Global baseline allows the full default agent set.
                allowed_operations: AllowedOperations::List(DEFAULT_AGENT_OPS.to_vec()),
                roles: BTreeMap::from([(
                    "readonly".to_string(),
                    AllowedOperations::List(vec![Operation::List, Operation::ReadKeys]),
                )]),
                vault_roles: BTreeMap::from([("ci".to_string(), "readonly".to_string())]),
                max_ops_per_minute: 60,
                allowed_sync_keys: None,
                allowed_sync_destinations: None,
                created_at: String::new(),
                ..AgentPolicy::default()
            }),
        );
        let ctx = agent("deploy-bot");
        // Role-narrowed vault: ReadKeys ok, Write denied.
        assert!(p.check(&ctx, Operation::ReadKeys, "ci").is_ok());
        let err = p.check(&ctx, Operation::Write, "ci").unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot perform 'write' on vault 'ci'"),
            "got: {err}"
        );
        // Vault without a role uses the global baseline.
        assert!(p.check(&ctx, Operation::Write, "cf-personal").is_ok());
        assert!(p.check(&ctx, Operation::ReadKeys, "cf-personal").is_ok());
    }

    #[test]
    fn per_vault_role_must_be_defined() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "broken",
            Some(AgentPolicy {
                name: "broken".into(),
                allowed_vaults: AllowedVaults::All,
                allowed_operations: AllowedOperations::All,
                roles: Default::default(),
                vault_roles: BTreeMap::from([("v".to_string(), "ghost".to_string())]),
                max_ops_per_minute: 60,
                allowed_sync_keys: None,
                allowed_sync_destinations: None,
                created_at: String::new(),
                ..AgentPolicy::default()
            }),
        );
        let err = p.check(&agent("broken"), Operation::List, "v").unwrap_err();
        assert!(
            err.to_string().contains("no such role is defined"),
            "got: {err}"
        );
    }

    #[test]
    fn policy_file_loads_array_and_object_forms() {
        // Array form
        let dir = std::env::temp_dir().join(format!("vaultly-policy-test-{}", 0));
        std::fs::create_dir_all(&dir).unwrap();
        let arr = dir.join("arr.json");
        std::fs::write(
            &arr,
            r#"[{"name":"bot-a","allowed_vaults":["github"],"allowed_operations":["list","read_keys"],"roles":{"ro":["list","read_keys"]},"vault_roles":{"github":"ro"},"created_at":"2026-01-01T00:00:00Z"}]"#,
        )
        .unwrap();
        let mut p = PolicyEngine::new();
        let n = p.load(arr.to_str().unwrap()).unwrap();
        assert_eq!(n, 2); // "*" default + bot-a
        assert!(p.check(&agent("bot-a"), Operation::List, "github").is_ok());
        assert!(p.check(&agent("bot-a"), Operation::Run, "github").is_err());

        // Object form
        let obj = dir.join("obj.json");
        std::fs::write(
            &obj,
            r#"{"bot-b":{"allowed_operations":["list"],"created_at":"2026-01-01T00:00:00Z"}}"#,
        )
        .unwrap();
        let mut p2 = PolicyEngine::new();
        let n2 = p2.load(obj.to_str().unwrap()).unwrap();
        assert_eq!(n2, 2);
        assert!(p2.check(&agent("bot-b"), Operation::List, "v").is_ok());
        assert!(p2.check(&agent("bot-b"), Operation::Run, "v").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limiting_blocks_after_max() {
        // An explicit limit, so an exported VAULTLY_MAX_OPS_PER_MINUTE in the
        // developer's shell cannot change the outcome.
        let mut p = PolicyEngine::new();
        p.register_agent(
            "busy",
            Some(AgentPolicy {
                name: "busy".into(),
                allowed_vaults: AllowedVaults::All,
                allowed_operations: AllowedOperations::List(DEFAULT_AGENT_OPS.to_vec()),
                roles: Default::default(),
                vault_roles: Default::default(),
                vault_operations: Default::default(),
                sync_rules: Vec::new(),
                max_ops_per_minute: 60,
                allowed_sync_keys: None,
                allowed_sync_destinations: None,
                forbid_global_key: false,
                created_at: String::new(),
                ..Default::default()
            }),
        );
        let a = agent("busy");
        for _ in 0..60 {
            assert!(p.check(&a, Operation::List, "v").is_ok());
        }
        let err = p.check(&a, Operation::List, "v").unwrap_err();
        assert!(err.to_string().contains("Rate limit exceeded"));
    }

    #[test]
    fn max_ops_parser_accepts_only_positive_integers() {
        assert_eq!(parse_max_ops(None), DEFAULT_MAX_OPS_PER_MINUTE);
        assert_eq!(parse_max_ops(Some("5")), 5);
        assert_eq!(parse_max_ops(Some(" 30 ")), 30);
        // Only lowers: a larger value is capped at the default.
        assert_eq!(parse_max_ops(Some(" 120 ")), DEFAULT_MAX_OPS_PER_MINUTE);
        assert_eq!(parse_max_ops(Some("0")), DEFAULT_MAX_OPS_PER_MINUTE);
        assert_eq!(parse_max_ops(Some("-3")), DEFAULT_MAX_OPS_PER_MINUTE);
        assert_eq!(parse_max_ops(Some("many")), DEFAULT_MAX_OPS_PER_MINUTE);
        assert_eq!(parse_max_ops(Some("")), DEFAULT_MAX_OPS_PER_MINUTE);
    }

    #[test]
    fn unknown_agent_falls_back_to_default_policy() {
        let p = PolicyEngine::new();
        assert!(p.check(&agent("stranger"), Operation::List, "v").is_ok());
        assert!(p
            .check(&agent("stranger"), Operation::ReadValue, "v")
            .is_err());
    }

    #[test]
    fn error_message_lists_allowed_ops() {
        let p = PolicyEngine::new();
        let err = p.check(&agent("a"), Operation::ReadValue, "v").unwrap_err();
        assert!(err.to_string().contains("read_value"));
        assert!(err.to_string().contains("allowed") || err.to_string().contains("Allowed"));
    }

    #[test]
    fn grant_scopes_run_to_one_vault_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "vaultly-policy-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent-policy.json");

        // Grant `run` scoped to one vault, starting from an empty file (the
        // agent therefore gets the default ops plus the new grant).
        let mut agents = load_policy_object(&path).unwrap();
        grant_operation(&mut agents, "deployer", Operation::Run, Some("cf-acme")).unwrap();
        save_policy_object(&path, &agents).unwrap();

        let mut loaded = PolicyEngine::new();
        let n = loaded.load(path.to_str().unwrap()).unwrap();
        assert!(n >= 2, "default * policy plus the named agent");
        let ctx = CallerContext {
            caller: Caller::Agent,
            agent_name: Some("deployer".into()),
            session_id: None,
        };
        assert!(loaded.check(&ctx, Operation::Run, "cf-acme").is_ok());
        assert!(loaded.check(&ctx, Operation::Run, "cf-other").is_err());
        // Default ops are preserved by the grant.
        assert!(loaded.check(&ctx, Operation::List, "cf-acme").is_ok());

        // Revoke removes it again.
        let mut agents = load_policy_object(&path).unwrap();
        assert!(revoke_operation(&mut agents, "deployer", Operation::Run).unwrap());
        save_policy_object(&path, &agents).unwrap();
        let mut loaded = PolicyEngine::new();
        loaded.load(path.to_str().unwrap()).unwrap();
        assert!(loaded.check(&ctx, Operation::Run, "cf-acme").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoke_from_wildcard_narrows_instead_of_keeping_all() {
        let mut agents = serde_json::Map::new();
        agents.insert(
            "a".into(),
            serde_json::json!({
                "name": "a",
                "allowed_vaults": "*",
                "allowed_operations": "*",
                "max_ops_per_minute": 60
            }),
        );
        assert!(revoke_operation(&mut agents, "a", Operation::Run).unwrap());
        let ops = agents["a"]["allowed_operations"].as_array().unwrap();
        assert!(!ops.iter().any(|v| v.as_str() == Some("run")));
        assert!(ops.iter().any(|v| v.as_str() == Some("deploy")));
    }

    #[test]
    fn revoke_removes_an_inherited_default_operation() {
        // No entry at all: the agent holds `delete` through the default.
        let mut agents = serde_json::Map::new();
        assert!(revoke_operation(&mut agents, MCP_AGENT, Operation::Delete).unwrap());
        let mut p = PolicyEngine::new();
        p.set_owner_policies(
            parse_policy_bytes(&policy_object_bytes(&agents).unwrap(), "t").unwrap(),
        );
        let ctx = agent(MCP_AGENT);
        assert!(p.check(&ctx, Operation::Delete, "v").is_err());
        assert!(p.check(&ctx, Operation::Write, "v").is_ok());
        // Revoking something the agent does not hold changes nothing.
        let snapshot = agents.clone();
        assert!(!revoke_operation(&mut agents, MCP_AGENT, Operation::Run).unwrap());
        assert_eq!(agents, snapshot);
    }

    fn write_policy_file(json: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        std::fs::write(&path, json).unwrap();
        let path = path.to_string_lossy().into_owned();
        (dir, path)
    }

    #[test]
    fn restrictions_never_widen_the_owner_policy() {
        let mut engine = PolicyEngine::new();
        let (_d, owner) = write_policy_file(
            r#"{"cli-agent": {"allowed_operations": ["list", "read_keys"], "allowed_vaults": ["app"]}}"#,
        );
        engine.load(&owner).unwrap();
        let (_d2, grant) = write_policy_file(
            r#"{"cli-agent": {"allowed_operations": ["list", "read_keys", "read_value", "write", "delete", "delete_vault", "deploy", "run", "cf_api", "github_sync", "secret_sync", "admin"], "allowed_vaults": ["app", "other"]}, "*": {"allowed_operations": ["list", "read_keys", "read_value", "write", "delete", "delete_vault", "deploy", "run", "cf_api", "github_sync", "secret_sync", "admin"]}}"#,
        );
        engine.load_restrictions(&grant).unwrap();

        let ctx = agent("cli-agent");
        assert!(engine.check(&ctx, Operation::ReadKeys, "app").is_ok());
        assert!(engine.check(&ctx, Operation::Write, "app").is_err());
        assert!(engine.check(&ctx, Operation::Run, "app").is_err());
        assert!(engine.check(&ctx, Operation::ReadKeys, "other").is_err());
        // An agent the owner did not name keeps the built-in default.
        let other = agent("someone-else");
        assert!(engine.check(&other, Operation::Deploy, "app").is_err());
        assert!(engine.check(&other, Operation::Run, "app").is_err());
        assert!(engine.check(&other, Operation::Write, "app").is_ok());
    }

    #[test]
    fn restrictions_narrow_by_agent_name_then_wildcard() {
        let mut engine = PolicyEngine::new();
        let (_d, narrow) = write_policy_file(
            r#"{"cli-agent": {"allowed_operations": ["list"]}, "*": {"allowed_operations": ["list", "read_keys"], "allowed_vaults": ["app"]}}"#,
        );
        engine.load_restrictions(&narrow).unwrap();

        let ctx = agent("cli-agent");
        assert!(engine.check(&ctx, Operation::List, "app").is_ok());
        assert!(engine.check(&ctx, Operation::ReadKeys, "app").is_err());
        let other = agent("mcp-agent");
        assert!(engine.check(&other, Operation::ReadKeys, "app").is_ok());
        assert!(engine.check(&other, Operation::ReadKeys, "prod").is_err());
        assert!(engine.check(&other, Operation::Write, "app").is_err());
        // Humans are never restricted.
        assert!(engine
            .check(CallerContext::owner(), Operation::Write, "prod")
            .is_ok());
    }

    #[test]
    fn restrictions_narrow_sync_destinations_and_rate_limit() {
        let mut engine = PolicyEngine::new();
        let (_d, owner) = write_policy_file(
            r#"{"sync-agent": {"allowed_operations": ["github_sync"], "max_ops_per_minute": 100, "sync_rules": [{"vault": "v", "key": "TOKEN", "destination": "org/app"}, {"vault": "v", "key": "TOKEN", "destination": "evil/repo"}]}}"#,
        );
        engine.load(&owner).unwrap();
        let (_d2, narrow) = write_policy_file(
            r#"{"sync-agent": {"allowed_operations": ["github_sync"], "allowed_sync_destinations": ["org/app"], "max_ops_per_minute": 1}}"#,
        );
        engine.load_restrictions(&narrow).unwrap();

        let ctx = agent("sync-agent");
        let req = |dest| SyncRequest {
            vault: "v",
            key: "TOKEN",
            destination: dest,
            name: "TOKEN",
            environment: None,
            team: None,
        };
        assert!(engine.sync_allowed(&ctx, &req("org/app")).is_ok());
        assert!(engine.sync_allowed(&ctx, &req("evil/repo")).is_err());
        assert!(engine.check(&ctx, Operation::GithubSync, "v").is_ok());
        assert!(matches!(
            engine.check(&ctx, Operation::GithubSync, "v"),
            Err(VaultError::RateLimit(_))
        ));
    }

    #[test]
    fn wildcard_and_arrays_parse_but_null_is_rejected() {
        let ok = parse_policy_bytes(
            br#"{"a": {"allowed_vaults": "*", "allowed_operations": "*"}, "b": {"allowed_vaults": ["x"], "allowed_operations": ["list"], "roles": {"r": "*"}, "vault_roles": {"x": "r"}}}"#,
            "t",
        )
        .unwrap();
        let a = ok.iter().find(|p| p.name == "a").unwrap();
        assert_eq!(a.allowed_vaults, AllowedVaults::All);
        assert_eq!(a.allowed_operations, AllowedOperations::All);
        for bad in [
            r#"{"a": {"allowed_operations": null}}"#,
            r#"{"a": {"allowed_vaults": null}}"#,
            r#"{"a": {"roles": {"r": null}}}"#,
            r#"{"a": {"allowed_vaults": "all"}}"#,
            r#"{"a": {"allowed_operations": ["fly"]}}"#,
        ] {
            assert!(
                parse_policy_bytes(bad.as_bytes(), "t").is_err(),
                "{bad} loaded"
            );
        }
    }

    #[test]
    fn policy_summaries_round_trip_through_the_parser() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "x",
            Some(AgentPolicy {
                allowed_vaults: AllowedVaults::All,
                allowed_operations: AllowedOperations::All,
                vault_operations: BTreeMap::from([(
                    "cf-a".to_string(),
                    AllowedOperations::List(vec![Operation::Run]),
                )]),
                sync_rules: vec![SyncRule {
                    vault: "cf-a".into(),
                    key: "K".into(),
                    destination: "o/r".into(),
                    name: None,
                    environment: Some("prod".into()),
                    team: None,
                }],
                ..AgentPolicy::default()
            }),
        );
        let json = serde_json::to_vec(&p.policy_summaries()).unwrap();
        let back = parse_policy_bytes(&json, "t").unwrap();
        let x = back.iter().find(|a| a.name == "x").unwrap();
        assert_eq!(x.allowed_operations, AllowedOperations::All);
        assert_eq!(x.sync_rules.len(), 1);
        assert!(x.vault_operations.contains_key("cf-a"));
    }

    #[test]
    fn unknown_fields_and_undefined_roles_fail_closed() {
        for bad in [
            r#"{"a": {"allowed_vault": ["x"]}}"#,
            r#"{"a": {"allowed_sync_key": ["K"]}}"#,
            r#"{"a": {"vault_roles": {"x": "ghost"}}}"#,
            r#"{"a": {"allowed_vaults": ["cf.prod"]}}"#,
            r#"{"a": {"vault_roles": {"cf prod": "r"}, "roles": {"r": ["list"]}}}"#,
        ] {
            assert!(
                parse_policy_bytes(bad.as_bytes(), "t").is_err(),
                "{bad} loaded"
            );
        }
    }

    #[test]
    fn vault_scoped_grant_is_not_a_cross_product() {
        let mut agents = serde_json::Map::new();
        agents.insert(
            "a".into(),
            serde_json::json!({"allowed_vaults": ["dev", "cf-a", "cf-b"], "allowed_operations": ["list", "read_keys"]}),
        );
        grant_operation(&mut agents, "a", Operation::Run, Some("cf-prod")).unwrap();
        grant_operation(&mut agents, "a", Operation::Run, Some("cf-a")).unwrap();
        let mut p = PolicyEngine::new();
        p.set_owner_policies(
            parse_policy_bytes(&policy_object_bytes(&agents).unwrap(), "t").unwrap(),
        );
        let ctx = agent("a");
        assert!(p.check(&ctx, Operation::Run, "cf-prod").is_ok());
        assert!(p.check(&ctx, Operation::Run, "cf-a").is_ok());
        // The grant did not spread to the agent's other vaults ...
        assert!(p.check(&ctx, Operation::Run, "dev").is_err());
        assert!(p.check(&ctx, Operation::Run, "cf-b").is_err());
        // ... nor give the new vault the agent's other operations.
        assert!(p.check(&ctx, Operation::ReadKeys, "cf-prod").is_err());
        assert!(p.check(&ctx, Operation::ReadKeys, "dev").is_ok());
        let err = p.check(&ctx, Operation::Deploy, "dev").unwrap_err();
        assert!(
            err.to_string()
                .contains("vaultly policy grant a --op deploy --vault dev"),
            "{err}"
        );
    }

    #[test]
    fn wildcard_vault_name_is_not_a_bypass() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "s",
            Some(AgentPolicy {
                allowed_vaults: AllowedVaults::List(vec!["app".into()]),
                ..AgentPolicy::default()
            }),
        );
        let ctx = agent("s");
        assert!(p.check(&ctx, Operation::List, "*").is_err());
        assert!(p.authorize_listing(&ctx).is_ok());
        assert!(p.authorize(&ctx, Operation::List, "app").is_ok());
        assert!(p.authorize(&ctx, Operation::List, "other").is_err());
        assert!(p.is_vault_scoped(&ctx));
        assert!(!p.is_vault_scoped(&agent("unscoped")));
    }

    #[test]
    fn role_keys_match_case_variants() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "r",
            Some(AgentPolicy {
                roles: BTreeMap::from([(
                    "ro".to_string(),
                    AllowedOperations::List(vec![Operation::List, Operation::ReadKeys]),
                )]),
                vault_roles: BTreeMap::from([("cf-prod".to_string(), "ro".to_string())]),
                ..AgentPolicy::default()
            }),
        );
        let ctx = agent("r");
        assert!(p.check(&ctx, Operation::Write, "cf-prod").is_err());
        assert!(p.check(&ctx, Operation::Write, "CF-PROD").is_err());
        assert!(p.check(&ctx, Operation::Write, "cf-dev").is_ok());
    }

    #[test]
    fn authorize_is_free_and_zero_rate_denies() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "slow",
            Some(AgentPolicy {
                max_ops_per_minute: 2,
                ..AgentPolicy::default()
            }),
        );
        let ctx = agent("slow");
        for _ in 0..100 {
            assert!(p.authorize(&ctx, Operation::List, "v").is_ok());
        }
        assert!(p.check(&ctx, Operation::List, "v").is_ok());
        assert!(p.check(&ctx, Operation::List, "v").is_ok());
        assert!(matches!(
            p.check(&ctx, Operation::List, "v"),
            Err(VaultError::RateLimit(_))
        ));

        p.register_agent(
            "frozen",
            Some(AgentPolicy {
                max_ops_per_minute: 0,
                ..AgentPolicy::default()
            }),
        );
        assert!(matches!(
            p.check(&agent("frozen"), Operation::List, "v"),
            Err(VaultError::RateLimit(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn persisted_rate_limit_is_shared_between_engines() {
        let dir = tempfile::tempdir().unwrap();
        let owner = AgentPolicy {
            max_ops_per_minute: 3,
            ..AgentPolicy::default()
        };
        let ctx = agent("cli");
        for _ in 0..3 {
            // A fresh engine per call, like one CLI process per command.
            let mut p = PolicyEngine::new();
            p.register_agent("cli", Some(owner.clone()));
            p.set_rate_limit_state_dir(dir.path().to_path_buf());
            assert!(p.check(&ctx, Operation::List, "v").is_ok());
        }
        let mut p = PolicyEngine::new();
        p.register_agent("cli", Some(owner));
        p.set_rate_limit_state_dir(dir.path().to_path_buf());
        assert!(matches!(
            p.check(&ctx, Operation::List, "v"),
            Err(VaultError::RateLimit(_))
        ));
    }

    #[test]
    fn unsealed_owner_policy_only_narrows_and_denial_is_total() {
        let mut p = PolicyEngine::new();
        p.set_owner_restrictions(
            parse_policy_bytes(
                br#"{"cli-agent": {"allowed_operations": ["list", "read_keys", "run", "deploy", "github_sync"]}}"#,
                "t",
            )
            .unwrap(),
        );
        let ctx = agent(CLI_AGENT);
        assert!(p.check(&ctx, Operation::List, "v").is_ok());
        let err = p.check(&ctx, Operation::Run, "v").unwrap_err();
        assert!(err.to_string().contains("policy grant"), "{err}");
        assert!(p.check(&ctx, Operation::Write, "v").is_err());
        assert!(p.check(&ctx, Operation::Deploy, "v").is_err());

        p.deny_all_agents("sealed policy tampered".into());
        assert!(p.check(&agent(MCP_AGENT), Operation::List, "v").is_err());
        assert!(p
            .check(CallerContext::owner(), Operation::Write, "v")
            .is_ok());
        p.clear_owner_policies();
        assert!(p.check(&agent(MCP_AGENT), Operation::List, "v").is_ok());
    }

    #[test]
    fn owner_mac_detects_any_change_and_wrong_key() {
        let key = [7u8; 32];
        let mac = owner_mac(&key, POLICY_MAC_PURPOSE, b"{}");
        assert!(verify_owner_mac(&key, POLICY_MAC_PURPOSE, b"{}", &mac));
        assert!(!verify_owner_mac(&key, POLICY_MAC_PURPOSE, b"{ }", &mac));
        assert!(!verify_owner_mac(
            &[8u8; 32],
            POLICY_MAC_PURPOSE,
            b"{}",
            &mac
        ));
        assert!(!verify_owner_mac(&key, "human-approval", b"{}", &mac));
        assert!(!verify_owner_mac(&key, POLICY_MAC_PURPOSE, b"{}", "zz"));
    }

    #[test]
    fn sync_rules_match_the_full_tuple() {
        let mut p = PolicyEngine::new();
        p.register_agent(
            "s",
            Some(AgentPolicy {
                sync_rules: vec![SyncRule {
                    vault: "ci".into(),
                    key: "NPM_TOKEN".into(),
                    destination: "org/app".into(),
                    name: None,
                    environment: None,
                    team: None,
                }],
                ..AgentPolicy::default()
            }),
        );
        let ctx = agent("s");
        let base = SyncRequest {
            vault: "ci",
            key: "NPM_TOKEN",
            destination: "org/app",
            name: "NPM_TOKEN",
            environment: None,
            team: None,
        };
        assert!(p.sync_allowed(&ctx, &base).is_ok());
        for req in [
            SyncRequest {
                vault: "prod",
                ..base
            },
            SyncRequest {
                key: "OTHER",
                ..base
            },
            SyncRequest {
                destination: "evil/repo",
                ..base
            },
            SyncRequest {
                name: "DEPLOY_KEY",
                ..base
            },
            SyncRequest {
                environment: Some("production"),
                ..base
            },
            SyncRequest {
                team: Some("t"),
                ..base
            },
        ] {
            assert!(p.sync_allowed(&ctx, &req).is_err(), "{req:?}");
        }
        // No rule at all: nothing may be synced.
        assert!(p.sync_allowed(&agent("other"), &base).is_err());
    }

    #[test]
    fn policy_file_writes_are_private_and_locked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent-policy.json");
        let mut agents = serde_json::Map::new();
        grant_operation(&mut agents, CLI_AGENT, Operation::Run, Some("cf-a")).unwrap();
        with_policy_lock(&path, || save_policy_object(&path, &agents)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            let link = dir.path().join("linked.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(load_policy_object(&link).is_err());
        }
        let loaded = load_policy_object(&path).unwrap();
        assert_eq!(loaded, agents);
        // No temp files are left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn agent_identity_names_are_validated() {
        for ok in ["deploy-bot", "ci_writer", "claude.desktop", "a", "A1"] {
            assert!(validate_agent_identity(ok).is_ok(), "{ok}");
        }
        let long = "a".repeat(MAX_AGENT_IDENTITY_LEN + 1);
        for bad in [
            "",
            "*",
            "-flag",
            ".hidden",
            "has space",
            "a/b",
            "x;y",
            long.as_str(),
        ] {
            assert!(validate_agent_identity(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn configured_identities_make_entries_known() {
        let dir = tempfile::tempdir().unwrap();
        assert!(is_configured_agent_identity(dir.path(), MCP_AGENT));
        assert!(is_configured_agent_identity(dir.path(), "*"));
        assert!(!is_configured_agent_identity(dir.path(), "deploy-bot"));
        record_configured_agent_identity(dir.path(), "deploy-bot").unwrap();
        record_configured_agent_identity(dir.path(), "deploy-bot").unwrap();
        assert!(is_configured_agent_identity(dir.path(), "deploy-bot"));
        assert_eq!(configured_agent_identities(dir.path()), vec!["deploy-bot"]);
        assert!(record_configured_agent_identity(dir.path(), "bad name").is_err());
        // Built-in identities are never recorded.
        record_configured_agent_identity(dir.path(), CLI_AGENT).unwrap();
        assert_eq!(configured_agent_identities(dir.path()), vec!["deploy-bot"]);
    }

    #[test]
    fn named_entries_without_allowed_vaults_are_reported() {
        let raw = br#"{"bot":{"allowed_operations":["list"]},"scoped":{"allowed_vaults":["a"]},"*":{"allowed_operations":["list"]}}"#;
        let (mut agents, missing) = parse_policy_bytes_report(raw, "t").unwrap();
        assert_eq!(missing, vec!["bot".to_string()]);
        // Parsed with the serde default; installing as grants narrows it.
        let bot = agents.iter().find(|a| a.name == "bot").unwrap();
        assert_eq!(bot.allowed_vaults, AllowedVaults::All);
        let warnings = apply_missing_allowed_vaults(&mut agents, &missing);
        assert_eq!(warnings.len(), 1);
        let bot = agents.iter().find(|a| a.name == "bot").unwrap();
        assert_eq!(bot.allowed_vaults, AllowedVaults::List(Vec::new()));
        let star = agents.iter().find(|a| a.name == "*").unwrap();
        assert_eq!(star.allowed_vaults, AllowedVaults::All);
        // Array form is checked too.
        let raw = br#"[{"name":"bot","allowed_operations":["list"]}]"#;
        let (_, missing) = parse_policy_bytes_report(raw, "t").unwrap();
        assert_eq!(missing, vec!["bot".to_string()]);
    }

    #[test]
    fn grant_always_writes_allowed_vaults_without_widening() {
        // A new entry inherits the `*` scope, or the built-in default.
        let mut agents = serde_json::Map::new();
        grant_operation(&mut agents, "bot", Operation::Deploy, Some("cf-a")).unwrap();
        assert_eq!(agents["bot"]["allowed_vaults"], serde_json::json!("*"));
        let mut agents: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(r#"{"*":{"allowed_vaults":["ci"]}}"#).unwrap();
        grant_operation(&mut agents, "bot", Operation::Deploy, None).unwrap();
        assert_eq!(agents["bot"]["allowed_vaults"], serde_json::json!(["ci"]));
        // An existing entry that omitted it (= no vaults) is written as [].
        let mut agents: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(r#"{"bot":{"allowed_operations":["list"]}}"#).unwrap();
        assert!(entry_lacks_allowed_vaults(&agents, "bot"));
        grant_operation(&mut agents, "bot", Operation::Deploy, Some("cf-a")).unwrap();
        assert_eq!(agents["bot"]["allowed_vaults"], serde_json::json!([]));
        assert!(!entry_lacks_allowed_vaults(&agents, "bot"));
        // The `*` entry keeps its implicit default.
        let mut agents = serde_json::Map::new();
        grant_operation(&mut agents, "*", Operation::Deploy, None).unwrap();
        assert!(agents["*"].get("allowed_vaults").is_none());
        // Every grant result loads with an explicit scope.
        let bytes = policy_object_bytes(&agents).unwrap();
        let (_, missing) = parse_policy_bytes_report(&bytes, "t").unwrap();
        assert!(missing.is_empty());
    }

    #[test]
    fn forbid_global_key_applies_to_agents_from_any_layer() {
        let mut p = PolicyEngine::new();
        assert!(!p.forbids_global_key(&agent("bot")));
        p.set_agents(vec![AgentPolicy {
            name: "bot".into(),
            forbid_global_key: true,
            ..AgentPolicy::default()
        }]);
        assert!(p.forbids_global_key(&agent("bot")));
        assert!(!p.forbids_global_key(&agent("other")));
        assert!(!p.forbids_global_key(CallerContext::owner()));
        // A narrow-only layer can add it for every agent through `*`.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("narrow.json");
        std::fs::write(&path, r#"{"*":{"forbid_global_key":true}}"#).unwrap();
        p.load_restrictions(path.to_str().unwrap()).unwrap();
        assert!(p.forbids_global_key(&agent("other")));
        // The flag round-trips through describe() and serialization.
        let entry = AgentPolicy {
            name: "bot".into(),
            forbid_global_key: true,
            ..AgentPolicy::default()
        };
        assert!(entry
            .describe()
            .iter()
            .any(|l| l.contains("global API key")));
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["forbid_global_key"], serde_json::json!(true));
        let plain = serde_json::to_value(AgentPolicy::default()).unwrap();
        assert!(plain.get("forbid_global_key").is_none());
    }

    fn at(ts: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(ts)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    /// Engine with one sealed owner policy, evaluated at a fixed time.
    fn owner_engine(json: serde_json::Value, now: &str) -> PolicyEngine {
        let mut engine = PolicyEngine::new();
        engine.set_owner_policies(
            parse_policy_bytes(json.to_string().as_bytes(), "test").expect("valid policy"),
        );
        engine.set_clock(Some(at(now)));
        engine
    }

    /// Expected decisions, written down independently of the evaluation code.
    /// Columns: agent, operation, vault, target, expected basis.
    #[test]
    fn expected_decision_table() {
        let engine = owner_engine(
            serde_json::json!({
                "docs-agent": {
                    "allowed_vaults": ["docs"],
                    "allowed_operations": ["list", "read_keys"]
                },
                "dev-agent": {
                    "allowed_vaults": ["app-dev"],
                    "allowed_operations": ["list", "read_keys", "write", "cf_api"]
                },
                "deploy-agent": {
                    "allowed_vaults": ["app-prod"],
                    "allowed_operations": ["list", "read_keys", "cf_api"],
                    "scoped_grants": [
                        {"operation": "deploy", "vault": "app-prod", "targets": ["site-staging"]},
                        {"operation": "run", "vault": "app-prod", "expires_at": "2026-12-22T12:00:00Z"},
                        {"operation": "cf_write", "vault": "app-prod", "expires_at": "2026-12-22T09:00:00Z"}
                    ]
                },
                "ci-agent": {
                    "allowed_vaults": ["app-prod"],
                    "allowed_operations": ["list", "deploy", "delete"],
                    "denied_operations": {"app-prod": ["delete"]}
                },
                "*": {
                    "allowed_operations": ["list", "read_keys", "write", "delete", "cf_api"],
                    "denied_operations": {"payroll": "*", "*": ["export_encrypted"]}
                }
            }),
            "2026-12-22T10:00:00Z",
        );
        use DecisionBasis as B;
        use Operation as O;
        #[rustfmt::skip]
        let table: &[(&str, O, &str, Option<&str>, B)] = &[
            // Read-only documentation agent.
            ("docs-agent", O::ReadKeys, "docs", None, B::AgentGrant),
            ("docs-agent", O::Write, "docs", None, B::NotGranted),
            ("docs-agent", O::ReadKeys, "app-prod", None, B::VaultNotAllowed),
            ("docs-agent", O::ReadValue, "docs", None, B::NotGranted),
            // Development agent: its own vault only, no deploy.
            ("dev-agent", O::Write, "app-dev", None, B::AgentGrant),
            ("dev-agent", O::Write, "app-prod", None, B::VaultNotAllowed),
            ("dev-agent", O::Deploy, "app-dev", Some("site-dev"), B::NotGranted),
            // Deployment agent: one target, a window, and an ended window.
            ("deploy-agent", O::Deploy, "app-prod", Some("site-staging"), B::ScopedGrant),
            ("deploy-agent", O::Deploy, "app-prod", Some("site-prod"), B::TargetNotCovered),
            ("deploy-agent", O::Deploy, "app-prod", None, B::TargetNotCovered),
            ("deploy-agent", O::Run, "app-prod", Some("site-prod"), B::ScopedGrant),
            ("deploy-agent", O::CfWrite, "app-prod", None, B::GrantExpired),
            ("deploy-agent", O::Deploy, "app-dev", Some("site-staging"), B::NotGranted),
            // CI identity: a deny rule beats the agent-wide grant.
            ("ci-agent", O::Deploy, "app-prod", Some("site-prod"), B::AgentGrant),
            ("ci-agent", O::Delete, "app-prod", None, B::DenyRule),
            // Deny rules in the default entry reach agents with their own entry.
            ("docs-agent", O::List, "payroll", None, B::DenyRule),
            ("ci-agent", O::ExportEncrypted, "app-prod", None, B::DenyRule),
            // An agent without an entry falls back to the default entry.
            ("someone-else", O::Write, "docs", None, B::AgentGrant),
            ("someone-else", O::Deploy, "docs", None, B::NotGranted),
            ("someone-else", O::Write, "payroll", None, B::DenyRule),
        ];
        for (name, op, vault, target, expected) in table {
            let decision = engine.decide(&agent(name), *op, vault, *target);
            assert_eq!(
                decision.basis,
                *expected,
                "{name} {} {vault} {target:?}: {}",
                op.as_str(),
                decision.reason
            );
            let should_allow = matches!(
                expected,
                B::AgentGrant | B::VaultGrant | B::ScopedGrant | B::BuiltInDefault
            );
            assert_eq!(decision.allowed, should_allow);
            // Only a missing grant for an approvable operation can be filled
            // by an approval: never a read of a stored value, never a write.
            assert_eq!(
                decision.approval_can_help,
                matches!(
                    expected,
                    B::NotGranted | B::VaultNotAllowed | B::GrantExpired | B::TargetNotCovered
                ) && matches!(op, O::Deploy | O::Run | O::CfWrite | O::ExportEncrypted)
            );
            if *expected != B::DenyRule && !should_allow {
                assert!(decision.owner_command.is_some());
            }
        }
        // The owner is never subject to agent rules, not even deny rules.
        let owner = engine.decide(CallerContext::owner(), O::ReadValue, "payroll", None);
        assert_eq!((owner.allowed, owner.basis), (true, B::Owner));
    }

    #[test]
    fn time_limited_grant_ends_exactly_at_its_expiry() {
        let policy = serde_json::json!({
            "mcp-agent": {
                "allowed_vaults": ["site"],
                "allowed_operations": ["list"],
                "scoped_grants": [
                    {"operation": "deploy", "vault": "site", "expires_at": "2026-12-22T10:00:00Z"}
                ]
            }
        });
        let mut engine = owner_engine(policy, "2026-12-22T09:59:59Z");
        let ctx = agent(MCP_AGENT);
        let before = engine.decide(&ctx, Operation::Deploy, "site", None);
        assert!(before.allowed);
        assert_eq!(before.expires_at.as_deref(), Some("2026-12-22T10:00:00Z"));
        for (now, allowed) in [
            ("2026-12-22T10:00:00Z", false),
            ("2026-12-22T10:00:01Z", false),
            ("2026-12-22T09:59:59.999Z", true),
        ] {
            engine.set_clock(Some(at(now)));
            assert_eq!(
                engine.authorize(&ctx, Operation::Deploy, "site").is_ok(),
                allowed,
                "{now}"
            );
        }
        engine.set_clock(Some(at("2026-12-23T00:00:00Z")));
        let denied = engine
            .authorize(&ctx, Operation::Deploy, "site")
            .unwrap_err()
            .to_string();
        assert!(
            denied.contains("expired at 2026-12-22T10:00:00Z"),
            "{denied}"
        );
        assert!(denied.contains("policy grant mcp-agent --op deploy --vault site"));
    }

    #[test]
    fn scoped_grant_editing_replaces_revokes_and_prunes() {
        let mut agents = serde_json::Map::new();
        let grant = |expires: Option<&str>, targets: &[&str]| ScopedGrant {
            operation: Operation::Deploy,
            vault: "site".into(),
            targets: targets.iter().map(|t| t.to_string()).collect(),
            expires_at: expires.map(str::to_string),
        };
        add_scoped_grant(&mut agents, "a", grant(Some("2026-12-22T10:00:00Z"), &[])).unwrap();
        // Same scope: the window is replaced, not duplicated.
        add_scoped_grant(&mut agents, "a", grant(Some("2026-12-22T11:00:00Z"), &[])).unwrap();
        add_scoped_grant(&mut agents, "a", grant(None, &["staging"])).unwrap();
        let list = agents["a"]["scoped_grants"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["expires_at"], "2026-12-22T11:00:00Z");
        // The edited document still parses under the strict schema.
        let raw = policy_object_bytes(&agents).unwrap();
        assert_eq!(
            parse_policy_bytes(&raw, "t").unwrap()[0]
                .scoped_grants
                .len(),
            2
        );

        prune_expired_grants(
            &mut agents,
            at("2026-12-22T11:30:00Z"),
            chrono::Duration::hours(1),
        );
        assert_eq!(agents["a"]["scoped_grants"].as_array().unwrap().len(), 2);
        prune_expired_grants(
            &mut agents,
            at("2026-12-22T12:00:01Z"),
            chrono::Duration::hours(1),
        );
        assert_eq!(agents["a"]["scoped_grants"].as_array().unwrap().len(), 1);

        assert!(revoke_operation(&mut agents, "a", Operation::Deploy).unwrap());
        assert!(agents["a"].get("scoped_grants").is_none());
        // Aliased vault names and malformed expiries are refused.
        let mut bad = grant(None, &[]);
        bad.vault = "cf.prod".into();
        assert!(add_scoped_grant(&mut agents, "a", bad).is_err());
        let raw = br#"{"a":{"allowed_vaults":[],"scoped_grants":[{"operation":"deploy","vault":"site","expires_at":"tomorrow"}]}}"#;
        assert!(parse_policy_bytes(raw, "t")
            .unwrap_err()
            .to_string()
            .contains("RFC 3339"));
    }

    #[test]
    fn deny_rules_are_added_and_removed_without_widening() {
        let mut agents = serde_json::Map::new();
        assert!(deny_operation(&mut agents, "a", Operation::Write, Some("prod")).unwrap());
        assert!(!deny_operation(&mut agents, "a", Operation::Write, Some("prod")).unwrap());
        let raw = policy_object_bytes(&agents).unwrap();
        let mut engine = PolicyEngine::new();
        engine.set_owner_policies(parse_policy_bytes(&raw, "t").unwrap());
        let ctx = agent("a");
        assert!(engine.authorize(&ctx, Operation::Write, "prod").is_err());
        assert!(engine.authorize(&ctx, Operation::Write, "dev").is_ok());
        assert!(engine.authorize(&ctx, Operation::Deploy, "dev").is_err());
        assert!(!remove_deny_rule(&mut agents, "a", Operation::Write, None).unwrap());
        assert!(remove_deny_rule(&mut agents, "a", Operation::Write, Some("prod")).unwrap());
        let raw = policy_object_bytes(&agents).unwrap();
        engine.set_owner_policies(parse_policy_bytes(&raw, "t").unwrap());
        assert!(engine.authorize(&ctx, Operation::Write, "prod").is_ok());
    }

    #[test]
    fn a_deny_rule_for_every_agent_ends_for_every_agent() {
        let mut agents = serde_json::Map::new();
        assert!(deny_operation(&mut agents, "*", Operation::Write, None).unwrap());
        // The new entry starts from `*`, without a copy of its rule.
        grant_operation(&mut agents, "a", Operation::Deploy, Some("prod")).unwrap();
        let mut engine = PolicyEngine::new();
        let mut may_write = |agents: &serde_json::Map<String, serde_json::Value>| {
            let raw = policy_object_bytes(agents).unwrap();
            engine.set_owner_policies(parse_policy_bytes(&raw, "t").unwrap());
            engine
                .authorize(&agent("a"), Operation::Write, "prod")
                .is_ok()
        };
        assert!(!may_write(&agents));
        assert!(remove_deny_rule(&mut agents, "*", Operation::Write, None).unwrap());
        assert!(may_write(&agents));
    }

    #[test]
    fn narrowing_layers_cannot_be_lifted_by_grants_or_approvals() {
        let (_dir, path) = write_policy_file(
            r#"{"mcp-agent":{"allowed_vaults":"*","allowed_operations":["list"],
                "scoped_grants":[{"operation":"cf_write","vault":"site"}]}}"#,
        );
        let mut engine = owner_engine(
            serde_json::json!({"mcp-agent": {
                "allowed_vaults": "*",
                "allowed_operations": ["list", "deploy"]
            }}),
            "2026-12-22T10:00:00Z",
        );
        engine.load_restrictions(&path).unwrap();
        let ctx = agent(MCP_AGENT);
        // The layer adds a grant the owner never made: it must not count.
        let widened = engine.decide(&ctx, Operation::CfWrite, "site", None);
        assert_eq!(widened.basis, DecisionBasis::NotGranted);
        // The layer omits `deploy`: denied, and no approval can lift that.
        let narrowed = engine.decide(&ctx, Operation::Deploy, "site", None);
        assert_eq!(narrowed.basis, DecisionBasis::EnvironmentRestriction);
        assert!(!narrowed.approval_can_help && narrowed.owner_command.is_none());
    }
}
