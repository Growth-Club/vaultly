//! Owner approvals for one fully described operation.
//!
//! An agent without a grant may file a *request*: which operation, on which
//! vault and target, with which material parameters, and why. A request
//! grants nothing. The owner reviews it at a terminal and approves it once,
//! approves it for a limited time, or denies it. The approval is a MAC keyed
//! from the vault key over the request's id, agent, scope, mode and expiry
//! (the same construction that seals `agent-policy.json`), so a process that
//! cannot unlock the vault cannot forge one, and changing any bound field
//! invalidates it. On a paired phone the owner signs the same bytes with a
//! passkey instead (see [`crate::phone`]).
//!
//! When the agent later performs the operation, the engine rebuilds the
//! scope from the real request and the current target metadata. Only an
//! exact match is authorized: another branch, account, script, destination
//! or Wrangler config is a different operation and needs a new approval.
//!
//! Limits. The file holds identifiers, never credential values. A process
//! running as the owner that can also read the stored master password can
//! compute MACs, as for every other owner artifact. A copy of the file from
//! before an approval was used up or revoked is refused because that is also
//! recorded in the hash-chained audit log (see `VaultEngine`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::deploy::{approved_target_script, repository_revision, DeploymentTarget};
use crate::error::{Result, VaultError};
use crate::phone::{Assertion, Phone, PhoneSignature, PhoneStore};
use crate::policy::{
    owner_mac, verify_owner_mac, with_policy_lock, write_private_atomic, Operation, SyncRequest,
};

/// File name inside the store directory.
pub const APPROVALS_FILE: &str = "approvals.json";
/// MAC purpose for operation approvals (separate from policy seals and from
/// the owner's terminal approval).
pub const APPROVAL_MAC_PURPOSE: &str = "operation-approval";
/// A request the owner has not answered expires after this long.
pub const REQUEST_TTL_HOURS: i64 = 24;
/// How long a one-time approval stays usable unless the owner says otherwise.
pub const DEFAULT_ONCE_MINUTES: i64 = 60;
/// Longest approval of either kind.
pub const MAX_APPROVAL_MINUTES: i64 = 24 * 60;
/// Open requests one agent may have, so it cannot bury the owner's queue.
pub const MAX_PENDING_PER_AGENT: usize = 20;
/// Finished records kept for history.
const MAX_FINISHED_RECORDS: usize = 200;
const FINISHED_RETENTION_DAYS: i64 = 30;
/// Longest agent-supplied reason, in characters.
pub const MAX_REASON_CHARS: usize = 300;
const MAX_SCOPE_FIELD_BYTES: usize = 512;

/// The parameter that names the repository commit. One-time approvals are
/// bound to it; approvals for a time window are not, because the owner chose
/// to let the agent iterate on the same target.
const REVISION: &str = "revision";
/// Marks a deployment through a broker: the agent's own OS user made the
/// build, and Vaultly only received the files.
const BUILT_BY: &str = "builtBy";
/// In place of [`REVISION`] there: the commit is what the agent says it is.
const CLAIMED_REVISION: &str = "claimedRevision";

/// Everything that makes one operation different from another. Two requests
/// are the same operation only when every field is equal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OperationScope {
    pub operation: Operation,
    pub vault: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Material parameters by name (project, branch, destination, ...).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
}

impl OperationScope {
    fn new(operation: Operation, vault: &str) -> Self {
        OperationScope {
            operation,
            vault: vault.to_string(),
            target: None,
            params: BTreeMap::new(),
        }
    }

    fn with(mut self, name: &str, value: impl Into<String>) -> Self {
        self.params.insert(name.to_string(), value.into());
        self
    }

    fn with_opt(self, name: &str, value: Option<&str>) -> Self {
        match value {
            Some(value) => self.with(name, value),
            None => self,
        }
    }

    /// Deploying a registered target.
    pub fn deploy(target: &DeploymentTarget) -> Self {
        Self::for_target(Operation::Deploy, target)
            .with("command", &target.build_command)
            .at_revision(target)
    }

    /// Deploying a build that the agent's own OS user made and handed over.
    /// Nothing in the repository is read: `revision` is the agent's claim.
    pub fn handed_over(target: &DeploymentTarget, revision: Option<&str>) -> Self {
        Self::for_target(Operation::Deploy, target)
            .with("command", &target.build_command)
            .with(BUILT_BY, "agent")
            .with_opt(CLAIMED_REVISION, revision)
    }

    /// The same operation on `target` as it is registered and checked out now.
    pub(crate) fn again(&self, target: &DeploymentTarget) -> Self {
        match self.script() {
            Some(script) => Self::exec(target, script),
            None if self.params.contains_key(BUILT_BY) => {
                let claimed = self.params.get(CLAIMED_REVISION);
                Self::handed_over(target, claimed.map(String::as_str))
            }
            None => Self::deploy(target),
        }
    }

    /// Running one approved maintenance script against a target.
    pub fn exec(target: &DeploymentTarget, script: &str) -> Self {
        Self::for_target(Operation::Run, target)
            .with("script", script)
            .at_revision(target)
    }

    /// Add the commit that is checked out. Reads the repository.
    fn at_revision(self, target: &DeploymentTarget) -> Self {
        let revision = repository_revision(Path::new(&target.project_dir));
        self.with_opt(REVISION, revision.as_deref())
    }

    fn for_target(operation: Operation, target: &DeploymentTarget) -> Self {
        // The digest covers every field of the record (pins, output
        // directory, compatibility settings), so a change the named
        // parameters do not show still counts as a different operation.
        let mut identity = target.clone();
        identity.created_at = String::new();
        let digest = serde_json::to_vec(&identity)
            .map(|bytes| blake3::hash(&bytes).to_hex()[..16].to_string())
            .unwrap_or_else(|_| "unavailable".into());
        let mut scope = Self::new(operation, &target.vault)
            .with(
                "provider",
                match target.provider {
                    crate::deploy::DeploymentProvider::Pages => "cloudflare-pages",
                    crate::deploy::DeploymentProvider::Worker => "cloudflare-worker",
                    crate::deploy::DeploymentProvider::Netlify => "netlify",
                },
            )
            .with("account", &target.account_id)
            .with("project", &target.project)
            .with_opt("site", target.site_id.as_deref())
            .with("directory", &target.project_dir)
            .with_opt("branch", target.branch.as_deref())
            .with("targetMetadata", digest);
        if target.allow_create {
            scope = scope.with("mayCreateResources", "true");
        }
        scope.target = Some(target.id.clone());
        scope
    }

    /// Copying one credential into a GitHub Actions secret.
    pub fn github_sync(
        vault: &str,
        key: &str,
        repo: &str,
        name: &str,
        environment: Option<&str>,
    ) -> Self {
        Self::new(Operation::GithubSync, vault)
            .with("key", key)
            .with("destination", format!("github:{repo}"))
            .with("name", name)
            .with_opt("environment", environment)
    }

    /// Copying one credential into a Vercel project environment.
    pub fn vercel_sync(
        vault: &str,
        key: &str,
        project: &str,
        name: &str,
        environment: Option<&str>,
        team: Option<&str>,
    ) -> Self {
        Self::new(Operation::SecretSync, vault)
            .with("key", key)
            .with("destination", format!("vercel:{project}"))
            .with("name", name)
            .with_opt("environment", environment)
            .with_opt("team", team)
    }

    /// Copying one credential to a destination that names its service, such
    /// as `gitlab:acme/web`.
    pub fn secret_copy(
        vault: &str,
        key: &str,
        destination: &str,
        name: &str,
        environment: Option<&str>,
    ) -> Self {
        Self::new(Operation::SecretSync, vault)
            .with("key", key)
            .with("destination", destination)
            .with("name", name)
            .with_opt("environment", environment)
    }

    /// Resetting a password at its provider and storing the new one in the
    /// credentials `keys` of the vault. `role` names the provider, such as
    /// `neon:<project>/<branch>/<role>`.
    pub fn provider_rotation(vault: &str, role: &str, keys: &[&str]) -> Self {
        Self::new(Operation::ProviderRotate, vault)
            .with("destination", role)
            .with("key", keys.join(", "))
    }

    /// Setting or deleting one Worker secret.
    pub fn worker_secret(vault: &str, action: &str, worker: &str, name: &str) -> Self {
        Self::new(Operation::CfWrite, vault)
            .with("action", action)
            .with("destination", format!("cloudflare-worker:{worker}"))
            .with("name", name)
    }

    /// Copying a whole vault out as an encrypted blob.
    pub fn export_encrypted(vault: &str) -> Self {
        Self::new(Operation::ExportEncrypted, vault)
    }

    /// Deleting a whole vault.
    pub fn delete_vault(vault: &str) -> Self {
        Self::new(Operation::DeleteVault, vault)
    }

    /// The approved maintenance script, for `run` scopes.
    pub fn script(&self) -> Option<&str> {
        self.params.get("script").map(String::as_str)
    }

    /// What a grant that is limited to named targets has to name: the
    /// deployment target, or the role whose password is rotated.
    pub fn grant_target(&self) -> Option<&str> {
        match self.operation {
            Operation::ProviderRotate => self.params.get("destination").map(String::as_str),
            _ => self.target.as_deref(),
        }
    }

    /// The outbound copy this scope describes, for the sync-rule check.
    pub fn sync_request(&self) -> Option<SyncRequest<'_>> {
        if !matches!(
            self.operation,
            Operation::GithubSync | Operation::SecretSync
        ) {
            return None;
        }
        let param = |name: &str| self.params.get(name).map(String::as_str);
        // Rules for the first two services name only the project. Every other
        // destination keeps its service, so no rule can fit two of them.
        let destination = param("destination")?;
        let destination = destination
            .strip_prefix("github:")
            .or_else(|| destination.strip_prefix("vercel:"))
            .unwrap_or(destination);
        Some(SyncRequest {
            vault: &self.vault,
            key: param("key")?,
            destination,
            name: param("name")?,
            environment: param("environment"),
            team: param("team"),
        })
    }

    /// Whether the approved script publishes the site itself.
    pub(crate) fn publishes_by_script(&self) -> bool {
        self.script()
            .and_then(approved_target_script)
            .is_some_and(|script| script.publishes)
    }

    /// Whether the operation's own steps call the Cloudflare API, so its
    /// approval also covers those fixed requests.
    pub(crate) fn uses_cloudflare(&self) -> bool {
        matches!(
            self.operation,
            Operation::Deploy | Operation::Run | Operation::CfWrite
        )
    }

    /// Repository commit recorded with the scope, when there was one.
    pub fn revision(&self) -> Option<&str> {
        self.params.get(REVISION).map(String::as_str)
    }

    /// The commit an agent says it built, for a build that it hands over.
    pub(crate) fn claimed_revision(&self) -> Option<&str> {
        self.params.get(CLAIMED_REVISION).map(String::as_str)
    }

    /// What would happen at the provider or outside this machine, in plain
    /// words for the owner's review.
    pub fn side_effects(&self) -> Vec<String> {
        let param = |name: &str| self.params.get(name).map(String::as_str).unwrap_or("?");
        // The commit alone would promise too much: nothing pins the files.
        let files = "Uses the files as they are at that moment, uncommitted changes included";
        match self.operation {
            Operation::Deploy => {
                let handed_over = self.params.contains_key(BUILT_BY);
                let mut effects = vec![if handed_over {
                    format!(
                        "Takes finished files from the agent, which is to build them with `{}` in {}",
                        param("command"),
                        param("directory"),
                    )
                } else {
                    format!(
                        "Runs `{}` in {}, without credentials",
                        param("command"),
                        param("directory"),
                    )
                }];
                effects.push(if param("provider") == "cloudflare-worker" {
                    format!(
                        "Runs the repository's deploy step for Cloudflare Worker '{}', with the scoped Cloudflare credentials",
                        param("project")
                    )
                } else if param("provider") == "netlify" {
                    format!(
                        "Uploads the result to Netlify site '{}', which then serves it to everybody",
                        param("project")
                    )
                } else {
                    let branch = self
                        .params
                        .get("branch")
                        .map(|branch| format!(", branch '{branch}'"))
                        .unwrap_or_default();
                    format!(
                        "Uploads the result to Cloudflare Pages project '{}'{branch}",
                        param("project")
                    )
                });
                effects.push(if handed_over {
                    let commit = match self.params.get(CLAIMED_REVISION) {
                        Some(commit) => format!("commit {commit}"),
                        None => "a commit it did not name".into(),
                    };
                    format!("Vaultly cannot check what the files were built from. That it is {commit} is the agent's statement")
                } else {
                    files.into()
                });
                if self.params.contains_key("mayCreateResources") {
                    effects.push(
                        "May create the project and the D1/R2 storage its Wrangler config declares"
                            .into(),
                    );
                }
                effects
            }
            Operation::Run => {
                let mut effects = vec![format!(
                    "Runs the repository's `npm run {}` in {} with the scoped Cloudflare credentials",
                    param("script"),
                    param("directory")
                )];
                if let Some(script) = approved_target_script(param("script")) {
                    effects.push(script.description.into());
                }
                effects.push(files.into());
                effects
            }
            Operation::GithubSync | Operation::SecretSync => vec![format!(
                "Copies the value of '{}' to {} as '{}'; Vaultly cannot take it back",
                param("key"),
                param("destination"),
                param("name")
            )],
            Operation::ProviderRotate => vec![
                format!(
                    "Resets the password of {} at the provider: the old one stops working and open connections are dropped",
                    param("destination")
                ),
                format!(
                    "Stores the new password in {}, without showing it; the previous version stays in the history",
                    param("key")
                ),
                "Everything else that uses the old password needs the new one".into(),
            ],
            Operation::CfWrite => {
                let mut effects = vec![format!(
                    "Will {} secret '{}' of {}; Cloudflare cannot give the previous value back",
                    param("action"),
                    param("name"),
                    param("destination")
                )];
                if param("action") == "set" {
                    effects
                        .push("The agent supplies the new value; it is not recorded here".into());
                }
                effects
            }
            Operation::ExportEncrypted => {
                vec!["Copies every value of the vault out as an encrypted blob".into()]
            }
            _ => Vec::new(),
        }
    }

    /// Names of the fields that differ from `other`, with both values, for a
    /// person. `ignore_revision` skips the repository commit.
    pub fn differences(&self, other: &OperationScope, ignore_revision: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut diff = |name: &str, a: Option<&str>, b: Option<&str>| {
            if a != b {
                out.push(format!(
                    "{name} was {}, is {}",
                    a.map_or("absent".into(), |v| format!("'{v}'")),
                    b.map_or("absent".into(), |v| format!("'{v}'"))
                ));
            }
        };
        diff(
            "operation",
            Some(self.operation.as_str()),
            Some(other.operation.as_str()),
        );
        diff("vault", Some(&self.vault), Some(&other.vault));
        diff("target", self.target.as_deref(), other.target.as_deref());
        let names: std::collections::BTreeSet<&String> =
            self.params.keys().chain(other.params.keys()).collect();
        for name in names {
            if ignore_revision && [REVISION, CLAIMED_REVISION].contains(&name.as_str()) {
                continue;
            }
            diff(
                name,
                self.params.get(name).map(String::as_str),
                other.params.get(name).map(String::as_str),
            );
        }
        out
    }

    /// Same operation, vault, target, script and destination: the request an
    /// owner would recognize as "the same thing", even if a detail changed.
    fn same_subject(&self, other: &OperationScope) -> bool {
        self.operation == other.operation
            && self.vault == other.vault
            && self.target == other.target
            && ["script", "destination", "name", "key"]
                .iter()
                .all(|p| self.params.get(*p) == other.params.get(*p))
    }

    /// Refuse values that could mislead the owner's terminal (control and
    /// bidirectional-override characters) or bloat the file.
    fn validate(&self) -> Result<()> {
        if !crate::policy::is_canonical_vault_name(&self.vault) {
            return Err(VaultError::InvalidVaultName(self.vault.clone()));
        }
        let fields = self
            .target
            .iter()
            .chain(self.params.keys())
            .chain(self.params.values());
        for field in fields {
            if field.len() > MAX_SCOPE_FIELD_BYTES || field.chars().any(misleading_char) {
                return Err(VaultError::InvalidRequest(
                    "an approval request field is too long or contains control characters".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Characters that can rewrite or reorder terminal text.
pub(crate) fn misleading_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Clean an agent- or owner-supplied note for storage and display.
fn clean_note(text: &str) -> Option<String> {
    let cleaned: String = text
        .chars()
        .map(|c| if misleading_char(c) { ' ' } else { c })
        .collect();
    let cleaned = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    (!cleaned.is_empty()).then(|| cleaned.chars().take(MAX_REASON_CHARS).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Authorizes one operation, then it is used up.
    Once,
    /// Authorizes repeated operations with the same scope until it expires.
    Until,
}

/// Stored state of a record. `Expired` is computed, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Cancelled,
    Used,
    Revoked,
    Expired,
}

impl ApprovalStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ApprovalStatus::Pending => "pending",
            ApprovalStatus::Approved => "approved",
            ApprovalStatus::Denied => "denied",
            ApprovalStatus::Cancelled => "cancelled",
            ApprovalStatus::Used => "used",
            ApprovalStatus::Revoked => "revoked",
            ApprovalStatus::Expired => "expired",
        }
    }
}

/// One request and, once answered, the owner's decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalRecord {
    pub id: String,
    pub agent: String,
    pub scope: OperationScope,
    /// Text supplied by the agent. Never verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub requested_at: String,
    pub status: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<ApprovalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_at: Option<String>,
    /// End of the request (pending) or of the approval (approved).
    pub expires_at: String,
    /// The owner's note on a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Operation id that last used the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    /// In place of `mac`: the owner approved on a paired phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<PhoneSignature>,
}

/// An approval that waits for a phone to sign it.
#[derive(Debug, Clone)]
pub struct UnsignedApproval {
    record: ApprovalRecord,
}

impl UnsignedApproval {
    pub fn record(&self) -> &ApprovalRecord {
        &self.record
    }

    /// How long the approval lasts.
    pub(crate) fn minutes(&self) -> i64 {
        let at = |text: Option<&str>| text.and_then(parse_ts);
        at(Some(&self.record.expires_at))
            .zip(at(self.record.decided_at.as_deref()))
            .map_or(0, |(end, start)| (end - start).num_minutes())
    }

    /// What the phone signs.
    pub fn challenge(&self) -> Result<[u8; 32]> {
        self.record.phone_challenge()
    }
}

impl ApprovalRecord {
    /// The status at `now`, with expiry applied.
    pub fn status_at(&self, now: DateTime<Utc>) -> ApprovalStatus {
        match self.status {
            ApprovalStatus::Pending | ApprovalStatus::Approved
                if parse_ts(&self.expires_at).is_none_or(|at| at <= now) =>
            {
                ApprovalStatus::Expired
            }
            status => status,
        }
    }

    /// The record as front ends show it: what was asked, what it would do
    /// and what was decided. No credential value exists in it.
    pub fn view(&self, now: DateTime<Utc>) -> serde_json::Value {
        let mut details = self.scope.params.clone();
        // A digest for comparison, not for people.
        details.remove("targetMetadata");
        let mut out = serde_json::json!({
            "id": self.id,
            "agent": self.agent,
            "status": self.status_at(now).as_str(),
            "operation": self.scope.operation.as_str(),
            "vault": self.scope.vault,
            "details": details,
            "sideEffects": self.scope.side_effects(),
            "requestedAt": self.requested_at,
            "expiresAt": self.expires_at,
        });
        for (name, value) in [
            ("target", &self.scope.target),
            ("reason", &self.reason),
            ("decidedAt", &self.decided_at),
            ("ownerNote", &self.note),
            ("usedBy", &self.used_by),
            (
                "approvedOnPhone",
                &self.signature.as_ref().map(|by| by.phone.clone()),
            ),
        ] {
            if let Some(value) = value {
                out[name] = value.as_str().into();
            }
        }
        if let Some(mode) = self.mode {
            out["mode"] = match mode {
                ApprovalMode::Once => "once",
                ApprovalMode::Until => "until",
            }
            .into();
        }
        out
    }

    /// The bytes the owner's MAC covers.
    fn signed_data(&self) -> Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Signed<'a> {
            v: u32,
            id: &'a str,
            agent: &'a str,
            scope: &'a OperationScope,
            mode: Option<ApprovalMode>,
            decided_at: Option<&'a str>,
            expires_at: &'a str,
        }
        Ok(serde_json::to_vec(&Signed {
            v: 1,
            id: &self.id,
            agent: &self.agent,
            scope: &self.scope,
            mode: self.mode,
            decided_at: self.decided_at.as_deref(),
            expires_at: &self.expires_at,
        })?)
    }

    /// Identifies what is asked and by whom, to notice that a request is not
    /// the one that was shown.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let asked = serde_json::json!([self.id, self.agent, self.scope]);
        hex::encode(Sha256::digest(asked.to_string()))
    }

    /// The digest a phone signs. It covers the bytes the owner's MAC covers.
    fn phone_challenge(&self) -> Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(b"vaultly/approval-on-a-phone/v1/");
        hash.update(self.signed_data()?);
        Ok(hash.finalize().into())
    }

    /// Whether one of `phones` signed this record.
    fn signed_by_phone(&self, phones: &[Phone]) -> bool {
        let Some(by) = &self.signature else {
            return false;
        };
        let phone = phones.iter().find(|phone| phone.id == by.phone);
        phone
            .zip(self.phone_challenge().ok())
            .is_some_and(|(phone, challenge)| phone.verify(&challenge, &by.assertion).is_ok())
    }

    /// The paired phone that approved this, if one did.
    pub fn approved_on(&self) -> Option<&str> {
        self.signature.as_ref().map(|by| by.phone.as_str())
    }

    /// Why this record does not authorize `scope` for `agent` at `now`, or
    /// `None` when it does. The MAC is checked first: nothing else in the
    /// file can be trusted without it.
    fn refusal(
        &self,
        agent: &str,
        scope: &OperationScope,
        key: &[u8],
        phones: &[Phone],
        now: DateTime<Utc>,
    ) -> Option<String> {
        match self.status_at(now) {
            ApprovalStatus::Approved => {}
            ApprovalStatus::Expired => return Some(format!("expired at {}", self.expires_at)),
            other => return Some(format!("is {}", other.as_str())),
        }
        let sealed = self
            .mac
            .as_deref()
            .zip(self.signed_data().ok())
            .is_some_and(|(mac, data)| verify_owner_mac(key, APPROVAL_MAC_PURPOSE, &data, mac));
        if !sealed && !self.signed_by_phone(phones) {
            return Some("was not signed by this vault's owner".into());
        }
        if self.agent != agent {
            return Some(format!("belongs to agent '{}'", self.agent));
        }
        let differences = self
            .scope
            .differences(scope, self.mode == Some(ApprovalMode::Until));
        (!differences.is_empty()).then(|| format!("does not match: {}", differences.join("; ")))
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalFile {
    version: u32,
    records: Vec<ApprovalRecord>,
}

/// Result of looking for an approval that authorizes an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalMatch {
    Usable(Box<ApprovalRecord>),
    /// The newest record about the same subject and why it does not apply.
    Refused {
        id: String,
        why: String,
    },
    None,
}

/// The `approvals.json` file of one store.
#[derive(Debug, Clone)]
pub struct ApprovalStore {
    path: PathBuf,
}

impl ApprovalStore {
    pub fn new(store_dir: &Path) -> Self {
        ApprovalStore {
            path: store_dir.join(APPROVALS_FILE),
        }
    }

    /// Every record, oldest first. A missing file is an empty list; an
    /// unreadable or malformed one is an error, so callers fail closed.
    pub fn load(&self) -> Result<Vec<ApprovalRecord>> {
        match std::fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
            Ok(_) => crate::policy::check_policy_file_safety(&self.path)?,
        }
        let raw = std::fs::read(&self.path)?;
        let file: ApprovalFile = serde_json::from_slice(&raw).map_err(|e| {
            VaultError::ConfigCorrupt(format!("approvals file '{}': {e}", self.path.display()))
        })?;
        if file.version != 1 {
            return Err(VaultError::ConfigCorrupt(format!(
                "approvals file '{}' has unsupported version {}",
                self.path.display(),
                file.version
            )));
        }
        Ok(file.records)
    }

    pub fn get(&self, id: &str) -> Result<ApprovalRecord> {
        self.load()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| unknown_id(id))
    }

    fn update<T>(&self, f: impl FnOnce(&mut Vec<ApprovalRecord>) -> Result<T>) -> Result<T> {
        with_policy_lock(&self.path, || {
            let mut records = self.load()?;
            let out = f(&mut records)?;
            let mut json = serde_json::to_vec_pretty(&ApprovalFile {
                version: 1,
                records,
            })?;
            json.push(b'\n');
            write_private_atomic(&self.path, &json)?;
            Ok(out)
        })
    }

    #[cfg(test)]
    pub(crate) fn update_for_tests(&self, f: impl FnOnce(&mut Vec<ApprovalRecord>)) -> Result<()> {
        self.update(|records| {
            f(records);
            Ok(())
        })
    }

    /// File a request, or return the open one for the same agent and scope.
    /// The boolean says whether a new request was created.
    pub fn request(
        &self,
        agent: &str,
        scope: OperationScope,
        reason: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(ApprovalRecord, bool)> {
        scope.validate()?;
        let reason = reason.and_then(clean_note);
        self.update(|records| {
            prune(records, now);
            if let Some(open) = records.iter().find(|r| {
                r.agent == agent
                    && r.status_at(now) == ApprovalStatus::Pending
                    && r.scope == scope
            }) {
                return Ok((open.clone(), false));
            }
            let pending = records
                .iter()
                .filter(|r| r.agent == agent && r.status_at(now) == ApprovalStatus::Pending)
                .count();
            if pending >= MAX_PENDING_PER_AGENT {
                return Err(VaultError::RateLimit(format!(
                    "agent '{agent}' already has {pending} open approval requests; cancel some or wait for the owner"
                )));
            }
            let record = ApprovalRecord {
                id: new_id("apr"),
                agent: agent.to_string(),
                scope,
                reason,
                requested_at: ts(now),
                status: ApprovalStatus::Pending,
                mode: None,
                decided_at: None,
                expires_at: ts(now + Duration::hours(REQUEST_TTL_HOURS)),
                note: None,
                used_by: None,
                used_at: None,
                mac: None,
                signature: None,
            };
            records.push(record.clone());
            Ok((record, true))
        })
    }

    /// Owner decision: approve the pending request the owner was `shown`, for
    /// `minutes`. Refused when the stored one asks for something else by now.
    /// The caller must have verified the owner; `key` is the vault key.
    pub fn approve(
        &self,
        shown: &ApprovalRecord,
        mode: ApprovalMode,
        minutes: i64,
        key: &[u8],
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord> {
        if !(1..=MAX_APPROVAL_MINUTES).contains(&minutes) {
            return Err(VaultError::InvalidRequest(format!(
                "an approval lasts between 1 and {MAX_APPROVAL_MINUTES} minutes"
            )));
        }
        self.decide(&shown.id, now, |record| {
            if (&record.agent, &record.scope) != (&shown.agent, &shown.scope) {
                return Err(VaultError::InvalidRequest(format!(
                    "request '{}' changed after it was shown; look at it again",
                    shown.id
                )));
            }
            record.status = ApprovalStatus::Approved;
            record.mode = Some(mode);
            record.decided_at = Some(ts(now));
            record.expires_at = ts(now + Duration::minutes(minutes));
            record.mac = Some(owner_mac(key, APPROVAL_MAC_PURPOSE, &record.signed_data()?));
            Ok(())
        })
    }

    /// The approval of the pending request the owner was `shown`, for a phone
    /// to sign. Nothing is stored.
    pub fn unsigned(
        &self,
        shown: &ApprovalRecord,
        mode: ApprovalMode,
        minutes: i64,
        now: DateTime<Utc>,
    ) -> Result<UnsignedApproval> {
        let mut record = self.get(&shown.id)?;
        if record.status_at(now) != ApprovalStatus::Pending {
            return Err(not_pending(&record, now));
        }
        if (&record.agent, &record.scope) != (&shown.agent, &shown.scope) {
            return Err(VaultError::InvalidRequest(format!(
                "request '{}' changed after it was shown; look at it again",
                shown.id
            )));
        }
        record.status = ApprovalStatus::Approved;
        record.mode = Some(mode);
        record.decided_at = Some(ts(now));
        record.expires_at = ts(now + Duration::minutes(minutes));
        Ok(UnsignedApproval { record })
    }

    /// Store an approval with the phone's signature. The caller has checked
    /// it; it is checked again, against the sealed list of phones, each time
    /// an agent uses the approval.
    pub fn approve_signed(
        &self,
        approval: &UnsignedApproval,
        phone: &Phone,
        assertion: &Assertion,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord> {
        let approved = &approval.record;
        self.decide(&approved.id, now, |record| {
            if (&record.agent, &record.scope) != (&approved.agent, &approved.scope) {
                return Err(VaultError::InvalidRequest(format!(
                    "request '{}' changed after it was shown; look at it again",
                    approved.id
                )));
            }
            *record = approved.clone();
            record.signature = Some(PhoneSignature {
                phone: phone.id.clone(),
                assertion: assertion.clone(),
            });
            Ok(())
        })
    }

    /// The owner's phones, when one of `records` needs them.
    fn phones_for(&self, records: &[ApprovalRecord], key: &[u8]) -> Vec<Phone> {
        if records.iter().all(|record| record.signature.is_none()) {
            return Vec::new();
        }
        // A list that cannot be read contains nobody the owner paired.
        let dir = self.path.parent().unwrap_or(Path::new(""));
        PhoneStore::new(dir).sealed(key).unwrap_or_default()
    }

    /// Owner decision: refuse a pending request.
    pub fn deny(&self, id: &str, note: Option<&str>, now: DateTime<Utc>) -> Result<ApprovalRecord> {
        self.decide(id, now, |record| {
            record.status = ApprovalStatus::Denied;
            record.decided_at = Some(ts(now));
            record.note = note.and_then(clean_note);
            Ok(())
        })
    }

    fn decide(
        &self,
        id: &str,
        now: DateTime<Utc>,
        f: impl FnOnce(&mut ApprovalRecord) -> Result<()>,
    ) -> Result<ApprovalRecord> {
        self.update(|records| {
            let record = find_mut(records, id)?;
            match record.status_at(now) {
                ApprovalStatus::Pending => {}
                _ => return Err(not_pending(record, now)),
            }
            f(record)?;
            Ok(record.clone())
        })
    }

    /// Withdraw a pending request (its agent, or the owner).
    pub fn cancel(
        &self,
        id: &str,
        agent: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord> {
        self.update(|records| {
            let record = find_mut(records, id)?;
            if agent.is_some_and(|agent| record.agent != agent) {
                return Err(unknown_id(id));
            }
            if record.status_at(now) != ApprovalStatus::Pending {
                return Err(VaultError::InvalidRequest(format!(
                    "approval request '{id}' is {}, not pending",
                    record.status_at(now).as_str()
                )));
            }
            record.status = ApprovalStatus::Cancelled;
            Ok(record.clone())
        })
    }

    /// End an approval immediately. Needs no key: it only removes access.
    pub fn revoke(&self, id: &str, agent: Option<&str>) -> Result<ApprovalRecord> {
        self.update(|records| {
            let record = find_mut(records, id)?;
            if agent.is_some_and(|agent| record.agent != agent) {
                return Err(unknown_id(id));
            }
            match record.status {
                // A used one-time approval still covers its running
                // operation until the next check; revoking stops that too.
                ApprovalStatus::Approved | ApprovalStatus::Used => {
                    record.status = ApprovalStatus::Revoked;
                    record.mac = None;
                    record.signature = None;
                    Ok(record.clone())
                }
                other => Err(VaultError::InvalidRequest(format!(
                    "approval '{id}' is {}, so there is nothing to revoke",
                    other.as_str()
                ))),
            }
        })
    }

    /// End every approval and withdraw every open request (killswitch, or
    /// the owner's `approvals revoke --all`). Returns how many changed. A
    /// used one-time approval may still cover a running operation, so it ends
    /// too, as in [`revoke`](Self::revoke).
    pub fn revoke_all(&self, now: DateTime<Utc>) -> Result<usize> {
        if std::fs::symlink_metadata(&self.path).is_err() {
            return Ok(0);
        }
        self.update(|records| {
            let mut changed = 0;
            for record in records.iter_mut() {
                let next = match record.status {
                    ApprovalStatus::Pending => ApprovalStatus::Cancelled,
                    ApprovalStatus::Approved => ApprovalStatus::Revoked,
                    ApprovalStatus::Used
                        if parse_ts(&record.expires_at).is_some_and(|at| at > now) =>
                    {
                        ApprovalStatus::Revoked
                    }
                    _ => continue,
                };
                record.status = next;
                record.mac = None;
                record.signature = None;
                changed += 1;
            }
            Ok(changed)
        })
    }

    /// The approval that authorizes `scope` for `agent`, if any.
    pub fn find(
        &self,
        agent: &str,
        scope: &OperationScope,
        key: &[u8],
        now: DateTime<Utc>,
    ) -> Result<ApprovalMatch> {
        let records = self.load()?;
        let phones = self.phones_for(&records, key);
        let mut refused = None;
        for record in records
            .iter()
            .rev()
            .filter(|r| r.agent == agent && r.scope.same_subject(scope))
        {
            match record.refusal(agent, scope, key, &phones, now) {
                None => return Ok(ApprovalMatch::Usable(Box::new(record.clone()))),
                Some(why) => {
                    refused.get_or_insert(ApprovalMatch::Refused {
                        id: record.id.clone(),
                        why,
                    });
                }
            }
        }
        Ok(refused.unwrap_or(ApprovalMatch::None))
    }

    /// Record the use of an approval, atomically: under the file lock the
    /// record is checked again, and a one-time approval becomes `used`, so
    /// two concurrent operations can never both spend it.
    pub fn use_once(
        &self,
        id: &str,
        agent: &str,
        scope: &OperationScope,
        operation_id: &str,
        key: &[u8],
        now: DateTime<Utc>,
    ) -> Result<ApprovalRecord> {
        self.update(|records| {
            let phones = self.phones_for(records, key);
            let record = find_mut(records, id)?;
            if let Some(why) = record.refusal(agent, scope, key, &phones, now) {
                return Err(VaultError::Policy(format!("approval '{id}' {why}")));
            }
            if record.mode == Some(ApprovalMode::Once) {
                record.status = ApprovalStatus::Used;
            }
            record.used_by = Some(operation_id.to_string());
            record.used_at = Some(ts(now));
            Ok(record.clone())
        })
    }

    /// Whether the approval that authorized a running operation still stands
    /// at `now`: not revoked, not expired, and, for a one-time approval,
    /// spent by this very operation. An approval that ends while a build is
    /// running therefore stops the operation before anything is published.
    pub fn still_stands(&self, id: &str, operation_id: &str, now: DateTime<Utc>) -> Result<bool> {
        let record = self.get(id)?;
        let in_time = parse_ts(&record.expires_at).is_some_and(|at| at > now);
        Ok(in_time
            && match record.status {
                ApprovalStatus::Used => record.used_by.as_deref() == Some(operation_id),
                ApprovalStatus::Approved => record.mode == Some(ApprovalMode::Until),
                _ => false,
            })
    }
}

fn not_pending(record: &ApprovalRecord, now: DateTime<Utc>) -> VaultError {
    VaultError::InvalidRequest(format!(
        "approval request '{}' is {}, not pending; the agent must file a new one",
        record.id,
        record.status_at(now).as_str()
    ))
}

fn unknown_id(id: &str) -> VaultError {
    VaultError::InvalidRequest(format!("no approval request with id '{id}'"))
}

fn find_mut<'a>(records: &'a mut [ApprovalRecord], id: &str) -> Result<&'a mut ApprovalRecord> {
    records
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| unknown_id(id))
}

/// Drop finished records beyond the retention period and count.
fn prune(records: &mut Vec<ApprovalRecord>, now: DateTime<Utc>) {
    let open = |r: &ApprovalRecord| {
        matches!(
            r.status_at(now),
            ApprovalStatus::Pending | ApprovalStatus::Approved
        )
    };
    let cutoff = now - Duration::days(FINISHED_RETENTION_DAYS);
    records.retain(|r| open(r) || parse_ts(&r.requested_at).is_some_and(|at| at > cutoff));
    let mut excess = records
        .iter()
        .filter(|r| !open(r))
        .count()
        .saturating_sub(MAX_FINISHED_RECORDS);
    records.retain(|r| {
        if excess > 0 && !open(r) {
            excess -= 1;
            return false;
        }
        true
    });
}

fn parse_ts(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(|at| at.with_timezone(&Utc))
}

fn ts(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// A short random identifier such as `apr_3f9c...` (64 random bits).
pub fn new_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"synthetic-test-key-synthetic-test";

    fn at(text: &str) -> DateTime<Utc> {
        parse_ts(text).unwrap()
    }

    fn store() -> (crate::test_support::TestDir, ApprovalStore) {
        let dir = crate::test_support::test_dir("approvals");
        let store = ApprovalStore::new(&dir);
        (dir, store)
    }

    fn scope(branch: &str) -> OperationScope {
        let mut scope = OperationScope::new(Operation::Deploy, "site-prod")
            .with("project", "site")
            .with("branch", branch)
            .with(REVISION, "1111111");
        scope.target = Some("site".into());
        scope
    }

    #[test]
    fn one_time_approval_works_once_for_the_exact_scope() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let (request, created) = store
            .request("mcp-agent", scope("main"), Some("ship the fix"), t0)
            .unwrap();
        assert!(created && request.status == ApprovalStatus::Pending);
        // A request authorizes nothing.
        assert!(matches!(
            store.find("mcp-agent", &scope("main"), KEY, t0).unwrap(),
            ApprovalMatch::Refused { .. }
        ));
        store
            .approve(&request, ApprovalMode::Once, 30, KEY, t0)
            .unwrap();
        let ApprovalMatch::Usable(found) =
            store.find("mcp-agent", &scope("main"), KEY, t0).unwrap()
        else {
            panic!("approval should match");
        };
        // Another agent, another branch, another revision: all refused.
        assert_eq!(
            store.find("cli-agent", &scope("main"), KEY, t0).unwrap(),
            ApprovalMatch::None
        );
        let ApprovalMatch::Refused { why, .. } =
            store.find("mcp-agent", &scope("dev"), KEY, t0).unwrap()
        else {
            panic!("another branch must not match");
        };
        assert!(why.contains("branch was 'main', is 'dev'"), "{why}");
        let mut newer = scope("main");
        newer.params.insert(REVISION.into(), "2222222".into());
        assert!(matches!(
            store.find("mcp-agent", &newer, KEY, t0).unwrap(),
            ApprovalMatch::Refused { .. }
        ));

        store
            .use_once(&found.id, "mcp-agent", &scope("main"), "op_1", KEY, t0)
            .unwrap();
        assert!(store.still_stands(&found.id, "op_1", t0).unwrap());
        assert!(!store.still_stands(&found.id, "op_2", t0).unwrap());
        // It stops covering its own operation once the window closes.
        assert!(!store
            .still_stands(&found.id, "op_1", at("2026-12-22T10:30:00Z"))
            .unwrap());
        let again = store
            .use_once(&found.id, "mcp-agent", &scope("main"), "op_2", KEY, t0)
            .unwrap_err()
            .to_string();
        assert!(again.contains("is used"), "{again}");
    }

    #[test]
    fn the_owner_learns_that_uncommitted_changes_are_used_too() {
        let mut script = scope("main").with("script", "smoke");
        script.operation = Operation::Run;
        for scope in [scope("main"), script] {
            let effects = scope.side_effects().join("\n");
            assert!(
                effects.contains("uncommitted changes included"),
                "{effects}"
            );
        }
    }

    #[test]
    fn time_window_allows_new_revisions_until_it_expires() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let (request, _) = store.request("a", scope("main"), None, t0).unwrap();
        store
            .approve(&request, ApprovalMode::Until, 30, KEY, t0)
            .unwrap();
        let mut newer = scope("main");
        newer.params.insert(REVISION.into(), "2222222".into());
        for operation in ["op_1", "op_2"] {
            store
                .use_once(&request.id, "a", &newer, operation, KEY, t0)
                .unwrap();
        }
        // Still bound to everything except the commit.
        assert!(matches!(
            store.find("a", &scope("dev"), KEY, t0).unwrap(),
            ApprovalMatch::Refused { .. }
        ));
        let end = at("2026-12-22T10:30:00Z");
        let ApprovalMatch::Refused { why, .. } = store.find("a", &newer, KEY, end).unwrap() else {
            panic!("expired approval must not match");
        };
        assert!(why.contains("expired"), "{why}");
        assert_eq!(
            store.get(&request.id).unwrap().status_at(end),
            ApprovalStatus::Expired
        );
    }

    #[test]
    fn editing_the_file_cannot_create_or_widen_an_approval() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let (request, _) = store.request("a", scope("main"), None, t0).unwrap();
        // Forged: status flipped by hand, no MAC.
        store
            .update(|records| {
                records[0].status = ApprovalStatus::Approved;
                records[0].mode = Some(ApprovalMode::Until);
                Ok(())
            })
            .unwrap();
        let ApprovalMatch::Refused { why, .. } = store.find("a", &scope("main"), KEY, t0).unwrap()
        else {
            panic!("an unsigned approval must not match");
        };
        assert!(why.contains("not signed"), "{why}");
        store
            .update(|records| {
                records[0].status = ApprovalStatus::Pending;
                records[0].mode = None;
                Ok(())
            })
            .unwrap();
        store
            .approve(&request, ApprovalMode::Once, 5, KEY, t0)
            .unwrap();
        // Any edit of a signed field breaks the MAC: window, mode, agent, scope.
        type Edit = fn(&mut ApprovalRecord);
        let edits: [Edit; 4] = [
            |r| r.expires_at = "2027-01-01T00:00:00Z".into(),
            |r| r.mode = Some(ApprovalMode::Until),
            |r| r.agent = "b".into(),
            |r| {
                r.scope.params.insert("branch".into(), "dev".into());
            },
        ];
        let signed = store.get(&request.id).unwrap();
        for edit in edits {
            let mut forged = signed.clone();
            edit(&mut forged);
            let refusal = forged.refusal(&forged.agent, &forged.scope, KEY, &[], t0);
            assert!(refusal.is_some_and(|why| why.contains("not signed")));
        }
        // Another store's key does not validate it either.
        assert!(signed
            .refusal("a", &scope("main"), b"another-key", &[], t0)
            .is_some());
        assert!(signed.refusal("a", &scope("main"), KEY, &[], t0).is_none());
    }

    #[test]
    fn only_the_request_that_was_shown_can_be_approved() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let shown = store.request("a", scope("main"), None, t0).unwrap().0;
        // Another process edits the pending request in the file meanwhile.
        store
            .update(|records| {
                records[0].scope = scope("other");
                Ok(())
            })
            .unwrap();
        let refused = store
            .approve(&shown, ApprovalMode::Once, 5, KEY, t0)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("changed after it was shown"), "{refused}");
        let stored = store.get(&shown.id).unwrap();
        assert_eq!(stored.status, ApprovalStatus::Pending);
    }

    #[test]
    fn revoke_deny_cancel_and_expiry_end_a_request_for_good() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let file = |branch: &str| store.request("a", scope(branch), None, t0).unwrap().0.id;
        let approve =
            |id: &str, mode, now| store.approve(&store.get(id).unwrap(), mode, 60, KEY, now);

        let revoked = file("one");
        approve(&revoked, ApprovalMode::Until, t0).unwrap();
        store.revoke(&revoked, None).unwrap();
        assert!(!matches!(
            store.find("a", &scope("one"), KEY, t0).unwrap(),
            ApprovalMatch::Usable(_)
        ));

        let denied = file("two");
        let record = store.deny(&denied, Some("not today"), t0).unwrap();
        assert_eq!(record.note.as_deref(), Some("not today"));
        assert!(approve(&denied, ApprovalMode::Once, t0).is_err());

        let cancelled = file("three");
        // Only its own agent (or the owner) may withdraw it.
        assert!(store.cancel(&cancelled, Some("b"), t0).is_err());
        store.cancel(&cancelled, Some("a"), t0).unwrap();
        assert!(approve(&cancelled, ApprovalMode::Once, t0).is_err());

        let stale = file("four");
        let later = t0 + Duration::hours(REQUEST_TTL_HOURS);
        assert!(approve(&stale, ApprovalMode::Once, later)
            .unwrap_err()
            .to_string()
            .contains("expired"));

        let live = file("five");
        approve(&live, ApprovalMode::Until, t0).unwrap();
        file("six");
        let used = file("seven");
        approve(&used, ApprovalMode::Once, t0).unwrap();
        store
            .use_once(&used, "a", &scope("seven"), "op-1", KEY, t0)
            .unwrap();
        assert!(store.still_stands(&used, "op-1", t0).unwrap());
        // `one` to `three` are finished; `four`, `five` and `six` are open,
        // and the operation that used `seven` may still be running.
        assert_eq!(store.revoke_all(t0).unwrap(), 4);
        assert_eq!(store.revoke_all(t0).unwrap(), 0);
        assert!(!store.still_stands(&used, "op-1", t0).unwrap());
        assert!(!matches!(
            store.find("a", &scope("five"), KEY, t0).unwrap(),
            ApprovalMatch::Usable(_)
        ));
    }

    #[test]
    fn requests_are_deduplicated_bounded_and_cleaned() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let (first, _) = store.request("a", scope("main"), None, t0).unwrap();
        let (same, created) = store
            .request("a", scope("main"), Some("again"), t0)
            .unwrap();
        assert!(!created && same.id == first.id);
        for n in 1..MAX_PENDING_PER_AGENT {
            store
                .request("a", scope(&format!("b{n}")), None, t0)
                .unwrap();
        }
        assert!(matches!(
            store.request("a", scope("one-more"), None, t0),
            Err(VaultError::RateLimit(_))
        ));
        // Another agent is not affected by the first one's queue.
        assert!(store.request("b", scope("main"), None, t0).is_ok());

        // Text that could rewrite the owner's terminal never reaches it.
        let (noisy, _) = store
            .request("c", scope("main"), Some("ok\u{1b}[2J\u{202e}\n done"), t0)
            .unwrap();
        assert_eq!(noisy.reason.as_deref(), Some("ok [2J done"));
        assert!(store.request("c", scope("ma\u{202e}in"), None, t0).is_err());
    }

    #[test]
    fn concurrent_use_spends_a_one_time_approval_exactly_once() {
        let (_dir, store) = store();
        let t0 = at("2026-12-22T10:00:00Z");
        let (request, _) = store.request("a", scope("main"), None, t0).unwrap();
        store
            .approve(&request, ApprovalMode::Once, 30, KEY, t0)
            .unwrap();
        let spent: usize = std::thread::scope(|threads| {
            let workers: Vec<_> = (0..16)
                .map(|n| {
                    let (store, id) = (&store, &request.id);
                    threads.spawn(move || {
                        store
                            .use_once(id, "a", &scope("main"), &format!("op_{n}"), KEY, t0)
                            .is_ok() as usize
                    })
                })
                .collect();
            workers.into_iter().map(|w| w.join().unwrap()).sum()
        });
        assert_eq!(spent, 1);
    }

    #[test]
    fn malformed_files_fail_closed() {
        let (dir, store) = store();
        for raw in [
            "not json",
            r#"{"version":2,"records":[]}"#,
            r#"{"version":1}"#,
        ] {
            write_private_atomic(&dir.join(APPROVALS_FILE), raw.as_bytes()).unwrap();
            assert!(store
                .find("a", &scope("main"), KEY, at("2026-12-22T10:00:00Z"))
                .is_err());
        }
    }
}

#[cfg(test)]
mod saved_targets {
    use super::*;

    /// Targets and approvals saved before Netlify targets existed mean the
    /// same afterwards: the record keeps its form, and so its digest.
    #[test]
    fn a_cloudflare_target_keeps_its_form_and_its_digest() {
        let saved = r#"{"id":"acme-web","provider":"pages","vault":"acme-production","account_id":"acedacedacedacedacedacedacedaced","project":"acme-web","project_dir":"/nowhere/acme/web","build_command":"npm run build","output_dir":"dist","branch":"main","worker_package_deploy":false,"config_path":"/nowhere/acme/web/wrangler.jsonc","config_digest":"00ff","pinned_files":[{"path":"/nowhere/acme/web/package.json","digest":"11ee"}],"publish_source_maps":false,"created_at":""}"#;
        let target: DeploymentTarget = serde_json::from_str(saved).unwrap();
        assert_eq!(serde_json::to_string(&target).unwrap(), saved);
        let scope = OperationScope::deploy(&target);
        assert_eq!(scope.params["targetMetadata"], "cdf0d1dcb3cf11c7");
        assert_eq!(scope.params["provider"], "cloudflare-pages");
        assert_eq!(
            scope.params.keys().collect::<Vec<_>>(),
            [
                "account",
                "branch",
                "command",
                "directory",
                "project",
                "provider",
                "targetMetadata"
            ]
        );
    }
}
