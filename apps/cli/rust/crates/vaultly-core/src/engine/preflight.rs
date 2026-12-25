//! Read-only preflight of a deployment target: can it be deployed now and,
//! if not, what is missing and who can fix it. Nothing is changed, and the
//! answer holds names and states only.

use std::path::Path;

use serde::Serialize;

use super::handover::HandedFiles;
use super::health::ExpiryState;
use super::operations::Purpose;
use super::project::MANIFEST_FILE;
use super::*;
use crate::approval::OperationScope;
use crate::deploy::{has_npm_script, pages_environment, required_worker_secrets, D1Preflight};

/// Whether a target can be deployed now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    /// A deploy would go ahead, but a check found something to read first.
    NeedsAttention,
    CredentialExpired,
    MissingConfiguration,
    /// A deploy would be refused.
    Blocked,
    /// A check could not be performed, so nothing is established.
    Incomplete,
}

impl Readiness {
    pub fn as_str(&self) -> &'static str {
        match self {
            Readiness::Ready => "ready",
            Readiness::NeedsAttention => "needs attention",
            Readiness::CredentialExpired => "credential expired",
            Readiness::MissingConfiguration => "missing configuration",
            Readiness::Blocked => "blocked",
            Readiness::Incomplete => "incomplete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Attention,
    Blocked,
    /// The check could not be performed.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightCheck {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

/// Everything needed to decide whether to deploy a target. When `complete`
/// is false at least one check could not be performed; `errors` says which,
/// and the result is inconclusive, never "nothing pending".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetPreflight {
    pub target: String,
    pub readiness: Readiness,
    pub checks: Vec<PreflightCheck>,
    /// What to do now, most urgent first.
    pub next_actions: Vec<String>,
    /// What a deploy would do.
    pub changes: Vec<String>,
    /// How the outcome of a deploy is checked.
    pub verification: &'static str,
    pub provider: DeploymentProvider,
    pub vault: String,
    pub project: String,
    pub account_id: String,
    /// Pages environment the deploy goes to: `production` or `preview`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Commit checked out in the repository. Uncommitted changes are not
    /// detected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_found: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_found: Option<bool>,
    pub worker_secret_names: Vec<String>,
    pub databases: Vec<D1Preflight>,
    /// npm scripts (with pre/post hooks and short body digests) that each
    /// approved maintenance script would run.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub maintenance_scripts: Vec<String>,
    pub complete: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Default)]
pub(super) struct Report {
    checks: Vec<PreflightCheck>,
    next: Vec<String>,
    refused: Option<Readiness>,
}

impl Report {
    fn add(&mut self, name: &'static str, status: CheckStatus, detail: impl Into<String>) {
        self.checks.push(PreflightCheck {
            name,
            status,
            detail: detail.into(),
        });
    }

    pub(super) fn ok(&mut self, name: &'static str, detail: impl Into<String>) {
        self.add(name, CheckStatus::Ok, detail);
    }

    pub(super) fn attention(&mut self, name: &'static str, detail: String, next: Option<String>) {
        self.add(name, CheckStatus::Attention, detail);
        self.next.extend(next);
    }

    pub(super) fn refuse(
        &mut self,
        why: Readiness,
        name: &'static str,
        detail: String,
        next: String,
    ) {
        self.add(name, CheckStatus::Blocked, detail);
        self.refused.get_or_insert(why);
        self.next.push(next);
    }

    pub(super) fn unknown(&mut self, name: &'static str, detail: impl Into<String>) {
        self.add(name, CheckStatus::Unknown, detail);
    }

    fn any(&self, status: CheckStatus) -> bool {
        self.checks.iter().any(|check| check.status == status)
    }

    fn readiness(&self) -> Readiness {
        match self.refused {
            Some(why) => why,
            None if self.any(CheckStatus::Unknown) => Readiness::Incomplete,
            None if self.any(CheckStatus::Attention) => Readiness::NeedsAttention,
            None => Readiness::Ready,
        }
    }
}

/// The error text without its category prefix.
pub(super) fn reason(error: VaultError) -> String {
    match error {
        VaultError::Policy(text)
        | VaultError::InvalidRequest(text)
        | VaultError::CloudflareResponse(text)
        | VaultError::CredentialExpired(text) => text,
        other => other.to_string(),
    }
}

/// What the live account says about a target.
#[derive(Default)]
pub(super) struct Account {
    pub(super) environment: Option<String>,
    pub(super) project_found: Option<bool>,
    worker_found: Option<bool>,
    worker_secret_names: Vec<String>,
    databases: Vec<D1Preflight>,
}

impl VaultEngine {
    /// Check a deployment target without changing anything. Needs what a
    /// deploy needs, because it reads the same account and repository.
    pub async fn preflight_target(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<TargetPreflight> {
        target.validate().map_err(VaultError::Policy)?;
        let scope = OperationScope::deploy(target);
        self.preflight(target, None, scope, ctx).await
    }

    /// `files` holds what a preflight reads of the repository when that
    /// belongs to another OS user; `target` is then the one that points there.
    pub(super) async fn preflight(
        &mut self,
        target: &DeploymentTarget,
        files: Option<&HandedFiles>,
        scope: OperationScope,
        ctx: &CallerContext,
    ) -> Result<TargetPreflight> {
        // Held to the end: an approval for the deploy also covers looking at
        // it first, without being used up.
        let _guard = self.begin_operation(ctx, scope.clone(), Purpose::Preview)?;
        let netlify = target.provider == DeploymentProvider::Netlify;
        if !netlify {
            self.gate(ctx, Operation::CfApi, &target.vault)?;
        }
        if files.is_none() {
            self.validate_agent_target(target, ctx)?;
        }
        self.audit(
            "TARGET_PREFLIGHT",
            &format!("target={} project={}", target.id, target.project),
            ctx,
        );

        let mut report = Report::default();
        report.ok("permission", self.authorized_by());
        let config_unchanged = match files {
            None => self.check_repository(target, ctx, &mut report),
            Some(_) => Self::check_handed_over(target, &scope, &mut report),
        };
        self.check_requirements(target, ctx, &mut report)?;
        let account = if netlify {
            self.check_netlify_target(target, config_unchanged, &mut report)
                .await?
        } else if self.check_credential(target, ctx, &mut report)? {
            let root = files.map(HandedFiles::dir);
            self.check_account(target, config_unchanged, root, ctx, &mut report)
                .await
        } else {
            report.unknown("project", "The account was not read; see 'credential'");
            Account::default()
        };

        let readiness = report.readiness();
        if readiness == Readiness::Ready {
            report.next.push(format!(
                "Deploy it: deploy_target, or `vaultly deploy {}`",
                target.id
            ));
        }
        Ok(TargetPreflight {
            target: target.id.clone(),
            readiness,
            complete: !report.any(CheckStatus::Unknown),
            errors: report
                .checks
                .iter()
                .filter(|check| check.status == CheckStatus::Unknown)
                .map(|check| check.detail.clone())
                .collect(),
            checks: report.checks,
            next_actions: report.next,
            changes: scope.side_effects(),
            verification: match target.provider {
                DeploymentProvider::Pages => "Vaultly asks Cloudflare until the deployment is live, for about a minute; one that is still processing is reported as submitted, not as successful",
                DeploymentProvider::Netlify => "Vaultly asks Netlify until the deploy is ready and the site serves it, for about a minute; one that is still processing is reported as submitted, not as successful",
                DeploymentProvider::Worker => "Vaultly compares the live Worker, its routes and custom domains with the adopted config, and reports what it could not check",
            },
            provider: target.provider.clone(),
            vault: target.vault.clone(),
            project: target.project.clone(),
            account_id: target.account_id.clone(),
            environment: account.environment,
            branch: target.branch.clone(),
            revision: scope.revision().map(str::to_string),
            project_found: account.project_found,
            worker_found: account.worker_found,
            worker_secret_names: account.worker_secret_names,
            databases: account.databases,
            maintenance_scripts: Self::maintenance_scripts(target),
        })
    }

    fn maintenance_scripts(target: &DeploymentTarget) -> Vec<String> {
        if target.provider == DeploymentProvider::Netlify {
            return Vec::new();
        }
        let dir = Path::new(&target.project_dir);
        APPROVED_TARGET_SCRIPTS
            .iter()
            .filter(|script| has_npm_script(dir, script.name).unwrap_or(false))
            .flat_map(|script| resolved_npm_scripts(dir, script.name).unwrap_or_default())
            .collect()
    }

    /// Whether the Wrangler or Netlify config is the adopted one, so that its
    /// contents mean anything.
    fn check_config(target: &DeploymentTarget, report: &mut Report) -> bool {
        let unchanged = match Self::verify_target_config_digest(target) {
            Ok(()) => true,
            Err(e) => {
                report.refuse(
                    Readiness::Blocked,
                    "config",
                    reason(e),
                    format!(
                        "Review the config change, then adopt the target again: deploy_target_adopt, or `vaultly target adopt --vault {} --config {}`",
                        target.vault,
                        target.config_path.as_deref().unwrap_or("<config>")
                    ),
                );
                false
            }
        };
        if unchanged && target.config_digest.is_some() {
            report.ok(
                "config",
                format!(
                    "The {} has not changed since adoption",
                    target.provider.config_name()
                ),
            );
        }
        unchanged
    }

    fn check_functions(target: &DeploymentTarget, instead: &str, report: &mut Report) {
        let output = Path::new(&target.project_dir).join(&target.output_dir);
        if target.provider == DeploymentProvider::Pages
            && super::pages::has_pages_functions(target)
            && !output.join("_worker.js").exists()
        {
            report.attention(
                "functions",
                "The project has Pages Functions (functions/), which Vaultly cannot build; a deploy is refused unless the build writes _worker.js".into(),
                Some(instead.into()),
            );
        }
    }

    /// The checks a broker makes on the files it was given. The rest of the
    /// repository belongs to the agent, whose user also runs the build.
    fn check_handed_over(
        target: &DeploymentTarget,
        scope: &OperationScope,
        report: &mut Report,
    ) -> bool {
        let unchanged = Self::check_config(target, report);
        Self::check_functions(
            target,
            "Let the build write _worker.js; a broker runs no maintenance scripts",
            report,
        );
        if let Err(e) = Self::check_storage_exists(target) {
            report.refuse(
                Readiness::MissingConfiguration,
                "storage",
                reason(e),
                "Owner: deploy it once without the broker, or put the id of an existing database in the config, then adopt the target again".into(),
            );
        }
        report.ok(
            "build",
            match scope.claimed_revision() {
                Some(commit) => format!("The agent builds it and says that it is commit {commit}; Vaultly cannot check that"),
                None => "The agent builds it and named no commit; Vaultly cannot check what it is built from".into(),
            },
        );
        unchanged
    }

    /// The checks a deploy makes on local files. Returns
    /// [`check_config`](Self::check_config).
    fn check_repository(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
        report: &mut Report,
    ) -> bool {
        let unchanged = Self::check_config(target, report);
        Self::check_functions(
            target,
            "Publish it with the script wrangler:pages-deploy (deploy_target_exec)",
            report,
        );
        let dir = Path::new(&target.project_dir);
        let build = target
            .build_command
            .strip_prefix("npm run ")
            .filter(|name| !name.contains(char::is_whitespace));
        let publish = target.worker_package_deploy.then_some("deploy");
        for script in build.into_iter().chain(publish) {
            let detail = match has_npm_script(dir, script) {
                Ok(true) => continue,
                Ok(false) => format!("package.json has no '{script}' script"),
                Err(e) => e,
            };
            report.refuse(
                Readiness::MissingConfiguration,
                "scripts",
                detail,
                format!("Add the '{script}' script to {}/package.json; the owner must then adopt the target again", target.project_dir),
            );
        }
        let netlify = target.provider == DeploymentProvider::Netlify;
        if !target.worker_package_deploy && !netlify {
            return unchanged;
        }

        match Self::verify_agent_package_pins(target, ctx) {
            Ok(()) => report.ok(
                "packages",
                "package.json, .npmrc and the lockfile match what the owner pinned",
            ),
            Err(e) => {
                let text = reason(e);
                let (detail, next) = text.split_once(". ").unwrap_or((&text, &text));
                report.refuse(
                    Readiness::Blocked,
                    "packages",
                    detail.to_string(),
                    next.to_string(),
                );
            }
        }
        if Self::is_agent(ctx) && !netlify {
            self.check_programs(report);
        }
        unchanged
    }

    /// The program that receives the credentials during a Worker deploy.
    fn check_programs(&mut self, report: &mut Report) {
        use crate::exec_pins::PinStatus;
        let statuses = match self.check_executable_pins(&["npm".to_string()]) {
            Ok(statuses) => statuses,
            Err(e) => {
                return report.refuse(
                    Readiness::Blocked,
                    "programs",
                    reason(e),
                    "Owner: check that npm is installed in a trusted location, then run `VAULTLY_HUMAN_MODE=1 vaultly target pin`".into(),
                );
            }
        };
        let changed = statuses
            .iter()
            .find(|(_, _, status)| matches!(status, PinStatus::Mismatch { .. }));
        if let Some((program, path, _)) = changed {
            report.refuse(
                Readiness::Blocked,
                "programs",
                format!("'{program}' ({path}) is not the program the owner pinned"),
                "Owner: if the program was updated on purpose, run `VAULTLY_HUMAN_MODE=1 vaultly target pin`".into(),
            );
        } else if statuses
            .iter()
            .any(|(_, _, status)| matches!(status, PinStatus::Unpinned))
        {
            report.ok(
                "programs",
                "npm is not pinned; the owner can pin it with `VAULTLY_HUMAN_MODE=1 vaultly target pin`",
            );
        } else {
            report.ok("programs", "npm is the program the owner pinned");
        }
    }

    /// The credentials the repository's project manifest asks for. The
    /// deployment itself does not read them, so a gap never blocks it.
    fn check_requirements(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
        report: &mut Report,
    ) -> Result<()> {
        if !self.policy_allows(ctx, Operation::ReadKeys, &target.vault) {
            return Ok(());
        }
        let dir = Path::new(&target.project_dir);
        let status = match self.target_requirements(dir, &target.id, &target.vault) {
            Ok(Some(status)) => status,
            Ok(None) => return Ok(()),
            Err(VaultError::InvalidRequest(why)) => {
                report.attention("keys", why, None);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if status.complete {
            report.ok(
                "keys",
                format!(
                    "'{}' has all {} credentials {MANIFEST_FILE} asks for in {}",
                    status.vault, status.required, status.environment
                ),
            );
            return Ok(());
        }
        let mut gaps = Vec::new();
        for (what, names) in [("missing", &status.missing), ("expired", &status.expired)] {
            if !names.is_empty() {
                gaps.push(format!("{what}: {}", first_names(names)));
            }
        }
        report.attention(
            "keys",
            format!(
                "{MANIFEST_FILE} asks for credentials that '{}' lacks ({})",
                status.vault,
                gaps.join("; ")
            ),
            Some(format!(
                "Store the missing credentials in '{}': the owner with `VAULTLY_HUMAN_MODE=1 vaultly add`, or an agent with vault_add",
                status.vault
            )),
        );
        Ok(())
    }

    /// Whether the vault holds a usable credential for the target's account.
    fn check_credential(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
        report: &mut Report,
    ) -> Result<bool> {
        let vault = &target.vault;
        let key = self.require_unlocked_copy()?;
        let meta = self.store.get_secret_meta(vault, &key)?;
        let has = |name: &str| meta.contains_key(name);
        let scoped = has("CLOUDFLARE_API_TOKEN");
        let global = has("CLOUDFLARE_API_KEY") && has("CLOUDFLARE_EMAIL");
        let missing = if !scoped && !global {
            Some("CLOUDFLARE_API_TOKEN")
        } else if !has("CLOUDFLARE_ACCOUNT_ID") {
            Some("CLOUDFLARE_ACCOUNT_ID")
        } else {
            None
        };
        if let Some(name) = missing {
            report.refuse(
                Readiness::MissingConfiguration,
                "credential",
                format!("Vault '{vault}' has no {name}"),
                format!("Owner: store it with `VAULTLY_HUMAN_MODE=1 vaultly add {vault} {name}`"),
            );
            return Ok(false);
        }

        let now = self.now();
        let mut expiring = Vec::new();
        for name in CF_CREDENTIAL_KEYS {
            let Some(meta) = meta.get(*name) else {
                continue;
            };
            match ExpiryState::of(meta, now) {
                ExpiryState::Expired => {
                    report.refuse(
                        Readiness::CredentialExpired,
                        "credential",
                        reason(Self::expired_error(vault, name, meta)),
                        format!("Owner: create a new one at Cloudflare, then store it with `VAULTLY_HUMAN_MODE=1 vaultly add {vault} {name}`"),
                    );
                    return Ok(false);
                }
                ExpiryState::ExpiringSoon => expiring.push(format!(
                    "{name} expires on {}",
                    meta.expires_at.as_deref().unwrap_or_default()
                )),
                ExpiryState::Valid | ExpiryState::NoExpiry => {}
            }
        }
        if !scoped && self.policy.forbids_global_key(ctx) {
            report.refuse(
                Readiness::Blocked,
                "credential",
                format!("Vault '{vault}' holds only the global API key, which the owner's policy forbids this agent to use"),
                format!("Owner: store a scoped token with `VAULTLY_HUMAN_MODE=1 vaultly add {vault} CLOUDFLARE_API_TOKEN`"),
            );
            return Ok(false);
        }
        if self.cf_account_id(vault)? != target.account_id {
            report.refuse(
                Readiness::Blocked,
                "credential",
                format!(
                    "Vault '{vault}' now belongs to another Cloudflare account than the target"
                ),
                "Use the vault of the target's account, or adopt the target again".into(),
            );
            return Ok(false);
        }
        if expiring.is_empty() {
            report.ok("credential", "Present and not expired");
        } else {
            report.attention(
                "credential",
                expiring.join("; "),
                Some("Owner: replace it before then".into()),
            );
        }
        Ok(true)
    }

    async fn check_account(
        &mut self,
        target: &DeploymentTarget,
        config_unchanged: bool,
        root: Option<&Path>,
        ctx: &CallerContext,
        report: &mut Report,
    ) -> Account {
        let mut account = Account::default();
        match target.provider {
            DeploymentProvider::Pages => {
                self.check_pages_project(target, ctx, report, &mut account)
                    .await
            }
            DeploymentProvider::Worker => {
                self.check_worker(target, config_unchanged, ctx, report, &mut account)
                    .await
            }
            // `check_netlify_target` takes the place of this function.
            DeploymentProvider::Netlify => return account,
        }
        if !config_unchanged {
            report.unknown(
                "migrations",
                "D1 migrations: not checked, because the Wrangler config changed since adoption",
            );
            return account;
        }
        if target.provider == DeploymentProvider::Pages
            && Self::target_config_path(target).is_none()
        {
            // A Pages target registered by hand need not have a config.
            return account;
        }
        match self.target_d1_verdicts(target, root, ctx).await {
            Ok(databases) => {
                Self::check_migrations(target, &databases, report);
                account.databases = databases;
            }
            Err(e) => report.unknown("migrations", format!("D1 migrations: {e}")),
        }
        account
    }

    async fn check_pages_project(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
        report: &mut Report,
        account: &mut Account,
    ) {
        let project = &target.project;
        let answer = match path_segment(project) {
            Ok(name) => {
                self.cloudflare_account_api(
                    &target.vault,
                    "GET",
                    &format!("/pages/projects/{name}"),
                    None,
                    ctx,
                )
                .await
            }
            Err(e) => Err(e),
        };
        match answer {
            Ok(r) if (200..300).contains(&r.status) => {
                let environment = pages_environment(
                    target.branch.as_deref(),
                    r.data["result"]["production_branch"].as_str(),
                );
                account.project_found = Some(true);
                account.environment = Some(environment.into());
                report.ok(
                    "project",
                    format!("Pages project '{project}' exists; this deploy goes to {environment}"),
                );
            }
            Ok(r) if r.status == 404 => {
                account.project_found = Some(false);
                account.environment = Some("production".into());
                report.attention(
                    "project",
                    format!("Pages project '{project}' does not exist; this deploy creates it"),
                    None,
                );
            }
            Ok(r) => report.unknown(
                "project",
                format!(
                    "Pages project lookup: {}",
                    Self::cf_failure_detail("Pages project", r.status, &r.data)
                ),
            ),
            Err(e) => report.unknown("project", format!("Pages project lookup: {e}")),
        }
    }

    async fn check_worker(
        &mut self,
        target: &DeploymentTarget,
        config_unchanged: bool,
        ctx: &CallerContext,
        report: &mut Report,
        account: &mut Account,
    ) {
        let project = &target.project;
        let exists = match self.list_workers(&target.vault, ctx).await {
            Ok((_, workers)) => workers.contains(project),
            Err(e) => return report.unknown("project", format!("worker lookup: {e}")),
        };
        account.worker_found = Some(exists);
        if exists {
            report.ok("project", format!("Worker '{project}' exists"));
            let listed = self
                .worker_secrets(&target.vault, project, "list", None, None, ctx)
                .await;
            match listed {
                Ok(r) if (200..300).contains(&r.status) => {
                    account.worker_secret_names = extract_secret_names(&r.data);
                }
                Ok(r) => {
                    return report.unknown(
                        "secrets",
                        format!(
                            "worker secrets: {}",
                            Self::cf_failure_detail("worker secrets", r.status, &r.data)
                        ),
                    );
                }
                Err(e) => return report.unknown("secrets", format!("worker secrets: {e}")),
            }
        } else {
            report.attention(
                "project",
                format!("Worker '{project}' does not exist; this deploy creates it"),
                None,
            );
        }

        let config = Self::target_config_path(target).filter(|_| config_unchanged);
        let required = match config.as_deref().map(required_worker_secrets) {
            Some(Ok(names)) => names,
            Some(Err(e)) => return report.unknown("secrets", format!("required secrets: {e}")),
            None => Vec::new(),
        };
        let missing: Vec<&str> = required
            .iter()
            .filter(|name| !account.worker_secret_names.contains(name))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            report.refuse(
                Readiness::MissingConfiguration,
                "secrets",
                format!(
                    "Worker '{project}' lacks secrets its config requires: {}",
                    missing.join(", ")
                ),
                "Set each one: cf_secrets with action set, or `vaultly cf secrets`. Vaultly cannot supply a value that is not stored".into(),
            );
        } else if !required.is_empty() {
            report.ok("secrets", "Every secret the config requires is set");
        }
    }

    fn check_migrations(target: &DeploymentTarget, databases: &[D1Preflight], report: &mut Report) {
        let mut waiting = false;
        for db in databases {
            let name = &db.database_name;
            if Self::is_placeholder_d1_id(&db.database_id) {
                if target.allow_create {
                    report.attention(
                        "migrations",
                        format!("D1 '{name}' has no id yet; this deploy uses the account's database of that name, or creates it"),
                        None,
                    );
                } else {
                    report.refuse(
                        Readiness::MissingConfiguration,
                        "migrations",
                        format!("D1 '{name}' has a placeholder id in the Wrangler config"),
                        "Put the real database id in the config, or adopt the target with allowCreate (`--create`)".into(),
                    );
                }
                continue;
            }
            if let Some(error) = &db.error {
                report.unknown("migrations", format!("D1 '{name}': {error}"));
                continue;
            }
            let mut notes = Vec::new();
            if !db.pending.is_empty() {
                waiting = true;
                notes.push(format!(
                    "{} pending ({})",
                    db.pending.len(),
                    first_names(&db.pending)
                ));
            }
            let destructive: Vec<&str> = db
                .verdicts
                .iter()
                .filter(|verdict| !verdict.safe)
                .map(|verdict| verdict.file.as_str())
                .collect();
            if !destructive.is_empty() {
                notes.push(format!("not safe to apply: {}", destructive.join(", ")));
            }
            if !db.unclassified.is_empty() {
                notes.push(format!(
                    "not selected by the migrations pattern: {}",
                    db.unclassified.join(", ")
                ));
            }
            if !db.applied_without_local_file.is_empty() {
                notes.push(format!(
                    "applied but missing locally: {}",
                    db.applied_without_local_file.join(", ")
                ));
                report.next.push(format!(
                    "Scripts that change something are refused while D1 '{name}' has applied a migration without a local file. Restore the file from version control. If it is lost, the owner can review the schema and accept the entry: `vaultly target accept-migration {} <MIGRATION> --reason <TEXT>`",
                    target.id
                ));
            }
            if notes.is_empty() {
                let accepted = match &db.accepted_without_local_file[..] {
                    [] => String::new(),
                    names => format!(
                        "; accepted by the owner without a local file: {}",
                        names.join(", ")
                    ),
                };
                report.ok(
                    "migrations",
                    format!("D1 '{name}' has none pending{accepted}"),
                );
            } else {
                report.attention(
                    "migrations",
                    format!("D1 '{name}': {}", notes.join("; ")),
                    None,
                );
            }
        }
        if waiting {
            let dir = Path::new(&target.project_dir);
            report.next.push(
                if has_npm_script(dir, "migrate:apply").unwrap_or(false) {
                    format!(
                        "A deploy does not apply migrations. Apply them first: deploy_target_exec with script migrate:apply and confirm APPLY, or `vaultly exec {} migrate:apply --confirm APPLY`",
                        target.id
                    )
                } else {
                    "A deploy does not apply migrations, and there is no migrate:apply script to run here: ask the owner to apply them first".into()
                },
            );
        }
    }
}

/// The first few of `names`, and how many follow.
fn first_names(names: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut out = names[..names.len().min(SHOWN)].join(", ");
    if names.len() > SHOWN {
        out.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{agent, Site, VAULT};

    async fn check(site: &mut Site) -> TargetPreflight {
        let target = site.target.clone();
        site.engine
            .preflight_target(&target, &agent("a"))
            .await
            .unwrap()
    }

    fn status(preflight: &TargetPreflight, name: &str) -> CheckStatus {
        preflight
            .checks
            .iter()
            .find(|check| check.name == name)
            .unwrap_or_else(|| panic!("no {name} check: {preflight:#?}"))
            .status
    }

    #[tokio::test]
    async fn a_ready_target_says_where_it_goes_and_what_happens() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        let ready = check(&mut site).await;
        assert_eq!(ready.readiness, Readiness::Ready, "{ready:#?}");
        assert!(ready.complete && ready.errors.is_empty());
        assert_eq!(ready.environment.as_deref(), Some("production"));
        assert_eq!(ready.revision.as_deref(), Some(&"1".repeat(40)[..]));
        assert_eq!(ready.project_found, Some(true));
        assert_eq!(ready.worker_found, None, "a Pages target is not a Worker");
        assert!(ready.changes[1].contains("Uploads the result"), "{ready:?}");
        assert!(ready.next_actions[0].contains("vaultly deploy site"));

        // A preview branch is announced as one.
        site.target.branch = Some("try".into());
        site.register();
        let preview = check(&mut site).await;
        assert_eq!(preview.environment.as_deref(), Some("preview"));

        // Looking changes nothing at the provider and leaves no receipt.
        assert!(site
            .cloud
            .request_log()
            .iter()
            .all(|r| r.starts_with("GET ")));
        assert!(site.engine.take_last_receipt().is_none());
        assert!(site.store_text().contains("TARGET_PREFLIGHT"));
    }

    #[tokio::test]
    async fn a_changed_config_blocks_and_leaves_its_contents_unread() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.write(
            "wrangler.toml",
            "name = \"other\"\n[[d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"x\"\ndatabase_id = \"db-x\"\n",
        );
        let blocked = check(&mut site).await;
        assert_eq!(blocked.readiness, Readiness::Blocked);
        assert_eq!(status(&blocked, "config"), CheckStatus::Blocked);
        assert_eq!(status(&blocked, "migrations"), CheckStatus::Unknown);
        assert!(!blocked.complete);
        assert!(blocked.next_actions[0].contains("deploy_target_adopt"));
        assert!(!site.cloud.request_log().iter().any(|r| r.contains("d1")));
    }

    #[tokio::test]
    async fn an_expired_or_missing_credential_is_named_without_calling_cloudflare() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        let owner = CallerContext::owner();
        let expiry = |site: &mut Site, at: &str| {
            site.engine
                .add_secret_with_expiry(VAULT, "CLOUDFLARE_API_TOKEN", "fictional", Some(at), owner)
                .unwrap();
        };
        let now = site.engine.now();
        let at = |days| (now + chrono::Duration::days(days)).to_rfc3339();

        expiry(&mut site, &at(5));
        let soon = check(&mut site).await;
        assert_eq!(soon.readiness, Readiness::NeedsAttention, "{soon:#?}");
        assert_eq!(status(&soon, "credential"), CheckStatus::Attention);

        site.engine.set_clock(Some(now + chrono::Duration::days(6)));
        let before = site.cloud.request_log().len();
        let expired = check(&mut site).await;
        assert_eq!(expired.readiness, Readiness::CredentialExpired);
        assert!(!expired.complete, "the account was not read");
        assert!(expired.next_actions[0].contains("create a new one at Cloudflare"));

        site.engine
            .delete_secret(VAULT, "CLOUDFLARE_API_TOKEN", owner)
            .unwrap();
        let missing = check(&mut site).await;
        assert_eq!(missing.readiness, Readiness::MissingConfiguration);
        assert!(missing.next_actions[0].contains("CLOUDFLARE_API_TOKEN"));
        assert_eq!(site.cloud.request_log().len(), before);
    }

    #[tokio::test]
    async fn pending_migrations_ask_for_attention_and_an_unreadable_one_is_incomplete() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.config(
            "name = \"site\"\npages_build_output_dir = \"dist\"\n\
             [[d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"app\"\ndatabase_id = \"db-main\"\n",
        );
        site.write("migrations/0001_init.sql", "CREATE TABLE a (id INTEGER);");
        site.write("migrations/0002_drop.sql", "DROP TABLE a;");
        site.cloud
            .account()
            .add_database("db-main", "app", &["0001_init.sql"]);

        let pending = check(&mut site).await;
        assert_eq!(pending.readiness, Readiness::NeedsAttention, "{pending:#?}");
        let note = pending
            .checks
            .iter()
            .find(|check| check.name == "migrations")
            .unwrap();
        assert!(note.detail.contains("1 pending"), "{note:?}");
        assert!(
            note.detail.contains("not safe to apply: 0002_drop.sql"),
            "{note:?}"
        );
        assert!(pending.next_actions[0].contains("no migrate:apply script"));

        site.cloud.account().databases.clear();
        let unknown = check(&mut site).await;
        assert_eq!(unknown.readiness, Readiness::Incomplete, "{unknown:#?}");
        assert!(!unknown.complete);
        assert!(
            unknown.errors[0].contains("D1 'app'"),
            "{:?}",
            unknown.errors
        );
    }

    #[tokio::test]
    async fn a_project_that_does_not_exist_yet_is_announced() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.cloud.account().projects.clear();
        let new = check(&mut site).await;
        assert_eq!(new.readiness, Readiness::NeedsAttention, "{new:#?}");
        assert_eq!(new.project_found, Some(false));
        assert!(new
            .checks
            .iter()
            .any(|c| c.detail.contains("this deploy creates it")));
    }

    #[tokio::test]
    async fn preflight_needs_the_deploy_permission_and_the_account_reads() {
        let mut site = Site::new().await;
        let target = site.target.clone();
        for granted in [vec![], vec![Operation::Deploy]] {
            let policy = serde_json::json!({
                "name": "a", "allowed_vaults": "*", "allowed_operations": granted,
            });
            site.engine
                .set_agent_policies([serde_json::from_value(policy).unwrap()]);
            let refused = site
                .engine
                .preflight_target(&target, &agent("a"))
                .await
                .unwrap_err();
            assert_eq!(refused.code(), "policy_denied", "{granted:?}: {refused}");
        }
        assert!(site.cloud.request_log().is_empty());
    }
}
