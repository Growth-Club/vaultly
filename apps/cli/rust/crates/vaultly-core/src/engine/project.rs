//! The project manifest: `vaultly.json` in a repository names each
//! environment's vault and deployment targets, and the credentials the
//! project needs.
//!
//! It holds names only and grants nothing. What an agent may do comes from
//! the owner's policy alone, so an edited manifest changes what a report
//! looks for and never what anyone may use. There is no current or default
//! environment: every command that acts on one takes its name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::health::ExpiryState;
use super::VaultEngine;
use crate::error::{Result, VaultError};
use crate::policy::{CallerContext, Operation};

pub const MANIFEST_FILE: &str = "vaultly.json";

/// Files that by convention list a project's variables without real values.
const EXAMPLE_FILES: &[&str] = &[".env.example", ".env.sample", ".env.template"];

const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_NAMES: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectManifest {
    pub project: String,
    /// Credentials every environment needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    pub environments: BTreeMap<String, Environment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub vault: String,
    /// Credentials only this environment needs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    /// Deployment targets that publish this environment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
}

impl ProjectManifest {
    /// The manifest that applies to `start`: in that directory, or above it
    /// up to the root of the Git repository.
    pub fn find(start: &Path) -> Result<Option<(PathBuf, Self)>> {
        match Self::locate(start) {
            Some(file) => Ok(Some((file.clone(), Self::load(&file)?))),
            None => Ok(None),
        }
    }

    pub(super) fn locate(start: &Path) -> Option<PathBuf> {
        let root = start
            .ancestors()
            .find(|dir| dir.join(".git").exists())
            .unwrap_or(start);
        start
            .ancestors()
            .take_while(|dir| dir.starts_with(root))
            .map(|dir| dir.join(MANIFEST_FILE))
            .find(|file| std::fs::symlink_metadata(file).is_ok())
    }

    pub fn load(file: &Path) -> Result<Self> {
        let invalid = |why: String| {
            VaultError::InvalidRequest(format!("{MANIFEST_FILE} is not a valid manifest: {why}"))
        };
        let info = std::fs::symlink_metadata(file)?;
        // A link could point at any JSON file, whose contents the error
        // messages would then describe.
        if !info.is_file() {
            return Err(invalid("it is not a regular file".into()));
        }
        if info.len() > MAX_MANIFEST_BYTES {
            return Err(invalid("it is too large".into()));
        }
        let manifest: Self =
            serde_json::from_slice(&std::fs::read(file)?).map_err(|e| invalid(e.to_string()))?;
        manifest.validate().map_err(invalid)?;
        Ok(manifest)
    }

    fn validate(&self) -> std::result::Result<(), String> {
        let check = |what: &str, value: &str, signs: &str| {
            let plain = |c: char| c.is_ascii_alphanumeric() || signs.contains(c);
            if (1..=128).contains(&value.len()) && value.chars().all(plain) {
                Ok(())
            } else {
                Err(format!(
                    "a {what} may hold only ASCII letters, digits and {signs:?}, at most 128"
                ))
            }
        };
        check("project name", &self.project, "-_. ")?;
        if self.environments.is_empty() {
            return Err("it names no environment".into());
        }
        let mut names = self.required.len();
        for (environment, details) in &self.environments {
            check("environment name", environment, "-_.")?;
            check("vault name", &details.vault, "-_")?;
            for target in &details.targets {
                check("target id", target, "-_.:")?;
            }
            names += details.required.len() + details.targets.len() + 1;
        }
        let keys = self.environments.values().flat_map(|e| &e.required);
        for key in self.required.iter().chain(keys) {
            check("credential name", key, "-_.")?;
        }
        if names > MAX_NAMES {
            return Err(format!("it holds more than {MAX_NAMES} names"));
        }
        Ok(())
    }

    /// Every credential `environment` needs.
    fn required_in(&self, environment: &Environment) -> BTreeSet<String> {
        self.required
            .iter()
            .chain(&environment.required)
            .cloned()
            .collect()
    }

    /// The environment `name`, or an error that lists the ones there are.
    pub fn environment(&self, name: &str) -> Result<&Environment> {
        self.environments.get(name).ok_or_else(|| {
            let known: Vec<&str> = self.environments.keys().map(String::as_str).collect();
            VaultError::InvalidRequest(format!(
                "{MANIFEST_FILE} has no environment {}; it has: {}",
                super::operations::printable_ident(name),
                known.join(", ")
            ))
        })
    }

    /// The environment a deployment target belongs to: the one that names
    /// it, or else the only one that uses its vault.
    pub(super) fn environment_of(&self, target: &str, vault: &str) -> Option<(&str, &Environment)> {
        let named = |e: &Environment| e.targets.iter().any(|id| id == target);
        let mut same_vault = self.environments.iter().filter(|(_, e)| e.vault == vault);
        let only = match (same_vault.next(), same_vault.next()) {
            (Some(only), None) => Some(only),
            _ => None,
        };
        self.environments
            .iter()
            .find(|(_, e)| named(e) && e.vault == vault)
            .or(only)
            .map(|(name, environment)| (name.as_str(), environment))
    }
}

/// Variable names in the project's example env file, if it has one. Values
/// are never kept: people do paste real ones into such files.
pub fn example_names(dir: &Path) -> Option<(&'static str, Vec<String>)> {
    let (file, text) = EXAMPLE_FILES.iter().find_map(|name| {
        let file = dir.join(name);
        let info = std::fs::symlink_metadata(&file).ok()?;
        (info.is_file() && info.len() <= MAX_MANIFEST_BYTES)
            .then(|| std::fs::read_to_string(&file).ok())
            .flatten()
            .map(|text| (*name, text))
    })?;
    let mut names: Vec<String> = text
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let name = line.split_once('=')?.0.trim();
            let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
            (!name.is_empty() && name.chars().all(plain)).then(|| name.to_string())
        })
        .collect();
    names.sort();
    names.dedup();
    Some((file, names))
}

/// Whether the caller can see what an environment's vault holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultAccess {
    Ok,
    /// For an agent: it does not exist, or the agent may not read its
    /// credential names. The two are not told apart.
    NoAccess,
    /// There is no such vault (told to the owner only).
    NoVault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentStatus {
    pub environment: String,
    pub vault: String,
    pub access: VaultAccess,
    /// Nothing is missing or expired, as far as the caller can see.
    pub complete: bool,
    pub required: usize,
    pub missing: Vec<String>,
    pub expired: Vec<String>,
    pub expiring_soon: Vec<String>,
    /// Named targets that exist and use this vault.
    pub targets: Vec<String>,
    /// Named targets that do not exist here or use another vault.
    pub unknown_targets: Vec<String>,
}

impl EnvironmentStatus {
    fn new(environment: &str, vault: &str, required: usize) -> Self {
        EnvironmentStatus {
            environment: environment.to_string(),
            vault: vault.to_string(),
            access: VaultAccess::Ok,
            complete: false,
            required,
            missing: Vec::new(),
            expired: Vec::new(),
            expiring_soon: Vec::new(),
            targets: Vec::new(),
            unknown_targets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStatus {
    pub project: String,
    pub complete: bool,
    pub environments: Vec<EnvironmentStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl std::fmt::Display for EnvironmentStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (vault {}): ", self.environment, self.vault)?;
        match self.access {
            VaultAccess::NoAccess => {
                return write!(
                    f,
                    "not checked, you may not read this vault's credential names"
                )
            }
            VaultAccess::NoVault => return write!(f, "there is no such vault"),
            VaultAccess::Ok if self.complete => {
                write!(f, "all required credentials present ({})", self.required)?
            }
            VaultAccess::Ok => {
                let gaps: Vec<String> = [("missing", &self.missing), ("expired", &self.expired)]
                    .into_iter()
                    .filter(|(_, names)| !names.is_empty())
                    .map(|(what, names)| format!("{what} {}", names.join(", ")))
                    .collect();
                write!(f, "{}", gaps.join("; "))?
            }
        }
        for (what, names) in [
            ("expiring soon", &self.expiring_soon),
            ("targets", &self.targets),
            ("unknown targets", &self.unknown_targets),
        ] {
            if !names.is_empty() {
                write!(f, "; {what} {}", names.join(", "))?;
            }
        }
        Ok(())
    }
}

impl std::fmt::Display for ProjectStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Project {}: {}",
            self.project,
            if self.complete {
                "every required credential is present"
            } else {
                "incomplete"
            }
        )?;
        for environment in &self.environments {
            write!(f, "\n- {environment}")?;
        }
        for note in &self.notes {
            write!(f, "\nNote: {note}")?;
        }
        Ok(())
    }
}

impl VaultEngine {
    /// The manifest of the repository Vaultly runs in.
    pub fn project_manifest(&self) -> Result<(PathBuf, ProjectManifest)> {
        let start = match &self.workspace_root {
            Some(root) => root.clone(),
            None => std::env::current_dir()?,
        };
        ProjectManifest::find(&start)?.ok_or_else(|| {
            VaultError::InvalidRequest(format!(
                "this repository has no {MANIFEST_FILE}; create one with `vaultly project init`"
            ))
        })
    }

    /// Compare the project manifest with the vaults it names: all
    /// environments, or only `environment`. Names and dates only.
    pub fn project_status(
        &mut self,
        ctx: &CallerContext,
        environment: Option<&str>,
    ) -> Result<ProjectStatus> {
        let readable = self.readable_vaults(ctx)?;
        let (_, manifest) = self.project_manifest()?;
        let wanted: Vec<&Environment> = match environment {
            Some(name) => vec![manifest.environment(name)?],
            None => manifest.environments.values().collect(),
        };
        // With no vault to look at, the refusal says what the owner can do.
        if !wanted.iter().any(|e| readable.contains(&e.vault)) {
            self.gate(ctx, Operation::ReadKeys, &wanted[0].vault)?;
        }
        let key = self.require_unlocked_copy()?;
        let registered = self.visible_targets(ctx)?;
        let mut environments = Vec::new();
        for (name, details) in &manifest.environments {
            if environment.is_some_and(|only| only != name) {
                continue;
            }
            let required = manifest.required_in(details);
            let mut status = EnvironmentStatus::new(name, &details.vault, required.len());
            (status.targets, status.unknown_targets) =
                details.targets.iter().cloned().partition(|id| {
                    registered
                        .iter()
                        .any(|t| &t.id == id && t.vault == details.vault)
                });
            if readable.contains(&details.vault) {
                self.compare_required(&key, required, &mut status)?;
            } else if ctx.is_agent() {
                status.access = VaultAccess::NoAccess;
            } else {
                status.access = VaultAccess::NoVault;
                status.missing = required.into_iter().collect();
            }
            status.complete = status.access == VaultAccess::Ok
                && status.missing.is_empty()
                && status.expired.is_empty();
            environments.push(status);
        }
        let status = ProjectStatus {
            project: manifest.project.clone(),
            complete: environments.iter().all(|e| e.complete),
            environments,
            notes: shared_vaults(&manifest),
        };
        self.audit(
            "PROJECT_CHECK",
            &format!(
                "project={} environments={} complete={}",
                status.project,
                status.environments.len(),
                status.complete
            ),
            ctx,
        );
        Ok(status)
    }

    fn compare_required(
        &self,
        key: &[u8],
        required: BTreeSet<String>,
        status: &mut EnvironmentStatus,
    ) -> Result<()> {
        let now = self.now();
        let stored = self.store.get_secret_meta(&status.vault, key)?;
        for name in required {
            match stored.get(&name).map(|meta| ExpiryState::of(meta, now)) {
                None => status.missing.push(name),
                Some(ExpiryState::Expired) => status.expired.push(name),
                Some(ExpiryState::ExpiringSoon) => status.expiring_soon.push(name),
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// What the target's own repository says it needs, for a preflight:
    /// the environment and its status. `None` without a manifest that covers
    /// the target.
    pub(super) fn target_requirements(
        &mut self,
        project_dir: &Path,
        target: &str,
        vault: &str,
    ) -> Result<Option<EnvironmentStatus>> {
        let Some((_, manifest)) = ProjectManifest::find(project_dir)? else {
            return Ok(None);
        };
        let Some((name, details)) = manifest.environment_of(target, vault) else {
            return Ok(None);
        };
        let key = self.require_unlocked_copy()?;
        let required = manifest.required_in(details);
        let mut status = EnvironmentStatus::new(name, vault, required.len());
        self.compare_required(&key, required, &mut status)?;
        status.complete = status.missing.is_empty() && status.expired.is_empty();
        Ok(Some(status))
    }
}

/// Permissions are per vault, so environments that share one share them too.
fn shared_vaults(manifest: &ProjectManifest) -> Vec<String> {
    let mut by_vault: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (name, details) in &manifest.environments {
        by_vault.entry(&details.vault).or_default().push(name);
    }
    by_vault
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|(vault, names)| {
            format!(
                "{} share the vault '{vault}', so whoever may use one may use the others; give each its own vault",
                names.join(", ")
            )
        })
        .collect()
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::sandbox::{Workspace, PRODUCTION, STAGING};
    use serde_json::json;

    fn parse(manifest: serde_json::Value) -> Result<ProjectManifest> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(MANIFEST_FILE);
        std::fs::write(&file, manifest.to_string()).unwrap();
        ProjectManifest::load(&file)
    }

    #[test]
    fn a_manifest_holds_names_only_and_is_checked() {
        let staging = json!({"vault": "acme-staging"});
        assert!(parse(json!({"project": "acme", "environments": {"staging": staging}})).is_ok());
        for (manifest, why) in [
            (
                json!({"project": "acme", "environments": {}}),
                "no environment",
            ),
            (
                json!({"project": "acme", "environments": {"staging": staging}, "grants": ["deploy"]}),
                "unknown field `grants`",
            ),
            (
                json!({"project": "acme", "environments": {"staging": {"vault": "../other"}}}),
                "vault name",
            ),
            (
                json!({"project": "a\u{1b}[2J", "environments": {"staging": staging}}),
                "project name",
            ),
            (
                json!({"project": "acme", "required": ["TOKEN=abc"], "environments": {"staging": staging}}),
                "credential name",
            ),
        ] {
            let error = parse(manifest).unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
        }
    }

    #[test]
    fn the_nearest_manifest_inside_the_repository_applies() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = |vault: &str| {
            json!({"project": "acme", "environments": {"staging": {"vault": vault}}}).to_string()
        };
        let repo = dir.path().join("repo");
        let package = repo.join("packages/web");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(dir.path().join(MANIFEST_FILE), manifest("outside")).unwrap();
        // Without a repository only the directory itself counts.
        assert_eq!(ProjectManifest::find(&package).unwrap(), None);
        std::fs::create_dir(repo.join(".git")).unwrap();
        assert_eq!(ProjectManifest::find(&package).unwrap(), None);
        std::fs::write(repo.join(MANIFEST_FILE), manifest("root")).unwrap();
        let (_, found) = ProjectManifest::find(&package).unwrap().unwrap();
        assert_eq!(found.environments["staging"].vault, "root");
        // A link could make error messages describe some other file.
        std::os::unix::fs::symlink(repo.join(MANIFEST_FILE), package.join(MANIFEST_FILE)).unwrap();
        assert!(ProjectManifest::find(&package).is_err());
    }

    #[test]
    fn example_files_give_names_and_never_values() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(example_names(dir.path()), None);
        std::fs::write(
            dir.path().join(".env.example"),
            "# keys\nDATABASE_URL=postgres://real-looking\nexport API_KEY=\nnot a line\nDATABASE_URL=x\n",
        )
        .unwrap();
        let (file, names) = example_names(dir.path()).unwrap();
        assert_eq!(file, ".env.example");
        assert_eq!(names, ["API_KEY", "DATABASE_URL"]);
    }

    #[tokio::test]
    async fn status_shows_gaps_and_respects_the_policy() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(dir.path()).await.unwrap();
        let owner = CallerContext::owner();
        let status = ws.engine.project_status(owner, None).unwrap();
        assert!(!status.complete);
        let production = &status.environments[0];
        assert_eq!(production.environment, "production");
        assert_eq!(production.missing, ["DATABASE_URL"]);
        assert_eq!(production.expired, ["SENTRY_AUTH_TOKEN"]);
        assert_eq!(production.expiring_soon, ["STRIPE_SECRET_KEY"]);
        assert_eq!(production.targets, ["acme-web", "acme-api"]);
        assert!(status.environments[1].complete, "{status:?}");

        // Naming a vault in the manifest does not open it.
        let agent = CallerContext::agent("web-agent");
        ws.engine.set_agent_policies([crate::AgentPolicy {
            name: "web-agent".into(),
            allowed_vaults: crate::AllowedVaults::List(vec![STAGING.into()]),
            ..Default::default()
        }]);
        let seen = ws.engine.project_status(&agent, None).unwrap();
        assert_eq!(seen.environments[0].access, VaultAccess::NoAccess);
        assert!(seen.environments[0].missing.is_empty(), "{seen:?}");
        assert!(seen.environments[1].complete, "{seen:?}");
        let refused = ws.engine.project_status(&agent, Some("production"));
        assert_eq!(refused.unwrap_err().code(), "policy_denied");
        let unknown = ws.engine.project_status(owner, Some("live"));
        assert!(unknown
            .unwrap_err()
            .to_string()
            .contains("production, staging"));

        // One vault for both: said out loud.
        let shared = json!({"project": "acme", "environments": {
            "staging": {"vault": PRODUCTION}, "production": {"vault": PRODUCTION},
        }});
        std::fs::write(ws.project.join(MANIFEST_FILE), shared.to_string()).unwrap();
        let status = ws.engine.project_status(owner, None).unwrap();
        assert!(status.notes[0].contains("share the vault"), "{status:?}");
    }
}
