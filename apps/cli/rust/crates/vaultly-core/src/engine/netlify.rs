//! Netlify: registering a site from its `netlify.toml`, and publishing a
//! static build of it.
//!
//! The build runs here, without credentials, and Netlify runs nothing. So
//! everything in the project that only Netlify's own build would carry out
//! (functions, plugins, rules in `netlify.toml`) is refused by name instead of
//! being left out of the site.
//!
//! API: <https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/>

use std::collections::{BTreeMap, HashMap};

use serde_json::json;
use sha1::{Digest as _, Sha1};

use super::health::ExpiryState;
use super::preflight::{Account, Readiness, Report};
use super::*;
use crate::deploy::{has_npm_script, read_toml, DiscoveredDeploymentSpec};
use crate::env_names::injectable_by_default;

/// The credential that signs every request, stored in the target's vault.
pub(super) const TOKEN: &str = "NETLIFY_AUTH_TOKEN";
/// The config a target is registered from.
const CONFIG: &str = "netlify.toml";
/// Where `netlify link` records the site of a directory.
const LINK: &str = ".netlify/state.json";
/// More files than this are announced with `async`, as Netlify's CLI does: a
/// request that takes longer than 30 seconds is cut off.
const SYNC_FILES: usize = 100;
/// Outputs of a build that need Netlify's functions, edge functions, server,
/// blobs or database. Relative to the directory of the build.
const NOT_STATIC: &[&str] = &[
    "netlify/functions",
    "netlify/edge-functions",
    ".netlify/functions",
    ".netlify/functions-internal",
    ".netlify/edge-functions",
    ".netlify/edge-functions-dist",
    ".netlify/internal",
    ".netlify/deploy",
    ".netlify/deploy-config",
    ".netlify/blobs",
    ".netlify/v1",
    ".netlify/v2",
];

fn netlify_error(text: impl Into<String>) -> VaultError {
    VaultError::Provider("Netlify".into(), text.into())
}

/// Whether a config path means a Netlify site.
pub fn is_netlify_config(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == CONFIG)
}

/// An id or name that is safe in a request path and on a terminal.
pub(crate) fn is_plain_id(text: &str) -> bool {
    (1..=64).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(crate) fn sha1_hex(bytes: &[u8]) -> String {
    hex::encode(Sha1::digest(bytes))
}

// ─── The project's config ─────────────────────────────────

/// What `netlify.toml` says about a production build.
#[derive(Debug, PartialEq, Eq)]
struct SiteConfig {
    project_dir: PathBuf,
    build_command: String,
    output_dir: String,
    environment: Vec<(String, String)>,
    /// `[context.<name>]` tables named after a branch.
    branch_contexts: Vec<String>,
}

/// What to do about a setting that Vaultly cannot carry out.
fn instead(setting: &str) -> &'static str {
    match setting {
        "redirects" => {
            "Put the rules into a _redirects file that the build writes to the publish directory"
        }
        "headers" => {
            "Put the rules into a _headers file that the build writes to the publish directory"
        }
        "plugins" | "integrations" => {
            "Do that work in the build script, or let Netlify build this site"
        }
        "functions" | "edge_functions" | "server" => {
            "Vaultly publishes static files only: let Netlify build this site"
        }
        "processing" => "Set it in the project's settings at Netlify, and remove it here",
        _ => "Remove it if the site does not need it, or let Netlify build this site",
    }
}

fn refuse_unknown(
    table: Option<&Value>,
    place: &str,
    known: &[&str],
) -> std::result::Result<(), String> {
    let Some(table) = table else { return Ok(()) };
    let Some(table) = table.as_object() else {
        return Err(format!("{place} in {CONFIG} is not a table"));
    };
    match table.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(format!(
            "{CONFIG} sets {}, which a deploy by Vaultly would leave out. {}",
            printable_ident(&format!("{place}{key}")),
            instead(key)
        )),
        None => Ok(()),
    }
}

/// A path of `netlify.toml`, which may start with `/`, as a relative one.
/// Empty for the directory itself.
fn relative_path(setting: &str, raw: &str) -> std::result::Result<String, String> {
    let parts: Vec<&str> = raw
        .trim()
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.contains(&"..") || raw.contains('\\') || raw.chars().any(char::is_control) {
        return Err(format!(
            "{setting} in {CONFIG} must stay inside the project"
        ));
    }
    Ok(parts.join("/"))
}

impl SiteConfig {
    /// Read the settings of a production build. Everything Vaultly does not
    /// carry out is an error that names it.
    fn parse(raw: &str, config_dir: &Path, workspace: &Path) -> std::result::Result<Self, String> {
        const BUILD: &[&str] = &["base", "command", "environment", "ignore", "publish"];
        const CONTEXT: &[&str] = &["command", "environment", "ignore", "publish"];
        let config = read_toml(raw).map_err(|e| format!("invalid {CONFIG}: {e}"))?;
        // `dev` and `template` have no effect on a deploy.
        let known = ["$schema", "build", "context", "dev", "template"];
        refuse_unknown(Some(&config), "", &known)?;
        refuse_unknown(config.get("build"), "build.", BUILD)?;
        let contexts = config.get("context");
        let production = contexts.and_then(|all| all.get("production"));
        refuse_unknown(production, "context.production.", CONTEXT)?;
        let other = ["production", "deploy-preview", "branch-deploy", "dev"];
        let branch_contexts = contexts
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|all| all.keys())
            .filter(|name| !other.contains(&name.as_str()))
            .cloned()
            .collect();

        // The more specific table wins, one setting at a time.
        let scopes = [config.get("build"), production];
        let setting = |name: &str| {
            let found = scopes
                .iter()
                .rev()
                .find_map(|scope| scope.as_ref()?.get(name));
            match found {
                None => Ok(None),
                Some(Value::String(text)) if text.trim().is_empty() => Ok(None),
                Some(Value::String(text)) => Ok(Some(text.as_str())),
                Some(_) => Err(format!("build.{name} in {CONFIG} is not a text")),
            }
        };

        let base = relative_path("build.base", setting("base")?.unwrap_or_default())?;
        if !base.is_empty() && config_dir != workspace {
            // Netlify counts it from the repository's root, not from here.
            return Err(format!(
                "build.base is only clear in the {CONFIG} of the workspace's root. Remove it if the site is built in {}",
                config_dir.display()
            ));
        }
        let project_dir = crate::platform::canonicalize(config_dir.join(&base))
            .map_err(|e| format!("cannot open the directory build.base of {CONFIG} names: {e}"))?;
        if !project_dir.starts_with(workspace) {
            return Err(format!(
                "build.base in {CONFIG} must stay inside the project"
            ));
        }

        let output_dir = match setting("publish")? {
            Some(publish) => relative_path("build.publish", publish)?,
            None => {
                return Err(format!(
                    "{CONFIG} does not say which directory to publish. Set it, for example: [build] publish = \"dist\""
                ))
            }
        };
        if output_dir.is_empty() {
            return Err(format!(
                "build.publish in {CONFIG} is the project itself, so its sources would be published too. Let the build write the site to a directory of its own, such as dist"
            ));
        }

        let command = setting("command")?.unwrap_or_default();
        let script = match command.split_whitespace().collect::<Vec<_>>()[..] {
            ["npm", "run", script]
                if script.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && script
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_:.".contains(c)) =>
            {
                script
            }
            _ => {
                return Err(format!(
                    "build.command in {CONFIG} must be one script of package.json, such as \"npm run build\". Put anything else into that script"
                ))
            }
        };
        if !has_npm_script(&project_dir, script)? {
            return Err(format!(
                "build.command in {CONFIG} runs the script '{script}', which {}/package.json does not have",
                project_dir.display()
            ));
        }

        let mut environment = BTreeMap::new();
        for table in scopes
            .iter()
            .filter_map(|scope| scope.as_ref()?.get("environment"))
        {
            let table = table
                .as_object()
                .ok_or_else(|| format!("build.environment in {CONFIG} is not a table"))?;
            for (name, value) in table {
                if !injectable_by_default(name) {
                    return Err(format!(
                        "{CONFIG} sets the variable {}, which can change what programs run. Set it in the build script",
                        printable_ident(name)
                    ));
                }
                let value = match value {
                    Value::String(text) => text.clone(),
                    Value::Bool(_) | Value::Number(_) => value.to_string(),
                    _ => return Err(format!("the variable '{name}' in {CONFIG} is not a text")),
                };
                environment.insert(name.clone(), value);
            }
        }
        Ok(SiteConfig {
            project_dir,
            build_command: format!("npm run {script}"),
            output_dir,
            environment: environment.into_iter().collect(),
            branch_contexts,
        })
    }

    /// Refuse a table for the production branch: Netlify would prefer it to
    /// `[context.production]`.
    fn check_branch(&self, production: Option<&str>) -> std::result::Result<(), String> {
        let special = |name: &&String| match production {
            Some(branch) => name.as_str() == branch,
            None => matches!(name.as_str(), "main" | "master"),
        };
        match self.branch_contexts.iter().find(special) {
            Some(name) => Err(format!(
                "{CONFIG} has settings for the production branch ({}). Move them to [context.production]",
                printable_ident(name)
            )),
            None => Ok(()),
        }
    }
}

/// The parts of `dir` that are not static files.
pub(super) fn not_static(dir: &Path) -> impl Iterator<Item = &'static str> + '_ {
    NOT_STATIC
        .iter()
        .copied()
        .filter(|name| match fs::read_dir(dir.join(name)) {
            Ok(mut entries) => entries.next().is_some(),
            Err(e) => e.kind() != std::io::ErrorKind::NotFound,
        })
}

/// Refuse a project with parts that are not static files.
fn refuse_non_static(dirs: [&Path; 2]) -> Result<()> {
    for dir in dirs {
        if let Some(name) = not_static(dir).next() {
            return Err(VaultError::InvalidRequest(format!(
                "'{name}' in {} needs more of Netlify than static files (functions, edge functions, a server, blobs or a database), and Vaultly would leave it out. Let Netlify build this site; or delete the directory if it is left over",
                dir.display()
            )));
        }
    }
    Ok(())
}

/// The site a directory is linked to.
fn linked_site(config_dir: &Path) -> std::result::Result<String, String> {
    let help = format!(
        "Run `netlify link` in {}, or write the Project ID from the project's settings at Netlify to {LINK}: {{\"siteId\": \"<Project ID>\"}}",
        config_dir.display()
    );
    let raw = match fs::read_to_string(config_dir.join(LINK)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "the project is not linked to a Netlify site. {help}"
            ))
        }
        Err(e) => return Err(format!("cannot read {LINK}: {e}")),
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|state| state.get("siteId")?.as_str().map(str::to_string))
        .filter(|id| is_plain_id(id))
        .ok_or_else(|| format!("{LINK} names no site. {help}"))
}

// ─── What Netlify says ────────────────────────────────────

/// The fields Vaultly uses of a site. The answer also holds a password and
/// hook addresses, so nothing else of it leaves `netlify_site`.
#[derive(Debug)]
struct Site {
    account_id: String,
    name: String,
    url: Option<String>,
    production_branch: Option<String>,
    built_from_git: bool,
    published_deploy: Option<String>,
    /// New deploys are not published until the owner unlocks the site.
    locked: bool,
    /// Only deploys from Git may go to production.
    git_only: bool,
}

/// An address worth showing: `https`, and nothing that could fool a terminal.
fn shown_url(value: Option<&Value>) -> Option<String> {
    let url = value?.as_str()?;
    (url.starts_with("https://") && url.len() <= 300 && url.bytes().all(|b| b.is_ascii_graphic()))
        .then(|| url.to_string())
}

/// The digests of the files Netlify still needs.
fn required_files(deploy: &Value) -> Option<Vec<String>> {
    let digests = deploy.get("required")?.as_array()?.iter();
    Some(
        digests
            .filter_map(|sha1| sha1.as_str().map(str::to_string))
            .collect(),
    )
}

/// Where a deploy stands.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Stage {
    Ready,
    Ended(String),
    Working(String),
}

fn deploy_state(deploy: &Value) -> &str {
    deploy
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .unwrap_or("unknown")
}

fn deploy_stage(deploy: &Value) -> Stage {
    if deploy.get("skipped").and_then(Value::as_bool) == Some(true) {
        return Stage::Ended("Netlify skipped it".into());
    }
    match deploy_state(deploy) {
        "ready" => Stage::Ready,
        state @ ("error" | "failed" | "rejected" | "canceled" | "cancelled") => {
            Stage::Ended(format!("its state is '{state}'"))
        }
        state => Stage::Working(format!("its state is '{state}'")),
    }
}

/// Netlify's own words about an error: short, on one line, without the token.
fn message(data: &Value, field: &str, token: &str) -> String {
    let text = data.get(field).and_then(Value::as_str).unwrap_or_default();
    let text: String = scrub_output(text, &[token])
        .chars()
        .filter(|c| !crate::approval::misleading_char(*c))
        .take(240)
        .collect();
    match text.trim() {
        "" => String::new(),
        text => format!(": {text}"),
    }
}

fn refusal(status: u16, data: &Value, token: &str) -> VaultError {
    let detail = message(data, "message", token);
    netlify_error(match status {
        401 | 403 => format!("Netlify did not accept {TOKEN} for this (HTTP {status}){detail}"),
        429 => {
            format!("too many requests or deploys; wait before you try again (HTTP 429){detail}")
        }
        _ => format!("HTTP {status}{detail}"),
    })
}

/// A file of the build and what was scanned.
struct SiteFile {
    file: DeployFile,
    /// SHA-1, which is how Netlify names contents.
    sha1: String,
}

/// Paths that are never published, whatever the build left in its output.
fn ignored(rel: &str) -> bool {
    rel.split('/').any(never_published)
}

/// Refuse a path that Netlify cannot serve or would treat as more than a file.
fn check_path(rel: &str) -> Result<()> {
    let why = if rel.contains(['#', '?']) {
        "Netlify does not accept # or ? in a file name"
    } else if rel.contains(['\\', char::REPLACEMENT_CHARACTER])
        || rel.chars().any(crate::approval::misleading_char)
    {
        "its name has characters that cannot be sent safely"
    } else if rel.eq_ignore_ascii_case(CONFIG)
        || rel
            .split('/')
            .next()
            .is_some_and(|dir| dir.eq_ignore_ascii_case(".netlify"))
    {
        "Netlify would read it as settings"
    } else {
        return Ok(());
    };
    Err(VaultError::InvalidRequest(format!(
        "the build output contains {rel:?}, which cannot be published: {why}"
    )))
}

impl VaultEngine {
    fn netlify_token(&mut self, vault: &str) -> Result<Zeroizing<String>> {
        let secrets = self.read_secrets(vault)?;
        let token = secrets
            .get(TOKEN)
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(|token| Zeroizing::new(token.to_string()))
            .ok_or_else(|| VaultError::SecretNotFound(TOKEN.into(), vault.into()))?;
        self.reject_expired_keys(vault, &secrets, &[TOKEN])?;
        Ok(token)
    }

    async fn netlify_get(&self, token: &str, path: &str) -> Result<(u16, Value)> {
        let request = http_client()?
            .get(format!("{}/api/v1{path}", self.netlify_base))
            .bearer_auth(token);
        let answer = send_with_retry(request)
            .await
            .map_err(|e| netlify_error(e.to_string()))?;
        let status = answer.status().as_u16();
        let data = answer.json().await.unwrap_or(Value::Null);
        Ok((status, data))
    }

    /// The site, if it exists and belongs to a team of the token.
    async fn netlify_site(&mut self, vault: &str, site_id: &str) -> Result<Site> {
        let token = self.netlify_token(vault)?;
        let missing = || {
            VaultError::InvalidRequest(format!(
                "Netlify site '{site_id}' does not exist, or {TOKEN} of vault '{vault}' cannot reach it"
            ))
        };
        let path = format!("/sites/{}", path_segment(site_id)?);
        let (status, data) = self.netlify_get(&token, &path).await?;
        match status {
            200..=299 => {}
            404 => return Err(missing()),
            _ => return Err(refusal(status, &data, &token)),
        }
        let text = |field: &str| data.get(field).and_then(Value::as_str).map(str::to_string);
        let id = |field: &str| text(field).filter(|id| is_plain_id(id));
        let (Some(found), Some(account_id), Some(name)) = (id("id"), id("account_id"), id("name"))
        else {
            return Err(netlify_error("the answer does not describe a site"));
        };
        if found != site_id {
            return Err(netlify_error("the answer is about another site"));
        }
        // A site somebody else owns could be readable without being theirs.
        let (status, teams) = self.netlify_get(&token, "/accounts").await?;
        if !(200..300).contains(&status) {
            return Err(refusal(status, &teams, &token));
        }
        let member = teams
            .as_array()
            .into_iter()
            .flatten()
            .any(|team| team.get("id").and_then(Value::as_str) == Some(&account_id));
        if !member {
            return Err(missing());
        }
        let build = data.get("build_settings");
        let filled = |field: &str| {
            build
                .and_then(|build| build.get(field)?.as_str())
                .filter(|text| !text.is_empty())
        };
        let published = data.get("published_deploy");
        let flag = |value: Option<&Value>, field: &str| {
            value.and_then(|value| value.get(field)?.as_bool()) == Some(true)
        };
        Ok(Site {
            account_id,
            name,
            url: shown_url(data.get("ssl_url")),
            production_branch: filled("repo_branch").map(str::to_string),
            built_from_git: filled("repo_url").is_some(),
            published_deploy: published
                .and_then(|deploy| deploy.get("id")?.as_str())
                .map(str::to_string),
            locked: flag(published, "locked"),
            git_only: flag(Some(&data), "prevent_non_git_prod_deploys"),
        })
    }

    /// The site of a target, if it is still the one that was adopted.
    async fn netlify_target_site(&mut self, target: &DeploymentTarget) -> Result<Site> {
        let site_id = target.site_id.as_deref().unwrap_or_default();
        let site = self.netlify_site(&target.vault, site_id).await?;
        if site.account_id != target.account_id || site.name != target.project {
            return Err(VaultError::Policy(format!(
                "Netlify site '{site_id}' was renamed or moved to another team since '{}' was adopted; adopt it again",
                target.id
            )));
        }
        if site.git_only {
            return Err(VaultError::InvalidRequest(format!(
                "Netlify site '{}' accepts production deploys from Git only. The owner can change that in the project's settings at Netlify",
                target.project
            )));
        }
        Ok(site)
    }

    // ─── Adoption ─────────────────────────────────────────

    /// Register the site a `netlify.toml` belongs to. The caller has checked
    /// the `deploy` operation.
    pub(super) async fn adopt_netlify_site(
        &mut self,
        vault: &str,
        config_path: &Path,
        allow_create: bool,
        ctx: &CallerContext,
    ) -> Result<DeploymentTarget> {
        if allow_create {
            return Err(VaultError::InvalidRequest(
                "Vaultly does not create Netlify sites. Create it at Netlify, link the project, and adopt it without that option".into(),
            ));
        }
        let workspace = self.workspace()?;
        let config_path = crate::platform::canonicalize(workspace.join(config_path))
            .map_err(|e| VaultError::InvalidRequest(format!("cannot open {CONFIG}: {e}")))?;
        let config_dir = match config_path.parent() {
            Some(dir) if dir.starts_with(&workspace) && is_netlify_config(&config_path) => dir,
            _ => {
                return Err(VaultError::Policy(format!(
                    "{CONFIG} must be inside the current workspace ({})",
                    workspace.display()
                )))
            }
        };
        let raw = fs::read_to_string(&config_path)?;
        let config =
            SiteConfig::parse(&raw, config_dir, &workspace).map_err(VaultError::InvalidRequest)?;
        refuse_non_static([&config.project_dir, config_dir])?;
        let site_id = linked_site(config_dir).map_err(VaultError::InvalidRequest)?;
        let pinned_files = pin_package_files(&config.project_dir).map_err(VaultError::Policy)?;

        let site = self.netlify_site(vault, &site_id).await?;
        config
            .check_branch(site.production_branch.as_deref())
            .map_err(VaultError::InvalidRequest)?;
        let spec = DiscoveredDeploymentSpec {
            provider: DeploymentProvider::Netlify,
            project: site.name,
            project_dir: config.project_dir,
            build_command: config.build_command,
            output_dir: config.output_dir,
            worker_package_deploy: false,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
        };
        let target = DeploymentTarget {
            id: spec.target_id(&site.account_id),
            provider: spec.provider,
            vault: vault.to_string(),
            account_id: site.account_id,
            project: spec.project,
            site_id: Some(site_id),
            project_dir: spec.project_dir.to_string_lossy().to_string(),
            build_command: spec.build_command,
            output_dir: spec.output_dir,
            branch: None,
            worker_package_deploy: false,
            compatibility_date: None,
            compatibility_flags: Vec::new(),
            config_path: Some(config_path.to_string_lossy().to_string()),
            config_digest: Some(blake3::hash(raw.as_bytes()).to_hex().to_string()),
            allow_create: false,
            pinned_files,
            publish_source_maps: Some(false),
            accepted_migrations: Vec::new(),
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        };
        self.register_adopted_target(target, false, ctx)
    }

    // ─── Deployment ───────────────────────────────────────

    /// Everything that can be refused before the build, and the variables
    /// `netlify.toml` declares for it.
    pub(super) fn netlify_build_environment(
        &mut self,
        target: &DeploymentTarget,
    ) -> Result<Vec<(String, String)>> {
        self.netlify_token(&target.vault)?;
        Self::netlify_config_environment(target)
    }

    /// The part of it that needs no credential.
    pub(super) fn netlify_config_environment(
        target: &DeploymentTarget,
    ) -> Result<Vec<(String, String)>> {
        Self::netlify_config(target).map(|config| config.environment)
    }

    /// The adopted config, read again and compared with the target.
    fn netlify_config(target: &DeploymentTarget) -> Result<SiteConfig> {
        let path = Path::new(target.config_path.as_deref().unwrap_or_default());
        let config_dir = path.parent().unwrap_or(path);
        let raw = fs::read_to_string(path)?;
        // Adoption accepted a build.base only at the workspace's root.
        let config =
            SiteConfig::parse(&raw, config_dir, config_dir).map_err(VaultError::InvalidRequest)?;
        if Some(blake3::hash(raw.as_bytes()).to_hex().as_str()) != target.config_digest.as_deref()
            || config.project_dir != Path::new(&target.project_dir)
            || config.build_command != target.build_command
            || config.output_dir != target.output_dir
        {
            return Err(VaultError::Policy(format!(
                "{CONFIG} no longer matches the adopted target; adopt it again"
            )));
        }
        refuse_non_static([&config.project_dir, config_dir])?;
        Ok(config)
    }

    /// Check, upload and publish one build.
    pub(super) async fn deploy_netlify_files(
        &mut self,
        target: &DeploymentTarget,
        output_dir: &Path,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        // Again: the build may have written functions.
        Self::netlify_config(target)?;
        let (files, skipped_source_maps) =
            self.prepare_netlify_files(target, output_dir, options, ctx)?;
        self.netlify_target_site(target).await?;
        // Nothing has changed at Netlify up to here.
        self.spend_approval(ctx)?;
        let result = self.publish_netlify(target, &files, ctx).await;
        let mut result = match result {
            Ok(result) => result,
            Err(e) => {
                self.audit(
                    "DEPLOY",
                    &format!("target={} provider=netlify status=failed", target.id),
                    ctx,
                );
                return Err(e);
            }
        };
        result.skipped_source_maps = skipped_source_maps;
        Ok(result)
    }

    /// Collect the build and refuse it when it must not be published.
    fn prepare_netlify_files(
        &mut self,
        target: &DeploymentTarget,
        output_dir: &Path,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<(Vec<SiteFile>, usize)> {
        let (files, skipped) =
            collect_deploy_files(output_dir, false, !target.publishes_source_maps(), ignored)?;
        if skipped > 0 {
            self.audit_required(
                "DEPLOY",
                &format!(
                    "target={} provider=netlify skipped_source_maps={skipped}",
                    target.id
                ),
                ctx,
            )?;
        }
        if files.is_empty() {
            return Err(VaultError::InvalidRequest(format!(
                "the build of target '{}' wrote no files to '{}'",
                target.id, target.output_dir
            )));
        }
        for file in &files {
            check_path(&file.relative)?;
        }
        self.reject_published_secrets(target, &[], &files, None, options, ctx)?;

        // Netlify names contents by SHA-1, for which two different files with
        // one name can be made. Vaultly's own digest decides what was scanned.
        let mut contents: HashMap<String, blake3::Hash> = HashMap::new();
        let mut out = Vec::with_capacity(files.len());
        for file in files {
            let bytes = scanned_bytes(&file)?;
            let sha1 = sha1_hex(&bytes);
            let digest = blake3::hash(&bytes);
            if *contents.entry(sha1.clone()).or_insert(digest) != digest {
                return Err(VaultError::InvalidRequest(format!(
                    "the build output contains '{}' and another file with the same SHA-1 but other contents",
                    file.relative
                )));
            }
            out.push(SiteFile { file, sha1 });
        }
        Ok((out, skipped))
    }

    async fn publish_netlify(
        &mut self,
        target: &DeploymentTarget,
        files: &[SiteFile],
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let token = self.netlify_token(&target.vault)?;
        let site_id = path_segment(target.site_id.as_deref().unwrap_or_default())?;
        let (id, required) = self
            .create_netlify_deploy(target, &site_id, files, &token, ctx)
            .await?;
        let path = format!("/sites/{site_id}/deploys/{id}");
        let unfinished = |e: VaultError| match e {
            VaultError::Provider(name, text) => VaultError::Provider(
                name,
                format!("deploy '{id}' was created, but its files were not all sent: {text}"),
            ),
            e => e,
        };
        let required = match required {
            Some(required) => required,
            None => self
                .await_netlify_files(&id, &path, &token)
                .await
                .map_err(unfinished)?,
        };
        self.upload_netlify_files(target, &id, files, &required, &token, ctx)
            .await
            .map_err(unfinished)?;
        self.audit(
            "DEPLOY",
            &format!(
                "target={} provider=netlify status=submitted files={} deployment={id}",
                target.id,
                files.len()
            ),
            ctx,
        );

        let (mut stage, deploy) = self.await_netlify_deploy(&path, &token).await;
        let mut unverified = Vec::new();
        let mut url = shown_url(deploy.get("deploy_ssl_url"));
        if stage == Stage::Ready {
            // Ready means published, unless the owner has locked the site.
            match self.netlify_is_published(target, &id).await {
                Ok((true, site_url)) => url = site_url.or(url),
                Ok((false, _)) => {
                    stage = Stage::Working(
                        "it is ready, but the site still serves another deploy; publishing may be locked at Netlify".into(),
                    );
                }
                Err(e) => unverified.push(format!(
                    "Netlify reports the deploy as ready; which deploy the site serves could not be read ({})",
                    e.code()
                )),
            }
        }
        let (label, detail) = match &stage {
            Stage::Ready => ("verified", String::new()),
            Stage::Working(detail) => ("pending", format!(" detail=[{detail}]")),
            Stage::Ended(detail) => ("failed", format!(" detail=[{detail}]")),
        };
        self.audit(
            "DEPLOY_VERIFY",
            &format!(
                "target={} provider=netlify status={label} deployment={id}{detail}",
                target.id
            ),
            ctx,
        );
        if let Stage::Ended(detail) = &stage {
            return Err(netlify_error(format!(
                "deploy '{id}' did not go live: {detail}{}",
                message(&deploy, "error_message", &token)
            )));
        }
        let live = stage == Stage::Ready;
        if let Stage::Working(detail) = stage {
            unverified.push(format!("the deployment is not live yet: {detail}"));
        }
        Ok(DeploymentResult {
            target: target.id.clone(),
            provider: DeploymentProvider::Netlify,
            status: if live { "success" } else { "submitted" }.into(),
            verification: Some(match (live, unverified.is_empty()) {
                (false, _) => Verification::Pending,
                (true, true) => Verification::Confirmed,
                (true, false) => Verification::Partial,
            }),
            unverified,
            environment: Some("production".into()),
            deployment_id: Some(id),
            url,
            files: files.len(),
            skipped_source_maps: 0,
        })
    }

    /// Announce the files of a new production deploy. Returns its id and,
    /// when Netlify compared them at once, the digests whose contents it
    /// lacks. Sent once: a second request would create a second deploy.
    async fn create_netlify_deploy(
        &mut self,
        target: &DeploymentTarget,
        site_id: &str,
        files: &[SiteFile],
        token: &str,
        ctx: &CallerContext,
    ) -> Result<(String, Option<Vec<String>>)> {
        let at_once = files.len() <= SYNC_FILES;
        let digests: Map<String, Value> = files
            .iter()
            .map(|f| (format!("/{}", f.file.relative), json!(f.sha1)))
            .collect();
        let request = http_client()?
            .post(format!(
                "{}/api/v1/sites/{site_id}/deploys",
                self.netlify_base
            ))
            .bearer_auth(token)
            .json(&json!({
                "files": digests,
                "draft": false,
                "async": !at_once,
            }));
        self.audit_required(
            "DEPLOY",
            &format!(
                "target={} provider=netlify status=starting site={site_id} files={}",
                target.id,
                files.len()
            ),
            ctx,
        )?;
        self.note_provider_change();
        let lost = |what: String| {
            netlify_error(format!(
                "{what}, so it is not known whether the deploy exists. Look at the deploys of '{}' at Netlify before you deploy again",
                target.project
            ))
        };
        let answer = match request.send().await {
            Ok(answer) => answer,
            Err(e) if e.is_connect() => {
                return Err(netlify_error(format!("no connection: {e}")));
            }
            Err(e) => {
                self.note_outcome_unknown();
                return Err(lost(format!(
                    "the answer to the deploy request was lost ({e})"
                )));
            }
        };
        let status = answer.status();
        let data: Value = answer.json().await.unwrap_or(Value::Null);
        if status.is_client_error() {
            return Err(refusal(status.as_u16(), &data, token));
        }
        let id = data
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| status.is_success() && is_plain_id(id));
        match id {
            Some(id) => Ok((id.to_string(), required_files(&data).filter(|_| at_once))),
            None => {
                self.note_outcome_unknown();
                Err(lost(format!(
                    "Netlify's answer to the deploy request cannot be used (HTTP {})",
                    status.as_u16()
                )))
            }
        }
    }

    /// Wait until Netlify has compared the digests, and return the ones whose
    /// contents it lacks.
    async fn await_netlify_files(&self, id: &str, path: &str, token: &str) -> Result<Vec<String>> {
        let mut last = String::from("no answer");
        let first = std::iter::once(Duration::ZERO);
        // A large site takes longer to compare than one minute.
        let longest = self.pages_status_waits.last().copied().unwrap_or_default();
        let waits = first
            .chain(self.pages_status_waits.iter().copied())
            .chain(std::iter::repeat_n(longest, 8));
        for wait in waits {
            tokio::time::sleep(wait).await;
            let (status, deploy) = match self.netlify_get(token, path).await {
                Ok(answer) => answer,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            if !(200..300).contains(&status) {
                last = format!("HTTP {status}");
                continue;
            }
            if let Stage::Ended(detail) = deploy_stage(&deploy) {
                return Err(netlify_error(format!(
                    "{detail}{}",
                    message(&deploy, "error_message", token)
                )));
            }
            let state = deploy_state(&deploy);
            if matches!(
                state,
                "prepared" | "uploading" | "uploaded" | "processing" | "ready"
            ) {
                return Ok(required_files(&deploy).unwrap_or_default());
            }
            last = format!("the state of '{id}' is '{state}'");
        }
        Err(netlify_error(format!(
            "Netlify did not say in time which files it needs ({last})"
        )))
    }

    /// Send the contents Netlify lacks, exactly as they were scanned.
    async fn upload_netlify_files(
        &mut self,
        target: &DeploymentTarget,
        id: &str,
        files: &[SiteFile],
        required: &[String],
        token: &str,
        ctx: &CallerContext,
    ) -> Result<()> {
        // One path is enough for files with the same contents.
        let by_sha1: HashMap<&str, &SiteFile> =
            files.iter().map(|f| (f.sha1.as_str(), f)).collect();
        let client = http_client()?;
        for (index, sha1) in required.iter().enumerate() {
            // With the last file, the deploy goes on by itself.
            let completes = index + 1 == required.len();
            let file = &by_sha1
                .get(sha1.as_str())
                .ok_or_else(|| netlify_error("it asked for a file that is not in this build"))?
                .file;
            // The owner may have stopped Vaultly, or taken the approval back.
            self.gate(ctx, Operation::Deploy, &target.vault)?;
            let bytes = scanned_bytes(file)?;
            let path: Vec<String> = file.relative.split('/').map(urlencode).collect();
            let url = format!(
                "{}/api/v1/deploys/{id}/files/{}",
                self.netlify_base,
                path.join("/")
            );
            let mut waits = self.pages_status_waits.clone().into_iter();
            loop {
                // Sending a file twice has the same result as sending it once.
                let sent = send_with_retry(
                    client
                        .put(&url)
                        .bearer_auth(token)
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .body(bytes.clone()),
                )
                .await;
                let answer = match sent {
                    Ok(answer) => answer,
                    Err(e) => {
                        if completes {
                            self.note_outcome_unknown();
                        }
                        return Err(netlify_error(e.to_string()));
                    }
                };
                let status = answer.status();
                if status.is_success() {
                    break;
                }
                if status.as_u16() == 429 {
                    // Netlify counts requests by the minute.
                    if let Some(wait) = waits.next() {
                        tokio::time::sleep(wait).await;
                        continue;
                    }
                }
                if completes && status.is_server_error() {
                    self.note_outcome_unknown();
                }
                let data = answer.json().await.unwrap_or(Value::Null);
                return Err(refusal(status.as_u16(), &data, token));
            }
        }
        Ok(())
    }

    /// Ask for the deploy until it is ready, has ended another way, or the
    /// waits run out. Also returns the latest answer.
    async fn await_netlify_deploy(&self, path: &str, token: &str) -> (Stage, Value) {
        let mut stage = Stage::Working("its state is not known".into());
        let mut deploy = Value::Null;
        for wait in &self.pages_status_waits {
            tokio::time::sleep(*wait).await;
            match self.netlify_get(token, path).await {
                Ok((200..=299, latest)) => {
                    stage = deploy_stage(&latest);
                    deploy = latest;
                }
                Ok((status, _)) => {
                    stage = Stage::Working(format!("its state could not be read (HTTP {status})"));
                }
                Err(e) => {
                    stage = Stage::Working(format!("its state could not be read ({})", e.code()));
                }
            }
            if !matches!(stage, Stage::Working(_)) {
                break;
            }
        }
        (stage, deploy)
    }

    /// Whether the site serves deploy `id`, and its address. Asks a few times,
    /// because the site can follow a moment after its deploy.
    async fn netlify_is_published(
        &mut self,
        target: &DeploymentTarget,
        id: &str,
    ) -> Result<(bool, Option<String>)> {
        let site_id = target.site_id.clone().unwrap_or_default();
        let mut site = self.netlify_site(&target.vault, &site_id).await?;
        let waits: Vec<Duration> = self.pages_status_waits.iter().take(2).copied().collect();
        for wait in waits {
            if site.published_deploy.as_deref() == Some(id) {
                break;
            }
            tokio::time::sleep(wait).await;
            site = self.netlify_site(&target.vault, &site_id).await?;
        }
        Ok((site.published_deploy.as_deref() == Some(id), site.url))
    }

    // ─── Preflight ────────────────────────────────────────

    /// The part of the preflight that differs from Cloudflare's.
    pub(super) async fn check_netlify_target(
        &mut self,
        target: &DeploymentTarget,
        config_unchanged: bool,
        report: &mut Report,
    ) -> Result<Account> {
        let mut account = Account::default();
        account.environment = Some("production".into());
        if config_unchanged {
            if let Err(e) = Self::netlify_config(target) {
                report.refuse(
                    Readiness::Blocked,
                    "static",
                    super::preflight::reason(e),
                    "Change the project so that its build is static files only, then run the preflight again".into(),
                );
            } else {
                report.ok("static", "The site is static files only");
            }
        }

        let vault = &target.vault;
        let key = self.require_unlocked_copy()?;
        let meta = self.store.get_secret_meta(vault, &key)?;
        let store = format!("store it with `VAULTLY_HUMAN_MODE=1 vaultly add {vault} {TOKEN}`");
        let Some(meta) = meta.get(TOKEN) else {
            report.refuse(
                Readiness::MissingConfiguration,
                "credential",
                format!("Vault '{vault}' has no {TOKEN}"),
                format!("Owner: {store}"),
            );
            report.unknown("project", "The site was not read; see 'credential'");
            return Ok(account);
        };
        match ExpiryState::of(meta, self.now()) {
            ExpiryState::Expired => {
                report.refuse(
                    Readiness::CredentialExpired,
                    "credential",
                    super::preflight::reason(Self::expired_error(vault, TOKEN, meta)),
                    format!("Owner: create a new one at Netlify, then {store}"),
                );
                report.unknown("project", "The site was not read; see 'credential'");
                return Ok(account);
            }
            ExpiryState::ExpiringSoon => report.attention(
                "credential",
                format!(
                    "{TOKEN} expires on {}",
                    meta.expires_at.as_deref().unwrap_or_default()
                ),
                Some("Owner: replace it before then".into()),
            ),
            ExpiryState::Valid | ExpiryState::NoExpiry => {
                report.ok("credential", "Present and not expired")
            }
        }

        match self.netlify_target_site(target).await {
            Ok(site) => {
                account.project_found = Some(true);
                let git = if site.built_from_git {
                    ". Netlify also builds it from Git, so the next push there replaces this deploy"
                } else {
                    ""
                };
                report.ok(
                    "project",
                    format!(
                        "Netlify site '{}' exists; this deploy goes to production{git}",
                        site.name
                    ),
                );
                if site.locked {
                    report.attention(
                        "publishing",
                        "Publishing is locked at Netlify: a deploy is uploaded, but the site keeps its current version".into(),
                        Some("Owner: unlock publishing in the project's list of deploys at Netlify".into()),
                    );
                }
            }
            Err(e @ (VaultError::InvalidRequest(_) | VaultError::Policy(_))) => {
                report.refuse(
                    Readiness::Blocked,
                    "project",
                    super::preflight::reason(e),
                    "Correct this at Netlify, or remove the target and adopt the right site".into(),
                );
            }
            Err(e) => report.unknown("project", format!("Netlify site lookup: {e}")),
        }
        Ok(account)
    }
}

/// Read a file of the build again and refuse it if it is not what was scanned.
fn scanned_bytes(file: &DeployFile) -> Result<Vec<u8>> {
    read_regular_file(&file.path, PAGES_MAX_FILE_BYTES)?
        .filter(|bytes| pages_asset_hash(&file.relative, bytes) == file.hash)
        .ok_or_else(|| {
            VaultError::InvalidRequest(format!("'{}' changed during the deploy", file.relative))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{ApprovalMode, OperationScope};
    use crate::receipt::RetryAdvice;
    use crate::sandbox::FakeFailure;
    use crate::test_support::{agent, Site, DB_URL, VAULT};

    const SITE: &str = "11111111-2222-3333-4444-555555555555";
    const NETLIFY_TOKEN: &str = "marker-netlify-token-0004";
    const TOML: &str = "[build]\ncommand = \"npm run build\"\npublish = \"dist\"\n";
    const PACKAGE: &str = r#"{"scripts":{"build":"node build.js"}}"#;

    /// The fictional site, with a linked Netlify project in its repository.
    /// `npm` is a program that leaves the output as it is.
    async fn project() -> Site {
        let mut site = Site::new().await;
        site.engine
            .add_secret(VAULT, TOKEN, NETLIFY_TOKEN, CallerContext::owner())
            .unwrap();
        site.cloud.account().add_netlify_site(SITE, "acme", "team1");
        site.write(CONFIG, TOML);
        site.write(LINK, &format!(r#"{{"siteId":"{SITE}"}}"#));
        site.write("package.json", PACKAGE);
        site.fake_program("npm", "exit 0");
        site.engine.store().save_deployment_targets(&[]).unwrap();
        site.grant("a", &[Operation::Deploy]);
        site
    }

    async fn adopt(site: &mut Site) -> Result<DeploymentTarget> {
        site.engine
            .adopt_deployment_target(VAULT, Path::new(CONFIG), &agent("a"), false)
            .await
    }

    async fn adopted() -> Site {
        let mut site = project().await;
        site.target = adopt(&mut site).await.unwrap();
        site
    }

    fn changes(site: &Site) -> Vec<String> {
        let log = site.cloud.request_log().into_iter();
        log.filter(|line| !line.starts_with("GET ")).collect()
    }

    fn fail(site: &Site, method: &str, path: &str, status: u16) {
        site.cloud.account().failures.push(FakeFailure {
            method: method.into(),
            path_contains: path.into(),
            status,
            times: usize::MAX,
        });
    }

    #[tokio::test]
    async fn a_linked_site_is_adopted_from_its_config() {
        let site = adopted().await;
        let target = &site.target;
        assert_eq!(target.id, "auto-team1-netlify-acme");
        assert_eq!(target.provider, DeploymentProvider::Netlify);
        assert_eq!(target.account_id, "team1");
        assert_eq!(target.site_id.as_deref(), Some(SITE));
        assert_eq!(target.build_command, "npm run build");
        assert_eq!(target.output_dir, "dist");
        let pinned =
            |file: &crate::deploy::PinnedFile| Path::new(&file.path).ends_with("package.json");
        assert!(target.pinned_files.iter().any(pinned));
        assert!(changes(&site).is_empty());
        // The same again changes nothing.
        let mut site = site;
        let again = adopt(&mut site).await.unwrap();
        assert_eq!(again.created_at, site.target.created_at);
    }

    #[tokio::test]
    async fn adoption_never_guesses_a_site() {
        let mut site = project().await;
        fs::remove_file(site.repo.join(LINK)).unwrap();
        let error = adopt(&mut site).await.unwrap_err().to_string();
        assert!(error.contains("netlify link"), "{error}");
        site.write(LINK, r#"{"siteId":"../accounts"}"#);
        let error = adopt(&mut site).await.unwrap_err().to_string();
        assert!(error.contains("names no site"), "{error}");
        assert!(site.cloud.request_log().is_empty());

        site.write(LINK, r#"{"siteId":"unknown-site"}"#);
        let error = adopt(&mut site).await.unwrap_err().to_string();
        assert!(error.contains("does not exist"), "{error}");
        // It can be read, but belongs to a team the token is not in.
        site.write(LINK, &format!(r#"{{"siteId":"{SITE}"}}"#));
        site.cloud.account().netlify_teams = vec!["other".into()];
        let error = adopt(&mut site).await.unwrap_err().to_string();
        assert!(error.contains("cannot reach it"), "{error}");

        let create = site
            .engine
            .adopt_deployment_target(VAULT, Path::new(CONFIG), &agent("a"), true)
            .await;
        let error = create.unwrap_err().to_string();
        assert!(error.contains("does not create"), "{error}");
        assert!(site
            .engine
            .store()
            .load_deployment_targets()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn adoption_needs_permission_and_a_token() {
        let mut site = project().await;
        let other = site
            .engine
            .adopt_deployment_target(VAULT, Path::new(CONFIG), &agent("b"), false)
            .await;
        assert_eq!(other.unwrap_err().code(), "policy_denied");
        site.engine
            .delete_secret(VAULT, TOKEN, CallerContext::owner())
            .unwrap();
        let error = adopt(&mut site).await.unwrap_err();
        assert_eq!(error.code(), "secret_not_found");
        assert!(site.cloud.request_log().is_empty());
    }

    #[test]
    fn settings_vaultly_cannot_carry_out_are_refused_by_name() {
        let dir = crate::test_support::test_dir("netlify-config");
        let root = crate::platform::canonicalize(&*dir).unwrap();
        fs::write(root.join("package.json"), PACKAGE).unwrap();
        let parse = |toml: &str| SiteConfig::parse(toml, &root, &root);
        for (toml, expected) in [
            ("[[redirects]]\nfrom = \"/a\"\nto = \"/b\"\n", "_redirects"),
            ("[[headers]]\nfor = \"/*\"\n", "_headers"),
            ("[[plugins]]\npackage = \"x\"\n", "plugins"),
            ("[functions]\nnode_bundler = \"esbuild\"\n", "functions"),
            ("[[edge_functions]]\npath = \"/a\"\n", "edge_functions"),
            (
                "[build.processing]\nskip_processing = true\n",
                "build.processing",
            ),
            ("[surprise]\na = 1\n", "surprise"),
            (
                "[context.production]\nplugins = 1\n",
                "context.production.plugins",
            ),
        ] {
            let error = match toml.starts_with("[build.") {
                true => parse(&format!("{TOML}{toml}")),
                false => parse(&format!("{toml}{TOML}")),
            }
            .unwrap_err();
            assert!(error.contains(expected), "{toml}: {error}");
        }
        for (toml, expected) in [
            ("[build]\ncommand = \"npm run build\"\n", "publish"),
            ("[build]\ncommand = \"npm run build\"\npublish = \".\"\n", "project itself"),
            ("[build]\ncommand = \"npm run build\"\npublish = \"../out\"\n", "stay inside"),
            ("[build]\npublish = \"dist\"\n", "one script of package.json"),
            ("[build]\ncommand = \"hugo && rm -r x\"\npublish = \"dist\"\n", "one script"),
            ("[build]\ncommand = \"npm run other\"\npublish = \"dist\"\n", "'other'"),
            ("[build]\nbase = \"..\"\ncommand = \"npm run build\"\npublish = \"dist\"\n", "stay inside"),
            ("[build.environment]\nNODE_OPTIONS = \"--require x\"\n[build]\npublish = \"dist\"\n", "NODE_OPTIONS"),
        ] {
            let error = parse(toml).unwrap_err();
            // The build table comes before the variables are looked at.
            let known = error.contains(expected) || error.contains("one script");
            assert!(known, "{toml}: {error}");
        }
        let error = parse(&format!(
            "{TOML}[build.environment]\nNODE_OPTIONS = \"--require x\"\n"
        ));
        assert!(error.unwrap_err().contains("NODE_OPTIONS"));
        // An error about the syntax does not repeat the file.
        let error = parse("[build]\nsecret = \"marker-in-config\n").unwrap_err();
        assert!(!error.contains("marker-in-config"), "{error}");
    }

    #[test]
    fn a_production_build_uses_the_settings_netlify_would_use() {
        let dir = crate::test_support::test_dir("netlify-config");
        let root = crate::platform::canonicalize(&*dir).unwrap();
        fs::create_dir(root.join("site")).unwrap();
        fs::write(
            root.join("site/package.json"),
            r#"{"scripts":{"build":"b","live":"l"}}"#,
        )
        .unwrap();
        let toml = "[build]\nbase = \"/site/\"\ncommand = \"npm run build\"\npublish = \"dist/\"\n\
            [build.environment]\nMODE = \"all\"\nDEPTH = 3\n\
            [context.production]\ncommand = \"npm run live\"\n\
            [context.production.environment]\nMODE = \"live\"\n\
            [context.deploy-preview]\ncommand = \"npm run preview\"\n\
            [context.main]\ncommand = \"npm run build\"\n\
            [dev]\nport = 8080\n";
        let config = SiteConfig::parse(toml, &root, &root).unwrap();
        assert_eq!(config.project_dir, root.join("site"));
        assert_eq!(config.build_command, "npm run live");
        assert_eq!(config.output_dir, "dist");
        let text = |name: &str, value: &str| (name.to_string(), value.to_string());
        assert_eq!(
            config.environment,
            [text("DEPTH", "3"), text("MODE", "live")]
        );
        // A table for the production branch would win at Netlify.
        assert!(config.check_branch(Some("main")).is_err());
        assert!(config.check_branch(None).is_err());
        assert!(config.check_branch(Some("trunk")).is_ok());
    }

    #[tokio::test]
    async fn exactly_the_build_is_published_and_the_receipt_says_so() {
        let mut site = adopted().await;
        site.write("dist/_redirects", "/a /b 301\n");
        site.write("dist/functions/readme.txt", "a file like any other");
        site.write("dist/a b/gr\u{fc}n.txt", "<h1>Example</h1>");
        site.write("dist/app.js.map", "{}");
        site.write("dist/.env", "NOT=published");
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(done.status, "success");
        assert_eq!(done.verification, Some(Verification::Confirmed));
        assert_eq!(done.url.as_deref(), Some("https://acme.netlify.app"));
        assert_eq!((done.files, done.skipped_source_maps), (4, 1));
        let expected = [
            "/_redirects",
            "/a b/gr\u{fc}n.txt",
            "/functions/readme.txt",
            "/index.html",
        ];
        assert_eq!(
            site.cloud.account().netlify_deploy(),
            Some((expected.to_vec(), true))
        );
        // Two files have the same contents, which are sent once.
        let log = changes(&site);
        assert_eq!(log.len(), 4, "{log:?}");
        assert_eq!(log[0], format!("POST /api/v1/sites/{SITE}/deploys"));

        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Succeeded);
        assert_eq!(receipt.provider_reference, done.deployment_id);
        assert_eq!(receipt.details["provider"], "netlify");
        assert_eq!(receipt.details["site"], SITE);

        // Netlify has these files now.
        let again = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(again.status, "success");
        assert_eq!(changes(&site).len(), 5);
    }

    #[tokio::test]
    async fn many_files_are_compared_in_the_background() {
        let mut site = adopted().await;
        for n in 0..=SYNC_FILES {
            site.write(&format!("dist/{n}.txt"), &format!("page {n}"));
        }
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!((done.status.as_str(), done.files), ("success", 102));
        assert!(site.cloud.account().netlify_deploy().unwrap().1);
    }

    #[tokio::test]
    async fn the_build_gets_the_declared_variables_and_no_credential() {
        let mut site = project().await;
        site.write(
            CONFIG,
            &format!("{TOML}[build.environment]\nMODE = \"live\"\n"),
        );
        site.target = adopt(&mut site).await.unwrap();
        site.fake_program("npm", "env > dist/env.txt");
        site.deploy(&agent("a")).await.unwrap();
        let env = fs::read_to_string(site.repo.join("dist/env.txt")).unwrap();
        assert!(env.contains("MODE=live"), "{env}");
        assert!(!env.contains("marker-") && !env.contains(TOKEN), "{env}");
    }

    /// The agent's side of a broker builds and sends the files.
    #[tokio::test]
    async fn a_build_that_was_handed_over_is_published() {
        use crate::engine::handover::{read_entry, Entries, HandedFiles, Handover};
        let hand_over = |site: &Site, entries: Entries| {
            let mut files = HandedFiles::new(site.engine.store().dir()).unwrap();
            for (path, file) in entries {
                let contents = read_entry(file.as_deref()).unwrap();
                let size = contents.len() as u64;
                files.add(&path, size, &contents[..]).unwrap();
            }
            Handover {
                revision: None,
                files: Ok(files),
            }
        };
        let mut site = adopted().await;
        let target = site.target.clone();
        let entries = site.engine.build_for_handover(&target).await.unwrap();
        let handover = hand_over(&site, entries);
        fs::remove_dir_all(site.repo.join("dist")).unwrap();
        let done = site
            .engine
            .deploy_handed_over(&target, &handover, &agent("a"))
            .await
            .unwrap();
        assert_eq!(done.status, "success");
        assert_eq!(
            site.cloud.account().netlify_deploy(),
            Some((vec!["/index.html"], true))
        );

        // Parts that Vaultly would leave out are reported on both sides.
        site.write("dist/index.html", "again");
        site.write("netlify/functions/hello.js", "");
        let build = site.engine.build_for_handover(&target).await;
        assert!(build.unwrap_err().to_string().contains("netlify/functions"));
        let entries = site.engine.settings_for_handover(&target).unwrap();
        let handover = hand_over(&site, entries);
        let found = site
            .engine
            .preflight_handed_over(&target, &handover, &agent("a"))
            .await
            .unwrap();
        assert_eq!(found.readiness, Readiness::Blocked);

        fs::remove_dir_all(site.repo.join("netlify")).unwrap();
        site.write("package.json", r#"{"scripts":{"build":"other"}}"#);
        let build = site.engine.build_for_handover(&target).await;
        assert!(build.unwrap_err().to_string().contains("package.json"));
    }

    #[tokio::test]
    async fn a_deploy_is_a_success_only_when_the_site_serves_it() {
        let mut site = adopted().await;
        site.cloud.account().netlify_states = vec!["uploaded", "processing", "ready"];
        assert_eq!(site.deploy(&agent("a")).await.unwrap().status, "success");

        // Not finished when Vaultly stops waiting.
        site.cloud.account().netlify_states = vec!["processing"];
        let waiting = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(waiting.status, "submitted");
        assert_eq!(waiting.verification, Some(Verification::Pending));
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Submitted);

        // Ready, but the owner has locked publishing.
        site.cloud.account().netlify_states.clear();
        site.cloud.account().netlify_sites.get_mut(SITE).unwrap()["published_deploy"] =
            json!({"id": "previous", "locked": true});
        let locked = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(locked.status, "submitted");
        assert!(locked.unverified[0].contains("still serves another deploy"));

        site.cloud.account().netlify_states = vec!["processing", "error"];
        let error = site.deploy(&agent("a")).await.unwrap_err();
        assert_eq!(error.code(), "provider_error");
        assert!(error.to_string().contains("processing failed"), "{error}");
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Failed);
        assert_eq!(receipt.retry, Some(RetryAdvice::CheckFirst));
    }

    #[tokio::test]
    async fn a_lost_answer_is_reported_as_unknown_and_not_repeated() {
        for status in [0, 502] {
            let mut site = adopted().await;
            fail(&site, "POST", "/deploys", status);
            let error = site.deploy(&agent("a")).await.unwrap_err();
            assert!(error.to_string().contains("not known whether"), "{error}");
            assert_eq!(changes(&site).len(), 1);
            let receipt = site.engine.take_last_receipt().unwrap();
            assert_eq!(receipt.state, OperationState::Unknown);
            assert_eq!(receipt.retry, Some(RetryAdvice::CheckFirst));
            assert_eq!(receipt.error_code.as_deref(), Some("provider_error"));
        }
        // A refusal is a clear answer.
        let mut site = adopted().await;
        fail(&site, "POST", "/deploys", 401);
        site.deploy(&agent("a")).await.unwrap_err();
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Failed);
    }

    #[tokio::test]
    async fn nothing_is_sent_when_the_build_must_not_be_published() {
        for (path, contents, expected) in [
            ("dist/app.js", DB_URL, "contains a value stored"),
            ("dist/token.js", NETLIFY_TOKEN, "contains a value stored"),
            ("dist/a#b.html", "x", "# or ?"),
            ("dist/netlify.toml", "x", "settings"),
            ("dist/.netlify/state.json", "{}", "settings"),
            ("netlify/functions/hello.js", "x", "netlify/functions"),
            (".netlify/v1/config.json", "{}", ".netlify/v1"),
        ] {
            let mut site = adopted().await;
            site.write(path, contents);
            let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
            assert!(error.contains(expected), "{path}: {error}");
            assert!(!error.contains("marker-"), "{error}");
            assert!(changes(&site).is_empty());
        }
        // The build itself writes a function.
        let mut site = adopted().await;
        site.fake_program(
            "npm",
            "mkdir -p .netlify/functions && echo x > .netlify/functions/a.js",
        );
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains(".netlify/functions"), "{error}");
        assert!(changes(&site).is_empty());
    }

    #[tokio::test]
    async fn a_changed_project_or_site_needs_a_new_adoption() {
        let mut site = adopted().await;
        site.write(CONFIG, &format!("{TOML}# edited\n"));
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("Netlify config"), "{error}");

        site.write(CONFIG, TOML);
        site.write("package.json", r#"{"scripts":{"build":"other"}}"#);
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("package.json changed"), "{error}");

        site.write("package.json", PACKAGE);
        site.cloud.account().netlify_sites.get_mut(SITE).unwrap()["name"] = json!("renamed");
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("renamed or moved"), "{error}");
        assert!(changes(&site).is_empty());
    }

    #[tokio::test]
    async fn an_approval_covers_one_site_and_one_revision() {
        let mut site = adopted().await;
        let b = agent("b");
        let error = site.deploy(&b).await.unwrap_err().to_string();
        assert!(error.contains("approval_request"), "{error}");
        let scope = OperationScope::deploy(&site.target);
        assert_eq!(scope.params["provider"], "netlify");
        assert_eq!(scope.params["site"], SITE);
        site.approve(&b, scope, ApprovalMode::Once);
        site.commit("2222222222222222222222222222222222222222");
        site.deploy(&b).await.unwrap_err();
        assert!(changes(&site).is_empty());

        site.commit("1111111111111111111111111111111111111111");
        site.deploy(&b).await.unwrap();
        let receipt = site.engine.take_last_receipt().unwrap();
        assert!(receipt.approval_id.is_some());
        site.deploy(&b).await.unwrap_err();
    }

    async fn preflight(site: &mut Site) -> crate::engine::preflight::TargetPreflight {
        let target = site.target.clone();
        let found = site.engine.preflight_target(&target, &agent("a")).await;
        found.unwrap()
    }

    #[tokio::test]
    async fn preflight_speaks_only_of_netlify() {
        let mut site = adopted().await;
        let report = preflight(&mut site).await;
        assert_eq!(report.readiness, Readiness::Ready, "{report:?}");
        assert!(report.maintenance_scripts.is_empty());
        let text = serde_json::to_string(&report).unwrap();
        for word in [
            "Cloudflare",
            "D1",
            "migrat",
            "Worker",
            "wrangler",
            "Wrangler",
            "fake-",
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
        assert!(changes(&site).is_empty());

        fail(&site, "GET", "/accounts", 503);
        let report = preflight(&mut site).await;
        assert!(!report.complete);
        site.cloud.account().failures.clear();
        site.write("netlify/functions/a.js", "x");
        let report = preflight(&mut site).await;
        assert_eq!(report.readiness, Readiness::Blocked, "{report:?}");
        assert!(!report.next_actions.is_empty());

        fs::remove_dir_all(site.repo.join("netlify")).unwrap();
        site.engine
            .delete_secret(VAULT, TOKEN, CallerContext::owner())
            .unwrap();
        let report = preflight(&mut site).await;
        assert_eq!(report.readiness, Readiness::MissingConfiguration);
    }

    #[tokio::test]
    async fn cloudflare_scripts_and_random_replacement_are_refused() {
        let mut site = adopted().await;
        let target = site.target.clone();
        for ctx in [agent("a"), CallerContext::owner().clone()] {
            let done = site
                .engine
                .exec_target_script(&target, "migrate:apply", Some("APPLY"), &ctx)
                .await;
            let error = done.unwrap_err().to_string();
            assert!(error.contains("is a Netlify site"), "{error}");
        }
        assert!(VaultEngine::exec_scope(&target, "backup:d1").is_err());
        let error = site
            .engine
            .rotate_secret(
                VAULT,
                TOKEN,
                "random",
                &crate::vault::RotationExpiry::CarryForward,
                CallerContext::owner(),
            )
            .unwrap_err();
        assert!(error.to_string().contains("comes from Netlify"), "{error}");
    }

    #[tokio::test]
    async fn no_value_leaves_vaultly() {
        let mut site = adopted().await;
        let done = site.deploy(&agent("a")).await.unwrap();
        let mut text = format!("{done:?}{:?}", site.engine.take_last_receipt());
        for status in [401, 429, 500] {
            fail(&site, "PUT", "/files/", status);
            site.write("dist/index.html", &format!("page {status}"));
            let error = site.deploy(&agent("a")).await.unwrap_err();
            assert_eq!(error.code(), "provider_error");
            text += &format!("{error}{:?}", site.engine.take_last_receipt());
            site.cloud.account().failures.clear();
        }
        text += &site.store_text();
        for request in &site.cloud.account().requests {
            text += &format!("{}{}", request.path, request.body);
        }
        for secret in [
            "marker-",
            "fake-site-password",
            "fake-build-hook",
            "fake-ui",
        ] {
            assert!(!text.contains(secret), "{secret}");
        }
        // Netlify's own message cannot carry the token or fool a terminal.
        let data = json!({"message": format!("bad {NETLIFY_TOKEN}\u{1b}[2J")});
        let shown = refusal(400, &data, NETLIFY_TOKEN).to_string();
        assert!(!shown.contains(NETLIFY_TOKEN) && !shown.contains('\u{1b}'));
    }
}
