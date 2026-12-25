//! Publishing a Pages build: local checks, upload, the project's D1
//! bindings, the deployment, and its final status.
//!
//! The order matters. Everything that can refuse the deploy locally (missing
//! output, expired credentials, a stored value in the build) runs before the
//! first request that changes anything at Cloudflare, and the project's
//! bindings change only after the assets are uploaded, right before the
//! deployment that needs them.

use super::*;
use crate::deploy::{pages_d1_bindings, pages_environment, unset_pages_settings};
use crate::receipt::Verification;

/// Waits between checks of a deployment Cloudflare is still processing:
/// about a minute in total, twice Wrangler's.
pub(super) const STATUS_WAITS: [Duration; 6] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

/// Files Pages reads as configuration; they travel beside the assets.
const PAGES_CONFIG_FILES: [&str; 3] = ["_headers", "_redirects", "_routes.json"];

/// A build that passed every local check and may be published.
struct PagesUpload {
    files: Vec<DeployFile>,
    worker_js: Option<Vec<u8>>,
    /// The [`PAGES_CONFIG_FILES`] of the build, exactly as they were scanned.
    rules: Vec<(&'static str, String)>,
    skipped_source_maps: usize,
}

/// What Cloudflare says about a deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PagesStage {
    Live,
    Ended(String),
    Working(String),
}

/// Read `latest_stage`. Only the `deploy` stage's `success` means the
/// deployment is live; earlier stages succeed on the way there.
fn pages_stage(deployment: &Value) -> PagesStage {
    // Provider text ends up in errors and the audit log: keep the short
    // labels Cloudflare documents, drop anything else.
    let label = |key: &str| {
        deployment
            .get("latest_stage")
            .and_then(|stage| stage.get(key))
            .and_then(Value::as_str)
            .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
            .unwrap_or("unknown")
    };
    let (name, status) = (label("name"), label("status"));
    if deployment.get("is_skipped").and_then(Value::as_bool) == Some(true) {
        return PagesStage::Ended("Cloudflare skipped it".into());
    }
    match (name, status) {
        ("deploy", "success") => PagesStage::Live,
        (_, "failure" | "canceled" | "skipped") => {
            PagesStage::Ended(format!("stage '{name}' ended as '{status}'"))
        }
        _ => PagesStage::Working(format!("stage '{name}' is '{status}'")),
    }
}

/// One binding of a Pages project.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PagesBinding {
    /// `production` or `preview`.
    pub environment: &'static str,
    /// Cloudflare's name of the group, such as `d1_databases`.
    pub kind: String,
    pub name: String,
    /// Id or name of the bound resource; the type for a variable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

fn pages_binding_list(project: &Value) -> Vec<PagesBinding> {
    // Every field that identifies a resource, and nothing else.
    const IDENTIFIERS: [&str; 7] = [
        "id",
        "namespace_id",
        "database_id",
        "name",
        "service",
        "dataset",
        "index_name",
    ];
    let mut out = Vec::new();
    for environment in ["production", "preview"] {
        let groups = project["deployment_configs"][environment].as_object();
        for (kind, bindings) in groups.into_iter().flatten() {
            let variables = kind == "env_vars";
            for (name, binding) in bindings.as_object().into_iter().flatten() {
                let text = |field: &str| binding[field].as_str().map(str::to_string);
                let resource = if variables {
                    text("type")
                } else {
                    IDENTIFIERS.iter().find_map(|field| text(field))
                };
                if variables || binding.is_object() {
                    out.push(PagesBinding {
                        environment,
                        kind: kind.clone(),
                        name: name.clone(),
                        resource,
                    });
                }
            }
        }
    }
    out
}

/// Whether the project has file-based Pages Functions, which need a build of
/// their own. A `_worker.js` in the output takes their place.
pub(super) fn has_pages_functions(target: &DeploymentTarget) -> bool {
    Path::new(&target.project_dir).join("functions").is_dir()
}

impl VaultEngine {
    /// Check, upload and deploy one Pages build.
    pub(super) async fn deploy_pages_files(
        &mut self,
        target: &DeploymentTarget,
        output_dir: &Path,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let upload = self.prepare_pages_upload(target, output_dir, options, ctx)?;
        if upload.worker_js.is_none() && has_pages_functions(target) {
            // Uploading the static files alone would take the site's API away.
            return Err(VaultError::InvalidRequest(format!(
                "target '{}' has Pages Functions ({}/functions), which Vaultly cannot build; publish it with the script wrangler:pages-deploy (deploy_target_exec), or let the build write _worker.js",
                target.id, target.project_dir
            )));
        }
        // Nothing has changed at Cloudflare up to here.
        self.spend_approval(ctx)?;
        // Declared D1/R2 storage exists before publishing, so a first deploy
        // succeeds without manual setup.
        self.bootstrap_target_storage(target, ctx).await?;
        self.publish_pages(target, upload, ctx).await
    }

    /// The local checks of [`deploy_pages_files`](Self::deploy_pages_files),
    /// for a build a repository script is about to publish itself.
    pub(super) fn check_pages_build(
        &mut self,
        target: &DeploymentTarget,
        output_dir: &Path,
        ctx: &CallerContext,
    ) -> Result<()> {
        self.prepare_pages_upload(target, output_dir, DeployOptions::default(), ctx)
            .map(|_| ())
    }

    /// Collect the build and refuse it when it must not be published.
    fn prepare_pages_upload(
        &mut self,
        target: &DeploymentTarget,
        output_dir: &Path,
        options: DeployOptions,
        ctx: &CallerContext,
    ) -> Result<PagesUpload> {
        if !output_dir.is_dir() {
            return Err(VaultError::InvalidRequest(format!(
                "Pages output directory does not exist for target '{}'",
                target.id
            )));
        }
        // Advanced-mode Pages workers (e.g. Nitro's API) live outside the
        // static asset manifest and must be attached to the deployment call.
        let worker = collect_pages_worker(output_dir)?;
        let bundle_attached = worker.as_ref().is_some_and(|(_, bundle)| *bundle);
        let worker_js = worker.map(|(bytes, _)| bytes);
        let (files, skipped_source_maps) = collect_deploy_files(
            output_dir,
            bundle_attached,
            !target.publishes_source_maps(),
            pages_asset_ignored,
        )?;
        if skipped_source_maps > 0 {
            self.audit_required(
                "DEPLOY",
                &format!(
                    "target={} provider=pages skipped_source_maps={skipped_source_maps}",
                    target.id
                ),
                ctx,
            )?;
        }
        if files.is_empty() {
            return Err(VaultError::InvalidRequest(format!(
                "Pages output directory is empty for target '{}'",
                target.id
            )));
        }
        // Read once: what is scanned below is what gets published.
        let mut rules = Vec::new();
        for name in PAGES_CONFIG_FILES {
            if let Some(bytes) = read_regular_file(&output_dir.join(name), PAGES_MAX_FILE_BYTES)? {
                let text = String::from_utf8(bytes).map_err(|_| {
                    VaultError::InvalidRequest(format!("Pages '{name}' is not valid UTF-8"))
                })?;
                rules.push((name, text));
            }
        }
        let secrets = self.read_secrets(&target.vault)?;
        self.reject_expired_keys(&target.vault, &secrets, CF_CREDENTIAL_KEYS)?;
        let worker_name = if bundle_attached {
            "worker.bundle.js"
        } else {
            "_worker.js"
        };
        self.reject_published_secrets(
            target,
            &rules,
            &files,
            worker_js.as_deref().map(|js| (worker_name, js)),
            options,
            ctx,
        )?;
        self.reject_forbidden_global_key(&target.vault, &secrets, ctx)?;
        Ok(PagesUpload {
            files,
            worker_js,
            rules,
            skipped_source_maps,
        })
    }

    async fn publish_pages(
        &mut self,
        target: &DeploymentTarget,
        upload: PagesUpload,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let PagesUpload {
            files,
            worker_js,
            rules,
            skipped_source_maps,
        } = upload;
        let secrets = self.read_secrets(&target.vault)?;
        let api_headers = Self::build_cf_headers(&target.vault, &secrets)?;
        let client = http_client()?;
        let project_path = format!(
            "/accounts/{}/pages/projects/{}",
            urlencode(&target.account_id),
            path_segment(&target.project)?
        );
        let base = format!("{}{project_path}", self.cf_base);

        let token_request = || {
            client
                .get(format!("{base}/upload-token"))
                .headers(api_headers.clone())
        };
        let mut token_response = send_with_retry(token_request()).await?;
        if token_response.status().as_u16() == 404 {
            self.create_pages_project(target, ctx).await?;
            token_response = send_with_retry(token_request()).await?;
        }
        if !token_response.status().is_success() {
            return Err(VaultError::CloudflareResponse(format!(
                "upload-token failed with HTTP {}",
                token_response.status().as_u16()
            )));
        }
        let token_data: Value = token_response.json().await?;
        let jwt = token_data
            .get("result")
            .and_then(|r| r.get("jwt"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                VaultError::CloudflareResponse(
                    "Cloudflare did not return a Pages upload token".into(),
                )
            })?;

        let manifest: Map<String, Value> = files
            .iter()
            .map(|file| {
                (
                    format!("/{}", file.relative),
                    Value::String(file.hash.clone()),
                )
            })
            .collect();
        let hashes: Vec<&str> = files.iter().map(|f| f.hash.as_str()).collect();
        let missing_response = send_with_retry(
            client
                .post(format!("{}/pages/assets/check-missing", self.cf_base))
                .bearer_auth(jwt)
                .json(&serde_json::json!({"hashes": hashes})),
        )
        .await?;
        if !missing_response.status().is_success() {
            return Err(VaultError::CloudflareResponse(format!(
                "asset check failed with HTTP {}",
                missing_response.status().as_u16()
            )));
        }
        let missing_data: Value = missing_response.json().await?;
        let missing: std::collections::HashSet<String> = missing_data
            .get("result")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();

        let to_upload: Vec<&DeployFile> =
            files.iter().filter(|f| missing.contains(&f.hash)).collect();
        for batch in pages_upload_batches(&to_upload) {
            // Read lazily, one batch at a time, and refuse content that
            // changed after it was hashed into the manifest.
            let mut body: Vec<Value> = Vec::with_capacity(batch.len());
            for file in batch {
                let bytes = read_regular_file(&file.path, PAGES_MAX_FILE_BYTES)?
                    .filter(|bytes| pages_asset_hash(&file.relative, bytes) == file.hash)
                    .ok_or_else(|| {
                        VaultError::InvalidRequest(format!(
                            "Pages asset '{}' changed during upload",
                            file.relative
                        ))
                    })?;
                body.push(serde_json::json!({
                    "base64": true,
                    "key": file.hash,
                    "metadata": {"contentType": content_type(&file.relative)},
                    "value": base64::engine::general_purpose::STANDARD.encode(&bytes),
                }));
            }
            let response = send_with_retry(
                client
                    .post(format!("{}/pages/assets/upload", self.cf_base))
                    .bearer_auth(jwt)
                    .json(&body),
            )
            .await?;
            if !response.status().is_success() {
                return Err(VaultError::CloudflareResponse(format!(
                    "asset upload failed with HTTP {}",
                    response.status().as_u16()
                )));
            }
        }

        // Wrangler registers the uploaded hashes before creating the
        // deployment. Without this step, the deployment record can be
        // accepted while its assets remain unavailable at the Pages URL.
        let upsert_response = send_with_retry(
            client
                .post(format!("{}/pages/assets/upsert-hashes", self.cf_base))
                .bearer_auth(jwt)
                .json(&serde_json::json!({"hashes": hashes})),
        )
        .await?;
        if !upsert_response.status().is_success() {
            return Err(VaultError::CloudflareResponse(format!(
                "asset hash registration failed with HTTP {}",
                upsert_response.status().as_u16()
            )));
        }

        let mut form =
            reqwest::multipart::Form::new().text("manifest", serde_json::to_string(&manifest)?);
        if let Some(branch) = &target.branch {
            form = form.text("branch", branch.clone());
        }
        form = form.text("pages_build_output_dir", target.output_dir.clone());
        for (name, text) in rules {
            // A file part, as Wrangler sends it: the API ignores these
            // fields without an error when they arrive as plain text.
            form = form.part(name, reqwest::multipart::Part::text(text).file_name(name));
        }
        // The worker bundle goes last, matching Wrangler's upload order.
        if let Some(js) = &worker_js {
            let (boundary, bundle) = build_pages_worker_bundle(
                js,
                target.compatibility_date.as_deref(),
                &target.compatibility_flags,
            )?;
            let mime = format!("multipart/form-data; boundary={}", boundary);
            form = form.part(
                "_worker.bundle",
                reqwest::multipart::Part::bytes(bundle)
                    .file_name("worker.bundle")
                    .mime_str(&mime)
                    .map_err(VaultError::CloudflareRequest)?,
            );
        }

        let mut unverified = self.ensure_pages_d1_bindings(target, ctx).await?;
        if let Some(config_path) = Self::target_config_path(target).filter(|_| worker_js.is_some())
        {
            let unset = unset_pages_settings(&config_path).map_err(VaultError::Policy)?;
            if !unset.is_empty() {
                unverified.push(format!(
                    "the Wrangler config also declares {}; Vaultly sets only D1 bindings, so check the others in the Pages project",
                    unset.join(", ")
                ));
            }
        }

        // Deployment creation is a multipart POST and reqwest cannot clone
        // multipart request bodies for retry. It also creates a new remote
        // deployment, so retrying it automatically could create duplicates.
        self.note_provider_change();
        let response = send_once(
            client
                .post(format!("{base}/deployments"))
                .headers(api_headers.clone())
                .multipart(form),
        )
        .await?;
        let status = response.status();
        let data: Value = response.json().await?;
        if !status.is_success() || data.get("success").and_then(Value::as_bool) == Some(false) {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages deployment failed with HTTP {}: {}",
                status.as_u16(),
                cloudflare_response_detail(&data)
            )));
        }
        let mut deployment = data.get("result").cloned().unwrap_or_default();
        if deployment.is_null() {
            return Err(VaultError::CloudflareResponse(
                "Pages deployment returned no result".into(),
            ));
        }
        let deployment_id = deployment
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string);
        self.audit(
            "DEPLOY",
            &format!(
                "target={} provider=pages status=submitted files={} deployment={}",
                target.id,
                files.len(),
                deployment_id.as_deref().unwrap_or("-")
            ),
            ctx,
        );

        let stage = self
            .await_pages_deployment(
                target,
                &project_path,
                deployment_id.as_deref(),
                &mut deployment,
                ctx,
            )
            .await;
        let shown_id = deployment_id.as_deref().unwrap_or("-");
        let (label, detail) = match &stage {
            PagesStage::Live => ("verified", String::new()),
            PagesStage::Working(detail) => ("pending", format!(" detail=[{detail}]")),
            PagesStage::Ended(detail) => ("failed", format!(" detail=[{detail}]")),
        };
        self.audit(
            "DEPLOY_VERIFY",
            &format!(
                "target={} provider=pages status={label} deployment={shown_id}{detail}",
                target.id
            ),
            ctx,
        );
        if let PagesStage::Ended(detail) = &stage {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages deployment '{shown_id}' did not go live: {detail}"
            )));
        }
        let live = stage == PagesStage::Live;
        if let PagesStage::Working(detail) = stage {
            unverified.push(format!("the deployment is not live yet: {detail}"));
        }
        let url = deployment
            .get("url")
            .and_then(Value::as_str)
            .or_else(|| deployment.get("aliases")?.get(0)?.as_str())
            .map(str::to_string);
        Ok(DeploymentResult {
            target: target.id.clone(),
            provider: DeploymentProvider::Pages,
            status: if live { "success" } else { "submitted" }.into(),
            verification: Some(match (live, unverified.is_empty()) {
                (false, _) => Verification::Pending,
                (true, true) => Verification::Confirmed,
                (true, false) => Verification::Partial,
            }),
            unverified,
            environment: deployment
                .get("environment")
                .and_then(Value::as_str)
                .filter(|env| matches!(*env, "production" | "preview"))
                .map(str::to_string),
            deployment_id,
            url,
            files: files.len(),
            skipped_source_maps,
        })
    }

    /// The bindings of a Pages project in both environments. A value never
    /// leaves this function: a plain-text variable can hold a secret too, so
    /// variables are listed by name and type only.
    pub async fn pages_bindings(
        &mut self,
        vault_name: &str,
        project: &str,
        ctx: &CallerContext,
    ) -> Result<Vec<PagesBinding>> {
        let path = format!("/pages/projects/{}", path_segment(project)?);
        let found = self
            .cloudflare_account_api(vault_name, "GET", &path, None, ctx)
            .await?;
        if !(200..300).contains(&found.status) {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages project lookup failed: {}",
                Self::cf_failure_detail(&path, found.status, &found.data)
            )));
        }
        Ok(pages_binding_list(&found.data["result"]))
    }

    /// Target-bound first boot: the registered target already authorizes
    /// this exact account and project (validated, human-registered or
    /// adopted), so create that Pages project, mirroring how a first Worker
    /// deploy creates the Worker. No other name can be created here.
    async fn create_pages_project(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<()> {
        let body = serde_json::json!({
            "name": target.project,
            "production_branch": target.branch.clone().unwrap_or_else(|| "main".to_string()),
        });
        let created = self
            .cloudflare_account_api_as(
                &target.vault,
                "POST",
                "/pages/projects",
                Some(body),
                CfUse::Pipeline,
                ctx,
            )
            .await?;
        if !(200..300).contains(&created.status) {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages project auto-create failed with HTTP {}: {}",
                created.status,
                cloudflare_response_detail(&created.data)
            )));
        }
        self.audit(
            "DEPLOY",
            &format!(
                "target={} provider=pages project_created={}",
                target.id, target.project
            ),
            ctx,
        );
        Ok(())
    }

    /// Point the project's D1 bindings at the databases the target's Wrangler
    /// config declares for the environment this deployment goes to. A Pages
    /// upload does not carry bindings itself, so without them the Worker's
    /// `env.DB` is undefined.
    ///
    /// The update touches one environment and only its `d1_databases`. That
    /// other settings survive a partial update is what Wrangler's own
    /// `pages secret put` relies on; Cloudflare does not document it. Nothing
    /// is sent when the bindings already match. Returns notes about bindings
    /// that could not be applied.
    async fn ensure_pages_d1_bindings(
        &mut self,
        target: &DeploymentTarget,
        ctx: &CallerContext,
    ) -> Result<Vec<String>> {
        let Some(config_path) = Self::target_config_path(target) else {
            return Ok(Vec::new());
        };
        if wrangler_d1_bindings(&config_path)
            .map_err(VaultError::Policy)?
            .is_empty()
        {
            return Ok(Vec::new());
        }
        let path = format!("/pages/projects/{}", path_segment(&target.project)?);
        let project = self
            .cloudflare_account_api_as(&target.vault, "GET", &path, None, CfUse::Pipeline, ctx)
            .await?;
        let Some(project) = (200..300)
            .contains(&project.status)
            .then(|| project.data.get("result").cloned())
            .flatten()
        else {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages project lookup failed with HTTP {}",
                project.status
            )));
        };
        let environment = pages_environment(
            target.branch.as_deref(),
            project.get("production_branch").and_then(Value::as_str),
        );
        let (wanted, incomplete): (Vec<_>, Vec<_>) = pages_d1_bindings(&config_path, environment)
            .map_err(VaultError::Policy)?
            .into_iter()
            .partition(|b| {
                !b.database_id.is_empty() && !Self::is_placeholder_d1_id(&b.database_id)
            });
        let notes = incomplete
            .iter()
            .map(|b| {
                format!(
                    "D1 binding '{}' has no database_id in the Wrangler config, so it was not applied to {environment}",
                    b.binding
                )
            })
            .collect();
        let config = project
            .get("deployment_configs")
            .and_then(|configs| configs.get(environment));
        let mut databases = config
            .and_then(|c| c.get("d1_databases"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut changed = Vec::new();
        for binding in &wanted {
            let bound = databases
                .get(&binding.binding)
                .and_then(|entry| entry.get("id"))
                .and_then(Value::as_str);
            if bound != Some(binding.database_id.as_str()) {
                changed.push(binding.binding.as_str());
                databases.insert(
                    binding.binding.clone(),
                    serde_json::json!({ "id": binding.database_id }),
                );
            }
        }
        if changed.is_empty() {
            return Ok(notes);
        }
        let mut update = serde_json::json!({ "d1_databases": databases });
        // Wrangler passes this through so a config-managed project stays one.
        if let Some(hash) = config
            .and_then(|c| c.get("wrangler_config_hash"))
            .filter(|hash| hash.is_string())
        {
            update["wrangler_config_hash"] = hash.clone();
        }
        let mut configs = Map::new();
        configs.insert(environment.to_string(), update);
        let updated = self
            .cloudflare_account_api_as(
                &target.vault,
                "PATCH",
                &path,
                Some(serde_json::json!({ "deployment_configs": configs })),
                CfUse::Pipeline,
                ctx,
            )
            .await?;
        if !(200..300).contains(&updated.status) {
            return Err(VaultError::CloudflareResponse(format!(
                "Pages D1 binding update failed with HTTP {}: {}",
                updated.status,
                cloudflare_response_detail(&updated.data)
            )));
        }
        self.audit(
            "PAGES_BINDINGS_SYNC",
            &format!(
                "target={} project={} environment={environment} bindings={}",
                target.id,
                target.project,
                changed.join(",")
            ),
            ctx,
        );
        Ok(notes)
    }

    /// Ask Cloudflare for the deployment until it is live, has ended another
    /// way, or the waits run out. `deployment` holds the latest answer.
    async fn await_pages_deployment(
        &mut self,
        target: &DeploymentTarget,
        project_path: &str,
        id: Option<&str>,
        deployment: &mut Value,
        ctx: &CallerContext,
    ) -> PagesStage {
        let mut stage = pages_stage(deployment);
        let Some(path) = id
            .and_then(|id| path_segment(id).ok())
            .map(|id| format!("{project_path}/deployments/{id}"))
        else {
            return stage;
        };
        for wait in self.pages_status_waits.clone() {
            if !matches!(stage, PagesStage::Working(_)) {
                break;
            }
            tokio::time::sleep(wait).await;
            match self
                .cf_send(&target.vault, "GET", &path, None, &[], ctx)
                .await
            {
                Ok(r) if (200..300).contains(&r.status) => {
                    if let Some(latest) = r.data.get("result").filter(|v| v.is_object()) {
                        *deployment = latest.clone();
                        stage = pages_stage(deployment);
                    }
                }
                Ok(r) => {
                    stage = PagesStage::Working(format!(
                        "its status could not be read (HTTP {})",
                        r.status
                    ));
                }
                Err(e) => {
                    stage =
                        PagesStage::Working(format!("its status could not be read ({})", e.code()));
                }
            }
        }
        stage
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{agent, Site, CF_TOKEN, DB_URL};

    const D1: &str = "name = \"site\"\npages_build_output_dir = \"dist\"\n\
        [[d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"app\"\ndatabase_id = \"db-main\"\n";

    /// Requests that change something at the provider.
    fn changes(site: &Site) -> Vec<String> {
        site.cloud
            .request_log()
            .into_iter()
            .filter(|line| !line.starts_with("GET ") && !line.contains("/pages/assets/"))
            .map(|line| line.replace(&format!("/accounts/{}", crate::test_support::ACCOUNT), ""))
            .collect()
    }

    fn bodies(site: &Site, method: &str) -> Vec<Value> {
        site.cloud
            .account()
            .requests
            .iter()
            .filter(|r| r.method == method)
            .filter_map(|r| serde_json::from_str(&r.body).ok())
            .collect()
    }

    #[tokio::test]
    async fn a_deploy_succeeds_only_once_cloudflare_reports_it_live() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.cloud.account().deployment_stages = vec![
            ("queued", "active"),
            // An earlier stage's success is not the deployment's.
            ("build", "success"),
            ("deploy", "active"),
            ("deploy", "success"),
        ];
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(done.status, "success");
        assert_eq!(done.verification, Some(Verification::Confirmed));
        assert_eq!(done.environment.as_deref(), Some("production"));
        assert!(done.unverified.is_empty());

        // Still processing when Vaultly stops waiting: submitted, not done.
        site.cloud.account().deployment_stages = vec![("deploy", "active")];
        let waiting = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(waiting.status, "submitted");
        assert_eq!(waiting.verification, Some(Verification::Pending));
        assert!(waiting.unverified[0].contains("not live yet"));
        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Submitted);

        // The status cannot be read: also submitted, never a success.
        site.cloud.account().deployment_stages = vec![("queued", "active")];
        site.cloud
            .account()
            .failures
            .push(crate::sandbox::FakeFailure {
                method: "GET".into(),
                path_contains: "/deployments/".into(),
                status: 500,
                times: usize::MAX,
            });
        let unknown = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(unknown.status, "submitted");
        assert!(unknown.unverified[0].contains("could not be read"));
    }

    #[tokio::test]
    async fn a_deployment_that_ends_badly_is_an_error() {
        for (stage, status) in [
            ("deploy", "failure"),
            ("build", "canceled"),
            ("deploy", "skipped"),
        ] {
            let mut site = Site::new().await;
            site.grant("a", &[Operation::Deploy]);
            site.cloud.account().deployment_stages = vec![("queued", "active"), (stage, status)];
            let error = site.deploy(&agent("a")).await.unwrap_err();
            assert_eq!(error.code(), "cloudflare_error");
            assert!(error.to_string().contains(status), "{error}");
            let receipt = site.engine.take_last_receipt().unwrap();
            assert_eq!(receipt.state, OperationState::Failed);
            assert!(receipt.provider_change_attempted);
            assert_eq!(receipt.retry, Some(crate::receipt::RetryAdvice::CheckFirst));
        }
    }

    #[tokio::test]
    async fn d1_bindings_change_one_environment_and_only_when_they_differ() {
        let mut site = Site::new().await;
        site.config(D1);
        // `deploy` alone is enough: no `cf_write` for the pinned bindings.
        site.grant("a", &[Operation::Deploy]);
        {
            let mut account = site.cloud.account();
            account.add_database("db-main", "app", &[]);
            let project = account.projects.get_mut("site").unwrap();
            project["deployment_configs"] = serde_json::json!({
                "production": {
                    "env_vars": {"API_KEY": {"type": "secret_text", "value": ""}},
                    "compatibility_flags": ["nodejs_compat"],
                    "d1_databases": {"OTHER": {"id": "db-other"}},
                    "wrangler_config_hash": "abc",
                },
                "preview": {"env_vars": {"MODE": {"type": "plain_text", "value": "preview"}}},
            });
        }
        site.deploy(&agent("a")).await.unwrap();
        let sent = bodies(&site, "PATCH");
        assert_eq!(
            sent,
            [serde_json::json!({"deployment_configs": {"production": {
                "d1_databases": {"DB": {"id": "db-main"}, "OTHER": {"id": "db-other"}},
                "wrangler_config_hash": "abc",
            }}})]
        );
        assert_eq!(
            changes(&site),
            [
                "PATCH /pages/projects/site",
                "POST /pages/projects/site/deployments"
            ]
        );
        // The bindings match now, so the next deploy leaves the project alone.
        site.deploy(&agent("a")).await.unwrap();
        assert_eq!(bodies(&site, "PATCH").len(), 1);
    }

    #[tokio::test]
    async fn a_preview_deploy_never_changes_production_bindings() {
        let mut site = Site::new().await;
        site.target.branch = Some("feature".into());
        site.config(&format!(
            "{D1}[[env.preview.d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"app-preview\"\ndatabase_id = \"db-preview\"\n"
        ));
        site.grant("a", &[Operation::Deploy]);
        site.cloud.account().add_database("db-main", "app", &[]);
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(done.environment.as_deref(), Some("preview"));
        assert_eq!(
            bodies(&site, "PATCH"),
            [serde_json::json!({"deployment_configs": {"preview": {
                "d1_databases": {"DB": {"id": "db-preview"}},
            }}})]
        );

        // A preview that overrides other settings but names no database gets
        // none, instead of silently writing to production's.
        let mut site = Site::new().await;
        site.target.branch = Some("feature".into());
        site.config(&format!("{D1}[env.preview.vars]\nMODE = \"preview\"\n"));
        site.grant("a", &[Operation::Deploy]);
        site.cloud.account().add_database("db-main", "app", &[]);
        site.deploy(&agent("a")).await.unwrap();
        assert!(bodies(&site, "PATCH").is_empty());
    }

    #[tokio::test]
    async fn a_refused_build_changes_nothing_at_cloudflare() {
        let mut site = Site::new().await;
        site.config(D1);
        site.grant("a", &[Operation::Deploy]);
        site.write("dist/app.js", &format!("const url = '{DB_URL}';"));
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(!error.contains(DB_URL));
        assert_eq!(site.cloud.request_log(), Vec::<String>::new());
        let receipt = site.engine.take_last_receipt().unwrap();
        assert!(!receipt.provider_change_attempted);
        // Refused, not failed: the same call would be refused again.
        assert_eq!(receipt.state, crate::receipt::OperationState::Denied);
        assert_eq!(receipt.retry, None);
    }

    #[tokio::test]
    async fn a_first_deploy_creates_the_project_before_binding_databases() {
        let mut site = Site::new().await;
        site.config(D1);
        site.grant("a", &[Operation::Deploy]);
        {
            let mut account = site.cloud.account();
            account.projects.clear();
            account.add_database("db-main", "app", &[]);
        }
        site.deploy(&agent("a")).await.unwrap();
        assert_eq!(
            changes(&site),
            [
                "POST /pages/projects",
                "PATCH /pages/projects/site",
                "POST /pages/projects/site/deployments"
            ]
        );
    }

    #[tokio::test]
    async fn functions_are_not_silently_left_out() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.write("functions/api/hello.js", "export const onRequest = 1;");
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("wrangler:pages-deploy"), "{error}");
        assert_eq!(site.cloud.request_log(), Vec::<String>::new());

        // A `_worker.js` takes their place, as with Wrangler.
        site.write("dist/_worker.js", "export default {};");
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(done.verification, Some(Verification::Confirmed));

        // Bindings that Vaultly does not set are named, not assumed.
        site.config(&format!(
            "{}[[kv_namespaces]]\nbinding = \"KV\"\nid = \"kv-1\"\n",
            "name = \"site\"\npages_build_output_dir = \"dist\"\n"
        ));
        let done = site.deploy(&agent("a")).await.unwrap();
        assert_eq!(done.verification, Some(Verification::Partial));
        assert!(done.unverified[0].contains("kv_namespaces"), "{done:?}");
    }

    #[tokio::test]
    async fn a_config_for_another_account_is_refused() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        let config = |account: &str| {
            format!(
                "name = \"site\"\naccount_id = \"{account}\"\npages_build_output_dir = \"dist\"\n"
            )
        };
        site.config(&config(&"b".repeat(32)));
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("names Cloudflare account"), "{error}");
        assert_eq!(site.cloud.request_log(), Vec::<String>::new());
        site.config(&config(crate::test_support::ACCOUNT));
        site.deploy(&agent("a")).await.unwrap();
    }

    #[tokio::test]
    async fn a_replaced_value_is_not_published_either() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.engine
            .add_secret(
                crate::test_support::VAULT,
                "DATABASE_URL",
                "marker-new-database-url",
                CallerContext::owner(),
            )
            .unwrap();
        site.write("dist/_headers", &format!("/*\n  X-Old: {DB_URL}\n"));
        let error = site.deploy(&agent("a")).await.unwrap_err().to_string();
        assert!(error.contains("contains a value stored"), "{error}");
        assert_eq!(site.cloud.request_log(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn header_and_redirect_rules_are_sent_as_files() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.write("dist/_headers", "/*\n  X-Frame-Options: DENY\n");
        site.write("dist/_redirects", "/old /new 301\n");
        site.deploy(&agent("a")).await.unwrap();
        let account = site.cloud.account();
        let form = &account
            .requests
            .iter()
            .find(|r| r.method == "POST" && r.path.ends_with("/deployments"))
            .unwrap()
            .body;
        for name in ["_headers", "_redirects"] {
            assert!(
                form.contains(&format!("name=\"{name}\"; filename=\"{name}\"")),
                "{form}"
            );
        }
    }

    #[test]
    fn listed_bindings_never_carry_a_value() {
        let project = serde_json::json!({"deployment_configs": {
            "production": {
                "env_vars": {
                    "API_KEY": {"type": "secret_text", "value": ""},
                    "MODE": {"type": "plain_text", "value": "marker-plain-text"},
                },
                "d1_databases": {"DB": {"id": "db-1"}},
                "kv_namespaces": {"KV": {"namespace_id": "kv-1"}},
                "compatibility_date": "2026-01-01",
                "placement": {"mode": "smart"},
            },
            "preview": {"r2_buckets": {"FILES": {"name": "files", "jurisdiction": "eu"}}},
        }});
        let listed = pages_binding_list(&project);
        let shown: Vec<String> = listed
            .iter()
            .map(|b| {
                format!(
                    "{} {} {} {}",
                    b.environment,
                    b.kind,
                    b.name,
                    b.resource.as_deref().unwrap_or("-")
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                "production d1_databases DB db-1",
                "production env_vars API_KEY secret_text",
                "production env_vars MODE plain_text",
                "production kv_namespaces KV kv-1",
                "preview r2_buckets FILES files",
            ]
        );
    }

    #[tokio::test]
    async fn no_request_log_or_result_holds_a_stored_value() {
        let mut site = Site::new().await;
        site.config(D1);
        site.grant("a", &[Operation::Deploy]);
        site.cloud.account().add_database("db-main", "app", &[]);
        let done = site.deploy(&agent("a")).await.unwrap();
        let receipt = site.engine.take_last_receipt().unwrap();
        let seen = format!(
            "{}{}{}",
            serde_json::to_string(&done).unwrap(),
            serde_json::to_string(&receipt).unwrap(),
            site.store_text()
        );
        for marker in [CF_TOKEN, DB_URL] {
            assert!(!seen.contains(marker));
        }
        // The provider call was authenticated without the value being kept.
        assert!(site
            .cloud
            .account()
            .requests
            .iter()
            .all(|r| r.authenticated));
    }
}
