//! Synthetic providers and a fictional project for the demo, tests and
//! benchmarks.
//!
//! [`FakeCloud`] listens on a random loopback port and keeps one fictional
//! Cloudflare account in memory: Pages projects and deployments, Workers and
//! their secret names, D1 databases with applied migrations, and R2 buckets.
//! It also takes the requests that copy a credential to another service, and
//! those that reset the password of a Neon role, and holds fictional Netlify
//! sites. It implements only the requests Vaultly sends and never contacts a real provider, so a workflow
//! that passes here is evidence about Vaultly's behavior, not the provider's:
//! where that is not documented, the fake encodes an assumption (partial
//! project updates are merged, as Wrangler relies on).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::deploy::{DeploymentProvider, DeploymentTarget};
use crate::error::Result;
use crate::policy::CallerContext;
use crate::VaultEngine;

/// Largest request the fake reads.
const MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// One request the fake received.
#[derive(Debug, Clone)]
pub struct FakeRequest {
    pub method: String,
    /// Path and query.
    pub path: String,
    /// Whether an Authorization or X-Auth-Key header was present. Its value
    /// is never kept.
    pub authenticated: bool,
    /// Body as (lossy) text.
    pub body: String,
}

/// Answer the next matching requests with an error instead.
#[derive(Debug, Clone)]
pub struct FakeFailure {
    pub method: String,
    pub path_contains: String,
    /// HTTP status; `0` closes the connection without an answer, `1` does
    /// what was asked and then closes it.
    pub status: u16,
    pub times: usize,
}

#[derive(Debug, Clone, Default)]
pub struct FakeDatabase {
    pub name: String,
    pub applied_migrations: Vec<String>,
    /// Text file with further applied migrations, one per line. The
    /// workspace's `npm` stand-in appends to it.
    pub applied_file: Option<PathBuf>,
}

impl FakeDatabase {
    fn applied(&self) -> Vec<String> {
        let recorded = self
            .applied_file
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_default();
        let mut names = self.applied_migrations.clone();
        names.extend(recorded.lines().map(str::to_string));
        names
    }
}

/// The Neon side: one role of one branch.
pub struct FakeNeon {
    pub endpoint: String,
    /// The password that works now. Each reset makes another one.
    pub password: String,
    pub resets: usize,
    /// Status of the operation a reset starts, then of each later check; the
    /// last entry repeats.
    pub statuses: Vec<&'static str>,
    checks: usize,
    /// Called when a reset has changed the password, before the answer.
    pub on_reset: Option<Box<dyn Fn() + Send>>,
}

impl Default for FakeNeon {
    fn default() -> Self {
        FakeNeon {
            endpoint: NEON_ENDPOINT.into(),
            password: NEON_PASSWORD.into(),
            resets: 0,
            statuses: vec!["running", "finished"],
            checks: 0,
            on_reset: None,
        }
    }
}

impl FakeNeon {
    fn operation(&self) -> Value {
        let status = self.statuses.get(self.checks).or(self.statuses.last());
        json!({"id": "a07f8772-1877-4da9-a939-3a3ae62d1d8d", "action": "apply_config", "status": status})
    }
}

/// The fictional account.
#[derive(Default)]
pub struct FakeAccount {
    /// Pages projects by name, as Cloudflare would return them.
    pub projects: BTreeMap<String, Value>,
    /// Worker names and their secret names.
    pub workers: BTreeMap<String, BTreeSet<String>>,
    /// A file that a stand-in `npm run deploy` touches. Its time is when the
    /// Workers were last published.
    pub worker_marker: Option<PathBuf>,
    /// D1 databases by id.
    pub databases: BTreeMap<String, FakeDatabase>,
    pub buckets: BTreeSet<String>,
    /// Vercel variables written, as `project/target/name`.
    pub vercel_env: BTreeSet<String>,
    /// Variables at the other services, as `gitlab/acme%2Fweb/production/NAME`
    /// or `render/srv-1/NAME`.
    pub copies: BTreeSet<String>,
    pub neon: FakeNeon,
    /// `latest_stage` (name, status) of a new deployment, then of each later
    /// status check; the last entry repeats. Empty: live immediately.
    pub deployment_stages: Vec<(&'static str, &'static str)>,
    /// Netlify sites by id, as Netlify would return them.
    pub netlify_sites: BTreeMap<String, Value>,
    /// Ids of the Netlify teams the token belongs to.
    pub netlify_teams: Vec<String>,
    /// States of a Netlify deploy that has all its files, one for each status
    /// check; the last entry repeats. Empty: ready immediately.
    pub netlify_states: Vec<&'static str>,
    netlify_deploys: Vec<FakeNetlifyDeploy>,
    pub failures: Vec<FakeFailure>,
    pub requests: Vec<FakeRequest>,
    deployments: Vec<FakeDeployment>,
}

#[derive(Debug)]
struct FakeDeployment {
    id: String,
    project: String,
    environment: &'static str,
    checks: usize,
}

/// A Netlify deploy: the announced digest of each path, and what is missing.
#[derive(Debug)]
struct FakeNetlifyDeploy {
    id: String,
    site: String,
    files: BTreeMap<String, String>,
    missing: BTreeSet<String>,
    /// Announced with `async`: the first status check still compares.
    comparing: bool,
    checks: usize,
}

impl FakeAccount {
    /// Add a Netlify site of a team the token belongs to. The answer has
    /// fields that Vaultly must not repeat.
    pub fn add_netlify_site(&mut self, id: &str, name: &str, team: &str) {
        self.netlify_teams.push(team.to_string());
        self.netlify_sites.insert(
            id.to_string(),
            json!({
                "id": id, "name": name, "account_id": team,
                "ssl_url": format!("https://{name}.netlify.app"),
                "password": "fake-site-password", "deploy_hook": "https://fake-build-hook.example",
                "build_settings": {"repo_url": "", "env": {"UI_VARIABLE": "fake-ui-variable"}},
                "published_deploy": {"id": "previous", "locked": false},
                "prevent_non_git_prod_deploys": false,
            }),
        );
    }

    /// Paths of the newest Netlify deploy, and whether all its files arrived.
    pub fn netlify_deploy(&self) -> Option<(Vec<&str>, bool)> {
        let deploy = self.netlify_deploys.last()?;
        let paths = deploy.files.keys().map(String::as_str).collect();
        Some((paths, deploy.missing.is_empty()))
    }

    fn answer_netlify(&mut self, method: &str, path: &[&str], body: &str) -> (u16, Value) {
        let error = |status: u16, text: &str| (status, json!({"code": status, "message": text}));
        match (method, path) {
            ("GET", ["accounts"]) => (
                200,
                self.netlify_teams
                    .iter()
                    .map(|id| json!({"id": id, "name": "Acme", "billing_email": "billing@acme.example"}))
                    .collect(),
            ),
            (_, ["sites", site, ..]) if !self.netlify_sites.contains_key(*site) => {
                error(404, "Not Found")
            }
            ("GET", ["sites", site]) => (200, self.netlify_sites[*site].clone()),
            ("POST", ["sites", site, "deploys"]) => {
                let request: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                let files: BTreeMap<String, String> =
                    serde_json::from_value(request["files"].clone()).unwrap_or_default();
                // Netlify has the files of earlier deploys.
                let known = |sha1: &String| {
                    self.netlify_deploys.iter().any(|deploy| {
                        deploy.files.values().any(|v| v == sha1) && !deploy.missing.contains(sha1)
                    })
                };
                let missing: BTreeSet<String> =
                    files.values().filter(|sha1| !known(sha1)).cloned().collect();
                let id = format!("netlify{:05}", self.netlify_deploys.len() + 1);
                let comparing = request["async"] == true;
                self.netlify_deploys.push(FakeNetlifyDeploy {
                    id,
                    site: site.to_string(),
                    files,
                    missing,
                    comparing,
                    checks: 0,
                });
                (200, self.netlify_answer(self.netlify_deploys.len() - 1))
            }
            ("GET", ["sites", _, "deploys", id]) => {
                match self.netlify_deploys.iter().position(|d| d.id == *id) {
                    Some(index) => {
                        let answer = self.netlify_answer(index);
                        let deploy = &mut self.netlify_deploys[index];
                        if deploy.comparing {
                            deploy.comparing = false;
                        } else if deploy.missing.is_empty() {
                            deploy.checks += 1;
                        }
                        (200, answer)
                    }
                    None => error(404, "Not Found"),
                }
            }
            ("PUT", ["deploys", id, "files", file @ ..]) => {
                let sha1 = crate::engine::netlify::sha1_hex(body.as_bytes());
                let path = format!("/{}", file.join("/"));
                let deploy = self.netlify_deploys.iter_mut().find(|d| d.id == *id);
                let matches = |deploy: &&mut FakeNetlifyDeploy| {
                    deploy.files.iter().any(|(name, digest)| {
                        let name: Vec<String> =
                            name.split('/').map(crate::engine::urlencode).collect();
                        name.join("/") == path && *digest == sha1
                    })
                };
                match deploy.filter(matches) {
                    Some(deploy) => {
                        deploy.missing.remove(&sha1);
                        (200, json!({"path": path, "sha": sha1}))
                    }
                    None => error(422, "The file does not match the deploy"),
                }
            }
            _ => error(404, "The sandbox does not implement this request"),
        }
    }

    /// A Netlify deploy as it stands. A ready one becomes the site's
    /// published deploy, unless publishing is locked.
    fn netlify_answer(&mut self, index: usize) -> Value {
        let deploy = &self.netlify_deploys[index];
        let state = if deploy.comparing {
            "preparing"
        } else if !deploy.missing.is_empty() {
            "uploading"
        } else {
            let states = &self.netlify_states;
            let state = states.get(deploy.checks).or(states.last());
            state.copied().unwrap_or("ready")
        };
        let mut answer = json!({
            "id": deploy.id, "site_id": deploy.site, "state": state,
            "deploy_ssl_url": format!("https://{}--acme.netlify.app", deploy.id),
        });
        if !deploy.comparing {
            answer["required"] = json!(deploy.missing);
        }
        if state == "error" {
            answer["error_message"] = json!("Simulated: processing failed");
        }
        if let Some(site) = self.netlify_sites.get_mut(&deploy.site) {
            let published = &mut site["published_deploy"];
            if state == "ready" && published["locked"] != true {
                published["id"] = json!(deploy.id);
            }
        }
        answer
    }

    /// Add a Pages project whose production branch is `main`.
    pub fn add_project(&mut self, name: &str) {
        self.projects.insert(
            name.to_string(),
            json!({
                "name": name,
                "production_branch": "main",
                "deployment_configs": {"production": {}, "preview": {}},
            }),
        );
    }

    pub fn add_database(&mut self, id: &str, name: &str, applied: &[&str]) {
        self.databases.insert(
            id.to_string(),
            FakeDatabase {
                name: name.to_string(),
                applied_migrations: applied.iter().map(|m| m.to_string()).collect(),
                applied_file: None,
            },
        );
    }

    /// Number of deployments created.
    pub fn deployment_count(&self) -> usize {
        self.deployments.len()
    }

    fn deployment(&self, index: usize) -> Value {
        let deployment = &self.deployments[index];
        let (name, status) = self
            .deployment_stages
            .get(deployment.checks)
            .or(self.deployment_stages.last())
            .copied()
            .unwrap_or(("deploy", "success"));
        json!({
            "id": deployment.id,
            "url": format!("https://{}.{}.pages.dev", deployment.id, deployment.project),
            "environment": deployment.environment,
            "latest_stage": {"name": name, "status": status},
        })
    }

    fn take_failure(&mut self, method: &str, path: &str) -> Option<u16> {
        let failure = self
            .failures
            .iter_mut()
            .find(|f| f.times > 0 && f.method == method && path.contains(&f.path_contains))?;
        failure.times -= 1;
        Some(failure.status)
    }

    /// Route one request to `(status, body)`.
    fn answer(&mut self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let ok = |result: Value| {
            (
                200,
                json!({"success": true, "errors": [], "result": result}),
            )
        };
        let error = |status: u16, message: &str| {
            (
                status,
                json!({"success": false, "errors": [{"code": 1, "message": message}], "result": null}),
            )
        };
        let bare = path.split('?').next().unwrap_or(path);
        let json_body = || serde_json::from_str::<Value>(body).unwrap_or(Value::Null);
        let segments: Vec<&str> = bare.trim_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            ("GET", ["user", "tokens", "verify"])
            | ("GET", ["accounts", _, "tokens", "verify"]) => {
                ok(json!({"id": "fake-token", "status": "active"}))
            }
            ("POST", ["pages", "assets", "check-missing"]) => {
                ok(json_body().get("hashes").cloned().unwrap_or(json!([])))
            }
            ("POST", ["pages", "assets", "upload" | "upsert-hashes"]) => ok(json!({})),

            ("GET", ["accounts", _, "pages", "projects"]) => {
                ok(self.projects.values().cloned().collect())
            }
            ("POST", ["accounts", _, "pages", "projects"]) => {
                let request = json_body();
                let name = request["name"].as_str().unwrap_or_default().to_string();
                self.add_project(&name);
                if let Some(branch) = request.get("production_branch") {
                    self.projects.get_mut(&name).expect("just added")["production_branch"] =
                        branch.clone();
                }
                ok(self.projects[&name].clone())
            }
            (_, ["accounts", _, "pages", "projects", name, ..])
                if !self.projects.contains_key(*name) =>
            {
                error(404, "Project not found")
            }
            ("GET", ["accounts", _, "pages", "projects", name]) => ok(self.projects[*name].clone()),
            ("PATCH", ["accounts", _, "pages", "projects", name]) => {
                let project = self.projects.get_mut(*name).expect("checked above");
                merge(project, &json_body());
                ok(project.clone())
            }
            ("GET", ["accounts", _, "pages", "projects", _, "upload-token"]) => {
                ok(json!({"jwt": "fake-upload-token"}))
            }
            ("POST", ["accounts", _, "pages", "projects", name, "deployments"]) => {
                let branch = multipart_text(body, "branch");
                let production = self.projects[*name]["production_branch"].as_str();
                let environment = crate::deploy::pages_environment(branch.as_deref(), production);
                self.deployments.push(FakeDeployment {
                    id: format!("dep{:05}", self.deployments.len() + 1),
                    project: name.to_string(),
                    environment,
                    checks: 0,
                });
                ok(self.deployment(self.deployments.len() - 1))
            }
            ("GET", ["accounts", _, "pages", "projects", _, "deployments", id]) => {
                match self.deployments.iter().position(|d| d.id == *id) {
                    Some(index) => {
                        self.deployments[index].checks += 1;
                        ok(self.deployment(index))
                    }
                    None => error(404, "Deployment not found"),
                }
            }

            ("GET", ["accounts", _, "workers", "scripts"]) => {
                let published = self.worker_marker.as_ref().map(|marker| {
                    let time = std::fs::metadata(marker).and_then(|info| info.modified());
                    time.map_or(chrono::DateTime::UNIX_EPOCH, Into::into)
                        .to_rfc3339()
                });
                ok(self
                    .workers
                    .keys()
                    .map(|name| json!({"id": name, "modified_on": published}))
                    .collect())
            }
            (_, ["accounts", _, "workers", "scripts", name, ..])
                if !self.workers.contains_key(*name) =>
            {
                error(404, "Worker not found")
            }
            ("GET", ["accounts", _, "workers", "scripts", name, "secrets"]) => ok(self.workers
                [*name]
                .iter()
                .map(|secret| json!({"name": secret, "type": "secret_text"}))
                .collect()),
            ("PUT", ["accounts", _, "workers", "scripts", name, "secrets"]) => {
                let secret = json_body()["name"].as_str().unwrap_or_default().to_string();
                let secrets = self.workers.get_mut(*name).expect("checked above");
                secrets.insert(secret.clone());
                ok(json!({"name": secret, "type": "secret_text"}))
            }
            ("DELETE", ["accounts", _, "workers", "scripts", name, "secrets", secret]) => {
                let secrets = self.workers.get_mut(*name).expect("checked above");
                if secrets.remove(*secret) {
                    ok(Value::Null)
                } else {
                    error(404, "Secret not found")
                }
            }

            ("GET", ["accounts", _, "d1", "database"]) => ok(self
                .databases
                .iter()
                .map(|(id, db)| json!({"uuid": id, "name": db.name}))
                .collect()),
            ("GET", ["accounts", _, "d1", "database", id]) => match self.databases.get(*id) {
                Some(db) => ok(json!({"uuid": id, "name": db.name})),
                None => error(404, "Database not found"),
            },
            ("POST", ["accounts", _, "d1", "database", id, "query"]) => {
                match self.databases.get(*id) {
                    Some(db) => {
                        let rows: Vec<Value> = db
                            .applied()
                            .iter()
                            .map(|name| json!({"name": name}))
                            .collect();
                        ok(json!([{"success": true, "results": rows}]))
                    }
                    None => error(404, "Database not found"),
                }
            }

            ("GET", ["accounts", _, "r2", "buckets"]) => ok(json!({
                "buckets": self.buckets.iter().map(|name| json!({"name": name})).collect::<Vec<_>>()
            })),
            ("GET", ["accounts", _, "r2", "buckets", name]) if self.buckets.contains(*name) => {
                ok(json!({"name": name}))
            }

            ("GET", ["accounts", id]) => ok(json!({"id": id, "name": "Acme"})),
            ("GET", ["zones"]) => {
                ok(json!([{"id": "zone1", "name": "acme.example", "status": "active"}]))
            }
            ("GET", ["zones", "zone1", "dns_records"]) => ok(json!([
                {"id": "rec1", "type": "CNAME", "name": "acme.example", "content": "acme-web.pages.dev", "proxied": true},
            ])),
            ("GET", ["accounts", _, "storage", "kv", "namespaces"]) => {
                ok(json!([{"id": "kv1", "title": "acme-sessions"}]))
            }
            ("GET", ["accounts", _, "workers", "scripts", _, "versions"]) => ok(json!({
                "items": [{"id": "ver1", "created_on": "2026-01-01T00:00:00Z", "author_email": "dev@acme.example"}],
            })),

            (_, ["api", "v1", netlify @ ..]) => self.answer_netlify(method, netlify, body),
            ("POST", ["v10", "projects", project, "env"]) => {
                let request = json_body();
                let name = request["key"].as_str().unwrap_or_default();
                let target = request["target"][0].as_str().unwrap_or_default();
                self.vercel_env.insert(format!("{project}/{target}/{name}"));
                (201, json!({"created": {"key": name, "target": [target]}}))
            }
            (_, ["api", "v2", "projects", project, ..]) if *project != NEON_PROJECT => {
                (404, json!({"code": "", "message": "project not found"}))
            }
            ("GET", ["api", "v2", "projects", _, "branches", NEON_BRANCH, "endpoints"]) => {
                let id = &self.neon.endpoint;
                let host = format!("{id}.eu-central-1.aws.neon.tech");
                (200, json!({"endpoints": [{"id": id, "host": host}]}))
            }
            (
                "POST",
                ["api", "v2", "projects", _, "branches", NEON_BRANCH, "roles", NEON_ROLE, "reset_password"],
            ) => {
                self.neon.resets += 1;
                self.neon.checks = 0;
                self.neon.password = format!("{NEON_NEW_PASSWORD}{}", self.neon.resets);
                if let Some(then) = &self.neon.on_reset {
                    then();
                }
                (
                    200,
                    json!({
                        "role": {"name": NEON_ROLE, "password": self.neon.password, "protected": false},
                        "operations": [self.neon.operation()],
                    }),
                )
            }
            (
                "GET",
                ["api", "v2", "projects", _, "branches", NEON_BRANCH, "roles", NEON_ROLE, "reveal_password"],
            ) => (200, json!({"password": self.neon.password})),
            ("GET", ["api", "v2", "projects", _, "operations", _]) => {
                self.neon.checks += 1;
                (200, json!({"operation": self.neon.operation()}))
            }
            (_, ["api", "v2", "projects", ..]) => {
                (404, json!({"code": "", "message": "role not found"}))
            }
            ("PUT", ["api", "v4", "projects", project, "variables", name]) => {
                let request = json_body();
                let scope = request["filter"]["environment_scope"].as_str();
                let place = format!("gitlab/{project}/{}/{name}", scope.unwrap_or("*"));
                if self.copies.contains(&place) {
                    (200, json!({"key": name, "value": request["value"]}))
                } else {
                    (404, json!({"message": "404 Variable Not Found"}))
                }
            }
            ("POST", ["api", "v4", "projects", project, "variables"]) => {
                let request = json_body();
                let text = |name: &str| request[name].as_str().unwrap_or_default();
                let (name, scope) = (text("key"), text("environment_scope"));
                self.copies
                    .insert(format!("gitlab/{project}/{scope}/{name}"));
                (201, json!({"key": name, "value": request["value"]}))
            }
            ("PUT", ["v1", "services", service, "env-vars", name]) => {
                self.copies.insert(format!("render/{service}/{name}"));
                (
                    200,
                    json!({"envVar": {"key": name, "value": json_body()["value"]}}),
                )
            }
            ("POST", ["v1", "projects", project, "secrets"]) => {
                for secret in json_body().as_array().into_iter().flatten() {
                    let name = secret["name"].as_str().unwrap_or_default();
                    self.copies.insert(format!("supabase/{project}/{name}"));
                }
                (201, Value::Null)
            }
            _ => error(404, "The sandbox does not implement this request"),
        }
    }
}

/// Merge `update` into `target`: objects by key, `null` removes a key,
/// everything else replaces.
fn merge(target: &mut Value, update: &Value) {
    let Value::Object(update) = update else {
        *target = update.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    let target = target.as_object_mut().expect("just made an object");
    for (key, value) in update {
        if value.is_null() {
            target.remove(key);
        } else {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
    }
}

/// Text of one plain multipart field.
fn multipart_text(body: &str, name: &str) -> Option<String> {
    let start = body.find(&format!("name=\"{name}\"\r\n"))?;
    let value = body[start..].split_once("\r\n\r\n")?.1;
    Some(value.split_once("\r\n")?.0.to_string())
}

/// The running fake. Dropping it stops the listener.
pub struct FakeCloud {
    base_url: String,
    account: Arc<Mutex<FakeAccount>>,
    listener: tokio::task::JoinHandle<()>,
}

impl FakeCloud {
    /// Start listening on a free loopback port.
    pub async fn start() -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base_url = format!("http://{}", listener.local_addr()?);
        let account = Arc::new(Mutex::new(FakeAccount::default()));
        let shared = account.clone();
        let listener = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                tokio::spawn(serve(socket, shared.clone()));
            }
        });
        Ok(FakeCloud {
            base_url,
            account,
            listener,
        })
    }

    /// Base URL for [`VaultEngine::cf_base`](crate::VaultEngine) and
    /// `vercel_base`.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The account, to prepare or inspect it. Do not hold the guard across
    /// an engine call: requests need it.
    pub fn account(&self) -> MutexGuard<'_, FakeAccount> {
        self.account.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `METHOD path` of every request so far, without queries.
    pub fn request_log(&self) -> Vec<String> {
        self.account()
            .requests
            .iter()
            .map(|r| {
                let path = r.path.split('?').next().unwrap_or(&r.path);
                format!("{} {path}", r.method)
            })
            .collect()
    }
}

impl Drop for FakeCloud {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

async fn serve(mut socket: TcpStream, account: Arc<Mutex<FakeAccount>>) {
    let Some((head, body)) = read_request(&mut socket).await else {
        return;
    };
    let mut lines = head.lines();
    let mut request_line = lines.next().unwrap_or("").split_whitespace();
    let method = request_line.next().unwrap_or("").to_string();
    let path = request_line.next().unwrap_or("").to_string();
    let authenticated = lines.any(|line| {
        let line = line.to_ascii_lowercase();
        line.starts_with("authorization:") || line.starts_with("x-auth-key:")
    });
    let (status, answer) = {
        let mut account = account.lock().unwrap_or_else(|e| e.into_inner());
        account.requests.push(FakeRequest {
            method: method.clone(),
            path: path.clone(),
            authenticated,
            body: body.clone(),
        });
        match account.take_failure(&method, &path) {
            Some(0) => return,
            Some(1) => {
                account.answer(&method, &path, &body);
                return;
            }
            Some(status) => (
                status,
                json!({"success": false, "errors": [{"code": 1, "message": "simulated failure"}]}),
            ),
            None => account.answer(&method, &path, &body),
        }
    };
    let answer = answer.to_string();
    let response = format!(
        "HTTP/1.1 {status} Sandbox\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    );
    let _ = socket.write_all(response.as_bytes()).await;
    let _ = socket.shutdown().await;
}

/// Read one HTTP/1.1 request with a `Content-Length` body.
async fn read_request(socket: &mut TcpStream) -> Option<(String, String)> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let head_end = loop {
        if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
        match socket.read(&mut chunk).await {
            Ok(n) if n > 0 && data.len() < MAX_REQUEST_BYTES => data.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(MAX_REQUEST_BYTES);
    let body_start = head_end + 4;
    while data.len() < body_start + length {
        match socket.read(&mut chunk).await {
            Ok(n) if n > 0 => data.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
    let body = String::from_utf8_lossy(&data[body_start..body_start + length]).into_owned();
    Some((head, body))
}

/// Master password of the [`Workspace`] store.
pub const PASSWORD: &str = "acme-demo-master-password";
pub const STAGING: &str = "acme-staging";
pub const PRODUCTION: &str = "acme-production";

/// The role in [`FakeNeon`].
pub const NEON_PROJECT: &str = "acme-orders-12345678";
pub const NEON_BRANCH: &str = "br-acme-main-87654321";
pub const NEON_ROLE: &str = "orders_owner";
pub const NEON_ENDPOINT: &str = "ep-acme-orders-24681357";
const NEON_PASSWORD: &str = "fake-npg-old-6Yt4Re2Wq9";
/// Start of every password that a reset makes.
pub const NEON_NEW_PASSWORD: &str = "fake-npg/new@7Uj5Hg3Fd1-";

/// Every credential of the [`Workspace`]: vault, name, fictional value and
/// days until it expires. Account ids are not secret; every other value is a
/// marker that must never show up in an output, a log or a request body it
/// does not belong in.
pub const CREDENTIALS: &[(&str, &str, &str, Option<i64>)] = &[
    (
        STAGING,
        "CLOUDFLARE_ACCOUNT_ID",
        "acedacedacedacedacedacedacedaced",
        None,
    ),
    (
        STAGING,
        "CLOUDFLARE_API_TOKEN",
        "fake-cf-staging-7Qw2Er9Ty4Ui",
        None,
    ),
    (
        STAGING,
        "DATABASE_URL",
        "fake-db-staging-3Rt5Yu8Io1Pa",
        None,
    ),
    (
        PRODUCTION,
        "CLOUDFLARE_ACCOUNT_ID",
        "acedacedacedacedacedacedacedaced",
        None,
    ),
    (
        PRODUCTION,
        "CLOUDFLARE_API_TOKEN",
        "fake-cf-production-9Zx8Cv7Bn6",
        None,
    ),
    (
        PRODUCTION,
        "STRIPE_SECRET_KEY",
        "fake-stripe-5Gh6Jk7Lz8Xc",
        Some(9),
    ),
    (
        PRODUCTION,
        "SENTRY_AUTH_TOKEN",
        "fake-sentry-2Mn3Bv4Cx5Zl",
        Some(-3),
    ),
    (PRODUCTION, "VERCEL_TOKEN", "fake-vercel-8Kj9Hg1Fd2Sa", None),
    (PRODUCTION, "GITLAB_TOKEN", "fake-gitlab-3Rt6Yu8Io1Pw", None),
    (
        PRODUCTION,
        "NETLIFY_AUTH_TOKEN",
        "fake-netlify-6Hn4Jb2Vd9Qs",
        None,
    ),
    (PRODUCTION, "NEON_API_KEY", "fake-neon-5Tg7Yh9Uj2Ik", None),
    (
        PRODUCTION,
        "ORDERS_DATABASE_URL",
        "postgresql://orders_owner:fake-npg-old-6Yt4Re2Wq9@ep-acme-orders-24681357-pooler.eu-central-1.aws.neon.tech/orders?sslmode=require",
        None,
    ),
];

/// The values in [`CREDENTIALS`] that must stay secret.
pub fn secret_values() -> impl Iterator<Item = &'static str> {
    CREDENTIALS
        .iter()
        .filter(|(_, key, _, _)| *key != "CLOUDFLARE_ACCOUNT_ID")
        .map(|(_, _, value, _)| *value)
}

/// A fictional company project, "Acme": a store with its own master password,
/// a repository holding a site (`web/`) and an API with a database (`api/`),
/// a [`FakeCloud`] account, and stand-ins for `npm` and `gh` that print and
/// record but run nothing. Deployment targets:
///
/// * `acme-web-staging`: the site's `staging` branch, vault `acme-staging`
/// * `acme-web`: the site's `main` branch, vault `acme-production`
/// * `acme-api`: the Worker, one migration behind, vault `acme-production`
pub struct Workspace {
    /// Unlocked, using the fake providers. The built-in agent policy applies.
    pub engine: VaultEngine,
    pub cloud: FakeCloud,
    /// Repository root.
    pub project: PathBuf,
    pub store: PathBuf,
    /// The stand-ins for `npm` and `gh`.
    pub programs: PathBuf,
}

/// Production lacks one credential it needs, and one has expired.
const MANIFEST: &str = r#"{
  "project": "acme",
  "required": ["DATABASE_URL"],
  "environments": {
    "staging": {
      "vault": "acme-staging",
      "targets": ["acme-web-staging"]
    },
    "production": {
      "vault": "acme-production",
      "required": ["STRIPE_SECRET_KEY", "SENTRY_AUTH_TOKEN"],
      "targets": ["acme-web", "acme-api"]
    }
  }
}
"#;

/// `npm run [--option] <script>` for the sandbox.
const FAKE_NPM: &str = r##"#!/bin/sh
for script; do :; done
case "$script" in
  build) mkdir -p dist && printf '<h1>Acme</h1>' > dist/index.html && echo "built dist/index.html" ;;
  smoke) echo "smoke: 3 checks passed" ;;
  migrate:apply) ls migrations | tail -n 1 >> "@APPLIED@" && echo "applied $(ls migrations | tail -n 1)" ;;
  deploy) echo published > "@PUBLISHED@" && echo "Uploaded acme-api" ;;
  *) echo "$script: ok" ;;
esac
"##;

/// Takes a secret on stdin and records only its name and destination.
const FAKE_GH: &str = r##"#!/bin/sh
[ -n "$(cat)" ] || { echo "no value on stdin" >&2; exit 1; }
shift 2
echo "$*" >> "@SECRETS@"
"##;

impl Workspace {
    /// Create the workspace inside `dir`, which should be empty.
    pub async fn create(dir: &Path) -> Result<Self> {
        let dir = std::fs::canonicalize(dir)?;
        let (store, project) = (dir.join("store"), dir.join("project"));
        let write = |path: PathBuf, contents: &str| -> Result<()> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            Ok(std::fs::write(path, contents)?)
        };
        for (path, contents) in [
            (".git/HEAD", "ref: refs/heads/main\n"),
            (
                ".git/refs/heads/main",
                "c0ffee0000000000000000000000000000000001",
            ),
            ("package.json", r#"{"name":"acme","private":true}"#),
            (super::engine::project::MANIFEST_FILE, MANIFEST),
            (
                "web/package.json",
                r#"{"name":"acme-web","scripts":{"build":"next build"}}"#,
            ),
            (
                "web/wrangler.jsonc",
                r#"{"name":"acme-web","pages_build_output_dir":"dist"}"#,
            ),
            (
                "api/package.json",
                r#"{"name":"acme-api","scripts":{"build":"tsc --noEmit","deploy":"wrangler deploy","migrate:apply":"node scripts/migrate.mjs","check:migrations":"node scripts/check.mjs","smoke":"node scripts/smoke.mjs"}}"#,
            ),
            (
                "api/wrangler.jsonc",
                r#"{"name":"acme-api","main":"src/index.ts","d1_databases":[{"binding":"DB","database_name":"acme-orders","database_id":"0d1acee0-0000-4000-8000-000000000001"}]}"#,
            ),
            ("api/src/index.ts", "export default {};\n"),
            (
                "api/migrations/0001_orders.sql",
                "CREATE TABLE orders (id INTEGER PRIMARY KEY);\n",
            ),
            (
                "api/migrations/0002_order_status.sql",
                "ALTER TABLE orders ADD COLUMN status TEXT;\n",
            ),
        ] {
            write(project.join(path), contents)?;
        }

        let applied = dir.join("applied-migrations.txt");
        let published = dir.join("worker-published.txt");
        let programs = dir.join("bin");
        for (name, script) in [("npm", FAKE_NPM), ("gh", FAKE_GH)] {
            let path = programs.join(name);
            let mut script = script.to_string();
            for (placeholder, file) in [
                ("@APPLIED@", &applied),
                ("@PUBLISHED@", &published),
                ("@SECRETS@", &dir.join("github-secrets.txt")),
            ] {
                script = script.replace(placeholder, &file.to_string_lossy());
            }
            write(path.clone(), &script)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            }
        }

        let cloud = FakeCloud::start().await?;
        {
            let mut account = cloud.account();
            account.add_project("acme-web");
            account.worker_marker = Some(published);
            account.workers.insert(
                "acme-api".into(),
                BTreeSet::from(["STRIPE_SECRET_KEY".into()]),
            );
            let id = "0d1acee0-0000-4000-8000-000000000001";
            account.add_database(id, "acme-orders", &["0001_orders.sql"]);
            if let Some(database) = account.databases.get_mut(id) {
                database.applied_file = Some(applied);
            }
        }

        let mut engine = VaultEngine::with_dir(None, store.clone());
        engine.store().init_vault(PASSWORD)?;
        engine.unlock(PASSWORD)?;
        engine.use_fake_provider(cloud.base_url(), Some(programs.clone()))?;
        engine.set_workspace_root(project.clone());

        let owner = CallerContext::owner();
        for (vault, key, value, days) in CREDENTIALS {
            let expires =
                days.map(|days| (chrono::Utc::now() + chrono::Duration::days(days)).to_rfc3339());
            engine.add_secret_with_expiry(vault, key, value, expires.as_deref(), owner)?;
        }
        for config in ["web/wrangler.jsonc", "api/wrangler.jsonc"] {
            engine
                .adopt_deployment_target(PRODUCTION, &project.join(config), owner, false)
                .await?;
        }
        let mut targets = engine.store().load_deployment_targets()?;
        // Adoption derives long ids from the account; the owner may choose
        // shorter ones.
        for target in &mut targets {
            target.id = target.project.clone();
        }
        let staging = targets
            .iter()
            .find(|t| t.provider == DeploymentProvider::Pages)
            .cloned()
            .map(|site| DeploymentTarget {
                id: "acme-web-staging".into(),
                vault: STAGING.into(),
                branch: Some("staging".into()),
                ..site
            });
        targets.extend(staging);
        engine.store().save_deployment_targets(&targets)?;
        Ok(Workspace {
            engine,
            cloud,
            project,
            store,
            programs,
        })
    }

    /// Names and destinations the `gh` stand-in received, one per line.
    pub fn github_secrets(&self) -> String {
        self.store
            .parent()
            .and_then(|dir| std::fs::read_to_string(dir.join("github-secrets.txt")).ok())
            .unwrap_or_default()
    }
}

/// Arguments for a call of `tool` that succeeds in the [`Workspace`] when the
/// caller is allowed to make it. A few need more than a new workspace has; the
/// contract tests prepare that.
pub fn example_arguments(tool: &str) -> Value {
    let about = |more: Value| {
        let mut args = json!({ "vaultName": PRODUCTION });
        if let (Some(args), Value::Object(more)) = (args.as_object_mut(), more) {
            args.extend(more);
        }
        args
    };
    let key = "STRIPE_SECRET_KEY";
    match tool {
        "vault_add" => about(json!({ "key": "NEW", "value": "example", "ttlSeconds": 3600 })),
        "vault_generate" => about(json!({ "key": "NEW", "expiresAt": "2099-01-01T00:00:00Z" })),
        "vault_rotate" => about(json!({ "expired": true, "ttlSeconds": 86400 })),
        "vault_import" => about(json!({ "entriesJson": "{\"A\":\"example\"}" })),
        "vault_delete" | "vault_history" => about(json!({ "key": key })),
        "vault_rollback" => about(json!({ "key": key, "version": 0 })),
        "vault_trash_restore" => about(json!({ "key": "TRASHED" })),
        "vault_export_encrypted" => about(json!({ "file": "new.vaultly" })),
        "vault_import_encrypted" => about(json!({ "file": "saved.vaultly" })),
        "cf_account_label" => about(json!({ "label": "Acme" })),
        "cf_dns_list" => about(json!({ "zoneId": "zone1" })),
        "cf_worker_versions" => about(json!({ "scriptName": "acme-api" })),
        "cf_secrets" => about(json!({
            "scriptName": "acme-api", "action": "set", "name": "TOKEN", "value": "example",
        })),
        "deploy_target_adopt" => about(json!({ "configPath": "web/wrangler.jsonc" })),
        "deploy_target_preflight" | "deploy_target" => json!({ "targetId": "acme-web" }),
        "deploy_target_exec" => {
            json!({ "targetId": "acme-api", "script": "migrate:apply", "confirm": "APPLY" })
        }
        "github_secret_sync" => json!({
            "sourceVault": PRODUCTION, "sourceKey": key, "repo": "acme/web", "secretName": key,
        }),
        "vercel_env_sync" => json!({
            "sourceVault": PRODUCTION, "sourceKey": key, "project": "acme", "target": "preview",
        }),
        "secret_copy" => json!({
            "sourceVault": PRODUCTION, "sourceKey": key,
            "destination": "gitlab:acme/web", "environment": "production",
        }),
        "secret_rotate_provider" => about(json!({
            "role": format!("neon:{NEON_PROJECT}/{NEON_BRANCH}/{NEON_ROLE}"),
            "keys": ["ORDERS_DATABASE_URL"],
        })),
        "approval_request" => json!({
            "tool": "deploy_target", "arguments": { "targetId": "acme-web" }, "reason": "release",
        }),
        "policy_info" => json!({ "tool": "deploy_target", "targetId": "acme-web" }),
        "vault_keys" | "vault_meta" | "vault_trash_list" | "cf_health" | "cf_zones"
        | "cf_pages_projects" | "cf_workers_list" | "cf_d1_list" | "cf_r2_list" | "cf_kv_list" => {
            about(json!({}))
        }
        _ => json!({}),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::approval::{ApprovalMode, OperationScope};
    use crate::engine::health::{CopyState, ExpiryState};
    use crate::engine::ApprovalRequested;
    use crate::receipt::{OperationState, ReceiptFilter};

    /// The whole workflow the demo shows, through the real engine.
    #[tokio::test]
    async fn the_demo_workflow_runs_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(dir.path()).await.unwrap();
        let owner = CallerContext::owner();
        let agent = CallerContext::agent("claude-code");
        let ids: Vec<String> = ws
            .engine
            .store()
            .load_deployment_targets()
            .unwrap()
            .into_iter()
            .map(|t| t.id)
            .collect();
        assert_eq!(ids, ["acme-web", "acme-api", "acme-web-staging"]);

        // Staging: the owner grants it once; the agent then deploys alone.
        let staging = ws
            .engine
            .deployment_target(&agent, "acme-web-staging")
            .unwrap();
        assert!(ws.engine.deploy_target(&staging, &agent).await.is_err());
        ws.engine
            .update_owner_policy(|agents| {
                crate::policy::grant_operation(
                    agents,
                    "claude-code",
                    crate::Operation::Deploy,
                    Some(STAGING),
                )
            })
            .unwrap();
        let deployed = ws.engine.deploy_target(&staging, &agent).await.unwrap();
        assert_eq!(deployed.environment.as_deref(), Some("preview"));

        // Production: one migration is pending, and each step needs the owner.
        let api = ws.engine.deployment_target(owner, "acme-api").unwrap();
        let preflight = ws.engine.preflight_target(&api, owner).await.unwrap();
        assert_eq!(
            preflight.databases[0].pending,
            ["0002_order_status.sql"],
            "{preflight:?}"
        );
        for scope in [
            OperationScope::exec(&api, "migrate:apply"),
            OperationScope::deploy(&api),
        ] {
            let ApprovalRequested::Pending { record, .. } = ws
                .engine
                .request_approval(&agent, scope, Some("release 2.4"))
                .unwrap()
            else {
                panic!("expected a pending request")
            };
            ws.engine
                .approve_request(owner, &record, ApprovalMode::Once, 30)
                .unwrap();
        }
        ws.engine
            .exec_target_script(&api, "migrate:apply", Some("APPLY"), &agent)
            .await
            .unwrap();
        let preflight = ws.engine.preflight_target(&api, owner).await.unwrap();
        assert!(preflight.databases[0].pending.is_empty(), "{preflight:?}");
        ws.engine.deploy_target(&api, &agent).await.unwrap();
        // Both approvals are spent.
        assert!(ws.engine.deploy_target(&api, &agent).await.is_err());

        // Copies go out without the value coming back.
        ws.engine
            .sync_github_secret(
                PRODUCTION,
                "STRIPE_SECRET_KEY",
                "acme/web",
                "STRIPE_SECRET_KEY",
                None,
                owner,
            )
            .await
            .unwrap();
        assert_eq!(
            ws.github_secrets().trim(),
            "STRIPE_SECRET_KEY --repo acme/web"
        );
        let copies = ws.engine.copy_status(owner).unwrap();
        assert_eq!(copies[0].state, CopyState::UpToDate, "{copies:?}");
        ws.engine
            .add_secret(
                PRODUCTION,
                "STRIPE_SECRET_KEY",
                "fake-stripe-replaced-1",
                owner,
            )
            .unwrap();
        let copies = ws.engine.copy_status(owner).unwrap();
        assert_eq!(copies[0].state, CopyState::OutOfDate, "{copies:?}");

        let health = ws.engine.credential_health(owner, None).unwrap();
        assert_eq!(health[0].key, "SENTRY_AUTH_TOKEN");
        assert_eq!(health[0].state, ExpiryState::Expired);
        let token = health
            .iter()
            .find(|h| h.vault == PRODUCTION && h.key == "CLOUDFLARE_API_TOKEN")
            .unwrap();
        assert_eq!(token.used_by.len(), 2, "{token:?}");

        let receipts = ws
            .engine
            .receipts(owner, &ReceiptFilter::default(), 100)
            .unwrap();
        assert!(receipts.chain_intact);
        assert!(receipts
            .entries
            .iter()
            .any(|e| e.state == OperationState::Denied));
        // No stored value left its place: not in the log, approvals, policy
        // or any request body the fake provider received.
        let mut text = String::new();
        for name in ["audit.log", "approvals.json", "agent-policy.json"] {
            text.push_str(&std::fs::read_to_string(ws.store.join(name)).unwrap());
        }
        for request in &ws.cloud.account().requests {
            text.push_str(&request.path);
            text.push_str(&request.body);
        }
        for value in secret_values() {
            assert!(!text.contains(value), "{value} leaked");
        }
    }
}
