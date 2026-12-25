//! Shared helpers for vaultly-core unit tests.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// A temporary store directory that is deleted when the test ends, even on
/// panic. Derefs to its `PathBuf`, so tests keep using `dir.join(..)` and
/// `dir.clone()` (which yields a `PathBuf`) as before.
pub(crate) struct TestDir {
    _guard: tempfile::TempDir,
    path: PathBuf,
}

impl Deref for TestDir {
    type Target = PathBuf;
    fn deref(&self) -> &PathBuf {
        &self.path
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

pub(crate) fn test_dir(prefix: &str) -> TestDir {
    let guard = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir()
        .expect("create temp dir");
    let path = guard.path().to_path_buf();
    TestDir {
        _guard: guard,
        path,
    }
}

/// Master password of every synthetic store.
pub(crate) const PASSWORD: &str = "test-master-password";
/// Values that must never appear in any output, log or provider-independent
/// file. Obviously fictional.
pub(crate) const CF_TOKEN: &str = "marker-cloudflare-token-0001";
pub(crate) const DB_URL: &str = "marker-database-url-0002";
pub(crate) const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// Vault of the fictional site.
pub(crate) const VAULT: &str = "site-prod";

pub(crate) fn agent(name: &str) -> crate::CallerContext {
    crate::CallerContext {
        caller: crate::Caller::Agent,
        agent_name: Some(name.to_string()),
        session_id: None,
    }
}

/// A fictional Pages site: an unlocked store holding its Cloudflare vault, a
/// repository with a built page, a registered target, and a fake provider.
pub(crate) struct Site {
    pub engine: crate::VaultEngine,
    pub cloud: crate::sandbox::FakeCloud,
    pub target: crate::DeploymentTarget,
    pub repo: TestDir,
    pub store: TestDir,
}

impl Site {
    pub async fn new() -> Self {
        let store = test_dir("site-store");
        let repo = test_dir("site-repo");
        let mut engine = crate::VaultEngine::with_dir(None, store.clone());
        engine.store().init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        let cloud = crate::sandbox::FakeCloud::start().await.unwrap();
        cloud.account().add_project("site");
        engine.use_fake_provider(cloud.base_url(), None).unwrap();
        engine.set_workspace_root(repo.clone());
        for (name, value) in [
            ("CLOUDFLARE_API_TOKEN", CF_TOKEN),
            ("CLOUDFLARE_ACCOUNT_ID", ACCOUNT),
            ("DATABASE_URL", DB_URL),
            ("VERCEL_TOKEN", "marker-vercel-token-0003"),
        ] {
            engine
                .add_secret(VAULT, name, value, crate::CallerContext::owner())
                .unwrap();
        }
        let target = crate::DeploymentTarget {
            id: "site".into(),
            provider: crate::DeploymentProvider::Pages,
            vault: VAULT.into(),
            account_id: ACCOUNT.into(),
            project: "site".into(),
            project_dir: std::fs::canonicalize(&*repo).unwrap().display().to_string(),
            build_command: "true".into(),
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
        };
        let mut site = Site {
            engine,
            cloud,
            target,
            repo,
            store,
        };
        site.write("package.json", r#"{"scripts":{}}"#);
        site.write("dist/index.html", "<h1>Example</h1>");
        site.commit("1111111111111111111111111111111111111111");
        site.config("name = \"site\"\npages_build_output_dir = \"dist\"\n");
        site
    }

    pub fn write(&self, path: &str, contents: &str) {
        let path = self.repo.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    /// Point the repository's `main` at `commit`.
    pub fn commit(&self, commit: &str) {
        self.write(".git/HEAD", "ref: refs/heads/main\n");
        self.write(".git/refs/heads/main", commit);
    }

    /// Write the Wrangler config and re-register the target pinned to it.
    pub fn config(&mut self, toml: &str) {
        self.write("wrangler.toml", toml);
        self.target.config_path = Some(
            std::fs::canonicalize(self.repo.join("wrangler.toml"))
                .unwrap()
                .display()
                .to_string(),
        );
        self.target.config_digest = Some(blake3::hash(toml.as_bytes()).to_hex().to_string());
        self.target.pinned_files =
            crate::deploy::pin_package_files(Path::new(&self.target.project_dir)).unwrap();
        self.register();
    }

    /// Save `target` as the only registered target.
    pub fn register(&self) {
        self.engine
            .store()
            .save_deployment_targets(std::slice::from_ref(&self.target))
            .unwrap();
    }

    /// Give `agent` the built-in default plus `operations` on the site's
    /// vault, as `vaultly policy grant` would.
    pub fn grant(&mut self, agent: &str, operations: &[crate::Operation]) {
        self.engine
            .update_owner_policy(|agents| {
                for op in operations {
                    crate::policy::grant_operation(agents, agent, *op, Some(VAULT))?;
                }
                Ok(())
            })
            .unwrap();
    }

    pub async fn deploy(
        &mut self,
        ctx: &crate::CallerContext,
    ) -> crate::error::Result<crate::DeploymentResult> {
        let target = self.target.clone();
        self.engine.deploy_target(&target, ctx).await
    }

    /// Every file of the store that must not hold a value in the clear.
    pub fn store_text(&self) -> String {
        ["audit.log", "approvals.json", "agent-policy.json"]
            .iter()
            .filter_map(|name| std::fs::read_to_string(self.store.join(name)).ok())
            .collect()
    }
}

impl Site {
    /// File a request as `ctx` and return its id.
    pub fn request(
        &mut self,
        ctx: &crate::CallerContext,
        scope: crate::approval::OperationScope,
    ) -> String {
        match self
            .engine
            .request_approval(ctx, scope, Some("test"))
            .unwrap()
        {
            crate::engine::ApprovalRequested::Pending { record, .. } => record.id,
            other => panic!("expected a pending request, got {other:?}"),
        }
    }

    /// File a request as `ctx` and approve it as the owner.
    pub fn approve(
        &mut self,
        ctx: &crate::CallerContext,
        scope: crate::approval::OperationScope,
        mode: crate::approval::ApprovalMode,
    ) -> String {
        let id = self.request(ctx, scope);
        self.decide(crate::CallerContext::owner(), &id, mode)
            .unwrap();
        id
    }

    /// Approve request `id` as `ctx`, for 30 minutes.
    pub fn decide(
        &mut self,
        ctx: &crate::CallerContext,
        id: &str,
        mode: crate::approval::ApprovalMode,
    ) -> crate::error::Result<crate::approval::ApprovalRecord> {
        let shown = self
            .engine
            .approval(crate::CallerContext::owner(), id)
            .unwrap();
        self.engine.approve_request(ctx, &shown, mode, 30)
    }

    /// Put a program with this shell body first on the engine's trusted path.
    #[cfg(unix)]
    pub fn fake_program(&mut self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let dir = self.store.join("bin");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        self.engine
            .trust_only(vec![dir, "/usr/bin".into(), "/bin".into()]);
    }
}
