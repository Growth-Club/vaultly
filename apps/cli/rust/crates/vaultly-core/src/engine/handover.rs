//! Deploying a build that another OS user made, for `vaultly broker`.
//!
//! Behind a broker the repository belongs to the agent's user. Code from it
//! must not run as the user that owns the store, and a path in it can be a
//! link to a file that only the store's user may read. So the broker opens
//! nothing there. The agent's side builds, and sends the contents of the files
//! through the socket. They are written to a private directory of the store
//! ([`HandedFiles`]) and take the usual way from there: the config is compared
//! with its pinned digest, the output is scanned, and what was scanned is
//! uploaded.
//!
//! What the agent's side says beyond that (which commit it built, and that it
//! ran the registered command) cannot be checked. The approval and the receipt
//! name it as the agent's statement.

use std::collections::BTreeMap;
use std::io::Read;

use super::preflight::TargetPreflight;
use super::project::{ProjectManifest, MANIFEST_FILE};
use super::*;

/// In the store directory. Emptied when a broker starts.
pub const HANDOVER_DIR: &str = "broker-builds";
/// Longest build on the agent's side.
pub const BUILD_TIMEOUT: Duration = Duration::from_secs(1_800);
/// Files besides the build output: the config, a manifest, migrations.
const MAX_OTHER_FILES: usize = 2_000;
const MAX_PATH_BYTES: usize = 1_024;
/// What a file or directory takes on disk beside its contents, rounded up.
const BLOCK: u64 = 4_096;
/// An empty file that says that its directory exists.
const PRESENT: &str = ".vaultly-present";

/// Files of a repository, as paths below [`root`]. `None` is an empty file.
pub type Entries = BTreeMap<String, Option<PathBuf>>;

/// What the agent's side of a broker sent along with a call.
pub struct Handover {
    /// The commit it says it built.
    pub revision: Option<String>,
    /// The files, or why there are none.
    pub files: std::result::Result<HandedFiles, String>,
}

impl Default for Handover {
    fn default() -> Self {
        Handover {
            revision: None,
            files: Err("a broker does not run repository code, and no finished build came with this call. `vaultly broker connect` of the same version builds and sends it".into()),
        }
    }
}

/// The directory that the paths of a handover start from.
fn root(target: &DeploymentTarget) -> &Path {
    let config = target.config_path.as_deref().map(Path::new);
    config
        .and_then(Path::parent)
        .unwrap_or(Path::new(&target.project_dir))
}

/// `path` as one below `root`, with `/` between plain names.
fn below(root: &Path, path: &Path) -> Option<String> {
    let mut names = Vec::new();
    for part in path.strip_prefix(root).ok()?.components() {
        match part {
            std::path::Component::Normal(name) => names.push(name.to_string_lossy()),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(names.join("/"))
}

/// A private copy of what the agent's side sent. Deleted when dropped.
pub struct HandedFiles {
    dir: PathBuf,
    files: usize,
    bytes: u64,
    /// Disk space the rest may take.
    space: u64,
    digest: Box<blake3::Hasher>,
}

impl HandedFiles {
    /// An empty directory in the store at `store`.
    pub fn new(store: &Path) -> Result<Self> {
        let dir = store.join(HANDOVER_DIR);
        create_private_dirs(&dir)?;
        let dir = fs::canonicalize(dir)?.join(crate::approval::new_id("build"));
        // Marks the root, so that nothing looks for a project above it.
        create_private_dirs(&dir.join(".git"))?;
        // The store and its log need the same disk.
        let space = free_space(&dir)? / 2;
        Ok(HandedFiles {
            dir,
            files: 0,
            bytes: 0,
            space,
            digest: Box::default(),
        })
    }

    /// Delete what a broker that was killed left behind.
    pub fn clear(store: &Path) -> std::io::Result<()> {
        match fs::remove_dir_all(store.join(HANDOVER_DIR)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }

    /// Write one file of `size` bytes. An error means that nothing of this
    /// handover may be used.
    pub fn add(
        &mut self,
        path: &str,
        size: u64,
        contents: impl Read,
    ) -> std::result::Result<(), String> {
        let shown = path.escape_debug();
        let parts: Vec<&str> = path.split('/').collect();
        let odd = |part: &&str| matches!(*part, "" | "." | ".." | ".git");
        if path.len() > MAX_PATH_BYTES || path.contains(char::is_control) || parts.iter().any(odd) {
            return Err(format!("'{shown}' is not a path that can be handed over"));
        }
        if size > PAGES_MAX_FILE_BYTES {
            return Err(format!("file '{shown}' exceeds the 25 MiB file limit"));
        }
        self.files += 1;
        self.bytes += size;
        if self.files > PAGES_MAX_FILES + MAX_OTHER_FILES || self.bytes > PAGES_MAX_TOTAL_BYTES {
            return Err("the build has more than 20,000 files or 2 GiB".into());
        }
        self.space = self
            .space
            .checked_sub(size + BLOCK * parts.len() as u64)
            .ok_or("the disk of the broker's store is too full for this build")?;

        let failed = |e: std::io::Error| format!("'{shown}' could not be stored: {}", e.kind());
        let file = self.dir.join(path);
        create_private_dirs(file.parent().unwrap_or(&self.dir)).map_err(failed)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(file).map_err(failed)?;
        for number in [path.len() as u64, size] {
            self.digest.update(&number.to_le_bytes());
        }
        self.digest.update(path.as_bytes());
        let mut contents = contents.take(size);
        let mut chunk = [0; 64 * 1024];
        let mut left = size;
        while left > 0 {
            let read = contents.read(&mut chunk).map_err(failed)?;
            if read == 0 {
                return Err(format!("'{shown}' ended early"));
            }
            self.digest.update(&chunk[..read]);
            file.write_all(&chunk[..read]).map_err(failed)?;
            left -= read as u64;
        }
        Ok(())
    }

    /// `target` with its paths in this directory instead of the repository.
    fn target(&self, target: &DeploymentTarget) -> Result<DeploymentTarget> {
        let here = |path: &str| {
            below(root(target), Path::new(path))
                .map(|path| self.dir.join(path))
                .ok_or_else(|| {
                    VaultError::Policy(format!(
                        "the project directory of target '{}' is not below its config",
                        target.id
                    ))
                })
        };
        let project_dir = here(&target.project_dir)?;
        create_private_dirs(&project_dir)?;
        let config_path = target.config_path.as_deref().map(here).transpose()?;
        let text = |path: PathBuf| path.to_string_lossy().into_owned();
        Ok(DeploymentTarget {
            project_dir: text(project_dir),
            config_path: config_path.map(text),
            ..target.clone()
        })
    }

    /// `text` with the paths of the repository, which mean something to the
    /// agent, instead of those in the store.
    fn original(&self, target: &DeploymentTarget, text: &str) -> String {
        let (here, there) = (self.dir.to_string_lossy(), root(target).to_string_lossy());
        text.replace(&*here, &there)
    }

    fn original_error(&self, target: &DeploymentTarget, error: VaultError) -> VaultError {
        match error {
            VaultError::Policy(text) => VaultError::Policy(self.original(target, &text)),
            VaultError::InvalidRequest(text) => {
                VaultError::InvalidRequest(self.original(target, &text))
            }
            VaultError::Io(e) => VaultError::Io(std::io::Error::new(
                e.kind(),
                self.original(target, &e.to_string()),
            )),
            other => other,
        }
    }
}

impl Drop for HandedFiles {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("⚠ Could not delete {}: {e}", self.dir.display());
        }
    }
}

fn create_private_dirs(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast, reason = "the types differ between systems")]
fn free_space(dir: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes())?;
    // SAFETY: an all-zero statvfs is a valid value to be written over.
    let mut info: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers are valid for the call, and the path ends in NUL.
    if unsafe { libc::statvfs(path.as_ptr(), &mut info) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((info.f_bavail as u64).saturating_mul(info.f_frsize as u64))
}

#[cfg(not(unix))]
fn free_space(_: &Path) -> std::io::Result<u64> {
    Ok(u64::MAX)
}

// ─── The store's side ─────────────────────────────────────

impl VaultEngine {
    /// Whether `ctx` may deploy `target` now and a build is worth waiting for.
    /// Counts as a call, but records nothing: the call itself follows, and
    /// says why not.
    pub fn expects_handover(
        &mut self,
        target: &DeploymentTarget,
        revision: Option<&str>,
        ctx: &CallerContext,
    ) -> bool {
        if target.provider == DeploymentProvider::Worker || self.enter(ctx, &target.vault).is_err()
        {
            return false;
        }
        let scope = OperationScope::handed_over(target, revision);
        let decision = self.decide_scope(ctx, &scope);
        let allowed = decision.allowed || self.matching_approval(ctx, &scope, &decision).is_ok();
        allowed && self.policy.charge(ctx).is_ok()
    }

    /// The scope of a deployment through a broker.
    pub fn handed_over_scope(
        &mut self,
        target: &DeploymentTarget,
        revision: Option<&str>,
        ctx: &CallerContext,
    ) -> Result<OperationScope> {
        target.validate().map_err(VaultError::Policy)?;
        if target.provider == DeploymentProvider::Worker {
            let error = VaultError::Policy(format!(
                "'{}' is a Worker. Its deploy step is repository code that needs the Cloudflare credentials, and a broker does not run that as the user that owns the store. Ask the owner to deploy it",
                target.id
            ));
            return Err(self.audit_denial(ctx, Operation::Deploy, &target.vault, error));
        }
        Ok(OperationScope::handed_over(target, revision))
    }

    /// [`deploy_target`](Self::deploy_target) with a build that the agent's
    /// side made.
    pub async fn deploy_handed_over(
        &mut self,
        target: &DeploymentTarget,
        handover: &Handover,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        let scope = self.handed_over_scope(target, handover.revision.as_deref(), ctx)?;
        let guard = self.begin_operation(ctx, scope, Purpose::Perform)?;
        let result = match &handover.files {
            Ok(files) => self
                .publish_handed_over(target, files, ctx)
                .await
                .map_err(|e| files.original_error(target, e)),
            Err(why) => Err(VaultError::InvalidRequest(why.clone())),
        };
        self.finish_operation(ctx, guard, result, Self::deploy_outcome)
    }

    async fn publish_handed_over(
        &mut self,
        target: &DeploymentTarget,
        files: &HandedFiles,
        ctx: &CallerContext,
    ) -> Result<DeploymentResult> {
        self.check_registered(target)?;
        let netlify = target.provider == DeploymentProvider::Netlify;
        if !netlify {
            self.gate(ctx, Operation::CfApi, &target.vault)?;
            if self.cf_account_id(&target.vault)? != target.account_id {
                return Err(VaultError::Policy(format!(
                    "Deployment target '{}' is bound to a different Cloudflare account",
                    target.id
                )));
            }
        }
        self.audit_required(
            "BUILD_RECEIVED",
            &format!(
                "target={} files={} bytes={} digest={}",
                target.id,
                files.files,
                files.bytes,
                files.digest.finalize().to_hex()
            ),
            ctx,
        )?;
        let target = files.target(target)?;
        Self::verify_target_config_digest(&target)?;
        Self::check_storage_exists(&target)?;
        let output = resolve_output_dir(Path::new(&target.project_dir), &target.output_dir)?;
        let options = DeployOptions::default();
        if netlify {
            self.deploy_netlify_files(&target, &output, options, ctx)
                .await
        } else {
            self.deploy_pages_files(&target, &output, options, ctx)
                .await
        }
    }

    /// Refuse a D1 database that the deploy would have to create: its id
    /// belongs in the config, and that is in the agent's repository.
    pub(super) fn check_storage_exists(target: &DeploymentTarget) -> Result<()> {
        let config = Self::target_config_path(target);
        let Some(config) = config.filter(|_| target.provider == DeploymentProvider::Pages) else {
            return Ok(());
        };
        let bindings = wrangler_d1_bindings(&config).map_err(VaultError::Policy)?;
        let missing = bindings
            .iter()
            .find(|b| b.env.is_none() && Self::is_placeholder_d1_id(&b.database_id));
        match missing {
            Some(binding) => Err(VaultError::InvalidRequest(format!(
                "D1 binding '{}' has a placeholder id. A broker does not create databases, because their id must be written to the repository",
                binding.binding
            ))),
            None => Ok(()),
        }
    }

    /// [`preflight_target`](Self::preflight_target) with the files that the
    /// agent's side sent.
    pub async fn preflight_handed_over(
        &mut self,
        target: &DeploymentTarget,
        handover: &Handover,
        ctx: &CallerContext,
    ) -> Result<TargetPreflight> {
        let scope = self.handed_over_scope(target, handover.revision.as_deref(), ctx)?;
        let files = match &handover.files {
            Ok(files) => files,
            Err(why) => {
                let _guard = self.begin_operation(ctx, scope, Purpose::Preview)?;
                return Err(VaultError::InvalidRequest(why.clone()));
            }
        };
        self.check_registered(target)?;
        let mut report = self
            .preflight(&files.target(target)?, Some(files), scope, ctx)
            .await
            .map_err(|e| files.original_error(target, e))?;
        let details = report.checks.iter_mut().map(|check| &mut check.detail);
        for text in details
            .chain(&mut report.next_actions)
            .chain(&mut report.errors)
            .chain(
                report
                    .databases
                    .iter_mut()
                    .filter_map(|db| db.error.as_mut()),
            )
        {
            *text = files.original(target, text);
        }
        Ok(report)
    }
}

// ─── The agent's side ─────────────────────────────────────

/// Read one file for sending. Never through a link.
pub fn read_entry(path: Option<&Path>) -> Result<Vec<u8>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    read_regular_file(path, PAGES_MAX_FILE_BYTES)?.ok_or_else(|| {
        VaultError::InvalidRequest(format!("'{}' is not a regular file", path.display()))
    })
}

impl VaultEngine {
    /// Run the build of `target` as the current user, without credentials, and
    /// return what the deploy needs of the result. The store is not used.
    pub async fn build_for_handover(&self, target: &DeploymentTarget) -> Result<Entries> {
        target.validate().map_err(VaultError::Policy)?;
        let (_, project_dir) = self.workspace_of(target)?;
        let check = || -> Result<Vec<(String, String)>> {
            Self::verify_target_config_digest(target)?;
            if target.provider != DeploymentProvider::Netlify {
                return Ok(Vec::new());
            }
            Self::verify_agent_package_pins(target, &CallerContext::agent("build"))?;
            Self::netlify_config_environment(target)
        };
        let env = check()?;
        let command = shell_words::split(&target.build_command)?;
        let (program, args) = command
            .split_first()
            .ok_or_else(|| VaultError::CommandSpawn(String::new(), "Empty build command".into()))?;
        let build = self
            .spawn(
                program,
                args,
                &env,
                project_dir.to_str(),
                BUILD_TIMEOUT.as_millis() as u64,
                None,
            )
            .await?;
        if build.code != 0 {
            return Err(VaultError::CommandFailed(
                format!("Build for target '{}'", target.id),
                build.code,
                failure_output_detail(&build.stdout, &build.stderr),
            ));
        }
        check()?;

        let output = resolve_output_dir(&project_dir, &target.output_dir)?;
        let mut paths = Vec::new();
        let ignored = |rel: &str| rel.split('/').any(never_published);
        collect_deploy_paths(&output, &output, ignored, &mut paths)?;
        let mut entries = Self::project_entries(target);
        let place = Path::new(&target.project_dir).join(&target.output_dir);
        for (rel, path) in paths {
            if let Some(name) = below(root(target), &place.join(rel)) {
                entries.insert(name, Some(path));
            }
        }
        Ok(entries)
    }

    /// What a preflight reads of the repository of `target`.
    pub fn settings_for_handover(&self, target: &DeploymentTarget) -> Result<Entries> {
        target.validate().map_err(VaultError::Policy)?;
        self.workspace_of(target)?;
        let mut entries = Self::project_entries(target);
        let project_dir = Path::new(&target.project_dir);
        let mut add = |place: PathBuf, file: Option<PathBuf>| {
            if let Some(name) = below(root(target), &place) {
                entries.insert(name, file);
            }
        };
        if let Some(manifest) = ProjectManifest::locate(project_dir) {
            add(project_dir.join(MANIFEST_FILE), Some(manifest));
        }
        let worker = project_dir.join(&target.output_dir).join("_worker.js");
        if worker.exists() {
            add(worker, None);
        }
        let config = Self::target_config_path(target)
            .filter(|_| target.provider == DeploymentProvider::Pages);
        // The broker reports a config that cannot be read.
        for binding in config
            .iter()
            .flat_map(|config| wrangler_d1_bindings(config).unwrap_or_default())
        {
            let dir = binding.migrations_dir.as_deref().unwrap_or("migrations");
            let dir = root(target).join(dir);
            let pattern = binding.migrations_pattern.as_deref();
            let Ok(listing) = list_migration_files(&dir, pattern) else {
                continue;
            };
            add(dir.join(PRESENT), None);
            for file in listing.files.into_iter().chain(listing.unclassified) {
                let file = dir.join(file);
                add(file.clone(), Some(file));
            }
        }
        Ok(entries)
    }

    /// What every use of the target reads: its config, and which parts exist
    /// that an upload would leave out.
    fn project_entries(target: &DeploymentTarget) -> Entries {
        let project_dir = Path::new(&target.project_dir);
        let mut files: Vec<PathBuf> = Self::target_config_path(target).into_iter().collect();
        let mut parts = Vec::new();
        if target.provider == DeploymentProvider::Netlify {
            files.push(project_dir.join("package.json"));
            for dir in [project_dir, root(target)] {
                parts.extend(netlify::not_static(dir).map(|name| dir.join(name)));
            }
        } else if pages::has_pages_functions(target) {
            parts.push(project_dir.join("functions"));
        }
        let files = files.into_iter().map(|file| (file.clone(), Some(file)));
        let parts = parts.into_iter().map(|part| (part.join(PRESENT), None));
        files
            .chain(parts)
            .filter_map(|(place, file)| Some((below(root(target), &place)?, file)))
            .collect()
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "a failed step fails the test")]
mod tests {
    use super::*;
    use crate::approval::ApprovalMode;
    use crate::test_support::{agent, Site, DB_URL, VAULT};

    const COMMIT: &str = "1111111111111111111111111111111111111111";
    const OTHER_COMMIT: &str = "2222222222222222222222222222222222222222";

    /// What the agent's side sends after its build.
    fn hand_over(site: &Site, entries: Entries) -> Handover {
        let mut files = HandedFiles::new(site.engine.store().dir()).unwrap();
        for (path, file) in entries {
            let contents = read_entry(file.as_deref()).unwrap();
            files
                .add(&path, contents.len() as u64, &contents[..])
                .unwrap();
        }
        Handover {
            revision: Some(COMMIT.into()),
            files: Ok(files),
        }
    }

    async fn built(site: &Site) -> Handover {
        let entries = site.engine.build_for_handover(&site.target).await.unwrap();
        hand_over(site, entries)
    }

    async fn deploy(site: &mut Site, handover: &Handover) -> Result<DeploymentResult> {
        let target = site.target.clone();
        site.engine
            .deploy_handed_over(&target, handover, &agent("a"))
            .await
    }

    /// The contents of the files Cloudflare received.
    fn published(site: &Site) -> Vec<String> {
        let account = site.cloud.account();
        let uploads = account
            .requests
            .iter()
            .filter(|r| r.path == "/pages/assets/upload")
            .flat_map(|r| serde_json::from_str::<Vec<Value>>(&r.body).unwrap());
        uploads
            .map(|file| {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(file["value"].as_str().unwrap())
                    .unwrap();
                String::from_utf8(bytes).unwrap()
            })
            .collect()
    }

    fn leftovers(site: &Site) -> usize {
        fs::read_dir(site.store.join(HANDOVER_DIR)).map_or(0, |dir| dir.count())
    }

    #[tokio::test]
    async fn a_handed_over_build_is_published_without_the_repository() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.write("dist/_headers", "/*\n  X-Frame-Options: DENY\n");
        let handover = built(&site).await;

        // From here on, the repository leads to what the agent may not read.
        site.write("dist/index.html", "changed later");
        let moved = site.repo.join("moved");
        for name in ["wrangler.toml", "dist", ".git"] {
            let _ = fs::rename(site.repo.join(name), moved.with_extension(name));
            std::os::unix::fs::symlink(site.store.join("audit.log"), site.repo.join(name)).unwrap();
        }
        let deployed = deploy(&mut site, &handover).await.unwrap();
        assert_eq!(deployed.status, "success");
        assert_eq!(published(&site), ["<h1>Example</h1>"]);

        let receipt = site.engine.take_last_receipt().unwrap();
        assert_eq!(receipt.state, OperationState::Succeeded);
        assert_eq!(receipt.details["builtBy"], "agent");
        assert_eq!(receipt.details["claimedRevision"], COMMIT);
        assert!(!receipt.details.contains_key("revision"));
        let log = site.store_text();
        assert!(log.contains("BUILD_RECEIVED"), "{log}");
        assert!(log.contains("target=site files=3 bytes="), "{log}");

        assert_eq!(leftovers(&site), 1);
        drop(handover);
        assert_eq!(leftovers(&site), 0);
    }

    #[tokio::test]
    async fn the_agents_side_does_not_follow_links_out_of_the_output() {
        let site = Site::new().await;
        std::os::unix::fs::symlink("/etc/passwd", site.repo.join("dist/users.txt")).unwrap();
        let build = site.engine.build_for_handover(&site.target).await;
        assert!(build.unwrap_err().to_string().contains("symlink"));
    }

    #[test]
    fn only_plain_paths_and_limited_sizes_are_accepted() {
        let store = tempfile::tempdir().unwrap();
        let add = |files: &mut HandedFiles, path: &str, size: u64| {
            files.add(path, size, std::io::repeat(b'x'))
        };
        for path in [
            "",
            "/etc/passwd",
            "../../audit.log",
            "dist/../../audit.log",
            "dist//a",
            "./a",
            "dist/",
            ".git/HEAD",
            "a\nb",
            &"a/".repeat(600),
            &"a".repeat(300),
        ] {
            let mut files = HandedFiles::new(store.path()).unwrap();
            assert!(add(&mut files, path, 1).is_err(), "{path:?}");
        }
        assert_eq!(fs::read_dir(store.path()).unwrap().count(), 1);

        let mut files = HandedFiles::new(store.path()).unwrap();
        add(&mut files, "dist/a", 1).unwrap();
        assert!(add(&mut files, "dist/a", 1).is_err(), "twice");
        assert!(add(&mut files, "dist/a/b", 1).is_err(), "below a file");
        assert!(files.add("dist/short", 3, &b"ab"[..]).is_err());
        assert!(add(&mut files, "big", PAGES_MAX_FILE_BYTES + 1).is_err());
        assert!(add(&mut files, "huge", u64::MAX).is_err());
        files.space = 3 * BLOCK;
        assert!(add(&mut files, "dist/b/c/d", 1).is_err(), "full disk");
        files.bytes = PAGES_MAX_TOTAL_BYTES;
        assert!(add(&mut files, "one-more", 1).is_err(), "2 GiB");
        files.bytes = 0;
        files.files = PAGES_MAX_FILES + MAX_OTHER_FILES;
        assert!(add(&mut files, "one-more", 1).is_err(), "too many");
    }

    #[tokio::test]
    async fn a_build_that_must_not_be_published_changes_nothing() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        let refused = async |site: &mut Site, handover: &Handover, why: &str| {
            let error = deploy(site, handover).await.unwrap_err().to_string();
            assert!(error.contains(why), "{error}");
            // Its own paths are of no use to the agent.
            assert!(!error.contains(HANDOVER_DIR), "{error}");
            let log = site.cloud.request_log();
            assert!(log.iter().all(|line| line.starts_with("GET ")), "{log:?}");
        };
        refused(
            &mut site,
            &Handover::default(),
            "does not run repository code",
        )
        .await;

        site.write("dist/config.js", &format!("const url = '{DB_URL}'"));
        let leak = built(&site).await;
        refused(&mut site, &leak, "a value stored").await;
        fs::remove_file(site.repo.join("dist/config.js")).unwrap();

        // The config is compared with the pinned one, whatever the agent's
        // side has checked.
        let mut entries = site.engine.build_for_handover(&site.target).await.unwrap();
        site.write("other.toml", "name = \"another-project\"\n");
        entries.insert("wrangler.toml".into(), Some(site.repo.join("other.toml")));
        let other = hand_over(&site, entries.clone());
        refused(&mut site, &other, "changed since adoption").await;
        let original = site.target.config_path.clone().unwrap();
        let error = deploy(&mut site, &other).await.unwrap_err().to_string();
        assert!(error.contains(&original), "{error}");
        entries.remove("wrangler.toml");
        let without = hand_over(&site, entries);
        refused(&mut site, &without, "unreadable").await;

        site.write("functions/api.js", "");
        let functions = built(&site).await;
        refused(&mut site, &functions, "Pages Functions").await;
    }

    #[tokio::test]
    async fn an_approval_covers_the_commit_the_agent_named() {
        let mut site = Site::new().await;
        let a = agent("a");
        let handover = built(&site).await;
        let error = deploy(&mut site, &handover).await.unwrap_err();
        assert_eq!(error.code(), "policy_denied");
        assert!(!site.engine.expects_handover(&site.target, Some(COMMIT), &a));

        // An approval for the ordinary deploy promises something else.
        let ordinary = OperationScope::deploy(&site.target);
        site.approve(&a, ordinary, ApprovalMode::Once);
        assert!(!site.engine.expects_handover(&site.target, Some(COMMIT), &a));

        let scope = OperationScope::handed_over(&site.target, Some(COMMIT));
        let effects = scope.side_effects().join("\n");
        assert!(effects.contains("Takes finished files from the agent"));
        assert!(effects.contains(&format!("commit {COMMIT} is the agent's statement")));
        site.approve(&a, scope, ApprovalMode::Once);
        // The owner approved without a look at the repository.
        site.commit(OTHER_COMMIT);
        for claimed in [Some(OTHER_COMMIT), None] {
            assert!(!site.engine.expects_handover(&site.target, claimed, &a));
        }
        assert!(site.engine.expects_handover(&site.target, Some(COMMIT), &a));
        deploy(&mut site, &handover).await.unwrap();
        let again = deploy(&mut site, &handover).await.unwrap_err();
        assert!(again.to_string().contains("is used"), "{again}");
    }

    #[tokio::test]
    async fn a_stopped_vaultly_expects_no_build() {
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        let handover = built(&site).await;
        let mut worker = site.target.clone();
        worker.provider = DeploymentProvider::Worker;
        assert!(!site.engine.expects_handover(&worker, None, &agent("a")));
        let refused = site
            .engine
            .deploy_handed_over(&worker, &handover, &agent("a"))
            .await;
        assert!(refused.unwrap_err().to_string().contains("is a Worker"));

        let mut other = site.target.clone();
        other.project = "somebody-elses".into();
        let refused = site
            .engine
            .deploy_handed_over(&other, &handover, &agent("a"))
            .await;
        assert_eq!(refused.unwrap_err().code(), "policy_denied");

        assert!(site
            .engine
            .expects_handover(&site.target, None, &agent("a")));
        site.engine.kill(CallerContext::owner()).unwrap();
        assert!(!site
            .engine
            .expects_handover(&site.target, None, &agent("a")));
        let killed = deploy(&mut site, &handover).await.unwrap_err();
        assert_eq!(killed.code(), "policy_denied");
        assert!(site.cloud.request_log().is_empty());
    }

    #[tokio::test]
    async fn a_preflight_reads_only_what_was_sent() {
        const DATABASE: &str = "[[d1_databases]]\nbinding = \"DB\"\ndatabase_name = \"main\"\n";
        let mut site = Site::new().await;
        site.grant("a", &[Operation::Deploy]);
        site.cloud
            .account()
            .add_database("db1", "main", &["0001_users.sql"]);
        site.config(&format!(
            "name = \"site\"\n{DATABASE}database_id = \"db1\"\n"
        ));
        site.write("migrations/0001_users.sql", "CREATE TABLE users (id);");
        site.write("migrations/0002_drop.sql", "DROP TABLE users;");
        let manifest = format!(
            r#"{{"project":"site","required":["NOT_THERE"],"environments":{{"production":{{"vault":"{VAULT}"}}}}}}"#
        );
        site.write("vaultly.json", &manifest);

        let check = async |site: &mut Site| {
            let entries = site.engine.settings_for_handover(&site.target).unwrap();
            let handover = hand_over(site, entries);
            let target = site.target.clone();
            site.engine
                .preflight_handed_over(&target, &handover, &agent("a"))
                .await
                .unwrap()
        };
        let found = check(&mut site).await;
        let shown = serde_json::to_string(&found).unwrap();
        assert!(found.complete, "{shown}");
        assert_eq!(found.databases[0].pending, ["0002_drop.sql"]);
        assert!(!found.databases[0].verdicts[0].safe);
        assert!(shown.contains("NOT_THERE"), "{shown}");
        assert!(shown.contains(&format!("says that it is commit {COMMIT}")));
        assert_eq!(found.revision, None);
        assert!(!shown.contains(HANDOVER_DIR), "{shown}");

        // A target without a pinned config must not lead out of what was sent.
        let outside = site.store.join("vaults");
        site.write(
            "wrangler.toml",
            &format!(
                "name = \"site\"\n{DATABASE}database_id = \"db1\"\nmigrations_dir = \"{}\"\n",
                outside.display()
            ),
        );
        (site.target.config_path, site.target.config_digest) = (None, None);
        site.register();
        let found = check(&mut site).await;
        assert!(!found.complete);
        assert!(
            found.errors[0].contains("does not resolve inside"),
            "{:?}",
            found.errors
        );

        // Its id would have to be written to the agent's repository.
        site.config(&format!(
            "name = \"site\"\n{DATABASE}database_id = \"placeholder\"\n"
        ));
        site.target.allow_create = true;
        site.register();
        let found = check(&mut site).await;
        assert_eq!(
            found.readiness,
            super::super::preflight::Readiness::MissingConfiguration
        );
        let handover = built(&site).await;
        let error = deploy(&mut site, &handover).await.unwrap_err();
        assert!(error.to_string().contains("does not create databases"));
    }
}
