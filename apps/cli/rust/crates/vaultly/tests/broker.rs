//! The experimental broker over its real socket and bridge.
//!
//! Every process here runs as one user, so these tests cover the protocol,
//! the identity each user gets and the life cycle. That another user cannot
//! read the store is checked in a container by `scripts/isolation-check.sh`.
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]
#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;
use vaultly_core::{CallerContext, VaultEngine};
use vaultly_mcp::NOT_OFFERED_BY_BROKER;

const PASSWORD: &str = "broker-test-password";
const MARKER: &str = "broker-marker-value-7f3a9c";

fn vaultly() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultly"));
    command.env_clear().env("PATH", "/usr/bin:/bin");
    command
}

fn own_uid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// A store with one credential, and a directory for the socket.
struct Host {
    dir: TempDir,
}

impl Host {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["store", "run"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            let private = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(dir.path().join(name), private).unwrap();
        }
        let host = Host { dir };
        let mut engine = VaultEngine::with_dir(None, host.store());
        engine.store().init_vault(PASSWORD).unwrap();
        engine.unlock(PASSWORD).unwrap();
        engine
            .add_secret("app", "KEY", MARKER, CallerContext::owner())
            .unwrap();
        host
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("store")
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("run/mcp.sock")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = vaultly();
        command
            .env("VAULTLY_DIR", self.store())
            .env("HOME", self.dir.path())
            .env("VAULTLY_MASTER_PASSWORD", PASSWORD)
            .args(args);
        command
    }

    fn serve(&self, agent: &str) -> Command {
        let socket = self.socket();
        self.command(&[
            "broker",
            "serve",
            "--socket",
            socket.to_str().unwrap(),
            "--agent",
            agent,
        ])
    }

    /// Start a broker and wait until it accepts connections.
    fn start(&self, agent: &str) -> Broker {
        self.start_with(agent, &[])
    }

    fn start_with(&self, agent: &str, env: &[(&str, &str)]) -> Broker {
        let mut child = self
            .serve(agent)
            .envs(env.iter().copied())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start broker");
        let mut log = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("broker (experimental) serves") {
            line.clear();
            assert!(log.read_line(&mut line).unwrap() > 0, "broker ended early");
        }
        // Keep reading, so that it never blocks on a full pipe.
        std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
        Broker(child)
    }

    fn isolation(&self) -> String {
        let out = self.command(&["doctor", "--json"]).output().unwrap();
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let findings = report.as_array().unwrap();
        let line = findings.iter().find(|f| f["check"] == "isolation").unwrap();
        line["message"].as_str().unwrap().to_string()
    }
}

struct Broker(Child);

impl Broker {
    fn stop(mut self) {
        // SAFETY: a signal to a child this test started and has not reaped.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An agent's MCP client. It gets the socket path and nothing else.
struct Agent {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Agent {
    fn connect(socket: &Path) -> Self {
        Self::connect_in(socket, Path::new("/"))
    }

    /// An agent that works in `dir`.
    fn connect_in(socket: &Path, dir: &Path) -> Self {
        let mut child = vaultly()
            .current_dir(dir)
            .args(["broker", "connect", "--socket"])
            .arg(socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Agent {
            to: child.stdin.take(),
            from: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    /// Send one request; `None` once the broker closed the connection.
    fn ask(&mut self, method: &str, params: Value) -> Option<Value> {
        let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let _ = writeln!(self.to.as_mut().unwrap(), "{request}");
        let mut line = String::new();
        self.from.read_line(&mut line).unwrap();
        assert!(!line.contains(MARKER), "a stored value was returned");
        (!line.is_empty()).then(|| serde_json::from_str(&line).unwrap())
    }

    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.ask(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
        .expect("an answer")
    }

    #[cfg(feature = "test-hooks")]
    fn call_stateless(&mut self, tool: &str, arguments: Value) -> Value {
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
        self.ask(
            "tools/call",
            json!({ "name": tool, "arguments": arguments, "_meta": meta }),
        )
        .expect("an answer")
    }

    /// Close the connection as a client does when it exits.
    fn leave(mut self) {
        self.to = None;
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "the bridge did not end");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[test]
fn an_agent_works_through_the_socket_under_the_identity_of_its_user() {
    let host = Host::new();
    assert!(host.isolation().starts_with("same user"));
    let broker = host.start(&format!("claude-code={}", own_uid()));
    assert!(host.isolation().contains("claude-code (user"));

    let mut agent = Agent::connect(&host.socket());
    let hello = agent
        .ask("initialize", json!({ "protocolVersion": "2025-11-25" }))
        .unwrap();
    assert_eq!(hello["result"]["serverInfo"]["name"], "vaultly");
    let tools = agent.ask("tools/list", json!({})).unwrap();
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"vault_keys") && names.contains(&"cf_secrets"));
    for tool in NOT_OFFERED_BY_BROKER {
        assert!(!names.contains(tool), "{tool} is offered");
        let refused = agent.call(tool, json!({}));
        assert_eq!(refused["error"]["code"], -32602, "{tool}: {refused}");
    }
    let info = agent.call("policy_info", json!({}));
    assert_eq!(
        info["result"]["structuredContent"]["identity"],
        "claude-code"
    );
    let keys = agent.call("vault_keys", json!({ "vaultName": "app" }));
    assert!(keys.to_string().contains("KEY"), "{keys}");

    // A client that leaves does not lock the store for the others.
    let mut second = Agent::connect(&host.socket());
    assert!(second
        .call("vault_list", json!({}))
        .to_string()
        .contains("app"));
    second.leave();
    let added = agent.call(
        "vault_add",
        json!({ "vaultName": "app", "key": "SECOND", "value": "another-broker-value" }),
    );
    assert_eq!(added["result"]["isError"], Value::Null, "{added}");

    broker.stop();
    assert!(!host.socket().exists());
    assert!(host.isolation().starts_with("same user"));
}

#[test]
fn one_agent_cannot_take_every_connection() {
    let host = Host::new();
    let _broker = host.start(&format!("claude-code={}", own_uid()));
    let answers = |agent: &mut Agent| agent.ask("ping", json!({})).is_some();
    let mut open: Vec<Agent> = (0..8).map(|_| Agent::connect(&host.socket())).collect();
    assert!(open.iter_mut().all(answers));
    assert!(!answers(&mut Agent::connect(&host.socket())));

    // One leaves, and its place is free again.
    open.pop().unwrap().leave();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !answers(&mut Agent::connect(&host.socket())) {
        assert!(Instant::now() < deadline, "the place stays taken");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(open.iter_mut().all(answers));
}

#[test]
fn a_user_without_an_agent_name_is_refused_and_logged() {
    let host = Host::new();
    let _broker = host.start(&format!("claude-code={}", own_uid() + 1));
    let mut stranger = Agent::connect(&host.socket());
    assert!(stranger.ask("tools/list", json!({})).is_none());
    let log = std::fs::read_to_string(host.store().join("audit.log")).unwrap();
    assert!(
        log.contains("BROKER_REFUSED") && log.contains(&format!("user={}", own_uid())),
        "{log}"
    );
}

#[test]
fn a_broker_refuses_to_start_when_it_could_not_keep_its_promise() {
    let host = Host::new();
    let agent = format!("claude-code={}", own_uid());
    let says = |out: Output, text: &str| {
        let shown = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success() && shown.contains(text), "{shown}");
    };

    let wrong = host
        .serve(&agent)
        .env("VAULTLY_MASTER_PASSWORD", "a-guess")
        .output();
    says(wrong.unwrap(), "Wrong master password");
    let none = host
        .serve(&agent)
        .env_remove("VAULTLY_MASTER_PASSWORD")
        .stdin(Stdio::null())
        .output();
    says(none.unwrap(), "master password");
    says(host.serve("claude-code").output().unwrap(), "NAME=UID");

    // Anyone could replace the socket in a directory others can write to.
    let run = host.dir.path().join("run");
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o777)).unwrap();
    says(
        host.serve(&agent).output().unwrap(),
        "other users can write",
    );
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::write(host.socket(), "a file").unwrap();
    says(host.serve(&agent).output().unwrap(), "not a socket");
    std::fs::remove_file(host.socket()).unwrap();

    let _running = host.start(&agent);
    says(host.serve(&agent).output().unwrap(), "another broker");
}

/// Agents cannot unlock through a broker, so one whose session ended would
/// keep its socket and only return errors.
#[tokio::test]
async fn a_broker_ends_with_its_session() {
    let host = Host::new();
    let mut engine = VaultEngine::with_dir(None, host.store());
    engine.unlock(PASSWORD).unwrap();
    engine.lock(CallerContext::owner());
    let agents = [(own_uid(), "claude-code".to_string())].into();
    let served = vaultly_mcp::broker::serve(engine, host.socket(), agents);
    let ended = tokio::time::timeout(Duration::from_secs(20), served)
        .await
        .expect("the broker keeps running");
    assert!(ended.unwrap_err().to_string().contains("session ended"));
    assert!(!host.socket().exists());
}

/// Deployments through the broker, against a provider on this machine.
#[cfg(feature = "test-hooks")]
mod deployment {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    use vaultly_core::policy::grant_operation;
    use vaultly_core::sandbox::FakeCloud;
    use vaultly_core::{DeploymentProvider, DeploymentTarget, Operation};

    const ACCOUNT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const COMMIT: &str = "1111111111111111111111111111111111111111";
    const AGENT: &str = "claude-code";

    struct Project {
        host: Host,
        cloud: FakeCloud,
        /// Serves `cloud` while the test waits for other processes.
        _runtime: tokio::runtime::Runtime,
    }

    impl Project {
        /// A Pages target and a Worker. The build writes down which process
        /// started it.
        fn new(granted: bool) -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let cloud = runtime.block_on(FakeCloud::start()).unwrap();
            cloud.account().add_project("site");
            let host = Host::new();
            let project = Project {
                host,
                cloud,
                _runtime: runtime,
            };
            project.write("build.sh", "mkdir -p dist\necho $PPID > dist/index.html\n");
            project.write(".git/HEAD", COMMIT);
            let mut engine = VaultEngine::with_dir(None, project.host.store());
            engine.unlock(PASSWORD).unwrap();
            for (key, value) in [
                ("CLOUDFLARE_API_TOKEN", "broker-cloudflare-token-1"),
                ("CLOUDFLARE_ACCOUNT_ID", ACCOUNT),
            ] {
                let owner = CallerContext::owner();
                engine.add_secret("app", key, value, owner).unwrap();
            }
            let target = |id: &str, provider| DeploymentTarget {
                id: id.into(),
                provider,
                vault: "app".into(),
                account_id: ACCOUNT.into(),
                project: "site".into(),
                site_id: None,
                project_dir: project.repo().display().to_string(),
                build_command: "sh build.sh".into(),
                output_dir: "dist".into(),
                branch: None,
                worker_package_deploy: false,
                compatibility_date: None,
                compatibility_flags: Vec::new(),
                config_path: None,
                config_digest: None,
                allow_create: false,
                pinned_files: Vec::new(),
                publish_source_maps: Some(false),
                accepted_migrations: Vec::new(),
                created_at: "2026-01-01T00:00:00Z".into(),
            };
            engine
                .store()
                .save_deployment_targets(&[
                    target("site", DeploymentProvider::Pages),
                    target("api", DeploymentProvider::Worker),
                ])
                .unwrap();
            if granted {
                engine
                    .update_owner_policy(|agents| {
                        grant_operation(agents, AGENT, Operation::Deploy, Some("app"))
                    })
                    .unwrap();
            }
            project
        }

        fn repo(&self) -> PathBuf {
            let dir = std::fs::canonicalize(self.host.dir.path()).unwrap();
            dir.join("repo")
        }

        fn write(&self, path: &str, contents: &str) {
            let path = self.host.dir.path().join("repo").join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }

        fn broker(&self) -> Broker {
            let agent = format!("{AGENT}={}", own_uid());
            self.host
                .start_with(&agent, &[("VAULTLY_TEST_PROVIDER", self.cloud.base_url())])
        }

        fn agent(&self) -> Agent {
            Agent::connect_in(&self.host.socket(), &self.repo())
        }

        fn changes(&self) -> Vec<String> {
            let mut log = self.cloud.request_log();
            log.retain(|line| !line.starts_with("GET "));
            log
        }

        fn leftovers(&self) -> usize {
            let dir = std::fs::read_dir(self.host.store().join("broker-builds"));
            dir.map_or(0, |dir| dir.count())
        }
    }

    fn site() -> Value {
        json!({ "targetId": "site" })
    }

    fn text(answer: &Value) -> &str {
        answer["result"]["content"][0]["text"].as_str().unwrap()
    }

    #[test]
    fn the_agents_side_builds_and_the_broker_publishes() {
        let project = Project::new(true);
        let broker = project.broker();
        let mut agent = project.agent();
        let checked = agent.call("deploy_target_preflight", site());
        let preflight = &checked["result"]["structuredContent"]["preflight"];
        assert_eq!(preflight["readiness"], "ready", "{checked}");
        assert!(!project.repo().join("dist").exists());

        let deployed = agent.call("deploy_target", site());
        let result = &deployed["result"]["structuredContent"];
        assert_eq!(result["deployment"]["status"], "success", "{deployed}");
        assert_eq!(result["receipt"]["details"]["builtBy"], "agent");
        assert_eq!(result["receipt"]["details"]["claimedRevision"], COMMIT);
        // The bridge started the build, not the broker.
        let parent = std::fs::read_to_string(project.repo().join("dist/index.html")).unwrap();
        assert_eq!(parent.trim(), agent.child.id().to_string());
        assert_ne!(parent.trim(), broker.0.id().to_string());
        assert_eq!(project.cloud.account().deployment_count(), 1);
        assert_eq!(project.leftovers(), 0);

        // A failed build is answered here, and the connection goes on.
        project.write("build.sh", "echo broken >&2\nexit 3\n");
        let failed = agent.call("deploy_target", site());
        assert_eq!(failed["result"]["code"], "command_failed", "{failed}");
        assert!(text(&failed).contains("broken"));
        assert!(agent.ask("ping", json!({})).is_some());
        assert_eq!(project.cloud.account().deployment_count(), 1);
        assert_eq!(project.leftovers(), 0);

        // The same in the revision without a handshake.
        let failed = agent.call_stateless("deploy_target", site());
        assert_eq!(failed["result"]["resultType"], "complete", "{failed}");
        broker.stop();
    }

    #[test]
    fn nothing_is_built_without_permission_or_an_approval() {
        let project = Project::new(false);
        let _broker = project.broker();
        let mut agent = project.agent();
        let refused = agent.call("deploy_target", site());
        assert_eq!(refused["result"]["code"], "policy_denied", "{refused}");
        assert_eq!(refused["result"]["denial"]["approvalCanHelp"], true);
        assert!(!project.repo().join("dist").exists(), "it was built");

        let call = json!({ "tool": "deploy_target", "arguments": site() });
        let asked = agent.call("approval_request", call);
        let request = &asked["result"]["structuredContent"]["request"];
        assert_eq!(request["details"]["claimedRevision"], COMMIT, "{asked}");
        let mut owner = VaultEngine::with_dir(None, project.host.store());
        owner.unlock(PASSWORD).unwrap();
        let id = request["id"].as_str().unwrap();
        let shown = owner.approval(CallerContext::owner(), id).unwrap();
        let once = vaultly_core::approval::ApprovalMode::Once;
        owner
            .approve_request(CallerContext::owner(), &shown, once, 30)
            .unwrap();
        let deployed = agent.call("deploy_target", site());
        let receipt = &deployed["result"]["structuredContent"]["receipt"];
        assert_eq!(receipt["state"], "succeeded", "{deployed}");
        assert_eq!(receipt["approvalId"], id);
        let again = agent.call("deploy_target", site());
        assert_eq!(again["result"]["code"], "policy_denied", "{again}");
    }

    #[test]
    fn workers_scripts_and_unknown_targets_are_refused() {
        let project = Project::new(true);
        let _broker = project.broker();
        let mut agent = project.agent();
        for tool in ["deploy_target", "deploy_target_preflight"] {
            let worker = agent.call(tool, json!({ "targetId": "api" }));
            assert_eq!(worker["result"]["code"], "policy_denied", "{worker}");
            assert!(text(&worker).contains("repository code"), "{worker}");
        }
        let unknown = agent.call("deploy_target", json!({ "targetId": "nope" }));
        assert!(text(&unknown).contains("was not found"), "{unknown}");
        let exec = json!({ "targetId": "site", "script": "smoke" });
        let script = agent.call("deploy_target_exec", exec.clone());
        let why = script["error"]["message"].as_str().unwrap();
        assert!(why.contains("repository code"), "{why}");
        let call = json!({ "tool": "deploy_target_exec", "arguments": exec });
        let asked = agent.call("approval_request", call);
        assert!(text(&asked).contains("does not offer"), "{asked}");
        assert!(!project.repo().join("dist").exists());
        assert!(project.changes().is_empty());
    }

    /// An agent that writes to the socket itself.
    struct Direct {
        to: UnixStream,
        from: BufReader<UnixStream>,
    }

    impl Direct {
        /// Open the dialogue about a deploy, up to the point where the files
        /// are sent.
        fn open(project: &Project) -> (Self, Value) {
            let to = UnixStream::connect(project.host.socket()).unwrap();
            to.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            let from = BufReader::new(to.try_clone().unwrap());
            let mut direct = Direct { to, from };
            let message = json!({
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": { "name": "deploy_target", "arguments": site() },
            });
            direct.say(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "vaultly/handover",
                "params": { "message": message },
            }));
            assert_eq!(direct.hear()["result"]["target"]["id"], "site");
            direct.say(&json!({ "revision": "not a commit" }));
            let send = direct.hear()["result"]["send"].take();
            (direct, send)
        }

        fn say(&mut self, line: &Value) {
            writeln!(self.to, "{line}").unwrap();
        }

        fn send(&mut self, path: &str, contents: &[u8]) {
            self.say(&json!({ "file": { "path": path, "size": contents.len() } }));
            self.to.write_all(contents).unwrap();
        }

        fn hear(&mut self) -> Value {
            let mut line = String::new();
            self.from.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        }

        fn done(&mut self) -> Value {
            self.say(&json!("done"));
            let answer = self.hear();
            assert_eq!(answer["id"], 7, "{answer}");
            answer
        }
    }

    #[test]
    fn a_client_of_its_own_gets_no_further() {
        let project = Project::new(true);
        let _broker = project.broker();
        // Without the dialogue there is no build, and the broker makes none.
        let mut plain = Direct {
            to: UnixStream::connect(project.host.socket()).unwrap(),
            from: BufReader::new(UnixStream::pair().unwrap().0),
        };
        plain.from = BufReader::new(plain.to.try_clone().unwrap());
        plain.say(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "deploy_target", "arguments": site() },
        }));
        let answer = plain.hear();
        assert!(text(&answer).contains("does not run repository code"));
        assert!(!project.repo().join("dist").exists());

        let big = vec![b'x'; 25 * 1024 * 1024 + 1];
        let cases: [(&str, &[u8], &str); 4] = [
            ("dist/../../../audit.log", b"x", "not a path"),
            ("/etc/passwd", b"x", "not a path"),
            ("dist/big", &big, "25 MiB"),
            ("dist/leak.js", MARKER.as_bytes(), "a value stored"),
        ];
        for (path, contents, why) in cases {
            let (mut direct, send) = Direct::open(&project);
            assert_eq!(send, true);
            direct.send(path, contents);
            direct.send("dist/index.html", b"fine");
            let answer = direct.done();
            assert_eq!(answer["result"]["isError"], true, "{path}: {answer}");
            assert!(text(&answer).contains(why), "{path}: {answer}");
            // The connection is still in step.
            direct.say(&json!({ "jsonrpc": "2.0", "id": 8, "method": "ping" }));
            assert_eq!(direct.hear()["id"], 8);
        }
        assert!(project.changes().is_empty(), "{:?}", project.changes());

        // One build at a time, and a client that leaves gives the place back.
        let (mut first, send) = Direct::open(&project);
        assert_eq!(send, true);
        first.send("dist/index.html", b"half");
        let (mut second, send) = Direct::open(&project);
        assert_eq!(send, false);
        assert!(text(&second.hear()).contains("try again"));
        first.to.shutdown(std::net::Shutdown::Both).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut last = loop {
            let (direct, send) = Direct::open(&project);
            if send == true {
                break direct;
            }
            assert!(Instant::now() < deadline, "the place stays taken");
        };
        // The unfinished build is gone, and the new one gets its directory.
        while project.leftovers() != 1 {
            assert!(Instant::now() < deadline, "{} builds", project.leftovers());
            std::thread::sleep(Duration::from_millis(10));
        }

        // What a client claims about the commit has to look like one.
        last.send("dist/index.html", b"sent");
        let answer = last.done();
        let receipt = &answer["result"]["structuredContent"]["receipt"];
        assert_eq!(receipt["state"], "succeeded", "{answer}");
        assert_eq!(receipt["details"].get("claimedRevision"), None);
        assert_eq!(project.cloud.account().deployment_count(), 1);
        drop(last);

        // A line that is no frame ends the connection.
        let (mut odd, _) = Direct::open(&project);
        odd.say(&json!({ "file": { "path": "dist/a", "size": -1 } }));
        assert_eq!(odd.from.read_to_end(&mut Vec::new()).unwrap(), 0);
    }
}
