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
use vaultly_mcp::broker::NOT_OFFERED;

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
        let mut child = self
            .serve(agent)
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
        let mut child = vaultly()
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
    for tool in NOT_OFFERED {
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
