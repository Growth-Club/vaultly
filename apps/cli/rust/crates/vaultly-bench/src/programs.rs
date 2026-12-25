//! Scenarios that start programs: a release build of `vaultly` the way a
//! person, a script or an MCP client starts it, and the Platform. Children
//! get a cleared environment, an empty home and a store of their own, so
//! neither the credential store of the operating system nor any real
//! configuration file is used.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use vaultly_core::vault::VaultStore;
use vaultly_core::{CallerContext, VaultEngine};

use crate::{engine, Scenario, Setup, Table};

const PASSWORD: &str = "bench-master-password";
const VALUE: &str = "bench-value-that-must-not-appear";
const NOT_STARTED: &str =
    "No release build was given (`--vaultly`), so the program was not started.";

/// Prompts in the order they appear, each with what is typed.
type Answers<'a> = &'a [(&'a str, &'a str)];

pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub ok: bool,
}

/// A build of `vaultly` with one store.
pub struct Program {
    path: PathBuf,
    store: PathBuf,
    password: Option<String>,
    pub env: Vec<(String, String)>,
}

impl Program {
    pub fn new(path: &Path, store: &Path, password: &str) -> Self {
        Program {
            path: path.into(),
            store: store.into(),
            password: Some(password.into()),
            env: Vec::new(),
        }
    }

    fn command(&self, program: &Path) -> Command {
        let home = self.store.parent().expect("the store has a parent");
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", home)
            .env("TMPDIR", home)
            .env("VAULTLY_DIR", &self.store)
            .env("PATH", "/usr/bin:/bin")
            .env("SHELL", "/bin/sh")
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .envs(self.env.iter().map(|(name, value)| (name, value)))
            .current_dir(home);
        if let Some(password) = &self.password {
            command.env("VAULTLY_MASTER_PASSWORD", password);
        }
        command
    }

    /// The way a script or an agent runs it: no terminal.
    pub fn run(&self, args: &[&str]) -> Output {
        let output = self
            .command(&self.path)
            .args(args)
            .stdin(Stdio::null())
            .output();
        let output = output.expect("start vaultly");
        Output {
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            ok: output.status.success(),
        }
    }

    /// The way the owner runs it: at a terminal, answering each prompt.
    fn person(&self, args: &[&str], answers: Answers<'_>) -> Output {
        let line = std::iter::once(self.path.to_str().expect("a plain path"))
            .chain(args.iter().copied())
            .collect::<Vec<_>>()
            .join(" ");
        let mut child = self
            .command(Path::new("script"))
            .env("VAULTLY_HUMAN_MODE", "1")
            .args(["-qec", &line, "/dev/null"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("`script` from util-linux");
        let mut keyboard = child.stdin.take().expect("piped");
        let mut screen = child.stdout.take().expect("piped");
        let (mut shown, mut from) = (String::new(), 0);
        let mut answers = answers.iter();
        let mut next = answers.next();
        let mut chunk = [0u8; 4096];
        while let Ok(n @ 1..) = screen.read(&mut chunk) {
            shown.push_str(&String::from_utf8_lossy(&chunk[..n]));
            while let Some((prompt, answer)) = next {
                let Some(at) = shown[from..].find(prompt) else {
                    break;
                };
                from += at + prompt.len();
                // Nobody types before the terminal hides what is typed.
                std::thread::sleep(Duration::from_millis(40));
                writeln!(keyboard, "{answer}").expect("type an answer");
                next = answers.next();
            }
        }
        let ok = child.wait().expect("wait").success() && next.is_none();
        Output {
            stdout: shown,
            stderr: String::new(),
            ok,
        }
    }

    fn mcp(&self) -> Mcp {
        let mut command = self.command(&self.path);
        command.arg("mcp");
        Mcp::start(command)
    }
}

/// A client of one MCP server over stdio.
struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    id: u64,
    /// Sent with every request (the stateless protocol revision needs it).
    meta: Option<Value>,
}

impl Mcp {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the MCP server");
        let stdout = BufReader::new(child.stdout.take().expect("piped"));
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Mcp {
            stdin: child.stdin.take(),
            child,
            lines,
            id: 0,
            meta: None,
        }
    }

    fn send(&mut self, message: &Value) -> bool {
        let stdin = self.stdin.as_mut().expect("open");
        writeln!(stdin, "{message}").is_ok()
    }

    /// The whole answer, or null when none came.
    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let mut message = json!({ "jsonrpc": "2.0", "id": self.id, "method": method });
        message["params"] = params;
        if let Some(meta) = &self.meta {
            message["params"]["_meta"] = meta.clone();
        }
        self.send(&message);
        let line = self.lines.recv_timeout(Duration::from_secs(60));
        serde_json::from_str(&line.unwrap_or_default()).unwrap_or(Value::Null)
    }

    fn initialize(&mut self, version: &str) -> Value {
        let answer = self.request(
            "initialize",
            json!({ "protocolVersion": version, "capabilities": {},
                "clientInfo": { "name": "vaultly-bench", "version": "0" } }),
        );
        self.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        answer
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Value {
        let params = json!({ "name": name, "arguments": arguments });
        self.request("tools/call", params)["result"].clone()
    }

    /// `ok`, or the error's code.
    fn outcome(&mut self, name: &str, arguments: Value) -> String {
        let result = self.tool(name, arguments);
        match (&result, result["isError"].as_bool()) {
            (Value::Null, _) => "no result".into(),
            (_, Some(true)) => result["code"].as_str().unwrap_or("no code").into(),
            _ => "ok".into(),
        }
    }

    /// A value in kB from the kernel's status of the process.
    fn memory(&self, field: &str) -> f64 {
        let path = format!("/proc/{}/status", self.child.id());
        let status = std::fs::read_to_string(path).unwrap_or_default();
        let line = status.lines().find_map(|line| line.strip_prefix(field));
        let number = line.and_then(|line| line.trim_start_matches(':').split_whitespace().next());
        number.and_then(|n| n.parse().ok()).unwrap_or(0.0)
    }

    /// End the connection the way clients do; returns the exit code.
    fn close(mut self) -> String {
        drop(self.stdin.take());
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status
                    .code()
                    .map_or("killed".into(), |code| code.to_string());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        "still running".into()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn millis(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

/// Median, 95th and 99th percentile in milliseconds of `rounds` calls.
fn spread(rounds: usize, mut call: impl FnMut(usize)) -> [f64; 3] {
    let mut times: Vec<f64> = (0..rounds)
        .map(|i| {
            let start = Instant::now();
            call(i);
            millis(start)
        })
        .collect();
    percentiles(&mut times)
}

fn percentiles(times: &mut [f64]) -> [f64; 3] {
    times.sort_by(f64::total_cmp);
    [50, 95, 99].map(|p| times[(times.len() * p).div_ceil(100).max(1) - 1])
}

/// Processor time in milliseconds that a process used so far, or with
/// `children` the processes it started and waited for. The kernel counts in
/// steps of 10 ms.
fn processor_time(process: &str, children: bool) -> f64 {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).unwrap_or_default();
    // The program's name comes first and may contain spaces.
    let fields = stat
        .rsplit(')')
        .next()
        .unwrap_or_default()
        .split_whitespace();
    let ticks = fields.skip(if children { 13 } else { 11 }).take(2);
    ticks.filter_map(|t| t.parse::<f64>().ok()).sum::<f64>() * 10.0
}

// ─── B01 ────────────────────────────────────────────────────

pub async fn first_operation(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B01",
        "Time to the first useful agent operation",
        "An empty home directory and a release build. A person creates the vault and stores one \
         credential at a terminal; then an MCP client connects and lists the names in the vault.",
    );
    let Some(path) = &setup.vaultly else {
        s.limit(NOT_STARTED);
        return s;
    };
    let dir = tempfile::tempdir().expect("temporary directory");
    let mut program = Program::new(path, &dir.path().join("store"), PASSWORD);
    program.password = None;

    let start = Instant::now();
    let demo = program.person(&["demo"], &[]);
    s.measure(
        "`vaultly demo`, which needs no setup",
        start.elapsed().as_secs_f64(),
        "s",
    );
    s.check("The demo runs in an empty home directory", true, demo.ok);
    let left = std::fs::read_dir(dir.path()).expect("home").count();
    s.check("Files the demo leaves behind", 0, left);

    let start = Instant::now();
    let steps: [(&[&str], Answers<'_>); 2] = [
        (
            &["init"],
            &[
                ("Create master password", PASSWORD),
                ("Confirm master password", PASSWORD),
            ],
        ),
        (
            &["add", "app", "DATABASE_URL"],
            &[
                ("Master password", PASSWORD),
                ("Value for app/DATABASE_URL", VALUE),
            ],
        ),
    ];
    let mut answers = 0;
    for (args, typed) in steps {
        let out = program.person(args, typed);
        s.check(format!("`vaultly {}`", args.join(" ")), true, out.ok);
        s.check(
            "Typed password or value on the screen",
            false,
            out.stdout.contains(VALUE) || out.stdout.contains(PASSWORD),
        );
        answers += typed.len();
    }
    let person = millis(start);
    let entry = program.run(&["mcp", "install", "--client", "claude-code"]);
    s.check(
        "`vaultly mcp install` names the program",
        true,
        entry.stdout.contains("\"command\""),
    );

    program.password = Some(PASSWORD.into());
    let start = Instant::now();
    let mut client = program.mcp();
    client.initialize("2025-11-25");
    let keys = client.tool("vault_keys", json!({ "vaultName": "app" }));
    let agent = millis(start);
    s.check(
        "The agent sees the name",
        true,
        keys.to_string().contains("DATABASE_URL"),
    );
    s.check(
        "The agent sees the value",
        false,
        keys.to_string().contains(VALUE),
    );

    s.measure(
        "Commands of the owner (`init`, `keychain store`, `add`, one to connect the client)",
        4.0,
        "",
    );
    s.measure("Answers typed in the two that ran here", answers as f64, "");
    s.measure("Accounts or services needed", 0.0, "");
    s.measure("Programs to install", 1.0, "");
    let size = std::fs::metadata(path).map_or(0.0, |m| m.len() as f64);
    s.measure("Size of the program", size / 1e6, "MB");
    s.measure(
        "Running time of `init` and `add`, typing not counted",
        person - 40.0 * answers as f64,
        "ms",
    );
    s.measure("From starting the server to the first answer", agent, "ms");
    s.limit("`keychain store` was not run, because it writes to the credential store of the operating system. The server got the password from its environment instead.");
    s.limit("A person's reading and typing time is not measured.");
    s
}

// ─── B08 ────────────────────────────────────────────────────

const CLIENTS: [&str; 8] = [
    "claude-code",
    "claude",
    "codex",
    "cursor",
    "gemini",
    "opencode",
    "vscode",
    "zed",
];

/// The command, arguments and environment in a client's configuration.
fn server_entry(text: &str) -> Option<(Vec<String>, Map<String, Value>)> {
    let strings = |value: &Value| -> Vec<String> {
        let list = value
            .as_array()
            .cloned()
            .unwrap_or_else(|| vec![value.clone()]);
        list.iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    // Codex: a TOML table whose values are also valid JSON.
    if text.trim_start().starts_with('[') {
        let mut fields = Map::new();
        for line in text.lines() {
            if let Some((name, value)) = line.split_once(" = ") {
                fields.insert(name.into(), serde_json::from_str(value).ok()?);
            }
        }
        let mut command = strings(&fields.remove("command")?);
        command.extend(strings(&fields.remove("args")?));
        return Some((command, fields));
    }
    let mut value: Value = serde_json::from_str(text).ok()?;
    while value.get("command").is_none() {
        value = value.as_object()?.values().next()?.clone();
    }
    let mut command = strings(&value["command"]);
    command.extend(strings(&value["args"]));
    let env = value["env"]
        .as_object()
        .or(value["environment"].as_object());
    Some((command, env.cloned().unwrap_or_default()))
}

pub async fn clients(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B08",
        "MCP clients and context size",
        "The configuration `vaultly mcp install` prints for each client starts the server exactly \
         as written. Then the same conversation runs once with every protocol revision.",
    );
    let (calls, bytes) = engine::deploy_conversation().await;
    s.measure(
        "Calls from \"may I?\" to the receipt of a deploy",
        calls as f64,
        "",
    );
    s.measure("Their answers together", bytes as f64, "bytes");
    let Some(path) = &setup.vaultly else {
        s.limit(NOT_STARTED);
        return s;
    };
    let dir = tempfile::tempdir().expect("temporary directory");
    let store = dir.path().join("store");
    seed(&store, 1);
    let program = Program::new(path, &store, PASSWORD);

    for name in CLIENTS {
        let printed = program.run(&["mcp", "install", "--client", name, "--agent", name]);
        let Some((command, env)) = server_entry(&printed.stdout) else {
            s.check(
                format!("Configuration for {name}"),
                "readable",
                printed.stdout + &printed.stderr,
            );
            continue;
        };
        let mut start = Command::new(&command[0]);
        start
            .args(&command[1..])
            .env_clear()
            .env("HOME", dir.path());
        start.env("VAULTLY_MASTER_PASSWORD", PASSWORD);
        start.envs(env.iter().map(|(k, v)| (k, v.as_str().unwrap_or_default())));
        let mut client = Mcp::start(start);
        client.initialize("2025-11-25");
        let who = client.tool("policy_info", json!({}))["structuredContent"]["identity"].clone();
        let who = who
            .as_str()
            .or(who["name"].as_str())
            .unwrap_or("?")
            .to_string();
        s.check(
            format!("Configuration for {name}: identity, exit code"),
            format!("{name}, 0"),
            format!("{who}, {}", client.close()),
        );
    }

    for version in ["2024-11-05", "2025-06-18", "2025-11-25", "2026-07-28"] {
        let mut client = program.mcp();
        let agreed = if version == "2026-07-28" {
            client.meta = Some(json!({
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientCapabilities": {},
            }));
            let found = client.request("server/discover", json!({}));
            let versions = found["result"]["supportedVersions"].to_string();
            if versions.contains(version) {
                version.to_string()
            } else {
                versions
            }
        } else {
            let answer = client.initialize(version);
            answer["result"]["protocolVersion"]
                .as_str()
                .unwrap_or("?")
                .to_string()
        };
        let tools = client.request("tools/list", json!({}))["result"]["tools"].clone();
        let resources = client.request("resources/list", json!({}))["result"]["resources"].clone();
        let count = |v: &Value| v.as_array().map_or(0, Vec::len);
        let app = json!({ "vaultName": "app" });
        let steps = [
            agreed,
            format!("{} tools", count(&tools)),
            format!("{} resources", count(&resources)),
            client.outcome("vault_keys", app.clone()),
            client.outcome(
                "vault_add",
                json!({ "vaultName": "app", "key": "NEW", "value": VALUE }),
            ),
            client.outcome(
                "vault_export_encrypted",
                json!({ "vaultName": "app", "file": "app.vaultly" }),
            ),
            client.outcome("vault_keys", json!({ "vault": "app" })),
            client.outcome("vault_run", json!({ "vaultName": "app" })),
            client.request(
                "tools/call",
                json!({ "name": "no_such_tool", "arguments": {} }),
            )["error"]["code"]
                .to_string(),
            client.outcome("vault_lock", json!({})),
            client.outcome("vault_keys", app),
            client.outcome("vault_unlock", json!({})),
            client.close(),
        ];
        let expected = format!(
            "{version}, 43 tools, 2 resources, ok, ok, policy_denied, invalid_request, policy_denied, -32602, ok, locked, locked, 0"
        );
        s.check(
            format!("Conversation with revision {version}"),
            expected,
            steps.join(", "),
        );
        if version == "2025-11-25" {
            let size = tools.to_string().len() as f64;
            s.measure("Tool definitions (`tools/list`)", size, "bytes");
            // What the interfaces of the model providers accept for a tool.
            let passed_on = |tool: &Value| {
                json!({
                    "name": tool["name"],
                    "description": tool["description"],
                    "inputSchema": tool["inputSchema"],
                })
            };
            let list = tools.as_array().map(Vec::as_slice).unwrap_or_default();
            let model: Vec<Value> = list.iter().map(passed_on).collect();
            let model = json!(model).to_string().len() as f64;
            s.measure(
                "Of these, names, descriptions and arguments, which a client passes to the model",
                model,
                "bytes",
            );
            s.measure(
                "That is about (4 bytes a token)",
                (model / 4.0).round(),
                "tokens",
            );
            let largest = tools.as_array().and_then(|tools| {
                tools
                    .iter()
                    .map(|t| (t.to_string().len(), t["name"].to_string()))
                    .max()
            });
            if let Some((size, name)) = largest {
                s.measure(
                    format!("Largest single definition: {name}"),
                    size as f64,
                    "bytes",
                );
            }
        }
    }
    s.limit("In order: handshake, tools, resources, an allowed read and write, a refused export, a wrong argument, a retired tool, an unknown tool, lock, a call while locked, unlock, exit code. Unlocking fails on purpose: `vault_unlock` reads only the credential store of the operating system, which this store does not use.");
    s.limit("This is a client written for the scenario. Which real clients were connected is recorded separately.");
    s
}

// ─── B09 ────────────────────────────────────────────────────

/// A store with `vaults` vaults, the first called `app`, with one key each.
fn seed(store: &Path, vaults: usize) -> VaultEngine {
    let mut engine = VaultEngine::with_dir(None, store.into());
    engine.store().init_vault(PASSWORD).expect("init");
    engine.unlock(PASSWORD).expect("unlock");
    for i in 0..vaults {
        let name = if i == 0 {
            "app".into()
        } else {
            format!("app-{i}")
        };
        engine
            .add_secret(&name, "FIRST", VALUE, CallerContext::owner())
            .expect("seed");
    }
    engine
}

/// A made-up token, different for every number. Half of them share a prefix,
/// as real tokens of one provider do.
fn token(number: usize) -> String {
    let mut state = (number as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let letters = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut token = String::from(if number.is_multiple_of(2) {
        "fake_live_"
    } else {
        ""
    });
    for _ in 0..40 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        token.push(letters[(state % letters.len() as u64) as usize].into());
    }
    token
}

pub async fn scale(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B09",
        "Speed, size and concurrent use",
        "Real key derivation (600,000 rounds of PBKDF2) and a release build. One vault with 10 to \
         50,000 credentials, many vaults, many processes at once, and a server that is killed while \
         it writes.",
    );
    if cfg!(debug_assertions) {
        s.limit("Not an optimized build: the times below mean nothing.");
    }
    let owner = CallerContext::owner();
    let sizes = [10usize, 100, 1_000, 10_000, 50_000];
    let columns = |first: &str| -> Vec<String> {
        let sizes = sizes.iter().map(|size| format!("{size} credentials"));
        std::iter::once(first.to_string()).chain(sizes).collect()
    };
    let rows = |names: &[&str]| names.iter().map(|name| vec![name.to_string()]).collect();
    let calls = [
        "Engine: list names",
        "Engine: replace one",
        "`vaultly list`, a new process",
        "MCP: `vault_keys`",
        "MCP: `vault_add`",
    ];
    let mut times: Vec<Vec<String>> = rows(&calls);
    let mut processor: Vec<Vec<String>> = rows(&calls);
    let mut size: Vec<Vec<String>> = rows(&[
        "Vault file, kB",
        "Memory of the MCP server, MB",
        "Import, ms",
    ]);
    for count in sizes {
        let dir = tempfile::tempdir().expect("temporary directory");
        let store = dir.path().join("store");
        let mut engine = seed(&store, 1);
        let entries: Map<String, Value> = (1..count)
            .map(|i| (format!("KEY_{i:05}"), json!(token(i))))
            .collect();
        let start = Instant::now();
        engine
            .import_secrets("app", &entries, owner)
            .expect("import");
        size[2].push(format!("{:.0}", millis(start)));
        let names = engine.list_keys("app", owner).expect("names").len();
        s.check(format!("Names listed of {count}"), count, names);

        let mut call =
            |row: usize, rounds, process: &str, children, call: &mut dyn FnMut(usize)| {
                let before = processor_time(process, children);
                let spread = spread(rounds, call).map(|ms| format!("{ms:.0}"));
                let used = (processor_time(process, children) - before) / rounds as f64;
                times[row].push(spread.join(" / "));
                processor[row].push(format!("{used:.1}"));
            };
        let rounds = if count > 1_000 { 40 } else { 200 };
        call(0, rounds, "self", false, &mut |_| {
            drop(engine.list_keys("app", owner))
        });
        call(1, rounds, "self", false, &mut |i| {
            engine
                .add_secret("app", "FIRST", &token(count + i), owner)
                .expect("write");
        });
        if let Some(path) = &setup.vaultly {
            let program = Program::new(path, &store, PASSWORD);
            call(2, 10, "self", true, &mut |_| {
                assert!(program.run(&["list", "app", "--json"]).ok);
            });
            let mut server = program.mcp();
            server.initialize("2025-11-25");
            let process = server.child.id().to_string();
            // An agent may make 60 calls a minute.
            let rounds = if count > 1_000 { 10 } else { 25 };
            let app = json!({ "vaultName": "app" });
            call(3, rounds, &process, false, &mut |_| {
                assert_eq!(server.outcome("vault_keys", app.clone()), "ok");
            });
            call(4, rounds, &process, false, &mut |i| {
                let value = token(2 * count + i);
                let add = json!({ "vaultName": "app", "key": "FIRST", "value": value });
                assert_eq!(server.outcome("vault_add", add), "ok");
            });
            size[1].push(format!("{:.0}", server.memory("VmRSS") / 1000.0));
        }
        let file = std::fs::metadata(store.join("vaults/app.vault")).map_or(0, |m| m.len());
        size[0].push(format!("{:.0}", file as f64 / 1000.0));
    }
    s.tables.push(Table {
        title: "Time of one call in ms (median / 95th / 99th percentile)",
        columns: columns("Call"),
        rows: times,
    });
    s.tables.push(Table {
        title: "Processor time of one call in ms (does not depend on what else runs)",
        columns: columns("Call"),
        rows: processor,
    });
    s.tables.push(Table {
        title: "Size",
        columns: columns(""),
        rows: size,
    });

    let dir = tempfile::tempdir().expect("temporary directory");
    let store = dir.path().join("store");
    let start = Instant::now();
    let mut engine = seed(&store, 200);
    s.measure("Creating 200 vaults", millis(start), "ms");
    let [median, ..] = spread(50, |_| drop(engine.credential_health(owner, None)));
    s.measure(
        "Expiry and use of every credential in 200 vaults, median",
        median,
        "ms",
    );
    let start = Instant::now();
    VaultEngine::with_dir(None, store.clone())
        .unlock(PASSWORD)
        .expect("unlock");
    s.measure(
        "Unlocking with the password (key derivation)",
        millis(start),
        "ms",
    );

    // Eight writers, one file, one lock.
    let writers: Vec<_> = (0..8)
        .map(|w| {
            let store = store.clone();
            std::thread::spawn(move || {
                let mut engine = VaultEngine::with_dir(None, store);
                engine.unlock(PASSWORD).expect("unlock");
                let mut times = Vec::new();
                for i in 0..25 {
                    let start = Instant::now();
                    let key = format!("W{w}_{i}");
                    let stored = engine.add_secret("app", &key, VALUE, CallerContext::owner());
                    stored.expect("write");
                    times.push(millis(start));
                }
                times
            })
        })
        .collect();
    let mut times: Vec<f64> = writers
        .into_iter()
        .flat_map(|w| w.join().expect("writer"))
        .collect();
    let [median, p95, p99] = percentiles(&mut times);
    s.measure(
        "Eight writers on one vault: one write, median",
        median,
        "ms",
    );
    s.measure(
        "Eight writers on one vault: one write, 95th percentile",
        p95,
        "ms",
    );
    s.measure(
        "Eight writers on one vault: one write, 99th percentile",
        p99,
        "ms",
    );
    s.check(
        "Writes kept of 200 at the same time",
        201,
        engine.list_keys("app", owner).expect("names").len(),
    );
    s.check(
        "Breaks in the audit chain",
        0,
        engine.verify_audit_chain().expect("chain").len(),
    );

    let Some(path) = &setup.vaultly else {
        s.limit(NOT_STARTED);
        return s;
    };
    let program = Program::new(path, &store, PASSWORD);
    let start = Instant::now();
    let mut servers: Vec<Mcp> = (0..8).map(|_| program.mcp()).collect();
    let mut right = 0;
    for server in &mut servers {
        server.initialize("2025-11-25");
    }
    for _ in 0..5 {
        for server in &mut servers {
            right +=
                usize::from(server.outcome("vault_keys", json!({ "vaultName": "app" })) == "ok");
        }
    }
    s.check("Answers from eight MCP servers on one store", 40, right);
    s.measure(
        "Those eight servers, from start to the last answer",
        millis(start),
        "ms",
    );
    s.measure(
        "Memory of one server",
        servers[0].memory("VmRSS") / 1000.0,
        "MB",
    );
    s.measure("Its highest use", servers[0].memory("VmHWM") / 1000.0, "MB");
    drop(servers);

    // Kill a server while it writes, at a different moment each time.
    let (mut acknowledged, mut started) = (BTreeSet::new(), 0);
    for round in 0..25u64 {
        let mut server = program.mcp();
        server.initialize("2025-11-25");
        server.outcome("vault_keys", json!({ "vaultName": "app" }));
        let killer = server.child.id().to_string();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15 + 12 * round));
            Command::new("kill").args(["-9", &killer]).status()
        });
        for i in 0..200 {
            let key = format!("R{round}_{i}");
            started += 1;
            let arguments = json!({ "vaultName": "app", "key": key, "value": VALUE });
            if server.outcome("vault_add", arguments) != "ok" {
                break;
            }
            acknowledged.insert(key);
        }
        let _ = killer.join();
    }
    let mut after = VaultEngine::with_dir(None, store.clone());
    after.unlock(PASSWORD).expect("unlock");
    let kept: BTreeSet<String> = after
        .list_keys("app", owner)
        .expect("names")
        .into_iter()
        .collect();
    s.check(
        "Acknowledged writes missing after 25 kills",
        0,
        acknowledged.difference(&kept).count(),
    );
    s.check(
        "Breaks in the audit chain",
        0,
        after.verify_audit_chain().expect("chain").len(),
    );
    s.check(
        "The store takes a new write",
        true,
        after.add_secret("app", "LAST", VALUE, owner).is_ok(),
    );
    s.measure("Writes sent before the kills", started as f64, "");
    s.measure("Of these acknowledged", acknowledged.len() as f64, "");
    let _ = VaultStore::with_dir(store);
    s.limit("One machine and one file system (see the first line). A killed process is simulated, a power failure is not.");
    s
}

// ─── B10 ────────────────────────────────────────────────────

pub async fn platform(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B10",
        "Self-hosted Platform",
        "`apps/platform/scripts/contract-test.mjs` against new, empty instances: health, sign-in, \
         roles, events, pages of results, 20 writes at once, bad input, security headers and a \
         restart. Every field of every answer must be on the list of allowed metadata.",
    );
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../platform/scripts/contract-test.mjs"
    );
    for platform in &setup.platforms {
        let (kind, what) = platform.split_once('=').unwrap_or((platform, ""));
        let mut command = Command::new("node");
        command.args([script, kind, "--json"]);
        if !what.is_empty() {
            command.arg(what);
        }
        let output = command.output().expect("start node");
        let result: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
        let answer = if output.status.success() {
            "holds".into()
        } else {
            String::from_utf8_lossy(&output.stderr).into_owned()
        };
        s.check(format!("The contract for `{kind}`"), "holds", answer.trim());
        s.measure(
            format!("{kind}: checks"),
            result["checks"].as_f64().unwrap_or(0.0),
            "",
        );
        s.measure(
            format!("{kind}: start until ready"),
            result["startMs"].as_f64().unwrap_or(0.0),
            "ms",
        );
        for (request, numbers) in result["requests"].as_object().into_iter().flatten() {
            s.measure(
                format!("{kind}: `{request}`, median"),
                numbers["medianMs"].as_f64().unwrap_or(0.0),
                "ms",
            );
        }
    }
    if setup.platforms.is_empty() {
        s.limit("No `--platform` was given, so nothing ran.");
    }
    s.limit("The Worker ran in Wrangler's local mode with a local D1 database, not on Cloudflare.");
    s
}
