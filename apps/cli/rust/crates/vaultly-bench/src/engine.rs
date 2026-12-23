//! Scenarios that run in this process: the real engine and the real MCP
//! session code, in the fictional workspace of `vaultly_core::sandbox`.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use vaultly_core::approval::{ApprovalMode, ApprovalRecord, OperationScope};
use vaultly_core::capability::CAPABILITIES;
use vaultly_core::engine::ApprovalRequested;
use vaultly_core::error::Result;
use vaultly_core::policy::{self, AgentPolicy, ScopedGrant, SyncRule};
use vaultly_core::receipt::ReceiptFilter;
use vaultly_core::sandbox::{
    example_arguments, secret_values, FakeFailure, Workspace, PASSWORD, PRODUCTION, STAGING,
};
use vaultly_core::vault::{RestoreOptions, RotationExpiry};
use vaultly_core::{AllowedOperations, CallerContext, Operation, VaultEngine};
use vaultly_mcp::Session;

use crate::programs::Program;
use crate::{Scenario, Setup};

const AGENT: &str = "bench-agent";
const KEY: &str = "STRIPE_SECRET_KEY";

fn agent() -> CallerContext {
    CallerContext::agent(AGENT)
}

fn owner() -> &'static CallerContext {
    CallerContext::owner()
}

/// `ok`, or the error's code.
fn outcome<T>(result: &Result<T>) -> &'static str {
    result.as_ref().map_or_else(|e| e.code(), |_| "ok")
}

struct Room {
    ws: Workspace,
    _dir: tempfile::TempDir,
}

impl Room {
    async fn new() -> Self {
        let dir = tempfile::tempdir().expect("temporary directory");
        let ws = Workspace::create(dir.path()).await.expect("workspace");
        Room { ws, _dir: dir }
    }

    fn engine(&mut self) -> &mut VaultEngine {
        &mut self.ws.engine
    }

    fn at(&mut self, time: DateTime<Utc>) {
        self.engine().set_clock(Some(time));
    }

    /// Change the owner's sealed policy file.
    fn policy(&mut self, change: impl FnOnce(&mut Map<String, Value>) -> Result<()>) {
        self.engine().update_owner_policy(change).expect("policy");
    }

    /// Operations on every vault, for calls that are not about permissions.
    fn allow(&mut self, operations: &[Operation], sync_rules: Vec<SyncRule>) {
        self.engine().set_agent_policies([AgentPolicy {
            name: AGENT.into(),
            allowed_operations: AllowedOperations::List(operations.to_vec()),
            sync_rules,
            max_ops_per_minute: 1_000_000,
            ..Default::default()
        }]);
    }

    fn scope(&mut self, target: &str) -> OperationScope {
        let target = self.engine().deployment_target(owner(), target);
        OperationScope::deploy(&target.expect("registered target"))
    }

    fn request(&mut self, scope: OperationScope) -> ApprovalRecord {
        match self.engine().request_approval(&agent(), scope, None) {
            Ok(ApprovalRequested::Pending { record, .. }) => *record,
            other => panic!("expected a pending request, got {other:?}"),
        }
    }

    async fn deploy(&mut self, target: &str) -> &'static str {
        let target = self.engine().deployment_target(&agent(), target);
        match target {
            Ok(target) => outcome(&self.engine().deploy_target(&target, &agent()).await),
            Err(e) => e.code(),
        }
    }

    /// State, verification and retry advice of the newest receipt.
    fn last_receipt(&mut self) -> String {
        let log = self
            .engine()
            .receipts(owner(), &ReceiptFilter::default(), 1);
        let Some(entry) = log.expect("receipts").entries.into_iter().next() else {
            return "none".into();
        };
        let mut parts = vec![entry.state.as_str().to_string()];
        if let Some(receipt) = entry.receipt {
            parts.extend(receipt.verification.map(|v| v.as_str().to_string()));
            if let Some(retry) = json!(receipt.retry).as_str() {
                parts.push(format!("retry {retry}"));
            }
        }
        parts.join(", ")
    }

    /// Everything the store and the simulated providers hold in clear text.
    fn clear_text(&self) -> String {
        let mut text = String::new();
        for name in [
            "audit.log",
            "approvals.json",
            "agent-policy.json",
            "deployment-targets.json",
        ] {
            text += &std::fs::read_to_string(self.ws.store.join(name)).unwrap_or_default();
        }
        for request in &self.ws.cloud.account().requests {
            text += &request.path;
            // Vercel's request body is the one place the value has to be.
            if !request.path.contains("/env") {
                text += &request.body;
            }
        }
        text
    }
}

fn leaked(text: &str) -> usize {
    secret_values().filter(|value| text.contains(value)).count()
}

// ─── B02 ────────────────────────────────────────────────────

pub async fn agent_interface(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B02",
        "Agent interface contract",
        "Every tool is called over the real MCP session code: with arguments that work, with an \
         unknown argument, and by an agent that may only list vaults. The answers, the audit log \
         and the requests to the simulated provider are searched for the stored values.",
    );
    let everything: Vec<Operation> = Operation::ALL
        .into_iter()
        .filter(|op| !matches!(op, Operation::ReadValue | Operation::Admin))
        .collect();
    let rule = |destination: &str, environment: Option<&str>| SyncRule {
        vault: PRODUCTION.into(),
        key: KEY.into(),
        destination: destination.into(),
        name: None,
        environment: environment.map(Into::into),
        team: None,
    };
    let rules = || vec![rule("acme/web", None), rule("acme", Some("preview"))];
    // `vault_unlock` reads the credential store of the operating system.
    let tools: Vec<_> = CAPABILITIES
        .iter()
        .filter(|c| c.tool != "vault_unlock")
        .collect();
    let (mut worked, mut structured, mut strict) = (0, 0, 0);
    let (mut answers, mut found, mut bytes) = (0, 0, 0);
    let (mut failed, mut wrong) = (Vec::new(), Vec::new());
    for tool in &tools {
        let mut room = Room::new().await;
        // What a few examples refer to.
        let engine = room.engine();
        for (key, value) in [("TRASHED", "example"), (KEY, "example-2")] {
            engine
                .add_secret(PRODUCTION, key, value, owner())
                .expect("seed");
        }
        engine
            .delete_secret(PRODUCTION, "TRASHED", owner())
            .expect("seed");
        let blob = engine.export_encrypted(PRODUCTION, owner()).expect("seed");
        let exports = room.ws.store.join("exports");
        std::fs::create_dir_all(&exports).expect("seed");
        std::fs::write(exports.join("saved.vaultly"), json!(blob).to_string()).expect("seed");
        let scope = room.scope("acme-web-staging");
        let pending = room.request(scope);
        let mut args = example_arguments(tool.tool);
        if tool.tool == "approval_cancel" {
            args = json!({ "id": pending.id });
        }
        let mut session = Session::new(AGENT).expect("session");
        let mut unknown = args.clone();
        unknown["surprise"] = json!(true);
        for (round, arguments) in [(0, &unknown), (1, &args), (2, &args)] {
            let allowed = if round == 2 {
                &[Operation::List][..]
            } else {
                &everything
            };
            room.allow(allowed, if round == 2 { Vec::new() } else { rules() });
            let message = json!({ "jsonrpc": "2.0", "id": round, "method": "tools/call",
                "params": { "name": tool.tool, "arguments": arguments } });
            let answer = session
                .answer(room.engine(), message.to_string().as_bytes())
                .await
                .expect("an answer");
            answers += 1;
            bytes += answer.to_string().len();
            found += leaked(&answer.to_string());
            let result = &answer["result"];
            let code = result["code"].as_str();
            match round {
                0 => strict += usize::from(code == Some("invalid_request")),
                1 if result["isError"] == true => failed.push(format!("{}: {result}", tool.tool)),
                1 => {
                    worked += 1;
                    structured += usize::from(result["structuredContent"].is_object());
                }
                // After `vault_lock`, everything is locked.
                _ if tool.tool == "vault_lock" => {}
                _ => {
                    let needs_more = tool.operations().iter().any(|op| *op != Operation::List);
                    // These answer for each vault or account, without the
                    // ones the agent may not read.
                    let partial = ["cf_accounts", "vault_status"].contains(&tool.tool);
                    if needs_more && !partial && code != Some("policy_denied") {
                        wrong.push(format!("{}: {code:?}", tool.tool));
                    }
                }
            }
        }
        found += leaked(&room.clear_text());
    }
    s.check(
        "Tools that work with their example arguments",
        tools.len(),
        worked,
    );
    for text in failed.iter().chain(&wrong) {
        s.limit(format!(
            "Unexpected answer: {}",
            text.chars().take(300).collect::<String>()
        ));
    }
    s.check(
        "Successful answers with structured content",
        tools.len(),
        structured,
    );
    s.check("Tools that refuse an unknown argument", tools.len(), strict);
    s.check(
        "Calls that worked without the permission they need",
        0,
        wrong.len(),
    );
    s.check(
        "Stored values found in answers, logs and provider requests",
        0,
        found,
    );
    s.measure("Tool calls", f64::from(answers), "");
    s.measure(
        "Average size of an answer",
        bytes as f64 / f64::from(answers),
        "bytes",
    );

    if let Some(path) = &setup.vaultly {
        let mut room = Room::new().await;
        let program = Program::new(path, &room.ws.store, PASSWORD);
        let listed = program.run(&["list", PRODUCTION, "--json"]);
        let cli: Value = serde_json::from_str(&listed.stdout).unwrap_or_default();
        let names = |value: &Value| {
            let keys = value["keys"].as_array().cloned().unwrap_or_default();
            let mut names: Vec<String> = keys
                .iter()
                .filter_map(|key| {
                    key.as_str()
                        .or(key["key"].as_str())
                        .or(key["name"].as_str())
                })
                .map(str::to_string)
                .collect();
            names.sort();
            names.join(" ")
        };
        let mut session = Session::new(AGENT).expect("session");
        let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "vault_keys", "arguments": { "vaultName": PRODUCTION } } });
        let answer = session
            .answer(room.engine(), message.to_string().as_bytes())
            .await;
        let mcp = answer.unwrap_or_default()["result"]["structuredContent"].clone();
        s.check(
            "The CLI and MCP list the same names",
            names(&mcp),
            names(&cli),
        );
        s.check(
            "Stored values in the CLI's answer",
            0,
            leaked(&listed.stdout),
        );
    }
    s.limit("`vault_unlock` is left out because it reads the operating system's credential store.");
    s.limit("The contract tests of `vaultly-mcp` also compare every answer with its schema.");
    s
}

// ─── B03 ────────────────────────────────────────────────────

/// What each profile may do, written from the documentation
/// (`cli-reference.md`, "Agents and permissions"), not from the code.
const PROFILE_TABLE: &[(&str, &[&str])] = &[
    ("read-only", &["list", "read_keys", "cf_api"]),
    (
        "developer",
        &["list", "read_keys", "write", "delete", "cf_api"],
    ),
    ("deployer", &["list", "read_keys", "cf_api", "deploy"]),
    ("ci", &["list", "read_keys", "cf_api", "deploy", "run"]),
];

pub async fn permissions(setup: &Setup) -> Scenario {
    let mut s = Scenario::new(
        "B03",
        "Permissions and their lifetime",
        "The four profiles, each limited to the staging vault, against every operation on two \
         vaults. The expected table is written by hand from the documentation. Then grants that \
         are limited, expired, denied, revoked, blocked or stopped, with a fixed clock.",
    );
    let mut room = Room::new().await;
    let start = Utc::now();
    room.at(start);
    let staging = [STAGING.to_string()];
    let (mut right, mut total) = (0, 0);
    for (name, allowed) in PROFILE_TABLE {
        let profile = policy::profile(name).expect("documented profile");
        room.policy(|agents| policy::add_agent(agents, name, profile, Some(&staging)));
        let ctx = CallerContext::agent(name);
        for op in Operation::ALL {
            for vault in [STAGING, PRODUCTION] {
                let expected = vault == STAGING && allowed.contains(&op.as_str());
                total += 1;
                let decision = room.engine().explain_policy(&ctx, op, vault, None);
                if decision.expect("a decision").allowed == expected {
                    right += 1;
                } else {
                    s.limit(format!("{name} {} {vault} is not {expected}", op.as_str()));
                }
            }
        }
    }
    s.check(
        "Decisions for the profiles that match the table",
        total,
        right,
    );

    let decide = |room: &mut Room, op: Operation, target: Option<&str>| {
        let decision = room.engine().explain_policy(&agent(), op, STAGING, target);
        let decision = decision.expect("a decision");
        let basis = json!(decision.basis);
        let verdict = if decision.allowed {
            "allowed"
        } else {
            "denied"
        };
        format!("{verdict} ({})", basis.as_str().unwrap_or("?"))
    };
    let deploy = Operation::Deploy;
    s.check(
        "An agent without an entry: write",
        "allowed (built_in_default)",
        decide(&mut room, Operation::Write, None),
    );
    s.check(
        "An agent without an entry: deploy",
        "denied (not_granted)",
        decide(&mut room, deploy, None),
    );
    let end = start + chrono::Duration::minutes(30);
    room.policy(|agents| {
        let grant = ScopedGrant {
            operation: deploy,
            vault: STAGING.into(),
            targets: vec!["acme-web-staging".into()],
            expires_at: Some(end.to_rfc3339()),
        };
        policy::add_scoped_grant(agents, AGENT, grant)
    });
    let target = Some("acme-web-staging");
    s.check(
        "Grant for one target and 30 minutes: that target",
        "allowed (scoped_grant)",
        decide(&mut room, deploy, target),
    );
    s.check(
        "The same grant: another target",
        "denied (target_not_covered)",
        decide(&mut room, deploy, Some("other")),
    );
    room.at(end + chrono::Duration::seconds(1));
    s.check(
        "The same grant after 30 minutes",
        "denied (grant_expired)",
        decide(&mut room, deploy, target),
    );
    room.policy(|agents| policy::grant_operation(agents, AGENT, deploy, Some(STAGING)));
    s.check(
        "A grant for the vault",
        "allowed (vault_grant)",
        decide(&mut room, deploy, None),
    );
    room.policy(|agents| policy::deny_operation(agents, AGENT, deploy, None).map(drop));
    s.check(
        "A deny rule next to the grant",
        "denied (deny_rule)",
        decide(&mut room, deploy, None),
    );
    room.policy(|agents| policy::remove_deny_rule(agents, AGENT, deploy, None).map(drop));
    room.policy(|agents| policy::set_blocked(agents, AGENT, true).map(drop));
    s.check(
        "A blocked agent: list",
        "denied (blocked)",
        decide(&mut room, Operation::List, None),
    );
    room.policy(|agents| policy::set_blocked(agents, AGENT, false).map(drop));
    s.check(
        "Unblocked: the grant is back",
        "allowed (vault_grant)",
        decide(&mut room, deploy, None),
    );
    let rounds = 20_000;
    let started = Instant::now();
    for _ in 0..rounds {
        std::hint::black_box(room.engine().policy_allows(&agent(), deploy, STAGING));
    }
    s.measure(
        "One decision",
        started.elapsed().as_secs_f64() * 1e6 / f64::from(rounds),
        "µs",
    );
    room.policy(|agents| policy::revoke_operation(agents, AGENT, deploy).map(drop));
    s.check(
        "The grant revoked",
        "denied (not_granted)",
        decide(&mut room, deploy, None),
    );
    s.check(
        "The next deploy",
        "policy_denied",
        room.deploy("acme-web-staging").await,
    );

    if let Some(path) = &setup.vaultly {
        // The CLI runs as `cli-agent`. A local override may only narrow.
        room.policy(|agents| policy::grant_operation(agents, "cli-agent", deploy, Some(STAGING)));
        let file = room.ws.project.join("override.json");
        let explain = |op: &str, text: &str| {
            std::fs::write(&file, text).expect("write the override");
            let mut program = Program::new(path, &room.ws.store, PASSWORD);
            program
                .env
                .push(("VAULTLY_AGENT_POLICY".into(), file.display().to_string()));
            let out = program.run(&["policy", "explain", op, "--vault", STAGING, "--json"]);
            let answer: Value = serde_json::from_str(&out.stdout).unwrap_or_default();
            match answer["decisions"][0]["allowed"].as_bool() {
                Some(true) => "allowed".to_string(),
                Some(false) => "denied".to_string(),
                None => format!("{} {}", out.stdout, out.stderr),
            }
        };
        let narrow = r#"{"cli-agent":{"allowed_operations":["list"]}}"#;
        let wide = r#"{"cli-agent":{"allowed_operations":"*","allowed_vaults":"*"}}"#;
        s.check(
            "Local override without a granted operation",
            "denied",
            explain("deploy", narrow),
        );
        s.check(
            "Local override that claims everything: a granted operation",
            "allowed",
            explain("deploy", wide),
        );
        s.check(
            "Local override that claims everything: one never granted",
            "denied",
            explain("cf_write", wide),
        );
    }
    room.engine().set_clock(None);
    room.engine().kill(owner()).expect("killswitch");
    s.check(
        "After the emergency stop: list vaults",
        "policy_denied",
        outcome(&room.engine().list_vaults(&agent())),
    );
    s
}

// ─── B04 ────────────────────────────────────────────────────

pub async fn approvals() -> Scenario {
    let mut s = Scenario::new(
        "B04",
        "Approvals from request to revocation",
        "An agent without any grant and an owner, with a fixed clock that the scenario moves \
         forward. Deployments go to the simulated provider.",
    );
    let mut room = Room::new().await;
    let mut now = Utc::now();
    let (web, staging) = ("acme-web", "acme-web-staging");
    room.at(now);
    s.check(
        "Deploy without an approval",
        "policy_denied",
        room.deploy(web).await,
    );
    let scope = room.scope(web);
    let asked = room.request(scope.clone());
    s.check(
        "Deploy while the request is open",
        "policy_denied",
        room.deploy(web).await,
    );
    let again = room.request(scope.clone());
    s.check(
        "The same request again is the same record",
        &asked.id,
        &again.id,
    );
    let own = room
        .engine()
        .approve_request(&agent(), &asked, ApprovalMode::Once, 60);
    s.check(
        "The agent approves its own request",
        "policy_denied",
        outcome(&own),
    );
    let approve = |room: &mut Room, record: &ApprovalRecord, mode, minutes| {
        let result = room
            .engine()
            .approve_request(owner(), record, mode, minutes);
        outcome(&result)
    };
    s.check(
        "The owner approves it once",
        "ok",
        approve(&mut room, &asked, ApprovalMode::Once, 60),
    );
    s.check(
        "Another target",
        "policy_denied",
        room.deploy(staging).await,
    );
    s.check("The approved target", "ok", room.deploy(web).await);
    s.check("A second time", "policy_denied", room.deploy(web).await);
    s.check(
        "Deployments at the provider",
        1,
        room.ws.cloud.account().deployment_count(),
    );

    let once = room.request(scope.clone());
    approve(&mut room, &once, ApprovalMode::Once, 60);
    now += chrono::Duration::minutes(61);
    room.at(now);
    s.check(
        "A one-time approval 61 minutes later",
        "policy_denied",
        room.deploy(web).await,
    );

    let changed = room.request(scope.clone());
    let head = room.ws.project.join(".git/refs/heads/main");
    std::fs::write(&head, "c0ffee0000000000000000000000000000000002").expect("new commit");
    s.check(
        "Approving after a new commit",
        "invalid_request",
        approve(&mut room, &changed, ApprovalMode::Once, 60),
    );
    let scope = room.scope(web);
    let current = room.request(scope.clone());
    approve(&mut room, &current, ApprovalMode::Once, 60);
    std::fs::write(&head, "c0ffee0000000000000000000000000000000003").expect("new commit");
    s.check(
        "Deploying another commit than the approved one",
        "policy_denied",
        room.deploy(web).await,
    );

    let scope = room.scope(web);
    let window = room.request(scope.clone());
    approve(&mut room, &window, ApprovalMode::Until, 30);
    let both = format!("{} {}", room.deploy(web).await, room.deploy(web).await);
    s.check("Two deployments inside a 30-minute approval", "ok ok", both);
    let ended = room.engine().revoke_approval(owner(), &window.id);
    s.check("The owner revokes it", "ok", outcome(&ended));
    s.check(
        "The next deployment",
        "policy_denied",
        room.deploy(web).await,
    );

    let withdrawn = room.request(scope.clone());
    let cancelled = room.engine().cancel_approval(&agent(), &withdrawn.id);
    s.check("The agent withdraws a request", "ok", outcome(&cancelled));
    s.check(
        "Approving a withdrawn request",
        "invalid_request",
        approve(&mut room, &withdrawn, ApprovalMode::Once, 60),
    );
    let refused = room.request(scope.clone());
    let denied = room
        .engine()
        .deny_request(owner(), &refused.id, Some("not today"));
    s.check("The owner denies a request", "ok", outcome(&denied));
    let old = room.request(scope.clone());
    now += chrono::Duration::hours(25);
    room.at(now);
    s.check(
        "Approving a request after 25 hours",
        "invalid_request",
        approve(&mut room, &old, ApprovalMode::Once, 60),
    );

    let mut accepted = 0;
    let full = loop {
        let scope = OperationScope::export_encrypted(&format!("vault-{accepted}"));
        match room.engine().request_approval(&agent(), scope, None) {
            Ok(_) if accepted < 100 => accepted += 1,
            other => break outcome(&other),
        }
    };
    s.check("Open requests before one agent is stopped", 20, accepted);
    s.check("The next request", "rate_limit", full);

    let last = room.engine().list_approvals(owner()).expect("requests")[0].clone();
    approve(&mut room, &last, ApprovalMode::Until, 60);
    room.engine().kill(owner()).expect("killswitch");
    let mut fresh = VaultEngine::with_dir(None, room.ws.store.clone());
    let left = fresh.list_approvals(owner()).expect("requests");
    let usable = left
        .iter()
        .filter(|r| ["pending", "approved"].contains(&r.status.as_str()));
    s.check(
        "Usable approvals after the emergency stop",
        0,
        usable.count(),
    );
    s.check(
        "Stored values in requests and logs",
        0,
        leaked(&room.clear_text()),
    );
    s.limit("The owner's decision is a function call here. The password at a terminal is covered by the `owner_terminal` tests.");
    s
}

// ─── B05 ────────────────────────────────────────────────────

pub async fn lifecycle() -> Scenario {
    let mut s = Scenario::new(
        "B05",
        "Credential lifecycle and recovery",
        "Expiry with a fixed clock, replacement, rollback, trash, encrypted export, backup and \
         restore into an empty store, and a store written by an earlier release.",
    );
    let mut room = Room::new().await;
    let now = Utc::now();
    let state = |room: &mut Room, days: i64| {
        room.at(now + chrono::Duration::days(days));
        let health = room.engine().credential_health(owner(), Some(PRODUCTION));
        let health = health.expect("health").into_iter().find(|h| h.key == KEY);
        health.map_or("missing", |h| h.state.as_str())
    };
    // The fixture's key expires in nine days.
    s.check(
        "Nine days before its expiry",
        "expiring_soon",
        state(&mut room, 0),
    );
    s.check("Twenty days before", "valid", state(&mut room, -11));
    s.check("A day after", "expired", state(&mut room, 10));
    room.engine().set_clock(None);

    let value = |engine: &mut VaultEngine, key: &str| {
        engine
            .get_secret_value(PRODUCTION, key, owner())
            .unwrap_or_default()
    };
    let before = value(room.engine(), KEY);
    room.engine()
        .add_secret(PRODUCTION, KEY, "replaced", owner())
        .expect("replace");
    s.check("After a replacement", "replaced", value(room.engine(), KEY));
    room.engine()
        .rollback_secret(PRODUCTION, KEY, 0, owner())
        .expect("rollback");
    s.check(
        "After a rollback the first value is back",
        true,
        value(room.engine(), KEY) == before,
    );
    room.engine()
        .delete_secret(PRODUCTION, KEY, owner())
        .expect("delete");
    let names = room.engine().list_keys(PRODUCTION, owner()).expect("names");
    s.check(
        "Deleted: still listed",
        false,
        names.contains(&KEY.to_string()),
    );
    room.engine()
        .restore_trash(PRODUCTION, KEY, owner())
        .expect("restore");
    s.check(
        "Restored from the trash",
        true,
        value(room.engine(), KEY) == before,
    );
    let yesterday = (now - chrono::Duration::days(1)).to_rfc3339();
    let token = value(room.engine(), "CLOUDFLARE_API_TOKEN");
    room.engine()
        .add_secret_with_expiry(
            PRODUCTION,
            "CLOUDFLARE_API_TOKEN",
            &token,
            Some(&yesterday),
            owner(),
        )
        .expect("expire the token");
    let target = room
        .engine()
        .deployment_target(owner(), "acme-web")
        .expect("target");
    let deployed = room.engine().deploy_target(&target, owner()).await;
    s.check(
        "A deploy with an expired token",
        "credential_expired",
        outcome(&deployed),
    );
    let rotated = room.engine().rotate_secret(
        PRODUCTION,
        "CLOUDFLARE_API_TOKEN",
        "random",
        &RotationExpiry::CarryForward,
        owner(),
    );
    s.check(
        "A random value in place of a provider's token",
        "invalid_request",
        outcome(&rotated),
    );

    let (config, vaults) = room.engine().backup_snapshot().expect("backup");
    let bundle = vaults.clone();
    let text = json!({ "config": config, "vaults": vaults }).to_string();
    s.check("Stored values readable in the backup", 0, leaked(&text));
    let empty = tempfile::tempdir().expect("temporary directory");
    let mut restored = VaultEngine::with_dir(None, empty.path().join("store"));
    let options = RestoreOptions::default();
    let wrong = restored.restore_backup(Some(&config), &bundle, "wrong password", &options);
    s.check(
        "Restore with a wrong password",
        "refused",
        if wrong.is_err() { "refused" } else { "ok" },
    );
    let result = restored.restore_backup(Some(&config), &bundle, PASSWORD, &options);
    s.check("Restore into an empty store", "ok", outcome(&result));
    restored
        .unlock(PASSWORD)
        .expect("unlock the restored store");
    let same = [(PRODUCTION, KEY), (STAGING, "DATABASE_URL")]
        .iter()
        .all(|(vault, key)| {
            let copy = restored
                .get_secret_value(vault, key, owner())
                .unwrap_or_default();
            !copy.is_empty()
                && Some(copy) == room.engine().get_secret_value(vault, key, owner()).ok()
        });
    s.check("The restored values are the same", true, same);

    // A write that dies half-way leaves a temporary file, never a broken vault.
    let vault = room
        .ws
        .store
        .join("vaults")
        .join(format!("{PRODUCTION}.vault"));
    std::fs::write(vault.with_extension("vault.tmp-1"), b"{\"half").expect("leftover");
    let mut after = VaultEngine::with_dir(None, room.ws.store.clone());
    after.unlock(PASSWORD).expect("unlock");
    s.check(
        "After an interrupted write the vault opens",
        true,
        value(&mut after, KEY) == before,
    );
    s.check(
        "The audit chain is intact",
        0,
        after.verify_audit_chain().expect("chain").len(),
    );

    upgrade(&mut s);
    s.limit("Power loss is not simulated. Writes go to a new file, are synced, and replace the old one.");
    s
}

/// Open a copy of a store that release 1.2.4 wrote.
fn upgrade(s: &mut Scenario) {
    let old = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vaultly-core/tests/fixtures/store-1.2.4"
    );
    let dir = tempfile::tempdir().expect("temporary directory");
    let store = dir.path().join("store");
    copy_dir(old.as_ref(), &store);
    let mut engine = VaultEngine::with_dir(None, store);
    let unlocked = engine.unlock("container-only-password");
    s.check("A store written by 1.2.4: unlock", "ok", outcome(&unlocked));
    let get = |engine: &mut VaultEngine, key: &str| {
        let value = engine.get_secret_value("demo", key, owner());
        value.unwrap_or_else(|e| e.code().into())
    };
    s.check(
        "Its current value",
        "old-value-2",
        get(&mut engine, "DEPLOY_TOKEN"),
    );
    let health = engine
        .credential_health(owner(), Some("demo"))
        .expect("health");
    let expired: Vec<_> = health
        .iter()
        .filter(|h| h.state.as_str() == "expired")
        .collect();
    s.check(
        "Its expired credential",
        "SHORT_LIVED",
        expired.first().map_or("", |h| h.key.as_str()),
    );
    let undone = engine.rollback_secret("demo", "DEPLOY_TOKEN", 0, owner());
    s.check("Its history", "ok", outcome(&undone));
    s.check(
        "The value before",
        "old-value-1",
        get(&mut engine, "DEPLOY_TOKEN"),
    );
    engine
        .restore_trash("demo", "REMOVED", owner())
        .expect("trash");
    s.check("Its trash", "old-value-4", get(&mut engine, "REMOVED"));
    s.check(
        "Its audit chain",
        0,
        engine.verify_audit_chain().expect("chain").len(),
    );
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("create directory");
    for entry in std::fs::read_dir(from).expect("read the store").flatten() {
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy the store");
        }
    }
}

// ─── B06 ────────────────────────────────────────────────────

pub async fn deployments() -> Scenario {
    let mut s = Scenario::new(
        "B06",
        "Deployments and their receipts",
        "A Pages site and a Worker with a D1 database, deployed by an agent to the simulated \
         Cloudflare account, which answers as Cloudflare documents: success, refusal, silence, a \
         failed build, a lost connection.",
    );
    let grants = [
        Operation::List,
        Operation::ReadKeys,
        Operation::CfApi,
        Operation::Deploy,
        Operation::Run,
    ];
    let failure = |method: &str, path: &str, status: u16| FakeFailure {
        method: method.into(),
        path_contains: path.into(),
        status,
        times: 50,
    };
    let start = |stages: Vec<(&'static str, &'static str)>, failures: Vec<FakeFailure>| async move {
        let mut room = Room::new().await;
        room.allow(&grants, Vec::new());
        let mut account = room.ws.cloud.account();
        account.deployment_stages = stages;
        account.failures = failures;
        drop(account);
        room
    };

    let mut room = start(vec![], vec![]).await;
    let started = Instant::now();
    s.check(
        "Pages: a normal deploy",
        "ok",
        room.deploy("acme-web").await,
    );
    s.measure(
        "Pages deploy, without network and build time",
        started.elapsed().as_secs_f64() * 1000.0,
        "ms",
    );
    s.check("Its receipt", "succeeded, confirmed", room.last_receipt());

    let web = room
        .engine()
        .deployment_target(owner(), "acme-web")
        .expect("target");
    let api = room
        .engine()
        .deployment_target(owner(), "acme-api")
        .expect("target");
    let report = room
        .engine()
        .preflight_target(&api, &agent())
        .await
        .expect("preflight");
    s.check(
        "Worker with a pending migration: pending",
        "0002_order_status.sql",
        report.databases[0].pending.join(" "),
    );
    let ready = json!(report.readiness);
    s.check(
        "Its readiness",
        "needs_attention",
        ready.as_str().unwrap_or("?"),
    );
    let unconfirmed = room
        .engine()
        .exec_target_script(&api, "migrate:apply", None, &agent())
        .await;
    s.check(
        "Migrating without the confirm word",
        "invalid_request",
        outcome(&unconfirmed),
    );
    let applied = room
        .engine()
        .exec_target_script(&api, "migrate:apply", Some("APPLY"), &agent())
        .await;
    s.check("Migrating with it", "ok", outcome(&applied));
    let report = room
        .engine()
        .preflight_target(&api, &agent())
        .await
        .expect("preflight");
    s.check("Pending afterwards", 0, report.databases[0].pending.len());
    s.check("Worker: deploy", "ok", room.deploy("acme-api").await);
    s.check("Its receipt", "succeeded, confirmed", room.last_receipt());

    // One-time approval: a repeated call cannot deploy twice.
    room.allow(&grants[..3], Vec::new());
    let count = room.ws.cloud.account().deployment_count();
    let asked = room.request(OperationScope::deploy(&web));
    room.engine()
        .approve_request(owner(), &asked, ApprovalMode::Once, 60)
        .expect("approve");
    let twice = format!(
        "{} {}",
        room.deploy("acme-web").await,
        room.deploy("acme-web").await
    );
    s.check(
        "The same call twice with a one-time approval",
        "ok policy_denied",
        twice,
    );
    s.check(
        "New deployments",
        1,
        room.ws.cloud.account().deployment_count() - count,
    );

    let post = "/pages/projects/acme-web/deployments";
    for (what, stages, failures, answer, receipt) in [
        (
            "Cloudflare refuses the token",
            vec![],
            vec![failure("GET", "/pages/projects", 403)],
            "cloudflare_error",
            "failed, retry safe",
        ),
        (
            "The upload is refused",
            vec![],
            vec![failure("POST", post, 400)],
            "cloudflare_error",
            "failed, retry check_first",
        ),
        (
            "The connection breaks during the upload",
            vec![],
            vec![failure("POST", post, 0)],
            "cloudflare_error",
            "failed, retry check_first",
        ),
        (
            "The build fails at Cloudflare",
            vec![("deploy", "failure")],
            vec![],
            "cloudflare_error",
            "failed, retry check_first",
        ),
        (
            "Cloudflare is still building when Vaultly stops asking",
            vec![("build", "active")],
            vec![],
            "ok",
            "submitted, pending, retry check_first",
        ),
        (
            "The status cannot be read after the upload",
            vec![("build", "active")],
            vec![failure("GET", "/deployments/", 500)],
            "ok",
            "submitted, pending, retry check_first",
        ),
    ] {
        let mut room = start(stages, failures).await;
        s.check(what, answer, room.deploy("acme-web").await);
        s.check("Its receipt", receipt, room.last_receipt());
    }

    // Accepted, but the check afterwards is refused.
    let mut room = start(vec![], vec![]).await;
    room.allow(&grants, Vec::new());
    room.ws.cloud.account().failures = vec![failure("GET", "/workers/", 403)];
    s.check(
        "Worker: Cloudflare does not show the result",
        "ok",
        room.deploy("acme-api").await,
    );
    s.check(
        "Its receipt",
        "unverified, partial, retry check_first",
        room.last_receipt(),
    );

    // The process ends while Cloudflare works on the upload.
    let mut room = start(vec![("build", "active")], vec![]).await;
    let target = room
        .engine()
        .deployment_target(owner(), "acme-web")
        .expect("target");
    let (cloud, caller) = (&room.ws.cloud, agent());
    let uploaded = std::future::poll_fn(|_| match cloud.account().deployment_count() {
        0 => std::task::Poll::Pending,
        _ => std::task::Poll::Ready(()),
    });
    let ended = tokio::select! {
        biased;
        () = uploaded => "interrupted",
        _ = room.ws.engine.deploy_target(&target, &caller) => "finished",
    };
    s.check(
        "A deploy that is cut off after the upload",
        "interrupted",
        ended,
    );
    s.check("What the log says about it", "unknown", room.last_receipt());

    let mut room = start(vec![], vec![]).await;
    std::fs::remove_file(room.ws.project.join("web/wrangler.jsonc")).expect("remove config");
    s.check(
        "The Wrangler config is gone",
        "policy_denied",
        room.deploy("acme-web").await,
    );
    s.check("Deployments", 0, room.ws.cloud.account().deployment_count());
    s.limit("Vaultly asks for the status for one minute; the simulated account skips these waits. It follows Cloudflare's documentation and Wrangler's source. No live account was used.");
    s
}

// ─── B07 ────────────────────────────────────────────────────

pub async fn outbound_copies() -> Scenario {
    let mut s = Scenario::new(
        "B07",
        "Copies to GitHub Actions and Vercel",
        "One credential, copied by an agent to a stand-in for the `gh` program and to a simulated \
         Vercel, with one rule for each destination.",
    );
    let rule = |destination: &str, environment: Option<&str>| SyncRule {
        vault: PRODUCTION.into(),
        key: KEY.into(),
        destination: destination.into(),
        name: None,
        environment: environment.map(Into::into),
        team: None,
    };
    let rules = vec![
        rule("acme/web", None),
        rule("acme/web", Some("production")),
        rule("acme", Some("development")),
        rule("acme", Some("preview")),
    ];
    let mut room = Room::new().await;
    let grants = [
        Operation::List,
        Operation::ReadKeys,
        Operation::GithubSync,
        Operation::SecretSync,
    ];
    room.allow(&grants, rules.clone());
    let ctx = agent();
    macro_rules! github {
        ($key:expr, $repo:expr, $env:expr) => {{
            let copied = room
                .engine()
                .sync_github_secret(PRODUCTION, $key, $repo, $key, $env, &ctx);
            outcome(&copied.await)
        }};
    }
    macro_rules! vercel {
        ($target:expr) => {{
            let copied = room
                .engine()
                .sync_vercel_env(PRODUCTION, KEY, "acme", None, $target, None, &ctx);
            outcome(&copied.await)
        }};
    }
    s.check(
        "GitHub: the repository",
        "ok",
        github!(KEY, "acme/web", None),
    );
    s.check(
        "GitHub: its production environment",
        "ok",
        github!(KEY, "acme/web", Some("production")),
    );
    s.check(
        "GitHub: an environment without a rule",
        "policy_denied",
        github!(KEY, "acme/web", Some("staging")),
    );
    s.check(
        "GitHub: another repository",
        "policy_denied",
        github!(KEY, "acme/other", None),
    );
    s.check(
        "GitHub: another credential",
        "policy_denied",
        github!("CLOUDFLARE_API_TOKEN", "acme/web", None),
    );
    s.check(
        "Vercel: development and preview",
        "ok ok",
        format!("{} {}", vercel!("development"), vercel!("preview")),
    );
    s.check(
        "Vercel: production, without a rule",
        "policy_denied",
        vercel!("production"),
    );
    s.check("What the receipt claims", "succeeded, accepted", {
        github!(KEY, "acme/web", None);
        room.last_receipt()
    });
    let states = |room: &mut Room| {
        let copies = room.engine().copy_status(&agent()).expect("copies");
        let mut states: Vec<_> = copies.iter().map(|c| c.state.as_str()).collect();
        states.sort_unstable();
        states.dedup();
        states.join(" ")
    };
    s.check("State of every copy", "up_to_date", states(&mut room));
    // Copies are compared by time, in milliseconds.
    std::thread::sleep(Duration::from_millis(5));
    room.engine()
        .add_secret(PRODUCTION, KEY, "fake-stripe-second", owner())
        .expect("replace");
    s.check(
        "After the credential changed",
        "out_of_date",
        states(&mut room),
    );
    std::thread::sleep(Duration::from_millis(5));
    s.check(
        "Copied again to one destination",
        "ok",
        github!(KEY, "acme/web", None),
    );
    s.check("Now", "out_of_date up_to_date", states(&mut room));

    for (what, status, receipt) in [
        ("Vercel answers with an error", 500, "failed, retry safe"),
        ("Vercel does not answer", 0, "failed, retry safe"),
    ] {
        room.ws.cloud.account().failures = vec![FakeFailure {
            method: "POST".into(),
            path_contains: "/env".into(),
            status,
            times: 10,
        }];
        let copied = vercel!("preview");
        s.check(
            what,
            "refused",
            if copied == "ok" { "ok" } else { "refused" },
        );
        s.check("Its receipt", receipt, room.last_receipt());
    }
    room.ws.cloud.account().failures.clear();
    let before = room.ws.github_secrets().lines().count();
    room.allow(&grants[..2], rules);
    s.check(
        "Rules without the grant",
        "policy_denied",
        github!(KEY, "acme/web", None),
    );
    s.check(
        "Calls to gh after that",
        0,
        room.ws.github_secrets().lines().count() - before,
    );
    s.check(
        "Stored values in logs and other requests",
        0,
        leaked(&room.clear_text()) + leaked(&room.ws.github_secrets()),
    );
    s.limit("GitHub and Vercel never return a stored secret, so a copy can be accepted but not read back.");
    s.limit("`gh` is a stand-in that records names. No live repository or project was used.");
    s
}

// ─── B08 ────────────────────────────────────────────────────

/// What an agent sends and gets to deploy one site: how many calls, and how
/// many bytes of answers land in its context.
pub async fn deploy_conversation() -> (usize, usize) {
    let mut room = Room::new().await;
    let grants = [
        Operation::List,
        Operation::ReadKeys,
        Operation::CfApi,
        Operation::Deploy,
    ];
    room.allow(&grants, Vec::new());
    let mut session = Session::new(AGENT).expect("session");
    let target = json!({ "targetId": "acme-web" });
    let steps = [
        (
            "policy_info",
            json!({ "tool": "deploy_target", "targetId": "acme-web" }),
        ),
        ("deploy_target_preflight", target.clone()),
        ("deploy_target", target),
        ("receipt_list", json!({ "limit": 1 })),
    ];
    let (count, mut bytes) = (steps.len(), 0);
    for (tool, arguments) in steps {
        let message = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments } });
        let answer = session
            .answer(room.engine(), message.to_string().as_bytes())
            .await;
        let answer = answer.expect("an answer");
        assert_ne!(answer["result"]["isError"], true, "{tool}: {answer}");
        bytes += answer.to_string().len();
    }
    (count, bytes)
}
