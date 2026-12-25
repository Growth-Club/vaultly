//! Checks every tool against its entry in the capability registry: the
//! declared permission is the enforced one, the declared audit actions are
//! written, arguments and results match the schemas, a read-only tool changes
//! nothing, and no credential value comes back.
//!
//! The calls run through the real engine in the fictional workspace of
//! `vaultly_core::sandbox`. `vault_unlock` is left out: it reads the
//! operating system's credential store.

use serde_json::{json, Value};
use vaultly_core::capability::{find, Capability, Effect, CAPABILITIES};
use vaultly_core::engine::ApprovalRequested;
use vaultly_core::policy::{AgentPolicy, Operation, SyncRule, MCP_AGENT};
use vaultly_core::sandbox::{example_arguments, secret_values, Workspace, PRODUCTION};
use vaultly_core::{AllowedOperations, CallerContext};

use crate::redact::{request_echoes, Redactor};
use crate::tools::call_tool;

fn agent_ctx() -> CallerContext {
    CallerContext::agent(MCP_AGENT)
}

struct Bench {
    ws: Workspace,
    /// An open approval request of the MCP agent.
    request: String,
    _dir: tempfile::TempDir,
    redactor: Redactor,
}

impl Bench {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut ws = Workspace::create(dir.path()).await.unwrap();
        let owner = CallerContext::owner();
        // Something to restore, roll back to and import.
        let engine = &mut ws.engine;
        engine
            .add_secret(PRODUCTION, "TRASHED", "example", owner)
            .unwrap();
        engine.delete_secret(PRODUCTION, "TRASHED", owner).unwrap();
        engine
            .add_secret(PRODUCTION, "STRIPE_SECRET_KEY", "example-2", owner)
            .unwrap();
        let blob = engine.export_encrypted(PRODUCTION, owner).unwrap();
        let exports = ws.store.join("exports");
        std::fs::create_dir_all(&exports).unwrap();
        std::fs::write(
            exports.join("saved.vaultly"),
            serde_json::to_string(&blob).unwrap(),
        )
        .unwrap();
        let staging = engine.deployment_target(owner, "acme-web-staging").unwrap();
        let asked = engine
            .request_approval(
                &agent_ctx(),
                vaultly_core::approval::OperationScope::deploy(&staging),
                None,
            )
            .unwrap();
        let ApprovalRequested::Pending { record, .. } = asked else {
            panic!("{asked:?}")
        };
        Bench {
            ws,
            request: record.id,
            _dir: dir,
            redactor: Redactor::new(),
        }
    }

    fn example(&self, tool: &str) -> Value {
        match tool {
            "approval_cancel" => json!({ "id": self.request }),
            _ => example_arguments(tool),
        }
    }

    /// Give the MCP agent exactly `operations` on every vault, with rules
    /// for the example copies.
    fn allow(&mut self, operations: Vec<Operation>) {
        let rule = |destination: &str, environment: Option<&str>| SyncRule {
            vault: PRODUCTION.into(),
            key: "STRIPE_SECRET_KEY".into(),
            destination: destination.into(),
            name: None,
            environment: environment.map(Into::into),
            team: None,
        };
        self.ws.engine.set_agent_policies([AgentPolicy {
            name: MCP_AGENT.into(),
            allowed_operations: AllowedOperations::List(operations),
            sync_rules: vec![
                rule("acme/web", None),
                rule("acme", Some("preview")),
                rule("gitlab:acme/web", Some("production")),
            ],
            max_ops_per_minute: 100_000,
            ..Default::default()
        }]);
    }

    /// One call, through the redaction boundary.
    async fn call(&mut self, tool: &str, args: &Value) -> Value {
        self.redactor.refresh(&mut self.ws.engine);
        let mut result = call_tool(&mut self.ws.engine, &agent_ctx(), tool, args).await;
        let before = result.clone();
        let echoes = request_echoes(&json!({ "arguments": args }));
        self.redactor.refresh(&mut self.ws.engine);
        crate::finalize_tool_result(
            &mut self.ws.engine,
            &self.redactor,
            &agent_ctx(),
            find(tool).unwrap().tool,
            &mut result,
            &echoes,
        );
        // The boundary is a second line of defense; nothing should reach it.
        assert_eq!(before, result, "{tool}: redaction changed the response");
        for value in secret_values() {
            assert!(
                !result.to_string().contains(value),
                "{tool} returned a value"
            );
        }
        result
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.ws.store.join("audit.log")).unwrap()
    }

    /// Every file of the store except the audit trail and its anchors.
    fn store_files(&self) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if path.is_dir() {
                    walk(&path, out);
                } else if !name.starts_with("audit") && !name.ends_with("lock") {
                    out.push((path.clone(), std::fs::read(path).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.ws.store, &mut out);
        out.sort();
        out
    }
}

/// The part of JSON Schema the registry uses.
fn check(schema: &Value, value: &Value, at: &str) {
    match schema["type"].as_str().expect("every schema has a type") {
        "object" => {
            let fields = value.as_object().unwrap_or_else(|| panic!("{at}: object"));
            for name in schema["required"].as_array().into_iter().flatten() {
                assert!(
                    fields.contains_key(name.as_str().unwrap()),
                    "{at}: {name} is missing from {value}"
                );
            }
            if let Some(known) = schema["properties"].as_object().filter(|p| !p.is_empty()) {
                for (name, field) in fields {
                    let schema = known
                        .get(name)
                        .unwrap_or_else(|| panic!("{at}: {name} is not in the schema"));
                    check(schema, field, &format!("{at}.{name}"));
                }
            }
        }
        "array" => {
            for item in value.as_array().unwrap_or_else(|| panic!("{at}: array")) {
                check(&schema["items"], item, at);
            }
        }
        "string" => {
            assert!(value.is_string(), "{at}: string, got {value}");
            if let Some(allowed) = schema["enum"].as_array() {
                assert!(allowed.contains(value), "{at}: {value} is not allowed");
            }
        }
        "boolean" => assert!(value.is_boolean(), "{at}: boolean, got {value}"),
        "integer" => assert!(
            value.is_i64() || value.is_u64(),
            "{at}: integer, got {value}"
        ),
        other => panic!("{at}: the checker does not know '{other}'"),
    }
}

fn testable() -> impl Iterator<Item = &'static Capability> {
    CAPABILITIES.iter().filter(|c| c.tool != "vault_unlock")
}

#[tokio::test]
async fn every_tool_is_refused_without_the_permission_it_declares() {
    let mut bench = Bench::new().await;
    for tool in testable() {
        for operation in tool.operations() {
            // `health=true` and `expired=true` are the calls that need `also`.
            let mut args = bench.example(tool.tool);
            if tool.tool == "cf_accounts" && tool.operation != Some(operation) {
                // Reported per account, so one refusal does not hide others.
                args["health"] = json!(true);
                bench.allow(vec![Operation::List, Operation::ReadKeys]);
                let result = bench.call(tool.tool, &args).await;
                let accounts = result["structuredContent"]["accounts"].clone();
                assert_eq!(accounts[0]["ok"], false, "{result}");
                continue;
            }
            if tool.tool == "deploy_target_exec" && operation == Operation::Deploy {
                // Only a publishing script needs it; the engine tests cover
                // that with a Pages target.
                continue;
            }
            let others = Operation::ALL.into_iter().filter(|op| *op != operation);
            bench.allow(others.collect());
            let result = bench.call(tool.tool, &args).await;
            assert_eq!(
                result["code"],
                "policy_denied",
                "{} works without {}: {result}",
                tool.tool,
                operation.as_str()
            );
            let text = result["content"][0]["text"].as_str().unwrap();
            assert!(text.contains("policy_denied"), "{text}");
        }
    }
}

#[tokio::test]
async fn every_tool_keeps_its_contract_with_only_the_declared_permission() {
    for tool in testable() {
        let mut bench = Bench::new().await;
        let args = bench.example(tool.tool);
        check(&(tool.input)(), &args, tool.tool);
        // Extra reach that is not part of the call itself: a vault must be
        // listed to be named in a list, and a target must be known.
        let mut operations = tool.operations();
        if tool.tool == "cf_accounts" {
            operations.push(Operation::ReadKeys);
        }
        if operations.is_empty() {
            operations.push(Operation::List);
        }
        bench.allow(operations);
        let (audit, files) = (bench.audit().len(), bench.store_files());
        bench.ws.cloud.account().requests.clear();

        let result = bench.call(tool.tool, &args).await;
        assert!(result.get("isError").is_none(), "{}: {result}", tool.tool);
        check(
            &tool.output_schema(),
            &result["structuredContent"],
            tool.tool,
        );

        let written = bench.audit()[audit..].to_string();
        for action in tool.audit {
            assert!(
                written.contains(&format!("\"action\":\"{action}\"")),
                "{} did not audit {action}: {written}",
                tool.tool
            );
        }
        let changing: Vec<String> = bench
            .ws
            .cloud
            .account()
            .requests
            .iter()
            .filter(|r| r.method != "GET" && !r.path.ends_with("/query"))
            .map(|r| format!("{} {}", r.method, r.path))
            .collect();
        if tool.effect != Effect::Provider {
            assert!(changing.is_empty(), "{} sent {changing:?}", tool.tool);
        }
        if !tool.contacts_provider {
            assert!(
                bench.ws.cloud.account().requests.is_empty(),
                "{} contacted a provider",
                tool.tool
            );
        }
        if tool.effect == Effect::None {
            assert!(
                files == bench.store_files(),
                "{} is declared read-only but changed the store",
                tool.tool
            );
        }
    }
}

/// Every approvable tool: refused by default with a way forward, allowed once
/// after the owner's approval of exactly that call, then refused again.
#[tokio::test]
async fn approvals_cover_exactly_the_approved_call() {
    let owner = CallerContext::owner();
    for tool in testable().filter(|c| c.approvable) {
        let mut bench = Bench::new().await;
        let args = bench.example(tool.tool);
        let refused = bench.call(tool.tool, &args).await;
        assert_eq!(refused["code"], "policy_denied", "{}: {refused}", tool.tool);
        assert_eq!(refused["denial"]["approvalCanHelp"], true, "{refused}");

        // Asking policy_info gives the same way forward.
        let mut question = json!({ "tool": tool.tool });
        match args.get("targetId") {
            Some(id) => question["targetId"] = id.clone(),
            None => question["vaultName"] = json!(PRODUCTION),
        }
        let explained = bench.call("policy_info", &question).await;
        let next = &explained["structuredContent"]["nextStep"];
        assert!(
            next.as_str().unwrap().contains("approval_request"),
            "{explained}"
        );

        let mut call = args.clone();
        let had_value = call.as_object_mut().unwrap().remove("value").is_some();
        let request = json!({ "tool": tool.tool, "arguments": call, "reason": "release 2.4" });
        if had_value {
            // A credential value is refused, not stored with the request.
            let with_value = json!({ "tool": tool.tool, "arguments": args });
            let result = bench.call("approval_request", &with_value).await;
            assert_eq!(result["code"], "invalid_request", "{result}");
        }
        let asked = bench.call("approval_request", &request).await;
        let asked = &asked["structuredContent"];
        assert_eq!(asked["status"], "pending", "{}: {asked}", tool.tool);
        assert!(!asked["request"]["sideEffects"]
            .as_array()
            .unwrap()
            .is_empty());
        // Asking is not getting.
        let still = bench.call(tool.tool, &args).await;
        assert_eq!(still["code"], "policy_denied", "{still}");

        let id = asked["request"]["id"].as_str().unwrap();
        let engine = &mut bench.ws.engine;
        let shown = engine.approval(owner, id).unwrap();
        engine
            .approve_request(
                owner,
                &shown,
                vaultly_core::approval::ApprovalMode::Once,
                30,
            )
            .unwrap();
        let listed = bench.call("approval_list", &json!({})).await;
        assert_eq!(
            listed["structuredContent"]["requests"][0]["status"], "approved",
            "{listed}"
        );
        let done = bench.call(tool.tool, &args).await;
        assert!(done.get("isError").is_none(), "{}: {done}", tool.tool);
        assert_eq!(
            done["structuredContent"]["receipt"]["approvalId"], id,
            "{done}"
        );
        let again = bench.call(tool.tool, &args).await;
        assert_eq!(again["code"], "policy_denied", "{}: {again}", tool.tool);
    }
}

#[tokio::test]
async fn failures_say_what_happened_and_whether_a_retry_is_safe() {
    let mut bench = Bench::new().await;
    bench.allow(Operation::ALL.to_vec());
    let args = json!({ "targetId": "acme-web" });

    // An argument the tool does not have must not be ignored.
    let result = bench
        .call(
            "deploy_target",
            &json!({ "targetId": "acme-web", "dryRun": true }),
        )
        .await;
    assert_eq!(result["code"], "invalid_request", "{result}");
    assert!(result.to_string().contains("dryRun"), "{result}");
    assert_eq!(bench.ws.cloud.account().deployment_count(), 0);

    bench.ws.cloud.account().deployment_stages = vec![("deploy", "active")];
    let result = bench.call("deploy_target", &args).await;
    let receipt = &result["structuredContent"]["receipt"];
    assert_eq!(receipt["state"], "submitted", "{result}");
    assert_eq!(receipt["retry"], "check_first", "{result}");
    assert!(
        result["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains("check its current state"),
        "{result}"
    );

    bench.ws.cloud.account().deployment_stages = vec![("deploy", "failure")];
    let result = bench.call("deploy_target", &args).await;
    assert_eq!(result["isError"], true, "{result}");
    assert_eq!(result["receipt"]["state"], "failed", "{result}");
    assert!(result.get("structuredContent").is_none(), "{result}");

    let log = bench
        .call("receipt_list", &json!({ "state": "failed" }))
        .await;
    let entries = log["structuredContent"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{log}");
    assert_eq!(
        entries[0]["operationId"], result["receipt"]["operationId"],
        "{log}"
    );
}

/// Names of vaults and targets outside an agent's reach stay hidden, also in
/// refusals and in the policy resource.
/// A random value never replaces a credential that only its provider can
/// issue, and the answer never reads as if it had been renewed there.
#[tokio::test]
async fn rotation_leaves_provider_credentials_to_their_provider() {
    let mut bench = Bench::new().await;
    let expired = json!({
        "vaultName": PRODUCTION, "key": "VERCEL_TOKEN",
        "value": "fake-vercel-replacement", "expiresAt": "2026-01-01T00:00:00Z",
    });
    bench.call("vault_add", &expired).await;
    let one = json!({ "vaultName": PRODUCTION, "key": "VERCEL_TOKEN" });
    let refused = bench.call("vault_rotate", &one).await;
    assert_eq!(refused["code"], "invalid_request", "{refused}");
    let all = json!({ "vaultName": PRODUCTION, "expired": true, "ttlSeconds": 86400 });
    let result = &bench.call("vault_rotate", &all).await["structuredContent"];
    assert_eq!(result["replaced"], json!(["SENTRY_AUTH_TOKEN"]), "{result}");
    assert_eq!(result["renewAtProvider"], json!(["VERCEL_TOKEN"]));
    assert_eq!(result["changedAtProvider"], false);
}

#[tokio::test]
async fn an_agent_cannot_learn_about_vaults_outside_its_reach() {
    let mut bench = Bench::new().await;
    bench.ws.engine.set_agent_policies([
        AgentPolicy {
            name: MCP_AGENT.into(),
            allowed_vaults: vaultly_core::AllowedVaults::List(vec!["acme-staging".into()]),
            ..Default::default()
        },
        AgentPolicy {
            name: "other".into(),
            allowed_vaults: vaultly_core::AllowedVaults::List(vec![PRODUCTION.into()]),
            ..Default::default()
        },
    ]);
    for (tool, args) in [
        ("vault_list", json!({})),
        ("vault_status", json!({})),
        ("policy_info", json!({})),
        ("deploy_targets", json!({})),
        ("receipt_list", json!({})),
        ("cf_accounts", json!({})),
        ("vault_audit", json!({ "lines": 1000 })),
    ] {
        let result = bench.call(tool, &args).await.to_string();
        assert!(!result.contains(PRODUCTION), "{tool}: {result}");
    }
    // The same answer whether a hidden target exists or not.
    let known = bench
        .call("deploy_target", &json!({ "targetId": "acme-web" }))
        .await;
    let unknown = bench
        .call("deploy_target", &json!({ "targetId": "acme-xyz" }))
        .await;
    assert_eq!(
        known.to_string().replace("acme-web", "T"),
        unknown.to_string().replace("acme-xyz", "T")
    );
    let resource = crate::read_resource(&mut bench.ws.engine, "vaultly://policy", &agent_ctx());
    let text = json!(resource.ok().unwrap()).to_string();
    assert!(
        !text.contains(PRODUCTION) && !text.contains("other"),
        "{text}"
    );
}

/// Whoever saves the answer to `tools/list` can compare it with the program.
#[tokio::test]
async fn the_tool_list_states_its_own_fingerprint() {
    use vaultly_core::fingerprint::ToolList;
    let mut bench = Bench::new().await;
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }).to_string();
    let mut whole = crate::Session::new(MCP_AGENT).unwrap();
    let mut shorter = crate::Session::new(MCP_AGENT)
        .unwrap()
        .without(&["vault_import"]);
    let here = ToolList::current();
    for (session, missing) in [
        (&mut whole, Vec::new()),
        (&mut shorter, vec!["vault_import".to_string()]),
    ] {
        let answer = session.answer(&mut bench.ws.engine, list.as_bytes()).await;
        let answer = answer.unwrap();
        let saved = ToolList::parse(&answer.to_string()).unwrap();
        let stated = &answer["result"]["_meta"]["dev.usevaultly/toolsFingerprint"];
        assert_eq!(stated, &json!(saved.fingerprint()));
        let found = here.difference(&saved);
        assert_eq!(found.added, missing);
        assert!(found.removed.is_empty() && found.changed.is_empty());
    }
}

/// What the tool list costs a client's context. Guards against growth.
#[test]
fn the_tool_list_stays_small() {
    let tools = crate::tool_definitions(&crate::Session::new(MCP_AGENT).unwrap());
    let size = |field: &str| -> usize { tools.iter().map(|t| t[field].to_string().len()).sum() };
    // What a client puts in front of the model: name, description and input.
    let model = size("name") + size("description") + size("inputSchema");
    assert!(model < 24_000, "{model} bytes");
    for tool in &tools {
        // Claude Code cuts longer descriptions.
        let length = tool["description"].as_str().unwrap().len();
        assert!(length < 1_000, "{}: {length}", tool["name"]);
    }
    assert!(crate::INSTRUCTIONS.len() < 2_000);
}
