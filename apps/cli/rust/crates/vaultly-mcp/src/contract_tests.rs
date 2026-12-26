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
use vaultly_core::policy::{AgentPolicy, Operation, ScopedGrant, SyncRule, MCP_AGENT};
use vaultly_core::sandbox::{example_arguments, secret_values, Workspace, PRODUCTION};
use vaultly_core::{AllowedOperations, CallerContext};

use crate::redact::{request_echoes, Redactor};
use crate::tools::{call_tool, Repository};

fn agent_ctx() -> CallerContext {
    CallerContext::agent(MCP_AGENT)
}

struct Bench {
    ws: Workspace,
    /// An open approval request of the MCP agent.
    request: String,
    dir: tempfile::TempDir,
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
            dir,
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
    /// for the example copies and the role of the example rotation.
    fn allow(&mut self, operations: Vec<Operation>) {
        let rule = |destination: &str, environment: Option<&str>| SyncRule {
            vault: PRODUCTION.into(),
            key: "STRIPE_SECRET_KEY".into(),
            destination: destination.into(),
            name: None,
            environment: environment.map(Into::into),
            team: None,
        };
        let role = example_arguments("secret_rotate_provider")["role"].clone();
        let grant = ScopedGrant {
            operation: Operation::ProviderRotate,
            vault: PRODUCTION.into(),
            targets: vec![role.as_str().unwrap().into()],
            expires_at: None,
        };
        let scoped_grants = operations
            .contains(&grant.operation)
            .then_some(grant)
            .into_iter()
            .collect();
        self.ws.engine.set_agent_policies([AgentPolicy {
            name: MCP_AGENT.into(),
            allowed_operations: AllowedOperations::List(operations),
            scoped_grants,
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
        let mut result = call_tool(
            &mut self.ws.engine,
            &agent_ctx(),
            tool,
            args,
            &Repository::Here,
        )
        .await;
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

#[tokio::test]
async fn receipt_search_validates_filters_and_paginates_denials() {
    use vaultly_core::VaultEngine;

    async fn search(engine: &mut VaultEngine, args: &Value) -> Value {
        call_tool(
            engine,
            &agent_ctx(),
            "receipt_list",
            args,
            &Repository::Here,
        )
        .await
    }

    let dir = tempfile::tempdir().unwrap();
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    let password = "test-master-password";
    engine.store().init_vault(password).unwrap();
    engine.unlock(password).unwrap();
    // Repeated refusals for one agent, operation and vault are coalesced.
    for vault in [PRODUCTION, "staging"] {
        engine
            .add_secret(vault, "TOKEN", "example", CallerContext::owner())
            .unwrap();
        let denial = engine.export_encrypted(vault, &agent_ctx()).unwrap_err();
        assert_eq!(denial.code(), "policy_denied");
    }
    let mut query = json!({
        "agent": MCP_AGENT, "operation": "export_encrypted", "state": "denied", "retry": "no_advice",
        "from": "2000-01-01T00:00:00Z", "before": "2100-01-01T00:00:00Z", "limit": 1
    });
    let page = search(&mut engine, &query).await;
    let data = &page["structuredContent"];
    check(
        &find("receipt_list").unwrap().output_schema(),
        data,
        "receipt_list",
    );
    assert_eq!(data["totalMatches"], 2, "{page}");
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert_eq!(data["nextOffset"], 1);
    assert!(page["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("offset=1"));
    query["offset"] = data["nextOffset"].clone();
    let last = search(&mut engine, &query).await;
    let data = &last["structuredContent"];
    assert_eq!(data["totalMatches"], 2);
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert!(data.get("nextOffset").is_none());

    // Use synthetic owner operations to exercise pagination without triggering
    // the agent's repeated-refusal limit.
    for _ in 0..9 {
        engine
            .export_encrypted(PRODUCTION, CallerContext::owner())
            .unwrap();
    }
    let first = search(&mut engine, &json!({})).await;
    let data = &first["structuredContent"];
    assert_eq!(data["totalMatches"], 11, "{first}");
    assert_eq!(data["entries"].as_array().unwrap().len(), 10);
    assert_eq!(data["nextOffset"], 10);
    assert!(data.get("byState").is_none());
    let report = search(&mut engine, &json!({"summaryOnly": true})).await;
    let summary = &report["structuredContent"];
    check(
        &find("receipt_list").unwrap().output_schema(),
        summary,
        "receipt_list",
    );
    assert_eq!(summary["entries"], json!([]));
    assert_eq!(summary["totalMatches"], 11, "{report}");
    assert_eq!(summary["byState"]["succeeded"], 9);
    assert_eq!(summary["byState"]["denied"], 2);
    assert_eq!(summary["retry"]["noAdvice"], 11);
    for key in ["nextOffset", "historyStartsAt"] {
        assert!(summary.get(key).is_none());
    }
    for name in [PRODUCTION, "staging", MCP_AGENT] {
        assert!(!report.to_string().contains(name));
    }
    let rest = search(&mut engine, &json!({"offset": 10})).await;
    let data = &rest["structuredContent"];
    assert_eq!(data["entries"].as_array().unwrap().len(), 1);
    assert!(data.get("nextOffset").is_none());

    // Permission changes between requests apply before offset and count. A
    // newer hidden receipt must neither displace a visible one nor leak its id.
    engine
        .export_encrypted("staging", CallerContext::owner())
        .unwrap();
    let hidden_id = engine.take_last_receipt().unwrap().operation_id;
    engine.set_agent_policies([AgentPolicy {
        name: MCP_AGENT.into(),
        allowed_vaults: vaultly_core::AllowedVaults::List(vec![PRODUCTION.into()]),
        ..Default::default()
    }]);
    let scoped = search(&mut engine, &json!({})).await;
    let data = &scoped["structuredContent"];
    assert_eq!(data["totalMatches"], 10, "{scoped}");
    assert_eq!(data["entries"].as_array().unwrap().len(), 10);
    assert!(data.get("nextOffset").is_none());
    assert!(!scoped.to_string().contains("staging"));
    assert!(!scoped.to_string().contains(&hidden_id));
    for args in [
        json!({"vault": "staging"}),
        json!({"operationId": hidden_id}),
    ] {
        let hidden = search(&mut engine, &args).await;
        assert_eq!(hidden["structuredContent"]["totalMatches"], 0);
        assert_eq!(hidden["structuredContent"]["entries"], json!([]));
    }
    let past = search(&mut engine, &json!({"offset": 10})).await;
    assert_eq!(past["structuredContent"]["entries"], json!([]));
    assert_eq!(past["structuredContent"]["totalMatches"], 10);
    assert!(past["structuredContent"].get("nextOffset").is_none());
    let denied = search(&mut engine, &json!({
        "summaryOnly": true, "agent": MCP_AGENT, "operation": "export_encrypted", "state": "denied",
        "retry": "no_advice"
    })).await;
    assert_eq!(denied["structuredContent"]["totalMatches"], 1);
    assert_eq!(denied["structuredContent"]["byState"]["denied"], 1);
    assert_eq!(denied["structuredContent"]["byState"]["succeeded"], 0);
    for retry in ["safe", "check_first"] {
        for summary in [true, false] {
            let none = search(
                &mut engine,
                &json!({"retry": retry, "summaryOnly": summary}),
            )
            .await;
            assert_eq!(none["structuredContent"]["totalMatches"], 0, "{none}");
            assert_eq!(none["structuredContent"]["entries"], json!([]));
        }
    }
    let empty = search(
        &mut engine,
        &json!({"summaryOnly": true, "vault": "staging"}),
    )
    .await;
    assert_eq!(empty["structuredContent"]["totalMatches"], 0);
    assert_eq!(empty["structuredContent"]["retry"]["safe"], 0);

    for input in [
        json!({"summaryOnly": true, "limit": 10}),
        json!({"summaryOnly": true, "offset": 0}),
        json!({"summaryOnly": "yes"}),
        json!({"retry": "checkFirst"}),
        json!({"retry": ""}),
        json!({"retry": false}),
        json!({"retry": null}),
        json!({"offset": -1}),
        json!({"offset": 0.25}),
        json!({"limit": 0}),
        json!({"limit": 101}),
        json!({"agent": ""}),
        json!({"operation": null}),
        json!({"before": "yesterday"}),
        json!({"from": "2026-01-01T00:00:00Z", "before": "2025-12-31T19:00:00-05:00"}),
    ] {
        let result = search(&mut engine, &input).await;
        assert_eq!(result["code"], "invalid_request", "{input}: {result}");
    }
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
    for key in ["VERCEL_TOKEN", "GITLAB_TOKEN", "NEON_API_KEY"] {
        let one = json!({ "vaultName": PRODUCTION, "key": key });
        let refused = bench.call("vault_rotate", &one).await;
        assert_eq!(refused["code"], "invalid_request", "{refused}");
    }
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
    let mut shorter = crate::Session::new(MCP_AGENT).unwrap().behind_broker();
    let mut withheld: Vec<String> = crate::NOT_OFFERED_BY_BROKER
        .iter()
        .map(|tool| tool.to_string())
        .collect();
    withheld.sort();
    let here = ToolList::current();
    for (session, missing) in [(&mut whole, Vec::new()), (&mut shorter, withheld)] {
        let answer = session.answer(&mut bench.ws.engine, list.as_bytes()).await;
        let answer = answer.unwrap();
        let saved = ToolList::parse(&answer.to_string()).unwrap();
        let stated = &answer["result"]["_meta"]["dev.usevaultly/toolsFingerprint"];
        assert_eq!(stated, &json!(saved.fingerprint()));
        let mut found = here.difference(&saved);
        found.added.sort();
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

/// An answer without the parts that differ between any two runs. A creation
/// date with a small `z` (the mark of a trap) stays visible.
fn comparable(answer: &Value, dir: &std::path::Path) -> String {
    let mut text = answer.to_string();
    let canonical = vaultly_core::platform::canonicalize(dir).unwrap();
    for dir in [&*canonical, dir] {
        // A path is escaped once in an answer, and twice where the text of an
        // answer is JSON as well. That changes the separators of Windows.
        let plain = dir.to_str().unwrap().to_string();
        let once = plain.replace('\\', "\\\\");
        let twice = once.replace('\\', "\\\\");
        for path in [twice, once, plain] {
            text = text.replace(&path, "(dir)");
        }
    }
    // Or the `n` of an escaped line break would belong to the next word.
    let text = text.replace("\\n", " ");
    let part_of_word = |c: char| c.is_ascii_alphanumeric() || "-:.".contains(c);
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(c) = rest.chars().next() {
        let end = rest.find(|c| !part_of_word(c)).unwrap_or(rest.len());
        if end == 0 {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let word = &rest[..end];
        let bare = word.trim_end_matches(['.', ':']);
        let before = out.trim_end_matches(['"', '\\', ' ']);
        let elapsed = ["durationMs", "sessionExpiresInMinutes", "(expires in"]
            .iter()
            .any(|name| before.ends_with(name));
        if bare.ends_with('Z') && chrono::DateTime::parse_from_rfc3339(bare).is_ok() {
            out.push_str("(time)");
        } else if bare.len() >= 16 && bare.chars().all(|c| c.is_ascii_hexdigit()) {
            out.push_str("(id)");
        } else if !elapsed {
            out.push_str(word);
        }
        rest = &rest[end..];
    }
    out
}

/// The same work in two stores that differ in one thing: whether
/// `PAYMENTS_KEY` is a trap. Every answer has to be the same.
#[tokio::test]
async fn no_answer_tells_a_trap_from_another_credential() {
    use vaultly_core::engine::traps::TrapFormat;
    const KEY: &str = "PAYMENTS_KEY";
    const MADE_UP: &str = "made-up-value-0001";
    let owner = CallerContext::owner();
    let mut benches = [Bench::new().await, Bench::new().await];
    let [ordinary, trap] = &mut benches;
    let engine = &mut ordinary.ws.engine;
    engine.add_secret(PRODUCTION, KEY, MADE_UP, owner).unwrap();
    let engine = &mut trap.ws.engine;
    engine
        .add_trap(PRODUCTION, KEY, TrapFormat::Random, Some(MADE_UP), owner)
        .unwrap();

    let about = |more: Value| {
        let mut args = json!({ "vaultName": PRODUCTION, "key": KEY });
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        args
    };
    let copy = |tool: &'static str| {
        let mut args = example_arguments(tool);
        args["sourceKey"] = json!(KEY);
        if tool == "github_secret_sync" {
            args["secretName"] = json!(KEY);
        }
        (tool, args)
    };
    let copies = [
        copy("github_secret_sync"),
        copy("vercel_env_sync"),
        copy("secret_copy"),
        (
            "approval_request",
            json!({ "tool": "secret_copy", "arguments": copy("secret_copy").1 }),
        ),
    ];
    let vault = json!({ "vaultName": PRODUCTION });
    let looks = [
        ("vault_keys", vault.clone()),
        ("vault_meta", vault.clone()),
        ("vault_history", about(json!({}))),
        ("vault_trash_list", vault.clone()),
        ("vault_status", json!({})),
        ("vault_audit", json!({ "lines": 10_000 })),
        ("policy_info", json!({})),
        ("project_check", json!({})),
        ("receipt_list", json!({ "limit": 100 })),
        ("approval_list", json!({})),
        ("cf_accounts", json!({})),
    ];
    let changes = [
        ("vault_rotate", about(json!({ "length": 32 }))),
        ("vault_rotate", about(json!({ "ttlSeconds": 3600 }))),
        ("vault_rollback", about(json!({ "version": 0 }))),
        ("vault_rollback", about(json!({ "version": 99 }))),
        ("vault_add", about(json!({ "value": "example" }))),
        ("vault_generate", about(json!({}))),
        (
            "vault_import",
            json!({ "vaultName": PRODUCTION, "entriesJson": json!({ KEY: "new" }).to_string() }),
        ),
        (
            "vault_export_encrypted",
            json!({ "vaultName": PRODUCTION, "file": "all.vaultly" }),
        ),
        ("vault_delete", about(json!({}))),
        ("vault_delete", about(json!({}))),
        ("vault_trash_restore", about(json!({}))),
        (
            "vault_import_encrypted",
            json!({ "vaultName": PRODUCTION, "file": "all.vaultly" }),
        ),
        ("vault_delete", about(json!({}))),
        ("vault_add", about(json!({ "value": "example" }))),
    ];

    // First with permissions that refuse all of it, then with every one.
    for everything in [false, true] {
        for bench in &mut benches {
            let operations = if everything {
                Operation::ALL.to_vec()
            } else {
                vec![Operation::List, Operation::ReadKeys]
            };
            bench.allow(operations);
            if everything {
                let mut policy = bench.ws.engine.policy_entry(&agent_ctx()).clone();
                for rule in &mut policy.sync_rules {
                    rule.key = KEY.into();
                }
                bench.ws.engine.set_agent_policies([policy]);
            }
        }
        let calls: Vec<_> = copies.iter().chain(&changes).collect();
        for (at, change) in calls.iter().enumerate() {
            let look = everything || at + 1 == calls.len();
            let looks = looks.iter().filter(|_| look);
            for (tool, args) in std::iter::once(*change).chain(looks) {
                let mut answers = Vec::new();
                for bench in &mut benches {
                    let answer = bench.call(tool, args).await;
                    if everything && at < copies.len() {
                        assert!(answer.get("isError").is_none(), "{tool}: {answer}");
                    }
                    answers.push(comparable(&answer, bench.dir.path()));
                }
                assert_eq!(answers[0], answers[1], "{tool} after {}", change.0);
            }
        }
    }

    // The owner sees the difference.
    let [ordinary, trap] = &mut benches;
    assert!(ordinary.ws.engine.traps(owner).unwrap().is_empty());
    let traps = trap.ws.engine.traps(owner).unwrap();
    assert!(traps[0].uses.len() > 10, "{traps:?}");
}
