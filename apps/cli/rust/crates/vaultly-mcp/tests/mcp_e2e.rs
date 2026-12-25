//! End-to-end MCP server tests — the security-critical surface.
//! Spawns the real `vaultly-mcp` binary over stdio and drives it with JSON-RPC.
//! Verifies the core guarantee: NO tool returns a raw secret value.
//! Ported from test/mcp.test.ts.
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]

use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, BufWriter};

const PASSWORD: &str = "mcp-test-password";
const SECRET_VALUE: &str = "sk-e2e-super-secret-token-1234567890";
const SECRET_KEY: &str = "E2E_SECRET_KEY";
const EXPECTED_TOOLS: [&str; 45] = [
    "approval_cancel",
    "approval_list",
    "approval_request",
    "cf_account_label",
    "cf_accounts",
    "cf_d1_list",
    "cf_dns_list",
    "cf_health",
    "cf_kv_list",
    "cf_pages_projects",
    "cf_r2_list",
    "cf_secrets",
    "cf_worker_versions",
    "cf_workers_list",
    "cf_zones",
    "deploy_target",
    "deploy_target_adopt",
    "deploy_target_exec",
    "deploy_target_preflight",
    "deploy_targets",
    "github_secret_sync",
    "policy_info",
    "project_check",
    "receipt_list",
    "vault_add",
    "vault_audit",
    "vault_delete",
    "vault_export_encrypted",
    "vault_generate",
    "vault_history",
    "vault_import",
    "vault_import_encrypted",
    "vault_keys",
    "vault_list",
    "vault_lock",
    "vault_meta",
    "vault_rollback",
    "vault_rotate",
    "vault_status",
    "vault_trash_list",
    "vault_trash_restore",
    "vault_unlock",
    "vercel_env_sync",
    "secret_copy",
    "secret_rotate_provider",
];

/// The server under test with a cleared, explicit environment: exported
/// developer variables (`VAULTLY_AGENT_POLICY`, `VAULTLY_MAX_OPS_PER_MINUTE`,
/// `VAULTLY_AUTO_LOCK_MINUTES`, `VAULTLY_TRUSTED_PATH`, keychain opt-ins …)
/// can never change what the suite tests.
fn server_command(dir: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_vaultly-mcp"));
    command
        .env_clear()
        .env("VAULTLY_DIR", dir)
        .kill_on_drop(true);
    command
}

struct McpClient {
    _child: tokio::process::Child,
    stdin: BufWriter<tokio::process::ChildStdin>,
    stdout: BufReader<tokio::process::ChildStdout>,
}

impl McpClient {
    async fn start(dir: &std::path::Path) -> Self {
        Self::start_with_args(dir, &[]).await
    }

    async fn start_with_args(dir: &std::path::Path, args: &[&str]) -> Self {
        let mut child = server_command(dir)
            .args(args)
            .env("VAULTLY_MASTER_PASSWORD", PASSWORD)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        tokio::spawn(async move {
            let mut err = BufReader::new(stderr).lines();
            while let Ok(Some(_line)) = err.next_line().await {}
        });
        let stdin = BufWriter::new(child.stdin.take().unwrap());
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut client = McpClient {
            _child: child,
            stdin,
            stdout,
        };
        client.call(1, "initialize", json!({})).await;
        client
    }

    async fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.stdin
            .write_all(serde_json::to_string(&msg).unwrap().as_bytes())
            .await
            .unwrap();
        self.stdin.write_all(b"\n").await.unwrap();
        self.stdin.flush().await.unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap()
    }

    async fn call_tool(&mut self, id: u64, name: &str, args: Value) -> Value {
        self.call(id, "tools/call", json!({ "name": name, "arguments": args }))
            .await
    }

    /// Write one raw line (no trailing newline added) and read one reply.
    async fn send_raw(&mut self, line: &[u8]) -> Value {
        self.write_raw(line).await;
        self.read_reply().await
    }

    /// Write raw bytes followed by a newline without waiting for a reply.
    async fn write_raw(&mut self, line: &[u8]) {
        self.stdin.write_all(line).await.unwrap();
        self.stdin.write_all(b"\n").await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn read_reply(&mut self) -> Value {
        let mut line = String::new();
        self.stdout.read_line(&mut line).await.unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad reply {line:?}: {e}"))
    }

    fn result_text(&self, res: &Value) -> String {
        res["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }
}

#[tokio::test]
async fn mcp_e2e_security_surface() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store.init_vault(PASSWORD).unwrap();

        let mut mcp = McpClient::start(dir.path()).await;

        // 1. Exposes exactly the documented tools
        let res = mcp.call(2, "tools/list", json!({})).await;
        let mut names: Vec<String> = res["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        names.sort();
        let mut expected: Vec<String> = EXPECTED_TOOLS.iter().map(|s| s.to_string()).collect();
        expected.sort();
        assert_eq!(names, expected);

        // 2. No tool returns a raw secret value
        for t in res["result"]["tools"].as_array().unwrap() {
            let desc = t["description"].as_str().unwrap_or("").to_lowercase();
            assert!(!desc.contains("raw value"), "tool {}: {}", t["name"], desc);
            assert!(!desc.contains("raw secret"), "tool {}: {}", t["name"], desc);
        }

        // 3. cf_secrets requires name/value for set
        let res = mcp
            .call_tool(
                3,
                "cf_secrets",
                json!({ "vaultName": "e2e", "scriptName": "w", "action": "set" }),
            )
            .await;
        let text = serde_json::to_string(&res).unwrap();
        assert!(text.contains("'name' is required"), "{}", text);

        // 4. Stores a secret (write-only) and lists only its name
        let res = mcp
            .call_tool(
                4,
                "vault_add",
                json!({ "vaultName": "e2e", "key": SECRET_KEY, "value": SECRET_VALUE }),
            )
            .await;
        let text = serde_json::to_string(&res).unwrap();
        assert!(!text.contains(SECRET_VALUE), "{}", text);
        assert!(text.contains("Stored"), "{}", text);

        let res = mcp
            .call_tool(5, "vault_keys", json!({ "vaultName": "e2e" }))
            .await;
        let text = serde_json::to_string(&res).unwrap();
        assert!(text.contains(SECRET_KEY), "{}", text);
        assert!(!text.contains(SECRET_VALUE), "{}", text);

        // 5. Arbitrary command execution is disabled for agents. Scrubbing
        // alone is not a sufficient boundary because a child process could
        // inspect the injected environment before output reaches Vaultly.
        let res = mcp
            .call_tool(
                6,
                "vault_run",
                json!({ "vaultName": "e2e", "command": format!("sh -c \"echo ${}\"", SECRET_KEY) }),
            )
            .await;
        let text = serde_json::to_string(&res).unwrap();
        assert!(!text.contains(SECRET_VALUE), "{}", text);
        assert!(text.contains("disabled for agents"), "{}", text);

        // 6. Lets agents lock and reports locked status
        let res = mcp.call_tool(7, "vault_lock", json!({})).await;
        assert!(
            mcp.result_text(&res).to_lowercase().contains("lock"),
            "{}",
            res
        );
        let res = mcp.call_tool(8, "vault_status", json!({})).await;
        assert!(mcp.result_text(&res).contains("Unlocked: no"), "{}", res);

        // 7. Rejects raw-value reads that don't exist (no vault_get tool)
        let res = mcp.call(9, "tools/list", json!({})).await;
        let names: Vec<String> = res["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert!(!names.contains(&"vault_get".to_string()));
        assert!(!names.contains(&"get".to_string()));
        assert!(!names.contains(&"env".to_string()));

        // 8. Audits agent actions with agent attribution
        let res = mcp
            .call_tool(10, "vault_audit", json!({ "lines": 20 }))
            .await;
        let text = mcp.result_text(&res);
        assert!(text.contains("\"action\":\"ADD\""), "{}", text);
        assert!(text.contains("\"agent\":\"mcp-agent\""), "{}", text);
        assert!(text.contains("\"caller\":\"agent\""), "{}", text);
    })
    .await
    .expect("MCP e2e test timed out");
}

const MARKER_VALUE: &str = "sk-mcp-write-read-marker-9f8e7d6c5b4a";

async fn new_client(dir: &std::path::Path) -> McpClient {
    new_client_with_grants(dir, &[]).await
}

/// Initialize a store and seal owner grants for `mcp-agent` (operations
/// beyond the built-in default, e.g. deploy or export_encrypted), the way
/// `vaultly policy grant` does.
async fn new_client_with_grants(
    dir: &std::path::Path,
    grants: &[(vaultly_core::Operation, Option<&str>)],
) -> McpClient {
    // Initialize a vault so the server unlocks with VAULTLY_MASTER_PASSWORD.
    let store = vaultly_core::vault::VaultStore::with_dir(dir.to_path_buf());
    store.init_vault(PASSWORD).unwrap();
    if !grants.is_empty() {
        let mut engine = vaultly_core::VaultEngine::with_dir(None, dir.to_path_buf());
        engine.load_default_policy_file().unwrap();
        engine.unlock(PASSWORD).unwrap();
        engine
            .update_owner_policy(|agents| {
                for (op, vault) in grants {
                    vaultly_core::policy::grant_operation(agents, "mcp-agent", *op, *vault)?;
                }
                Ok(())
            })
            .unwrap();
    }
    McpClient::start(dir).await
}

/// In a store made by `vaultly init` an agent can store and replace, and is
/// told what it lacks when it deletes.
#[tokio::test]
async fn a_new_store_refuses_deletion_until_the_owner_grants_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
    assert!(store.init_store(PASSWORD).unwrap());
    let mut mcp = McpClient::start(dir.path()).await;
    let key = json!({ "vaultName": "e2e", "key": SECRET_KEY });
    let mut value = key.clone();
    value["value"] = json!(MARKER_VALUE);
    for id in [2, 3] {
        let res = mcp.call_tool(id, "vault_add", value.clone()).await;
        assert!(res["result"].get("isError").is_none(), "{res}");
    }
    let res = mcp.call_tool(4, "vault_delete", key.clone()).await;
    assert_eq!(res["result"]["isError"], json!(true), "{res}");
    let denial = &res["result"]["denial"];
    assert_eq!(denial["operation"], "delete", "{res}");
    assert_eq!(denial["approvalCanHelp"], false, "{res}");
    let text = mcp.result_text(&res);
    assert!(
        text.contains("An approval cannot allow 'delete'")
            && text.contains("policy grant mcp-agent --op delete --vault e2e"),
        "{text}"
    );

    // The owner's grant reaches the running server.
    let mut engine = vaultly_core::VaultEngine::with_dir(None, dir.path().to_path_buf());
    engine.load_default_policy_file().unwrap();
    engine.unlock(PASSWORD).unwrap();
    let delete = vaultly_core::Operation::Delete;
    engine
        .update_owner_policy(|agents| {
            vaultly_core::policy::grant_operation(agents, "*", delete, None)
        })
        .unwrap();
    let res = mcp.call_tool(5, "vault_delete", key).await;
    assert_eq!(res["result"]["structuredContent"]["deleted"], true, "{res}");
}

/// `vaultly-mcp --agent <name>`: the owner-chosen identity selects that
/// policy entry, is reported by `policy_info` and attributed in the audit
/// log; an invalid name refuses to start.
#[tokio::test]
async fn mcp_owner_chosen_agent_identity_applies_its_policy_entry() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store.init_vault(PASSWORD).unwrap();
        let mut engine = vaultly_core::VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.load_default_policy_file().unwrap();
        engine.unlock(PASSWORD).unwrap();
        engine
            .add_secret(
                "shared",
                SECRET_KEY,
                SECRET_VALUE,
                vaultly_core::CallerContext::owner(),
            )
            .unwrap();
        // deploy-bot may only list and write in "bot"; mcp-agent keeps the default.
        engine
            .update_owner_policy(|agents| {
                agents.insert(
                    "deploy-bot".into(),
                    json!({
                        "allowed_vaults": ["bot"],
                        "allowed_operations": ["list", "write"],
                    }),
                );
                Ok(())
            })
            .unwrap();
        drop(engine);

        let mut bot = McpClient::start_with_args(dir.path(), &["--agent", "deploy-bot"]).await;
        let res = bot.call_tool(2, "policy_info", json!({})).await;
        let text = bot.result_text(&res);
        assert!(text.contains("Your identity: deploy-bot"), "{}", text);
        // Outside its allowed vaults: denied by the deploy-bot entry.
        let res = bot
            .call_tool(3, "vault_keys", json!({ "vaultName": "shared" }))
            .await;
        assert_eq!(res["result"]["isError"], json!(true), "{}", res);
        let res = bot
            .call_tool(
                4,
                "vault_add",
                json!({ "vaultName": "bot", "key": "BOT_KEY", "value": MARKER_VALUE }),
            )
            .await;
        assert!(res["result"].get("isError").is_none(), "{}", res);
        drop(bot);

        // The default identity is unaffected by the deploy-bot entry.
        let mut default = McpClient::start(dir.path()).await;
        let res = default
            .call_tool(5, "vault_keys", json!({ "vaultName": "shared" }))
            .await;
        assert!(
            serde_json::to_string(&res).unwrap().contains(SECRET_KEY),
            "{}",
            res
        );
        let res = default
            .call_tool(6, "vault_audit", json!({ "lines": 50 }))
            .await;
        let text = default.result_text(&res);
        assert!(text.contains("\"agent\":\"deploy-bot\""), "{}", text);
        assert!(!text.contains(MARKER_VALUE), "{}", text);

        // A name outside [A-Za-z0-9_.-] never starts a server.
        let out = server_command(dir.path())
            .args(["--agent", "bad name"])
            .env("VAULTLY_MASTER_PASSWORD", PASSWORD)
            .stdin(std::process::Stdio::null())
            .output()
            .await
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("invalid agent identity"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    })
    .await
    .expect("MCP agent identity test timed out");
}

/// The audit log must not be an oracle for stored values: an agent-chosen
/// identifier that happens to equal a stored value is logged and answered
/// exactly like one that does not (apart from timestamps and chain hashes).
#[tokio::test]
async fn mcp_audit_and_responses_do_not_reveal_correct_guesses() {
    tokio::time::timeout(Duration::from_secs(120), async {
        const STORED: &str = "hunter2pass"; // a low-entropy, guessable value
        const WRONG: &str = "wrongpass77"; // same length, not stored
        let dir = tempfile::tempdir().unwrap();
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store.init_vault(PASSWORD).unwrap();
        let mut engine = vaultly_core::VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        engine
            .add_secret("app", "PIN", STORED, vaultly_core::CallerContext::owner())
            .unwrap();
        drop(engine);
        let log_path = dir.path().join("audit.log");

        let mut mcp = McpClient::start(dir.path()).await;
        let mut observed = Vec::new();
        for (guess, id) in [(STORED, 2u64), (WRONG, 3u64)] {
            let before = std::fs::read_to_string(&log_path).unwrap().lines().count();
            let mut responses = Vec::new();
            for (n, (tool, args)) in [
                ("vault_keys", json!({ "vaultName": guess })),
                ("vault_meta", json!({ "vaultName": "app", "key": guess })),
                ("vault_history", json!({ "vaultName": "app", "key": guess })),
            ]
            .into_iter()
            .enumerate()
            {
                let mut res = mcp.call_tool(id * 10 + n as u64, tool, args).await;
                res["id"] = json!(0);
                responses.push(
                    serde_json::to_string(&res)
                        .unwrap()
                        .replace(guess, "<GUESS>"),
                );
            }
            let log = std::fs::read_to_string(&log_path).unwrap();
            let lines: Vec<String> = log
                .lines()
                .skip(before)
                .map(|line| {
                    let mut v: Value = serde_json::from_str(line).unwrap();
                    let obj = v.as_object_mut().unwrap();
                    obj.remove("ts");
                    obj.remove("prevHash");
                    serde_json::to_string(&v).unwrap().replace(guess, "<GUESS>")
                })
                .collect();
            assert!(!lines.is_empty(), "the probes must be audited");
            observed.push((responses, lines));
        }
        assert_eq!(observed[0].0, observed[1].0, "responses differ");
        assert_eq!(observed[0].1, observed[1].1, "audit lines differ");
        assert!(
            !observed[0].1.iter().any(|l| l.contains("REDACTED")),
            "{:?}",
            observed[0].1
        );
    })
    .await
    .expect("MCP guess-oracle test timed out");
}

#[tokio::test]
async fn mcp_vault_write_read_cycle_no_leak() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // vault_list is empty before anything is stored.
        let res = mcp.call_tool(2, "vault_list", json!({})).await;
        let text = mcp.result_text(&res);
        assert!(text.contains("No vaults"), "{}", text);

        // vault_add stores a secret bearing a distinctive marker value.
        let res = mcp
            .call_tool(
                3,
                "vault_add",
                json!({ "vaultName": "e2e", "key": SECRET_KEY, "value": MARKER_VALUE }),
            )
            .await;
        let add_text = serde_json::to_string(&res).unwrap();
        assert!(!add_text.contains(MARKER_VALUE), "{}", add_text);
        assert!(add_text.contains("Stored"), "{}", add_text);

        // vault_keys returns only the key NAME.
        let res = mcp
            .call_tool(4, "vault_keys", json!({ "vaultName": "e2e" }))
            .await;
        let keys_text = serde_json::to_string(&res).unwrap();
        assert!(keys_text.contains(SECRET_KEY), "{}", keys_text);
        // The marker VALUE must never appear in any response.
        assert!(!keys_text.contains(MARKER_VALUE), "{}", keys_text);

        // Clean up: vault_delete removes the secret.
        let res = mcp
            .call_tool(
                5,
                "vault_delete",
                json!({ "vaultName": "e2e", "key": SECRET_KEY }),
            )
            .await;
        let del_text = serde_json::to_string(&res).unwrap();
        assert!(del_text.contains("Deleted"), "{}", del_text);
        assert!(!del_text.contains(MARKER_VALUE), "{}", del_text);

        // Final sweep: every response captured above is free of the marker.
        for t in [add_text, keys_text, del_text] {
            assert!(!t.contains(MARKER_VALUE), "secret leaked: {}", t);
        }
    })
    .await
    .expect("mcp_vault_write_read_cycle_no_leak timed out");
}

#[tokio::test]
async fn mcp_cf_accounts_lists_without_values() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // No CF credentials yet → cf_accounts reports none.
        let res = mcp.call_tool(2, "cf_accounts", json!({})).await;
        let text = mcp.result_text(&res);
        assert!(text.contains("No Cloudflare accounts"), "{}", text);

        // Store CF credentials (token + account id) for a personal account.
        mcp.call_tool(
            3,
            "vault_add",
            json!({ "vaultName": "cf-personal", "key": "CLOUDFLARE_API_TOKEN", "value": MARKER_VALUE }),
        )
        .await;
        mcp.call_tool(
            4,
            "vault_add",
            json!({ "vaultName": "cf-personal", "key": "CLOUDFLARE_ACCOUNT_ID", "value": "acc-123" }),
        )
        .await;

        // cf_accounts now discovers the account: name + auth method + account-id,
        // but NEVER the token value.
        let res = mcp.call_tool(5, "cf_accounts", json!({})).await;
        let full = serde_json::to_string(&res).unwrap();
        let text = mcp.result_text(&res);
        assert!(text.contains("cf-personal"), "{}", text);
        assert!(text.contains("token"), "{}", text);
        assert!(text.contains("account-id"), "{}", text);
        // The credential VALUE must never appear in any response.
        assert!(!full.contains(MARKER_VALUE), "secret leaked: {}", full);
    })
    .await
    .expect("mcp_cf_accounts_lists_without_values timed out");
}

#[tokio::test]
async fn mcp_cf_account_label_and_scope() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // Default policy: read-only Cloudflare API, no deploy.
        mcp.call_tool(
            90,
            "vault_add",
            json!({ "vaultName": "cf-default", "key": "CLOUDFLARE_API_TOKEN", "value": MARKER_VALUE }),
        )
        .await;
        let res = mcp.call_tool(91, "cf_accounts", json!({})).await;
        let text = mcp.result_text(&res);
        assert!(!text.contains("cf-api+deploy"), "{}", text);
        drop(mcp);

        // The owner grants deploy on one vault.
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client_with_grants(
            dir.path(),
            &[(vaultly_core::Operation::Deploy, Some("cf-personal"))],
        )
        .await;

        // Store CF credentials for a personal account.
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "cf-personal", "key": "CLOUDFLARE_API_TOKEN", "value": MARKER_VALUE }),
        )
        .await;
        mcp.call_tool(
            3,
            "vault_add",
            json!({ "vaultName": "cf-personal", "key": "CLOUDFLARE_ACCOUNT_ID", "value": "acc-123" }),
        )
        .await;

        // Scope is surfaced: cf-api plus the owner-granted deploy.
        let res = mcp.call_tool(4, "cf_accounts", json!({})).await;
        let text = mcp.result_text(&res);
        assert!(text.contains("cf-api+deploy"), "{}", text);
        assert!(text.contains("account-id"), "{}", text);

        // Set a label, then read it back.
        let res = mcp
            .call_tool(
                5,
                "cf_account_label",
                json!({ "vaultName": "cf-personal", "label": "Personal" }),
            )
            .await;
        let text = mcp.result_text(&res);
        assert!(text.contains("Personal"), "{}", text);

        let res = mcp
            .call_tool(6, "cf_account_label", json!({ "vaultName": "cf-personal" }))
            .await;
        let text = mcp.result_text(&res);
        assert!(text.contains("Personal"), "{}", text);

        // The label now appears in cf_accounts, and no secret value leaks.
        let res = mcp.call_tool(7, "cf_accounts", json!({})).await;
        let full = serde_json::to_string(&res).unwrap();
        let text = mcp.result_text(&res);
        assert!(text.contains("[Personal]"), "{}", text);
        assert!(!full.contains(MARKER_VALUE), "secret leaked: {}", full);

        // Empty label clears it.
        let res = mcp
            .call_tool(
                8,
                "cf_account_label",
                json!({ "vaultName": "cf-personal", "label": "" }),
            )
            .await;
        let text = mcp.result_text(&res);
        assert!(text.contains("Cleared"), "{}", text);
        let res = mcp.call_tool(9, "cf_accounts", json!({})).await;
        let text = mcp.result_text(&res);
        assert!(!text.contains("Personal"), "{}", text);
    })
    .await
    .expect("mcp_cf_account_label_and_scope timed out");
}

#[tokio::test]
async fn mcp_policy_limits_info() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // policy_info reports the security-policy limits without erroring.
        let res = mcp.call_tool(2, "policy_info", json!({})).await;
        assert!(
            res.get("result").and_then(|r| r.get("isError")).is_none(),
            "policy_info unexpectedly errored: {}",
            res
        );
        let text = mcp.result_text(&res);
        // Policy summary exposes the session boundary and safe operation model.
        assert!(text.contains("Session TTL"), "{}", text);
        assert!(text.contains("Your identity: mcp-agent"), "{}", text);
        assert!(text.contains("vaultly policy grant"), "{}", text);
        // deploy is not a default grant.
        assert!(!text.contains("\"deploy\""), "{}", text);
        assert!(
            text.contains("arbitrary credential-injected commands"),
            "{}",
            text
        );
        // No secret value can appear in a policy summary.
        assert!(!text.contains(SECRET_VALUE), "{}", text);
        assert!(!text.contains(MARKER_VALUE), "{}", text);
    })
    .await
    .expect("mcp_policy_limits_info timed out");
}

#[tokio::test]
async fn mcp_audit_records_and_chain() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // Perform a handful of actions so the audit log has recorded entries.
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "e2e", "key": SECRET_KEY, "value": MARKER_VALUE }),
        )
        .await;
        mcp.call_tool(
            3,
            "vault_generate",
            json!({ "vaultName": "e2e", "key": "E2E_ROTATED", "length": 40 }),
        )
        .await;
        mcp.call_tool(
            4,
            "vault_delete",
            json!({ "vaultName": "e2e", "key": "E2E_ROTATED" }),
        )
        .await;

        let res = mcp
            .call_tool(5, "vault_audit", json!({ "lines": 50 }))
            .await;
        let text = mcp.result_text(&res);
        // The audit log records the action names we just performed.
        assert!(text.contains("\"action\":\"ADD\""), "{}", text);
        // The tamper-evidence hash chain is verified intact.
        assert!(text.contains("audit chain intact"), "{}", text);
        // Audit (and every response) never exposes the secret value.
        assert!(!text.contains(MARKER_VALUE), "{}", text);
        assert!(!text.contains(SECRET_VALUE), "{}", text);

        // `lines: 1` returns the newest matching entry (the delete), not
        // the oldest one in the window.
        let res = mcp
            .call_tool(6, "vault_audit", json!({ "lines": 1, "vault": "e2e" }))
            .await;
        let text = mcp.result_text(&res);
        let entries: Vec<&str> = text.lines().filter(|l| l.starts_with('{')).collect();
        assert_eq!(entries.len(), 1, "{}", text);
        assert!(entries[0].contains("E2E_ROTATED"), "{}", text);
        assert!(entries[0].contains("DELETE"), "{}", text);
    })
    .await
    .expect("mcp_audit_records_and_chain timed out");
}

#[tokio::test]
async fn mcp_generate_rotates_and_shape() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // vault_generate is local (no Cloudflare account needed): it creates a
        // random secret client-side and stores it encrypted.
        let res = mcp
            .call_tool(
                2,
                "vault_generate",
                json!({ "vaultName": "e2e", "key": SECRET_KEY, "length": 40 }),
            )
            .await;
        let gen_text = serde_json::to_string(&res).unwrap();
        assert!(gen_text.contains("Generated"), "{}", gen_text);
        assert!(gen_text.contains("value not shown"), "{}", gen_text);

        // vault_rotate replaces the existing value; still no value leaked.
        let res = mcp
            .call_tool(
                3,
                "vault_rotate",
                json!({ "vaultName": "e2e", "key": SECRET_KEY, "length": 48 }),
            )
            .await;
        let rot_text = serde_json::to_string(&res).unwrap();
        assert!(rot_text.contains("Rotated"), "{}", rot_text);
        assert!(rot_text.contains("New value not shown"), "{}", rot_text);

        for t in [gen_text, rot_text] {
            assert!(!t.contains(MARKER_VALUE), "{}", t);
            assert!(!t.contains(SECRET_VALUE), "{}", t);
        }

        // Rotation never upserts: a misspelled key is an error, not a new
        // credential, and key + expired=true is rejected.
        let res = mcp
            .call_tool(
                4,
                "vault_rotate",
                json!({ "vaultName": "e2e", "key": "E2E_TYPO_KEY" }),
            )
            .await;
        let missing = serde_json::to_string(&res).unwrap();
        assert!(missing.contains("isError"), "{}", missing);
        assert!(missing.contains("not found"), "{}", missing);
        let res = mcp
            .call_tool(5, "vault_keys", json!({ "vaultName": "e2e" }))
            .await;
        assert!(!serde_json::to_string(&res)
            .unwrap()
            .contains("E2E_TYPO_KEY"));
        let res = mcp
            .call_tool(
                6,
                "vault_rotate",
                json!({ "vaultName": "e2e", "key": SECRET_KEY, "expired": true }),
            )
            .await;
        assert!(serde_json::to_string(&res).unwrap().contains("isError"));
    })
    .await
    .expect("mcp_generate_rotates_and_shape timed out");
}

#[tokio::test]
async fn mcp_encrypted_export_import_roundtrip() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client_with_grants(
            dir.path(),
            &[(vaultly_core::Operation::ExportEncrypted, Some("xport"))],
        )
        .await;

        // 1. Add secrets
        mcp.call_tool(
            1,
            "vault_add",
            json!({ "vaultName": "xport", "key": "API_KEY", "value": SECRET_VALUE }),
        )
        .await;
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "xport", "key": "TOKEN", "value": "another-secret-12345" }),
        )
        .await;

        // 2. Encrypted export — must NOT contain plaintext
        let export_file = dir.path().join("exports/blob.vaultly");
        let res = mcp
            .call_tool(
                3,
                "vault_export_encrypted",
                json!({ "vaultName": "xport", "file": "blob.vaultly" }),
            )
            .await;
        assert!(
            mcp.result_text(&res).contains("Encrypted export"),
            "export failed: {}",
            res
        );

        let raw = std::fs::read_to_string(&export_file).unwrap();
        assert!(
            !raw.contains(SECRET_VALUE),
            "encrypted export leaked plaintext: {}",
            raw
        );

        // 3. Agents cannot re-home a blob into another vault.
        let res = mcp
            .call_tool(
                4,
                "vault_import_encrypted",
                json!({ "file": "blob.vaultly", "vaultName": "imported" }),
            )
            .await;
        assert!(
            !mcp.result_text(&res).contains("Imported"),
            "cross-vault import was allowed: {}",
            res
        );

        // Export of a vault without the grant is denied with a grant hint.
        mcp.call_tool(
            40,
            "vault_add",
            json!({ "vaultName": "other", "key": "K", "value": "other-secret-value-1" }),
        )
        .await;
        let res = mcp
            .call_tool(
                41,
                "vault_export_encrypted",
                json!({ "vaultName": "other", "file": "other.vaultly" }),
            )
            .await;
        let text = mcp.result_text(&res);
        assert!(text.contains("policy grant"), "{}", text);
        assert!(text.contains("export_encrypted"), "{}", text);

        // Re-import into the source vault after a delete.
        mcp.call_tool(
            42,
            "vault_delete",
            json!({ "vaultName": "xport", "key": "TOKEN" }),
        )
        .await;
        let res = mcp
            .call_tool(
                43,
                "vault_import_encrypted",
                json!({ "file": "blob.vaultly", "vaultName": "xport" }),
            )
            .await;
        assert!(
            mcp.result_text(&res).contains("Imported"),
            "import failed: {}",
            res
        );

        // 4. Verify the imported keys are listed (names only, no values)
        let res = mcp
            .call_tool(5, "vault_keys", json!({ "vaultName": "xport" }))
            .await;
        let text = mcp.result_text(&res);
        assert!(
            text.contains("API_KEY"),
            "API_KEY missing after import: {}",
            text
        );
        assert!(
            text.contains("TOKEN"),
            "TOKEN missing after import: {}",
            text
        );
        assert!(
            !text.contains(SECRET_VALUE),
            "value leaked via vault_keys: {}",
            text
        );
    })
    .await
    .expect("mcp_encrypted_export_import_roundtrip timed out");
}

#[tokio::test]
async fn mcp_unknown_tool_returns_error() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // A bogus tool name is a JSON-RPC invalid-params error, not a crash,
        // and the error never echoes the requested name.
        let res = mcp
            .call_tool(2, "vault_get_raw_value", json!({ "vaultName": "e2e" }))
            .await;
        assert_eq!(res["error"]["code"], -32602, "{}", res);
        assert_eq!(res["id"], 2, "{}", res);
        assert!(!res.to_string().contains("vault_get_raw_value"), "{}", res);

        // The server survives the error and keeps serving subsequent calls.
        let ping = mcp.call(3, "ping", json!({})).await;
        assert!(ping.get("result").is_some(), "{}", ping);
        let res = mcp.call_tool(4, "vault_status", json!({})).await;
        assert!(mcp.result_text(&res).contains("Unlocked"), "{}", res);
    })
    .await
    .expect("mcp_unknown_tool_returns_error timed out");
}

#[tokio::test]
async fn mcp_target_exec_and_preflight_reject_unknown_targets() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // Unknown target IDs fail cleanly without touching the network.
        let res = mcp
            .call_tool(
                2,
                "deploy_target_exec",
                json!({ "targetId": "no-such-target", "script": "watchdog" }),
            )
            .await;
        assert!(mcp.result_text(&res).contains("was not found"), "{}", res);

        let res = mcp
            .call_tool(
                3,
                "deploy_target_preflight",
                json!({ "targetId": "no-such-target" }),
            )
            .await;
        assert!(mcp.result_text(&res).contains("was not found"), "{}", res);

        // Missing required args are reported, not panics.
        let res = mcp
            .call_tool(4, "deploy_target_exec", json!({ "targetId": "x" }))
            .await;
        assert!(
            mcp.result_text(&res)
                .contains("Missing required argument 'script'"),
            "{}",
            res
        );
    })
    .await
    .expect("mcp_target_exec_and_preflight_reject_unknown_targets timed out");
}

#[tokio::test]
async fn mcp_missing_unlock_fails_without_prompting_or_leaking() {
    let dir = tempfile::tempdir().unwrap();
    vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
        .init_vault(PASSWORD)
        .unwrap();
    let mut command = server_command(dir.path());
    command
        .env("VAULTLY_AGENT_MODE", "1")
        .stdin(std::process::Stdio::null());
    let output = tokio::time::timeout(Duration::from_secs(5), command.output())
        .await
        .expect("agent MCP startup must not wait for a password prompt")
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Non-interactive unlock unavailable"));
    assert!(stderr.contains("custom vault store has OS auto-unlock disabled"));
    assert!(!stderr.contains(PASSWORD));
    assert!(!stderr.contains(SECRET_VALUE));
    assert!(output.stdout.is_empty());
}

#[tokio::test]
async fn mcp_resources_expose_policy_and_status_without_values() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store.init_vault(PASSWORD).unwrap();
        let mut mcp = McpClient::start(dir.path()).await;

        let res = mcp.call(2, "resources/list", json!({})).await;
        let resources = res["result"]["resources"].as_array().unwrap();
        let uris: Vec<&str> = resources.iter().filter_map(|r| r["uri"].as_str()).collect();
        assert_eq!(uris, vec!["vaultly://policy", "vaultly://status"]);

        let res = mcp
            .call(3, "resources/read", json!({ "uri": "vaultly://status" }))
            .await;
        let text = res["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("\"unlocked\""), "{text}");
        assert!(text.contains("\"killswitch\""), "{text}");
        assert!(!text.contains(SECRET_VALUE));

        let res = mcp
            .call(4, "resources/read", json!({ "uri": "vaultly://policy" }))
            .await;
        let text = res["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("allowed_operations"), "{text}");
        assert!(!text.contains(SECRET_VALUE));

        // Unknown resources are a protocol error, not an empty success.
        let res = mcp
            .call(5, "resources/read", json!({ "uri": "vaultly://secrets" }))
            .await;
        assert_eq!(res["error"]["code"], -32002, "{res}");
        assert_eq!(res["error"]["data"]["uri"], "vaultly://secrets", "{res}");
    })
    .await
    .expect("mcp_resources test timed out");
}

// ─── Protocol, redaction-boundary and lifecycle regressions ────────────

/// A guess-resistant credential (random 32+ chars) and a guessable one.
const STRONG: &str = "ghp_9fK2mQ7xLp4Zr8Tn1Vb6Wc3Yd5Hs0JeA";
const STRONG_WRONG: &str = "ghp_9fK2mQ7xLp4Zr8Tn1Vb6Wc3Yd5Hs0JeB";
const WEAK: &str = "hunter2pin";
const WEAK_WRONG: &str = "hunter3pin";

fn assert_no_marker(res: &Value) {
    let text = res.to_string();
    assert!(!text.contains("[REDACTED]"), "unexpected redaction: {text}");
}

#[tokio::test]
async fn mcp_protocol_edge_cases_over_stdio() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;

        // A non-UTF-8 line is a parse error, not a silent exit (7.17).
        let res = mcp.send_raw(b"\xff\xfe{}").await;
        assert_eq!(res["error"]["code"], -32700, "{res}");
        let ping = mcp.call(2, "ping", json!({})).await;
        assert_eq!(ping["id"], 2, "{ping}");

        // An oversized line is rejected and the server keeps serving (7.4).
        let mut huge = br#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{"pad":""#.to_vec();
        huge.extend(std::iter::repeat_n(b'a', 16 * 1024 * 1024 + 1));
        huge.extend_from_slice(br#""}}"#);
        let res = mcp.send_raw(&huge).await;
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert!(res["id"].is_null());
        let ping = mcp.call(4, "ping", json!({})).await;
        assert_eq!(ping["id"], 4, "{ping}");

        // Batches get a single -32600 (7.1).
        let res = mcp
            .send_raw(br#"[{"jsonrpc":"2.0","id":5,"method":"ping"},{"jsonrpc":"2.0","id":6,"method":"ping"}]"#)
            .await;
        assert_eq!(res["error"]["code"], -32600, "{res}");

        // Responses and notifications get no reply: the next line read is
        // the answer to the following ping.
        mcp.write_raw(br#"{"jsonrpc":"2.0","id":99,"result":{}}"#).await;
        mcp.write_raw(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        let ping = mcp.call(7, "ping", json!({})).await;
        assert_eq!(ping["id"], 7, "{ping}");

        // A request without a method keeps its id.
        let res = mcp.send_raw(br#"{"jsonrpc":"2.0","id":52}"#).await;
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert_eq!(res["id"], 52, "{res}");

        // Unknown method: -32601 without echoing the name.
        let res = mcp.call(8, "vault/steal-everything", json!({})).await;
        assert_eq!(res["error"]["code"], -32601, "{res}");
        assert!(!res.to_string().contains("steal-everything"), "{res}");

        // Unsupported protocol versions are not echoed back (7.2): the server
        // offers its newest one that opens with a handshake.
        let res = mcp
            .call(9, "initialize", json!({ "protocolVersion": "1999-01-01" }))
            .await;
        assert_eq!(res["result"]["protocolVersion"], "2025-11-25", "{res}");
    })
    .await
    .expect("protocol edge cases timed out");
}

/// Correct and incorrect guesses must produce identical responses on every
/// channel that echoes agent input (7.12).
#[tokio::test]
async fn mcp_redaction_is_not_a_guess_oracle() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        for (key, value) in [("STRONG", STRONG), ("WEAK", WEAK)] {
            let res = mcp
                .call_tool(2, "vault_add", json!({ "vaultName": "creds", "key": key, "value": value }))
                .await;
            assert!(mcp.result_text(&res).contains("Stored"), "{res}");
        }

        type Probe = fn(&str) -> (&'static str, Value);
        let probes: Vec<Probe> = vec![
            |g| ("method", json!({ "method": g })),
            |g| ("resources/read", json!({ "uri": g })),
            |g| ("tools/call", json!({ "name": "deploy_target", "arguments": { "targetId": g } })),
            |g| ("tools/call", json!({ "name": "deploy_target_preflight", "arguments": { "targetId": g } })),
            |g| ("tools/call", json!({ "name": "vault_keys", "arguments": { "vaultName": g } })),
            |g| ("tools/call", json!({ "name": "vault_history", "arguments": { "vaultName": "creds", "key": g } })),
            |g| ("tools/call", json!({ "name": "vault_delete", "arguments": { "vaultName": "nope", "key": g } })),
            |g| ("tools/call", json!({ "name": "cf_secrets", "arguments": { "vaultName": "creds", "scriptName": "w", "action": g } })),
            |g| ("tools/call", json!({ "name": "cf_worker_versions", "arguments": { "vaultName": "creds", "scriptName": g } })),
            |g| ("tools/call", json!({ "name": "vault_import", "arguments": { "vaultName": "creds", "entriesJson": g } })),
            |g| ("tools/call", json!({ "name": "vault_import", "arguments": { "vaultName": "creds", "entriesJson": format!("{{\"K\":{g}}}") } })),
            |g| ("tools/call", json!({ "name": "vault_audit", "arguments": { "vault": g } })),
            |g| ("tools/call", json!({ "name": "github_secret_sync", "arguments": { "sourceVault": "creds", "sourceKey": "STRONG", "repo": g, "secretName": "X" } })),
        ];
        let mut id = 100;
        for (right, wrong) in [(STRONG, STRONG_WRONG), (WEAK, WEAK_WRONG)] {
            for probe in &probes {
                let mut normalized = Vec::new();
                for guess in [right, wrong] {
                    let (method, params) = probe(guess);
                    let res = if method == "method" {
                        mcp.call(id, guess, json!({})).await
                    } else {
                        mcp.call(id, method, params).await
                    };
                    assert_no_marker(&res);
                    normalized.push(res.to_string().replace(guess, "<GUESS>"));
                }
                assert_eq!(normalized[0], normalized[1], "probe {id} distinguishes guesses");
                id += 1;
            }
        }
        // The audit log keeps agent-chosen identifiers verbatim, so a correct
        // guess is logged exactly like a wrong one (redacting it only when it
        // matched would make `vault_audit` the oracle). A long high-entropy
        // stored value is still removed from the response by the final
        // redactor.
        let res = mcp.call_tool(500, "vault_audit", json!({ "lines": 200 })).await;
        let text = res.to_string();
        assert!(text.contains(WEAK), "{text}");
        assert_eq!(
            text.matches(WEAK).count(),
            text.matches(WEAK_WRONG).count(),
            "{text}"
        );
        assert!(!text.contains(STRONG), "{text}");
    })
    .await
    .expect("oracle test timed out");
}

/// History, trash and externally written values are redacted; the set is
/// rebuilt when another process writes (7.13, 7.5).
#[tokio::test]
async fn mcp_final_redaction_covers_history_trash_and_external_writes() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        let overwritten = "tok_HISTORY_7d3Kq9Lm2Np5Rs8Tv1Wx4Yz6";
        let trashed = "tok_TRASH_4cB8nM1qW6eR3tY9uI2oP5aS7";
        let external = "tok_EXTERNAL_2zX5cV8bN1mQ4wE7rT0yU3";

        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "app", "key": "A", "value": overwritten }),
        )
        .await;
        mcp.call_tool(
            3,
            "vault_add",
            json!({ "vaultName": "app", "key": "A", "value": "replacement-value" }),
        )
        .await;
        mcp.call_tool(
            4,
            "vault_add",
            json!({ "vaultName": "app", "key": "B", "value": trashed }),
        )
        .await;
        let res = mcp
            .call_tool(5, "vault_delete", json!({ "vaultName": "app", "key": "B" }))
            .await;
        assert!(mcp.result_text(&res).contains("Deleted"), "{res}");

        // Another process writes a new value while the server is running.
        let key = store.unlock(PASSWORD).unwrap();
        store
            .set_secret_ex("app", "C", external, None, &key)
            .unwrap();

        // A human command line captured in the audit log quotes all three.
        for value in [overwritten, trashed, external] {
            store.audit(
                "RUN",
                &format!("app: command=\"curl -H 'Authorization: Bearer {value}'\""),
            );
        }
        let res = mcp
            .call_tool(6, "vault_audit", json!({ "lines": 10 }))
            .await;
        let text = res.to_string();
        for value in [overwritten, trashed, external] {
            assert!(!text.contains(value), "leaked {value}: {text}");
        }
        assert!(text.contains("[REDACTED]"), "{text}");
        assert_eq!(res["jsonrpc"], "2.0");
        // The redaction itself is audited (without any value).
        let log = std::fs::read_to_string(store.audit_log_path()).unwrap();
        assert!(log.contains("\"MCP_REDACT\""), "{log}");
    })
    .await
    .expect("history/trash redaction test timed out");
}

/// Short stored values never corrupt the JSON-RPC envelope or schemas (7.14).
#[tokio::test]
async fn mcp_envelope_survives_short_stored_values() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        for (i, value) in ["0", "2.0", "2", "text", "string", "jsonrpc", "object"]
            .iter()
            .enumerate()
        {
            mcp.call_tool(
                2,
                "vault_add",
                json!({ "vaultName": "short", "key": format!("K{i}"), "value": value }),
            )
            .await;
        }
        let checks: Vec<(Value, &str, Value)> = vec![
            (
                json!("2"),
                "initialize",
                json!({ "protocolVersion": "2025-06-18" }),
            ),
            (json!(20), "ping", json!({})),
            (json!("text"), "tools/list", json!({})),
            (json!(21), "resources/list", json!({})),
            (
                json!(22),
                "resources/read",
                json!({ "uri": "vaultly://status" }),
            ),
            (
                json!(23),
                "tools/call",
                json!({ "name": "vault_list", "arguments": {} }),
            ),
            (
                json!(24),
                "tools/call",
                json!({ "name": "vault_keys", "arguments": { "vaultName": "short" } }),
            ),
            (
                json!(25),
                "tools/call",
                json!({ "name": "vault_status", "arguments": {} }),
            ),
            (json!(26), "nope", json!({})),
        ];
        for (id, method, params) in checks {
            let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
            let res = mcp.send_raw(msg.to_string().as_bytes()).await;
            assert_eq!(res["jsonrpc"], "2.0", "{res}");
            assert_eq!(res["id"], id, "{res}");
            assert_no_marker(&res);
            if method == "initialize" {
                assert_eq!(res["result"]["protocolVersion"], "2025-06-18");
                assert_eq!(res["result"]["serverInfo"]["name"], "vaultly");
            }
            if method == "tools/list" {
                for tool in res["result"]["tools"].as_array().unwrap() {
                    assert_eq!(tool["inputSchema"]["type"], "object", "{tool}");
                }
            }
            if method == "tools/call" {
                assert_eq!(res["result"]["content"][0]["type"], "text", "{res}");
            }
        }
    })
    .await
    .expect("envelope test timed out");
}

/// Unreadable vaults fail closed; an external rekey locks the session; a
/// locked session withholds audit details (7.5).
#[tokio::test]
async fn mcp_redaction_fails_closed() {
    tokio::time::timeout(Duration::from_secs(240), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "app", "key": "A", "value": STRONG }),
        )
        .await;

        // An undecryptable vault file: tool responses are withheld.
        let broken = dir.path().join("vaults").join("broken.vault");
        std::fs::write(&broken, "{\"not\":\"a vault\"}").unwrap();
        let res = mcp.call_tool(3, "vault_list", json!({})).await;
        assert_eq!(res["result"]["isError"], true, "{res}");
        assert_eq!(res["result"]["code"], "redaction_unavailable", "{res}");
        assert!(!res.to_string().contains("broken"), "{res}");
        let res = mcp
            .call(4, "resources/read", json!({ "uri": "vaultly://status" }))
            .await;
        assert_eq!(res["error"]["code"], -32603, "{res}");
        std::fs::remove_file(&broken).unwrap();
        let res = mcp.call_tool(5, "vault_list", json!({})).await;
        assert!(mcp.result_text(&res).contains("app"), "{res}");

        // Locked: audit entries stay visible but their details are withheld.
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store.audit("RUN", &format!("app: command=\"echo {STRONG}\""));
        mcp.call_tool(6, "vault_lock", json!({})).await;
        let res = mcp.call_tool(7, "vault_audit", json!({ "lines": 5 })).await;
        let text = res.to_string();
        assert!(text.contains("withheld while locked"), "{text}");
        assert!(!text.contains(STRONG), "{text}");
        assert!(text.contains("\\\"action\\\":\\\"RUN\\\""), "{text}");
    })
    .await
    .expect("fail-closed test timed out");

    // An external rekey locks a running session instead of leaving it on a
    // stale key that can no longer decrypt (and so no longer redact).
    tokio::time::timeout(Duration::from_secs(240), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "app", "key": "A", "value": STRONG }),
        )
        .await;
        let store = vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf());
        store
            .rekey(PASSWORD, "a-brand-new-master-password")
            .unwrap();
        store.audit("RUN", &format!("app: command=\"echo {STRONG}\""));
        let res = mcp.call_tool(3, "vault_status", json!({})).await;
        assert!(mcp.result_text(&res).contains("Unlocked: no"), "{res}");
        let res = mcp.call_tool(4, "vault_audit", json!({ "lines": 5 })).await;
        let text = res.to_string();
        assert!(!text.contains(STRONG), "{text}");
        assert!(text.contains("withheld while locked"), "{text}");
    })
    .await
    .expect("rekey test timed out");
}

#[tokio::test]
async fn mcp_tool_arguments_are_type_checked() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        let is_err = |res: &Value| res["result"]["isError"] == true;

        // Wrong-typed scope fields never fall back to wider defaults (7.3).
        let res = mcp
            .call_tool(2, "vercel_env_sync", json!({ "sourceVault": "v", "sourceKey": "K", "project": "p", "target": 5 }))
            .await;
        assert!(is_err(&res) && mcp.result_text(&res).contains("'target' must be a string"), "{res}");
        let res = mcp
            .call_tool(3, "github_secret_sync", json!({ "sourceVault": "v", "sourceKey": "K", "repo": "o/r", "secretName": "S", "environment": ["prod"] }))
            .await;
        assert!(is_err(&res) && mcp.result_text(&res).contains("'environment' must be a string"), "{res}");
        let res = mcp.call_tool(4, "vault_keys", json!({ "vaultName": 7 })).await;
        assert!(is_err(&res) && mcp.result_text(&res).contains("must be a string"), "{res}");

        // TTL handling (7.6).
        for (id, bad) in [
            (5, json!({ "ttlSeconds": "3600" })),
            (6, json!({ "ttlSeconds": -1 })),
            (7, json!({ "ttlSeconds": 1.5 })),
            (8, json!({ "expiresAt": "never" })),
        ] {
            let mut args = json!({ "vaultName": "ttl", "key": "BAD", "value": "v" });
            args.as_object_mut().unwrap().extend(bad.as_object().unwrap().clone());
            let res = mcp.call_tool(id, "vault_add", args).await;
            assert!(is_err(&res), "{res}");
        }
        let res = mcp
            .call_tool(9, "vault_add", json!({ "vaultName": "ttl", "key": "A", "value": "v", "ttlSeconds": 3600.0 }))
            .await;
        assert!(!is_err(&res), "{res}");
        let res = mcp
            .call_tool(10, "vault_generate", json!({ "vaultName": "ttl", "key": "G", "ttlSeconds": 86400 }))
            .await;
        assert!(!is_err(&res), "{res}");
        let res = mcp
            .call_tool(11, "vault_rotate", json!({ "vaultName": "ttl", "key": "A" }))
            .await;
        assert!(mcp.result_text(&res).contains("expires"), "{res}");
        let res = mcp.call_tool(12, "vault_keys", json!({ "vaultName": "ttl" })).await;
        let text = mcp.result_text(&res);
        assert!(!text.contains("BAD"), "{text}");
        for key in ["A", "G"] {
            let line = text
                .lines()
                .find(|l| l.trim_start().starts_with(&format!("{key}: ")))
                .unwrap_or_else(|| panic!("{key} missing: {text}"));
            assert!(!line.contains("expiresAt=null"), "{line}");
        }
        let res = mcp
            .call_tool(13, "vault_generate", json!({ "vaultName": "ttl", "key": "H", "length": 100000 }))
            .await;
        assert!(is_err(&res), "{res}");

        // Non-string import values are rejected (7.15).
        for (id, entries) in [(14, r#"{"N":42}"#), (15, r#"{"N":null}"#), (16, r#"{"N":{"a":1}}"#)] {
            let res = mcp
                .call_tool(id, "vault_import", json!({ "vaultName": "imp", "entriesJson": entries }))
                .await;
            assert!(is_err(&res), "{res}");
        }
        let res = mcp.call_tool(17, "vault_list", json!({})).await;
        assert!(!mcp.result_text(&res).contains("imp"), "{res}");

        // Audit selection (7.7): newest first, exact limits, strict filters.
        let res = mcp.call_tool(18, "vault_audit", json!({ "lines": 0 })).await;
        assert!(!mcp.result_text(&res).contains("\"action\""), "{res}");
        mcp.call_tool(19, "vault_add", json!({ "vaultName": "ttl", "key": "LAST", "value": "v" }))
            .await;
        let res = mcp.call_tool(20, "vault_audit", json!({ "lines": 1, "vault": "ttl" })).await;
        let text = mcp.result_text(&res);
        assert_eq!(text.matches("\"action\"").count(), 1, "{text}");
        assert!(text.contains("ttl/LAST"), "{text}");
        let res = mcp.call_tool(21, "vault_audit", json!({ "after": "yesterday" })).await;
        assert!(is_err(&res), "{res}");
        let res = mcp.call_tool(22, "vault_audit", json!({ "vault": "tt" })).await;
        assert!(is_err(&res), "{res}");
        let res = mcp
            .call_tool(23, "vault_audit", json!({ "after": "2999-01-01T00:00:00Z", "lines": 50 }))
            .await;
        assert!(mcp.result_text(&res).contains("No audit entries match"), "{res}");
    })
    .await
    .expect("argument validation test timed out");
}

/// Export/import never leave VAULTLY_DIR/exports (11.6).
#[tokio::test]
async fn mcp_export_paths_are_confined() {
    tokio::time::timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        let mut mcp = new_client(dir.path()).await;
        mcp.call_tool(
            2,
            "vault_add",
            json!({ "vaultName": "x", "key": "K", "value": SECRET_VALUE }),
        )
        .await;
        std::fs::create_dir_all(dir.path().join("exports").join("sub")).unwrap();
        let mut id = 10;
        for bad in [
            "../escape.vaultly",
            "sub/x.vaultly",
            "..",
            ".",
            "C:escape",
            "/tmp/abs.vaultly",
            "sub",
            "",
            ".hidden",
        ] {
            for tool in ["vault_export_encrypted", "vault_import_encrypted"] {
                let res = mcp
                    .call_tool(id, tool, json!({ "vaultName": "x", "file": bad }))
                    .await;
                assert_eq!(res["result"]["isError"], true, "{tool} {bad:?}: {res}");
                id += 1;
            }
        }
        assert!(!dir.path().join("escape.vaultly").exists());
        assert!(!dir
            .path()
            .join("exports")
            .join("sub")
            .join("x.vaultly")
            .exists());
        assert!(!std::path::Path::new("/tmp/abs.vaultly").exists());
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside.json");
            std::fs::write(&outside, "{}").unwrap();
            std::os::unix::fs::symlink(&outside, dir.path().join("exports").join("link.vaultly"))
                .unwrap();
            for tool in ["vault_export_encrypted", "vault_import_encrypted"] {
                let res = mcp
                    .call_tool(
                        id,
                        tool,
                        json!({ "vaultName": "x", "file": "link.vaultly" }),
                    )
                    .await;
                assert_eq!(res["result"]["isError"], true, "{tool}: {res}");
                id += 1;
            }
            assert_eq!(std::fs::read_to_string(&outside).unwrap(), "{}");
        }
    })
    .await
    .expect("export confinement test timed out");
}

#[cfg(unix)]
fn send_sigterm(child: &tokio::process::Child) {
    let pid = child.id().expect("child still running") as i32;
    // SAFETY: the pid is of a child that has not been waited for yet.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
}

/// SIGTERM while idle (stdin still open) and during a slow call both end the
/// process promptly with the key wiped (7.8, 7.16).
#[cfg(unix)]
#[tokio::test]
async fn mcp_sigterm_shuts_down_promptly() {
    async fn spawn(dir: &std::path::Path) -> (tokio::process::Child, McpIo) {
        let mut child = server_command(dir)
            .env("VAULTLY_MASTER_PASSWORD", PASSWORD)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = BufWriter::new(child.stdin.take().unwrap());
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut io = McpIo { stdin, stdout };
        io.request(1, "initialize", json!({})).await;
        (child, io)
    }
    struct McpIo {
        stdin: BufWriter<tokio::process::ChildStdin>,
        stdout: BufReader<tokio::process::ChildStdout>,
    }
    impl McpIo {
        async fn send(&mut self, id: u64, method: &str, params: Value) {
            let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
            self.stdin
                .write_all(msg.to_string().as_bytes())
                .await
                .unwrap();
            self.stdin.write_all(b"\n").await.unwrap();
            self.stdin.flush().await.unwrap();
        }
        async fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
            self.send(id, method, params).await;
            let mut line = String::new();
            self.stdout.read_line(&mut line).await.unwrap();
            serde_json::from_str(&line).unwrap()
        }
    }
    async fn stderr_of(child: &mut tokio::process::Child) -> String {
        let mut err = String::new();
        if let Some(mut stderr) = child.stderr.take() {
            use tokio::io::AsyncReadExt;
            let _ = stderr.read_to_string(&mut err).await;
        }
        err
    }

    // Idle: no further stdin traffic, stdin left open.
    let dir = tempfile::tempdir().unwrap();
    vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
        .init_vault(PASSWORD)
        .unwrap();
    let (mut child, _io) = spawn(dir.path()).await;
    send_sigterm(&child);
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("idle server must exit after SIGTERM while stdin stays open")
        .unwrap();
    assert!(status.success(), "{status:?}");
    assert!(stderr_of(&mut child).await.contains("key wiped"));

    // During a slow call (encrypted export runs a full key derivation).
    let (mut child, mut io) = spawn(dir.path()).await;
    let res = io
        .request(2, "tools/call", json!({ "name": "vault_add", "arguments": { "vaultName": "x", "key": "K", "value": "v" } }))
        .await;
    assert!(res["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Stored"));
    io.send(3, "tools/call", json!({ "name": "vault_export_encrypted", "arguments": { "vaultName": "x", "file": "slow.vaultly" } }))
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    send_sigterm(&child);
    // Key derivation is synchronous, so the shutdown is taken when the call
    // yields or completes; allow for a slow debug build on a loaded host.
    let status = tokio::time::timeout(Duration::from_secs(90), child.wait())
        .await
        .expect("a signal during a call must not be lost")
        .unwrap();
    assert!(status.success(), "{status:?}");
    assert!(stderr_of(&mut child).await.contains("key wiped"));
}
