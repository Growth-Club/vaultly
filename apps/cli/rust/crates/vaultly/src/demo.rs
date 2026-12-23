//! `vaultly demo`: the whole agent workflow on a fictional company.
//!
//! Everything runs through the real engine and the real MCP server code, in
//! a temporary folder with made-up credentials and a fake provider on this
//! machine. Only the owner's decisions are simulated, and the output says so.

use std::path::PathBuf;

use colored::Colorize;
use serde_json::{json, Value};
use vaultly_core::approval::ApprovalMode;
use vaultly_core::error::Result;
use vaultly_core::policy::{self, ScopedGrant};
use vaultly_core::sandbox::{secret_values, Workspace, STAGING};
use vaultly_core::{CallerContext, Operation, VaultError};
use vaultly_mcp::Session;

use crate::access::print_request;
use crate::{exit, prompt};

const CLAUDE: &str = "claude-code";
const CODEX: &str = "codex";
/// Longest answer shown in full.
const SHOWN_LINES: usize = 9;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> std::io::Result<Self> {
        let name = format!(
            "vaultly-demo-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_subsec_nanos()
        );
        let dir = std::env::temp_dir().join(name);
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Fails if anything has that name already.
        builder.create(&dir)?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Stage {
    ws: Workspace,
    step: usize,
    wait: bool,
    /// Every answer an agent received.
    answers: Vec<String>,
}

impl Stage {
    fn heading(&mut self, text: &str) {
        if self.wait && self.step > 0 {
            prompt::prompt_line("\n[Enter] ");
        }
        self.step += 1;
        println!("\n{}", format!("{}. {text}", self.step).bold());
    }

    fn owner(&self, command: &str) {
        println!(
            "\n  {}  {}",
            "owner".yellow(),
            format!("$ {command}").bold()
        );
    }

    /// One tool call over the real protocol code; prints what the agent gets.
    async fn agent(&mut self, name: &str, tool: &str, arguments: Value) -> Result<Value> {
        let request = json!({
            "jsonrpc": "2.0", "id": self.answers.len(), "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        let mut session = Session::new(name).map_err(VaultError::InvalidRequest)?;
        let answer = session
            .answer(&mut self.ws.engine, request.to_string().as_bytes())
            .await
            .unwrap_or_default();
        self.answers.push(answer.to_string());
        let shown = match &arguments {
            Value::Object(fields) if fields.is_empty() => String::new(),
            arguments => arguments.to_string(),
        };
        println!("\n  {}  {} {}", name.cyan(), tool.bold(), shown.dimmed());
        let result = &answer["result"];
        let text: Vec<&str> = result["content"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item["text"].as_str())
            .flat_map(str::lines)
            .filter(|line| !line.trim().is_empty())
            .collect();
        for line in text.iter().take(SHOWN_LINES) {
            println!("    {line}");
        }
        if text.len() > SHOWN_LINES {
            println!(
                "    {}",
                format!("… {} more lines", text.len() - SHOWN_LINES).dimmed()
            );
        }
        Ok(result.clone())
    }

    /// The agent asks for one call; the owner reads the request and approves it.
    async fn ask_and_approve(&mut self, tool: &str, arguments: Value) -> Result<()> {
        let asked = self
            .agent(
                CLAUDE,
                "approval_request",
                json!({ "tool": tool, "arguments": arguments, "reason": "release 2.4" }),
            )
            .await?;
        let id = asked["structuredContent"]["request"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let owner = CallerContext::owner();
        let shown = self.ws.engine.approval(owner, &id)?;
        self.owner(&format!("vaultly approvals approve {id}"));
        print_request(&self.ws.engine, &shown);
        self.ws
            .engine
            .approve_request(owner, &shown, ApprovalMode::Once, 60)?;
        println!("  {} Approved for one use", "✓".green());
        Ok(())
    }
}

pub async fn demo(wait: bool) {
    let scratch = Scratch::new().unwrap_or_else(|e| {
        eprintln!("{} Cannot create a temporary folder: {e}", "✗".red());
        exit(1);
    });
    if let Err(e) = perform(&scratch, wait).await {
        eprintln!("{} The demo stopped: {e}", "✗".red());
        drop(scratch);
        exit(1);
    }
}

async fn perform(scratch: &Scratch, wait: bool) -> Result<()> {
    println!("{}", "Vaultly demo".bold());
    println!(
        "A made-up company, Acme, in a temporary folder: a website, an API with a database,\n\
         and a fake Cloudflare account on this computer. Your vaults, your keychain and the\n\
         network are not used. The agents' answers are real; the owner's decisions are played."
    );
    let mut ws = Workspace::create(&scratch.0).await?;
    ws.engine
        .pin_executables(&["npm".into()], CallerContext::owner())?;
    let mut stage = Stage {
        ws,
        step: 0,
        wait,
        answers: Vec::new(),
    };

    stage.heading("An agent looks around: names, never values");
    stage.agent(CLAUDE, "deploy_targets", json!({})).await?;
    stage.agent(CLAUDE, "project_check", json!({})).await?;

    stage.heading("It may not deploy yet, and learns what would allow it");
    let staging = json!({ "targetId": "acme-web-staging" });
    stage
        .agent(CLAUDE, "deploy_target", staging.clone())
        .await?;

    stage.heading("The owner allows one target for eight hours");
    stage.owner(&format!(
        "vaultly policy grant {CLAUDE} --op deploy --target acme-web-staging --for 8h"
    ));
    let until = stage.ws.engine.now() + chrono::Duration::hours(8);
    stage.ws.engine.update_owner_policy(|agents| {
        policy::add_scoped_grant(
            agents,
            CLAUDE,
            ScopedGrant {
                operation: Operation::Deploy,
                vault: STAGING.into(),
                targets: vec!["acme-web-staging".into()],
                expires_at: Some(until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
            },
        )
    })?;
    stage.agent(CLAUDE, "deploy_target", staging).await?;

    stage.heading("Production: each step is asked for, read and approved on its own");
    let api = json!({ "targetId": "acme-api" });
    let migrate = json!({ "targetId": "acme-api", "script": "migrate:apply" });
    stage.ask_and_approve("deploy_target", api.clone()).await?;
    stage
        .agent(CLAUDE, "deploy_target_preflight", api.clone())
        .await?;
    stage.ask_and_approve("deploy_target_exec", migrate).await?;
    stage
        .agent(
            CLAUDE,
            "deploy_target_exec",
            json!({ "targetId": "acme-api", "script": "migrate:apply", "confirm": "APPLY" }),
        )
        .await?;
    stage.agent(CLAUDE, "deploy_target", api.clone()).await?;

    stage.heading("An approval works once");
    stage.agent(CLAUDE, "deploy_target", api).await?;

    stage.heading("The owner stops the agent at once");
    stage.owner(&format!("vaultly agent block {CLAUDE}"));
    stage
        .ws
        .engine
        .update_owner_policy(|agents| policy::set_blocked(agents, CLAUDE, true))?;
    stage.agent(CLAUDE, "vault_list", json!({})).await?;

    stage.heading("Another agent takes over from the receipts");
    stage
        .agent(CODEX, "receipt_list", json!({ "limit": 5 }))
        .await?;

    stage.heading("Did a credential leave the vault?");
    let mut seen = stage.answers.concat();
    for file in ["audit.log", "approvals.json", "agent-policy.json"] {
        seen.push_str(&std::fs::read_to_string(stage.ws.store.join(file))?);
    }
    let leaked = secret_values().filter(|value| seen.contains(value)).count();
    if leaked > 0 {
        return Err(VaultError::InvalidRequest(format!(
            "{leaked} stored value(s) were found in an answer or a log"
        )));
    }
    println!(
        "  {} Searched the {} answers the agents got, the audit log, the approvals and the policy\n    for the {} stored values: none found.",
        "✓".green(),
        stage.answers.len(),
        secret_values().count()
    );
    println!(
        "\n{}\n  VAULTLY_HUMAN_MODE=1 vaultly init                  create your own store\n  vaultly mcp install --client claude-code --agent claude-code\n                                                     connect an agent",
        "Next".bold()
    );
    Ok(())
}
