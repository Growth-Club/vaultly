//! Owner and agent commands about permission: approvals, agent identities,
//! and explaining or checking the policy.

use clap::Subcommand;
use colored::Colorize;
use serde_json::json;
use vaultly_core::approval::{ApprovalMode, ApprovalRecord, ApprovalStatus, DEFAULT_ONCE_MINUTES};
use vaultly_core::engine::{ApprovalRequested, VaultPermissions};
use vaultly_core::pause::Pause;
use vaultly_core::policy::{self, Operation};
use vaultly_core::{capability, CallerContext, VaultEngine};

use crate::{
    agent_mode, engine, fail, hint_agent_view, print_json, quiet, reader, require_owner_terminal,
    require_unlock, run_as_owner, run_as_owner_unlocked, target_context, unlock_for_report,
    usage_error,
};

#[derive(Subcommand)]
pub enum ApprovalsCommand {
    /// List requests: open ones, or every one still on file with --all
    List {
        #[arg(long, help = "Include finished requests")]
        all: bool,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Show exactly what one request asks for
    Show {
        id: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Approve a request: one use by default, or any number for a while
    Approve {
        id: String,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = parse_minutes,
            help = "Allow the same operation repeatedly for this long, e.g. 30m or 8h (max 24h)"
        )]
        minutes: Option<i64>,
    },
    /// Deny a request
    Deny {
        id: String,
        #[arg(long, help = "Reason the agent will see")]
        reason: Option<String>,
    },
    /// Take back an approval that is still valid
    Revoke {
        #[arg(required_unless_present = "all")]
        id: Option<String>,
        #[arg(
            long,
            conflicts_with = "id",
            help = "Revoke every approval and open request"
        )]
        all: bool,
    },
    /// Withdraw your own request
    Cancel { id: String },
    /// Ask the owner to approve one command (for agents without the grant)
    Request {
        #[arg(long, help = "Why you need it; shown to the owner")]
        reason: Option<String>,
        #[arg(
            required = true,
            trailing_var_arg = true,
            allow_hyphen_values = true,
            value_name = "COMMAND",
            help = "The vaultly command as you would run it, e.g. `deploy acme-web`"
        )]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum AgentCommand {
    /// List agent identities and what each may do
    List {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Show the effective permissions of one agent, vault by vault
    Inspect {
        #[arg(help = "Agent identity (default: mcp-agent; in agent mode: yourself)")]
        name: Option<String>,
        #[arg(long, help = "Only this vault")]
        vault: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Give a new agent identity a ready-made set of permissions
    Add {
        name: String,
        #[arg(long, value_parser = policy::PROFILES.iter().map(|p| p.name).collect::<Vec<_>>(), help = profiles_help())]
        profile: String,
        #[arg(
            long,
            required_unless_present = "all_vaults",
            help = "Vault it may use (repeatable)"
        )]
        vault: Vec<String>,
        #[arg(
            long,
            conflicts_with = "vault",
            help = "Every vault, including later ones"
        )]
        all_vaults: bool,
    },
    /// Stop an agent at once: every operation is refused until `unblock`
    Block {
        #[arg(help = "Agent identity, or '*' for every agent")]
        name: String,
    },
    /// Give a blocked or paused agent its permissions back
    Unblock { name: String },
}

fn profiles_help() -> String {
    let lines: Vec<String> = policy::PROFILES
        .iter()
        .map(|p| format!("{}: {}", p.name, p.description))
        .collect();
    format!("Permissions to start from. {}", lines.join(". "))
}

/// `30m`, `8h`, `7d` as minutes.
pub fn parse_minutes(raw: &str) -> Result<i64, String> {
    let error = || format!("'{raw}' is not a duration; use for example 30m, 8h or 7d");
    let unit = raw.chars().last().ok_or_else(error)?;
    let factor = match unit {
        'm' => 1,
        'h' => 60,
        'd' => 24 * 60,
        _ => return Err(error()),
    };
    let number = &raw[..raw.len() - 1];
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(error());
    }
    let minutes = number
        .parse::<i64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|n| (1..=366 * 24 * 60).contains(n));
    minutes.ok_or_else(|| "the duration must be between 1 minute and 366 days".to_string())
}

// ─── Approvals ────────────────────────────────────────────

pub fn approvals(command: Option<ApprovalsCommand>) {
    match command.unwrap_or(ApprovalsCommand::List {
        all: false,
        json: false,
    }) {
        ApprovalsCommand::List { all, json } => list_approvals(all, json),
        ApprovalsCommand::Show { id, json } => {
            let mut engine = engine();
            let record = find(&mut engine, &id, json);
            if json {
                return print_json(&record.view(engine.now()));
            }
            print_request(&engine, &record);
        }
        ApprovalsCommand::Approve { id, minutes } => approve(&id, minutes),
        ApprovalsCommand::Deny { id, reason } => {
            run_as_owner("approvals deny");
            let result = engine().deny_request(&target_context(), &id, reason.as_deref());
            finish(result, "Denied");
        }
        ApprovalsCommand::Revoke { id: Some(id), .. } => {
            run_as_owner("approvals revoke");
            let result = engine().revoke_approval(&target_context(), &id);
            finish(result, "Revoked");
        }
        ApprovalsCommand::Revoke { id: None, .. } => {
            run_as_owner("approvals revoke --all");
            match engine().revoke_all_approvals(&target_context()) {
                Ok(count) => println!(
                    "{} Ended {count} approval(s) and open request(s).",
                    "✓".green()
                ),
                Err(e) => fail(&e, false),
            }
        }
        ApprovalsCommand::Cancel { id } => {
            finish(engine().cancel_approval(&target_context(), &id), "Withdrew");
        }
        ApprovalsCommand::Request { reason, command } => request(&command, reason.as_deref()),
    }
}

fn finish(result: vaultly_core::error::Result<ApprovalRecord>, done: &str) {
    match result {
        Ok(record) => println!(
            "{} {done} '{}': {} for {}",
            "✓".green(),
            record.id,
            record.scope.operation.as_str(),
            record.agent
        ),
        Err(e) => fail(&e, false),
    }
}

fn find(engine: &mut VaultEngine, id: &str, json: bool) -> ApprovalRecord {
    match engine.approval(&reader(), id) {
        Ok(record) => record,
        Err(e) => fail(&e, json),
    }
}

fn list_approvals(all: bool, json: bool) {
    hint_agent_view("approvals");
    let mut engine = engine();
    let mut records = match engine.list_approvals(&reader()) {
        Ok(records) => records,
        Err(e) => fail(&e, json),
    };
    let now = engine.now();
    let open = |r: &ApprovalRecord| {
        matches!(
            r.status_at(now),
            ApprovalStatus::Pending | ApprovalStatus::Approved
        )
    };
    if !all {
        records.retain(open);
    }
    if json {
        let views: Vec<_> = records.iter().map(|r| r.view(now)).collect();
        return print_json(&json!({ "requests": views }));
    }
    if records.is_empty() {
        println!("No open approval requests.");
        if !all && !quiet() {
            println!("{}", "Finished ones: vaultly approvals list --all".dimmed());
        }
        return;
    }
    for record in &records {
        let status = record.status_at(now);
        let label = match status {
            ApprovalStatus::Pending => status.as_str().yellow(),
            ApprovalStatus::Approved => status.as_str().green(),
            _ => status.as_str().dimmed(),
        };
        println!("  {}  {label:<9}  {}", record.id, request_text(record));
        if let Some(reason) = &record.reason {
            println!("    {}", format!("says: {reason}").dimmed());
        }
    }
    if !quiet() && !reader().is_agent() {
        println!(
            "\n{}\n{}",
            "Look first:  vaultly approvals show <ID>".dimmed(),
            "Then decide: vaultly approvals approve <ID> [--for 30m], or deny <ID>".dimmed()
        );
    }
}

/// Who wants what, in one line.
pub fn request_text(record: &ApprovalRecord) -> String {
    let scope = &record.scope;
    format!(
        "{} wants {} on {}",
        record.agent,
        scope.operation.as_str(),
        scope
            .target
            .as_deref()
            .or(scope.params.get("destination").map(String::as_str))
            .unwrap_or(&scope.vault)
    )
}

/// Everything an owner needs to decide, before any password is asked.
pub fn print_request(engine: &VaultEngine, record: &ApprovalRecord) {
    let status = record.status_at(engine.now());
    println!(
        "{} {} {}",
        "Request".bold(),
        record.id.bold(),
        format!("({})", status.as_str()).dimmed()
    );
    let mut rows = vec![
        ("agent", record.agent.clone()),
        ("operation", record.scope.operation.as_str().to_string()),
        ("vault", record.scope.vault.clone()),
    ];
    if let Some(target) = &record.scope.target {
        rows.push(("target", target.clone()));
    }
    for (name, value) in &record.scope.params {
        if name != "targetMetadata" {
            rows.push((name, value.clone()));
        }
    }
    rows.push(("asked", record.requested_at.clone()));
    rows.push((
        match status {
            ApprovalStatus::Approved => "valid until",
            _ => "expires",
        },
        record.expires_at.clone(),
    ));
    if let Some(mode) = record.mode {
        rows.push((
            "allows",
            match mode {
                ApprovalMode::Once => "one use".into(),
                ApprovalMode::Until => "repeated use until it expires".into(),
            },
        ));
    }
    if let Some(phone) = record.approved_on() {
        rows.push(("approved on", format!("phone {phone}")));
    }
    if let Some(note) = &record.note {
        rows.push(("owner's note", note.clone()));
    }
    for (name, value) in rows {
        println!("  {name:<20} {value}");
    }
    println!("  {}", "What it does".bold());
    for effect in record.scope.side_effects() {
        println!("    - {effect}");
    }
    if let Some(reason) = &record.reason {
        println!(
            "  {} {reason}",
            "Reason given by the agent (not checked):".dimmed()
        );
    }
}

fn approve(id: &str, minutes: Option<i64>) {
    require_owner_terminal("approvals approve");
    // Shown before the password is typed. Exactly this request is approved
    // then, or nothing.
    let mut preview = engine();
    let shown = match preview.approval(CallerContext::owner(), id) {
        Ok(record) => record,
        Err(e) => fail(&e, false),
    };
    print_request(&preview, &shown);
    println!();
    let (mode, minutes, what) = match minutes {
        Some(minutes) => (
            ApprovalMode::Until,
            minutes,
            format!("any number of times for {minutes} minute(s)"),
        ),
        None => (
            ApprovalMode::Once,
            DEFAULT_ONCE_MINUTES,
            format!("once, within {DEFAULT_ONCE_MINUTES} minutes"),
        ),
    };
    println!("Approving allows this {what}.");
    let mut engine = run_as_owner_unlocked("approvals approve");
    match engine.approve_request(&target_context(), &shown, mode, minutes) {
        Ok(record) => {
            println!(
                "{} Approved '{}' for {}, until {}",
                "✓".green(),
                record.id,
                record.agent,
                record.expires_at
            );
            if !quiet() {
                println!(
                    "  {}",
                    format!("Take it back: vaultly approvals revoke {}", record.id).dimmed()
                );
            }
        }
        Err(e) => fail(&e, false),
    }
}

/// File a request for the command an agent would run.
fn request(command: &[String], reason: Option<&str>) {
    if !reader().is_agent() {
        usage_error("requests are for agents; as the owner you can run the command itself");
    }
    let (tool, arguments) = match crate::approvable_call(command) {
        Ok(call) => call,
        Err(message) => usage_error(&message),
    };
    let ctx = target_context();
    let mut engine = require_unlock();
    let filed = engine
        .call_scope(&ctx, tool, &arguments)
        .and_then(|scope| engine.request_approval(&ctx, scope, reason));
    match filed {
        Ok(ApprovalRequested::NotNeeded(decision)) => print_json(&json!({
            "status": "not_needed",
            "reason": decision.reason,
            "next": format!("Run it: vaultly {}", command.join(" ")),
        })),
        Ok(ApprovalRequested::Pending { record, .. }) => {
            let mut out = record.view(engine.now());
            out["next"] = json!(format!(
                "The owner decides on a paired phone or at a terminal: VAULTLY_HUMAN_MODE=1 vaultly approvals approve {}",
                record.id
            ));
            print_json(&out);
        }
        Err(e) => fail(&e, true),
    }
}

// ─── Agents ───────────────────────────────────────────────

pub fn agent(command: AgentCommand) {
    match command {
        AgentCommand::List { json } => list_agents(json),
        AgentCommand::Inspect { name, vault, json } => {
            inspect(name.as_deref(), vault.as_deref(), json)
        }
        AgentCommand::Add {
            name,
            profile,
            vault,
            all_vaults,
        } => add_agent(&name, &profile, (!all_vaults).then_some(&vault)),
        AgentCommand::Block { name } => set_blocked(&name, true),
        AgentCommand::Unblock { name } => set_blocked(&name, false),
    }
}

/// Where calls under this identity come from.
fn identity_source(engine: &VaultEngine, name: &str) -> &'static str {
    match name {
        policy::MCP_AGENT => "MCP server (default identity)",
        policy::CLI_AGENT => "CLI in agent mode",
        "*" => "every agent without its own entry",
        _ if policy::is_configured_agent_identity(engine.store().dir(), name) => {
            "MCP server started with --agent"
        }
        _ => "not used by any configured client",
    }
}

fn list_agents(json: bool) {
    let mut engine = unlock_for_report("agent list");
    let own = target_context();
    let entries: Vec<vaultly_core::AgentPolicy> =
        serde_json::from_value(engine.policy_info()).unwrap_or_default();
    let mut names: Vec<String> = vec![policy::MCP_AGENT.into(), policy::CLI_AGENT.into()];
    names.extend(policy::configured_agent_identities(engine.store().dir()));
    names.extend(entries.iter().map(|entry| entry.name.clone()));
    names.retain(|name| name != "*");
    names.sort();
    names.dedup();
    if agent_mode() {
        // An agent learns about itself only.
        names.retain(|name| Some(name) == own.agent_name.as_ref());
    }
    let vaults = visible_vaults(&mut engine, &own, json);
    let pauses = match engine.pauses(&own) {
        Ok(pauses) => pauses,
        Err(e) => fail(&e, json),
    };
    let mut rows = Vec::new();
    for name in &names {
        let ctx = CallerContext::agent(name);
        let permissions = match engine.permissions(&ctx, &vaults) {
            Ok(permissions) => permissions,
            Err(e) => fail(&e, json),
        };
        let usable = permissions.iter().filter(|p| !p.allowed.is_empty()).count();
        let mut beyond: Vec<&str> = permissions
            .iter()
            .flat_map(|p| p.allowed.iter().copied())
            .filter(|op| {
                Operation::parse(op)
                    .is_some_and(|op| !policy::default_agent_operations().contains(&op))
            })
            .collect();
        beyond.sort_unstable();
        beyond.dedup();
        let entry = entries.iter().find(|entry| &entry.name == name);
        let blocked = entries
            .iter()
            .any(|e| e.blocked && (&e.name == name || e.name == "*"));
        rows.push(json!({
            "agent": name,
            "usedBy": identity_source(&engine, name),
            "ownEntry": entry.is_some(),
            "blocked": blocked,
            "pausedUntil": pauses.iter().find(|p| p.active && &p.agent == name).map(|p| p.until),
            "vaults": usable,
            "beyondDefault": beyond,
        }));
    }
    if json {
        return print_json(&json!({ "agents": rows, "totalVaults": vaults.len() }));
    }
    for row in &rows {
        let beyond: Vec<&str> = row["beyondDefault"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|op| op.as_str())
            .collect();
        let state = if row["blocked"] == true {
            "blocked".red().to_string()
        } else if !row["pausedUntil"].is_null() {
            "paused after repeated refusals".red().to_string()
        } else if beyond.is_empty() {
            "default operations or fewer".to_string()
        } else {
            format!("also {}", beyond.join(", "))
        };
        println!(
            "  {:<20} {} of {} vault(s) · {state}",
            row["agent"].as_str().unwrap_or("?").bold(),
            row["vaults"],
            vaults.len(),
        );
        println!(
            "  {:<20} {}",
            "",
            row["usedBy"].as_str().unwrap_or("?").dimmed()
        );
    }
    if !quiet() {
        println!(
            "\n{}",
            "Details: vaultly agent inspect <NAME>. Stop one: vaultly agent block <NAME>".dimmed()
        );
    }
}

fn visible_vaults(engine: &mut VaultEngine, ctx: &CallerContext, json: bool) -> Vec<String> {
    match engine.list_vaults(ctx) {
        Ok(vaults) => vaults,
        Err(e) => fail(&e, json),
    }
}

fn inspect(name: Option<&str>, only: Option<&str>, json: bool) {
    let mut engine = unlock_for_report("agent inspect");
    let own = target_context();
    let name = match (name, own.agent_name.as_deref()) {
        (Some(name), Some(me)) if name != me => usage_error(&format!(
            "in agent mode you can inspect only yourself ({me})"
        )),
        (Some(name), _) => name.to_string(),
        (None, Some(me)) => me.to_string(),
        (None, None) => policy::MCP_AGENT.to_string(),
    };
    let mut vaults = visible_vaults(&mut engine, &own, json);
    if let Some(only) = only {
        vaults.retain(|vault| vault == only);
        if vaults.is_empty() {
            usage_error(&format!("there is no vault '{only}'"));
        }
    }
    let permissions = match engine.permissions(&CallerContext::agent(&name), &vaults) {
        Ok(permissions) => permissions,
        Err(e) => fail(&e, json),
    };
    let warning = engine.owner_policy_warning();
    if json {
        return print_json(&json!({
            "agent": name,
            "usedBy": identity_source(&engine, &name),
            "policyWarning": warning,
            "vaults": permissions,
        }));
    }
    println!(
        "{} {}",
        name.bold(),
        format!("({})", identity_source(&engine, &name)).dimmed()
    );
    if permissions.is_empty() {
        println!("  There is no vault yet.");
    }
    for vault in &permissions {
        print_permissions(vault);
    }
    if !quiet() {
        println!(
            "\n{}",
            "Why: vaultly policy explain <OPERATION> --vault <VAULT> --agent <NAME>".dimmed()
        );
    }
}

fn print_permissions(vault: &VaultPermissions) {
    println!("\n  {}", vault.vault.bold());
    let row = |label: &str, operations: &[&str]| {
        if !operations.is_empty() {
            println!("    {label:<16} {}", operations.join(", "));
        }
    };
    row("allowed", &vault.allowed);
    for (operation, until) in &vault.allowed_until {
        println!("    {:<16} {operation} ends {until}", "");
    }
    row("needs approval", &vault.owner_can_approve);
    row("refused", &vault.refused);
    for target in &vault.targets {
        println!(
            "    {:<16} deploy: {}, scripts: {}",
            format!("target {}", target.target),
            target.deploy.as_str(),
            target.run.as_str()
        );
    }
}

fn add_agent(name: &str, profile: &str, vaults: Option<&Vec<String>>) {
    if let Err(e) = policy::validate_agent_identity(name) {
        usage_error(&e);
    }
    let Some(profile) = policy::profile(profile) else {
        usage_error("unknown profile");
    };
    let mut engine = run_as_owner_unlocked("agent add");
    let ctx = target_context();
    if let Some(vaults) = vaults {
        let known = visible_vaults(&mut engine, &ctx, false);
        if let Some(missing) = vaults.iter().find(|vault| !known.contains(vault)) {
            usage_error(&format!("there is no vault '{missing}'"));
        }
    }
    let added = engine.update_owner_policy(|agents| {
        policy::add_agent(agents, name, profile, vaults.map(Vec::as_slice))
    });
    if let Err(e) = added {
        fail(&e, false);
    }
    engine.audit(
        "POLICY_AGENT_ADD",
        &format!(
            "agent={name} profile={} vaults={}",
            profile.name,
            vaults.map_or_else(|| "*".to_string(), |vaults| vaults.join(","))
        ),
        &ctx,
    );
    println!(
        "{} Added '{name}' with the {} profile: {}",
        "✓".green(),
        profile.name,
        profile.description
    );
    if !quiet() {
        println!(
            "  Give a client this identity: vaultly mcp install --client claude --agent {name}\n  Check it: vaultly agent inspect {name}"
        );
    }
}

/// Tell the owner about agents that were refused too often.
pub fn warn_paused(pauses: &[Pause]) {
    for Pause {
        agent,
        until,
        active,
    } in pauses
    {
        let when = until.format("%Y-%m-%d %H:%M UTC");
        println!(
            "{} {}",
            "⚠".yellow(),
            if *active {
                format!("'{agent}' is paused until {when}: too many of its calls were refused.")
            } else {
                format!("'{agent}' was paused until {when}: too many of its calls were refused.")
            }
        );
        println!(
            "  What it tried: vaultly audit. End the pause or this notice: vaultly agent unblock '{agent}'. Stop it for good: vaultly agent block '{agent}'"
        );
    }
}

fn set_blocked(name: &str, blocked: bool) {
    let command = if blocked {
        "agent block"
    } else {
        "agent unblock"
    };
    let mut engine = run_as_owner_unlocked(command);
    // Unblocking also ends a pause after repeated refusals.
    let resumed = !blocked
        && match engine.end_pause(&target_context(), name) {
            Ok(resumed) => resumed,
            Err(e) => fail(&e, false),
        };
    match engine.update_owner_policy(|agents| policy::set_blocked(agents, name, blocked)) {
        Ok(changed) if changed || resumed => {}
        Ok(_) => {
            println!(
                "'{name}' is {} blocked.",
                if blocked { "already" } else { "not" }
            );
            return;
        }
        Err(e) => fail(&e, false),
    }
    engine.audit(
        if blocked {
            "POLICY_BLOCK"
        } else {
            "POLICY_UNBLOCK"
        },
        &format!("agent={name}"),
        &target_context(),
    );
    let who = if name == "*" {
        "Every agent".to_string()
    } else {
        format!("'{name}'")
    };
    if blocked {
        println!(
            "{} {who} is blocked. Running servers follow at once.",
            "✓".green()
        );
        println!("  Undo: VAULTLY_HUMAN_MODE=1 vaultly agent unblock '{name}'");
    } else {
        println!("{} {who} has its earlier permissions again.", "✓".green());
    }
}

// ─── Policy: explain, validate, deny ──────────────────────

/// Say whether an operation or MCP tool is allowed, why, and what would
/// change it.
pub fn explain(
    subject: &str,
    vault: Option<&str>,
    target: Option<&str>,
    agent: Option<&str>,
    json: bool,
) {
    let operations = match Operation::parse(subject) {
        Some(operation) => vec![operation],
        None => match capability::find(subject) {
            Some(tool) => tool.operations(),
            None => {
                let known: Vec<&str> = policy::all_operations()
                    .iter()
                    .map(|o| o.as_str())
                    .collect();
                usage_error(&format!(
                    "'{subject}' is neither an operation ({}) nor an MCP tool",
                    known.join(", ")
                ))
            }
        },
    };
    let mut engine = unlock_for_report("policy explain");
    let own = target_context();
    let ctx = match (agent, own.agent_name.as_deref()) {
        (Some(name), Some(me)) if name != me => usage_error(&format!(
            "in agent mode you can ask only about yourself ({me})"
        )),
        (Some(name), _) => CallerContext::agent(name),
        (None, Some(_)) => own.clone(),
        (None, None) => CallerContext::agent(policy::MCP_AGENT),
    };
    let vault = match (vault, target) {
        (Some(vault), _) => vault.to_string(),
        (None, Some(id)) => match engine.deployment_target(&own, id) {
            Ok(target) => target.vault,
            Err(e) => fail(&e, json),
        },
        (None, None) => usage_error("say which vault (--vault) or target (--target) it is about"),
    };
    let name = ctx.agent_name.clone().unwrap_or_default();
    let mut answers = Vec::new();
    for operation in operations {
        match engine.explain_policy(&ctx, operation, &vault, target) {
            Ok(decision) => answers.push((operation, decision)),
            Err(e) => fail(&e, json),
        }
    }
    if json {
        let decisions: Vec<_> = answers
            .iter()
            .map(|(operation, decision)| {
                let mut out = json!(decision);
                out["operation"] = json!(operation.as_str());
                out
            })
            .collect();
        return print_json(&json!({
            "agent": name, "vault": vault, "target": target, "decisions": decisions,
        }));
    }
    if answers.is_empty() {
        println!("{} Every agent may call {subject}.", "✓".green());
    }
    for (operation, decision) in answers {
        let mark = if decision.allowed {
            "✓ allowed".green()
        } else {
            "✗ denied".red()
        };
        println!("{mark}  {}  {}", operation.as_str().bold(), decision.reason);
        if let Some(until) = decision.expires_at.filter(|_| decision.allowed) {
            println!("  Until {until}");
        }
        if decision.allowed {
            continue;
        }
        if decision.approval_can_help {
            println!(
                "  For one time: the agent files a request, you approve it (vaultly approvals)"
            );
        }
        if let Some(command) = decision.owner_command {
            println!("  For good: {command}");
        }
    }
}

/// Check a policy file: does it load, is it sealed, does it say what the
/// owner thinks it says.
pub fn validate(file: Option<&str>, json: bool) {
    require_owner_terminal("policy validate");
    if let Some(file) = file {
        let outcome = std::fs::read(file)
            .map_err(vaultly_core::VaultError::from)
            .and_then(|raw| policy::parse_policy_bytes(&raw, file));
        match outcome {
            Ok(agents) if json => {
                print_json(&json!({ "valid": true, "file": file, "agents": agents.len() }))
            }
            Ok(agents) => println!(
                "{} {file} is a valid policy file with {} entries.",
                "✓".green(),
                agents.len()
            ),
            Err(e) => fail(&e, json),
        }
        return;
    }
    let mut engine = run_as_owner_unlocked("policy validate");
    let findings = match engine.review_policy(&target_context()) {
        Ok(findings) => findings,
        Err(e) => fail(&e, json),
    };
    let warning = engine.owner_policy_warning();
    if json {
        return print_json(&json!({
            "valid": true, "sealWarning": warning, "findings": findings,
        }));
    }
    if let Some(warning) = &warning {
        println!("{} {warning}", "!".yellow());
    }
    for finding in &findings {
        let mark = match finding.severity {
            vaultly_core::review::Severity::Warning => "!".yellow(),
            vaultly_core::review::Severity::Note => "·".dimmed(),
        };
        println!("{mark} {}: {}", finding.agent.bold(), finding.message);
    }
    if findings.is_empty() && warning.is_none() {
        println!(
            "{} The policy loads, is sealed, and has nothing to point out.",
            "✓".green()
        );
    }
}

/// Add or remove a rule that no grant or approval overrides.
pub fn deny(agent: &str, op: &str, vault: Option<&str>, remove: bool) {
    let Some(operation) = Operation::parse(op) else {
        usage_error(&format!("unknown operation '{op}'"));
    };
    let mut engine = run_as_owner_unlocked("policy deny");
    let changed = engine.update_owner_policy(|agents| {
        if remove {
            policy::remove_deny_rule(agents, agent, operation, vault)
        } else {
            policy::deny_operation(agents, agent, operation, vault)
        }
    });
    let place = vault.map_or("every vault".to_string(), |vault| format!("'{vault}'"));
    match changed {
        Ok(true) => {}
        Ok(false) => {
            println!(
                "Nothing to change: there is {} rule against '{op}' for '{agent}' on {place}.",
                if remove { "no" } else { "already a" }
            );
            return;
        }
        Err(e) => fail(&e, false),
    }
    engine.audit(
        if remove {
            "POLICY_DENY_REMOVE"
        } else {
            "POLICY_DENY"
        },
        &format!(
            "agent={agent} op={} vault={}",
            operation.as_str(),
            vault.unwrap_or("*")
        ),
        &target_context(),
    );
    if remove {
        println!(
            "{} Removed the rule against '{op}' for '{agent}' on {place}.",
            "✓".green()
        );
    } else {
        println!(
            "{} '{agent}' may not perform '{op}' on {place}, whatever is granted or approved.",
            "✓".green()
        );
    }
}
