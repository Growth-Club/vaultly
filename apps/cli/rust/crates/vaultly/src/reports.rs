//! Read-only reports: receipts, credential health, outbound copies and the
//! list of agent tools. Names, dates and states only.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use colored::Colorize;
use serde_json::json;
use vaultly_core::capability::{
    Capability, Category, Effect, CAPABILITIES, ERROR_CODES, UNRELEASED,
};
use vaultly_core::engine::health::{CopyState, CredentialHealth, ExpiryState};
use vaultly_core::engine::printable_ident;
use vaultly_core::fingerprint::{parse_fingerprint, Difference, ToolList};
use vaultly_core::receipt::{
    OperationState, Receipt, ReceiptEntry, ReceiptFilter, RetryAdvice, RetryFilter,
};

use crate::{
    agent_mode, engine, exit, fail, hint_agent_view, print_json, quiet, reader, require_unlock,
    target_context, unlock_for_report, usage_error,
};

// ─── Receipts ─────────────────────────────────────────────

#[derive(Args)]
pub struct ReceiptsArgs {
    #[command(subcommand)]
    command: Option<ReceiptsCommand>,
    #[arg(
        short = 'n',
        long,
        default_value_t = 20,
        help = "How many, newest first"
    )]
    limit: usize,
    #[arg(long, default_value_t = 0, help = "Skip this many matching operations")]
    offset: usize,
    #[arg(long, conflicts_with_all = ["limit", "offset"], help = "Count outcomes and retry advice across all matches, without identifiers")]
    summary: bool,
    #[arg(long, help = "Only this agent identity, or `owner`")]
    agent: Option<String>,
    #[arg(long, help = "Only this vault")]
    vault: Option<String>,
    #[arg(long, help = "Only this deployment target")]
    target: Option<String>,
    #[arg(long, help = "Only this operation, e.g. deploy, run, github_sync")]
    operation: Option<String>,
    #[arg(
        long,
        value_parser = OperationState::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        help = "Only this outcome"
    )]
    state: Option<String>,
    #[arg(
        long,
        help = "Only this recorded retry advice: safe, check_first or no_advice"
    )]
    retry: Option<RetryFilter>,
    #[arg(long, value_name = "DURATION", value_parser = crate::access::parse_minutes, help = "Only the last e.g. 30m, 8h or 7d")]
    since: Option<i64>,
    #[arg(long, conflicts_with = "since", value_name = "TIME", value_parser = receipt_time, help = "Include operations starting at or after this RFC 3339 timestamp")]
    from: Option<chrono::DateTime<chrono::Utc>>,
    #[arg(long, value_name = "TIME", value_parser = receipt_time, help = "Only operations starting before this RFC 3339 timestamp")]
    before: Option<chrono::DateTime<chrono::Utc>>,
    #[arg(long, help = "Output as JSON")]
    json: bool,
}

fn receipt_time(raw: &str) -> Result<chrono::DateTime<chrono::Utc>, String> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|time| time.with_timezone(&chrono::Utc))
        .map_err(|_| "use an RFC 3339 timestamp such as 2026-12-31T00:00:00Z".into())
}

#[derive(Subcommand)]
enum ReceiptsCommand {
    /// Show one receipt in full
    Show {
        operation_id: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
}

pub fn receipts(args: ReceiptsArgs) {
    if args.command.is_some() && (args.summary || args.retry.is_some()) {
        usage_error("--summary and --retry cannot be used with receipts show");
    }
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    if !args.summary {
        hint_agent_view("receipts");
    }
    let ctx = reader();
    if let Some(ReceiptsCommand::Show { operation_id, json }) = args.command {
        let filter = ReceiptFilter {
            operation_id: Some(operation_id.clone()),
            ..Default::default()
        };
        let log = match engine.receipts(&ctx, &filter, 1) {
            Ok(log) => log,
            Err(e) => fail(&e, json),
        };
        let Some(entry) = log.entries.first() else {
            eprintln!(
                "{} No operation with that id in the audit log{}.",
                "✗".red(),
                log.history_starts_at
                    .map(|at| format!(", which starts on {at}"))
                    .unwrap_or_default()
            );
            exit(1);
        };
        if json {
            return print_json(entry);
        }
        return print_receipt(entry);
    }
    let filter = ReceiptFilter {
        operation_id: None,
        vault: args.vault,
        target: args.target,
        operation: args.operation,
        caller: args.agent,
        state: args.state.as_deref().and_then(OperationState::parse),
        retry: args.retry,
        since: args.from.or_else(|| {
            args.since
                .map(|minutes| engine.now() - chrono::Duration::minutes(minutes))
        }),
        before: args.before,
        offset: args.offset,
    };
    if args.summary {
        let summary = match engine.receipt_summary(&ctx, &filter) {
            Ok(summary) => summary,
            Err(e) => fail(&e, args.json),
        };
        if args.json {
            return print_json(&summary);
        }
        println!("{summary}");
        return;
    }
    let log = match engine.receipts(&ctx, &filter, args.limit) {
        Ok(log) => log,
        Err(e) => fail(&e, args.json),
    };
    if args.json {
        return print_json(&log);
    }
    if log.total_matches == 0 {
        println!("No matching operations.");
    } else if log.entries.is_empty() {
        println!("No more operations. {} matched.", log.total_matches);
    }
    for entry in &log.entries {
        println!(
            "  {}  {:<11}  {:<20}  {}",
            entry
                .at
                .chars()
                .take(16)
                .collect::<String>()
                .replace('T', " "),
            colored_state(entry.state),
            entry.operation_id.as_deref().unwrap_or("-"),
            entry.summary
        );
        println!("  {:<18}{}", "", format!("by {}", entry.caller).dimmed());
    }
    if let Some(next) = log.next_offset {
        println!(
            "Showing {}–{next} of {}. For the next page, use the same filters with --offset {next}.",
            args.offset + 1,
            log.total_matches
        );
    }
    if !log.chain_intact {
        eprintln!(
            "{} The audit log does not verify, so this list may be incomplete or altered. Run: vaultly audit --verify",
            "⚠".yellow()
        );
    }
    if !quiet() {
        if let Some(at) = &log.history_starts_at {
            println!(
                "\n{}",
                format!("The oldest visible audit entry is from {at}.").dimmed()
            );
        }
    }
}

fn colored_state(state: OperationState) -> colored::ColoredString {
    let text = state.as_str();
    match state {
        OperationState::Succeeded => text.green(),
        OperationState::Submitted | OperationState::Unverified | OperationState::Unknown => {
            text.yellow()
        }
        OperationState::Failed | OperationState::Denied => text.red(),
    }
}

fn print_receipt(entry: &ReceiptEntry) {
    println!("{}  {}", entry.summary.bold(), colored_state(entry.state));
    let Some(receipt) = &entry.receipt else {
        println!("  {:<18} {}", "by", entry.caller);
        println!("  {:<18} {}", "at", entry.at);
        if entry.state == OperationState::Unknown {
            println!(
                "  No outcome was recorded: the process ended before it could write one. Check the provider before you retry."
            );
        }
        return;
    };
    let mut rows = vec![
        ("operation id", receipt.operation_id.clone()),
        ("by", entry.caller.clone()),
        ("vault", receipt.vault.clone()),
    ];
    rows.extend(receipt.target.clone().map(|target| ("target", target)));
    rows.extend(
        receipt
            .details
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone())),
    );
    rows.push((
        "allowed by",
        match &receipt.approval_id {
            Some(id) => format!("approval {id}"),
            None => receipt.allowed_by.as_str().replace('_', " "),
        },
    ));
    rows.push(("started", receipt.started_at.clone()));
    rows.push(("took", format!("{} ms", receipt.duration_ms)));
    rows.extend(
        receipt
            .provider_reference
            .clone()
            .map(|id| ("provider id", id)),
    );
    rows.extend(receipt.url.clone().map(|url| ("url", url)));
    rows.extend(
        receipt
            .verification
            .map(|v| ("verified", v.as_str().replace('_', " "))),
    );
    rows.extend(receipt.error_code.clone().map(|code| ("error code", code)));
    for (name, value) in rows {
        println!("  {name:<18} {value}");
    }
    for check in &receipt.unverified {
        println!("  {} not verified: {check}", "!".yellow());
    }
    if let Some(advice) = retry_advice(receipt) {
        println!("  {advice}");
    }
}

/// Whether it is safe to run the operation again, in words.
pub fn retry_advice(receipt: &Receipt) -> Option<&'static str> {
    match receipt.retry? {
        RetryAdvice::Safe => Some("Safe to run again."),
        RetryAdvice::CheckFirst => Some(
            "The provider may already have acted: check its current state before you run it again.",
        ),
    }
}

// ─── Credential health and copies ─────────────────────────

pub fn health(vault: Option<&str>, all: bool, json: bool) {
    let mut engine = unlock_for_report("health");
    let ctx = target_context();
    let credentials = match engine.credential_health(&ctx, vault) {
        Ok(credentials) => credentials,
        Err(e) => fail(&e, json),
    };
    let traps_used = crate::traps::used(&mut engine, &ctx);
    let pauses = match engine.pauses(&ctx) {
        Ok(pauses) => pauses,
        Err(e) => fail(&e, json),
    };
    if json {
        let mut report = json!({ "credentials": credentials, "pausedAgents": pauses });
        if !ctx.is_agent() {
            report["trapsUsed"] = json!(traps_used.ok());
        }
        return print_json(&report);
    }
    crate::access::warn_paused(&pauses);
    let count = |state| credentials.iter().filter(|c| c.state == state).count();
    println!(
        "{} credential(s): {} expired, {} expiring soon, {} without an expiry date",
        credentials.len(),
        count(ExpiryState::Expired),
        count(ExpiryState::ExpiringSoon),
        count(ExpiryState::NoExpiry),
    );
    crate::traps::warn(&traps_used);
    let urgent =
        |c: &&CredentialHealth| matches!(c.state, ExpiryState::Expired | ExpiryState::ExpiringSoon);
    let shown: Vec<&CredentialHealth> = credentials.iter().filter(|c| all || urgent(c)).collect();
    for credential in &shown {
        let when = expiry_text(credential);
        let when = match credential.state {
            ExpiryState::Expired => when.red(),
            ExpiryState::ExpiringSoon => when.yellow(),
            ExpiryState::Valid => when.normal(),
            ExpiryState::NoExpiry => when.dimmed(),
        };
        let age = credential
            .age_days
            .map(|days| format!(", stored {days} day(s) ago"))
            .unwrap_or_default();
        println!(
            "\n  {}/{}  {when}{}",
            credential.vault,
            credential.key.bold(),
            age.dimmed()
        );
        for user in &credential.used_by {
            println!("    used by {user}");
        }
    }
    if quiet() {
        return;
    }
    if !all && credentials.len() > shown.len() {
        println!("\n{}", "Every credential: vaultly health --all".dimmed());
    }
    if credentials.iter().any(|c| urgent(&c)) {
        println!(
            "\n{}",
            "Get the new value from the provider, then store it with `vaultly add`. Vaultly replaces its own copy only: revoke the old value at the provider, and sync the copies again (vaultly sync status).".dimmed()
        );
    }
}

pub fn expiry_text(credential: &CredentialHealth) -> String {
    expiry_text_at(credential, chrono::Utc::now())
}

fn expiry_text_at(credential: &CredentialHealth, now: chrono::DateTime<chrono::Utc>) -> String {
    if credential.state == ExpiryState::Expired {
        // `days_left` rounds down, which would count a started day as a whole one.
        let expired = credential.expires_at.as_deref();
        return match expired.map(chrono::DateTime::parse_from_rfc3339) {
            Some(Ok(at)) => match now.signed_duration_since(at).num_days() {
                0 => "expired less than a day ago".into(),
                days => format!("expired {days} day(s) ago"),
            },
            _ => "expired (its date cannot be read)".into(),
        };
    }
    match credential.days_left {
        Some(days) => format!("expires in {days} day(s)"),
        None => "no expiry date".into(),
    }
}

pub fn sync_status(json: bool) {
    let mut engine = unlock_for_report("sync status");
    let copies = match engine.copy_status(&target_context()) {
        Ok(copies) => copies,
        Err(e) => fail(&e, json),
    };
    if json {
        return print_json(&json!({ "copies": copies }));
    }
    if copies.is_empty() {
        println!("No copies outside Vaultly are known. A copy is known once a sync rule names it or a sync succeeded.");
        return;
    }
    for copy in &copies {
        let state = match copy.state {
            CopyState::UpToDate => "up to date".green(),
            CopyState::OutOfDate => "out of date".red(),
            CopyState::NoRecord => "never copied, as far as the log shows".yellow(),
            CopyState::SourceMissing => "source deleted from the vault".yellow(),
        };
        println!(
            "  {}/{}  →  {}  {state}",
            copy.vault,
            copy.key.bold(),
            copy.destination
        );
        if let (CopyState::OutOfDate, Some(copied), Some(changed)) =
            (copy.state, &copy.last_copied_at, &copy.source_changed_at)
        {
            println!(
                "    {}",
                format!("copied {copied}, changed {changed}").dimmed()
            );
        }
    }
    if !quiet() {
        println!(
            "\n{}",
            "This compares dates in Vaultly's own log. Providers do not let anyone read a stored secret back, so a change made there is not visible here.".dimmed()
        );
    }
}

/// Exits with 1 when something was found, so that a script can stop.
pub fn scan(root: std::path::PathBuf, json: bool) {
    let mut engine = require_unlock();
    let report = match engine.scan_directory(&root, &target_context()) {
        Ok(report) => report,
        Err(e) => fail(&e, json),
    };
    if json {
        print_json(&json!(report));
    } else {
        // A file name can hold control characters.
        let shown = |name: &str| name.escape_debug().to_string();
        for found in &report.found {
            let line = found.line.map(|l| format!(":{l}")).unwrap_or_default();
            let what = match (&found.key, found.trap) {
                (Some(key), true) => format!("the trap {}/{key}", found.vault),
                (Some(key), false) => format!("{}/{key}", found.vault),
                (None, true) => format!("an earlier value of a trap in {}", found.vault),
                (None, false) => format!("a replaced or deleted value of {}", found.vault),
            };
            println!(
                "{} {}{line}  holds {what}",
                "✗".red(),
                shown(&found.file).bold()
            );
        }
        for file in &report.not_searched {
            println!("{} {}  could not be searched", "⚠".yellow(), shown(file));
        }
        if !report.skipped_directories.is_empty() {
            println!(
                "Left out: {}",
                shown(&report.skipped_directories.join(", "))
            );
        }
        if report.found.is_empty() {
            println!(
                "{} No stored value in the {} files searched.",
                "✓".green(),
                report.files_searched
            );
        } else {
            println!(
                "\nRemove the value from the file. If the file was ever committed or shared, get a new credential from the provider too."
            );
            if report.found.iter().any(|found| found.trap) {
                println!(
                    "{} The value of a trap opens nothing, but no agent gets it from Vaultly. Unless you put it there, something read it in another way. Treat the other credentials of that vault as read too.",
                    "⚠".red()
                );
            }
        }
        if !quiet() {
            println!(
                "{}",
                "This finds values that Vaultly holds and that have 8 characters or more, in the files as they are now. The Git history is not searched.".dimmed()
            );
        }
    }
    if !report.found.is_empty() {
        exit(1);
    }
}

// ─── The agent contract ───────────────────────────────────

pub fn capabilities(json: bool, markdown: bool, verify: Option<&str>) {
    let list = ToolList::current();
    if let Some(saved) = verify {
        return verify_tools(&list, saved, json);
    }
    if markdown {
        return print!(
            "{}### Error codes\n\n{}",
            capabilities_markdown(),
            error_codes_markdown()
        );
    }
    if json {
        let tools: Vec<_> = CAPABILITIES
            .iter()
            .map(|tool| {
                let mut summary = tool.summary();
                summary["fingerprint"] = json!(list.tool(tool.tool));
                summary
            })
            .collect();
        return print_json(&json!({
            "version": env!("CARGO_PKG_VERSION"),
            "fingerprint": list.fingerprint(),
            "tools": tools,
        }));
    }
    for category in Category::ALL {
        println!("\n{}", category.title().bold());
        for tool in CAPABILITIES.iter().filter(|c| c.category == category) {
            let permission = if tool.allowed_in_new_store() {
                "default".green()
            } else {
                permission(tool).yellow()
            };
            println!("  {:<26} {:<28} {permission}", tool.tool, tool.title);
        }
    }
    if !quiet() {
        println!(
            "\n{} tools. \"default\": agents may call it unless you say otherwise. The others name the grant they need{}. A store without a policy file, as older versions made it, also allows `delete`.",
            CAPABILITIES.len(),
            if agent_mode() { "" } else { " (vaultly policy grant)" }
        );
    }
    println!("Fingerprint of this list: {}", list.fingerprint());
}

/// Largest saved list read; ours is far below 1 MiB.
const MAX_LIST_BYTES: u64 = 8 * 1024 * 1024;

fn read_tool_list(file: &str) -> Result<ToolList, String> {
    use std::io::Read;
    let mut text = String::new();
    let opened = std::fs::File::open(file).map_err(|e| e.to_string())?;
    opened
        .take(MAX_LIST_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() as u64 > MAX_LIST_BYTES {
        return Err("it is larger than 8 MiB".into());
    }
    ToolList::parse(&text)
}

/// Compare the tools of this program with a saved list or its fingerprint.
/// Exits with 1 when they differ and with 2 when there is nothing to compare.
fn verify_tools(here: &ToolList, saved: &str, json: bool) {
    let (expected, difference) = match parse_fingerprint(saved) {
        Some(expected) => (expected, None),
        None => match read_tool_list(saved) {
            Ok(list) => (list.fingerprint(), Some(here.difference(&list))),
            Err(e) => usage_error(&format!("cannot compare with '{saved}': {e}")),
        },
    };
    let fingerprint = here.fingerprint();
    let same = expected == fingerprint;
    if json {
        print_json(&json!({
            "matches": same,
            "version": env!("CARGO_PKG_VERSION"),
            "fingerprint": fingerprint,
            "expected": expected,
            "difference": difference,
        }));
    } else if same {
        println!(
            "{} The {} tools of this program are the same as in the saved list.\n  {fingerprint}",
            "✓".green(),
            CAPABILITIES.len()
        );
    } else {
        println!(
            "{} The tools of this program are not the same as in the saved list.\n  here:  {fingerprint}\n  saved: {expected}",
            "✗".red()
        );
        match &difference {
            None => println!(
                "  To see what changed, compare with a saved list instead of a fingerprint."
            ),
            Some(found) => print_difference(found),
        }
    }
    if !same {
        exit(1);
    }
}

/// Names from a saved list may be anything, so they are not printed raw.
fn print_difference(found: &Difference) {
    for tool in &found.changed {
        let fields: Vec<String> = tool.fields.iter().map(|f| printable_ident(f)).collect();
        let fields = match fields.as_slice() {
            [] => String::new(),
            fields => format!(": {}", fields.join(", ")),
        };
        println!("  changed         {}{fields}", printable_ident(&tool.tool));
    }
    for tool in &found.added {
        println!("  only here       {}", printable_ident(tool));
    }
    for tool in &found.removed {
        println!("  only in saved   {}", printable_ident(tool));
    }
}

fn permission(tool: &Capability) -> String {
    tool.operation.map_or("none", |op| op.as_str()).to_string()
}

/// The generated part of the documentation. Tests compare the committed
/// files with this text.
pub fn capabilities_markdown() -> String {
    let mut out = String::new();
    for category in Category::ALL {
        let _ = writeln!(out, "### {}\n", category.title());
        out.push_str("| Tool | What it does | Permission | Changes |\n|---|---|---|---|\n");
        for tool in CAPABILITIES.iter().filter(|c| c.category == category) {
            let mut needs = match tool.operation {
                None => "none".to_string(),
                Some(op) if tool.allowed_in_new_store() => format!("`{}` (default)", op.as_str()),
                Some(op) if tool.allowed_by_default() => {
                    format!("`{}` (default in older stores)", op.as_str())
                }
                Some(op) => format!("`{}`", op.as_str()),
            };
            for (what, op) in tool.also {
                let _ = write!(needs, ", `{}` for {what}", op.as_str());
            }
            if tool.approvable {
                needs.push_str("; or one approval");
            }
            let changes = match (tool.effect, tool.destructive) {
                (Effect::None, _) => "nothing",
                (Effect::Local, false) => "this machine",
                (Effect::Local, true) => "this machine, can remove or replace",
                (Effect::Provider, false) => "the provider",
                (Effect::Provider, true) => "the provider, can remove or replace",
            };
            let since = match tool.since {
                UNRELEASED => " *(unreleased)*",
                env!("CARGO_PKG_VERSION") => concat!(" *(new in ", env!("CARGO_PKG_VERSION"), ")*"),
                _ => "",
            };
            let _ = writeln!(
                out,
                "| `{}`{since} | {} | {needs} | {changes} |",
                tool.tool,
                tool.description.replace('|', "\\|")
            );
        }
        out.push('\n');
    }
    out
}

pub fn error_codes_markdown() -> String {
    let mut out = String::from("| Code | Meaning |\n|---|---|\n");
    for (codes, meaning) in ERROR_CODES {
        let codes: Vec<String> = codes.iter().map(|code| format!("`{code}`")).collect();
        let _ = writeln!(out, "| {} | {meaning} |", codes.join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_summary_uses_filters_without_paging() {
        use clap::Parser;
        let parsed = crate::Cli::try_parse_from([
            "vaultly",
            "receipts",
            "--summary",
            "--since",
            "2h",
            "--state",
            "failed",
            "--retry",
            "check_first",
            "--json",
        ])
        .unwrap();
        let Some(crate::Command::Receipts(args)) = parsed.command else {
            panic!("expected receipts");
        };
        assert!(args.summary && args.json);
        assert_eq!(args.since, Some(120));
        assert_eq!(args.state.as_deref(), Some("failed"));
        assert_eq!(args.retry, Some(RetryFilter::CheckFirst));
        assert!(crate::Cli::try_parse_from(["vaultly", "receipts", "--retry", "invalid"]).is_err());
        for paging in ["--limit", "--offset"] {
            assert!(
                crate::Cli::try_parse_from(["vaultly", "receipts", "--summary", paging, "1"])
                    .is_err()
            );
        }
    }

    #[test]
    fn receipt_list_defaults_to_twenty_without_a_time_window() {
        use clap::Parser;
        let parsed = crate::Cli::try_parse_from(["vaultly", "receipts"]).unwrap();
        let Some(crate::Command::Receipts(args)) = parsed.command else {
            panic!("expected receipts");
        };
        assert_eq!((args.offset, args.limit), (0, 20));
        assert!(!args.summary);
        assert_eq!(args.retry, None);
        assert!(args.since.is_none() && args.from.is_none() && args.before.is_none());
        assert!(crate::Cli::try_parse_from(["vaultly", "receipts", "--offset", "-1"]).is_err());
        assert!(crate::Cli::try_parse_from(["vaultly", "receipts", "--state", "typo"]).is_err());
    }

    #[test]
    fn receipts_accept_an_absolute_interval_or_relative_duration() {
        use clap::Parser;
        let parsed = crate::Cli::try_parse_from([
            "vaultly",
            "receipts",
            "--from",
            "2026-01-01T05:30:00+05:30",
            "--before",
            "2026-01-02T00:00:00Z",
            "--offset",
            "10",
        ])
        .unwrap();
        let Some(crate::Command::Receipts(args)) = parsed.command else {
            panic!("expected receipts");
        };
        assert_eq!(args.from, receipt_time("2026-01-01T00:00:00Z").ok());
        assert_eq!(args.before, receipt_time("2026-01-02T00:00:00Z").ok());
        assert_eq!(args.offset, 10);
        assert!(crate::Cli::try_parse_from([
            "vaultly",
            "receipts",
            "--since",
            "7d",
            "--from",
            "2026-01-01T00:00:00Z",
        ])
        .is_err());
        assert!(
            crate::Cli::try_parse_from(["vaultly", "receipts", "--before", "2026-12-31",]).is_err()
        );
        assert!(crate::Cli::try_parse_from(["vaultly", "receipts", "--since", "7d"]).is_ok());
    }

    #[test]
    fn an_expired_credential_counts_only_whole_days() {
        let now = chrono::Utc::now();
        let text = |expired_for: chrono::Duration| {
            let credential = CredentialHealth {
                vault: "app".into(),
                key: "TOKEN".into(),
                state: ExpiryState::Expired,
                expires_at: Some((now - expired_for).to_rfc3339()),
                days_left: None,
                age_days: None,
                used_by: Vec::new(),
            };
            expiry_text_at(&credential, now)
        };
        let three_days = chrono::Duration::days(3);
        let second = chrono::Duration::seconds(1);
        assert_eq!(text(three_days), "expired 3 day(s) ago");
        assert_eq!(text(three_days + second), "expired 3 day(s) ago");
        assert_eq!(text(three_days - second), "expired 2 day(s) ago");
        assert_eq!(text(second), "expired less than a day ago");
    }
}
