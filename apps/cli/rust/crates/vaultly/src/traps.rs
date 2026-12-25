//! `vaultly trap`: made-up credentials that raise an alarm when an agent uses
//! them, and the warning that other screens show. For the owner only.

use clap::Subcommand;
use colored::Colorize;
use serde_json::json;
use vaultly_core::engine::traps::{Trap, TrapFormat, CREDENTIAL_CALL};
use vaultly_core::{CallerContext, VaultEngine, VaultError};

use crate::{
    block_in_agent_mode, exit, fail, print_json, quiet, read_value_stdin, require_unlock,
    target_context, zeroize_string,
};

/// Uses that `trap list` shows for each trap, the newest ones.
const USES_SHOWN: usize = 10;

#[derive(Subcommand)]
pub enum TrapCommand {
    /// Store a made-up credential that raises an alarm when an agent uses it
    Add {
        vault_name: String,
        #[arg(help = "A new name that looks worth taking, e.g. STRIPE_SECRET_KEY")]
        key: String,
        #[arg(
            long,
            value_parser = TrapFormat::ALL.iter().map(|f| f.id()).collect::<Vec<_>>(),
            help = "What the value looks like (default: what fits the name)"
        )]
        format: Option<String>,
        #[arg(
            long,
            conflicts_with = "format",
            help = "Read the value from stdin, e.g. a canary token that another service watches"
        )]
        value_stdin: bool,
    },
    /// List the traps, and which agent used one, how and when
    List {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Delete a trap and end its warning
    Remove { vault_name: String, key: String },
}

pub fn trap(command: TrapCommand) {
    match command {
        TrapCommand::Add {
            vault_name,
            key,
            format,
            value_stdin,
        } => {
            block_in_agent_mode("trap add");
            let mut engine = require_unlock();
            let value = value_stdin.then(|| zeroize_string(read_value_stdin()));
            let format = format
                .as_deref()
                .and_then(TrapFormat::from_id)
                .unwrap_or_else(|| TrapFormat::for_name(&key));
            let value = value.as_ref().map(|value| value.as_str());
            if let Err(e) = engine.add_trap(&vault_name, &key, format, value, &target_context()) {
                fail(&e, false);
            }
            println!("{} {vault_name}/{key} is a trap now", "✓".green());
            if !quiet() {
                println!(
                    "{}",
                    "Agents see it like any other name. When one uses, changes or deletes it, `vaultly status`, `vaultly health` and the terminal interface warn you.".dimmed()
                );
            }
        }
        TrapCommand::List { json } => {
            block_in_agent_mode("trap list");
            let traps = match require_unlock().traps(&target_context()) {
                Ok(traps) => traps,
                Err(e) => fail(&e, json),
            };
            if json {
                return print_json(&json!({ "traps": traps }));
            }
            list(&traps);
        }
        TrapCommand::Remove { vault_name, key } => {
            block_in_agent_mode("trap remove");
            match require_unlock().remove_trap(&vault_name, &key, &target_context()) {
                Ok(true) => println!(
                    "{} The trap {vault_name}/{key} is gone. What it held is in the trash.",
                    "✓".green()
                ),
                Ok(false) => {
                    eprintln!("{} {vault_name}/{key} is not a trap", "✗".red());
                    exit(1);
                }
                Err(e) => fail(&e, false),
            }
        }
    }
}

/// `2026-12-25T10:00:00.000Z` as `2026-12-25 10:00 UTC`.
fn minute(at: &str) -> String {
    format!("{} UTC", at[..at.len().min(16)].replace('T', " "))
}

fn list(traps: &[Trap]) {
    if traps.is_empty() {
        println!("No traps. Set one: vaultly trap add <VAULT> <KEY>");
        return;
    }
    for trap in traps {
        let state = match trap.uses.len() {
            0 => "not used".green(),
            1 => "USED once".red().bold(),
            n => format!("USED {n} times").red().bold(),
        };
        println!(
            "  {}/{}  {state}  {}",
            trap.vault,
            trap.key.bold(),
            format!("set {}", minute(&trap.since)).dimmed()
        );
        if trap.deleted {
            println!("    It is no longer in the vault. Set it again with trap add, or end the warning with trap remove.");
        }
        if trap.value_replaced {
            println!("    Its value was replaced. If somebody stored a real credential here, remove the trap and store it again.");
        }
        let hidden = trap.uses.len().saturating_sub(USES_SHOWN);
        if hidden > 0 {
            println!("    {hidden} earlier");
        }
        for used in &trap.uses[hidden..] {
            println!("    {}  {}  {}", minute(&used.at), used.agent, used.tool);
        }
    }
    if !quiet() && traps.iter().any(|trap| !trap.uses.is_empty()) {
        println!(
            "\n{}",
            "Nobody has a reason to use a trap. Stop the agent (vaultly agent block <NAME>, or vaultly kill for all of them), then look at what it did (vaultly audit) and at what it had read before: a web page, an issue or a file can carry instructions. Settle the warning with trap add, which sets a new trap, or trap remove.".dimmed()
        );
    }
}

/// The traps that were used. Always none for an agent, which must not learn
/// that there are any; an error when the store is locked.
pub fn used(engine: &mut VaultEngine, ctx: &CallerContext) -> Result<Vec<Trap>, VaultError> {
    if ctx.is_agent() {
        return Ok(Vec::new());
    }
    let mut traps = engine.traps(ctx)?;
    traps.retain(|trap| !trap.uses.is_empty());
    Ok(traps)
}

/// One line about the newest use of a trap.
pub fn alarm(trap: &Trap) -> String {
    let Some(last) = trap.uses.last() else {
        return String::new();
    };
    let more = match trap.uses.len() {
        1 => String::new(),
        n => format!(", {n} calls in all"),
    };
    format!(
        "TRAP USED: {} called {} on {}/{}, {}{more}",
        last.agent,
        last.tool,
        trap.vault,
        trap.key,
        minute(&last.at)
    )
}

/// Print the alarms, if there are any, or that there may be some.
pub fn warn(traps: &Result<Vec<Trap>, VaultError>) {
    let traps = match traps {
        Ok(traps) if traps.is_empty() => return,
        Ok(traps) => traps,
        Err(VaultError::Locked) => {
            println!("  Traps:       not checked while locked. Run: VAULTLY_HUMAN_MODE=1 vaultly trap list");
            return;
        }
        Err(e) => {
            println!("{} The traps could not be checked: {e}", "⚠".yellow());
            return;
        }
    };
    println!();
    for trap in traps {
        println!("{} {}", "⚠".red(), alarm(trap).red().bold());
    }
    println!("  What happened, and what to do: VAULTLY_HUMAN_MODE=1 vaultly trap list");
}

/// Mark the audit entries that are uses of a trap, for the owner.
pub fn mark_entries(traps: &[Trap], entries: &mut [serde_json::Value]) {
    for trap in traps {
        let credential = format!(" credential={}/{}", trap.vault, trap.key);
        for entry in entries.iter_mut() {
            let text = |field: &str| entry[field].as_str().unwrap_or_default();
            if text("action") == CREDENTIAL_CALL
                && text("detail").ends_with(&credential)
                && trap.uses.iter().any(|used| used.at == text("ts"))
            {
                entry["trap"] = json!(true);
            }
        }
    }
}
