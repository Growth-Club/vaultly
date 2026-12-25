//! Vaultly CLI — agent-first encrypted credential manager with Cloudflare integration.
//! Rust port of src/index.ts (clap). All commands route through vaultly_core::VaultEngine
//! for identical audit + policy + encryption behavior.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Set once a signal is ending the process (see `stop_children_on_signal`).
static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Every exit path flushes the agent-mode output scrubber first (see
/// `install_agent_output_scrub`), so no buffered line is lost or skipped.
fn exit(code: i32) -> ! {
    // The command sees its child die before the signal handler is done. Its own
    // status would hide the interruption, so the handler ends the process.
    while INTERRUPTED.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::park();
    }
    exit_now(code)
}

fn exit_now(code: i32) -> ! {
    vaultly_core::output_guard::finish();
    std::process::exit(code)
}

/// Restores stdout/stderr on normal return and on unwinding panics.
struct OutputScrubGuard;

impl Drop for OutputScrubGuard {
    fn drop(&mut self) {
        vaultly_core::output_guard::finish();
    }
}

/// Agent mode has no MCP-style final response boundary, so after an unlock
/// route the process's stdout/stderr through a scrubber built from every
/// value of every vault (current, history, trash) and any master-password
/// copy (3.12). Fails closed: if the redaction set cannot be built (a vault
/// does not decode), nothing is printed beyond a fixed error.
fn install_agent_output_scrub(engine: &mut VaultEngine) {
    if !agent_mode() {
        return;
    }
    let values = match engine.redaction_values() {
        Ok(values) => values,
        Err(_) => {
            eprintln!(
                "{} A vault, history or trash file could not be decoded, so agent-mode output cannot be scrubbed safely. The owner should run `vaultly doctor`.",
                "✗".red()
            );
            exit(1);
        }
    };
    if let Err(e) = vaultly_core::output_guard::install(&values) {
        eprintln!(
            "{} Could not install the agent-mode output scrubber: {e}",
            "✗".red()
        );
        exit(1);
    }
}

use clap::{CommandFactory, Parser, Subcommand};
use colored::Colorize;
use serde_json::{Map, Value};
use vaultly_core::keychain;
use vaultly_core::master_password;
use vaultly_core::{CallerContext, DeploymentProvider, DeploymentTarget, VaultEngine, VaultError};

mod access;
mod activity;
mod clients;
mod demo;
#[cfg(test)]
mod docs;
mod phone;
mod projects;
mod prompt;
mod reports;
mod traps;
#[cfg(unix)]
mod tui;

/// `VAULTLY_HUMAN_MODE=1` (or the legacy `VAULTLY_AGENT_MODE=0`) asks for
/// owner mode. On its own it proves nothing: see [`agent_mode`].
fn human_requested() -> bool {
    std::env::var("VAULTLY_HUMAN_MODE").as_deref() == Ok("1")
        || std::env::var("VAULTLY_AGENT_MODE").as_deref() == Ok("0")
}

/// Whether `--value-stdin` appears among the command's own options (before
/// any `--` separator, after which arguments belong to a child command).
fn value_stdin_requested<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    args.into_iter()
        .map(|a| a.as_ref().to_owned())
        .take_while(|a| a != "--")
        .any(|a| a == "--value-stdin")
}

/// The process has a controlling terminal a person can type into.
fn has_controlling_terminal() -> bool {
    #[cfg(unix)]
    {
        std::fs::File::open("/dev/tty")
            .map(|tty| tty.is_terminal())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// An owner is at a terminal. Normally stdin must be that terminal; with
/// `--value-stdin`, stdin carries the credential instead, so presence (and
/// every confirmation prompt) uses the controlling terminal.
fn owner_terminal_present() -> bool {
    static PRESENT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *PRESENT.get_or_init(|| {
        std::io::stdin().is_terminal()
            || (value_stdin_requested(std::env::args_os().skip(1)) && has_controlling_terminal())
    })
}

/// Set once an owner answers for this process at the terminal. The process
/// ends if the answer turns out wrong.
static OWNER_PRESENT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The engine that [`block_in_agent_mode`] unlocked with a typed password,
/// for the command that follows. It must not ask a second time.
static OWNER_ENGINE: std::sync::Mutex<Option<VaultEngine>> = std::sync::Mutex::new(None);

fn take_owner_engine() -> Option<VaultEngine> {
    OWNER_ENGINE.lock().ok()?.take()
}

fn agent_mode() -> bool {
    if OWNER_PRESENT.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    static MODE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *MODE.get_or_init(|| {
        if !human_requested() {
            return true;
        }
        // An environment variable alone is not a human identity. Owner
        // operations require an unexpired approval minted by `vaultly human
        // approve` (with the master password typed at the terminal) for this
        // store, plus a real terminal.
        if test_hooks::non_tty_human_allowed() {
            return false;
        }
        // Check the terminal first so a non-interactive caller never triggers
        // a credential-store lookup.
        !owner_terminal_present() || !matches!(approval_state(), ApprovalState::Valid(_))
    })
}

fn non_interactive() -> bool {
    agent_mode() || !owner_terminal_present()
}

fn block_in_agent_mode(command_name: &str) {
    if owner_asks() {
        // The typed master password is the proof `human approve` asks for
        // too; that command only saves typing it again for a while.
        let engine = run_as_owner_unlocked(command_name);
        *OWNER_ENGINE.lock().expect("one thread") = Some(engine);
        return;
    }
    if agent_mode() {
        let reason = if human_requested() {
            "VAULTLY_HUMAN_MODE=1 is set, but there is no interactive terminal (stdin, or the controlling terminal with --value-stdin)."
        } else {
            "Agents cannot read stored values or administer Vaultly. They use `vaultly mcp`, or `vaultly deploy <target>`."
        };
        eprintln!(
            "{} '{command_name}' is blocked in agent mode.\n  {reason}\n  An owner runs it at a terminal, and types the master password:\n    VAULTLY_HUMAN_MODE=1 vaultly {command_name}",
            "✗".red()
        );
        exit(1);
    }
    // Require a live owner confirmation for human-only commands. Only test
    // builds (feature `test-hooks`) can opt out.
    if !test_hooks::non_tty_human_allowed()
        && !prompt::prompt_confirm(&format!("Confirm owner operation: {command_name}?"))
    {
        eprintln!("{} Cancelled.", "✗".red());
        exit(1);
    }
}

/// Record that an agent named one credential in `command`, which it may not
/// use. The command is refused before anything is unlocked, whether or not the
/// credential exists.
fn note_refused_call(command: &str, vault: &str, key: &str) {
    if !agent_mode() || owner_asks() {
        return;
    }
    let mut engine = VaultEngine::new(None);
    if engine.is_initialized() {
        let command = format!("vaultly {command}");
        let noted = engine.note_credential_call(&target_context(), &command, vault, key, false);
        if let Err(e) = noted {
            eprintln!("⚠ Vaultly: failed to write audit entry: {e}");
        }
    }
}

/// Refuse `command` unless an owner asked for it at a terminal.
fn require_owner_terminal(command: &str) {
    if !agent_mode() || (human_requested() && owner_terminal_present()) {
        return;
    }
    eprintln!(
        "{} '{command}' is blocked in agent mode. An owner runs it at a terminal:\n    VAULTLY_HUMAN_MODE=1 vaultly {command}",
        "✗".red()
    );
    exit(1);
}

/// Start an owner command that can only take access away. The owner confirms
/// it at the terminal; no password, so that it works in a hurry.
fn run_as_owner(command: &str) {
    require_owner_terminal(command);
    if !test_hooks::non_tty_human_allowed()
        && !prompt::prompt_confirm(&format!("Confirm owner operation: {command}?"))
    {
        eprintln!("{} Cancelled.", "✗".red());
        exit(1);
    }
    OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Unlock for an owner command that changes what agents may do. The master
/// password, typed now at the terminal, is the proof. `human approve` asks
/// for the same proof, so it is not needed first.
fn run_as_owner_unlocked(command: &str) -> VaultEngine {
    require_owner_terminal(command);
    // Before the unlock, so that the engine is set up as the owner's. A wrong
    // password ends the process.
    OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
    require_owner_unlock()
}

/// Print one JSON document on stdout.
fn print_json(value: &impl serde::Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).expect("plain data serializes")
    );
}

/// Unlock for a report that an owner sees in full and an agent only as far
/// as it concerns the agent itself.
fn unlock_for_report(command: &str) -> VaultEngine {
    if owner_asks() {
        return run_as_owner_unlocked(command);
    }
    hint_agent_view(command);
    require_unlock()
}

/// Tell a person at a terminal that they get an agent's view of `command`.
fn hint_agent_view(command: &str) {
    if agent_mode() && !human_requested() && owner_terminal_present() && !quiet() {
        eprintln!(
            "{}",
            format!(
                "This is what the agent identity '{}' sees. As the owner: VAULTLY_HUMAN_MODE=1 vaultly {command}",
                vaultly_core::policy::CLI_AGENT
            )
            .dimmed()
        );
    }
}

/// An owner at the terminal asked for owner mode but has not proven it.
fn owner_asks() -> bool {
    agent_mode() && human_requested() && owner_terminal_present()
}

/// Whose approval requests, receipts, audit entries and permissions to show.
/// An owner at the terminal sees all of them without a password: they hold
/// names, never a value, and showing them decides nothing.
fn reader() -> CallerContext {
    if owner_asks() {
        CallerContext::owner().clone()
    } else {
        target_context()
    }
}

/// Report an error the way the caller reads it, and exit.
fn fail(error: &VaultError, json: bool) -> ! {
    if json || agent_mode() {
        println!(
            "{}",
            serde_json::json!({
                "status": "failed", "error": error.to_string(), "code": error.code(),
            })
        );
    } else {
        eprintln!("{} {error}", "✗".red());
    }
    exit(1);
}

/// Report a mistake in the command line, and exit.
fn usage_error(message: &str) -> ! {
    eprintln!("{} {message}", "✗".red());
    exit(2);
}

/// Report a failed deployment or script, with its receipt, and exit.
fn fail_target(
    engine: &mut VaultEngine,
    id: &str,
    script: Option<&str>,
    error: &VaultError,
    json: bool,
) -> ! {
    let mut out = serde_json::json!({ "target": id });
    if let Some(script) = script {
        out["script"] = script.into();
    }
    fail_operation(engine, out, error, json)
}

/// Report a failed operation, with its receipt, and exit. `out` says what it
/// was about.
fn fail_operation(engine: &mut VaultEngine, mut out: Value, error: &VaultError, json: bool) -> ! {
    let receipt = engine.take_last_receipt();
    let denial = engine.take_last_denial();
    if json || agent_mode() {
        out["status"] = "failed".into();
        out["error"] = error.to_string().into();
        out["code"] = error.code().into();
        for (field, value) in [
            ("denial", denial.map(|d| serde_json::json!(d))),
            ("receipt", receipt.map(|r| serde_json::json!(r))),
        ] {
            if let Some(value) = value {
                out[field] = value;
            }
        }
        println!("{out}");
    } else {
        eprintln!("{} {error}", "✗".red());
        if let Some(receipt) = receipt {
            if let Some(advice) = reports::retry_advice(&receipt) {
                eprintln!("  {advice}");
            }
            eprintln!("  Receipt: vaultly receipts show {}", receipt.operation_id);
        }
    }
    exit(1);
}

/// The MCP tool and arguments that match a command line, for an approval
/// request. Only commands the agent-mode CLI runs and an owner can approve.
fn approvable_call(command: &[String]) -> Result<(&'static str, Value), String> {
    let line = std::iter::once("vaultly".to_string()).chain(command.iter().cloned());
    let parsed = Cli::try_parse_from(line).map_err(|e| {
        let text = e.to_string();
        format!(
            "'vaultly {}' is not a valid command: {}",
            command.join(" "),
            text.lines().next().unwrap_or_default()
        )
    })?;
    Ok(match parsed.command {
        Some(Command::Deploy { target, .. }) => {
            ("deploy_target", serde_json::json!({ "targetId": target }))
        }
        Some(Command::Exec { target, script, .. }) => (
            "deploy_target_exec",
            serde_json::json!({ "targetId": target, "script": script }),
        ),
        Some(Command::Cf {
            sub:
                CfCommand::SyncGithubSecret {
                    from_vault,
                    from_key,
                    repo,
                    secret,
                    env,
                    ..
                },
        }) => (
            "github_secret_sync",
            serde_json::json!({
                "sourceVault": from_vault, "sourceKey": from_key, "repo": repo,
                "secretName": secret, "environment": env,
            }),
        ),
        Some(Command::Cf {
            sub:
                CfCommand::SyncVercelEnv {
                    from_vault,
                    from_key,
                    project,
                    env,
                    target,
                    team,
                    ..
                },
        }) => (
            "vercel_env_sync",
            serde_json::json!({
                "sourceVault": from_vault, "sourceKey": from_key, "project": project,
                "env": env, "target": vercel_target(target), "teamId": team,
            }),
        ),
        Some(Command::Sync {
            sub:
                SyncCommand::Copy {
                    from_vault,
                    from_key,
                    to,
                    name,
                    env,
                    ..
                },
        }) => (
            "secret_copy",
            serde_json::json!({
                "sourceVault": from_vault, "sourceKey": from_key, "destination": to,
                "name": name, "environment": env,
            }),
        ),
        Some(Command::Rotate {
            vault_name,
            secret_key: Some(key),
            at_provider: Some(role),
            also,
            ..
        }) => (
            "secret_rotate_provider",
            serde_json::json!({
                "vaultName": vault_name, "role": role, "keys": ([vec![key], also].concat()),
            }),
        ),
        _ => {
            return Err(
                "an owner can approve these commands one by one: deploy, exec, rotate --at-provider, sync copy, cf sync-github-secret, cf sync-vercel-env"
                    .into(),
            )
        }
    })
}

/// The Vercel environment to copy to. Older scripts omit it and mean
/// production, so that still works, but never silently.
fn vercel_target(target: Option<String>) -> String {
    target.unwrap_or_else(|| {
        eprintln!(
            "{} No --target, so this is for production. Say so with --target production: a later version will require it.",
            "⚠".yellow()
        );
        "production".into()
    })
}

/// Set once from the global `--quiet`/`-q` flag before any command runs.
static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether `--quiet`/`-q` was requested: suppress decorative and advisory
/// output (headers, banners, next-step hints). Data and errors still print.
fn quiet() -> bool {
    QUIET.load(std::sync::atomic::Ordering::Relaxed)
}

/// Longest accepted `--ttl`: 100 years. Larger values would overflow the
/// timestamp arithmetic.
const MAX_TTL_SECS: u64 = 100 * 366 * 24 * 60 * 60;

/// RFC 3339 expiry `secs` seconds from now. Exits instead of silently
/// dropping an expiry that cannot be represented.
fn expiry_from_ttl(secs: u64) -> String {
    let expiry = i64::try_from(secs)
        .ok()
        .and_then(chrono::TimeDelta::try_seconds)
        .and_then(|delta| chrono::Utc::now().checked_add_signed(delta));
    match expiry {
        Some(t) => t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        None => {
            eprintln!("{} --ttl {secs} is out of range.", "✗".red());
            exit(1);
        }
    }
}

/// Warn (unless quiet) that a credential arrived on the command line, where
/// shell history and other local processes can see it.
fn warn_argv_secret(flag: &str) {
    if !quiet() {
        eprintln!(
            "{} {flag} on the command line is visible in shell history and to other local processes. Omit it to use the hidden prompt, or use --value-stdin where offered.",
            "⚠".yellow()
        );
    }
}

/// Read one secret value from stdin (up to the first newline) for the
/// `--value-stdin` flags. Empty input is refused.
fn read_value_stdin() -> String {
    let mut line = String::new();
    if let Err(e) = std::io::stdin().lock().read_line(&mut line) {
        eprintln!("{} Could not read the value from stdin: {e}", "✗".red());
        exit(1);
    }
    let value = line.trim_end_matches(['\r', '\n']).to_string();
    if value.is_empty() {
        eprintln!("{} No value on stdin; nothing was changed.", "✗".red());
        exit(1);
    }
    value
}

// ─── owner approval token ──────────────────────────────────

/// MAC purpose for owner approvals (separate from policy seals).
const APPROVAL_MAC_PURPOSE: &str = "human-approval";
const DEFAULT_APPROVAL_MINUTES: u64 = 15;
const MAX_APPROVAL_MINUTES: u64 = 24 * 60;

/// The owner approval stored in the OS credential store: a MAC (keyed from
/// the vault key) over the store it is for and its validity window.
#[derive(serde::Serialize, serde::Deserialize)]
struct HumanApproval {
    v: u32,
    scope: String,
    issued_at: String,
    expires_at: String,
    mac: String,
}

impl HumanApproval {
    fn signed_data(&self) -> String {
        format!(
            "v{}\n{}\n{}\n{}",
            self.v, self.scope, self.issued_at, self.expires_at
        )
    }
}

enum ApprovalState {
    Absent,
    Expired(String),
    OtherStore,
    Legacy,
    Valid(HumanApproval),
}

/// The store this process operates on, canonicalized when possible.
fn approval_scope() -> String {
    let dir = vaultly_core::vault::VaultStore::new().dir().clone();
    std::fs::canonicalize(&dir)
        .unwrap_or(dir)
        .to_string_lossy()
        .into_owned()
}

/// Parse and time-check the stored approval (no key needed). Its MAC is
/// verified after unlock by [`verify_approval_after_unlock`].
fn approval_state() -> ApprovalState {
    let Some(raw) = keychain::get_human_approval() else {
        return ApprovalState::Absent;
    };
    let Ok(approval) = serde_json::from_str::<HumanApproval>(&raw) else {
        return ApprovalState::Legacy;
    };
    if approval.v != 1 {
        return ApprovalState::Legacy;
    }
    if approval.scope != approval_scope() {
        return ApprovalState::OtherStore;
    }
    match chrono::DateTime::parse_from_rfc3339(&approval.expires_at) {
        Ok(expires) if expires > chrono::Utc::now() => ApprovalState::Valid(approval),
        _ => ApprovalState::Expired(approval.expires_at),
    }
}

/// Owner mode was granted on the strength of the stored approval: now that
/// the vault key is available, check that the approval was minted with it.
/// A forged approval (any same-user process can write the credential store)
/// ends the process.
fn verify_approval_after_unlock(engine: &mut VaultEngine) {
    let owner_answered = OWNER_PRESENT.load(std::sync::atomic::Ordering::Relaxed);
    if owner_answered || agent_mode() || test_hooks::non_tty_human_allowed() {
        return;
    }
    let ApprovalState::Valid(approval) = approval_state() else {
        eprintln!("{} The owner approval is no longer valid. Run: VAULTLY_HUMAN_MODE=1 vaultly human approve", "✗".red());
        exit(1);
    };
    match engine.verify_owner_mac(
        APPROVAL_MAC_PURPOSE,
        approval.signed_data().as_bytes(),
        &approval.mac,
    ) {
        Ok(true) => {}
        _ => {
            eprintln!(
                "{} The stored owner approval was not minted with this vault's key; it was revoked.\n  Run at a terminal: VAULTLY_HUMAN_MODE=1 vaultly human approve",
                "✗".red()
            );
            let _ = keychain::delete_human_approval();
            exit(1);
        }
    }
}

/// Test-only escape hatches. They are compiled in only with the non-default
/// `test-hooks` feature, which the integration tests enable; release builds
/// have no environment variable that skips the owner checks.
mod test_hooks {
    /// `VAULTLY_ALLOW_NON_TTY_HUMAN=1` lets an isolated test harness drive
    /// human-only commands without an approval credential or a terminal.
    #[cfg(feature = "test-hooks")]
    pub fn non_tty_human_allowed() -> bool {
        std::env::var("VAULTLY_ALLOW_NON_TTY_HUMAN").as_deref() == Ok("1")
    }

    #[cfg(not(feature = "test-hooks"))]
    pub fn non_tty_human_allowed() -> bool {
        false
    }

    /// `VAULTLY_TEST_PROVIDER=http://127.0.0.1:<port>` replaces Cloudflare
    /// and Vercel with a fake, and `VAULTLY_TEST_PROGRAMS=<dir>` replaces
    /// `npm`, `npx` and `gh`.
    pub fn use_fake_provider(_engine: &mut vaultly_core::VaultEngine) {
        #[cfg(feature = "test-hooks")]
        if let Ok(url) = std::env::var("VAULTLY_TEST_PROVIDER") {
            _engine
                .use_fake_provider(
                    &url,
                    std::env::var_os("VAULTLY_TEST_PROGRAMS").map(Into::into),
                )
                .expect("VAULTLY_TEST_PROVIDER");
        }
    }
}

/// Stop credentialed children (deploy, exec, run) when the CLI receives
/// SIGINT, SIGTERM or SIGHUP. Destructors do not run when a signal ends the
/// process, so without this the child would keep running with its injected
/// credentials after the CLI is gone. Exits with the conventional status.
fn stop_children_on_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        for (kind, code) in [
            (SignalKind::interrupt(), 130),
            (SignalKind::terminate(), 143),
            (SignalKind::hangup(), 129),
        ] {
            match signal(kind) {
                Ok(mut stream) => {
                    tokio::spawn(async move {
                        if stream.recv().await.is_some() {
                            INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
                            let stopped = vaultly_core::engine::terminate_child_process_groups(
                                std::time::Duration::from_secs(2),
                            );
                            if stopped > 0 {
                                eprintln!(
                                    "{} Interrupted; stopped {stopped} child process group(s).",
                                    "✗".red()
                                );
                            }
                            exit_now(code);
                        }
                    });
                }
                Err(e) => eprintln!(
                    "{} Could not install a signal handler ({e}); an interrupted child may keep running.",
                    "⚠".yellow()
                ),
            }
        }
    }
}

fn engine() -> VaultEngine {
    let mut engine = VaultEngine::new(None);
    // Owner-managed grants first (`agent-policy.json` in the vault dir). Its
    // seal is verified after unlock; until then it can only narrow the
    // default. Fail closed: a malformed or unsafe policy must never fall
    // back to the broad built-in default.
    if let Err(e) = engine.load_default_policy_file() {
        eprintln!("{} Failed to load agent policy file: {}", "✗".red(), e);
        exit(1);
    }
    if agent_mode() {
        // The agent controls this process's environment: the owner's extra
        // executable directories cannot be chosen by it, and its rate limit
        // is shared across invocations through the store.
        engine.ignore_trusted_path_env();
        engine.persist_rate_limits();
        // Nor can it route provider tokens through a proxy of its choosing.
        vaultly_core::engine::ignore_env_proxies();
    }
    // VAULTLY_AGENT_POLICY can only narrow the owner's grants.
    if let Err(e) = engine.load_policy_restrictions_from_env() {
        eprintln!("{} Failed to load VAULTLY_AGENT_POLICY: {}", "✗".red(), e);
        exit(1);
    }
    test_hooks::use_fake_provider(&mut engine);
    engine
}

/// Print the owner-policy integrity warning once, after unlock.
fn warn_owner_policy(engine: &VaultEngine) {
    if let Some(warning) = engine.owner_policy_warning() {
        if !quiet() {
            eprintln!("{} {}", "⚠".yellow(), warning);
        }
    }
}

fn require_unlock() -> VaultEngine {
    if let Some(engine) = take_owner_engine() {
        return engine;
    }
    if owner_asks() {
        // Without this the owner's own command would run as `cli-agent`.
        return run_as_owner_unlocked("this command");
    }
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let ctx = target_context();

    // Non-interactive credentials are tried before prompting. This makes the
    // CLI behave like MCP/server while preserving the human fallback prompt.
    // Try both sources so a stale env var does not prevent a valid Keychain
    // unlock, and never pass either value to a child process.
    let mut candidates = Vec::new();
    let mut empty_env = false;
    if let Some(password) = master_password::env_password() {
        if password.is_empty() {
            empty_env = true;
        } else {
            candidates.push((true, password));
        }
    }
    if let Some(password) = keychain::get_from_keychain() {
        candidates.push((false, zeroize_string(password)));
    }
    let mut rejected_env = false;
    let mut rejected_store = false;
    let mut store_error = false;
    for (from_env, password) in candidates {
        match engine.unlock_as(&password, &ctx) {
            Ok(()) => {
                verify_approval_after_unlock(&mut engine);
                warn_owner_policy(&engine);
                install_agent_output_scrub(&mut engine);
                return engine;
            }
            Err(VaultError::WrongPassword) => {
                if from_env {
                    rejected_env = true;
                } else {
                    rejected_store = true;
                }
            }
            Err(VaultError::Policy(msg)) => {
                // Killswitch: agents cannot unlock until the owner re-opens.
                eprintln!("{} {}", "✗".red(), msg);
                exit(1);
            }
            Err(_) => store_error = true,
        }
    }
    if store_error {
        eprintln!("{} Vault store could not be read or unlocked. Check its configuration and permissions with `vaultly doctor`; no password value was printed.", "✗".red());
        exit(1);
    }
    if non_interactive() {
        let detail = if rejected_env {
            "VAULTLY_MASTER_PASSWORD was rejected for this vault. Use the original master password for the selected store."
        } else if rejected_store {
            "The OS credential-store password was rejected for this vault. The owner must update that store's saved master password."
        } else if empty_env {
            "VAULTLY_MASTER_PASSWORD is empty. No password was supplied; use the owner-facing hidden prompt or a configured OS credential store."
        } else {
            keychain::unlock_setup_hint()
        };
        eprintln!(
            "{} Non-interactive unlock unavailable. {}",
            "✗".red(),
            detail
        );
        exit(1);
    }

    let password = prompt::prompt_password("🔑 Master password: ");
    if engine.unlock(&password).is_err() {
        eprintln!("{} Wrong master password.", "✗".red());
        exit(1);
    }
    verify_approval_after_unlock(&mut engine);
    warn_owner_policy(&engine);
    engine
}

/// Unlock for value-revealing or policy-changing owner commands (`get`,
/// `env`, `export`, `run`, `backup`, `policy grant/revoke/seal`, `unlock`,
/// `human approve`). The master password must be typed at the terminal
/// (`/dev/tty`); it is never taken from the OS credential store or the
/// environment, so a same-user process that can drive a pseudo-terminal
/// still needs to know the password. Test builds (`test-hooks`) fall back
/// to the normal unlock.
fn require_owner_unlock() -> VaultEngine {
    if test_hooks::non_tty_human_allowed() {
        return require_unlock();
    }
    if let Some(engine) = take_owner_engine() {
        return engine;
    }
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let password = match prompt::prompt_tty_password(
        "🔑 Master password (typed; required for this owner command): ",
    ) {
        Some(p) if !p.is_empty() => zeroize_string(p),
        _ => {
            eprintln!(
                "{} This owner command needs the master password typed at an interactive terminal.",
                "✗".red()
            );
            exit(1);
        }
    };
    if engine.unlock(&password).is_err() {
        eprintln!("{} Wrong master password.", "✗".red());
        exit(1);
    }
    verify_approval_after_unlock(&mut engine);
    warn_owner_policy(&engine);
    engine
}

/// Unlock from `VAULTLY_MASTER_PASSWORD` or the OS credential store, for views
/// that also work while locked. Says whether the engine is unlocked now.
fn unlock_without_asking(engine: &mut VaultEngine) -> bool {
    let ctx = target_context();
    engine.is_unlocked()
        || master_password::env_password()
            .is_some_and(|password| engine.unlock_as(&password, &ctx).is_ok())
        || keychain::get_from_keychain()
            .map(zeroize_string)
            .is_some_and(|password| engine.unlock_as(&password, &ctx).is_ok())
}

/// The master password for a command that needs the password itself. Without
/// an owner approval on file, only a typed one will do.
fn owner_password(prompt: &str) -> master_password::Secret {
    master_password::env_password()
        .filter(|password| !password.is_empty() && !agent_mode())
        .unwrap_or_else(|| zeroize_string(prompt::prompt_password(prompt)))
}

fn zeroize_string(value: String) -> master_password::Secret {
    master_password::Secret::new(value)
}

/// Quote a value as one POSIX shell word (`'…'`, safe for `eval`).
fn shell_quote(value: &str) -> String {
    vaultly_core::env_names::shell_single_quote(value)
}

/// Shell `export` line for a key, or why it cannot be emitted. Only plain
/// identifiers are ever interpolated into shell code; sensitive identifiers
/// only when the owner named them explicitly.
fn export_line(key: &str, value: &str, named: bool) -> Result<String, &'static str> {
    use vaultly_core::env_names::{is_shell_identifier, withheld_reason};
    if !is_shell_identifier(key) {
        return Err("not a shell identifier");
    }
    if !named {
        if let Some(reason) = withheld_reason(key) {
            return Err(reason);
        }
    }
    Ok(format!("export {}={}", key, shell_quote(value)))
}

fn parse_key_list(keys: Option<&str>) -> Option<Vec<String>> {
    keys.map(|s| {
        s.split(',')
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect()
    })
}

#[derive(Parser)]
#[command(
    name = "vaultly",
    version = env!("CARGO_PKG_VERSION"),
    about = "🔐 Agent-first encrypted credential manager with Cloudflare integration"
)]
struct Cli {
    #[arg(
        long,
        global = true,
        help = "Disable colored output (also honors NO_COLOR env var)"
    )]
    no_color: bool,
    #[arg(
        short,
        long,
        global = true,
        help = "Suppress decorative/advisory output"
    )]
    quiet: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[cfg(unix)]
#[derive(Subcommand)]
enum BrokerCommand {
    /// Serve MCP on a socket. Run it as the user that owns the store
    Serve {
        #[arg(long, value_name = "PATH", help = "Where to create the socket")]
        socket: std::path::PathBuf,
        #[arg(
            long = "agent",
            value_name = "NAME=UID",
            required = true,
            value_parser = vaultly_mcp::broker::parse_agent,
            help = "Policy identity for connections from an OS user (repeatable)"
        )]
        agents: Vec<(u32, String)>,
    },
    /// Join an agent's MCP client (stdio) to a broker. Builds here what the agent deploys
    Connect {
        #[arg(long, value_name = "PATH", help = "The broker's socket")]
        socket: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum Command {
    /// Browse local vault metadata and connected Platform status in a terminal
    #[cfg(unix)]
    Tui,
    /// Initialize Vaultly with a master password
    Init,
    /// Add or update a secret in a vault. Without --value the value is read
    /// from a hidden prompt (or stdin with --value-stdin).
    Add {
        vault_name: String,
        #[arg(
            value_name = "KEY",
            required_unless_present = "key",
            help = "Secret name (e.g. CLOUDFLARE_API_TOKEN)"
        )]
        secret_key: Option<String>,
        #[arg(
            short,
            long,
            conflicts_with = "secret_key",
            help = "Secret name (alias for the positional KEY)"
        )]
        key: Option<String>,
        #[arg(
            short,
            long,
            help = "Secret value (visible in shell history and the process list; prefer the prompt or --value-stdin)"
        )]
        value: Option<String>,
        #[arg(
            long,
            conflicts_with = "value",
            help = "Read the value from the first line of stdin"
        )]
        value_stdin: bool,
        #[arg(
            long,
            conflicts_with = "expires",
            value_parser = clap::value_parser!(u64).range(1..=MAX_TTL_SECS),
            help = "Expire the secret this many seconds from now"
        )]
        ttl: Option<u64>,
        #[arg(long, help = "Explicit RFC 3339 expiry timestamp")]
        expires: Option<String>,
    },
    /// Get a secret value (blocked in agent mode)
    Get {
        vault_name: String,
        secret_key: String,
        #[arg(long, help = "Print as a shell-safe export statement")]
        export: bool,
    },
    /// List all vaults, or keys in a specific vault
    List {
        vault_name: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Delete a secret key, or an entire vault if no key given
    Delete {
        vault_name: String,
        secret_key: Option<String>,
    },
    /// Output shell export statements for a vault (blocked in agent mode).
    /// Keys that are not shell identifiers, or that name code-executing
    /// variables (NODE_OPTIONS, BASH_ENV, LD_*, ...), are skipped unless named
    /// with --keys.
    Env {
        vault_name: String,
        #[arg(
            long,
            help = "Only emit these keys (comma-separated); naming a sensitive key here is the owner override"
        )]
        keys: Option<String>,
    },
    /// Manage soft-deleted (trashed) secrets
    Trash {
        #[command(subcommand)]
        sub: TrashCommand,
    },
    /// Connect to the Vaultly platform (vaultly-platform)
    Platform {
        #[command(subcommand)]
        sub: PlatformCommand,
    },
    /// Show version history for a credential (metadata only; no values)
    History {
        vault_name: String,
        secret_key: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Restore a previous version of a credential (human-only)
    Rollback {
        vault_name: String,
        secret_key: String,
        #[arg(long, help = "Version index from `vaultly history` (0-based)")]
        version: usize,
    },
    /// Compare two vaults' credential key sets and metadata (read-only; no values)
    Diff {
        vault_a: String,
        vault_b: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Run a command with secrets from a vault injected as environment variables
    /// (human-only; agents must use approved deploy/exec flows).
    Run {
        vault_name: String,
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Command and arguments to run"
        )]
        command: Vec<String>,
        #[arg(long, help = "Working directory")]
        cwd: Option<String>,
        #[arg(long, help = "Timeout in milliseconds")]
        timeout: Option<u64>,
        #[arg(long, help = "Only inject these keys (comma-separated)")]
        keys: Option<String>,
    },
    /// Import secrets from a file (.env, .json, .yaml, .csv, or encrypted export)
    Import {
        file: String,
        #[arg(long, default_value = "imported", help = "Target vault name")]
        vault: String,
        #[arg(
            long,
            conflicts_with = "encrypted",
            help = "After a clean import, overwrite the source file in place and remove it (best effort: SSD, journaling and copy-on-write filesystems may keep copies)"
        )]
        delete_after: bool,
        #[arg(long, help = "Parse and report without writing to the vault")]
        dry_run: bool,
        #[arg(
            long,
            help = "Import an encrypted export blob (from `export --encrypted`)"
        )]
        encrypted: bool,
    },
    /// Read the hash-chained audit trail, optionally verifying its integrity
    Audit {
        #[arg(
            short = 'n',
            long,
            default_value_t = 20,
            help = "Show the newest N matching entries (0 = all)"
        )]
        lines: usize,
        #[arg(long, help = "Only entries about this vault (exact name)")]
        vault: Option<String>,
        #[arg(long, value_parser = ["human", "agent"], help = "Filter by caller")]
        caller: Option<String>,
        #[arg(long, help = "Only entries at/after this RFC3339 timestamp")]
        after: Option<String>,
        #[arg(
            long,
            help = "Verify the chain and exit non-zero on tampering (without it, tampering is only warned about)"
        )]
        verify: bool,
        #[arg(long)]
        json: bool,
    },
    /// Back up all vaults as an encrypted bundle (no plaintext)
    Backup {
        file: String,
        #[arg(
            long,
            help = "Check an existing backup instead: open every vault in it with its master password, and change nothing"
        )]
        check: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore an encrypted backup bundle
    Restore {
        file: String,
        #[arg(long, help = "Skip the confirmation prompt")]
        yes: bool,
        #[arg(
            long,
            help = "Replace the live vault set instead of merging: live vaults not in the backup are removed with their history and trash (typed confirmation REPLACE)"
        )]
        replace: bool,
        #[arg(
            long,
            value_name = "WORD",
            help = "Typed confirmation for --replace when no terminal is available: REPLACE"
        )]
        confirm: Option<String>,
        #[arg(
            long,
            help = "Re-encrypt a backup made under another key (another store, or before `vaultly passwd`) into this store's key; needs the backup's master password"
        )]
        reencrypt: bool,
        #[arg(
            long,
            requires = "reencrypt",
            help = "Read the backup's master password from the first stdin line (with --reencrypt)"
        )]
        backup_password_stdin: bool,
        #[arg(long)]
        json: bool,
    },
    /// Check every vault, history and trash file against the store's
    /// authenticated record (detects a file swapped for an older copy)
    Integrity {
        #[arg(
            long,
            help = "Owner only: accept the current files as authoritative and re-seal them under a fresh salt (typed confirmation ACCEPT)"
        )]
        accept: bool,
        #[arg(
            long,
            value_name = "WORD",
            help = "Typed confirmation for --accept when no terminal is available: ACCEPT"
        )]
        confirm: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Change the master password (re-encrypts every vault)
    Passwd {
        #[arg(
            long,
            help = "Read the new password from the first stdin line (non-interactive)"
        )]
        new_password_stdin: bool,
    },
    /// Inspect or edit the owner-managed agent policy grant file
    Policy {
        #[command(subcommand)]
        sub: PolicyCommand,
    },
    /// See and decide what agents ask for (agents: `approvals request`)
    Approvals {
        #[command(subcommand)]
        sub: Option<access::ApprovalsCommand>,
    },
    /// List agent identities, see what each may do, add or block one
    Agent {
        #[command(subcommand)]
        sub: access::AgentCommand,
    },
    /// Show deployments, scripts and copies with their verified outcome
    Receipts(reports::ReceiptsArgs),
    /// Show expired and expiring credentials, and what uses each one
    Health {
        #[arg(help = "Only this vault")]
        vault_name: Option<String>,
        #[arg(long, help = "Include credentials that need no attention")]
        all: bool,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Experimental: serve agents that run as another OS user than the store's
    #[cfg(unix)]
    Broker {
        #[command(subcommand)]
        sub: BrokerCommand,
    },
    /// Watch agents and an owner work on a made-up project (nothing real is
    /// touched)
    Demo {
        #[arg(long, help = "Wait for Enter before each step")]
        step: bool,
    },
    /// Check a repository's environments and required credentials
    Project {
        #[command(subcommand)]
        sub: projects::ProjectCommand,
    },
    /// Find stored values that lie in plain text in a project's files
    Scan {
        #[arg(help = "Directory to search (default: this one)")]
        path: Option<PathBuf>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Set made-up credentials that raise an alarm when an agent uses them
    Trap {
        #[command(subcommand)]
        sub: traps::TrapCommand,
    },
    /// Approve requests on a phone, with a fingerprint or a face
    Phone {
        #[command(subcommand)]
        sub: phone::PhoneCommand,
    },
    /// Copy a credential to another service, and follow the copies
    Sync {
        #[command(subcommand)]
        sub: SyncCommand,
    },
    /// List every MCP tool with the permission it needs
    Capabilities {
        #[arg(long, help = "Output as JSON")]
        json: bool,
        #[arg(long, conflicts_with = "json", help = "Output as documentation tables")]
        markdown: bool,
        #[arg(
            long,
            value_name = "FILE|FINGERPRINT",
            conflicts_with = "markdown",
            help = "Compare this program's tools with a saved list, or with its fingerprint"
        )]
        verify: Option<String>,
    },
    /// List expired credentials and those expiring soon
    Expire {
        #[arg(
            long,
            default_value_t = vaultly_core::engine::health::EXPIRING_SOON_DAYS,
            value_parser = clap::value_parser!(i64).range(0..=36_500),
            help = "Warn within this many days"
        )]
        days: i64,
        #[arg(long)]
        json: bool,
    },
    /// Print a cron/systemd schedule for expired-secret rotation
    Schedule {
        #[command(subcommand)]
        sub: ScheduleCommand,
    },
    /// Deploy a validated target (agent-safe; no arbitrary account/project args)
    Deploy {
        target: String,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
        #[arg(
            long,
            help = "Owner only (human mode, typed confirmation): publish a Pages or Netlify build even if the pre-publication scan finds a stored value or an unscannable compressed asset (audited)"
        )]
        allow_secret_in_output: bool,
    },
    /// Execute an approved maintenance script against a validated target
    /// (every script needs the human-granted `run` operation; script
    /// allowlist + typed confirmation for mutations)
    Exec {
        target: String,
        #[arg(help = "Approved script name (e.g. migrate:apply)")]
        script: String,
        #[arg(long, help = vaultly_core::deploy::confirm_words_help())]
        confirm: Option<String>,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
    /// Read-only preflight for a validated target (no mutations; agents need the owner-granted deploy operation)
    Preflight {
        target: String,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
    /// Manage deployment targets
    Target {
        #[command(subcommand)]
        sub: TargetCommand,
    },
    /// Start MCP server for AI agents (or install its client config)
    Mcp {
        #[arg(
            long,
            value_name = "NAME",
            value_parser = parse_agent_identity,
            help = "Policy identity of this server's tool calls (default: mcp-agent); set by the owner in the client config, never by the agent"
        )]
        agent: Option<String>,
        #[command(subcommand)]
        sub: Option<McpCommand>,
    },
    /// Manage Cloudflare accounts
    Cf {
        #[command(subcommand)]
        sub: CfCommand,
    },
    /// Owner approval for human-only CLI operations
    Human {
        #[command(subcommand)]
        sub: HumanCommand,
    },
    /// Manage OS credential-store integration
    Keychain {
        #[command(subcommand)]
        sub: KeychainCommand,
    },
    /// Emergency killswitch: lock vault + clear the OS credential-store entry
    Kill,
    /// Re-open the vault after `vaultly kill` (owner-only; the master password
    /// must be typed at the terminal)
    Unlock,
    /// Show vault status: vaults, OS credential store, platform
    Status {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Print version and exit
    Version,
    /// Generate or install shell completions for vaultly
    Completions {
        shell: clap_complete::Shell,
        #[arg(long, help = "Write the script to the shell's completion directory")]
        install: bool,
    },
    /// Generate a random secret
    #[command(alias = "gen")]
    Generate {
        #[arg(short, long, default_value_t = 32, help = "Secret length")]
        length: usize,
        #[arg(short, long, help = "Include special characters")]
        symbols: bool,
    },
    /// Rotate an existing secret in place (overwrite with a new random value),
    /// or rotate every expired secret with --expired. The secret keeps its
    /// lifetime unless --ttl/--expires/--no-expiry says otherwise
    /// (agent-safe: never prints values). With --at-provider, the provider
    /// resets the password and Vaultly stores the new one.
    Rotate {
        vault_name: String,
        #[arg(
            help = "Key to rotate (omit when using --expired)",
            conflicts_with = "expired"
        )]
        secret_key: Option<String>,
        #[arg(short, long, default_value_t = 32, help = "New secret length")]
        length: usize,
        #[arg(short, long, help = "Include special characters")]
        symbols: bool,
        #[arg(long, help = "Rotate every expired secret in the vault")]
        expired: bool,
        #[arg(
            long,
            conflicts_with = "expires",
            value_parser = clap::value_parser!(u64).range(1..=MAX_TTL_SECS),
            help = "Expire the rotated secret this many seconds from now"
        )]
        ttl: Option<u64>,
        #[arg(
            long,
            conflicts_with = "ttl",
            help = "Explicit RFC 3339 expiry timestamp for the rotated secret"
        )]
        expires: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["ttl", "expires"],
            help = "Drop the secret's expiry instead of carrying its lifetime forward"
        )]
        no_expiry: bool,
        #[arg(
            long,
            conflicts_with = "expired",
            help = "Create the key if it does not exist yet (rotation never creates keys otherwise)"
        )]
        create: bool,
        #[arg(
            long,
            value_name = "ROLE",
            requires = "secret_key",
            conflicts_with_all = ["length", "symbols", "expired", "ttl", "expires", "no_expiry", "create"],
            help = "Reset the password at Neon, with the vault's NEON_API_KEY: neon:<project id>/<branch id>/<role name>"
        )]
        at_provider: Option<String>,
        #[arg(
            long,
            value_name = "KEY",
            requires = "at_provider",
            help = "Another credential of the vault that holds the same password (repeatable)"
        )]
        also: Vec<String>,
        #[arg(
            long,
            requires = "at_provider",
            help = "Output one JSON object for automation"
        )]
        json: bool,
    },
    /// Show metadata about a vault (never secret values)
    Inspect {
        vault_name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Export all secrets from a vault to a file (blocked in agent mode)
    Export {
        vault_name: String,
        file: String,
        #[arg(
            long,
            help = "Export as an encrypted blob (portable, same-password importable)"
        )]
        encrypted: bool,
        #[arg(
            long,
            help = "Replace an existing file (atomically) instead of refusing"
        )]
        force: bool,
    },
    /// Show aggregated usage stats (vault/key counts, meta only)
    Stats {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Run environment diagnostics (init, permissions, keychain, config)
    Doctor {
        #[arg(long, help = "Output results as JSON")]
        json: bool,
        #[arg(
            long,
            help = "Fix private-file permissions (human-only) before reporting"
        )]
        fix: bool,
    },
}

#[derive(Subcommand)]
enum CfCommand {
    /// Add a Cloudflare account (API token OR global API key)
    Add {
        name: Option<String>,
        #[arg(
            short,
            long,
            help = "API token (visible in shell history and the process list; prefer the prompt)"
        )]
        token: Option<String>,
        #[arg(short = 'a', long, help = "Account ID (skip prompt)")]
        account_id: Option<String>,
        #[arg(
            short = 'e',
            long,
            help = "Global key auth: account email (skip prompt)"
        )]
        email: Option<String>,
        #[arg(
            short = 'k',
            long,
            help = "Global key auth: API key (visible in shell history and the process list; prefer the prompt)"
        )]
        api_key: Option<String>,
    },
    /// List all Cloudflare accounts
    List {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Remove a Cloudflare account
    Remove { name: String },
    /// List zones (domains) for a CF account
    Zones {
        name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Manage secrets for a deployed Worker (list, set, delete)
    #[command(group(
        clap::ArgGroup::new("action")
            .required(true)
            .multiple(false)
            .args(["list", "set", "delete"])
    ))]
    Secrets {
        name: String,
        script_name: String,
        #[arg(short, long, help = "List secret names (never values)")]
        list: bool,
        #[arg(
            short,
            long,
            help = "Set a secret (prompts for value if --value omitted)"
        )]
        set: Option<String>,
        #[arg(
            short,
            long,
            requires = "set",
            help = "Secret value to set (write-only; visible in shell history, prefer the prompt or --value-stdin)"
        )]
        value: Option<String>,
        #[arg(
            long,
            requires = "set",
            conflicts_with = "value",
            help = "Read the value to set from the first line of stdin"
        )]
        value_stdin: bool,
        #[arg(short, long, help = "Delete a secret")]
        delete: Option<String>,
    },
    /// List Cloudflare Pages projects
    Pages {
        name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List the bindings and variables of one Pages project (names and ids, never a value)
    PagesBindings {
        name: String,
        project: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List D1 databases in a CF account
    D1 {
        name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List R2 buckets in a CF account
    R2 {
        name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List Workers KV namespaces in a CF account
    Kv {
        name: String,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List deployment versions of a Worker
    Versions {
        name: String,
        script_name: String,
        #[arg(long)]
        json: bool,
    },
    /// List, create/update, or delete DNS records in a zone
    Dns {
        #[command(subcommand)]
        sub: DnsCommand,
    },
    /// Copy one vault credential into a Vercel project environment variable
    SyncVercelEnv {
        #[arg(long, help = "Vault holding VERCEL_TOKEN and the source credential")]
        from_vault: String,
        #[arg(long, help = "Key of the source credential")]
        from_key: String,
        #[arg(long, help = "Vercel project name or id")]
        project: String,
        #[arg(long, help = "Environment variable name (defaults to the source key)")]
        env: Option<String>,
        #[arg(
            long,
            value_parser = ["production", "preview", "development"],
            help = "Vercel environment. Without it: production, with a warning"
        )]
        target: Option<String>,
        #[arg(long, help = "Optional Vercel team id")]
        team: Option<String>,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
    /// Copy one vault credential into a GitHub Actions repository secret.
    /// The value travels vault -> `gh` only; it is never shown.
    SyncGithubSecret {
        #[arg(long, help = "Vault holding the source credential")]
        from_vault: String,
        #[arg(long, help = "Key of the source credential")]
        from_key: String,
        #[arg(long, help = "Target repo as owner/name")]
        repo: String,
        #[arg(long, help = "GitHub secret name (A-Z, 0-9, _)")]
        secret: String,
        #[arg(long, help = "GitHub environment (its secrets shadow repo secrets)")]
        env: Option<String>,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TargetCommand {
    /// Register or replace a deployment target
    Add {
        id: String,
        #[arg(long, value_parser = ["pages", "worker"])]
        provider: String,
        #[arg(long, help = "Vault containing Cloudflare credentials")]
        vault: String,
        #[arg(long, help = "Cloudflare account ID")]
        account_id: String,
        #[arg(long, help = "Pages project or Worker script name")]
        project: String,
        #[arg(long, help = "Repository/workspace directory")]
        project_dir: String,
        #[arg(long, default_value = "npm run build")]
        build_command: String,
        #[arg(long, default_value = "dist")]
        output_dir: String,
        #[arg(long)]
        branch: Option<String>,
        #[arg(
            long,
            value_parser = ["publish", "skip"],
            help = "Pages: publish or skip *.map source maps (default: skip)"
        )]
        source_maps: Option<String>,
    },
    /// Discover and idempotently adopt the target described by a Wrangler config or netlify.toml.
    /// Account and project identity are resolved from the selected vault and live API.
    Adopt {
        #[arg(long, help = "Vault name (for Cloudflare the cf- prefix is optional)")]
        vault: String,
        #[arg(
            long,
            help = "Local Wrangler JSON/JSONC/TOML config or netlify.toml inside the current workspace"
        )]
        config: String,
        #[arg(
            long,
            help = "Register even if the Cloudflare resource does not exist yet (created on first deploy, with D1/R2 bootstrapped from the config's own bindings)"
        )]
        create: bool,
        #[arg(
            long,
            value_parser = ["publish", "skip"],
            help = "Owner only (human mode). Pages and Netlify: publish or skip *.map source maps; new targets skip them"
        )]
        source_maps: Option<String>,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
    /// Pin credential-receiving executables (npm, npx, gh and their
    /// interpreter, e.g. node) by path and SHA-256. Owner only; agents are
    /// refused a credentialed spawn of a program that no longer matches.
    Pin {
        #[arg(help = "Commands to pin (default: npm npx gh)")]
        commands: Vec<String>,
        #[arg(
            long,
            help = "Show the pins and whether each still matches; change nothing"
        )]
        show: bool,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Accept that a D1 database has applied a migration whose SQL file is
    /// lost. Owner only. Changes nothing in the database; pending migrations
    /// are checked as before.
    AcceptMigration {
        id: String,
        #[arg(help = "Name in the database's ledger, as `vaultly preflight` shows it")]
        migration: String,
        #[arg(
            long,
            required_unless_present = "revoke",
            help = "What you reviewed; kept with the target and in the audit log"
        )]
        reason: Option<String>,
        #[arg(long, help = "Database id, when several lack this file")]
        database: Option<String>,
        #[arg(long, conflicts_with = "reason", help = "Take the acceptance back")]
        revoke: bool,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// List registered deployment targets (never includes secret values)
    List {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Remove a deployment target
    Remove { id: String },
}

#[derive(Subcommand)]
enum KeychainCommand {
    /// Store master password in the OS credential store for auto-unlock
    Store,
    /// Remove master password from the OS credential store
    Remove,
    /// Check OS credential-store status
    Status,
}

#[derive(Subcommand)]
enum SyncCommand {
    /// Copy one credential to GitLab, Render or Supabase. The value is never shown.
    Copy {
        #[arg(
            long,
            help = "Vault holding the credential and the service's token (GITLAB_TOKEN, RENDER_API_KEY or SUPABASE_ACCESS_TOKEN)"
        )]
        from_vault: String,
        #[arg(long, help = "Name of the credential")]
        from_key: String,
        #[arg(
            long,
            help = "gitlab:<group>/<project>, render:srv-<id> or supabase:<project ref>"
        )]
        to: String,
        #[arg(long, help = "Variable name there (default: the credential's name)")]
        name: Option<String>,
        #[arg(
            long,
            help = "GitLab only, and required there: environment, or * for every one"
        )]
        env: Option<String>,
        #[arg(long, help = "Output one JSON object for automation")]
        json: bool,
    },
    /// Show which copies are older than the credential in the vault
    Status {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Show the effective agent policy (no secret values)
    List {
        #[arg(long)]
        json: bool,
    },
    /// Grant one operation to an agent, optionally scoped to one vault.
    /// Agent identities: `mcp-agent` (MCP tools), `cli-agent` (agent-mode CLI),
    /// `*` (default for any other agent).
    Grant {
        agent: String,
        #[arg(long, help = "Operation name, e.g. deploy, run, cf_write, github_sync")]
        op: String,
        #[arg(
            long,
            help = "Grant on this vault only (repeatable); omit for every vault the agent may access"
        )]
        vault: Vec<String>,
        #[arg(
            long,
            help = "Sync rule: source key the agent may copy outward (github_sync/secret_sync)"
        )]
        sync_key: Option<String>,
        #[arg(
            long,
            help = "Sync rule: destination (owner/repo, a Vercel project, or gitlab:…, render:…, supabase:…)"
        )]
        sync_dest: Option<String>,
        #[arg(
            long,
            help = "Sync rule: destination secret/env name (default: the source key)"
        )]
        sync_name: Option<String>,
        #[arg(
            long,
            help = "Sync rule: GitHub or GitLab environment, or Vercel target (production, preview, development)"
        )]
        sync_env: Option<String>,
        #[arg(long, help = "Sync rule: Vercel team id")]
        sync_team: Option<String>,
        #[arg(
            long,
            help = "Only for this deployment target (repeatable; its vault is implied), or for provider_rotate this role: neon:<project id>/<branch id>/<role name>"
        )]
        target: Vec<String>,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = access::parse_minutes,
            help = "End the grant after this long, e.g. 30m, 8h or 7d"
        )]
        minutes: Option<i64>,
        #[arg(long, help = "Show what would change; write nothing")]
        dry_run: bool,
    },
    /// Forbid one operation, whatever else is granted or approved
    Deny {
        #[arg(help = "Agent identity, or '*' for every agent")]
        agent: String,
        #[arg(long, help = "Operation name, e.g. deploy")]
        op: String,
        #[arg(long, help = "On this vault only (default: every vault)")]
        vault: Option<String>,
        #[arg(long, help = "Remove the rule again")]
        remove: bool,
    },
    /// Say whether an operation or MCP tool is allowed, why, and what would
    /// change that
    Explain {
        #[arg(
            value_name = "OPERATION",
            help = "Operation (deploy) or MCP tool (deploy_target)"
        )]
        subject: String,
        #[arg(long, help = "Vault it is about")]
        vault: Option<String>,
        #[arg(long, help = "Deployment target it is about")]
        target: Option<String>,
        #[arg(
            long,
            help = "Agent identity (default: mcp-agent; in agent mode: yourself)"
        )]
        agent: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Check the policy file: does it load, is it sealed, and does it say
    /// what you think it says
    Validate {
        #[arg(help = "Another file to check for errors before you use it")]
        file: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Revoke one operation from an agent (agent-wide and on every vault)
    Revoke {
        agent: String,
        #[arg(long, help = "Operation name, e.g. run")]
        op: String,
    },
    /// Seal the current agent-policy.json with the vault key, so its grants
    /// take effect (an unsealed file can only narrow the default)
    Seal,
}

#[derive(Subcommand)]
enum ScheduleCommand {
    /// Print a ready-to-install cron or systemd schedule
    Print {
        #[arg(long, default_value = "systemd", value_parser = ["systemd", "cron"])]
        format: String,
        #[arg(
            long,
            required = true,
            help = "Vault whose expired credentials are replaced with random values (repeatable). For values your own software reads from Vaultly, not for credentials a provider issued"
        )]
        vault: Vec<String>,
        #[arg(long, default_value = "03:15", help = "Daily run time, HH:MM")]
        at: String,
        #[arg(
            long,
            value_parser = clap::value_parser!(u64).range(1..=MAX_TTL_SECS),
            help = "Give every rotated secret this lifetime in seconds (default: keep each secret's own lifetime)"
        )]
        ttl: Option<u64>,
    },
}

#[derive(Subcommand)]
enum TrashCommand {
    /// List trashed (soft-deleted) secrets
    List {
        #[arg(long, help = "Vault name; omit for all")]
        vault: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Restore a trashed secret, or a whole deleted vault
    Restore {
        vault_name: String,
        #[arg(
            help = "Credential to bring back. Without it: the vault itself, after `vaultly delete <VAULT>` (owner only)"
        )]
        secret_key: Option<String>,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Permanently delete all trashed secrets for a vault, including their
    /// history versions (they cannot be rolled back afterwards)
    Purge {
        vault_name: String,
        #[arg(long, help = "Skip confirmation")]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum HumanCommand {
    /// Mint an expiring owner approval in the OS credential store (master
    /// password typed at the terminal)
    Approve {
        #[arg(long, default_value_t = DEFAULT_APPROVAL_MINUTES, help = "Minutes until the approval expires (max 1440)")]
        minutes: u64,
    },
    /// Revoke the owner approval immediately
    Revoke,
    /// Show whether an owner approval exists
    Status,
}

#[derive(Subcommand)]
enum PlatformCommand {
    /// Store platform URL and token (connects this CLI to vaultly-platform)
    Login {
        #[arg(long, help = "Platform base URL, e.g. https://api.vaultly.dev")]
        url: String,
        #[arg(
            long,
            conflicts_with = "token_stdin",
            help = "Platform API token (prefer the secure prompt)"
        )]
        token: Option<String>,
        #[arg(long, help = "Read the platform token from stdin")]
        token_stdin: bool,
    },
    /// Show connection status and platform health
    Status {
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Send the receipts since the last time to the platform. Nothing is sent
    /// unless you run this
    Send {
        #[arg(long, help = "Show exactly what would be sent, and send nothing")]
        preview: bool,
    },
    /// Show the newest events on the platform
    Activity {
        #[arg(
            short = 'n',
            long,
            default_value_t = 20,
            help = "How many, newest first"
        )]
        limit: usize,
        #[arg(long, help = "Output as JSON")]
        json: bool,
    },
    /// Remove stored platform credentials
    Logout,
}

#[derive(Subcommand)]
enum McpCommand {
    /// Print or write the MCP client configuration
    Install {
        #[arg(
            long,
            default_value = "claude",
            value_parser = clients::names(),
            help = "Client to configure (claude is Claude Desktop)"
        )]
        client: String,
        #[arg(long, help = "Write the config file (human-only)")]
        write: bool,
        #[arg(long, help = "Explicit config file path")]
        path: Option<String>,
        #[arg(
            long,
            value_name = "NAME",
            value_parser = parse_agent_identity,
            help = "Run the server as this policy identity (`vaultly mcp --agent NAME`) instead of mcp-agent"
        )]
        agent: Option<String>,
    },
}

fn parse_agent_identity(raw: &str) -> Result<String, String> {
    vaultly_core::policy::validate_agent_identity(raw)?;
    Ok(raw.to_string())
}

#[derive(Subcommand)]
enum DnsCommand {
    /// List DNS records in a zone
    List {
        account: String,
        zone: String,
        #[arg(long)]
        json: bool,
    },
    /// Create or update a DNS record (looked up by type + name)
    Upsert {
        account: String,
        zone: String,
        #[arg(long = "type", help = "Record type, e.g. A, CNAME, TXT")]
        record_type: String,
        #[arg(long, help = "Record name, e.g. app.example.com")]
        name: String,
        #[arg(long, help = "Record content, e.g. 1.2.3.4")]
        content: String,
        #[arg(
            long,
            conflicts_with = "no_proxied",
            help = "Turn the Cloudflare proxy on (A/AAAA/CNAME only); unset keeps an existing record's setting"
        )]
        proxied: bool,
        #[arg(long, help = "Turn the Cloudflare proxy off (DNS only)")]
        no_proxied: bool,
        #[arg(
            long,
            help = "TTL in seconds; 1 = automatic; unset keeps an existing record's TTL"
        )]
        ttl: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a DNS record by id
    Delete {
        account: String,
        zone: String,
        record_id: String,
        #[arg(long, help = "Skip the confirmation prompt")]
        yes: bool,
    },
}

fn cf_vault(name: &str) -> String {
    if name.starts_with("cf-") {
        name.to_string()
    } else {
        format!("cf-{}", name)
    }
}

fn print_cf_result(result: &vaultly_core::ApiResult, label: &str) {
    if result.status >= 200 && result.status < 300 {
        println!("{} {}", "✓".green(), label);
    } else {
        let msg = result
            .data
            .get("errors")
            .and_then(|e| e.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("message").and_then(|m| m.as_str()))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_else(|| "unknown".into());
        eprintln!(
            "{} Cloudflare error (HTTP {}): {}",
            "✗".red(),
            result.status,
            msg
        );
        exit(1);
    }
}

/// `vaultly … | head` closes the pipe early. The program ends then, but it did
/// not crash, so it does not print a crash report.
fn quiet_broken_pipe() {
    let report = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let message = panic.payload().downcast_ref::<String>();
        if !message.is_some_and(|text| text.contains("Broken pipe")) {
            report(panic);
        }
    }));
}

#[tokio::main]
async fn main() {
    quiet_broken_pipe();
    // Before anything else: copy VAULTLY_MASTER_PASSWORD into a wiping buffer,
    // overwrite it in the environment block and unset it (so neither
    // /proc/<pid>/environ nor any child process can read it), and make the
    // process non-dumpable.
    master_password::harden_process();
    master_password::capture_env();
    let _output_scrub = OutputScrubGuard;
    let cli = Cli::parse();

    QUIET.store(cli.quiet, std::sync::atomic::Ordering::Relaxed);

    if cli.no_color || std::env::var_os("NO_COLOR").is_some() {
        colored::control::set_override(false);
    }

    let command = cli.command;
    #[cfg(unix)]
    let command = command.or_else(|| {
        (std::io::stdin().is_terminal() && std::io::stdout().is_terminal()).then_some(Command::Tui)
    });
    match command {
        #[cfg(unix)]
        Some(Command::Tui) => {
            if let Err(error) = tui::run(cli.no_color).await {
                eprintln!("Vaultly TUI: {error}");
                exit(1);
            }
        }
        Some(Command::Init) => {
            // First run: no approval can exist before the store does, so an
            // owner at a terminal may initialize an empty store directly.
            let first_run = human_requested()
                && std::io::stdin().is_terminal()
                && !VaultEngine::new(None).is_initialized();
            // An owner may reset a store whose password is forgotten, so no
            // password here: `cmd_init` asks for the typed store directory.
            if !first_run && !owner_asks() {
                block_in_agent_mode("init");
            }
            cmd_init().await
        }
        Some(Command::Add {
            vault_name,
            secret_key,
            key,
            value,
            value_stdin,
            ttl,
            expires,
        }) => {
            // clap guarantees exactly one of the positional KEY and -k/--key.
            let key = secret_key.or(key).unwrap_or_default();
            note_refused_call("add", &vault_name, &key);
            block_in_agent_mode("add");
            let expiry = match (ttl, expires) {
                (Some(secs), _) => Some(expiry_from_ttl(secs)),
                (None, iso) => iso,
            };
            let mut engine = require_unlock();
            let value = match value {
                Some(value) => {
                    warn_argv_secret("--value");
                    value
                }
                None if value_stdin => read_value_stdin(),
                None if std::io::stdin().is_terminal() => {
                    prompt::prompt_secret(&format!("Value for {vault_name}/{key}: "))
                }
                None => {
                    eprintln!(
                        "{} No value given. Use the hidden prompt in a terminal, or pass --value-stdin.",
                        "✗".red()
                    );
                    exit(1);
                }
            };
            match engine.add_secret_with_expiry(
                &vault_name,
                &key,
                &value,
                expiry.as_deref(),
                &target_context(),
            ) {
                Ok(()) => println!("{} {}/{} saved", "✓".green(), vault_name, key),
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            }
        }
        Some(Command::Get {
            vault_name,
            secret_key,
            export,
        }) => {
            note_refused_call("get", &vault_name, &secret_key);
            block_in_agent_mode("get");
            let mut engine = require_owner_unlock();
            match engine.get_secret_value(&vault_name, &secret_key, &target_context()) {
                Ok(value) => {
                    if export {
                        // The owner typed this key name, so a sensitive
                        // identifier is allowed; a non-identifier never is.
                        match export_line(&secret_key, &value, true) {
                            Ok(line) => println!("{line}"),
                            Err(reason) => {
                                eprintln!(
                                    "{} '{}' cannot be exported as a shell variable ({reason}).",
                                    "✗".red(),
                                    secret_key
                                );
                                exit(1);
                            }
                        }
                    } else {
                        println!("{}", value);
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            }
        }
        Some(Command::List { vault_name, json }) => cmd_list(&vault_name, json),
        Some(Command::Delete {
            vault_name,
            secret_key,
        }) => {
            if let Some(key) = &secret_key {
                note_refused_call("delete", &vault_name, key);
            }
            block_in_agent_mode("delete");
            cmd_delete(&vault_name, secret_key.as_deref())
        }
        Some(Command::Env { vault_name, keys }) => {
            block_in_agent_mode("env");
            let named = parse_key_list(keys.as_deref());
            let mut engine = require_owner_unlock();
            match engine.get_secrets(&vault_name, &target_context()) {
                Ok(secrets) => {
                    if secrets.is_empty() {
                        eprintln!(
                            "{} Vault '{}' is empty or doesn't exist.",
                            "✗".red(),
                            vault_name
                        );
                        exit(1);
                    }
                    let mut skipped = Vec::new();
                    for (k, v) in &secrets {
                        let explicitly_named = match &named {
                            Some(list) => {
                                if !list.iter().any(|n| n == k) {
                                    continue;
                                }
                                true
                            }
                            None => false,
                        };
                        if let Some(v) = v.as_str() {
                            match export_line(k, v, explicitly_named) {
                                Ok(line) => println!("{line}"),
                                Err(reason) => skipped.push(format!("{k} ({reason})")),
                            }
                        }
                    }
                    if !skipped.is_empty() {
                        eprintln!(
                            "{} Skipped {} key(s) that are unsafe to export: {}. Name a sensitive identifier with --keys to export it anyway.",
                            "⚠".yellow(),
                            skipped.len(),
                            skipped.join(", ")
                        );
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            }
        }
        Some(Command::Run {
            vault_name,
            command,
            cwd,
            timeout,
            keys,
        }) => {
            block_in_agent_mode("run");
            stop_children_on_signal();
            cmd_run(
                &vault_name,
                &command,
                cwd.as_deref(),
                timeout,
                keys.as_deref(),
            )
            .await
        }
        Some(Command::Diff {
            vault_a,
            vault_b,
            json,
        }) => cmd_diff(&vault_a, &vault_b, json),
        Some(Command::History {
            vault_name,
            secret_key,
            json,
        }) => cmd_history(&vault_name, &secret_key, json),
        Some(Command::Rollback {
            vault_name,
            secret_key,
            version,
        }) => {
            note_refused_call("rollback", &vault_name, &secret_key);
            block_in_agent_mode("rollback");
            cmd_rollback(&vault_name, &secret_key, version)
        }
        Some(Command::Import {
            file,
            vault,
            delete_after,
            dry_run,
            encrypted,
        }) => {
            block_in_agent_mode("import");
            if encrypted {
                cmd_import_encrypted(&file, &vault, dry_run)
            } else {
                cmd_import(&file, &vault, delete_after, dry_run)
            }
        }
        Some(Command::Audit {
            lines,
            vault,
            caller,
            after,
            verify,
            json,
        }) => cmd_audit(
            lines,
            vault.as_deref(),
            caller.as_deref(),
            after.as_deref(),
            verify,
            json,
        ),
        Some(Command::Backup { file, check, json }) => {
            if check {
                return cmd_backup_check(&file, json);
            }
            block_in_agent_mode("backup");
            cmd_backup(&file, json)
        }
        Some(Command::Restore {
            file,
            yes,
            replace,
            confirm,
            reencrypt,
            backup_password_stdin,
            json,
        }) => {
            // The restore checks this password before it writes anything: it
            // is the store's or, on a new machine that has no store yet, the
            // backup's.
            require_owner_terminal("restore");
            let password = owner_password(if engine().is_initialized() {
                "🔑 Master password: "
            } else {
                "🔑 The backup's master password: "
            });
            OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
            cmd_restore(
                &file,
                &password,
                RestoreFlags {
                    yes,
                    replace,
                    confirm: confirm.as_deref(),
                    reencrypt,
                    backup_password_stdin,
                },
                json,
            )
        }
        Some(Command::Integrity {
            accept,
            confirm,
            json,
        }) => {
            if accept {
                if owner_asks() {
                    // It asks for the password itself, and ends if it is wrong.
                    OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
                } else {
                    block_in_agent_mode("integrity --accept");
                }
                cmd_integrity_accept(confirm.as_deref(), json)
            } else {
                cmd_integrity(json)
            }
        }
        Some(Command::Passwd { new_password_stdin }) => {
            // It asks for the current password itself.
            if !owner_asks() {
                block_in_agent_mode("passwd");
            }
            cmd_passwd(new_password_stdin)
        }
        Some(Command::Policy { sub }) => match sub {
            PolicyCommand::List { json } => cmd_policy_list(json),
            PolicyCommand::Grant {
                agent,
                op,
                vault,
                sync_key,
                sync_dest,
                sync_name,
                sync_env,
                sync_team,
                target,
                minutes,
                dry_run,
            } => {
                require_owner_terminal("policy grant");
                let rule = SyncRuleArgs {
                    key: sync_key,
                    dest: sync_dest,
                    name: sync_name,
                    env: sync_env,
                    team: sync_team,
                };
                let limits = GrantLimits {
                    targets: target,
                    minutes,
                };
                cmd_policy_grant(&agent, &op, vault, rule, limits, dry_run)
            }
            PolicyCommand::Revoke { agent, op } => {
                require_owner_terminal("policy revoke");
                cmd_policy_revoke(&agent, &op)
            }
            PolicyCommand::Seal => {
                require_owner_terminal("policy seal");
                cmd_policy_seal()
            }
            PolicyCommand::Deny {
                agent,
                op,
                vault,
                remove,
            } => access::deny(&agent, &op, vault.as_deref(), remove),
            PolicyCommand::Explain {
                subject,
                vault,
                target,
                agent,
                json,
            } => access::explain(
                &subject,
                vault.as_deref(),
                target.as_deref(),
                agent.as_deref(),
                json,
            ),
            PolicyCommand::Validate { file, json } => access::validate(file.as_deref(), json),
        },
        Some(Command::Approvals { sub }) => access::approvals(sub),
        Some(Command::Agent { sub }) => access::agent(sub),
        Some(Command::Receipts(args)) => reports::receipts(args),
        Some(Command::Health {
            vault_name,
            all,
            json,
        }) => reports::health(vault_name.as_deref(), all, json),
        #[cfg(unix)]
        Some(Command::Broker { sub }) => cmd_broker(sub).await,
        Some(Command::Demo { step }) => demo::demo(step).await,
        Some(Command::Project { sub }) => projects::project(sub),
        Some(Command::Scan { path, json }) => {
            block_in_agent_mode("scan");
            reports::scan(path.unwrap_or_else(|| ".".into()), json);
        }
        Some(Command::Trap { sub }) => traps::trap(sub),
        Some(Command::Phone { sub }) => phone::phone(sub).await,
        Some(Command::Sync { sub }) => match sub {
            SyncCommand::Status { json } => reports::sync_status(json),
            SyncCommand::Copy {
                from_vault,
                from_key,
                to,
                name,
                env,
                json,
            } => {
                cmd_sync_copy(
                    &from_vault,
                    &from_key,
                    &to,
                    name.as_deref(),
                    env.as_deref(),
                    json,
                )
                .await
            }
        },
        Some(Command::Capabilities {
            json,
            markdown,
            verify,
        }) => reports::capabilities(json, markdown, verify.as_deref()),
        Some(Command::Expire { days, json }) => cmd_expire(days, json),
        Some(Command::Schedule { sub }) => match sub {
            ScheduleCommand::Print {
                format,
                vault,
                at,
                ttl,
            } => cmd_schedule_print(&format, &vault, &at, ttl),
        },
        Some(Command::Trash { sub }) => match sub {
            TrashCommand::List { vault, json } => cmd_trash_list(vault.as_deref(), json),
            TrashCommand::Restore {
                vault_name,
                secret_key,
                json,
            } => match secret_key {
                Some(key) => cmd_trash_restore(&vault_name, &key, json),
                None => {
                    block_in_agent_mode(&format!("trash restore {vault_name}"));
                    cmd_restore_deleted_vault(&vault_name, json)
                }
            },
            TrashCommand::Purge { vault_name, yes } => {
                // Permanent deletion is human-only, like `delete`.
                block_in_agent_mode("trash purge");
                if !yes && !prompt::prompt_confirm(&format!("Purge trash for '{}'?", vault_name)) {
                    return;
                }
                cmd_trash_purge(&vault_name)
            }
        },
        Some(Command::Platform { sub }) => match sub {
            PlatformCommand::Login {
                url,
                token,
                token_stdin,
            } => cmd_platform_login(&url, token.as_deref(), token_stdin).await,
            PlatformCommand::Status { json } => cmd_platform_status(json).await,
            PlatformCommand::Send { preview } => activity::send(preview).await,
            PlatformCommand::Activity { limit, json } => activity::list(limit, json).await,
            PlatformCommand::Logout => cmd_platform_logout(),
        },
        Some(Command::Deploy {
            target,
            json,
            allow_secret_in_output,
        }) => {
            stop_children_on_signal();
            cmd_deploy_target(&target, json, allow_secret_in_output).await
        }
        Some(Command::Exec {
            target,
            script,
            confirm,
            json,
        }) => {
            stop_children_on_signal();
            cmd_exec_target(&target, &script, confirm.as_deref(), json).await
        }
        Some(Command::Preflight { target, json }) => cmd_preflight_target(&target, json).await,
        Some(Command::Target { sub }) => match sub {
            TargetCommand::Add {
                id,
                provider,
                vault,
                account_id,
                project,
                project_dir,
                build_command,
                output_dir,
                branch,
                source_maps,
            } => {
                block_in_agent_mode("target add");
                cmd_target_add(
                    &id,
                    &provider,
                    &vault,
                    &account_id,
                    &project,
                    &project_dir,
                    &build_command,
                    &output_dir,
                    branch.as_deref(),
                    source_maps.as_deref() == Some("publish"),
                )
            }
            TargetCommand::Adopt {
                vault,
                config,
                create,
                source_maps,
                json,
            } => {
                if source_maps.is_some() {
                    block_in_agent_mode("target adopt --source-maps");
                }
                cmd_target_adopt(
                    &vault,
                    &config,
                    create,
                    source_maps.map(|v| v == "publish"),
                    json,
                )
                .await
            }
            TargetCommand::Pin {
                commands,
                show,
                json,
            } => {
                if !show {
                    block_in_agent_mode("target pin");
                }
                cmd_target_pin(&commands, show, json)
            }
            TargetCommand::AcceptMigration {
                id,
                migration,
                reason,
                database,
                revoke: _,
                json,
            } => {
                block_in_agent_mode("target accept-migration");
                cmd_target_accept_migration(
                    &id,
                    &migration,
                    reason.as_deref(),
                    database.as_deref(),
                    json,
                )
                .await
            }
            TargetCommand::List { json } => cmd_target_list(json),
            TargetCommand::Remove { id } => {
                block_in_agent_mode("target remove");
                cmd_target_remove(&id)
            }
        },
        Some(Command::Mcp { agent, sub }) => match sub {
            None => vaultly_mcp::start_mcp_server_as(agent.as_deref()).await,
            Some(McpCommand::Install {
                client,
                write,
                path,
                agent: install_agent,
            }) => {
                if agent.is_some() {
                    eprintln!(
                        "{} Pass --agent after `install`: vaultly mcp install --agent <name>",
                        "✗".red()
                    );
                    exit(2);
                }
                clients::install(&client, write, path.as_deref(), install_agent.as_deref())
            }
        },
        Some(Command::Cf { sub }) => match sub {
            CfCommand::Add {
                name,
                token,
                account_id,
                email,
                api_key,
            } => {
                block_in_agent_mode("cf add");
                cmd_cf_add(
                    name.as_deref(),
                    token.as_deref(),
                    account_id.as_deref(),
                    email.as_deref(),
                    api_key.as_deref(),
                )
            }
            CfCommand::List { json } => cmd_cf_list(json),
            CfCommand::Remove { name } => {
                block_in_agent_mode("cf remove");
                let vault_name = cf_vault(&name);
                if !prompt::prompt_confirm(
                    &format!("Remove Cloudflare account '{}'?", name)
                        .red()
                        .to_string(),
                ) {
                    return;
                }
                delete_whole_vault(&vault_name);
            }
            CfCommand::Zones { name, json } => cmd_cf_zones(&name, json).await,
            CfCommand::Secrets {
                name,
                script_name,
                list,
                set,
                value,
                value_stdin,
                delete,
            } => cmd_cf_secrets(&name, &script_name, list, set, value, value_stdin, delete).await,
            CfCommand::Pages { name, json } => cmd_cf_pages(&name, json).await,
            CfCommand::PagesBindings {
                name,
                project,
                json,
            } => cmd_cf_pages_bindings(&name, &project, json).await,
            CfCommand::D1 { name, json } => cmd_cf_storage(&name, StorageListing::D1, json).await,
            CfCommand::R2 { name, json } => cmd_cf_storage(&name, StorageListing::R2, json).await,
            CfCommand::Kv { name, json } => cmd_cf_storage(&name, StorageListing::Kv, json).await,
            CfCommand::Versions {
                name,
                script_name,
                json,
            } => cmd_cf_versions(&name, &script_name, json).await,
            CfCommand::Dns { sub } => match sub {
                DnsCommand::List {
                    account,
                    zone,
                    json,
                } => cmd_cf_dns_list(&account, &zone, json).await,
                DnsCommand::Upsert {
                    account,
                    zone,
                    record_type,
                    name,
                    content,
                    proxied,
                    no_proxied,
                    ttl,
                    json,
                } => {
                    block_in_agent_mode("cf dns upsert");
                    let proxied = match (proxied, no_proxied) {
                        (true, _) => Some(true),
                        (_, true) => Some(false),
                        _ => None,
                    };
                    cmd_cf_dns_upsert(
                        &account,
                        &zone,
                        &record_type,
                        &name,
                        &content,
                        proxied,
                        ttl,
                        json,
                    )
                    .await
                }
                DnsCommand::Delete {
                    account,
                    zone,
                    record_id,
                    yes,
                } => {
                    block_in_agent_mode("cf dns delete");
                    cmd_cf_dns_delete(&account, &zone, &record_id, yes).await
                }
            },
            CfCommand::SyncVercelEnv {
                from_vault,
                from_key,
                project,
                env,
                target,
                team,
                json,
            } => {
                cmd_cf_sync_vercel_env(
                    &from_vault,
                    &from_key,
                    &project,
                    env.as_deref(),
                    &vercel_target(target),
                    team.as_deref(),
                    json,
                )
                .await
            }
            CfCommand::SyncGithubSecret {
                from_vault,
                from_key,
                repo,
                secret,
                env,
                json,
            } => {
                cmd_cf_sync_github_secret(
                    &from_vault,
                    &from_key,
                    &repo,
                    &secret,
                    env.as_deref(),
                    json,
                )
                .await
            }
        },
        Some(Command::Human { sub }) => match sub {
            HumanCommand::Approve { minutes } => cmd_human_approve(minutes),
            HumanCommand::Revoke => cmd_human_revoke(),
            HumanCommand::Status => cmd_human_status(),
        },
        Some(Command::Keychain { sub }) => match sub {
            KeychainCommand::Store => {
                // It asks for the password itself.
                if !owner_asks() {
                    block_in_agent_mode("keychain store");
                }
                cmd_keychain_store()
            }
            KeychainCommand::Remove => {
                run_as_owner("keychain remove");
                cmd_keychain_remove()
            }
            KeychainCommand::Status => cmd_keychain_status(),
        },
        Some(Command::Kill) => {
            // It only takes access away, so it needs an owner at the terminal
            // but no earlier approval.
            require_owner_terminal("kill");
            OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
            cmd_kill()
        }
        Some(Command::Unlock) => {
            // It asks for the password itself.
            require_owner_terminal("unlock");
            cmd_unlock()
        }
        Some(Command::Status { json }) => {
            hint_agent_view("status");
            cmd_status(json)
        }
        Some(Command::Version) => {
            println!("{}", env!("CARGO_PKG_VERSION"));
        }
        Some(Command::Completions { shell, install }) => {
            // Generating a script touches nothing and reads no secret, so it is
            // always allowed. Installing writes outside the vault directory, so
            // it stays human-only like the other host-modifying commands.
            if install {
                run_as_owner(&format!("completions {shell} --install"));
            }
            cmd_completions(shell, install);
        }
        Some(Command::Generate { length, symbols }) => {
            match vaultly_core::generate::try_generate_secret(length, symbols) {
                Ok(secret) => println!("{secret}"),
                Err(e) => {
                    eprintln!("{} {e}", "✗".red());
                    exit(1);
                }
            }
        }
        Some(Command::Rotate {
            vault_name,
            secret_key: Some(key),
            at_provider: Some(role),
            also,
            json,
            ..
        }) => cmd_rotate_at_provider(&vault_name, &role, &[vec![key], also].concat(), json).await,
        Some(Command::Rotate {
            vault_name,
            secret_key,
            length,
            symbols,
            expired,
            ttl,
            expires,
            no_expiry,
            create,
            ..
        }) => cmd_rotate(
            &vault_name,
            secret_key.as_deref(),
            length,
            symbols,
            expired,
            RotateExpiryArgs {
                ttl,
                expires,
                no_expiry,
            },
            create,
        ),
        Some(Command::Inspect { vault_name, json }) => cmd_inspect(&vault_name, json),
        Some(Command::Export {
            vault_name,
            file,
            encrypted,
            force,
        }) => {
            block_in_agent_mode("export");
            if encrypted {
                cmd_export_encrypted(&vault_name, &file, force)
            } else {
                cmd_export(&vault_name, &file, force)
            }
        }
        Some(Command::Stats { json }) => cmd_stats(json),
        Some(Command::Doctor { json, fix }) => {
            if fix {
                run_as_owner("doctor --fix");
            }
            cmd_doctor(json, fix)
        }
        None => {
            // No subcommand (piped/non-TTY): print help
            let mut cli = Cli::command();
            let _ = cli.print_help();
            println!();
        }
    }
}

// ─── completions ─────────────────────────────────────────────

/// Standard completion file for a shell, or `None` when that shell has no
/// well-known install directory. `VAULTLY_COMPLETIONS_DIR` overrides the base
/// directory so an install never has to guess a user's layout.
fn completions_path(shell: clap_complete::Shell) -> Option<PathBuf> {
    let base = match std::env::var_os("VAULTLY_COMPLETIONS_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => dirs::data_dir()?,
    };
    let (sub, file) = match shell {
        clap_complete::Shell::Bash => ("bash-completion/completions", "vaultly"),
        clap_complete::Shell::Zsh => ("zsh/vendor-completions", "_vaultly"),
        clap_complete::Shell::Fish => ("fish/vendor_completions.d", "vaultly.fish"),
        _ => return None,
    };
    Some(base.join(sub).join(file))
}

/// Print a completion script, or install it into the shell's completion
/// directory. Non-destructive: it only creates directories and writes its own
/// completion file, and never touches an existing one beyond overwriting that
/// single file.
fn cmd_completions(shell: clap_complete::Shell, install: bool) {
    let mut cli = Cli::command();
    let name = cli.get_name().to_string();
    if !install {
        clap_complete::generate(shell, &mut cli, name, &mut std::io::stdout());
        return;
    }
    let Some(path) = completions_path(shell) else {
        eprintln!(
            "{} No standard completion directory for {}. Write the script yourself:\n  vaultly completions {} > <path>",
            "✗".red(),
            shell,
            shell
        );
        exit(1);
    };
    let mut script: Vec<u8> = Vec::new();
    clap_complete::generate(shell, &mut cli, name, &mut script);
    if let Some(parent) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            eprintln!("{} Cannot create '{}': {e}", "✗".red(), parent.display());
            exit(1);
        }
    }
    if let Err(e) = std::fs::File::create(&path).and_then(|mut f| f.write_all(&script)) {
        eprintln!("{} Cannot write '{}': {e}", "✗".red(), path.display());
        exit(1);
    }
    println!(
        "{} Installed {} completions to {}",
        "✓".green(),
        shell,
        path.display()
    );
}

// ─── init ───────────────────────────────────────────────────

/// What Vaultly writes into the store directory, apart from numbered and
/// temporary files. A test compares this with the list in `config.md`.
const STORE_ENTRIES: &[&str] = &[
    "config.json",
    "agent-policy.json",
    "agent-policy.json.mac",
    "agent-policy.lock",
    "approvals.json",
    "approvals.lock",
    "phones.json",
    "phones.lock",
    "agent-identities.json",
    "agent-identities.lock",
    "audit.log",
    "audit.anchor",
    "deployment-targets.json",
    "keychain-auto-unlock.json",
    "rate-limit.json",
    "refusals.json",
    "executable-pins.json",
    "killswitch",
    "platform.json",
    "vaults",
    "history",
    "trash",
    "deleted-vaults",
    "exports",
    ".write.lock",
    ".queue.lock",
    ".provision.lock",
    "broker.lock",
    "broker-builds",
];

/// Whether `name` (an entry directly inside the store directory) is
/// something Vaultly itself writes. `init`'s reset removes only these.
fn is_store_owned_entry(name: &str) -> bool {
    STORE_ENTRIES.contains(&name)
        || is_rotated_audit_log(name)
        || name.starts_with("audit.log.torn-")
        || name.starts_with(".rekey-backup-")
        || name.starts_with(".restore-backup-")
        || name.starts_with(".platform.json.")
        || (name.starts_with('.') && name.contains(".tmp."))
}

/// `audit.log.1` … `audit.log.N`: the retained rotated audit generations.
fn is_rotated_audit_log(name: &str) -> bool {
    name.strip_prefix("audit.log.")
        .and_then(|n| n.parse::<usize>().ok())
        .is_some_and(|n| (1..=vaultly_core::vault::AUDIT_GENERATIONS).contains(&n))
}

/// Remove a store's own files so `init` can start over, except encrypted
/// exports, which somebody wanted to keep. Refuses, deleting nothing, when the
/// directory holds anything Vaultly did not create, so a mistaken
/// `VAULTLY_DIR` never wipes unrelated files. Runs under the store lock.
fn reset_store_unlocked(dir: &Path) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("Cannot read '{}': {e}", dir.display()))?;
    let mut owned = Vec::new();
    let mut unknown = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        // This process holds the lock, and others may wait for it: with a new
        // file in its place, two processes could write at the same time.
        if matches!(name.as_str(), ".write.lock" | ".queue.lock" | "exports") {
            continue;
        }
        if is_store_owned_entry(&name) {
            owned.push(entry.path());
        } else {
            unknown.push(name);
        }
    }
    if !unknown.is_empty() {
        unknown.sort();
        return Err(format!(
            "'{}' also holds files Vaultly did not create ({}). Refusing to reset; move them away or pick another VAULTLY_DIR.",
            dir.display(),
            unknown.join(", ")
        ));
    }
    for path in owned {
        let removed = if path.is_dir() && !path.is_symlink() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        removed.map_err(|e| format!("Failed to remove '{}': {e}", path.display()))?;
    }
    Ok(())
}

/// The `vaultly init` reset: under the exclusive store lock, re-check that
/// the store is still the one the owner confirmed (same `config.json`), then
/// delete it. A concurrent init, restore or rekey in between aborts the reset.
fn reset_store(store: &vaultly_core::vault::VaultStore, confirmed_config: &Option<Vec<u8>>) {
    let dir = store.dir().clone();
    let result = store.with_exclusive_lock(|| {
        let current = std::fs::read(dir.join("config.json")).ok();
        if !store.is_initialized() || &current != confirmed_config {
            return Err(VaultError::InvalidRequest(
                "the store changed while the reset was being confirmed (another init, restore or password change); nothing was deleted".into(),
            ));
        }
        reset_store_unlocked(&dir).map_err(VaultError::InvalidRequest)
    });
    if let Err(e) = result {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    }
}

async fn cmd_init() {
    let engine = engine();
    if engine.is_initialized() {
        // The config the owner is shown and confirms resetting; the reset
        // re-checks it under the store lock.
        let confirmed_config = std::fs::read(engine.store().dir().join("config.json")).ok();
        let dir = engine.store().dir().display().to_string();
        eprintln!("{} Already initialized at {}", "⚠".yellow(), dir);
        if !prompt::prompt_confirm(
            "Reset everything? This deletes ALL vaults"
                .red()
                .to_string()
                .as_str(),
        ) {
            return;
        }
        // The reset cannot ask for the old password (a forgotten password is
        // a reason to reset), so it needs a typed confirmation instead.
        let typed = prompt::prompt_line(&format!(
            "Type the store directory ({dir}) to delete every vault in it: "
        ));
        if typed != dir {
            eprintln!(
                "{} Confirmation did not match; nothing was deleted.",
                "✗".red()
            );
            exit(1);
        }
        reset_store(engine.store(), &confirmed_config);
    }

    println!("{}\n🔐 Vaultly Setup", "".cyan());
    println!(
        "{}",
        "Your master password encrypts everything locally.".dimmed()
    );
    println!(
        "{}",
        "It is never transmitted; it is stored only in the OS credential store if you enable auto-unlock.\n"
            .dimmed()
    );

    let env_pw = master_password::env_password();
    let pw1;
    if let Some(pw) = env_pw {
        if pw.len() < 8 {
            eprintln!(
                "{} VAULTLY_MASTER_PASSWORD must be at least 8 characters.",
                "✗".red()
            );
            exit(1);
        }
        if pw.ends_with('\n') || pw.ends_with('\r') {
            // Almost always a CI secret pasted with a newline; a password
            // the owner cannot type at the prompt would lock them out.
            eprintln!(
                "{} VAULTLY_MASTER_PASSWORD ends with a newline or carriage return; remove it and retry.",
                "✗".red()
            );
            exit(1);
        }
        pw1 = pw.to_string();
        println!(
            "{}",
            "(using VAULTLY_MASTER_PASSWORD from environment)".dimmed()
        );
    } else {
        pw1 = prompt::prompt_password("Create master password: ");
        if pw1.len() < 8 {
            eprintln!("{} Password must be at least 8 characters.", "✗".red());
            exit(1);
        }
        let pw2 = prompt::prompt_password("Confirm master password: ");
        if pw1 != pw2 {
            eprintln!("{} Passwords don't match.", "✗".red());
            exit(1);
        }
    }

    let policy_written = match engine.store().init_store(&pw1) {
        Ok(written) => written,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    println!(
        "{} Vaultly initialized at {}",
        "✓".green(),
        engine.store().dir().display()
    );
    if !policy_written {
        eprintln!(
            "{} '{}' was already there and was kept, but it is not sealed for this store. Read it, then accept it with: VAULTLY_HUMAN_MODE=1 vaultly policy seal",
            "⚠".yellow(),
            policy_path(&engine).display()
        );
    } else if !quiet() {
        println!(
            "  Agents may see names, store and replace credentials, and read Cloudflare. They may not delete.\n  To allow that too: VAULTLY_HUMAN_MODE=1 vaultly policy grant '*' --op delete"
        );
    }

    if keychain::is_keychain_available()
        && !master_password::env_password_present()
        && confirm_auto_unlock()
    {
        if keychain::store_in_keychain(&pw1) && record_auto_unlock_opt_in() {
            println!(
                "{} Stored in {} — MCP server will auto-unlock.",
                "✓".green(),
                keychain::backend_name()
            );
        } else {
            println!(
                "{} Storing in {} failed (you can retry: vaultly keychain store)",
                "⚠".yellow(),
                keychain::backend_name()
            );
        }
    }

    if !quiet() {
        println!("\n{}", "Next".bold());
        for (command, what) in [
            (
                "VAULTLY_HUMAN_MODE=1 vaultly add <VAULT> <KEY>",
                "store a credential (asks for its value)",
            ),
            (
                "vaultly mcp install --client claude-code",
                "connect an agent; codex, cursor and others work too",
            ),
            (
                "vaultly demo",
                "see the whole workflow on a made-up project",
            ),
        ] {
            println!("  {command:<48} {}", what.dimmed());
        }
    }
}

// ─── list ───────────────────────────────────────────────────

fn cmd_list(vault_name: &Option<String>, json: bool) {
    let engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    match vault_name {
        None => {
            let mut engine = engine;
            let vaults = match engine.list_vaults(&target_context()) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            };
            if json {
                println!("{}", serde_json::json!({ "vaults": vaults }));
                return;
            }
            if vaults.is_empty() {
                if !quiet() {
                    println!("{}", "No vaults yet. Create one:".dimmed());
                    println!("{}", "  vaultly add my-first-vault KEY".cyan());
                }
                return;
            }
            if !quiet() {
                println!("{}", "\n📦 Vaults:\n".bold());
            }
            for v in vaults {
                println!("  {}", v.cyan());
            }
            if !quiet() {
                println!();
            }
        }
        Some(name) => {
            let mut engine = require_unlock();
            match engine.list_keys(name, &target_context()) {
                Ok(keys) => {
                    if json {
                        println!("{}", serde_json::json!({ "vault": name, "keys": keys }));
                        return;
                    }
                    if keys.is_empty() {
                        if !quiet() {
                            println!(
                                "{}",
                                format!("Vault '{}' is empty or doesn't exist.", name).dimmed()
                            );
                        }
                        return;
                    }
                    if !quiet() {
                        println!("{}", format!("\n🔑 Keys in '{}':\n", name).bold());
                    }
                    for k in keys {
                        println!("  {}", k.green());
                    }
                    if !quiet() {
                        println!();
                    }
                }
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            }
        }
    }
}

// ─── inspect ────────────────────────────────────────────────

fn cmd_inspect(vault_name: &str, json: bool) {
    // Policy first: key names need `read_keys`, and nothing about the vault
    // file is shown to a caller denied that.
    let mut engine = require_unlock();
    let keys = match engine.list_keys(vault_name, &target_context()) {
        Ok(keys) => keys,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    // File-level metadata.
    let path = match engine.store().get_vault_file_path(vault_name) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let Ok(meta) = std::fs::metadata(&path) else {
        eprintln!("{} Vault '{}' does not exist.", "✗".red(), vault_name);
        exit(1);
    };
    let modified = meta
        .modified()
        .ok()
        .map(|m| chrono::DateTime::<chrono::Utc>::from(m).to_rfc3339());
    if json {
        print_json(&serde_json::json!({
            "vault": vault_name,
            "path": path.display().to_string(),
            "bytes": meta.len(),
            "modified": modified,
            "keys": keys,
        }));
        return;
    }
    println!("{} {}", "Vault:".bold(), vault_name.cyan());
    println!(
        "{} {}",
        "Path:  ".bold(),
        path.display().to_string().dimmed()
    );
    println!("{} {:.1} KiB", "Size:  ".bold(), meta.len() as f64 / 1024.0);
    if let Some(modified) = modified {
        println!("{} {}", "Modified:".bold(), modified);
    }
    // Key names (agent-safe: names only).
    println!("{} {}", "Keys:".bold(), keys.len());
    for k in keys {
        println!("  {}", k.green());
    }
}

// ─── copy / rename / mv / cp ─────────────────────────────────

// ─── delete ─────────────────────────────────────────────────

fn cmd_delete(vault_name: &str, secret_key: Option<&str>) {
    match secret_key {
        Some(key) => {
            let mut engine = require_unlock();
            match engine.delete_secret(vault_name, key, &target_context()) {
                Ok(true) => println!("{} Deleted {}/{}", "✓".green(), vault_name, key),
                Ok(false) => {
                    eprintln!("{} '{}' not found in '{}'", "✗".red(), key, vault_name);
                    exit(1);
                }
                Err(e) => {
                    eprintln!("{} {}", "✗".red(), e);
                    exit(1);
                }
            }
        }
        None => {
            if !prompt::prompt_confirm(
                &format!("Delete entire vault '{}'?", vault_name)
                    .red()
                    .to_string(),
            ) {
                return;
            }
            delete_whole_vault(vault_name);
        }
    }
}

/// Delete a whole vault (`delete <vault>`, `cf remove`). Requires the master
/// password, like any other write, and keeps an encrypted copy of the vault
/// file under `deleted-vaults/`, which `trash restore <vault>` brings back.
fn delete_whole_vault(vault_name: &str) {
    let mut engine = require_unlock();
    let source = match engine.store().get_vault_file_path(vault_name) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if !source.exists() {
        eprintln!("{} Vault '{}' not found", "✗".red(), vault_name);
        exit(1);
    }
    let kept = match keep_deleted_vault_copy(engine.store().dir(), vault_name, &source) {
        Ok(path) => path,
        Err(e) => {
            eprintln!(
                "{} Could not keep a recovery copy of '{}' ({e}); nothing was deleted.",
                "✗".red(),
                vault_name
            );
            exit(1);
        }
    };
    match engine.delete_vault(vault_name, &target_context()) {
        Ok(true) => {
            println!("{} Vault '{}' deleted", "✓".green(), vault_name);
            if !quiet() {
                println!(
                    "  {}",
                    format!("Undo: VAULTLY_HUMAN_MODE=1 vaultly trash restore {vault_name}")
                        .dimmed()
                );
            }
        }
        Ok(false) => {
            let _ = std::fs::remove_file(&kept);
            eprintln!("{} Vault '{}' not found", "✗".red(), vault_name);
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            if source.exists() {
                let _ = std::fs::remove_file(&kept);
            } else {
                // The vault is gone although the deletion did not finish.
                eprintln!(
                    "  A copy was kept. Bring it back: VAULTLY_HUMAN_MODE=1 vaultly trash restore {vault_name}"
                );
            }
            exit(1);
        }
    }
}

/// Copy a vault file (ciphertext only) to `<store>/deleted-vaults/` with
/// private permissions. Returns the copy's path.
fn keep_deleted_vault_copy(
    store_dir: &Path,
    vault_name: &str,
    source: &Path,
) -> std::io::Result<PathBuf> {
    let dir = store_dir.join("deleted-vaults");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    let bytes = std::fs::read(source)?;
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let dest = dir.join(format!("{vault_name}.{stamp}.vault"));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&dest)?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&dest);
        return Err(e);
    }
    Ok(dest)
}

/// The encrypted recovery copies of deleted vaults, newest first: vault name
/// and file (`<vault>.<UTC time>.vault`).
fn deleted_vaults(store_dir: &Path) -> Vec<(String, PathBuf)> {
    let entries = std::fs::read_dir(store_dir.join("deleted-vaults"));
    let mut found: Vec<(String, PathBuf)> = entries
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (vault, rest) = name.split_once('.')?;
            rest.ends_with(".vault")
                .then(|| (vault.to_string(), entry.path()))
        })
        .collect();
    found.sort_by(|a, b| b.1.cmp(&a.1));
    found
}

/// Bring back a vault that `delete <vault>` removed. The file is decrypted
/// and sealed again: a file that only reappears in `vaults/` is refused as a
/// rollback. Earlier versions and the vault's trash are gone.
fn cmd_restore_deleted_vault(vault_name: &str, json: bool) {
    let mut engine = require_owner_unlock();
    let mut restore =
        || -> Result<(), VaultError> {
            if engine.store().get_vault_file_path(vault_name)?.exists() {
                return Err(VaultError::InvalidRequest(format!(
                    "a vault named '{vault_name}' exists, and restoring would replace it"
                )));
            }
            let copies = deleted_vaults(engine.store().dir());
            let Some((_, copy)) = copies.into_iter().find(|(name, _)| name == vault_name) else {
                return Err(VaultError::VaultNotFound(vault_name.to_string()));
            };
            let file: Value = serde_json::from_str(&std::fs::read_to_string(&copy)?)?;
            let vault = serde_json::Map::from_iter([(vault_name.to_string(), file)]);
            engine.restore_encrypted_vaults(&vault).map_err(|e| {
                match e {
            VaultError::BackupConflict(_) => VaultError::InvalidRequest(
                "the copy was made under an earlier master password, so this store cannot open it"
                    .into(),
            ),
            other => other,
        }
            })?;
            Ok(std::fs::remove_file(&copy)?)
        };
    match restore() {
        Ok(()) if json => print_json(&serde_json::json!({
            "vault": vault_name, "status": "restored"
        })),
        Ok(()) => println!("{} Vault '{vault_name}' is back", "✓".green()),
        Err(e) if json => {
            print_json(&serde_json::json!({
                "vault": vault_name, "status": "failed", "error": e.to_string()
            }));
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {e}", "✗".red());
            exit(1);
        }
    }
}

// ─── import ─────────────────────────────────────────────────

fn cap_to_string(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(s),
        other => Value::String(other.to_string()),
    }
}

fn yaml_scalar(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Null => String::new(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        other => serde_yaml::to_string(other).ok().unwrap_or_default(),
    }
}

/// A JSON object read entry by entry, so duplicate keys are seen (a plain
/// `serde_json::Value` keeps only the last one).
struct JsonEntries(Vec<(String, Value)>);

impl<'de> serde::Deserialize<'de> for JsonEntries {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntriesVisitor;
        impl<'de> serde::de::Visitor<'de> for EntriesVisitor {
            type Value = JsonEntries;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a key/value object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<JsonEntries, A::Error> {
                let mut out = Vec::new();
                while let Some(entry) = map.next_entry::<String, Value>()? {
                    out.push(entry);
                }
                Ok(JsonEntries(out))
            }
        }
        deserializer.deserialize_map(EntriesVisitor)
    }
}

/// Find the closing `quote` in `text` (which starts just after the opening
/// quote). Double quotes understand backslash escapes; single quotes are
/// literal. Returns the unescaped value and the text after the closing quote.
fn close_dotenv_quote(text: &str, quote: char) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        if c == quote {
            return Some((value, &text[i + c.len_utf8()..]));
        }
        if c == '\\' && quote == '"' {
            match chars.next() {
                Some((_, 'n')) => value.push('\n'),
                Some((_, 'r')) => value.push('\r'),
                Some((_, 't')) => value.push('\t'),
                Some((_, e @ ('"' | '\\' | '$'))) => value.push(e),
                Some((_, other)) => {
                    value.push('\\');
                    value.push(other);
                }
                None => value.push('\\'),
            }
            continue;
        }
        value.push(c);
    }
    None
}

/// Parse a dotenv file: `KEY=value` (or `KEY: value`) lines, an optional
/// `export ` prefix, single- and double-quoted values that may span lines
/// (double quotes understand `\n`, `\t`, `\"` and `\\`), and ` #` inline
/// comments after unquoted values. Lines that do not parse are rejected by
/// line number; their content is never echoed.
fn parse_dotenv(
    content: &str,
    insert: &mut dyn FnMut(&str, String, usize) -> Result<(), String>,
) -> Result<(), String> {
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let lineno = i + 1;
        let line = lines[i].trim_start();
        i += 1;
        if line.trim().is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let body = line
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(line);
        let Some(sep) = body.find(['=', ':']) else {
            return Err(format!(
                "line {lineno}: not a KEY=value line (content not shown)"
            ));
        };
        let key = body[..sep].trim();
        let rest = body[sep + 1..].trim_start();
        let value = match rest.chars().next() {
            Some(quote @ ('"' | '\'')) => {
                let mut text = rest[1..].to_string();
                loop {
                    if let Some((value, after)) = close_dotenv_quote(&text, quote) {
                        let after = after.trim();
                        if !after.is_empty() && !after.starts_with('#') {
                            return Err(format!(
                                "line {}: unexpected text after the closing quote (content not shown)",
                                i
                            ));
                        }
                        break value;
                    }
                    if i >= lines.len() {
                        return Err(format!(
                            "line {lineno}: quoted value is never closed (content not shown)"
                        ));
                    }
                    text.push('\n');
                    text.push_str(lines[i]);
                    i += 1;
                }
            }
            _ => {
                let end = rest
                    .find(" #")
                    .into_iter()
                    .chain(rest.find("\t#"))
                    .min()
                    .unwrap_or(rest.len());
                rest[..end].trim_end().to_string()
            }
        };
        insert(key, value, lineno)?;
    }
    Ok(())
}

/// Parse one CSV field that starts a quoted value: `"..."` with `""` as an
/// escaped quote. Returns the value and the remaining text.
fn close_csv_quote(text: &str) -> Option<(String, &str)> {
    let mut value = String::new();
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '"' {
            if chars.peek().map(|(_, n)| *n) == Some('"') {
                chars.next();
                value.push('"');
                continue;
            }
            return Some((value, &text[i + 1..]));
        }
        value.push(c);
    }
    None
}

/// Parse `content` into `entries`. Returns notes about lines that were
/// skipped or reinterpreted (line numbers only, never content); a non-empty
/// list makes `--delete-after` refuse to remove the source.
fn load_import_entries(
    file: &str,
    content: &str,
    entries: &mut Map<String, Value>,
) -> std::result::Result<Vec<String>, String> {
    let ext = std::path::Path::new(file)
        .extension()
        .map(|e| e.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let mut notes = Vec::new();

    let mut insert = |key: &str, val: Value, lineno: usize| -> std::result::Result<(), String> {
        let k = key.trim();
        let at = if lineno > 0 {
            format!("line {lineno}: ")
        } else {
            String::new()
        };
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!(
                "{at}invalid key name (letters, digits and _ only; content not shown)"
            ));
        }
        if entries.contains_key(k) {
            return Err(format!(
                "{at}duplicate key '{}' — aborting to avoid silent overwrite.",
                k
            ));
        }
        entries.insert(k.to_string(), cap_to_string(val));
        Ok(())
    };

    match ext.as_str() {
        "json" => {
            let obj: JsonEntries = serde_json::from_str(content).map_err(|e| {
                format!(
                    "Invalid JSON or not a key/value object (line {}, column {})",
                    e.line(),
                    e.column()
                )
            })?;
            for (k, v) in obj.0 {
                insert(&k, v, 0)?;
            }
        }
        "yaml" | "yml" => {
            let y: serde_yaml::Value =
                serde_yaml::from_str(content).map_err(|e| match e.location() {
                    Some(at) => {
                        format!("Invalid YAML (line {}, column {})", at.line(), at.column())
                    }
                    None => "Invalid YAML".to_string(),
                })?;
            let obj = y
                .as_mapping()
                .ok_or_else(|| "YAML must be a key/value mapping".to_string())?;
            for (k, v) in obj {
                let key = k
                    .as_str()
                    .ok_or_else(|| "YAML keys must be strings".to_string())?;
                insert(key, Value::String(yaml_scalar(v)), 0)?;
            }
        }
        "csv" => {
            let mut first_row = true;
            for (index, line) in content.lines().enumerate() {
                let lineno = index + 1;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let Some((key, rest)) = trimmed.split_once(',') else {
                    return Err(format!(
                        "line {lineno}: expected KEY,value (content not shown)"
                    ));
                };
                let rest = rest.trim();
                let val = match rest.strip_prefix('"') {
                    Some(quoted) => match close_csv_quote(quoted) {
                        Some((value, after)) if after.trim().is_empty() => value,
                        _ => {
                            return Err(format!(
                                "line {lineno}: malformed quoted value (content not shown)"
                            ))
                        }
                    },
                    None => rest.to_string(),
                };
                let key = key.trim().trim_matches('"');
                if first_row
                    && matches!(key.to_ascii_lowercase().as_str(), "key" | "name")
                    && matches!(val.to_ascii_lowercase().as_str(), "value" | "secret")
                {
                    notes.push(format!("line {lineno}: header row skipped"));
                    first_row = false;
                    continue;
                }
                first_row = false;
                insert(key, Value::String(val), lineno)?;
            }
        }
        _ => {
            parse_dotenv(content, &mut |key, value, lineno| {
                insert(key, Value::String(value), lineno)
            })?;
        }
    }
    Ok(notes)
}

/// Overwrite `file` in place with zeros and remove it. Does not follow a
/// symlink and does not truncate first (which would free the original blocks
/// before overwriting). Best effort only: SSDs and journaling or
/// copy-on-write filesystems may keep earlier copies of the data.
fn overwrite_and_remove(file: &str) -> std::result::Result<(), String> {
    use std::io::{Seek, SeekFrom};
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(file)
        .map_err(|e| format!("cannot open it without following links: {e}"))?;
    let meta = f.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("it is not a regular file".into());
    }
    let chunk = vec![0u8; 1024 * 1024];
    let mut remaining = meta.len();
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    while remaining > 0 {
        let n = (remaining as usize).min(chunk.len());
        f.write_all(&chunk[..n])
            .map_err(|e| format!("overwrite failed: {e}"))?;
        remaining -= n as u64;
    }
    f.sync_all().map_err(|e| format!("sync failed: {e}"))?;
    drop(f);
    std::fs::remove_file(file).map_err(|e| format!("remove failed: {e}"))
}

fn cmd_import(file: &str, vault_name: &str, delete_after: bool, dry_run: bool) {
    if !std::path::Path::new(file).exists() {
        eprintln!("{} File not found: {}", "✗".red(), file);
        exit(1);
    }
    let content = match std::fs::read_to_string(file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} Failed to read file: {}", "✗".red(), e);
            exit(1);
        }
    };

    let mut entries: Map<String, Value> = Map::new();
    let notes = match load_import_entries(file, &content, &mut entries) {
        Ok(notes) => notes,
        Err(msg) => {
            eprintln!("{} {}", "✗".red(), msg);
            exit(1);
        }
    };
    for note in &notes {
        eprintln!("{} {}", "⚠".yellow(), note);
    }

    if entries.is_empty() {
        println!("{} No secrets found in file.", "⚠".yellow());
        return;
    }

    if dry_run {
        println!(
            "{} Dry run — {} secrets would be imported into vault '{}':",
            "ℹ".cyan(),
            entries.len(),
            vault_name
        );
        for k in entries.keys() {
            println!("  {}", k.green());
        }
        return;
    }

    if delete_after && !notes.is_empty() {
        eprintln!(
            "{} --delete-after refused: {} line(s) were skipped or reinterpreted. Nothing was imported; check the file and retry.",
            "✗".red(),
            notes.len()
        );
        exit(1);
    }

    let mut engine = require_unlock();
    let existing: std::collections::BTreeSet<String> = engine
        .list_keys(vault_name, &target_context())
        .unwrap_or_default()
        .into_iter()
        .collect();

    match engine.import_secrets(vault_name, &entries, &target_context()) {
        Ok(count) => {
            println!(
                "{} Imported {} secrets into vault '{}'",
                "✓".green(),
                count,
                vault_name
            );
            for k in entries.keys() {
                if existing.contains(k) {
                    println!(
                        "  {} {}",
                        k.green(),
                        "(replaced; previous value kept in history)".dimmed()
                    );
                } else {
                    println!("  {}", k.green());
                }
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }

    if delete_after {
        match overwrite_and_remove(file) {
            Ok(()) => println!(
                "{} Source file overwritten and removed: {} (best effort; SSDs and journaling or copy-on-write filesystems may keep copies)",
                "✓".green(),
                file
            ),
            Err(e) => {
                eprintln!(
                    "{} The secrets were imported, but the source file was not removed ({e}): {}",
                    "✗".red(),
                    file
                );
                exit(1);
            }
        }
    } else if !quiet() {
        println!(
            "{} Source file still exists. Delete it: rm \"{}\"",
            "⚠".yellow(),
            file
        );
    }
}

// ─── backup / restore ───────────────────────────────────────

// ─── protect ────────────────────────────────────────────────

// ─── run (agent-safe command execution) ─────────────────────

/// How `rotate` should set the rotated secret's expiry.
struct RotateExpiryArgs {
    ttl: Option<u64>,
    expires: Option<String>,
    no_expiry: bool,
}

impl RotateExpiryArgs {
    fn resolve(self) -> vaultly_core::vault::RotationExpiry {
        use vaultly_core::vault::RotationExpiry;
        match (self.ttl, self.expires, self.no_expiry) {
            (Some(secs), _, _) => RotationExpiry::At(expiry_from_ttl(secs)),
            (None, Some(iso), _) => RotationExpiry::At(iso),
            (None, None, true) => RotationExpiry::Clear,
            (None, None, false) => RotationExpiry::CarryForward,
        }
    }
}

/// Rotate a single existing key or (with --expired) every expired key in a
/// vault. Each rotated secret is overwritten with a fresh random value and
/// keeps its lifetime unless --ttl/--expires/--no-expiry say otherwise.
/// Rotation never creates a key (unless --create) or a vault. Never prints
/// values (agent-safe).
fn cmd_rotate(
    vault_name: &str,
    secret_key: Option<&str>,
    length: usize,
    symbols: bool,
    expired: bool,
    expiry: RotateExpiryArgs,
    create: bool,
) {
    if expired && secret_key.is_some() {
        eprintln!(
            "{} --expired rotates every expired secret; don't pass a key.",
            "✗".red()
        );
        exit(1);
    }
    if let Err(e) = vaultly_core::generate::check_length(length) {
        eprintln!("{} {e}", "✗".red());
        exit(1);
    }
    let expiry = expiry.resolve();

    let mut engine = require_unlock();

    if expired {
        let (targets, issued) = match engine.expired_by_remedy(vault_name, &target_context()) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{} {}", "✗".red(), e);
                exit(1);
            }
        };
        for key in &issued {
            let issuer = vaultly_core::engine::credential_issuer(key).unwrap_or("its provider");
            eprintln!(
                "{} {vault_name}/{key} is expired and was left alone: create a new one at {issuer}, then `vaultly add {vault_name} {key}`.",
                "!".yellow()
            );
        }
        if targets.is_empty() && !issued.is_empty() {
            exit(1);
        }
        if targets.is_empty() {
            println!("{} No expired secrets in '{}'.", "✓".green(), vault_name);
            return;
        }
        // Each write carries the caller's context, so policy checks `write`
        // for an agent and the audit log records the agent, not `human`.
        let ctx = target_context();
        let mut rotated = 0;
        let mut failed = 0;
        for key in &targets {
            let new_value = vaultly_core::generate::generate_secret(length, symbols);
            match engine.rotate_secret(vault_name, key, &new_value, &expiry, &ctx) {
                Ok(_) => {
                    println!("{} {}/{} rotated in Vaultly", "✓".green(), vault_name, key);
                    note_dependents(&mut engine, &ctx, vault_name, key);
                    rotated += 1;
                }
                Err(e) => {
                    eprintln!("{} {}/{}: {}", "✗".red(), vault_name, key, e);
                    failed += 1;
                }
            }
        }
        println!(
            "{} Rotated {} expired secret(s) in '{}'.",
            if failed == 0 {
                "✓".green()
            } else {
                "✗".red()
            },
            rotated,
            vault_name
        );
        note_local_rotation();
        if failed > 0 {
            eprintln!(
                "{} {} expired secret(s) could not be rotated.",
                "✗".red(),
                failed
            );
        }
        if failed > 0 || !issued.is_empty() {
            exit(1);
        }
        return;
    }

    let key = match secret_key {
        Some(k) => k,
        None => {
            eprintln!("{} A key is required unless --expired is set.", "✗".red());
            exit(1);
        }
    };
    let new_value = vaultly_core::generate::generate_secret(length, symbols);
    let ctx = target_context();
    let result = match engine.rotate_secret(vault_name, key, &new_value, &expiry, &ctx) {
        Err(VaultError::SecretNotFound(..) | VaultError::VaultNotFound(_)) if create => {
            let at = match &expiry {
                vaultly_core::vault::RotationExpiry::At(at) => Some(at.clone()),
                _ => None,
            };
            engine
                .add_secret_with_expiry(vault_name, key, &new_value, at.as_deref(), &ctx)
                .map(|()| at)
        }
        other => other,
    };
    match result {
        Ok(expires_at) => {
            let suffix = match expires_at {
                Some(at) => format!(" (expires {at})"),
                None => String::new(),
            };
            println!(
                "{} {vault_name}/{key} rotated in Vaultly{suffix}",
                "✓".green()
            );
            note_dependents(&mut engine, &ctx, vault_name, key);
            note_local_rotation();
        }
        Err(e @ (VaultError::SecretNotFound(..) | VaultError::VaultNotFound(_))) => {
            eprintln!(
                "{} {} Nothing was created; pass --create to add a new key.",
                "✗".red(),
                e
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

/// Reset a password at its provider and store the new one. Exits like
/// `deploy`: 0 when the provider confirmed it, 3 when it is not finished.
async fn cmd_rotate_at_provider(vault: &str, role: &str, keys: &[String], json: bool) {
    use vaultly_core::receipt::OperationState;
    let mut engine = require_unlock();
    let done = match engine
        .rotate_at_provider(vault, role, keys, &target_context())
        .await
    {
        Ok(done) => done,
        Err(e) => fail_operation(&mut engine, serde_json::json!({ "role": role }), &e, json),
    };
    let receipt = engine.take_last_receipt();
    if json || agent_mode() {
        println!(
            "{}",
            serde_json::json!({
                "status": done.state.as_str(), "vault": done.vault, "role": done.role,
                "replaced": done.replaced, "stillOld": done.still_old,
                "outdatedCopies": done.outdated_copies, "receipt": receipt,
            })
        );
    } else {
        let sign = match done.state {
            OperationState::Succeeded => "✓".green(),
            _ => "!".yellow(),
        };
        println!("{sign} {done}");
        if let Some(receipt) = receipt {
            println!("  Receipt: vaultly receipts show {}", receipt.operation_id);
        }
    }
    match done.state {
        OperationState::Succeeded => {}
        OperationState::Submitted => exit(3),
        _ => exit(1),
    }
}

/// What still has the old value after `key` changed in the vault.
fn note_dependents(engine: &mut VaultEngine, ctx: &CallerContext, vault: &str, key: &str) {
    if quiet() {
        return;
    }
    for dependent in engine.dependents(ctx, vault, key) {
        println!("  used by {dependent}");
    }
}

/// A rotation is not a rotation at the provider; say so every time.
fn note_local_rotation() {
    if !quiet() {
        println!(
            "{}",
            "  Only Vaultly's copy changed. If a provider issued this credential, undo it with `vaultly rollback` and create a new one there.\n  `vaultly sync status` lists copies that still have the old value."
                .dimmed()
        );
    }
}

// ─── cf add ─────────────────────────────────────────────────

fn cmd_cf_add(
    name: Option<&str>,
    token: Option<&str>,
    account_id: Option<&str>,
    email: Option<&str>,
    api_key: Option<&str>,
) {
    if token.is_some() {
        warn_argv_secret("--token");
    }
    if api_key.is_some() {
        warn_argv_secret("--api-key");
    }
    let mut engine = require_unlock();

    let name = match name {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => prompt::prompt_line("Account name (e.g. personal, work, client-x): "),
    };
    if name.is_empty() {
        eprintln!("{} Name required.", "✗".red());
        exit(1);
    }
    let vault_name = cf_vault(&name);

    // A value left blank at a prompt keeps whatever is already stored.
    let non_empty = |s: String| (!s.is_empty()).then_some(s);
    let mut token = token.map(|s| s.to_string()).and_then(non_empty);
    let mut email = email.map(|s| s.to_string()).and_then(non_empty);
    let mut api_key = api_key.map(|s| s.to_string()).and_then(non_empty);

    if token.is_none() && !(email.is_some() && api_key.is_some()) {
        let method = prompt::prompt_line("Auth method — [1] API token, [2] Global API key: ");
        if method.trim() == "2" {
            email = non_empty(prompt::prompt_line("CLOUDFLARE_EMAIL (global key): "));
            api_key = non_empty(prompt::prompt_password(
                "CLOUDFLARE_API_KEY (global key; blank keeps the stored one): ",
            ));
        } else {
            token = non_empty(prompt::prompt_password(
                "CLOUDFLARE_API_TOKEN (blank keeps the stored one): ",
            ));
        }
    }

    let account_id = match account_id {
        Some(id) if !id.is_empty() => Some(id.to_string()),
        _ => non_empty(prompt::prompt_line("CLOUDFLARE_ACCOUNT_ID: ")),
    };

    let had_token = token.is_some();
    let had_email = email.is_some();
    let had_api_key = api_key.is_some();

    let writes: Vec<(&str, String)> = [
        ("CLOUDFLARE_API_TOKEN", token),
        ("CLOUDFLARE_EMAIL", email),
        ("CLOUDFLARE_API_KEY", api_key),
        ("CLOUDFLARE_ACCOUNT_ID", account_id),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|v| (key, v)))
    .collect();
    if writes.is_empty() {
        eprintln!(
            "{} Nothing to store: every value was left blank.",
            "✗".red()
        );
        exit(1);
    }

    let mut stored: Vec<&str> = Vec::new();
    let mut failures: Vec<(&str, VaultError)> = Vec::new();
    for (key, value) in &writes {
        match engine.add_secret(&vault_name, key, value, &target_context()) {
            Ok(()) => stored.push(key),
            Err(e) => failures.push((key, e)),
        }
    }
    if !failures.is_empty() {
        for (key, e) in &failures {
            eprintln!("{} Failed to store {key}: {e}", "✗".red());
        }
        if stored.is_empty() {
            eprintln!("{} Nothing was stored in '{}'.", "✗".red(), vault_name);
        } else {
            eprintln!(
                "{} Stored in '{}': {}. Re-run to retry the rest.",
                "⚠".yellow(),
                vault_name,
                stored.join(", ")
            );
        }
        exit(1);
    }

    let auth = if had_email && had_api_key {
        "global API key"
    } else if had_token {
        "API token"
    } else {
        "existing credentials kept"
    };
    println!(
        "{} Cloudflare account '{}' saved ({}; stored: {})",
        "✓".green(),
        vault_name,
        auth,
        stored.join(", ")
    );
    if quiet() {
        return;
    }
    println!(
        "{} Use it for discovery: vaultly cf zones {}",
        "".dimmed(),
        name
    );
    println!(
        "{} Adopt a deployment: vaultly target adopt --vault {} --config <WRANGLER_CONFIG>",
        "".dimmed(),
        vault_name
    );
    println!("{} Legacy fallback: vaultly target add ...", "".dimmed());
}

// ─── cf list ────────────────────────────────────────────────

fn cmd_cf_list(json: bool) {
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let vaults: Vec<String> = match engine.list_vaults(&target_context()) {
        Ok(v) => v.into_iter().filter(|v| v.starts_with("cf-")).collect(),
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if json {
        let accounts: Vec<Value> = vaults
            .iter()
            .map(|v| serde_json::json!({ "name": v.trim_start_matches("cf-"), "vault": v }))
            .collect();
        print_json(&serde_json::json!({ "accounts": accounts }));
        return;
    }
    if vaults.is_empty() {
        if !quiet() {
            println!("{}", "No Cloudflare accounts. Add one:".dimmed());
            println!("{}", "  vaultly cf add personal".cyan());
        }
        return;
    }
    if !quiet() {
        println!(
            "{}",
            format!("\n☁️  Cloudflare Accounts ({}):\n", vaults.len()).bold()
        );
    }
    for v in vaults {
        let name = v.trim_start_matches("cf-");
        println!("  {} {} (vault: {})", name.cyan(), "".dimmed(), v);
    }
    if !quiet() {
        println!();
    }
}

/// The caller of this CLI process: the explicit owner marker in verified
/// human mode, otherwise the `cli-agent` identity. Every engine call names
/// its caller; there is no implicit "human" default.
fn target_context() -> CallerContext {
    if agent_mode() {
        CallerContext::agent(vaultly_core::policy::CLI_AGENT)
    } else {
        CallerContext::owner().clone()
    }
}

fn cmd_target_list(json_output: bool) {
    let mut engine = engine();
    let ctx = target_context();
    let targets = match engine.store().load_deployment_targets() {
        Ok(targets) => targets,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    // Agents see only targets on vaults they may list (like MCP
    // `deploy_targets`), and need `list` at all.
    let targets: Vec<_> = if ctx.is_agent() {
        if let Err(e) = engine.list_vaults(&ctx) {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
        targets
            .into_iter()
            .filter(|t| engine.policy_allows(&ctx, vaultly_core::Operation::List, &t.vault))
            .collect()
    } else {
        targets
    };
    if json_output || agent_mode() {
        println!(
            "{}",
            serde_json::to_string_pretty(&targets).unwrap_or_else(|_| "[]".into())
        );
        return;
    }
    println!("\n🚀 Deployment targets ({}):\n", targets.len());
    for target in targets {
        println!(
            "  {}  {} → {} ({})",
            target.id.cyan(),
            target.vault,
            target.project,
            match target.provider {
                DeploymentProvider::Pages => "Pages",
                DeploymentProvider::Worker => "Worker",
                DeploymentProvider::Netlify => "Netlify",
            }
        );
    }
}

// One parameter per CLI flag; the shape is the command line, not a data model.
#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per command-line option"
)]
fn cmd_target_add(
    id: &str,
    provider: &str,
    vault: &str,
    account_id: &str,
    project: &str,
    project_dir: &str,
    build_command: &str,
    output_dir: &str,
    branch: Option<&str>,
    publish_source_maps: bool,
) {
    let provider = match provider {
        "pages" => DeploymentProvider::Pages,
        "worker" => DeploymentProvider::Worker,
        _ => {
            eprintln!("{} Provider must be pages or worker", "✗".red());
            exit(1);
        }
    };
    let dir = match std::fs::canonicalize(project_dir) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("{} Invalid project directory: {}", "✗".red(), e);
            exit(1);
        }
    };
    let target = DeploymentTarget {
        id: id.to_string(),
        provider,
        vault: vault.to_string(),
        account_id: account_id.to_string(),
        project: project.to_string(),
        project_dir: dir.to_string_lossy().to_string(),
        build_command: build_command.to_string(),
        output_dir: output_dir.to_string(),
        site_id: None,
        branch: branch.map(str::to_string),
        worker_package_deploy: false,
        compatibility_date: None,
        compatibility_flags: Vec::new(),
        config_path: None,
        config_digest: None,
        allow_create: false,
        // Human registration pins the repository's package.json/.npmrc/
        // lockfile so agents may later run its npm scripts with credentials
        // only while they stay unchanged. No package.json: nothing to pin.
        pinned_files: vaultly_core::deploy::pin_package_files(&dir).unwrap_or_default(),
        publish_source_maps: Some(publish_source_maps),
        accepted_migrations: Vec::new(),
        created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    if let Err(e) = target.validate() {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    }

    let mut engine = require_unlock();
    match engine.cf_account_id(vault) {
        Ok(actual) if actual == account_id => {}
        Ok(_) => {
            eprintln!(
                "{} Vault account ID does not match target account ID",
                "✗".red()
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
    // One locked, audited registry transaction. A registry that fails to
    // load (newer format, permissions, corruption) aborts instead of being
    // replaced by a list holding only this target.
    if let Err(e) = engine.add_deployment_target(&target, &target_context()) {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    }
    println!(
        "{} Registered deployment target '{}'",
        "✓".green(),
        target.id
    );
}

async fn cmd_target_adopt(
    vault: &str,
    config: &str,
    allow_create: bool,
    source_maps: Option<bool>,
    json_output: bool,
) {
    let netlify = vaultly_core::engine::netlify::is_netlify_config(Path::new(config));
    let vault_name = if netlify {
        vault.to_string()
    } else {
        cf_vault(vault)
    };
    let mut engine = require_unlock();
    let adopted = engine
        .adopt_deployment_target(
            &vault_name,
            Path::new(config),
            &target_context(),
            allow_create,
        )
        .await;
    // Owner-only follow-ups: the source-map choice, and pinning the
    // programs that receive this target's credentials (npm/npx and their
    // interpreter) so agents are refused if they are later replaced.
    let adopted = adopted.and_then(|target| match source_maps {
        Some(publish) if !agent_mode() => {
            engine.set_target_source_maps(&target.id, publish, &target_context())
        }
        _ => Ok(target),
    });
    // No program receives a credential for a Netlify site.
    if adopted.is_ok() && !netlify && !agent_mode() {
        pin_target_executables(&mut engine, json_output);
    }
    match adopted {
        Ok(target) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "adopted",
                        "target": target,
                    })
                );
            } else {
                println!(
                    "{} {} target '{}' for {} '{}'",
                    "✓".green(),
                    if allow_create {
                        "Adopted (provisioning)"
                    } else {
                        "Adopted"
                    },
                    target.id,
                    match target.provider {
                        DeploymentProvider::Pages => "Pages project",
                        DeploymentProvider::Worker => "Worker",
                        DeploymentProvider::Netlify => "Netlify site",
                    },
                    target.project
                );
            }
        }
        Err(e) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "error",
                        "error": e.to_string(),
                    })
                );
            } else {
                eprintln!("{} {}", "✗".red(), e);
            }
            exit(1);
        }
    }
}

/// Accept a migration without its file, or take that back when there is no
/// `reason`.
async fn cmd_target_accept_migration(
    id: &str,
    migration: &str,
    reason: Option<&str>,
    database: Option<&str>,
    json: bool,
) {
    let mut engine = require_owner_unlock();
    let target = load_target_or_exit(&engine, id);
    let ctx = target_context();
    let result = match reason {
        Some(reason) => engine
            .accept_missing_migration(&target, database, migration, reason, &ctx)
            .await
            .map(|(accepted, changed)| (Some(accepted), changed)),
        None => engine
            .revoke_accepted_migration(&target, database, migration, &ctx)
            .map(|changed| (None, changed)),
    };
    let (accepted, changed) = match result {
        Ok(done) => done,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if json {
        print_json(&serde_json::json!({
            "target": id,
            "migration": migration,
            "accepted": accepted,
            "changed": changed,
        }));
        return;
    }
    match (accepted, changed) {
        (Some(accepted), true) => println!(
            "{} Accepted '{migration}' for database {}. Nothing in the database has changed. Next: vaultly preflight {id}",
            "✓".green(),
            accepted.database_id
        ),
        (Some(accepted), false) => println!(
            "{} '{migration}' was already accepted on {}: {}",
            "ℹ".cyan(),
            accepted.accepted_at,
            accepted.reason
        ),
        (None, true) => println!("{} '{migration}' is no longer accepted", "✓".green()),
        (None, false) => println!("{} '{migration}' was not accepted", "ℹ".cyan()),
    }
}

fn cmd_target_remove(id: &str) {
    let mut engine = VaultEngine::new(None);
    match engine.remove_deployment_target(id, &target_context()) {
        Ok(true) => println!("{} Removed deployment target '{}'", "✓".green(), id),
        Ok(false) => {
            eprintln!("{} Target '{}' not found", "✗".red(), id);
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

fn load_target_or_exit(engine: &VaultEngine, id: &str) -> vaultly_core::DeploymentTarget {
    let targets = match engine.store().load_deployment_targets() {
        Ok(targets) => targets,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    match targets.into_iter().find(|target| target.id == id) {
        Some(target) => target,
        None => {
            eprintln!(
                "{} Deployment target '{}' not found. Run: vaultly target list",
                "✗".red(),
                id
            );
            exit(1);
        }
    }
}

async fn cmd_exec_target(id: &str, script: &str, confirm: Option<&str>, json_output: bool) {
    let mut engine = require_unlock();
    let target = load_target_or_exit(&engine, id);
    let result = match engine
        .exec_target_script(&target, script, confirm, &target_context())
        .await
    {
        Ok(result) => result,
        Err(e) => fail_target(&mut engine, id, Some(script), &e, json_output),
    };
    let receipt = engine.take_last_receipt();
    if json_output || agent_mode() {
        println!("{}", with_receipt(&result, receipt.as_ref()));
        return;
    }
    println!(
        "{} Ran '{}' on '{}'",
        "✓".green(),
        result.script,
        result.target
    );
    println!("  Injected keys: {}", result.injected_keys.join(", "));
    println!("  The script reported success. Vaultly did not check what it did.");
    if let Some(receipt) = receipt {
        println!("  Receipt: vaultly receipts show {}", receipt.operation_id);
    }
}

async fn cmd_preflight_target(id: &str, json_output: bool) {
    use vaultly_core::engine::preflight::Readiness;
    let mut engine = require_unlock();
    let target = load_target_or_exit(&engine, id);
    let result = match engine.preflight_target(&target, &target_context()).await {
        Ok(result) => result,
        Err(e) => fail_target(&mut engine, id, None, &e, json_output),
    };
    if json_output || agent_mode() {
        println!("{}", serde_json::json!(result));
    } else {
        print_preflight(&result);
    }
    // Inconclusive or refused must never read as "go ahead".
    if !matches!(
        result.readiness,
        Readiness::Ready | Readiness::NeedsAttention
    ) {
        exit(1);
    }
}

fn print_preflight(result: &vaultly_core::engine::preflight::TargetPreflight) {
    use vaultly_core::engine::preflight::{CheckStatus, Readiness};
    let headline = format!("{}: {}", result.target, result.readiness.as_str());
    println!(
        "{}",
        match result.readiness {
            Readiness::Ready => headline.green(),
            Readiness::NeedsAttention => headline.yellow(),
            _ => headline.red(),
        }
        .bold()
    );
    let destination = [
        Some(match result.provider {
            DeploymentProvider::Netlify => format!("Netlify site '{}'", result.project),
            _ => format!("Cloudflare {:?} '{}'", result.provider, result.project),
        }),
        result.environment.clone(),
        result.branch.as_ref().map(|b| format!("branch {b}")),
        result
            .revision
            .as_ref()
            .map(|r| format!("commit {}", &r[..r.len().min(12)])),
    ];
    let destination: Vec<String> = destination.into_iter().flatten().collect();
    println!("  {}", destination.join(" · ").dimmed());
    println!();
    for check in &result.checks {
        let (mark, name) = match check.status {
            CheckStatus::Ok => ("✓".green(), check.name.normal()),
            CheckStatus::Attention => ("!".yellow(), check.name.yellow()),
            CheckStatus::Blocked => ("✗".red(), check.name.red()),
            CheckStatus::Unknown => ("?".yellow(), check.name.yellow()),
        };
        println!("  {mark} {name:<12} {}", check.detail);
    }
    if !quiet() {
        println!("\n{}", "What a deploy does:".bold());
        for change in &result.changes {
            println!("  - {change}");
        }
        println!("  - {}", result.verification);
    }
    if !result.next_actions.is_empty() {
        println!("\n{}", "Next:".bold());
        for action in &result.next_actions {
            println!("  {action}");
        }
    }
}

/// Human-mode adoption pins npm/npx (and their interpreter). Unresolvable
/// commands are reported, never fatal.
fn pin_target_executables(engine: &mut VaultEngine, json_output: bool) {
    let commands = vec!["npm".to_string(), "npx".to_string()];
    match engine.pin_executables(&commands, &target_context()) {
        Ok((pins, _)) if !json_output && !quiet() => {
            for pin in pins {
                eprintln!(
                    "  pinned {} -> {} (sha256 {})",
                    pin.command,
                    pin.path,
                    &pin.sha256[..16]
                );
            }
        }
        Ok(_) => {}
        Err(e) => eprintln!(
            "{} Could not pin npm/npx: {e}. Pin later with: VAULTLY_HUMAN_MODE=1 vaultly target pin",
            "⚠".yellow()
        ),
    }
}

fn cmd_target_pin(commands: &[String], show: bool, json_output: bool) {
    let commands: Vec<String> = if commands.is_empty() {
        vaultly_core::exec_pins::DEFAULT_PINNED_COMMANDS
            .iter()
            .map(|c| c.to_string())
            .collect()
    } else {
        commands.to_vec()
    };
    let mut engine = require_unlock();
    if show {
        let mut rows = Vec::new();
        for command in &commands {
            match engine.check_executable_pins(std::slice::from_ref(command)) {
                Ok(list) => {
                    for (name, path, status) in list {
                        let status = match status {
                            vaultly_core::exec_pins::PinStatus::Match => "match",
                            vaultly_core::exec_pins::PinStatus::Unpinned => "unpinned",
                            vaultly_core::exec_pins::PinStatus::Mismatch { .. } => "mismatch",
                        };
                        rows.push(
                            serde_json::json!({"command": name, "path": path, "status": status}),
                        );
                    }
                }
                Err(VaultError::Policy(e)) => {
                    eprintln!("{} {e}", "✗".red());
                    exit(1);
                }
                Err(e) => rows.push(serde_json::json!({
                    "command": command,
                    "status": "unresolved",
                    "error": e.to_string(),
                })),
            }
        }
        if json_output || agent_mode() {
            println!("{}", serde_json::json!({ "pins": rows }));
        } else {
            for row in rows {
                println!(
                    "  {:<6} {:<9} {}",
                    row["command"].as_str().unwrap_or(""),
                    row["status"].as_str().unwrap_or(""),
                    row["path"]
                        .as_str()
                        .or_else(|| row["error"].as_str())
                        .unwrap_or("")
                );
            }
        }
        return;
    }
    match engine.pin_executables(&commands, &target_context()) {
        Ok((pins, skipped)) => {
            if json_output {
                println!(
                    "{}",
                    serde_json::json!({
                        "pinned": pins,
                        "skipped": skipped
                            .iter()
                            .map(|(c, e)| serde_json::json!({"command": c, "error": e}))
                            .collect::<Vec<_>>(),
                    })
                );
                return;
            }
            for pin in &pins {
                println!(
                    "{} Pinned {} -> {} (sha256 {})",
                    "✓".green(),
                    pin.command,
                    pin.path,
                    &pin.sha256[..16]
                );
            }
            for (command, error) in &skipped {
                eprintln!("{} Not pinned: {command} ({error})", "⚠".yellow());
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

async fn cmd_deploy_target(id: &str, json_output: bool, allow_secret_in_output: bool) {
    if allow_secret_in_output {
        if agent_mode() {
            block_in_agent_mode("deploy --allow-secret-in-output");
        }
        // A typed word, not y/N: publishing a stored value is irreversible.
        if !test_hooks::non_tty_human_allowed() {
            let typed = prompt::prompt_line(&format!(
                "Publishing '{id}' even if the secret scan flags it can expose a stored credential publicly. Type PUBLISH to continue: "
            ));
            if typed != "PUBLISH" {
                eprintln!(
                    "{} Confirmation did not match; nothing was deployed.",
                    "✗".red()
                );
                exit(1);
            }
        }
    }
    let mut engine = require_unlock();
    let target = load_target_or_exit(&engine, id);
    let options = vaultly_core::DeployOptions {
        allow_secret_in_output,
    };
    let result = match engine
        .deploy_target_with(&target, options, &target_context())
        .await
    {
        Ok(result) => result,
        Err(e) => fail_target(&mut engine, id, None, &e, json_output),
    };
    let receipt = engine.take_last_receipt();
    let live = result.verification != Some(vaultly_core::receipt::Verification::Pending);
    if json_output || agent_mode() {
        println!("{}", with_receipt(&result, receipt.as_ref()));
    } else {
        print_deployment(&result, live);
        if let Some(receipt) = receipt {
            println!("  Receipt: vaultly receipts show {}", receipt.operation_id);
        }
    }
    if !live {
        exit(EXIT_SUBMITTED);
    }
}

/// Exit code of a deploy the provider accepted but had not finished when
/// Vaultly stopped waiting: neither success (0) nor failure (1).
const EXIT_SUBMITTED: i32 = 3;

fn with_receipt(
    result: &impl serde::Serialize,
    receipt: Option<&vaultly_core::receipt::Receipt>,
) -> Value {
    let mut out = serde_json::json!(result);
    if let Some(receipt) = receipt {
        out["receipt"] = serde_json::json!(receipt);
    }
    out
}

fn print_deployment(result: &vaultly_core::DeploymentResult, live: bool) {
    let place = result
        .environment
        .as_deref()
        .map(|environment| format!(" to {environment}"))
        .unwrap_or_default();
    if live {
        println!("{} Deployed '{}'{place}", "✓".green(), result.target);
    } else {
        println!(
            "{} Submitted '{}'{place}. {} is still working on it, so it is not live yet.",
            "…".yellow(),
            result.target,
            result.provider.company()
        );
    }
    if let Some(url) = &result.url {
        println!("  URL: {url}");
    }
    if result.files > 0 {
        println!("  Files: {}", result.files);
    }
    for check in &result.unverified {
        println!("  {} Not verified: {check}", "!".yellow());
    }
}

// ─── cf deploy ──────────────────────────────────────────────

// ─── cf zones ───────────────────────────────────────────────

async fn cmd_cf_zones(name: &str, json: bool) {
    let vault_name = cf_vault(name);
    let mut engine = require_unlock();

    match engine
        .cloudflare_list_all(&vault_name, "/zones", 50, &target_context())
        .await
    {
        Ok(listed) => {
            let zones = listed.items;
            if json {
                let zones: Vec<Value> = zones
                    .iter()
                    .map(|z| {
                        serde_json::json!({
                            "name": z.get("name").and_then(Value::as_str),
                            "id": z.get("id").and_then(Value::as_str),
                            "status": z.get("status").and_then(Value::as_str),
                        })
                    })
                    .collect();
                print_json(&serde_json::json!({
                    "zones": zones,
                    "truncated": listed.truncated,
                }));
                return;
            }
            if !quiet() {
                println!(
                    "{}",
                    format!("\n☁️  Zones for '{}' ({}):\n", name, zones.len()).bold()
                );
                if listed.truncated {
                    println!("  (truncated: more zones exist than Vaultly reads)");
                }
            }
            for z in zones {
                let zone_name = z.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                let id = z.get("id").and_then(|i| i.as_str()).unwrap_or("?");
                let status = z.get("status").and_then(|s| s.as_str()).unwrap_or("?");
                println!(
                    "  {} {} id={} status={}",
                    zone_name.green(),
                    "".dimmed(),
                    id,
                    status
                );
            }
            println!();
        }
        Err(e) => {
            eprintln!("{} Failed to fetch zones: {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── cf dns-delete ──────────────────────────────────────────

// ─── cf helpers ─────────────────────────────────────────────

// ─── cf cache-purge ─────────────────────────────────────────

// ─── cf r2 ──────────────────────────────────────────────────

// ─── cf kv ──────────────────────────────────────────────────

// ─── cf d1 ──────────────────────────────────────────────────

// ─── cf pages ───────────────────────────────────────────────

async fn cmd_cf_pages(name: &str, json: bool) {
    let vault_name = cf_vault(name);
    let mut engine = require_unlock();
    let account_id = match engine.cf_account_id(&vault_name) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    };
    let path = format!(
        "/accounts/{}/pages/projects",
        vaultly_core::urlencode(&account_id)
    );
    match engine
        .cloudflare_list_all(&vault_name, &path, 10, &target_context())
        .await
    {
        Ok(listed) => {
            let names: Vec<String> = listed
                .items
                .iter()
                .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(str::to_string))
                .collect();
            if json {
                print_json(&serde_json::json!({
                    "projects": names,
                    "truncated": listed.truncated,
                }));
                return;
            }
            if !quiet() {
                println!("☁️  Pages projects for '{}' ({}):", name, names.len());
                if listed.truncated {
                    println!("  (truncated: more projects exist than Vaultly reads)");
                }
            }
            for n in &names {
                println!("  - {}", n.green());
            }
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

/// Show a Pages project's bindings (`/pages/projects/{name}/bindings`):
/// binding names, kinds and non-secret values. Secret bindings are reported
/// by name only — their values are never fetched or printed.
async fn cmd_cf_pages_bindings(name: &str, project: &str, json: bool) {
    let mut engine = require_unlock();
    let bindings = match engine
        .pages_bindings(&cf_vault(name), project, &target_context())
        .await
    {
        Ok(bindings) => bindings,
        Err(e) => fail(&e, json),
    };
    if json {
        return print_json(&serde_json::json!({ "project": project, "bindings": bindings }));
    }
    if bindings.is_empty() {
        println!("Pages project '{project}' has no bindings or variables.");
    }
    let mut environment = "";
    for binding in &bindings {
        if binding.environment != environment {
            environment = binding.environment;
            println!("{}", environment.bold());
        }
        println!(
            "  {:<24} {:<28} {}",
            binding.kind,
            binding.name,
            binding.resource.as_deref().unwrap_or("-").dimmed()
        );
    }
}

/// Which account storage inventory `cf d1|r2|kv` reports.
enum StorageListing {
    D1,
    R2,
    Kv,
}

impl StorageListing {
    fn label(&self) -> &'static str {
        match self {
            StorageListing::D1 => "D1 databases",
            StorageListing::R2 => "R2 buckets",
            StorageListing::Kv => "KV namespaces",
        }
    }
}

/// List D1 databases / R2 buckets / KV namespaces in a CF account. Names and
/// ids only, matching the agent-safe MCP tools.
async fn cmd_cf_storage(name: &str, listing: StorageListing, json: bool) {
    let vault_name = cf_vault(name);
    let mut engine = require_unlock();
    let listed = match listing {
        StorageListing::D1 => {
            engine
                .list_d1_databases(&vault_name, &target_context())
                .await
        }
        StorageListing::R2 => engine.list_r2_buckets(&vault_name, &target_context()).await,
        StorageListing::Kv => {
            engine
                .list_kv_namespaces(&vault_name, &target_context())
                .await
        }
    };
    match listed {
        Ok(items) => {
            if json {
                let items: Vec<Value> = items
                    .iter()
                    .map(|item| serde_json::json!({ "name": item.name, "id": item.id }))
                    .collect();
                print_json(&serde_json::json!({ "items": items }));
                return;
            }
            if !quiet() {
                println!("☁️  {} for '{}' ({}):", listing.label(), name, items.len());
            }
            for item in &items {
                if item.id.is_empty() {
                    println!("  - {}", item.name.green());
                } else {
                    println!("  - {} id={}", item.name.green(), item.id);
                }
            }
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── cf bindings / triggers ─────────────────────────────────
// ─── cf ssl / certificates ──────────────────────────────────

// ─── cf firewall ────────────────────────────────────────────

// ─── cf lb ──────────────────────────────────────────────────

// ─── cf email ───────────────────────────────────────────────

// ─── cf github sync ─────────────────────────────────────────

async fn cmd_cf_sync_github_secret(
    from_vault: &str,
    from_key: &str,
    repo: &str,
    secret: &str,
    env: Option<&str>,
    json_output: bool,
) {
    // Agent-safe by construction: the value never reaches CLI output.
    // Authorization is enforced by the engine's github_sync policy op.
    let mut engine = require_unlock();
    match engine
        .sync_github_secret(from_vault, from_key, repo, secret, env, &target_context())
        .await
    {
        Ok(status) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({"repo": repo, "env": env, "secret": secret, "status": "synced", "detail": status})
                );
            } else {
                println!("{} {}", "✓".green(), status);
            }
        }
        Err(e) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({"repo": repo, "env": env, "secret": secret, "status": "failed", "error": e.to_string()})
                );
            } else {
                eprintln!("{} {}", "✗".red(), e);
            }
            exit(1);
        }
    }
}

// ─── cf versions / dns / vercel sync ───────────────────────

async fn cmd_cf_versions(name: &str, script_name: &str, json_output: bool) {
    let vault_name = cf_vault(name);
    let mut engine = require_unlock();
    match engine
        .list_worker_versions(&vault_name, script_name, &target_context())
        .await
    {
        Ok(versions) => {
            if json_output {
                print_json(&versions);
                return;
            }
            println!(
                "☁️  Worker '{}' versions ({}):",
                script_name,
                versions.len()
            );
            for v in &versions {
                let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("?");
                let created = v
                    .get("created_on")
                    .or_else(|| v.get("createdOn"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("-");
                let author = v
                    .get("author_email")
                    .or_else(|| v.get("authorEmail"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("-");
                println!("  - {}  {}  {}", id.green(), created, author);
            }
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

async fn cmd_cf_dns_list(account: &str, zone: &str, json_output: bool) {
    let vault_name = cf_vault(account);
    let mut engine = require_unlock();
    match engine
        .dns_list_all(&vault_name, zone, &target_context())
        .await
    {
        Ok(listed) => {
            if json_output {
                print_json(&serde_json::json!({
                    "result": listed.items,
                    "truncated": listed.truncated,
                }));
                return;
            }
            let records = listed.items;
            println!("☁️  DNS records in zone '{}' ({}):", zone, records.len());
            if listed.truncated {
                println!("  (truncated: more records exist than Vaultly reads)");
            }
            for r in &records {
                let id = r.get("id").and_then(|x| x.as_str()).unwrap_or("?");
                let rtype = r.get("type").and_then(|x| x.as_str()).unwrap_or("?");
                let name = r.get("name").and_then(|x| x.as_str()).unwrap_or("?");
                let content = r.get("content").and_then(|x| x.as_str()).unwrap_or("");
                let proxied = r.get("proxied").and_then(|x| x.as_bool()).unwrap_or(false);
                println!(
                    "  - {} {:<6} {} -> {}{}",
                    id.dimmed(),
                    rtype,
                    name,
                    content,
                    if proxied { " [proxied]" } else { "" }
                );
            }
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per command-line option"
)]
async fn cmd_cf_dns_upsert(
    account: &str,
    zone: &str,
    record_type: &str,
    name: &str,
    content: &str,
    proxied: Option<bool>,
    ttl: Option<u32>,
    json_output: bool,
) {
    let vault_name = cf_vault(account);
    let mut engine = require_unlock();
    match engine
        .dns_upsert(
            &vault_name,
            zone,
            record_type,
            name,
            content,
            proxied,
            ttl,
            &target_context(),
        )
        .await
    {
        Ok(result) => {
            if json_output {
                print_json(&result.data);
                if !(200..300).contains(&result.status) {
                    exit(1);
                }
                return;
            }
            if (200..300).contains(&result.status) {
                let id = result
                    .data
                    .get("result")
                    .and_then(|r| r.get("id"))
                    .and_then(|x| x.as_str())
                    .unwrap_or("?");
                println!(
                    "{} DNS record {} {} -> {} (id {})",
                    "✓".green(),
                    record_type,
                    name,
                    content,
                    id
                );
            } else {
                eprintln!("{} Cloudflare error (HTTP {})", "✗".red(), result.status);
                exit(1);
            }
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

async fn cmd_cf_dns_delete(account: &str, zone: &str, record_id: &str, yes: bool) {
    if !yes
        && !prompt::prompt_confirm(
            &format!("Delete DNS record '{}' from zone '{}'?", record_id, zone)
                .red()
                .to_string(),
        )
    {
        println!("{}", "Cancelled.".dimmed());
        return;
    }
    let vault_name = cf_vault(account);
    let mut engine = require_unlock();
    match engine
        .dns_delete(&vault_name, zone, record_id, &target_context())
        .await
    {
        Ok(result) if (200..300).contains(&result.status) => {
            println!("{} Deleted DNS record {}", "✓".green(), record_id);
        }
        Ok(result) => {
            eprintln!("{} Cloudflare error (HTTP {})", "✗".red(), result.status);
            exit(1);
        }
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "one parameter per command-line option"
)]
async fn cmd_cf_sync_vercel_env(
    from_vault: &str,
    from_key: &str,
    project: &str,
    env: Option<&str>,
    target: &str,
    team: Option<&str>,
    json_output: bool,
) {
    let mut engine = require_unlock();
    match engine
        .sync_vercel_env(
            from_vault,
            from_key,
            project,
            env,
            target,
            team,
            &target_context(),
        )
        .await
    {
        Ok(status) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({
                        "project": project,
                        "env": env.unwrap_or(from_key),
                        "target": target,
                        "status": "synced",
                        "detail": status
                    })
                );
            } else {
                println!("{} {}", "✓".green(), status);
            }
        }
        Err(e) => {
            if json_output || agent_mode() {
                println!(
                    "{}",
                    serde_json::json!({
                        "project": project,
                        "env": env.unwrap_or(from_key),
                        "target": target,
                        "status": "failed",
                        "error": e.to_string()
                    })
                );
            } else {
                eprintln!("{} {}", "✗".red(), e);
            }
            exit(1);
        }
    }
}

async fn cmd_sync_copy(
    vault: &str,
    key: &str,
    to: &str,
    name: Option<&str>,
    env: Option<&str>,
    json_output: bool,
) {
    let mut engine = require_unlock();
    let result = engine
        .copy_secret(vault, key, to, name, env, &target_context())
        .await;
    if json_output || agent_mode() {
        let mut answer = serde_json::json!({
            "destination": to, "name": name.unwrap_or(key), "environment": env,
        });
        match &result {
            Ok(detail) => {
                answer["status"] = "copied".into();
                answer["detail"] = detail.as_str().into();
            }
            Err(e) => {
                answer["status"] = "failed".into();
                answer["error"] = e.to_string().into();
            }
        }
        println!("{answer}");
    } else {
        match &result {
            Ok(detail) => println!("{} {detail}", "✓".green()),
            Err(e) => eprintln!("{} {e}", "✗".red()),
        }
    }
    if result.is_err() {
        exit(1);
    }
}

// ─── cf secrets ─────────────────────────────────────────────
async fn cmd_cf_secrets(
    name: &str,
    script_name: &str,
    list: bool,
    set: Option<String>,
    value: Option<String>,
    value_stdin: bool,
    delete: Option<String>,
) {
    block_in_agent_mode("cf secrets");
    if value.is_some() {
        warn_argv_secret("--value");
    }
    let vault_name = cf_vault(name);
    let mut engine = require_unlock();

    // clap's `action` group guarantees exactly one of the three.
    let action = if list {
        "list"
    } else if set.is_some() {
        "set"
    } else {
        "delete"
    };

    let secret_name = set.as_deref().or(delete.as_deref());
    let mut value = value;
    if action == "set" {
        if value_stdin {
            value = Some(read_value_stdin());
        } else if value.is_none() {
            value = Some(prompt::prompt_secret(&format!(
                "Secret value for '{}': ",
                secret_name.unwrap_or_default()
            )));
        }
        if value.as_deref() == Some("") {
            eprintln!(
                "{} Refusing to set an empty secret value; nothing was sent.",
                "✗".red()
            );
            exit(1);
        }
    }

    match engine
        .worker_secrets(
            &vault_name,
            script_name,
            action,
            secret_name,
            value.as_deref(),
            &target_context(),
        )
        .await
    {
        Ok(r) if action == "list" && !(200..300).contains(&r.status) => {
            eprintln!(
                "{} Listing secrets failed (HTTP {}): {}",
                "✗".red(),
                r.status,
                serde_json::to_string(&r.data).unwrap_or_default()
            );
            exit(1);
        }
        Ok(r) => match action {
            "list" => {
                let names: Vec<String> = r
                    .data
                    .get("result")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|s| {
                                s.get("name")
                                    .and_then(|n| n.as_str())
                                    .map(|n| n.to_string())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if !quiet() {
                    println!(
                        "{}",
                        format!("\n🔑 Secrets in '{}' ({}):\n", script_name, names.len()).bold()
                    );
                }
                for n in names {
                    println!("  - {}", n);
                }
                if !quiet() {
                    println!("{}", "\n(names only — values are never returned)".dimmed());
                }
            }
            "set" => {
                print_cf_result(
                    &r,
                    &format!(
                        "Set secret '{}' on '{}'",
                        secret_name.unwrap_or_default(),
                        script_name
                    ),
                );
            }
            _ => {
                print_cf_result(
                    &r,
                    &format!(
                        "Deleted secret '{}' from '{}'",
                        secret_name.unwrap_or_default(),
                        script_name
                    ),
                );
            }
        },
        Err(e) => {
            eprintln!("{} Failed: {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── template ───────────────────────────────────────────────

// ─── keychain ───────────────────────────────────────────────

fn cmd_keychain_store() {
    if !keychain::is_keychain_available() {
        eprintln!(
            "{} OS credential store is unavailable. {}",
            "✗".red(),
            keychain::unlock_setup_hint()
        );
        exit(1);
    }
    let pw = owner_password("🔑 Master password to store in the OS credential store: ");

    let mut engine = engine();
    if engine.unlock(&pw).is_err() {
        eprintln!("{} Wrong password.", "✗".red());
        exit(1);
    }
    if keychain::auto_unlock_requires_opt_in() && !confirm_auto_unlock() {
        eprintln!("{} Cancelled; nothing was stored.", "✗".red());
        exit(1);
    }
    match keychain::store_in_keychain_result(&pw) {
        Ok(()) => {
            if !record_auto_unlock_opt_in() {
                exit(1);
            }
            println!(
                "{} Master password stored in {}.",
                "✓".green(),
                keychain::backend_name()
            );
            println!(
                "{}",
                "  MCP server will auto-unlock without password prompt.".dimmed()
            );
        }
        Err(e) => {
            eprintln!(
                "{} Failed to store in the OS credential store: {e}",
                "✗".red()
            );
            exit(1);
        }
    }
}

/// Ask whether agents may unlock with a stored copy of the master password.
/// Where any process of the same user can read that copy (Linux), the owner
/// sees a warning first: the answer is an explicit opt-in.
fn confirm_auto_unlock() -> bool {
    if keychain::auto_unlock_requires_opt_in() {
        eprintln!("{} {}", "⚠".yellow(), keychain::LINUX_SAME_USER_WARNING);
    }
    prompt::prompt_confirm(&format!(
        "Store the master password in {}, so that agents can unlock without it?",
        keychain::backend_name()
    ))
}

/// Persist the Linux opt-in after a successful store. Reports failure.
fn record_auto_unlock_opt_in() -> bool {
    if !keychain::auto_unlock_requires_opt_in() {
        return true;
    }
    match keychain::set_auto_unlock_opt_in(true) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "{} The password was stored, but recording the auto-unlock opt-in failed: {e}",
                "✗".red()
            );
            false
        }
    }
}

/// Owner-facing description of the auto-unlock state for status/doctor.
fn auto_unlock_state() -> &'static str {
    if !keychain::auto_unlock_requires_opt_in() {
        "enabled"
    } else if keychain::auto_unlock_opted_in() {
        "enabled (owner opted in; same-user processes can read the keyring item)"
    } else {
        "disabled (owner opt-in required: VAULTLY_HUMAN_MODE=1 vaultly keychain store)"
    }
}

fn cmd_keychain_remove() {
    match keychain::delete_from_keychain_result() {
        Ok(()) => println!("{} Removed from {}.", "✓".green(), keychain::backend_name()),
        Err(keychain::KeychainError::Absent) => println!(
            "{} No {} entry found.",
            "⚠".yellow(),
            keychain::backend_name()
        ),
        Err(keychain::KeychainError::Unavailable) => {
            eprintln!("{} OS credential store unavailable.", "✗".red());
            exit(1);
        }
        Err(keychain::KeychainError::Operational(msg)) => {
            eprintln!(
                "{} Failed to remove the {} entry: {msg}",
                "✗".red(),
                keychain::backend_name()
            );
            exit(1);
        }
    }
}

fn cmd_keychain_status() {
    if !keychain::is_keychain_available() {
        println!(
            "{} OS credential store unavailable. {}",
            "⚠".yellow(),
            keychain::unlock_setup_hint()
        );
        return;
    }
    if keychain::keychain_entry_exists() {
        println!(
            "{} Master password is stored in {}.",
            "✓".green(),
            keychain::backend_name()
        );
    } else {
        println!(
            "{} No {} entry. Run: vaultly keychain store",
            "".dimmed(),
            keychain::backend_name()
        );
    }
    println!("  Agent auto-unlock: {}", auto_unlock_state());
    if keychain::legacy_master_item_present().unwrap_or(false) {
        println!(
            "{} A legacy unscoped master-password item (readable by any application) is still present. Run `vaultly keychain store` or `vaultly keychain remove` to migrate or delete it.",
            "⚠".yellow()
        );
    }
}

// ─── human approval ────────────────────────────────────────

fn cmd_human_approve(minutes: u64) {
    // This command mints the approval; it cannot require one. It requires
    // an explicit owner-mode request, a real terminal, and the master
    // password typed at that terminal (never the stored copy), so an agent
    // cannot mint an approval for itself.
    if !human_requested() && !test_hooks::non_tty_human_allowed() {
        eprintln!(
            "{} 'human approve' is blocked in agent mode. An owner at a terminal runs:\n    VAULTLY_HUMAN_MODE=1 vaultly human approve",
            "✗".red()
        );
        exit(1);
    }
    if !std::io::stdin().is_terminal() && !test_hooks::non_tty_human_allowed() {
        eprintln!(
            "{} Owner approval requires an interactive terminal.",
            "✗".red()
        );
        exit(1);
    }
    if minutes == 0 || minutes > MAX_APPROVAL_MINUTES {
        eprintln!(
            "{} --minutes must be between 1 and {}.",
            "✗".red(),
            MAX_APPROVAL_MINUTES
        );
        exit(2);
    }
    if !VaultEngine::new(None).is_initialized() {
        eprintln!(
            "{} Vaultly is not initialized. First run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let mut engine = require_owner_unlock();
    if !test_hooks::non_tty_human_allowed()
        && !prompt::prompt_confirm(&format!(
            "Grant human-only Vaultly operations on this machine for {minutes} minutes?"
        ))
    {
        eprintln!("{} Cancelled.", "✗".red());
        return;
    }
    let issued = chrono::Utc::now();
    let expires = issued + chrono::Duration::minutes(minutes as i64);
    let mut approval = HumanApproval {
        v: 1,
        scope: approval_scope(),
        issued_at: issued.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        expires_at: expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        mac: String::new(),
    };
    approval.mac = match engine.owner_mac(APPROVAL_MAC_PURPOSE, approval.signed_data().as_bytes()) {
        Ok(mac) => mac,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let token = serde_json::to_string(&approval).expect("approval serializes");
    if keychain::store_human_approval(&token) {
        engine.audit(
            "HUMAN_APPROVE",
            &format!("owner approval until {}", approval.expires_at),
            &target_context(),
        );
        println!(
            "{} Owner approval stored in {} (expires {}).",
            "✓".green(),
            keychain::backend_name(),
            approval.expires_at
        );
    } else {
        eprintln!("{} Failed to store owner approval.", "✗".red());
        exit(1);
    }
}

fn cmd_human_revoke() {
    match keychain::human_approval_delete_result() {
        Ok(()) => println!("{} Owner approval revoked.", "✓".green()),
        Err(keychain::KeychainError::Absent) => {
            println!("{} No owner approval was active.", "⚠".yellow())
        }
        Err(keychain::KeychainError::Unavailable) => {
            eprintln!("{} OS credential store unavailable.", "✗".red());
            exit(1);
        }
        Err(keychain::KeychainError::Operational(msg)) => {
            eprintln!(
                "{} Revoking the owner approval FAILED; it may still be active: {msg}",
                "✗".red()
            );
            exit(1);
        }
    }
}

fn cmd_human_status() {
    let state = match approval_state() {
        ApprovalState::Valid(a) => format!("active until {}", a.expires_at),
        ApprovalState::Expired(at) => format!("expired at {at}"),
        ApprovalState::Absent => "absent".to_string(),
        ApprovalState::OtherStore => "minted for a different vault store".to_string(),
        ApprovalState::Legacy => "legacy (re-run `human approve`)".to_string(),
    };
    println!("{} Owner approval: {}", "ℹ".cyan(), state);
}

// ─── kill (killswitch) ──────────────────────────────────────

fn cmd_kill() {
    if !prompt::prompt_confirm(&format!(
        "🚨 KILLSWITCH: Lock vault and clear the {} entry?",
        keychain::backend_name()
    )) {
        println!("{}", "Cancelled.".dimmed());
        return;
    }
    let mut failed = false;
    // The marker comes first: it is what stops other processes. No policy
    // file is loaded: an emergency stop must work even if it is malformed.
    let mut engine = VaultEngine::new(None);
    let keychain_step = match engine.kill(&target_context()) {
        Ok(step) => {
            println!("{} Killswitch activated:", "🚨".red());
            println!(
                "{} Killswitch marker written; every Vaultly process refuses operations",
                "✓".red()
            );
            println!("{} Vault locked (key wiped from memory)", "✓".red());
            step
        }
        Err(e) => {
            eprintln!(
                "{} Killswitch marker could NOT be written ({e}); other Vaultly processes (MCP servers) are NOT stopped.",
                "✗".red()
            );
            failed = true;
            vaultly_core::engine::KillStep::Failed("not attempted".into())
        }
    };
    match keychain_step {
        vaultly_core::engine::KillStep::Done => {
            println!("{} {} cleared", "✓".red(), keychain::backend_name())
        }
        vaultly_core::engine::KillStep::Absent => {
            println!(
                "{} {} (no entry found)",
                "✓".red(),
                keychain::backend_name()
            )
        }
        vaultly_core::engine::KillStep::Skipped => println!(
            "{} {} untouched (custom store)",
            "✓".red(),
            keychain::backend_name()
        ),
        vaultly_core::engine::KillStep::Failed(e) => {
            eprintln!(
                "{} {} NOT cleared: {e}",
                "✗".red(),
                keychain::backend_name()
            );
            failed = true;
        }
    }
    match keychain::human_approval_delete_result() {
        Ok(()) => println!("{} Owner approval revoked", "✓".red()),
        Err(keychain::KeychainError::Absent) => {
            println!("{} Owner approval (none active)", "✓".red())
        }
        Err(keychain::KeychainError::Unavailable) => println!(
            "{} Owner approval (credential store unavailable)",
            "✓".red()
        ),
        Err(e) => {
            eprintln!("{} Owner approval NOT revoked: {e}", "✗".red());
            failed = true;
        }
    }
    if failed {
        engine.audit(
            "KILL_PARTIAL",
            "Killswitch incomplete: at least one step failed",
            &target_context(),
        );
        eprintln!(
            "{} The killswitch is incomplete (see above). Unlock the keyring and run `vaultly kill` again.",
            "✗".red()
        );
        exit(1);
    }
    println!(
        "{}",
        "  To re-open (never `vaultly init`, which deletes every vault), at a terminal:".yellow()
    );
    println!(
        "{}",
        "    VAULTLY_HUMAN_MODE=1 vaultly unlock           (typed master password)".yellow()
    );
    println!(
        "{}",
        "    VAULTLY_HUMAN_MODE=1 vaultly keychain store   (for agent auto-unlock)".yellow()
    );
}

/// Owner-only re-open after `vaultly kill`.
fn cmd_unlock() {
    let mut engine = VaultEngine::new(None);
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let password = if test_hooks::non_tty_human_allowed() {
        master_password::env_password().unwrap_or_default()
    } else {
        match prompt::prompt_tty_password("🔑 Master password (typed): ") {
            Some(p) if !p.is_empty() => zeroize_string(p),
            _ => {
                eprintln!(
                    "{} Re-opening needs the master password typed at an interactive terminal.",
                    "✗".red()
                );
                exit(1);
            }
        }
    };
    match engine.reopen_after_killswitch(&password) {
        Ok(true) => println!(
            "{} Killswitch cleared; the vault is open again.",
            "✓".green()
        ),
        Ok(false) => println!("{} No killswitch was active.", "ℹ".cyan()),
        Err(VaultError::WrongPassword) => {
            eprintln!("{} Wrong master password.", "✗".red());
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

/// Per-vault outcome of a metadata scan used by `status`, `stats` and
/// `expire`: readable vaults, vaults hidden by the agent policy (counted,
/// never named) and vaults that could not be read (named, never their data).
struct VaultScan<T> {
    ok: Vec<(String, T)>,
    hidden: usize,
    errors: Vec<(String, String)>,
}

impl<T> VaultScan<T> {
    fn run(vaults: &[String], mut read: impl FnMut(&str) -> Result<T, VaultError>) -> VaultScan<T> {
        let mut scan = VaultScan {
            ok: Vec::new(),
            hidden: 0,
            errors: Vec::new(),
        };
        for vault in vaults {
            match read(vault) {
                Ok(value) => scan.ok.push((vault.clone(), value)),
                Err(VaultError::Policy(_)) => scan.hidden += 1,
                Err(e) => scan.errors.push((vault.clone(), e.to_string())),
            }
        }
        scan
    }

    fn errors_json(&self) -> Vec<Value> {
        self.errors
            .iter()
            .map(|(vault, error)| serde_json::json!({ "vault": vault, "error": error }))
            .collect()
    }

    /// Print problems to stderr (vault names and safe error text only).
    fn report(&self) {
        for (vault, error) in &self.errors {
            eprintln!("{} {vault}: could not be checked ({error})", "✗".red());
        }
        if self.hidden > 0 {
            eprintln!(
                "{} {} vault(s) not shown (hidden by the agent policy).",
                "ℹ".cyan(),
                self.hidden
            );
        }
    }
}

fn cmd_status(json: bool) {
    let mut engine = engine();
    let ctx = reader();
    let initialized = engine.is_initialized();
    let killed = engine.store().is_killed();
    let unlocked = initialized && unlock_without_asking(&mut engine);
    let vaults = match engine.list_vaults(&ctx) {
        Ok(vaults) => vaults,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    // Expiry dates are encrypted, so a locked store has none to show.
    let readable: &[String] = if unlocked { &vaults } else { &[] };
    let scan = VaultScan::run(readable, |v| engine.list_keys_meta(v, &ctx));
    let expired: usize = scan
        .ok
        .iter()
        .map(|(_, meta)| meta.iter().filter(|m| m.expired).count())
        .sum();
    let traps_used = traps::used(&mut engine, &ctx);
    let kc_available = keychain::is_keychain_available();
    let kc_stored = kc_available && keychain::keychain_entry_exists();
    let pauses = engine.pauses(&ctx).unwrap_or_else(|e| {
        eprintln!("{} The record of refused calls: {e}", "✗".red());
        Vec::new()
    });
    if json {
        let mut report = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "initialized": initialized,
            "unlocked": unlocked,
            "killswitch": killed,
            "directory": engine.store().dir().display().to_string(),
            "vaults": vaults,
            "credentialStore": {
                "backend": keychain::backend_name(),
                "available": kc_available,
                "stored": kc_stored,
            },
            "platform": std::env::consts::OS,
            "agentMode": agent_mode(),
            "expiredSecrets": unlocked.then_some(expired),
            "pausedAgents": pauses,
            "hiddenVaults": scan.hidden,
            "errors": scan.errors_json(),
        });
        if !ctx.is_agent() {
            report["trapsUsed"] = serde_json::json!(traps_used.ok());
        }
        print_json(&report);
        if !scan.errors.is_empty() {
            exit(1);
        }
        return;
    }
    println!("{}", "\n🔐 Vaultly Status\n".bold());
    println!("  Version:     {}", env!("CARGO_PKG_VERSION"));
    println!(
        "  Initialized: {}",
        if initialized {
            "yes".green()
        } else {
            "no. Run: VAULTLY_HUMAN_MODE=1 vaultly init".yellow()
        }
    );
    println!("  Directory:   {}", engine.store().dir().display());
    println!(
        "  Vaults:      {} ({})",
        vaults.len(),
        if vaults.is_empty() {
            "none".to_string()
        } else {
            vaults.join(", ")
        }
    );
    let lock = if killed {
        "killswitch active. Re-open: VAULTLY_HUMAN_MODE=1 vaultly unlock".red()
    } else if unlocked {
        "yes, without asking for the password".green()
    } else {
        "no. Agents cannot work until you run: VAULTLY_HUMAN_MODE=1 vaultly keychain store".yellow()
    };
    if initialized {
        println!("  Unlocks:     {lock}");
    }
    let kc = if !kc_available {
        "not available".dimmed().to_string()
    } else if kc_stored {
        "stored ✓".green().to_string()
    } else {
        "not stored".dimmed().to_string()
    };
    println!("  Keychain:    {} ({})", kc, keychain::backend_name());
    println!("  Auto-unlock: {}", auto_unlock_state());
    println!("  Platform:    {}", std::env::consts::OS);
    println!(
        "  Agent mode:  {}",
        if agent_mode() {
            "ON (get/env blocked)".yellow().to_string()
        } else {
            "off".to_string()
        }
    );
    println!();

    if expired > 0 {
        println!("⚠ {} secret(s) expired — consider rotating", expired);
    }
    if initialized && !killed {
        traps::warn(&traps_used);
    }
    scan.report();
    println!();
    crate::access::warn_paused(&pauses);
    if !scan.errors.is_empty() {
        exit(1);
    }
}

// ─── export ─────────────────────────────────────────────────

/// Write an export file that only its owner can read, and return the mode
/// actually observed on the open file. The file is created with
/// `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600, and its owner and mode are
/// checked on the open handle before any byte is written. Without `force`
/// an existing path (including a symlink) is refused; with `force` the data
/// goes to a fresh temp file in the same directory that is then renamed over
/// the target, so a failed write never destroys the existing file.
fn write_export_file(path: &str, contents: &[u8], force: bool) -> std::io::Result<u32> {
    let target = Path::new(path);
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let create_path = if force {
        let base = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "export".into());
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        parent.join(format!(
            ".{base}.vaultly-tmp.{}.{nanos}",
            std::process::id()
        ))
    } else {
        target.to_path_buf()
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&create_path)?;
    let result = (|| -> std::io::Result<u32> {
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let meta = file.metadata()?;
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if meta.uid() != euid {
                return Err(std::io::Error::other(
                    "the new file is not owned by the current user",
                ));
            }
            if meta.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            let mode = file.metadata()?.permissions().mode() & 0o777;
            if mode != 0o600 {
                return Err(std::io::Error::other(format!(
                    "the new file has mode {mode:o}, not 600"
                )));
            }
            mode
        };
        #[cfg(not(unix))]
        let mode = 0o600;
        file.write_all(contents)?;
        file.sync_all()?;
        if force {
            std::fs::rename(&create_path, target)?;
        }
        Ok(mode)
    })();
    if result.is_err() {
        // Remove only the file this call created.
        let _ = std::fs::remove_file(&create_path);
    }
    result
}

fn export_write_or_exit(file: &str, contents: &[u8], force: bool) -> u32 {
    match write_export_file(file, contents, force) {
        Ok(mode) => mode,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            eprintln!(
                "{} '{}' already exists. Choose a new path, or pass --force to replace it.",
                "✗".red(),
                file
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} Failed to write '{}': {}", "✗".red(), file, e);
            exit(1);
        }
    }
}

fn cmd_export(vault_name: &str, file: &str, force: bool) {
    if !prompt::prompt_confirm(
        &format!(
            "Export all secrets from '{}' to '{}' in PLAINTEXT?",
            vault_name.red(),
            file
        )
        .to_string(),
    ) {
        println!("{}", "Cancelled.".dimmed());
        return;
    }
    let mut engine = require_owner_unlock();
    let secrets = match engine.get_secrets(vault_name, &target_context()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if secrets.is_empty() {
        eprintln!("{} Vault '{}' has no secrets.", "✗".red(), vault_name);
        exit(1);
    }
    if let Err(e) = engine.audit_required(
        "EXPORT_PLAINTEXT",
        &format!("{}: {} keys -> {}", vault_name, secrets.len(), file),
        &target_context(),
    ) {
        eprintln!(
            "{} Refusing to export without an audit record: {}",
            "✗".red(),
            e
        );
        exit(1);
    }
    let mut keys: Vec<&String> = secrets.keys().collect();
    keys.sort();
    let mut out = String::new();
    for k in keys {
        let v = secrets.get(k).and_then(|x| x.as_str()).unwrap_or("");
        // KEY='value' lines can be `source`d: never interpolate a key name
        // that is not a plain identifier (values are always single-quoted).
        match export_line(k, v, true) {
            Ok(line) => {
                out.push_str(line.trim_start_matches("export "));
                out.push('\n');
            }
            Err(reason) => eprintln!(
                "{} Skipped '{}' ({reason}); it is not written to the export file.",
                "⚠".yellow(),
                k
            ),
        }
    }
    let mode = export_write_or_exit(file, out.as_bytes(), force);
    println!(
        "{} Exported {} secrets from '{}' to '{}' (mode {:04o})",
        "✓".green(),
        secrets.len(),
        vault_name,
        file,
        mode
    );
}

// ─── encrypted export ─────────────────────────────────────

/// Read the master password from env, Keychain, or an interactive prompt
/// (same sources as `require_unlock`), without consuming the engine.
fn master_password() -> master_password::Secret {
    if let Some(password) = master_password::env_password() {
        if !password.is_empty() {
            return password;
        }
    }
    if let Some(password) = keychain::get_from_keychain() {
        if !password.is_empty() {
            return zeroize_string(password);
        }
    }
    if non_interactive() {
        eprintln!(
            "{} This needs the master password: run it at a terminal, set VAULTLY_MASTER_PASSWORD, or configure the OS credential store.",
            "✗".red()
        );
        exit(1);
    }
    zeroize_string(prompt::prompt_password("🔑 Master password: "))
}

fn verified_master_password(engine: &VaultEngine) -> master_password::Secret {
    let password = master_password();
    match engine.verify_master_password(&password) {
        Ok(true) => password,
        Ok(false) => {
            eprintln!(
                "{} The password source does not match this vault's master password.",
                "✗".red()
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} Failed to verify master password: {}", "✗".red(), e);
            exit(1);
        }
    }
}

fn cmd_export_encrypted(vault_name: &str, file: &str, force: bool) {
    // Owner-only: the blob carries every value of the vault.
    let mut engine = require_owner_unlock();
    // Encrypted under the unlocked store key; no extra password needed.
    let blob = match engine.export_encrypted(vault_name, &target_context()) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let json = match serde_json::to_string_pretty(&blob) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{} Failed to serialize export: {}", "✗".red(), e);
            exit(1);
        }
    };
    let mode = export_write_or_exit(file, json.as_bytes(), force);
    println!(
        "{} Encrypted export of '{}' → '{}' (mode {:04o}, portable)",
        "✓".green(),
        vault_name,
        file,
        mode
    );
}

// ─── encrypted import ─────────────────────────────────────

fn cmd_import_encrypted(file: &str, target_vault: &str, dry_run: bool) {
    let mut engine = require_unlock();
    let raw = match std::fs::read_to_string(file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{} Failed to read '{}': {}", "✗".red(), file, e);
            exit(1);
        }
    };
    let blob: vaultly_core::crypto::EncryptedExport = match serde_json::from_str(&raw) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{} Not a valid encrypted export: {}", "✗".red(), e);
            exit(1);
        }
    };
    // Exports from this store decrypt with the unlocked key; older or
    // foreign exports need the master password.
    let password = engine
        .export_needs_password(&blob)
        .then(|| verified_master_password(&engine));
    if dry_run {
        // Decrypt only to list names; nothing is written.
        let entries = match engine.export_preview(&blob, password.as_deref().map(String::as_str)) {
            Ok(entries) => entries,
            Err(e) => {
                eprintln!("{} {}", "✗".red(), e);
                exit(1);
            }
        };
        println!(
            "{} Dry run — {} secrets would be imported into vault '{}':",
            "ℹ".cyan(),
            entries.len(),
            if target_vault.is_empty() {
                "imported"
            } else {
                target_vault
            }
        );
        for (key, expires_at) in &entries {
            match expires_at {
                Some(at) => println!("  {} {}", key.green(), format!("(expires {at})").dimmed()),
                None => println!("  {}", key.green()),
            }
        }
        return;
    }
    match engine.import_encrypted(
        &blob,
        password.as_deref().map(String::as_str),
        target_vault,
        &target_context(),
    ) {
        Ok(count) => println!(
            "{} Imported {} secrets into '{}' from encrypted export",
            "✓".green(),
            count,
            if target_vault.is_empty() {
                "imported"
            } else {
                target_vault
            }
        ),
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── diff ───────────────────────────────────────────────────

fn cmd_diff(vault_a: &str, vault_b: &str, json: bool) {
    let mut engine = require_unlock();
    let list_a = match engine.list_keys_meta(vault_a, &target_context()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let list_b = match engine.list_keys_meta(vault_b, &target_context()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let meta_a: std::collections::BTreeMap<String, vaultly_core::crypto::SecretMeta> =
        list_a.into_iter().map(|m| (m.key.clone(), m)).collect();
    let meta_b: std::collections::BTreeMap<String, vaultly_core::crypto::SecretMeta> =
        list_b.into_iter().map(|m| (m.key.clone(), m)).collect();

    let keys_a: std::collections::BTreeSet<String> = meta_a.keys().cloned().collect();
    let keys_b: std::collections::BTreeSet<String> = meta_b.keys().cloned().collect();

    let only_a: Vec<&String> = keys_a.difference(&keys_b).collect();
    let only_b: Vec<&String> = keys_b.difference(&keys_a).collect();
    let common: Vec<&String> = keys_a.intersection(&keys_b).collect();

    let mut expired_a: Vec<&String> = common
        .iter()
        .filter(|k| meta_a.get(k.as_str()).map(|m| m.expired).unwrap_or(false))
        .copied()
        .collect();
    let mut expired_b: Vec<&String> = common
        .iter()
        .filter(|k| meta_b.get(k.as_str()).map(|m| m.expired).unwrap_or(false))
        .copied()
        .collect();
    expired_a.sort();
    expired_b.sort();

    if json {
        let out = serde_json::json!({
            "vaultA": vault_a,
            "vaultB": vault_b,
            "countA": keys_a.len(),
            "countB": keys_b.len(),
            "onlyInA": only_a,
            "onlyInB": only_b,
            "common": common.len(),
            "expiredInA": expired_a,
            "expiredInB": expired_b,
        });
        print_json(&out);
        return;
    }

    println!(
        "{} vs {}  ({} keys vs {} keys)",
        vault_a.bold(),
        vault_b.bold(),
        keys_a.len(),
        keys_b.len()
    );
    if only_a.is_empty() && only_b.is_empty() && expired_a.is_empty() && expired_b.is_empty() {
        println!(
            "{}",
            "✓ Key sets match; no expired credentials in common.".green()
        );
        return;
    }
    if !only_a.is_empty() {
        println!(
            "\n{} ({}):",
            format!("Only in {}", vault_a).yellow(),
            only_a.len()
        );
        for k in &only_a {
            println!("  - {}", k);
        }
    }
    if !only_b.is_empty() {
        println!(
            "\n{} ({}):",
            format!("Only in {}", vault_b).yellow(),
            only_b.len()
        );
        for k in &only_b {
            println!("  - {}", k);
        }
    }
    if !expired_a.is_empty() {
        println!("\n{} expired in {}:", "⚠".yellow(), vault_a);
        for k in &expired_a {
            println!("  - {}", k);
        }
    }
    if !expired_b.is_empty() {
        println!("\n{} expired in {}:", "⚠".yellow(), vault_b);
        for k in &expired_b {
            println!("  - {}", k);
        }
    }
}

// ─── history / rollback ─────────────────────────────────────

fn cmd_history(vault_name: &str, secret_key: &str, json: bool) {
    let mut engine = require_unlock();
    match engine.secret_history(vault_name, secret_key, &target_context()) {
        Ok(list) => {
            if json {
                print_json(&list);
                return;
            }
            if list.is_empty() {
                println!(
                    "{} No version history for {}/{}.",
                    "⚠".yellow(),
                    vault_name,
                    secret_key
                );
                return;
            }
            println!("{} versions for {}/{}:", list.len(), vault_name, secret_key);
            for (i, m) in list.iter().enumerate() {
                println!(
                    "  [{}] created={} updated={} expired={}",
                    i, m.created_at, m.updated_at, m.expired
                );
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

fn cmd_rollback(vault_name: &str, secret_key: &str, version: usize) {
    let mut engine = require_unlock();
    match engine.rollback_secret(vault_name, secret_key, version, &target_context()) {
        Ok(true) => println!(
            "{} {}/{} restored to version {}",
            "✓".green(),
            vault_name,
            secret_key,
            version
        ),
        Ok(false) => {
            eprintln!(
                "{} Version {} not found for {}/{}.",
                "✗".red(),
                version,
                vault_name,
                secret_key
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── platform ───────────────────────────────────────────────

/// `platform.json`: which Platform this store is connected to.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PlatformConfig {
    url: String,
    /// In files of older versions only. It belongs in the OS credential store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    /// The last operation this Platform was told about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_sent: Option<String>,
}

fn platform_config_path() -> std::path::PathBuf {
    // Same VAULTLY_DIR resolution as the store (an invalid value exits 2).
    vaultly_core::vault::store_dir().join("platform.json")
}

fn platform_normalize_url(raw: &str) -> Result<String, String> {
    let mut url = reqwest::Url::parse(raw).map_err(|e| format!("invalid platform URL: {e}"))?;
    match url.scheme() {
        "https" => {}
        "http" => {
            let host = url.host_str().unwrap_or("");
            if !matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") {
                return Err(
                    "plain HTTP is only allowed for localhost/loopback; use HTTPS for remote platforms".into(),
                );
            }
        }
        other => return Err(format!("unsupported platform URL scheme: {other}")),
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("platform URL must not contain credentials, query, or fragment".into());
    }
    url.set_path("");
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string().trim_end_matches('/').to_owned())
}

fn platform_client() -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none());
    // An agent-controlled environment must not choose the proxy that sees
    // the platform token.
    if agent_mode() || vaultly_core::engine::env_proxies_ignored() {
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

fn platform_clean_token(token: String) -> Result<String, String> {
    if token.is_empty() || token.chars().any(|c| c.is_control()) {
        return Err("platform token must be non-empty and contain no control characters".into());
    }
    Ok(token)
}

fn platform_read_token(arg: Option<&str>, from_stdin: bool) -> Result<String, String> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| format!("failed to read token from stdin: {e}"))?;
        return platform_clean_token(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    if let Some(token) = arg {
        return platform_clean_token(token.to_owned());
    }
    if let Ok(token) = std::env::var("VAULTLY_PLATFORM_TOKEN") {
        return platform_clean_token(token);
    }
    let token = rpassword::prompt_password("Platform token: ")
        .map_err(|e| format!("failed to read platform token: {e}"))?;
    platform_clean_token(token)
}

fn write_platform_config(config: &PlatformConfig) -> Result<(), String> {
    let path = platform_config_path();
    let parent = path
        .parent()
        .ok_or_else(|| "platform config has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create platform config directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to secure platform config directory: {e}"))?;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(".platform.json.{}.{}", std::process::id(), nanos));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let body = serde_json::to_string_pretty(config)
        .map_err(|e| format!("failed to serialize platform config: {e}"))?;
    let result = (|| -> Result<(), String> {
        let mut file = options
            .open(&tmp)
            .map_err(|e| format!("failed to create platform config: {e}"))?;
        file.write_all(body.as_bytes())
            .map_err(|e| format!("failed to write platform config: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync platform config: {e}"))?;
        drop(file);
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("failed to replace platform config: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn read_platform_config() -> Result<PlatformConfig, String> {
    let raw = std::fs::read_to_string(platform_config_path())
        .map_err(|e| format!("failed to read platform config: {e}"))?;
    let mut config: PlatformConfig =
        serde_json::from_str(&raw).map_err(|e| format!("invalid platform config: {e}"))?;
    config.url = platform_normalize_url(&config.url)?;
    Ok(config)
}

/// The token for `config`. One found in the file moves to the OS credential
/// store, or stays where it is when that is unavailable.
fn platform_token(config: &mut PlatformConfig) -> Result<String, String> {
    let token = keychain::get_platform_token()
        .or_else(|| config.token.clone())
        .ok_or_else(|| {
            "No platform token found. Run: VAULTLY_HUMAN_MODE=1 vaultly platform login --url ..."
                .to_string()
        })?;
    if config.token.is_some() && keychain::store_platform_token(&token) {
        config.token = None;
        write_platform_config(config)?;
    }
    Ok(token)
}

fn platform_audit(action: &str, url: &str, status: reqwest::StatusCode) {
    let mut engine = engine();
    engine.audit(
        action,
        &format!(
            "url={} httpStatus={}",
            engine.scrub_audit_field(url),
            status.as_u16()
        ),
        &target_context(),
    );
}

async fn cmd_platform_login(url: &str, token: Option<&str>, token_stdin: bool) {
    block_in_agent_mode("platform login");
    let url = match platform_normalize_url(url) {
        Ok(url) => url,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let token = match platform_read_token(token, token_stdin) {
        Ok(token) => token,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let client = match platform_client() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let response = client
        .get(format!("{url}/v1/me"))
        .bearer_auth(&token)
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(e) => {
            eprintln!("{} Platform unreachable: {}", "✗".red(), e);
            exit(1);
        }
    };
    if !response.status().is_success() {
        eprintln!(
            "{} Platform rejected the token (HTTP {}).",
            "✗".red(),
            response.status()
        );
        exit(1);
    }
    if !keychain::store_platform_token(&token) {
        eprintln!(
            "{} Failed to store the platform token in {}.",
            "✗".red(),
            keychain::backend_name()
        );
        exit(1);
    }
    // Another token for the same Platform does not start the activity again.
    let last_sent = read_platform_config()
        .ok()
        .filter(|config| config.url == url)
        .and_then(|config| config.last_sent);
    let config = PlatformConfig {
        url: url.clone(),
        token: None,
        last_sent,
    };
    if let Err(e) = write_platform_config(&config) {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    }
    platform_audit("PLATFORM_LOGIN", &url, response.status());
    println!("{} Connected to {}", "✓".green(), url);
}

async fn fetch_platform_status() -> Result<(String, Value, reqwest::StatusCode), String> {
    let mut config = read_platform_config()?;
    let token = platform_token(&mut config)?;
    let url = config.url;
    let response = platform_client()?
        .get(format!("{url}/v1/status"))
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| format!("Platform unreachable: {e}"))?;
    let http_status = response.status();
    if !http_status.is_success() {
        return Err(format!(
            "Platform authentication or status check failed (HTTP {http_status})."
        ));
    }
    let status = response
        .json::<Value>()
        .await
        .map_err(|_| "Platform returned invalid JSON.".to_string())?;
    Ok((url, status, http_status))
}

async fn cmd_platform_status(json: bool) {
    block_in_agent_mode("platform status");
    let (url, status, response_status) = fetch_platform_status().await.unwrap_or_else(|e| {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    });
    platform_audit("PLATFORM_STATUS", &url, response_status);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).unwrap_or_default()
        );
    } else {
        println!("{} Platform: {}", "✓".green(), url);
        println!(
            "  Status: {}",
            status
                .get("status")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
        );
        println!(
            "  Version: {}",
            status
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown")
        );
    }
}

fn cmd_platform_logout() {
    block_in_agent_mode("platform logout");
    // Remove platform.json first and unconditionally: it may still hold a
    // legacy plaintext token that `platform status` would keep using.
    let mut failed = false;
    match std::fs::remove_file(platform_config_path()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            eprintln!("{} Failed to remove platform config: {}", "✗".red(), e);
            failed = true;
        }
    }
    match keychain::delete_platform_token_result() {
        // Nothing stored, or no usable credential store: nothing to delete.
        Ok(()) | Err(keychain::KeychainError::Absent | keychain::KeychainError::Unavailable) => {}
        Err(e) => {
            eprintln!(
                "{} Failed to remove the platform token from {}: {e}",
                "✗".red(),
                keychain::backend_name()
            );
            failed = true;
        }
    }
    if failed {
        exit(1);
    }
    println!("{} Logged out from platform.", "✓".green());
}

// ─── trash ──────────────────────────────────────────────────

fn cmd_trash_list(vault: Option<&str>, json: bool) {
    let mut engine = require_unlock();
    let ctx = target_context();
    let vaults: Vec<String> = match vault {
        Some(v) => vec![v.to_string()],
        // Only vaults the caller may list and read key names from, so a
        // scoped agent never learns the names of other vaults.
        None => match engine.list_vaults(&ctx) {
            Ok(vaults) => vaults
                .into_iter()
                .filter(|v| engine.policy_allows(&ctx, vaultly_core::Operation::ReadKeys, v))
                .collect(),
            Err(e) => {
                eprintln!("{} {}", "✗".red(), e);
                exit(1);
            }
        },
    };
    let scan = VaultScan::run(&vaults, |v| engine.list_trash(v, &ctx));
    // An agent does not learn the names of vaults it cannot see.
    let mut deleted: Vec<String> = Vec::new();
    if vault.is_none() && !ctx.is_agent() {
        for (name, _) in deleted_vaults(engine.store().dir()) {
            if !deleted.contains(&name) {
                deleted.push(name);
            }
        }
    }
    let all: Vec<&(String, Vec<vaultly_core::engine::TrashMeta>)> = scan
        .ok
        .iter()
        .filter(|(_, items)| !items.is_empty())
        .collect();
    // A policy denial for an explicitly named vault is an error, not "hidden".
    let denied_named = vault.is_some() && scan.hidden > 0;
    if json {
        let out: Vec<_> = all
            .iter()
            .map(|(v, items)| {
                serde_json::json!({
                    "vault": v,
                    "items": items.iter().map(|t| serde_json::json!({
                        "key": t.key,
                        "deletedAt": t.deleted_at,
                        "createdAt": t.created_at,
                    })).collect::<Vec<_>>()
                })
            })
            .collect();
        let mut body = serde_json::json!({
            "vaults": out,
            "hiddenVaults": scan.hidden,
            "errors": scan.errors_json(),
        });
        if !deleted.is_empty() {
            body["deletedVaults"] = serde_json::json!(deleted);
        }
        print_json(&body);
    } else {
        scan.report();
        if !deleted.is_empty() {
            println!(
                "Deleted vaults (vaultly trash restore <VAULT>): {}",
                deleted.join(", ")
            );
        }
        if all.is_empty() && deleted.is_empty() {
            if scan.errors.is_empty() && !denied_named {
                println!("{} Trash is empty.", "✓".green());
            }
        } else {
            for (v, items) in &all {
                println!("{}:", v.bold());
                for t in items {
                    println!("  {}  deleted={}", t.key, t.deleted_at);
                }
            }
        }
    }
    if !scan.errors.is_empty() || denied_named {
        exit(1);
    }
}

fn cmd_trash_restore(vault_name: &str, secret_key: &str, json: bool) {
    let mut engine = require_unlock();
    let result = engine.restore_trash(vault_name, secret_key, &target_context());
    if json {
        let body = match &result {
            Ok(true) => {
                serde_json::json!({"vault": vault_name, "key": secret_key, "status": "restored"})
            }
            Ok(false) => {
                serde_json::json!({"vault": vault_name, "key": secret_key, "status": "not_found"})
            }
            Err(e) => {
                serde_json::json!({"vault": vault_name, "key": secret_key, "status": "failed", "error": e.to_string()})
            }
        };
        println!("{body}");
        if !matches!(result, Ok(true)) {
            exit(1);
        }
        return;
    }
    match result {
        Ok(true) => println!(
            "{} {}/{} restored from trash",
            "✓".green(),
            vault_name,
            secret_key
        ),
        Ok(false) => {
            eprintln!(
                "{} No trashed secret {}/{}.",
                "✗".red(),
                vault_name,
                secret_key
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

fn cmd_trash_purge(vault_name: &str) {
    let mut engine = require_unlock();
    match engine.purge_trash(vault_name, &target_context()) {
        Ok(true) => println!("{} Trash purged for '{}'", "✓".green(), vault_name),
        Ok(false) => {
            eprintln!(
                "{} No trash for '{}'; nothing was purged.",
                "✗".red(),
                vault_name
            );
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── run ────────────────────────────────────────────────────

async fn cmd_run(
    vault_name: &str,
    command: &[String],
    cwd: Option<&str>,
    timeout: Option<u64>,
    keys: Option<&str>,
) {
    if command.is_empty() {
        eprintln!(
            "{} Usage: vaultly run <vault> <command> [args...]",
            "✗".red()
        );
        exit(2);
    }
    let (cmd, args) = (&command[0], &command[1..]);
    let allowed_keys: Option<Vec<String>> = parse_key_list(keys);

    let mut engine = require_owner_unlock();
    if allowed_keys.is_none() {
        // Tell the owner which keys stay out of the child's environment.
        if let Ok(names) = engine.list_keys(vault_name, &target_context()) {
            let withheld: Vec<String> = names
                .iter()
                .filter_map(|k| {
                    vaultly_core::env_names::withheld_reason(k).map(|r| format!("{k} ({r})"))
                })
                .collect();
            if !withheld.is_empty() {
                eprintln!(
                    "{} Not injecting {} key(s): {}. Name a key with --keys to inject it anyway.",
                    "⚠".yellow(),
                    withheld.len(),
                    withheld.join(", ")
                );
            }
        }
    }
    let opts = vaultly_core::RunOptions {
        cwd,
        timeout_ms: timeout,
        allowed_keys: allowed_keys.as_deref(),
    };
    match engine
        .run(vault_name, cmd, args, &opts, &target_context())
        .await
    {
        Ok(res) => {
            eprintln!(
                "{} Injected: {}",
                "ℹ".cyan(),
                res.secrets_injected.join(", ")
            );
            if !res.stdout.is_empty() {
                print!("{}", res.stdout);
                if !res.stdout.ends_with('\n') {
                    println!();
                }
            }
            if !res.stderr.is_empty() {
                eprint!("{}", res.stderr);
                if !res.stderr.ends_with('\n') {
                    eprintln!();
                }
            }
            if res.code != 0 {
                exit(res.code);
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── stats ──────────────────────────────────────────────────

fn cmd_stats(json: bool) {
    let mut engine = require_unlock();
    let vaults = match engine.list_vaults(&target_context()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let ctx = target_context();
    let scan = VaultScan::run(&vaults, |v| engine.list_keys(v, &ctx));
    let total: usize = scan.ok.iter().map(|(_, keys)| keys.len()).sum();
    if json {
        let per_vault: Vec<Value> = scan
            .ok
            .iter()
            .map(|(vault, keys)| serde_json::json!({ "vault": vault, "keys": keys.len() }))
            .collect();
        print_json(&serde_json::json!({
            "vaults": per_vault,
            "vaultCount": vaults.len(),
            "keyCount": total,
            "hiddenVaults": scan.hidden,
            "errors": scan.errors_json(),
        }));
        if !scan.errors.is_empty() {
            exit(1);
        }
        return;
    }
    if vaults.is_empty() {
        println!("{} No vaults.", "⚠".yellow());
        return;
    }
    if !quiet() {
        println!("{}", "\n📊 Vaultly Stats\n".bold());
    }
    println!("  {:<22} {}", "Vault".cyan(), "Keys".cyan());
    for (v, keys) in &scan.ok {
        println!("  {:<20} {}", v, keys.len());
    }
    for (v, _) in &scan.errors {
        println!("  {:<20} {}", v, "unreadable".red());
    }
    println!("  {}", "  --------".dimmed());
    println!("  {:<20} {}", "TOTAL".bold(), total);
    println!("  Vaults: {}", vaults.len());
    println!();
    scan.report();
    if !scan.errors.is_empty() {
        exit(1);
    }
}

// ─── doctor ─────────────────────────────────────────────────

#[derive(serde::Serialize)]
struct DoctorFinding {
    severity: String,
    check: String,
    message: String,
}

// ─── audit ─────────────────────────────────────────────────

/// Human mode only: unlock from VAULTLY_MASTER_PASSWORD or the OS credential
/// store without prompting. `false` when no prompt-free unlock works.
fn quiet_unlock(engine: &mut VaultEngine) -> bool {
    let mut candidates = Vec::new();
    if let Some(password) = master_password::env_password().filter(|p| !p.is_empty()) {
        candidates.push(password);
    }
    if let Some(password) = keychain::get_from_keychain() {
        candidates.push(zeroize_string(password));
    }
    candidates
        .into_iter()
        .any(|password| engine.unlock_as(&password, CallerContext::owner()).is_ok())
}

/// Scrub every displayed string of one audit entry except the chain and
/// timestamp fields.
fn scrub_audit_entry(entry: &mut serde_json::Value, values: &[&str]) {
    let Some(map) = entry.as_object_mut() else {
        return;
    };
    for (field, value) in map.iter_mut() {
        if matches!(field.as_str(), "ts" | "prevHash" | "hash" | "anchored") {
            continue;
        }
        if let Some(text) = value.as_str() {
            let clean = vaultly_core::scrubber::scrub_output(text, values);
            if clean != text {
                *value = serde_json::Value::String(clean);
            }
        }
    }
}

/// Every audit line, oldest first, across the rotated generations
/// (`audit.log.N` … `audit.log.1`) and the live `audit.log`.
fn cmd_audit(
    lines: usize,
    vault: Option<&str>,
    caller: Option<&str>,
    after: Option<&str>,
    verify: bool,
    json: bool,
) {
    let after = match after.map(chrono::DateTime::parse_from_rfc3339) {
        None => None,
        Some(Ok(t)) => Some(t.with_timezone(&chrono::Utc)),
        Some(Err(_)) => {
            eprintln!(
                "{} --after must be an RFC 3339 timestamp, e.g. 2026-01-31T00:00:00Z",
                "✗".red()
            );
            exit(2);
        }
    };
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    // Newest first, so `-n N` keeps the N most recent matches; `-n 0` keeps
    // every match. Shown oldest to newest (shared with MCP `vault_audit`).
    // Agents see only entries about vaults they may list (structured `vault`
    // field, exact match), like the MCP `vault_audit` tool.
    let limit = if lines == 0 { usize::MAX } else { lines };
    let entries: Vec<serde_json::Value> =
        match engine.audit_lines_for(&reader(), limit, vault, caller, after, true) {
            Ok(lines) => lines
                .iter()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect(),
            Err(e) => {
                eprintln!("{} {}", "✗".red(), e);
                exit(1);
            }
        };

    // Owner (3.12): when the store unlocks without a prompt (OS
    // credential store or VAULTLY_MASTER_PASSWORD), mark the uses of a trap
    // and apply the final scrubber to the displayed entries, on top of the
    // write-time scrub of
    // value-capable fields. Agent mode never unlocks here and relies on that
    // write-time scrub (identifiers are written unscrubbed: 7.12).
    let mut entries = entries;
    let reader = reader();
    if !reader.is_agent() && quiet_unlock(&mut engine) {
        if let Ok(traps) = traps::used(&mut engine, &reader) {
            traps::mark_entries(&traps, &mut entries);
        }
        if let Ok(values) = engine.redaction_values() {
            let refs: Vec<&str> = values.iter().map(String::as_str).collect();
            for entry in &mut entries {
                scrub_audit_entry(entry, &refs);
            }
        }
    }

    let violations = engine.verify_audit_chain();
    let (ok, problems) = match &violations {
        Ok(v) => (
            v.is_empty(),
            v.iter()
                .map(|(i, r)| serde_json::json!({ "line": i, "reason": r }))
                .collect::<Vec<_>>(),
        ),
        Err(e) => (false, vec![serde_json::json!({ "reason": e.to_string() })]),
    };

    if json {
        print_json(&serde_json::json!({
            "ok": ok,
            "entries": entries,
            "violations": problems,
        }));
    } else if verify && entries.is_empty() {
        // --verify alone: report only integrity.
    } else if entries.is_empty() {
        println!("No audit entries match.");
    } else {
        for e in &entries {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        }
    }
    if ok {
        if !json {
            println!("{} audit chain intact", "✓".green());
        }
    } else {
        // Always warn about tampering; only --verify turns it into a failure.
        eprintln!(
            "{} audit chain tampered ({} problem(s))",
            if verify { "✗".red() } else { "⚠".yellow() },
            problems.len()
        );
        if !json {
            for p in &problems {
                eprintln!("  {p}");
            }
        }
        if verify {
            exit(1);
        }
    }
}

// ─── backup / restore ──────────────────────────────────────

/// Atomically replace `path` with `contents` (mode 0600). The data goes to
/// a sibling temp file (`create_new`, 0600) that is written,
/// fsynced and renamed over the target, then the directory is fsynced; on
/// any error the previous file is left untouched. A symlinked target (for
/// example a dotfile-managed client config) is resolved first, so the link
/// keeps pointing at the updated file instead of being replaced.
fn write_private(path: &str, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut target = std::path::PathBuf::from(path);
    if std::fs::symlink_metadata(&target)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        target = std::fs::canonicalize(&target)?;
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)?;
    let base = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(
        ".{base}.tmp.{}.{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `create_new` (O_CREAT|O_EXCL) never follows a symlink planted at
        // the temp name: the open fails with EEXIST instead.
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &target)?;
        std::fs::File::open(&parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn cmd_backup(file: &str, json: bool) {
    // The bundle carries every encrypted vault plus the KDF material, so it
    // needs the typed master password like other owner exports.
    let engine = require_owner_unlock();
    // The KDF material (salt + verifier) is required to restore the encrypted
    // blobs into a fresh VAULTLY_DIR. Without it the master password cannot
    // derive the key that encrypted them, so the backup is unusable there.
    // Config and vaults are captured under one shared lock, and a busy or
    // unreadable store fails the backup instead of writing an empty one.
    let (config, vaults) = match engine.backup_snapshot() {
        Ok(snapshot) => snapshot,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let config_value = serde_json::to_value(&config).unwrap_or_else(|e| {
        eprintln!("{} {}", "✗".red(), e);
        exit(1);
    });
    let checksum = match vaultly_core::vault::backup_checksum_v2(Some(&config_value), &vaults) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let payload = serde_json::json!({
        "version": 1,
        "createdAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "checksum": checksum,
        "checksumVersion": 2,
        "config": config_value,
        "vaults": vaults,
    });
    let pretty = serde_json::to_string_pretty(&payload).expect("a JSON value serializes");
    if let Err(e) = write_private(file, &pretty) {
        eprintln!("{} Could not write '{}': {}", "✗".red(), file, e);
        exit(1);
    }
    let count = payload["vaults"].as_object().map(|m| m.len()).unwrap_or(0);
    if json {
        print_json(&serde_json::json!({
            "file": file,
            "vaults": count,
            "bytes": pretty.len(),
            "checksum": checksum,
            "encrypted": true
        }));
    } else {
        println!(
            "{} Encrypted backup of {} vault(s) written to {}",
            "✓".green(),
            count,
            file
        );
        println!("  {} {}", "checksum:".dimmed(), checksum);
    }
}

type BackupFile = (
    Option<vaultly_core::crypto::VaultConfig>,
    serde_json::Map<String, serde_json::Value>,
    Option<String>,
);

/// Read a backup file: its config, its encrypted vaults and when it was made.
/// Exits when it is damaged. Nothing is decrypted here.
fn read_backup(file: &str) -> BackupFile {
    let raw = match std::fs::read_to_string(file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{} Could not read '{}': {}", "✗".red(), file, e);
            exit(1);
        }
    };
    let payload: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{} Backup is not valid JSON: {}", "✗".red(), e);
            exit(1);
        }
    };
    let Some(vaults) = payload.get("vaults").and_then(|v| v.as_object()).cloned() else {
        eprintln!("{} Backup has no 'vaults' object.", "✗".red());
        exit(1);
    };
    // Verify the checksum whenever the payload declares one: version 2 covers
    // config + vaults, version 1 (older backups) covers the vaults only.
    // Backups without a checksum stay restorable; every blob is decrypted
    // with the master password before anything is written either way.
    if let Some(expected) = payload.get("checksum").and_then(|c| c.as_str()) {
        let actual = match payload.get("checksumVersion").and_then(|v| v.as_u64()) {
            Some(2) => vaultly_core::vault::backup_checksum_v2(payload.get("config"), &vaults),
            _ => vaultly_core::vault::backup_checksum(&vaults),
        };
        match actual {
            Ok(actual) if actual == expected => {}
            Ok(_) => {
                eprintln!(
                    "{} Backup checksum mismatch — refusing to restore.",
                    "✗".red()
                );
                exit(1);
            }
            Err(e) => {
                eprintln!("{} Could not verify backup: {}", "✗".red(), e);
                exit(1);
            }
        }
    }
    // Parse config up front: a malformed payload must fail before any write.
    // Older backups have no `config` field and remain restorable into an
    // already-initialized store exactly as before.
    let config = match payload.get("config") {
        Some(v) => match serde_json::from_value::<vaultly_core::crypto::VaultConfig>(v.clone()) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("{} Invalid backup config: {}", "✗".red(), e);
                exit(1);
            }
        },
        None => None,
    };
    let created = payload.get("createdAt").and_then(|v| v.as_str());
    (config, vaults, created.map(str::to_string))
}

/// Open a backup without restoring it, and say what is in it.
fn cmd_backup_check(file: &str, json: bool) {
    // It reads the given file only, and its own password is the proof.
    require_owner_terminal("backup --check");
    let (config, vaults, created) = read_backup(file);
    let Some(config) = config else {
        eprintln!(
            "{} This backup has no key settings, so it only restores into the store it came from.",
            "✗".red()
        );
        exit(1);
    };
    let password = owner_password("🔑 The backup's master password: ");
    OWNER_PRESENT.store(true, std::sync::atomic::Ordering::Relaxed);
    let found = match vaultly_core::vault::VaultStore::check_backup(&config, &vaults, &password) {
        Ok(found) => found,
        Err(e) => {
            let hint = match e {
                VaultError::WrongPassword => {
                    " A backup keeps the master password it was made with."
                }
                _ => "",
            };
            eprintln!("{} {e}{hint}", "✗".red());
            exit(1);
        }
    };
    let missing: Vec<String> = engine()
        .restore_preview(Some(&config), &vaults)
        .map(|preview| preview.replace_removes)
        .unwrap_or_default();
    if json {
        return print_json(&serde_json::json!({
            "file": file,
            "createdAt": created,
            "vaults": found
                .iter()
                .map(|(name, keys)| serde_json::json!({ "name": name, "credentials": keys.len() }))
                .collect::<Vec<_>>(),
            "notInBackup": missing,
        }));
    }
    let total: usize = found.values().map(Vec::len).sum();
    println!(
        "{} The backup is intact and opens with this password: {} vault(s), {total} credential(s){}.",
        "✓".green(),
        found.len(),
        created.map(|at| format!(", made {at}")).unwrap_or_default()
    );
    for (name, keys) in &found {
        println!("  {name:<24} {}", keys.len());
    }
    if !missing.is_empty() {
        println!(
            "{} In your store, but not in this backup: {}",
            "!".yellow(),
            missing.join(", ")
        );
    }
}

/// Flags of `vaultly restore`.
struct RestoreFlags<'a> {
    yes: bool,
    replace: bool,
    confirm: Option<&'a str>,
    reencrypt: bool,
    backup_password_stdin: bool,
}

fn cmd_restore(file: &str, password: &str, flags: RestoreFlags<'_>, json: bool) {
    let RestoreFlags {
        yes,
        replace,
        confirm,
        mut reencrypt,
        backup_password_stdin,
    } = flags;
    let (restore_cfg, vaults, _) = read_backup(file);
    let mut engine = engine();
    let new_store = !engine.is_initialized();
    let preview = match engine.restore_preview(restore_cfg.as_ref(), &vaults) {
        Ok(preview) => preview,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    // A backup encrypted under another key (another store, or before
    // `vaultly passwd`) is never written as-is: offer to re-encrypt it into
    // this store's key with the backup's own master password.
    if preview.initialized && !preview.key_matches && !reencrypt {
        let offered = !yes
            && !non_interactive()
            && prompt::prompt_confirm(
                "This backup was encrypted under a different master key (another store, or before `vaultly passwd`). Re-encrypt it into this store's key? You need the backup's master password",
            );
        if !offered {
            eprintln!(
                "{} Backup does not match this store: it was encrypted under another key (another store, or before `vaultly passwd`). Re-run with --reencrypt to re-encrypt it with the backup's master password, or restore it into an empty VAULTLY_DIR.",
                "✗".red()
            );
            exit(1);
        }
        reencrypt = true;
    }
    if replace {
        if preview.replace_removes.is_empty() {
            eprintln!(
                "{} --replace: every live vault is in the backup; nothing will be removed.",
                "ℹ".blue()
            );
        } else {
            eprintln!(
                "{} --replace removes {} live vault(s) not in the backup, with their history and trash: {}",
                "⚠".yellow(),
                preview.replace_removes.len(),
                preview.replace_removes.join(", ")
            );
        }
        // Typed confirmation: `--yes` does not cover a replace.
        let typed = match confirm {
            Some(word) => word.to_string(),
            None if non_interactive() => String::new(),
            None => prompt::prompt_line("Type REPLACE to replace the live vault set: "),
        };
        if typed != "REPLACE" {
            eprintln!(
                "{} --replace needs the typed confirmation REPLACE (or --confirm REPLACE); nothing was restored.",
                "✗".red()
            );
            exit(1);
        }
    }
    if !yes
        && !prompt::prompt_confirm(
            &format!(
                "Restore {} vault(s) from '{}'? Same-named vaults will be overwritten",
                vaults.len(),
                file
            )
            .red()
            .to_string(),
        )
    {
        println!("{}", "Cancelled.".dimmed());
        return;
    }
    // The password proves the backup belongs to this store (or, for a fresh
    // VAULTLY_DIR, to the bundled config) and decrypt-verifies every blob
    // before anything is written. A fresh store's config is installed in the
    // same locked transaction; an existing config is never replaced. A
    // backup under another key is re-encrypted only after both this store's
    // and the backup's master passwords verify.
    let backup_password = reencrypt.then(|| {
        if backup_password_stdin {
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).is_err() {
                eprintln!(
                    "{} Could not read the backup's password from stdin.",
                    "✗".red()
                );
                exit(1);
            }
            zeroize_string(line.trim_end_matches(['\r', '\n']).to_string())
        } else {
            zeroize_string(prompt::prompt_password("🔑 Backup's master password: "))
        }
    });
    let options = vaultly_core::vault::RestoreOptions {
        replace,
        backup_password: backup_password.as_ref().map(|p| p.as_str()),
    };
    match engine.restore_backup(restore_cfg.as_ref(), &vaults, password, &options) {
        Ok(outcome) => {
            if json {
                print_json(&serde_json::json!({
                    "file": file,
                    "restored": outcome.restored,
                    "removed": outcome.removed,
                    "reencrypted": outcome.reencrypted,
                }));
            } else {
                println!(
                    "{} Restored {} vault(s) from {}{}",
                    "✓".green(),
                    outcome.restored,
                    file,
                    if outcome.reencrypted {
                        " (re-encrypted into this store's key)"
                    } else {
                        ""
                    }
                );
                if !outcome.removed.is_empty() {
                    println!("  {} {}", "removed:".dimmed(), outcome.removed.join(", "));
                }
                if new_store {
                    println!(
                        "  This store has the backup's master password. A backup does not hold agent permissions, deployment targets, earlier versions or the audit log:\n    VAULTLY_HUMAN_MODE=1 vaultly keychain store     let agents unlock on this machine\n    VAULTLY_HUMAN_MODE=1 vaultly policy grant ...   allow what they may do\n    VAULTLY_HUMAN_MODE=1 vaultly target adopt ...   register deployment targets"
                    );
                    if outcome.policy_written {
                        println!(
                            "  Until you change it, agents may see names, store and replace credentials, and read Cloudflare. They may not delete."
                        );
                    } else {
                        println!(
                            "  '{}' was already there and was kept. See what it allows: VAULTLY_HUMAN_MODE=1 vaultly policy list",
                            policy_path(&engine).display()
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── integrity ─────────────────────────────────────────────

fn print_integrity(issues: &[String], json: bool) {
    if json {
        print_json(&serde_json::json!({
            "ok": issues.is_empty(),
            "issues": issues,
        }));
    } else if issues.is_empty() {
        println!(
            "{} Every vault, history and trash file matches the store's authenticated record.",
            "✓".green()
        );
    } else {
        eprintln!("{} {} integrity issue(s):", "✗".red(), issues.len());
        for issue in issues {
            eprintln!("  - {issue}");
        }
    }
}

/// `vaultly integrity`: report files older than the store's record, removed
/// files that reappeared, and recorded files that are missing. Names and
/// generations only; exits 1 when anything is found.
fn cmd_integrity(json: bool) {
    let mut engine = require_unlock();
    let issues = match engine.integrity_issues(&target_context()) {
        Ok(issues) => issues,
        Err(e @ VaultError::Policy(_)) => {
            eprintln!("{} {e}", "✗".red());
            exit(1);
        }
        Err(e) => vec![e.to_string()],
    };
    print_integrity(&issues, json);
    if !issues.is_empty() {
        if !json {
            eprintln!(
                "  If the files on disk are trusted (for example you restored one by hand), the owner accepts them with:\n    VAULTLY_HUMAN_MODE=1 vaultly integrity --accept"
            );
        }
        exit(1);
    }
}

/// `vaultly integrity --accept` (owner only): make the current files
/// authoritative. Every file is re-encrypted under a fresh salt with new
/// generations (the master password is unchanged), so no older copy can be
/// read afterwards.
fn cmd_integrity_accept(confirm: Option<&str>, json: bool) {
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let password = if test_hooks::non_tty_human_allowed() {
        master_password()
    } else {
        match prompt::prompt_tty_password(
            "🔑 Master password (typed; required for this owner command): ",
        ) {
            Some(p) if !p.is_empty() => zeroize_string(p),
            _ => {
                eprintln!(
                    "{} This owner command needs the master password typed at an interactive terminal.",
                    "✗".red()
                );
                exit(1);
            }
        }
    };
    if engine.unlock(&password).is_err() {
        eprintln!("{} Wrong master password.", "✗".red());
        exit(1);
    }
    let issues = match engine.integrity_issues(&target_context()) {
        Ok(issues) => issues,
        Err(e) => vec![e.to_string()],
    };
    if !json {
        print_integrity(&issues, false);
    }
    let typed = match confirm {
        Some(word) => word.to_string(),
        None if non_interactive() => String::new(),
        None => prompt::prompt_line(
            "Type ACCEPT to make the files on disk authoritative and re-seal them: ",
        ),
    };
    if typed != "ACCEPT" {
        eprintln!(
            "{} --accept needs the typed confirmation ACCEPT (or --confirm ACCEPT); nothing was changed.",
            "✗".red()
        );
        exit(1);
    }
    match engine.accept_current_files(&password, &target_context()) {
        Ok(count) => {
            if json {
                print_json(&serde_json::json!({
                    "accepted": true,
                    "vaults": count,
                    "issuesBefore": issues,
                }));
            } else {
                println!(
                    "{} Accepted the current files: {count} vault(s) re-sealed under a fresh salt (master password unchanged).",
                    "✓".green()
                );
                println!(
                    "  {} Re-run `VAULTLY_HUMAN_MODE=1 vaultly human approve` if you use owner approval.",
                    "ℹ".blue()
                );
            }
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── passwd ────────────────────────────────────────────────

fn cmd_passwd(new_password_stdin: bool) {
    let mut engine = engine();
    if !engine.is_initialized() {
        eprintln!(
            "{} Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init",
            "✗".red()
        );
        exit(1);
    }
    let old = owner_password("Current master password: ");
    let (new1, new2) = if new_password_stdin {
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            eprintln!("{} Could not read the new password from stdin.", "✗".red());
            exit(1);
        }
        let pw = line.trim_end_matches(['\r', '\n']).to_string();
        (pw.clone(), pw)
    } else {
        (
            prompt::prompt_password("New master password: "),
            prompt::prompt_password("Confirm new master password: "),
        )
    };
    if new1.len() < 8 {
        eprintln!("{} Password must be at least 8 characters.", "✗".red());
        exit(1);
    }
    if new1 != new2 {
        eprintln!("{} Passwords do not match.", "✗".red());
        exit(1);
    }
    if new1 == *old {
        eprintln!(
            "{} The new password must differ from the current one.",
            "✗".red()
        );
        exit(1);
    }
    match engine.rekey(&old, &new1) {
        Ok(count) => {
            println!(
                "{} Master password changed; {} vault(s) re-encrypted.",
                "✓".green(),
                count
            );
            // Running MCP servers and TUIs still hold the old key; they now
            // refuse every operation until unlocked again.
            println!(
                "  {}",
                "Restart any running `vaultly mcp` servers and TUI sessions: they keep the old key and will refuse operations until unlocked again."
                    .dimmed()
            );
            // Keep OS auto-unlock working with the new credential instead of
            // leaving a stale entry that would silently fail later.
            if keychain::keychain_entry_exists() {
                match keychain::store_in_keychain_result(&new1) {
                    Ok(()) => println!(
                        "{} Updated the {} entry.",
                        "✓".green(),
                        keychain::backend_name()
                    ),
                    Err(e) => eprintln!(
                        "{} Could not update the OS credential store ({e}); run `vaultly keychain store`.",
                        "⚠".yellow()
                    ),
                }
            }
            if master_password::env_password_present() {
                eprintln!(
                    "{} VAULTLY_MASTER_PASSWORD still holds the old password in this shell.",
                    "⚠".yellow()
                );
            }
            // The owner approval is MACed with the old key and no longer
            // verifies; revoke it so the next owner command asks for a fresh
            // one instead of failing on a stale token. (The sealed agent
            // policy was re-sealed inside the rekey transaction.)
            match keychain::human_approval_delete_result() {
                Ok(()) => println!(
                    "{} Owner approval revoked (minted with the old key). Run `VAULTLY_HUMAN_MODE=1 vaultly human approve` for a new one.",
                    "✓".green()
                ),
                Err(keychain::KeychainError::Absent)
                | Err(keychain::KeychainError::Unavailable) => {}
                Err(e) => eprintln!(
                    "{} Could not revoke the owner approval ({e}); it no longer verifies with the new key.",
                    "⚠".yellow()
                ),
            }
        }
        Err(vaultly_core::error::VaultError::WrongPassword) => {
            eprintln!("{} Current master password is wrong.", "✗".red());
            exit(1);
        }
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    }
}

// ─── policy ────────────────────────────────────────────────

fn policy_path(engine: &VaultEngine) -> std::path::PathBuf {
    engine.store().dir().join("agent-policy.json")
}

fn cmd_policy_list(json: bool) {
    let mut engine = engine();
    if !agent_mode() && engine.is_initialized() && test_hooks::non_tty_human_allowed() {
        // Test harness: show the verified state.
        engine = require_unlock();
    }
    let mut info = engine.policy_info();
    if reader().is_agent() {
        // An agent learns what applies to itself, not other agents' vaults.
        info = serde_json::json!([engine.policy_entry(&target_context())]);
    } else if let (Ok((entries, _)), Some(shown)) =
        (engine.preview_owner_policy(|_| Ok(())), info.as_array_mut())
    {
        // Without an unlock the seal is not verified, so the entries do not
        // apply yet. The owner still sees them; the last line says so.
        for entry in entries {
            if !shown.iter().any(|s| s["name"] == entry.name.as_str()) {
                shown.push(serde_json::json!(entry));
            }
        }
    }
    if json {
        print_json(&info);
        return;
    }
    println!("{}", "\nAgent policy\n".bold());
    if let Ok(agents) = serde_json::from_value::<Vec<vaultly_core::AgentPolicy>>(info) {
        for a in agents {
            println!("  {}", a.name);
            for line in a.describe() {
                println!("    {line}");
            }
            match a.name.as_str() {
                "*" => println!(
                    "    {}",
                    "(default for agents without their own entry)".dimmed()
                ),
                vaultly_core::policy::MCP_AGENT => {
                    println!("    {}", "(identity of every MCP tool call)".dimmed())
                }
                vaultly_core::policy::CLI_AGENT => {
                    println!("    {}", "(identity of every agent-mode CLI call)".dimmed())
                }
                name if vaultly_core::policy::is_configured_agent_identity(
                    engine.store().dir(),
                    name,
                ) =>
                {
                    println!(
                        "    {}",
                        format!("(MCP identity configured with `vaultly mcp --agent {name}`)")
                            .dimmed()
                    )
                }
                name => println!("    {}", unknown_identity_message(name).yellow()),
            }
        }
    }
    for warning in engine.policy_load_warnings() {
        println!("{} {}", "⚠".yellow(), warning);
    }
    println!();
    if reader().is_agent() {
        println!("{}", "Your identity: cli-agent".dimmed());
    }
    let status = match engine.owner_policy_status() {
        vaultly_core::engine::OwnerPolicyStatus::Absent => "absent (built-in default applies)".to_string(),
        vaultly_core::engine::OwnerPolicyStatus::Pending => {
            "sealed (seal verified when the vault is unlocked)".to_string()
        }
        vaultly_core::engine::OwnerPolicyStatus::Sealed => "sealed and verified".to_string(),
        vaultly_core::engine::OwnerPolicyStatus::Unsealed => {
            "NOT sealed: it can only narrow the default; run `VAULTLY_HUMAN_MODE=1 vaultly policy seal`".to_string()
        }
        vaultly_core::engine::OwnerPolicyStatus::Invalid(reason) => format!("INVALID: {reason}"),
    };
    println!(
        "{}",
        format!("Grant file: {} ({status})", policy_path(&engine).display()).dimmed()
    );
}

/// `policy grant --sync-*` flags: one exact outbound-sync rule.
struct SyncRuleArgs {
    key: Option<String>,
    dest: Option<String>,
    name: Option<String>,
    env: Option<String>,
    team: Option<String>,
}

/// Why a policy entry under `name` matches no caller (yet).
fn unknown_identity_message(name: &str) -> String {
    format!(
        "'{name}' is not an identity Vaultly assigns or one configured with `vaultly mcp install --agent {name}`, so this entry applies to no caller unless an MCP server runs with `vaultly mcp --agent {name}`. MCP tools run as 'mcp-agent' by default, the agent-mode CLI as 'cli-agent', and '*' is the default for both."
    )
}

fn warn_unknown_identity(agent: &str) {
    let dir = vaultly_core::vault::VaultStore::new().dir().to_path_buf();
    if !vaultly_core::policy::is_configured_agent_identity(&dir, agent) {
        eprintln!("{} {}", "⚠".yellow(), unknown_identity_message(agent));
    }
}

fn print_effective_policy(engine: &VaultEngine, agent: &str) {
    let info = engine.policy_info();
    let Ok(agents) = serde_json::from_value::<Vec<vaultly_core::AgentPolicy>>(info) else {
        return;
    };
    let entry = agents
        .iter()
        .find(|a| a.name == agent)
        .or_else(|| agents.iter().find(|a| a.name == "*"));
    if let Some(entry) = entry {
        println!("  Effective for '{}':", agent);
        for line in entry.describe() {
            println!("    {line}");
        }
    }
}

/// `policy grant` limits below a whole vault.
struct GrantLimits {
    targets: Vec<String>,
    minutes: Option<i64>,
}

fn cmd_policy_grant(
    agent: &str,
    op: &str,
    mut vaults: Vec<String>,
    rule: SyncRuleArgs,
    limits: GrantLimits,
    dry_run: bool,
) {
    let Some(operation) = vaultly_core::policy::Operation::parse(op) else {
        eprintln!("{} Unknown operation '{}'.", "✗".red(), op);
        eprintln!(
            "  Known: {}",
            vaultly_core::policy::all_operations()
                .iter()
                .map(|o| o.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        exit(1);
    };
    let has_rule = rule.key.is_some()
        || rule.dest.is_some()
        || rule.name.is_some()
        || rule.env.is_some()
        || rule.team.is_some();
    let sync_rule = if has_rule {
        if !matches!(
            operation,
            vaultly_core::Operation::GithubSync | vaultly_core::Operation::SecretSync
        ) {
            eprintln!(
                "{} --sync-* flags apply only to github_sync and secret_sync.",
                "✗".red()
            );
            exit(2);
        }
        let (Some(key), Some(dest), [vault]) =
            (rule.key.clone(), rule.dest.clone(), vaults.as_slice())
        else {
            eprintln!(
                "{} A sync rule needs --sync-key, --sync-dest and exactly one --vault.",
                "✗".red()
            );
            exit(2);
        };
        Some(vaultly_core::policy::SyncRule {
            vault: vault.clone(),
            key,
            destination: dest,
            name: rule.name.clone(),
            environment: rule.env.clone(),
            team: rule.team.clone(),
        })
    } else {
        None
    };
    let mut scoped = Vec::new();
    if operation.needs_named_target() && limits.targets.is_empty() {
        usage_error(&format!(
            "{} needs --target neon:<project id>/<branch id>/<role name>: a grant for a whole vault does not count",
            operation.as_str()
        ));
    }
    if !limits.targets.is_empty() || limits.minutes.is_some() {
        scoped = scoped_grants(operation, &mut vaults, &limits);
    }
    let apply = |agents: &mut Map<String, Value>| {
        let lacked_vaults = vaultly_core::policy::entry_lacks_allowed_vaults(agents, agent);
        for grant in &scoped {
            vaultly_core::policy::add_scoped_grant(agents, agent, grant.clone())?;
        }
        if scoped.is_empty() {
            let scopes: Vec<Option<&str>> = if vaults.is_empty() {
                vec![None]
            } else {
                vaults.iter().map(|v| Some(v.as_str())).collect()
            };
            for scope in &scopes {
                vaultly_core::policy::grant_operation(agents, agent, operation, *scope)?;
            }
        }
        if let Some(rule) = sync_rule.clone() {
            vaultly_core::policy::add_sync_rule(agents, agent, rule)?;
        }
        vaultly_core::policy::prune_expired_grants(
            agents,
            chrono::Utc::now(),
            chrono::Duration::days(30),
        );
        Ok(lacked_vaults)
    };
    if dry_run {
        return print_policy_preview(agent, |agents| apply(agents).map(|_| ()));
    }
    warn_unknown_identity(agent);
    let mut engine = run_as_owner_unlocked("policy grant");
    let path = policy_path(&engine);
    let result = engine.update_owner_policy(apply);
    let lacked_vaults = match result {
        Ok(lacked) => lacked,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if lacked_vaults {
        eprintln!(
            "{} '{}' had no allowed_vaults, which now means no vaults; it was written as [] so this grant did not widen it. Per-vault grants (--vault) apply; to allow more vaults, set allowed_vaults in {} and run `VAULTLY_HUMAN_MODE=1 vaultly policy seal`.",
            "⚠".yellow(),
            agent,
            path.display()
        );
    }
    engine.audit(
        "POLICY_GRANT",
        &format!(
            "agent={} op={} vaults={}{}{}",
            agent,
            operation.as_str(),
            if vaults.is_empty() {
                "*".to_string()
            } else {
                vaults.join(",")
            },
            limits.describe(),
            if sync_rule.is_some() {
                " +sync_rule"
            } else {
                ""
            }
        ),
        &target_context(),
    );
    println!(
        "{} Granted '{}' to '{}' ({}{})",
        "✓".green(),
        operation.as_str(),
        agent,
        if vaults.is_empty() {
            "every vault the agent may access".to_string()
        } else {
            format!("only on: {}", vaults.join(", "))
        },
        limits.describe()
    );
    if matches!(
        operation,
        vaultly_core::Operation::GithubSync | vaultly_core::Operation::SecretSync
    ) && sync_rule.is_none()
    {
        eprintln!(
            "{} Without a sync rule (--sync-key/--sync-dest) the agent can sync nothing.",
            "⚠".yellow()
        );
    }
    print_effective_policy(&engine, agent);
    println!(
        "  {}",
        format!("Wrote and sealed {}", path.display()).dimmed()
    );
}

impl GrantLimits {
    fn describe(&self) -> String {
        let mut out = String::new();
        if !self.targets.is_empty() {
            out.push_str(&format!(" targets={}", self.targets.join(",")));
        }
        if let Some(minutes) = self.minutes {
            out.push_str(&format!(" for={minutes}m"));
        }
        out
    }
}

/// The limited grants `policy grant --target/--for` writes. Fills in the
/// vaults the targets belong to.
fn scoped_grants(
    operation: vaultly_core::Operation,
    vaults: &mut Vec<String>,
    limits: &GrantLimits,
) -> Vec<vaultly_core::policy::ScopedGrant> {
    let engine = engine();
    let expires_at = limits.minutes.map(|minutes| {
        (engine.now() + chrono::Duration::minutes(minutes))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    });
    let grant = |vault: &str, targets: Vec<String>| vaultly_core::policy::ScopedGrant {
        operation,
        vault: vault.to_string(),
        targets,
        expires_at: expires_at.clone(),
    };
    if limits.targets.is_empty() {
        if vaults.is_empty() {
            usage_error("--for needs --vault or --target: say what the grant is for");
        }
        return vaults
            .iter()
            .map(|vault| grant(vault, Vec::new()))
            .collect();
    }
    if operation.needs_named_target() {
        let [vault] = vaults.as_slice() else {
            usage_error("a role needs exactly one --vault: the one with its credentials");
        };
        for role in &limits.targets {
            if let Err(e) = VaultEngine::check_provider_role(role) {
                usage_error(&e.to_string());
            }
        }
        return vec![grant(vault, limits.targets.clone())];
    }
    if !matches!(
        operation,
        vaultly_core::Operation::Deploy | vaultly_core::Operation::Run
    ) {
        usage_error("--target applies to deploy, run and provider_rotate only");
    }
    let mut by_vault: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for id in &limits.targets {
        let target = load_target_or_exit(&engine, id);
        if !vaults.is_empty() && !vaults.contains(&target.vault) {
            usage_error(&format!("target '{id}' uses vault '{}'", target.vault));
        }
        by_vault.entry(target.vault).or_default().push(id.clone());
    }
    *vaults = by_vault.keys().cloned().collect();
    by_vault
        .into_iter()
        .map(|(vault, targets)| grant(&vault, targets))
        .collect()
}

/// Show what an edit would change for `agent`, without writing it.
fn print_policy_preview(
    agent: &str,
    edit: impl FnOnce(&mut Map<String, Value>) -> vaultly_core::error::Result<()>,
) {
    let (before, after) = match engine().preview_owner_policy(edit) {
        Ok(both) => both,
        Err(e) => fail(&e, false),
    };
    let lines = |entries: &[vaultly_core::AgentPolicy]| -> Vec<String> {
        entries
            .iter()
            .find(|entry| entry.name == agent)
            .map(vaultly_core::AgentPolicy::describe)
            .unwrap_or_default()
    };
    let (before, after) = (lines(&before), lines(&after));
    println!("Nothing was written. '{agent}' would have:");
    for line in &after {
        if before.contains(line) {
            println!("    {line}");
        } else {
            println!("  {} {line}", "+".green());
        }
    }
    for line in before.iter().filter(|line| !after.contains(line)) {
        println!("  {} {line}", "-".red());
    }
}

fn cmd_policy_revoke(agent: &str, op: &str) {
    let Some(operation) = vaultly_core::policy::Operation::parse(op) else {
        eprintln!("{} Unknown operation '{}'.", "✗".red(), op);
        exit(1);
    };
    warn_unknown_identity(agent);
    let mut engine = run_as_owner_unlocked("policy revoke");
    let path = policy_path(&engine);
    let changed = match engine.update_owner_policy(|agents| {
        vaultly_core::policy::revoke_operation(agents, agent, operation)
    }) {
        Ok(changed) => changed,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    if !changed {
        eprintln!(
            "{} '{}' is not granted to '{}' (directly, through '*', or by default); nothing changed in {}",
            "✗".red(),
            operation.as_str(),
            agent,
            path.display()
        );
        print_effective_policy(&engine, agent);
        exit(1);
    }
    engine.audit(
        "POLICY_REVOKE",
        &format!("agent={} op={}", agent, operation.as_str()),
        &target_context(),
    );
    println!(
        "{} Revoked '{}' from '{}' (agent-wide and on every vault)",
        "✓".green(),
        operation.as_str(),
        agent
    );
    print_effective_policy(&engine, agent);
}

/// Seal an existing (hand-edited or pre-1.3) agent-policy.json so its grants
/// take effect. The content is validated first.
fn cmd_policy_seal() {
    let mut engine = run_as_owner_unlocked("policy seal");
    let path = policy_path(&engine);
    if std::fs::symlink_metadata(&path).is_err() {
        eprintln!("{} No policy file at {}", "✗".red(), path.display());
        exit(1);
    }
    let count = match engine.seal_owner_policy() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    engine.audit(
        "POLICY_SEAL",
        &format!("{count} agent entries"),
        &target_context(),
    );
    println!(
        "{} Sealed {} ({} agent entries). Its grants now apply.",
        "✓".green(),
        path.display(),
        count
    );
}

// ─── expire / schedule ─────────────────────────────────────

fn cmd_expire(days: i64, json: bool) {
    let mut engine = require_unlock();
    let vaults = match engine.list_vaults(&target_context()) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{} {}", "✗".red(), e);
            exit(1);
        }
    };
    let now = chrono::Utc::now();
    let Some(cutoff) =
        chrono::TimeDelta::try_days(days.max(0)).and_then(|window| now.checked_add_signed(window))
    else {
        eprintln!("{} --days {days} is out of range.", "✗".red());
        exit(2);
    };
    let ctx = target_context();
    let mut scan = VaultScan::run(&vaults, |v| engine.list_keys_meta(v, &ctx));
    let mut rows: Vec<serde_json::Value> = Vec::new();
    let mut unparseable: Vec<(String, String)> = Vec::new();
    for (vault, meta) in &scan.ok {
        for m in meta {
            let Some(exp) = m.expires_at.as_deref() else {
                continue;
            };
            let Ok(ts) = chrono::DateTime::parse_from_rfc3339(exp) else {
                unparseable.push((vault.clone(), m.key.clone()));
                continue;
            };
            let ts = ts.with_timezone(&chrono::Utc);
            if m.expired || ts <= cutoff {
                rows.push(serde_json::json!({
                    "vault": vault,
                    "key": m.key,
                    "expiresAt": exp,
                    "expired": m.expired,
                    "daysLeft": (ts - now).num_days(),
                }));
            }
        }
    }
    for (vault, key) in &unparseable {
        scan.errors.push((
            vault.clone(),
            format!("{key} has an expiry that is not a valid RFC 3339 timestamp"),
        ));
    }
    if json {
        print_json(&serde_json::json!({
            "credentials": rows,
            "hiddenVaults": scan.hidden,
            "errors": scan.errors_json(),
        }));
        if !scan.errors.is_empty() {
            exit(1);
        }
        return;
    }
    scan.report();
    if rows.is_empty() {
        if scan.errors.is_empty() {
            println!(
                "{} No credentials expired or expiring within {} day(s).",
                "✓".green(),
                days
            );
        } else {
            println!(
                "{} No expired or expiring credentials in the vaults that could be checked.",
                "⚠".yellow()
            );
            exit(1);
        }
        return;
    }
    println!(
        "{} credential(s) expired or expiring within {} day(s):",
        "⚠".yellow(),
        days
    );
    for r in &rows {
        println!(
            "  {} {}: {} ({})",
            r["vault"].as_str().unwrap_or("?"),
            r["key"].as_str().unwrap_or("?"),
            r["expiresAt"].as_str().unwrap_or("?"),
            if r["expired"].as_bool().unwrap_or(false) {
                "EXPIRED".red().to_string()
            } else {
                format!("{} day(s) left", r["daysLeft"].as_i64().unwrap_or(0))
            }
        );
    }
    if !quiet() {
        println!(
            "\n{}",
            "Rotate with: vaultly rotate <vault> --expired".dimmed()
        );
    }
    if !scan.errors.is_empty() {
        exit(1);
    }
}

fn cmd_schedule_print(format: &str, vaults: &[String], at: &str, ttl: Option<u64>) {
    let (hour, minute) = match at.split_once(':') {
        Some((h, m)) => match (h.parse::<u32>(), m.parse::<u32>()) {
            (Ok(h), Ok(m)) if h < 24 && m < 60 => (h, m),
            _ => {
                eprintln!("{} --at must be HH:MM (24h).", "✗".red());
                exit(1);
            }
        },
        None => {
            eprintln!("{} --at must be HH:MM (24h).", "✗".red());
            exit(1);
        }
    };
    let bin = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "vaultly".to_string());
    let bin = if bin.contains(' ') {
        format!("\"{bin}\"")
    } else {
        bin
    };
    println!("# Replaces expired credentials with new random values, in Vaultly only.");
    println!("# Right for values your own software reads from Vaultly. Wrong for a");
    println!("# credential that a provider issued: the provider never learns the new value.");
    // Rotation keeps each secret's lifetime by default, so the scheduled job
    // keeps working after the first run; --ttl sets a fixed one instead.
    let ttl_arg = ttl.map(|secs| format!(" --ttl {secs}")).unwrap_or_default();

    if format == "cron" {
        println!("# Vaultly: rotate expired credentials (installed by the owner)");
        for vault in vaults {
            println!(
                "{} {} * * * {} rotate {} --expired{} --quiet",
                minute, hour, bin, vault, ttl_arg
            );
        }
        println!("# Ensure the cron environment can reach the unlock source");
        println!("# (OS credential store in a desktop session, or VAULTLY_MASTER_PASSWORD).");
    } else {
        for vault in vaults {
            let unit = format!("vaultly-rotate-{vault}");
            println!("# ~/.config/systemd/user/{unit}.service");
            println!("[Unit]");
            println!("Description=Rotate expired Vaultly credentials in {vault}");
            println!();
            println!("[Service]");
            println!("Type=oneshot");
            println!("ExecStart={bin} rotate {vault} --expired{ttl_arg} --quiet");
            println!("# Unlock source: the OS credential store in the user session.");
            println!();
            println!("# ~/.config/systemd/user/{unit}.timer");
            println!("[Unit]");
            println!("Description=Daily Vaultly rotation for {vault}");
            println!();
            println!("[Timer]");
            println!("OnCalendar=*-*-* {hour:02}:{minute:02}:00");
            println!("Persistent=true");
            println!();
            println!("[Install]");
            println!("WantedBy=timers.target");
            println!();
            println!("# systemctl --user enable --now {unit}.timer");
            println!();
        }
    }
}

#[cfg(unix)]
async fn cmd_broker(command: BrokerCommand) -> ! {
    use vaultly_mcp::broker;
    let result = match command {
        BrokerCommand::Connect { socket } => broker::connect(&socket).await,
        BrokerCommand::Serve { socket, agents } => {
            let count = agents.len();
            let agents: std::collections::BTreeMap<u32, String> = agents.into_iter().collect();
            if agents.len() < count {
                usage_error("each user can have only one agent name");
            }
            let mut engine = vaultly_mcp::server_engine(Some(vaultly_mcp::SESSION_TTL_MINUTES));
            // Not from the OS credential store: whoever starts a broker has
            // to know the password.
            let password = master_password::env_password()
                .filter(|password| !password.is_empty())
                .or_else(|| {
                    prompt::prompt_tty_password("🔑 Master password: ").map(zeroize_string)
                });
            let Some(password) = password else {
                usage_error(
                    "type the master password at a terminal, or set VAULTLY_MASTER_PASSWORD",
                )
            };
            if let Err(e) = engine.unlock(&password) {
                eprintln!("{} {e}", "✗".red());
                exit(1);
            }
            drop(password);
            vaultly_mcp::warn_policy(&engine, agents.values().map(String::as_str));
            broker::serve(engine, socket, agents).await
        }
    };
    match result {
        // A read of stdin may still be blocked; do not wait for it.
        Ok(()) => exit(0),
        Err(e) => {
            eprintln!("{} {e}", "✗".red());
            exit(1);
        }
    }
}

fn cmd_doctor(json: bool, fix: bool) {
    // Doctor must still run when the policy file is unsafe or malformed, so
    // it reports that as a finding instead of exiting like `engine()` does.
    let mut engine = VaultEngine::new(None);
    let mut findings: Vec<DoctorFinding> = Vec::new();

    if fix {
        let (fixed, errors) = fix_store_permissions(&engine);
        findings.push(DoctorFinding {
            severity: if errors.is_empty() { "ok" } else { "warn" }.into(),
            check: "fix".into(),
            message: if errors.is_empty() {
                format!("{fixed} file(s) set to private permissions")
            } else {
                format!("{fixed} file(s) fixed; failed: {}", errors.join(", "))
            },
        });
    }

    // 0. Agent policy file (loaded after any --fix, which may make it safe)
    match &engine.load_default_policy_file().err() {
        Some(e) => findings.push(DoctorFinding {
            severity: "error".into(),
            check: "policy".into(),
            message: format!("agent-policy.json cannot be used: {e}"),
        }),
        None => findings.push(DoctorFinding {
            severity: "ok".into(),
            check: "policy".into(),
            message: "agent-policy.json is absent or valid".into(),
        }),
    }
    for warning in engine.policy_load_warnings() {
        findings.push(DoctorFinding {
            severity: "warn".into(),
            check: "policy".into(),
            message: warning,
        });
    }
    if let Ok(agents) =
        vaultly_core::policy::load_policy_object(&engine.store().dir().join("agent-policy.json"))
    {
        for name in agents.keys() {
            if !vaultly_core::policy::is_configured_agent_identity(engine.store().dir(), name) {
                findings.push(DoctorFinding {
                    severity: "warn".into(),
                    check: "policy".into(),
                    message: unknown_identity_message(name),
                });
            }
        }
    }

    // 1. Initialized
    if engine.is_initialized() {
        findings.push(DoctorFinding {
            severity: "ok".into(),
            check: "initialized".into(),
            message: "Vaultly is initialized".into(),
        });
    } else {
        findings.push(DoctorFinding {
            severity: "error".into(),
            check: "initialized".into(),
            message: "Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init".into(),
        });
    }

    // 2. Config valid
    if engine.is_initialized() {
        match engine.store().load_config() {
            Ok(_) => findings.push(DoctorFinding {
                severity: "ok".into(),
                check: "config".into(),
                message: "config.json is valid".into(),
            }),
            Err(e) => findings.push(DoctorFinding {
                severity: "error".into(),
                check: "config".into(),
                message: format!("Corrupt config.json: {e}"),
            }),
        }
    }

    // 3. Directory
    if engine.is_initialized() {
        findings.push(DoctorFinding {
            severity: "info".into(),
            check: "directory".into(),
            message: engine.store().dir().display().to_string(),
        });
    }

    // 4. Vault count
    if engine.is_initialized() {
        let vaults = engine.store().list_vaults();
        findings.push(DoctorFinding {
            severity: "info".into(),
            check: "vaults".into(),
            message: format!("{} vault(s) found", vaults.len()),
        });
    }

    // 5. OS credential store
    if keychain::is_keychain_available() {
        if keychain::legacy_master_item_present().unwrap_or(false) {
            findings.push(DoctorFinding {
                severity: "warn".into(),
                check: "keychain-legacy".into(),
                message: "A legacy unscoped master-password item (readable by any application without a prompt) is still present. Run `vaultly keychain store` or `vaultly keychain remove` to migrate or delete it.".into(),
            });
        }
        if keychain::keychain_entry_exists() && !keychain::auto_unlock_opted_in() {
            findings.push(DoctorFinding {
                severity: "warn".into(),
                check: "keychain".into(),
                message: format!(
                    "Master password stored in {}, but agent auto-unlock is {}",
                    keychain::backend_name(),
                    auto_unlock_state()
                ),
            });
        } else if keychain::keychain_entry_exists() {
            findings.push(DoctorFinding {
                severity: "ok".into(),
                check: "keychain".into(),
                message: format!(
                    "Master password stored in {} (agent auto-unlock {})",
                    keychain::backend_name(),
                    auto_unlock_state()
                ),
            });
        } else {
            findings.push(DoctorFinding {
                severity: "warn".into(),
                check: "keychain".into(),
                message: format!(
                    "{} available but no master password stored. Run: vaultly keychain store",
                    keychain::backend_name()
                ),
            });
        }
    } else {
        findings.push(DoctorFinding {
            severity: "info".into(),
            check: "keychain".into(),
            message: "OS credential store unavailable".into(),
        });
    }

    // 6. Password source
    let pw_source = if master_password::env_password_present() {
        "VAULTLY_MASTER_PASSWORD env"
    } else if keychain::keychain_entry_exists() {
        keychain::backend_name()
    } else {
        "interactive prompt"
    };
    findings.push(DoctorFinding {
        severity: "info".into(),
        check: "password".into(),
        message: pw_source.into(),
    });

    // 7. Isolation and permissions (unix): every private store path, not
    // only vault files.
    #[cfg(unix)]
    {
        findings.push(DoctorFinding {
            severity: "info".into(),
            check: "isolation".into(),
            message: match vaultly_mcp::broker::running(engine.store().dir()) {
                Some(agents) => format!(
                    "separate users (experimental): a broker serves {agents}; other users cannot read this store"
                ),
                None => "same user: the policy limits what agents do through Vaultly, but programs that run as you can read every file you can, this store included".into(),
            },
        });
        use std::os::unix::fs::PermissionsExt;
        let mut bad: Vec<String> = Vec::new();
        for (path, _) in private_store_paths(&engine) {
            if let Ok(md) = std::fs::symlink_metadata(&path) {
                let perms = md.permissions().mode() & 0o777;
                if (perms & 0o077) != 0 {
                    let name = path
                        .strip_prefix(engine.store().dir())
                        .ok()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "(store directory)".into());
                    bad.push(format!("{name} ({perms:#o})"));
                }
            }
        }
        if bad.is_empty() {
            findings.push(DoctorFinding {
                severity: "ok".into(),
                check: "permissions".into(),
                message: "store directory and files are private (no group/other access)".into(),
            });
        } else {
            findings.push(DoctorFinding {
                severity: "error".into(),
                check: "permissions".into(),
                message: format!(
                    "group/other access on: {}. Fix with: vaultly doctor --fix",
                    bad.join(", ")
                ),
            });
        }
    }

    // 8. Audit log
    if engine.is_initialized() {
        let audit_path = engine.store().audit_log_path();
        match std::fs::metadata(&audit_path) {
            Ok(md) => findings.push(DoctorFinding {
                severity: "info".into(),
                check: "audit".into(),
                message: format!("audit.log {} bytes", md.len()),
            }),
            Err(_) => findings.push(DoctorFinding {
                severity: "warn".into(),
                check: "audit".into(),
                message: "No audit log yet".into(),
            }),
        }
    }

    // Output
    let has_errors = findings.iter().any(|f| f.severity == "error");

    if json {
        print_json(&findings);
    } else {
        if !quiet() {
            println!("{}", "\n🩺 Vaultly Diagnostics\n".bold());
        }
        for f in &findings {
            let icon = match f.severity.as_str() {
                "error" => "✗".red(),
                "warn" => "⚠".yellow(),
                "ok" => "✓".green(),
                _ => "ℹ".cyan(),
            };
            println!("  {} {}: {}", icon, f.check.dimmed(), f.message);
        }
        println!();
    }

    if has_errors {
        exit(1);
    }
}

/// Every private path of the store that exists, with the mode it should
/// have: directories 0700, files 0600.
#[cfg(unix)]
fn private_store_paths(engine: &VaultEngine) -> Vec<(PathBuf, u32)> {
    let entries = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    let is_file = |entry: &std::fs::DirEntry| entry.file_type().is_ok_and(|t| t.is_file());
    let dir = engine.store().dir().clone();
    let mut paths = Vec::new();
    for entry in entries(&dir) {
        if !is_store_owned_entry(&entry.file_name().to_string_lossy()) {
            continue;
        }
        if is_file(&entry) {
            paths.push((entry.path(), 0o600));
        } else if entry.file_type().is_ok_and(|t| t.is_dir()) {
            paths.push((entry.path(), 0o700));
            let files = entries(&entry.path()).filter(is_file);
            paths.extend(files.map(|file| (file.path(), 0o600)));
        }
    }
    if std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
        paths.push((dir, 0o700));
    }
    paths
}

/// Tighten the store's private files to 0600 (0700 for directories).
/// Returns the number of paths changed and any failures. Unix-only; other
/// platforms rely on the OS default ACLs and report zero.
fn fix_store_permissions(engine: &VaultEngine) -> (usize, Vec<String>) {
    #[cfg(not(unix))]
    {
        let _ = engine;
        (0, vec![])
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut fixed = 0;
        let mut errors = Vec::new();
        for (path, mode) in private_store_paths(engine) {
            let current = match std::fs::symlink_metadata(&path) {
                Ok(md) => md.permissions().mode() & 0o777,
                Err(e) => {
                    errors.push(format!("{}: {e}", path.display()));
                    continue;
                }
            };
            if current == mode {
                continue;
            }
            match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)) {
                Ok(()) => fixed += 1,
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        }
        (fixed, errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_stdin_is_detected_only_before_the_child_separator() {
        assert!(value_stdin_requested([
            "add",
            "app",
            "KEY",
            "--value-stdin"
        ]));
        assert!(!value_stdin_requested(["add", "app", "KEY"]));
        assert!(!value_stdin_requested([
            "run",
            "app",
            "--",
            "tool",
            "--value-stdin"
        ]));
        assert!(!value_stdin_requested(["add", "app", "--value-stdin=x"]));
    }

    #[test]
    fn platform_url_requires_tls_or_loopback() {
        assert_eq!(
            platform_normalize_url("https://api.example.com/").unwrap(),
            "https://api.example.com"
        );
        assert_eq!(
            platform_normalize_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(platform_normalize_url("http://example.com").is_err());
        assert!(platform_normalize_url("file:///etc/passwd#/health").is_err());
        assert!(platform_normalize_url("https://user:pass@example.com").is_err());
        assert!(platform_normalize_url("https://example.com?q=1").is_err());
    }

    #[test]
    fn platform_tokens_reject_empty_and_control_characters() {
        assert_eq!(
            platform_clean_token("good-token".into()).unwrap(),
            "good-token"
        );
        assert!(platform_clean_token(String::new()).is_err());
        assert!(platform_clean_token("bad\ntoken".into()).is_err());
    }

    /// The commands in cli-reference.md, "Moving from another tool".
    #[test]
    fn env_files_of_other_tools_can_be_imported() {
        let import = |content: &str| {
            let mut entries = Map::new();
            load_import_entries("move.env", content, &mut entries).map(|_| entries)
        };
        // Double quotes with escapes, as Doppler writes them.
        let doppler = import("URL=\"postgres://user:made-up@host/db\"\nQUOTED=\"a \\\"b\\\"\"\n");
        let doppler = doppler.unwrap();
        assert_eq!(doppler["URL"], "postgres://user:made-up@host/db");
        assert_eq!(doppler["QUOTED"], "a \"b\"");
        // Single quotes, also over several lines, as Infisical writes them.
        let infisical = import("URL='made-up $HOME'\nCERT='line one\nline two'\n").unwrap();
        assert_eq!(infisical["URL"], "made-up $HOME");
        assert_eq!(infisical["CERT"], "line one\nline two");
        // Infisical does not escape a quote in a value: refused, not cut off.
        assert!(import("URL='it's made up'\n").is_err());
        // Bitwarden comments out names that a shell would not accept.
        let bitwarden = import("URL=\"made-up\"\n# not-posix=\"made-up\"\n").unwrap();
        assert_eq!(bitwarden.len(), 1);
    }
}
