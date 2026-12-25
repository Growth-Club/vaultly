//! Vaultly MCP Server — Agent-First Zero-Knowledge Interface.
//!
//! Hand-rolled JSON-RPC 2.0 over stdio (newline-delimited, one message per
//! line, no batches). Every operation routes through PolicyEngine →
//! VaultEngine, and every tool and resource response passes the final
//! redaction boundary in `redact`. NO tool returns raw secret values.
//!
//! Implements the subset of MCP a tool server needs, in two forms a client
//! can mix on one connection:
//!   * the `initialize` handshake of revisions up to 2025-11-25, with ping;
//!   * the stateless revision 2026-07-28, where every request names its
//!     protocol version in `_meta` and `server/discover` replaces the
//!     handshake.
//!
//! Methods: tools/list, tools/call, resources/list, resources/read
//! (`vaultly://policy`, `vaultly://status`; metadata only) and an empty
//! resources/templates/list. The handlers are in `tools`, the contract of
//! each tool in `vaultly_core::capability`.

use std::io::IsTerminal;
use std::process::exit;

use serde_json::{json, Map, Value};
use vaultly_core::capability::{Capability, CAPABILITIES, RETIRED_TOOLS};
use vaultly_core::engine::handover::Handover;
use vaultly_core::fingerprint::ToolList;
use vaultly_core::{keychain, master_password, CallerContext, VaultEngine, VaultError};
use zeroize::Zeroizing;

#[cfg(unix)]
pub mod broker;
#[cfg(test)]
mod contract_tests;
#[cfg(unix)]
mod handover;
mod redact;
mod tools;
use redact::{request_echoes, Redactor};
use tools::{call_tool, Repository};

pub const SERVER_NAME: &str = "vaultly";
/// Always report the crate version so agents see the version they are
/// actually talking to (the hardcoded 1.1.0 drifted from the workspace).
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Newest revision with an `initialize` handshake.
pub const PROTOCOL_VERSION: &str = "2025-11-25";
/// Revisions `initialize` can agree on, newest first. It answers with the
/// client's version when it is listed, otherwise with [`PROTOCOL_VERSION`].
/// 2025-03-26 is deliberately absent: it requires JSON-RPC batch support,
/// which this server does not implement.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[PROTOCOL_VERSION, "2025-06-18", "2024-11-05"];
/// The revision without a handshake.
pub const STATELESS_VERSION: &str = "2026-07-28";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_TOOLS_FINGERPRINT: &str = "dev.usevaultly/toolsFingerprint";
/// How long a client may keep the tool and resource lists: they only change
/// with the binary.
const LIST_TTL_MS: u64 = 3_600_000;

/// Shown to the model by clients that support server instructions.
pub const INSTRUCTIONS: &str = "Vaultly lets you use credentials without seeing them. No tool returns a stored value, so never ask the owner for one, or for the master password.\n\nStart with policy_info (what you may do) and deploy_targets. Run deploy_target_preflight before a deploy.\n\nWhen a call fails with policy_denied, policy_info with that tool name explains why. approval_request asks the owner to approve that one call; you cannot approve it yourself. Report other errors with their code instead of working around them.\n\nAn operation is done only when its receipt says \"succeeded\". \"submitted\" and \"unverified\" are not success: say so. After a failure or a timeout, check receipt_list before you try again.";
/// Largest inbound JSON-RPC line accepted (comfortably above a 256 KiB
/// credential value even when JSON-escaped).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// How long an in-flight call may keep running after SIGTERM/SIGINT before
/// the server drops it (killing its process group), wipes the key and exits.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// The master password for importing an export written under another salt.
/// The server keeps no copy of its own: CI mode uses the captured env value
/// (wiped on lock, killswitch and session expiry by the engine), keychain
/// mode re-reads the credential store on demand.
fn master_password_on_demand() -> Option<Zeroizing<String>> {
    if let Some(pw) = master_password::env_password().filter(|pw| !pw.is_empty()) {
        return Some(pw);
    }
    if keychain::auto_unlock_enabled() {
        return keychain::get_from_keychain().map(Zeroizing::new);
    }
    None
}
pub const SESSION_TTL_MINUTES: u64 = 120;

/// One client's connection: the identity its calls run as and the redaction
/// boundary every answer passes. The identity is the owner's choice, made
/// when the session is created; nothing a client sends can change it.
pub struct Session {
    ctx: CallerContext,
    redactor: Redactor,
    repository: Repository,
}

/// Tools a broker does not offer. It sees the file system as another user,
/// code from a repository must not run as the user that owns the store, and
/// one agent must not lock the store for the others.
pub const NOT_OFFERED_BY_BROKER: &[&str] = &[
    "vault_lock",
    "vault_unlock",
    "vault_import",
    "vault_export_encrypted",
    "vault_import_encrypted",
    "project_check",
    "deploy_target_adopt",
    "deploy_target_exec",
];

impl Session {
    pub fn new(agent: &str) -> Result<Self, String> {
        vaultly_core::policy::validate_agent_identity(agent)?;
        Ok(Session {
            ctx: CallerContext::agent(agent),
            redactor: Redactor::new(),
            repository: Repository::Here,
        })
    }

    /// The same connection for an agent whose files belong to another user:
    /// no call reads them, and [`NOT_OFFERED_BY_BROKER`] is left out.
    pub fn behind_broker(self) -> Self {
        Session {
            repository: Repository::Elsewhere(Handover::default()),
            ..self
        }
    }

    fn offers(&self, tool: &str) -> bool {
        matches!(self.repository, Repository::Here) || !NOT_OFFERED_BY_BROKER.contains(&tool)
    }

    /// Answer one JSON-RPC message, or `None` if it needs no answer.
    /// Protocol errors are rate-limited and audited.
    pub async fn answer(&mut self, engine: &mut VaultEngine, message: &[u8]) -> Option<Value> {
        let response = handle_message(engine, self, message).await?;
        match protocol_error_kind(&response) {
            Some(kind) => {
                let id = response.get("id").cloned().unwrap_or(Value::Null);
                Some(charge_protocol_error(engine, &self.ctx, id, kind, response))
            }
            None => Some(response),
        }
    }

    /// [`answer`](Self::answer) a message that `handover` came with.
    #[cfg(unix)]
    async fn answer_with(
        &mut self,
        engine: &mut VaultEngine,
        message: &Value,
        handover: Handover,
    ) -> Option<Value> {
        self.repository = Repository::Elsewhere(handover);
        let answer = self.answer(engine, message.to_string().as_bytes()).await;
        self.repository = Repository::Elsewhere(Handover::default());
        answer
    }

    /// The answer to a message over [`MAX_MESSAGE_BYTES`].
    fn refuse_oversized(&self, engine: &mut VaultEngine) -> Value {
        charge_protocol_error(
            engine,
            &self.ctx,
            Value::Null,
            "oversized_message",
            rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: message exceeds the 16 MiB limit",
            ),
        )
    }

    /// Wipe the session key and the redaction set.
    pub fn close(&mut self, engine: &mut VaultEngine) {
        engine.lock(&self.ctx);
        self.redactor.wipe();
    }
}

/// Write an encrypted export without ever following a planted symlink: the
/// blob goes to a fresh `create_new` temp file (mode 0600 from creation, so
/// there is no permission window) in the same directory, then is renamed
/// over the destination (rename replaces a symlink, never writes through it).
fn write_export_file(path: &std::path::Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("export path has no parent"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(".export-{}-{nanos}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut f = options.open(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Reject anything but a plain, portable file name: no separators, no drive
/// or stream syntax (`:`), no control characters, no leading dot (covers
/// `.`/`..` and hidden temp files), no trailing dot or space, and no Windows
/// reserved device names.
fn validate_export_name(raw: &str) -> Result<(), String> {
    const MSG: &str = "export file must be a plain file name (letters, digits, '.', '-', '_') inside the exports directory";
    if raw.trim().is_empty()
        || raw.len() > 255
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.ends_with(' ')
        || raw.chars().any(|c| {
            matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || c.is_control()
        })
    {
        return Err(MSG.into());
    }
    let stem = raw
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit());
    if reserved {
        return Err(MSG.into());
    }
    Ok(())
}

/// Confine encrypted export/import to `exports` in the store directory and a
/// plain file name. Agents cannot use these tools to truncate or read
/// arbitrary files.
fn safe_export_path_in(base: &std::path::Path, raw: &str) -> Result<std::path::PathBuf, String> {
    validate_export_name(raw)?;
    let exports = base.join("exports");
    if let Ok(meta) = std::fs::symlink_metadata(&exports) {
        if !meta.is_dir() {
            return Err("the exports directory must be a real directory, not a symlink".into());
        }
    }
    std::fs::create_dir_all(&exports)
        .map_err(|e| format!("cannot create exports directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exports, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot secure exports directory: {e}"))?;
    }
    let path = exports.join(raw);
    if path.parent() != Some(exports.as_path())
        || path.file_name().and_then(|n| n.to_str()) != Some(raw)
    {
        return Err("export file must stay inside the exports directory".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return Err("export file must be a regular file, not a symlink".into());
        }
        if !meta.is_file() {
            return Err("export file must be a regular file, not a directory".into());
        }
    }
    Ok(path)
}

/// Read an encrypted export for import: opened without following a symlink,
/// size-checked on the opened file (no stat/open race), and read with a hard
/// cap. Errors never include file contents.
fn read_export_file(path: &std::path::Path, cap: u64) -> Result<String, String> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("cannot open the export file ({})", e.kind()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect the export file ({})", e.kind()))?;
    if !meta.is_file() {
        return Err("export file must be a regular file".into());
    }
    if meta.len() > cap {
        return Err("Encrypted export file exceeds the 10 MiB import limit".into());
    }
    let mut raw = String::new();
    file.take(cap + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("cannot read the export file ({})", e.kind()))?;
    if raw.len() as u64 > cap {
        return Err("Encrypted export file exceeds the 10 MiB import limit".into());
    }
    Ok(raw)
}

/// `tools/list`, from the capability registry.
fn tool_definitions(session: &Session) -> Vec<Value> {
    CAPABILITIES
        .iter()
        .filter(|tool| session.offers(tool.tool))
        .map(Capability::definition)
        .collect()
}

/// The answer to `tools/list`. The fingerprint is of the tools in this answer
/// and stands once in the result's `_meta`, which every supported revision
/// has; `_meta` on a tool came with 2025-06-18.
fn tool_list(session: &Session) -> Value {
    let tools = tool_definitions(session);
    let fingerprint = ToolList::of(tools.clone()).fingerprint();
    json!({ "tools": tools, "_meta": { META_TOOLS_FINGERPRINT: fingerprint } })
}

// ─── Server loop ──────────────────────────────────────────

pub async fn start_mcp_server() {
    start_mcp_server_as(None).await
}

/// Parse the standalone `vaultly-mcp` arguments: only `--agent <name>`.
pub fn parse_server_args(args: &[String]) -> Result<Option<String>, String> {
    match args {
        [] => Ok(None),
        [flag, name] if flag == "--agent" => {
            vaultly_core::policy::validate_agent_identity(name)?;
            Ok(Some(name.clone()))
        }
        [flag] if flag.starts_with("--agent=") => {
            let name = &flag["--agent=".len()..];
            vaultly_core::policy::validate_agent_identity(name)?;
            Ok(Some(name.to_string()))
        }
        _ => Err("usage: vaultly-mcp [--agent <name>]".to_string()),
    }
}

/// A locked engine for the initialized store, with the owner's policy loaded.
/// Exits when it cannot be used.
pub fn server_engine(ttl_minutes: Option<u64>) -> VaultEngine {
    let mut engine = VaultEngine::new(ttl_minutes);
    #[cfg(feature = "test-hooks")]
    if let Ok(url) = std::env::var("VAULTLY_TEST_PROVIDER") {
        engine
            .use_fake_provider(
                &url,
                std::env::var_os("VAULTLY_TEST_PROGRAMS").map(Into::into),
            )
            .expect("VAULTLY_TEST_PROVIDER");
    }

    // Fail closed: a malformed or unsafe policy must never fall back to the
    // broad built-in default. The owner file's seal is verified at unlock;
    // until then it can only narrow the default.
    if let Err(e) = engine.load_default_policy_file() {
        eprintln!("✗ Failed to load agent policy file: {e}");
        exit(1);
    }
    // VAULTLY_AGENT_POLICY can only narrow the owner's sealed grants.
    if let Err(e) = engine.load_policy_restrictions_from_env() {
        eprintln!("✗ Failed to load VAULTLY_AGENT_POLICY: {e}");
        exit(1);
    } else if let Ok(n) = std::env::var("VAULTLY_AGENT_POLICY") {
        if !n.trim().is_empty() {
            eprintln!("✓ Loaded narrow-only agent policy restrictions from {n}");
        }
    }
    if engine.store().is_killed() {
        eprintln!("✗ Killswitch active — the owner must re-open the vault with: VAULTLY_HUMAN_MODE=1 vaultly unlock");
        exit(1);
    }
    if !engine.is_initialized() {
        eprintln!("Vaultly not initialized. Run: VAULTLY_HUMAN_MODE=1 vaultly init");
        exit(1);
    }
    engine
}

/// Warn about a policy that does not apply as the owner may expect.
pub fn warn_policy<'a>(engine: &VaultEngine, identities: impl IntoIterator<Item = &'a str>) {
    if let Some(warning) = engine.owner_policy_warning() {
        eprintln!("⚠ {warning}");
    }
    for warning in engine.policy_load_warnings() {
        eprintln!("⚠ {warning}");
    }
    let policy = engine.policy_info();
    for identity in identities {
        let has_entry = policy
            .as_array()
            .is_some_and(|a| a.iter().any(|p| p["name"] == identity));
        if !has_entry {
            eprintln!("⚠ No agent-policy entry for '{identity}': the '*' entry applies.");
        }
    }
}

/// Start the server under an owner-chosen policy identity (`None` =
/// `mcp-agent`). The owner sets it in the MCP client configuration
/// (`vaultly mcp install --agent <name>`); it is fixed for the process.
pub async fn start_mcp_server_as(agent: Option<&str>) {
    let identity = agent.unwrap_or(vaultly_core::policy::MCP_AGENT);
    let mut session = match Session::new(identity) {
        Ok(session) => session,
        Err(e) => {
            eprintln!("✗ {e}");
            exit(2);
        }
    };
    // First: capture and wipe VAULTLY_MASTER_PASSWORD from the environment
    // block, and make the process non-dumpable, before anything can spawn.
    master_password::harden_process();
    master_password::capture_env();
    let mut engine = server_engine(Some(SESSION_TTL_MINUTES));
    let startup_ctx = CallerContext::agent(identity);

    // The CI password was captured (and wiped from the environment block)
    // above, so no child process can inherit it if a later tool spawns one.
    let env_password = master_password::env_password().filter(|pw| !pw.is_empty());

    // ─── Unlock: keychain → env var → terminal prompt ─────
    let mut unlocked = false;

    if keychain::auto_unlock_enabled() {
        if let Some(pw) = keychain::get_from_keychain().map(Zeroizing::new) {
            if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                unlocked = true;
                eprintln!("✓ Unlocked from {}", keychain::backend_name());
            } else {
                eprintln!("⚠ Keychain password invalid, falling back...");
            }
        }
    }

    if !unlocked {
        if let Some(pw) = env_password {
            if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                unlocked = true;
                eprintln!("✓ Unlocked from env var");
            } else {
                eprintln!("⚠ Env var password invalid");
            }
        }
    }

    if !unlocked {
        if std::env::var("VAULTLY_HUMAN_MODE").as_deref() == Ok("1")
            && (std::io::stdin().is_terminal() || std::path::Path::new("/dev/tty").exists())
        {
            if let Some(pw) = read_tty_password().map(Zeroizing::new) {
                if engine.unlock_as(&pw, &startup_ctx).is_ok() {
                    unlocked = true;
                }
            }
        }
        if !unlocked {
            eprintln!(
                "Non-interactive unlock unavailable. {}",
                keychain::unlock_setup_hint()
            );
            exit(1);
        }
    }

    warn_policy(&engine, [identity]);
    eprintln!("✓ Vaultly MCP server ready (agent identity: {identity})\n");

    // ─── JSON-RPC over stdio ──────────────────────────────
    // stdin is read on a dedicated std thread (a tokio stdin read cannot be
    // cancelled and would keep the process alive after a signal), with a
    // hard per-line cap. The signal listeners are created once, before the
    // loop, so a signal that arrives during a call is never lost.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Inbound>(2);
    spawn_stdin_reader(tx);
    let stdout = tokio::io::stdout();
    let mut out = tokio::io::BufWriter::new(stdout);
    let shutdown = shutdown_signal_handler();
    tokio::pin!(shutdown);

    loop {
        let inbound = tokio::select! {
            _ = &mut shutdown => shutdown_now(&mut engine, &mut session, &mut out).await,
            inbound = rx.recv() => inbound,
        };
        let raw = match inbound {
            Some(Inbound::Line(raw)) => raw,
            Some(Inbound::TooLong) => {
                let response = session.refuse_oversized(&mut engine);
                write_message(&mut out, &response).await;
                continue;
            }
            Some(Inbound::Failed(e)) => {
                eprintln!("✗ Vaultly MCP server: stdin read failed ({e}); shutting down.");
                break;
            }
            // EOF with no signal is a normal client disconnect.
            Some(Inbound::Eof) | None => break,
        };
        let outcome = {
            let call = session.answer(&mut engine, &raw);
            tokio::pin!(call);
            tokio::select! {
                response = &mut call => Outcome::Done(response),
                _ = &mut shutdown => {
                    eprintln!(
                        "⚠ Signal received during a call; allowing up to {} s for it to finish.",
                        SHUTDOWN_GRACE.as_secs()
                    );
                    // Dropping the call after the grace period kills any
                    // child process group it owns.
                    Outcome::Shutdown(tokio::time::timeout(SHUTDOWN_GRACE, &mut call).await.ok().flatten())
                }
            }
        };
        match outcome {
            Outcome::Done(Some(response)) => write_message(&mut out, &response).await,
            Outcome::Done(None) => {}
            Outcome::Shutdown(response) => {
                if let Some(response) = response {
                    write_message(&mut out, &response).await;
                }
                shutdown_now(&mut engine, &mut session, &mut out).await;
            }
        }
    }
    session.close(&mut engine);
}

/// One unit read from stdin by the reader thread.
enum Inbound {
    Line(Vec<u8>),
    /// A line longer than [`MAX_MESSAGE_BYTES`]; it was discarded up to the
    /// next newline.
    TooLong,
    Eof,
    Failed(std::io::Error),
}

enum Outcome {
    Done(Option<Value>),
    Shutdown(Option<Value>),
}

/// Read one newline-terminated line of raw bytes, keeping at most `cap`
/// bytes. Bytes past the cap are discarded until the next newline.
fn read_capped_line(reader: &mut impl std::io::BufRead, cap: usize) -> Inbound {
    let mut line = Vec::new();
    let mut overflow = false;
    loop {
        let buf = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Inbound::Failed(e),
        };
        if buf.is_empty() {
            return if overflow {
                Inbound::TooLong
            } else if line.is_empty() {
                Inbound::Eof
            } else {
                Inbound::Line(line)
            };
        }
        let newline = buf.iter().position(|&b| b == b'\n');
        let used = newline.map(|i| i + 1).unwrap_or(buf.len());
        let data = &buf[..newline.unwrap_or(buf.len())];
        if !overflow {
            if line.len() + data.len() > cap {
                overflow = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(data);
            }
        }
        reader.consume(used);
        if newline.is_some() {
            return if overflow {
                Inbound::TooLong
            } else {
                Inbound::Line(line)
            };
        }
    }
}

fn spawn_stdin_reader(tx: tokio::sync::mpsc::Sender<Inbound>) {
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = stdin.lock();
        loop {
            let item = read_capped_line(&mut reader, MAX_MESSAGE_BYTES);
            let last = matches!(item, Inbound::Eof | Inbound::Failed(_));
            if tx.blocking_send(item).is_err() || last {
                break;
            }
        }
    });
}

async fn write_message(out: &mut tokio::io::BufWriter<tokio::io::Stdout>, message: &Value) {
    use tokio::io::AsyncWriteExt;
    let _ = out.write_all(message.to_string().as_bytes()).await;
    let _ = out.write_all(b"\n").await;
    let _ = out.flush().await;
}

/// Graceful shutdown: wipe the key and the redaction set, flush, and exit
/// the process right away (the stdin reader thread may be blocked forever).
async fn shutdown_now(
    engine: &mut VaultEngine,
    session: &mut Session,
    out: &mut tokio::io::BufWriter<tokio::io::Stdout>,
) -> ! {
    use tokio::io::AsyncWriteExt;
    session.close(engine);
    let _ = out.flush().await;
    eprintln!("✓ Vaultly MCP server shutting down — key wiped.");
    exit(0)
}

/// Resolves on the first SIGINT or SIGTERM. The listeners are registered by
/// the call itself, not when the result is first polled, so that a signal
/// which arrives before or during the first message is not missed. Call it
/// once and keep the result pinned. On non-Unix platforms only SIGINT
/// (ctrl-c) is observable.
fn shutdown_signal_handler() -> impl std::future::Future<Output = ()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let interrupt = signal(SignalKind::interrupt());
        let terminate = signal(SignalKind::terminate());
        async move {
            let first = |listener: std::io::Result<tokio::signal::unix::Signal>| async move {
                match listener {
                    Ok(mut listener) => drop(listener.recv().await),
                    Err(_) => std::future::pending().await,
                }
            };
            tokio::select! {
                () = first(interrupt) => {}
                () = first(terminate) => {}
            }
        }
    }
    #[cfg(not(unix))]
    async {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

/// MCP request ids are strings or integers (never null, floats or objects).
fn valid_id(id: &Value) -> bool {
    id.is_string() || id.is_i64() || id.is_u64()
}

fn known_tool(name: &str) -> Option<&'static str> {
    vaultly_core::capability::find(name).map(|c| c.tool)
}

/// Which form of the protocol a request uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    /// Revisions with the `initialize` handshake.
    Handshake,
    /// [`STATELESS_VERSION`].
    Stateless,
}

/// A request that names a protocol version in `_meta` is stateless; every
/// other one belongs to the handshake revisions.
fn request_era(id: &Value, method: &str, params: &Value) -> Result<Era, Value> {
    let meta = params.get("_meta");
    let version = meta.and_then(|m| m.get(META_VERSION));
    if version.is_none() && method != "server/discover" {
        return Ok(Era::Handshake);
    }
    let (Some(Value::String(version)), Some(Value::Object(_))) =
        (version, meta.and_then(|m| m.get(META_CAPABILITIES)))
    else {
        return Err(rpc_error(
            id.clone(),
            -32602,
            "Invalid params: _meta must hold io.modelcontextprotocol/protocolVersion (a string) and io.modelcontextprotocol/clientCapabilities (an object)",
        ));
    };
    if version != STATELESS_VERSION {
        let mut response = rpc_error(id.clone(), -32022, "Unsupported protocol version");
        response["error"]["data"] = json!({
            "supported": all_versions(),
            "requested": version,
        });
        return Err(response);
    }
    Ok(Era::Stateless)
}

fn all_versions() -> Vec<&'static str> {
    std::iter::once(STATELESS_VERSION)
        .chain(SUPPORTED_PROTOCOL_VERSIONS.iter().copied())
        .collect()
}

/// Add what the stateless revision requires in every result. `cache` is how
/// long the client may keep it, for the results that must say so. The scope
/// is private: nothing here is meant for another user.
fn complete(era: Era, mut result: Value, cache: Option<u64>) -> Value {
    if era == Era::Stateless {
        result["resultType"] = json!("complete");
        if let Some(ttl) = cache {
            result["ttlMs"] = json!(ttl);
            result["cacheScope"] = json!("private");
        }
    }
    result
}

/// The answer to the call `message` when it failed before the broker saw it.
#[cfg(unix)]
fn tool_failure(message: &Value, error: &VaultError) -> Value {
    let id = message["id"].clone();
    match request_era(&id, "tools/call", &message["params"]) {
        Ok(era) => rpc_result(id, complete(era, tools::failure(error), None)),
        Err(response) => response,
    }
}

/// Tool response withheld because the redaction set could not be built.
fn withheld_result() -> Value {
    json!({
        "content": [{ "type": "text", "text": "✗ Response withheld: Vaultly could not read every vault to check this response for credentials (a vault file is unreadable, undecryptable or locked by another process). Retry shortly; if it persists, the owner should check the vault store." }],
        "isError": true,
        "code": "redaction_unavailable",
    })
}

/// Apply the final redaction boundary to a tool result: every dynamic
/// string, but never `content[].type`, `isError` or `code`. The JSON-RPC
/// envelope is built afterwards and never touched. Hits are audited.
fn finalize_tool_result(
    engine: &mut VaultEngine,
    redactor: &Redactor,
    ctx: &CallerContext,
    tool: &str,
    result: &mut Value,
    echoes: &[String],
) {
    if redactor.unavailable().is_some() {
        *result = withheld_result();
        return;
    }
    if !redactor.has_snapshot() {
        return;
    }
    let mut hits = 0;
    if let Some(map) = result.as_object_mut() {
        for (field, value) in map.iter_mut() {
            match field.as_str() {
                "isError" | "code" => {}
                "content" => {
                    for item in value.as_array_mut().into_iter().flatten() {
                        match item.as_object_mut() {
                            Some(item) => {
                                for (k, v) in item.iter_mut() {
                                    if k != "type" {
                                        hits += redactor.redact_value(v, echoes);
                                    }
                                }
                            }
                            None => hits += redactor.redact_value(item, echoes),
                        }
                    }
                }
                _ => hits += redactor.redact_value(value, echoes),
            }
        }
    }
    if hits > 0 {
        engine.audit(
            "MCP_REDACT",
            &format!("{hits} credential occurrence(s) redacted from a {tool} response"),
            ctx,
        );
    }
}

/// Handle notifications (no id, never answered). Cancellation is not
/// honored: mutating calls must not be dropped mid-flight.
fn handle_notification(_method: &str) {}

/// Fixed audit label of a protocol-level error response, `None` for any
/// other response. Built from the response the server wrote, never from the
/// agent's input.
fn protocol_error_kind(response: &Value) -> Option<&'static str> {
    let error = response.get("error")?;
    Some(match error.get("code").and_then(Value::as_i64)? {
        -32700 => "parse_error",
        -32600 => "invalid_request",
        -32601 => "method_not_found",
        -32602
            if error
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|m| m.starts_with("Unknown tool")) =>
        {
            "unknown_tool"
        }
        -32602 => "invalid_params",
        -32002 => "resource_not_found",
        -32022 => "unsupported_version",
        _ => return None,
    })
}

/// Charge a protocol error to the per-process agent rate limit and audit it
/// (7.12). Over the limit, the error is replaced by a fixed rate-limit error.
fn charge_protocol_error(
    engine: &mut VaultEngine,
    ctx: &CallerContext,
    id: Value,
    kind: &str,
    response: Value,
) -> Value {
    match engine.charge_protocol_error(ctx, kind) {
        Ok(()) => response,
        Err(_) => rpc_error(
            id,
            -32000,
            "Rate limit exceeded: too many invalid requests in the last minute. Slow down.",
        ),
    }
}

/// Process one raw JSON-RPC line and return its response, if any.
async fn handle_message(
    engine: &mut VaultEngine,
    session: &mut Session,
    raw: &[u8],
) -> Option<Value> {
    let Ok(text) = std::str::from_utf8(raw) else {
        return Some(rpc_error(
            Value::Null,
            -32700,
            "Parse error: message is not valid UTF-8",
        ));
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(m) => m,
        Err(_) => return Some(rpc_error(Value::Null, -32700, "Parse error")),
    };
    let obj = match msg {
        Value::Object(obj) => obj,
        Value::Array(_) => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: batch requests are not supported",
            ))
        }
        _ => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: expected a JSON-RPC object",
            ))
        }
    };
    // Responses (a result or error without a method) are never answered.
    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) {
        return None;
    }
    let id = obj.get("id");
    let reply_id = id.filter(|v| valid_id(v)).cloned().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: jsonrpc must be \"2.0\"",
        ));
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(
            reply_id,
            -32600,
            "Invalid Request: method must be a string",
        ));
    };
    match id {
        None => {
            handle_notification(method);
            return None;
        }
        Some(v) if !valid_id(v) => {
            return Some(rpc_error(
                Value::Null,
                -32600,
                "Invalid Request: id must be a string or an integer",
            ))
        }
        Some(_) => {}
    }
    let id = reply_id;
    let empty = Value::Object(Map::new());
    let params = match obj.get("params") {
        None | Some(Value::Null) => &empty,
        Some(p @ Value::Object(_)) => p,
        Some(_) => {
            return Some(rpc_error(
                id,
                -32602,
                "Invalid params: params must be an object",
            ))
        }
    };

    let era = match request_era(&id, method, params) {
        Ok(era) => era,
        Err(response) => return Some(response),
    };

    // Protocol errors below never echo the agent's input (method names,
    // tool names, URIs): echoed text would pass the redaction boundary.
    let response = match method {
        "initialize" if era == Era::Handshake => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            let version = requested
                .and_then(|v| SUPPORTED_PROTOCOL_VERSIONS.iter().find(|s| **s == v))
                .copied()
                .unwrap_or(PROTOCOL_VERSION);
            rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false }, "resources": { "listChanged": false } },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION },
                    "instructions": INSTRUCTIONS,
                }),
            )
        }
        "ping" if era == Era::Handshake => rpc_result(id, json!({})),
        "server/discover" => rpc_result(
            id,
            complete(
                era,
                json!({
                    "supportedVersions": all_versions(),
                    "capabilities": { "tools": {}, "resources": {} },
                    "instructions": INSTRUCTIONS,
                    "_meta": {
                        "io.modelcontextprotocol/serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION }
                    },
                }),
                Some(LIST_TTL_MS),
            ),
        ),
        "tools/list" => rpc_result(id, complete(era, tool_list(session), Some(LIST_TTL_MS))),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(rpc_error(
                    id,
                    -32602,
                    "Invalid params: name must be a string",
                ));
            };
            let retired = RETIRED_TOOLS.iter().any(|(tool, _)| *tool == name);
            let tool = match known_tool(name).filter(|tool| session.offers(tool)) {
                Some(tool) => tool,
                None if retired => "retired",
                None if known_tool(name).is_some() => {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Unknown tool here: a broker does not offer it, because it would open files or run repository code as the user that owns the store, or lock the store for others. Ask the owner to do it.",
                    ))
                }
                None => {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Unknown tool. Use tools/list for the supported interface.",
                    ))
                }
            };
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(a @ Value::Object(_)) => a.clone(),
                Some(_) => {
                    return Some(rpc_error(
                        id,
                        -32602,
                        "Invalid params: arguments must be an object",
                    ))
                }
            };
            let echoes = request_echoes(params);
            let Session {
                ctx,
                redactor,
                repository,
            } = session;
            // Snapshot at call start (covers a TTL expiry mid-call), then
            // pick up values written by the call itself.
            redactor.refresh(engine);
            let mut result = call_tool(engine, ctx, name, &args, repository).await;
            if engine.is_unlocked() {
                redactor.refresh(engine);
            }
            finalize_tool_result(engine, redactor, ctx, tool, &mut result, &echoes);
            if !engine.is_unlocked() {
                redactor.wipe();
            }
            rpc_result(id, complete(era, result, None))
        }
        "resources/list" => rpc_result(
            id,
            complete(
                era,
                json!({ "resources": resource_list() }),
                Some(LIST_TTL_MS),
            ),
        ),
        "resources/templates/list" => rpc_result(
            id,
            complete(era, json!({ "resourceTemplates": [] }), Some(LIST_TTL_MS)),
        ),
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(rpc_error(
                    id,
                    -32602,
                    "Invalid params: uri must be a string",
                ));
            };
            let Session { ctx, redactor, .. } = session;
            redactor.refresh(engine);
            let response = match read_resource(engine, uri, ctx) {
                Ok(_) if redactor.unavailable().is_some() => rpc_error(
                    id,
                    -32603,
                    "Response withheld: Vaultly could not read every vault to check it for credentials",
                ),
                Ok(mut contents) => {
                    if redactor.has_snapshot() {
                        for item in &mut contents {
                            if let Some(text) = item.get_mut("text") {
                                redactor.redact_value(text, &[]);
                            }
                        }
                    }
                    rpc_result(id, complete(era, json!({ "contents": contents }), Some(0)))
                }
                Err(ResourceError::NotFound) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": if era == Era::Stateless { -32602 } else { -32002 },
                        "message": "Resource not found",
                        "data": { "uri": uri },
                    }
                }),
                Err(ResourceError::Engine(e)) => rpc_error(id, -32603, &format!("Resource unavailable ({})", e.code())),
            };
            if !engine.is_unlocked() {
                redactor.wipe();
            }
            response
        }
        _ => rpc_error(id, -32601, "Method not found"),
    };
    Some(response)
}

/// Non-secret resources exposed over MCP. Both are metadata only: agent
/// policy grants and store state. No resource ever resolves to a value.
fn resource_list() -> Value {
    json!([
        {
            "uri": "vaultly://policy",
            "name": "Agent policy",
            "description": "Your entry in the agent policy: operations, vaults and limits.",
            "mimeType": "application/json"
        },
        {
            "uri": "vaultly://status",
            "name": "Vaultly status",
            "description": "Lock state, killswitch state, vault names, platform and version.",
            "mimeType": "application/json"
        }
    ])
}

enum ResourceError {
    NotFound,
    Engine(VaultError),
}

fn read_resource(
    engine: &mut VaultEngine,
    uri: &str,
    ctx: &CallerContext,
) -> Result<Vec<Value>, ResourceError> {
    let payload = match uri {
        // The caller's own entry: other agents' entries name vaults this one
        // may not see.
        "vaultly://policy" => json!([engine.policy_entry(ctx)]),
        "vaultly://status" => {
            let vaults = engine.list_vaults(ctx).map_err(ResourceError::Engine)?;
            json!({
                "version": SERVER_VERSION,
                "platform": std::env::consts::OS,
                "unlocked": engine.is_unlocked(),
                "killswitch": engine.store().is_killed(),
                "vaults": vaults,
            })
        }
        _ => return Err(ResourceError::NotFound),
    };
    Ok(vec![json!({
        "uri": uri,
        "mimeType": "application/json",
        "text": serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
    })])
}

/// Read a password from /dev/tty with echo disabled (one line only).
fn read_tty_password() -> Option<String> {
    let password = rpassword::prompt_password("🔑 Master password: ").ok()?;
    if password.is_empty() {
        None
    } else {
        Some(password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_ctx() -> CallerContext {
        CallerContext::agent(vaultly_core::policy::MCP_AGENT)
    }

    const PASSWORD: &str = "unit-test-password";
    const MARKER: &str = "sk-unit-marker-Q7w2E9r4T6y8U1i3";

    #[test]
    fn export_path_rejects_escapes_and_odd_names() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        for bad in [
            "",
            " ",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "/etc/passwd",
            "C:x",
            "C:\\x",
            "file:stream",
            ".hidden",
            "trailing.",
            "trailing ",
            "nul",
            "CON.txt",
            "com1",
            "LPT9.vaultly",
            "with\nnewline",
            "q?.vaultly",
        ] {
            assert!(safe_export_path_in(base, bad).is_err(), "{bad:?} accepted");
        }
        let long = "a".repeat(256);
        assert!(safe_export_path_in(base, &long).is_err());
        let ok = safe_export_path_in(base, "blob.vaultly").unwrap();
        assert_eq!(ok, base.join("exports").join("blob.vaultly"));
        assert!(safe_export_path_in(base, "COM10").is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(base.join("exports"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn export_path_rejects_directories_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let exports = base.join("exports");
        std::fs::create_dir_all(exports.join("subdir")).unwrap();
        let err = safe_export_path_in(base, "subdir").unwrap_err();
        assert!(err.contains("not a directory"), "{err}");
        #[cfg(unix)]
        {
            let outside = base.join("outside.txt");
            std::fs::write(&outside, "keep").unwrap();
            std::os::unix::fs::symlink(&outside, exports.join("link.vaultly")).unwrap();
            let err = safe_export_path_in(base, "link.vaultly").unwrap_err();
            assert!(err.contains("symlink"), "{err}");
            // Even if a symlink is planted after validation, the writer
            // replaces the link instead of writing through it, and the
            // reader refuses to follow it.
            let path = exports.join("link.vaultly");
            assert!(read_export_file(&path, 1024).is_err());
            write_export_file(&path, "blob").unwrap();
            assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "blob");
            assert!(!std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink());
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // An exports "directory" that is a symlink is refused outright.
        #[cfg(unix)]
        {
            let other = tempfile::tempdir().unwrap();
            let base2 = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(other.path(), base2.path().join("exports")).unwrap();
            assert!(safe_export_path_in(base2.path(), "x.vaultly").is_err());
        }
    }

    #[test]
    fn export_reader_enforces_the_size_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        std::fs::write(&path, vec![b'x'; 2048]).unwrap();
        assert!(read_export_file(&path, 1024).unwrap_err().contains("limit"));
        assert_eq!(read_export_file(&path, 4096).unwrap().len(), 2048);
    }

    #[test]
    fn capped_reader_discards_oversized_lines_and_keeps_going() {
        let mut input = Vec::new();
        input.extend_from_slice(b"short\n");
        input.extend_from_slice(&[b'a'; 100]);
        input.extend_from_slice(b"\n\xff\xfe\nlast-no-newline");
        let mut reader = std::io::BufReader::with_capacity(7, &input[..]);
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Line(l) if l == b"short"));
        assert!(matches!(
            read_capped_line(&mut reader, 10),
            Inbound::TooLong
        ));
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Line(l) if l == b"\xff\xfe"));
        assert!(
            matches!(read_capped_line(&mut reader, 20), Inbound::Line(l) if l == b"last-no-newline")
        );
        assert!(matches!(read_capped_line(&mut reader, 10), Inbound::Eof));
    }

    #[test]
    fn expiry_arguments_are_validated() {
        let expiry_from_args = |args: &Value| tools::Args(args).expiry().map_err(|e| e.message);
        let ok_ttl = expiry_from_args(&json!({ "ttlSeconds": 3600.0 })).unwrap();
        assert!(ok_ttl.is_some());
        assert!(expiry_from_args(&json!({ "ttlSeconds": 0 }))
            .unwrap()
            .is_some());
        for bad in [
            json!({ "ttlSeconds": -5 }),
            json!({ "ttlSeconds": 1.5 }),
            json!({ "ttlSeconds": "3600" }),
            json!({ "ttlSeconds": u64::MAX }),
            json!({ "expiresAt": "never" }),
            json!({ "expiresAt": 5 }),
            json!({ "ttlSeconds": 5, "expiresAt": "2030-01-01T00:00:00Z" }),
        ] {
            assert!(expiry_from_args(&bad).is_err(), "{bad} accepted");
        }
        assert_eq!(
            expiry_from_args(&json!({ "expiresAt": "2030-01-01T02:00:00+02:00" })).unwrap(),
            Some("2030-01-01T00:00:00.000Z".to_string())
        );
        assert_eq!(expiry_from_args(&json!({})).unwrap(), None);
    }

    fn uninitialized_engine() -> (tempfile::TempDir, VaultEngine) {
        let dir = tempfile::tempdir().unwrap();
        let engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        (dir, engine)
    }

    fn session() -> Session {
        Session::new(vaultly_core::policy::MCP_AGENT).unwrap()
    }

    async fn send(engine: &mut VaultEngine, session: &mut Session, raw: &str) -> Option<Value> {
        session.answer(engine, raw.as_bytes()).await
    }

    #[tokio::test]
    async fn protocol_errors_use_the_right_codes_and_ids() {
        let (_dir, mut engine) = uninitialized_engine();
        let mut r = session();
        let e = &mut engine;

        let res = send(e, &mut r, "{nope").await.unwrap();
        assert_eq!(res["error"]["code"], -32700);
        assert!(res["id"].is_null());

        let res = r.answer(e, b"\xff\xfe").await.unwrap();
        assert_eq!(res["error"]["code"], -32700);

        let res = send(e, &mut r, r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert!(res["id"].is_null());
        let res = send(e, &mut r, "[]").await.unwrap();
        assert_eq!(res["error"]["code"], -32600);
        let res = send(e, &mut r, "42").await.unwrap();
        assert_eq!(res["error"]["code"], -32600);

        // A readable id is always echoed back, so the client's pending
        // request is never orphaned.
        let res = send(e, &mut r, r#"{"jsonrpc":"2.0","id":52}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600, "{res}");
        assert_eq!(res["id"], 52);
        let res = send(e, &mut r, r#"{"jsonrpc":"1.0","id":"a","method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        assert_eq!(res["id"], "a");
        let res = send(e, &mut r, r#"{"jsonrpc":"2.0","id":7,"method":5}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        assert_eq!(res["id"], 7);
        let res = send(e, &mut r, r#"{"id":8,"method":"ping"}"#)
            .await
            .unwrap();
        assert_eq!(res["error"]["code"], -32600);
        for bad_id in ["null", "1.5", "true", "{}", "[1]"] {
            let res = send(
                e,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":{bad_id},"method":"ping"}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["error"]["code"], -32600, "{bad_id}: {res}");
            assert!(res["id"].is_null());
        }
        let res = send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":9,"method":"ping","params":[1]}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602);

        // Responses and notifications are never answered.
        assert!(send(e, &mut r, r#"{"jsonrpc":"2.0","id":3,"result":{}}"#)
            .await
            .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"x"}}"#
        )
        .await
        .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .await
        .is_none());
        assert!(send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
        )
        .await
        .is_none());
        assert!(send(e, &mut r, "   ").await.is_none());

        // Unknown methods, tools and resources never echo the agent's text.
        let probe = "Z9q-PROBE-unique-echo-text-4471";
        let res = send(
            e,
            &mut r,
            &format!(r#"{{"jsonrpc":"2.0","id":10,"method":"{probe}"}}"#),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32601);
        assert!(!res.to_string().contains(probe), "{res}");
        let res = send(
            e,
            &mut r,
            &format!(
                r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"{probe}"}}}}"#
            ),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602, "{res}");
        assert!(!res.to_string().contains(probe), "{res}");
        let res = send(
            e,
            &mut r,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"vault_list","arguments":"x"}}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32602);
        let res = send(
            e,
            &mut r,
            &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"resources/read","params":{{"uri":"vaultly://{probe}"}}}}"#),
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32002, "{res}");
        assert_eq!(res["error"]["data"]["uri"], format!("vaultly://{probe}"));
        assert!(!res["error"]["message"].as_str().unwrap().contains(probe));
    }

    #[tokio::test]
    async fn initialize_negotiates_only_supported_versions() {
        let (_dir, mut engine) = uninitialized_engine();
        let mut r = session();
        for (asked, expected) in [
            ("2099-01-01", PROTOCOL_VERSION),
            ("2025-03-26", PROTOCOL_VERSION),
            ("2024-11-05", "2024-11-05"),
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            // The stateless revision has no handshake to agree on.
            (STATELESS_VERSION, PROTOCOL_VERSION),
        ] {
            let res = send(
                &mut engine,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{asked}"}}}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["result"]["protocolVersion"], expected, "{asked}");
        }
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["result"]["protocolVersion"], PROTOCOL_VERSION);
    }

    /// The 2026-07-28 form: no handshake, the version in every request, and
    /// the fields that revision requires in every result.
    #[tokio::test]
    async fn stateless_requests_work_without_a_handshake() {
        let (_dir, mut engine) = unlocked_engine();
        let mut r = session();
        let mut ask = async |method: &str, meta: Value, mut params: Value| {
            params["_meta"] = meta;
            let raw = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            r.answer(&mut engine, raw.to_string().as_bytes())
                .await
                .unwrap()
        };
        let meta = |version: &str| json!({META_VERSION: version, META_CAPABILITIES: {}});
        let modern = meta(STATELESS_VERSION);

        let res = ask("server/discover", modern.clone(), json!({})).await;
        assert_eq!(res["result"]["supportedVersions"][0], STATELESS_VERSION);
        for (method, params, cached) in [
            ("server/discover", json!({}), true),
            ("tools/list", json!({}), true),
            ("resources/list", json!({}), true),
            ("resources/templates/list", json!({}), true),
            ("resources/read", json!({"uri": "vaultly://status"}), true),
            ("tools/call", json!({"name": "vault_list"}), false),
        ] {
            let res = ask(method, modern.clone(), params).await;
            let result = &res["result"];
            assert_eq!(result["resultType"], "complete", "{method}: {res}");
            assert_eq!(result["ttlMs"].is_u64(), cached, "{method}: {res}");
            assert_eq!(result["cacheScope"] == "private", cached, "{method}");
        }

        // Methods this revision removed, and errors it defines.
        for method in ["initialize", "ping"] {
            let res = ask(method, modern.clone(), json!({})).await;
            assert_eq!(res["error"]["code"], -32601, "{method}: {res}");
        }
        let res = ask("tools/list", meta("1900-01-01"), json!({})).await;
        assert_eq!(res["error"]["code"], -32022, "{res}");
        assert_eq!(res["error"]["data"]["requested"], "1900-01-01");
        for bad in [json!({}), json!({META_VERSION: STATELESS_VERSION})] {
            let res = ask("server/discover", bad, json!({})).await;
            assert_eq!(res["error"]["code"], -32602, "{res}");
        }
        let res = ask("resources/read", modern, json!({"uri": "vaultly://x"})).await;
        assert_eq!(res["error"]["code"], -32602, "{res}");
        assert_eq!(res["error"]["data"]["uri"], "vaultly://x");

        // The handshake form is unchanged and has none of these fields.
        let res = ask("tools/list", json!({}), json!({})).await;
        assert!(res["result"].get("resultType").is_none(), "{res}");
    }

    fn unlocked_engine() -> (tempfile::TempDir, VaultEngine) {
        let dir = tempfile::tempdir().unwrap();
        vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
            .init_vault(PASSWORD)
            .unwrap();
        let mut engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        (dir, engine)
    }

    /// 7.12 regression: a stored value guessed correctly and a wrong guess
    /// of the same shape, echoed through every agent-input path (method,
    /// tool name, identifiers, URIs, malformed JSON, parse errors), produce
    /// byte-identical responses once the guess itself is masked.
    #[tokio::test]
    async fn correct_and_incorrect_guesses_produce_identical_responses() {
        let (_dir, mut engine) = unlocked_engine();
        // Enough budget that rate limiting never differs between the runs.
        engine.set_agent_policies([vaultly_core::AgentPolicy {
            name: vaultly_core::policy::MCP_AGENT.into(),
            max_ops_per_minute: 100_000,
            ..Default::default()
        }]);
        let ctx = agent_ctx();
        engine
            .add_secret("prod", "API_TOKEN", MARKER, &ctx)
            .unwrap();
        engine.add_secret("prod", "PIN", "4821", &ctx).unwrap();
        engine.add_secret("prod", "USER", "hunter22", &ctx).unwrap();
        let pairs = [
            (MARKER, "sk-unit-marker-Z9x8C7v6B5n4M3l2"),
            ("4821", "4822"),
            ("hunter22", "hunter23"),
            // A known prefix of the token, extended correctly and
            // incorrectly (the old oracle confirmed 16-character windows).
            (&MARKER[..20], "sk-unit-marker-Q7w2X"),
            (&MARKER[4..20], "nit-marker-Q7w2X"),
        ];
        let templates = [
            r#"{"jsonrpc":"2.0","id":1,"method":"GUESS"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"vaultly://GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy_target","arguments":{"targetId":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"deploy_target_preflight","arguments":{"targetId":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"vault_keys","arguments":{"vaultName":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"vault_meta","arguments":{"vaultName":"prod","key":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"cf_secrets","arguments":{"name":"GUESS","scriptName":"GUESS","action":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"vault_import","arguments":{"vaultName":"prod","entriesJson":"{"GUESS": "}}}"#,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vault_keys","arguments":"GUESS"}}"#,
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"vault_history","arguments":{"vaultName":"prod","key":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":12,"method":"GUESS""#,
            r#"{"jsonrpc":"2.0","id":"GUESS","method":"nope/GUESS"}"#,
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"GUESS","io.modelcontextprotocol/clientCapabilities":{}}}}"#,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"vault_list","arguments":{"GUESS":1}}}"#,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"policy_info","arguments":{"tool":"GUESS","vaultName":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"receipt_list","arguments":{"operationId":"GUESS","targetId":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"approval_cancel","arguments":{"id":"GUESS"}}}"#,
            r#"{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"approval_request","arguments":{"tool":"cf_secrets","arguments":{"vaultName":"prod","scriptName":"w","action":"GUESS","name":"N"}}}}"#,
            r#"{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"approval_request","arguments":{"tool":"GUESS","arguments":{}}}}"#,
        ];
        let mut r = session();
        for (right, wrong) in pairs {
            assert_eq!(right.len(), wrong.len());
            assert_ne!(right, wrong);
            for template in templates {
                let mut outputs = Vec::new();
                for guess in [right, wrong] {
                    let raw = template.replace("GUESS", guess);
                    let response = send(&mut engine, &mut r, &raw)
                        .await
                        .map(|v| v.to_string())
                        .unwrap_or_default();
                    assert!(!response.contains("[REDACTED]"), "{template}: {response}");
                    outputs.push(response.replace(guess, "<GUESS>"));
                }
                assert_eq!(
                    outputs[0], outputs[1],
                    "{template} differs for a correct guess"
                );
            }
        }
        // Protocol errors were audited (throttled) and charged.
        let audit = std::fs::read_to_string(engine.store().audit_log_path()).unwrap();
        assert!(audit.contains("MCP_PROTOCOL_ERROR"), "{audit}");
        assert!(audit.contains("kind=method_not_found"), "{audit}");
        assert!(audit.contains("kind=unknown_tool"), "{audit}");
        // Protocol-error entries carry fixed labels, never agent input.
        for line in audit.lines().filter(|l| l.contains("MCP_PROTOCOL_ERROR")) {
            assert!(
                !line.contains("sk-unit") && !line.contains("hunter"),
                "{line}"
            );
            assert!(!line.contains("REDACTED"), "{line}");
        }
    }

    #[tokio::test]
    async fn protocol_errors_are_rate_limited_per_process() {
        let (_dir, mut engine) = unlocked_engine();
        engine.set_agent_policies([vaultly_core::AgentPolicy {
            name: vaultly_core::policy::MCP_AGENT.into(),
            max_ops_per_minute: 5,
            ..Default::default()
        }]);
        let mut r = session();
        for i in 0..5 {
            let res = send(
                &mut engine,
                &mut r,
                &format!(r#"{{"jsonrpc":"2.0","id":{i},"method":"x/{i}"}}"#),
            )
            .await
            .unwrap();
            assert_eq!(res["error"]["code"], -32601, "{res}");
        }
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":9,"method":"x"}"#,
        )
        .await
        .unwrap();
        assert_eq!(res["error"]["code"], -32000, "{res}");
        assert_eq!(res["id"], 9);
        // The same budget covers tool calls.
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vault_list"}}"#,
        )
        .await
        .unwrap();
        assert!(res["result"]["isError"].as_bool().unwrap_or(false), "{res}");
        // Valid protocol traffic is not charged.
        let res = send(
            &mut engine,
            &mut r,
            r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#,
        )
        .await
        .unwrap();
        assert!(res.get("result").is_some(), "{res}");
        let audit = std::fs::read_to_string(engine.store().audit_log_path()).unwrap();
        // One entry for the kind; the rest were counted, not written.
        assert_eq!(audit.matches("kind=method_not_found").count(), 1, "{audit}");
    }

    /// Every tool, called directly (no final redaction), against a store that
    /// holds a marker: no raw result may contain it (audit 7.11).
    #[tokio::test]
    async fn call_tool_sweep_never_returns_a_stored_value() {
        let dir = tempfile::tempdir().unwrap();
        vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
            .init_vault(PASSWORD)
            .unwrap();
        let mut engine = VaultEngine::with_dir(Some(SESSION_TTL_MINUTES), dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        let ctx = agent_ctx();
        engine
            .add_secret("sweep", "MARKER_KEY", MARKER, &ctx)
            .unwrap();
        engine
            .add_secret("sweep", "MARKER_KEY", &format!("{MARKER}-v2"), &ctx)
            .unwrap();
        let args = json!({
            "vaultName": "sweep",
            "key": "MARKER_KEY",
            "sourceVault": "sweep",
            "sourceKey": "MARKER_KEY",
            "repo": "owner/repo",
            "secretName": "MARKER",
            "project": "p",
            "scriptName": "w",
            "action": "list",
            "zoneId": "z",
            "targetId": "t",
            "script": "watchdog",
            "configPath": "wrangler.jsonc",
            "version": 0,
            "lines": 100,
        });
        // Only the arguments each tool has; others are refused before it runs.
        let args_for = |tool: &str| {
            let schema = (vaultly_core::capability::find(tool).unwrap().input)();
            let mut args = args.clone();
            args.as_object_mut()
                .unwrap()
                .retain(|name, _| schema["properties"].get(name).is_some());
            args
        };
        for tool in CAPABILITIES {
            // Mutating tools that would replace or remove the marker run last.
            if matches!(
                tool.tool,
                "vault_lock"
                    | "vault_unlock"
                    | "vault_delete"
                    | "vault_rotate"
                    | "vault_rollback"
                    | "vault_import_encrypted"
                    | "vault_export_encrypted"
            ) {
                continue;
            }
            let result = call_tool(
                &mut engine,
                &agent_ctx(),
                tool.tool,
                &args_for(tool.tool),
                &Repository::Here,
            )
            .await
            .to_string();
            assert!(!result.contains(MARKER), "{} leaked: {result}", tool.tool);
        }
        for name in [
            "vault_rollback",
            "vault_rotate",
            "vault_delete",
            "vault_lock",
        ] {
            let result = call_tool(
                &mut engine,
                &agent_ctx(),
                name,
                &args_for(name),
                &Repository::Here,
            )
            .await
            .to_string();
            assert!(!result.contains(MARKER), "{name} leaked: {result}");
        }
        // Locked: audit details are withheld (no redaction set exists).
        let result = call_tool(
            &mut engine,
            &agent_ctx(),
            "vault_audit",
            &json!({ "lines": 50 }),
            &Repository::Here,
        )
        .await
        .to_string();
        assert!(result.contains("withheld while locked"), "{result}");
    }
}
