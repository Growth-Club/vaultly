//! Prompt-first terminal session and a full-screen vault browser.
mod input;
mod palette;

use super::{
    agent_mode, engine, fetch_platform_status, reader, target_context, unlock_without_asking,
    zeroize_string,
};
use crate::access::request_text;
use crate::reports::expiry_text;
use input::{input_ready, read_key, Key};
use palette::Action;
use rustix::termios::{tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, Termios};
use std::io::{self, IsTerminal, Write};
use unicode_width::UnicodeWidthChar;
use vaultly_core::approval::ApprovalStatus;
use vaultly_core::receipt::ReceiptFilter;
use vaultly_core::{VaultEngine, VaultError};

/// The text an empty list shows, or why the list could not be read.
type Loaded = Result<&'static str, VaultError>;

/// Terminal columns one character occupies (control characters count 0).
fn char_columns(c: char) -> usize {
    c.width().unwrap_or(0)
}

/// Drop control characters and cut `text` to at most `width` terminal
/// columns, so wide (CJK, emoji) text is clipped by display width.
fn fit_width(text: &str, width: usize) -> String {
    let mut used = 0;
    let mut out = String::new();
    for c in text.chars().filter(|c| !c.is_control()) {
        let w = char_columns(c);
        if used + w > width {
            break;
        }
        used += w;
        out.push(c);
    }
    out
}

/// Drop control characters and split `text` into rows of at most `width`
/// terminal columns.
fn wrap_width(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut used = 0;
    for c in text.chars().filter(|c| !c.is_control()) {
        let w = char_columns(c);
        if used + w > width && !row.is_empty() {
            rows.push(std::mem::take(&mut row));
            used = 0;
        }
        used += w;
        row.push(c);
    }
    if !row.is_empty() {
        rows.push(row);
    }
    rows
}

struct Terminal {
    saved: Termios,
    fullscreen: bool,
}

impl Terminal {
    fn enter(fullscreen: bool) -> io::Result<Self> {
        let saved = tcgetattr(io::stdin())?;
        let mut raw = saved.clone();
        raw.make_raw();
        tcsetattr(io::stdin(), OptionalActions::Now, &raw)?;
        let term = Self { saved, fullscreen };
        let mut out = io::stdout().lock();
        if fullscreen {
            write!(out, "\x1b[?1049h")?;
        }
        write!(out, "\x1b[?2004h\x1b[?25l")?;
        out.flush()?;
        Ok(term)
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = tcsetattr(io::stdin(), OptionalActions::Now, &self.saved);
        let mut out = io::stdout().lock();
        let _ = write!(out, "\x1b[?2004l\x1b[?25h");
        if self.fullscreen {
            let _ = write!(out, "\x1b[?1049l");
        }
        let _ = out.flush();
    }
}

fn terminal_size() -> io::Result<(usize, usize)> {
    let size = tcgetwinsize(io::stdout())?;
    let width = if size.ws_col == 0 {
        80
    } else {
        usize::from(size.ws_col)
    };
    let height = if size.ws_row == 0 {
        24
    } else {
        usize::from(size.ws_row)
    };
    Ok((width, height))
}

/// Milliseconds between looks at the window size and the approvals file.
const TICK: u32 = 500;
/// Newest operations listed under "Activity".
const ACTIVITY_ROWS: usize = 200;

#[derive(Clone, PartialEq)]
enum View {
    Vaults,
    Keys(String),
    Requests,
    Activity,
    Health,
    Targets,
    Platform,
}

struct Row {
    text: String,
    /// What Enter opens: a vault, request, operation or target.
    id: String,
}

/// How the browser ends, or what it hands over to the normal terminal.
enum Next {
    Leave,
    Palette,
    Run(Vec<String>),
    Unlock,
}

struct Browser {
    view: View,
    rows: Vec<Row>,
    /// Index into the rows that match the filter.
    selected: usize,
    filter: String,
    typing_filter: bool,
    notice: String,
    confirm_status: bool,
    /// Requests that wait for the owner. Counted for the owner only.
    waiting: usize,
    /// Agents that are paused after repeated refusals.
    paused: usize,
    approvals_changed: Option<std::time::SystemTime>,
    /// The newest use of a trap, for the owner. Read while unlocked.
    alarm: Option<String>,
    trap_uses: usize,
    log_changed: Option<std::time::SystemTime>,
}

impl Browser {
    fn new() -> Self {
        Browser {
            view: View::Vaults,
            rows: Vec::new(),
            selected: 0,
            filter: String::new(),
            typing_filter: false,
            notice: String::new(),
            confirm_status: false,
            waiting: 0,
            paused: 0,
            approvals_changed: None,
            alarm: None,
            trap_uses: 0,
            log_changed: None,
        }
    }

    fn open(&mut self, engine: &mut VaultEngine, view: View) {
        self.filter.clear();
        self.typing_filter = false;
        self.selected = 0;
        self.view = view;
        self.reload(engine);
    }

    /// Read the current view again. The selection stays where it is.
    fn reload(&mut self, engine: &mut VaultEngine) {
        self.rows.clear();
        self.notice.clear();
        self.confirm_status = false;
        self.count_requests(engine);
        let loaded = match self.view.clone() {
            View::Vaults => self.vaults(engine),
            View::Keys(vault) => self.keys(engine, &vault),
            View::Requests => self.requests(engine),
            View::Activity => self.activity(engine),
            View::Health => self.health(engine),
            View::Targets => self.targets(engine),
            View::Platform => {
                self.platform();
                Ok("")
            }
        };
        match loaded {
            Ok(empty) if self.rows.is_empty() && self.notice.is_empty() => {
                self.notice = empty.into()
            }
            Ok(_) => {}
            Err(error) => self.notice = error.to_string(),
        }
        self.selected = self.selected.min(self.matching().count().saturating_sub(1));
        // Last, because reading a view can unlock the store.
        self.check_traps(engine);
    }

    fn check_traps(&mut self, engine: &mut VaultEngine) {
        self.log_changed = modified(&engine.store().audit_log_path());
        if !engine.is_unlocked() {
            // An alarm stays on the screen when the session ends.
            return;
        }
        let used = match crate::traps::used(engine, &reader()) {
            Ok(used) => used,
            Err(e) => {
                self.alarm = Some(format!("The traps could not be checked: {e}"));
                return;
            }
        };
        self.trap_uses = used.iter().map(|trap| trap.uses.len()).sum();
        self.alarm = used
            .iter()
            .max_by_key(|trap| trap.uses.last().map(|last| last.at.clone()))
            .map(|trap| format!("{}: /trap list", crate::traps::alarm(trap)));
    }

    fn count_requests(&mut self, engine: &mut VaultEngine) {
        self.approvals_changed = approvals_changed(engine);
        let reader = reader();
        self.paused = engine
            .pauses(&reader)
            .map_or(0, |all| all.iter().filter(|p| p.active).count());
        self.waiting = if reader.is_agent() {
            0
        } else {
            let now = engine.now();
            engine.list_approvals(&reader).map_or(0, |all| {
                all.iter()
                    .filter(|r| r.status_at(now) == ApprovalStatus::Pending)
                    .count()
            })
        };
    }

    // Each loader fills the rows and returns the text for an empty list.

    fn vaults(&mut self, engine: &mut VaultEngine) -> Loaded {
        for name in engine.list_vaults(&target_context())? {
            self.rows.push(Row {
                text: name.clone(),
                id: name,
            });
        }
        Ok("No local vaults yet. Create one: VAULTLY_HUMAN_MODE=1 vaultly add <VAULT> <KEY>")
    }

    fn keys(&mut self, engine: &mut VaultEngine, vault: &str) -> Loaded {
        if self.unlocked(engine) {
            let mut keys = engine.credential_health(&target_context(), Some(vault))?;
            keys.sort_by(|a, b| a.key.cmp(&b.key));
            for key in keys {
                self.rows.push(Row {
                    text: format!("{:<36} {}", key.key, expiry_text(&key)),
                    id: key.key,
                });
            }
        }
        Ok("This vault has no keys.")
    }

    fn requests(&mut self, engine: &mut VaultEngine) -> Loaded {
        let now = engine.now();
        let mut records = engine.list_approvals(&reader())?;
        // Waiting first, then what is in force, then the history.
        records.sort_by_key(|r| match r.status_at(now) {
            ApprovalStatus::Pending => 0,
            ApprovalStatus::Approved => 1,
            _ => 2,
        });
        for record in records {
            self.rows.push(Row {
                text: format!(
                    "{:<9}  {}",
                    record.status_at(now).as_str(),
                    request_text(&record)
                ),
                id: record.id,
            });
        }
        Ok("No approval requests. An agent files one when it needs a permission it does not have.")
    }

    fn activity(&mut self, engine: &mut VaultEngine) -> Loaded {
        let log = engine.receipts(&reader(), &ReceiptFilter::default(), ACTIVITY_ROWS)?;
        if !log.chain_intact {
            self.notice =
                "The audit log does not verify, so this list may be incomplete or altered. Run: /audit --verify"
                    .into();
        }
        for entry in log.entries {
            self.rows.push(Row {
                text: format!(
                    "{}  {:<11}  {}  by {}",
                    entry.at[..entry.at.len().min(16)].replace('T', " "),
                    entry.state.as_str(),
                    entry.summary,
                    entry.caller
                ),
                id: entry.operation_id.unwrap_or_default(),
            });
        }
        Ok("No operations yet.")
    }

    fn health(&mut self, engine: &mut VaultEngine) -> Loaded {
        if self.unlocked(engine) {
            for key in engine.credential_health(&target_context(), None)? {
                self.rows.push(Row {
                    text: format!(
                        "{:<44} {}",
                        format!("{}/{}", key.vault, key.key),
                        expiry_text(&key)
                    ),
                    id: String::new(),
                });
            }
        }
        Ok("No credentials yet.")
    }

    fn targets(&mut self, engine: &mut VaultEngine) -> Loaded {
        for target in engine.visible_targets(&reader())? {
            self.rows.push(Row {
                text: format!(
                    "{:<32} {} {}, vault {}",
                    target.id,
                    target.provider.as_str(),
                    target.project,
                    target.vault
                ),
                id: target.id,
            });
        }
        Ok("No deployment targets yet. Register one: /target adopt --vault <VAULT> --config <WRANGLER_CONFIG>")
    }

    /// Whether credential names can be read now. Never asks for a password.
    fn unlocked(&mut self, engine: &mut VaultEngine) -> bool {
        let unlocked = unlock_without_asking(engine);
        if !unlocked {
            self.notice = "Vault locked. Press u to type the master password. To unlock automatically, configure vaultly keychain store.".into();
        }
        unlocked
    }

    fn platform(&mut self) {
        self.notice = if !super::platform_config_path().exists() {
            "Connect with VAULTLY_HUMAN_MODE=1 vaultly platform login --url <HTTPS_URL>.".into()
        } else if agent_mode() {
            "For authenticated status, approve owner access and open VAULTLY_HUMAN_MODE=1 vaultly."
                .into()
        } else {
            self.confirm_status = true;
            "Check authenticated Platform status? Press y to confirm.".into()
        };
    }

    async fn check_platform(&mut self, engine: &mut VaultEngine) {
        self.confirm_status = false;
        if agent_mode() {
            self.notice = "Owner approval is required for Platform status.".into();
            return;
        }
        match fetch_platform_status().await {
            Ok((url, status, http_status)) => {
                engine.audit(
                    "PLATFORM_STATUS",
                    &format!("url={url} httpStatus={}", http_status.as_u16()),
                    &target_context(),
                );
                let events = match status["persistence"].as_bool() {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                };
                let field = |name: &str| status[name].as_str().unwrap_or("unknown").to_string();
                self.rows = [
                    format!("Service   {url}"),
                    format!("Status    {}", field("status")),
                    format!("Version   {}", field("version")),
                    format!("Audit log has events    {events}"),
                ]
                .into_iter()
                .map(|text| Row {
                    text,
                    id: String::new(),
                })
                .collect();
                self.notice.clear();
            }
            Err(error) => self.notice = error,
        }
    }

    /// The rows that contain the filter text.
    fn matching(&self) -> impl Iterator<Item = &Row> {
        let wanted = self.filter.to_lowercase();
        self.rows
            .iter()
            .filter(move |row| row.text.to_lowercase().contains(&wanted))
    }

    fn selected_id(&self) -> Option<String> {
        self.matching()
            .nth(self.selected)
            .map(|row| row.id.clone())
            .filter(|id| !id.is_empty())
    }

    /// Command that a key runs for the selected row, in the normal terminal:
    /// the password prompt and the text to decide on are the CLI's own.
    fn command(&self, key: &Key) -> Option<Vec<String>> {
        let owner = !reader().is_agent();
        let words: &[&str] = match (&self.view, key) {
            (View::Requests, Key::Enter) => &["approvals", "show"],
            (View::Requests, Key::Char('y')) if owner => &["approvals", "approve"],
            (View::Requests, Key::Char('n')) if owner => &["approvals", "deny"],
            (View::Requests, Key::Char('x')) if owner => &["approvals", "revoke"],
            (View::Requests, Key::Char('x')) => &["approvals", "cancel"],
            (View::Activity, Key::Enter) => &["receipts", "show"],
            (View::Targets, Key::Enter) => &["preflight"],
            _ => return None,
        };
        let id = self.selected_id()?;
        Some(words.iter().map(|w| w.to_string()).chain([id]).collect())
    }

    fn row_keys(&self) -> &'static str {
        match self.view {
            View::Vaults => "Enter opens a vault",
            View::Requests if reader().is_agent() => "Enter reads a request   x cancels it",
            View::Requests => "Enter reads a request   y approve   n deny   x take back",
            View::Activity => "Enter shows the receipt",
            View::Targets => "Enter runs the read-only preflight",
            View::Keys(_) | View::Health | View::Platform => "",
        }
    }

    fn draw(&self) -> io::Result<()> {
        let (width, height) = terminal_size()?;
        let title = match &self.view {
            View::Vaults => "Local vaults".to_owned(),
            View::Keys(name) => format!("Key names / {name}"),
            View::Requests => "Approval requests".to_owned(),
            View::Activity => "Activity".to_owned(),
            View::Health => "Credential health".to_owned(),
            View::Targets => "Deployment targets".to_owned(),
            View::Platform => "Connected Platform".to_owned(),
        };
        let mut heading = format!("VAULTLY   /   {title}");
        if self.waiting > 0 && self.view != View::Requests {
            heading += &format!("   ·   {} waiting for you: press a", self.waiting);
        }
        if self.paused > 0 {
            heading += &format!("   ·   {} agent(s) paused: vaultly agent list", self.paused);
        }
        let mut lines = vec![heading];
        lines.extend(self.alarm.clone());
        lines.push(if self.typing_filter || !self.filter.is_empty() {
            let cursor = if self.typing_filter { "▏" } else { "" };
            format!("filter: {}{cursor}", self.filter)
        } else {
            String::new()
        });
        let visible = height.saturating_sub(6 + lines.len() - 1).max(1);
        let start = self.selected.saturating_sub(visible - 1);
        for (index, row) in self.matching().enumerate().skip(start).take(visible) {
            lines.push(format!(
                "{} {}",
                if index == self.selected { ">" } else { " " },
                row.text
            ));
        }
        if !self.notice.is_empty() {
            lines.extend(wrap_width(&self.notice, width));
        } else if !self.rows.is_empty() && self.matching().next().is_none() {
            lines.push("Nothing matches the filter.".into());
        }
        let body_len = lines.len();
        lines.resize(body_len.max(height.saturating_sub(4)), String::new());
        lines.push(String::new());
        lines.push(if self.rows.is_empty() {
            String::new()
        } else {
            self.row_keys().into()
        });
        lines.push("v vaults  a requests  l activity  h health  t targets  p platform".into());
        lines.push("j/k move   f filter   r refresh   / commands   Esc back".into());
        let mut out = io::stdout().lock();
        // Autowrap off: a row that is still too wide (an ambiguous-width
        // glyph) is clipped instead of wrapping and scrolling the title away.
        write!(out, "\x1b[?7l\x1b[H\x1b[2J")?;
        for (i, line) in lines.into_iter().take(height).enumerate() {
            let safe = fit_width(&line, width);
            if i > 0 {
                write!(out, "\r\n")?;
            }
            if colored::control::SHOULD_COLORIZE.should_colorize() && i == 1 && self.alarm.is_some()
            {
                write!(out, "\x1b[1;31m{safe}\x1b[0m")?;
            } else if colored::control::SHOULD_COLORIZE.should_colorize()
                && (i == 0 || safe.starts_with("> "))
            {
                write!(out, "\x1b[1;36m{safe}\x1b[0m")?;
            } else {
                write!(out, "{safe}")?;
            }
        }
        write!(out, "\x1b[?7h")?;
        out.flush()
    }

    /// Wait for a key. A new size is drawn, and a new request for the owner
    /// shows up (with the terminal's bell) without a key press.
    fn wait_for_key(&mut self, engine: &mut VaultEngine) -> io::Result<Key> {
        self.draw()?;
        let mut size = terminal_size()?;
        while !input_ready(TICK)? {
            let mut changed = false;
            if approvals_changed(engine) != self.approvals_changed {
                let before = self.waiting;
                if self.view == View::Requests {
                    self.reload(engine);
                } else {
                    self.count_requests(engine);
                }
                if self.waiting > before {
                    print!("\x07");
                }
                changed = true;
            }
            if modified(&engine.store().audit_log_path()) != self.log_changed {
                let before = self.trap_uses;
                self.check_traps(engine);
                if self.trap_uses > before {
                    print!("\x07");
                    changed = true;
                }
            }
            let now = terminal_size()?;
            if now != size || changed {
                size = now;
                self.draw()?;
            }
        }
        read_key()
    }

    async fn interact(&mut self, engine: &mut VaultEngine) -> io::Result<Next> {
        loop {
            let key = self.wait_for_key(engine)?;
            if self.typing_filter {
                match key {
                    Key::Enter | Key::Down | Key::Up => self.typing_filter = false,
                    Key::Cancel => {
                        self.typing_filter = false;
                        self.filter.clear();
                    }
                    Key::Backspace => {
                        self.filter.pop();
                    }
                    Key::Char(c) => self.filter.push(c),
                    Key::Paste(text) => self.filter.push_str(&text),
                    Key::Interrupt | Key::End => return Ok(Next::Leave),
                    _ => {}
                }
                self.selected = 0;
                continue;
            }
            if self.confirm_status {
                match key {
                    Key::Char('y') => {
                        self.check_platform(engine).await;
                        continue;
                    }
                    Key::Char('n') => {
                        self.confirm_status = false;
                        self.notice = "Status check cancelled.".into();
                        continue;
                    }
                    _ => {}
                }
            }
            if let Some(args) = self.command(&key) {
                return Ok(Next::Run(args));
            }
            let last = self.matching().count().saturating_sub(1);
            match key {
                Key::Interrupt | Key::End | Key::Char('q') => return Ok(Next::Leave),
                Key::Cancel | Key::Backspace if !self.filter.is_empty() => {
                    self.filter.clear();
                    self.selected = 0;
                }
                Key::Cancel | Key::Backspace if matches!(self.view, View::Keys(_)) => {
                    self.open(engine, View::Vaults)
                }
                Key::Cancel => return Ok(Next::Leave),
                Key::Char('/') => return Ok(Next::Palette),
                Key::Char('v') | Key::Backspace => self.open(engine, View::Vaults),
                Key::Char('a') => self.open(engine, View::Requests),
                Key::Char('l') => self.open(engine, View::Activity),
                Key::Char('h') => self.open(engine, View::Health),
                Key::Char('t') => self.open(engine, View::Targets),
                Key::Char('p') => self.open(engine, View::Platform),
                Key::Char('f') if !self.rows.is_empty() => self.typing_filter = true,
                Key::Char('r') => self.reload(engine),
                Key::Char('u') if !engine.is_unlocked() => return Ok(Next::Unlock),
                Key::Char('j') | Key::Down => self.selected = (self.selected + 1).min(last),
                Key::Char('k') | Key::Up => self.selected = self.selected.saturating_sub(1),
                Key::Home | Key::Char('g') => self.selected = 0,
                Key::Last | Key::Char('G') => self.selected = last,
                Key::Enter if self.view == View::Vaults => {
                    if let Some(vault) = self.selected_id() {
                        self.open(engine, View::Keys(vault));
                    }
                }
                _ => {}
            }
        }
    }
}

/// When the approvals file last changed.
fn approvals_changed(engine: &VaultEngine) -> Option<std::time::SystemTime> {
    modified(
        &engine
            .store()
            .dir()
            .join(vaultly_core::approval::APPROVALS_FILE),
    )
}

fn modified(file: &std::path::Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(file)
        .and_then(|info| info.modified())
        .ok()
}

fn command_session(args: &[String], no_color: bool) -> io::Result<()> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    if no_color {
        command.arg("--no-color");
    }
    if args.first().is_some_and(|s| s == "mcp")
        && args[1..]
            .iter()
            .all(|s| matches!(s.as_str(), "-q" | "--quiet"))
    {
        println!("MCP stdio session · Press Ctrl-D on an empty line to return.");
    }
    // Use the original terminal for streaming output and private owner prompts.
    match command.args(args).status() {
        Ok(status) if !status.success() => eprintln!("Vaultly command finished with {status}."),
        Err(error) => eprintln!("Could not start Vaultly: {error}"),
        _ => {}
    }
    println!();
    Ok(())
}

/// The full-screen browser. Returns whether to open the command palette.
async fn browse(no_color: bool) -> io::Result<bool> {
    let mut engine = engine();
    let mut browser = Browser::new();
    browser.reload(&mut engine);
    loop {
        let next = {
            let _terminal = Terminal::enter(true)?;
            browser.interact(&mut engine).await?
        };
        match next {
            Next::Leave => return Ok(false),
            Next::Palette => return Ok(true),
            Next::Run(args) => {
                println!("❯ /{}", args.join(" "));
                command_session(&args, no_color)?;
                super::prompt::prompt_line("Press Enter to go back. ");
                browser.reload(&mut engine);
            }
            Next::Unlock => {
                let typed =
                    super::prompt::prompt_tty_password("🔑 Master password: ").map(zeroize_string);
                let unlocked = typed.map(|password| engine.unlock(&password));
                browser.reload(&mut engine);
                if let Some(Err(error)) = unlocked {
                    browser.notice = error.to_string();
                }
            }
        }
    }
}

fn banner(no_color: bool) -> io::Result<()> {
    let dir = std::env::current_dir()?;
    let workspace: String = dir
        .file_name()
        .unwrap_or(dir.as_os_str())
        .to_string_lossy()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let (accent, reset) = if no_color {
        ("", "")
    } else {
        ("\x1b[1;36m", "\x1b[0m")
    };
    let version = env!("CARGO_PKG_VERSION");
    let mode = if agent_mode() { "agent" } else { "owner" };
    println!("\n  {accent}▜▙   ▟▛{reset}   Vaultly  {version}");
    println!("  {accent} ▜▙ ▟▛ {reset}   {workspace} · {mode} mode");
    println!("  {accent}  ▜█▛  {reset}\n");
    Ok(())
}

pub async fn run(no_color: bool) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other("an interactive terminal is required"));
    }
    let _interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let plain = no_color || !colored::control::SHOULD_COLORIZE.should_colorize();
    banner(plain)?;
    if !reader().is_agent() {
        let mut engine = engine();
        if engine.is_initialized() && unlock_without_asking(&mut engine) {
            crate::traps::warn(&crate::traps::used(&mut engine, &reader()));
        }
    }
    let mut composer = palette::Composer::new();
    let mut open_menu = false;
    loop {
        let action = {
            let _terminal = Terminal::enter(false)?;
            composer.prompt(open_menu, plain)?
        };
        open_menu = false;
        match action {
            Action::Quit => break,
            Action::Browse => open_menu = browse(no_color).await?,
            Action::Clear => {
                print!("\x1b[2J\x1b[H");
                banner(plain)?;
            }
            Action::Run { args, path } => {
                println!("❯ /{path}");
                command_session(&args, no_color)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{fit_width, wrap_width};

    #[test]
    fn truncation_counts_terminal_columns_not_chars() {
        // Each CJK character is two columns wide.
        assert_eq!(fit_width("終わり終わり", 5), "終わ");
        assert_eq!(fit_width("abc\u{7}def", 4), "abcd");
        assert_eq!(fit_width("vault", 0), "");
        assert_eq!(wrap_width("終わり終", 4), vec!["終わ", "り終"]);
        assert_eq!(wrap_width("abcdef", 4), vec!["abcd", "ef"]);
    }
}
