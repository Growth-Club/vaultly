//! Prompt-first terminal session and a full-screen vault browser.
mod input;
mod palette;

use super::{agent_mode, engine, fetch_platform_status, keychain, target_context};
use input::{read_key, Key};
use palette::Action;
use rustix::termios::{tcgetattr, tcgetwinsize, tcsetattr, OptionalActions, Termios};
use std::io::{self, IsTerminal, Write};
use unicode_width::UnicodeWidthChar;
use vaultly_core::VaultEngine;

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

enum View {
    Vaults,
    Keys(String),
    Platform,
}

struct Browser {
    view: View,
    rows: Vec<String>,
    selected: usize,
    notice: String,
    confirm_status: bool,
}

impl Browser {
    fn vaults(&mut self, engine: &mut VaultEngine) {
        self.view = View::Vaults;
        self.confirm_status = false;
        self.load(
            engine.list_vaults(&target_context()),
            "No local vaults yet.",
        );
    }

    fn keys(&mut self, engine: &mut VaultEngine, name: String) {
        self.view = View::Keys(name.clone());
        self.rows.clear();
        self.selected = 0;
        if !engine.is_unlocked() {
            let unlocked = std::env::var("VAULTLY_MASTER_PASSWORD")
                .ok()
                .is_some_and(|password| engine.unlock(&password).is_ok())
                || keychain::get_from_keychain()
                    .is_some_and(|password| engine.unlock(&password).is_ok());
            if !unlocked {
                self.notice =
                    "Vault locked. Configure automatic unlock with vaultly keychain store.".into();
                return;
            }
        }
        self.load(
            engine.list_keys(&name, &target_context()),
            "This vault has no keys.",
        );
    }

    fn load(&mut self, rows: Result<Vec<String>, vaultly_core::VaultError>, empty: &str) {
        self.selected = 0;
        self.notice.clear();
        self.rows = match rows {
            Ok(rows) => rows,
            Err(error) => {
                self.notice = error.to_string();
                Vec::new()
            }
        };
        if self.rows.is_empty() && self.notice.is_empty() {
            self.notice = empty.into();
        }
    }

    fn platform(&mut self) {
        self.view = View::Platform;
        self.rows.clear();
        self.selected = 0;
        self.confirm_status = false;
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
                self.rows = vec![
                    format!("Service   {url}"),
                    format!(
                        "Status    {}",
                        status["status"].as_str().unwrap_or("unknown")
                    ),
                    format!(
                        "Version   {}",
                        status["version"].as_str().unwrap_or("unknown")
                    ),
                    format!(
                        "Audit log has events    {}",
                        status["persistence"]
                            .as_bool()
                            .map(|v| if v { "yes" } else { "no" })
                            .unwrap_or("unknown")
                    ),
                ];
                self.notice.clear();
            }
            Err(error) => self.notice = error,
        }
    }

    fn draw(&self) -> io::Result<()> {
        let (width, height) = terminal_size()?;
        let title = match &self.view {
            View::Vaults => "Local vaults".to_owned(),
            View::Keys(name) => format!("Key names / {name}"),
            View::Platform => "Connected Platform".to_owned(),
        };
        let mut lines = vec![format!("VAULTLY   /   {title}"), String::new()];
        let visible = height.saturating_sub(6).max(1);
        let start = self.selected.saturating_sub(visible - 1);
        for (index, row) in self.rows.iter().enumerate().skip(start).take(visible) {
            lines.push(format!(
                "{} {}",
                if index == self.selected { ">" } else { " " },
                row
            ));
        }
        if !self.notice.is_empty() {
            lines.extend(wrap_width(&self.notice, width));
        }
        let body_len = lines.len();
        lines.resize(body_len.max(height.saturating_sub(3)), String::new());
        lines.push(String::new());
        lines.push("/ commands   v vaults   p platform   r refresh   Esc back".into());
        if !self.rows.is_empty() {
            lines.push(
                if matches!(self.view, View::Vaults) {
                    "j/k or arrows to move   Enter opens a vault"
                } else {
                    "j/k or arrows to move"
                }
                .into(),
            );
        }
        let mut out = io::stdout().lock();
        // Autowrap off: a row that is still too wide (an ambiguous-width
        // glyph) is clipped instead of wrapping and scrolling the title away.
        write!(out, "\x1b[?7l\x1b[H\x1b[2J")?;
        for (i, line) in lines.into_iter().take(height).enumerate() {
            let safe = fit_width(&line, width);
            if i > 0 {
                write!(out, "\r\n")?;
            }
            if colored::control::SHOULD_COLORIZE.should_colorize()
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

async fn browse() -> io::Result<bool> {
    let mut engine = engine();
    let mut browser = Browser {
        view: View::Vaults,
        rows: Vec::new(),
        selected: 0,
        notice: String::new(),
        confirm_status: false,
    };
    browser.vaults(&mut engine);
    let _terminal = Terminal::enter(true)?;
    loop {
        browser.draw()?;
        match read_key()? {
            Key::Char('q') | Key::Cancel | Key::Interrupt | Key::End => return Ok(false),
            Key::Char('/') => return Ok(true),
            Key::Char('v') | Key::Backspace => browser.vaults(&mut engine),
            Key::Char('p') => browser.platform(),
            Key::Char('y') if browser.confirm_status => browser.check_platform(&mut engine).await,
            Key::Char('n') if browser.confirm_status => {
                browser.confirm_status = false;
                browser.notice = "Status check cancelled.".into();
            }
            Key::Char('j') | Key::Down => {
                browser.selected = (browser.selected + 1).min(browser.rows.len().saturating_sub(1))
            }
            Key::Char('k') | Key::Up => browser.selected = browser.selected.saturating_sub(1),
            Key::Enter if matches!(browser.view, View::Vaults) => {
                if let Some(name) = browser.rows.get(browser.selected).cloned() {
                    browser.keys(&mut engine, name);
                }
            }
            Key::Char('r') => match &browser.view {
                View::Vaults => browser.vaults(&mut engine),
                View::Keys(name) => browser.keys(&mut engine, name.clone()),
                View::Platform => browser.platform(),
            },
            _ => {}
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
            Action::Browse => open_menu = browse().await?,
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
