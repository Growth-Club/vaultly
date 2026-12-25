//! Interactive prompts — mirrors src/prompt.ts behaviors for the CLI.
//!
//! Prompts are written to stderr (password prompts go through the
//! controlling terminal), so stdout carries only command data. A prompt is
//! never mixed into captured output such as `X=$(vaultly get v K)`.

use std::io::{self, Write};
use std::process::exit;

use vaultly_core::platform;

/// Read one answer line. When stdin is not a terminal (piped data, or a
/// credential passed with `--value-stdin`), the answer comes from the
/// controlling terminal, so piped input can never answer a confirmation.
pub fn prompt_line(prompt: &str) -> String {
    let mut err = io::stderr();
    let _ = write!(err, "{}", prompt);
    let _ = err.flush();
    if !platform::stdin_is_terminal() {
        if let Some(line) = platform::read_terminal_line() {
            return line.trim().to_string();
        }
    }
    let mut line = String::new();
    if io::stdin().read_line(&mut line).is_err() {
        return String::new();
    }
    line.trim().to_string()
}

/// Read a hidden value from the controlling terminal. A read failure (for
/// example, no terminal) exits instead of being treated as an empty answer.
pub fn prompt_password(prompt: &str) -> String {
    match rpassword::prompt_password(prompt) {
        Ok(value) => value,
        Err(e) => {
            eprintln!("✗ Could not read a hidden value from the terminal: {e}");
            exit(1);
        }
    }
}

/// Like [`prompt_password`], for a credential value: an empty answer is
/// refused, so pressing Enter never stores or sends an empty credential.
pub fn prompt_secret(prompt: &str) -> String {
    let value = prompt_password(prompt);
    if value.is_empty() {
        eprintln!("✗ No value entered; nothing was changed.");
        exit(1);
    }
    value
}

/// Read a password typed at the controlling terminal (`/dev/tty`), never
/// from piped stdin. `None` when there is no terminal.
pub fn prompt_tty_password(prompt: &str) -> Option<String> {
    rpassword::prompt_password(prompt).ok()
}

pub fn prompt_confirm(prompt: &str) -> bool {
    let answer = prompt_line(&format!("{} [y/N] ", prompt));
    matches!(answer.as_str(), "y" | "Y" | "yes" | "Yes" | "YES")
}
