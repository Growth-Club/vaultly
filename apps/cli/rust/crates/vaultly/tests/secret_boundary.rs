//! Secret-boundary regressions for the CLI binary: the agent-mode final
//! output scrubber (3.12), `VAULTLY_MASTER_PASSWORD` handling (2.12) and
//! unsafe environment names in `run`/`env` (3.13/3.14).
//!
//! Every test uses its own temporary `VAULTLY_DIR`, set per child process;
//! the OS credential store is never touched (`VAULTLY_ALLOW_KEYCHAIN` is
//! removed, so a custom store is inert).

use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;
use vaultly_core::VaultEngine;

const PASSWORD: &str = "secret-boundary-master-password";

const MODE_VARS: &[&str] = &[
    "VAULTLY_HUMAN_MODE",
    "VAULTLY_AGENT_MODE",
    "VAULTLY_ALLOW_NON_TTY_HUMAN",
    "VAULTLY_AGENT_POLICY",
    "VAULTLY_TRUSTED_PATH",
    "VAULTLY_ALLOW_KEYCHAIN",
];

fn store_with(entries: &[(&str, &str, &str)]) -> TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    engine.store().init_vault(PASSWORD).expect("init");
    engine.unlock(PASSWORD).expect("unlock");
    for (vault, key, value) in entries {
        engine
            .add_secret(vault, key, value, vaultly_core::CallerContext::owner())
            .expect("seed");
    }
    dir
}

fn cmd(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultly"));
    vaultly_core::platform::testing::without_terminal(&mut command);
    for var in MODE_VARS {
        command.env_remove(var);
    }
    command
        .env("VAULTLY_DIR", dir)
        .env("VAULTLY_MASTER_PASSWORD", PASSWORD)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    command
}

fn text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A key name that equals another credential's value is printed by `list`;
/// the agent-mode final scrubber must redact it even though `list` itself
/// treats it as metadata.
#[test]
fn agent_mode_output_is_scrubbed_against_every_vault_value() {
    const VALUE: &str = "KEYNAME_EQUALS_A_STORED_VALUE_77";
    let dir = store_with(&[
        ("app", VALUE, "harmless-value-1234"),
        ("other", "TOKEN", VALUE),
    ]);
    let out = cmd(dir.path())
        .args(["list", "app"])
        .output()
        .expect("spawn");
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        !stdout.contains(VALUE) && !stderr.contains(VALUE),
        "stored value leaked\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("[REDACTED]") || stdout.contains("[FILTERED]"),
        "{stdout}"
    );
    // The master password never appears either.
    assert!(!stdout.contains(PASSWORD) && !stderr.contains(PASSWORD));
}

#[cfg(feature = "test-hooks")]
fn human(dir: &Path) -> Command {
    let mut command = cmd(dir);
    command
        .env("VAULTLY_HUMAN_MODE", "1")
        .env("VAULTLY_ALLOW_NON_TTY_HUMAN", "1");
    command
}

#[cfg(feature = "test-hooks")]
#[test]
fn env_skips_unsafe_names_and_quotes_values() {
    let dir = store_with(&[
        ("app", "API_TOKEN", "it's $(touch pwned) `id`"),
        ("app", "NODE_OPTIONS", "--require=/tmp/evil.js"),
        ("app", "zz=$(touch pwned)", "x"),
    ]);
    let out = human(dir.path())
        .args(["env", "app"])
        .output()
        .expect("spawn");
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        stdout.trim_end(),
        "export API_TOKEN='it'\\''s $(touch pwned) `id`'",
        "stderr: {stderr}"
    );
    assert!(stderr.contains("NODE_OPTIONS"), "{stderr}");
    assert!(stderr.contains("not a shell identifier"), "{stderr}");

    // Evaluating the output defines exactly the safe variable, verbatim.
    let script = format!("{stdout}\nprintf '%s' \"$API_TOKEN\"");
    let shell = Command::new("sh")
        .arg("-c")
        .arg(&script)
        .current_dir(dir.path())
        .output()
        .expect("sh");
    assert_eq!(
        String::from_utf8_lossy(&shell.stdout),
        "it's $(touch pwned) `id`"
    );
    assert!(!dir.path().join("pwned").exists());

    // Naming a sensitive identifier explicitly is the owner override; a
    // non-identifier is never emitted.
    let out = human(dir.path())
        .args(["env", "app", "--keys", "NODE_OPTIONS,zz=$(touch pwned)"])
        .output()
        .expect("spawn");
    let (stdout, _) = text(&out);
    assert_eq!(
        stdout.trim_end(),
        "export NODE_OPTIONS='--require=/tmp/evil.js'"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn run_never_passes_the_master_password_or_unsafe_names_to_the_child() {
    let dir = store_with(&[
        ("app", "API_TOKEN", "run-token-value-5555"),
        ("app", "BASH_ENV", "/tmp/evil.sh"),
    ]);
    let shell = std::env::join_paths(vaultly_core::platform::shell_tool_dirs()).expect("paths");
    let out = human(dir.path())
        .env("VAULTLY_TRUSTED_PATH", shell)
        .args([
            "run",
            "app",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s' \"${VAULTLY_MASTER_PASSWORD:-nopw}\" \"${BASH_ENV:-noenv}\" \"${API_TOKEN:+set}\"",
        ])
        .output()
        .expect("spawn");
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(stdout.trim_end(), "nopw|noenv|set", "stderr: {stderr}");
    assert!(stderr.contains("Injected: API_TOKEN"), "{stderr}");
    assert!(stderr.contains("BASH_ENV"), "{stderr}");
}

#[cfg(feature = "test-hooks")]
#[test]
fn init_rejects_a_password_with_a_trailing_newline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out = human(dir.path())
        .env("VAULTLY_MASTER_PASSWORD", "long-enough-password\n")
        .arg("init")
        .output()
        .expect("spawn");
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stderr.contains("newline"), "{stderr}");
    assert!(!dir.path().join("config.json").exists());
}
