//! Agent/human gate tests for the CLI binary.
//!
//! Unlike `tests/cli.rs`, these tests never enable the human-mode test hook:
//! every command runs the way an agent would run it, with stdin detached from
//! any terminal. Vault fixtures are seeded in-process through `vaultly-core`
//! so the suite needs no human-only CLI command. Each test uses its own
//! temporary `VAULTLY_DIR`, set per child process, and the OS credential
//! store is never touched (a custom store without `VAULTLY_ALLOW_KEYCHAIN`
//! is inert).

use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;
use vaultly_core::VaultEngine;

const PASSWORD: &str = "agent-gate-master-password";
const VAULT: &str = "app";
const KEY: &str = "API_KEY";
const SECRET: &str = "agent-gate-secret-must-not-leak";

/// Variables that could select human mode or a test hook. Removed from every
/// child so the parent environment cannot change the outcome.
const MODE_VARS: &[&str] = &[
    "VAULTLY_HUMAN_MODE",
    "VAULTLY_AGENT_MODE",
    "VAULTLY_ALLOW_NON_TTY_HUMAN",
    "VAULTLY_HUMAN_APPROVING",
    "VAULTLY_AGENT_POLICY",
    "VAULTLY_TRUSTED_PATH",
    "VAULTLY_ALLOW_KEYCHAIN",
];

fn seeded_store() -> TempDir {
    let dir = tempfile::tempdir().expect("make tempdir");
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    engine.store().init_vault(PASSWORD).expect("init vault");
    engine.unlock(PASSWORD).expect("unlock");
    engine
        .add_secret(VAULT, KEY, SECRET, vaultly_core::CallerContext::owner())
        .expect("seed secret");
    dir
}

fn stored_value(dir: &Path, key: &str) -> String {
    let mut engine = VaultEngine::with_dir(None, dir.to_path_buf());
    engine.unlock(PASSWORD).expect("unlock");
    engine
        .get_secret_value(VAULT, key, vaultly_core::CallerContext::owner())
        .expect("read seeded secret")
}

/// An agent-mode invocation: no terminal, password supplied only to Vaultly.
fn agent_cmd(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultly"));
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

fn assert_no_leak(out: &Output) {
    let (stdout, stderr) = text(out);
    assert!(
        !stdout.contains(SECRET) && !stderr.contains(SECRET),
        "secret value leaked\nstdout: {stdout}\nstderr: {stderr}"
    );
}

fn assert_blocked(out: &Output, command: &str) {
    let (stdout, stderr) = text(out);
    assert!(
        !out.status.success(),
        "'{command}' unexpectedly succeeded\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("blocked in agent mode"),
        "'{command}' failed without the agent-mode block\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_no_leak(out);
}

fn write_policy(path: &Path, json: &str) {
    std::fs::write(path, json).expect("write policy");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod policy");
    }
}

/// Owner policy limiting the CLI agent to names only.
fn restrict_cli_agent_to_names(dir: &Path) {
    write_policy(
        &dir.join("agent-policy.json"),
        r#"{"cli-agent": {"allowed_operations": ["list", "read_keys"]}}"#,
    );
}

/// Human-only commands, each with arguments that parse.
fn human_only_commands(scratch: &Path) -> Vec<Vec<String>> {
    let file = |name: &str| scratch.join(name).to_string_lossy().into_owned();
    let env_file = file("import.env");
    std::fs::write(&env_file, "NEW_KEY=value\n").expect("write import file");
    [
        vec!["get", VAULT, KEY],
        vec!["get", "--export", VAULT, KEY],
        vec!["env", VAULT],
        vec!["export", VAULT, &file("plain.env")],
        vec!["run", VAULT, "--", "/bin/sh", "-c", "printenv"],
        vec!["import", &env_file, "--vault", VAULT],
        vec!["backup", &file("backup.json")],
        vec!["restore", &file("backup.json"), "--yes"],
        vec![
            "restore",
            &file("backup.json"),
            "--yes",
            "--replace",
            "--confirm",
            "REPLACE",
        ],
        vec!["integrity", "--accept", "--confirm", "ACCEPT"],
        vec!["passwd"],
        vec!["policy", "grant", "--op", "run", "cli-agent"],
        vec!["policy", "revoke", "--op", "list", "cli-agent"],
        vec!["policy", "seal"],
        vec!["policy", "deny", "*", "--op", "deploy"],
        vec!["policy", "deny", "*", "--op", "deploy", "--remove"],
        vec!["policy", "validate"],
        vec!["policy", "validate", &env_file],
        vec!["approvals", "approve", "apr-1"],
        vec!["approvals", "approve", "apr-1", "--for", "1h"],
        vec!["approvals", "deny", "apr-1"],
        vec!["approvals", "revoke", "--all"],
        vec![
            "agent",
            "add",
            "bot",
            "--profile",
            "deployer",
            "--all-vaults",
        ],
        vec!["agent", "block", "*"],
        vec!["agent", "unblock", "cli-agent"],
        vec!["trash", "purge", VAULT, "--yes"],
        vec!["unlock"],
        vec!["kill"],
        vec!["add", VAULT, "--key", "OTHER", "--value", "value"],
        vec!["delete", VAULT, KEY],
        vec!["trap", "add", VAULT, "OTHER"],
        vec!["trap", "list"],
        vec!["trap", "remove", VAULT, KEY],
        vec!["platform", "send"],
        vec!["platform", "send", "--preview"],
        vec!["platform", "activity"],
        vec!["target", "pin"],
        vec!["target", "pin", "npm"],
        vec![
            "target",
            "accept-migration",
            "some-target",
            "0001_lost.sql",
            "--reason",
            "reviewed",
        ],
        vec![
            "target",
            "accept-migration",
            "some-target",
            "0001_lost.sql",
            "--revoke",
        ],
        vec!["deploy", "some-target", "--allow-secret-in-output"],
        vec![
            "target",
            "adopt",
            "--vault",
            "cf-x",
            "--config",
            "wrangler.jsonc",
            "--source-maps",
            "publish",
        ],
    ]
    .into_iter()
    .map(|args| args.into_iter().map(String::from).collect())
    .collect()
}

fn assert_all_blocked(dir: &Path, scratch: &Path, extra_env: &[(&str, &str)]) {
    for args in human_only_commands(scratch) {
        let mut command = agent_cmd(dir);
        command.envs(extra_env.iter().copied());
        let out = command.args(&args).output().expect("spawn vaultly");
        assert_blocked(&out, &args.join(" "));
    }
    assert_eq!(
        stored_value(dir, KEY),
        SECRET,
        "a blocked command changed the vault"
    );
    for name in ["plain.env", "backup.json"] {
        assert!(!scratch.join(name).exists(), "{name} was written");
    }
}

#[test]
fn human_only_commands_are_blocked_in_agent_mode() {
    let dir = seeded_store();
    let scratch = tempfile::tempdir().unwrap();
    assert_all_blocked(dir.path(), scratch.path(), &[]);
}

#[test]
fn human_mode_without_approval_or_terminal_stays_agent_mode() {
    let dir = seeded_store();
    let scratch = tempfile::tempdir().unwrap();
    assert_all_blocked(dir.path(), scratch.path(), &[("VAULTLY_HUMAN_MODE", "1")]);
    assert_all_blocked(dir.path(), scratch.path(), &[("VAULTLY_AGENT_MODE", "0")]);
}

#[test]
fn approving_variable_is_not_a_human_identity() {
    let dir = seeded_store();
    let scratch = tempfile::tempdir().unwrap();
    assert_all_blocked(
        dir.path(),
        scratch.path(),
        &[
            ("VAULTLY_HUMAN_MODE", "1"),
            ("VAULTLY_HUMAN_APPROVING", "1"),
        ],
    );
}

/// Release binaries are built without `test-hooks`; this is the regression
/// test that the test hook's variable does nothing there.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn non_tty_human_variable_does_nothing_without_test_hooks() {
    let dir = seeded_store();
    let scratch = tempfile::tempdir().unwrap();
    assert_all_blocked(
        dir.path(),
        scratch.path(),
        &[
            ("VAULTLY_HUMAN_MODE", "1"),
            ("VAULTLY_ALLOW_NON_TTY_HUMAN", "1"),
        ],
    );
}

#[test]
fn human_approve_requires_a_terminal() {
    let dir = seeded_store();
    let mut command = agent_cmd(dir.path());
    command.env("VAULTLY_HUMAN_MODE", "1");
    #[cfg(not(feature = "test-hooks"))]
    command.env("VAULTLY_ALLOW_NON_TTY_HUMAN", "1");
    let out = command
        .args(["human", "approve"])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("requires an interactive terminal"),
        "human approve accepted a non-interactive caller\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn agent_policy_env_cannot_widen_owner_policy() {
    let dir = seeded_store();
    restrict_cli_agent_to_names(dir.path());
    let scratch = tempfile::tempdir().unwrap();
    let self_grant = scratch.path().join("self-grant.json");
    write_policy(
        &self_grant,
        r#"{"cli-agent": {"allowed_operations": ["list", "read_keys", "read_value", "write", "delete", "delete_vault", "deploy", "run", "cf_api", "github_sync", "secret_sync", "admin"], "allowed_vaults": ["app", "other"]}}"#,
    );

    let out = agent_cmd(dir.path())
        .env("VAULTLY_AGENT_POLICY", &self_grant)
        .args(["rotate", VAULT, KEY])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("Permission denied"),
        "self-granted policy widened the owner's grant\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_no_leak(&out);
    assert_eq!(stored_value(dir.path(), KEY), SECRET);
}

#[test]
fn agent_policy_env_can_still_narrow() {
    let dir = seeded_store();
    let scratch = tempfile::tempdir().unwrap();
    let narrow = scratch.path().join("narrow.json");
    write_policy(
        &narrow,
        r#"{"cli-agent": {"allowed_operations": ["list"]}}"#,
    );

    // Without the restriction the default policy lists key names.
    let out = agent_cmd(dir.path())
        .args(["list", VAULT])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        out.status.success() && stdout.contains(KEY),
        "default policy could not list keys\nstdout: {stdout}\nstderr: {stderr}"
    );

    let out = agent_cmd(dir.path())
        .env("VAULTLY_AGENT_POLICY", &narrow)
        .args(["list", VAULT])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("Permission denied"),
        "restriction did not narrow the default policy\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn rotate_expired_checks_the_agent_policy() {
    let dir = seeded_store();
    {
        let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        engine
            .add_secret_with_expiry(
                VAULT,
                "OLD_KEY",
                SECRET,
                Some("2000-01-01T00:00:00Z"),
                vaultly_core::CallerContext::owner(),
            )
            .expect("seed expired secret");
    }
    restrict_cli_agent_to_names(dir.path());

    let out = agent_cmd(dir.path())
        .args(["rotate", VAULT, "--expired"])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("Permission denied"),
        "agent without `write` rotated expired secrets\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_no_leak(&out);
    assert_eq!(stored_value(dir.path(), "OLD_KEY"), SECRET);
}

/// Seal an owner policy in-process, as `vaultly policy grant` does.
fn seal_policy(dir: &Path, json: &str) {
    write_policy(&dir.join("agent-policy.json"), json);
    let mut engine = VaultEngine::with_dir(None, dir.to_path_buf());
    engine.load_default_policy_file().expect("load policy");
    engine.unlock(PASSWORD).expect("unlock");
    engine.seal_owner_policy().expect("seal policy");
}

#[test]
fn human_approve_is_refused_in_agent_mode() {
    let dir = seeded_store();
    let out = agent_cmd(dir.path())
        .args(["human", "approve"])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("blocked in agent mode"),
        "agent minted an owner approval\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn human_mode_without_a_terminal_is_refused_and_says_who_can_run_it() {
    let dir = seeded_store();
    let out = agent_cmd(dir.path())
        .env("VAULTLY_HUMAN_MODE", "1")
        .args(["get", VAULT, KEY])
        .output()
        .expect("spawn vaultly");
    let (_, stderr) = text(&out);
    assert!(
        !out.status.success()
            && stderr.contains("no interactive terminal")
            && stderr.contains("An owner runs it at a terminal"),
        "{stderr}"
    );
    assert_no_leak(&out);
}

#[test]
fn unsealed_policy_file_cannot_widen_the_default() {
    let dir = seeded_store();
    // A same-user process wrote a broad grant without the vault key.
    write_policy(
        &dir.path().join("agent-policy.json"),
        r#"{"cli-agent": {"allowed_operations": ["list", "read_keys", "write", "delete", "delete_vault", "cf_api", "deploy", "run"]}}"#,
    );
    // The unsealed layer only narrows: the agent is warned, and the default
    // still applies (names are listable, nothing more is granted).
    let out = agent_cmd(dir.path())
        .args(["list", VAULT])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        out.status.success() && stdout.contains(KEY),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("not sealed") && stderr.contains("vaultly policy seal"),
        "{stderr}"
    );
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    engine.load_default_policy_file().unwrap();
    engine.unlock(PASSWORD).unwrap();
    let ctx = vaultly_core::CallerContext {
        caller: vaultly_core::Caller::Agent,
        agent_name: Some("cli-agent".into()),
        session_id: None,
    };
    for op in [
        vaultly_core::Operation::Deploy,
        vaultly_core::Operation::Run,
        vaultly_core::Operation::DeleteVault,
    ] {
        assert!(!engine.policy_allows(&ctx, op, VAULT), "{op:?} widened");
    }
}

#[test]
fn scoped_agent_lists_and_audits_only_its_vaults() {
    let dir = seeded_store();
    {
        let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        engine
            .add_secret(
                "other-vault",
                "OTHER_KEY",
                SECRET,
                vaultly_core::CallerContext::owner(),
            )
            .expect("seed other vault");
    }
    seal_policy(
        dir.path(),
        r#"{"cli-agent": {"allowed_vaults": ["app"], "allowed_operations": ["list", "read_keys"]}}"#,
    );
    for args in [
        vec!["list", "--json"],
        vec!["stats"],
        vec!["audit", "--lines", "200"],
        vec!["trash", "list"],
        vec!["expire"],
    ] {
        let out = agent_cmd(dir.path())
            .args(&args)
            .output()
            .expect("spawn vaultly");
        let (stdout, stderr) = text(&out);
        assert!(
            !stdout.contains("other-vault") && !stderr.contains("other-vault"),
            "'{}' revealed an out-of-scope vault\nstdout: {stdout}\nstderr: {stderr}",
            args.join(" ")
        );
        assert_no_leak(&out);
    }
    let out = agent_cmd(dir.path())
        .args(["inspect", "other-vault"])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && !stdout.contains("OTHER_KEY") && !stdout.contains("Size"),
        "inspect revealed an out-of-scope vault\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn killswitch_blocks_agents_until_the_owner_reopens() {
    let dir = seeded_store();
    {
        let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.unlock(PASSWORD).unwrap();
        engine
            .kill(vaultly_core::CallerContext::owner())
            .expect("kill");
    }
    let out = agent_cmd(dir.path())
        .args(["list", VAULT])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(
        !out.status.success() && stderr.contains("vaultly unlock"),
        "agent unlocked a killed vault\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn agents_can_inspect_but_not_change_executable_pins() {
    let dir = seeded_store();
    let out = agent_cmd(dir.path())
        .args(["target", "pin", "--show", "--json"])
        .output()
        .expect("spawn vaultly");
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(stdout.contains("\"pins\""), "{stdout}");
    assert!(
        !dir.path().join("executable-pins.json").exists(),
        "--show must not write pins"
    );
    assert_no_leak(&out);
}

/// `vaultly … | head` ends quietly instead of printing a crash report.
#[cfg(unix)]
#[test]
fn a_closed_pipe_is_not_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    for args in [["capabilities", "--json"], ["completions", "bash"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_vaultly"))
            .args(args)
            .env("VAULTLY_DIR", dir.path())
            .stdout(writer.try_clone().unwrap())
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && shown.is_empty(),
            "{args:?}: {shown}"
        );
    }
}
