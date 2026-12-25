//! End-to-end CLI integration tests (Phase 6).
//!
//! Drives the compiled `vaultly` binary non-interactively against an isolated
//! temp `VAULTLY_DIR`, with the master password supplied via env so no command
//! ever prompts. Every assertion is a plain `std::process::Command` round-trip,
//! matching the repo's test style.
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;
use vaultly_core::platform::{self, testing};

/// Master password for every test (>= the 8-char minimum enforced by `init`).
const PASSWORD: &str = "test-master-password-1234";

/// A secret value used across tests. It must never appear in `list` / `inspect`
/// / `status` / audit output (the agent-safe invariant), and is only ever
/// printed by `get` (or passed through to a child by `run`).
const SECRET: &str = "s3cr3t-value-should-not-leak";

/// The store and password of the test running on this thread. Every child
/// gets them through `Command::env`, so the process environment is never
/// mutated and tests run in parallel (each test runs on its own thread).
struct Scope {
    dir: PathBuf,
    home: PathBuf,
    password: String,
}

thread_local! {
    static SCOPE: RefCell<Option<Scope>> = const { RefCell::new(None) };
}

/// Scoped test store: a fresh temp `VAULTLY_DIR` (auto-cleaned on drop) and
/// the master password, applied to every child this test spawns.
struct VaultlyEnv {
    dir: TempDir,
    _home: TempDir,
}

impl VaultlyEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("make tempdir");
        let home = tempfile::tempdir().expect("make home tempdir");
        SCOPE.with(|scope| {
            *scope.borrow_mut() = Some(Scope {
                dir: dir.path().to_path_buf(),
                home: home.path().to_path_buf(),
                password: PASSWORD.to_string(),
            })
        });
        VaultlyEnv { dir, _home: home }
    }

    fn set_password(&self, pw: &str) {
        SCOPE.with(|scope| {
            if let Some(scope) = scope.borrow_mut().as_mut() {
                scope.password = pw.to_string();
            }
        });
    }

    fn dir(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for VaultlyEnv {
    fn drop(&mut self) {
        SCOPE.with(|scope| *scope.borrow_mut() = None);
    }
}

fn bin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultly"));
    // Hermetic environment: nothing from the developer's shell (agent mode,
    // policy files, trusted PATH, keyring opt-ins, rate limits, ...) can
    // change a test's outcome. Only the variables set below, plus the ones
    // a test adds itself, reach the child. HOME is a per-test temp dir so no
    // command can read or write the real home directory.
    command.env_clear().envs(platform::child_env());
    testing::without_terminal(&mut command);
    // Force deterministic plain-text output: no ANSI, no TUI, no agent mode.
    command
        .env("NO_COLOR", "1")
        .env("VAULTLY_HUMAN_MODE", "1")
        .env("VAULTLY_ALLOW_NON_TTY_HUMAN", "1");
    SCOPE.with(|scope| {
        // Never let a child fall back to the real ~/.vaultly.
        let scope = scope.borrow();
        let scope = scope
            .as_ref()
            .expect("create a VaultlyEnv before spawning vaultly");
        command
            .env("VAULTLY_DIR", &scope.dir)
            .env("HOME", &scope.home)
            .env("VAULTLY_MASTER_PASSWORD", &scope.password);
    });
    command
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn vaultly binary")
}

/// Run without owner mode and without a terminal, like an agent.
fn run_as_agent(args: &[&str]) -> Output {
    bin()
        .env_remove("VAULTLY_HUMAN_MODE")
        .env_remove("VAULTLY_ALLOW_NON_TTY_HUMAN")
        .stdin(std::process::Stdio::null())
        .args(args)
        .output()
        .expect("spawn vaultly binary")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_ok(out: &Output) {
    assert!(
        out.status.success(),
        "command failed\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
}

fn assert_fails(out: &Output) {
    assert!(
        !out.status.success(),
        "command unexpectedly succeeded\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
    // A clean CLI error must be a normal non-zero exit, never a Rust panic.
    assert!(
        !stderr(out).contains("panicked"),
        "command panicked unexpectedly\nstdout: {}\nstderr: {}",
        stdout(out),
        stderr(out)
    );
}

/// `vaultly init` in the scoped env. The master password comes from
/// `VAULTLY_MASTER_PASSWORD`, so the interactive confirm/keychain prompts are
/// skipped entirely (init only prompts when the env password is absent).
fn init(_env: &VaultlyEnv) {
    assert_ok(&run(&["init"]));
}

// ─── 1. init → add → get roundtrip ─────────────────────────

#[test]
fn init_and_add_and_get_roundtrip() {
    let env = VaultlyEnv::new();
    init(&env);

    const VAULT: &str = "roundtrip";
    assert_ok(&run(&["add", VAULT, "-k", "API_KEY", "-v", SECRET]));

    let out = run(&["get", VAULT, "API_KEY"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), SECRET);
}

// ─── 2. listing commands never leak secret values ──────────

#[test]
fn list_and_keys_do_not_leak_values() {
    let env = VaultlyEnv::new();
    init(&env);

    const VAULT: &str = "leakcheck";
    const KEY: &str = "LEAK_KEY";
    assert_ok(&run(&["add", VAULT, "-k", KEY, "-v", SECRET]));

    // `list` (all vaults) prints vault names only.
    let list_all = run(&["list"]);
    assert_ok(&list_all);
    assert!(stdout(&list_all).contains(VAULT), "vault name missing");
    assert!(!stdout(&list_all).contains(SECRET), "list leaked secret");

    // `list <vault>` prints key names only.
    let list_keys = run(&["list", VAULT]);
    assert_ok(&list_keys);
    assert!(stdout(&list_keys).contains(KEY), "key name missing");
    assert!(
        !stdout(&list_keys).contains(SECRET),
        "list <vault> leaked secret"
    );

    // `inspect <vault>` prints metadata + key names only.
    let inspect = run(&["inspect", VAULT]);
    assert_ok(&inspect);
    assert!(stdout(&inspect).contains(KEY), "inspect key name missing");
    assert!(!stdout(&inspect).contains(SECRET), "inspect leaked secret");

    // `status` prints meta only.
    let status = run(&["status"]);
    assert_ok(&status);
    assert!(!stdout(&status).contains(SECRET), "status leaked secret");
}

// ─── 3. import .env / .json / .yaml / .csv ─────────────────

#[test]
fn import_formats_env_json_yaml_csv() {
    let env = VaultlyEnv::new();
    init(&env);

    // (vault, import file, file contents, expected value for API_KEY,
    //  expected value for DB_PASS)
    let cases: &[(&str, &str, &str, &str, &str)] = &[
        (
            "imp-env",
            "import.env",
            "API_KEY=env-value-1\nDB_PASS=env-value-2\n",
            "env-value-1",
            "env-value-2",
        ),
        (
            "imp-json",
            "import.json",
            r#"{"API_KEY":"json-value-1","DB_PASS":"json-value-2"}"#,
            "json-value-1",
            "json-value-2",
        ),
        (
            "imp-yaml",
            "import.yaml",
            "API_KEY: yaml-value-1\nDB_PASS: yaml-value-2\n",
            "yaml-value-1",
            "yaml-value-2",
        ),
        (
            "imp-csv",
            "import.csv",
            "API_KEY,csv-value-1\n# comment\nDB_PASS,csv-value-2\n",
            "csv-value-1",
            "csv-value-2",
        ),
    ];

    for &(vault, file, content, api_val, db_val) in cases {
        let path = env.dir().join(file);
        std::fs::write(&path, content).expect("write import file");

        let out = run(&["import", path.to_str().unwrap(), "--vault", vault]);
        assert_ok(&out);

        let api = run(&["get", vault, "API_KEY"]);
        assert_ok(&api);
        assert_eq!(stdout(&api).trim(), api_val, "API_KEY in vault {vault}");

        let db = run(&["get", vault, "DB_PASS"]);
        assert_ok(&db);
        assert_eq!(stdout(&db).trim(), db_val, "DB_PASS in vault {vault}");
    }
}

// ─── 5. error paths exit non-zero (without panicking) ──────

#[test]
fn error_paths_return_nonzero_exit() {
    let env = VaultlyEnv::new();

    // add into a non-initialized dir must fail.
    assert_fails(&run(&["add", "nope", "-k", "K", "-v", "v"]));

    init(&env);

    // get on a vault that doesn't exist (correct password) must fail.
    assert_fails(&run(&["get", "missing-vault", "KEY"]));

    // wrong master password on unlock must fail (valid-length wrong password).
    env.set_password("wrong-password-000");
    assert_fails(&run(&["get", "missing-vault", "KEY"]));
    env.set_password(PASSWORD);

    // an invalid vault name (control character is rejected outright) must fail.
    assert_fails(&run(&["add", "bad\nvault", "-k", "K", "-v", "v"]));
}

// ─── 7. rotate --expired (Phase B) ──────────────────────────

#[test]
fn rotate_expired_rotates_and_clears_expiry() {
    let env = VaultlyEnv::new();
    init(&env);

    const VAULT: &str = "ci";
    const OLD: &str = "OLD";
    const FRESH: &str = "FRESH";
    // One secret with a past expiry (expired), one fresh with no expiry.
    assert_ok(&run(&[
        "add",
        VAULT,
        "-k",
        OLD,
        "-v",
        SECRET,
        "--expires",
        "2000-01-01T00:00:00Z",
    ]));
    assert_ok(&run(&["add", VAULT, "-k", FRESH, "-v", SECRET]));

    // First pass: the expired key is rotated (key name + "rotated" on stdout),
    // the fresh key is left alone, and no secret value is shown. The expiry
    // was backdated, so there is no lifetime to carry forward: --no-expiry
    // clears it explicitly.
    let rotated = run(&["rotate", VAULT, "--expired", "--no-expiry"]);
    assert_ok(&rotated);
    assert!(
        stdout(&rotated).contains("Only Vaultly's copy changed"),
        "a local replacement is not an upstream rotation: {}",
        stdout(&rotated)
    );
    let out = stdout(&rotated);
    assert!(
        out.contains(OLD),
        "expected rotated key name in stdout: {out}"
    );
    assert!(
        out.contains("rotated"),
        "expected 'rotated' in stdout: {out}"
    );
    assert!(!out.contains(SECRET), "rotate leaked secret: {out}");

    // Second pass: nothing left to rotate.
    let again = run(&["rotate", VAULT, "--expired"]);
    assert_ok(&again);
    assert!(
        stdout(&again).contains("No expired secrets"),
        "stdout: {}",
        stdout(&again)
    );
}

#[test]
fn a_credential_its_provider_issued_is_never_replaced_with_a_random_value() {
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    for key in ["CLOUDFLARE_API_TOKEN", "VERCEL_TOKEN", "SESSION_KEY"] {
        let expired = ["--expires", "2000-01-01T00:00:00Z"];
        assert_ok(&run(&[
            &["add", "cf-app", "-k", key, "-v", SECRET],
            &expired[..],
        ]
        .concat()));
    }
    let one = run(&["rotate", "cf-app", "CLOUDFLARE_API_TOKEN"]);
    assert_fails(&one);
    assert!(stderr(&one).contains("comes from Cloudflare"));

    // The bulk form replaces the others, names what it left, and is not a
    // success: those credentials are still expired.
    let all = run(&["rotate", "cf-app", "--expired", "--no-expiry"]);
    assert_fails(&all);
    assert!(stdout(&all).contains("cf-app/SESSION_KEY rotated"));
    assert!(stderr(&all).contains("cf-app/VERCEL_TOKEN is expired and was left alone"));
    let value = run(&["get", "cf-app", "CLOUDFLARE_API_TOKEN"]);
    assert_eq!(stdout(&value).trim(), SECRET);
    let health = run(&["health", "cf-app", "--json"]);
    assert_eq!(stdout(&health).matches("\"expired\"").count(), 2);
}

// ─── doctor ─────────────────────────────────────────────────
#[test]
fn doctor_reports_healthy_state() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "v1", "-k", "K", "-v", SECRET]));

    let out = run(&["doctor"]);
    assert_ok(&out);
    let stdout = stdout(&out);
    assert!(
        stdout.contains("initialized"),
        "doctor should report initialized"
    );
    assert!(stdout.contains("vault"), "doctor should mention vaults");
}

#[test]
fn doctor_json_output_is_valid() {
    let env = VaultlyEnv::new();
    init(&env);

    let out = run(&["doctor", "--json"]);
    assert_ok(&out);
    let stdout = stdout(&out);
    // Must parse as a JSON array of findings.
    let findings: Vec<serde_json::Value> =
        serde_json::from_str(&stdout).expect("doctor --json must output valid JSON array");
    assert!(
        !findings.is_empty(),
        "doctor should report at least one finding"
    );
    // Every finding has severity + check + message.
    for f in &findings {
        assert!(f.get("severity").is_some(), "finding missing severity");
        assert!(f.get("check").is_some(), "finding missing check");
        assert!(f.get("message").is_some(), "finding missing message");
    }
}

#[test]
fn doctor_exits_nonzero_when_uninitialized() {
    let _env = VaultlyEnv::new();
    // Do NOT init — doctor should detect this and exit non-zero.
    let out = run(&["doctor"]);
    assert_fails(&out);
}

// ─── gen / generate ─────────────────────────────────────────

#[test]
fn gen_produces_secret_of_requested_length() {
    let env = VaultlyEnv::new();
    init(&env);

    let out = run(&["gen", "--length", "32"]);
    assert_ok(&out);
    let stdout = stdout(&out).trim().to_string();
    assert_eq!(stdout.len(), 32, "gen --length 32 should output 32 chars");
    // Default charset is alphanumeric only.
    assert!(
        stdout.chars().all(|c| c.is_ascii_alphanumeric()),
        "gen output should be alphanumeric: {stdout}"
    );
}

#[test]
fn gen_with_symbols_includes_punctuation() {
    let env = VaultlyEnv::new();
    init(&env);

    // Generate several times; at least one should contain a symbol.
    let mut found_symbol = false;
    for _ in 0..20 {
        let out = run(&["gen", "--length", "64", "--symbols"]);
        assert_ok(&out);
        let stdout = stdout(&out).trim().to_string();
        assert_eq!(stdout.len(), 64);
        if stdout.chars().any(|c| !c.is_alphanumeric()) {
            found_symbol = true;
            break;
        }
    }
    assert!(
        found_symbol,
        "--symbols should eventually produce punctuation"
    );
}

// ─── rotate ─────────────────────────────────────────────────

#[test]
fn rotate_single_secret_changes_value() {
    let env = VaultlyEnv::new();
    init(&env);

    assert_ok(&run(&[
        "add",
        "rot",
        "-k",
        "TOKEN",
        "-v",
        "old-value-12345",
    ]));
    let before = stdout(&run(&["get", "rot", "TOKEN"])).trim().to_string();
    assert_eq!(before, "old-value-12345");

    assert_ok(&run(&["rotate", "rot", "TOKEN"]));
    let after = stdout(&run(&["get", "rot", "TOKEN"])).trim().to_string();
    assert_ne!(before, after, "rotate must change the value");
    assert_eq!(after.len(), 32, "default rotation length is 32");
}

#[test]
fn rotate_expired_only_touches_expired() {
    let env = VaultlyEnv::new();
    init(&env);

    assert_ok(&run(&[
        "add",
        "expire",
        "-k",
        "OLD",
        "-v",
        "old-val",
        "--expires",
        "2000-01-01T00:00:00Z",
    ]));
    assert_ok(&run(&["add", "expire", "-k", "LIVE", "-v", "live-val"]));

    assert_ok(&run(&["rotate", "expire", "--expired", "--no-expiry"]));

    // OLD changed, LIVE untouched.
    let old_after = stdout(&run(&["get", "expire", "OLD"])).trim().to_string();
    let live_after = stdout(&run(&["get", "expire", "LIVE"])).trim().to_string();
    assert_ne!(old_after, "old-val", "expired key should be rotated");
    assert_eq!(live_after, "live-val", "live key should be untouched");
}

// ─── encrypted export / import ─────────────────────────────

#[test]
fn encrypted_export_import_roundtrip() {
    let env = VaultlyEnv::new();
    init(&env);

    const VAULT: &str = "exportvault";
    assert_ok(&run(&["add", VAULT, "-k", "API_KEY", "-v", SECRET]));
    assert_ok(&run(&["add", VAULT, "-k", "TOKEN", "-v", "another-secret"]));

    let export_path = env.dir().join("export.vaultly");

    // Export as encrypted blob.
    let export_out = run(&[
        "export",
        VAULT,
        export_path.to_str().unwrap(),
        "--encrypted",
    ]);
    assert_ok(&export_out);

    // The export file must NOT contain the plaintext secret.
    let export_raw = std::fs::read_to_string(&export_path).expect("read export file");
    assert!(
        !export_raw.contains(SECRET),
        "encrypted export must not contain plaintext secret"
    );

    // Import into a new vault.
    let import_out = run(&[
        "import",
        export_path.to_str().unwrap(),
        "--encrypted",
        "--vault",
        "imported_vault",
    ]);
    assert_ok(&import_out);

    // Verify the secrets survived the round-trip.
    let api = stdout(&run(&["get", "imported_vault", "API_KEY"]))
        .trim()
        .to_string();
    let token = stdout(&run(&["get", "imported_vault", "TOKEN"]))
        .trim()
        .to_string();
    assert_eq!(api, SECRET, "API_KEY should survive encrypted round-trip");
    assert_eq!(
        token, "another-secret",
        "TOKEN should survive encrypted round-trip"
    );
}

// ─── version / stats / inspect ──────────────────────────────

#[test]
fn version_prints_semver() {
    let env = VaultlyEnv::new();
    init(&env);

    let out = run(&["version"]);
    assert_ok(&out);
    let stdout = stdout(&out).trim().to_string();
    // SemVer: at least "X.Y.Z"
    let parts: Vec<&str> = stdout.split('.').collect();
    assert!(parts.len() >= 2, "version should look semver-ish: {stdout}");
}

#[test]
fn stats_reports_meta_only() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "sv", "-k", "A", "-v", SECRET]));
    assert_ok(&run(&["add", "sv", "-k", "B", "-v", SECRET]));

    let out = run(&["stats"]);
    assert_ok(&out);
    let stdout = stdout(&out);
    assert!(!stdout.contains(SECRET), "stats must not leak values");
    assert!(
        stdout.contains("sv") || stdout.contains("1"),
        "stats should mention vault count"
    );
}

#[test]
fn inspect_shows_metadata_not_values() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "iv", "-k", "TOKEN", "-v", SECRET]));

    let out = run(&["inspect", "iv"]);
    assert_ok(&out);
    let stdout = stdout(&out);
    assert!(!stdout.contains(SECRET), "inspect must not leak values");
    assert!(stdout.contains("TOKEN"), "inspect should list key names");
}

// Unlock errors must distinguish an absent input from a rejected password,
// without touching a real OS credential store or printing either value.
#[test]
fn agent_unlock_reports_empty_rejected_and_missing_sources() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "unlock-check", "-k", "TOKEN", "-v", SECRET]));
    let vaults = env.dir().join("vaults");
    let before: Vec<_> = std::fs::read_dir(&vaults)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            (path.clone(), std::fs::read(path).unwrap())
        })
        .collect();
    for (password, expected) in [
        (Some(""), "VAULTLY_MASTER_PASSWORD is empty"),
        (
            Some("wrong-password-000"),
            "VAULTLY_MASTER_PASSWORD was rejected",
        ),
        (None, "custom vault store has OS auto-unlock disabled"),
    ] {
        let mut command = bin();
        command
            .args(["list", "unlock-check", "--json"])
            .env_remove("VAULTLY_HUMAN_MODE")
            .env("VAULTLY_AGENT_MODE", "1")
            .env_remove("VAULTLY_ALLOW_KEYCHAIN");
        if let Some(password) = password {
            command.env("VAULTLY_MASTER_PASSWORD", password);
        } else {
            command.env_remove("VAULTLY_MASTER_PASSWORD");
        }
        let out = command.output().unwrap();
        assert_fails(&out);
        let output = format!("{}{}", stdout(&out), stderr(&out));
        assert!(
            output.contains(expected),
            "missing safe diagnostic: {output}"
        );
        for value in [PASSWORD, SECRET, "wrong-password-000"] {
            assert!(!output.contains(value));
        }
        for (path, bytes) in &before {
            assert_eq!(&std::fs::read(path).unwrap(), bytes);
        }
    }
    // Valid process-only unlock still works in agent mode and returns names only.
    let out = bin()
        .args(["list", "unlock-check", "--json"])
        .env_remove("VAULTLY_HUMAN_MODE")
        .env("VAULTLY_AGENT_MODE", "1")
        .env_remove("VAULTLY_ALLOW_KEYCHAIN")
        .output()
        .unwrap();
    assert_ok(&out);
    assert!(stdout(&out).contains("TOKEN"));
    assert!(!stdout(&out).contains(SECRET));
}

fn run_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = bin()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn vaultly binary");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait for vaultly")
}

#[test]
fn audit_verify_detects_tampering() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "personal", "-k", "TOKEN", "-v", SECRET]));

    let out = run(&["audit", "--verify", "--json"]);
    assert_ok(&out);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["ok"], true, "{value}");

    // Flip content in the first chained line; the next line's prevHash no
    // longer matches, so verification must fail loudly.
    let path = env.dir().join("audit.log");
    let raw = std::fs::read_to_string(&path).unwrap();
    let tampered = raw.replacen("INIT", "INIX", 1);
    std::fs::write(&path, tampered).unwrap();

    let out = run(&["audit", "--verify", "--json"]);
    assert_fails(&out);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["ok"], false, "{value}");
    assert!(!value["violations"].as_array().unwrap().is_empty());
}

#[test]
fn backup_and_restore_roundtrip() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));

    let backup = env.dir().join("backup.json");
    let backup = backup.to_str().unwrap();
    let out = run(&["backup", backup, "--json"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("\"vaults\": 1"), "{}", stdout(&out));

    assert_ok(&run(&["delete", "app"]));
    assert!(run(&["list", "--json"]).status.success());

    let out = run(&["restore", backup, "--yes", "--json"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("\"restored\": 1"), "{}", stdout(&out));

    let out = run(&["get", "app", "TOKEN"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), SECRET);
}

#[test]
fn restore_rejects_tampered_checksum() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let backup = env.dir().join("backup.json");
    let backup = backup.to_str().unwrap();
    assert_ok(&run(&["backup", backup]));

    let raw = std::fs::read_to_string(backup).unwrap();
    let tampered = raw.replace("\"checksum\": \"", "\"checksum\": \"00");
    std::fs::write(backup, tampered).unwrap();
    let out = run(&["restore", backup, "--yes"]);
    assert_fails(&out);
    assert!(
        stderr(&out).contains("checksum mismatch"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn audit_n_returns_the_newest_entries() {
    // 5.16: `-n 1` must show the latest matching entry, not the oldest.
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "first", "-k", "A", "-v", SECRET]));
    assert_ok(&run(&["add", "second", "-k", "B", "-v", SECRET]));
    let out = run(&["audit", "-n", "1", "--vault", "second", "--json"]);
    assert_ok(&out);
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let entries = value["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{value}");
    assert!(
        entries[0]["detail"].as_str().unwrap().contains("second/B"),
        "{value}"
    );
    assert!(!stdout(&out).contains(SECRET));
}

#[test]
fn restore_refuses_a_backup_from_another_store() {
    // 5.6: a backup with a different salt/verifier is a conflict, never a
    // silent overwrite with undecryptable ciphertext.
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let backup = env.dir().join("backup.json");
    let backup = backup.to_str().unwrap().to_string();
    assert_ok(&run(&["backup", &backup]));

    // Re-initialize the same directory: same password, new salt.
    for entry in std::fs::read_dir(env.dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.to_str() == Some(backup.as_str()) {
            continue;
        }
        if path.is_dir() {
            std::fs::remove_dir_all(&path).unwrap();
        } else {
            std::fs::remove_file(&path).unwrap();
        }
    }
    assert_ok(&run(&["init"]));
    assert_ok(&run(&[
        "add",
        "app",
        "-k",
        "TOKEN",
        "-v",
        "new-store-value",
    ]));
    let out = run(&["restore", &backup, "--yes"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("does not match"), "{}", stderr(&out));
    let out = run(&["get", "app", "TOKEN"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), "new-store-value");

    // The re-encryption offer: with the backup's master password the blobs
    // are decrypted with the backup's key and re-sealed under this store's.
    let out = run_stdin(
        &[
            "restore",
            &backup,
            "--yes",
            "--reencrypt",
            "--backup-password-stdin",
            "--json",
        ],
        "wrong-backup-password\n",
    );
    assert_fails(&out);
    assert_eq!(
        stdout(&run(&["get", "app", "TOKEN"])).trim(),
        "new-store-value"
    );
    let out = run_stdin(
        &[
            "restore",
            &backup,
            "--yes",
            "--reencrypt",
            "--backup-password-stdin",
            "--json",
        ],
        &format!("{PASSWORD}\n"),
    );
    assert_ok(&out);
    let value = json_of(&out);
    assert_eq!(value["reencrypted"], true, "{value}");
    let out = run(&["get", "app", "TOKEN"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), SECRET);
}

#[test]
fn restore_replace_needs_typed_confirmation_and_removes_extra_vaults() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let backup = env.dir().join("backup.json");
    let backup = backup.to_str().unwrap().to_string();
    assert_ok(&run(&["backup", &backup]));
    assert_ok(&run(&["add", "extra", "-k", "K", "-v", "extra-value"]));

    // `--yes` does not cover a replace.
    let out = run(&["restore", &backup, "--yes", "--replace"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("REPLACE"), "{}", stderr(&out));
    let out = run(&["restore", &backup, "--yes", "--replace", "--confirm", "yes"]);
    assert_fails(&out);
    assert!(run(&["get", "extra", "K"]).status.success());

    let out = run(&[
        "restore",
        &backup,
        "--yes",
        "--replace",
        "--confirm",
        "REPLACE",
        "--json",
    ]);
    assert_ok(&out);
    let value = json_of(&out);
    assert_eq!(value["removed"], serde_json::json!(["extra"]), "{value}");
    assert_fails(&run(&["get", "extra", "K"]));
    assert_eq!(stdout(&run(&["get", "app", "TOKEN"])).trim(), SECRET);
}

#[test]
fn integrity_detects_a_rolled_back_vault_file_and_the_owner_accepts_it() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", "older-value"]));
    let path = env.dir().join("vaults").join("app.vault");
    let old_copy = std::fs::read_to_string(&path).unwrap();
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let out = run(&["integrity", "--json"]);
    assert_ok(&out);
    assert_eq!(json_of(&out)["ok"], true);

    std::fs::write(&path, &old_copy).unwrap();
    let out = run(&["get", "app", "TOKEN"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("integrity"), "{}", stderr(&out));
    assert!(!stdout(&out).contains("older-value"));
    let out = run(&["integrity", "--json"]);
    assert_fails(&out);
    let value = json_of(&out);
    assert_eq!(value["ok"], false, "{value}");
    assert!(
        value["issues"][0].as_str().unwrap().contains("'app'"),
        "{value}"
    );
    let audit = std::fs::read_to_string(env.dir().join("audit.log")).unwrap();
    assert!(audit.contains("INTEGRITY_ALERT"));

    // Accepting needs the typed word.
    assert_fails(&run(&["integrity", "--accept", "--confirm", "yes"]));
    let out = run(&["integrity", "--accept", "--confirm", "ACCEPT", "--json"]);
    assert_ok(&out);
    assert_eq!(json_of(&out)["accepted"], true);
    let out = run(&["get", "app", "TOKEN"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), "older-value");
    assert_eq!(json_of(&run(&["integrity", "--json"]))["ok"], true);
}

#[test]
fn passwd_rotates_and_old_password_stops_working() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));

    let new_password = "new-master-password-5678";
    let out = run_stdin(&["passwd", "--new-password-stdin"], new_password);
    assert_ok(&out);

    // The rotated store opens with the new password ...
    env.set_password(new_password);
    let out = run(&["get", "app", "TOKEN"]);
    assert_ok(&out);
    assert_eq!(stdout(&out).trim(), SECRET);

    // ... and not with the old one.
    env.set_password(PASSWORD);
    let out = run(&["get", "app", "TOKEN"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("rejected"), "{}", stderr(&out));
}

#[test]
fn policy_grant_and_revoke_update_the_owner_file() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));

    let out = run(&[
        "policy", "grant", "deployer", "--op", "run", "--vault", "cf-acme",
    ]);
    assert_ok(&out);

    let path = env.dir().join("agent-policy.json");
    let raw = std::fs::read_to_string(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
    // A vault-scoped grant is recorded per vault, so it cannot leak onto
    // the agent's other vaults.
    let ops = parsed["deployer"]["vault_operations"]["cf-acme"]
        .as_array()
        .unwrap();
    assert!(ops.iter().any(|v| v == "run"));
    assert!(!parsed["deployer"]["allowed_operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "run"));
    // Written by the owner and sealed with the vault key.
    assert!(env.dir().join("agent-policy.json.mac").exists());
    assert!(testing::is_private(&path));

    let out = run(&["policy", "list", "--json"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("deployer"));
    assert!(stdout(&out).contains("\"run\""));

    assert_ok(&run(&["policy", "revoke", "deployer", "--op", "run"]));
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("\"run\""));

    // Revoking what is not granted changes nothing and says so.
    let out = run(&["policy", "revoke", "deployer", "--op", "run"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("nothing changed"), "{}", stderr(&out));

    // deploy is not a default agent grant.
    let out = run(&["policy", "list", "--json"]);
    let info: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let default = info
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "*")
        .unwrap();
    assert!(!default["allowed_operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "deploy"));
}

/// Whether `mcp-agent` may perform `operation` on vault `app` of the store
/// in `dir`, and why.
fn agent_may(dir: &Path, operation: &str) -> (bool, String) {
    let mut command = bin();
    command.env("VAULTLY_DIR", dir);
    let args = ["policy", "explain", operation, "--vault", "app", "--json"];
    let out = command.args(args).output().expect("spawn vaultly binary");
    assert_ok(&out);
    let decision = &json_of(&out)["decisions"][0];
    (
        decision["allowed"].as_bool().unwrap(),
        decision["basis"].as_str().unwrap().to_string(),
    )
}

#[test]
fn a_new_store_starts_with_a_narrower_policy_that_the_owner_can_widen() {
    let env = VaultlyEnv::new();
    let out = run(&["init"]);
    assert_ok(&out);
    let widen = ["policy", "grant", "*", "--op", "delete"];
    assert!(
        stdout(&out).contains("vaultly policy grant '*' --op delete"),
        "{}",
        stdout(&out)
    );
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));

    let out = run(&["policy", "list"]);
    assert!(
        stdout(&out).contains("sealed and verified")
            && stdout(&out).contains("all vaults: list, read_keys, write, cf_api\n"),
        "{}",
        stdout(&out)
    );
    let out = run(&["policy", "validate", "--json"]);
    assert_ok(&out);
    assert_eq!(json_of(&out)["findings"], serde_json::json!([]));

    for operation in ["list", "read_keys", "write", "cf_api"] {
        let granted = (true, "agent_grant".to_string());
        assert_eq!(agent_may(env.dir(), operation), granted, "{operation}");
    }
    for operation in ["delete", "deploy", "run", "cf_write", "read_value"] {
        let refused = (false, "not_granted".to_string());
        assert_eq!(agent_may(env.dir(), operation), refused, "{operation}");
    }
    // The agent learns which grant is missing, and that no approval helps.
    let out = run_as_agent(&["policy", "explain", "vault_delete", "--vault", "app"]);
    assert!(
        stdout(&out).contains("An approval cannot allow 'delete'")
            && stdout(&out).contains("policy grant cli-agent --op delete --vault app"),
        "{}",
        stdout(&out)
    );

    assert_ok(&run(&widen));
    assert!(agent_may(env.dir(), "delete").0);
}

#[test]
fn a_store_without_a_policy_file_keeps_the_built_in_default() {
    let env = VaultlyEnv::new();
    init(&env);
    // What a store of 1.3.0 looks like.
    for file in ["agent-policy.json", "agent-policy.json.mac"] {
        std::fs::remove_file(env.dir().join(file)).unwrap();
    }
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    for operation in ["list", "read_keys", "write", "delete", "cf_api"] {
        let default = (true, "built_in_default".to_string());
        assert_eq!(agent_may(env.dir(), operation), default, "{operation}");
    }
    assert!(!agent_may(env.dir(), "deploy").0);
    assert!(!env.dir().join("agent-policy.json").exists());
    // One command narrows it like a new store.
    assert_ok(&run(&["policy", "revoke", "*", "--op", "delete"]));
    assert!(!agent_may(env.dir(), "delete").0);
    assert!(agent_may(env.dir(), "write").0);
}

#[test]
fn init_keeps_a_policy_file_that_was_there_and_does_not_seal_it() {
    let env = VaultlyEnv::new();
    let path = env.dir().join("agent-policy.json");
    let planted = r#"{"*": {"allowed_operations": ["list", "deploy"]}}"#;
    std::fs::write(&path, planted).unwrap();
    platform::restrict(&path).unwrap();
    let out = run(&["init"]);
    assert_ok(&out);
    assert!(stderr(&out).contains("policy seal"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), planted);
    assert!(agent_may(env.dir(), "list").0);
    assert!(!agent_may(env.dir(), "deploy").0);
}

#[test]
fn moving_to_another_directory_keeps_or_names_the_agent_permissions() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let backup = env.dir().join("backup.json");
    let backup = backup.to_str().unwrap();
    assert_ok(&run(&["backup", backup]));

    // A restore into the store that made the backup keeps its policy.
    assert_ok(&run(&["restore", backup, "--yes"]));
    assert!(!agent_may(env.dir(), "delete").0);

    // Restoring on a new machine starts like `init`, and says so.
    let machine = tempfile::tempdir().unwrap();
    let out = bin()
        .env("VAULTLY_DIR", machine.path())
        .args(["restore", backup, "--yes"])
        .output()
        .unwrap();
    assert_ok(&out);
    assert!(
        stdout(&out).contains("They may not delete"),
        "{}",
        stdout(&out)
    );
    let granted = (true, "agent_grant".to_string());
    assert!(!agent_may(machine.path(), "delete").0);
    assert_eq!(agent_may(machine.path(), "write"), granted);
    // The policy and its seal can move by hand: a backup keeps the key.
    assert_ok(&run(&["policy", "grant", "*", "--op", "deploy"]));
    let files = ["agent-policy.json", "agent-policy.json.mac"];
    for file in files {
        std::fs::copy(env.dir().join(file), machine.path().join(file)).unwrap();
    }
    assert_eq!(agent_may(machine.path(), "deploy"), granted);

    // A policy file that was there first stays, and never gets a seal.
    let machine = tempfile::tempdir().unwrap();
    let path = machine.path().join(files[0]);
    std::fs::copy(env.dir().join(files[0]), &path).unwrap();
    let out = bin()
        .env("VAULTLY_DIR", machine.path())
        .args(["restore", backup, "--yes"])
        .output()
        .unwrap();
    assert_ok(&out);
    assert!(
        stdout(&out).contains("was already there and was kept"),
        "{}",
        stdout(&out)
    );
    assert!(!machine.path().join(files[1]).exists());
    assert!(!agent_may(machine.path(), "deploy").0);

    // `init` first, then a restore with --reencrypt, keeps the new policy.
    let machine = tempfile::tempdir().unwrap();
    let out = bin()
        .env("VAULTLY_DIR", machine.path())
        .arg("init")
        .output()
        .unwrap();
    assert_ok(&out);
    let password = machine.path().join("password");
    std::fs::write(&password, format!("{PASSWORD}\n")).unwrap();
    let out = bin()
        .env("VAULTLY_DIR", machine.path())
        .args(["restore", backup, "--yes", "--reencrypt"])
        .arg("--backup-password-stdin")
        .stdin(std::fs::File::open(&password).unwrap())
        .output()
        .unwrap();
    assert_ok(&out);
    assert!(!agent_may(machine.path(), "delete").0);
    assert!(agent_may(machine.path(), "write").0);
}

#[test]
fn policy_seal_signs_a_hand_written_file() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    let path = env.dir().join("agent-policy.json");
    // A file without a seal, as a store of an older version may have it.
    std::fs::remove_file(env.dir().join("agent-policy.json.mac")).unwrap();
    std::fs::write(
        &path,
        r#"{"cli-agent": {"allowed_operations": ["list", "read_keys", "deploy"]}}"#,
    )
    .unwrap();
    platform::restrict(&path).unwrap();
    let out = run(&["policy", "list"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("NOT sealed"), "{}", stdout(&out));
    assert_ok(&run(&["policy", "seal"]));
    assert!(env.dir().join("agent-policy.json.mac").exists());
    let out = run(&["policy", "list"]);
    assert!(
        stdout(&out).contains("sealed and verified"),
        "{}",
        stdout(&out)
    );
    // The hand-written entry states no allowed_vaults: it gets no vaults,
    // and both `policy list` and `doctor` say so.
    assert!(stdout(&out).contains("no vaults"), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("does not state allowed_vaults"),
        "{}",
        stdout(&out)
    );
    let out = run(&["doctor", "--json"]);
    assert!(
        stdout(&out).contains("does not state allowed_vaults"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn mcp_install_agent_identity_is_written_and_known_to_policy() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    let path = env.dir().join("client.json");
    let out = run(&[
        "mcp",
        "install",
        "--agent",
        "deploy-bot",
        "--write",
        "--path",
        path.to_str().unwrap(),
    ]);
    assert_ok(&out);
    let config: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        config["mcpServers"]["vaultly"]["args"],
        serde_json::json!(["mcp", "--agent", "deploy-bot"])
    );
    let recorded = std::fs::read_to_string(env.dir().join("agent-identities.json")).unwrap();
    assert!(recorded.contains("deploy-bot"), "{recorded}");

    // Configured: no "applies to no caller" warning, and grant writes an
    // explicit vault scope.
    let out = run(&[
        "policy",
        "grant",
        "deploy-bot",
        "--op",
        "deploy",
        "--vault",
        "cf-a",
    ]);
    assert_ok(&out);
    assert!(
        !stderr(&out).contains("applies to no caller"),
        "{}",
        stderr(&out)
    );
    let policy: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(env.dir().join("agent-policy.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        policy["deploy-bot"]["allowed_vaults"],
        serde_json::json!("*")
    );
    let out = run(&["policy", "list"]);
    assert!(
        stdout(&out).contains("vaultly mcp --agent deploy-bot"),
        "{}",
        stdout(&out)
    );

    // Not configured anywhere: warned.
    let out = run(&["policy", "grant", "typo-bot", "--op", "list"]);
    assert_ok(&out);
    assert!(
        stderr(&out).contains("applies to no caller"),
        "{}",
        stderr(&out)
    );

    // Names are validated before anything is written.
    let out = run(&[
        "mcp",
        "install",
        "--agent",
        "bad name",
        "--path",
        path.to_str().unwrap(),
    ]);
    assert_fails(&out);
    assert!(
        stderr(&out).contains("invalid agent identity"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn killswitch_survives_agent_unlock_until_the_owner_reopens() {
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "K", "-v", SECRET]));
    let out = run_stdin(&["kill"], "y\n");
    assert_ok(&out);
    assert!(stdout(&out).contains("vaultly unlock"), "{}", stdout(&out));

    // An agent that holds the password cannot lift the killswitch.
    let out = run_as_agent(&["list", "app"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("vaultly unlock"), "{}", stderr(&out));
    let out = run_as_agent(&["list", "app"]);
    assert_fails(&out);

    let out = run(&["unlock"]);
    assert_ok(&out);
    assert!(
        stdout(&out).contains("Killswitch cleared"),
        "{}",
        stdout(&out)
    );
    assert_ok(&run_as_agent(&["list", "app"]));
}

#[test]
fn trash_purge_reports_an_empty_trash() {
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "K", "-v", SECRET]));
    // An empty trash is reported, not claimed as purged; like other
    // destructive commands with nothing to act on, it exits nonzero.
    let out = run(&["trash", "purge", "app", "--yes"]);
    assert_fails(&out);
    assert!(
        stderr(&out).contains("nothing was purged"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn expire_lists_expired_credentials_without_values() {
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&[
        "add",
        "app",
        "-k",
        "OLD",
        "-v",
        SECRET,
        "--expires",
        "2020-01-01T00:00:00Z",
    ]));
    let out = run(&["expire", "--json"]);
    assert_ok(&out);
    let rows: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(rows["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["key"] == "OLD"));
    assert_eq!(rows["errors"], serde_json::json!([]));
    assert!(!stdout(&out).contains(SECRET));
}

#[test]
fn schedule_print_emits_cron_and_systemd_without_values() {
    let _env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "personal", "-k", "TOKEN", "-v", SECRET]));

    // A vault is always named: replacing every expired credential with a
    // random value would break the ones a provider issued.
    assert_fails(&run(&["schedule", "print"]));
    let cron = ["--vault", "personal", "--format", "cron", "--at", "04:05"];
    let out = run(&[&["schedule", "print"], &cron[..]].concat());
    assert_ok(&out);
    assert!(stdout(&out).contains("the provider never learns the new value"));
    assert!(stdout(&out).contains("5 4 * * *"), "{}", stdout(&out));
    assert!(stdout(&out).contains("rotate personal --expired"));
    assert!(!stdout(&out).contains(SECRET));

    let out = run(&["schedule", "print", "--vault", "personal"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("OnCalendar=*-*-* 03:15:00"));
    assert!(stdout(&out).contains("ExecStart="));
}

#[test]
fn mcp_install_prints_and_writes_client_config() {
    let env = VaultlyEnv::new();
    let out = run(&["mcp", "install", "--client", "vscode"]);
    assert_ok(&out);
    let file = std::path::Path::new(".copilot").join("mcp-config.json");
    assert!(stdout(&out).contains(file.to_str().unwrap()));
    assert!(stdout(&out).contains("\"mcpServers\""));
    assert!(stdout(&out).contains("\"vaultly\""));

    // The workspace file older VS Code versions read keeps its own format.
    let path = env.dir().join(".vscode/mcp.json");
    let out = run(&[
        "mcp",
        "install",
        "--client",
        "vscode",
        "--write",
        "--path",
        path.to_str().unwrap(),
    ]);
    assert_ok(&out);
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(parsed["servers"]["vaultly"]["args"][0], "mcp");

    // Clients that can add a server themselves get that command first.
    let out = run(&["mcp", "install", "--client", "claude-code"]);
    assert_ok(&out);
    assert!(
        stdout(&out).contains("claude mcp add --scope user vaultly"),
        "{}",
        stdout(&out)
    );
    // The server finds the same store the command was run with.
    assert!(stdout(&out).contains("VAULTLY_DIR"), "{}", stdout(&out));

    // A file Vaultly cannot merge safely stays as it is.
    let path = env.dir().join("settings.json");
    let original = "// my settings\n{\"theme\": \"dark\"}\n";
    std::fs::write(&path, original).unwrap();
    let out = run(&[
        "mcp",
        "install",
        "--client",
        "zed",
        "--write",
        "--path",
        path.to_str().unwrap(),
    ]);
    assert_fails(&out);
    assert!(stderr(&out).contains("context_servers"), "{}", stderr(&out));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let out = run(&["mcp", "install", "--client", "codex", "--write"]);
    assert_fails(&out);
    assert!(
        stderr(&out).contains("[mcp_servers.vaultly]"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn doctor_fix_tightens_vault_file_permissions() {
    let env = VaultlyEnv::new();
    assert_ok(&run(&["init"]));
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let vault_file = env.dir().join("vaults/app.vault");
    testing::expose(&vault_file);

    let out = run(&["doctor", "--fix"]);
    assert_ok(&out);
    assert!(testing::is_private(&vault_file));
}

// ─── CLI & TUI audit fixes (section 6) ─────────────────────

fn json_of(out: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(out)).unwrap_or_else(|e| panic!("not JSON ({e}): {}", stdout(out)))
}

#[test]
fn add_accepts_positional_key_and_stdin_value_without_argv_secret() {
    let env = VaultlyEnv::new();
    init(&env);
    // Positional key, value on stdin: the value never appears on argv.
    let out = run_stdin(&["add", "app", "TOKEN", "--value-stdin"], SECRET);
    assert_ok(&out);
    assert_eq!(stdout(&run(&["get", "app", "TOKEN"])).trim(), SECRET);
    // -k stays an accepted alias; argv values still work but are warned about.
    let out = run(&["add", "app", "-k", "OTHER", "-v", "argv-value-123"]);
    assert_ok(&out);
    assert!(stderr(&out).contains("shell history"), "{}", stderr(&out));
    // Without a terminal and without --value-stdin there is no value source.
    assert_fails(&run_stdin(&["add", "app", "EMPTY"], ""));
    assert_fails(&run_stdin(&["add", "app", "EMPTY", "--value-stdin"], "\n"));
    assert!(!stdout(&run(&["list", "app"])).contains("EMPTY"));
}

#[test]
fn rotate_never_creates_keys_and_keeps_the_lifetime() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&[
        "add",
        "rot",
        "-k",
        "LIVE",
        "-v",
        "old-value-12345",
        "--ttl",
        "86400",
    ]));

    // A misspelled key is an error and nothing is created.
    let out = run(&["rotate", "rot", "LIEV"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("--create"), "{}", stderr(&out));
    assert!(!stdout(&run(&["list", "rot"])).contains("LIEV"));
    assert_fails(&run(&["rotate", "no-such-vault", "LIVE"]));
    assert!(!stdout(&run(&["list"])).contains("no-such-vault"));
    assert_ok(&run(&["rotate", "rot", "NEWKEY", "--create"]));
    assert!(stdout(&run(&["list", "rot"])).contains("NEWKEY"));

    // The one-day lifetime is carried forward instead of being erased.
    let out = run(&["rotate", "rot", "LIVE"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("expires"), "{}", stdout(&out));
    let rows = json_of(&run(&["expire", "--days", "2", "--json"]));
    assert!(
        rows["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["key"] == "LIVE"),
        "{rows}"
    );
    // The previous value is kept in history.
    let history = json_of(&run(&["history", "rot", "LIVE", "--json"]));
    assert_eq!(history.as_array().unwrap().len(), 1, "{history}");

    // A backdated expiry has no lifetime to carry: the owner must choose.
    assert_ok(&run(&[
        "add",
        "rot",
        "-k",
        "OLD",
        "-v",
        "v-123",
        "--expires",
        "2000-01-01T00:00:00Z",
    ]));
    let out = run(&["rotate", "rot", "--expired"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("--no-expiry"), "{}", stderr(&out));

    // Out-of-range TTLs and lengths are rejected without a panic.
    assert_fails(&run(&[
        "rotate",
        "rot",
        "LIVE",
        "--ttl",
        "18446744073709551615",
    ]));
    assert_fails(&run(&["rotate", "rot", "LIVE", "--length", "4"]));
    assert_fails(&run(&["expire", "--days", "99999999999"]));
    assert_fails(&run(&["gen", "--length", "8"]));
    // Symbol mode only adds URL-unreserved characters.
    let out = run(&["gen", "--length", "256", "--symbols"]);
    assert_ok(&out);
    assert!(stdout(&out)
        .trim()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)));
}

#[test]
fn export_is_private_and_never_overwrites_without_force() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "exp", "-k", "TOKEN", "-v", SECRET]));
    let path = env.dir().join("plain.env");
    let path_str = path.to_str().unwrap();

    let out = run_stdin(&["export", "exp", path_str], "y\n");
    assert_ok(&out);
    let how = match cfg!(windows) {
        true => "(only you have access)",
        false => "(mode 0600)",
    };
    assert!(stdout(&out).contains(how), "{}", stdout(&out));
    assert!(testing::is_private(&path));
    // The confirmation prompt goes to stderr, never into the data stream.
    assert!(!stdout(&out).contains("PLAINTEXT"), "{}", stdout(&out));

    // An existing file is refused unless --force, which replaces it atomically.
    std::fs::write(&path, "keep-me").unwrap();
    assert_fails(&run_stdin(&["export", "exp", path_str], "y\n"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep-me");
    assert_ok(&run_stdin(&["export", "exp", path_str, "--force"], "y\n"));
    assert!(std::fs::read_to_string(&path).unwrap().contains("TOKEN="));

    // A planted symlink is never followed.
    let victim = env.dir().join("victim.txt");
    std::fs::write(&victim, "victim").unwrap();
    let link = env.dir().join("link.env");
    testing::symlink(&victim, &link);
    assert_fails(&run_stdin(
        &["export", "exp", link.to_str().unwrap()],
        "y\n",
    ));
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "victim");
}

#[test]
fn import_parses_dotenv_json_and_csv_strictly() {
    let env = VaultlyEnv::new();
    init(&env);
    let pem = "-----BEGIN KEY-----\nline=one\nline two\n-----END KEY-----";
    // The PEM body spans several lines inside double quotes.
    let dotenv =
        format!("export PEM=\"{pem}\"\nPLAIN=value # a comment\nESC=\"a\\nb\"\nSINGLE='x # y'\n");
    let file = env.dir().join("multi.env");
    std::fs::write(&file, dotenv).unwrap();
    assert_ok(&run(&["import", file.to_str().unwrap(), "--vault", "imp"]));
    assert_eq!(stdout(&run(&["get", "imp", "PEM"])).trim_end(), pem);
    assert_eq!(stdout(&run(&["get", "imp", "PLAIN"])).trim(), "value");
    assert_eq!(stdout(&run(&["get", "imp", "ESC"])).trim_end(), "a\nb");
    assert_eq!(stdout(&run(&["get", "imp", "SINGLE"])).trim(), "x # y");
    // No key was invented from a line inside the PEM body.
    let keys = stdout(&run(&["list", "imp"]));
    assert!(!keys.contains("line"), "{keys}");

    // Unparseable lines are rejected by number, without echoing content.
    let bad = env.dir().join("bad.env");
    std::fs::write(&bad, "GOOD=1\nsecret-fragment-without-separator\n").unwrap();
    let out = run(&["import", bad.to_str().unwrap(), "--vault", "imp2"]);
    assert_fails(&out);
    assert!(stderr(&out).contains("line 2"), "{}", stderr(&out));
    assert!(
        !stderr(&out).contains("secret-fragment"),
        "{}",
        stderr(&out)
    );

    // Duplicate JSON keys are caught instead of silently collapsed.
    let dup = env.dir().join("dup.json");
    std::fs::write(&dup, r#"{"A":"1","A":"2"}"#).unwrap();
    assert_fails(&run(&["import", dup.to_str().unwrap(), "--vault", "imp3"]));

    // CSV header rows are skipped and quoted values unquoted; a skipped
    // line makes --delete-after refuse before anything is imported.
    let csv = env.dir().join("keys.csv");
    std::fs::write(&csv, "key,value\nQUOTED,\"a,\"\"b\"\"\"\n").unwrap();
    let out = run(&[
        "import",
        csv.to_str().unwrap(),
        "--vault",
        "imp4",
        "--delete-after",
    ]);
    assert_fails(&out);
    assert!(csv.exists());
    assert_ok(&run(&["import", csv.to_str().unwrap(), "--vault", "imp4"]));
    assert_eq!(stdout(&run(&["get", "imp4", "QUOTED"])).trim(), "a,\"b\"");

    // Re-importing a changed value keeps the old one in history.
    let first = env.dir().join("first.env");
    std::fs::write(&first, "PLAIN=changed\n").unwrap();
    let out = run(&["import", first.to_str().unwrap(), "--vault", "imp"]);
    assert_ok(&out);
    assert!(stdout(&out).contains("history"), "{}", stdout(&out));
    let history = json_of(&run(&["history", "imp", "PLAIN", "--json"]));
    assert_eq!(history.as_array().unwrap().len(), 1, "{history}");

    // --delete-after overwrites and removes a regular file, but never
    // follows a symlink (and then exits non-zero).
    let gone = env.dir().join("gone.env");
    std::fs::write(&gone, "GONE=1\n").unwrap();
    assert_ok(&run(&[
        "import",
        gone.to_str().unwrap(),
        "--vault",
        "imp5",
        "--delete-after",
    ]));
    assert!(!gone.exists());
    let target = env.dir().join("target.env");
    std::fs::write(&target, "LINKED=1\n").unwrap();
    let link = env.dir().join("link.env");
    testing::symlink(&target, &link);
    assert_fails(&run(&[
        "import",
        link.to_str().unwrap(),
        "--vault",
        "imp6",
        "--delete-after",
    ]));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "LINKED=1\n");
}

#[test]
fn encrypted_import_honors_dry_run_and_keeps_expiry() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&[
        "add",
        "src",
        "-k",
        "TTL",
        "-v",
        SECRET,
        "--expires",
        "2099-01-01T00:00:00Z",
    ]));
    let blob = env.dir().join("src.vaultly");
    let blob_str = blob.to_str().unwrap();
    assert_ok(&run(&["export", "src", blob_str, "--encrypted"]));

    let out = run(&[
        "import",
        blob_str,
        "--encrypted",
        "--dry-run",
        "--vault",
        "dst",
    ]);
    assert_ok(&out);
    assert!(stdout(&out).contains("TTL"), "{}", stdout(&out));
    assert!(!stdout(&run(&["list"])).contains("dst"), "dry run wrote");
    // --delete-after is not supported for encrypted imports: a parse error.
    let out = run(&["import", blob_str, "--encrypted", "--delete-after"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    assert_ok(&run(&["import", blob_str, "--encrypted", "--vault", "dst"]));
    let rows = json_of(&run(&["expire", "--days", "36500", "--json"]));
    assert!(
        rows["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["vault"] == "dst"
                && r["expiresAt"]
                    .as_str()
                    .is_some_and(|at| at.starts_with("2099-01-01"))),
        "{rows}"
    );
}

#[test]
fn destructive_commands_report_not_found_and_errors() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    assert_fails(&run(&["delete", "app", "MISSING"]));
    assert_fails(&run_stdin(&["delete", "nope"], "y\n"));
    assert_fails(&run_stdin(&["cf", "remove", "nope"], "y\n"));
    assert_fails(&run(&["trash", "purge", "app", "--yes"]));

    // A whole-vault delete keeps an encrypted recovery copy.
    assert_ok(&run_stdin(&["delete", "app"], "y\n"));
    let kept: Vec<_> = std::fs::read_dir(env.dir().join("deleted-vaults"))
        .unwrap()
        .flatten()
        .collect();
    assert_eq!(kept.len(), 1);
    assert!(!std::fs::read_to_string(kept[0].path())
        .unwrap()
        .contains(SECRET));

    // It comes back with its values, and the store still trusts its files.
    assert_fails(&run(&["trash", "restore", "never-existed"]));
    assert!(stdout(&run(&["trash", "list"])).contains("app"));
    assert_ok(&run(&["trash", "restore", "app"]));
    assert_eq!(stdout(&run(&["get", "app", "TOKEN"])).trim(), SECRET);
    assert_ok(&run(&["integrity"]));
    assert_eq!(
        std::fs::read_dir(env.dir().join("deleted-vaults"))
            .unwrap()
            .count(),
        0
    );
    // A vault that exists is never replaced by an old copy.
    assert_ok(&run_stdin(&["delete", "app"], "y\n"));
    assert_ok(&run(&["add", "app", "-k", "NEWER", "-v", SECRET]));
    let refused = run(&["trash", "restore", "app"]);
    assert_fails(&refused);
    assert!(stderr(&refused).contains("exists"), "{}", stderr(&refused));
}

#[test]
fn read_only_commands_offer_json_and_report_unreadable_vaults() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "good", "-k", "TOKEN", "-v", SECRET]));
    assert_ok(&run(&["delete", "good", "TOKEN"]));
    assert_ok(&run(&["add", "good", "-k", "KEPT", "-v", SECRET]));

    let inspect = json_of(&run(&["inspect", "good", "--json"]));
    assert_eq!(inspect["keys"], serde_json::json!(["KEPT"]));
    let stats = json_of(&run(&["stats", "--json"]));
    assert_eq!(stats["keyCount"], 1);
    let status = json_of(&run(&["status", "--json"]));
    assert_eq!(status["errors"], serde_json::json!([]));
    let trash = json_of(&run(&["trash", "list", "--json"]));
    assert_eq!(trash["vaults"][0]["items"][0]["key"], "TOKEN");
    let restored = json_of(&run(&["trash", "restore", "good", "TOKEN", "--json"]));
    assert_eq!(restored["status"], "restored");
    assert!(json_of(&run(&["cf", "list", "--json"]))["accounts"].is_array());
    for out in [&run(&["stats", "--json"]), &run(&["status", "--json"])] {
        assert!(!stdout(out).contains(SECRET));
    }

    // A vault that cannot be decrypted is reported, not silently skipped.
    std::fs::write(
        env.dir().join("vaults/broken.vault"),
        "{\"not\":\"a vault\"}",
    )
    .unwrap();
    for args in [
        &["expire", "--json"][..],
        &["stats", "--json"][..],
        &["status", "--json"][..],
    ] {
        let out = run(args);
        assert_fails(&out);
        let body = json_of(&out);
        assert_eq!(body["errors"][0]["vault"], "broken", "{args:?}: {body}");
    }
}

#[test]
fn audit_shows_newest_entries_and_validates_after() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "FIRST_KEY", "-v", SECRET]));
    assert_ok(&run(&["add", "app", "-k", "LAST_KEY", "-v", SECRET]));
    assert_ok(&run(&["add", "app-other", "-k", "OTHER_KEY", "-v", SECRET]));

    // `-n 1` keeps the newest match. The vault filter is an exact match on
    // the structured `vault` field: 'app' never matches 'app-other'.
    let body = json_of(&run(&["audit", "-n", "1", "--vault", "app", "--json"]));
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["vault"], "app");
    assert!(entries[0]["detail"].as_str().unwrap().contains("LAST_KEY"));
    let partial = json_of(&run(&["audit", "--vault", "ap", "--json"]));
    assert!(partial["entries"].as_array().unwrap().is_empty());
    let all = json_of(&run(&["audit", "-n", "0", "--json"]));
    assert!(all["entries"].as_array().unwrap().len() > 2);
    let out = run(&["audit", "--after", "yesterday"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let none = json_of(&run(&[
        "audit",
        "--after",
        "2999-01-01T00:00:00Z",
        "--json",
    ]));
    assert!(none["entries"].as_array().unwrap().is_empty());

    // Tampering always warns; only --verify fails.
    let path = env.dir().join("audit.log");
    let raw = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, raw.replacen("INIT", "INIX", 1)).unwrap();
    let out = run(&["audit"]);
    assert_ok(&out);
    assert!(stderr(&out).contains("tampered"), "{}", stderr(&out));
    assert_fails(&run(&["audit", "--verify"]));
}

#[test]
fn flags_are_global_and_contradictions_fail_at_parse_time() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    // --no-color is accepted after the subcommand; -q drops decoration.
    let out = run(&["list", "--no-color", "-q"]);
    assert_ok(&out);
    assert!(!stdout(&out).contains("Vaults:"), "{}", stdout(&out));
    assert!(stdout(&out).contains("app"));

    for args in [
        &["cf", "secrets", "demo", "worker", "--list", "--delete", "K"][..],
        &["cf", "secrets", "demo", "worker", "--value", "x"][..],
        &["cf", "secrets", "demo", "worker"][..],
        &[
            "platform",
            "login",
            "--url",
            "https://x.example",
            "--token",
            "t",
            "--token-stdin",
        ][..],
        &["rotate", "app", "TOKEN", "--expired"][..],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains("panicked"));
    }
}

#[test]
fn owner_prompts_go_to_stderr() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let out = run_stdin(&["trash", "purge", "app"], "n\n");
    assert!(stderr(&out).contains("[y/N]"), "{}", stderr(&out));
    assert!(!stdout(&out).contains("[y/N]"), "{}", stdout(&out));
}

#[test]
fn init_reset_needs_typed_confirmation_and_spares_unknown_files() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let dir = env.dir().to_str().unwrap().to_string();

    // A wrong typed confirmation deletes nothing.
    assert_fails(&run_stdin(&["init"], "y\nnot-the-dir\n"));
    assert!(env.dir().join("vaults/app.vault").exists());

    // Unknown files in the directory make the reset refuse.
    std::fs::write(env.dir().join("notes.txt"), "mine").unwrap();
    let out = run_stdin(&["init"], &format!("y\n{dir}\n"));
    assert_fails(&out);
    assert!(stderr(&out).contains("notes.txt"), "{}", stderr(&out));
    assert!(env.dir().join("vaults/app.vault").exists());

    // With only Vaultly's own files, the reset starts over. That includes what
    // a store collects when an owner and an agent use it.
    std::fs::remove_file(env.dir().join("notes.txt")).unwrap();
    assert_ok(&run(&["policy", "grant", "mcp-agent", "--op", "deploy"]));
    assert_ok(&run_as_agent(&["list", "app"]));
    std::fs::write(env.dir().join("executable-pins.json"), "{}").unwrap();
    let export = env.dir().join("exports/app.vaultly");
    std::fs::create_dir(env.dir().join("exports")).unwrap();
    std::fs::write(&export, "encrypted").unwrap();
    let used = env.dir().join("rate-limit.json");
    let policy = || std::fs::read_to_string(env.dir().join("agent-policy.json")).unwrap();
    assert!(used.exists());
    assert!(policy().contains("deploy"), "{}", policy());
    let out = run_stdin(&["init"], &format!("y\n{dir}\n"));
    assert_ok(&out);
    assert!(!env.dir().join("vaults/app.vault").exists());
    assert!(!used.exists());
    // No grant survives: the new store has its own policy, under its own key.
    assert!(!policy().contains("deploy"), "{}", policy());
    assert_eq!(agent_may(env.dir(), "write"), (true, "agent_grant".into()));
    assert_eq!(
        agent_may(env.dir(), "delete"),
        (false, "not_granted".into())
    );
    assert!(export.exists());
    assert!(!stdout(&out).contains("NEVER stored"), "{}", stdout(&out));
}

#[test]
fn init_reset_runs_under_the_store_lock() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let dir = env.dir().to_str().unwrap().to_string();
    // Another process holds the store lock (a write in progress): the reset
    // waits for it, gives up, and deletes nothing.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(env.dir().join(".write.lock"))
        .unwrap();
    platform::lock(&lock).unwrap();
    let out = run_stdin(&["init"], &format!("y\n{dir}\n"));
    assert_fails(&out);
    assert!(stderr(&out).contains("busy"), "{}", stderr(&out));
    assert!(env.dir().join("vaults/app.vault").exists());
    drop(lock);
    // Released: the reset proceeds and keeps the lock file itself.
    let out = run_stdin(&["init"], &format!("y\n{dir}\n"));
    assert_ok(&out);
    assert!(!env.dir().join("vaults/app.vault").exists());
    assert!(env.dir().join(".write.lock").exists());
}

#[test]
fn kill_points_to_the_real_recovery_procedure() {
    let env = VaultlyEnv::new();
    init(&env);
    let out = run_stdin(&["kill"], "y\n");
    assert_ok(&out);
    let text = stdout(&out);
    assert!(text.contains("vaultly unlock"), "{text}");
    assert!(!text.contains("re-enable: vaultly init"), "{text}");
}

#[test]
fn mcp_install_preview_never_echoes_other_servers() {
    let env = VaultlyEnv::new();
    let path = env.dir().join("client.json");
    std::fs::write(
        &path,
        r#"{"mcpServers":{"other":{"command":"x","env":{"API_TOKEN":"other-server-token-123"}}}}"#,
    )
    .unwrap();
    let out = run(&["mcp", "install", "--path", path.to_str().unwrap()]);
    assert_ok(&out);
    assert!(stdout(&out).contains("\"vaultly\""), "{}", stdout(&out));
    assert!(!stdout(&out).contains("other-server-token-123"));
}

#[test]
fn doctor_checks_every_store_path_and_survives_an_unsafe_policy() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let config = env.dir().join("config.json");
    testing::expose(&config);
    let policy = env.dir().join("agent-policy.json");
    std::fs::write(&policy, "{}").unwrap();
    testing::expose(&policy);

    let out = run(&["doctor", "--json"]);
    assert_fails(&out);
    let findings = json_of(&out);
    let text = findings.to_string();
    assert!(text.contains("config.json"), "{text}");
    assert!(text.contains("\"policy\""), "{text}");

    assert_ok(&run(&["doctor", "--fix"]));
    assert!(testing::is_private(&config));
    assert!(testing::is_private(&policy));
}

#[test]
fn platform_logout_removes_a_legacy_token_file() {
    let env = VaultlyEnv::new();
    init(&env);
    let config = env.dir().join("platform.json");
    std::fs::write(&config, r#"{"url":"https://p.example","token":"legacy"}"#).unwrap();
    // The isolated store's credential store is inert: nothing to delete
    // there, and logout must still remove the file.
    assert_ok(&run(&["platform", "logout"]));
    assert!(!config.exists());
}

/// Whether the program is still running.
fn runs(pid: &str) -> bool {
    if cfg!(windows) {
        let list = Command::new("tasklist")
            .args(["/NH", "/FI", &format!("PID eq {pid}")])
            .output()
            .unwrap();
        return stdout(&list).contains(pid);
    }
    let found = Command::new("kill").args(["-0", pid]).output().unwrap();
    // A zombie awaiting its new parent's reap also counts as stopped.
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    found.status.success() && !state.contains(") Z")
}

/// Start `vaultly run` with a child that waits, let `stop` end Vaultly, and
/// check that the child is gone too. Returns the exit code of Vaultly.
fn end_a_run(stop: fn(&mut std::process::Child)) -> Option<i32> {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    let pidfile = env.dir().join("child.pid");
    let script = match cfg!(windows) {
        // Git's shell has numbers of its own for programs.
        true => format!("cat /proc/$$/winpid > '{}'; sleep 30; :", pidfile.display()),
        false => format!("echo $$ > '{}'; exec sleep 30", pidfile.display()),
    };
    let mut command = bin();
    testing::interruptible(&mut command);
    let mut child = command
        .env(
            "VAULTLY_TRUSTED_PATH",
            std::env::join_paths(platform::shell_tool_dirs()).unwrap(),
        )
        .args(["run", "app", "--timeout", "60000", "sh", "-c", &script])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Unlocking is deliberately slow (Argon2), so allow for a loaded machine.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    let pid = loop {
        let text = std::fs::read_to_string(&pidfile).unwrap_or_default();
        if text.ends_with('\n') {
            break text.trim().to_string();
        }
        if child.try_wait().unwrap().is_some() {
            let out = child.wait_with_output().unwrap();
            panic!("vaultly run exited early: {}", stderr(&out));
        }
        assert!(std::time::Instant::now() < deadline, "child never started");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert!(runs(&pid));
    stop(&mut child);
    let status = child.wait().unwrap();
    let gone = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while runs(&pid) {
        assert!(
            std::time::Instant::now() < gone,
            "child {pid} outlived vaultly"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    status.code()
}

#[test]
fn interrupted_run_stops_its_credentialed_child() {
    let code = end_a_run(|vaultly| testing::interrupt(vaultly.id()));
    assert_eq!(code, Some(if cfg!(windows) { 130 } else { 143 }));
}

/// The job object ends the child when nothing of Vaultly is left to do it.
#[cfg(windows)]
#[test]
fn a_killed_run_takes_its_credentialed_child_along() {
    end_a_run(|vaultly| vaultly.kill().unwrap());
}

#[test]
fn human_audit_display_is_scrubbed_after_a_prompt_free_unlock() {
    let env = VaultlyEnv::new();
    init(&env);
    assert_ok(&run(&["add", "app", "-k", "TOKEN", "-v", SECRET]));
    // A line that reached the log unscrubbed (e.g. written while locked).
    let path = env.dir().join("audit.log");
    let mut raw = std::fs::read_to_string(&path).unwrap();
    raw.push_str(&format!(
        "{{\"ts\":\"2026-01-01T00:00:00.000Z\",\"action\":\"TEST\",\"detail\":\"argv carried {SECRET}\",\"caller\":\"human\"}}\n"
    ));
    std::fs::write(&path, raw).unwrap();
    for args in [
        &["audit", "-n", "0", "--json"][..],
        &["audit", "-n", "0"][..],
    ] {
        let out = run(args);
        assert_ok(&out);
        assert!(stdout(&out).contains("argv carried"), "{}", stdout(&out));
        assert!(!stdout(&out).contains(SECRET), "{}", stdout(&out));
    }
}

#[test]
fn owner_pins_credential_receiving_executables() {
    let env = VaultlyEnv::new();
    init(&env);
    let bindir = env.dir().join("fakebin");
    std::fs::create_dir_all(&bindir).unwrap();
    let gh = bindir.join("vaultly-test-tool");
    testing::write_script(&gh, "exit 0");
    let mut trusted = platform::shell_tool_dirs();
    trusted.insert(0, bindir);
    let trusted = std::env::join_paths(trusted).unwrap();
    let pin = |args: &[&str]| {
        bin()
            .env("VAULTLY_TRUSTED_PATH", &trusted)
            .args(args)
            .output()
            .expect("spawn vaultly")
    };
    let out = pin(&["target", "pin", "vaultly-test-tool", "--json"]);
    assert_ok(&out);
    let body = json_of(&out);
    let names: Vec<&str> = body["pinned"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["command"].as_str())
        .collect();
    assert!(
        names.contains(&"vaultly-test-tool") && names.contains(&"sh"),
        "{body}"
    );
    assert!(env.dir().join("executable-pins.json").exists());

    let show = |expected: &str| {
        let body = json_of(&pin(&[
            "target",
            "pin",
            "--show",
            "vaultly-test-tool",
            "--json",
        ]));
        let gh_row = body["pins"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["command"] == "vaultly-test-tool")
            .cloned()
            .unwrap();
        assert_eq!(gh_row["status"], expected, "{body}");
    };
    show("match");
    std::fs::write(&gh, "#!/bin/sh\nexit 1\n").unwrap();
    show("mismatch");
}
