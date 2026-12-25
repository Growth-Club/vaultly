//! Owner commands at a real (pseudo) terminal, in the configuration people
//! install: no test hook, the master password typed when asked.
//!
//! Each test uses its own temporary store. The OS credential store is never
//! touched: a custom store without `VAULTLY_ALLOW_KEYCHAIN` ignores it.
#![cfg(unix)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vaultly_core::approval::{ApprovalStatus, OperationScope};
use vaultly_core::engine::ApprovalRequested;
use vaultly_core::sandbox::secret_values;
use vaultly_core::{CallerContext, VaultEngine};

const PASSWORD: &str = "owner-terminal-password";
const TYPED: &str = "owner-terminal-password\n";
const VAULT: &str = "app";

/// A store with one request by `mcp-agent` to export the vault.
fn store_with_request() -> (TempDir, String) {
    let dir = tempfile::tempdir().expect("make tempdir");
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    engine.store().init_vault(PASSWORD).expect("init");
    engine.unlock(PASSWORD).expect("unlock");
    engine
        .add_secret(VAULT, "KEY", "terminal-marker", CallerContext::owner())
        .expect("seed secret");
    let id = ask_to_export(&mut engine, VAULT);
    (dir, id)
}

/// File a request by `mcp-agent`; returns its id.
fn ask_to_export(engine: &mut VaultEngine, vault: &str) -> String {
    let asked = engine
        .request_approval(
            &CallerContext::agent("mcp-agent"),
            OperationScope::export_encrypted(vault),
            Some("move to the new laptop"),
        )
        .expect("file request");
    let ApprovalRequested::Pending { record, .. } = asked else {
        panic!("an export needs approval");
    };
    record.id.clone()
}

fn status(dir: &Path, id: &str) -> ApprovalStatus {
    let mut engine = VaultEngine::with_dir(None, dir.to_path_buf());
    let record = engine
        .approval(CallerContext::owner(), id)
        .expect("read request");
    record.status_at(engine.now())
}

/// The prompt shows a moment before the terminal stops echoing. A person
/// cannot type that fast; this test can.
fn wait_until_hidden(terminal: &File) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: tcgetattr fills the zeroed struct it is given.
        let echoes = unsafe {
            let mut settings: libc::termios = std::mem::zeroed();
            libc::tcgetattr(terminal.as_raw_fd(), &mut settings) != 0
                || settings.c_lflag & libc::ECHO != 0
        };
        if !echoes {
            return;
        }
        assert!(Instant::now() < deadline, "typing was never hidden");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Run `vaultly` on its own terminal. Each answer is typed, exactly as
/// given, once its prompt shows. Returns whether it succeeded and everything
/// the terminal showed. Owner commands also get the password in the
/// environment, which must never be enough for them.
fn at_terminal(dir: &Path, args: &[&str], answers: &[(&str, &str)]) -> (bool, String) {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty only writes the two descriptors; the name and the
    // settings are optional.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors were just opened and have no other owner.
    let (mut master, slave) = unsafe { (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let stream = || slave.try_clone().expect("duplicate terminal");
    // The shell holds the terminal. When the process that does ends, macOS
    // closes the terminal at once and drops what was not read yet.
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", r#""$0" "$@"; echo "[ended: $?]"; exec sleep 100"#])
        .arg(env!("CARGO_BIN_EXE_vaultly"))
        .env_clear()
        .env("VAULTLY_DIR", dir)
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("PATH", "/usr/bin:/bin")
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .env("VAULTLY_HUMAN_MODE", "1")
        .args(args)
        .stdin(stream())
        .stdout(stream())
        .stderr(stream());
    if args != ["tui"] {
        command.env("VAULTLY_MASTER_PASSWORD", PASSWORD);
    }
    // SAFETY: setsid and ioctl are async-signal-safe and touch only the child.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("spawn vaultly");
    drop(command);
    drop(slave);
    let mut shown = String::new();
    let mut answered = 0;
    let mut answers = answers.iter();
    let mut next = answers.next();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(60);
    let ok = loop {
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("still waiting for {next:?}\n{shown}");
        }
        let mut ready = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        if unsafe { libc::poll(&mut ready, 1, 1000) } == 0 {
            continue;
        }
        let n = master.read(&mut chunk).expect("read the terminal");
        assert!(n > 0, "the terminal was closed\n{shown}");
        shown.push_str(&String::from_utf8_lossy(&chunk[..n]));
        while let Some((prompt, answer)) = next {
            let Some(at) = shown[answered..].find(prompt) else {
                break;
            };
            answered += at + prompt.len();
            if prompt.contains("password") || prompt.starts_with("Value for") {
                wait_until_hidden(&master);
            }
            write!(master, "{answer}").expect("type answer");
            next = answers.next();
        }
        if let Some((before, code)) = shown.split_once("[ended: ") {
            if let Some((code, _)) = code.split_once(']') {
                let ok = code == "0";
                shown.truncate(before.len());
                break ok;
            }
        }
    };
    child.kill().expect("end the shell");
    child.wait().expect("wait for the shell");
    assert!(next.is_none(), "never asked for {next:?}\n{shown}");
    for hidden in [PASSWORD, "terminal-marker"] {
        assert!(!shown.contains(hidden), "'{hidden}' was shown\n{shown}");
    }
    (ok, shown)
}

#[test]
fn approving_shows_the_request_and_takes_the_typed_password() {
    let (dir, id) = store_with_request();
    let approve = ["approvals", "approve", &id];

    let (ok, shown) = at_terminal(dir.path(), &approve, &[("Master password", "a-guess\n")]);
    assert!(!ok && shown.contains("Wrong master password"), "{shown}");
    assert_eq!(status(dir.path(), &id), ApprovalStatus::Pending);

    let (ok, shown) = at_terminal(dir.path(), &approve, &[("Master password", TYPED)]);
    assert!(ok, "{shown}");
    let what = shown
        .find("Copies every value of the vault")
        .expect("side effects");
    let asked = shown.find("Master password").expect("password prompt");
    assert!(what < asked, "the request must come first\n{shown}");
    assert_eq!(status(dir.path(), &id), ApprovalStatus::Approved);
}

#[test]
fn taking_access_away_needs_a_confirmation_but_no_password() {
    let (dir, id) = store_with_request();
    let deny = ["approvals", "deny", &id, "--reason", "keep it"];
    let (ok, shown) = at_terminal(dir.path(), &deny, &[("Confirm owner operation", "n\n")]);
    assert!(!ok, "{shown}");
    assert_eq!(status(dir.path(), &id), ApprovalStatus::Pending);
    let (ok, shown) = at_terminal(dir.path(), &deny, &[("Confirm owner operation", "y\n")]);
    assert!(ok, "{shown}");
    assert_eq!(status(dir.path(), &id), ApprovalStatus::Denied);
}

#[test]
fn permission_changes_take_the_typed_password_alone() {
    let (dir, _) = store_with_request();
    let grant = ["policy", "grant", "mcp-agent", "--op", "deploy"];
    let (ok, shown) = at_terminal(dir.path(), &grant, &[("Master password", "a-guess\n")]);
    assert!(!ok, "{shown}");
    assert!(!dir.path().join("agent-policy.json").exists());
    for (args, says) in [
        (&grant[..], "Granted 'deploy'"),
        (&["agent", "block", "mcp-agent"][..], "is blocked"),
        (&["policy", "validate"][..], "blocked"),
    ] {
        let (ok, shown) = at_terminal(dir.path(), args, &[("Master password", TYPED)]);
        assert!(ok && shown.contains(says), "{args:?}\n{shown}");
    }
}

#[test]
fn the_inbox_reads_and_approves_a_request() {
    let (dir, id) = store_with_request();
    let (ok, shown) = at_terminal(
        dir.path(),
        &["tui"],
        &[
            ("Type a Vaultly command", "/vaults\r"),
            ("1 waiting for you: press a", "a"),
            ("mcp-agent wants export_encrypted on app", "y"),
            ("Copies every value of the vault", ""),
            ("Master password", TYPED),
            ("Press Enter to go back", "\n"),
            // Back in the inbox, which shows the decision.
            ("approved   mcp-agent wants export_encrypted", "h"),
            ("Vault locked. Press u", "u"),
            ("Master password", "a-guess\n"),
            ("rong master password", "u"),
            ("Master password", TYPED),
            ("app/KEY", "f"),
            ("filter:", "nothing-like-it\r"),
            ("Nothing matches the filter", "\x1b"),
            ("app/KEY", "q"),
            ("Type a Vaultly command", "\x04"),
        ],
    );
    assert!(ok, "{shown}");
    assert_eq!(status(dir.path(), &id), ApprovalStatus::Approved);
}

#[test]
fn a_new_request_shows_up_without_a_key_press() {
    let (dir, _) = store_with_request();
    let store = dir.path().to_path_buf();
    let log_size = |store: &Path| std::fs::metadata(store.join("audit.log")).unwrap().len();
    let before = log_size(&store);
    let agent = std::thread::spawn(move || {
        // The browser counts the requests, then logs that it lists vaults.
        while log_size(&store) == before {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut engine = VaultEngine::with_dir(None, store);
        engine.unlock(PASSWORD).expect("unlock");
        engine
            .add_secret("old", "KEY", "terminal-marker", CallerContext::owner())
            .expect("seed secret");
        ask_to_export(&mut engine, "old");
    });
    let (ok, shown) = at_terminal(
        dir.path(),
        &["tui"],
        &[
            ("Type a Vaultly command", "/vaults\r"),
            ("1 waiting for you", ""),
            ("\x07", ""),
            ("2 waiting for you", "q"),
            ("Type a Vaultly command", "\x04"),
        ],
    );
    agent.join().expect("agent thread");
    assert!(ok, "{shown}");
}

#[test]
fn a_used_trap_shows_up_in_the_terminal_interface() {
    let (dir, _) = store_with_request();
    let set = ["trap", "add", VAULT, "STRIPE_SECRET_KEY"];
    let (ok, shown) = at_terminal(dir.path(), &set, &[("Master password", TYPED)]);
    assert!(ok && shown.contains("is a trap now"), "{shown}");

    let store = dir.path().to_path_buf();
    let unlocks = |store: &Path| {
        let log = std::fs::read_to_string(store.join("audit.log")).expect("read log");
        log.matches("\"UNLOCK\"").count()
    };
    let before = unlocks(&store);
    let agent = std::thread::spawn(move || {
        // The browser can tell only once the owner has unlocked it.
        while unlocks(&store) == before {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut engine = VaultEngine::with_dir(None, store);
        engine.unlock(PASSWORD).expect("unlock");
        let agent = CallerContext::agent("mcp-agent");
        engine
            .delete_secret(VAULT, "STRIPE_SECRET_KEY", &agent)
            .expect("delete");
    });
    let alarm = "TRAP USED: mcp-agent called vault_delete on app/STRIPE_SECRET_KEY";
    let (ok, shown) = at_terminal(
        dir.path(),
        &["tui"],
        &[
            ("Type a Vaultly command", "/vaults\r"),
            ("Local vaults", "h"),
            ("Vault locked. Press u", "u"),
            ("Master password", TYPED),
            (alarm, "q"),
            ("Type a Vaultly command", "\x04"),
        ],
    );
    agent.join().expect("agent thread");
    assert!(ok, "{shown}");
    // The first screen says so too when the store opens without a question.
    let (ok, shown) = at_terminal(dir.path(), &["status"], &[]);
    assert!(ok && shown.contains(alarm), "{shown}");
}

#[test]
fn the_demo_needs_no_store_and_leaves_nothing_behind() {
    let dir = tempfile::tempdir().expect("make tempdir");
    let (ok, shown) = at_terminal(dir.path(), &["demo"], &[]);
    assert!(ok, "{shown}");
    for text in [
        "missing DATABASE_URL",
        "agent 'claude-code' cannot perform 'deploy'",
        "deploy acme-web-staging: succeeded (confirmed)",
        "What it does",
        "deploy acme-api: succeeded (confirmed)",
        "does not allow it: it is used",
        "the owner blocked agent 'claude-code'",
        "stored values: none found",
    ] {
        assert!(shown.contains(text), "missing '{text}'\n{shown}");
    }
    for value in secret_values() {
        assert!(!shown.contains(value), "a stored value was shown");
    }
    let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[test]
fn owner_commands_ask_for_the_password_once_and_need_no_earlier_approval() {
    let (dir, _) = store_with_request();
    let add = ["add", VAULT, "SECOND"];
    let (ok, shown) = at_terminal(dir.path(), &add, &[("Master password", "a-guess\n")]);
    assert!(!ok && shown.contains("Wrong master password"), "{shown}");
    let (ok, shown) = at_terminal(
        dir.path(),
        &add,
        &[
            ("Master password", TYPED),
            ("Value for app/SECOND", "terminal-marker\n"),
        ],
    );
    assert!(ok && shown.contains("app/SECOND saved"), "{shown}");

    // `backup` used to need an approval and then the typed password again.
    let bundle = dir.path().join("bundle");
    let backup = ["backup", bundle.to_str().unwrap()];
    let (ok, shown) = at_terminal(dir.path(), &backup, &[("Master password", TYPED)]);
    assert!(ok, "{shown}");
    assert_eq!(shown.matches("Master password").count(), 1, "{shown}");
    assert!(bundle.exists());
}

#[test]
fn status_works_for_everyone_and_while_locked() {
    let dir = tempfile::tempdir().expect("make tempdir");
    let (ok, shown) = at_terminal(dir.path(), &["status"], &[]);
    assert!(ok && shown.contains("vaultly init"), "{shown}");

    let (dir, _) = store_with_request();
    let (ok, shown) = at_terminal(dir.path(), &["status"], &[]);
    assert!(
        ok && shown.contains("1 (app)") && shown.contains("yes, without asking"),
        "{shown}"
    );
    let locked = Command::new(env!("CARGO_BIN_EXE_vaultly"))
        .env_clear()
        .env("VAULTLY_DIR", dir.path())
        .env("HOME", dir.path())
        .args(["status", "--json"])
        .output()
        .expect("run status");
    let status: serde_json::Value = serde_json::from_slice(&locked.stdout).expect("JSON");
    assert_eq!(status["unlocked"], false, "{status}");
    assert_eq!(status["expiredSecrets"], serde_json::Value::Null);
    assert_eq!(status["vaults"][0], VAULT);
}

#[test]
fn the_killswitch_stops_agents_until_the_owner_types_the_password() {
    let (dir, _) = store_with_request();
    let (ok, shown) = at_terminal(dir.path(), &["kill"], &[("[y/N]", "y\n")]);
    assert!(ok, "{shown}");
    let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
    let agent = CallerContext::agent("mcp-agent");
    assert!(engine.unlock_as(PASSWORD, &agent).is_err());

    let (ok, shown) = at_terminal(dir.path(), &["unlock"], &[("Master password", "a-guess\n")]);
    assert!(!ok, "{shown}");
    assert!(engine.unlock_as(PASSWORD, &agent).is_err());
    let (ok, shown) = at_terminal(dir.path(), &["unlock"], &[("Master password", TYPED)]);
    assert!(ok && shown.contains("open again"), "{shown}");
    engine
        .unlock_as(PASSWORD, &agent)
        .expect("agents work again");
}

#[test]
fn a_person_gets_the_client_command_and_writing_needs_a_yes() {
    let dir = tempfile::tempdir().expect("make tempdir");
    let install = ["mcp", "install", "--client", "claude-code"];
    let (ok, shown) = at_terminal(dir.path(), &install, &[]);
    assert!(ok && shown.contains("claude mcp add"), "{shown}");

    let file = dir.path().join("cursor.json");
    let write = [
        "mcp",
        "install",
        "--client",
        "cursor",
        "--write",
        "--path",
        file.to_str().unwrap(),
    ];
    let (ok, _) = at_terminal(dir.path(), &write, &[("Confirm owner operation", "n\n")]);
    assert!(!ok && !file.exists());
    let (ok, shown) = at_terminal(dir.path(), &write, &[("Confirm owner operation", "y\n")]);
    assert!(ok, "{shown}");
    assert!(std::fs::read_to_string(&file).unwrap().contains("vaultly"));
}

/// The whole way back: a backup, a lost machine, a new and empty store.
#[test]
fn a_backup_opens_on_a_new_machine_with_its_password_alone() {
    let (dir, _) = store_with_request();
    let old = dir.path();
    let file = old.join("backup.json");
    let file = file.to_str().unwrap();
    let (ok, shown) = at_terminal(old, &["backup", file], &[("Master password", TYPED)]);
    assert!(ok, "{shown}");

    // Without a store, and without writing one: is this backup any good?
    let new = tempfile::tempdir().expect("make tempdir");
    let check = ["backup", "--check", file];
    let (ok, shown) = at_terminal(new.path(), &check, &[("master password", TYPED)]);
    assert!(ok && shown.contains("intact"), "{shown}");
    let (ok, shown) = at_terminal(new.path(), &check, &[("master password", "a-guess\n")]);
    assert!(!ok && shown.contains("Wrong master password"), "{shown}");
    let damaged = new.path().join("damaged.json");
    let text = std::fs::read_to_string(file).unwrap();
    std::fs::write(&damaged, text.replacen("\"data\": \"", "\"data\": \"00", 1)).unwrap();
    let damaged = damaged.to_str().unwrap();
    let (ok, shown) = at_terminal(new.path(), &["backup", "--check", damaged], &[]);
    assert!(!ok && shown.contains("checksum"), "{shown}");
    std::fs::remove_file(damaged).unwrap();
    assert!(!new.path().join("config.json").exists());

    let restore = |password| {
        let answers = [("master password", password), ("[y/N]", "y\n")];
        at_terminal(new.path(), &["restore", file], &answers)
    };
    let (ok, shown) = restore("a-guess\n");
    assert!(!ok, "{shown}");
    assert!(!new.path().join("config.json").exists(), "{shown}");
    let (ok, shown) = restore(TYPED);
    assert!(ok && shown.contains("keychain store"), "{shown}");
    let names = |dir: &std::path::Path| {
        let mut engine = VaultEngine::with_dir(None, dir.to_path_buf());
        engine
            .unlock(PASSWORD)
            .expect("the backup's password opens it");
        engine.list_vaults(CallerContext::owner()).unwrap()
    };
    assert_eq!(names(new.path()), names(old));
    assert!(!names(old).is_empty());
}

/// Commands that change files of this user, but read no value and grant
/// nothing: a yes is enough, also before a store exists.
#[test]
fn completions_and_repairs_need_a_yes_and_nothing_else() {
    let dir = tempfile::tempdir().expect("make tempdir");
    let home = dir.path();
    let install = ["completions", "bash", "--install"];
    let (ok, shown) = at_terminal(home, &install, &[("Confirm owner operation", "n\n")]);
    assert!(!ok && shown.contains("Cancelled"), "{shown}");
    let (ok, shown) = at_terminal(home, &install, &[("Confirm owner operation", "y\n")]);
    assert!(
        ok && shown.contains("Installed bash completions"),
        "{shown}"
    );

    let (dir, _) = store_with_request();
    let config = dir.path().join("config.json");
    std::fs::set_permissions(&config, PermissionsExt::from_mode(0o644)).unwrap();
    let repair = [("Confirm owner operation", "y\n")];
    let (_, shown) = at_terminal(dir.path(), &["doctor", "--fix"], &repair);
    let mode = std::fs::metadata(&config).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "{shown}");
}

/// These commands work for agents too, and once treated the owner like one:
/// the adoption that accepts changed package files was refused by the policy.
#[test]
fn shared_commands_run_as_the_owner_after_the_typed_password() {
    let (dir, _) = store_with_request();
    let adopt = ["target", "adopt", "--vault", VAULT, "--config", "none.json"];
    let (ok, shown) = at_terminal(dir.path(), &adopt, &[("Master password", TYPED)]);
    // There is no such vault, so it ends before any provider is asked.
    assert!(!ok && !shown.contains("cannot perform"), "{shown}");

    let rotate = ["rotate", VAULT, "KEY"];
    let (ok, shown) = at_terminal(dir.path(), &rotate, &[("Master password", "a-guess\n")]);
    assert!(!ok && shown.contains("Wrong master password"), "{shown}");
    let (ok, shown) = at_terminal(dir.path(), &rotate, &[("Master password", TYPED)]);
    assert!(ok && shown.contains("app/KEY rotated"), "{shown}");
    assert_eq!(shown.matches("Master password").count(), 1, "{shown}");
}

#[test]
fn the_owner_reads_the_whole_log_and_policy_even_after_a_kill() {
    let (dir, _) = store_with_request();
    let grant = ["policy", "grant", "mcp-agent", "--op", "deploy"];
    let (ok, shown) = at_terminal(dir.path(), &grant, &[("Master password", TYPED)]);
    assert!(ok, "{shown}");
    let (ok, shown) = at_terminal(dir.path(), &["kill"], &[("[y/N]", "y\n")]);
    assert!(ok, "{shown}");
    let (ok, shown) = at_terminal(dir.path(), &["audit", "--verify"], &[]);
    assert!(
        ok && shown.contains("mcp-agent") && shown.contains("audit chain intact"),
        "{shown}"
    );
    let (ok, shown) = at_terminal(dir.path(), &["policy", "list"], &[]);
    assert!(ok && shown.contains("mcp-agent"), "{shown}");
    assert!(!shown.contains("Your identity"), "{shown}");
}

/// The password is what the owner has lost, so the typed directory decides.
#[test]
fn init_resets_a_store_whose_password_is_forgotten() {
    let (dir, _) = store_with_request();
    let store = dir.path().to_str().unwrap();
    let reset = |typed: &str| {
        let answers = [
            ("Reset everything", "y\n"),
            ("to delete every vault", typed),
        ];
        at_terminal(dir.path(), &["init"], &answers)
    };
    let vaults = || {
        let mut engine = VaultEngine::with_dir(None, dir.path().to_path_buf());
        engine.unlock(PASSWORD).expect("unlock");
        engine.list_vaults(CallerContext::owner()).unwrap()
    };
    let (ok, shown) = reset("somewhere-else\n");
    assert!(!ok && shown.contains("nothing was deleted"), "{shown}");
    assert_eq!(vaults(), [VAULT]);
    let (ok, shown) = reset(&format!("{store}\n"));
    assert!(ok && shown.contains("Vaultly initialized"), "{shown}");
    assert!(!shown.contains("Master password"), "{shown}");
    assert!(vaults().is_empty());
}

#[test]
fn accepting_changed_files_asks_for_the_password_once() {
    let (dir, _) = store_with_request();
    let accept = ["integrity", "--accept", "--confirm", "ACCEPT"];
    let (ok, shown) = at_terminal(dir.path(), &accept, &[("Master password", "a-guess\n")]);
    assert!(!ok && shown.contains("Wrong master password"), "{shown}");
    let (ok, shown) = at_terminal(dir.path(), &accept, &[("Master password", TYPED)]);
    assert!(
        ok && shown.contains("Accepted the current files"),
        "{shown}"
    );
    assert_eq!(shown.matches("Master password").count(), 1, "{shown}");
}
