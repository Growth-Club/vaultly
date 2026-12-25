//! What Windows does in its own way, checked on the compiled binary.
#![cfg(windows)]
#![allow(clippy::unwrap_used, reason = "a failed step fails the test")]

use std::os::windows::io::OwnedHandle;
use std::process::{Command, Output, Stdio};

use vaultly_core::platform::testing;

fn vaultly(dir: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultly"));
    testing::without_terminal(&mut command);
    command
        .env("VAULTLY_DIR", dir)
        .env("NO_COLOR", "1")
        .env_remove("VAULTLY_HUMAN_MODE")
        .env_remove("VAULTLY_ALLOW_NON_TTY_HUMAN")
        .stdin(Stdio::null());
    command
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The standard library takes a pipe with this name for a terminal, and any
/// program can create one.
#[test]
fn a_pipe_named_like_a_terminal_is_not_a_person() {
    use std::io::IsTerminal;
    let name = format!(
        r"\\.\pipe\msys-{:016x}-pty0-from-master",
        std::process::id()
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let _server = runtime.block_on(async {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .create(&name)
            .unwrap()
    });
    let pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&name)
        .unwrap();
    assert!(pipe.is_terminal(), "the test no longer tests anything");
    let dir = tempfile::tempdir().unwrap();
    let out = vaultly(dir.path())
        .env("VAULTLY_HUMAN_MODE", "1")
        .args(["get", "app", "KEY"])
        .stdin(OwnedHandle::from(pipe))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = stderr(&out);
    assert!(text.contains("no interactive terminal"), "{text}");
}

/// Other programs of the same user cannot open it to read its memory.
#[test]
fn the_memory_of_a_running_server_is_closed() {
    assert!(testing::can_read_memory(std::process::id()));
    let dir = tempfile::tempdir().unwrap();
    vaultly_core::vault::VaultStore::with_dir(dir.path().to_path_buf())
        .init_vault("made-up-password")
        .unwrap();
    let mut server = vaultly(dir.path())
        .arg("mcp")
        .env("VAULTLY_MASTER_PASSWORD", "made-up-password")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    // Its first answer comes after it closed itself.
    let ask = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    std::io::Write::write_all(
        server.stdin.as_mut().unwrap(),
        format!("{ask}\n").as_bytes(),
    )
    .unwrap();
    let mut answer = String::new();
    let mut stdout = std::io::BufReader::new(server.stdout.take().unwrap());
    std::io::BufRead::read_line(&mut stdout, &mut answer).unwrap();
    assert!(answer.contains("serverInfo"), "{answer}");
    let open = testing::can_read_memory(server.id());
    server.kill().unwrap();
    server.wait().unwrap();
    assert!(!open);
}

#[test]
fn what_needs_unix_says_so() {
    let dir = tempfile::tempdir().unwrap();
    for args in [&["tui"][..], &["broker", "connect", "--socket", "x"][..]] {
        let out = vaultly(dir.path()).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        let text = stderr(&out);
        assert!(text.contains("does not run on Windows"), "{args:?}: {text}");
    }
}
