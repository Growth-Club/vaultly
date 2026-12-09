//! Owner pins for credential-receiving executables.
//!
//! Vaultly hands scoped credentials to a few programs it resolves itself:
//! `npm`/`npx` (Worker deploy and maintenance scripts, with the Cloudflare
//! token in their environment), their `#!` interpreter (`node`), and `gh`
//! (the vault value on stdin for `github_secret_sync`). Resolution only
//! searches trusted directories, but a binary there can still be replaced by
//! any process running as the owner (nvm, volta and `~/.local/bin` installs
//! are owned by the user). The owner therefore records, in human mode, the
//! canonical path and SHA-256 of each such program; agent-mode spawns are
//! refused when the resolved program no longer matches its pin.
//!
//! The pin file (`executable-pins.json` in the store directory) is sealed
//! with an HMAC keyed from the vault key, so a same-user process cannot
//! re-pin its own binary without the master key. A missing pin only warns
//! (and is audited), so existing setups keep working; a mismatch or a bad
//! seal refuses.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VaultError};

/// HMAC purpose label of the pin file seal.
pub const PINS_MAC_PURPOSE: &str = "executable-pins";
/// File name in the store directory.
pub const PINS_FILE: &str = "executable-pins.json";
/// Commands pinned by `vaultly target pin` when none are named.
pub const DEFAULT_PINNED_COMMANDS: &[&str] = &["npm", "npx", "gh"];
/// Largest executable Vaultly hashes for a pin.
const MAX_PINNED_BYTES: u64 = 512 * 1024 * 1024;

/// New pins, and the commands that could not be pinned (with the reason).
pub type PinOutcome = (Vec<ExecutablePin>, Vec<(String, String)>);

/// One pinned program: the command name it is resolved by, its canonical
/// path and the SHA-256 of its content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutablePin {
    pub command: String,
    pub path: String,
    pub sha256: String,
    pub pinned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PinFile {
    version: u32,
    pins: Vec<ExecutablePin>,
    #[serde(default)]
    mac: String,
}

/// The pin file as read from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinSet {
    /// No pin file: nothing has been pinned yet.
    Absent,
    /// A pin file whose seal verifies under the current vault key.
    Sealed(Vec<ExecutablePin>),
    /// A pin file that does not parse or whose seal does not verify (edited
    /// by something without the master key, or sealed under an old key).
    Invalid,
}

pub fn pins_path(store_dir: &Path) -> PathBuf {
    store_dir.join(PINS_FILE)
}

fn sealed_bytes(pins: &[ExecutablePin]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(pins)?)
}

/// Read and verify the pin file under `vault_key`.
pub fn load(store_dir: &Path, vault_key: &[u8]) -> Result<PinSet> {
    let raw = match fs::read(pins_path(store_dir)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(PinSet::Absent),
        Err(e) => return Err(e.into()),
    };
    let Ok(file) = serde_json::from_slice::<PinFile>(&raw) else {
        return Ok(PinSet::Invalid);
    };
    let data = sealed_bytes(&file.pins)?;
    if file.version != 1
        || !crate::policy::verify_owner_mac(vault_key, PINS_MAC_PURPOSE, &data, &file.mac)
    {
        return Ok(PinSet::Invalid);
    }
    Ok(PinSet::Sealed(file.pins))
}

/// Seal `pins` under `vault_key` and write the pin file (0600, atomic).
pub fn save(store_dir: &Path, vault_key: &[u8], pins: &[ExecutablePin]) -> Result<()> {
    let data = sealed_bytes(pins)?;
    let file = PinFile {
        version: 1,
        pins: pins.to_vec(),
        mac: crate::policy::owner_mac(vault_key, PINS_MAC_PURPOSE, &data),
    };
    crate::policy::write_private_atomic(
        &pins_path(store_dir),
        serde_json::to_string_pretty(&file)?.as_bytes(),
    )
}

/// Re-seal a pin file that verifies under `old_key` with `new_key` (master
/// password change). Returns `false` when there was nothing valid to re-seal.
pub fn reseal(store_dir: &Path, old_key: &[u8], new_key: &[u8]) -> Result<bool> {
    match load(store_dir, old_key)? {
        PinSet::Sealed(pins) => {
            save(store_dir, new_key, &pins)?;
            Ok(true)
        }
        PinSet::Absent | PinSet::Invalid => Ok(false),
    }
}

/// Canonical path and SHA-256 of the program at `path` (symlinks followed).
pub fn fingerprint(path: &Path) -> Result<(PathBuf, String)> {
    use std::io::Read as _;
    let canonical = fs::canonicalize(path)?;
    let file = fs::File::open(&canonical)?;
    let mut hasher = Sha256::new();
    let mut reader = file.take(MAX_PINNED_BYTES + 1);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    if total > MAX_PINNED_BYTES {
        return Err(VaultError::Policy(format!(
            "executable '{}' is too large to pin",
            canonical.display()
        )));
    }
    Ok((canonical, hex::encode(hasher.finalize())))
}

/// The interpreter named by a `#!` line at the start of `path`: the command
/// to resolve through `PATH` (for `#!/usr/bin/env [-S] name`) or an
/// absolute path. `None` for binaries and unreadable files.
pub fn shebang_interpreter(path: &Path) -> Option<Shebang> {
    use std::io::Read as _;
    let mut head = [0u8; 256];
    let mut file = fs::File::open(path).ok()?;
    let n = file.read(&mut head).ok()?;
    parse_shebang(&head[..n])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shebang {
    /// `#!/usr/bin/env node`: resolved through the child's `PATH`.
    Command(String),
    /// `#!/usr/bin/node`.
    Path(PathBuf),
}

pub fn parse_shebang(head: &[u8]) -> Option<Shebang> {
    let rest = head.strip_prefix(b"#!")?;
    let line = rest.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?.trim();
    let mut words = line.split_whitespace();
    let program = words.next()?;
    let is_env = Path::new(program).file_name().and_then(|n| n.to_str()) == Some("env");
    if !is_env {
        return Some(Shebang::Path(PathBuf::from(program)));
    }
    // `env -S node --flags` and `env NAME=value node`: the first word that is
    // neither an option nor an assignment is the command.
    words
        .find(|w| !w.starts_with('-') && !w.contains('='))
        .map(|w| Shebang::Command(w.to_string()))
}

/// A resolved program compared with its pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    Match,
    /// No pin for this command.
    Unpinned,
    /// Path or content differs from the pin.
    Mismatch {
        pinned_path: String,
        pinned_sha256: String,
        path: String,
        sha256: String,
    },
}

/// Compare one resolved program (`command` resolved to canonical `path`
/// with content hash `sha256`) against the sealed pins.
pub fn check(pins: &[ExecutablePin], command: &str, path: &Path, sha256: &str) -> PinStatus {
    let path = path.to_string_lossy();
    match pins.iter().find(|pin| pin.command == command) {
        None => PinStatus::Unpinned,
        Some(pin) if pin.path == path && pin.sha256 == sha256 => PinStatus::Match,
        Some(pin) => PinStatus::Mismatch {
            pinned_path: pin.path.clone(),
            pinned_sha256: pin.sha256.clone(),
            path: path.to_string(),
            sha256: sha256.to_string(),
        },
    }
}

/// Insert or replace the pin for each command, keeping the others.
pub fn merge(existing: Vec<ExecutablePin>, new: Vec<ExecutablePin>) -> Vec<ExecutablePin> {
    let mut out: Vec<ExecutablePin> = existing
        .into_iter()
        .filter(|pin| !new.iter().any(|n| n.command == pin.command))
        .collect();
    out.extend(new);
    out.sort_by(|a, b| a.command.cmp(&b.command));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(command: &str, path: &str, sha: &str) -> ExecutablePin {
        ExecutablePin {
            command: command.into(),
            path: path.into(),
            sha256: sha.into(),
            pinned_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn shebangs_are_parsed() {
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env node\nrequire('x')"),
            Some(Shebang::Command("node".into()))
        );
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env -S node --no-warnings\n"),
            Some(Shebang::Command("node".into()))
        );
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env NODE_ENV=x node\n"),
            Some(Shebang::Command("node".into()))
        );
        assert_eq!(
            parse_shebang(b"#! /opt/node/bin/node\n"),
            Some(Shebang::Path("/opt/node/bin/node".into()))
        );
        assert_eq!(parse_shebang(b"\x7fELF\x02\x01"), None);
        assert_eq!(parse_shebang(b"#!/usr/bin/env\n"), None);
    }

    #[test]
    fn seal_round_trips_and_detects_edits_and_wrong_keys() {
        let dir = tempfile::tempdir().unwrap();
        let key = [7u8; 32];
        assert_eq!(load(dir.path(), &key).unwrap(), PinSet::Absent);
        let pins = vec![pin("npm", "/usr/lib/npm-cli.js", "aa")];
        save(dir.path(), &key, &pins).unwrap();
        assert_eq!(
            load(dir.path(), &key).unwrap(),
            PinSet::Sealed(pins.clone())
        );
        assert_eq!(load(dir.path(), &[8u8; 32]).unwrap(), PinSet::Invalid);

        // A same-user edit (re-pointing npm at another binary) breaks the seal.
        let raw = fs::read_to_string(pins_path(dir.path())).unwrap();
        fs::write(
            pins_path(dir.path()),
            raw.replace("/usr/lib/npm-cli.js", "/tmp/evil"),
        )
        .unwrap();
        assert_eq!(load(dir.path(), &key).unwrap(), PinSet::Invalid);
        fs::write(pins_path(dir.path()), "not json").unwrap();
        assert_eq!(load(dir.path(), &key).unwrap(), PinSet::Invalid);

        // Rekey: a valid file is re-sealed under the new key.
        save(dir.path(), &key, &pins).unwrap();
        assert!(reseal(dir.path(), &key, &[9u8; 32]).unwrap());
        assert_eq!(load(dir.path(), &[9u8; 32]).unwrap(), PinSet::Sealed(pins));
        assert_eq!(load(dir.path(), &key).unwrap(), PinSet::Invalid);
    }

    #[test]
    fn check_and_merge() {
        let pins = vec![pin("npm", "/a/npm", "11"), pin("gh", "/a/gh", "22")];
        assert_eq!(
            check(&pins, "npm", Path::new("/a/npm"), "11"),
            PinStatus::Match
        );
        assert_eq!(
            check(&pins, "node", Path::new("/a/node"), "33"),
            PinStatus::Unpinned
        );
        assert!(matches!(
            check(&pins, "npm", Path::new("/a/npm"), "12"),
            PinStatus::Mismatch { .. }
        ));
        assert!(matches!(
            check(&pins, "npm", Path::new("/b/npm"), "11"),
            PinStatus::Mismatch { .. }
        ));
        let merged = merge(
            pins,
            vec![pin("npm", "/c/npm", "44"), pin("node", "/c/node", "55")],
        );
        let names: Vec<&str> = merged.iter().map(|p| p.command.as_str()).collect();
        assert_eq!(names, vec!["gh", "node", "npm"]);
        assert_eq!(merged[2].path, "/c/npm");
    }

    #[test]
    fn fingerprint_hashes_the_symlink_target() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::write(&real, b"#!/bin/sh\necho hi\n").unwrap();
        let link = dir.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(not(unix))]
        fs::copy(&real, &link).unwrap();
        let (path, sha) = fingerprint(&link).unwrap();
        #[cfg(unix)]
        assert_eq!(path, fs::canonicalize(&real).unwrap());
        assert_eq!(sha, hex::encode(Sha256::digest(b"#!/bin/sh\necho hi\n")));
        let _ = path;
    }
}
