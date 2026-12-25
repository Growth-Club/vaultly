//! Everything that differs between Unix and Windows, behind one interface.
//!
//! Vaultly protects its files, its children and its prompts with means of the
//! operating system. Both sides of this module promise the same thing in their
//! own way: file modes and access lists, process groups and job objects,
//! `/dev/tty` and the console. Where one side cannot keep a promise, it returns
//! an error. It never skips a check.

use std::fs::File;
use std::io;

#[cfg(unix)]
#[path = "platform/unix.rs"]
mod imp;
#[cfg(windows)]
#[path = "platform/windows.rs"]
mod imp;
pub use imp::*;

/// How [`open_private`] opens a file that only its owner may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Private {
    /// For reading and writing; created when it is missing, never truncated.
    Update,
    /// For reading and appending; created when it is missing. Only Unix sends
    /// every write to the end by itself, so seek there first.
    Append,
    /// For writing; fails when anything has that name already.
    New,
}

/// Wait for the exclusive lock on `file`. It ends with the handle at the
/// latest, so a process that dies never leaves one behind.
pub fn lock(file: &File) -> io::Result<()> {
    uninterrupted(|| file.lock())
}

/// Like [`lock`], for a lock that others may hold as well.
pub fn lock_shared(file: &File) -> io::Result<()> {
    uninterrupted(|| file.lock_shared())
}

/// Take the exclusive lock, or fail with `WouldBlock` while another handle
/// holds any lock.
pub fn try_lock(file: &File) -> io::Result<()> {
    uninterrupted(|| file.try_lock().map_err(io::Error::from))
}

/// Like [`try_lock`], for a lock that others may hold as well.
pub fn try_lock_shared(file: &File) -> io::Result<()> {
    uninterrupted(|| file.try_lock_shared().map_err(io::Error::from))
}

pub fn unlock(file: &File) -> io::Result<()> {
    uninterrupted(|| file.unlock())
}

fn uninterrupted(mut call: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match call() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Whether Windows takes a file of this name for a device (`CON`, `nul.txt`,
/// `COM1`), in whatever directory it is.
pub fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end();
    let stem = stem.to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit())
}

/// What tests do to files. Never part of a program anyone runs.
#[cfg(any(test, feature = "insecure-test-kdf"))]
#[allow(clippy::unwrap_used, reason = "only tests call it")]
pub mod testing {
    use std::path::Path;

    #[cfg(windows)]
    pub use super::imp::can_read_memory;
    pub use super::imp::{expose, interrupt, interruptible, symlink, without_terminal};

    /// Whether only this user can use the file or directory at `path`.
    pub fn is_private(path: &Path) -> bool {
        super::exposure(path).unwrap().is_none()
    }

    /// Write a program for tests: a script that runs with the shell's tools.
    pub fn write_script(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        super::make_executable(path).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{expose, is_private, symlink, write_script};
    use super::*;
    use std::fs;
    use std::io::{Read, Seek, Write};

    #[test]
    fn a_private_file_is_private_from_the_start_and_is_repaired() {
        let dir = tempfile::tempdir().unwrap();
        for how in [Private::Update, Private::Append, Private::New] {
            let path = dir.path().join(format!("{how:?}"));
            let mut file = open_private(&path, how).unwrap();
            assert!(is_private(&path), "{how:?}");
            file.write_all(b"text").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"text");
        }
        assert!(open_private(&dir.path().join("New"), Private::New).is_err());
        let path = dir.path().join("Update");
        assert!(!restrict(&path).unwrap());
        expose(&path);
        assert!(!is_private(&path));
        assert!(writable_by_others(&path).unwrap().is_some());
        assert!(restrict(&path).unwrap());
        assert!(is_private(&path));
        assert!(writable_by_others(&path).unwrap().is_none());
        // It still holds what was written, and the owner can read it.
        let mut text = String::new();
        let mut file = open_private(&path, Private::Update).unwrap();
        file.rewind().unwrap();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "text");
    }

    #[test]
    fn a_private_directory_is_private_and_so_is_what_it_holds() {
        let dir = tempfile::tempdir().unwrap();
        let inner = dir.path().join("a").join("b");
        create_private_dir_all(&inner).unwrap();
        create_private_dir_all(&inner).unwrap();
        assert!(is_private(&dir.path().join("a")) && is_private(&inner));
        assert!(create_private_dir(&inner).is_err());
        sync_dir(&inner).unwrap();
        expose(&inner);
        assert!(!is_private(&inner));
        restrict_dir(&inner).unwrap();
        assert!(is_private(&inner));
    }

    #[test]
    fn links_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real"), dir.path().join("link"));
        fs::write(&real, "keep").unwrap();
        symlink(&real, &link);
        for how in [Private::Update, Private::Append, Private::New] {
            assert!(open_private(&link, how).is_err(), "{how:?}");
        }
        assert!(open_no_follow(fs::OpenOptions::new().write(true), &link).is_err());
        assert_eq!(fs::read_to_string(&real).unwrap(), "keep");
    }

    #[test]
    fn a_lock_excludes_other_handles_until_it_is_closed() {
        let dir = tempfile::tempdir().unwrap();
        let open = || open_private(&dir.path().join("lock"), Private::Update).unwrap();
        let busy = |result: io::Result<()>| result.unwrap_err().kind() == io::ErrorKind::WouldBlock;
        let holder = open();
        lock(&holder).unwrap();
        assert!(busy(try_lock(&open())) && busy(try_lock_shared(&open())));
        drop(holder);
        let (first, second) = (open(), open());
        lock_shared(&first).unwrap();
        try_lock_shared(&second).unwrap();
        assert!(busy(try_lock(&open())));
        unlock(&first).unwrap();
        unlock(&second).unwrap();
        try_lock(&open()).unwrap();
    }

    #[test]
    fn a_program_that_others_can_change_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("tool");
        write_script(&program, "exit 0");
        assert!(trusted_executable(&program));
        assert!(!trusted_executable(dir.path()));
        assert!(!trusted_executable(&dir.path().join("missing")));
        if cfg!(windows) {
            for name in ["tool.cmd", "tool.BAT", "tool.txt"] {
                let path = dir.path().join(name);
                fs::write(&path, "exit 0").unwrap();
                assert!(!trusted_executable(&path), "{name}");
            }
            // A program loads libraries from its directory.
            expose(dir.path());
            assert!(!trusted_executable(&program));
            restrict_dir(dir.path()).unwrap();
            assert!(trusted_executable(&program));
        }
        expose(&program);
        make_executable_for_test(&program);
        assert!(!trusted_executable(&program));
    }

    /// Keep an exposed program a program, where files have a mark for that.
    fn make_executable_for_test(_program: &std::path::Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(_program, fs::Permissions::from_mode(0o777)).unwrap();
        }
    }

    #[test]
    fn device_names_are_recognized() {
        for name in ["con", "NUL.txt", "com1", "LPT9.vault", "aux "] {
            assert!(is_device_name(name), "{name}");
        }
        for name in ["", "console", "com10", "nul-1", "my.con"] {
            assert!(!is_device_name(name), "{name}");
        }
    }

    #[test]
    fn a_replaced_file_has_another_id() {
        let dir = tempfile::tempdir().unwrap();
        let (path, other) = (dir.path().join("a"), dir.path().join("b"));
        fs::write(&path, "1").unwrap();
        fs::write(&other, "2").unwrap();
        let before = file_id(&path).unwrap();
        assert_eq!(file_id(&path).unwrap(), before);
        fs::rename(&other, &path).unwrap();
        assert_ne!(file_id(&path).unwrap(), before);
    }
}
