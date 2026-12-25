use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

#[path = "windows/access.rs"]
mod access;
#[path = "windows/children.rs"]
mod children;
#[path = "windows/console.rs"]
mod console;
#[path = "windows/files.rs"]
mod files;
#[path = "windows/process.rs"]
mod process;
#[path = "windows/programs.rs"]
mod programs;

pub use access::{exposure, writable_by_others, FIX_WRITABLE};
pub use children::{check_child_dir, stop_children, ChildGroup};
pub use console::{has_terminal, read_terminal_line, stdin_is_terminal, stdout_is_terminal};
pub use console::{Destination, Diverted};
pub use files::{
    cannot_sync_dirs, canonicalize, create_like, create_private_dir, create_private_dir_all,
    ensure_private, file_id, open_no_follow, open_private, restrict, restrict_dir, restrict_file,
    sync_dir,
};
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub use files::{expose, symlink};
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub use process::{can_read_memory, interrupt, interruptible, without_terminal};
pub use process::{
    harden_process, listen_alone, run_main, take_env_var_scrubbed, StopSignals, BROKEN_PIPE,
};
pub use programs::{
    child_env, config_dir, gh_config_dir, home_dir, make_executable, owner_home_dir,
    program_candidates, program_dirs, script_shell, shell_tool_dirs, trusted_executable,
    RUNS_SCRIPTS, TRUST_RULE,
};

/// `text` as Windows takes it. Fails on a NUL, which would cut it short.
pub(crate) fn wide(text: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = text.as_ref().encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a name must not contain a NUL",
        ));
    }
    out.push(0);
    Ok(out)
}

/// The result of a Windows call that returns zero when it failed.
pub(crate) fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A path from a Windows call that fills a buffer and returns the length.
fn path_from(fill: impl Fn(*mut u16, u32) -> u32) -> Option<PathBuf> {
    let mut buffer = vec![0u16; 1024];
    let length = fill(buffer.as_mut_ptr(), buffer.len() as u32) as usize;
    if length == 0 || length >= buffer.len() {
        return None;
    }
    buffer.truncate(length);
    Some(std::ffi::OsString::from_wide(&buffer).into())
}
