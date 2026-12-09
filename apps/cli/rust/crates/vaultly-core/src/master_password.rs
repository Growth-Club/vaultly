//! Process-level handling of the master password.
//!
//! `VAULTLY_MASTER_PASSWORD` (CI mode) is read once, copied into a wiping
//! buffer, overwritten in place in the process's environment block and then
//! removed, so neither `/proc/<pid>/environ` nor any child process (builds,
//! `gh`, `npm`, `wrangler`) can obtain it. [`harden_process`] additionally
//! makes the process non-dumpable, which on Linux turns `/proc/<pid>/environ`
//! and `/proc/<pid>/mem` root-only, and disables core dumps.
//!
//! Residual exposure: between `execve` and the first line of `main` (dynamic
//! loader and runtime start-up, typically well under a millisecond) the
//! variable is still readable by same-user processes, and the parent that set
//! it (a CI runner, an MCP client config) keeps its own copy. Prefer the OS
//! credential store outside CI.

use std::sync::Mutex;
use zeroize::Zeroizing;

/// A password held in a buffer that is wiped on drop.
pub type Secret = Zeroizing<String>;

/// Environment variable carrying the master password in CI mode.
pub const ENV_VAR: &str = "VAULTLY_MASTER_PASSWORD";

struct EnvCapture {
    captured: bool,
    /// `Some("")` records "present but empty", which callers report.
    value: Option<Zeroizing<String>>,
}

static ENV_CAPTURE: Mutex<EnvCapture> = Mutex::new(EnvCapture {
    captured: false,
    value: None,
});

fn lock() -> std::sync::MutexGuard<'static, EnvCapture> {
    ENV_CAPTURE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Make the process non-dumpable (Linux: `/proc/<pid>/{environ,mem}` become
/// root-only, same-user ptrace is refused) and disable core dumps. Children
/// are unaffected: `execve` resets the dumpable flag.
pub fn harden_process() {
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl/setrlimit calls with valid constant arguments.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(unix)]
    // SAFETY: `limit` is a valid, initialized rlimit structure.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
}

/// Read `VAULTLY_MASTER_PASSWORD` once, wipe it from the environment block
/// and unset it. Idempotent; call it as early as possible in `main`.
pub fn capture_env() {
    let mut state = lock();
    if state.captured {
        return;
    }
    state.captured = true;
    state.value = take_env_var_scrubbed(ENV_VAR);
}

#[cfg(unix)]
fn take_env_var_scrubbed(name: &str) -> Option<Zeroizing<String>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStringExt;
    let raw = Zeroizing::new(std::env::var_os(name)?.into_vec());
    let c_name = CString::new(name).ok()?;
    // SAFETY: getenv returns a pointer into the live environment entry (the
    // initial environment block, or a setenv allocation). It is overwritten
    // in place *before* unsetting, while the entry is still owned by the
    // environment, so no freed memory is touched. Callers run this at
    // start-up, before other threads read or modify the environment.
    unsafe {
        let ptr = libc::getenv(c_name.as_ptr());
        if !ptr.is_null() {
            let len = libc::strlen(ptr);
            std::ptr::write_bytes(ptr, 0, len);
        }
    }
    std::env::remove_var(name);
    let value = String::from_utf8(raw.to_vec()).ok()?;
    Some(Zeroizing::new(value))
}

#[cfg(not(unix))]
fn take_env_var_scrubbed(name: &str) -> Option<Zeroizing<String>> {
    let value = std::env::var(name).ok();
    std::env::remove_var(name);
    value.map(Zeroizing::new)
}

/// The captured CI password, if one was supplied (may be empty). Captures on
/// first use if `capture_env` was not called yet.
pub fn env_password() -> Option<Zeroizing<String>> {
    capture_env();
    lock().value.clone()
}

/// Whether `VAULTLY_MASTER_PASSWORD` was supplied (even if empty) and has not
/// been cleared.
pub fn env_password_present() -> bool {
    capture_env();
    lock().value.is_some()
}

/// Wipe the captured password (vault lock, killswitch, shutdown).
pub fn clear() {
    let mut state = lock();
    state.captured = true;
    state.value = None;
}

/// Non-empty master-password copies this process holds, for final output
/// redaction. Never serialized.
pub fn redaction_values() -> Vec<Zeroizing<String>> {
    lock()
        .value
        .iter()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_password_is_captured_wiped_and_unset() {
        // Runs in the vaultly-core unit-test process only; no other test
        // reads this variable.
        std::env::set_var(ENV_VAR, "synthetic-ci-password");
        {
            let mut state = lock();
            state.captured = false;
            state.value = None;
        }
        capture_env();
        assert!(std::env::var_os(ENV_VAR).is_none());
        assert_eq!(
            env_password().as_deref().map(String::as_str),
            Some("synthetic-ci-password")
        );
        assert!(env_password_present());
        assert_eq!(redaction_values().len(), 1);
        // A child process does not inherit it.
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg("printf '%s' \"${VAULTLY_MASTER_PASSWORD-unset}\"")
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "unset");
        clear();
        assert!(env_password().is_none());
        assert!(redaction_values().is_empty());
    }
}
