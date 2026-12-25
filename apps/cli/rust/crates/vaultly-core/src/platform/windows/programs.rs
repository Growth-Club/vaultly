//! Which programs Vaultly starts, and with which environment.
//!
//! Nothing here reads an environment variable: an agent that starts Vaultly
//! chooses those.

use std::ffi::OsString;
use std::io::Read;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemWindowsDirectoryW,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

use super::files::changeable;
use super::path_from;

/// Whether the system itself runs a file with a `#!` line.
pub const RUNS_SCRIPTS: bool = false;

/// What [`trusted_executable`] asks of a program.
pub const TRUST_RULE: &str = "must be an .exe, or a script with a #! line, that only you, the system and administrators can change, in a directory for which the same is true; .cmd and .bat files are not run";

/// A candidate is trusted only when no other user can replace it. A program
/// loads libraries from its own directory, so that counts as well. Links are
/// followed.
pub fn trusted_executable(path: &Path) -> bool {
    let Ok(path) = std::fs::canonicalize(path) else {
        return false;
    };
    let Some(dir) = path.parent() else {
        return false;
    };
    path.is_file()
        && runnable(&path)
        && changeable(&path).is_ok_and(|others| !others)
        && changeable(dir).is_ok_and(|others| !others)
}

/// Files need no mark to be run.
pub fn make_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Batch files are left out: `cmd.exe` reads their arguments in its own way.
fn runnable(path: &Path) -> bool {
    let has_extension = |wanted: &str| {
        path.extension()
            .is_some_and(|found| found.eq_ignore_ascii_case(wanted))
    };
    if has_extension("exe") {
        return true;
    }
    if has_extension("cmd") || has_extension("bat") {
        return false;
    }
    let mut start = [0u8; 2];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut start))
        .is_ok_and(|()| &start == b"#!")
}

fn system_dir() -> Option<PathBuf> {
    // SAFETY: `path_from` passes a buffer and its length.
    path_from(|buffer, length| unsafe { GetSystemDirectoryW(buffer, length) })
}

fn windows_dir() -> Option<PathBuf> {
    // SAFETY: `path_from` passes a buffer and its length.
    path_from(|buffer, length| unsafe { GetSystemWindowsDirectoryW(buffer, length) })
}

fn program_files() -> Option<PathBuf> {
    let mut text = null_mut();
    // SAFETY: on success `text` is a string that ends with a NUL. It has to be
    // freed in either case, once it is copied.
    unsafe {
        let status = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, null_mut(), &mut text);
        let path = (status >= 0 && !text.is_null()).then(|| {
            let length = (0..).take_while(|i| *text.add(*i) != 0).count();
            OsString::from_wide(std::slice::from_raw_parts(text, length)).into()
        });
        CoTaskMemFree(text.cast_const().cast());
        path
    }
}

/// Fixed directories searched for programs: where the installers of Node.js,
/// the GitHub CLI and Git put them, and the system's own.
pub fn program_dirs() -> Vec<PathBuf> {
    let installed = program_files().map(|dir| {
        [
            dir.join("nodejs"),
            dir.join("GitHub CLI"),
            dir.join(r"Git\cmd"),
        ]
    });
    installed
        .into_iter()
        .flatten()
        .chain(system_dir())
        .collect()
}

/// Where the shell and the tools that the stand-ins of the demo and the tests
/// use are found: they come with Git.
pub fn shell_tool_dirs() -> Vec<PathBuf> {
    let git = program_files().map(|dir| dir.join(r"Git\usr\bin"));
    git.into_iter().collect()
}

/// The shell that npm runs a package's scripts with: the system's `cmd.exe`.
pub fn script_shell() -> String {
    let system = system_dir().unwrap_or_else(|| r"C:\Windows\System32".into());
    system.join("cmd.exe").to_string_lossy().into_owned()
}

/// The files that a command `name` can mean in `dir`, best first. `npm` and
/// `npx` are batch files on Windows, so the scripts these start are used.
pub fn program_candidates(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = vec![dir.join(format!("{name}.exe"))];
    if matches!(name, "npm" | "npx") {
        found.push(dir.join(format!(r"node_modules\npm\bin\{name}-cli.js")));
    }
    found.push(dir.join(name));
    found
}

/// Variables every child needs from the system, apart from `PATH`.
pub fn child_env() -> Vec<(&'static str, OsString)> {
    let mut env: Vec<(&str, OsString)> = vec![
        ("OS", "Windows_NT".into()),
        ("PATHEXT", ".COM;.EXE;.BAT;.CMD".into()),
        // Otherwise `cmd.exe` runs a `node.exe` of the project before the
        // trusted one.
        ("NoDefaultCurrentDirectoryInExePath", "1".into()),
    ];
    if let Some(windows) = windows_dir() {
        if let Some(std::path::Component::Prefix(drive)) = windows.components().next() {
            env.push(("SystemDrive", drive.as_os_str().into()));
        }
        env.push(("SystemRoot", windows.clone().into()));
        env.push(("windir", windows.into()));
    }
    env.push(("ComSpec", script_shell().into()));
    if let Some(home) = dirs::home_dir() {
        env.push(("USERPROFILE", home.into()));
    }
    if let Some(roaming) = dirs::config_dir() {
        env.push(("APPDATA", roaming.into()));
    }
    if let Some(local) = dirs::data_local_dir() {
        env.push(("TEMP", local.join("Temp").into()));
        env.push(("TMP", local.join("Temp").into()));
        env.push(("LOCALAPPDATA", local.into()));
    }
    env
}

/// The user's profile directory. Windows records it, so that tests could not
/// replace it by setting a variable; only their build reads `HOME`.
pub fn home_dir() -> Option<PathBuf> {
    #[cfg(feature = "insecure-test-kdf")]
    if let Some(home) = std::env::var_os("HOME") {
        return Some(home.into());
    }
    dirs::home_dir()
}

/// Where programs keep the user's settings.
pub fn config_dir() -> Option<PathBuf> {
    #[cfg(feature = "insecure-test-kdf")]
    if let Some(home) = std::env::var_os("HOME") {
        return Some(PathBuf::from(home).join(r"AppData\Roaming"));
    }
    dirs::config_dir()
}

/// The owner's profile directory as Windows records it.
pub fn owner_home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// Where `gh` keeps its configuration below a home directory.
pub fn gh_config_dir(home: &Path) -> PathBuf {
    home.join(r"AppData\Roaming\GitHub CLI")
}
