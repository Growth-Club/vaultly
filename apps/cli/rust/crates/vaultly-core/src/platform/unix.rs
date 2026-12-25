use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::signal::unix::{signal, Signal, SignalKind};
use zeroize::Zeroizing;

use super::Private;

// ─── Files ────────────────────────────────────────────────

/// Open a private file. A symbolic link is refused, and a new file gets mode
/// 0600 from the start.
pub fn open_private(path: &Path, how: Private) -> io::Result<File> {
    let mut options = OpenOptions::new();
    match how {
        Private::Update => options.read(true).write(true).create(true).truncate(false),
        Private::Append => options.read(true).append(true).create(true),
        Private::New => options.write(true).create_new(true),
    };
    options.mode(0o600);
    open_no_follow(&mut options, path)
}

/// Open `path` as `options` say, but refuse a symbolic link.
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    options.custom_flags(libc::O_NOFOLLOW).open(path)
}

/// Create `dir` (and missing parents) with mode 0700.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

/// Create `dir` with mode 0700. Fails if anything has that name already.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(dir)
}

/// Take a file away from everyone but its owner.
pub fn restrict_file(file: &File) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(0o600))
}

/// Take a directory away from everyone but its owner.
pub fn restrict_dir(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, Permissions::from_mode(0o700))
}

/// Give the file or directory at `path` its private mode. Returns whether it
/// had another one.
pub fn restrict(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    let mode = if meta.is_dir() { 0o700 } else { 0o600 };
    if meta.permissions().mode() & 0o777 == mode {
        return Ok(false);
    }
    fs::set_permissions(path, Permissions::from_mode(mode))?;
    Ok(true)
}

/// How other users can use the file or directory at `path`, or `None`.
pub fn exposure(path: &Path) -> io::Result<Option<String>> {
    let mode = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
    Ok((mode & 0o077 != 0).then(|| format!("{mode:#o}")))
}

/// How other users can change the file at `path`, or `None`.
pub fn writable_by_others(path: &Path) -> io::Result<Option<String>> {
    let mode = fs::symlink_metadata(path)?.permissions().mode() & 0o777;
    Ok((mode & 0o022 != 0).then(|| format!("mode {mode:o}")))
}

/// What the owner does about [`writable_by_others`].
pub const FIX_WRITABLE: &str = "fix with `chmod 600`";

/// Check that a file which was just created is private and belongs to this
/// user, before anything is written to it. Says how it is protected.
pub fn ensure_private(file: &File) -> io::Result<&'static str> {
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(io::Error::other(
            "the new file is not owned by the current user",
        ));
    }
    if meta.permissions().mode() & 0o777 != 0o600 {
        restrict_file(file)?;
    }
    let mode = file.metadata()?.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(io::Error::other(format!(
            "the new file has mode {mode:o}, not 600"
        )));
    }
    Ok("mode 0600")
}

/// Create the file `new` with the permissions of `original`.
pub fn create_like(original: &Path, new: &Path) -> io::Result<File> {
    let permissions = fs::symlink_metadata(original)?.permissions();
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(permissions.mode() & 0o7777)
        .open(new)?;
    // umask may have narrowed the creation mode; restore it exactly.
    file.set_permissions(permissions)?;
    Ok(file)
}

/// Write the entries of a directory to the disk.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Whether [`sync_dir`] failed because the file system cannot do it.
pub fn cannot_sync_dirs(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [libc::EINVAL, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS].contains(&code)
    })
}

/// The absolute path without symbolic links, in the form other programs take.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    fs::canonicalize(path)
}

/// A number that changes when another file takes the place of this one.
pub fn file_id(path: &Path) -> io::Result<u64> {
    Ok(fs::metadata(path)?.ino())
}

/// The user's home directory.
pub fn home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// Where programs keep the user's settings.
pub fn config_dir() -> Option<PathBuf> {
    dirs::config_dir()
}

/// The owner's home directory from the passwd entry of the effective user,
/// ignoring `$HOME` (which the caller controls).
pub fn owner_home_dir() -> Option<PathBuf> {
    use std::ffi::CStr;
    // SAFETY: getpwuid_r writes into the buffers we own and pass in; the
    // returned pointers point into `buf`, which outlives their use here.
    unsafe {
        let uid = libc::geteuid();
        let mut buf = vec![0 as libc::c_char; 16 * 1024];
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result);
        if rc != 0 || result.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        let dir = CStr::from_ptr(pwd.pw_dir).to_string_lossy().into_owned();
        (!dir.is_empty()).then(|| PathBuf::from(dir))
    }
}

/// Where `gh` keeps its configuration below a home directory.
pub fn gh_config_dir(home: &Path) -> PathBuf {
    home.join(".config").join("gh")
}

// ─── Programs ─────────────────────────────────────────────

/// Whether the system itself runs a file with a `#!` line.
pub const RUNS_SCRIPTS: bool = true;

/// What [`trusted_executable`] asks of a program.
pub const TRUST_RULE: &str =
    "must be a regular executable owned by root or you, not group/world-writable";

/// A candidate is trusted only when it is a regular executable file that no
/// group or other user can replace, and is owned by root or the current user.
/// Symlinks are followed here; the resolved target must still pass these
/// checks.
pub fn trusted_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let mode = meta.permissions().mode();
    if mode & 0o111 == 0 || mode & 0o022 != 0 {
        return false;
    }
    let uid = meta.uid();
    // SAFETY: geteuid has no preconditions and cannot fail.
    uid == 0 || uid == unsafe { libc::geteuid() }
}

/// Let the owner change and run the program at `path`, and others run it.
pub fn make_executable(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, Permissions::from_mode(0o755))
}

/// Fixed system directories searched for subprocess executables. On macOS
/// this includes Apple Silicon Homebrew's `/opt/homebrew/bin`, which passes
/// the same owner and permission checks as Intel Homebrew's `/usr/local/bin`.
pub fn program_dirs() -> Vec<PathBuf> {
    #[cfg(not(target_os = "macos"))]
    const DIRS: &[&str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    #[cfg(target_os = "macos")]
    const DIRS: &[&str] = &[
        "/usr/local/sbin",
        "/usr/local/bin",
        "/opt/homebrew/bin",
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
    ];
    DIRS.iter().map(PathBuf::from).collect()
}

/// Where the shell and the tools that the stand-ins of the demo and the tests
/// use are found.
pub fn shell_tool_dirs() -> Vec<PathBuf> {
    vec!["/usr/bin".into(), "/bin".into()]
}

/// The shell that npm runs a package's scripts with.
pub fn script_shell() -> String {
    "/bin/sh".into()
}

/// The files that a command `name` can mean in `dir`, best first.
pub fn program_candidates(dir: &Path, name: &str) -> Vec<PathBuf> {
    vec![dir.join(name)]
}

/// Variables every child needs from the system, apart from `PATH`.
pub fn child_env() -> Vec<(&'static str, OsString)> {
    Vec::new()
}

/// Whether a child can work in `dir`.
pub fn check_child_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// A child in its own process group. Remaining descendants are killed when
/// the invocation ends or is cancelled, including holders of output pipes.
pub struct ChildGroup(i32);

/// Process groups of credentialed children that are still running. A signal
/// handler in the embedding binary uses this to stop them before exiting,
/// because destructors do not run when the process is killed by a signal.
static ACTIVE_GROUPS: Mutex<Vec<i32>> = Mutex::new(Vec::new());

impl ChildGroup {
    /// Prepare `command`, so that [`adopt`](Self::adopt) can take its child.
    pub fn prepare(command: &mut tokio::process::Command) {
        command.process_group(0);
        // Backstop for a parent killed outright (SIGKILL): the kernel sends
        // the direct child SIGKILL when this process dies. Descendants still
        // rely on the process-group kill.
        #[cfg(target_os = "linux")]
        {
            // SAFETY: getpid is async-signal-safe and called in the parent.
            let parent = unsafe { libc::getpid() };
            // SAFETY: the closure runs between fork and exec and only calls
            // async-signal-safe functions (prctl, getppid, _exit).
            unsafe {
                command.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    // The parent may have died before prctl took effect.
                    if libc::getppid() != parent {
                        libc::_exit(1);
                    }
                    Ok(())
                });
            }
        }
    }

    pub fn adopt(child: &tokio::process::Child) -> io::Result<Self> {
        let pgid = child.id().unwrap_or(0) as i32;
        if pgid > 0 {
            ACTIVE_GROUPS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(pgid);
        }
        Ok(Self(pgid))
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        if self.0 > 0 {
            ACTIVE_GROUPS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|g| *g != self.0);
            // SAFETY: this positive PID identifies the group created for our
            // child; the negative argument targets that group only.
            unsafe {
                libc::kill(-self.0, libc::SIGKILL);
            }
        }
    }
}

/// Stop every credentialed child process group this process started and has
/// not reaped yet: SIGTERM first, then SIGKILL after `grace`. Call this from
/// a SIGINT/SIGTERM/SIGHUP handler before exiting, so deploy or maintenance
/// children never outlive the CLI holding their credentials. Returns the
/// number of groups signalled.
pub fn stop_children(grace: Duration) -> usize {
    let groups: Vec<i32> = ACTIVE_GROUPS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for pgid in &groups {
        // SAFETY: each entry is the positive PID of a group we created.
        unsafe {
            libc::kill(-pgid, libc::SIGTERM);
        }
    }
    if !groups.is_empty() {
        std::thread::sleep(grace);
        for pgid in &groups {
            // SAFETY: as above; a group that already exited yields ESRCH.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    groups.len()
}

/// What tells this process to stop.
pub struct StopSignals([Signal; 3]);

impl StopSignals {
    pub fn listen() -> io::Result<Self> {
        Ok(Self([
            signal(SignalKind::interrupt())?,
            signal(SignalKind::terminate())?,
            signal(SignalKind::hangup())?,
        ]))
    }

    /// Wait for the next one. Returns the exit code that stands for it.
    pub async fn next(&mut self) -> i32 {
        let [interrupt, terminate, hangup] = &mut self.0;
        tokio::select! {
            Some(()) = interrupt.recv() => 130,
            Some(()) = terminate.recv() => 143,
            Some(()) = hangup.recv() => 129,
            else => std::future::pending().await,
        }
    }
}

// ─── Terminal ─────────────────────────────────────────────

pub fn stdin_is_terminal() -> bool {
    io::stdin().is_terminal()
}

pub fn stdout_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// The process has a controlling terminal a person can type into.
pub fn has_terminal() -> bool {
    terminal().is_some()
}

fn terminal() -> Option<File> {
    File::open("/dev/tty").ok().filter(File::is_terminal)
}

/// A line typed at the controlling terminal, whatever stdin is. `None` when
/// there is no terminal.
pub fn read_terminal_line() -> Option<String> {
    let mut line = String::new();
    let _ = io::BufReader::new(terminal()?).read_line(&mut line);
    Some(line)
}

// ─── The process itself ───────────────────────────────────

/// What the error of a write says when nobody reads the pipe any more.
pub const BROKEN_PIPE: &[&str] = &["Broken pipe"];

/// Run `main` of a program.
pub fn run_main(main: fn()) {
    main();
}

/// Make the process non-dumpable (Linux: `/proc/<pid>/{environ,mem}` become
/// root-only, same-user ptrace is refused) and disable core dumps. Children
/// are unaffected: `execve` resets the dumpable flag.
pub fn harden_process() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    // SAFETY: plain prctl/setrlimit calls with valid constant arguments.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    // SAFETY: `limit` is a valid, initialized rlimit structure.
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
    Ok(())
}

/// Read a variable, overwrite it in the environment block and unset it.
pub fn take_env_var_scrubbed(name: &str) -> Option<Zeroizing<String>> {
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

/// Stdout or stderr while it leads into a pipe.
pub struct Diverted {
    fd: i32,
    original: i32,
}

impl Diverted {
    /// Send descriptor `fd` (1 or 2) into a new pipe. Also returns the
    /// pipe's other end and the original destination.
    pub fn start(fd: i32) -> io::Result<(Self, File, Destination)> {
        let mut pipe = [0i32; 2];
        // SAFETY: plain descriptor syscalls on valid arguments; every
        // failure path closes what it opened. On success the caller owns the
        // pipe's read end. The copy of the original stays open: `Destination`
        // never closes it.
        unsafe {
            if libc::pipe(pipe.as_mut_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::fcntl(pipe[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(pipe[1], libc::F_SETFD, libc::FD_CLOEXEC);
            let copy = libc::dup(fd);
            if copy < 0 || libc::dup2(pipe[1], fd) < 0 {
                let err = io::Error::last_os_error();
                libc::close(pipe[0]);
                libc::close(pipe[1]);
                if copy >= 0 {
                    libc::close(copy);
                }
                return Err(err);
            }
            libc::fcntl(copy, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::close(pipe[1]);
            Ok((
                Self { fd, original: copy },
                File::from_raw_fd(pipe[0]),
                Destination(std::mem::ManuallyDrop::new(File::from_raw_fd(copy))),
            ))
        }
    }

    /// Point the descriptor back at its original destination. This closes our
    /// last reference to the pipe's write end, so its reader sees the end.
    pub fn stop(self) {
        // SAFETY: `original` is a descriptor we dup'ed in `start`.
        unsafe {
            libc::dup2(self.original, self.fd);
        }
    }
}

/// Where stdout or stderr went before [`Diverted::start`]. It stays open (the
/// process is about to exit), so a late write can never land on a reused
/// descriptor number.
pub struct Destination(std::mem::ManuallyDrop<File>);

impl Destination {
    pub fn write(&mut self, text: &str) -> io::Result<()> {
        self.0.write_all(text.as_bytes())?;
        self.0.flush()
    }
}

// ─── Network ──────────────────────────────────────────────

/// Listen on `address`, which no other program may use at the same time.
pub async fn listen_alone(address: std::net::SocketAddr) -> io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(address).await
}

// ─── Tests ────────────────────────────────────────────────

/// Let everyone change what is at `path`.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn expose(path: &Path) {
    let mode = if path.is_dir() { 0o777 } else { 0o666 };
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("change the mode");
}

/// Make `link` point to `target`.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn symlink(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create a link");
}

/// Prepare a program that [`interrupt`] will stop.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn interruptible(_command: &mut std::process::Command) {}

/// Ask the program `id` to stop, as closing its session would.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn interrupt(id: u32) {
    // SAFETY: the caller has started this program and not waited for it yet.
    assert_eq!(unsafe { libc::kill(id as i32, libc::SIGTERM) }, 0);
}

/// Let a program not find the terminal that the tests may run in.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn without_terminal(_command: &mut std::process::Command) {}
