//! This process: its memory, its environment, its end and its port.

use std::io;
use std::net::SocketAddr;
use std::os::windows::io::AsRawSocket;
use std::ptr::null;

use tokio::signal::windows::{
    ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown, CtrlBreak, CtrlC, CtrlClose,
    CtrlLogoff, CtrlShutdown,
};
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
};
use windows_sys::Win32::System::Environment::SetEnvironmentVariableW;
use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_FLAG_NOHEAP};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use zeroize::{Zeroize, Zeroizing};

use super::access::Descriptor;
use super::wide;

/// What the error of a write says when nobody reads the pipe any more. The rest
/// of the text depends on the language of the system.
pub const BROKEN_PIPE: &[&str] = &["(os error 232)", "code: 232,"];

/// Run `main` of a program. The first thread of a Windows program has a stack
/// of 1 MiB, an eighth of what it has on Unix, and a debug build needs more.
pub fn run_main(main: fn()) {
    let thread = std::thread::Builder::new()
        .name("main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(main)
        .expect("the main thread starts");
    if thread.join().is_err() {
        // The thread has already reported its panic.
        std::process::exit(101);
    }
}

/// Close this process to other programs of the same user, which could read its
/// memory otherwise, and keep its heap out of crash reports. Administrators
/// can still open it.
pub fn harden_process() -> io::Result<()> {
    // SAFETY: the call only sets a flag of this process.
    let status = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if status < 0 {
        return Err(io::Error::from_raw_os_error(status));
    }
    // SAFETY: this handle always means the current process.
    let process = unsafe { GetCurrentProcess() };
    Descriptor::closed_process()?.apply(process, false)
}

/// Read a variable, overwrite it in the environment block and unset it.
pub fn take_env_var_scrubbed(name: &str) -> Option<Zeroizing<String>> {
    let value = std::env::var_os(name)?;
    let name_wide = wide(name).ok()?;
    // Windows puts a value of the same length into the same place.
    let mut filler: Vec<u16> = wide(&value).ok()?;
    let last = filler.len() - 1;
    filler[..last].fill(u16::from(b'0'));
    // SAFETY: both strings end with a NUL; a null value removes the variable.
    unsafe {
        SetEnvironmentVariableW(name_wide.as_ptr(), filler.as_ptr());
        SetEnvironmentVariableW(name_wide.as_ptr(), null());
    }
    let text = value.to_str().map(|text| Zeroizing::new(text.to_owned()));
    value.into_encoded_bytes().zeroize();
    text
}

/// What tells this process to stop.
pub struct StopSignals {
    c: CtrlC,
    pause: CtrlBreak,
    close: CtrlClose,
    logoff: CtrlLogoff,
    shutdown: CtrlShutdown,
}

impl StopSignals {
    pub fn listen() -> io::Result<Self> {
        Ok(Self {
            c: ctrl_c()?,
            pause: ctrl_break()?,
            close: ctrl_close()?,
            logoff: ctrl_logoff()?,
            shutdown: ctrl_shutdown()?,
        })
    }

    /// Wait for the next one. Returns the exit code that stands for it.
    pub async fn next(&mut self) -> i32 {
        tokio::select! {
            Some(()) = self.c.recv() => 130,
            Some(()) = self.pause.recv() => 130,
            Some(()) = self.close.recv() => 143,
            Some(()) = self.logoff.recv() => 143,
            Some(()) = self.shutdown.recv() => 143,
            else => std::future::pending().await,
        }
    }
}

/// Listen on `address`, which no other program may use at the same time.
/// Windows would otherwise let one take the port over.
pub async fn listen_alone(address: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    let on: i32 = 1;
    // SAFETY: the socket is open, and the value has the size that is given.
    let status = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const on).cast(),
            size_of::<i32>() as i32,
        )
    };
    if status != 0 {
        // Winsock reports its errors here as well.
        return Err(io::Error::last_os_error());
    }
    socket.bind(address)?;
    socket.listen(1024)
}

/// Prepare a program that [`interrupt`] will stop.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn interruptible(command: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP);
}

/// Ask the program `id` to stop, as Ctrl+Break does.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn interrupt(id: u32) {
    use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
    // SAFETY: the call has no preconditions.
    super::check(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, id) }).expect("interrupt");
}

/// Let a program not find the console that the tests may run in.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn without_terminal(command: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    command.creation_flags(windows_sys::Win32::System::Threading::DETACHED_PROCESS);
}

/// Whether an ordinary program of this user can open the program `id` to read
/// its memory. An administrator's right to debug every program does not count,
/// so this program gives its privileges up first.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn can_read_memory(id: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{AdjustTokenPrivileges, TOKEN_ADJUST_PRIVILEGES};
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_VM_READ};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the process handle needs no closing. `token` and the handle of
    // the other process are closed once and not used after that.
    unsafe {
        super::check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES,
            &mut token,
        ))
        .expect("open the token");
        let given_up = super::check(AdjustTokenPrivileges(
            token,
            1,
            null(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ));
        CloseHandle(token);
        given_up.expect("give the privileges up");
        let process = OpenProcess(PROCESS_VM_READ, 0, id);
        !process.is_null() && CloseHandle(process) != 0
    }
}
