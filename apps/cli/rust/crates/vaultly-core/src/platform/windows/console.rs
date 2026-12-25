//! The console, and where the output of this process goes.

use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, ReadConsoleW, SetStdHandle, WriteConsoleW, STD_ERROR_HANDLE,
    STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};

use super::check;

/// Whether `handle` is a console. The standard library's `is_terminal` also
/// accepts a pipe with the name of a Cygwin or MSYS terminal. Any program can
/// create a pipe with that name, so it says nothing about a person.
fn is_console(handle: HANDLE) -> bool {
    let mut mode = 0;
    // SAFETY: the call fails on a handle that is not a console, whatever it is.
    unsafe { GetConsoleMode(handle, &mut mode) != 0 }
}

fn standard(which: STD_HANDLE) -> HANDLE {
    // SAFETY: the call has no preconditions.
    unsafe { GetStdHandle(which) }
}

pub fn stdin_is_terminal() -> bool {
    is_console(standard(STD_INPUT_HANDLE))
}

/// Decides only how output looks, so a Cygwin or MSYS terminal counts.
pub fn stdout_is_terminal() -> bool {
    io::stdout().is_terminal()
}

/// The process has a console a person can type into.
pub fn has_terminal() -> bool {
    terminal().is_some()
}

/// The input of the console this process belongs to, whatever stdin is.
fn terminal() -> Option<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .ok()
        .filter(|console| is_console(console.as_raw_handle()))
}

/// A line typed at the console, whatever stdin is. `None` when there is none.
pub fn read_terminal_line() -> Option<String> {
    let console = terminal()?;
    let mut line: Vec<u16> = Vec::new();
    let mut buffer = [0u16; 512];
    while !line.contains(&u16::from(b'\n')) {
        let mut length = 0;
        // SAFETY: the console is open, and the buffer is as large as it says.
        let read = unsafe {
            ReadConsoleW(
                console.as_raw_handle(),
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                &mut length,
                null(),
            )
        };
        if read == 0 || length == 0 {
            break;
        }
        line.extend_from_slice(&buffer[..length as usize]);
    }
    Some(String::from_utf16_lossy(&line))
}

/// Stdout or stderr while it leads into a pipe.
pub struct Diverted {
    which: STD_HANDLE,
    /// A handle, as a number so that it can be kept in a static.
    original: usize,
    pipe: usize,
}

impl Diverted {
    /// Send stdout (1) or stderr (2) into a new pipe. Also returns the pipe's
    /// other end and the original destination.
    pub fn start(fd: i32) -> io::Result<(Self, File, Destination)> {
        let which = if fd == 1 {
            STD_OUTPUT_HANDLE
        } else {
            STD_ERROR_HANDLE
        };
        let original = standard(which);
        // Children do not inherit either end: they get pipes of their own.
        let (reader, writer) = io::pipe()?;
        let pipe = OwnedHandle::from(writer).into_raw_handle();
        // SAFETY: `pipe` is open. `stop` closes it after it is replaced.
        if let Err(e) = check(unsafe { SetStdHandle(which, pipe) }) {
            // SAFETY: nothing else uses it.
            unsafe { CloseHandle(pipe) };
            return Err(e);
        }
        let usable = !original.is_null() && original != INVALID_HANDLE_VALUE;
        // SAFETY: the process keeps its standard handles until it ends, and
        // `ManuallyDrop` never closes this one.
        let destination =
            usable.then(|| ManuallyDrop::new(unsafe { File::from_raw_handle(original) }));
        Ok((
            Self {
                which,
                original: original as usize,
                pipe: pipe as usize,
            },
            File::from(OwnedHandle::from(reader)),
            Destination(destination),
        ))
    }

    /// Point the stream back at its original destination. This closes our last
    /// reference to the pipe's write end, so its reader sees the end.
    pub fn stop(self) {
        // SAFETY: `original` is what `start` found, and once the stream no
        // longer uses `pipe`, nothing does.
        unsafe {
            SetStdHandle(self.which, self.original as HANDLE);
            CloseHandle(self.pipe as HANDLE);
        }
    }
}

/// Where stdout or stderr went before [`Diverted::start`]. A program without a
/// console may have neither.
pub struct Destination(Option<ManuallyDrop<File>>);

impl Destination {
    pub fn write(&mut self, text: &str) -> io::Result<()> {
        let Some(file) = &mut self.0 else {
            return Ok(());
        };
        let handle = file.as_raw_handle();
        if !is_console(handle) {
            file.write_all(text.as_bytes())?;
            return file.flush();
        }
        // A console would take bytes for its old code page.
        let text: Vec<u16> = text.encode_utf16().collect();
        let mut rest = &text[..];
        while !rest.is_empty() {
            let part = &rest[..rest.len().min(8192)];
            let mut written = 0;
            // SAFETY: the console is open, and `part` is as long as it says.
            check(unsafe {
                WriteConsoleW(
                    handle,
                    part.as_ptr(),
                    part.len() as u32,
                    &mut written,
                    null(),
                )
            })?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[written as usize..];
        }
        Ok(())
    }
}
