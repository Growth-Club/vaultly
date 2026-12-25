//! Children in a job object. Windows ends every process of the job when its
//! last handle closes, so nothing a child started outlives this process, even
//! if that is killed.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Component, Path, Prefix};
use std::ptr::null;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenThread, ResumeThread, CREATE_NO_WINDOW, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME,
};

use super::check;

/// A child and everything it starts. All of it is killed when the invocation
/// ends or is cancelled, including holders of output pipes.
pub struct ChildGroup {
    /// The job's handle, as a number so that it can be kept in a static.
    job: usize,
    _handle: OwnedHandle,
}

/// Jobs whose processes are still running.
static ACTIVE_JOBS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

fn active() -> std::sync::MutexGuard<'static, Vec<usize>> {
    ACTIVE_JOBS.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ChildGroup {
    /// Prepare `command`, so that [`adopt`](Self::adopt) can take its child.
    /// It must not run before it is in the job: what it started until then
    /// would stay outside. It gets a console of its own that nobody sees, so
    /// it cannot read what the owner types, nor show anything there.
    pub fn prepare(command: &mut tokio::process::Command) {
        command.creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
    }

    /// Put the child into a new job and let it run.
    pub fn adopt(child: &tokio::process::Child) -> io::Result<Self> {
        let (Some(process), Some(id)) = (child.raw_handle(), child.id()) else {
            return Err(io::Error::other("the program ended before it was started"));
        };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: the job has no name and no attributes. Its handle is owned
        // from here on, `limits` is as large as the call is told, and `child`
        // keeps the process handle open.
        let group = unsafe {
            let job = CreateJobObjectW(null(), null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let handle = OwnedHandle::from_raw_handle(job);
            check(SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const limits).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ))?;
            check(AssignProcessToJobObject(job, process))?;
            active().push(job as usize);
            Self {
                job: job as usize,
                _handle: handle,
            }
        };
        // On an error the job ends the child, which has done nothing yet.
        resume(id)?;
        Ok(group)
    }
}

impl Drop for ChildGroup {
    fn drop(&mut self) {
        active().retain(|job| *job != self.job);
        // SAFETY: the handle is open until this drop ends.
        unsafe { TerminateJobObject(self.job as HANDLE, 1) };
    }
}

/// Let the threads of process `id` run; a new process has one.
fn resume(id: u32) -> io::Result<()> {
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut resumed = false;
    // SAFETY: the list and each thread's handle are owned as soon as they are
    // open, and `entry` says its own size.
    unsafe {
        let list = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if list == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let list = OwnedHandle::from_raw_handle(list);
        let mut more = check(Thread32First(list.as_raw_handle(), &mut entry));
        while more.is_ok() {
            if entry.th32OwnerProcessID == id {
                let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                if thread.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let thread = OwnedHandle::from_raw_handle(thread);
                if ResumeThread(thread.as_raw_handle()) == u32::MAX {
                    return Err(io::Error::last_os_error());
                }
                resumed = true;
            }
            more = check(Thread32Next(list.as_raw_handle(), &mut entry));
        }
        match more {
            Err(e) if e.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) => Err(e),
            _ if resumed => Ok(()),
            _ => Err(io::Error::other("the new program has no thread to start")),
        }
    }
}

/// End every credentialed child this process started that is still running,
/// with everything it started. Windows has no signal that asks a program
/// without a window to stop, so there is no grace period. Returns the number of
/// children ended.
pub fn stop_children(_grace: Duration) -> usize {
    let jobs = active();
    for job in jobs.iter() {
        // SAFETY: a job is taken off the list, under this lock, before its
        // handle is closed.
        unsafe { TerminateJobObject(*job as HANDLE, 1) };
    }
    jobs.len()
}

/// Whether a child can work in `dir`. `cmd.exe`, which npm starts for every
/// script, goes to the Windows directory instead when it is given a network
/// path, and would run the script there.
pub fn check_child_dir(dir: &Path) -> io::Result<()> {
    let on_a_drive = matches!(
        dir.components().next(),
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_))
    );
    if on_a_drive || dir.is_relative() {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "'{}' is not a plain path on a drive such as C:, and cmd.exe would run in another directory",
            dir.display()
        ),
    ))
}
