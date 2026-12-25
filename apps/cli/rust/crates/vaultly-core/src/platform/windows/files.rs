//! Private files and directories.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf, Prefix};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED,
    GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    GetFileSecurityW, DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_DATA, OPEN_ALWAYS,
    READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
};

use super::access::{make_private, strangers, Descriptor, Right};
use super::check;
use crate::platform::Private;

/// `path` for a Windows call: absolute, and marked so that neither its length
/// nor a name like `nul` in it means anything special.
fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let path = std::path::absolute(path)?;
    let text = path.as_os_str();
    let mut marked = std::ffi::OsString::new();
    match path.components().next() {
        Some(std::path::Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => {
                marked.push(r"\\?\");
                marked.push(text);
            }
            Prefix::UNC(..) => {
                marked.push(r"\\?\UNC");
                let rest = text.to_str().and_then(|text| text.strip_prefix('\\'));
                marked.push(rest.ok_or(io::ErrorKind::InvalidInput)?);
            }
            Prefix::Verbatim(_) | Prefix::VerbatimDisk(_) | Prefix::VerbatimUNC(..) => {
                marked.push(text);
            }
            Prefix::DeviceNS(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "this is a device, not a file",
                ))
            }
        },
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    }
    super::wide(marked)
}

fn security(descriptor: &Descriptor) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    }
}

/// Open a private file. A link is refused. A new file has its access list from
/// the start; on one that exists it is repaired.
pub fn open_private(path: &Path, how: Private) -> io::Result<File> {
    let wide = wide_path(path)?;
    let descriptor = Descriptor::private(false)?;
    let (access, disposition) = match how {
        Private::Update | Private::Append => (GENERIC_READ | GENERIC_WRITE, OPEN_ALWAYS),
        Private::New => (GENERIC_WRITE | READ_CONTROL, CREATE_NEW),
    };
    // SAFETY: the path ends with a NUL, the attributes and the descriptor
    // outlive the call, and the new handle belongs to the new `File`.
    let file = unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &security(&descriptor),
            disposition,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        File::from_raw_handle(handle)
    };
    refuse_link(&file)?;
    make_private(&file)?;
    Ok(file)
}

/// Open `path` as `options` say, but refuse a link.
pub fn open_no_follow(options: &mut OpenOptions, path: &Path) -> io::Result<File> {
    let file = options
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    refuse_link(&file)?;
    Ok(file)
}

/// Symbolic links and junctions both count.
fn refuse_link(file: &File) -> io::Result<()> {
    if file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::other("it is a symbolic link"));
    }
    Ok(())
}

/// A handle that can only look at a file or directory, or at a link itself.
pub(super) fn open_to_inspect(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Create `dir` for this user only. Fails if anything has that name already.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    let wide = wide_path(dir)?;
    let descriptor = Descriptor::private(true)?;
    // SAFETY: the path ends with a NUL; the attributes and the descriptor
    // outlive the call.
    check(unsafe { CreateDirectoryW(wide.as_ptr(), &security(&descriptor)) })?;
    make_private(&open_to_inspect(dir)?).map(drop)
}

/// Create `dir` (and missing parents) for this user only.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if dir.is_dir() || dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_private_dir_all(parent)?;
    }
    match create_private_dir(dir) {
        // Another process was faster.
        Err(e) if e.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) && dir.is_dir() => Ok(()),
        result => result,
    }
}

/// Take a file away from everyone but its owner.
pub fn restrict_file(file: &File) -> io::Result<()> {
    make_private(file).map(drop)
}

/// Take a directory away from everyone but its owner.
pub fn restrict_dir(dir: &Path) -> io::Result<()> {
    restrict(dir).map(drop)
}

/// Make the file or directory at `path` private. Returns whether it was not.
pub fn restrict(path: &Path) -> io::Result<bool> {
    let file = open_to_inspect(path)?;
    refuse_link(&file)?;
    make_private(&file)
}

/// Check that a file which was just created is private and belongs to this
/// user, before anything is written to it. Says how it is protected.
pub fn ensure_private(file: &File) -> io::Result<&'static str> {
    make_private(file).map(|_| "only you have access")
}

/// Create the file `new` with the access list of `original`.
pub fn create_like(original: &Path, new: &Path) -> io::Result<File> {
    let path = wide_path(original)?;
    let mut length = 0;
    // SAFETY: the path ends with a NUL. Without a buffer, the call only says
    // how large one has to be.
    unsafe {
        GetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION,
            null_mut(),
            0,
            &mut length,
        );
    }
    // Pointer-sized elements, because the descriptor has to be aligned.
    let mut buffer = vec![0usize; (length as usize).div_ceil(size_of::<usize>())];
    // SAFETY: as above, and the buffer has the length that Windows asked for.
    check(unsafe {
        GetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    })?;
    let file = OpenOptions::new()
        .access_mode(GENERIC_WRITE | WRITE_DAC)
        .write(true)
        .create_new(true)
        .open(new)?;
    // SAFETY: `file` is open for this, and the buffer holds the descriptor
    // that Windows just wrote.
    check(unsafe {
        windows_sys::Win32::Security::SetKernelObjectSecurity(
            file.as_raw_handle(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
        )
    })?;
    Ok(file)
}

/// Write the entries of a directory to the disk.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    OpenOptions::new()
        .access_mode(FILE_WRITE_DATA | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?
        .sync_all()
}

/// Whether [`sync_dir`] failed because the file system cannot do it.
pub fn cannot_sync_dirs(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        [
            ERROR_INVALID_FUNCTION,
            ERROR_INVALID_PARAMETER,
            ERROR_NOT_SUPPORTED,
        ]
        .contains(&(code as u32))
    })
}

/// The absolute path without links. Windows returns it as `\\?\C:\…`, which
/// Node.js and `cmd.exe` do not take, so the mark is removed where the plain
/// path means the same.
pub fn canonicalize(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let path = fs::canonicalize(path)?;
    let plain = path.to_str().and_then(|text| {
        let rest = text.strip_prefix(r"\\?\")?;
        match rest.strip_prefix(r"UNC\") {
            Some(share) => Some(PathBuf::from(format!(r"\\{share}"))),
            None => Some(PathBuf::from(rest)),
        }
    });
    // `absolute` shows how Windows reads the plain path.
    Ok(match plain {
        Some(plain) if plain.as_os_str().len() < 240 && std::path::absolute(&plain)? == plain => {
            plain
        }
        _ => path,
    })
}

/// A number that changes when another file takes the place of this one.
pub fn file_id(path: &Path) -> io::Result<u64> {
    let file = open_to_inspect(path)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is open, and `info` receives the answer.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) })?;
    Ok(u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow))
}

/// Who may change the program at `path`, apart from this user, the system and
/// administrators. `None` when nobody.
pub(super) fn changeable(path: &Path) -> io::Result<bool> {
    // Follows links: the program behind them is what runs.
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    Ok(!strangers(file.as_raw_handle(), Right::Change)?.is_empty())
}

/// Let everyone change what is at `path`.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn expose(path: &Path) {
    let file = open_to_inspect(path).expect("open");
    super::access::expose(&file).expect("change the access list");
}

/// Make `link` point to `target`. Needs an administrator or developer mode.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub fn symlink(target: &Path, link: &Path) {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link).expect("create a link");
    } else {
        std::os::windows::fs::symlink_file(target, link).expect("create a link");
    }
}
