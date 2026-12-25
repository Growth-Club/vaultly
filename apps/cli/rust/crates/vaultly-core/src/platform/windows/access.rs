//! Access lists: who may use a file, a directory or this process.
//!
//! What mode 0600 or 0700 says on Unix, an access list says here: this user,
//! and nobody else. Administrators and the system can take ownership of
//! anything, as root can on Unix, so they do not count as other users.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, GENERIC_ALL, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetAce, GetTokenInformation, LookupAccountSidW, SetKernelObjectSecurity, TokenUser,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    ReOpenFile, DELETE, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
    FILE_WRITE_EA, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::check;

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// Owns the files that Windows Update installs.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Stands for whoever creates a file in the directory.
const CREATOR_OWNER: &str = "S-1-3-0";
/// Stands for the owner, who is checked separately.
const OWNER_RIGHTS: &str = "S-1-3-4";

/// Rights that let somebody change a file, or replace what a directory holds.
const CHANGE: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// What the owner does about [`writable_by_others`].
pub const FIX_WRITABLE: &str = "take that right away in the file's security settings";

/// A security descriptor in memory that Windows allocated.
pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: Windows allocated it with LocalAlloc, and this is the only
        // place that frees it.
        unsafe { LocalFree(self.0) };
    }
}

impl Descriptor {
    fn from_text(text: &str) -> io::Result<Self> {
        let text = super::wide(text)?;
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `text` ends with a NUL, and `descriptor` receives a pointer
        // that `Descriptor` frees.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        })?;
        Ok(Self(descriptor))
    }

    /// Full access for this user and none for anyone else, also for what a
    /// directory will hold. Nothing is inherited from the parent.
    pub(super) fn private(directory: bool) -> io::Result<Self> {
        let me = current_user()?;
        let inherit = if directory { "OICI" } else { "" };
        Self::from_text(&format!("O:{me}D:P(A;{inherit};FA;;;{me})"))
    }

    /// For a process: its user may end it, wait for it and see that it exists,
    /// but not read its memory. Without the entry for the owner's own rights
    /// (`OW`), the user could simply change this list.
    pub(super) fn closed_process() -> io::Result<Self> {
        let me = current_user()?;
        // SYNCHRONIZE | READ_CONTROL | PROCESS_QUERY_LIMITED_INFORMATION |
        // PROCESS_TERMINATE
        Self::from_text(&format!(
            "D:P(A;;GA;;;SY)(A;;0x121001;;;OW)(A;;0x121001;;;{me})"
        ))
    }

    pub(super) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Replace the access list of `handle`, and the owner if `owner` says so.
    /// What a directory holds keeps its own list.
    pub(super) fn apply(&self, handle: HANDLE, owner: bool) -> io::Result<()> {
        let mut parts: OBJECT_SECURITY_INFORMATION =
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if owner {
            parts |= OWNER_SECURITY_INFORMATION;
        }
        // SAFETY: the caller keeps `handle` open, and the descriptor is valid.
        check(unsafe { SetKernelObjectSecurity(handle, parts, self.0) })
    }
}

/// The identifier of the user this process runs as, such as `S-1-5-21-…`.
fn current_user() -> io::Result<&'static str> {
    static USER: OnceLock<String> = OnceLock::new();
    if let Some(user) = USER.get() {
        return Ok(user);
    }
    let mut token: HANDLE = null_mut();
    // SAFETY: the process handle needs no closing, and `token` is closed below.
    check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // Pointer-sized elements, so that TOKEN_USER is aligned.
    let mut buffer = [0usize; 32];
    let mut length = 0;
    // SAFETY: the buffer is as large as it says. TOKEN_USER and the identifier
    // it points to both lie inside it, and it outlives their use.
    let user = unsafe {
        let read = check(GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32,
            &mut length,
        ));
        CloseHandle(token);
        read?;
        sid_text((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)?
    };
    Ok(USER.get_or_init(|| user))
}

/// # Safety
/// `sid` must point to a valid security identifier.
unsafe fn sid_text(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: `sid` is valid, says the caller. The string ends with a NUL and
    // is freed once it is copied.
    unsafe {
        check(ConvertSidToStringSidW(sid, &mut text))?;
        let length = (0..).take_while(|i| *text.add(*i) != 0).count();
        let copy = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(copy)
    }
}

/// The account's name for messages, or its identifier.
///
/// # Safety
/// `sid` must point to a valid security identifier.
unsafe fn sid_name(sid: PSID) -> String {
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut name_length, mut domain_length) = (name.len() as u32, domain.len() as u32);
    let mut kind = 0;
    // SAFETY: `sid` is valid, says the caller, and the buffers are as large as
    // their lengths say.
    unsafe {
        let found = LookupAccountSidW(
            null(),
            sid,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut kind,
        );
        if found == 0 {
            return sid_text(sid).unwrap_or_else(|_| "an unknown account".into());
        }
    }
    String::from_utf16_lossy(&name[..name_length as usize])
}

/// The part of an access list a question is about.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Right {
    /// Any access at all, also to what a directory will hold.
    Any,
    /// Changing or replacing the file.
    Change,
}

/// Who, apart from this user, the system and administrators, has `right` to
/// the file or directory behind `handle`.
pub(super) fn strangers(handle: HANDLE, right: Right) -> io::Result<Vec<String>> {
    let (mut owner, mut list): (PSID, *mut ACL) = (null_mut(), null_mut());
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: every out pointer is valid. `owner` and `list` point into the
    // descriptor, which `_descriptor` keeps until the end of this function.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut list,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let _descriptor = Descriptor(descriptor);
    let me = current_user()?;
    let trusted =
        |sid: &str| sid == me || [SYSTEM, ADMINISTRATORS, TRUSTED_INSTALLER].contains(&sid);
    let mut found = Vec::new();
    if owner.is_null() || list.is_null() {
        // No list means that everybody may do everything. File systems without
        // access lists report that.
        return Ok(vec!["everyone".into()]);
    }
    // SAFETY: `owner` is a valid identifier inside the descriptor.
    unsafe {
        if !trusted(&sid_text(owner)?) {
            found.push(sid_name(owner));
        }
    }
    // SAFETY: `list` is a valid access list inside the descriptor.
    let entries = unsafe { (*list).AceCount };
    for index in 0..entries {
        let mut entry = null_mut();
        // SAFETY: `index` is below the number of entries.
        check(unsafe { GetAce(list, index.into(), &mut entry) })?;
        // SAFETY: every entry begins with this header.
        let header = unsafe { *entry.cast::<ACE_HEADER>() };
        let kind = u32::from(header.AceType);
        if kind == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        if kind != ACCESS_ALLOWED_ACE_TYPE {
            // Conditional and object entries: who they mean is not decided here.
            found.push("a conditional rule".into());
            continue;
        }
        let only_inherited = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
        if only_inherited && right == Right::Change {
            continue;
        }
        let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
        // SAFETY: an entry of this type is an ACCESS_ALLOWED_ACE, and the
        // identifier begins at SidStart.
        let (mask, sid) = unsafe { ((*entry).Mask, (&raw mut (*entry).SidStart).cast()) };
        let concerned = match right {
            Right::Any => mask != 0,
            Right::Change => mask & CHANGE != 0,
        };
        // SAFETY: as above.
        let text = unsafe { sid_text(sid)? };
        let placeholder = text == OWNER_RIGHTS || (text == CREATOR_OWNER && only_inherited);
        if concerned && !placeholder && !trusted(&text) {
            // SAFETY: as above.
            found.push(unsafe { sid_name(sid) });
        }
    }
    found.dedup();
    Ok(found)
}

/// What it takes to read an access list.
pub(super) const INSPECT: u32 = READ_CONTROL | SYNCHRONIZE;
/// What it takes to replace an access list and the owner.
const REPLACE: u32 = INSPECT | WRITE_DAC | WRITE_OWNER;

/// Open the same file once more with `rights` to its access list, which the
/// handle of an ordinary open does not have. Windows cannot do this with a
/// directory.
fn reopen(file: &File, rights: u32) -> io::Result<File> {
    // SAFETY: `file` is open, and the new handle belongs to the new `File`.
    unsafe {
        let handle = ReOpenFile(
            file.as_raw_handle(),
            rights,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_FLAG_OPEN_REPARSE_POINT,
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(File::from_raw_handle(handle))
    }
}

/// Take an open file away from everyone but this user. Returns whether
/// anything had to change.
pub(super) fn make_file_private(file: &File) -> io::Result<bool> {
    make_private(|rights| reopen(file, rights))
}

/// Take what `open` opens away from everyone but this user, and check that
/// this worked: a file system without access lists cannot keep the promise.
/// Returns whether anything had to change.
pub(super) fn make_private(open: impl Fn(u32) -> io::Result<File>) -> io::Result<bool> {
    if strangers(open(INSPECT)?.as_raw_handle(), Right::Any)?.is_empty() {
        return Ok(false);
    }
    let file = open(REPLACE)?;
    let handle = file.as_raw_handle();
    Descriptor::private(file.metadata()?.is_dir())?.apply(handle, true)?;
    let left = strangers(handle, Right::Any)?;
    if !left.is_empty() {
        return Err(io::Error::other(format!(
            "{} can still use it; this drive may not support access lists",
            left.join(", ")
        )));
    }
    Ok(true)
}

fn described(path: &Path, right: Right, what: &str) -> io::Result<Option<String>> {
    let file = super::files::open_itself(path, INSPECT)?;
    let who = strangers(file.as_raw_handle(), right)?;
    Ok((!who.is_empty()).then(|| format!("{what} by {}", who.join(", "))))
}

/// How other users can use the file or directory at `path`, or `None`.
pub fn exposure(path: &Path) -> io::Result<Option<String>> {
    described(path, Right::Any, "accessible")
}

/// How other users can change the file at `path`, or `None`.
pub fn writable_by_others(path: &Path) -> io::Result<Option<String>> {
    described(path, Right::Change, "writable")
}

/// Let everyone do everything with what is at `path`.
#[cfg(any(test, feature = "insecure-test-kdf"))]
pub(super) fn expose(path: &Path) -> io::Result<()> {
    let file = super::files::open_itself(path, REPLACE)?;
    Descriptor::from_text("D:P(A;;FA;;;WD)")?.apply(file.as_raw_handle(), false)
}
