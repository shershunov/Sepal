use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, GetVolumeInformationByHandleW,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Memory that a function of Windows allocates and that the caller frees with LocalFree.
pub(super) struct Local(pub(super) *mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: the pointer comes from a function that allocates with LocalAlloc. No other code
        // frees it. If the call fails, the memory stays until the process ends.
        unsafe { LocalFree(self.0) };
    }
}

/// Reads a UTF-16 text that ends with a null.
///
/// # Safety
///
/// `text` must point to UTF-16 units, and one of them must be a null.
pub(super) unsafe fn wide_text(text: *const u16) -> String {
    let mut len = 0;
    // SAFETY: the caller gives a text with a null, so each read is inside the text.
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
}

/// The security identifier of the user of this process as text, for example `S-1-5-21-1-2-3-1001`.
pub(super) fn user_sid() -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo handle of the process is always valid. The function writes the handle
    // of the token.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) } != 0;
    if !opened {
        return Err(io::Error::last_os_error());
    }
    let sid = token_sid(token);
    // SAFETY: the handle comes from OpenProcessToken. If the call fails, the handle stays open
    // until the process ends.
    unsafe { CloseHandle(token) };
    sid
}

fn token_sid(token: HANDLE) -> io::Result<String> {
    let mut len = 0_u32;
    // SAFETY: for a null buffer with the length 0, the function writes only the necessary length.
    // The call fails on purpose, and the second call gives the error if one occurs.
    unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &raw mut len) };
    // Units of 8 bytes give the buffer the alignment of TOKEN_USER.
    let units = usize::try_from(len)
        .unwrap_or(0)
        .max(size_of::<TOKEN_USER>())
        .div_ceil(8);
    let mut buffer = vec![0_u64; units];
    // SAFETY: the buffer has `len` bytes or more and lives during the call.
    let read = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            len,
            &raw mut len,
        )
    } != 0;
    if !read {
        return Err(io::Error::last_os_error());
    }
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: after a successful call, the buffer holds a TOKEN_USER. Its identifier points into
    // the buffer, which lives during the call. The function allocates the text.
    let converted = unsafe {
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        ConvertSidToStringSidW(user.User.Sid, &raw mut text)
    } != 0;
    if !converted || text.is_null() {
        return Err(io::Error::last_os_error());
    }
    let text = Local(text.cast());
    // SAFETY: ConvertSidToStringSidW wrote a UTF-16 text with a null at the end.
    Ok(unsafe { wide_text(text.0.cast()) })
}

/// Returns the access list as text. It gives full access to the account `sid`, the system account
/// and the administrators. The list has the protected flag, so the file inherits no entry from its
/// folder.
fn access_list(sid: &str) -> String {
    format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)")
}

/// Makes a security descriptor from its text form, for example the text of `access_list`.
pub(super) fn descriptor(text: &str) -> io::Result<Local> {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the text ends with a null and lives during the call. The function allocates the
    // descriptor.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            std::ptr::null_mut(),
        )
    } != 0;
    if !converted || descriptor.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(Local(descriptor))
}

/// Creates a new file with a private access list. Only the user, the system account and the
/// administrators can open the file. The list applies from the creation of the file. Fails if a
/// file exists at `path`.
fn create_private(path: &Path) -> io::Result<File> {
    let descriptor = descriptor(&access_list(&user_sid()?))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the name ends with a null. The attributes and their descriptor live during the
    // call. The share mode 0 keeps other handles out until the file closes.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &raw const attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the handle comes from CreateFileW, and no other code owns it. The file closes it.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Returns an error if the disk of the file does not keep access lists. An example is a FAT drive.
fn check_access_lists(file: &File) -> io::Result<()> {
    let mut flags = 0_u32;
    // SAFETY: the handle belongs to an open file. The buffers for the names are null with the
    // length 0, so the function writes only the flags.
    let read = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut flags,
            std::ptr::null_mut(),
            0,
        )
    } != 0;
    if !read {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the disk does not keep access lists",
        ));
    }
    Ok(())
}

/// Writes `bytes` to a new file. Only the user, the system account and the administrators can
/// open the file. An old file at `path` goes away first. Its access list can be wider, and another
/// program can hold it open. With `need_access_list`, a disk without access lists gets no file.
/// OpenSSH for Windows refuses a private key file that another account can read. After the write,
/// the function reads the file and compares it with `bytes`. After a failure, no file stays.
pub(crate) fn write_private(path: &Path, bytes: &[u8], need_access_list: bool) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = create_private(path)?;
    let checked = if need_access_list {
        check_access_lists(&file)
    } else {
        Ok(())
    };
    let written = checked
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| {
        if fs::read(path)? == bytes {
            Ok(())
        } else {
            Err(io::Error::other(
                "the file on the disk is different from the data",
            ))
        }
    });
    if result.is_err() {
        // The function fails anyway. A file that stays does not hold a correct copy of `bytes`.
        let _ = fs::remove_file(path);
    }
    result
}

/// Puts the file `from` at the place of `to`. Windows writes the change to the disk before the call
/// returns. Thus a power loss after a save keeps the new file. MoveFileExW fails while another
/// program holds `to` open, for example a sync client. Then the usual rename runs, and the change
/// can stay in the cache of Windows for some seconds.
pub(crate) fn replace(from: &Path, to: &Path) -> io::Result<()> {
    let from_name: Vec<u16> = from.as_os_str().encode_wide().chain([0]).collect();
    let to_name: Vec<u16> = to.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the two names end with a null and live during the call.
    let moved = unsafe {
        MoveFileExW(
            from_name.as_ptr(),
            to_name.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } != 0;
    // After a refusal, the rename gives the result. The first error has no further use.
    if moved { Ok(()) } else { fs::rename(from, to) }
}

/// The access list of a file as text.
#[cfg(test)]
pub(crate) fn access_list_of(path: &Path) -> String {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the name ends with a null. The function allocates the descriptor. The other
    // results are null, and the function does not write them.
    let status = unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut descriptor,
        )
    };
    assert_eq!(status, 0);
    let descriptor = Local(descriptor);
    let mut text: *mut u16 = std::ptr::null_mut();
    // SAFETY: the descriptor is valid until `descriptor` drops. The function allocates the
    // text.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            std::ptr::null_mut(),
        )
    } != 0;
    assert!(converted);
    let text = Local(text.cast());
    // SAFETY: the function wrote a UTF-16 text with a null at the end.
    unsafe { wide_text(text.0.cast()) }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::windows::fs::OpenOptionsExt as _;

    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    use super::*;

    /// Replaces the access list of a file or a folder. `list` is the new list in the text format
    /// of Windows.
    fn set_access_list(path: &Path, list: &str) {
        let descriptor = descriptor(list).unwrap();
        let mut present = 0;
        let mut defaulted = 0;
        let mut acl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor is valid until `descriptor` drops. The function writes to `acl` a
        // pointer into the descriptor.
        let found = unsafe {
            GetSecurityDescriptorDacl(
                descriptor.0,
                &raw mut present,
                &raw mut acl,
                &raw mut defaulted,
            )
        } != 0;
        assert!(found && present != 0 && !acl.is_null());
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the name ends with a null. The list points into the descriptor, which lives
        // during the call. The owner, the group and the audit list are null, and the flags do not
        // select them.
        let status = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                acl,
                std::ptr::null(),
            )
        };
        assert_eq!(status, 0);
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let folder = std::env::temp_dir().join(format!("sepal-{name}-{}", std::process::id()));
        // A failed run can leave the folder. A missing folder is the normal case.
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn write_private_gives_the_file_to_the_user_only() {
        let folder = folder("private");
        let path = folder.join("key");
        let sid = user_sid().unwrap();
        // In this folder, each new file gets an entry that lets each account read it.
        set_access_list(&folder, &format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FR;;;WD)"));
        let entries = [
            format!("(A;;FA;;;{sid})"),
            "(A;;FA;;;SY)".to_owned(),
            "(A;;FA;;;BA)".to_owned(),
        ];
        // The first write makes a new file. The second write replaces a file that each account
        // can read.
        for bytes in [&b"first key"[..], b"second key"] {
            write_private(&path, bytes, true).unwrap();
            assert_eq!(fs::read(&path).unwrap(), bytes);
            let list = access_list_of(&path);
            assert!(list.starts_with("D:P"), "{list}");
            assert_eq!(list.matches('(').count(), entries.len(), "{list}");
            for entry in &entries {
                assert!(list.contains(entry), "{list}");
            }
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"a file with the access list of the folder").unwrap();
            assert!(access_list_of(&path).contains(";WD)"));
        }
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_handle_from_before_the_write_does_not_read_the_key() {
        let folder = folder("held");
        let path = folder.join("key");
        fs::write(&path, b"old file").unwrap();
        // Another program opened the file before the export. Windows checks the access list only
        // when a program opens a file.
        let mut held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&path)
            .unwrap();
        write_private(&path, b"secret key", true).unwrap();
        let mut seen = Vec::new();
        held.read_to_end(&mut seen).unwrap();
        assert_eq!(seen, b"old file");
        assert_eq!(fs::read(&path).unwrap(), b"secret key");
        drop(held);
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn replace_puts_the_new_file_in_place() {
        let folder = folder("replace");
        let (from, to) = (folder.join("new"), folder.join("vault"));
        fs::write(&from, b"new").unwrap();
        fs::write(&to, b"old").unwrap();
        replace(&from, &to).unwrap();
        assert_eq!(fs::read(&to).unwrap(), b"new");
        assert!(!from.exists());
        // A sync client can hold the file open with the right to delete it.
        fs::write(&from, b"newer").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&to)
            .unwrap();
        replace(&from, &to).unwrap();
        drop(held);
        assert_eq!(fs::read(&to).unwrap(), b"newer");
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn write_private_leaves_no_file_after_a_failure() {
        let folder = std::env::temp_dir().join(format!("sepal-no-folder-{}", std::process::id()));
        let path = folder.join("key");
        assert!(write_private(&path, b"key", true).is_err());
        assert!(!path.exists());
    }
}
