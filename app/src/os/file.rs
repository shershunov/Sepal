use std::fs::{self, File};
use std::io::{self, Write as _};
use std::os::windows::ffi::OsStrExt as _;
use std::path::Path;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Memory that a function of Windows allocates and that the caller frees with LocalFree.
struct Local(*mut core::ffi::c_void);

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
/// `text` points to UTF-16 units, and one of them is a null.
unsafe fn wide_text(text: *const u16) -> String {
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
fn user_sid() -> io::Result<String> {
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

/// The access list as text: full access for the account `sid`, the system account and the
/// administrators. The list has the protected flag, so the file inherits no entry from its folder.
fn access_list(sid: &str) -> String {
    format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)")
}

/// Replaces the access list of a file or a folder. `list` is the new list in the text format of
/// Windows. The new list has the protected flag: no entry comes from the parent folder.
fn set_access_list(path: &Path, list: &str) -> io::Result<()> {
    let list: Vec<u16> = list.encode_utf16().chain([0]).collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the text ends with a null and lives during the call. The function allocates the
    // descriptor.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            list.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            std::ptr::null_mut(),
        )
    } != 0;
    if !converted || descriptor.is_null() {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Local(descriptor);
    let mut present = 0;
    let mut defaulted = 0;
    let mut list: *mut ACL = std::ptr::null_mut();
    // SAFETY: the descriptor is valid until `descriptor` drops. The function writes a pointer
    // into the descriptor.
    let found = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut present,
            &raw mut list,
            &raw mut defaulted,
        )
    } != 0;
    if !found || present == 0 || list.is_null() {
        return Err(io::Error::last_os_error());
    }
    let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the name ends with a null. The list points into the descriptor, which lives during
    // the call. The owner, the group and the audit list are null, and the flags do not select
    // them.
    let status = unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            list,
            std::ptr::null(),
        )
    };
    match i32::try_from(status) {
        Ok(0) => Ok(()),
        Ok(code) => Err(io::Error::from_raw_os_error(code)),
        Err(_) => Err(io::Error::other(
            "the access list of the file did not change",
        )),
    }
}

/// Writes `bytes` to a file that only the user, the system account and the administrators can
/// open. OpenSSH for Windows refuses a private key file that another account can read. The file
/// gets its access list before it gets the bytes. The function then reads the file and compares
/// it with `bytes`. After a failure, no file stays.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    let written = user_sid()
        .and_then(|sid| set_access_list(path, &access_list(&sid)))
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
        // The write already failed. A file that stays is empty or incomplete.
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
    };

    use super::*;

    /// The access list of a file as text.
    fn access_list_of(path: &Path) -> String {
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

    #[test]
    fn write_private_gives_the_file_to_the_user_only() {
        let folder = std::env::temp_dir().join(format!("sepal-private-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("key");
        let sid = user_sid().unwrap();
        // In this folder, each new file gets an entry that lets each account read it.
        set_access_list(&folder, &format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FR;;;WD)")).unwrap();
        let entries = [
            format!("(A;;FA;;;{sid})"),
            "(A;;FA;;;SY)".to_owned(),
            "(A;;FA;;;BA)".to_owned(),
        ];
        // The first write makes a new file. The second write replaces a file that each account
        // can read.
        for bytes in [&b"first key"[..], b"second key"] {
            write_private(&path, bytes).unwrap();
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
    fn write_private_leaves_no_file_after_a_failure() {
        let folder = std::env::temp_dir().join(format!("sepal-no-folder-{}", std::process::id()));
        let path = folder.join("key");
        assert!(write_private(&path, b"key").is_err());
        assert!(!path.exists());
    }
}
