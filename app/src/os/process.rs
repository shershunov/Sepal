use std::io;

use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

use super::file::{descriptor, user_sid};

/// The rights of the user to the process. The user can wait for it, read its name and end it.
const USER_RIGHTS: u32 = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;

/// Limits the access of the other programs of the user to this process. Without the access list,
/// the other programs of the user can read the memory of Sepal. The owner rights get only the read
/// of the list. Thus a program of the user cannot give itself the rights again. An administrator
/// with the debug privilege still gets each right.
pub(crate) fn protect() -> io::Result<()> {
    let list = format!("D:P(A;;{USER_RIGHTS:#x};;;{})(A;;RC;;;OW)", user_sid()?);
    let descriptor = descriptor(&list)?;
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
    if !found || present == 0 || acl.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the pseudo handle of the process is always valid. The list points into the
    // descriptor, which lives during the call. The owner, the group and the audit list are null,
    // and the flags do not select them.
    let status = unsafe {
        SetSecurityInfo(
            GetCurrentProcess(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl,
            std::ptr::null(),
        )
    };
    match i32::try_from(status) {
        Ok(0) => Ok(()),
        Ok(code) => Err(io::Error::from_raw_os_error(code)),
        Err(_) => Err(io::Error::other(
            "the access list of the process did not change",
        )),
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

    use super::super::file::{Local, wide_text};
    use super::*;

    /// The access list of this process as text.
    fn process_access_list() -> String {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: the pseudo handle of the process is always valid. The function allocates the
        // descriptor. The other results are null, and the function does not write them.
        let status = unsafe {
            GetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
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

    /// The test reads the access list and does not call OpenProcess. An elevated shell can have
    /// the debug privilege, and then each call of OpenProcess passes. The other tests read the
    /// memory of the process through its pseudo handle. Windows does not check the list for that
    /// handle.
    #[test]
    fn the_process_gives_the_user_no_access_to_its_memory() {
        protect().unwrap();
        let list = process_access_list();
        assert!(list.starts_with("D:P"), "{list}");
        assert_eq!(list.matches('(').count(), 2, "{list}");
        let user = format!("(A;;{USER_RIGHTS:#x};;;{})", user_sid().unwrap());
        assert!(list.contains(&user), "{list}");
        assert!(list.contains("(A;;RC;;;OW)"), "{list}");
    }
}
