use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Returns the seconds since the last keyboard, mouse or touch input in the session. The input
/// can go to any program.
pub(crate) fn idle_seconds() -> Option<u64> {
    let mut info = LASTINPUTINFO {
        cbSize: u32::try_from(size_of::<LASTINPUTINFO>()).ok()?,
        dwTime: 0,
    };
    // SAFETY: the structure lives during the call and has its size in `cbSize`.
    let ok = unsafe { GetLastInputInfo(&raw mut info) } != 0;
    if !ok {
        return None;
    }
    // SAFETY: GetTickCount has no arguments.
    let now = unsafe { GetTickCount() };
    // The tick count wraps after 49.7 days. The difference of two counts stays correct.
    Some(u64::from(now.wrapping_sub(info.dwTime)) / 1000)
}

pub(crate) fn session_locked() -> bool {
    let mut buffer: *mut u16 = std::ptr::null_mut();
    let mut length = 0_u32;
    // SAFETY: the function allocates the buffer and writes its address and length. A null server
    // handle is the current server.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            std::ptr::null_mut(),
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &raw mut buffer,
            &raw mut length,
        )
    } != 0;
    if !ok || buffer.is_null() {
        return false;
    }
    let size = usize::try_from(length).unwrap_or(0);
    let locked = size >= size_of::<WTSINFOEXW>() && {
        // SAFETY: the buffer holds a WTSINFOEXW, as WTSSessionInfoEx defines, and it is large
        // enough. Level 1 is the only level of the union.
        unsafe {
            let info = &*buffer.cast::<WTSINFOEXW>();
            info.Level == 1
                && info.Data.WTSInfoExLevel1.SessionFlags
                    == i32::try_from(WTS_SESSIONSTATE_LOCK).unwrap_or(-1)
        }
    };
    // SAFETY: the buffer comes from WTSQuerySessionInformationW.
    unsafe { WTSFreeMemory(buffer.cast()) };
    locked
}
