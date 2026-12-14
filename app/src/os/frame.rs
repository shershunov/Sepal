use std::ffi::c_void;

use windows_sys::Win32::Graphics::Dwm::{
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXICON, SM_CXSMICON};

/// Returns the small and the large icon size in pixels. The sizes match the scale of the main
/// screen. Windows shows the small icon in the title bar and the large icon in the taskbar and in
/// Alt+Tab.
pub(crate) fn icon_sizes() -> (u32, u32) {
    // SAFETY: the calls read system metrics and have no pointer arguments.
    let (small, large) = unsafe { (GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CXICON)) };
    let size = |value: i32, default: u32| {
        u32::try_from(value)
            .ok()
            .filter(|&value| value > 0)
            .unwrap_or(default)
    };
    (size(small, 16), size(large, 32))
}

/// Asks Windows 11 for round corners on the frameless window. Windows 10 does not support the
/// request and returns an error code.
pub(crate) fn round_corners(window: isize) -> Result<(), i32> {
    let preference = DWMWCP_ROUND;
    // SAFETY: Windows checks the handle and returns an error for a handle that is not valid. The
    // value lives during the call.
    let result = unsafe {
        DwmSetWindowAttribute(
            window as *mut c_void,
            u32::try_from(DWMWA_WINDOW_CORNER_PREFERENCE).unwrap_or_default(),
            (&raw const preference).cast(),
            u32::try_from(size_of_val(&preference)).unwrap_or_default(),
        )
    };
    if result < 0 { Err(result) } else { Ok(()) }
}
