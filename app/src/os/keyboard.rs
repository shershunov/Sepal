use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_CAPITAL};

/// Returns the Caps Lock state as of the last key message of this thread.
pub(crate) fn caps_lock_on() -> bool {
    // SAFETY: GetKeyState has no pointer argument.
    let state = unsafe { GetKeyState(i32::from(VK_CAPITAL)) };
    state & 1 != 0
}
