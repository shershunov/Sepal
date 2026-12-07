use std::ffi::c_void;
use std::sync::Mutex;

use windows_sys::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, HPOWERNOTIFY, RegisterSuspendResumeNotification,
    UnregisterSuspendResumeNotification,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND};

/// The action before a suspend. Windows calls `notify` on a thread of its own.
static BEFORE_SUSPEND: Mutex<Option<fn()>> = Mutex::new(None);

/// The registration of the suspend notification. Windows stops the notification at the drop.
pub(crate) struct SuspendWatch {
    handle: HPOWERNOTIFY,
    /// Windows gives no lifetime for the parameters, so they live as long as the registration.
    _parameters: Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
}

/// Runs `action` before Windows suspends or hibernates the computer. Windows waits until `action`
/// returns, for about two seconds at most. Returns `None` if Windows refuses the registration.
pub(crate) fn watch_suspend(action: fn()) -> Option<SuspendWatch> {
    *BEFORE_SUSPEND
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(action);
    let parameters = Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(notify),
        Context: std::ptr::null_mut(),
    });
    // SAFETY: with DEVICE_NOTIFY_CALLBACK, the recipient is the address of the parameters. The box
    // keeps them at that address until the registration ends.
    let handle = unsafe {
        RegisterSuspendResumeNotification(
            (&raw const *parameters).cast_mut().cast(),
            DEVICE_NOTIFY_CALLBACK,
        )
    };
    (handle != 0).then_some(SuspendWatch {
        handle,
        _parameters: parameters,
    })
}

impl Drop for SuspendWatch {
    fn drop(&mut self) {
        // SAFETY: the handle comes from RegisterSuspendResumeNotification and ends here once. If the
        // call fails, the registration stays until the process ends.
        unsafe { UnregisterSuspendResumeNotification(self.handle) };
    }
}

/// The callback of the notification. `kind` is a power event, for example `PBT_APMSUSPEND`.
unsafe extern "system" fn notify(
    _context: *const c_void,
    kind: u32,
    _setting: *const c_void,
) -> u32 {
    if kind == PBT_APMSUSPEND {
        let action = *BEFORE_SUSPEND
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(action) = action {
            action();
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use windows_sys::Win32::UI::WindowsAndMessaging::PBT_APMRESUMEAUTOMATIC;

    use super::*;

    static CALLS: AtomicUsize = AtomicUsize::new(0);

    fn count() {
        CALLS.fetch_add(1, Ordering::SeqCst);
    }

    #[test]
    fn only_a_suspend_runs_the_action() {
        let watch = watch_suspend(count);
        assert!(watch.is_some(), "Windows accepts the registration");
        // SAFETY: the callback reads no pointer argument.
        unsafe {
            notify(std::ptr::null(), PBT_APMRESUMEAUTOMATIC, std::ptr::null());
            assert_eq!(CALLS.load(Ordering::SeqCst), 0);
            notify(std::ptr::null(), PBT_APMSUSPEND, std::ptr::null());
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        drop(watch);
    }
}
