use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
    OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

/// The length of the path buffer in UTF-16 units: the longest path of Windows.
const PATH_UNITS: usize = 32_768;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Filter {
    pub(crate) name: &'static str,
    pub(crate) pattern: &'static str,
    /// The extension that the save dialog adds, without the dot.
    pub(crate) extension: &'static str,
}

/// A COM single-threaded apartment for the shell dialog on this thread.
struct Apartment {
    started: bool,
}

impl Apartment {
    fn start() -> Self {
        // SAFETY: the reserved argument is null, as the function requires.
        let result = unsafe {
            CoInitializeEx(
                std::ptr::null(),
                u32::try_from(COINIT_APARTMENTTHREADED).unwrap_or_default(),
            )
        };
        Self {
            started: result >= 0,
        }
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        if self.started {
            // SAFETY: each successful CoInitializeEx needs one CoUninitialize on the same thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn path_from(buffer: &[u16]) -> Option<PathBuf> {
    let end = buffer.iter().position(|unit| *unit == 0)?;
    let units = buffer.get(..end)?;
    (!units.is_empty()).then(|| PathBuf::from(OsString::from_wide(units)))
}

/// Shows a dialog above the owner window and waits for the user. With `save`, the dialog selects a
/// file to save and starts with that name. With `ask_replace`, the save dialog asks before it
/// selects a file that exists. With `folder`, the dialog starts in that folder. Returns `None` if
/// the user cancels. The call blocks its thread until the dialog closes, so call it on a separate
/// thread.
pub(crate) fn select(
    owner: isize,
    title: &str,
    filter: Filter,
    save: Option<&Path>,
    ask_replace: bool,
    folder: Option<&Path>,
) -> Option<PathBuf> {
    // A filter is pairs of a name and a pattern list, each with a null. A second null ends it.
    let filter_text: Vec<u16> = format!("{}\0{}\0\0", filter.name, filter.pattern)
        .encode_utf16()
        .collect();
    let title = wide(title);
    let extension = wide(filter.extension);
    let folder: Option<Vec<u16>> =
        folder.map(|folder| folder.as_os_str().encode_wide().chain([0]).collect());
    let mut file = vec![0_u16; PATH_UNITS];
    if let Some(initial) = save {
        let units: Vec<u16> = initial.as_os_str().encode_wide().collect();
        if let Some(target) = file.get_mut(..units.len())
            && units.len() < PATH_UNITS
        {
            target.copy_from_slice(&units);
        }
    }
    let mut flags = OFN_EXPLORER | OFN_NOCHANGEDIR | OFN_HIDEREADONLY | OFN_PATHMUSTEXIST;
    if save.is_none() {
        flags |= OFN_FILEMUSTEXIST;
    } else if ask_replace {
        flags |= OFN_OVERWRITEPROMPT;
    }
    let mut dialog = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).ok()?,
        hwndOwner: owner as *mut core::ffi::c_void,
        lpstrFilter: filter_text.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: u32::try_from(file.len()).ok()?,
        lpstrTitle: title.as_ptr(),
        lpstrDefExt: extension.as_ptr(),
        lpstrInitialDir: folder.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        Flags: flags,
        ..OPENFILENAMEW::default()
    };
    let apartment = Apartment::start();
    // SAFETY: the structure and its buffers live until the call returns. The file buffer has the
    // length that `nMaxFile` gives.
    let selected = unsafe {
        if save.is_some() {
            GetSaveFileNameW(&raw mut dialog)
        } else {
            GetOpenFileNameW(&raw mut dialog)
        }
    } != 0;
    drop(apartment);
    if selected { path_from(&file) } else { None }
}
