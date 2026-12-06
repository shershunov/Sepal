use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_ALLOWMULTISELECT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
    OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};

/// The length of the path buffer in UTF-16 units: the longest path of Windows.
const PATH_UNITS: usize = 32_768;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Filter {
    pub(crate) name: &'static str,
    pub(crate) pattern: &'static str,
    /// The extension that the save dialog adds, without the dot. With an empty text, the dialog
    /// adds no extension.
    pub(crate) extension: &'static str,
}

/// What the dialog selects.
#[derive(Clone, Copy)]
enum Target<'a> {
    /// One file that exists.
    Open,
    /// One or more files that exist.
    OpenMany,
    /// A file to save. The dialog starts with the name `initial`. With `ask_replace`, the dialog
    /// asks before it selects a file that exists.
    Save {
        initial: &'a Path,
        ask_replace: bool,
    },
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

/// Reads the paths from the buffer of the dialog. The buffer holds texts with a null after each
/// text and one more null at the end. One text is the path of one file. With more texts, the
/// first is the folder and each next text is a file name in it.
fn paths_from(buffer: &[u16]) -> Vec<PathBuf> {
    let mut texts = buffer
        .split(|unit| *unit == 0)
        .take_while(|text| !text.is_empty())
        .map(|text| PathBuf::from(OsString::from_wide(text)));
    let Some(first) = texts.next() else {
        return Vec::new();
    };
    let files: Vec<PathBuf> = texts.map(|name| first.join(name)).collect();
    if files.is_empty() { vec![first] } else { files }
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
    let target = save.map_or(Target::Open, |initial| Target::Save {
        initial,
        ask_replace,
    });
    run(owner, title, filter, target, folder).into_iter().next()
}

/// Shows a dialog that selects one or more files that exist. Returns no path if the user cancels.
/// The call blocks its thread until the dialog closes, as `select` does.
pub(crate) fn select_many(owner: isize, title: &str, filter: Filter) -> Vec<PathBuf> {
    run(owner, title, filter, Target::OpenMany, None)
}

fn run(
    owner: isize,
    title: &str,
    filter: Filter,
    target: Target<'_>,
    folder: Option<&Path>,
) -> Vec<PathBuf> {
    // A filter is pairs of a name and a pattern list, each with a null. A second null ends it.
    let filter_text: Vec<u16> = format!("{}\0{}\0\0", filter.name, filter.pattern)
        .encode_utf16()
        .collect();
    let title = wide(title);
    let extension = wide(filter.extension);
    let folder: Option<Vec<u16>> =
        folder.map(|folder| folder.as_os_str().encode_wide().chain([0]).collect());
    let mut file = vec![0_u16; PATH_UNITS];
    if let Target::Save { initial, .. } = target {
        let units: Vec<u16> = initial.as_os_str().encode_wide().collect();
        if let Some(start) = file.get_mut(..units.len())
            && units.len() < PATH_UNITS
        {
            start.copy_from_slice(&units);
        }
    }
    let flags = OFN_EXPLORER
        | OFN_NOCHANGEDIR
        | OFN_HIDEREADONLY
        | OFN_PATHMUSTEXIST
        | match target {
            Target::Open => OFN_FILEMUSTEXIST,
            Target::OpenMany => OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT,
            Target::Save {
                ask_replace: true, ..
            } => OFN_OVERWRITEPROMPT,
            Target::Save { .. } => 0,
        };
    let (Ok(size), Ok(file_len)) = (
        u32::try_from(size_of::<OPENFILENAMEW>()),
        u32::try_from(file.len()),
    ) else {
        return Vec::new();
    };
    let mut dialog = OPENFILENAMEW {
        lStructSize: size,
        hwndOwner: owner as *mut core::ffi::c_void,
        lpstrFilter: filter_text.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file_len,
        lpstrTitle: title.as_ptr(),
        lpstrDefExt: if filter.extension.is_empty() {
            std::ptr::null()
        } else {
            extension.as_ptr()
        },
        lpstrInitialDir: folder.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        Flags: flags,
        ..OPENFILENAMEW::default()
    };
    let apartment = Apartment::start();
    // SAFETY: the structure and its buffers live until the call returns. The file buffer has the
    // length that `nMaxFile` gives.
    let selected = unsafe {
        if matches!(target, Target::Save { .. }) {
            GetSaveFileNameW(&raw mut dialog)
        } else {
            GetOpenFileNameW(&raw mut dialog)
        }
    } != 0;
    drop(apartment);
    if selected {
        paths_from(&file)
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer(texts: &[&str]) -> Vec<u16> {
        let mut buffer: Vec<u16> = texts.iter().flat_map(|text| wide(text)).collect();
        buffer.resize(buffer.len() + 8, 0);
        buffer
    }

    #[test]
    fn paths_from_reads_one_file_and_a_folder_with_files() {
        assert_eq!(paths_from(&buffer(&[])), Vec::<PathBuf>::new());
        assert_eq!(
            paths_from(&buffer(&[r"C:\keys\id_ed25519"])),
            [PathBuf::from(r"C:\keys\id_ed25519")]
        );
        assert_eq!(
            paths_from(&buffer(&[r"C:\keys", "id_ed25519", "id_rsa.pub"])),
            [
                PathBuf::from(r"C:\keys\id_ed25519"),
                PathBuf::from(r"C:\keys\id_rsa.pub")
            ]
        );
    }
}
