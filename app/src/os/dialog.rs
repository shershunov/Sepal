use std::ffi::OsString;
use std::io::Write as _;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_ALLOWMULTISELECT, OFN_DONTADDTORECENT, OFN_EXPLORER,
    OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST,
    OPEN_FILENAME_FLAGS, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};

/// The length of the path buffer in UTF-16 units: the longest path of Windows.
const PATH_UNITS: usize = 32_768;
/// The first argument of a copy of Sepal that shows one file dialog for the main process.
const DIALOG_ARG: &str = "--file-dialog";

#[derive(Clone, Copy, Debug)]
pub(crate) struct Filter {
    pub(crate) name: &'static str,
    pub(crate) pattern: &'static str,
    /// The extension that the save dialog adds, without the dot. With an empty text, the dialog
    /// adds no extension.
    pub(crate) extension: &'static str,
}

/// What the dialog selects.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    /// One file that exists.
    Open,
    /// One or more files that exist.
    OpenMany,
    /// A file to save. The dialog starts with the name `initial`. With `ask_replace`, the dialog
    /// asks before it selects a file that exists.
    Save { initial: PathBuf, ask_replace: bool },
}

/// A file dialog. A copy of Sepal gets the fields as the arguments of its command line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Request {
    owner: isize,
    title: String,
    filter_name: String,
    pattern: String,
    extension: String,
    target: Target,
    /// The folder at the start of the dialog.
    folder: Option<PathBuf>,
}

impl Request {
    fn new(
        owner: isize,
        title: &str,
        filter: Filter,
        target: Target,
        folder: Option<&Path>,
    ) -> Self {
        Self {
            owner,
            title: title.to_owned(),
            filter_name: filter.name.to_owned(),
            pattern: filter.pattern.to_owned(),
            extension: filter.extension.to_owned(),
            target,
            folder: folder.map(Path::to_path_buf),
        }
    }

    /// The arguments after `DIALOG_ARG`. An empty text stands for a missing path.
    fn to_args(&self) -> Vec<OsString> {
        let (kind, initial) = match &self.target {
            Target::Open => ("open", PathBuf::new()),
            Target::OpenMany => ("open-many", PathBuf::new()),
            Target::Save {
                initial,
                ask_replace: false,
            } => ("save", initial.clone()),
            Target::Save {
                initial,
                ask_replace: true,
            } => ("save-ask", initial.clone()),
        };
        vec![
            self.owner.to_string().into(),
            self.title.clone().into(),
            self.filter_name.clone().into(),
            self.pattern.clone().into(),
            self.extension.clone().into(),
            kind.into(),
            initial.into_os_string(),
            self.folder.clone().unwrap_or_default().into_os_string(),
        ]
    }

    fn from_args(args: &[OsString]) -> Option<Self> {
        let [
            owner,
            title,
            filter_name,
            pattern,
            extension,
            kind,
            initial,
            folder,
        ] = args
        else {
            return None;
        };
        let text = |arg: &OsString| arg.to_str().map(str::to_owned);
        let initial = PathBuf::from(initial);
        let target = match kind.to_str()? {
            "open" => Target::Open,
            "open-many" => Target::OpenMany,
            "save" => Target::Save {
                initial,
                ask_replace: false,
            },
            "save-ask" => Target::Save {
                initial,
                ask_replace: true,
            },
            _ => return None,
        };
        Some(Self {
            owner: owner.to_str()?.parse().ok()?,
            title: text(title)?,
            filter_name: text(filter_name)?,
            pattern: text(pattern)?,
            extension: text(extension)?,
            target,
            folder: (!folder.is_empty()).then(|| PathBuf::from(folder)),
        })
    }
}

/// Writes the paths for the main process: one line for each path, with each UTF-16 unit as four
/// hexadecimal digits. Thus each path of Windows goes through, also one that is not valid UTF-16.
fn encode_paths(paths: &[PathBuf]) -> String {
    paths
        .iter()
        .map(|path| {
            path.as_os_str()
                .encode_wide()
                .map(|unit| format!("{unit:04x}"))
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Reads the output of `encode_paths`. A damaged line gives no path.
fn decode_paths(text: &str) -> Vec<PathBuf> {
    text.lines()
        .filter_map(|line| {
            let units = line
                .as_bytes()
                .chunks(4)
                .map(|digits| {
                    std::str::from_utf8(digits)
                        .ok()
                        .filter(|digits| digits.len() == 4)
                        .and_then(|digits| u16::from_str_radix(digits, 16).ok())
                })
                .collect::<Option<Vec<u16>>>()?;
            (!units.is_empty()).then(|| PathBuf::from(OsString::from_wide(&units)))
        })
        .collect()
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
        initial: initial.to_path_buf(),
        ask_replace,
    });
    show(&Request::new(owner, title, filter, target, folder))
        .into_iter()
        .next()
}

/// Shows a dialog that selects one or more files that exist. Returns no path if the user cancels.
/// The call blocks its thread until the dialog closes, as `select` does.
pub(crate) fn select_many(owner: isize, title: &str, filter: Filter) -> Vec<PathBuf> {
    show(&Request::new(owner, title, filter, Target::OpenMany, None))
}

/// Shows the dialog in a copy of Sepal. The dialog loads the shell extensions of other programs.
/// In the copy, these extensions do not share the memory of the vault. If the copy does not start,
/// the dialog shows in this process.
fn show(request: &Request) -> Vec<PathBuf> {
    show_in_copy(request).unwrap_or_else(|| run(request))
}

/// Returns `None` if the copy does not start or gives an output that is not text.
#[expect(
    clippy::disallowed_methods,
    reason = "the dialog runs in a copy of the Sepal executable, not in another program"
)]
fn show_in_copy(request: &Request) -> Option<Vec<PathBuf>> {
    let output = Command::new(std::env::current_exe().ok()?)
        .arg(DIALOG_ARG)
        .args(request.to_args())
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    Some(decode_paths(&String::from_utf8(output.stdout).ok()?))
}

/// With `DIALOG_ARG`, the process is a copy for one file dialog. It shows the dialog of the
/// arguments and writes the selected paths to the standard output. Returns false for other
/// arguments. Then the process is the main process of Sepal.
pub(crate) fn serve(args: &[OsString]) -> bool {
    if args.get(1).is_none_or(|arg| arg != DIALOG_ARG) {
        return false;
    }
    let Some(request) = args.get(2..).and_then(Request::from_args) else {
        return true;
    };
    // SAFETY: the argument is one of the context values of Windows. If the call fails, Windows
    // scales the dialog as a picture, and the dialog still works.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };
    let paths = run(&request);
    // The main process reads the output. After its end, the output has no reader and no use.
    let _ = std::io::stdout().write_all(encode_paths(&paths).as_bytes());
    true
}

/// The flags of a dialog. The selected file does not go to the recent files of Windows. The path
/// of an export or an import can tell that a file of passwords exists.
fn flags(target: &Target) -> OPEN_FILENAME_FLAGS {
    OFN_EXPLORER
        | OFN_NOCHANGEDIR
        | OFN_HIDEREADONLY
        | OFN_PATHMUSTEXIST
        | OFN_DONTADDTORECENT
        | match target {
            Target::Open => OFN_FILEMUSTEXIST,
            Target::OpenMany => OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT,
            Target::Save {
                ask_replace: true, ..
            } => OFN_OVERWRITEPROMPT,
            Target::Save { .. } => 0,
        }
}

/// Shows the dialog in this process.
fn run(request: &Request) -> Vec<PathBuf> {
    // A filter is pairs of a name and a pattern list, each with a null. A second null ends it.
    let filter_text: Vec<u16> = format!("{}\0{}\0\0", request.filter_name, request.pattern)
        .encode_utf16()
        .collect();
    let title = wide(&request.title);
    let extension = wide(&request.extension);
    let folder: Option<Vec<u16>> = request
        .folder
        .as_ref()
        .map(|folder| folder.as_os_str().encode_wide().chain([0]).collect());
    let mut file = vec![0_u16; PATH_UNITS];
    if let Target::Save { initial, .. } = &request.target {
        let units: Vec<u16> = initial.as_os_str().encode_wide().collect();
        if let Some(start) = file.get_mut(..units.len())
            && units.len() < PATH_UNITS
        {
            start.copy_from_slice(&units);
        }
    }
    let (Ok(size), Ok(file_len)) = (
        u32::try_from(size_of::<OPENFILENAMEW>()),
        u32::try_from(file.len()),
    ) else {
        return Vec::new();
    };
    let mut dialog = OPENFILENAMEW {
        lStructSize: size,
        hwndOwner: request.owner as *mut core::ffi::c_void,
        lpstrFilter: filter_text.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file_len,
        lpstrTitle: title.as_ptr(),
        lpstrDefExt: if request.extension.is_empty() {
            std::ptr::null()
        } else {
            extension.as_ptr()
        },
        lpstrInitialDir: folder.as_ref().map_or(std::ptr::null(), Vec::as_ptr),
        Flags: flags(&request.target),
        ..OPENFILENAMEW::default()
    };
    let apartment = Apartment::start();
    // SAFETY: the structure and its buffers live until the call returns. The file buffer has the
    // length that `nMaxFile` gives.
    let selected = unsafe {
        if matches!(request.target, Target::Save { .. }) {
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

    fn targets() -> [Target; 4] {
        let initial = PathBuf::from("Sepal export.csv");
        [
            Target::Open,
            Target::OpenMany,
            Target::Save {
                initial: initial.clone(),
                ask_replace: true,
            },
            Target::Save {
                initial,
                ask_replace: false,
            },
        ]
    }

    #[test]
    fn no_dialog_adds_its_file_to_the_recent_files() {
        for target in targets() {
            assert_ne!(flags(&target) & OFN_DONTADDTORECENT, 0);
        }
    }

    #[test]
    fn a_request_goes_through_the_command_line_of_the_copy() {
        let filter = Filter {
            name: "CSV file (*.csv)",
            pattern: "*.csv",
            extension: "",
        };
        let folder = Path::new(r"C:\Папка с файлами\😀");
        for target in targets() {
            let request = Request::new(-42, "Export items", filter, target, Some(folder));
            assert_eq!(Request::from_args(&request.to_args()), Some(request));
        }
        let request = Request::new(7, "Open vault", filter, Target::Open, None);
        assert_eq!(Request::from_args(&request.to_args()), Some(request));
        assert_eq!(Request::from_args(&[OsString::from("7")]), None);
    }

    #[test]
    fn paths_go_through_the_output_of_the_copy() {
        let paths = vec![
            PathBuf::from(r"C:\keys\id_ed25519"),
            PathBuf::from(r"D:\Папка с файлами\😀 export.csv"),
            // A path of Windows can have a lone surrogate, which is not valid UTF-16.
            PathBuf::from(OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800])),
        ];
        assert_eq!(decode_paths(&encode_paths(&paths)), paths);
        assert_eq!(decode_paths(""), Vec::<PathBuf>::new());
        assert_eq!(decode_paths("00zz\n0043"), vec![PathBuf::from("C")]);
    }

    #[test]
    fn only_the_dialog_argument_starts_a_dialog_process() {
        let program = OsString::from("sepal.exe");
        assert!(!serve(std::slice::from_ref(&program)));
        assert!(!serve(&[program.clone(), "--allow-screencapture".into()]));
        // An incomplete request ends the copy without a dialog.
        assert!(serve(&[program, DIALOG_ARG.into()]));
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
