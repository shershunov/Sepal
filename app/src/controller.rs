//! The window state and the callback handlers.
//!
//! The controller lives on the window thread. Slow work runs on other threads. There, Sepal opens
//! and creates vaults, changes the master password, imports files and shows file dialogs. The
//! results come back through the event loop.

use std::cell::RefCell;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{Local, NaiveDate};
use sepal_core::generator::{self, Options};
use sepal_core::otp::Otp;
use sepal_core::strength::{self, Estimate, Level, Weakness};
use sepal_core::{
    CustomField, DamageReport, Item, ItemId, ItemKind, KdfParams, OpenError, Opened, PasswordKeys,
    RekeyError, RekeyJob, RekeyKeys, Vault, VaultError, store,
};
use slint::platform::WindowEvent as SlintEvent;
use slint::winit_030::WinitWindowAccessor as _;
use slint::winit_030::winit::event::{ElementState, WindowEvent as WinitEvent};
use slint::winit_030::winit::keyboard::ModifiersState;
use slint::{ComponentHandle as _, Model as _, ModelRc, SharedString, Timer, TimerMode, VecModel};
use zeroize::{Zeroize as _, Zeroizing};

use crate::clipboard::Clipboard;
use crate::os::dialog::{self, Filter as FileFilter};
use crate::palette::{self, Action};
use crate::settings::{self, Settings};
use crate::ssh;
use crate::transfer;
use crate::view::{self, Filter};
use crate::{ApiExpiry, ApiSort, api_key, card};
use crate::{
    AppWindow, Backdrop, BackupRow, Detail, Draft, FieldRow, GenOptions, InputMethod, ItemRow,
    PaletteRow, SchemeRow, Screen, Session, SideEntry, TextClip, Theme, WindowCtl,
};

mod text {
    pub(super) const OPEN_TITLE: &str = "Open vault";
    pub(super) const CREATE_TITLE: &str = "Create vault";
    pub(super) const DEFAULT_FILE: &str = "Vault.sepal";
    pub(super) const WRONG_PASSWORD: &str =
        "The master password is wrong. Check the keyboard layout.";
    pub(super) const NOT_VAULT: &str = "The file isn't a Sepal vault. Open another vault.";
    pub(super) const NEWER_VERSION: &str =
        "This vault needs a newer version of Sepal. Update Sepal.";
    pub(super) const HEADER_DAMAGED: &str =
        "The vault file is damaged, or the master password is wrong. Restore a backup.";
    pub(super) const HEADER_DAMAGED_NO_BACKUPS: &str = "The vault file is damaged, or the master password is wrong. Enter the master password again, or open a copy of the vault.";
    pub(super) const RANDOM: &str = "Windows couldn't make random numbers. Try again.";
    pub(super) const NO_MEMORY: &str =
        "Sepal can't get the memory to unlock this vault. Close other apps and try again.";
    pub(super) const MISSING_FILE: &str = "The vault file doesn't exist. Open another vault.";
    pub(super) const SELECT_FILE: &str = "Select a file for the vault.";
    pub(super) const SHORT_PASSWORD: &str = "Enter a master password of 8 or more characters.";
    pub(super) const NO_MATCH: &str = "Enter the same master password in the two fields.";
    pub(super) const ENTER_TITLE: &str = "Enter a title.";
    pub(super) const ENTER_OTP: &str = "Enter the setup key or the otpauth:// link.";
    pub(super) const REPAIRED: &str =
        "Sepal repaired damage in the vault file. Keep a copy of the file on another disk.";
    pub(super) const PASSWORD_COPIED: &str = "Password copied";
    pub(super) const USERNAME_COPIED: &str = "User name copied";
    pub(super) const WEBSITE_COPIED: &str = "Website copied";
    pub(super) const NOTES_COPIED: &str = "Notes copied";
    pub(super) const FIELD_NAME: &str = "Enter a name for each extra field.";
    pub(super) const CODE_COPIED: &str = "One-time code copied";
    pub(super) const COPY_FAILED: &str = "Another app uses the clipboard. Copy again.";
    pub(super) const EDITED: &str = "Edited";
    pub(super) const IMPORT_TITLE: &str = "Import items";
    pub(super) const EXPORT_TITLE: &str = "Export items";
    pub(super) const EXPORT_FILE: &str = "Sepal export.csv";
    pub(super) const NOTHING_TO_IMPORT: &str = "The file has no new items.";
    pub(super) const WRONG_CURRENT: &str =
        "The current master password is wrong. Check the keyboard layout.";
    pub(super) const ENTER_CURRENT: &str = "Enter the current master password.";
    pub(super) const PASSWORD_CHANGED: &str = "Master password changed";
    pub(super) const PROTECTION_CHANGED: &str = "Protection changed";
    pub(super) const ENTER_NEW: &str = "Enter a new master password.";
    pub(super) const CHECK_FAILED: &str =
        "Can't check the master password. Close other apps to free memory and try again.";
    pub(super) const CHANGE_FAILED: &str =
        "Can't change the master password. Close other apps to free memory and try again.";
    pub(super) const SAVE_FAILED: &str = "Can't save the vault. The last change is only in memory. Check that the disk has free space and that the file isn't read-only.";
    pub(super) const READ_FAILED: &str =
        "Can't read the vault file. Close other apps that use it and try again.";
    pub(super) const CREATE_FAILED: &str = "Can't create the vault. Select another folder.";
    pub(super) const FILE_EXISTS: &str = "A file with this name exists. Select another name.";
    pub(super) const EXPORT_FAILED: &str = "Can't export the items. Select another folder.";
    pub(super) const RESTORE_FAILED: &str =
        "Can't restore the backup. Close other apps that use the vault file and try again.";
    pub(super) const SETTINGS_FAILED: &str =
        "Can't save the settings. Sepal will use them until it closes.";
    pub(super) const IMPORT_READ_FAILED: &str =
        "Can't read the file. Close other apps that use it and try again.";
    pub(super) const IMPORT_TOO_LARGE: &str =
        "The file is larger than 256 MiB. Select a smaller file.";
    pub(super) const NO_CHARACTERS: &str = "Turn on one or more character types.";
    pub(super) const WEAK: &str = "Weak password. Increase the length.";
    pub(super) const RESTORE_TITLE: &str = "Restore backup";
    pub(super) const RESTORED: &str = "Unlock the restored vault with its master password.";
    pub(super) const SAVE_LOST: &str = "Sepal couldn't save the last change before the lock. The vault file has the earlier version.";
    pub(super) const OTHER_KEYS: &str = "Another window or computer changed the master password of this vault. Sepal didn't save the last change. Unlock with the new master password.";
    pub(super) const CHANGED_OUTSIDE: &str =
        "Another app changed the vault file. Sepal kept that version as a backup.";
    pub(super) const IMPORT_KEYS_TITLE: &str = "Import SSH keys";
    pub(super) const EXPORT_KEY_TITLE: &str = "Export private key";
    pub(super) const NO_KEYS: &str = "The files have no private keys.";
    pub(super) const NO_NEW_KEYS: &str = "The vault has these SSH keys.";
    pub(super) const PASSPHRASE_COPIED: &str = "Passphrase copied";
    pub(super) const PUBLIC_KEY_COPIED: &str = "Public key copied";
    pub(super) const FINGERPRINT_COPIED: &str = "Fingerprint copied";
    pub(super) const WRONG_PASSPHRASE: &str =
        "The passphrase doesn't open the private key. Check the keyboard layout.";
    pub(super) const KEY_EXPORTED: &str = "Private key exported";
    pub(super) const KEY_EXPORT_FAILED: &str =
        "Can't export the private key. Select a folder on a disk of this computer.";
    pub(super) const KEY_UNREADABLE: &str =
        "Sepal can't read this file. An export gives the same file.";
    pub(super) const WITH_PASSPHRASE: &str = "with a passphrase";
    pub(super) const WITHOUT_PASSPHRASE: &str = "without a passphrase";
    /// In each of the three notes, `{}` is the place of the file names.
    pub(super) const KEYS_MISMATCHED: &str =
        "Didn't import {}. The public key file is for a different private key.";
    pub(super) const KEYS_FAILED: &str = "Can't read {}.";
    pub(super) const KEYS_UNCHECKED: &str =
        "Imported {} as it is. Sepal can't read this key format, so it didn't check the key.";
    pub(super) const PRODUCT: &str = "Sepal";
    pub(super) const STRENGTH_WEAK: &str = "Weak.";
    pub(super) const STRENGTH_FAIR: &str = "Fair.";
    pub(super) const STRENGTH_GOOD: &str = "Good.";
    pub(super) const STRENGTH_STRONG: &str = "Strong.";
    pub(super) const HINT_COMMON_PASSWORD: &str = "Many people use this password.";
    pub(super) const HINT_COMMON_WORD: &str = "Common words and names are easy to guess.";
    pub(super) const HINT_CONTEXT_WORD: &str = "Vault and app names are easy to guess.";
    pub(super) const HINT_SEQUENCE: &str = "Sequences like abc or 6543 are easy to guess.";
    pub(super) const HINT_REPEAT: &str = "Repeats like aaa or abcabc are easy to guess.";
    pub(super) const HINT_KEYBOARD_ROW: &str = "Rows of keys like qwerty are easy to guess.";
    pub(super) const HINT_DATE: &str = "Years and dates are easy to guess.";
    pub(super) const HINT_SHORT: &str = "Add more characters.";
    pub(super) const HINT_ALMOST: &str = "A few more characters make it strong.";
    pub(super) const KEYBOARD_LAYOUT: &str = "Keyboard layout:";
}

const MIN_PASSWORD_CHARS: usize = 8;
const WEAK_BITS: f64 = 70.0;
const TOAST_TIME: Duration = Duration::from_millis(2500);
const SAVE_RETRY_TIME: Duration = Duration::from_secs(10);
/// The longest wait of a suspend for the lock. Windows gives all programs together about two
/// seconds.
const SUSPEND_LOCK_TIME: Duration = Duration::from_millis(1500);

#[derive(Default)]
struct State {
    settings: Settings,
    path: Option<PathBuf>,
    vault: Option<Vault>,
    filter: Option<Filter>,
    query: String,
    visible: Vec<ItemId>,
    list_day: Option<NaiveDate>,
    selected: Option<ItemId>,
    revealed: bool,
    number_shown: bool,
    cvv_shown: bool,
    /// Indexes of the hidden extra fields that the user revealed.
    revealed_fields: Vec<usize>,
    /// Items in the One-time codes section that show their code.
    revealed_codes: Vec<ItemId>,
    busy: bool,
    clipboard: Clipboard,
    toast_until: Option<std::time::Instant>,
    /// The file stamp after the last read or save. A different stamp means that another program
    /// wrote the file.
    stamp: Option<store::Stamp>,
    palette: Vec<palette::Entry>,
    /// The backups in the order of the backup list. The UI refers to a backup by its index.
    backups: Vec<store::Backup>,
    /// The KeePass file that waits for its master password.
    keepass: Option<Vec<u8>>,
    /// After a failed save, the time of the next attempt. The change is only in memory until a
    /// save passes.
    save_retry: Option<std::time::Instant>,
    /// The form of an SSH key item that waits for the check of its passphrase.
    key_draft: Option<Draft>,
}

impl State {
    fn filter(&self) -> Filter {
        self.filter.clone().unwrap_or(Filter::All)
    }

    fn hide(&mut self) {
        self.revealed = false;
        self.number_shown = false;
        self.cvv_shown = false;
        self.revealed_fields.clear();
    }

    fn hide_api_key(&mut self) {
        if self
            .selected_item()
            .is_some_and(|item| item.kind == ItemKind::ApiKey)
        {
            self.revealed = false;
        }
    }

    fn selected_item(&self) -> Option<&Item> {
        self.vault.as_ref()?.item(self.selected?)
    }
}

/// The Argon2 part of a master password change. It runs on a different thread.
struct PasswordChange {
    job: RekeyJob,
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    /// The change keeps the master password and applies only the selected cost.
    only_protection: bool,
}

impl PasswordChange {
    /// Runs Argon2. The two passwords clear their memory when the call returns.
    fn run(self) -> RekeyKeys {
        let Self {
            job, current, new, ..
        } = self;
        job.run(current.as_bytes(), new.as_bytes())
    }
}

enum Save {
    /// The file has the vault. `outside` is true if another program wrote the file before.
    Written {
        outside: bool,
    },
    Failed,
    /// The file has other key slots. An example is a new master password from another window. The
    /// file stays as it is.
    OtherKeys,
}

pub(crate) struct Controller {
    app: slint::Weak<AppWindow>,
    state: RefCell<State>,
    /// The command line of this run has `--allow-screencapture`.
    capture_allowed: bool,
    items: Rc<VecModel<ItemRow>>,
    sections: Rc<VecModel<SideEntry>>,
    tags: Rc<VecModel<SideEntry>>,
    detail_tags: Rc<VecModel<SharedString>>,
    detail_fields: Rc<VecModel<FieldRow>>,
    draft_fields: Rc<VecModel<FieldRow>>,
    palette_rows: Rc<VecModel<PaletteRow>>,
    timer: Timer,
}

thread_local! {
    static CONTROLLER: RefCell<Option<Rc<Controller>>> = const { RefCell::new(None) };
}

/// Runs `action` with the controller of this thread. The thread of the window has one.
fn with(action: impl FnOnce(&Controller)) {
    let controller = CONTROLLER.with_borrow(Clone::clone);
    if let Some(controller) = controller {
        action(&controller);
    }
}

/// Runs `action` on the thread of the window with its controller.
fn later(action: impl FnOnce(&Controller) + Send + 'static) {
    // The loop ends only when the window closes. Then the result has no use.
    let _ = slint::invoke_from_event_loop(move || with(action));
}

/// The byte range of a selection in a text field. Returns `None` for an empty selection or for an
/// offset that is not at a character boundary.
fn selection(value: &str, anchor: i32, cursor: i32) -> Option<std::ops::Range<usize>> {
    let anchor = usize::try_from(anchor).ok()?;
    let cursor = usize::try_from(cursor).ok()?;
    let range = anchor.min(cursor)..anchor.max(cursor);
    (!range.is_empty() && value.get(range.clone()).is_some()).then_some(range)
}

/// Returns the selected text of a field and the text of the field without it.
fn split_selection(value: &str, anchor: i32, cursor: i32) -> Option<(&str, String)> {
    let range = selection(value, anchor, cursor)?;
    let selected = value.get(range.clone())?;
    let rest = format!("{}{}", value.get(..range.start)?, value.get(range.end..)?);
    Some((selected, rest))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or(0)
}

fn vault_filter() -> FileFilter {
    FileFilter {
        name: "Sepal vault (*.sepal)",
        pattern: "*.sepal",
        extension: "sepal",
    }
}

fn open_error_text(error: &OpenError) -> &'static str {
    match error {
        OpenError::NotVault => text::NOT_VAULT,
        OpenError::UnsupportedVersion(_) => text::NEWER_VERSION,
        OpenError::WrongPassword => text::WRONG_PASSWORD,
        OpenError::HeaderDamaged => text::HEADER_DAMAGED,
        OpenError::UnsupportedKdf => text::NEWER_VERSION,
        OpenError::Random => text::RANDOM,
        OpenError::Kdf => text::NO_MEMORY,
    }
}

/// Returns the note for a damaged file and its tone. A clean file has no note. The step
/// "Restore a backup." is in the note only if the vault has backups.
fn report_note(report: &DamageReport, has_backups: bool) -> Option<(String, bool)> {
    if report.is_clean() {
        return None;
    }
    if report.is_fully_restored() {
        return Some((text::REPAIRED.to_owned(), false));
    }
    let lost = report.missing_items + report.old_items;
    let mut note = if lost > 0 {
        let items = if lost == 1 { "item is" } else { "items are" };
        format!("The vault file is damaged, and {lost} {items} lost.")
    } else {
        "The vault file is damaged. Some items are possibly lost.".to_owned()
    };
    if has_backups {
        note.push_str(" Restore a backup.");
    }
    Some((note, true))
}

/// Returns the default path of a new vault. It is the first free name in the Documents folder of
/// the user. Returns an empty text if that folder does not exist or has no free name.
fn default_vault_path() -> String {
    std::env::var_os("USERPROFILE")
        .map(|profile| PathBuf::from(profile).join("Documents"))
        .filter(|folder| folder.is_dir())
        .and_then(|folder| free_vault_path(&folder))
        .map_or_else(String::new, |path| path.display().to_string())
}

/// Returns the first free name in `folder`: "Vault.sepal", then "Vault 2.sepal" up to
/// "Vault 99.sepal".
fn free_vault_path(folder: &Path) -> Option<PathBuf> {
    let default = Path::new(text::DEFAULT_FILE);
    let stem = default.file_stem()?.to_str()?;
    let extension = default.extension()?.to_str()?;
    (1..100)
        .map(|number| match number {
            1 => folder.join(text::DEFAULT_FILE),
            _ => folder.join(format!("{stem} {number}.{extension}")),
        })
        .find(|path| !path.exists())
}

fn csv_filter() -> FileFilter {
    FileFilter {
        name: "CSV file (*.csv)",
        pattern: "*.csv",
        extension: "csv",
    }
}

fn import_filter() -> FileFilter {
    FileFilter {
        name: "CSV or KeePass file (*.csv, *.kdbx)",
        pattern: "*.csv;*.kdbx",
        extension: "csv",
    }
}

/// The filter of the dialogs for key files. A private key file often has no extension.
fn key_filter() -> FileFilter {
    FileFilter {
        name: "All files (*.*)",
        pattern: "*.*",
        extension: "",
    }
}

/// `one` and `many` name the imported things, for example "item" and "items".
fn import_message(added: usize, known: usize, one: &str, many: &str) -> String {
    let items = if added == 1 { one } else { many };
    let duplicates = if known == 1 {
        "duplicate"
    } else {
        "duplicates"
    };
    match known {
        0 => format!("Imported {added} {items}"),
        _ => format!("Imported {added} {items}, skipped {known} {duplicates}"),
    }
}

/// Reports `items` as exported logins and the other counts as skipped items.
fn export_message(items: usize, keys: usize, cards: usize, api_keys: usize) -> String {
    let noun = if items == 1 { "item" } else { "items" };
    let mut message = format!("Exported {items} {noun}");
    for (count, kind) in [
        (keys, "SSH key"),
        (cards, "bank card"),
        (api_keys, "API key"),
    ] {
        if count > 0 {
            let plural = if count == 1 { "" } else { "s" };
            message.push_str(&format!(", skipped {count} {kind}{plural}"));
        }
    }
    message
}

/// The items of one key import, and the files that need a note.
#[derive(Default)]
struct KeyBatch {
    items: Vec<Item>,
    /// Sepal cannot read these private key files. It keeps them as they are.
    unchecked: Vec<String>,
    /// Each of these files has a public key file for a different private key.
    mismatched: Vec<String>,
    /// Sepal could not open these files, or they are larger than the limit.
    failed: Vec<String>,
}

impl KeyBatch {
    /// Returns the note for the files that did not give a checked key. Returns `None` without
    /// such files.
    fn note(&self) -> Option<String> {
        let groups = [
            (&self.mismatched, text::KEYS_MISMATCHED),
            (&self.failed, text::KEYS_FAILED),
            (&self.unchecked, text::KEYS_UNCHECKED),
        ];
        let parts: Vec<String> = groups
            .iter()
            .filter(|(names, _)| !names.is_empty())
            .map(|(names, sentence)| sentence.replace("{}", &names.join(", ")))
            .collect();
        (!parts.is_empty()).then(|| parts.join(" "))
    }
}

/// Reads a file of `limit` bytes or less. A larger file gives `limit + 1` bytes.
fn read_limited(path: &Path, limit: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let limit = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut data = Zeroizing::new(Vec::new());
    std::fs::File::open(path)?
        .take(limit)
        .read_to_end(&mut data)?;
    Ok(data)
}

/// A file of more than `limit` bytes gives the message about its size.
fn read_import(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    match read_limited(path, limit) {
        Ok(data) if data.len() > limit => Err(text::IMPORT_TOO_LARGE),
        Ok(data) => Ok(data),
        Err(_) => Err(text::IMPORT_READ_FAILED),
    }
}

/// Reads the selected files and the public key file next to each private key file. A file that
/// is not a private key file stays out without a note. Thus the user can select a whole folder.
fn read_keys(paths: &[PathBuf]) -> KeyBatch {
    let mut batch = KeyBatch::default();
    for path in paths {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let Ok(data) = read_limited(path, ssh::MAX_FILE_LEN) else {
            batch.failed.push(name);
            continue;
        };
        let mut public_path = path.as_os_str().to_os_string();
        public_path.push(".pub");
        // Without a public key file, the public key comes from the private key file.
        let public = read_limited(Path::new(&public_path), ssh::MAX_FILE_LEN).ok();
        let public = public.as_ref().map(|data| data.as_slice());
        match ssh::import(ssh::title_of(&name), &data, public) {
            Ok(imported) => {
                if imported.unchecked {
                    batch.unchecked.push(name);
                }
                batch.items.push(imported.item);
            }
            Err(ssh::ImportError::NotKey) => {}
            Err(ssh::ImportError::TooLarge) => batch.failed.push(name),
            Err(ssh::ImportError::Mismatch) => batch.mismatched.push(name),
        }
    }
    batch
}

/// Returns the text of the private key row in the details. It names the key type, the file format
/// and if the file has a passphrase.
fn key_file_text(item: &Item) -> String {
    let file = ssh::inspect(&item.private_key);
    let Some((format, encrypted)) = file.and_then(|file| Some((file.format, file.encrypted?)))
    else {
        return text::KEY_UNREADABLE.to_owned();
    };
    let format = match format {
        ssh::Format::OpenSsh => "OpenSSH format",
        ssh::Format::Putty => "PuTTY format",
        ssh::Format::Pem => "PEM format",
    };
    let passphrase = if encrypted {
        text::WITH_PASSPHRASE
    } else {
        text::WITHOUT_PASSPHRASE
    };
    let kind = ssh::type_label(&item.public_key);
    if kind.is_empty() {
        format!("{format}, {passphrase}")
    } else {
        format!("{kind}, {format}, {passphrase}")
    }
}

fn apply_kind_fields(item: &mut Item, draft: &Draft) -> Result<(), (&'static str, &'static str)> {
    if draft.api {
        item.api_key = api_key::from_draft(draft)?;
        item.kind = ItemKind::ApiKey;
    } else if draft.card {
        item.card = card::from_draft(draft)?;
        item.kind = ItemKind::BankCard;
    }
    Ok(())
}

fn item_row(item: &Item, code_shown: bool, time: u64, today: NaiveDate) -> ItemRow {
    let otp = code_shown.then(|| Otp::parse(&item.otp).ok()).flatten();
    let key = item.kind == ItemKind::SshKey;
    let card = item.kind == ItemKind::BankCard;
    let api = item.kind == ItemKind::ApiKey;
    // The row of an SSH key shows the key type in the place of the user name or the website.
    let (subtitle, host) = if key {
        let kind = ssh::type_label(&item.public_key);
        (kind.clone(), kind)
    } else if card || api {
        let subtitle = view::subtitle(item);
        (subtitle.clone(), subtitle)
    } else {
        (view::subtitle(item), view::host(&item.url).to_owned())
    };
    ItemRow {
        id: item.id.to_hex().into(),
        title: item.title.as_str().into(),
        subtitle: subtitle.into(),
        username: item.username.as_str().into(),
        host: host.into(),
        key,
        card,
        api,
        api_expiry: if api {
            api_key::expiry(&item.api_key.expiry, today)
        } else {
            ApiExpiry::default()
        },
        tags: ModelRc::new(VecModel::from(
            item.tags
                .iter()
                .map(|tag| SharedString::from(tag.as_str()))
                .collect::<Vec<_>>(),
        )),
        group: SharedString::default(),
        group_count: 0,
        headers_above: 0,
        letter: view::letter(&item.title).into(),
        favorite: item.favorite,
        has_otp: !item.otp.trim().is_empty(),
        code_shown: otp.is_some(),
        code: otp
            .as_ref()
            .map_or_else(String::new, |otp| view::format_code(&otp.code(time)))
            .into(),
        code_remaining: otp
            .as_ref()
            .and_then(|otp| i32::try_from(otp.remaining(time)).ok())
            .unwrap_or(0),
    }
}

fn file_label(path: &Path) -> (String, String) {
    let name = path
        .file_stem()
        .map_or_else(String::new, |stem| stem.to_string_lossy().into_owned());
    let folder = path
        .parent()
        .map_or_else(String::new, |folder| folder.display().to_string());
    (name, folder)
}

/// A good password needs only more length, so the advice ignores its weakness.
fn strength_hint(estimate: Estimate) -> &'static str {
    match (estimate.level, estimate.weakness) {
        (Level::Strong, _) => "",
        (Level::Good, _) => text::HINT_ALMOST,
        (_, Some(Weakness::CommonPassword)) => text::HINT_COMMON_PASSWORD,
        (_, Some(Weakness::CommonWord)) => text::HINT_COMMON_WORD,
        (_, Some(Weakness::ContextWord)) => text::HINT_CONTEXT_WORD,
        (_, Some(Weakness::Sequence)) => text::HINT_SEQUENCE,
        (_, Some(Weakness::Repeat)) => text::HINT_REPEAT,
        (_, Some(Weakness::KeyboardRow)) => text::HINT_KEYBOARD_ROW,
        (_, Some(Weakness::Date)) => text::HINT_DATE,
        (_, Some(Weakness::Short) | None) => text::HINT_SHORT,
    }
}

fn options_from(choice: &GenOptions) -> Options {
    Options {
        length: usize::try_from(choice.length).unwrap_or(20),
        lowercase: choice.lowercase,
        uppercase: choice.uppercase,
        digits: choice.digits,
        symbols: choice.symbols,
        avoid_similar: choice.avoid_similar,
    }
}

fn owner(app: &AppWindow) -> isize {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle as _, RawWindowHandle};
    app.window()
        .with_winit_window(
            |window| match window.window_handle().map(|handle| handle.as_raw()) {
                Ok(RawWindowHandle::Win32(handle)) => handle.hwnd.get(),
                _ => 0,
            },
        )
        .unwrap_or(0)
}

impl Controller {
    fn app(&self) -> Option<AppWindow> {
        self.app.upgrade()
    }

    fn toast(&self, message: &str) {
        if let Some(app) = self.app() {
            app.global::<Session>().set_toast(message.into());
        }
        self.state.borrow_mut().toast_until = Some(std::time::Instant::now() + TOAST_TIME);
    }

    /// Shows a warning in the note of the vault view. A warning is for a failure without a loss of
    /// data.
    fn show_warning(&self, message: &str) {
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_report(message.into());
            session.set_report_loss(false);
            session.set_report_backups(false);
        }
    }

    /// Shows an error in the note of the vault view. A note stays until the user closes it.
    fn show_error(&self, message: &str) {
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_report(message.into());
            session.set_report_loss(true);
            session.set_report_backups(false);
        }
    }

    fn show_backups(&self) {
        self.open_settings();
        if let Some(app) = self.app() {
            app.global::<Session>()
                .set_settings_section("backups".into());
        }
    }

    fn show_about(&self) {
        self.open_settings();
        if let Some(app) = self.app() {
            app.global::<Session>().set_settings_section("about".into());
        }
    }

    /// Shows a file dialog that starts in the backup folder. Writes the selected backup over the
    /// vault file. The current file goes to the backup folder first.
    fn restore_from_backup(&self) {
        let Some(app) = self.app() else { return };
        let Some(path) = self.state.borrow().path.clone() else {
            return;
        };
        let owner = owner(&app);
        let folder = store::backup_folder(&path);
        std::thread::spawn(move || {
            let selected = dialog::select(
                owner,
                text::RESTORE_TITLE,
                vault_filter(),
                None,
                false,
                Some(&folder),
            );
            if let Some(backup) = selected {
                later(move |controller| controller.write_backup(&backup));
            }
        });
    }

    fn write_backup(&self, backup: &Path) {
        let Some(path) = self.state.borrow().path.clone() else {
            return;
        };
        let result = store::read(backup)
            .and_then(|bytes| store::save(&path, &bytes, crate::os::file::replace));
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        match result {
            Ok(()) => {
                session.set_unlock_error(SharedString::new());
                session.set_can_restore(false);
                session.set_unlock_note(text::RESTORED.into());
            }
            Err(_) => session.set_unlock_error(text::RESTORE_FAILED.into()),
        }
    }

    fn save_settings(&self) {
        let settings = self.state.borrow().settings.clone();
        if settings::save(&settings).is_err() {
            self.show_warning(text::SETTINGS_FAILED);
        }
    }

    fn show_start_screen(&self) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        let path = self.state.borrow().path.clone();
        match path {
            Some(path) => {
                let (name, folder) = file_label(&path);
                session.set_vault_name(name.into());
                session.set_vault_folder(folder.into());
                session.set_screen(Screen::Unlock);
            }
            None => session.set_screen(Screen::Welcome),
        }
    }

    /// Shows the state of the keyboard: Caps Lock and the layout. A second check after 60 ms
    /// catches a key message that Windows handles after the key event of the window.
    fn check_keyboard(&self) {
        self.show_keyboard();
        Timer::single_shot(Duration::from_millis(60), || with(Self::show_keyboard));
    }

    fn show_keyboard(&self) {
        let on = crate::os::keyboard::caps_lock_on();
        // Demo screenshots show the badge without the real Caps Lock key.
        #[cfg(feature = "demo")]
        let on = on || std::env::var_os("SEPAL_DEMO_CAPS").is_some();
        let language = crate::os::keyboard::layout_language();
        // Demo screenshots show a given layout, not the layout of the computer that takes them.
        #[cfg(feature = "demo")]
        let language = std::env::var("SEPAL_DEMO_LAYOUT")
            .ok()
            .map(|code| crate::os::keyboard::LayoutLanguage {
                name: code.clone(),
                code,
            })
            .or(language);
        let (code, tip) = language.map_or_else(Default::default, |language| {
            let tip = format!("{} {}", text::KEYBOARD_LAYOUT, language.name);
            (language.code, tip)
        });
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_caps_lock(on);
            session.set_layout(code.into());
            session.set_layout_tip(tip.into());
        }
    }

    /// An attacker can know the vault name, the file name and the name Sepal. These names count as
    /// easy words. An empty text hides the rating.
    fn rate_password(&self, password: &str) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        if password.is_empty() {
            session.set_strength(-1);
            session.set_strength_word(SharedString::new());
            session.set_strength_hint(SharedString::new());
            return;
        }
        let mut context = vec![text::PRODUCT.to_owned()];
        let create_path = session.get_create_path();
        if !create_path.is_empty() {
            context.push(file_label(Path::new(create_path.as_str())).0);
        }
        {
            let state = self.state.borrow();
            if let Some(vault) = state.vault.as_ref() {
                context.push(vault.name().to_owned());
            }
            if let Some(path) = state.path.as_deref() {
                context.push(file_label(path).0);
            }
        }
        let context: Vec<&str> = context.iter().map(String::as_str).collect();
        let estimate = strength::estimate(password, &context);
        let (level, word) = match estimate.level {
            Level::Weak => (0, text::STRENGTH_WEAK),
            Level::Fair => (1, text::STRENGTH_FAIR),
            Level::Good => (2, text::STRENGTH_GOOD),
            Level::Strong => (3, text::STRENGTH_STRONG),
        };
        session.set_strength(level);
        session.set_strength_word(word.into());
        session.set_strength_hint(strength_hint(estimate).into());
    }

    fn set_busy(&self, busy: bool) {
        self.state.borrow_mut().busy = busy;
        if let Some(app) = self.app() {
            app.global::<Session>().set_busy(busy);
        }
    }

    fn browse_open(&self) {
        let Some(app) = self.app() else { return };
        let owner = owner(&app);
        std::thread::spawn(move || {
            if let Some(path) =
                dialog::select(owner, text::OPEN_TITLE, vault_filter(), None, false, None)
            {
                later(move |controller| controller.use_vault_file(path));
            }
        });
    }

    fn use_vault_file(&self, path: PathBuf) {
        {
            let mut state = self.state.borrow_mut();
            state.path = Some(path.clone());
            state.settings.vault = Some(path);
        }
        self.save_settings();
        if let Some(app) = self.app() {
            app.global::<Session>()
                .set_unlock_error(SharedString::new());
        }
        self.show_start_screen();
    }

    fn browse_create(&self) {
        let Some(app) = self.app() else { return };
        let owner = owner(&app);
        let current = app.global::<Session>().get_create_path();
        let initial = if current.is_empty() {
            PathBuf::from(text::DEFAULT_FILE)
        } else {
            PathBuf::from(current.as_str())
        };
        std::thread::spawn(move || {
            // Sepal never writes a new vault over a file. Thus this dialog does not ask if it can
            // replace a file.
            if let Some(path) = dialog::select(
                owner,
                text::CREATE_TITLE,
                vault_filter(),
                Some(&initial),
                false,
                None,
            ) {
                later(move |controller| {
                    if let Some(app) = controller.app() {
                        let session = app.global::<Session>();
                        let error = if path.exists() { text::FILE_EXISTS } else { "" };
                        session.set_create_path(path.display().to_string().into());
                        session.set_create_error(error.into());
                    }
                });
            }
        });
    }

    fn unlock(&self, password: &str) {
        let Some(path) = self.state.borrow().path.clone() else {
            return;
        };
        if self.state.borrow().busy {
            return;
        }
        self.set_busy(true);
        let password = Zeroizing::new(password.to_owned());
        std::thread::spawn(move || {
            let result = match store::read_with_stamp(&path) {
                Ok((bytes, stamp)) => Vault::open(&bytes, password.as_bytes())
                    .map(|opened| (opened, stamp))
                    .map_err(|error| open_error_text(&error).to_owned()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Err(text::MISSING_FILE.to_owned())
                }
                Err(_) => Err(text::READ_FAILED.to_owned()),
            };
            later(move |controller| controller.finish_unlock(result));
        });
    }

    fn finish_unlock(&self, result: Result<(Opened, store::Stamp), String>) {
        self.set_busy(false);
        let Some(app) = self.app() else { return };
        app.global::<Session>().set_unlock_note(SharedString::new());
        match result {
            Ok((opened, stamp)) => {
                let has_backups = self.has_backups();
                let note = report_note(&opened.report, has_backups);
                // A repaired file and a file with key slots of kind 1 get a save at once. A file
                // with lost data stays as it is until the user changes something.
                let save_now = opened.report.is_fully_restored()
                    && (!opened.report.is_clean() || opened.upgraded);
                {
                    let mut state = self.state.borrow_mut();
                    state.vault = Some(opened.vault);
                    state.stamp = Some(stamp);
                }
                let session = app.global::<Session>();
                let (text, loss) = note.unwrap_or_default();
                session.set_report(text.into());
                session.set_report_loss(loss);
                session.set_report_backups(loss && has_backups);
                session.set_can_restore(false);
                if save_now {
                    self.persist();
                }
                if self.vault_closed() {
                    return;
                }
                self.enter_vault();
            }
            Err(message) => {
                // The user can restore a damaged vault from a backup. The unlock screen then shows
                // the restore button.
                let damage = [text::HEADER_DAMAGED, text::NOT_VAULT, text::READ_FAILED]
                    .contains(&message.as_str());
                let has_backups = self.has_backups();
                // The message names the step "Restore a backup" only if the vault has backups.
                let message = if message == text::HEADER_DAMAGED && !has_backups {
                    text::HEADER_DAMAGED_NO_BACKUPS.to_owned()
                } else {
                    message
                };
                let session = app.global::<Session>();
                session.set_unlock_error(message.into());
                session.set_can_restore(damage && has_backups);
            }
        }
    }

    fn has_backups(&self) -> bool {
        self.state
            .borrow()
            .path
            .as_deref()
            .and_then(|path| store::backups(path).ok())
            .is_some_and(|backups| !backups.is_empty())
    }

    fn create(&self, password: &str, confirm: &str) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        let path = session.get_create_path().to_string();
        let error = if path.is_empty() {
            Some(text::SELECT_FILE)
        } else if password.chars().count() < MIN_PASSWORD_CHARS {
            Some(text::SHORT_PASSWORD)
        } else if password != confirm {
            Some(text::NO_MATCH)
        } else {
            None
        };
        if let Some(error) = error {
            session.set_create_error(error.into());
            return;
        }
        session.set_create_error(SharedString::new());
        let path = PathBuf::from(path);
        let name = file_label(&path).0;
        let password = Zeroizing::new(password.to_owned());
        self.set_busy(true);
        std::thread::spawn(move || {
            let result = Vault::create(&name, password.as_bytes(), KdfParams::DEFAULT)
                .map_err(|_| text::CREATE_FAILED)
                .and_then(|mut vault| {
                    let bytes = vault.to_file_bytes().map_err(|_| text::CREATE_FAILED)?;
                    store::create(&path, &bytes).map_err(|error| match error.kind() {
                        std::io::ErrorKind::AlreadyExists => text::FILE_EXISTS,
                        _ => text::CREATE_FAILED,
                    })?;
                    let stamp = store::stamp(&path).ok();
                    Ok((vault, path, stamp))
                });
            later(move |controller| controller.finish_create(result));
        });
    }

    fn finish_create(&self, result: Result<(Vault, PathBuf, Option<store::Stamp>), &'static str>) {
        self.set_busy(false);
        let Some(app) = self.app() else { return };
        match result {
            Ok((vault, path, stamp)) => {
                {
                    let mut state = self.state.borrow_mut();
                    state.vault = Some(vault);
                    state.stamp = stamp;
                    state.path = Some(path.clone());
                    state.settings.vault = Some(path);
                }
                self.save_settings();
                let session = app.global::<Session>();
                session.set_create_path(SharedString::new());
                session.set_report(SharedString::new());
                let (name, folder) =
                    file_label(self.state.borrow().path.as_deref().unwrap_or(Path::new("")));
                session.set_vault_name(name.into());
                session.set_vault_folder(folder.into());
                self.enter_vault();
            }
            Err(error) => app.global::<Session>().set_create_error(error.into()),
        }
    }

    fn enter_vault(&self) {
        {
            let mut state = self.state.borrow_mut();
            state.filter = Some(Filter::All);
            state.query.clear();
            state.selected = None;
            state.hide();
        }
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_query(SharedString::new());
            session.set_editing(false);
            session.set_screen(Screen::Vault);
        }
        self.refresh_all();
    }

    /// Writes the vault to its file and shows no message. If another program wrote the file after
    /// the last read or save of Sepal, the save still runs. The backup folder then keeps the
    /// version of that program. A file with other key slots is an exception: a save over it puts
    /// back the old master password.
    fn write_vault(&self) -> Save {
        let mut state = self.state.borrow_mut();
        let known = state.stamp;
        let Some(path) = state.path.clone() else {
            return Save::Written { outside: false };
        };
        let Some(vault) = state.vault.as_mut() else {
            return Save::Written { outside: false };
        };
        let current = store::stamp(&path).ok();
        let outside = known.is_some() && current.is_some() && known != current;
        // A file that Sepal cannot read gets the save. The backup folder keeps that file.
        if outside && store::read(&path).is_ok_and(|file| vault.file_has_other_keys(&file)) {
            return Save::OtherKeys;
        }
        let saved = vault
            .to_file_bytes()
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                store::save(&path, &bytes, crate::os::file::replace)
                    .map_err(|error| error.to_string())
            });
        match saved {
            Ok(()) => {
                state.stamp = store::stamp(&path).ok();
                Save::Written { outside }
            }
            Err(_) => Save::Failed,
        }
    }

    /// Writes the vault to its file. Returns true after a successful save. A failure shows a
    /// message, keeps the vault in memory and sets the time of the next attempt. A file with other
    /// key slots closes the vault, and the unlock view tells the user.
    fn persist(&self) -> bool {
        match self.write_vault() {
            Save::Written { outside } => {
                let retried = self.state.borrow_mut().save_retry.take().is_some();
                if let Some(app) = self.app() {
                    let session = app.global::<Session>();
                    // The save passed. The note about a change that is only in memory is false.
                    if retried && session.get_report() == text::SAVE_FAILED {
                        session.set_report(SharedString::new());
                    }
                    if outside {
                        session.set_report(text::CHANGED_OUTSIDE.into());
                        session.set_report_loss(false);
                        session.set_report_backups(true);
                    }
                    if session.get_settings_open() {
                        self.refresh_backups();
                    }
                }
                true
            }
            Save::Failed => {
                self.state.borrow_mut().save_retry =
                    Some(std::time::Instant::now() + SAVE_RETRY_TIME);
                self.show_error(text::SAVE_FAILED);
                false
            }
            Save::OtherKeys => {
                self.close_vault(Some(text::OTHER_KEYS));
                false
            }
        }
    }

    fn lock(&self) {
        // A change that is only in memory gets one more save attempt. If it fails, the lock still
        // occurs. An unlocked vault is a larger risk than the loss of the last change.
        let pending = self.state.borrow().save_retry.is_some();
        let note = if pending {
            match self.write_vault() {
                Save::Written { .. } => None,
                Save::Failed => Some(text::SAVE_LOST),
                Save::OtherKeys => Some(text::OTHER_KEYS),
            }
        } else {
            None
        };
        self.close_vault(note);
    }

    /// Locks the vault before Windows suspends or hibernates the computer. Without an open vault,
    /// the view stays as it is, for example the form of a new vault.
    fn suspend(&self) {
        if self.state.borrow().vault.is_some() {
            self.lock();
        }
    }

    fn vault_closed(&self) -> bool {
        self.state.borrow().vault.is_none()
    }

    /// Drops the vault and clears its views. The unlock view shows `note`.
    fn close_vault(&self, note: Option<&str>) {
        {
            let mut state = self.state.borrow_mut();
            state.save_retry = None;
            state.vault = None;
            // A tag filter holds the name of the tag.
            state.filter = None;
            state.selected = None;
            state.visible.clear();
            state.list_day = None;
            state.hide();
            state.query.zeroize();
            state.toast_until = None;
            state.clipboard.clear();
            state.stamp = None;
            state.palette.clear();
            state.backups.clear();
            state.keepass = None;
            state.key_draft = None;
            state.revealed_codes.clear();
        }
        self.palette_rows.set_vec(Vec::new());
        self.items.set_vec(Vec::new());
        self.sections.set_vec(Vec::new());
        self.tags.set_vec(Vec::new());
        self.detail_tags.set_vec(Vec::new());
        self.detail_fields.set_vec(Vec::new());
        self.draft_fields.set_vec(Vec::new());
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_detail(Detail::default());
            session.set_otp_code(SharedString::new());
            session.set_otp_remaining(0);
            session.set_draft(Draft::default());
            session.set_editing(false);
            session.set_generator_open(false);
            session.set_generated(SharedString::new());
            session.set_confirm_delete(false);
            session.set_palette_open(false);
            session.set_palette_query(SharedString::new());
            session.set_confirm_export(false);
            session.set_export_error(SharedString::new());
            session.set_confirm_restore(-1);
            session.set_keepass_open(false);
            session.set_keepass_error(SharedString::new());
            session.set_settings_open(false);
            session.set_password_error(SharedString::new());
            session.set_backups(ModelRc::default());
            session.set_query(SharedString::new());
            session.set_filter(Filter::All.id().into());
            session.set_filter_title(Filter::All.title().into());
            session.set_api_sort(ApiSort::Expiry);
            session.set_api_descending(false);
            // The message of a copied extra field has the name of the field.
            session.set_toast(SharedString::new());
            session.set_report(SharedString::new());
            session.set_report_backups(false);
            session.set_unlock_error(SharedString::new());
            session.set_can_restore(false);
        }
        self.rate_password("");
        self.show_start_screen();
        self.remove_vault_views();
        if let Some(note) = note
            && let Some(app) = self.app()
        {
            app.global::<Session>().set_unlock_note(note.into());
        }
    }

    /// Removes the views of the vault before the next frame. Slint removes the views of an `if`
    /// only at an input event or a frame. A minimized window gets no frames. Until then, the fields
    /// of an open form keep their text and their undo history. A pointer exit makes Slint update
    /// the views. The timer sends it after the current event, outside of its handlers.
    fn remove_vault_views(&self) {
        let app = self.app.clone();
        Timer::single_shot(Duration::ZERO, move || {
            if let Some(app) = app.upgrade() {
                // The window always accepts a pointer exit, so the result has no use.
                let _ = app
                    .window()
                    .dispatch_event_with_result(SlintEvent::PointerExited);
            }
        });
    }

    fn refresh_all(&self) {
        self.refresh_sidebar();
        self.refresh_list();
        self.refresh_detail();
    }

    fn refresh_sidebar(&self) {
        let state = self.state.borrow();
        let Some(vault) = state.vault.as_ref() else {
            return;
        };
        let sections: Vec<SideEntry> = view::sections(vault.items())
            .into_iter()
            .map(|(filter, count)| SideEntry {
                id: filter.id().into(),
                label: filter.title().into(),
                count: i32::try_from(count).unwrap_or(i32::MAX),
            })
            .collect();
        let tags: Vec<SideEntry> = view::tags(vault.items())
            .into_iter()
            .map(|(tag, count)| {
                let filter = Filter::Tag(tag);
                SideEntry {
                    id: filter.id().into(),
                    label: filter.title().into(),
                    count: i32::try_from(count).unwrap_or(i32::MAX),
                }
            })
            .collect();
        self.sections.set_vec(sections);
        self.tags.set_vec(tags);
    }

    fn set_filter(&self, filter: Filter) {
        {
            let mut state = self.state.borrow_mut();
            state.hide_api_key();
            state.filter = Some(filter);
        }
        self.refresh_list();
        self.refresh_detail();
    }

    fn sort_api(&self, sort: ApiSort) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        session.set_api_descending(session.get_api_sort() == sort && !session.get_api_descending());
        session.set_api_sort(sort);
        self.refresh_list();
    }

    fn refresh_list(&self) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        let today = Local::now().date_naive();
        let rows = {
            let mut state = self.state.borrow_mut();
            state.list_day = Some(today);
            let filter = state.filter();
            // A code shows only while the list stays in the section One-time codes.
            if filter != Filter::Otp {
                state.revealed_codes.clear();
            }
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            // A search and the other sections show one list without groups.
            let grouped = state.settings.group_by_tag
                && filter == Filter::All
                && state.query.trim().is_empty();
            let groups = if grouped {
                view::groups(vault.items(), &filter, &state.query)
            } else {
                vec![view::Group {
                    label: String::new(),
                    ids: if filter == Filter::ApiKeys {
                        view::api_keys(
                            vault.items(),
                            &state.query,
                            session.get_api_sort(),
                            session.get_api_descending(),
                        )
                    } else {
                        view::visible(vault.items(), &filter, &state.query)
                    },
                }]
            };
            let codes_view = filter == Filter::Otp;
            let time = u64::try_from(now()).unwrap_or(0);
            let mut rows: Vec<ItemRow> = Vec::new();
            let mut headers = 0;
            for group in &groups {
                if !group.label.is_empty() {
                    headers += 1;
                }
                let items = group.ids.iter().filter_map(|id| vault.item(*id));
                for (position, item) in items.enumerate() {
                    let mut row = item_row(
                        item,
                        codes_view && state.revealed_codes.contains(&item.id),
                        time,
                        today,
                    );
                    if position == 0 {
                        row.group = group.label.as_str().into();
                        row.group_count = i32::try_from(group.ids.len()).unwrap_or(i32::MAX);
                    }
                    row.headers_above = headers;
                    rows.push(row);
                }
            }
            let visible: Vec<ItemId> = groups.into_iter().flat_map(|group| group.ids).collect();
            let total = vault.items().len();
            // A selection outside the list closes the details. The controller does not select a
            // different item.
            let keep = state.selected.is_some_and(|id| visible.contains(&id));
            if !keep {
                state.selected = None;
                state.hide();
            }
            state.visible = visible;
            session.set_total(i32::try_from(total).unwrap_or(i32::MAX));
            session.set_filter(filter.id().into());
            session.set_codes_view(codes_view);
            session.set_filter_title(filter.title().into());
            rows
        };
        self.items.set_vec(rows);
        self.refresh_selection();
    }

    /// Copies the current code of a list item, also while the code is hidden.
    fn copy_code(&self, id: &str) {
        let Some(id) = ItemId::from_hex(id) else {
            return;
        };
        let code = {
            let state = self.state.borrow();
            state
                .vault
                .as_ref()
                .and_then(|vault| vault.item(id))
                .and_then(|item| Otp::parse(&item.otp).ok())
                .map(|otp| Zeroizing::new(otp.code(u64::try_from(now()).unwrap_or(0))))
        };
        let Some(code) = code else {
            return;
        };
        let result = self.state.borrow_mut().clipboard.copy(&code);
        match result {
            Ok(()) => self.toast(text::CODE_COPIED),
            Err(_) => self.show_error(text::COPY_FAILED),
        }
    }

    fn toggle_code(&self, id: &str) {
        let Some(id) = ItemId::from_hex(id) else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            if let Some(index) = state.revealed_codes.iter().position(|shown| *shown == id) {
                state.revealed_codes.remove(index);
            } else {
                state.revealed_codes.push(id);
            }
        }
        self.refresh_code_rows(Some(id));
    }

    /// Updates the rows that show a code. With `only`, the function updates only the row of that
    /// item. The other rows keep their instances, so the list does not move.
    fn refresh_code_rows(&self, only: Option<ItemId>) {
        let state = self.state.borrow();
        let Some(vault) = state.vault.as_ref() else {
            return;
        };
        let Some(today) = state.list_day else { return };
        let codes_view = state.filter() == Filter::Otp;
        let time = u64::try_from(now()).unwrap_or(0);
        for (index, id) in state.visible.iter().enumerate() {
            let shown = codes_view && state.revealed_codes.contains(id);
            let wanted = only.map_or(shown, |only| only == *id);
            if !wanted || index >= self.items.row_count() {
                continue;
            }
            if let Some(item) = vault.item(*id) {
                self.items
                    .set_row_data(index, item_row(item, shown, time, today));
            }
        }
    }

    fn refresh_selection(&self) {
        let Some(app) = self.app() else { return };
        let state = self.state.borrow();
        let session = app.global::<Session>();
        let index = state
            .selected
            .and_then(|id| state.visible.iter().position(|visible| *visible == id))
            .and_then(|index| i32::try_from(index).ok())
            .unwrap_or(-1);
        session.set_selected(
            state
                .selected
                .map_or_else(String::new, |id| id.to_hex())
                .into(),
        );
        session.set_selected_index(index);
    }

    fn refresh_detail(&self) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        let state = self.state.borrow();
        let Some(item) = state.selected_item() else {
            session.set_detail(Detail::default());
            self.detail_fields.set_vec(Vec::new());
            self.refresh_otp();
            return;
        };
        self.detail_fields.set_vec(
            item.fields
                .iter()
                .enumerate()
                .map(|(index, field)| {
                    let revealed = !field.hidden || state.revealed_fields.contains(&index);
                    FieldRow {
                        name: field.name.as_str().into(),
                        value: if revealed {
                            field.value.as_str().into()
                        } else {
                            SharedString::new()
                        },
                        hidden: field.hidden,
                        revealed,
                    }
                })
                .collect::<Vec<_>>(),
        );
        let otp = Otp::parse(&item.otp).ok();
        self.detail_tags.set_vec(
            item.tags
                .iter()
                .map(|tag| SharedString::from(tag.as_str()))
                .collect::<Vec<_>>(),
        );
        let modified = crate::os::time::local_date(item.modified)
            .map_or_else(String::new, |date| format!("{} {date}", text::EDITED));
        let key = item.kind == ItemKind::SshKey;
        let card = item.kind == ItemKind::BankCard;
        let api = item.kind == ItemKind::ApiKey;
        session.set_detail(Detail {
            key,
            card,
            api,
            api_service: item.api_key.service.as_str().into(),
            api_value: if api && state.revealed {
                item.api_key.value.as_str().into()
            } else {
                SharedString::new()
            },
            api_expiry: if api {
                api_key::expiry(&item.api_key.expiry, Local::now().date_naive())
            } else {
                ApiExpiry::default()
            },
            card_number: if !card {
                SharedString::new()
            } else if state.number_shown {
                card::grouped(&item.card.number).into()
            } else {
                card::masked(&item.card.number).into()
            },
            card_holder: item.card.holder.as_str().into(),
            card_expiry: item.card.expiry.as_str().into(),
            card_cvv: if card && state.cvv_shown {
                item.card.cvv.as_str().into()
            } else {
                SharedString::new()
            },
            number_shown: state.number_shown,
            cvv_shown: state.cvv_shown,
            has_cvv: !item.card.cvv.is_empty(),
            public_key: item.public_key.as_str().into(),
            fingerprint: ssh::fingerprint(&item.public_key).into(),
            key_file: if key {
                key_file_text(item).into()
            } else {
                SharedString::new()
            },
            id: item.id.to_hex().into(),
            title: item.title.as_str().into(),
            username: item.username.as_str().into(),
            url: item.url.as_str().into(),
            notes: item.notes.as_str().into(),
            has_password: !item.password.is_empty(),
            password: if state.revealed {
                item.password.as_str().into()
            } else {
                SharedString::new()
            },
            revealed: state.revealed,
            has_otp: !item.otp.trim().is_empty(),
            otp_valid: otp.is_some(),
            otp_period: otp
                .as_ref()
                .and_then(|otp| i32::try_from(otp.period()).ok())
                .unwrap_or(30),
            tags: ModelRc::from(self.detail_tags.clone()),
            favorite: item.favorite,
            modified: modified.into(),
        });
        self.refresh_otp();
    }

    /// Writes the one-time code of the selected item and its remaining seconds. The timer calls
    /// it each second. The other values of the details stay as they are.
    fn refresh_otp(&self) {
        let Some(app) = self.app() else { return };
        let otp = self
            .state
            .borrow()
            .selected_item()
            .and_then(|item| Otp::parse(&item.otp).ok());
        let time = u64::try_from(now()).unwrap_or(0);
        let session = app.global::<Session>();
        session.set_otp_code(
            otp.as_ref()
                .map_or_else(String::new, |otp| view::format_code(&otp.code(time)))
                .into(),
        );
        session.set_otp_remaining(
            otp.as_ref()
                .and_then(|otp| i32::try_from(otp.remaining(time)).ok())
                .unwrap_or(0),
        );
    }

    fn select(&self, id: Option<ItemId>) {
        {
            let mut state = self.state.borrow_mut();
            if state.selected != id {
                state.hide();
            }
            state.selected = id;
        }
        self.refresh_selection();
        self.refresh_detail();
    }

    fn move_selection(&self, delta: i32) {
        let next = {
            let state = self.state.borrow();
            if state.visible.is_empty() {
                return;
            }
            let last = state.visible.len().saturating_sub(1);
            let current = state
                .selected
                .and_then(|id| state.visible.iter().position(|visible| *visible == id));
            let index = match (current, delta) {
                (None, _) => 0,
                (Some(index), delta) if delta < 0 => {
                    index.saturating_sub(delta.unsigned_abs() as usize)
                }
                (Some(index), delta) => (index + delta.unsigned_abs() as usize).min(last),
            };
            state.visible.get(index).copied()
        };
        self.select(next);
    }

    fn copy(&self, field: &str) {
        let selected = self.state.borrow().selected;
        self.copy_of(selected, field);
    }

    fn copy_value(
        &self,
        id: Option<ItemId>,
        field: &str,
    ) -> Option<(Zeroizing<String>, &'static str)> {
        let state = self.state.borrow();
        let item = id.and_then(|id| state.vault.as_ref()?.item(id));
        item.and_then(|item| {
            let (value, message) = match field {
                "api-key" if item.kind == ItemKind::ApiKey => {
                    (item.api_key.value.clone(), "API key copied")
                }
                "api-service" if item.kind == ItemKind::ApiKey => {
                    (item.api_key.service.clone(), "Service copied")
                }
                "card-number" if item.kind == ItemKind::BankCard => {
                    (item.card.number.clone(), "Card number copied")
                }
                "card-cvv" if item.kind == ItemKind::BankCard => {
                    (item.card.cvv.clone(), "CVV/CVC copied")
                }
                "card-holder" if item.kind == ItemKind::BankCard => {
                    (item.card.holder.clone(), "Cardholder copied")
                }
                "card-expiry" if item.kind == ItemKind::BankCard => {
                    (item.card.expiry.clone(), "Expiry date copied")
                }
                "password" if item.kind == ItemKind::SshKey => {
                    (item.password.clone(), text::PASSPHRASE_COPIED)
                }
                "password" => (item.password.clone(), text::PASSWORD_COPIED),
                "public-key" => (item.public_key.clone(), text::PUBLIC_KEY_COPIED),
                "fingerprint" => (ssh::fingerprint(&item.public_key), text::FINGERPRINT_COPIED),
                "username" => (item.username.clone(), text::USERNAME_COPIED),
                "url" => (item.url.clone(), text::WEBSITE_COPIED),
                "notes" => (item.notes.clone(), text::NOTES_COPIED),
                "otp" => (
                    Otp::parse(&item.otp).map_or_else(
                        |_| String::new(),
                        |otp| otp.code(u64::try_from(now()).unwrap_or(0)),
                    ),
                    text::CODE_COPIED,
                ),
                _ => return None,
            };
            (!value.is_empty()).then(|| (Zeroizing::new(value), message))
        })
    }

    fn copy_of(&self, id: Option<ItemId>, field: &str) {
        let Some((value, message)) = self.copy_value(id, field) else {
            return;
        };
        let result = self.state.borrow_mut().clipboard.copy(&value);
        match result {
            Ok(()) => self.toast(message),
            Err(_) => self.show_error(text::COPY_FAILED),
        }
    }

    fn copy_selection(&self, value: &str, anchor: i32, cursor: i32) -> bool {
        split_selection(value, anchor, cursor).is_some_and(|(selected, _)| self.copy_text(selected))
    }

    /// Returns the field text without the selection. Returns `None` without a selection or if the
    /// copy fails.
    fn cut_selection(&self, value: &str, anchor: i32, cursor: i32) -> Option<String> {
        let (selected, rest) = split_selection(value, anchor, cursor)?;
        self.copy_text(selected).then_some(rest)
    }

    fn copy_text(&self, value: &str) -> bool {
        let result = self.state.borrow_mut().clipboard.copy(value);
        if result.is_err() {
            self.show_error(text::COPY_FAILED);
        }
        result.is_ok()
    }

    fn reveal(&self, show: bool) {
        self.state.borrow_mut().revealed = show;
        self.refresh_detail();
    }

    fn reveal_card(&self, field: &str, show: bool) {
        {
            let mut state = self.state.borrow_mut();
            let Some(item) = state
                .selected_item()
                .filter(|item| item.kind == ItemKind::BankCard)
            else {
                return;
            };
            match field {
                "card-number" => state.number_shown = show,
                "card-cvv" if !item.card.cvv.is_empty() => state.cvv_shown = show,
                _ => return,
            }
        }
        self.refresh_detail();
    }

    fn reveal_field(&self, index: i32, show: bool) {
        let Ok(index) = usize::try_from(index) else {
            return;
        };
        {
            let mut state = self.state.borrow_mut();
            state.revealed_fields.retain(|&revealed| revealed != index);
            if show {
                state.revealed_fields.push(index);
            }
        }
        self.refresh_detail();
    }

    fn copy_field(&self, index: i32) {
        let value = {
            let state = self.state.borrow();
            usize::try_from(index)
                .ok()
                .and_then(|index| state.selected_item()?.fields.get(index))
                .filter(|field| !field.value.is_empty())
                .map(|field| (Zeroizing::new(field.value.clone()), field.name.clone()))
        };
        let Some((value, name)) = value else {
            return;
        };
        let result = self.state.borrow_mut().clipboard.copy(&value);
        match result {
            Ok(()) => self.toast(&format!("{name} copied")),
            Err(_) => self.show_error(text::COPY_FAILED),
        }
    }

    fn add_field(&self) {
        self.draft_fields.push(FieldRow {
            hidden: true,
            ..FieldRow::default()
        });
    }

    fn remove_field(&self, index: i32) {
        if let Ok(index) = usize::try_from(index)
            && index < self.draft_fields.row_count()
        {
            self.draft_fields.remove(index);
        }
    }

    fn edit_field(&self, index: i32, row: FieldRow) {
        if let Ok(index) = usize::try_from(index)
            && index < self.draft_fields.row_count()
        {
            self.draft_fields.set_row_data(index, row);
        }
    }

    fn toggle_favorite(&self) {
        let changed = {
            let mut state = self.state.borrow_mut();
            let Some(mut item) = state.selected_item().cloned() else {
                return;
            };
            item.favorite = !item.favorite;
            state.vault.as_mut().is_some_and(|vault| vault.update(item))
        };
        if changed {
            self.persist();
            self.refresh_all();
        }
    }

    fn new_item(&self, kind: ItemKind) {
        let Some(app) = self.app() else { return };
        if self.state.borrow().vault.is_none() {
            return;
        }
        self.state.borrow_mut().hide();
        self.refresh_detail();
        let filter = self.state.borrow().filter();
        let session = app.global::<Session>();
        session.set_draft(Draft {
            card: kind == ItemKind::BankCard,
            api: kind == ItemKind::ApiKey,
            tags: match &filter {
                Filter::Tag(tag) => tag.as_str().into(),
                _ => SharedString::new(),
            },
            favorite: filter == Filter::Favorites,
            ..Draft::default()
        });
        self.draft_fields.set_vec(Vec::new());
        session.set_form_error(SharedString::new());
        session.set_generator_open(false);
        session.set_editing(true);
    }

    fn edit_item(&self) {
        let Some(app) = self.app() else { return };
        self.state.borrow_mut().hide();
        self.refresh_detail();
        let draft = {
            let state = self.state.borrow();
            let Some(item) = state.selected_item() else {
                return;
            };
            Draft {
                id: item.id.to_hex().into(),
                title: item.title.as_str().into(),
                username: item.username.as_str().into(),
                password: item.password.as_str().into(),
                url: item.url.as_str().into(),
                otp: item.otp.as_str().into(),
                tags: item.tags.join(", ").into(),
                notes: item.notes.as_str().into(),
                favorite: item.favorite,
                key: item.kind == ItemKind::SshKey,
                card: item.kind == ItemKind::BankCard,
                api: item.kind == ItemKind::ApiKey,
                api_service: item.api_key.service.as_str().into(),
                api_value: item.api_key.value.as_str().into(),
                api_expiry: item.api_key.expiry.as_str().into(),
                card_number: card::grouped(&item.card.number).into(),
                card_holder: item.card.holder.as_str().into(),
                card_expiry: item.card.expiry.as_str().into(),
                card_cvv: item.card.cvv.as_str().into(),
                focus_cvv: false,
            }
        };
        let fields: Vec<FieldRow> =
            self.state
                .borrow()
                .selected_item()
                .map_or_else(Vec::new, |item| {
                    item.fields
                        .iter()
                        .map(|field| FieldRow {
                            name: field.name.as_str().into(),
                            value: field.value.as_str().into(),
                            hidden: field.hidden,
                            revealed: false,
                        })
                        .collect()
                });
        self.draft_fields.set_vec(fields);
        let session = app.global::<Session>();
        session.set_draft(draft);
        session.set_form_error(SharedString::new());
        session.set_generator_open(false);
        session.set_editing(true);
    }

    /// Saves the form of an SSH key item. A new passphrase gets a check on a different thread.
    /// The key derivation of a key file can take seconds. The form stays open until the result
    /// comes.
    fn save_key_draft(&self, draft: &Draft) {
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        if draft.title.trim().is_empty() {
            session.set_form_error_field("title".into());
            session.set_form_error(text::ENTER_TITLE.into());
            return;
        }
        if self.state.borrow().busy {
            return;
        }
        let key = {
            let state = self.state.borrow();
            let item = ItemId::from_hex(&draft.id).and_then(|id| state.vault.as_ref()?.item(id));
            item.filter(|item| {
                !draft.password.is_empty() && item.password != draft.password.as_str()
            })
            .map(|item| Zeroizing::new(item.private_key.clone()))
        };
        let Some(key) = key else {
            self.apply_key_draft(draft);
            return;
        };
        self.state.borrow_mut().key_draft = Some(draft.clone());
        self.set_busy(true);
        let passphrase = Zeroizing::new(draft.password.to_string());
        std::thread::spawn(move || {
            let opens = ssh::opens(&key, &passphrase);
            later(move |controller| controller.finish_key_check(opens));
        });
    }

    /// Applies the form after the check of its passphrase. A lock or a closed form drops the
    /// draft, and then the result has no effect.
    fn finish_key_check(&self, opens: Option<bool>) {
        self.set_busy(false);
        let Some(draft) = self.state.borrow_mut().key_draft.take() else {
            return;
        };
        if opens == Some(false) {
            if let Some(app) = self.app() {
                let session = app.global::<Session>();
                session.set_form_error_field("password".into());
                session.set_form_error(text::WRONG_PASSPHRASE.into());
            }
            return;
        }
        self.apply_key_draft(&draft);
    }

    fn apply_key_draft(&self, draft: &Draft) {
        let Some(app) = self.app() else { return };
        let saved = {
            let mut state = self.state.borrow_mut();
            let id = ItemId::from_hex(&draft.id);
            let item = id.and_then(|id| state.vault.as_ref()?.item(id).cloned());
            item.is_some_and(|mut item| {
                draft.title.trim().clone_into(&mut item.title);
                draft.password.as_str().clone_into(&mut item.password);
                draft.notes.as_str().clone_into(&mut item.notes);
                item.tags = view::parse_tags(&draft.tags);
                item.favorite = draft.favorite;
                state.hide();
                state.vault.as_mut().is_some_and(|vault| vault.update(item))
            })
        };
        if !saved {
            return;
        }
        // The form closes before the draft clears, so no other form opens for the empty draft.
        let session = app.global::<Session>();
        session.set_editing(false);
        session.set_draft(Draft::default());
        session.set_form_error(SharedString::new());
        self.persist();
        self.refresh_all();
    }

    fn save_draft(&self, draft: &Draft) {
        if draft.key {
            self.save_key_draft(draft);
            return;
        }
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        let title = draft.title.trim();
        let otp = draft.otp.trim();
        if title.is_empty() {
            session.set_form_error_field("title".into());
            session.set_form_error(text::ENTER_TITLE.into());
            return;
        }
        if !otp.is_empty() && Otp::parse(otp).is_err() {
            session.set_form_error_field("otp".into());
            session.set_form_error(text::ENTER_OTP.into());
            return;
        }
        let id = ItemId::from_hex(&draft.id);
        let mut item = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            id.and_then(|id| vault.item(id).cloned())
                .unwrap_or_default()
        };
        if let Err((field, message)) = apply_kind_fields(&mut item, draft) {
            session.set_form_error_field(field.into());
            session.set_form_error(message.into());
            return;
        }
        let rows: Vec<FieldRow> = self.draft_fields.iter().collect();
        if rows
            .iter()
            .any(|row| row.name.trim().is_empty() && !row.value.is_empty())
        {
            session.set_form_error_field("fields".into());
            session.set_form_error(text::FIELD_NAME.into());
            return;
        }
        let fields: Vec<CustomField> = rows
            .iter()
            .filter(|row| !row.name.trim().is_empty())
            .map(|row| {
                let mut field = CustomField::default();
                row.name.trim().clone_into(&mut field.name);
                row.value.as_str().clone_into(&mut field.value);
                field.hidden = row.hidden;
                field
            })
            .collect();
        let saved = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            title.clone_into(&mut item.title);
            draft.username.as_str().clone_into(&mut item.username);
            draft.password.as_str().clone_into(&mut item.password);
            draft.url.trim().clone_into(&mut item.url);
            otp.clone_into(&mut item.otp);
            draft.notes.as_str().clone_into(&mut item.notes);
            item.tags = view::parse_tags(&draft.tags);
            item.favorite = draft.favorite;
            item.fields = fields;
            let saved = match id {
                Some(_) => vault.update(item).then_some(id).flatten(),
                None => vault.add(item).ok(),
            };
            if saved.is_some() {
                state.selected = saved;
                state.hide();
            }
            saved
        };
        if saved.is_none() {
            return;
        }
        session.set_editing(false);
        session.set_draft(Draft::default());
        self.draft_fields.set_vec(Vec::new());
        session.set_form_error(SharedString::new());
        session.set_generator_open(false);
        session.set_generated(SharedString::new());
        self.persist();
        self.refresh_all();
    }

    fn delete_item(&self) {
        let removed = {
            let mut state = self.state.borrow_mut();
            let Some(id) = state.selected else { return };
            let position = state.visible.iter().position(|visible| *visible == id);
            let next = position.and_then(|index| {
                state
                    .visible
                    .get(index + 1)
                    .or_else(|| {
                        index
                            .checked_sub(1)
                            .and_then(|index| state.visible.get(index))
                    })
                    .copied()
            });
            let removed = state.vault.as_mut().is_some_and(|vault| vault.remove(id));
            if removed {
                state.selected = next;
                state.hide();
            }
            removed
        };
        if removed {
            self.persist();
            self.refresh_all();
        }
    }

    fn generate(&self, choice: &GenOptions) {
        let Some(app) = self.app() else { return };
        let options = options_from(choice);
        let session = app.global::<Session>();
        match generator::generate(&options) {
            Ok(password) => {
                session.set_generated(password.as_str().into());
                let note = if options.entropy_bits() < WEAK_BITS {
                    text::WEAK
                } else {
                    ""
                };
                session.set_generator_note(note.into());
                session.set_generator_error(false);
            }
            Err(error) => {
                session.set_generated(SharedString::new());
                let note = match error {
                    generator::GeneratorError::NoCharacters | generator::GeneratorError::Length => {
                        text::NO_CHARACTERS
                    }
                    generator::GeneratorError::Random => text::RANDOM,
                };
                session.set_generator_note(note.into());
                session.set_generator_error(true);
            }
        }
        let mut state = self.state.borrow_mut();
        let generator = &mut state.settings.generator;
        generator.length = u32::try_from(choice.length).unwrap_or(20);
        generator.lowercase = choice.lowercase;
        generator.uppercase = choice.uppercase;
        generator.digits = choice.digits;
        generator.symbols = choice.symbols;
        generator.avoid_similar = choice.avoid_similar;
    }

    fn palette_search(&self, query: &str) {
        let rows = {
            let mut state = self.state.borrow_mut();
            let api_keys = state.filter == Some(Filter::ApiKeys);
            let entries = match state.vault.as_ref() {
                Some(vault) => {
                    let selected = state.selected.and_then(|id| vault.item(id));
                    palette::entries(vault.items(), selected, query)
                }
                None => Vec::new(),
            };
            let rows: Vec<PaletteRow> = entries
                .iter()
                .map(|entry| PaletteRow {
                    label: entry.label.as_str().into(),
                    detail: entry.detail.as_str().into(),
                    icon: entry.icon.into(),
                    key: match entry.action {
                        Action::NewItem if api_keys => "",
                        Action::NewApiKey if api_keys => "Ctrl+N",
                        _ => entry.key,
                    }
                    .into(),
                })
                .collect();
            state.palette = entries;
            rows
        };
        self.palette_rows.set_vec(rows);
        if let Some(app) = self.app() {
            app.global::<Session>().set_palette_index(0);
        }
    }

    fn palette_run(&self, index: i32) {
        let action = {
            let state = self.state.borrow();
            usize::try_from(index)
                .ok()
                .and_then(|index| state.palette.get(index))
                .map(|entry| entry.action.clone())
        };
        let Some(action) = action else { return };
        if let Some(app) = self.app() {
            app.global::<Session>().set_palette_open(false);
        }
        self.state.borrow_mut().palette.clear();
        self.palette_rows.set_vec(Vec::new());
        match action {
            Action::NewItem => self.new_item(ItemKind::Login),
            Action::NewCard => self.new_item(ItemKind::BankCard),
            Action::NewApiKey => self.new_item(ItemKind::ApiKey),
            Action::Copy(field) => self.copy(field),
            Action::Edit => self.edit_item(),
            Action::ToggleFavorite => self.toggle_favorite(),
            Action::Delete => {
                if let Some(app) = self.app() {
                    app.global::<Session>().set_confirm_delete(true);
                }
            }
            Action::Filter(filter) => self.set_filter(filter),
            Action::Import => self.import(),
            Action::ImportKeys => self.import_keys(),
            Action::ExportKey => self.export_key(),
            Action::Export => {
                if let Some(app) = self.app() {
                    app.global::<Session>().set_confirm_export(true);
                }
            }
            Action::Settings => self.open_settings(),
            Action::About => self.show_about(),
            Action::Lock => self.lock(),
            Action::Open(id) => self.open_item(id),
        }
    }

    fn import(&self) {
        let Some(app) = self.app() else { return };
        let owner = owner(&app);
        std::thread::spawn(move || {
            let Some(path) = dialog::select(
                owner,
                text::IMPORT_TITLE,
                import_filter(),
                None,
                false,
                None,
            ) else {
                return;
            };
            let data = match read_import(&path, transfer::MAX_IMPORT_LEN) {
                Ok(data) => data,
                Err(message) => {
                    later(move |controller| controller.show_error(message));
                    return;
                }
            };
            if transfer::is_keepass(&data) {
                // A file that the import refuses gets the message before the password dialog.
                if let Err(error) = transfer::check_keepass(&data) {
                    let message = error.to_string();
                    later(move |controller| controller.show_error(&message));
                    return;
                }
                let name = path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
                let data = data.to_vec();
                later(move |controller| controller.ask_keepass(&name, data));
                return;
            }
            let result = transfer::parse(&data).map_err(|error| error.to_string());
            later(move |controller| controller.finish_import(result));
        });
    }

    fn ask_keepass(&self, name: &str, data: Vec<u8>) {
        let Some(app) = self.app() else { return };
        if self.state.borrow().vault.is_none() {
            return;
        }
        self.state.borrow_mut().keepass = Some(data);
        let session = app.global::<Session>();
        session.set_keepass_file(name.into());
        session.set_keepass_error(SharedString::new());
        session.set_keepass_open(true);
    }

    fn import_keepass(&self, password: &str) {
        if self.state.borrow().busy {
            return;
        }
        let Some(data) = self.state.borrow().keepass.clone() else {
            return;
        };
        self.set_busy(true);
        let password = Zeroizing::new(password.to_owned());
        std::thread::spawn(move || {
            let result = transfer::parse_keepass(&data, &password);
            later(move |controller| controller.finish_keepass(result));
        });
    }

    fn finish_keepass(&self, result: Result<Vec<Item>, transfer::ImportError>) {
        self.set_busy(false);
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        if !session.get_keepass_open() {
            return;
        }
        if let Err(error @ transfer::ImportError::KeePassPassword) = &result {
            session.set_keepass_error(error.to_string().into());
            return;
        }
        self.close_keepass();
        self.finish_import(result.map_err(|error| error.to_string()));
    }

    fn close_keepass(&self) {
        self.state.borrow_mut().keepass = None;
        if let Some(app) = self.app() {
            let session = app.global::<Session>();
            session.set_keepass_open(false);
            session.set_keepass_error(SharedString::new());
        }
    }

    fn finish_import(&self, result: Result<Vec<Item>, String>) {
        let items = match result {
            Ok(items) => items,
            Err(error) => {
                self.show_error(&error);
                return;
            }
        };
        let (added, known) = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            let mut added = 0;
            let mut known = 0;
            for item in items {
                if transfer::is_known(&item, vault.items()) {
                    known += 1;
                } else if vault.add(item).is_ok() {
                    added += 1;
                }
            }
            (added, known)
        };
        if added == 0 {
            self.toast(text::NOTHING_TO_IMPORT);
            return;
        }
        self.persist();
        if self.vault_closed() {
            return;
        }
        self.refresh_all();
        self.toast(&import_message(added, known, "item", "items"));
    }

    fn import_keys(&self) {
        let Some(app) = self.app() else { return };
        let owner = owner(&app);
        std::thread::spawn(move || {
            let paths = dialog::select_many(owner, text::IMPORT_KEYS_TITLE, key_filter());
            if !paths.is_empty() {
                let batch = read_keys(&paths);
                later(move |controller| controller.finish_key_import(batch));
            }
        });
    }

    /// Adds the SSH key items of the batch. A key stays out if an SSH key item of the vault has the
    /// same private key file.
    fn finish_key_import(&self, batch: KeyBatch) {
        let note = batch.note();
        let (added, known, first) = {
            let mut state = self.state.borrow_mut();
            let Some(vault) = state.vault.as_mut() else {
                return;
            };
            let mut added = 0;
            let mut known = 0;
            let mut first = None;
            for item in batch.items {
                let duplicate = vault.items().iter().any(|other| {
                    other.kind == ItemKind::SshKey && other.private_key == item.private_key
                });
                if duplicate {
                    known += 1;
                } else if let Ok(id) = vault.add(item) {
                    added += 1;
                    first.get_or_insert(id);
                }
            }
            (added, known, first)
        };
        // After a failed save, the note about the save stays.
        let saved = added == 0 || self.persist();
        if self.vault_closed() {
            return;
        }
        if saved && let Some(note) = &note {
            self.show_warning(note);
        }
        if let Some(id) = first {
            self.refresh_sidebar();
            self.open_item(id);
            self.toast(&import_message(added, known, "SSH key", "SSH keys"));
        } else if note.is_none() {
            self.toast(if known == 0 {
                text::NO_KEYS
            } else {
                text::NO_NEW_KEYS
            });
        }
    }

    /// Writes the private key of the selected item to a file that the user selects.
    fn export_key(&self) {
        let Some(app) = self.app() else { return };
        let target = {
            let state = self.state.borrow();
            state
                .selected_item()
                .filter(|item| item.kind == ItemKind::SshKey && !item.private_key.is_empty())
                .map(|item| {
                    let format = ssh::inspect(&item.private_key).map(|file| file.format);
                    (item.id, PathBuf::from(ssh::file_name(&item.title, format)))
                })
        };
        let Some((id, initial)) = target else { return };
        let owner = owner(&app);
        std::thread::spawn(move || {
            if let Some(path) = dialog::select(
                owner,
                text::EXPORT_KEY_TITLE,
                key_filter(),
                Some(&initial),
                true,
                None,
            ) {
                later(move |controller| controller.write_key(id, &path));
            }
        });
    }

    fn write_key(&self, id: ItemId, path: &Path) {
        let result = {
            let state = self.state.borrow();
            // A lock during the file dialog removes the item, and then no file gets the key.
            let Some(item) = state.vault.as_ref().and_then(|vault| vault.item(id)) else {
                return;
            };
            crate::os::file::write_private(path, &item.private_key, true)
        };
        match result {
            Ok(()) => self.toast(text::KEY_EXPORTED),
            Err(_) => self.show_error(text::KEY_EXPORT_FAILED),
        }
    }

    /// Checks the master password before an export. Argon2 runs on a different thread. That thread
    /// gets no key of the vault.
    fn export(&self, password: &str) {
        if self.state.borrow().busy {
            return;
        }
        let Some(check) = self
            .state
            .borrow()
            .vault
            .as_ref()
            .map(Vault::password_check)
        else {
            return;
        };
        let password = Zeroizing::new(password.to_owned());
        self.set_busy(true);
        std::thread::spawn(move || {
            let keys = check.run(password.as_bytes());
            later(move |controller| {
                if controller.finish_export_check(&keys) {
                    controller.choose_export_file();
                }
            });
        });
    }

    /// Applies the check of the master password before an export. Returns true if the file dialog
    /// of the export can show. A lock or a closed question drops the result.
    fn finish_export_check(&self, keys: &PasswordKeys) -> bool {
        self.set_busy(false);
        let Some(result) = self
            .state
            .borrow()
            .vault
            .as_ref()
            .map(|vault| vault.verify_password(keys))
        else {
            return false;
        };
        let Some(app) = self.app() else { return false };
        let session = app.global::<Session>();
        if !session.get_confirm_export() {
            return false;
        }
        let error = match result {
            Ok(()) => {
                session.set_confirm_export(false);
                return true;
            }
            Err(RekeyError::WrongPassword) => text::WRONG_PASSWORD,
            Err(RekeyError::Vault(VaultError::Random)) => text::RANDOM,
            Err(RekeyError::Vault(_)) => text::CHECK_FAILED,
            // The vault locked and opened again during the check. The lock closed the question.
            Err(RekeyError::Expired) => return false,
        };
        session.set_export_error(error.into());
        false
    }

    fn choose_export_file(&self) {
        let Some(app) = self.app() else { return };
        let owner = owner(&app);
        let initial = PathBuf::from(text::EXPORT_FILE);
        std::thread::spawn(move || {
            if let Some(path) = dialog::select(
                owner,
                text::EXPORT_TITLE,
                csv_filter(),
                Some(&initial),
                true,
                None,
            ) {
                later(move |controller| controller.write_export(&path));
            }
        });
    }

    fn write_export(&self, path: &Path) {
        let result = {
            let state = self.state.borrow();
            let Some(vault) = state.vault.as_ref() else {
                return;
            };
            let (mut logins, mut keys, mut cards, mut api_keys) = (0, 0, 0, 0);
            for item in vault.items() {
                match item.kind {
                    ItemKind::Login => logins += 1,
                    ItemKind::SshKey => keys += 1,
                    ItemKind::BankCard => cards += 1,
                    ItemKind::ApiKey => api_keys += 1,
                }
            }
            // A disk without access lists, for example a USB drive with FAT, still gets the file.
            transfer::export(vault.items())
                .map_err(|error| error.to_string())
                .and_then(|data| {
                    crate::os::file::write_private(path, &data, false)
                        .map_err(|error| error.to_string())
                })
                .map(|()| export_message(logins, keys, cards, api_keys))
        };
        match result {
            Ok(message) => self.toast(&message),
            Err(_) => self.show_error(text::EXPORT_FAILED),
        }
    }

    fn open_settings(&self) {
        let Some(app) = self.app() else { return };
        self.state.borrow_mut().hide_api_key();
        self.refresh_detail();
        let session = app.global::<Session>();
        let schemes: Vec<SchemeRow> = crate::theme::SCHEMES
            .iter()
            .map(|scheme| {
                let [base, accent, text] = crate::theme::sample(scheme);
                SchemeRow {
                    id: scheme.id.into(),
                    name: scheme.name.into(),
                    base,
                    accent,
                    text,
                }
            })
            .collect();
        session.set_schemes(ModelRc::new(VecModel::from(schemes)));
        let cost = {
            let state = self.state.borrow();
            session.set_scheme(state.settings.scheme.as_str().into());
            session.set_lock_minutes(i32::try_from(state.settings.lock_minutes).unwrap_or(5));
            session.set_clipboard_seconds(
                i32::try_from(state.settings.clipboard_seconds).unwrap_or(20),
            );
            let strong = state
                .vault
                .as_ref()
                .and_then(Vault::kdf)
                .is_some_and(|kdf| kdf == KdfParams::STRONG);
            i32::from(strong)
        };
        session.set_cost(cost);
        session.set_password_error(SharedString::new());
        self.rate_password("");
        self.refresh_backups();
        session.set_settings_open(true);
    }

    fn refresh_backups(&self) {
        let Some(app) = self.app() else { return };
        let backups = self
            .state
            .borrow()
            .path
            .as_deref()
            .and_then(|path| store::backups(path).ok())
            .unwrap_or_default();
        let rows: Vec<BackupRow> = backups
            .iter()
            .map(|backup| {
                let time = std::fs::metadata(&backup.path)
                    .and_then(|metadata| metadata.modified())
                    .ok()
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .and_then(|time| i64::try_from(time.as_secs()).ok());
                let label = time
                    .and_then(crate::os::time::local_date_time)
                    .unwrap_or_else(|| backup.name.clone());
                BackupRow {
                    label: label.into(),
                }
            })
            .collect();
        let changed = self.state.borrow().backups != backups;
        self.state.borrow_mut().backups = backups;
        let session = app.global::<Session>();
        // A save changes the order of the backups. The question then closes, so the user does not
        // restore a different backup.
        if changed {
            session.set_confirm_restore(-1);
        }
        session.set_backups(ModelRc::new(VecModel::from(rows)));
    }

    fn set_scheme(&self, id: &str) {
        let Some(app) = self.app() else { return };
        crate::theme::apply(&app, id);
        app.global::<Session>().set_scheme(id.into());
        id.clone_into(&mut self.state.borrow_mut().settings.scheme);
        self.save_settings();
    }

    fn set_lock_minutes(&self, minutes: i32) {
        self.state.borrow_mut().settings.lock_minutes = u32::try_from(minutes).unwrap_or(5);
        if let Some(app) = self.app() {
            app.global::<Session>().set_lock_minutes(minutes);
        }
        self.save_settings();
    }

    fn set_key_hints(&self, on: bool) {
        self.state.borrow_mut().settings.key_hints = on;
        if let Some(app) = self.app() {
            app.global::<Theme>().set_key_hints(on);
        }
        self.save_settings();
    }

    fn set_hide_from_capture(&self, on: bool) {
        self.state.borrow_mut().settings.hide_from_capture = on;
        if let Some(app) = self.app() {
            app.global::<Session>().set_hide_from_capture(on);
            let hide = hides_from_capture(on, self.capture_allowed);
            app.window()
                .with_winit_window(|window| window.set_content_protected(hide));
        }
        self.save_settings();
    }

    fn set_group_by_tag(&self, on: bool) {
        self.state.borrow_mut().settings.group_by_tag = on;
        if let Some(app) = self.app() {
            app.global::<Session>().set_group_by_tag(on);
        }
        self.save_settings();
        self.refresh_list();
    }

    fn set_clipboard_seconds(&self, seconds: i32) {
        self.state.borrow_mut().settings.clipboard_seconds = u32::try_from(seconds).unwrap_or(20);
        if let Some(app) = self.app() {
            app.global::<Session>().set_clipboard_seconds(seconds);
        }
        self.save_settings();
    }

    /// Changes the master password, the cost of the key derivation, or the two. The current
    /// password must open a key slot. Thus a person at an open vault cannot replace the password.
    /// Argon2 runs on a different thread. That thread gets no key of the vault.
    fn change_password(&self, current: &str, new: &str, repeat: &str) {
        let Some(change) = self.start_change(current, new, repeat) else {
            return;
        };
        let only_protection = change.only_protection;
        std::thread::spawn(move || {
            let keys = change.run();
            later(move |controller| controller.finish_change(keys, only_protection));
        });
    }

    /// Checks the fields of a change and returns its Argon2 part. Returns `None` after an error
    /// message, while another slow task runs, and without an open vault.
    fn start_change(&self, current: &str, new: &str, repeat: &str) -> Option<PasswordChange> {
        let app = self.app()?;
        let session = app.global::<Session>();
        let kdf = if session.get_cost() == 1 {
            KdfParams::STRONG
        } else {
            KdfParams::DEFAULT
        };
        // If the two fields of the new password are empty, the change keeps the current password.
        // It applies only the selected cost.
        let only_protection = new.is_empty() && repeat.is_empty();
        let protection_changed = self
            .state
            .borrow()
            .vault
            .as_ref()
            .and_then(Vault::kdf)
            .is_some_and(|current_kdf| current_kdf != kdf);
        let error = if current.is_empty() {
            Some(text::ENTER_CURRENT)
        } else if only_protection && !protection_changed {
            Some(text::ENTER_NEW)
        } else if !only_protection && new.chars().count() < MIN_PASSWORD_CHARS {
            Some(text::SHORT_PASSWORD)
        } else if new != repeat {
            Some(text::NO_MATCH)
        } else {
            None
        };
        if let Some(error) = error {
            session.set_password_error(error.into());
            return None;
        }
        if self.state.borrow().busy {
            return None;
        }
        let job = self.state.borrow().vault.as_ref()?.rekey(kdf);
        session.set_password_error(SharedString::new());
        let current = Zeroizing::new(current.to_owned());
        let new = if only_protection {
            current.clone()
        } else {
            Zeroizing::new(new.to_owned())
        };
        self.set_busy(true);
        Some(PasswordChange {
            job,
            current,
            new,
            only_protection,
        })
    }

    /// Applies the result of a change. A lock during the change drops the vault, and a vault that
    /// opens again rejects the result. The keys of the result clear their memory on drop.
    fn finish_change(&self, keys: RekeyKeys, only_protection: bool) {
        self.set_busy(false);
        let Some(result) = self
            .state
            .borrow_mut()
            .vault
            .as_mut()
            .map(|vault| vault.finish_rekey(keys))
        else {
            return;
        };
        let Some(app) = self.app() else { return };
        let session = app.global::<Session>();
        if let Err(error) = result {
            let message = match error {
                RekeyError::WrongPassword => text::WRONG_CURRENT,
                RekeyError::Vault(VaultError::Random) => text::RANDOM,
                RekeyError::Vault(_) => text::CHANGE_FAILED,
                // The vault locked and opened again during the change. The change does not
                // apply, and the user gets no message.
                RekeyError::Expired => return,
            };
            session.set_password_error(message.into());
            return;
        }
        session.set_password_done(session.get_password_done() + 1);
        if self.persist() {
            self.toast(if only_protection {
                text::PROTECTION_CHANGED
            } else {
                text::PASSWORD_CHANGED
            });
        }
    }

    /// Writes a backup over the vault file. The current file goes to the backup folder first.
    /// The vault then locks: the backup can have another master password.
    fn restore_backup(&self, index: i32) {
        let (path, backup) = {
            let state = self.state.borrow();
            let backup = usize::try_from(index)
                .ok()
                .and_then(|index| state.backups.get(index))
                .map(|backup| backup.path.clone());
            (state.path.clone(), backup)
        };
        let (Some(path), Some(backup)) = (path, backup) else {
            return;
        };
        // Sepal saves a change that is only in memory before the restore, so the backup folder
        // keeps it. After the restore, the lock must not save the vault again.
        if self.state.borrow().save_retry.is_some() {
            self.persist();
        }
        let result = store::read(&backup)
            .and_then(|bytes| store::save(&path, &bytes, crate::os::file::replace))
            .map_err(|error| error.to_string());
        match result {
            Ok(()) => {
                self.state.borrow_mut().save_retry = None;
                self.lock();
                if let Some(app) = self.app() {
                    app.global::<Session>()
                        .set_unlock_note(text::RESTORED.into());
                }
            }
            Err(_) => self.show_error(text::RESTORE_FAILED),
        }
    }

    /// Shows the item in the list and selects it. The filter and the search go back to all items.
    fn open_item(&self, id: ItemId) {
        {
            let mut state = self.state.borrow_mut();
            state.hide_api_key();
            state.filter = Some(Filter::All);
            state.query.clear();
        }
        if let Some(app) = self.app() {
            app.global::<Session>().set_query(SharedString::new());
        }
        self.refresh_list();
        self.select(Some(id));
    }

    fn tick(&self) {
        self.show_keyboard();
        let (lock_after, open, toast_over, otp_shown) = {
            let mut state = self.state.borrow_mut();
            // The clipboard keeps a value for a minimum of 5 seconds: time for one paste.
            let keep = Duration::from_secs(u64::from(state.settings.clipboard_seconds.max(5)));
            state.clipboard.tick(keep);
            let toast_over = state
                .toast_until
                .is_some_and(|until| std::time::Instant::now() >= until);
            if toast_over {
                state.toast_until = None;
            }
            let otp_shown = state
                .selected_item()
                .is_some_and(|item| !item.otp.trim().is_empty());
            (
                u64::from(state.settings.lock_minutes) * 60,
                state.vault.is_some(),
                toast_over,
                otp_shown,
            )
        };
        if toast_over && let Some(app) = self.app() {
            app.global::<Session>().set_toast(SharedString::new());
        }
        if !open {
            return;
        }
        let retry = self
            .state
            .borrow()
            .save_retry
            .is_some_and(|at| std::time::Instant::now() >= at);
        if retry {
            self.persist();
        }
        let idle = lock_after > 0
            && crate::os::session::idle_seconds().is_some_and(|idle| idle >= lock_after);
        if idle || crate::os::session::session_locked() {
            self.lock();
            return;
        }
        if self.state.borrow().list_day != Some(Local::now().date_naive()) {
            self.refresh_list();
            self.refresh_detail();
        } else if otp_shown {
            self.refresh_otp();
        }
        self.refresh_code_rows(None);
    }

    fn shutdown(&self) {
        self.timer.stop();
        self.lock();
        self.save_settings();
    }
}

/// Tells if the window hides from screen capture. The option `--allow-screencapture` keeps the
/// window visible until Sepal closes. The demo window also stays visible, so a check of the look
/// can take a picture of it.
pub(crate) fn hides_from_capture(setting: bool, capture_allowed: bool) -> bool {
    setting && !capture_allowed && !cfg!(feature = "demo")
}

pub(crate) fn connect(app: &AppWindow, settings: Settings, capture_allowed: bool) {
    app.global::<Theme>().set_key_hints(settings.key_hints);
    app.global::<Backdrop>()
        .on_render(|width, height, center_x, center_y, scale| {
            crate::backdrop::render(width, height, center_x, center_y, scale)
        });
    let session = app.global::<Session>();
    session.set_version(env!("CARGO_PKG_VERSION").into());
    session.set_group_by_tag(settings.group_by_tag);
    session.set_hide_from_capture(settings.hide_from_capture);
    session.set_capture_allowed(capture_allowed);
    let saved = &settings.generator;
    session.set_gen(GenOptions {
        length: i32::try_from(saved.length).unwrap_or(20),
        lowercase: saved.lowercase,
        uppercase: saved.uppercase,
        digits: saved.digits,
        symbols: saved.symbols,
        avoid_similar: saved.avoid_similar,
    });
    let controller = Rc::new(Controller {
        app: app.as_weak(),
        state: RefCell::new(State {
            path: settings.vault.clone(),
            settings,
            ..State::default()
        }),
        capture_allowed,
        items: Rc::new(VecModel::default()),
        sections: Rc::new(VecModel::default()),
        tags: Rc::new(VecModel::default()),
        detail_tags: Rc::new(VecModel::default()),
        detail_fields: Rc::new(VecModel::default()),
        draft_fields: Rc::new(VecModel::default()),
        palette_rows: Rc::new(VecModel::default()),
        timer: Timer::default(),
    });
    session.set_items(ModelRc::from(controller.items.clone()));
    session.set_sections(ModelRc::from(controller.sections.clone()));
    session.set_tags(ModelRc::from(controller.tags.clone()));
    session.set_palette_rows(ModelRc::from(controller.palette_rows.clone()));
    session.set_detail_fields(ModelRc::from(controller.detail_fields.clone()));
    session.set_draft_fields(ModelRc::from(controller.draft_fields.clone()));
    CONTROLLER.with_borrow_mut(|slot| *slot = Some(controller.clone()));

    session.on_unlock(|password| with(|c| c.unlock(&password)));
    session.on_browse_open(|| with(Controller::browse_open));
    session.on_show_create(|| {
        with(|c| {
            if let Some(app) = c.app() {
                let session = app.global::<Session>();
                session.set_create_error(SharedString::new());
                if session.get_create_path().is_empty() {
                    session.set_create_path(default_vault_path().into());
                }
                c.rate_password("");
                session.set_screen(Screen::Create);
            }
        });
    });
    session.on_cancel_create(|| with(Controller::show_start_screen));
    let clip = app.global::<TextClip>();
    clip.on_copy(|value, anchor, cursor| {
        with(|c| {
            c.copy_selection(&value, anchor, cursor);
        });
    });
    clip.on_cut(|value, anchor, cursor| {
        let mut rest = value.clone();
        with(|c| {
            if let Some(cut) = c.cut_selection(&value, anchor, cursor) {
                rest = cut.into();
            }
        });
        rest
    });
    session.on_browse_create(|| with(Controller::browse_create));
    session.on_create(|password, confirm| with(|c| c.create(&password, &confirm)));
    session.on_restore_from_backup(|| with(Controller::restore_from_backup));
    session.on_show_backups(|| with(Controller::show_backups));
    session.on_set_filter(|id| with(|c| c.set_filter(Filter::from_id(&id))));
    session.on_sort_api(|sort| with(|c| c.sort_api(sort)));
    session.on_search(|query| {
        with(|c| {
            {
                let mut state = c.state.borrow_mut();
                state.hide_api_key();
                state.query = query.to_string();
            }
            c.refresh_list();
            c.refresh_detail();
        });
    });
    session.on_select(|id| with(|c| c.select(ItemId::from_hex(&id))));
    session.on_move_selection(|delta| with(|c| c.move_selection(delta)));
    session.on_copy(|field| with(|c| c.copy(&field)));
    session.on_copy_item(|id, field| with(|c| c.copy_of(ItemId::from_hex(&id), &field)));
    session.on_set_group_by_tag(|on| with(|c| c.set_group_by_tag(on)));
    session.on_toggle_code(|id| with(|c| c.toggle_code(&id)));
    session.on_copy_code(|id| with(|c| c.copy_code(&id)));
    session.on_reveal(|show| with(|c| c.reveal(show)));
    session.on_reveal_card(|field, show| with(|c| c.reveal_card(&field, show)));
    session.on_mask_number(|number| card::masked(&number).into());
    session.on_group_number(|text, cursor| card::edit_number(&text, cursor));
    session.on_format_expiry(|text, cursor| card::edit_expiry(&text, cursor));
    session.on_card_separator(|text, offset| card::separator(&text, offset));
    session.on_toggle_favorite(|| with(Controller::toggle_favorite));
    session.on_lock(|| with(Controller::lock));
    session.on_dismiss_report(|| {
        with(|c| {
            if let Some(app) = c.app() {
                let session = app.global::<Session>();
                session.set_report(SharedString::new());
                session.set_report_backups(false);
            }
        });
    });
    session.on_new_item(|| {
        with(|c| {
            let kind = if c.state.borrow().filter == Some(Filter::ApiKeys) {
                ItemKind::ApiKey
            } else {
                ItemKind::Login
            };
            c.new_item(kind);
        });
    });
    session.on_new_card(|| with(|c| c.new_item(ItemKind::BankCard)));
    session.on_new_api_key(|| with(|c| c.new_item(ItemKind::ApiKey)));
    session.on_edit_item(|| with(Controller::edit_item));
    session.on_delete_item(|| with(Controller::delete_item));
    session.on_save_draft(|draft| with(|c| c.save_draft(&draft)));
    session.on_cancel_form(|| {
        with(|c| {
            if let Some(app) = c.app() {
                let session = app.global::<Session>();
                session.set_editing(false);
                session.set_form_error(SharedString::new());
                session.set_generator_open(false);
                session.set_generated(SharedString::new());
                session.set_draft(Draft::default());
            }
            c.draft_fields.set_vec(Vec::new());
            c.state.borrow_mut().key_draft = None;
        });
    });
    session.on_add_field(|| with(Controller::add_field));
    session.on_remove_field(|index| with(|c| c.remove_field(index)));
    session.on_edit_field(|index, row| with(|c| c.edit_field(index, row)));
    session.on_copy_field(|index| with(|c| c.copy_field(index)));
    session.on_reveal_field(|index, show| with(|c| c.reveal_field(index, show)));
    session.on_generate(|choice| with(|c| c.generate(&choice)));
    session.on_check_keyboard(|| with(Controller::check_keyboard));
    session.on_rate_password(|password| with(|c| c.rate_password(&password)));
    session.on_palette_search(|query| with(|c| c.palette_search(&query)));
    session.on_palette_run(|index| with(|c| c.palette_run(index)));
    session.on_import(|| with(Controller::import));
    session.on_import_keepass(|password| with(|c| c.import_keepass(&password)));
    session.on_close_keepass(|| with(Controller::close_keepass));
    session.on_import_keys(|| with(Controller::import_keys));
    session.on_export_key(|| with(Controller::export_key));
    session.on_open_settings(|| with(Controller::open_settings));
    session.on_set_scheme(|id| with(|c| c.set_scheme(&id)));
    session.on_set_lock_minutes(|minutes| with(|c| c.set_lock_minutes(minutes)));
    session.on_set_clipboard_seconds(|seconds| with(|c| c.set_clipboard_seconds(seconds)));
    session.on_set_key_hints(|on| with(|c| c.set_key_hints(on)));
    session.on_set_hide_from_capture(|on| with(|c| c.set_hide_from_capture(on)));
    session.on_change_password(|current, new, repeat| {
        with(|c| c.change_password(&current, &new, &repeat));
    });
    session.on_restore_backup(|index| with(|c| c.restore_backup(index)));
    session.on_export(|password| with(|c| c.export(&password)));

    connect_window(app);

    controller
        .timer
        .start(TimerMode::Repeated, Duration::from_secs(1), || {
            with(Controller::tick);
        });
    controller.show_start_screen();
}

fn resize_direction(direction: &str) -> Option<slint::winit_030::winit::window::ResizeDirection> {
    use slint::winit_030::winit::window::ResizeDirection;
    Some(match direction {
        "n" => ResizeDirection::North,
        "s" => ResizeDirection::South,
        "e" => ResizeDirection::East,
        "w" => ResizeDirection::West,
        "ne" => ResizeDirection::NorthEast,
        "nw" => ResizeDirection::NorthWest,
        "se" => ResizeDirection::SouthEast,
        "sw" => ResizeDirection::SouthWest,
        _ => return None,
    })
}

/// Turns off the input method of the window, as Windows does in a password field. The input method
/// then gets no characters of the password.
fn turn_off_input_method(app: &slint::Weak<AppWindow>) {
    if let Some(app) = app.upgrade() {
        app.window()
            .with_winit_window(|window| window.set_ime_allowed(false));
    }
}

fn connect_window(app: &AppWindow) {
    let frame = app.global::<WindowCtl>();
    let weak = app.as_weak();
    frame.on_resize(move |direction| {
        let Some(direction) = resize_direction(&direction) else {
            return;
        };
        if let Some(app) = weak.upgrade() {
            app.window()
                // A failed resize leaves the window as it is. The user can drag again.
                .with_winit_window(|window| drop(window.drag_resize_window(direction)));
        }
    });
    // Slint turns on the input method for each text field that takes the focus. It does the same
    // at a click in a field and when the window becomes active. While a password field has the
    // focus, the window turns the input method off after each of these events.
    let password_focus = Rc::new(std::cell::Cell::new(false));
    let focus = password_focus.clone();
    let weak = app.as_weak();
    app.global::<InputMethod>().on_focused(move |password| {
        focus.set(password);
        if password {
            turn_off_input_method(&weak);
        }
    });
    let weak = app.as_weak();
    let modifiers = std::cell::Cell::new(ModifiersState::empty());
    app.window().on_winit_window_event(move |window, event| {
        match event {
            // Windows can also maximize and restore the window, by a snap to a screen edge or by
            // Win+Up and Win+Down. Thus the handler reads the maximized state after each resize.
            WinitEvent::Resized(_) => {
                if let Some(app) = weak.upgrade() {
                    let maximized = app.window().is_maximized();
                    app.global::<WindowCtl>().set_maximized(maximized);
                }
            }
            WinitEvent::Focused(true)
            | WinitEvent::MouseInput {
                state: ElementState::Pressed,
                ..
            } if password_focus.get() => {
                // Slint handles the event after this handler, and the timer runs after Slint.
                let weak = weak.clone();
                Timer::single_shot(Duration::ZERO, move || turn_off_input_method(&weak));
            }
            WinitEvent::ModifiersChanged(changed) => modifiers.set(changed.state()),
            // On a layout without Latin letters, the handler sends the Latin letter of a key with
            // Ctrl. Thus the shortcuts and the copy and paste of the text fields work on each
            // layout.
            WinitEvent::KeyboardInput {
                event,
                is_synthetic: false,
                ..
            } => {
                let held = modifiers.get();
                if held.control_key()
                    && !held.alt_key()
                    && let Some(letter) =
                        crate::shortcut::latin_letter(&event.logical_key, event.physical_key)
                {
                    let letter = if held.shift_key() {
                        letter.to_ascii_uppercase()
                    } else {
                        letter
                    };
                    let text = SharedString::from(letter.encode_utf8(&mut [0; 4]) as &str);
                    window.dispatch_event(match (event.state, event.repeat) {
                        (ElementState::Pressed, false) => SlintEvent::KeyPressed { text },
                        (ElementState::Pressed, true) => SlintEvent::KeyPressRepeated { text },
                        (ElementState::Released, _) => SlintEvent::KeyReleased { text },
                    });
                    return slint::winit_030::EventResult::PreventDefault;
                }
            }
            _ => {}
        }
        slint::winit_030::EventResult::Propagate
    });
    let weak = app.as_weak();
    frame.on_drag(move || {
        if let Some(app) = weak.upgrade() {
            app.window()
                // A failed move leaves the window in its place. The user can drag again.
                .with_winit_window(|window| drop(window.drag_window()));
        }
    });
    let weak = app.as_weak();
    frame.on_minimize(move || {
        if let Some(app) = weak.upgrade() {
            app.window().set_minimized(true);
        }
    });
    let weak = app.as_weak();
    frame.on_toggle_maximize(move || {
        if let Some(app) = weak.upgrade() {
            let window = app.window();
            let maximized = !window.is_maximized();
            window.set_maximized(maximized);
            app.global::<WindowCtl>().set_maximized(maximized);
        }
    });
    frame.on_close(|| {
        // The result of a second request is an error, and it has no effect.
        let _ = slint::quit_event_loop();
    });
    app.window().on_close_requested(|| {
        // The result of a second request is an error, and it has no effect.
        let _ = slint::quit_event_loop();
        slint::CloseRequestResponse::HideWindow
    });
}

/// Imports a file as the import action does, without the file dialog. For a KeePass file, the
/// variable `SEPAL_DEMO_KEEPASS` gives the password. Without it, the password dialog stays open.
#[cfg(feature = "demo")]
pub(crate) fn demo_import(path: &Path) {
    let data = match std::fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            with(|c| c.show_error(&error.to_string()));
            return;
        }
    };
    if transfer::is_keepass(&data) {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        with(|c| c.ask_keepass(&name, data));
        if let Ok(password) = std::env::var("SEPAL_DEMO_KEEPASS") {
            with(|c| c.import_keepass(&password));
        }
        return;
    }
    let result = transfer::parse(&data).map_err(|error| error.to_string());
    with(|c| c.finish_import(result));
}

#[cfg(feature = "demo")]
pub(crate) fn demo_export(path: &Path) {
    with(|c| c.write_export(path));
}

/// Imports key files as the import action does, without the file dialog.
#[cfg(feature = "demo")]
pub(crate) fn demo_import_keys(paths: &[PathBuf]) {
    let batch = read_keys(paths);
    with(|c| c.finish_key_import(batch));
}

/// Writes the private key of the selected item to a file, without the file dialog.
#[cfg(feature = "demo")]
pub(crate) fn demo_export_key(path: &Path) {
    with(|c| {
        let selected = c.state.borrow().selected;
        if let Some(id) = selected {
            c.write_key(id, path);
        }
    });
}

#[cfg(feature = "demo")]
pub(crate) fn demo_open(path: PathBuf, password: Option<&str>) {
    with(|c| {
        c.use_vault_file(path);
        if let Some(password) = password {
            c.unlock(password);
        }
    });
}

/// A sample item of the demo. The tuple holds the title, user name, website, one-time code, tags,
/// favorite flag and notes.
#[cfg(feature = "demo")]
type Sample = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    bool,
    &'static str,
);

/// Opens a vault with sample items. With `file`, the demo saves the vault to that file. Without it,
/// the vault stays in memory.
#[cfg(feature = "demo")]
pub(crate) fn demo(file: Option<PathBuf>) {
    with(|c| {
        let Ok(mut vault) = Vault::create("Demo", b"demo password", KdfParams::DEFAULT) else {
            return;
        };
        let samples: [Sample; 8] = [
            (
                "Mail",
                "anna@example.com",
                "https://mail.example.com",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                &["work", "mail"],
                true,
                "",
            ),
            (
                "Bank",
                "anna.k",
                "https://bank.example.com/login",
                "",
                &["finance"],
                true,
                "Card PIN is in the safe.",
            ),
            (
                "GitHub",
                "anna-dev",
                "https://github.com",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                &["work", "code"],
                false,
                "",
            ),
            (
                "Router",
                "admin",
                "http://192.168.1.1",
                "",
                &["home"],
                false,
                "Model AX-3000. Reset button on the back.",
            ),
            (
                "Steam",
                "anna_plays",
                "https://store.steampowered.com",
                "",
                &[],
                false,
                "",
            ),
            ("Work VPN", "a.kovaleva", "", "", &["work"], false, ""),
            (
                "Wi-Fi at home",
                "",
                "",
                "",
                &["home"],
                false,
                "Network: Lighthouse-5G",
            ),
            (
                "Cloud storage",
                "anna@example.com",
                "https://cloud.example.com",
                "",
                &[],
                false,
                "",
            ),
        ];
        for (title, username, url, otp, tags, favorite, notes) in samples {
            let mut item = Item::default();
            title.clone_into(&mut item.title);
            username.clone_into(&mut item.username);
            url.clone_into(&mut item.url);
            otp.clone_into(&mut item.otp);
            notes.clone_into(&mut item.notes);
            item.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
            item.favorite = favorite;
            item.password = generator::generate(&Options::default())
                .map_or_else(|_| String::new(), |password| password.to_string());
            if title == "GitHub" {
                for (name, value, hidden) in [
                    (
                        "Recovery codes",
                        "a1b2c-3d4e5
6f7g8-9h0i1
j2k3l-4m5n6",
                        true,
                    ),
                    ("Account name", "anna-dev", false),
                ] {
                    let mut field = CustomField::default();
                    name.clone_into(&mut field.name);
                    value.clone_into(&mut field.value);
                    field.hidden = hidden;
                    item.fields.push(field);
                }
            }
            // The demo has no use for an item that the vault refuses.
            let _ = vault.add(item);
        }
        if vault.add(card::sample()).is_err() {
            return;
        }
        if let Some(mut key) = ssh::sample("Build server") {
            key.tags = vec!["work".to_owned()];
            // The demo has no use for an item that the vault refuses.
            let _ = vault.add(key);
        }
        {
            let mut state = c.state.borrow_mut();
            state.vault = Some(vault);
            state.path = file;
        }
        c.persist();
        if let Some(app) = c.app() {
            app.global::<Session>().set_vault_name("Demo".into());
        }
        c.enter_vault();
    });
}

/// Locks the vault before Windows suspends or hibernates the computer. Thus the vault key does not
/// go to the hibernation file. Windows calls this function on a thread of its own and waits for it.
/// The lock runs on the thread of the window.
pub(crate) fn lock_before_suspend() {
    let (done, finished) = std::sync::mpsc::channel();
    let posted = slint::invoke_from_event_loop(move || {
        with(Controller::suspend);
        // After its time limit, the waiting thread does not receive. The message then has no use.
        let _ = done.send(());
    });
    // An error tells that the event loop ended. Then no vault is open.
    if posted.is_ok() {
        // After the time limit, the suspend goes on. Windows does not wait longer.
        let _ = finished.recv_timeout(SUSPEND_LOCK_TIME);
    }
}

/// Clears the secrets and saves the settings. Call it after the event loop ends.
pub(crate) fn shutdown() {
    with(Controller::shutdown);
    CONTROLLER.with_borrow_mut(|slot| *slot = None);
}

/// Returns the Win32 handle of the window, or 0 if the window has no handle.
pub(crate) fn window_handle(app: &AppWindow) -> isize {
    owner(app)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use slint::Rgb8Pixel;
    use slint::platform::software_renderer::{RepaintBufferType, SoftwareRenderer};
    use slint::platform::{Key, Platform, Renderer, WindowAdapter};
    use slint::{PhysicalSize, PlatformError, Window, WindowSize};

    use super::*;
    use crate::os::memory::{Needle, find_in_memory};

    #[test]
    fn selection_gives_the_range_between_the_two_ends() {
        assert_eq!(selection("abcdef", 4, 1), Some(1..4));
        assert_eq!(selection("abcdef", 1, 4), Some(1..4));
        assert_eq!(selection("abc", 2, 2), None);
        assert_eq!(selection("abc", -1, 2), None);
        assert_eq!(selection("abc", 1, 9), None);
        // "é" has two bytes. An offset inside a character gives `None`.
        assert_eq!(selection("aéb", 0, 2), None);
        assert_eq!(selection("aéb", 0, 3), Some(0..3));
    }

    #[test]
    fn split_selection_gives_the_selection_and_the_rest() {
        assert_eq!(split_selection("aéb", 3, 1), Some(("é", "ab".to_owned())));
        assert_eq!(split_selection("abc", 0, 3), Some(("abc", String::new())));
        assert_eq!(split_selection("abc", 1, 1), None);
    }

    #[test]
    fn free_vault_path_skips_the_names_that_exist() {
        let folder = std::env::temp_dir().join(format!("sepal-free-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        assert_eq!(free_vault_path(&folder), Some(folder.join("Vault.sepal")));
        std::fs::write(folder.join("Vault.sepal"), b"x").unwrap();
        assert_eq!(free_vault_path(&folder), Some(folder.join("Vault 2.sepal")));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn report_note_names_the_lost_items() {
        assert_eq!(report_note(&DamageReport::default(), true), None);
        let restored = DamageReport {
            damaged_shards: 3,
            restored_shards: 3,
            ..DamageReport::default()
        };
        assert_eq!(
            report_note(&restored, true),
            Some((text::REPAIRED.to_owned(), false))
        );
        let lost = DamageReport {
            lost_stripes: 1,
            missing_items: 2,
            ..DamageReport::default()
        };
        let (note, loss) = report_note(&lost, true).unwrap();
        assert!(loss);
        assert!(note.contains("2 items are lost"), "{note}");
        assert!(note.ends_with("Restore a backup."), "{note}");
        let (note, _) = report_note(&lost, false).unwrap();
        assert!(!note.contains("backup"), "{note}");
    }

    const TEST_KDF: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };
    const MASTER: &str = "test master password";

    /// A window without a screen. Its frames go to memory. It implements the internal trait of
    /// Slint, as the window of winit does. Only then Slint keeps the text of a field for the input
    /// method.
    struct TestWindow {
        window: Window,
        renderer: SoftwareRenderer,
        size: Cell<PhysicalSize>,
    }

    impl WindowAdapter for TestWindow {
        fn window(&self) -> &Window {
            &self.window
        }

        fn renderer(&self) -> &dyn Renderer {
            &self.renderer
        }

        fn size(&self) -> PhysicalSize {
            self.size.get()
        }

        fn set_size(&self, size: WindowSize) {
            let scale = self.window.scale_factor();
            self.size.set(size.to_physical(scale));
            self.window.dispatch_event(SlintEvent::Resized {
                size: size.to_logical(scale),
            });
        }

        fn internal(
            &self,
            _: i_slint_core::InternalToken,
        ) -> Option<&dyn i_slint_core::window::WindowAdapterInternal> {
            Some(self)
        }
    }

    impl i_slint_core::window::WindowAdapterInternal for TestWindow {}

    struct TestPlatform(Rc<TestWindow>);

    impl Platform for TestPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(self.0.clone())
        }
    }

    /// Starts the window and the controller of a test on the thread of the test. The test stops the
    /// timer of the controller, so the idle time of the computer cannot lock the vault.
    fn start() -> (AppWindow, Rc<TestWindow>) {
        let window = Rc::new_cyclic(|adapter: &std::rc::Weak<TestWindow>| TestWindow {
            window: Window::new(adapter.clone()),
            // Each frame draws the whole window into a new buffer.
            renderer: SoftwareRenderer::new_with_repaint_buffer_type(RepaintBufferType::NewBuffer),
            size: Cell::default(),
        });
        slint::platform::set_platform(Box::new(TestPlatform(window.clone()))).unwrap();
        let app = AppWindow::new().unwrap();
        crate::theme::apply(&app, crate::theme::DEFAULT_SCHEME);
        connect(
            &app,
            Settings {
                lock_minutes: 0,
                ..Settings::default()
            },
            false,
        );
        controller().timer.stop();
        // A test never opens a file dialog of Windows.
        let session = app.global::<Session>();
        session.on_browse_open(|| {});
        session.on_browse_create(|| {});
        session.on_restore_from_backup(|| {});
        session.on_import(|| {});
        session.on_export(|_| {});
        session.on_import_keys(|| {});
        session.on_export_key(|| {});
        app.show().unwrap();
        app.window().set_size(PhysicalSize::new(1100, 720));
        frame(&window);
        (app, window)
    }

    fn controller() -> Rc<Controller> {
        CONTROLLER.with_borrow(Clone::clone).unwrap()
    }

    /// Runs the timers and the change handlers of Slint. The event loop does the same before a
    /// frame.
    fn turn() {
        slint::platform::update_timers_and_animations();
    }

    /// Runs one turn of the event loop and draws a frame. The frame builds and removes the views
    /// of the `if` elements. Returns the pixels in rows of the window width.
    fn frame(window: &TestWindow) -> Vec<Rgb8Pixel> {
        turn();
        let size = window.size.get();
        let width = usize::try_from(size.width).unwrap();
        let height = usize::try_from(size.height).unwrap();
        let mut pixels = vec![Rgb8Pixel::default(); width * height];
        window.renderer.render(&mut pixels, width);
        pixels
    }

    fn brightness(pixels: &[Rgb8Pixel], window: &TestWindow, x: usize, y: usize) -> u32 {
        let width = usize::try_from(window.size.get().width).unwrap();
        let pixel = pixels[y * width + x];
        u32::from(pixel.r) + u32::from(pixel.g) + u32::from(pixel.b)
    }

    fn press(app: &AppWindow, text: impl Into<SharedString>) {
        let text = text.into();
        app.window()
            .dispatch_event(SlintEvent::KeyPressed { text: text.clone() });
        app.window()
            .dispatch_event(SlintEvent::KeyReleased { text });
    }

    fn press_with_control(app: &AppWindow, key: impl Into<SharedString>) {
        app.window().dispatch_event(SlintEvent::KeyPressed {
            text: Key::Control.into(),
        });
        press(app, key);
        app.window().dispatch_event(SlintEvent::KeyReleased {
            text: Key::Control.into(),
        });
    }

    fn type_text(app: &AppWindow, text: &str) {
        for character in text.chars() {
            press(app, &*character.encode_utf8(&mut [0; 4]));
        }
    }

    /// A random text for a test secret. Uppercase letters alone also make a valid setup key.
    fn secret(length: usize, letters_and_digits: bool) -> Zeroizing<String> {
        generator::generate(&Options {
            length,
            lowercase: letters_and_digits,
            uppercase: true,
            digits: letters_and_digits,
            symbols: false,
            avoid_similar: false,
        })
        .unwrap()
    }

    /// Opens a vault in memory with the items. With `path`, a lock shows the unlock view.
    fn open(items: Vec<Item>, path: Option<PathBuf>) -> Vec<ItemId> {
        let mut vault = Vault::create("Test", MASTER.as_bytes(), TEST_KDF).unwrap();
        let ids = items
            .into_iter()
            .map(|item| vault.add(item).unwrap())
            .collect();
        let controller = controller();
        {
            let mut state = controller.state.borrow_mut();
            state.vault = Some(vault);
            state.path = path;
        }
        controller.enter_vault();
        ids
    }

    fn titled(title: &str) -> Item {
        let mut item = Item::default();
        title.clone_into(&mut item.title);
        item
    }

    fn with_setup_key() -> Item {
        let mut item = titled("Mail");
        "JBSWY3DPEHPK3PXP".clone_into(&mut item.otp);
        item
    }

    fn a_path_without_a_file() -> PathBuf {
        std::env::temp_dir().join(format!("sepal-no-file-{}.sepal", std::process::id()))
    }

    /// Asserts that the process memory holds each needle after the test dropped its own copies.
    /// Thus the later check cannot pass only because the secret never reached the user interface.
    fn assert_held(needles: &[Needle]) {
        let mut found = find_in_memory(needles);
        found.sort_unstable();
        assert_eq!(found, (0..needles.len()).collect::<Vec<_>>());
    }

    #[test]
    fn new_item_shortcut_follows_the_api_key_filter() {
        let (app, _window) = start();
        open(vec![], None);
        let session = app.global::<Session>();
        for (filter, title) in [("api-keys", "New API key"), ("all", "New item")] {
            session.invoke_set_filter(filter.into());
            session.invoke_palette_search("new".into());
            let shortcuts: Vec<_> = session
                .get_palette_rows()
                .iter()
                .filter(|row| row.key == "Ctrl+N")
                .map(|row| row.label.to_string())
                .collect();
            assert_eq!(shortcuts, [title]);
        }
    }

    #[test]
    fn new_item_opens_an_api_key_without_losing_the_title() {
        let (app, window) = start();
        open(vec![], None);
        let session = app.global::<Session>();
        session.invoke_new_item();
        frame(&window);
        type_text(&app, "Build bot");
        click(&app, 975.0, 88.0);
        frame(&window);
        assert!(session.get_draft().api);
        assert_eq!(session.get_draft().title, "Build bot");
        press_with_control(&app, Key::Return);
        assert_eq!(session.get_form_error_field(), "api-service");
        press(&app, Key::Escape);
        frame(&window);
        assert!(!session.get_editing());
    }

    #[test]
    fn api_key_form_saves_only_valid_fields_and_keeps_the_key_on_edit() {
        let (app, window) = start();
        let folder = test_folder("api-key");
        let path = folder.join("Vault.sepal");
        open(vec![], Some(path.clone()));
        let session = app.global::<Session>();
        session.invoke_set_filter("api-keys".into());
        frame(&window);
        press_with_control(&app, "n");
        frame(&window);
        assert!(session.get_draft().api);
        type_text(&app, "Build bot");
        press(&app, Key::Tab);
        type_text(&app, "GitHub");
        press(&app, Key::Tab);
        type_text(&app, "000_Test+/==");
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, "2028-02-29");
        frame(&window);
        app.window().set_size(PhysicalSize::new(380, 480));
        frame(&window);
        frame(&window);
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(
            session.get_form_error().is_empty(),
            "{}",
            session.get_form_error()
        );
        assert!(!session.get_editing());
        let c = controller();
        let id = c.state.borrow().selected.unwrap();
        assert_eq!(session.get_detail().api_service, "GitHub");
        assert_eq!(session.get_detail().api_expiry.date, "29 Feb 2028");
        assert!(session.get_detail().api_value.is_empty());
        assert!(c.copy_value(Some(id), "api-key").unwrap().0.as_str() == "000_Test+/==");
        session.invoke_edit_item();
        frame(&window);
        press_with_control(&app, "n");
        assert_eq!(session.get_draft().id, id.to_hex());
        click(&app, 328.0, 335.0);
        frame(&window);
        click(&app, 320.0, 433.0);
        frame(&window);
        assert!(!session.get_editing());
        assert_eq!(session.get_detail().api_expiry.date, "Not set");
        session.invoke_edit_item();
        frame(&window);
        let mut draft = session.get_draft();
        draft.api_expiry = "2029-02-29".into();
        session.invoke_save_draft(draft.clone());
        assert_eq!(session.get_form_error_field(), "api-expiry");
        assert!(session.get_editing());
        draft.api_expiry = SharedString::new();
        draft.api_service = "GitHub Actions".into();
        session.invoke_save_draft(draft);
        frame(&window);
        assert!(session.get_draft().api_value.is_empty());
        let bytes = store::read(&path).unwrap();
        let reopened = Vault::open(&bytes, MASTER.as_bytes()).unwrap();
        let saved = reopened.vault.item(id).unwrap();
        assert_eq!(saved.kind, ItemKind::ApiKey);
        assert_eq!(saved.api_key.service, "GitHub Actions");
        assert!(saved.api_key.value == "000_Test+/==");
        assert!(saved.api_key.expiry.is_empty());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    fn api_item(title: &str, service: &str, expiry: &str) -> Item {
        let mut item = titled(title);
        item.kind = ItemKind::ApiKey;
        item.api_key.service = service.into();
        item.api_key.expiry = expiry.into();
        item.api_key.value = "demo_key_0123456789".into();
        item
    }

    #[test]
    fn api_key_rows_copy_by_id_and_only_show_the_selected_secret_on_request() {
        let (app, window) = start();
        let ids = open(
            vec![
                api_item("Build bot", "GitHub", "2099-03-15"),
                api_item("Map preview", "Mapbox", "2000-12-12"),
                api_item("Order emails", "Resend", ""),
                titled("Mail"),
            ],
            None,
        );
        let c = controller();
        let session = app.global::<Session>();
        let requests = Rc::new(RefCell::new(Vec::new()));
        let copy = requests.clone();
        session.on_copy_item(move |id, field| {
            copy.borrow_mut().push((id.to_string(), field.to_string()));
        });
        frame(&window);
        click(&app, 95.0, 196.0);
        frame(&window);
        assert_eq!(session.get_filter(), "api-keys");
        assert_eq!(c.items.row_count(), 3);
        let first = c.items.row_data(0).unwrap();
        assert!(first.api && first.api_expiry.expired);
        assert_eq!(first.title, "Map preview");
        assert_eq!(first.subtitle, "Mapbox");
        assert_eq!(c.items.row_data(2).unwrap().api_expiry.date, "Not set");
        assert!(session.get_detail().api_value.is_empty());
        click(&app, 1022.0, 171.0);
        assert_eq!(*requests.borrow(), [(ids[1].to_hex(), "api-key".into())]);
        assert!(session.get_detail().api_value.is_empty());
        click(&app, 984.0, 171.0);
        frame(&window);
        assert_eq!(session.get_selected(), ids[1].to_hex());
        assert!(session.get_detail().api_value == "demo_key_0123456789");
        session.invoke_move_selection(1);
        assert_eq!(session.get_selected(), ids[0].to_hex());
        assert!(session.get_detail().api_value.is_empty());
        let fields = Rc::new(RefCell::new(Vec::new()));
        let copied = fields.clone();
        session.on_copy(move |field| copied.borrow_mut().push(field.to_string()));
        press_with_control(&app, "c");
        assert_eq!(*fields.borrow(), ["api-key"]);
        assert!(session.get_detail().api_value.is_empty());
        frame(&window);
        click(&app, 692.0, 121.0);
        assert_eq!(c.items.row_data(0).unwrap().title, "Build bot");
        assert_eq!(session.get_selected_index(), 0);
        session.invoke_reveal(true);
        session.invoke_set_filter("all".into());
        assert!(session.get_detail().api_value.is_empty());
        assert!(c.copy_value(Some(ids[3]), "api-key").is_none());
        assert!(c.copy_value(Some(ids[0]), "password").is_none());
        session.invoke_search("demo_key".into());
        assert_eq!(c.items.row_count(), 0);
    }

    #[test]
    fn a_lock_drops_the_api_key_from_the_list_and_the_form() {
        let (app, window) = start();
        let value = secret(48, true);
        let needles = [Needle::new(&value)];
        let mut item = api_item("Build bot", "GitHub", "");
        value.as_str().clone_into(&mut item.api_key.value);
        drop(value);
        let ids = open(vec![item], Some(a_path_without_a_file()));
        let c = controller();
        let session = app.global::<Session>();
        session.invoke_set_filter("api-keys".into());
        c.select(ids.first().copied());
        c.reveal(true);
        frame(&window);
        assert_held(&needles);
        c.edit_item();
        frame(&window);
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        frame(&window);
        c.lock();
        turn();
        assert!(session.get_detail().api_value.is_empty());
        assert!(session.get_draft().api_value.is_empty());
        assert!(c.copy_value(ids.first().copied(), "api-key").is_none());
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_long_card_title_keeps_the_edit_button_in_view() {
        let (app, window) = start();
        let mut item = card::sample();
        item.title = "CorporateBusinessExpenseCard".into();
        let ids = open(vec![item], None);
        controller().select(ids.first().copied());
        app.window().set_size(PhysicalSize::new(380, 580));
        frame(&window);
        frame(&window);
        click(&app, 333.0, 113.0);
        let session = app.global::<Session>();
        assert!(session.get_editing());
        assert_eq!(session.get_draft().title, "CorporateBusinessExpenseCard");
    }

    #[test]
    fn card_copy_buttons_stay_on_the_card_when_a_long_name_wraps() {
        let (app, window) = start();
        let mut item = card::sample();
        item.card.holder = "CHRISTOPHERWILLIAMS".into();
        item.card.number = "0012345678901234567".into();
        let ids = open(vec![item], None);
        controller().select(ids.first().copied());
        let session = app.global::<Session>();
        let requests = Rc::new(RefCell::new(Vec::new()));
        let copy = requests.clone();
        session.on_copy(move |field| copy.borrow_mut().push(field.to_string()));
        for (width, height, scale_factor) in [
            (380, 580, 1.0),
            (475, 725, 1.25),
            (570, 870, 1.5),
            (665, 1015, 1.75),
            (760, 1160, 2.0),
        ] {
            app.window()
                .dispatch_event(SlintEvent::ScaleFactorChanged { scale_factor });
            app.window().set_size(PhysicalSize::new(width, height));
            frame(&window);
            frame(&window);
            click(&app, 193.0, 343.0);
            click(&app, 319.0, 343.0);
            assert_eq!(
                requests.take(),
                ["card-holder", "card-expiry"],
                "{scale_factor}"
            );
            assert!(!session.get_detail().number_shown && !session.get_detail().cvv_shown);
        }
    }

    #[test]
    fn card_rows_with_the_same_title_show_different_suffixes_in_a_narrow_list() {
        let (app, window) = start();
        let mut other = card::sample();
        other.card.number = "4242424242429876".into();
        let ids = open(vec![card::sample(), other, titled("Mail")], None);
        controller().select(ids.last().copied());
        for (width, left) in [(640, 8), (860, 236)] {
            app.window().set_size(PhysicalSize::new(width, 600));
            frame(&window);
            let pixels = frame(&window);
            // The vertical offset must match `row-step` in `ItemList`.
            let differs = (133..171).any(|y| {
                (left + 54..left + 176).any(|x| {
                    brightness(&pixels, &window, x, y) != brightness(&pixels, &window, x, y + 42)
                })
            });
            assert!(
                differs,
                "The list hides the last four digits at width {width}"
            );
        }
    }

    #[test]
    fn a_wide_card_limits_the_number_size_and_keeps_its_proportions() {
        let (app, window) = start();
        let mut item = card::sample();
        item.card.number = "123456789012".into();
        let ids = open(vec![item], None);
        let c = controller();
        c.select(ids.first().copied());
        c.reveal_card("card-number", true);
        app.window().set_size(PhysicalSize::new(639, 600));
        frame(&window);
        let pixels = frame(&window);
        // The sample excludes the icons. The brightness threshold filters out the card pattern.
        let rows = (235..360)
            .filter(|&y| (50..285).any(|x| brightness(&pixels, &window, x, y) > 600))
            .count();
        assert!((12..=23).contains(&rows), "Card digits occupy {rows} rows");
        let field = Rc::new(RefCell::new(SharedString::new()));
        let copied = field.clone();
        app.global::<Session>()
            .on_copy(move |name| *copied.borrow_mut() = name);
        click(&app, 572.0, 477.0);
        assert_eq!(field.take(), "card-expiry");
    }

    #[test]
    fn card_secrets_stay_out_of_the_list_and_reveal_independently() {
        let (app, window) = start();
        let ids = open(vec![card::sample(), titled("Mail")], None);
        let c = controller();
        let session = app.global::<Session>();
        let id = ids.first().copied();
        c.select(id);
        frame(&window);
        let row = c.items.iter().find(|row| row.card).unwrap();
        assert_eq!(row.subtitle, "•••• 1234");
        assert_eq!(row.host, row.subtitle);
        assert!(row.username.is_empty());
        assert_eq!(session.get_detail().card_number, "•••• •••• •••• 1234");
        assert!(session.get_detail().card_cvv.is_empty());
        assert!(c.copy_value(id, "card-number").unwrap().0.as_str() == "4242424242421234");
        assert!(c.copy_value(id, "card-cvv").unwrap().0.as_str() == "007");
        assert!(!session.get_detail().number_shown);
        session.invoke_reveal_card("card-cvv".into(), true);
        assert!(session.get_detail().card_cvv == "007");
        assert!(!session.get_detail().number_shown);
        session.invoke_reveal_card("card-number".into(), true);
        session.invoke_reveal_card("card-cvv".into(), false);
        assert!(session.get_detail().card_cvv.is_empty());
        assert!(session.get_detail().card_number == "4242 4242 4242 1234");
        c.select(ids.get(1).copied());
        c.select(id);
        assert!(!session.get_detail().number_shown);
        c.lock();
        c.reveal_card("card-number", true);
        assert!(session.get_detail().card_number.is_empty());
        assert!(c.copy_value(id, "card-number").is_none());
        assert!(c.copy_value(id, "card-cvv").is_none());
    }

    #[test]
    fn deleting_a_visible_card_keeps_the_next_card_hidden() {
        let (app, window) = start();
        let mut second = card::sample();
        second.title = "Travel".into();
        second.card.number = "0012345678901234567".into();
        let ids = open(vec![card::sample(), second], None);
        let c = controller();
        c.select(ids.first().copied());
        let session = app.global::<Session>();
        session.invoke_reveal_card("card-number".into(), true);
        session.invoke_reveal_card("card-cvv".into(), true);
        frame(&window);
        session.invoke_delete_item();
        frame(&window);
        assert_eq!(session.get_detail().title, "Travel");
        assert_eq!(session.get_detail().card_number, "•••• •••• •••• 4567");
        assert!(session.get_detail().card_cvv.is_empty());
        assert!(c.copy_value(ids.first().copied(), "card-number").is_none());
    }

    #[test]
    fn card_actions_highlight_the_icon_without_tinting_the_pattern() {
        let (app, window) = start();
        let ids = open(vec![card::sample()], None);
        controller().select(ids.first().copied());
        app.window().set_size(PhysicalSize::new(506, 630));
        frame(&window);
        let idle = frame(&window);
        window
            .renderer
            .set_repaint_buffer_type(RepaintBufferType::ReusedBuffer);
        let mut pixels = idle.clone();
        window.renderer.render(&mut pixels, 506);
        for (center, left) in [(401.0, 392..410), (439.0, 430..448)] {
            app.window().dispatch_event(SlintEvent::PointerMoved {
                position: slint::LogicalPosition::new(center, 294.0),
            });
            turn();
            window.renderer.render(&mut pixels, 506);
            let mut highlighted = false;
            // The tooltip casts a shadow along the bottom of the buttons.
            for y in 279..305 {
                for x in 384..456 {
                    if pixels[y * 506 + x] != idle[y * 506 + x] {
                        assert!(
                            left.contains(&x) && (285..303).contains(&y),
                            "Tint at ({x}, {y})"
                        );
                        highlighted = true;
                    }
                }
            }
            assert!(highlighted);
        }
    }

    #[test]
    fn card_editor_formats_digits_and_skips_separators_on_delete() {
        let (app, window) = start();
        open(vec![], None);
        frame(&window);
        let session = app.global::<Session>();
        session.invoke_new_card();
        frame(&window);
        let draft = Rc::new(RefCell::new(Draft::default()));
        let captured = draft.clone();
        session.on_save_draft(move |value| *captured.borrow_mut() = value);
        type_text(&app, "Travel");
        press(&app, Key::Tab);
        type_text(&app, "0012345678901234");
        press_with_control(&app, Key::Return);
        assert!(draft.borrow().card_number == "0012 3456 7890 1234");
        press_with_control(&app, "a");
        press(&app, "0012-3456-7890-1234");
        press_with_control(&app, Key::Return);
        assert!(draft.borrow().card_number == "0012 3456 7890 1234");
        press(&app, Key::Home);
        for _ in 0..4 {
            press(&app, Key::RightArrow);
        }
        press(&app, Key::Delete);
        press_with_control(&app, Key::Return);
        assert!(draft.borrow().card_number == "0012 4567 8901 234");
        press(&app, "3");
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, "Anna Lake");
        press(&app, Key::Tab);
        type_text(&app, "0531");
        press_with_control(&app, Key::Return);
        assert!(draft.borrow().card_number == "0012 3456 7890 1234");
        assert_eq!(draft.borrow().card_expiry, "05/31");
        press(&app, Key::LeftArrow);
        press(&app, Key::LeftArrow);
        press(&app, Key::Backspace);
        press(&app, "9");
        press_with_control(&app, Key::Return);
        assert_eq!(draft.borrow().card_expiry, "09/31");
    }

    #[test]
    fn card_form_saves_from_the_keyboard_and_keeps_the_number_on_edit() {
        let (app, window) = start();
        let session = app.global::<Session>();
        open(vec![], None);
        frame(&window);
        session.invoke_new_card();
        frame(&window);
        type_text(&app, "Travel");
        press(&app, Key::Tab);
        type_text(&app, "0012 3456 7890 1234");
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, "Anna Lake");
        press(&app, Key::Tab);
        type_text(&app, "0929");
        press(&app, Key::Tab);
        type_text(&app, "007");
        frame(&window);
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(
            session.get_form_error().is_empty(),
            "{}",
            session.get_form_error()
        );
        assert!(!session.get_editing());
        let c = controller();
        let id = c.state.borrow().selected;
        assert!(c.copy_value(id, "card-number").unwrap().0.as_str() == "0012345678901234");
        assert!(c.copy_value(id, "card-cvv").unwrap().0.as_str() == "007");
        assert_eq!(session.get_detail().card_expiry, "09/29");
        assert_eq!(session.get_detail().card_holder, "Anna Lake");
        c.edit_item();
        frame(&window);
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(!session.get_editing());
        assert!(c.copy_value(id, "card-number").unwrap().0.as_str() == "0012345678901234");
        c.edit_item();
        let mut draft = session.get_draft();
        draft.card_cvv = "5".into();
        session.invoke_save_draft(draft.clone());
        assert!(session.get_editing());
        assert_eq!(session.get_form_error_field(), "card-cvv");
        draft.card_cvv = SharedString::new();
        session.invoke_save_draft(draft);
        assert!(!session.get_detail().has_cvv);
        assert!(c.copy_value(id, "card-cvv").is_none());
        assert_eq!(c.items.row_count(), 1);
    }

    #[test]
    fn a_lock_leaves_no_copy_of_a_card_number() {
        let (app, window) = start();
        let number = generator::generate(&Options {
            length: 19,
            uppercase: false,
            lowercase: false,
            symbols: false,
            digits: true,
            avoid_similar: false,
        })
        .unwrap();
        let needles = [Needle::new(&number), Needle::new(&card::grouped(&number))];
        let mut item = card::sample();
        number.as_str().clone_into(&mut item.card.number);
        let ids = open(vec![item], Some(a_path_without_a_file()));
        let c = controller();
        c.select(ids.first().copied());
        c.reveal_card("card-number", true);
        frame(&window);
        drop(number);
        assert_held(&needles);
        c.edit_item();
        frame(&window);
        press(&app, Key::Tab);
        frame(&window);
        c.lock();
        turn();
        assert!(app.global::<Session>().get_draft().card_number.is_empty());
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    fn click(app: &AppWindow, x: f32, y: f32) {
        let position = slint::LogicalPosition::new(x, y);
        let button = slint::platform::PointerEventButton::Left;
        app.window()
            .dispatch_event(SlintEvent::PointerPressed { position, button });
        app.window()
            .dispatch_event(SlintEvent::PointerReleased { position, button });
    }

    #[test]
    fn new_item_opens_a_card_and_keeps_input_when_the_window_narrows() {
        let (app, window) = start();
        open(vec![], None);
        frame(&window);
        let session = app.global::<Session>();
        session.invoke_new_item();
        frame(&window);
        type_text(&app, "Travel");
        click(&app, 830.0, 88.0);
        frame(&window);
        assert!(session.get_draft().card);
        assert_eq!(session.get_draft().title, "Travel");
        press(&app, Key::Tab);
        type_text(&app, "4242424242421234");
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, "Anna Lake");
        press(&app, Key::Tab);
        type_text(&app, "09/29");
        frame(&window);
        app.window().set_size(PhysicalSize::new(380, 480));
        frame(&window);
        frame(&window);
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(
            session.get_form_error().is_empty(),
            "{}",
            session.get_form_error()
        );
        assert!(!session.get_editing());
        assert_eq!(session.get_detail().card_number, "•••• •••• •••• 1234");
        assert!(!session.get_detail().has_cvv);
    }

    #[test]
    fn add_code_on_a_card_focuses_the_field_and_saves_to_disk() {
        let (app, window) = start();
        let folder = test_folder("bank-card");
        let path = folder.join("Vault.sepal");
        let mut item = card::sample();
        item.card.cvv.clear();
        let ids = open(vec![item], Some(path.clone()));
        let id = *ids.first().unwrap();
        controller().select(Some(id));
        app.window().set_size(PhysicalSize::new(380, 480));
        frame(&window);
        frame(&window);
        click(&app, 320.0, 425.0);
        frame(&window);
        let session = app.global::<Session>();
        assert!(session.get_editing());
        type_text(&app, "0042");
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(!session.get_editing());
        assert!(session.get_detail().has_cvv);
        assert!(!session.get_detail().cvv_shown);
        let bytes = store::read(&path).unwrap();
        let reopened = Vault::open(&bytes, MASTER.as_bytes()).unwrap();
        let saved = reopened.vault.item(id).unwrap();
        assert!(saved.card.cvv == "0042");
        assert!(saved.card.number == "4242424242421234");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn card_copy_buttons_request_the_right_fields_without_revealing_them() {
        let (app, window) = start();
        let ids = open(vec![card::sample()], None);
        let c = controller();
        c.select(ids.first().copied());
        let session = app.global::<Session>();
        let requests = Rc::new(RefCell::new(Vec::new()));
        let copy = requests.clone();
        session.on_copy(move |field| copy.borrow_mut().push(field.to_string()));
        frame(&window);
        for (x, y) in [
            (1025.0, 293.0),
            (1031.0, 485.0),
            (900.0, 397.0),
            (1025.0, 397.0),
        ] {
            click(&app, x, y);
        }
        assert_eq!(
            *requests.borrow(),
            ["card-number", "card-cvv", "card-holder", "card-expiry"]
        );
        assert!(!session.get_detail().number_shown && !session.get_detail().cvv_shown);
        click(&app, 986.0, 293.0);
        assert!(session.get_detail().number_shown && !session.get_detail().cvv_shown);
        click(&app, 989.0, 486.0);
        assert!(session.get_detail().cvv_shown);
        session.invoke_edit_item();
        frame(&window);
        press(&app, Key::Escape);
        frame(&window);
        assert!(!session.get_editing());
        assert!(!session.get_detail().number_shown && !session.get_detail().cvv_shown);
    }

    #[test]
    fn lock_clears_the_one_time_code() {
        let (app, _window) = start();
        let ids = open(vec![with_setup_key()], None);
        let controller = controller();
        controller.select(ids.first().copied());
        let session = app.global::<Session>();
        assert_ne!(session.get_otp_code(), "");
        assert_ne!(session.get_otp_remaining(), 0);
        controller.lock();
        assert_eq!(session.get_otp_code(), "");
        assert_eq!(session.get_otp_remaining(), 0);
    }

    #[test]
    fn a_closed_item_keeps_no_one_time_code() {
        let (app, _window) = start();
        let ids = open(vec![with_setup_key()], None);
        let controller = controller();
        controller.select(ids.first().copied());
        let session = app.global::<Session>();
        assert_ne!(session.get_otp_code(), "");
        controller.select(None);
        assert_eq!(session.get_otp_code(), "");
        assert_eq!(session.get_otp_remaining(), 0);
    }

    #[test]
    fn a_lock_leaves_no_copy_of_an_open_form() {
        let (app, window) = start();
        let password = secret(32, true);
        let typed = secret(28, true);
        let setup_key = secret(32, false);
        let hidden = secret(24, true);
        let needles = [&password, &typed, &setup_key, &hidden].map(|text| Needle::new(text));
        let mut item = titled("Mail");
        password.as_str().clone_into(&mut item.password);
        setup_key.as_str().clone_into(&mut item.otp);
        let mut field = CustomField::default();
        "Recovery codes".clone_into(&mut field.name);
        hidden.as_str().clone_into(&mut field.value);
        field.hidden = true;
        item.fields.push(field);
        let ids = open(vec![item], Some(a_path_without_a_file()));
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        frame(&window);
        // The form focuses the title. Two tabs move the focus to the password field.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, &typed);
        frame(&window);
        drop((password, typed, setup_key, hidden));
        assert_held(&needles);
        controller.lock();
        // A minimized window gets no frames, so the test runs only the timers.
        turn();
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_closed_form_leaves_no_copy_of_the_typed_text() {
        let (app, window) = start();
        let typed = secret(28, true);
        let needles = [Needle::new(&typed)];
        let ids = open(vec![titled("Mail")], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        frame(&window);
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, &typed);
        frame(&window);
        drop(typed);
        assert_held(&needles);
        press(&app, Key::Escape);
        frame(&window);
        assert!(!app.global::<Session>().get_editing());
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
        // The window has the focus again, so its shortcuts work.
        press_with_control(&app, "n");
        assert!(app.global::<Session>().get_editing());
    }

    #[test]
    fn an_unlock_with_the_button_leaves_no_copy_of_the_password() {
        let (app, window) = start();
        let typed = secret(28, true);
        let needles = [Needle::new(&typed)];
        let controller = controller();
        controller.state.borrow_mut().path = Some(a_path_without_a_file());
        controller.show_start_screen();
        // The test checks the view. The real handler starts a thread.
        let unlocked = Rc::new(Cell::new(false));
        let flag = unlocked.clone();
        app.global::<Session>().on_unlock(move |_| flag.set(true));
        frame(&window);
        type_text(&app, &typed);
        frame(&window);
        drop(typed);
        assert_held(&needles);
        // Two tabs move the focus past the show button of the field to the Unlock button.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        press(&app, " ");
        frame(&window);
        assert!(unlocked.get());
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_create_with_the_button_leaves_no_copy_of_the_password() {
        let (app, window) = start();
        let typed = secret(28, true);
        let needles = [Needle::new(&typed)];
        let session = app.global::<Session>();
        session.invoke_show_create();
        // The test checks the view. The real handler starts a thread.
        let created = Rc::new(Cell::new(false));
        let flag = created.clone();
        session.on_create(move |_, _| flag.set(true));
        frame(&window);
        type_text(&app, &typed);
        // Two tabs move the focus past the show button to the field of the repeated password.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, &typed);
        frame(&window);
        drop(typed);
        assert_held(&needles);
        // Three tabs move the focus past the show button and the Cancel button to Create.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        press(&app, " ");
        frame(&window);
        assert!(created.get());
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_cancelled_create_leaves_no_copy_of_the_password() {
        let (app, window) = start();
        let typed = secret(28, true);
        let needles = [Needle::new(&typed)];
        let session = app.global::<Session>();
        session.invoke_show_create();
        frame(&window);
        type_text(&app, &typed);
        // Two tabs move the focus past the show button to the field of the repeated password.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        type_text(&app, &typed);
        frame(&window);
        drop(typed);
        assert_held(&needles);
        // Two tabs move the focus past the show button to Cancel.
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        press(&app, " ");
        frame(&window);
        assert_eq!(session.get_screen(), Screen::Welcome);
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_finished_password_change_leaves_no_copy_of_a_cleared_field() {
        let (app, window) = start();
        let typed = secret(28, true);
        let needles = [Needle::new(&typed)];
        open(vec![titled("Mail")], None);
        press_with_control(&app, "f");
        frame(&window);
        type_text(&app, &typed);
        frame(&window);
        // The focus leaves the field, and then the field loses its text. The password fields of
        // the settings do the same after a click on Change master password.
        press(&app, Key::Tab);
        let session = app.global::<Session>();
        session.set_query(SharedString::new());
        session.invoke_search(SharedString::new());
        drop(typed);
        turn();
        assert_held(&needles);
        session.set_password_done(session.get_password_done() + 1);
        frame(&window);
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn the_generator_dims_the_whole_window() {
        let (app, window) = start();
        let ids = open(vec![titled("Mail")], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        // A point of the sidebar and the top left corner of the window, outside the item form.
        let points = [(120, 400), (2, 2)];
        let form = frame(&window);
        app.global::<Session>().set_generator_open(true);
        let dialog = frame(&window);
        for (x, y) in points {
            let before = brightness(&form, &window, x, y);
            let after = brightness(&dialog, &window, x, y);
            assert!(after < before, "({x}, {y}): {before} before, {after} after");
        }
    }

    #[test]
    fn the_generated_password_goes_to_the_form() {
        let (app, window) = start();
        let ids = open(vec![titled("Mail")], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        frame(&window);
        let session = app.global::<Session>();
        session.set_generator_open(true);
        frame(&window);
        let generated = session.get_generated();
        assert_ne!(generated, "");
        // The action of the button Use password.
        session.set_generator_open(false);
        session.set_generated_used(session.get_generated_used() + 1);
        frame(&window);
        assert_eq!(session.get_generated(), "");
        // A one-line field does not pass Ctrl+Enter to the form. The notes field passes it. Six
        // tabs move the focus from the password field past its two buttons and three fields to the
        // notes.
        for _ in 0..6 {
            press(&app, Key::Tab);
        }
        press_with_control(&app, Key::Return);
        frame(&window);
        assert!(!session.get_editing());
        let state = controller.state.borrow();
        assert_eq!(state.selected_item().unwrap().password, generated.as_str());
    }

    #[test]
    fn a_lock_leaves_no_copy_of_the_tag_filter() {
        let (app, window) = start();
        let tag = secret(16, true);
        let needles = [Needle::new(&tag)];
        let mut item = titled("Mail");
        item.tags = vec![tag.to_string()];
        open(vec![item], Some(a_path_without_a_file()));
        app.global::<Session>()
            .invoke_set_filter(format!("tag:{}", tag.as_str()).into());
        frame(&window);
        drop(tag);
        assert_held(&needles);
        controller().lock();
        turn();
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_lock_leaves_no_copy_of_an_ssh_key() {
        let (_app, window) = start();
        let private_key = secret(48, true);
        let passphrase = secret(28, true);
        let needles = [Needle::new(&private_key), Needle::new(&passphrase)];
        let mut item = titled("Server");
        item.kind = ItemKind::SshKey;
        item.private_key = private_key.as_bytes().to_vec();
        passphrase.as_str().clone_into(&mut item.password);
        let ids = open(vec![item], Some(a_path_without_a_file()));
        let controller = controller();
        controller.select(ids.first().copied());
        controller.reveal(true);
        frame(&window);
        controller.edit_item();
        frame(&window);
        drop((private_key, passphrase));
        assert_held(&needles);
        controller.lock();
        turn();
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn the_details_of_an_ssh_key_show_the_public_key() {
        let (app, window) = start();
        let key = ssh::sample("Server").unwrap();
        let public_key = key.public_key.clone();
        let ids = open(vec![key], None);
        controller().select(ids.first().copied());
        frame(&window);
        let detail = app.global::<Session>().get_detail();
        assert!(detail.key);
        assert_eq!(detail.public_key, public_key.as_str());
        assert!(detail.fingerprint.starts_with("SHA256:"));
        assert_eq!(
            detail.key_file,
            "Ed25519, OpenSSH format, without a passphrase"
        );
        let row = app.global::<Session>().get_items().row_data(0).unwrap();
        assert!(row.key);
        assert_eq!(row.subtitle, "Ed25519");
    }

    #[test]
    fn the_form_of_an_ssh_key_keeps_the_key_and_checks_the_passphrase() {
        let (app, window) = start();
        let mut key = ssh::sample("Server").unwrap();
        "first passphrase".clone_into(&mut key.password);
        let key_file = key.private_key.clone();
        let ids = open(vec![key], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        frame(&window);
        let session = app.global::<Session>();
        let mut draft = session.get_draft();
        assert!(draft.key);
        // A form with the same passphrase needs no check, so the save has no thread.
        draft.title = "Build server".into();
        session.invoke_save_draft(draft.clone());
        assert!(!session.get_editing());
        // The check of a new passphrase runs on a different thread. The test gives its result.
        controller.edit_item();
        draft.password = "second passphrase".into();
        controller.state.borrow_mut().key_draft = Some(draft.clone());
        controller.finish_key_check(Some(false));
        assert!(session.get_editing());
        assert_eq!(session.get_form_error_field(), "password");
        assert_eq!(session.get_form_error(), text::WRONG_PASSPHRASE);
        controller.state.borrow_mut().key_draft = Some(draft);
        controller.finish_key_check(Some(true));
        assert!(!session.get_editing());
        let state = controller.state.borrow();
        let item = state.selected_item().unwrap();
        assert_eq!(item.title, "Build server");
        assert_eq!(item.password, "second passphrase");
        assert_eq!(item.kind, ItemKind::SshKey);
        assert_eq!(item.private_key, key_file);
    }

    #[test]
    fn a_closed_form_drops_the_result_of_the_passphrase_check() {
        let (app, _window) = start();
        let ids = open(vec![ssh::sample("Server").unwrap()], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        let session = app.global::<Session>();
        let mut draft = session.get_draft();
        draft.password = "passphrase".into();
        controller.state.borrow_mut().key_draft = Some(draft);
        session.invoke_cancel_form();
        controller.finish_key_check(Some(true));
        assert_eq!(
            controller.state.borrow().selected_item().unwrap().password,
            ""
        );
    }

    #[test]
    fn an_import_adds_an_ssh_key_one_time() {
        let (app, _window) = start();
        open(vec![titled("Mail")], None);
        let controller = controller();
        let batch = || KeyBatch {
            items: vec![ssh::sample("Server").unwrap()],
            ..KeyBatch::default()
        };
        controller.finish_key_import(batch());
        let session = app.global::<Session>();
        assert_eq!(session.get_toast(), "Imported 1 SSH key");
        controller.finish_key_import(batch());
        assert_eq!(session.get_toast(), text::NO_NEW_KEYS);
        let state = controller.state.borrow();
        let keys: Vec<&Item> = state
            .vault
            .as_ref()
            .unwrap()
            .items()
            .iter()
            .filter(|item| item.kind == ItemKind::SshKey)
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(state.selected, keys.first().map(|item| item.id));
    }

    #[test]
    fn read_keys_takes_the_private_keys_of_a_folder() {
        let folder = std::env::temp_dir().join(format!("sepal-keys-{}", std::process::id()));
        // A failed run can leave the folder. A missing folder is the normal case.
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let key = ssh::sample("Server").unwrap();
        let other_public = format!(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEB{}\n",
            "AQEB".repeat(10)
        );
        let files: [(&str, &[u8]); 5] = [
            ("id_ed25519", &key.private_key),
            ("id_ed25519.pub", key.public_key.as_bytes()),
            ("known_hosts", b"example.com ssh-ed25519 AAAA\n"),
            ("other.pem", &key.private_key),
            ("other.pem.pub", other_public.as_bytes()),
        ];
        for (name, data) in files {
            std::fs::write(folder.join(name), data).unwrap();
        }
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|(name, _)| *name)
            .chain(["missing"])
            .map(|name| folder.join(name))
            .collect();
        let batch = read_keys(&paths);
        assert_eq!(batch.items.len(), 1);
        let item = batch.items.first().unwrap();
        assert_eq!(item.title, "id_ed25519");
        assert_eq!(item.private_key, key.private_key);
        assert_eq!(item.public_key, key.public_key);
        assert_eq!(batch.mismatched, ["other.pem"]);
        assert_eq!(batch.failed, ["missing"]);
        assert!(batch.unchecked.is_empty());
        assert_eq!(
            batch.note().unwrap(),
            "Didn't import other.pem. The public key file is for a different private key. \
             Can't read missing."
        );
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn export_message_names_the_skipped_ssh_keys() {
        assert_eq!(export_message(1, 0, 0, 0), "Exported 1 item");
        assert_eq!(
            export_message(3, 1, 0, 0),
            "Exported 3 items, skipped 1 SSH key"
        );
        assert_eq!(
            export_message(0, 2, 0, 0),
            "Exported 0 items, skipped 2 SSH keys"
        );
        assert_eq!(
            export_message(1, 0, 2, 0),
            "Exported 1 item, skipped 2 bank cards"
        );
        assert_eq!(
            export_message(0, 0, 0, 1),
            "Exported 0 items, skipped 1 API key"
        );
    }

    #[test]
    fn lock_clears_the_message_of_a_copied_field() {
        let (app, _window) = start();
        open(vec![titled("Mail")], None);
        let controller = controller();
        controller.toast("Recovery codes copied");
        controller.lock();
        assert_eq!(app.global::<Session>().get_toast(), "");
    }

    #[test]
    fn a_lock_leaves_no_copy_of_the_search() {
        let (app, window) = start();
        let search = secret(24, true);
        let palette = secret(24, true);
        let needles = [Needle::new(&search), Needle::new(&palette)];
        open(vec![titled("Mail")], Some(a_path_without_a_file()));
        press_with_control(&app, "f");
        frame(&window);
        type_text(&app, &search);
        frame(&window);
        app.global::<Session>()
            .set_palette_query(palette.as_str().into());
        drop((search, palette));
        assert_held(&needles);
        controller().lock();
        turn();
        assert_eq!(find_in_memory(&needles), Vec::<usize>::new());
    }

    #[test]
    fn a_change_that_ends_after_a_lock_does_not_apply() {
        let (app, _window) = start();
        let folder = std::env::temp_dir().join(format!("sepal-change-{}", std::process::id()));
        // A failed run can leave the folder. A missing folder is the normal case.
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("Vault.sepal");
        let mut vault = Vault::create("Test", MASTER.as_bytes(), TEST_KDF).unwrap();
        store::create(&path, &vault.to_file_bytes().unwrap()).unwrap();
        let controller = controller();
        controller.state.borrow_mut().path = Some(path.clone());
        let unlock = || {
            let (bytes, stamp) = store::read_with_stamp(&path).unwrap();
            let opened = Vault::open(&bytes, MASTER.as_bytes()).unwrap();
            controller.finish_unlock(Ok((opened, stamp)));
        };
        unlock();
        let (early, late) = {
            let state = controller.state.borrow();
            let vault = state.vault.as_ref().unwrap();
            (vault.rekey(TEST_KDF), vault.rekey(TEST_KDF))
        };
        controller.lock();
        // The first result comes during the lock, and the second comes after the next unlock.
        controller.finish_change(early.run(MASTER.as_bytes(), b"first password"), false);
        unlock();
        controller.finish_change(late.run(MASTER.as_bytes(), b"second password"), false);
        let session = app.global::<Session>();
        assert_eq!(session.get_password_done(), 0);
        assert_eq!(session.get_password_error(), "");
        let bytes = controller
            .state
            .borrow_mut()
            .vault
            .as_mut()
            .unwrap()
            .to_file_bytes()
            .unwrap();
        assert!(Vault::open(&bytes, MASTER.as_bytes()).is_ok());
        assert!(Vault::open(&store::read(&path).unwrap(), MASTER.as_bytes()).is_ok());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_new_master_password_shows_its_strength_until_the_form_closes() {
        let (app, window) = start();
        let session = app.global::<Session>();
        session.invoke_show_create();
        frame(&window);
        assert_eq!(session.get_strength(), -1);
        type_text(&app, "password");
        assert_eq!(session.get_strength(), 0);
        assert_eq!(session.get_strength_word(), text::STRENGTH_WEAK);
        assert_eq!(session.get_strength_hint(), text::HINT_COMMON_PASSWORD);
        type_text(&app, "#Qv9xL!2kP7z");
        assert_eq!(session.get_strength(), 3);
        assert_eq!(session.get_strength_hint(), "");
        // Two tabs move the focus past the show button to the field of the repeated password.
        // Two more tabs move it past the show button of that field to Cancel.
        for _ in 0..4 {
            press(&app, Key::Tab);
        }
        press(&app, " ");
        frame(&window);
        assert_eq!(session.get_screen(), Screen::Welcome);
        assert_eq!(session.get_strength(), -1);
        assert_eq!(session.get_strength_word(), "");
    }

    #[test]
    fn the_name_of_the_vault_file_is_an_easy_word() {
        let (app, window) = start();
        let session = app.global::<Session>();
        session.invoke_show_create();
        session.set_create_path(r"C:\Vaults\Hummingbird.sepal".into());
        frame(&window);
        type_text(&app, "Hummingbird2026");
        assert_eq!(session.get_strength(), 0);
        assert_eq!(session.get_strength_hint(), text::HINT_CONTEXT_WORD);
    }

    #[test]
    fn a_lock_hides_the_strength_of_a_new_password() {
        let (app, _window) = start();
        open(vec![titled("Mail")], None);
        let controller = controller();
        controller.rate_password("dragon");
        let session = app.global::<Session>();
        assert_eq!(session.get_strength(), 0);
        controller.lock();
        assert_eq!(session.get_strength(), -1);
        assert_eq!(session.get_strength_hint(), "");
    }

    #[test]
    fn the_layout_badge_shows_the_language_of_windows() {
        let (app, _window) = start();
        controller().check_keyboard();
        let session = app.global::<Session>();
        match crate::os::keyboard::layout_language() {
            Some(language) => {
                assert_eq!(session.get_layout(), language.code.as_str());
                assert!(session.get_layout_tip().ends_with(language.name.as_str()));
            }
            None => assert_eq!(session.get_layout(), ""),
        }
    }

    /// A new empty folder for the files of a test.
    fn test_folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("sepal-{name}-{}", std::process::id()));
        // A failed run can leave the folder. A missing folder is the normal case.
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[test]
    fn a_change_does_not_save_over_a_new_master_password() {
        let (app, _window) = start();
        let folder = test_folder("other-keys");
        let path = folder.join("Vault.sepal");
        let mut vault = Vault::create("Test", MASTER.as_bytes(), TEST_KDF).unwrap();
        let id = vault.add(titled("Mail")).unwrap();
        store::create(&path, &vault.to_file_bytes().unwrap()).unwrap();
        let controller = controller();
        controller.state.borrow_mut().path = Some(path.clone());
        let (bytes, stamp) = store::read_with_stamp(&path).unwrap();
        let opened = Vault::open(&bytes, MASTER.as_bytes()).unwrap();
        controller.finish_unlock(Ok((opened, stamp)));
        // Another window changes the master password and saves the file. Two writes in one tick
        // of the clock get the same time. Thus the test gives the file a different time.
        let keys = vault
            .rekey(TEST_KDF)
            .run(MASTER.as_bytes(), b"new master password");
        vault.finish_rekey(keys).unwrap();
        store::save(
            &path,
            &vault.to_file_bytes().unwrap(),
            crate::os::file::replace,
        )
        .unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1_000_000_000))
            .unwrap();
        controller.select(Some(id));
        controller.toggle_favorite();
        let file = store::read(&path).unwrap();
        assert!(Vault::open(&file, b"new master password").is_ok());
        assert!(controller.state.borrow().vault.is_none());
        assert_eq!(app.global::<Session>().get_unlock_note(), text::OTHER_KEYS);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_unlock_saves_a_version_1_file_with_a_key_commitment() {
        let (_app, _window) = start();
        let folder = test_folder("version-1");
        let path = folder.join("Vault.sepal");
        std::fs::write(
            &path,
            include_bytes!("../../core/testdata/vault-version-1.bin"),
        )
        .unwrap();
        let controller = controller();
        controller.state.borrow_mut().path = Some(path.clone());
        let (bytes, stamp) = store::read_with_stamp(&path).unwrap();
        let opened = Vault::open(&bytes, "fixture e\u{301}".as_bytes()).unwrap();
        controller.finish_unlock(Ok((opened, stamp)));
        let file = store::read(&path).unwrap();
        assert_eq!(file.get(8..10), Some(&[2, 0][..]));
        assert!(Vault::open(&file, "fixture \u{e9}".as_bytes()).is_ok());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_suspend_locks_an_open_vault_only() {
        let (app, _window) = start();
        let session = app.global::<Session>();
        session.invoke_show_create();
        let controller = controller();
        controller.suspend();
        assert_eq!(session.get_screen(), Screen::Create);
        open(vec![titled("Mail")], None);
        controller.suspend();
        assert!(controller.state.borrow().vault.is_none());
    }

    #[test]
    fn a_password_field_asks_to_turn_off_the_input_method() {
        let (app, window) = start();
        let focused = Rc::new(RefCell::new(Vec::new()));
        let record = focused.clone();
        app.global::<InputMethod>()
            .on_focused(move |password| record.borrow_mut().push(password));
        let ids = open(vec![titled("Mail")], None);
        let controller = controller();
        controller.select(ids.first().copied());
        controller.edit_item();
        frame(&window);
        // The form focuses the title. Two tabs move the focus to the password field.
        assert_eq!(focused.borrow().last(), Some(&false));
        press(&app, Key::Tab);
        press(&app, Key::Tab);
        frame(&window);
        assert_eq!(focused.borrow().last(), Some(&true));
    }

    #[test]
    fn a_csv_export_gives_the_file_to_the_user_only() {
        let (_app, _window) = start();
        open(vec![titled("Mail")], None);
        let folder = test_folder("export");
        let path = folder.join("Sepal export.csv");
        controller().write_export(&path);
        let list = crate::os::file::access_list_of(&path);
        assert!(list.starts_with("D:P"), "{list}");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_export_needs_the_master_password() {
        let (app, _window) = start();
        open(vec![titled("Mail")], None);
        let controller = controller();
        let session = app.global::<Session>();
        let check = || {
            controller
                .state
                .borrow()
                .vault
                .as_ref()
                .unwrap()
                .password_check()
        };
        session.set_confirm_export(true);
        assert!(!controller.finish_export_check(&check().run(b"wrong password")));
        assert!(session.get_confirm_export());
        assert_eq!(session.get_export_error(), text::WRONG_PASSWORD);
        assert!(controller.finish_export_check(&check().run(MASTER.as_bytes())));
        assert!(!session.get_confirm_export());
        // A question that the user closed during the check gets no file dialog.
        assert!(!controller.finish_export_check(&check().run(MASTER.as_bytes())));
    }

    #[test]
    fn the_question_about_the_export_gives_the_typed_password() {
        let (app, window) = start();
        let typed = Rc::new(RefCell::new(String::new()));
        let record = typed.clone();
        let session = app.global::<Session>();
        session.on_export(move |password| password.as_str().clone_into(&mut record.borrow_mut()));
        open(vec![titled("Mail")], None);
        session.set_confirm_export(true);
        frame(&window);
        type_text(&app, "typed password");
        press(&app, Key::Return);
        frame(&window);
        assert_eq!(*typed.borrow(), "typed password");
    }

    #[test]
    fn the_import_refuses_a_file_above_its_limit() {
        let folder = test_folder("import");
        let path = folder.join("items.csv");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(read_import(&path, 5).map(|data| data.len()), Ok(5));
        assert_eq!(read_import(&path, 4).err(), Some(text::IMPORT_TOO_LARGE));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_lock_leaves_no_copy_of_the_vault_key() {
        let (_app, _window) = start();
        let folder = test_folder("key");
        let path = folder.join("Vault.sepal");
        // The vault and its key come from other threads, as in the application. The stack of this
        // thread thus gets a copy of the key only from the code under test.
        let file = std::thread::spawn(|| {
            let mut vault = Vault::create("Test", MASTER.as_bytes(), TEST_KDF).unwrap();
            vault.add(titled("Mail")).unwrap();
            vault.to_file_bytes().unwrap()
        })
        .join()
        .unwrap();
        store::create(&path, &file).unwrap();
        let controller = controller();
        controller.state.borrow_mut().path = Some(path.clone());
        let (bytes, stamp) = store::read_with_stamp(&path).unwrap();
        let opened = std::thread::spawn(move || Vault::open(&bytes, MASTER.as_bytes()).unwrap())
            .join()
            .unwrap();
        let first_key = Needle::from_masked(opened.vault.masked_key(Needle::MASK));
        let id = opened.vault.items().first().map(|item| item.id);
        controller.finish_unlock(Ok((opened, stamp)));
        // A change saves the vault, so the encryption uses the key on this thread.
        controller.select(id);
        controller.toggle_favorite();
        assert_held(std::slice::from_ref(&first_key));
        // A change of the master password makes a new key on this thread. Argon2 runs on another
        // thread, as in the application.
        let job = controller
            .state
            .borrow()
            .vault
            .as_ref()
            .unwrap()
            .rekey(TEST_KDF);
        let keys = std::thread::spawn(move || job.run(MASTER.as_bytes(), b"new master password"))
            .join()
            .unwrap();
        controller.finish_change(keys, false);
        let new_key = Needle::from_masked(
            controller
                .state
                .borrow()
                .vault
                .as_ref()
                .unwrap()
                .masked_key(Needle::MASK),
        );
        assert_held(std::slice::from_ref(&new_key));
        controller.lock();
        turn();
        assert_eq!(find_in_memory(&[first_key, new_key]), Vec::<usize>::new());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
