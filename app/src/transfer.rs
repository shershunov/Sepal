//! The CSV import finds the columns by name. The column names of Bitwarden, Chromium browsers,
//! Firefox, KeePassXC and 1Password map to the same fields.

use sepal_core::{CustomField, Item, ItemKind};
use zeroize::Zeroizing;

use crate::view;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ImportError {
    #[error("The file isn't UTF-8 text. Save the CSV file as UTF-8 and try again.")]
    Encoding,
    #[error("The CSV file needs a first row with column names, for example username and password.")]
    Columns,
    #[error("Can't read the CSV file. Export it again from the other app.")]
    Damaged,
    #[error(
        "The KeePass master password is wrong, or the file needs a key file. For a file with a key file, export CSV from KeePass."
    )]
    KeePassPassword,
    #[error("Can't read the KeePass file. Save it again in KeePass and try again.")]
    KeePassDamaged,
    #[error(
        "The KeePass file needs too much time or memory to open. Lower its key derivation settings in KeePass, or export CSV from KeePass."
    )]
    KeePassCost,
}

/// The largest file that the import reads, in bytes.
pub(crate) const MAX_IMPORT_LEN: usize = 256 * 1024 * 1024;

/// The limits of the key derivation of a KeePass file. Above them, the import takes minutes or
/// more memory than a computer has. KeePass and KeePassXC use far lower values.
mod kdf_limit {
    pub(super) const AES_ROUNDS: u64 = 1 << 30;
    /// Argon2 memory in bytes.
    pub(super) const ARGON2_MEMORY: u64 = 1 << 30;
    /// Argon2 memory in bytes multiplied by the passes. The time of Argon2 follows this product.
    pub(super) const ARGON2_WORK: u64 = 1 << 36;
    pub(super) const ARGON2_LANES: u64 = 64;
}

/// The cost of the key derivation that a KeePass header gives. A missing value is 0.
#[derive(Default)]
struct KdfCost {
    rounds: u64,
    passes: u64,
    memory: u64,
    lanes: u64,
}

impl KdfCost {
    fn check(&self) -> Result<(), ImportError> {
        let within = self.rounds <= kdf_limit::AES_ROUNDS
            && self.memory <= kdf_limit::ARGON2_MEMORY
            && self.memory.saturating_mul(self.passes) <= kdf_limit::ARGON2_WORK
            && self.lanes <= kdf_limit::ARGON2_LANES;
        if within {
            Ok(())
        } else {
            Err(ImportError::KeePassCost)
        }
    }
}

fn bytes_at<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// Returns an error for a number field with fewer than `len` bytes. The keepass crate stops the
/// program at such a field.
fn need_len(value: &[u8], len: usize) -> Result<(), ImportError> {
    if value.len() < len {
        Err(ImportError::KeePassDamaged)
    } else {
        Ok(())
    }
}

/// Reads a text or a value of a KDBX header. It has a length of 4 bytes and then the bytes.
/// Returns the bytes and the position after them.
fn sized(data: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = usize::try_from(u32::from_le_bytes(bytes_at::<4>(data, at)?)).ok()?;
    let start = at.checked_add(4)?;
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, end))
}

/// Checks a variant dictionary of a KDBX 4 header. With `kdf`, the dictionary has the parameters
/// of the key derivation. An entry that the keepass crate cannot read stays unchecked: the crate
/// reports that fault and does not stop.
fn check_dictionary(data: &[u8], kdf: bool) -> Result<(), ImportError> {
    const U32: u8 = 0x04;
    const U64: u8 = 0x05;
    const I32: u8 = 0x0c;
    const I64: u8 = 0x0d;
    let mut cost = KdfCost::default();
    // After the version of 2 bytes, the keepass crate reads an entry while 10 or more bytes follow.
    let mut at = 2;
    while at + 9 < data.len() {
        let Some(kind) = data.get(at).copied() else {
            break;
        };
        let Some((key, value_at)) = sized(data, at + 1) else {
            break;
        };
        let Some((value, next)) = sized(data, value_at) else {
            break;
        };
        at = next;
        match kind {
            U32 | I32 => need_len(value, 4)?,
            U64 | I64 => need_len(value, 8)?,
            _ => {}
        }
        if !kdf {
            continue;
        }
        let long = bytes_at::<8>(value, 0).map_or(0, u64::from_le_bytes);
        let short = bytes_at::<4>(value, 0).map_or(0, u32::from_le_bytes);
        match (key, kind) {
            (b"R", U64) => cost.rounds = long,
            (b"I", U64) => cost.passes = long,
            (b"M", U64) => cost.memory = long,
            (b"P", U32) => cost.lanes = u64::from(short),
            _ => {}
        }
    }
    cost.check()
}

/// Checks the outer header of a KeePass file before the key derivation. The check refuses a key
/// derivation above the limits and a number field that is too short. A header fault that the
/// keepass crate reports by itself passes the check.
pub(crate) fn check_keepass(data: &[u8]) -> Result<(), ImportError> {
    let Some(major) = bytes_at::<2>(data, 10).map(u16::from_le_bytes) else {
        return Ok(());
    };
    if major != 3 && major != 4 {
        return Ok(());
    }
    let mut at = 12;
    loop {
        let Some(kind) = data.get(at).copied() else {
            return Ok(());
        };
        // KDBX 3 gives the length of a field in 2 bytes, KDBX 4 in 4 bytes.
        let field = if major == 3 {
            bytes_at::<2>(data, at + 1).and_then(|len| {
                let start = at + 3;
                let end = start + usize::from(u16::from_le_bytes(len));
                Some((data.get(start..end)?, end))
            })
        } else {
            sized(data, at + 1)
        };
        let Some((value, next)) = field else {
            return Ok(());
        };
        at = next;
        match (major, kind) {
            (_, 0) => return Ok(()),
            (3, 3 | 10) | (4, 3) => need_len(value, 4)?,
            (3, 6) => {
                need_len(value, 8)?;
                KdfCost {
                    rounds: bytes_at::<8>(value, 0).map_or(0, u64::from_le_bytes),
                    ..KdfCost::default()
                }
                .check()?;
            }
            (4, 11) => check_dictionary(value, true)?,
            (4, 12) => check_dictionary(value, false)?,
            _ => {}
        }
    }
}

/// The column names of each field, in lowercase.
mod names {
    pub(super) const TITLE: &[&str] = &["title", "name"];
    pub(super) const USERNAME: &[&str] =
        &["username", "login_username", "user name", "user", "login"];
    pub(super) const PASSWORD: &[&str] = &["password", "login_password"];
    pub(super) const URL: &[&str] = &["url", "login_uri", "website", "uri", "web site"];
    pub(super) const NOTES: &[&str] = &["notes", "note", "comments", "extra"];
    pub(super) const OTP: &[&str] = &["totp", "login_totp", "otpauth", "otp", "one-time code"];
    pub(super) const TAGS: &[&str] = &["tags", "folder", "group", "grouping"];
    pub(super) const FAVORITE: &[&str] = &["favorite", "fav"];
    pub(super) const FIELDS: &[&str] = &["fields"];
}

/// The title of an item without a title, a website and a user name.
const UNTITLED: &str = "Imported item";
/// KeePassXC puts each group below this group.
const KEEPASS_ROOT: &str = "Root";

#[derive(Default)]
struct Columns {
    title: Option<usize>,
    username: Option<usize>,
    password: Option<usize>,
    url: Option<usize>,
    notes: Option<usize>,
    otp: Option<usize>,
    tags: Option<usize>,
    favorite: Option<usize>,
    fields: Option<usize>,
}

impl Columns {
    fn from_header(header: &csv::StringRecord) -> Self {
        let find = |names: &[&str]| {
            header.iter().position(|column| {
                let column = column.trim().to_lowercase();
                names.contains(&column.as_str())
            })
        };
        Self {
            title: find(names::TITLE),
            username: find(names::USERNAME),
            password: find(names::PASSWORD),
            url: find(names::URL),
            notes: find(names::NOTES),
            otp: find(names::OTP),
            tags: find(names::TAGS),
            favorite: find(names::FAVORITE),
            fields: find(names::FIELDS),
        }
    }
}

fn cell(record: &csv::StringRecord, column: Option<usize>) -> String {
    raw_cell(record, column).trim().to_owned()
}

/// The text of a cell without a change. A password and the value of an extra field can start or
/// end with a space. The import keeps these spaces.
fn raw_cell(record: &csv::StringRecord, column: Option<usize>) -> String {
    column
        .and_then(|column| record.get(column))
        .map_or_else(String::new, str::to_owned)
}

/// Converts a KeePass group path or a Bitwarden folder to a tag. The root group alone gives `None`.
fn group_tag(group: &str) -> Option<String> {
    let path = group.trim().trim_matches('/');
    let path = match path.strip_prefix(KEEPASS_ROOT) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest.trim_start_matches('/'),
        _ => path,
    };
    (!path.is_empty()).then(|| path.to_owned())
}

/// Reads the custom fields of Bitwarden: one field on each line, as `name: value`. A line that
/// starts with a space or a tab continues the value of the previous field. The Sepal export writes
/// such lines. CSV has no flag for a hidden field, so each imported field is hidden.
fn custom_fields(text: &str) -> Vec<CustomField> {
    let mut fields: Vec<CustomField> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t'])
            && let Some(last) = fields.last_mut()
        {
            last.value.push('\n');
            last.value
                .push_str(line.strip_prefix("  ").unwrap_or_else(|| line.trim_start()));
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let mut field = CustomField::default();
        name.trim().clone_into(&mut field.name);
        value
            .strip_prefix(' ')
            .unwrap_or(value)
            .clone_into(&mut field.value);
        field.hidden = true;
        if !field.name.is_empty() {
            fields.push(field);
        }
    }
    fields
}

/// Returns the text of the column Fields: one custom field on each line, as `name: value`. Each
/// next line of a value starts with two spaces.
fn fields_text(fields: &[CustomField]) -> String {
    let mut out = String::new();
    for field in fields {
        if !out.is_empty() {
            out.push('\n');
        }
        let mut lines = field.value.lines();
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(lines.next().unwrap_or_default());
        for line in lines {
            out.push_str("\n  ");
            out.push_str(line);
        }
    }
    out
}

fn item_from(record: &csv::StringRecord, columns: &Columns) -> Option<Item> {
    let mut item = Item::default();
    item.username = cell(record, columns.username);
    item.password = raw_cell(record, columns.password);
    item.url = cell(record, columns.url);
    item.notes = cell(record, columns.notes);
    item.otp = cell(record, columns.otp);
    // A list of tags has commas. A group or a folder is one path.
    let tags = cell(record, columns.tags);
    item.tags = if tags.contains(',') {
        view::parse_tags(&tags)
    } else {
        group_tag(&tags).into_iter().collect()
    };
    item.favorite = matches!(
        cell(record, columns.favorite).to_lowercase().as_str(),
        "1" | "true" | "yes" | "x"
    );
    item.fields = custom_fields(&raw_cell(record, columns.fields));
    let empty = item.username.is_empty()
        && item.password.is_empty()
        && item.url.is_empty()
        && item.notes.is_empty()
        && item.otp.is_empty();
    let title = cell(record, columns.title);
    if empty && title.is_empty() {
        return None;
    }
    item.title = [
        title,
        view::host(&item.url).to_owned(),
        item.username.clone(),
    ]
    .into_iter()
    .find(|text| !text.is_empty())
    .unwrap_or_else(|| UNTITLED.to_owned());
    Some(item)
}

pub(crate) fn parse(data: &[u8]) -> Result<Vec<Item>, ImportError> {
    let text = std::str::from_utf8(data).map_err(|_| ImportError::Encoding)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let header = reader.headers().map_err(|_| ImportError::Damaged)?.clone();
    let columns = Columns::from_header(&header);
    if columns.password.is_none() && columns.username.is_none() {
        return Err(ImportError::Columns);
    }
    let mut items = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|_| ImportError::Damaged)?;
        items.extend(item_from(&record, &columns));
    }
    Ok(items)
}

/// The fields of a KeePass entry that Sepal maps to its own fields.
const KEEPASS_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];
/// The fields that hold a TOTP secret: KeePassXC, KeePass 2.47 and later, and older plugins.
const KEEPASS_OTP: [&str; 3] = ["otp", "TimeOtp-Secret-Base32", "TOTP Seed"];

/// Returns true if the data starts with the two signatures of a KDBX file. A KDB file of KeePass 1
/// has a different second signature.
pub(crate) fn is_keepass(data: &[u8]) -> bool {
    data.starts_with(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5])
}

/// Reads the entries of a KeePass file (KDBX 3 or 4). The groups become tags. The entries of the
/// recycle bin stay out.
pub(crate) fn parse_keepass(data: &[u8], password: &str) -> Result<Vec<Item>, ImportError> {
    use keepass::error::DatabaseOpenError;
    use keepass::{Database, DatabaseKey};

    check_keepass(data)?;
    let key = DatabaseKey::new().with_password(password);
    let database =
        Database::open(&mut std::io::Cursor::new(data), key).map_err(|error| match error {
            DatabaseOpenError::Key(_) => ImportError::KeePassPassword,
            _ => ImportError::KeePassDamaged,
        })?;
    let recycle_bin = database.recycle_bin().map(|group| group.id());
    let mut items = Vec::new();
    for entry in database.iter_all_entries() {
        let mut names = Vec::new();
        let mut in_bin = false;
        let mut current = Some(entry.parent().id());
        while let Some(id) = current {
            let Some(group) = database.group(id) else {
                break;
            };
            if Some(id) == recycle_bin {
                in_bin = true;
                break;
            }
            names.push(group.name.clone());
            current = group.parent().map(|parent| parent.id());
        }
        if in_bin {
            continue;
        }
        // The last name is the root group of the file.
        names.pop();
        names.reverse();
        let text = |name: &str| entry.get(name).unwrap_or_default().trim().to_owned();
        let mut item = Item::default();
        item.username = text("UserName");
        item.password = entry.get("Password").unwrap_or_default().to_owned();
        item.url = text("URL");
        item.notes = entry.get("Notes").unwrap_or_default().to_owned();
        item.otp = KEEPASS_OTP
            .iter()
            .map(|name| text(name))
            .find(|value| !value.is_empty())
            .unwrap_or_default();
        if !names.is_empty() {
            item.tags.push(names.join("/"));
        }
        for tag in &entry.tags {
            if !tag.is_empty() && !item.tags.contains(tag) {
                item.tags.push(tag.clone());
            }
        }
        let mut custom: Vec<&String> = entry
            .fields
            .keys()
            .filter(|name| !KEEPASS_FIELDS.contains(&name.as_str()))
            .filter(|name| !KEEPASS_OTP.contains(&name.as_str()))
            .collect();
        custom.sort();
        for name in custom {
            let Some(value) = entry.fields.get(name) else {
                continue;
            };
            let mut field = CustomField::default();
            name.clone_into(&mut field.name);
            value.as_str().clone_into(&mut field.value);
            field.hidden = value.is_protected();
            item.fields.push(field);
        }
        let title = text("Title");
        item.title = [
            title,
            view::host(&item.url).to_owned(),
            item.username.clone(),
        ]
        .into_iter()
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| UNTITLED.to_owned());
        items.push(item);
    }
    Ok(items)
}

/// Returns true if `known` has a matching item. A matching item has the same kind, title, user
/// name, password and website.
pub(crate) fn is_known(item: &Item, known: &[Item]) -> bool {
    known.iter().any(|other| {
        other.kind == item.kind
            && other.title == item.title
            && other.username == item.username
            && other.password == item.password
            && other.url == item.url
    })
}

/// Exports only logins to CSV.
/// The file stores passwords, TOTP secrets and hidden fields in plain text.
pub(crate) fn export(items: &[Item]) -> Result<Zeroizing<Vec<u8>>, csv::Error> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record([
        "Title", "Username", "Password", "URL", "Notes", "TOTP", "Tags", "Favorite", "Fields",
    ])?;
    for item in items.iter().filter(|item| item.kind == ItemKind::Login) {
        let fields = Zeroizing::new(fields_text(&item.fields));
        writer.write_record([
            item.title.as_str(),
            item.username.as_str(),
            item.password.as_str(),
            item.url.as_str(),
            item.notes.as_str(),
            item.otp.as_str(),
            item.tags.join(", ").as_str(),
            if item.favorite { "1" } else { "0" },
            fields.as_str(),
        ])?;
    }
    writer
        .into_inner()
        .map(Zeroizing::new)
        .map_err(|error| error.into_error().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(items: &[Item]) -> Vec<&str> {
        items.iter().map(|item| item.title.as_str()).collect()
    }

    #[test]
    fn parse_reads_bitwarden() {
        let data = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                    Work,1,login,Mail,,\"PIN: 1234\nCode: 9\",0,https://mail.example.com,anna,pw1,JBSWY3DPEHPK3PXP\n\
                    ,,note,Wi-Fi,Network name,,0,,,,\n";
        let items = parse(data.as_bytes()).unwrap();
        assert_eq!(titles(&items), ["Mail", "Wi-Fi"]);
        let mail = items.first().unwrap();
        assert_eq!(mail.username, "anna");
        assert_eq!(mail.password, "pw1");
        assert_eq!(mail.otp, "JBSWY3DPEHPK3PXP");
        assert_eq!(mail.tags, ["Work"]);
        assert!(mail.favorite);
        assert_eq!(mail.fields.len(), 2);
        assert_eq!(
            mail.fields.first().map(|field| field.value.as_str()),
            Some("1234")
        );
    }

    #[test]
    fn parse_reads_chromium_and_firefox() {
        let chromium =
            "name,url,username,password,note\nexample.com,https://example.com/,bob,secret,hi\n";
        let items = parse(chromium.as_bytes()).unwrap();
        assert_eq!(titles(&items), ["example.com"]);
        assert_eq!(items.first().map(|item| item.notes.as_str()), Some("hi"));
        let firefox = "\u{feff}\"url\",\"username\",\"password\",\"httpRealm\"\n\"https://login.example.org/a\",\"eve\",\"p\",\"\"\n";
        let items = parse(firefox.as_bytes()).unwrap();
        assert_eq!(titles(&items), ["login.example.org"]);
    }

    #[test]
    fn parse_reads_keepassxc_groups_as_tags() {
        let data = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\
                    \"Root/Social\",\"Chat\",\"me\",\"x\",\"\",\"\",\"\"\n\
                    \"Root\",\"Bank\",\"me\",\"y\",\"\",\"\",\"\"\n";
        let items = parse(data.as_bytes()).unwrap();
        assert_eq!(
            items.first().map(|item| item.tags.clone()),
            Some(vec!["Social".to_owned()])
        );
        assert_eq!(items.get(1).map(|item| item.tags.is_empty()), Some(true));
    }

    #[test]
    fn parse_splits_a_list_of_tags() {
        let data =
            "Title,Url,Username,Password,OTPAuth,Favorite,Tags\nGit,,dev,z,,true,\"code, work\"\n";
        let items = parse(data.as_bytes()).unwrap();
        let item = items.first().unwrap();
        assert_eq!(item.tags, ["code", "work"]);
        assert!(item.favorite);
    }

    #[test]
    fn parse_rejects_files_without_logins() {
        assert_eq!(parse(b"a,b\n1,2\n").err(), Some(ImportError::Columns));
        assert_eq!(
            parse(&[0xff, 0xfe, 0x00]).err(),
            Some(ImportError::Encoding)
        );
    }

    fn keepass_file(password: &str) -> Vec<u8> {
        use keepass::config::{DatabaseConfig, KdfConfig};
        use keepass::db::Value;
        use keepass::{Database, DatabaseKey};

        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Aes { rounds: 1000 };
        let mut database = Database::with_config(config);
        {
            let mut root = database.root_mut();
            let mut bank = root.add_entry();
            bank.set_unprotected("Title", "Bank");
            bank.set_unprotected("UserName", "anna.k");
            bank.set("Password", Value::protected("pw-1".to_owned()));
            bank.set("PIN", Value::protected("1234".to_owned()));
            bank.set_unprotected("Branch", "Main street");
        }
        {
            let mut root = database.root_mut();
            let mut social = root.add_group();
            social.name = "Social".to_owned();
            let mut chat = social.add_entry();
            chat.set_unprotected("Title", "Chat");
            chat.set_unprotected("URL", "https://chat.example.com");
            chat.set("Password", Value::protected("pw-2".to_owned()));
            chat.set_unprotected("otp", "otpauth://totp/Chat?secret=JBSWY3DPEHPK3PXP");
            chat.tags.push("fun".to_owned());
        }
        let mut out = Vec::new();
        database
            .save(&mut out, DatabaseKey::new().with_password(password))
            .unwrap();
        out
    }

    #[test]
    fn parse_keepass_reads_entries_groups_and_fields() {
        let data = keepass_file("kp-password");
        let mut items = parse_keepass(&data, "kp-password").unwrap();
        items.sort_by(|left, right| left.title.cmp(&right.title));
        assert_eq!(titles(&items), ["Bank", "Chat"]);
        let bank = items.first().unwrap();
        assert_eq!(bank.username, "anna.k");
        assert_eq!(bank.password, "pw-1");
        assert!(bank.tags.is_empty());
        let fields: Vec<(&str, &str, bool)> = bank
            .fields
            .iter()
            .map(|field| (field.name.as_str(), field.value.as_str(), field.hidden))
            .collect();
        assert_eq!(
            fields,
            [("Branch", "Main street", false), ("PIN", "1234", true)]
        );
        let chat = items.get(1).unwrap();
        assert_eq!(chat.tags, ["Social", "fun"]);
        assert_eq!(chat.otp, "otpauth://totp/Chat?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(chat.url, "https://chat.example.com");
    }

    /// A KDBX file of version `major` with these header fields and without a body.
    fn kdbx_header(major: u16, fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0, 0];
        out.extend_from_slice(&major.to_le_bytes());
        for (kind, value) in fields.iter().chain([&(0, Vec::new())]) {
            out.push(*kind);
            if major == 3 {
                out.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
            } else {
                out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            }
            out.extend_from_slice(value);
        }
        out
    }

    /// A variant dictionary of KDBX 4. Each entry has a type, a key and a value.
    fn dictionary(entries: &[(u8, &str, Vec<u8>)]) -> Vec<u8> {
        let mut out = 0x0100_u16.to_le_bytes().to_vec();
        for (kind, key, value) in entries {
            out.push(*kind);
            out.extend_from_slice(&u32::try_from(key.len()).unwrap().to_le_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
            out.extend_from_slice(value);
        }
        out.push(0);
        out
    }

    #[test]
    fn parse_keepass_refuses_a_key_derivation_above_the_limits() {
        let aes = kdbx_header(3, &[(6, (1_u64 << 40).to_le_bytes().to_vec())]);
        let argon2 = kdbx_header(
            4,
            &[(
                11,
                dictionary(&[
                    (0x05, "M", (1_u64 << 40).to_le_bytes().to_vec()),
                    (0x05, "I", 2_u64.to_le_bytes().to_vec()),
                    (0x04, "P", 2_u32.to_le_bytes().to_vec()),
                ]),
            )],
        );
        let passes = kdbx_header(
            4,
            &[(
                11,
                dictionary(&[
                    (0x05, "M", (64_u64 << 20).to_le_bytes().to_vec()),
                    (0x05, "I", 100_000_u64.to_le_bytes().to_vec()),
                ]),
            )],
        );
        for data in [aes, argon2, passes] {
            assert_eq!(
                parse_keepass(&data, "x").err(),
                Some(ImportError::KeePassCost)
            );
        }
    }

    #[test]
    fn parse_keepass_refuses_a_number_field_that_is_too_short() {
        let kdbx3 = kdbx_header(3, &[(6, vec![1, 2])]);
        let kdbx4 = kdbx_header(4, &[(11, dictionary(&[(0x05, "R", vec![1, 2])]))]);
        let custom = kdbx_header(4, &[(12, dictionary(&[(0x04, "x", vec![1])]))]);
        for data in [kdbx3, kdbx4, custom] {
            assert_eq!(
                parse_keepass(&data, "x").err(),
                Some(ImportError::KeePassDamaged)
            );
        }
    }

    #[test]
    fn is_keepass_finds_the_signature() {
        assert!(is_keepass(&keepass_file("kp-password")));
        assert!(!is_keepass(b"name,url,username,password"));
        assert!(!is_keepass(b""));
        assert!(!is_keepass(&[
            0x03, 0xd9, 0xa2, 0x9a, 0x65, 0xfb, 0x4b, 0xb5
        ]));
    }

    #[test]
    fn group_tag_removes_only_the_root_group() {
        assert_eq!(group_tag("Root/Work/Mail").as_deref(), Some("Work/Mail"));
        assert_eq!(group_tag("Root"), None);
        assert_eq!(group_tag("Rootkits").as_deref(), Some("Rootkits"));
        assert_eq!(group_tag("Root access").as_deref(), Some("Root access"));
    }

    #[test]
    fn import_keeps_the_spaces_of_a_password_and_of_a_field_value() {
        let data = "Title,Password,Fields\nMail, pw ,\"PIN:  12 \n   next \"\n";
        let items = parse(data.as_bytes()).unwrap();
        let item = items.first().unwrap();
        assert_eq!(item.password, " pw ");
        assert_eq!(item.fields.first().unwrap().value, " 12 \n next ");
        let again = parse(&export(&items).unwrap()).unwrap();
        assert_eq!(again, items);
    }

    #[test]
    fn parse_keepass_tells_a_wrong_password_from_a_damaged_file() {
        let data = keepass_file("kp-password");
        assert_eq!(
            parse_keepass(&data, "wrong").err(),
            Some(ImportError::KeePassPassword)
        );
        let cut = data.get(..data.len() / 2).unwrap();
        assert_eq!(
            parse_keepass(cut, "kp-password").err(),
            Some(ImportError::KeePassDamaged)
        );
        assert_eq!(
            parse_keepass(b"not a database", "x").err(),
            Some(ImportError::KeePassDamaged)
        );
    }

    #[test]
    fn export_keeps_extra_fields_of_more_than_one_line() {
        let mut item = Item::default();
        item.title = "Mail".to_owned();
        item.password = "pw".to_owned();
        for (name, value) in [
            (
                "Recovery codes",
                "1111 2222
3333 4444
5555: 6666",
            ),
            ("PIN", "1234"),
        ] {
            let mut field = CustomField::default();
            name.clone_into(&mut field.name);
            value.clone_into(&mut field.value);
            field.hidden = true;
            item.fields.push(field);
        }
        let exported = export(std::slice::from_ref(&item)).unwrap();
        let again = parse(&exported).unwrap();
        assert!(
            again
                .first()
                .is_some_and(|found| found.fields == item.fields)
        );
    }

    #[test]
    fn export_gives_a_file_that_parse_reads() {
        let data = "Title,Username,Password,URL,Notes,TOTP,Tags,Favorite\nMail,anna,\"p,w\",https://m.example.com,\"two\nlines\",SECRET,\"a, b\",1\n";
        let items = parse(data.as_bytes()).unwrap();
        let exported = export(&items).unwrap();
        let again = parse(&exported).unwrap();
        assert_eq!(again, items);
        assert!(is_known(again.first().unwrap(), &items));
    }

    #[test]
    fn export_leaves_the_ssh_keys_api_keys_and_cards_out() {
        let mut login = Item::default();
        login.title = "Mail".to_owned();
        login.password = "pw".to_owned();
        let mut key = Item::default();
        key.kind = ItemKind::SshKey;
        key.title = "Server".to_owned();
        key.password = "passphrase".to_owned();
        key.private_key = b"private key file".to_vec();
        let mut card = Item::default();
        card.kind = ItemKind::BankCard;
        card.title = "Everyday".into();
        card.card.number = "4242424242424242".into();
        card.card.cvv = "012".into();
        let mut api = Item::default();
        api.kind = ItemKind::ApiKey;
        api.title = "Build bot".into();
        api.api_key.value = "demo_token".into();
        let exported = export(&[login, key.clone(), card, api]).unwrap();
        let again = parse(&exported).unwrap();
        assert_eq!(titles(&again), ["Mail"]);
        let text = String::from_utf8_lossy(&exported);
        assert!(!text.contains("passphrase") && !text.contains("private key file"));
        assert!(!text.contains("demo_token"));
        // A login with the title of the key is a different item.
        let mut same_title = Item::default();
        same_title.title = "Server".to_owned();
        same_title.password = "passphrase".to_owned();
        assert!(!is_known(&same_title, &[key]));
    }
}
