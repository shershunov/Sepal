use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto;

const MAX_FILE_LEN: u64 = 1 << 30;
/// The number of the newest backups that the backup folder always keeps.
const KEEP_RECENT: usize = 5;
/// The backup folder also keeps the newest backup of a day. This rule applies to this number of
/// the most recent days that have a backup.
const KEEP_DAYS: usize = 7;
const BACKUP_EXTENSION: &str = "sepal";
/// The length of the date part of a backup name: `2026-11-30`.
const DATE_LEN: usize = 10;

/// A copy of the vault file that a save replaced. The name is the UTC time of the save. A second
/// backup in the same second also has a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub path: PathBuf,
    pub name: String,
}

/// The size and the modification time of a vault file. A different stamp before a save shows that
/// another program wrote the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
        }
    }
}

pub fn stamp(path: &Path) -> io::Result<Stamp> {
    fs::metadata(path).map(|metadata| Stamp::of(&metadata))
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    read_with_stamp(path).map(|(data, _)| data)
}

/// Reads the file and returns the stamp of the same open file.
pub fn read_with_stamp(path: &Path) -> io::Result<(Vec<u8>, Stamp)> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    let stamp = Stamp::of(&metadata);
    let len = metadata.len();
    if len > MAX_FILE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the file is larger than 1 GiB",
        ));
    }
    let mut data = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.read_to_end(&mut data)?;
    Ok((data, stamp))
}

/// The backup folder of a vault: `<file name>.backups` next to the file.
pub fn backup_folder(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".backups");
    path.with_file_name(name)
}

/// Moves the file `from` to the place of the file `to`. The application gives a function that
/// writes the move to the disk at once.
pub type Replace = fn(&Path, &Path) -> io::Result<()>;

/// Writes `bytes` to `path`. After a crash, `path` holds the old file or the new file. Before
/// the new file replaces the old file, a copy of the old file goes to the backup folder. If the
/// save fails, the function removes that copy and keeps the other backups.
pub fn save(path: &Path, bytes: &[u8], replace: Replace) -> io::Result<()> {
    let temporary = temporary_path(path)?;
    let mut backup = None;
    let result = write_new(&temporary, bytes).and_then(|()| {
        if path.exists() {
            backup = Some(back_up(path)?);
        }
        replace(&temporary, path)
    });
    if result.is_ok() {
        prune(path);
    } else {
        // The save already failed. A temporary file that stays has no effect on the vault.
        let _ = fs::remove_file(&temporary);
        // The old file stays, so this backup is a second copy of it. Without the removal, each
        // new attempt adds one more equal copy. The rule for old backups then removes the earlier
        // versions.
        if let Some(backup) = backup {
            let _ = fs::remove_file(backup);
        }
    }
    result
}

/// Writes `bytes` to a new file at `path`. If a file exists at `path`, the function returns an
/// error of the kind `AlreadyExists` and does not change that file.
pub fn create(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    if result.is_err() {
        drop(file);
        // The file is incomplete and has no user data.
        let _ = fs::remove_file(path);
    }
    result
}

/// Returns the backups of a vault, the newest first. Only files with the name format of
/// `utc_stamp` are backups.
pub fn backups(path: &Path) -> io::Result<Vec<Backup>> {
    let folder = backup_folder(path);
    let entries = match fs::read_dir(&folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut backups = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let is_backup = entry.file_type()?.is_file()
            && path
                .extension()
                .is_some_and(|extension| extension == BACKUP_EXTENSION);
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|name| is_stamp_name(name))
            .map(str::to_owned);
        if let (true, Some(name)) = (is_backup, name) {
            backups.push(Backup { path, name });
        }
    }
    backups.sort_by(|left, right| right.name.cmp(&left.name));
    Ok(backups)
}

fn temporary_path(path: &Path) -> io::Result<PathBuf> {
    let suffix: String = crypto::random::<4>()
        .map_err(io::Error::other)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".{suffix}.tmp"));
    Ok(path.with_file_name(name))
}

fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn back_up(path: &Path) -> io::Result<PathBuf> {
    let folder = backup_folder(path);
    fs::create_dir_all(&folder)?;
    let stamp = utc_stamp(SystemTime::now());
    let mut target = folder.join(format!("{stamp}.{BACKUP_EXTENSION}"));
    let mut copy = 2;
    while target.exists() {
        target = folder.join(format!("{stamp} {copy}.{BACKUP_EXTENSION}"));
        copy += 1;
    }
    fs::copy(path, &target)?;
    OpenOptions::new().write(true).open(&target)?.sync_all()?;
    Ok(target)
}

/// Removes the backups that the rules of `KEEP_RECENT` and `KEEP_DAYS` do not keep. A backup that
/// Sepal cannot remove must not stop the save. The next save tries again.
fn prune(path: &Path) {
    let Ok(backups) = backups(path) else { return };
    let mut days: Vec<&str> = Vec::new();
    for (position, backup) in backups.iter().enumerate() {
        let day = backup.name.get(..DATE_LEN).unwrap_or(&backup.name);
        let new_day = !days.contains(&day) && days.len() < KEEP_DAYS;
        if new_day {
            days.push(day);
        }
        if position >= KEEP_RECENT && !new_day {
            let _ = fs::remove_file(&backup.path);
        }
    }
}

/// Returns true for a name of the form `2026-11-30 14-05-02`, with an optional copy number.
fn is_stamp_name(name: &str) -> bool {
    let (stamp, copy) = name.split_at_checked(19).unwrap_or((name, "x"));
    let stamp_ok = stamp.len() == 19
        && stamp.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            10 => byte == b' ',
            13 | 16 => byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    let copy_ok = copy.is_empty()
        || copy.strip_prefix(' ').is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        });
    stamp_ok && copy_ok
}

fn utc_stamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let (year, month, day) = civil_from_days(i64::try_from(seconds / 86_400).unwrap_or(0));
    let rest = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}-{:02}-{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Converts days since 1970-01-01 to a date of the proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let suffix: String = crypto::random::<6>()
                .unwrap()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            let path = std::env::temp_dir().join(format!("sepal-{name}-{suffix}"));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            // A test folder that stays in the temporary directory has no effect on other tests.
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn rename(from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    #[test]
    fn utc_stamp_gives_the_calendar_date() {
        let time = UNIX_EPOCH + Duration::from_secs(1_764_511_502);
        assert_eq!(utc_stamp(time), "2025-11-30 14-05-02");
        assert_eq!(utc_stamp(UNIX_EPOCH), "1970-01-01 00-00-00");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(utc_stamp(leap), "2000-02-29 00-00-00");
    }

    #[test]
    fn save_replaces_the_file_and_keeps_a_backup() {
        let folder = Folder::new("save");
        let path = folder.0.join("vault.sepal");
        save(&path, b"first", rename).unwrap();
        assert!(backups(&path).unwrap().is_empty());
        save(&path, b"second", rename).unwrap();
        assert_eq!(read(&path).unwrap(), b"second");
        let backups = backups(&path).unwrap();
        assert_eq!(backups.len(), 1);
        assert_eq!(read(&backups.first().unwrap().path).unwrap(), b"first");
        let names: Vec<_> = fs::read_dir(&folder.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 2, "no temporary file stays: {names:?}");
    }

    #[test]
    fn create_does_not_change_an_existing_file() {
        let folder = Folder::new("create");
        let path = folder.0.join("vault.sepal");
        create(&path, b"first").unwrap();
        let error = create(&path, b"second").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(read(&path).unwrap(), b"first");
        assert!(backups(&path).unwrap().is_empty());
    }

    #[test]
    fn backups_and_prune_ignore_other_files_in_the_backup_folder() {
        let folder = Folder::new("names");
        let path = folder.0.join("vault.sepal");
        let backup_folder = backup_folder(&path);
        fs::create_dir_all(backup_folder.join("2026-11-30 09-00-00.sepal")).unwrap();
        for name in ["my copy", "2020-01-01 own copy", "2026-11-30 10-00-00 2"] {
            fs::write(backup_folder.join(format!("{name}.sepal")), b"x").unwrap();
        }
        for second in 1..=6 {
            let name = format!("2026-11-30 10-00-0{second}.sepal");
            fs::write(backup_folder.join(name), b"x").unwrap();
        }
        let names: Vec<String> = backups(&path)
            .unwrap()
            .into_iter()
            .map(|b| b.name)
            .collect();
        assert_eq!(names.len(), 7);
        assert!(names.iter().all(|name| is_stamp_name(name)));
        prune(&path);
        assert!(backup_folder.join("my copy.sepal").exists());
        assert!(backup_folder.join("2020-01-01 own copy.sepal").exists());
        assert!(backup_folder.join("2026-11-30 09-00-00.sepal").is_dir());
        assert_eq!(backups(&path).unwrap().len(), 5);
    }

    #[cfg(windows)]
    #[test]
    fn save_passes_when_an_old_backup_cannot_be_deleted() {
        use std::os::windows::fs::OpenOptionsExt;
        let folder = Folder::new("locked");
        let path = folder.0.join("vault.sepal");
        save(&path, b"first", rename).unwrap();
        let backup_folder = backup_folder(&path);
        fs::create_dir_all(&backup_folder).unwrap();
        for second in 1..=6 {
            let name = format!("2020-01-01 00-00-0{second}.sepal");
            fs::write(backup_folder.join(name), b"x").unwrap();
        }
        let oldest = backup_folder.join("2020-01-01 00-00-01.sepal");
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&oldest)
            .unwrap();
        save(&path, b"second", rename).unwrap();
        assert_eq!(read(&path).unwrap(), b"second");
        assert!(oldest.exists());
        assert!(!backup_folder.join("2020-01-01 00-00-02.sepal").exists());
        drop(held);
    }

    #[cfg(windows)]
    #[test]
    fn a_failed_save_keeps_the_backups_as_they_are() {
        use std::os::windows::fs::OpenOptionsExt;
        let folder = Folder::new("failed");
        let path = folder.0.join("vault.sepal");
        save(&path, b"first", rename).unwrap();
        save(&path, b"second", rename).unwrap();
        let before = backups(&path).unwrap();
        // With read sharing only, a copy of the file passes, but a replace of the file fails.
        let held = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)
            .unwrap();
        assert!(save(&path, b"third", rename).is_err());
        assert!(save(&path, b"third", rename).is_err());
        drop(held);
        assert_eq!(backups(&path).unwrap(), before);
        assert_eq!(read(&path).unwrap(), b"second");
    }

    #[test]
    fn stamp_changes_when_another_program_writes_the_file() {
        let folder = Folder::new("stamp");
        let path = folder.0.join("vault.sepal");
        save(&path, b"first", rename).unwrap();
        let (_, known) = read_with_stamp(&path).unwrap();
        assert_eq!(stamp(&path).unwrap(), known);
        fs::write(&path, b"changed by sync").unwrap();
        assert_ne!(stamp(&path).unwrap(), known);
    }

    #[test]
    fn prune_keeps_the_recent_saves_and_one_save_of_each_day() {
        let folder = Folder::new("prune");
        let path = folder.0.join("vault.sepal");
        let backup_folder = backup_folder(&path);
        fs::create_dir_all(&backup_folder).unwrap();
        let names = [
            "2026-11-30 10-00-06",
            "2026-11-30 10-00-05",
            "2026-11-30 10-00-04",
            "2026-11-30 10-00-03",
            "2026-11-30 10-00-02",
            "2026-11-30 10-00-01",
            "2026-11-29 09-00-00",
            "2026-11-29 08-00-00",
            "2026-11-28 09-00-00",
        ];
        for name in names {
            fs::write(backup_folder.join(format!("{name}.sepal")), b"x").unwrap();
        }
        prune(&path);
        let kept: Vec<String> = backups(&path)
            .unwrap()
            .into_iter()
            .map(|backup| backup.name)
            .collect();
        assert_eq!(
            kept,
            [
                "2026-11-30 10-00-06",
                "2026-11-30 10-00-05",
                "2026-11-30 10-00-04",
                "2026-11-30 10-00-03",
                "2026-11-30 10-00-02",
                "2026-11-29 09-00-00",
                "2026-11-28 09-00-00",
            ]
        );
    }
}
