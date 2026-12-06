//! The settings of the application in `%APPDATA%\Sepal\settings.json`.

use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The range of the length slider of the password generator.
const MIN_LENGTH: u32 = 8;
const MAX_LENGTH: u32 = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Generator {
    pub(crate) length: u32,
    pub(crate) lowercase: bool,
    pub(crate) uppercase: bool,
    pub(crate) digits: bool,
    pub(crate) symbols: bool,
    pub(crate) avoid_similar: bool,
}

impl Default for Generator {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_similar: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Settings {
    /// The vault file that the user opened last.
    pub(crate) vault: Option<PathBuf>,
    pub(crate) scheme: String,
    /// The idle time in minutes before the lock. Zero disables this lock.
    pub(crate) lock_minutes: u32,
    /// The time in seconds before Sepal clears a copied value from the clipboard. The controller
    /// uses a minimum of 5 seconds.
    pub(crate) clipboard_seconds: u32,
    pub(crate) key_hints: bool,
    pub(crate) hide_from_capture: bool,
    /// The list of all items shows the favorites and the tags as groups.
    pub(crate) group_by_tag: bool,
    pub(crate) generator: Generator,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            vault: None,
            scheme: crate::theme::DEFAULT_SCHEME.to_owned(),
            lock_minutes: 5,
            clipboard_seconds: 20,
            key_hints: true,
            hide_from_capture: true,
            group_by_tag: true,
            generator: Generator::default(),
        }
    }
}

fn path() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .map(|folder| PathBuf::from(folder).join("Sepal").join("settings.json"))
}

/// Reads the settings. A missing or damaged file gives the default settings.
pub(crate) fn load() -> Settings {
    let settings: Settings = path()
        .and_then(|path| fs::read(path).ok())
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default();
    checked(settings)
}

/// Replaces the values that this version cannot use. A settings file of a different version of
/// Sepal or a change by hand can hold them. An unknown scheme ID becomes the ID of the default
/// scheme. A password length outside the range of the slider moves to the nearest end.
fn checked(mut settings: Settings) -> Settings {
    crate::theme::find_scheme(&settings.scheme)
        .id
        .clone_into(&mut settings.scheme);
    settings.generator.length = settings.generator.length.clamp(MIN_LENGTH, MAX_LENGTH);
    settings
}

pub(crate) fn save(settings: &Settings) -> io::Result<()> {
    let path = path().ok_or_else(|| io::Error::other("the APPDATA variable is not set"))?;
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder)?;
    }
    let data = serde_json::to_vec_pretty(settings).map_err(io::Error::other)?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, data)?;
    fs::rename(&temporary, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_scheme_becomes_the_default_scheme() {
        let settings: Settings = serde_json::from_str(r#"{"scheme": "rose"}"#).unwrap();
        assert_eq!(checked(settings).scheme, crate::theme::DEFAULT_SCHEME);
        let settings: Settings = serde_json::from_str(r#"{"scheme": "slate"}"#).unwrap();
        assert_eq!(checked(settings).scheme, "slate");
    }

    #[test]
    fn a_length_outside_the_slider_moves_into_its_range() {
        let settings: Settings = serde_json::from_str(r#"{"generator": {"length": 200}}"#).unwrap();
        assert_eq!(checked(settings).generator.length, MAX_LENGTH);
        let settings: Settings = serde_json::from_str(r#"{"generator": {"length": 0}}"#).unwrap();
        assert_eq!(checked(settings).generator.length, MIN_LENGTH);
    }

    #[test]
    fn missing_fields_get_default_values() {
        let settings: Settings = serde_json::from_str(r#"{"lock_minutes": 9}"#).unwrap();
        assert_eq!(settings.lock_minutes, 9);
        assert_eq!(settings.clipboard_seconds, 20);
        assert!(settings.key_hints);
        assert!(settings.hide_from_capture);
        assert!(settings.group_by_tag);
        assert_eq!(settings.generator, Generator::default());
    }
}
