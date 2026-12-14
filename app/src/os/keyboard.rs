use windows_sys::Win32::Globalization::{
    GetLocaleInfoEx, LCIDToLocaleName, LOCALE_SENGLISHDISPLAYNAME, LOCALE_SISO639LANGNAME2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, GetKeyboardLayoutList, GetKeyboardLayoutNameW, VK_CAPITAL,
};

/// The length of a layout identifier in UTF-16 units with the null: `KL_NAMELENGTH`.
const LAYOUT_NAME_UNITS: usize = 9;
/// The length of a locale name in UTF-16 units with the null: `LOCALE_NAME_MAX_LENGTH`.
const LOCALE_NAME_UNITS: usize = 85;
/// The buffer length for a locale value, in UTF-16 units.
const LOCALE_VALUE_UNITS: usize = 128;

/// Returns the Caps Lock state as of the last key message of this thread.
pub(crate) fn caps_lock_on() -> bool {
    // SAFETY: GetKeyState has no pointer argument.
    let state = unsafe { GetKeyState(i32::from(VK_CAPITAL)) };
    state & 1 != 0
}

pub(crate) struct LayoutLanguage {
    /// Three capital letters, for example `ENG`.
    pub(crate) code: String,
    /// The English name of the locale, for example `English (United States)`.
    pub(crate) name: String,
}

/// Returns the language of the keyboard layout that this thread uses. That language, not the
/// input language, sets the characters of the keys. Returns `None` if Windows has only one layout:
/// then the user cannot type with a wrong layout.
pub(crate) fn layout_language() -> Option<LayoutLanguage> {
    // SAFETY: with the size 0 and a null list, the function only counts the layouts.
    let count = unsafe { GetKeyboardLayoutList(0, std::ptr::null_mut()) };
    if count < 2 {
        return None;
    }
    let mut layout = [0_u16; LAYOUT_NAME_UNITS];
    // SAFETY: the buffer has the `KL_NAMELENGTH` units that the function writes.
    if unsafe { GetKeyboardLayoutNameW(layout.as_mut_ptr()) } == 0 {
        return None;
    }
    let layout = String::from_utf16(layout.split(|unit| *unit == 0).next()?).ok()?;
    language_info(language_of(&layout)?)
}

/// Returns the language of a keyboard layout from its identifier, for example `00000407`. The last
/// four hexadecimal digits give that language. The input language can differ: Windows can put a
/// layout of one language in the list of another language.
fn language_of(layout: &str) -> Option<u32> {
    if layout.len() != 8 {
        return None;
    }
    u32::from_str_radix(layout, 16)
        .ok()
        .map(|identifier| identifier & 0xffff)
}

fn language_info(language: u32) -> Option<LayoutLanguage> {
    let mut locale = [0_u16; LOCALE_NAME_UNITS];
    let units = i32::try_from(locale.len()).ok()?;
    // SAFETY: the buffer has `units` UTF-16 units and lives during the call.
    let written = unsafe { LCIDToLocaleName(language, locale.as_mut_ptr(), units, 0) };
    if written <= 0 {
        return None;
    }
    let code = locale_value(&locale, LOCALE_SISO639LANGNAME2)?.to_uppercase();
    let name = locale_value(&locale, LOCALE_SENGLISHDISPLAYNAME).unwrap_or_else(|| code.clone());
    Some(LayoutLanguage { code, name })
}

/// `locale` must hold a name that ends with a null.
fn locale_value(locale: &[u16], kind: u32) -> Option<String> {
    let mut value = [0_u16; LOCALE_VALUE_UNITS];
    let units = i32::try_from(value.len()).ok()?;
    // SAFETY: the name ends with a null. The buffer has `units` UTF-16 units and lives during the
    // call.
    let written = unsafe { GetLocaleInfoEx(locale.as_ptr(), kind, value.as_mut_ptr(), units) };
    // The count includes the null at the end.
    let len = usize::try_from(written).ok()?.checked_sub(1)?;
    let text = String::from_utf16(value.get(..len)?).ok()?;
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_layout_language_has_a_code_of_three_capital_letters() {
        // A computer with one layout gives no language. Then the test has nothing to check.
        if let Some(language) = layout_language() {
            assert_eq!(language.code.len(), 3);
            assert!(language.code.chars().all(|c| c.is_ascii_uppercase()));
            assert!(!language.name.is_empty());
        }
    }

    #[test]
    fn a_layout_gives_its_own_language_and_not_the_input_language() {
        // A German layout in the list of English (United States) gives German characters. The
        // handle of that layout has the input language 0409 in its low word.
        let language = language_of("00000407").and_then(language_info);
        assert_eq!(
            language.map(|language| language.code).as_deref(),
            Some("DEU")
        );
        assert_eq!(language_of("00020409"), Some(0x0409));
        assert_eq!(language_of("E0010411"), Some(0x0411));
        assert_eq!(language_of("0409"), None);
        assert_eq!(language_of("zzzzzzzz"), None);
    }
}
