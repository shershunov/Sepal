//! Shortcuts on keyboard layouts without Latin letters.
//!
//! Slint and Sepal find a shortcut by its letter, for example Ctrl+C. On a Cyrillic or Greek
//! layout, the same key gives a different letter that does not match a shortcut. For such a layout,
//! this module gives the Latin letter at the place of the key. Other Windows programs do the same.
//! A layout with Latin letters, for example German, keeps its own letters.

use slint::winit_030::winit::keyboard::{Key, KeyCode, PhysicalKey};

/// Returns the Latin letter at the place of a key on the American layout. Use it for a key with
/// Ctrl. Returns `None` if the key gives ASCII text or is not a letter key from A to Z.
pub(crate) fn latin_letter(logical: &Key, physical: PhysicalKey) -> Option<char> {
    let Key::Character(text) = logical else {
        return None;
    };
    if text.is_ascii() {
        return None;
    }
    let PhysicalKey::Code(code) = physical else {
        return None;
    };
    let letter = match code {
        KeyCode::KeyA => 'a',
        KeyCode::KeyB => 'b',
        KeyCode::KeyC => 'c',
        KeyCode::KeyD => 'd',
        KeyCode::KeyE => 'e',
        KeyCode::KeyF => 'f',
        KeyCode::KeyG => 'g',
        KeyCode::KeyH => 'h',
        KeyCode::KeyI => 'i',
        KeyCode::KeyJ => 'j',
        KeyCode::KeyK => 'k',
        KeyCode::KeyL => 'l',
        KeyCode::KeyM => 'm',
        KeyCode::KeyN => 'n',
        KeyCode::KeyO => 'o',
        KeyCode::KeyP => 'p',
        KeyCode::KeyQ => 'q',
        KeyCode::KeyR => 'r',
        KeyCode::KeyS => 's',
        KeyCode::KeyT => 't',
        KeyCode::KeyU => 'u',
        KeyCode::KeyV => 'v',
        KeyCode::KeyW => 'w',
        KeyCode::KeyX => 'x',
        KeyCode::KeyY => 'y',
        KeyCode::KeyZ => 'z',
        _ => return None,
    };
    Some(letter)
}

#[cfg(test)]
mod tests {
    use slint::winit_030::winit::keyboard::NamedKey;

    use super::*;

    fn letter(text: &str, code: KeyCode) -> Option<char> {
        latin_letter(&Key::Character(text.into()), PhysicalKey::Code(code))
    }

    #[test]
    fn a_cyrillic_letter_gives_the_latin_letter_of_its_key() {
        assert_eq!(letter("с", KeyCode::KeyC), Some('c'));
        assert_eq!(letter("м", KeyCode::KeyV), Some('v'));
        assert_eq!(letter("Ф", KeyCode::KeyA), Some('a'));
        assert_eq!(letter("л", KeyCode::KeyK), Some('k'));
    }

    #[test]
    fn a_greek_letter_gives_the_latin_letter_of_its_key() {
        assert_eq!(letter("ψ", KeyCode::KeyC), Some('c'));
    }

    #[test]
    fn a_latin_layout_keeps_its_letters() {
        assert_eq!(letter("c", KeyCode::KeyC), None);
        // The German layout gives z on the key that has Y on the American layout.
        assert_eq!(letter("z", KeyCode::KeyY), None);
    }

    #[test]
    fn keys_outside_the_letters_stay() {
        assert_eq!(letter("ё", KeyCode::Backquote), None);
        assert_eq!(letter("х", KeyCode::BracketLeft), None);
        assert_eq!(
            latin_letter(
                &Key::Named(NamedKey::Enter),
                PhysicalKey::Code(KeyCode::Enter)
            ),
            None
        );
    }
}
