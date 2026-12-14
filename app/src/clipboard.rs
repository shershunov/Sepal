use std::time::{Duration, Instant};

use arboard::SetExtWindows as _;
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Clipboard {
    /// The value that Sepal copied, and the time of the copy. `clear` removes only this value.
    copied: Option<(Zeroizing<String>, Instant)>,
}

impl Clipboard {
    /// Copies the text with a format that excludes it from monitoring. Windows then keeps the text
    /// out of the clipboard history and the cloud clipboard. A clipboard monitor that obeys the
    /// format also ignores the text.
    pub(crate) fn copy(&mut self, text: &str) -> Result<(), arboard::Error> {
        arboard::Clipboard::new()?
            .set()
            .exclude_from_monitoring()
            .text(text)?;
        self.copied = Some((Zeroizing::new(text.to_owned()), Instant::now()));
        Ok(())
    }

    pub(crate) fn tick(&mut self, keep: Duration) {
        if self
            .copied
            .as_ref()
            .is_some_and(|(_, time)| time.elapsed() >= keep)
        {
            self.clear();
        }
    }

    /// Clears the clipboard if it still holds the copied value. A value that the user copied
    /// later in another program stays.
    pub(crate) fn clear(&mut self) {
        let Some((value, _)) = self.copied.as_ref() else {
            return;
        };
        // If Sepal cannot open or read the clipboard, it keeps the value. The timer of the
        // controller tries again after one second.
        let Ok(mut board) = arboard::Clipboard::new() else {
            return;
        };
        match board.get_text().map(Zeroizing::new) {
            Ok(current) if *current == **value => {
                // If Sepal cannot clear the clipboard, the value stays there. The next copy
                // replaces it.
                let _ = board.clear();
            }
            Ok(_) | Err(arboard::Error::ContentNotAvailable) => {}
            Err(_) => return,
        }
        self.copied = None;
    }
}
