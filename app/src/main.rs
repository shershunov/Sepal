//! Sepal: a password manager for Windows that keeps all items in one encrypted file.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api_key;
mod backdrop;
mod card;
mod clipboard;
mod controller;
mod os;
mod palette;
mod settings;
mod shortcut;
mod ssh;
mod theme;
mod transfer;
mod view;

use slint::ComponentHandle as _;

mod ui {
    #![allow(
        clippy::all,
        clippy::pedantic,
        unused_qualifications,
        clippy::cognitive_complexity,
        unreachable_pub,
        reason = "the code is generated, and the lints of the project do not apply to it"
    )]
    slint::include_modules!();
}

pub(crate) use ui::*;

const ALLOW_CAPTURE: &str = "--allow-screencapture";

fn main() -> Result<(), slint::PlatformError> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // A copy of Sepal shows one file dialog for the main process and ends. The shell extensions of
    // the dialog load into that copy, which has no vault.
    if os::dialog::serve(&args) {
        return Ok(());
    }
    // A debug build stays open to a debugger. If the call fails, Sepal works without the access
    // list.
    if !cfg!(debug_assertions) {
        let _ = os::process::protect();
    }
    let settings = settings::load();
    let capture_allowed = args.iter().skip(1).any(|arg| arg == ALLOW_CAPTURE);
    let hide = controller::hides_from_capture(settings.hide_from_capture, capture_allowed);
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .with_winit_window_attributes_hook(move |attributes| {
            use slint::winit_030::winit::dpi::PhysicalSize;
            use slint::winit_030::winit::platform::windows::{
                IconExtWindows as _, WindowAttributesExtWindows as _,
            };
            use slint::winit_030::winit::window::Icon;
            // The icon group 1 of the executable has an image for each size.
            let (small, large) = os::frame::icon_sizes();
            let icon = |size: u32| Icon::from_resource(1, Some(PhysicalSize::new(size, size))).ok();
            let attributes = attributes
                .with_undecorated_shadow(true)
                .with_window_icon(icon(small))
                .with_taskbar_icon(icon(large))
                .with_content_protected(hide);
            // A check of the look can run while a person uses the computer. The demo window does
            // not take the focus, so it gets no key input.
            #[cfg(feature = "demo")]
            let attributes = attributes.with_active(false);
            attributes
        })
        .select()?;
    let app = AppWindow::new()?;
    theme::apply(&app, &settings.scheme);
    controller::connect(&app, settings, capture_allowed);
    // Without the registration, the idle time and the lock of the session still lock the vault.
    let _suspend = os::power::watch_suspend(controller::lock_before_suspend);
    #[cfg(feature = "demo")]
    demo_window(&app);
    app.show()?;
    // Windows 10 has no round corners. The window keeps square corners there.
    let _ = os::frame::round_corners(controller::window_handle(&app));
    slint::run_event_loop()?;
    controller::shutdown();
    Ok(())
}

/// Opens the demo vault and applies the variables `SEPAL_DEMO_*`. `CAPS`: Caps Lock on.
/// `SIZE=WIDTHxHEIGHT`: the logical size. `SCHEME=ID`: the color scheme. `SELECT=N`: row N from 0.
/// `FILE=PATH`: saves the demo vault. `OPEN=PATH` and `UNLOCK=PASSWORD`: open a vault file.
/// `CREATE=PATH`: creates a vault. `VIEW=NAME`: opens a view. The `match` on it lists the views.
/// `IMPORT=PATH`, `EXPORT=PATH`, `KEEPASS=PASSWORD`: for `import`. `LAYOUT=CODE`: a layout badge.
/// `QUERY=TEXT`, `RUN=ROW`: for `palette`. `SECTION=backups|about`: for `settings`.
/// `KEYS=PATH;PATH`, `KEY_FILE=PATH`: for `keys`. `TYPE=TEXT`: types into the field with the focus.
/// `SAVE_EDIT_AFTER=MS`, `FAVORITE_AFTER=MS`, `LOCK_AFTER=MS`: change the item or lock the vault.
#[cfg(feature = "demo")]
fn demo_window(app: &AppWindow) {
    match std::env::var_os("SEPAL_DEMO_OPEN") {
        Some(path) => {
            let password = std::env::var("SEPAL_DEMO_UNLOCK").ok();
            controller::demo_open(path.into(), password.as_deref());
        }
        None => controller::demo(std::env::var_os("SEPAL_DEMO_FILE").map(Into::into)),
    }
    if let Ok(scheme) = std::env::var("SEPAL_DEMO_SCHEME") {
        theme::apply(app, &scheme);
    }
    let size = std::env::var("SEPAL_DEMO_SIZE").ok().and_then(|size| {
        let (width, height) = size.split_once('x')?;
        Some((width.parse::<f32>().ok()?, height.parse::<f32>().ok()?))
    });
    if let Some((width, height)) = size {
        app.window()
            .set_size(slint::LogicalSize::new(width, height));
    }
    let session = app.global::<Session>();
    // The window gets its width after `show`. Before it, the list counts as compact.
    if let Some(steps) = std::env::var("SEPAL_DEMO_SELECT")
        .ok()
        .and_then(|n| n.parse::<i32>().ok())
    {
        let weak = app.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(300), move || {
            if let Some(app) = weak.upgrade() {
                let session = app.global::<Session>();
                session.invoke_move_selection(0);
                session.invoke_move_selection(steps);
            }
        });
    }
    if let Ok(path) = std::env::var("SEPAL_DEMO_CREATE") {
        session.invoke_lock();
        session.set_create_path(path.into());
        session.invoke_create("long master password".into(), "long master password".into());
    }
    if let Some(delay) = std::env::var("SEPAL_DEMO_SAVE_EDIT_AFTER")
        .ok()
        .and_then(|ms| ms.parse::<u64>().ok())
    {
        let weak = app.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(delay), move || {
            if let Some(app) = weak.upgrade() {
                let session = app.global::<Session>();
                session.invoke_edit_item();
                let mut draft = session.get_draft();
                draft.title = format!("{} (edited)", draft.title).into();
                draft.tags = format!("{}, edited", draft.tags).into();
                session.invoke_save_draft(draft);
            }
        });
    }
    if let Some(delay) = std::env::var("SEPAL_DEMO_LOCK_AFTER")
        .ok()
        .and_then(|ms| ms.parse::<u64>().ok())
    {
        let weak = app.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(delay), move || {
            if let Some(app) = weak.upgrade() {
                app.global::<Session>().invoke_lock();
            }
        });
    }
    // The keys go to the window as Slint events. Windows gets no input, so a person at the
    // computer types as usual.
    if let Ok(typed) = std::env::var("SEPAL_DEMO_TYPE") {
        let weak = app.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(900), move || {
            let Some(app) = weak.upgrade() else { return };
            for character in typed.chars() {
                let text = slint::SharedString::from(&*character.encode_utf8(&mut [0; 4]));
                app.window()
                    .dispatch_event(slint::platform::WindowEvent::KeyPressed {
                        text: text.clone(),
                    });
                app.window()
                    .dispatch_event(slint::platform::WindowEvent::KeyReleased { text });
            }
        });
    }
    // A change after a delay tests the check for a file that another program changed.
    if let Some(delay) = std::env::var("SEPAL_DEMO_FAVORITE_AFTER")
        .ok()
        .and_then(|ms| ms.parse::<u64>().ok())
    {
        let weak = app.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(delay), move || {
            if let Some(app) = weak.upgrade() {
                app.global::<Session>().invoke_toggle_favorite();
            }
        });
    }
    match std::env::var("SEPAL_DEMO_VIEW")
        .unwrap_or_default()
        .as_str()
    {
        // These views need the selection of SEPAL_DEMO_SELECT, so they wait for it.
        view @ ("edit" | "generator" | "delete" | "reveal" | "reveal-field" | "form-error"
        | "add-field") => {
            let view = view.to_owned();
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(600), move || {
                let Some(app) = weak.upgrade() else { return };
                let session = app.global::<Session>();
                match view.as_str() {
                    "edit" => session.invoke_edit_item(),
                    "generator" => {
                        session.invoke_edit_item();
                        session.set_generator_open(true);
                    }
                    "delete" => session.set_confirm_delete(true),
                    "reveal" => session.invoke_reveal(true),
                    "form-error" => {
                        session.invoke_edit_item();
                        let mut draft = session.get_draft();
                        draft.otp = "key 0189".into();
                        session.invoke_save_draft(draft);
                    }
                    // The field comes after the form opens, as a click on Add field.
                    "add-field" => {
                        session.invoke_edit_item();
                        let weak = app.as_weak();
                        slint::Timer::single_shot(
                            std::time::Duration::from_millis(500),
                            move || {
                                if let Some(app) = weak.upgrade() {
                                    app.global::<Session>().invoke_add_field();
                                }
                            },
                        );
                    }
                    _ => session.invoke_reveal_field(0, true),
                }
            });
        }
        "new" => session.invoke_new_item(),
        "note" => {
            session.set_report(
                "The vault file is damaged, and 6 items are lost. Restore a backup.".into(),
            );
            session.set_report_loss(true);
            session.set_report_backups(true);
        }
        "codes" => {
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(600), move || {
                use slint::Model as _;
                let Some(app) = weak.upgrade() else { return };
                let session = app.global::<Session>();
                session.invoke_set_filter("otp".into());
                if let Some(row) = session.get_items().row_data(0) {
                    session.invoke_toggle_code(row.id);
                }
            });
        }
        "unlock" => {
            session.invoke_lock();
            session.set_vault_name("Personal".into());
            session.set_vault_folder(r"C:\Users\you\Documents".into());
            session.set_unlock_error(
                "The vault file is damaged, or the master password is wrong. Restore a backup."
                    .into(),
            );
            session.set_can_restore(true);
            session.set_screen(Screen::Unlock);
        }
        "create" => {
            session.invoke_lock();
            session.invoke_show_create();
        }
        "welcome" => session.invoke_lock(),
        "export" => session.set_confirm_export(true),
        "change-password" | "restore-now" => {
            let view = std::env::var("SEPAL_DEMO_VIEW").unwrap_or_default();
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                if let Some(app) = weak.upgrade() {
                    let session = app.global::<Session>();
                    session.invoke_open_settings();
                    if view == "restore-now" {
                        session.invoke_restore_backup(0);
                    } else {
                        let new = "new master password";
                        session.invoke_change_password(
                            "demo password".into(),
                            new.into(),
                            new.into(),
                        );
                    }
                }
            });
        }
        "backups" => {
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                if let Some(app) = weak.upgrade() {
                    app.global::<Session>().invoke_show_backups();
                }
            });
        }
        "about" => {
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                if let Some(app) = weak.upgrade() {
                    let session = app.global::<Session>();
                    session.invoke_open_settings();
                    session.set_settings_section("about".into());
                }
            });
        }
        "settings" | "restore" => {
            let restore = std::env::var("SEPAL_DEMO_VIEW").is_ok_and(|view| view == "restore");
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                if let Some(app) = weak.upgrade() {
                    let session = app.global::<Session>();
                    session.invoke_open_settings();
                    if let Ok(section) = std::env::var("SEPAL_DEMO_SECTION") {
                        session.set_settings_section(section.into());
                    }
                    if restore {
                        session.set_confirm_restore(0);
                    }
                }
            });
        }
        "import" => {
            let import = std::env::var_os("SEPAL_DEMO_IMPORT").map(std::path::PathBuf::from);
            let export = std::env::var_os("SEPAL_DEMO_EXPORT").map(std::path::PathBuf::from);
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                if let Some(path) = &import {
                    controller::demo_import(path);
                }
                if let Some(path) = &export {
                    controller::demo_export(path);
                }
            });
        }
        "keys" => {
            let keys: Vec<std::path::PathBuf> = std::env::var_os("SEPAL_DEMO_KEYS")
                .map_or_default(|paths| std::env::split_paths(&paths).collect());
            let key_file = std::env::var_os("SEPAL_DEMO_KEY_FILE").map(std::path::PathBuf::from);
            slint::Timer::single_shot(std::time::Duration::from_millis(1500), move || {
                controller::demo_import_keys(&keys);
                if let Some(path) = &key_file {
                    controller::demo_export_key(path);
                }
            });
        }
        "palette" => {
            let query = std::env::var("SEPAL_DEMO_QUERY").unwrap_or_default();
            let weak = app.as_weak();
            slint::Timer::single_shot(std::time::Duration::from_millis(500), move || {
                if let Some(app) = weak.upgrade() {
                    let session = app.global::<Session>();
                    session.set_palette_query(query.as_str().into());
                    session.invoke_palette_search(query.as_str().into());
                    session.set_palette_open(true);
                    if let Some(row) = std::env::var("SEPAL_DEMO_RUN")
                        .ok()
                        .and_then(|row| row.parse::<i32>().ok())
                    {
                        session.invoke_palette_run(row);
                    }
                }
            });
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    /// Reads a little-endian number of `N` bytes at `offset`.
    fn number<const N: usize>(image: &[u8], offset: usize) -> Option<u64> {
        let bytes: [u8; N] = image.get(offset..offset + N)?.try_into().ok()?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, byte| value << 8 | u64::from(*byte)),
        )
    }

    /// Returns the field DependentLoadFlags of the load configuration in a 64-bit executable.
    fn dependent_load_flags(image: &[u8]) -> Option<u64> {
        let header = usize::try_from(number::<4>(image, 0x3c)?).ok()?;
        let sections = usize::try_from(number::<2>(image, header + 6)?).ok()?;
        let optional_len = usize::try_from(number::<2>(image, header + 20)?).ok()?;
        let optional = header + 24;
        // 0x20b marks the optional header of a 64-bit image. Its data directories start at byte
        // 112, and the load configuration is directory 10.
        if number::<2>(image, optional)? != 0x20b {
            return None;
        }
        let config = number::<4>(image, optional + 112 + 10 * 8)?;
        let table = optional + optional_len;
        let offset = (0..sections).find_map(|index| {
            let section = table + index * 40;
            let size = number::<4>(image, section + 8)?;
            let start = number::<4>(image, section + 12)?;
            let raw = number::<4>(image, section + 20)?;
            (start..start + size)
                .contains(&config)
                .then(|| config - start + raw)
        })?;
        // DependentLoadFlags is at byte 78 of the 64-bit load configuration.
        number::<2>(image, usize::try_from(offset).ok()? + 78)
    }

    #[test]
    fn the_loader_takes_the_imported_dlls_from_the_system_folder() {
        let image = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        // 0x800 is LOAD_LIBRARY_SEARCH_SYSTEM32.
        assert_eq!(dependent_load_flags(&image), Some(0x800));
    }
}
