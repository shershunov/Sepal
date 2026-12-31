use sepal_core::{Item, ItemId, ItemKind};

use crate::view::{self, Filter};

const MAX_ROWS: usize = 40;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    NewItem,
    NewCard,
    NewApiKey,
    Copy(&'static str),
    Edit,
    ToggleFavorite,
    Delete,
    Filter(Filter),
    Import,
    ImportKeys,
    Export,
    ExportKey,
    Settings,
    About,
    Lock,
    Open(ItemId),
}

/// `icon` is a name that `PaletteIcons` in `palette.slint` maps to an icon.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) action: Action,
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) icon: &'static str,
    pub(crate) key: &'static str,
}

mod text {
    pub(super) const NEW_ITEM: &str = "New item";
    pub(super) const NEW_CARD: &str = "New bank card";
    pub(super) const COPY_PASSWORD: &str = "Copy password";
    pub(super) const COPY_USERNAME: &str = "Copy user name";
    pub(super) const COPY_CODE: &str = "Copy one-time code";
    pub(super) const COPY_WEBSITE: &str = "Copy website";
    pub(super) const EDIT: &str = "Edit item";
    pub(super) const ADD_FAVORITE: &str = "Add to favorites";
    pub(super) const REMOVE_FAVORITE: &str = "Remove from favorites";
    pub(super) const DELETE: &str = "Delete item";
    pub(super) const SHOW: &str = "Show";
    pub(super) const LOCK: &str = "Lock";
    pub(super) const IMPORT: &str = "Import items…";
    pub(super) const IMPORT_KEYS: &str = "Import SSH keys…";
    pub(super) const COPY_PASSPHRASE: &str = "Copy passphrase";
    pub(super) const COPY_PUBLIC_KEY: &str = "Copy public key";
    pub(super) const EXPORT_KEY: &str = "Export private key…";
    pub(super) const EXPORT: &str = "Export items…";
    pub(super) const SETTINGS: &str = "Open settings";
    pub(super) const ABOUT: &str = "About Sepal";
    pub(super) const SHOW_TAG: &str = "Show tag";
}

fn entry(action: Action, label: impl Into<String>, icon: &'static str, key: &'static str) -> Entry {
    Entry {
        action,
        label: label.into(),
        detail: String::new(),
        icon,
        key,
    }
}

fn actions(items: &[Item], selected: Option<&Item>) -> Vec<Entry> {
    let mut actions = vec![
        entry(Action::NewItem, text::NEW_ITEM, "plus", "Ctrl+N"),
        entry(Action::NewCard, text::NEW_CARD, "plus", ""),
        entry(Action::NewApiKey, "New API key", "api", ""),
    ];
    if let Some(item) = selected {
        let title = item.title.as_str();
        let mut with_title = |action, label: &str, icon, key| {
            let mut row = entry(action, label, icon, key);
            title.clone_into(&mut row.detail);
            actions.push(row);
        };
        let key = item.kind == ItemKind::SshKey;
        if item.kind == ItemKind::ApiKey {
            with_title(Action::Copy("api-key"), "Copy API key", "copy", "Ctrl+C");
        }
        if item.kind == ItemKind::BankCard {
            with_title(Action::Copy("card-number"), "Copy card number", "copy", "");
            if !item.card.cvv.is_empty() {
                with_title(Action::Copy("card-cvv"), "Copy CVV/CVC", "copy", "");
            }
        }
        if key && !item.public_key.is_empty() {
            with_title(
                Action::Copy("public-key"),
                text::COPY_PUBLIC_KEY,
                "copy",
                "",
            );
        }
        if !item.password.is_empty() {
            let label = if key {
                text::COPY_PASSPHRASE
            } else {
                text::COPY_PASSWORD
            };
            with_title(Action::Copy("password"), label, "copy", "Ctrl+C");
        }
        if key && !item.private_key.is_empty() {
            with_title(Action::ExportKey, text::EXPORT_KEY, "export", "");
        }
        if !item.username.is_empty() {
            with_title(
                Action::Copy("username"),
                text::COPY_USERNAME,
                "user",
                "Ctrl+B",
            );
        }
        if !item.otp.trim().is_empty() {
            with_title(Action::Copy("otp"), text::COPY_CODE, "clock", "Ctrl+T");
        }
        if !item.url.is_empty() {
            with_title(Action::Copy("url"), text::COPY_WEBSITE, "link", "");
        }
        with_title(Action::Edit, text::EDIT, "pencil", "Ctrl+E");
        let favorite = if item.favorite {
            text::REMOVE_FAVORITE
        } else {
            text::ADD_FAVORITE
        };
        with_title(Action::ToggleFavorite, favorite, "star", "");
        with_title(Action::Delete, text::DELETE, "trash", "Del");
    }
    let mut filters = view::SECTIONS.to_vec();
    filters.extend(
        view::tags(items)
            .into_iter()
            .map(|(tag, _)| Filter::Tag(tag)),
    );
    for filter in filters {
        let icon = match filter {
            Filter::All => "layers",
            Filter::Favorites => "star",
            Filter::Otp => "clock",
            Filter::ApiKeys => "api",
            Filter::Tag(_) => "tag",
        };
        let label = match &filter {
            Filter::ApiKeys => format!("{} {}", text::SHOW, filter.title()),
            Filter::Tag(tag) => format!("{} {tag}", text::SHOW_TAG),
            _ => format!("{} {}", text::SHOW, filter.title().to_lowercase()),
        };
        actions.push(entry(Action::Filter(filter), label, icon, ""));
    }
    actions.push(entry(Action::Import, text::IMPORT, "import", ""));
    actions.push(entry(Action::ImportKeys, text::IMPORT_KEYS, "import", ""));
    if !items.is_empty() {
        actions.push(entry(Action::Export, text::EXPORT, "export", ""));
    }
    actions.push(entry(Action::Settings, text::SETTINGS, "settings", ""));
    actions.push(entry(Action::About, text::ABOUT, "info", ""));
    actions.push(entry(Action::Lock, text::LOCK, "lock", "Ctrl+L"));
    actions
}

fn matches(text: &str, query: &str) -> bool {
    text.to_lowercase().contains(query)
}

/// Actions come first, then items.
pub(crate) fn entries(items: &[Item], selected: Option<&Item>, query: &str) -> Vec<Entry> {
    let folded = query.trim().to_lowercase();
    let mut rows: Vec<Entry> = actions(items, selected)
        .into_iter()
        .filter(|row| matches(&row.label, &folded))
        .collect();
    if !folded.is_empty() {
        let found = view::visible(items, &Filter::All, query);
        for id in found {
            let Some(item) = items.iter().find(|item| item.id == id) else {
                continue;
            };
            rows.push(Entry {
                action: Action::Open(id),
                label: item.title.clone(),
                detail: view::subtitle(item),
                icon: if item.kind == ItemKind::ApiKey {
                    "api"
                } else {
                    "key-round"
                },
                key: "",
            });
        }
    }
    rows.truncate(MAX_ROWS);
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str, username: &str, tags: &[&str]) -> Item {
        let mut item = Item::default();
        let hex: String = title.bytes().map(|byte| format!("{byte:02x}")).collect();
        item.id = ItemId::from_hex(&format!("{hex:0<32}")).unwrap_or_default();
        item.title = title.to_owned();
        item.username = username.to_owned();
        item.password = "secret".to_owned();
        item.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        item
    }

    fn labels(rows: &[Entry]) -> Vec<&str> {
        rows.iter().map(|row| row.label.as_str()).collect()
    }

    #[test]
    fn without_a_selection_only_general_actions_show() {
        let items = [item("Mail", "anna", &["work"])];
        let rows = entries(&items, None, "");
        assert_eq!(
            labels(&rows),
            [
                "New item",
                "New bank card",
                "New API key",
                "Show all items",
                "Show favorites",
                "Show one-time codes",
                "Show API keys",
                "Show tag work",
                "Import items…",
                "Import SSH keys…",
                "Export items…",
                "Open settings",
                "About Sepal",
                "Lock"
            ]
        );
    }

    #[test]
    fn a_selected_item_adds_its_actions() {
        let items = [item("Mail", "anna", &[])];
        let rows = entries(&items, items.first(), "copy");
        assert_eq!(labels(&rows), ["Copy password", "Copy user name"]);
        assert_eq!(rows.first().map(|row| row.detail.as_str()), Some("Mail"));
    }

    #[test]
    fn a_selected_ssh_key_adds_the_key_actions() {
        let mut key = item("Server", "", &[]);
        key.kind = ItemKind::SshKey;
        key.private_key = b"key file".to_vec();
        key.public_key = "ssh-ed25519 AAAA".to_owned();
        let items = [key];
        let rows = entries(&items, items.first(), "copy");
        assert_eq!(labels(&rows), ["Copy public key", "Copy passphrase"]);
        let rows = entries(&items, items.first(), "key");
        assert_eq!(
            labels(&rows),
            [
                "New API key",
                "Copy public key",
                "Export private key…",
                "Show API keys",
                "Import SSH keys…"
            ]
        );
    }

    #[test]
    fn api_key_search_finds_the_service_but_not_the_value() {
        let mut key = Item::default();
        key.kind = ItemKind::ApiKey;
        key.title = "Build bot".into();
        key.api_key.service = "GitHub".into();
        key.api_key.value = "demo_token_123".into();
        let items = [key];
        let copy = entries(&items, items.first(), "copy");
        assert_eq!(labels(&copy), ["Copy API key"]);
        assert_eq!(copy[0].action, Action::Copy("api-key"));
        assert!(entries(&items, None, "demo_token").is_empty());
        let rows = entries(&items, None, "github");
        assert_eq!(labels(&rows), ["Build bot"]);
        assert_eq!(rows[0].detail, "GitHub");
    }

    #[test]
    fn card_search_exposes_only_the_last_four_digits() {
        let mut card = Item::default();
        card.kind = ItemKind::BankCard;
        card.title = "Everyday".into();
        card.card.number = "4242424242421234".into();
        let mut items = [card];
        let actions = entries(&items, items.first(), "copy");
        assert_eq!(labels(&actions), ["Copy card number"]);
        items[0].card.cvv = "007".into();
        let actions = entries(&items, items.first(), "copy");
        assert_eq!(labels(&actions), ["Copy card number", "Copy CVV/CVC"]);
        assert!(entries(&items, None, "424242").is_empty());
        assert!(entries(&items, None, "007").is_empty());
        let rows = entries(&items, None, "1234");
        assert_eq!(labels(&rows), ["Everyday"]);
        assert_eq!(rows[0].detail, "•••• 1234");
    }

    #[test]
    fn the_text_finds_items_after_the_actions() {
        let items = [
            item("Mail", "anna", &[]),
            item("Bank", "anna.k", &[]),
            item("Chat", "bob", &[]),
        ];
        let rows = entries(&items, None, "ANNA");
        assert_eq!(labels(&rows), ["Bank", "Mail"]);
        assert!(rows.iter().all(|row| matches!(row.action, Action::Open(_))));
    }
}
