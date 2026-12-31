use sepal_core::{Item, ItemId, ItemKind};

use crate::{ApiSort, card};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Filter {
    All,
    Favorites,
    Otp,
    ApiKeys,
    Tag(String),
}

pub(crate) const TAG_PREFIX: &str = "tag:";
pub(crate) const SECTIONS: [Filter; 4] =
    [Filter::All, Filter::Favorites, Filter::Otp, Filter::ApiKeys];

impl Filter {
    pub(crate) fn from_id(id: &str) -> Self {
        match id {
            "favorites" => Self::Favorites,
            "otp" => Self::Otp,
            "api-keys" => Self::ApiKeys,
            _ => id
                .strip_prefix(TAG_PREFIX)
                .map_or(Self::All, |tag| Self::Tag(tag.to_owned())),
        }
    }

    pub(crate) fn id(&self) -> String {
        match self {
            Self::All => "all".to_owned(),
            Self::Favorites => "favorites".to_owned(),
            Self::Otp => "otp".to_owned(),
            Self::ApiKeys => "api-keys".to_owned(),
            Self::Tag(tag) => format!("{TAG_PREFIX}{tag}"),
        }
    }

    pub(crate) fn title(&self) -> String {
        match self {
            Self::All => text::ALL.to_owned(),
            Self::Favorites => text::FAVORITES.to_owned(),
            Self::Otp => text::OTP.to_owned(),
            Self::ApiKeys => "API keys".to_owned(),
            Self::Tag(tag) => tag.clone(),
        }
    }

    fn includes(&self, item: &Item) -> bool {
        match self {
            Self::All => true,
            Self::Favorites => item.favorite,
            Self::Otp => !item.otp.trim().is_empty(),
            Self::ApiKeys => item.kind == ItemKind::ApiKey,
            Self::Tag(tag) => item.tags.iter().any(|item_tag| item_tag == tag),
        }
    }
}

pub(crate) mod text {
    pub(crate) const ALL: &str = "All items";
    pub(crate) const FAVORITES: &str = "Favorites";
    pub(crate) const OTP: &str = "One-time codes";
    pub(crate) const NO_TAG: &str = "No tag";
}

fn contains_folded(field: &str, query: &str) -> bool {
    field.to_lowercase().contains(query)
}

fn found(item: &Item, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    contains_folded(&item.title, &query)
        || (item.kind == ItemKind::ApiKey && contains_folded(&item.api_key.service, &query))
        || (item.kind == ItemKind::BankCard && card::suffix(&item.card.number).contains(&query))
        || contains_folded(&item.username, &query)
        || contains_folded(&item.url, &query)
        || contains_folded(&item.notes, &query)
        || item.tags.iter().any(|tag| contains_folded(tag, &query))
}

fn shown<'a>(items: &'a [Item], filter: &Filter, query: &str) -> Vec<&'a Item> {
    let mut shown: Vec<&Item> = items
        .iter()
        .filter(|item| filter.includes(item) && found(item, query))
        .collect();
    shown.sort_by_cached_key(|item| (item.title.to_lowercase(), item.id));
    shown
}

/// Returns the IDs of the items in the list, ordered by title.
pub(crate) fn visible(items: &[Item], filter: &Filter, query: &str) -> Vec<ItemId> {
    shown(items, filter, query)
        .into_iter()
        .map(|item| item.id)
        .collect()
}

pub(crate) fn api_keys(
    items: &[Item],
    query: &str,
    sort: ApiSort,
    descending: bool,
) -> Vec<ItemId> {
    let mut keys = shown(items, &Filter::ApiKeys, query);
    match sort {
        ApiSort::Title => {}
        ApiSort::Service => keys.sort_by_cached_key(|item| item.api_key.service.to_lowercase()),
        ApiSort::Expiry => keys.sort_by(|a, b| {
            let (a, b) = (&a.api_key.expiry, &b.api_key.expiry);
            a.is_empty()
                .cmp(&b.is_empty())
                .then_with(|| if descending { b.cmp(a) } else { a.cmp(b) })
        }),
    }
    if descending && sort != ApiSort::Expiry {
        keys.reverse();
    }
    keys.into_iter().map(|item| item.id).collect()
}

pub(crate) struct Group {
    pub(crate) label: String,
    pub(crate) ids: Vec<ItemId>,
}

/// Splits the list into groups. The favorites come first, then the tags by name, then the items
/// without a tag. Each item is in one group. An item with two or more tags is in the group of its
/// first tag.
pub(crate) fn groups(items: &[Item], filter: &Filter, query: &str) -> Vec<Group> {
    let mut groups: Vec<(u8, String, Vec<ItemId>)> = Vec::new();
    for item in shown(items, filter, query) {
        let (rank, label) = if item.favorite {
            (0, text::FAVORITES)
        } else if let Some(tag) = item.tags.first() {
            (1, tag.as_str())
        } else {
            (2, text::NO_TAG)
        };
        let known = groups
            .iter_mut()
            .find(|(known_rank, known_label, _)| *known_rank == rank && known_label == label);
        match known {
            Some((_, _, ids)) => ids.push(item.id),
            None => groups.push((rank, label.to_owned(), vec![item.id])),
        }
    }
    groups.sort_by_cached_key(|(rank, label, _)| (*rank, label.to_lowercase()));
    groups
        .into_iter()
        .map(|(_, label, ids)| Group { label, ids })
        .collect()
}

pub(crate) fn sections(items: &[Item]) -> Vec<(Filter, usize)> {
    SECTIONS
        .into_iter()
        .map(|filter| {
            let count = items.iter().filter(|item| filter.includes(item)).count();
            (filter, count)
        })
        .collect()
}

/// The tags of the vault with their counts, ordered by name.
pub(crate) fn tags(items: &[Item]) -> Vec<(String, usize)> {
    let mut counts: Vec<(String, usize)> = Vec::new();
    for tag in items.iter().flat_map(|item| &item.tags) {
        match counts.iter_mut().find(|(name, _)| name == tag) {
            Some((_, count)) => *count += 1,
            None => counts.push((tag.clone(), 1)),
        }
    }
    counts.sort_by_cached_key(|(name, _)| name.to_lowercase());
    counts
}

/// Splits the tag field at commas. Each tag occurs once, and the function drops an empty tag.
pub(crate) fn parse_tags(text: &str) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for tag in text.split(',').map(str::trim).filter(|tag| !tag.is_empty()) {
        if !tags.iter().any(|known| known == tag) {
            tags.push(tag.to_owned());
        }
    }
    tags
}

/// The host part of a website address, for example `mail.example.com`.
pub(crate) fn host(url: &str) -> &str {
    let rest = url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let host = rest.get(..end).unwrap_or(rest);
    host.rsplit_once('@').map_or(host, |(_, host)| host)
}

pub(crate) fn subtitle(item: &Item) -> String {
    if item.kind == ItemKind::ApiKey {
        item.api_key.service.clone()
    } else if item.kind == ItemKind::BankCard {
        format!("•••• {}", card::suffix(&item.card.number))
    } else if item.username.is_empty() {
        host(&item.url).to_owned()
    } else {
        item.username.clone()
    }
}

/// The letter on the tile of a row.
pub(crate) fn letter(title: &str) -> String {
    title
        .chars()
        .find(|character| character.is_alphanumeric())
        .map_or_else(String::new, |character| character.to_uppercase().collect())
}

/// Splits a code in two halves for easy reading: `123 456`.
pub(crate) fn format_code(code: &str) -> String {
    let middle = code.len() / 2;
    match (code.get(..middle), code.get(middle..)) {
        (Some(first), Some(second)) if code.len() >= 6 => format!("{first} {second}"),
        _ => code.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str, tags: &[&str], favorite: bool) -> Item {
        let mut item = Item::default();
        // Each test item needs its own ID: the test finds the titles by the IDs.
        let hex: String = title.bytes().map(|byte| format!("{byte:02x}")).collect();
        item.id = ItemId::from_hex(&format!("{hex:0<32}")).unwrap_or_default();
        item.title = title.to_owned();
        item.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        item.favorite = favorite;
        item
    }

    #[test]
    fn filter_id_reverses() {
        for filter in [
            Filter::All,
            Filter::Favorites,
            Filter::Otp,
            Filter::ApiKeys,
            Filter::Tag("work".into()),
        ] {
            assert_eq!(Filter::from_id(&filter.id()), filter);
        }
    }

    #[test]
    fn api_keys_sort_by_calendar_date_and_leave_undated_items_last() {
        let key = |title, service: &str, expiry: &str| {
            let mut item = item(title, &[], false);
            item.kind = ItemKind::ApiKey;
            item.api_key.service = service.into();
            item.api_key.expiry = expiry.into();
            item.api_key.value = "demo_token".into();
            item
        };
        let items = [
            key("Bot", "GitHub", "2029-01-01"),
            key("Email", "Resend", ""),
            key("Map", "Mapbox", "2028-12-31"),
            item("Login", &[], false),
        ];
        let [bot, email, map, _] = items.each_ref().map(|item| item.id);
        assert_eq!(
            api_keys(&items, "", ApiSort::Expiry, false),
            [map, bot, email]
        );
        assert_eq!(
            api_keys(&items, "", ApiSort::Expiry, true),
            [bot, map, email]
        );
        assert_eq!(
            api_keys(&items, "", ApiSort::Title, false),
            [bot, email, map]
        );
        assert_eq!(
            api_keys(&items, "", ApiSort::Service, true),
            [email, map, bot]
        );
        assert_eq!(api_keys(&items, "gitHub", ApiSort::Expiry, false), [bot]);
        assert!(api_keys(&items, "demo_token", ApiSort::Expiry, false).is_empty());
        assert!(sections(&items).contains(&(Filter::ApiKeys, 3)));
    }

    #[test]
    fn visible_orders_by_title_and_applies_the_search() {
        let items = [
            item("mail", &["work"], false),
            item("Bank", &[], true),
            item("chat", &["work"], false),
        ];
        let titles = |ids: Vec<ItemId>| -> Vec<String> {
            ids.iter()
                .map(|id| {
                    items
                        .iter()
                        .find(|item| item.id == *id)
                        .map_or_else(String::new, |item| item.title.clone())
                })
                .collect()
        };
        assert_eq!(
            titles(visible(&items, &Filter::All, "")),
            ["Bank", "chat", "mail"]
        );
        assert_eq!(titles(visible(&items, &Filter::All, "  MA ")), ["mail"]);
        assert_eq!(titles(visible(&items, &Filter::Favorites, "")), ["Bank"]);
        assert_eq!(
            titles(visible(&items, &Filter::Tag("work".into()), "")),
            ["chat", "mail"]
        );
    }

    #[test]
    fn groups_put_the_favorites_first_and_the_untagged_items_last() {
        let items = [
            item("mail", &["work", "home"], false),
            item("notes", &[], false),
            item("Bank", &["work"], true),
            item("chat", &["Fun"], false),
            item("code", &["work"], false),
        ];
        let title = |id: &ItemId| {
            items
                .iter()
                .find(|item| item.id == *id)
                .map_or_else(String::new, |item| item.title.clone())
        };
        let groups: Vec<(String, Vec<String>)> = groups(&items, &Filter::All, "")
            .iter()
            .map(|group| (group.label.clone(), group.ids.iter().map(title).collect()))
            .collect();
        assert_eq!(
            groups,
            [
                ("Favorites".to_owned(), vec!["Bank".to_owned()]),
                ("Fun".to_owned(), vec!["chat".to_owned()]),
                (
                    "work".to_owned(),
                    vec!["code".to_owned(), "mail".to_owned()]
                ),
                ("No tag".to_owned(), vec!["notes".to_owned()]),
            ]
        );
    }

    #[test]
    fn tags_count_each_tag() {
        let items = [
            item("a", &["work", "mail"], false),
            item("b", &["Work", "work"], false),
        ];
        assert_eq!(
            tags(&items),
            [
                ("mail".to_owned(), 1),
                ("work".to_owned(), 2),
                ("Work".to_owned(), 1)
            ]
        );
    }

    #[test]
    fn parse_tags_drops_empty_and_repeated_tags() {
        assert_eq!(parse_tags(" work, ,mail,work "), ["work", "mail"]);
    }

    #[test]
    fn host_takes_the_host_of_a_url() {
        assert_eq!(
            host("https://user@mail.example.com/inbox?x=1"),
            "mail.example.com"
        );
        assert_eq!(host("example.com"), "example.com");
    }

    #[test]
    fn letter_and_code_texts() {
        assert_eq!(letter("  élan"), "É");
        assert_eq!(letter(""), "");
        assert_eq!(format_code("123456"), "123 456");
        assert_eq!(format_code("12345678"), "1234 5678");
    }
}
