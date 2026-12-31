use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::codec::{Reader, put_u16, put_u32};
use crate::crypto::{self, CryptoError};

/// The ID of an item: 16 random bytes.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Zeroize)]
pub struct ItemId([u8; 16]);

impl ItemId {
    pub(crate) const NONE: Self = Self([0; 16]);

    pub(crate) fn random() -> Result<Self, CryptoError> {
        crypto::random().map(Self)
    }

    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The ID as 32 lowercase hexadecimal digits.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub fn from_hex(text: &str) -> Option<Self> {
        let mut bytes = [0; 16];
        if text.len() != 32 {
            return None;
        }
        let (pairs, _) = text.as_bytes().as_chunks::<2>();
        for (byte, pair) in bytes.iter_mut().zip(pairs) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

impl fmt::Debug for ItemId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

/// A field that the user adds to an item. The UI name is "extra field".
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    /// The UI shows the value only on request.
    pub hidden: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ItemKind {
    #[default]
    Login,
    SshKey,
    BankCard,
    ApiKey,
}

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ApiKey {
    pub service: String,
    pub value: String,
    /// Sepal marks the key as expired after this local date (YYYY-MM-DD).
    /// An empty string means no expiry date.
    pub expiry: String,
}

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BankCard {
    pub number: String,
    pub holder: String,
    pub expiry: String,
    pub cvv: String,
}

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub id: ItemId,
    /// The revision increases at each change. The manifest keeps the revision of each item.
    pub revision: u64,
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub username: String,
    /// The passphrase of the private key in an SSH key item.
    pub password: String,
    pub url: String,
    pub notes: String,
    /// An `otpauth://` URI or a Base32 secret.
    pub otp: String,
    pub tags: Vec<String>,
    pub fields: Vec<CustomField>,
    pub favorite: bool,
    /// Unix time in seconds.
    pub created: i64,
    /// Unix time in seconds.
    pub modified: i64,
    /// The bytes of a private key file. Sepal never changes them, so an export gives the same file.
    pub private_key: Vec<u8>,
    /// One line in the OpenSSH format. It has the key type, the key in Base64 and an optional
    /// comment.
    pub public_key: String,
    pub card: BankCard,
    pub api_key: ApiKey,
    unknown: Vec<UnknownField>,
}

/// A field of a newer version of Sepal. The item keeps it and writes it again.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct UnknownField {
    tag: u16,
    value: Vec<u8>,
}

impl fmt::Debug for Item {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Item")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ItemError {
    #[error("the field with tag {0} has a wrong length")]
    Length(u16),
    #[error("the field with tag {0} is not UTF-8 text")]
    Text(u16),
    #[error("a field is longer than the format allows")]
    TooLong,
}

mod tag {
    pub(super) const TITLE: u16 = 1;
    pub(super) const USERNAME: u16 = 2;
    pub(super) const PASSWORD: u16 = 3;
    pub(super) const URL: u16 = 4;
    pub(super) const NOTES: u16 = 5;
    pub(super) const OTP: u16 = 6;
    pub(super) const TAG: u16 = 7;
    pub(super) const FIELD: u16 = 8;
    pub(super) const FAVORITE: u16 = 9;
    pub(super) const CREATED: u16 = 10;
    pub(super) const MODIFIED: u16 = 11;
    pub(super) const KIND: u16 = 12;
    pub(super) const PRIVATE_KEY: u16 = 13;
    pub(super) const PUBLIC_KEY: u16 = 14;
    pub(super) const CARD_NUMBER: u16 = 15;
    pub(super) const CARD_HOLDER: u16 = 16;
    pub(super) const CARD_EXPIRY: u16 = 17;
    pub(super) const CARD_CVV: u16 = 18;
    pub(super) const API_SERVICE: u16 = 19;
    pub(super) const API_VALUE: u16 = 20;
    pub(super) const API_EXPIRY: u16 = 21;

    pub(super) const FIELD_NAME: u16 = 1;
    pub(super) const FIELD_VALUE: u16 = 2;
    pub(super) const FIELD_HIDDEN: u16 = 3;

    pub(super) const KIND_SSH_KEY: u8 = 1;
    pub(super) const KIND_BANK_CARD: u8 = 2;
    pub(super) const KIND_API_KEY: u8 = 3;
}

/// The length of a field head in bytes. The head has the tag (2 bytes) and the length (4 bytes).
const FIELD_HEAD: usize = 6;

/// Writes into a buffer with the final capacity. A buffer that grows leaves copies of the
/// secrets in freed memory.
struct Fields {
    out: Zeroizing<Vec<u8>>,
}

impl Fields {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            out: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    fn put(&mut self, tag: u16, value: &[u8]) -> Result<(), ItemError> {
        let len = u32::try_from(value.len()).map_err(|_| ItemError::TooLong)?;
        put_u16(&mut self.out, tag);
        put_u32(&mut self.out, len);
        self.out.extend_from_slice(value);
        Ok(())
    }

    fn put_text(&mut self, tag: u16, value: &str) -> Result<(), ItemError> {
        if value.is_empty() {
            return Ok(());
        }
        self.put(tag, value.as_bytes())
    }
}

fn text_size(value: &str) -> usize {
    if value.is_empty() {
        0
    } else {
        FIELD_HEAD + value.len()
    }
}

impl CustomField {
    fn encoded_len(&self) -> usize {
        text_size(&self.name) + text_size(&self.value) + FIELD_HEAD + 1
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ItemError> {
        let mut fields = Fields::with_capacity(self.encoded_len());
        fields.put_text(tag::FIELD_NAME, &self.name)?;
        fields.put_text(tag::FIELD_VALUE, &self.value)?;
        fields.put(tag::FIELD_HIDDEN, &[u8::from(self.hidden)])?;
        Ok(fields.out)
    }

    fn decode(data: &[u8]) -> Result<Self, ItemError> {
        let mut field = Self::default();
        for_each_field(data, |tag, value| {
            match tag {
                tag::FIELD_NAME => field.name = text(tag, value)?,
                tag::FIELD_VALUE => field.value = text(tag, value)?,
                tag::FIELD_HIDDEN => field.hidden = flag(tag, value)?,
                // A custom field drops a tag that is unknown to this version. The item keeps the
                // unknown tags of its own level.
                _ => {}
            }
            Ok(())
        })?;
        Ok(field)
    }
}

impl Item {
    fn encoded_len(&self) -> usize {
        let texts = [
            &self.title,
            &self.username,
            &self.password,
            &self.url,
            &self.notes,
            &self.otp,
            &self.card.number,
            &self.card.holder,
            &self.card.expiry,
            &self.card.cvv,
            &self.api_key.service,
            &self.api_key.value,
            &self.api_key.expiry,
        ];
        let tags: usize = self.tags.iter().map(|value| text_size(value)).sum();
        let fields: usize = self
            .fields
            .iter()
            .map(|field| FIELD_HEAD + field.encoded_len())
            .sum();
        let unknown: usize = self
            .unknown
            .iter()
            .map(|field| FIELD_HEAD + field.value.len())
            .sum();
        let kind = match self.kind {
            ItemKind::Login => 0,
            ItemKind::SshKey | ItemKind::BankCard | ItemKind::ApiKey => FIELD_HEAD + 1,
        };
        let private_key = if self.private_key.is_empty() {
            0
        } else {
            FIELD_HEAD + self.private_key.len()
        };
        texts.iter().map(|value| text_size(value)).sum::<usize>()
            + tags
            + fields
            + unknown
            + (FIELD_HEAD + 1)
            + 2 * (FIELD_HEAD + 8)
            + kind
            + private_key
            + text_size(&self.public_key)
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ItemError> {
        let mut fields = Fields::with_capacity(self.encoded_len());
        fields.put_text(tag::TITLE, &self.title)?;
        fields.put_text(tag::USERNAME, &self.username)?;
        fields.put_text(tag::PASSWORD, &self.password)?;
        fields.put_text(tag::URL, &self.url)?;
        fields.put_text(tag::NOTES, &self.notes)?;
        fields.put_text(tag::OTP, &self.otp)?;
        for value in &self.tags {
            fields.put_text(tag::TAG, value)?;
        }
        for field in &self.fields {
            fields.put(tag::FIELD, &field.encode()?)?;
        }
        fields.put(tag::FAVORITE, &[u8::from(self.favorite)])?;
        fields.put(tag::CREATED, &self.created.to_le_bytes())?;
        fields.put(tag::MODIFIED, &self.modified.to_le_bytes())?;
        match self.kind {
            ItemKind::Login => {}
            ItemKind::SshKey => fields.put(tag::KIND, &[tag::KIND_SSH_KEY])?,
            ItemKind::BankCard => fields.put(tag::KIND, &[tag::KIND_BANK_CARD])?,
            ItemKind::ApiKey => fields.put(tag::KIND, &[tag::KIND_API_KEY])?,
        }
        if !self.private_key.is_empty() {
            fields.put(tag::PRIVATE_KEY, &self.private_key)?;
        }
        fields.put_text(tag::PUBLIC_KEY, &self.public_key)?;
        fields.put_text(tag::CARD_NUMBER, &self.card.number)?;
        fields.put_text(tag::CARD_HOLDER, &self.card.holder)?;
        fields.put_text(tag::CARD_EXPIRY, &self.card.expiry)?;
        fields.put_text(tag::CARD_CVV, &self.card.cvv)?;
        fields.put_text(tag::API_SERVICE, &self.api_key.service)?;
        fields.put_text(tag::API_VALUE, &self.api_key.value)?;
        fields.put_text(tag::API_EXPIRY, &self.api_key.expiry)?;
        for field in &self.unknown {
            fields.put(field.tag, &field.value)?;
        }
        Ok(fields.out)
    }

    pub(crate) fn decode(id: ItemId, revision: u64, data: &[u8]) -> Result<Self, ItemError> {
        let mut item = Self::default();
        item.id = id;
        item.revision = revision;
        for_each_field(data, |tag, value| item.read_field(tag, value))?;
        Ok(item)
    }

    fn read_field(&mut self, tag: u16, value: &[u8]) -> Result<(), ItemError> {
        match tag {
            tag::TITLE => self.title = text(tag, value)?,
            tag::USERNAME => self.username = text(tag, value)?,
            tag::PASSWORD => self.password = text(tag, value)?,
            tag::URL => self.url = text(tag, value)?,
            tag::NOTES => self.notes = text(tag, value)?,
            tag::OTP => self.otp = text(tag, value)?,
            tag::TAG => self.tags.push(text(tag, value)?),
            tag::FIELD => self.fields.push(CustomField::decode(value)?),
            tag::FAVORITE => self.favorite = flag(tag, value)?,
            tag::CREATED => self.created = time(tag, value)?,
            tag::MODIFIED => self.modified = time(tag, value)?,
            tag::KIND if value == [tag::KIND_SSH_KEY] => self.kind = ItemKind::SshKey,
            tag::KIND if value == [tag::KIND_BANK_CARD] => self.kind = ItemKind::BankCard,
            tag::KIND if value == [tag::KIND_API_KEY] => self.kind = ItemKind::ApiKey,
            tag::API_SERVICE => self.api_key.service = text(tag, value)?,
            tag::API_VALUE => self.api_key.value = text(tag, value)?,
            tag::API_EXPIRY => self.api_key.expiry = text(tag, value)?,
            tag::CARD_NUMBER => self.card.number = text(tag, value)?,
            tag::CARD_HOLDER => self.card.holder = text(tag, value)?,
            tag::CARD_EXPIRY => self.card.expiry = text(tag, value)?,
            tag::CARD_CVV => self.card.cvv = text(tag, value)?,
            tag::PRIVATE_KEY => self.private_key = value.to_vec(),
            tag::PUBLIC_KEY => self.public_key = text(tag, value)?,
            // An unknown tag stays in the item as an unknown field. A kind of a newer version of
            // Sepal also stays as an unknown field.
            _ => self.unknown.push(UnknownField {
                tag,
                value: value.to_vec(),
            }),
        }
        Ok(())
    }
}

fn for_each_field(
    data: &[u8],
    mut visit: impl FnMut(u16, &[u8]) -> Result<(), ItemError>,
) -> Result<(), ItemError> {
    let mut reader = Reader::new(data);
    while !reader.is_empty() {
        let tag = reader.u16().ok_or(ItemError::Length(0))?;
        let len = reader.u32().ok_or(ItemError::Length(tag))?;
        let len = usize::try_from(len).map_err(|_| ItemError::Length(tag))?;
        let value = reader.take(len).ok_or(ItemError::Length(tag))?;
        visit(tag, value)?;
    }
    Ok(())
}

fn text(tag: u16, value: &[u8]) -> Result<String, ItemError> {
    std::str::from_utf8(value)
        .map(str::to_owned)
        .map_err(|_| ItemError::Text(tag))
}

fn flag(tag: u16, value: &[u8]) -> Result<bool, ItemError> {
    match value {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(ItemError::Length(tag)),
    }
}

fn time(tag: u16, value: &[u8]) -> Result<i64, ItemError> {
    value
        .try_into()
        .map(i64::from_le_bytes)
        .map_err(|_| ItemError::Length(tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Item {
        Item {
            id: ItemId::from_bytes([7; 16]),
            revision: 3,
            kind: ItemKind::Login,
            title: "Mail".into(),
            username: "user@example.com".into(),
            password: "correct horse".into(),
            url: "https://mail.example.com".into(),
            notes: "line 1\nline 2".into(),
            otp: "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP".into(),
            tags: vec!["work".into(), "mail".into()],
            fields: vec![CustomField {
                name: "PIN".into(),
                value: "1234".into(),
                hidden: true,
            }],
            favorite: true,
            created: 1_764_000_000,
            modified: 1_764_500_000,
            private_key: Vec::new(),
            public_key: String::new(),
            card: BankCard::default(),
            api_key: ApiKey::default(),
            unknown: Vec::new(),
        }
    }

    /// The private key has each byte value, so it is not UTF-8 text.
    fn ssh_key_sample() -> Item {
        let mut item = sample();
        item.kind = ItemKind::SshKey;
        item.private_key = (0..=u8::MAX).cycle().take(3400).collect();
        item.public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@example".into();
        item
    }

    fn card_sample(cvv: &str) -> Item {
        let mut item = Item::default();
        item.kind = ItemKind::BankCard;
        item.title = "Everyday".into();
        item.card = BankCard {
            number: "0012345678901234".into(),
            holder: "Anna Lake".into(),
            expiry: "09/29".into(),
            cvv: cvv.into(),
        };
        item
    }

    #[test]
    fn decode_reverses_encode() {
        for item in [
            sample(),
            ssh_key_sample(),
            card_sample("001"),
            card_sample(""),
        ] {
            let data = item.encode().unwrap();
            assert_eq!(Item::decode(item.id, item.revision, &data).unwrap(), item);
        }
    }

    #[test]
    fn encode_does_not_grow_the_buffer() {
        for item in [
            sample(),
            ssh_key_sample(),
            card_sample("0012"),
            card_sample(""),
        ] {
            let data = item.encode().unwrap();
            assert_eq!(data.len(), data.capacity());
        }
    }

    #[test]
    fn api_keys_keep_the_secret_and_optional_date_in_the_encrypted_item() {
        let mut vault =
            crate::Vault::create("Test", b"test password", crate::KdfParams::TEST).unwrap();
        let mut item = Item::default();
        item.kind = ItemKind::ApiKey;
        item.title = "Build bot".into();
        item.api_key = ApiKey {
            service: "Build service".into(),
            value: " 000demo_key+A/B== ".into(),
            expiry: "2028-02-29".into(),
        };
        let data = item.encode().unwrap();
        assert_eq!(data.len(), data.capacity());
        assert_eq!(Item::decode(item.id, item.revision, &data).unwrap(), item);
        let dated = vault.add(item.clone()).unwrap();
        item.api_key.expiry.clear();
        let undated = vault.add(item.clone()).unwrap();
        let file = vault.to_file_bytes().unwrap();
        let secret = item.api_key.value.as_bytes();
        assert!(!file.windows(secret.len()).any(|part| part == secret));
        let opened = crate::Vault::open(&file, b"test password").unwrap();
        assert!(opened.report.is_clean());
        let saved = opened.vault.item(dated).unwrap();
        assert_eq!(saved.kind, ItemKind::ApiKey);
        assert!(saved.password.is_empty());
        assert_eq!(saved.api_key.expiry, "2028-02-29");
        assert!(saved.api_key.value == item.api_key.value);
        assert!(opened.vault.item(undated).unwrap().api_key == item.api_key);
    }

    #[test]
    fn bank_card_survives_an_encrypted_save_and_reopen() {
        let mut vault =
            crate::Vault::create("Test", b"test password", crate::KdfParams::TEST).unwrap();
        let card = card_sample("001");
        let id = vault.add(card.clone()).unwrap();
        let file = vault.to_file_bytes().unwrap();
        assert!(
            !file
                .windows(card.card.number.len())
                .any(|part| part == card.card.number.as_bytes())
        );
        assert!(crate::Vault::open(&file, b"wrong password").is_err());
        let opened = crate::Vault::open(&file, b"test password").unwrap();
        assert!(opened.report.is_clean());
        let saved = opened.vault.item(id).unwrap();
        assert_eq!(saved.kind, ItemKind::BankCard);
        assert!(saved.card == card.card);
    }

    #[test]
    fn decode_keeps_a_kind_of_a_newer_version() {
        let mut data = sample().encode().unwrap().to_vec();
        data.extend_from_slice(&[12, 0, 1, 0, 0, 0, 9]);
        let item = Item::decode(ItemId::NONE, 1, &data).unwrap();
        assert_eq!(item.kind, ItemKind::Login);
        assert_eq!(item.encode().unwrap().as_slice(), data.as_slice());
    }

    #[test]
    fn decode_keeps_unknown_fields() {
        let mut data = sample().encode().unwrap().to_vec();
        data.extend_from_slice(&[0x10, 0x27, 3, 0, 0, 0, b'n', b'e', b'w']);
        let item = Item::decode(ItemId::NONE, 1, &data).unwrap();
        assert_eq!(item.encode().unwrap().as_slice(), data.as_slice());
    }

    #[test]
    fn decode_rejects_a_cut_field() {
        let data = sample().encode().unwrap();
        let cut = data.get(..data.len() - 3).unwrap();
        assert_eq!(
            Item::decode(ItemId::NONE, 1, cut),
            Err(ItemError::Length(tag::MODIFIED))
        );
    }

    #[test]
    fn hex_form_of_the_id_reverses() {
        let id = ItemId::from_bytes([0xab; 16]);
        assert_eq!(ItemId::from_hex(&id.to_hex()), Some(id));
        assert_eq!(ItemId::from_hex("zz"), None);
    }
}
