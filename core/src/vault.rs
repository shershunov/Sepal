use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use crate::codec::{Reader, put_u16, put_u32, put_u64};
use crate::crypto::{self, CryptoError, KdfParams, Key, NONCE_LEN, SALT_LEN};
use crate::frame::{self, Frame, Kind};
use crate::header::{self, Header, KeySlot};
use crate::item::{Item, ItemError, ItemId};
use crate::stripe::{self, Layout, StripeError};

const FRAME_DOMAIN: &[u8] = b"sepal frame";
const META_NAME: u16 = 1;
const MANIFEST_ENTRY_LEN: usize = 16 + 8;

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(0);

/// An open vault. The data-encryption key stays in memory until the program drops the vault.
pub struct Vault {
    id: [u8; 16],
    /// Each `Vault` value of the process has a different number, also when the program opens the
    /// same file again. A change of the master password applies only to the value that started it.
    instance: u64,
    generation: u64,
    name: String,
    items: Vec<Item>,
    key: Key,
    slots: Vec<KeySlot>,
    meta_unknown: Vec<u8>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Vault")
            .field("generation", &self.generation)
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Opened {
    pub vault: Vault,
    pub report: DamageReport,
}

/// The damage in a vault file. All counts are zero for a file without damage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamageReport {
    /// The header copies that are not intact, from 0 to 2.
    pub damaged_header_copies: u8,
    /// The shards with a wrong CRC or outside the file.
    pub damaged_shards: usize,
    /// The damaged data shards that the parity restored.
    pub restored_shards: usize,
    /// The stripes with more damage than parity. Data in them can be lost.
    pub lost_stripes: usize,
    /// The frames that the reader could not read or decrypt, and the sync markers without a
    /// valid frame head.
    pub damaged_frames: usize,
    /// The items in the manifest that the reader did not find.
    pub missing_items: usize,
    /// The items with an older revision than the manifest gives.
    pub old_items: usize,
    /// Both copies of the manifest are lost. The reader cannot find missing items.
    pub manifest_lost: bool,
}

impl DamageReport {
    pub fn is_clean(&self) -> bool {
        *self == Self::default()
    }

    /// Returns true if the reader lost no data. The file can still have damage that the parity
    /// or the second header copy repaired.
    pub const fn is_fully_restored(&self) -> bool {
        self.lost_stripes == 0
            && self.damaged_frames == 0
            && self.missing_items == 0
            && self.old_items == 0
            && !self.manifest_lost
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenError {
    #[error("the file is not a Sepal vault")]
    NotVault,
    #[error("the file has format version {0}, and this program reads only version 1")]
    UnsupportedVersion(u16),
    #[error("the password is wrong")]
    WrongPassword,
    #[error("both header copies are damaged, or the password is wrong")]
    HeaderDamaged,
    #[error("the key derivation parameters of the file are not supported")]
    UnsupportedKdf,
    #[error("the random number generator of the system failed")]
    Random,
    #[error("the key derivation failed, for example without sufficient memory")]
    Kdf,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VaultError {
    #[error("the random number generator of the system failed")]
    Random,
    #[error("the key derivation parameters are not supported")]
    UnsupportedKdf,
    #[error("the key derivation failed")]
    Kdf,
    #[error("the vault is too large for the file format")]
    TooLarge,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RekeyError {
    #[error("the current master password is wrong")]
    WrongPassword,
    /// The keys are from another `Vault` value, or the key slots changed after the change started.
    #[error("the keys are for another open vault or for other key slots")]
    Expired,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// The Argon2 part of a master password change. It has no key of the vault, so the caller can run
/// it on a different thread. `Vault::finish_rekey` then checks the current password and makes a
/// new data-encryption key for the new password.
pub struct RekeyJob {
    instance: u64,
    slots: Vec<KeySlot>,
    kdf: KdfParams,
}

impl RekeyJob {
    /// Derives a key from the current password for each key slot. Also derives a key from the new
    /// password for the new slot. Argon2 runs once for each slot and one more time with the new
    /// cost.
    pub fn run(self, current: &[u8], new: &[u8]) -> RekeyKeys {
        let current_keys = self
            .slots
            .iter()
            .map(|slot| crypto::derive_key(current, &slot.salt, slot.kdf))
            .collect();
        let new_key = crypto::random()
            .and_then(|salt| crypto::derive_key(new, &salt, self.kdf).map(|key| (salt, key)));
        RekeyKeys {
            instance: self.instance,
            slots: self.slots,
            current: current_keys,
            new: new_key,
            kdf: self.kdf,
        }
    }
}

/// The keys from the two passwords of a change. Each key clears its memory on drop.
pub struct RekeyKeys {
    instance: u64,
    /// The key slots of the vault at the start of the change.
    slots: Vec<KeySlot>,
    /// A key from the current password for each slot, in the order of `slots`.
    current: Vec<Result<Key, CryptoError>>,
    /// The salt and the key of the new slot.
    new: Result<([u8; SALT_LEN], Key), CryptoError>,
    kdf: KdfParams,
}

/// Checks the result of the unlock with the current password of a change. If Argon2 gets no
/// memory, the error is not a wrong password.
fn check_current(result: Result<Key, CryptoError>, key: &Key) -> Result<(), RekeyError> {
    match result {
        Ok(found) if *found == **key => Ok(()),
        Ok(_) | Err(CryptoError::Authentication) => Err(RekeyError::WrongPassword),
        Err(error) => Err(RekeyError::Vault(error.into())),
    }
}

impl From<CryptoError> for VaultError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::UnsupportedKdf => Self::UnsupportedKdf,
            CryptoError::Kdf => Self::Kdf,
            // `seal` reports a failed encryption as `Authentication`. The encryption fails only
            // for data of more than 256 GiB, which a vault cannot have.
            CryptoError::Random | CryptoError::Authentication => Self::Random,
        }
    }
}

impl From<ItemError> for VaultError {
    fn from(_: ItemError) -> Self {
        Self::TooLarge
    }
}

impl From<StripeError> for VaultError {
    fn from(_: StripeError) -> Self {
        Self::TooLarge
    }
}

impl From<frame::TooLong> for VaultError {
    fn from(_: frame::TooLong) -> Self {
        Self::TooLarge
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or(0)
}

fn frame_aad(vault_id: &[u8; 16], kind: Kind, id: &ItemId, revision: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FRAME_DOMAIN.len() + 16 + 1 + 16 + 8);
    aad.extend_from_slice(FRAME_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.push(kind as u8);
    aad.extend_from_slice(id.as_bytes());
    put_u64(&mut aad, revision);
    aad
}

fn wrap_key(
    vault_id: &[u8; 16],
    key: &Key,
    password: &[u8],
    kdf: KdfParams,
) -> Result<KeySlot, VaultError> {
    let salt = crypto::random()?;
    let password_key = crypto::derive_key(password, &salt, kdf)?;
    seal_key(vault_id, key, &password_key, salt, kdf)
}

/// Encrypts the data-encryption key with a key from a master password.
fn seal_key(
    vault_id: &[u8; 16],
    key: &Key,
    password_key: &Key,
    salt: [u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<KeySlot, VaultError> {
    let mut slot = KeySlot {
        kdf,
        salt,
        nonce: [0; NONCE_LEN],
        wrapped: [0; crypto::KEY_LEN + crypto::TAG_LEN],
    };
    let (nonce, wrapped) = crypto::seal(password_key, &slot.aad(vault_id), key.as_ref())?;
    slot.nonce = nonce;
    // The wrapped key always has `KEY_LEN + TAG_LEN` bytes, so this error cannot occur.
    slot.wrapped = wrapped.try_into().map_err(|_| VaultError::Kdf)?;
    Ok(slot)
}

/// Returns the data-encryption key if the key from a master password opens the slot.
fn open_slot(vault_id: &[u8; 16], slot: &KeySlot, password_key: &Key) -> Option<Key> {
    let plain = crypto::open(
        password_key,
        &slot.nonce,
        &slot.aad(vault_id),
        &slot.wrapped,
    )
    .ok()?;
    let mut key = Zeroizing::new([0; crypto::KEY_LEN]);
    if plain.len() != key.len() {
        return None;
    }
    key.copy_from_slice(&plain);
    Some(key)
}

/// Returns the data-encryption key from the first slot that the password opens.
fn unlock(vault_id: &[u8; 16], slots: &[KeySlot], password: &[u8]) -> Result<Key, CryptoError> {
    let mut last_error = CryptoError::Authentication;
    for slot in slots {
        match crypto::derive_key(password, &slot.salt, slot.kdf) {
            Ok(password_key) => {
                if let Some(key) = open_slot(vault_id, slot, &password_key) {
                    return Ok(key);
                }
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// `password_keys` has one entry for each slot, in the same order. Returns the data-encryption key
/// from the first slot that opens with its key.
fn unlock_with_keys(
    vault_id: &[u8; 16],
    slots: &[KeySlot],
    password_keys: &[Result<Key, CryptoError>],
) -> Result<Key, CryptoError> {
    let mut last_error = CryptoError::Authentication;
    for (slot, password_key) in slots.iter().zip(password_keys) {
        match password_key {
            Ok(password_key) => {
                if let Some(key) = open_slot(vault_id, slot, password_key) {
                    return Ok(key);
                }
            }
            Err(error) => last_error = error.clone(),
        }
    }
    Err(last_error)
}

/// Returns the error for `open` when no key slot gives the data key. `intact` is true if one
/// header copy has no damage. Without an intact copy, a damaged slot is as probable as a wrong
/// password.
fn unlock_error(error: CryptoError, intact: bool) -> OpenError {
    match (error, intact) {
        (CryptoError::UnsupportedKdf, _) => OpenError::UnsupportedKdf,
        (CryptoError::Random, _) => OpenError::Random,
        (CryptoError::Kdf, _) => OpenError::Kdf,
        (CryptoError::Authentication, true) => OpenError::WrongPassword,
        (CryptoError::Authentication, false) => OpenError::HeaderDamaged,
    }
}

#[derive(Default)]
struct Content {
    items: Vec<Item>,
    index: HashMap<ItemId, usize>,
    manifest: Option<Vec<(ItemId, u64)>>,
    name: Option<String>,
    meta_unknown: Vec<u8>,
    damaged_frames: usize,
}

impl Content {
    fn add_item(&mut self, item: Item) {
        match self.index.get(&item.id) {
            Some(&position) => {
                if let Some(old) = self.items.get_mut(position)
                    && old.revision < item.revision
                {
                    *old = item;
                }
            }
            None => {
                self.index.insert(item.id, self.items.len());
                self.items.push(item);
            }
        }
    }

    fn read_frame(&mut self, vault_id: &[u8; 16], key: &Key, frame: &Frame<'_>) {
        if self.try_read_frame(vault_id, key, frame).is_none() {
            self.damaged_frames += 1;
        }
    }

    fn try_read_frame(&mut self, vault_id: &[u8; 16], key: &Key, frame: &Frame<'_>) -> Option<()> {
        let kind = Kind::from_u8(frame.kind)?;
        let mut reader = Reader::new(frame.payload);
        let id = ItemId::from_bytes(reader.array()?);
        let revision = reader.u64()?;
        let nonce = reader.array::<NONCE_LEN>()?;
        let aad = frame_aad(vault_id, kind, &id, revision);
        let plain = crypto::open(key, &nonce, &aad, reader.rest()).ok()?;
        match kind {
            Kind::Item => self.add_item(Item::decode(id, revision, &plain).ok()?),
            Kind::Manifest => {
                let entries = decode_manifest(&plain)?;
                if self.manifest.is_none() {
                    self.manifest = Some(entries);
                }
            }
            Kind::Meta => {
                if self.name.is_none() {
                    let (name, unknown) = decode_meta(&plain)?;
                    self.name = Some(name);
                    self.meta_unknown = unknown;
                }
            }
        }
        Some(())
    }
}

fn decode_manifest(plain: &[u8]) -> Option<Vec<(ItemId, u64)>> {
    let mut reader = Reader::new(plain);
    let count = usize::try_from(reader.u32()?).ok()?;
    let mut entries = Vec::with_capacity(count.min(plain.len() / MANIFEST_ENTRY_LEN));
    for _ in 0..count {
        entries.push((ItemId::from_bytes(reader.array()?), reader.u64()?));
    }
    Some(entries)
}

fn decode_meta(plain: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut reader = Reader::new(plain);
    let mut name = String::new();
    let mut unknown = Vec::new();
    while !reader.is_empty() {
        let tag = reader.u16()?;
        let len = reader.u32()?;
        let value = reader.take(usize::try_from(len).ok()?)?;
        if tag == META_NAME {
            name = std::str::from_utf8(value).ok()?.to_owned();
        } else {
            put_u16(&mut unknown, tag);
            put_u32(&mut unknown, len);
            unknown.extend_from_slice(value);
        }
    }
    Some((name, unknown))
}

impl Vault {
    /// Creates an empty vault. Argon2 runs once with the cost `kdf`.
    pub fn create(name: &str, password: &[u8], kdf: KdfParams) -> Result<Self, VaultError> {
        let id = crypto::random()?;
        let key = crypto::random_key()?;
        let slot = wrap_key(&id, &key, password, kdf)?;
        Ok(Self {
            id,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            generation: 0,
            name: name.to_owned(),
            items: Vec::new(),
            key,
            slots: vec![slot],
            meta_unknown: Vec::new(),
        })
    }

    /// Opens the bytes of a vault file. The reader restores what it can and reports the damage.
    pub fn open(file: &[u8], password: &[u8]) -> Result<Opened, OpenError> {
        let first = header::probe(file);
        let last = header::last_copy_start(file)
            .and_then(|start| file.get(start..))
            .map_or_else(header::Probe::default, header::probe);
        if !first.magic && !last.magic {
            return Err(OpenError::NotVault);
        }
        for probe in [&first, &last] {
            if probe.intact && probe.version != header::VERSION {
                return Err(OpenError::UnsupportedVersion(probe.version));
            }
        }

        let (header, header_len) = header::join(&first, &last).ok_or(OpenError::HeaderDamaged)?;
        let intact = first.intact || last.intact;
        let key = unlock(&header.vault_id, &header.slots, password)
            .map_err(|error| unlock_error(error, intact))?;

        let layout = header.layout;
        layout.validate().map_err(|_| OpenError::HeaderDamaged)?;
        // The reader gets the whole file: units can be out of their place when bytes were
        // removed from the file or added to it.
        let decoded = stripe::decode(&layout, file, header_len);

        let scan = frame::scan(&decoded.body);
        let mut content = Content::default();
        for frame in &scan.frames {
            content.read_frame(&header.vault_id, &key, frame);
        }

        let mut report = DamageReport {
            damaged_header_copies: u8::from(!first.intact) + u8::from(!last.intact),
            damaged_shards: decoded.damaged_shards,
            restored_shards: decoded.restored_shards,
            lost_stripes: decoded.lost_stripes,
            damaged_frames: content.damaged_frames + scan.broken_heads,
            ..DamageReport::default()
        };
        match &content.manifest {
            Some(entries) => {
                for (id, revision) in entries {
                    let item = content
                        .index
                        .get(id)
                        .and_then(|&index| content.items.get(index));
                    match item {
                        None => report.missing_items += 1,
                        Some(item) if item.revision < *revision => report.old_items += 1,
                        Some(_) => {}
                    }
                }
            }
            None => report.manifest_lost = true,
        }

        let vault = Self {
            id: header.vault_id,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            generation: header.generation,
            name: content.name.take().unwrap_or_default(),
            items: std::mem::take(&mut content.items),
            key,
            slots: header.slots.clone(),
            meta_unknown: std::mem::take(&mut content.meta_unknown),
        };
        Ok(Opened { vault, report })
    }

    /// Returns the bytes of a new file and increases the generation. The manifest is the first
    /// frame and the last frame, so a damaged range at one end of the body leaves the other copy.
    pub fn to_file_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        self.generation += 1;
        let manifest = self.manifest();
        let meta = self.meta()?;
        let mut body = Vec::new();
        self.write_frame(
            &mut body,
            Kind::Manifest,
            &ItemId::NONE,
            self.generation,
            &manifest,
        )?;
        self.write_frame(&mut body, Kind::Meta, &ItemId::NONE, self.generation, &meta)?;
        for item in &self.items {
            let plain = item.encode()?;
            self.write_frame(&mut body, Kind::Item, &item.id, item.revision, &plain)?;
        }
        self.write_frame(
            &mut body,
            Kind::Manifest,
            &ItemId::NONE,
            self.generation,
            &manifest,
        )?;

        let layout = Layout::for_body(body.len())?;
        let physical = stripe::encode(&layout, &body)?;
        let header = Header {
            vault_id: self.id,
            generation: self.generation,
            layout,
            slots: self.slots.clone(),
        }
        .encode();
        let mut file = Vec::with_capacity(2 * header.len() + physical.len() + header::FOOTER_LEN);
        file.extend_from_slice(&header);
        file.extend_from_slice(&physical);
        file.extend_from_slice(&header);
        file.extend_from_slice(&header::footer(header.len()));
        Ok(file)
    }

    fn write_frame(
        &self,
        body: &mut Vec<u8>,
        kind: Kind,
        id: &ItemId,
        revision: u64,
        plain: &[u8],
    ) -> Result<(), VaultError> {
        let aad = frame_aad(&self.id, kind, id, revision);
        let (nonce, ciphertext) = crypto::seal(&self.key, &aad, plain)?;
        let mut payload = Vec::with_capacity(16 + 8 + NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(id.as_bytes());
        put_u64(&mut payload, revision);
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&ciphertext);
        frame::write(body, kind, &payload)?;
        Ok(())
    }

    fn manifest(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.items.len() * MANIFEST_ENTRY_LEN);
        put_u32(
            &mut out,
            u32::try_from(self.items.len()).unwrap_or(u32::MAX),
        );
        for item in &self.items {
            out.extend_from_slice(item.id.as_bytes());
            put_u64(&mut out, item.revision);
        }
        out
    }

    fn meta(&self) -> Result<Vec<u8>, VaultError> {
        let mut out = Vec::new();
        put_u16(&mut out, META_NAME);
        put_u32(
            &mut out,
            u32::try_from(self.name.len()).map_err(|_| VaultError::TooLarge)?,
        );
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&self.meta_unknown);
        Ok(out)
    }

    /// Starts a change of the master password, the cost `kdf`, or the two. The vault stays as it
    /// is until `finish_rekey` gets the result of the job.
    pub fn rekey(&self, kdf: KdfParams) -> RekeyJob {
        RekeyJob {
            instance: self.instance,
            slots: self.slots.clone(),
            kdf,
        }
    }

    /// Checks the current password of a change. Then replaces the data-encryption key with a new
    /// random key. One key slot for the new password replaces the old slots. The next save encrypts
    /// all items with the new key. Thus the old password and a copy from before the change do not
    /// open later versions of the file. After an error, the vault keeps its key and its slots.
    pub fn finish_rekey(&mut self, keys: RekeyKeys) -> Result<(), RekeyError> {
        if keys.instance != self.instance || keys.slots != self.slots {
            return Err(RekeyError::Expired);
        }
        check_current(
            unlock_with_keys(&self.id, &self.slots, &keys.current),
            &self.key,
        )?;
        let (salt, password_key) = keys
            .new
            .as_ref()
            .map_err(|error| VaultError::from(error.clone()))?;
        let key = crypto::random_key().map_err(VaultError::from)?;
        let slot = seal_key(&self.id, &key, password_key, *salt, keys.kdf)?;
        self.key = key;
        self.slots = vec![slot];
        Ok(())
    }

    pub fn kdf(&self) -> Option<KdfParams> {
        self.slots.first().map(|slot| slot.kdf)
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn set_name(&mut self, name: &str) {
        name.clone_into(&mut self.name);
    }

    pub fn items(&self) -> &[Item] {
        &self.items
    }

    pub fn item(&self, id: ItemId) -> Option<&Item> {
        self.items.iter().find(|item| item.id == id)
    }

    /// Adds an item with a new ID and returns the ID.
    pub fn add(&mut self, mut item: Item) -> Result<ItemId, VaultError> {
        item.id = ItemId::random()?;
        item.revision = 1;
        item.created = now();
        item.modified = item.created;
        let id = item.id;
        self.items.push(item);
        Ok(id)
    }

    /// Replaces the item with the same ID. Returns false if the vault has no such item.
    pub fn update(&mut self, mut item: Item) -> bool {
        let Some(old) = self.items.iter_mut().find(|old| old.id == item.id) else {
            return false;
        };
        item.revision = old.revision + 1;
        item.created = old.created;
        item.modified = now();
        *old = item;
        true
    }

    /// Removes the item. Returns false if the vault has no such item.
    pub fn remove(&mut self, id: ItemId) -> bool {
        let count = self.items.len();
        self.items.retain(|item| item.id != id);
        self.items.len() != count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_without_memory_does_not_report_a_wrong_password() {
        let key: Key = Zeroizing::new([7; crypto::KEY_LEN]);
        let other: Key = Zeroizing::new([8; crypto::KEY_LEN]);
        assert_eq!(check_current(Ok(key.clone()), &key), Ok(()));
        assert_eq!(
            check_current(Ok(other), &key),
            Err(RekeyError::WrongPassword)
        );
        assert_eq!(
            check_current(Err(CryptoError::Authentication), &key),
            Err(RekeyError::WrongPassword)
        );
        assert_eq!(
            check_current(Err(CryptoError::Kdf), &key),
            Err(RekeyError::Vault(VaultError::Kdf))
        );
    }

    fn titled(title: &str) -> Item {
        let mut item = Item::default();
        item.title = title.to_owned();
        item
    }

    fn decrypted_titles(file: &[u8], key: &Key) -> Vec<String> {
        let (header, header_len) =
            header::join(&header::probe(file), &header::Probe::default()).unwrap();
        let decoded = stripe::decode(&header.layout, file, header_len);
        let mut content = Content::default();
        for frame in &frame::scan(&decoded.body).frames {
            content.read_frame(&header.vault_id, key, frame);
        }
        content
            .items
            .iter()
            .map(|item| item.title.clone())
            .collect()
    }

    #[test]
    fn a_backup_opened_with_the_old_password_does_not_decrypt_the_new_file() {
        let mut vault = Vault::create("Test", b"old password", KdfParams::TEST).unwrap();
        vault.add(titled("Before the change")).unwrap();
        let backup = vault.to_file_bytes().unwrap();
        let keys = vault
            .rekey(KdfParams::TEST)
            .run(b"old password", b"new password");
        vault.finish_rekey(keys).unwrap();
        vault.add(titled("After the change")).unwrap();
        let file = vault.to_file_bytes().unwrap();

        let old_key = Vault::open(&backup, b"old password").unwrap().vault.key;
        assert_eq!(decrypted_titles(&backup, &old_key), ["Before the change"]);
        assert_eq!(decrypted_titles(&file, &old_key), Vec::<String>::new());
        let opened = Vault::open(&file, b"new password").unwrap();
        assert!(opened.report.is_clean(), "{:?}", opened.report);
        let titles: Vec<&str> = opened
            .vault
            .items()
            .iter()
            .map(|item| item.title.as_str())
            .collect();
        assert_eq!(titles, ["Before the change", "After the change"]);
    }

    #[test]
    fn a_failed_key_derivation_is_not_a_wrong_password() {
        assert_eq!(unlock_error(CryptoError::Kdf, true), OpenError::Kdf);
        assert_eq!(
            unlock_error(CryptoError::Authentication, true),
            OpenError::WrongPassword
        );
        assert_eq!(
            unlock_error(CryptoError::Authentication, false),
            OpenError::HeaderDamaged
        );
    }
}
