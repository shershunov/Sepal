use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use icu_normalizer::ComposingNormalizerBorrowed;
use zeroize::Zeroizing;

use crate::codec::{Reader, put_u16, put_u32, put_u64};
use crate::crypto::{self, COMMITMENT_LEN, CryptoError, KdfParams, Key, NONCE_LEN, SALT_LEN};
use crate::frame::{self, Frame, Kind};
use crate::header::{self, Header, KeySlot, SlotKind};
use crate::item::{Item, ItemError, ItemId};
use crate::stripe::{self, Layout, StripeError};

const FRAME_DOMAIN: &[u8] = b"sepal frame";
const META_NAME: u16 = 1;
const MANIFEST_ENTRY_LEN: usize = 16 + 8;

static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(0);

/// An open vault. The data-encryption key stays in memory until the program drops the vault.
pub struct Vault {
    id: [u8; 16],
    /// A different number for each `Vault` value of the process. The program can open the same
    /// file twice, and the two values get different numbers. A change of the master password
    /// applies only to the value that started it.
    instance: u64,
    generation: u64,
    name: String,
    items: Vec<Item>,
    key: Key,
    slots: Vec<KeySlot>,
    /// The slots of kind 1 that `open` replaced. They open with the same master password, so a
    /// file with them has no other keys. A change of the master password clears them.
    replaced_slots: Option<Vec<KeySlot>>,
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
    /// The file had key slots of kind 1. `open` replaced them with a slot with a key commitment.
    /// The file gets that slot at the next save.
    pub upgraded: bool,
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
    /// The frames that the reader cannot read or decrypt. The count also includes the sync markers
    /// without a valid frame head.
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
    #[error("the file has format version {0}, and this program reads only versions 1 and 2")]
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
    /// The keys are not for this `Vault` value or for its current key slots.
    #[error("the keys are for another open vault or for other key slots")]
    Expired,
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// The Argon2 part of a master password check. It has no key of the vault, so the caller can run
/// it on a different thread. `Vault::verify_password` then compares the result with the
/// data-encryption key.
pub struct PasswordCheck {
    instance: u64,
    slots: Vec<KeySlot>,
}

impl PasswordCheck {
    /// Runs Argon2 once for each key slot.
    pub fn run(self, password: &[u8]) -> PasswordKeys {
        let keys = self
            .slots
            .iter()
            .map(|slot| derive_slot_key(password, slot))
            .collect();
        PasswordKeys {
            instance: self.instance,
            slots: self.slots,
            keys,
        }
    }
}

/// The keys from a password for the key slots of a vault. Each key clears its memory on drop.
pub struct PasswordKeys {
    instance: u64,
    /// The key slots of the vault at the start of the check.
    slots: Vec<KeySlot>,
    /// A key for each slot, in the order of `slots`.
    keys: Vec<Result<SlotKey, CryptoError>>,
}

/// The result of Argon2 for one key slot. For a slot of kind 2, it also has the commitment.
struct SlotKey {
    key: Key,
    commitment: Option<[u8; COMMITMENT_LEN]>,
}

/// The key for a new slot of kind 2. The slot keeps the salt and the commitment.
struct NewSlotKey {
    salt: [u8; SALT_LEN],
    key: Key,
    commitment: [u8; COMMITMENT_LEN],
}

/// Returns the UTF-8 bytes of the NFC form of the password. Thus a text with combining accents
/// gives the same key as its composed form. Bytes that are not UTF-8 stay as they are.
fn nfc(password: &[u8]) -> Zeroizing<Vec<u8>> {
    match std::str::from_utf8(password) {
        Ok(text) => Zeroizing::new(
            ComposingNormalizerBorrowed::new_nfc()
                .normalize(text)
                .into_owned()
                .into_bytes(),
        ),
        Err(_) => Zeroizing::new(password.to_vec()),
    }
}

/// Runs Argon2 for a key slot. A slot of kind 1 takes the bytes of the password as they are.
/// Format version 1 derives its keys from these bytes.
fn derive_slot_key(password: &[u8], slot: &KeySlot) -> Result<SlotKey, CryptoError> {
    match slot.kind {
        SlotKind::Password => {
            crypto::derive_key(password, &slot.salt, slot.kdf).map(|key| SlotKey {
                key,
                commitment: None,
            })
        }
        SlotKind::CommittedPassword => {
            crypto::derive_committed_key(&nfc(password), &slot.salt, slot.kdf).map(
                |(key, commitment)| SlotKey {
                    key,
                    commitment: Some(commitment),
                },
            )
        }
    }
}

fn derive_new_slot_key(password: &[u8], kdf: KdfParams) -> Result<NewSlotKey, CryptoError> {
    let salt = crypto::random()?;
    let (key, commitment) = crypto::derive_committed_key(&nfc(password), &salt, kdf)?;
    Ok(NewSlotKey {
        salt,
        key,
        commitment,
    })
}

/// The Argon2 part of a master password change. It has no key of the vault, so the caller can run
/// it on a different thread. `Vault::finish_rekey` then checks the current password and makes a
/// new data-encryption key for the new password.
pub struct RekeyJob {
    check: PasswordCheck,
    kdf: KdfParams,
}

impl RekeyJob {
    /// Derives a key from the current password for each key slot. Also derives a key from the new
    /// password for the new slot. Argon2 runs once for each slot and one more time with the new
    /// cost.
    pub fn run(self, current: &[u8], new: &[u8]) -> RekeyKeys {
        RekeyKeys {
            current: self.check.run(current),
            new: derive_new_slot_key(new, self.kdf),
            kdf: self.kdf,
        }
    }
}

/// The keys from the two passwords of a change. Each key clears its memory on drop.
pub struct RekeyKeys {
    current: PasswordKeys,
    new: Result<NewSlotKey, CryptoError>,
    kdf: KdfParams,
}

/// Compares the key that the current password unlocks with the data-encryption key. If Argon2
/// gets no memory, the error is not a wrong password.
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
    let new = derive_new_slot_key(password, kdf)?;
    seal_key(vault_id, key, &new, kdf)
}

/// Encrypts the data-encryption key into a new slot of kind 2.
fn seal_key(
    vault_id: &[u8; 16],
    key: &Key,
    new: &NewSlotKey,
    kdf: KdfParams,
) -> Result<KeySlot, VaultError> {
    let mut slot = KeySlot {
        kind: SlotKind::CommittedPassword,
        kdf,
        salt: new.salt,
        nonce_or_commitment: new.commitment,
        wrapped: [0; crypto::KEY_LEN + crypto::TAG_LEN],
    };
    let wrapped = crypto::seal_once(&new.key, &slot.aad(vault_id), &key[..])?;
    // The wrapped key always has `KEY_LEN + TAG_LEN` bytes, so this error cannot occur.
    slot.wrapped = wrapped.try_into().map_err(|_| VaultError::Kdf)?;
    Ok(slot)
}

/// Returns the data-encryption key if the result of Argon2 opens the slot. A slot of kind 2 first
/// compares its commitment, so the slot opens with the key of one password only.
fn open_slot(vault_id: &[u8; 16], slot: &KeySlot, derived: &SlotKey) -> Option<Key> {
    let nonce = match (slot.kind, derived.commitment) {
        (SlotKind::Password, _) => slot.nonce_or_commitment,
        (SlotKind::CommittedPassword, Some(commitment))
            if commitment == slot.nonce_or_commitment =>
        {
            [0; NONCE_LEN]
        }
        (SlotKind::CommittedPassword, _) => return None,
    };
    let plain = crypto::open(&derived.key, &nonce, &slot.aad(vault_id), &slot.wrapped).ok()?;
    let mut key = crypto::empty_key();
    if plain.len() != crypto::KEY_LEN {
        return None;
    }
    key.copy_from_slice(&plain);
    Some(key)
}

/// Returns the data-encryption key from the first slot that the password opens.
fn unlock(vault_id: &[u8; 16], slots: &[KeySlot], password: &[u8]) -> Result<Key, CryptoError> {
    let mut last_error = CryptoError::Authentication;
    for slot in slots {
        match derive_slot_key(password, slot) {
            Ok(derived) => {
                if let Some(key) = open_slot(vault_id, slot, &derived) {
                    return Ok(key);
                }
            }
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

/// Returns a slot of kind 2 for `password` to replace the old slots. The new slot takes the cost
/// of the first old slot. Returns `None` if all slots have kind 2 or if `wrap_key` fails.
fn upgraded_slots(
    vault_id: &[u8; 16],
    key: &Key,
    slots: &[KeySlot],
    password: &[u8],
) -> Option<Vec<KeySlot>> {
    if slots
        .iter()
        .all(|slot| slot.kind == SlotKind::CommittedPassword)
    {
        return None;
    }
    let kdf = slots.first()?.kdf;
    // If Argon2 gets no memory, the vault keeps the old slots. The same password opens them.
    wrap_key(vault_id, key, password, kdf)
        .ok()
        .map(|slot| vec![slot])
}

/// Returns the data-encryption key from the first slot that opens with its key. `password_keys`
/// must have one entry for each slot, in the same order.
fn unlock_with_keys(
    vault_id: &[u8; 16],
    slots: &[KeySlot],
    password_keys: &[Result<SlotKey, CryptoError>],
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

/// Returns the error for `open` when no key slot gives the data-encryption key. `intact` is true
/// if one header copy has no damage. Without an intact copy, a damaged slot is as probable as a
/// wrong password.
fn unlock_error(error: CryptoError, intact: bool) -> OpenError {
    match (error, intact) {
        (CryptoError::UnsupportedKdf, _) => OpenError::UnsupportedKdf,
        (CryptoError::Random, _) => OpenError::Random,
        (CryptoError::Kdf, _) => OpenError::Kdf,
        (CryptoError::Authentication, true) => OpenError::WrongPassword,
        (CryptoError::Authentication, false) => OpenError::HeaderDamaged,
    }
}

fn probe_copies(file: &[u8]) -> (header::Probe, header::Probe) {
    let first = header::probe(file);
    let last = header::last_copy_start(file)
        .and_then(|start| file.get(start..))
        .map_or_else(header::Probe::default, header::probe);
    (first, last)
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
            replaced_slots: None,
            meta_unknown: Vec::new(),
        })
    }

    /// Opens the bytes of a vault file. The reader restores what it can and reports the damage.
    /// Key slots of kind 1 get a replacement with a key commitment, and Argon2 then runs one more
    /// time.
    pub fn open(file: &[u8], password: &[u8]) -> Result<Opened, OpenError> {
        let (first, last) = probe_copies(file);
        if !first.magic && !last.magic {
            return Err(OpenError::NotVault);
        }
        let versions = header::OLDEST_VERSION..=header::VERSION;
        for probe in [&first, &last] {
            if probe.intact && !versions.contains(&probe.version) {
                return Err(OpenError::UnsupportedVersion(probe.version));
            }
        }

        let (header, header_len) = header::join(&first, &last).ok_or(OpenError::HeaderDamaged)?;
        let intact = first.intact || last.intact;
        let key = unlock(&header.vault_id, &header.slots, password)
            .map_err(|error| unlock_error(error, intact))?;

        let layout = header.layout;
        layout.validate().map_err(|_| OpenError::HeaderDamaged)?;
        // The reader gets the whole file. A loss or an addition of bytes can move units out of
        // their place.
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

        let (slots, replaced_slots) =
            match upgraded_slots(&header.vault_id, &key, &header.slots, password) {
                Some(new_slots) => (new_slots, Some(header.slots)),
                None => (header.slots, None),
            };
        let upgraded = replaced_slots.is_some();
        let vault = Self {
            id: header.vault_id,
            instance: NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed),
            generation: header.generation,
            name: content.name.take().unwrap_or_default(),
            items: std::mem::take(&mut content.items),
            key,
            slots,
            replaced_slots,
            meta_unknown: std::mem::take(&mut content.meta_unknown),
        };
        Ok(Opened {
            vault,
            report,
            upgraded,
        })
    }

    /// Returns the bytes of a new file and increases the generation.
    pub fn to_file_bytes(&mut self) -> Result<Vec<u8>, VaultError> {
        // Only the CRC protects the generation in the header, so a damaged file can give the
        // highest value. The generation then stays at that value.
        self.generation = self.generation.saturating_add(1);
        let manifest = self.manifest();
        let meta = self.meta()?;
        let mut body = Vec::new();
        // The manifest is the first frame and the last frame. Thus a damaged range at one end of
        // the body leaves the other copy.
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

    /// Starts a check of the master password. `verify_password` gets the result of the check.
    pub fn password_check(&self) -> PasswordCheck {
        PasswordCheck {
            instance: self.instance,
            slots: self.slots.clone(),
        }
    }

    /// Returns `Ok` if the password of `keys` opens a key slot of this vault.
    pub fn verify_password(&self, keys: &PasswordKeys) -> Result<(), RekeyError> {
        if keys.instance != self.instance || keys.slots != self.slots {
            return Err(RekeyError::Expired);
        }
        check_current(
            unlock_with_keys(&self.id, &self.slots, &keys.keys),
            &self.key,
        )
    }

    /// Starts a change of the master password, the cost `kdf`, or the two. The vault stays as it
    /// is until `finish_rekey` gets the result of the job.
    pub fn rekey(&self, kdf: KdfParams) -> RekeyJob {
        RekeyJob {
            check: self.password_check(),
            kdf,
        }
    }

    /// Checks the current password of a change. Then replaces the data-encryption key with a new
    /// random key. One key slot for the new password replaces the old slots. The next save encrypts
    /// all items with the new key. Thus the old password and a copy from before the change do not
    /// open later versions of the file. After an error, the vault keeps its key and its slots.
    pub fn finish_rekey(&mut self, keys: RekeyKeys) -> Result<(), RekeyError> {
        self.verify_password(&keys.current)?;
        let new = keys
            .new
            .as_ref()
            .map_err(|error| VaultError::from(error.clone()))?;
        let key = crypto::random_key().map_err(VaultError::from)?;
        let slot = seal_key(&self.id, &key, new, keys.kdf)?;
        self.key = key;
        self.slots = vec![slot];
        self.replaced_slots = None;
        Ok(())
    }

    /// Returns true if `file` is a vault with other key slots. Another window can change the master
    /// password of the file. A save over that file then puts back the old password. A file without
    /// a readable header gives false.
    pub fn file_has_other_keys(&self, file: &[u8]) -> bool {
        let (first, last) = probe_copies(file);
        header::join(&first, &last).is_some_and(|(header, _)| {
            header.vault_id != self.id
                || (header.slots != self.slots
                    && Some(&header.slots) != self.replaced_slots.as_ref())
        })
    }

    /// Returns each byte of the data-encryption key XOR `mask`. A test of the application searches
    /// the process memory for the key with it. The test holds no copy of the key.
    #[cfg(feature = "test-support")]
    pub fn masked_key(&self, mask: u8) -> Vec<u8> {
        self.key.iter().map(|byte| byte ^ mask).collect()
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

    /// Returns false if the vault has no item with this ID.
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
        let mut key = crypto::empty_key();
        key.fill(7);
        let mut other = crypto::empty_key();
        other.fill(8);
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
    fn a_file_with_a_new_master_password_has_other_keys() {
        let mut vault = Vault::create("Test", b"old password", KdfParams::TEST).unwrap();
        let file = vault.to_file_bytes().unwrap();
        let mut other = Vault::open(&file, b"old password").unwrap().vault;
        assert!(!vault.file_has_other_keys(&file));
        let keys = other
            .rekey(KdfParams::TEST)
            .run(b"old password", b"new password");
        other.finish_rekey(keys).unwrap();
        assert!(vault.file_has_other_keys(&other.to_file_bytes().unwrap()));
        let mut another = Vault::create("Test", b"old password", KdfParams::TEST).unwrap();
        assert!(vault.file_has_other_keys(&another.to_file_bytes().unwrap()));
        assert!(!vault.file_has_other_keys(b"not a vault"));
    }

    /// A vault of format version 1 from Sepal 0.1.3. Its master password has a combining accent:
    /// "fixture e" and U+0301. It has the item "Mail" with the password "secret".
    const VERSION_1_FILE: &[u8] = include_bytes!("../testdata/vault-version-1.bin");
    const VERSION_1_PASSWORD: &str = "fixture e\u{301}";

    fn header_version(file: &[u8]) -> u16 {
        u16::from_le_bytes(file.get(8..10).unwrap().try_into().unwrap())
    }

    #[test]
    fn a_version_1_file_opens_and_gets_a_slot_with_a_key_commitment() {
        assert_eq!(header_version(VERSION_1_FILE), 1);
        // A slot of kind 1 takes the bytes of the password as they are.
        assert_eq!(
            Vault::open(VERSION_1_FILE, "fixture \u{e9}".as_bytes()).err(),
            Some(OpenError::WrongPassword)
        );
        let mut opened = Vault::open(VERSION_1_FILE, VERSION_1_PASSWORD.as_bytes()).unwrap();
        assert!(opened.upgraded);
        assert!(opened.report.is_clean(), "{:?}", opened.report);
        let item = opened.vault.items().first().unwrap();
        assert_eq!(
            (item.title.as_str(), item.password.as_str()),
            ("Mail", "secret")
        );
        assert!(
            opened
                .vault
                .slots
                .iter()
                .all(|slot| slot.kind == SlotKind::CommittedPassword)
        );
        let file = opened.vault.to_file_bytes().unwrap();
        assert_eq!(header_version(&file), 2);
        // A slot of kind 2 takes the NFC form, so the two forms of the password open it.
        for password in [VERSION_1_PASSWORD, "fixture \u{e9}"] {
            let reopened = Vault::open(&file, password.as_bytes()).unwrap();
            assert!(!reopened.upgraded);
            assert_eq!(reopened.vault.items().len(), 1);
        }
    }

    #[test]
    fn a_version_1_file_has_no_other_keys_for_its_upgraded_vault() {
        let mut vault = Vault::open(VERSION_1_FILE, VERSION_1_PASSWORD.as_bytes())
            .unwrap()
            .vault;
        assert!(!vault.file_has_other_keys(VERSION_1_FILE));
        let keys = vault
            .rekey(KdfParams::TEST)
            .run(VERSION_1_PASSWORD.as_bytes(), b"new password");
        vault.finish_rekey(keys).unwrap();
        assert!(vault.file_has_other_keys(VERSION_1_FILE));
    }

    #[test]
    fn a_slot_opens_only_with_the_key_of_its_commitment() {
        let mut vault = Vault::create("Test", b"password", KdfParams::TEST).unwrap();
        let slot = vault.slots.first_mut().unwrap();
        *slot.nonce_or_commitment.first_mut().unwrap() ^= 1;
        assert_eq!(
            Vault::open(&vault.to_file_bytes().unwrap(), b"password").err(),
            Some(OpenError::WrongPassword)
        );
    }

    #[test]
    fn a_save_at_the_highest_generation_keeps_that_generation() {
        let mut vault = Vault::create("Test", b"password", KdfParams::TEST).unwrap();
        vault.generation = u64::MAX;
        let opened = Vault::open(&vault.to_file_bytes().unwrap(), b"password").unwrap();
        assert!(opened.report.is_clean(), "{:?}", opened.report);
        assert_eq!(opened.vault.generation(), u64::MAX);
    }

    #[test]
    fn verify_password_accepts_only_the_master_password_of_this_vault() {
        let vault = Vault::create("Test", b"password", KdfParams::TEST).unwrap();
        let right = vault.password_check().run(b"password");
        let wrong = vault.password_check().run(b"passwort");
        assert_eq!(vault.verify_password(&right), Ok(()));
        assert_eq!(
            vault.verify_password(&wrong),
            Err(RekeyError::WrongPassword)
        );
        let other = Vault::create("Test", b"password", KdfParams::TEST).unwrap();
        assert_eq!(other.verify_password(&right), Err(RekeyError::Expired));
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
