//! The file starts with the first header copy. The last copy and the footer end the file. The
//! footer gives the length of the last copy. The fixed fields and each key slot have their own
//! CRC-32. Thus the reader can join the good parts of two damaged copies.

use crate::codec::{Reader, crc32, put_u8, put_u16, put_u32, put_u64};
use crate::crypto::{KEY_LEN, KdfParams, NONCE_LEN, SALT_LEN, TAG_LEN};
use crate::stripe::Layout;

pub(crate) const MAGIC: [u8; 8] = *b"SEPALVLT";
const FOOTER_MAGIC: [u8; 8] = *b"SEPALEND";
/// The writer writes this format version. The reader also reads `OLDEST_VERSION`.
pub(crate) const VERSION: u16 = 2;
pub(crate) const OLDEST_VERSION: u16 = 1;
pub(crate) const FOOTER_LEN: usize = 16;
const MAX_SLOTS: usize = 8;
/// The length in bytes of the search range at the end of the file. If the footer has damage,
/// the reader looks for the last copy there.
const TAIL_SEARCH: usize = 64 * 1024;

const CRC_LEN: usize = 4;
const START_LEN: usize = 8 + 2 + 2;
const FIXED_LEN: usize = 16 + 8 + 8 + 4 + 2 + 2 + 4 + 1 + CRC_LEN;
const SLOT_LEN: usize = 1 + 12 + SALT_LEN + NONCE_LEN + KEY_LEN + TAG_LEN + CRC_LEN;

/// The two kinds of key slot have the same layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SlotKind {
    /// The master password. The slot holds the random nonce of the encryption. Format version 1
    /// has only this kind.
    Password = 1,
    /// The master password with a key commitment. The slot holds the commitment in the place of
    /// the nonce. The nonce of the encryption is zero. The password goes into Argon2 in its NFC
    /// form.
    CommittedPassword = 2,
}

impl SlotKind {
    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Password),
            2 => Some(Self::CommittedPassword),
            _ => None,
        }
    }

    /// The first format version with the kind. The associated data of the slot contains it.
    const fn version(self) -> u16 {
        match self {
            Self::Password => 1,
            Self::CommittedPassword => 2,
        }
    }
}

/// A copy of the data-encryption key, encrypted with a key from the master password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeySlot {
    pub(crate) kind: SlotKind,
    pub(crate) kdf: KdfParams,
    pub(crate) salt: [u8; SALT_LEN],
    /// The nonce for kind 1, the key commitment for kind 2.
    pub(crate) nonce_or_commitment: [u8; NONCE_LEN],
    pub(crate) wrapped: [u8; KEY_LEN + TAG_LEN],
}

impl KeySlot {
    /// Returns the associated data of the slot encryption. It binds the slot to the kind, the
    /// version of the kind, the vault ID, the cost and the salt.
    pub(crate) fn aad(&self, vault_id: &[u8; 16]) -> Vec<u8> {
        let mut aad = Vec::with_capacity(64 + SALT_LEN);
        aad.extend_from_slice(b"sepal key slot");
        aad.extend_from_slice(&MAGIC);
        put_u16(&mut aad, self.kind.version());
        aad.extend_from_slice(vault_id);
        put_u8(&mut aad, self.kind as u8);
        put_u32(&mut aad, self.kdf.memory_kib);
        put_u32(&mut aad, self.kdf.iterations);
        put_u32(&mut aad, self.kdf.parallelism);
        aad.extend_from_slice(&self.salt);
        aad
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        put_u8(out, self.kind as u8);
        put_u32(out, self.kdf.memory_kib);
        put_u32(out, self.kdf.iterations);
        put_u32(out, self.kdf.parallelism);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce_or_commitment);
        out.extend_from_slice(&self.wrapped);
        let crc = crc32(&[out.get(start..).unwrap_or_default()]);
        put_u32(out, crc);
    }

    /// Returns `None` for a slot with a wrong CRC or an unknown kind.
    fn decode(data: &[u8]) -> Option<Self> {
        let (fields, crc) = data.split_at_checked(SLOT_LEN - CRC_LEN)?;
        if crc != crc32(&[fields]).to_le_bytes() {
            return None;
        }
        let mut reader = Reader::new(fields);
        Some(Self {
            kind: SlotKind::from_u8(reader.u8()?)?,
            kdf: KdfParams {
                memory_kib: reader.u32()?,
                iterations: reader.u32()?,
                parallelism: reader.u32()?,
            },
            salt: reader.array()?,
            nonce_or_commitment: reader.array()?,
            wrapped: reader.array()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) vault_id: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) layout: Layout,
    pub(crate) slots: Vec<KeySlot>,
}

/// The fixed fields of a header copy, with a valid CRC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Fixed {
    pub(crate) vault_id: [u8; 16],
    pub(crate) generation: u64,
    pub(crate) layout: Layout,
    pub(crate) slot_count: usize,
}

/// What the reader finds at the place of a header copy.
#[derive(Debug, Default)]
pub(crate) struct Probe {
    pub(crate) magic: bool,
    /// The copy has no damage. Its magic, its length, its fixed fields and the CRC of the whole
    /// copy are valid.
    pub(crate) intact: bool,
    pub(crate) version: u16,
    pub(crate) fixed: Option<Fixed>,
    /// The slots with a valid CRC and a known kind.
    pub(crate) slots: Vec<KeySlot>,
}

const fn encoded_len(slots: usize) -> usize {
    START_LEN + FIXED_LEN + slots * SLOT_LEN + CRC_LEN
}

impl Header {
    pub(crate) fn encode(&self) -> Vec<u8> {
        // A vault has at most `MAX_SLOTS` key slots, so the count and the length always fit.
        let slots = self.slots.len().min(MAX_SLOTS);
        let len = encoded_len(slots);
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&MAGIC);
        put_u16(&mut out, VERSION);
        put_u16(&mut out, u16::try_from(len).unwrap_or(u16::MAX));
        out.extend_from_slice(&self.vault_id);
        put_u64(&mut out, self.generation);
        put_u64(&mut out, self.layout.body_len);
        put_u32(&mut out, self.layout.shard_size);
        put_u16(&mut out, self.layout.data_shards);
        put_u16(&mut out, self.layout.parity_shards);
        put_u32(&mut out, self.layout.stripes);
        put_u8(&mut out, u8::try_from(slots).unwrap_or(0));
        let fixed_crc = crc32(&[out.get(START_LEN..).unwrap_or_default()]);
        put_u32(&mut out, fixed_crc);
        for slot in self.slots.iter().take(slots) {
            slot.encode(&mut out);
        }
        let crc = crc32(&[&out]);
        put_u32(&mut out, crc);
        out
    }
}

impl Fixed {
    pub(crate) const fn header_len(&self) -> usize {
        encoded_len(self.slot_count)
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let (fields, crc) = data.split_at_checked(FIXED_LEN - CRC_LEN)?;
        if crc != crc32(&[fields]).to_le_bytes() {
            return None;
        }
        let mut reader = Reader::new(fields);
        let fixed = Self {
            vault_id: reader.array()?,
            generation: reader.u64()?,
            layout: Layout {
                body_len: reader.u64()?,
                shard_size: reader.u32()?,
                data_shards: reader.u16()?,
                parity_shards: reader.u16()?,
                stripes: reader.u32()?,
            },
            slot_count: usize::from(reader.u8()?),
        };
        // A vault always has a key slot. A count of zero is damage with a valid CRC.
        (1..=MAX_SLOTS).contains(&fixed.slot_count).then_some(fixed)
    }
}

pub(crate) fn footer(header_len: usize) -> [u8; FOOTER_LEN] {
    let mut out = Vec::with_capacity(FOOTER_LEN);
    put_u32(&mut out, u32::try_from(header_len).unwrap_or(0));
    out.extend_from_slice(&FOOTER_MAGIC);
    let crc = crc32(&[&out]);
    put_u32(&mut out, crc);
    out.try_into().unwrap_or([0; FOOTER_LEN])
}

/// Reads a header copy at the start of `bytes`. A damaged copy still gives its parts with a
/// valid CRC.
pub(crate) fn probe(bytes: &[u8]) -> Probe {
    let mut probe = Probe::default();
    let mut reader = Reader::new(bytes);
    let (Some(magic), Some(version), Some(stored_len)) =
        (reader.array::<8>(), reader.u16(), reader.u16())
    else {
        return probe;
    };
    probe.magic = magic == MAGIC;
    probe.version = version;
    let Some(fixed_bytes) = reader.take(FIXED_LEN) else {
        return probe;
    };
    probe.fixed = Fixed::decode(fixed_bytes);
    // A damaged slot count still leaves the slots at their places. The reader tries each place.
    let count = probe
        .fixed
        .as_ref()
        .map_or(MAX_SLOTS, |fixed| fixed.slot_count);
    for _ in 0..count {
        let Some(slot_bytes) = reader.take(SLOT_LEN) else {
            break;
        };
        probe.slots.extend(KeySlot::decode(slot_bytes));
    }
    let len = encoded_len(count);
    let crc_ok = bytes
        .get(..len)
        .and_then(|data| data.split_at_checked(len - CRC_LEN))
        .is_some_and(|(data, crc)| crc == crc32(&[data]).to_le_bytes());
    probe.intact = probe.magic && crc_ok && probe.fixed.is_some() && usize::from(stored_len) == len;
    probe
}

/// Joins the good parts of the two copies. Returns the header and the length of a copy, or
/// `None` if no copy has valid fixed fields. An intact copy wins over the parts.
pub(crate) fn join(first: &Probe, last: &Probe) -> Option<(Header, usize)> {
    let intact = [first, last].into_iter().find(|probe| probe.intact);
    let fixed = intact
        .into_iter()
        .chain([first, last])
        .find_map(|probe| probe.fixed.as_ref())?;
    let mut slots: Vec<KeySlot> = Vec::new();
    let sources: Vec<&Probe> = match intact {
        Some(probe) => vec![probe],
        None => vec![first, last],
    };
    for slot in sources.into_iter().flat_map(|probe| &probe.slots) {
        if !slots.contains(slot) {
            slots.push(slot.clone());
        }
    }
    let header = Header {
        vault_id: fixed.vault_id,
        generation: fixed.generation,
        layout: fixed.layout,
        slots,
    };
    Some((header, fixed.header_len()))
}

/// Returns the start of the last header copy. Without a valid footer, the reader looks for
/// the magic near the end of the file.
pub(crate) fn last_copy_start(file: &[u8]) -> Option<usize> {
    let footer_start = file.len().checked_sub(FOOTER_LEN)?;
    let mut reader = Reader::new(file.get(footer_start..)?);
    let len = reader.u32()?;
    let magic = reader.array::<8>()?;
    let crc = reader.u32()?;
    let data = file.get(footer_start..footer_start + 12)?;
    if magic == FOOTER_MAGIC && crc == crc32(&[data]) {
        return footer_start.checked_sub(usize::try_from(len).ok()?);
    }
    let search_start = file.len().saturating_sub(TAIL_SEARCH).max(1);
    file.get(search_start..)?
        .windows(MAGIC.len())
        .rposition(|window| window == MAGIC)
        .map(|position| search_start + position)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            vault_id: [9; 16],
            generation: 42,
            layout: Layout::for_body(5000).unwrap(),
            slots: vec![KeySlot {
                kind: SlotKind::CommittedPassword,
                kdf: KdfParams::TEST,
                salt: [1; SALT_LEN],
                nonce_or_commitment: [2; NONCE_LEN],
                wrapped: [3; KEY_LEN + TAG_LEN],
            }],
        }
    }

    #[test]
    fn probe_drops_a_slot_of_an_unknown_kind() {
        let mut bytes = sample().encode();
        let slot_start = START_LEN + FIXED_LEN;
        *bytes.get_mut(slot_start).unwrap() = 3;
        let crc = crc32(&[bytes
            .get(slot_start..slot_start + SLOT_LEN - CRC_LEN)
            .unwrap()]);
        bytes
            .get_mut(slot_start + SLOT_LEN - CRC_LEN..slot_start + SLOT_LEN)
            .unwrap()
            .copy_from_slice(&crc.to_le_bytes());
        let probe = probe(&bytes);
        assert!(probe.slots.is_empty());
        assert!(probe.fixed.is_some());
    }

    #[test]
    fn probe_reads_an_encoded_header() {
        let bytes = sample().encode();
        assert_eq!(bytes.len(), encoded_len(1));
        let probe = probe(&bytes);
        assert!(probe.intact);
        let (header, len) = join(&probe, &Probe::default()).unwrap();
        assert_eq!(header, sample());
        assert_eq!(len, bytes.len());
    }

    #[test]
    fn join_takes_good_parts_of_two_damaged_copies() {
        let mut first = sample().encode();
        let mut last = sample().encode();
        *first.get_mut(START_LEN + 20).unwrap() ^= 1;
        *last.get_mut(START_LEN + FIXED_LEN + 30).unwrap() ^= 1;
        let (first, last) = (probe(&first), probe(&last));
        assert!(!first.intact && !last.intact);
        assert!(first.fixed.is_none() && first.slots.len() == 1);
        assert!(last.fixed.is_some() && last.slots.is_empty());
        let (header, _) = join(&first, &last).unwrap();
        assert_eq!(header, sample());
    }

    #[test]
    fn probe_refuses_fixed_fields_without_a_key_slot() {
        let mut header = sample();
        header.slots.clear();
        let probe = probe(&header.encode());
        assert!(probe.fixed.is_none());
        assert!(!probe.intact);
    }

    #[test]
    fn probe_drops_a_slot_with_a_wrong_crc() {
        let mut bytes = sample().encode();
        *bytes.get_mut(START_LEN + FIXED_LEN + 2).unwrap() ^= 0x80;
        let probe = probe(&bytes);
        assert!(probe.slots.is_empty());
        assert!(probe.fixed.is_some());
    }

    #[test]
    fn last_copy_start_uses_the_footer() {
        let header = sample().encode();
        let mut file = vec![0; 100];
        file.extend_from_slice(&header);
        file.extend_from_slice(&footer(header.len()));
        assert_eq!(last_copy_start(&file), Some(100));
    }

    #[test]
    fn last_copy_start_finds_the_magic_without_the_footer() {
        let header = sample().encode();
        let mut file = sample().encode();
        file.extend_from_slice(&[0; 100]);
        let start = file.len();
        file.extend_from_slice(&header);
        file.extend_from_slice(&[0xee; FOOTER_LEN]);
        assert_eq!(last_copy_start(&file), Some(start));
    }
}
