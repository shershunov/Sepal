//! The writer cuts the logical body into data shards. A stripe holds `data_shards` data shards and
//! `parity_shards` parity shards. The writer interleaves the stripes on the disk: shard 0 of each
//! stripe, then shard 1. A damaged range thus removes few shards from each stripe. A unit (a shard
//! and its CRC) identifies itself: its CRC covers its stripe and its shard index. If the file loses
//! bytes or gets more bytes, the units after that place move. The reader then finds them at any
//! offset with a rolling CRC.

use std::collections::HashMap;

use reed_solomon_simd::{ReedSolomonDecoder, ReedSolomonEncoder};

use crate::codec::crc32;

/// The size of a shard in bytes: the size of a disk sector. A unit also has a CRC of 4 bytes, so
/// one damaged sector damages at most two units.
pub(crate) const SHARD_SIZE: u32 = 512;
const MAX_DATA_SHARDS: u32 = 32;
const MIN_PARITY_SHARDS: u32 = 2;
const CRC_LEN: usize = 4;
/// The largest body on the disk that the reader accepts: 1 GiB. The length includes the parity
/// shards and the CRC values.
const MAX_PHYSICAL_LEN: u64 = 1 << 30;
/// The reflected polynomial of CRC-32 (IEEE), as zlib uses it.
const POLY: u32 = 0xedb8_8320;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    pub(crate) body_len: u64,
    pub(crate) shard_size: u32,
    pub(crate) data_shards: u16,
    pub(crate) parity_shards: u16,
    pub(crate) stripes: u32,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum StripeError {
    #[error("the layout of the body is not valid")]
    Layout,
    #[error("the Reed-Solomon code failed")]
    Code,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Decoded {
    pub(crate) body: Vec<u8>,
    pub(crate) damaged_shards: usize,
    pub(crate) restored_shards: usize,
    /// The stripes with more damaged shards than parity shards. The damaged data shards of these
    /// stripes hold zeros.
    pub(crate) lost_stripes: usize,
}

impl Layout {
    pub(crate) fn for_body(body_len: usize) -> Result<Self, StripeError> {
        let shard_size = usize::try_from(SHARD_SIZE).map_err(|_| StripeError::Layout)?;
        let shards =
            u32::try_from(body_len.div_ceil(shard_size).max(1)).map_err(|_| StripeError::Layout)?;
        let stripes = shards.div_ceil(MAX_DATA_SHARDS);
        let data_shards = shards.div_ceil(stripes);
        // A body of one stripe is at most 16 KiB. Its parity costs little, so it can lose half of
        // its shards. A larger body can lose a third of each stripe.
        let parity_shards = if stripes == 1 {
            data_shards
        } else {
            data_shards.div_ceil(2)
        }
        .max(MIN_PARITY_SHARDS);
        let layout = Self {
            body_len: u64::try_from(body_len).map_err(|_| StripeError::Layout)?,
            shard_size: SHARD_SIZE,
            data_shards: u16::try_from(data_shards).map_err(|_| StripeError::Layout)?,
            parity_shards: u16::try_from(parity_shards).map_err(|_| StripeError::Layout)?,
            stripes,
        };
        layout.validate()?;
        Ok(layout)
    }

    /// Checks a layout from a header. A damaged header can give any numbers.
    pub(crate) fn validate(&self) -> Result<(), StripeError> {
        let data = usize::from(self.data_shards);
        let parity = usize::from(self.parity_shards);
        let shape_ok = self.shard_size >= 64
            && self.shard_size <= 65_536
            && self.shard_size.is_multiple_of(2)
            && self.stripes >= 1
            && ReedSolomonEncoder::supports(data, parity);
        let capacity = u64::from(self.stripes)
            .checked_mul(u64::from(self.data_shards))
            .and_then(|shards| shards.checked_mul(u64::from(self.shard_size)));
        let fits = capacity.is_some_and(|capacity| self.body_len <= capacity);
        let physical = self.physical_len_u64();
        if shape_ok && fits && physical.is_some_and(|len| len <= MAX_PHYSICAL_LEN) {
            Ok(())
        } else {
            Err(StripeError::Layout)
        }
    }

    fn physical_len_u64(&self) -> Option<u64> {
        let shards = u64::from(self.data_shards) + u64::from(self.parity_shards);
        let unit = u64::from(self.shard_size) + CRC_LEN as u64;
        u64::from(self.stripes)
            .checked_mul(shards)?
            .checked_mul(unit)
    }

    /// The length of the body on the disk. Call it only on a valid layout.
    pub(crate) fn physical_len(&self) -> usize {
        self.physical_len_u64()
            .and_then(|len| usize::try_from(len).ok())
            .unwrap_or(0)
    }

    fn shard_size(&self) -> usize {
        usize::try_from(self.shard_size).unwrap_or(0)
    }

    fn unit_len(&self) -> usize {
        self.shard_size() + CRC_LEN
    }

    fn stripe_count(&self) -> usize {
        usize::try_from(self.stripes).unwrap_or(0)
    }

    fn shard_count(&self) -> usize {
        usize::from(self.data_shards) + usize::from(self.parity_shards)
    }

    fn unit_offset(&self, stripe: usize, shard: usize) -> usize {
        (shard * self.stripe_count() + stripe) * self.unit_len()
    }
}

fn shard_crc(stripe: usize, shard: usize, payload: &[u8]) -> [u8; CRC_LEN] {
    let stripe = u32::try_from(stripe).unwrap_or(u32::MAX).to_le_bytes();
    let shard = u16::try_from(shard).unwrap_or(u16::MAX).to_le_bytes();
    crc32(&[&stripe, &shard, payload]).to_le_bytes()
}

/// Returns the body on the disk. It has the data shards and the parity shards, each with its CRC.
pub(crate) fn encode(layout: &Layout, body: &[u8]) -> Result<Vec<u8>, StripeError> {
    layout.validate()?;
    let shard_size = layout.shard_size();
    let data_shards = usize::from(layout.data_shards);
    let stripe_len = shard_size * data_shards;
    let mut physical = vec![0; layout.physical_len()];
    let mut padded = body.to_vec();
    padded.resize(stripe_len * layout.stripe_count(), 0);

    for (stripe, data) in padded.chunks_exact(stripe_len).enumerate() {
        let mut encoder =
            ReedSolomonEncoder::new(data_shards, usize::from(layout.parity_shards), shard_size)
                .map_err(|_| StripeError::Code)?;
        for shard in data.chunks_exact(shard_size) {
            encoder
                .add_original_shard(shard)
                .map_err(|_| StripeError::Code)?;
        }
        let parity = encoder.encode().map_err(|_| StripeError::Code)?;
        let shards = data.chunks_exact(shard_size).chain(parity.recovery_iter());
        for (index, payload) in shards.enumerate() {
            let offset = layout.unit_offset(stripe, index);
            let unit = physical
                .get_mut(offset..offset + layout.unit_len())
                .ok_or(StripeError::Layout)?;
            let (unit_payload, unit_crc) = unit.split_at_mut(shard_size);
            unit_payload.copy_from_slice(payload);
            unit_crc.copy_from_slice(&shard_crc(stripe, index, payload));
        }
    }
    Ok(physical)
}

/// Returns the payload at `offset` if the CRC matches the unit of `stripe` and `shard`.
fn unit_at<'a>(
    layout: &Layout,
    file: &'a [u8],
    offset: usize,
    stripe: usize,
    shard: usize,
) -> Option<&'a [u8]> {
    let unit = file.get(offset..offset.checked_add(layout.unit_len())?)?;
    let (payload, crc) = unit.split_at_checked(layout.shard_size())?;
    (crc == shard_crc(stripe, shard, payload)).then_some(payload)
}

/// The step of CRC-32 for one byte, without the start value and the final inversion.
fn crc_step(table: &[u32; 256], crc: u32, byte: u8) -> u32 {
    let [low, ..] = (crc ^ u32::from(byte)).to_le_bytes();
    (crc >> 8) ^ table.get(usize::from(low)).copied().unwrap_or(0)
}

fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    for (index, entry) in (0_u32..).zip(table.iter_mut()) {
        let mut crc = index;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
        }
        *entry = crc;
    }
    table
}

/// Finds units at any offset of the file. Returns pairs of a position and an offset. A position is
/// the index of a unit in the layout. `raw` is CRC-32 without its start value and its final
/// inversion. CRC-32 is linear. Thus, for a correct unit, `raw(payload) ^ CRC` is equal to
/// `shard_crc(stripe, shard, zero payload)`. A rolling `raw` over each window of one shard size
/// finds all units in one pass.
fn find_units(
    layout: &Layout,
    file: &[u8],
    wanted: &HashMap<u32, Vec<usize>>,
) -> Vec<(usize, usize)> {
    let size = layout.shard_size();
    let unit = layout.unit_len();
    let mut found = Vec::new();
    let (Some(last), Some(first)) = (file.len().checked_sub(unit), file.get(..size)) else {
        return found;
    };
    let table = crc_table();
    // The part of a byte that leaves the window: the raw CRC of the byte and one shard of zeros.
    let mut leaving = [0_u32; 256];
    for (byte, entry) in (0_u8..=255).zip(leaving.iter_mut()) {
        *entry = (0..size).fold(crc_step(&table, 0, byte), |crc, _| crc_step(&table, crc, 0));
    }
    let mut raw = first
        .iter()
        .fold(0, |crc, &byte| crc_step(&table, crc, byte));
    for offset in 0..=last {
        let stored = file
            .get(offset + size..offset + unit)
            .and_then(|crc| <[u8; CRC_LEN]>::try_from(crc).ok())
            .map(u32::from_le_bytes);
        if let Some(positions) = stored.and_then(|stored| wanted.get(&(raw ^ stored))) {
            found.extend(positions.iter().map(|&position| (position, offset)));
        }
        if offset < last {
            let entering = file.get(offset + size).copied().unwrap_or(0);
            let going = file.get(offset).copied().unwrap_or(0);
            raw = crc_step(&table, raw, entering)
                ^ leaving.get(usize::from(going)).copied().unwrap_or(0);
        }
    }
    found
}

/// Returns the file offset of each unit, in the order of the layout positions. A unit is at its
/// place or at a different offset. A change of the file length before a unit moves the unit. The
/// function accepts a unit outside its place if a neighbour unit of the layout is next to it. This
/// rule rejects a lone random match of a CRC.
fn locate(layout: &Layout, file: &[u8], start: usize) -> Vec<Option<usize>> {
    let stripes = layout.stripe_count().max(1);
    let total = layout.shard_count() * stripes;
    let unit = layout.unit_len();
    let fits = |position: usize, offset: usize| {
        unit_at(layout, file, offset, position % stripes, position / stripes).is_some()
    };
    let mut places: Vec<Option<usize>> = (0..total)
        .map(|position| {
            let offset = start + position * unit;
            fits(position, offset).then_some(offset)
        })
        .collect();
    if places.iter().all(Option::is_some) {
        return places;
    }
    let zeros = vec![0; layout.shard_size()];
    let mut wanted: HashMap<u32, Vec<usize>> = HashMap::new();
    for (position, place) in places.iter().enumerate() {
        if place.is_none() {
            let key = shard_crc(position % stripes, position / stripes, &zeros);
            wanted
                .entry(u32::from_le_bytes(key))
                .or_default()
                .push(position);
        }
    }
    for (position, offset) in find_units(layout, file, &wanted) {
        let before = position
            .checked_sub(1)
            .zip(offset.checked_sub(unit))
            .is_some_and(|(neighbour, at)| fits(neighbour, at));
        let after = position + 1 < total && fits(position + 1, offset + unit);
        if (before || after)
            && fits(position, offset)
            && let Some(place @ None) = places.get_mut(position)
        {
            *place = Some(offset);
        }
    }
    places
}

/// Returns the logical body from the file. The units of the body start at `start`. A unit
/// that is not in the file is a damaged shard.
pub(crate) fn decode(layout: &Layout, file: &[u8], start: usize) -> Decoded {
    let shard_size = layout.shard_size();
    let data_shards = usize::from(layout.data_shards);
    let stripe_len = shard_size * data_shards;
    let stripes = layout.stripe_count();
    let places = locate(layout, file, start);
    let mut decoded = Decoded {
        body: vec![0; stripe_len * stripes],
        ..Decoded::default()
    };

    for (stripe, data) in decoded.body.chunks_exact_mut(stripe_len).enumerate() {
        let shards: Vec<Option<&[u8]>> = (0..layout.shard_count())
            .map(|shard| {
                let offset = places.get(shard * stripes + stripe).copied().flatten()?;
                unit_at(layout, file, offset, stripe, shard)
            })
            .collect();
        decoded.damaged_shards += shards.iter().filter(|shard| shard.is_none()).count();

        let mut missing = Vec::new();
        for (index, (target, shard)) in data.chunks_exact_mut(shard_size).zip(&shards).enumerate() {
            match shard {
                Some(payload) => target.copy_from_slice(payload),
                None => missing.push(index),
            }
        }
        if missing.is_empty() {
            continue;
        }
        match restore(layout, &shards) {
            Some(restored) => {
                for (index, payload) in restored {
                    let offset = index * shard_size;
                    if let Some(target) = data.get_mut(offset..offset + shard_size) {
                        target.copy_from_slice(&payload);
                    }
                }
                decoded.restored_shards += missing.len();
            }
            None => decoded.lost_stripes += 1,
        }
    }

    let body_len = usize::try_from(layout.body_len).unwrap_or(usize::MAX);
    decoded.body.truncate(body_len);
    decoded
}

/// Returns the restored data shards of a stripe. Returns `None` if more shards have damage than
/// the stripe has parity shards.
fn restore(layout: &Layout, shards: &[Option<&[u8]>]) -> Option<Vec<(usize, Vec<u8>)>> {
    let data_shards = usize::from(layout.data_shards);
    let mut decoder = ReedSolomonDecoder::new(
        data_shards,
        usize::from(layout.parity_shards),
        layout.shard_size(),
    )
    .ok()?;
    for (index, shard) in shards.iter().enumerate() {
        let Some(payload) = shard else { continue };
        if index < data_shards {
            decoder.add_original_shard(index, payload).ok()?;
        } else {
            decoder
                .add_recovery_shard(index - data_shards, payload)
                .ok()?;
        }
    }
    let result = decoder.decode().ok()?;
    Some(
        result
            .restored_original_iter()
            .map(|(index, payload)| (index, payload.to_vec()))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| u8::try_from(index * 31 % 251).unwrap())
            .collect()
    }

    #[test]
    fn layout_has_parity_for_a_third_of_a_large_stripe() {
        let layout = Layout::for_body(40 * 1024).unwrap();
        assert_eq!(layout.stripes, 3);
        assert_eq!(layout.data_shards, 27);
        assert_eq!(layout.parity_shards, 14);
        let small = Layout::for_body(10).unwrap();
        assert_eq!(
            (small.stripes, small.data_shards, small.parity_shards),
            (1, 1, 2)
        );
        let one_stripe = Layout::for_body(5 * 512).unwrap();
        assert_eq!((one_stripe.data_shards, one_stripe.parity_shards), (5, 5));
    }

    #[test]
    fn decode_reverses_encode() {
        for len in [0, 1, 511, 512, 513, 100_000] {
            let data = body(len);
            let layout = Layout::for_body(len).unwrap();
            let physical = encode(&layout, &data).unwrap();
            let decoded = decode(&layout, &physical, 0);
            assert_eq!(decoded.body, data, "length {len}");
            assert_eq!(decoded.damaged_shards, 0);
        }
    }

    #[test]
    fn decode_restores_a_damaged_range() {
        let data = body(100_000);
        let layout = Layout::for_body(data.len()).unwrap();
        let mut physical = encode(&layout, &data).unwrap();
        for byte in physical.get_mut(10_000..30_000).unwrap() {
            *byte = 0xff;
        }
        let decoded = decode(&layout, &physical, 0);
        assert_eq!(decoded.body, data);
        assert!(decoded.restored_shards > 30);
        assert_eq!(decoded.lost_stripes, 0);
    }

    #[test]
    fn decode_restores_a_cut_end() {
        let data = body(100_000);
        let layout = Layout::for_body(data.len()).unwrap();
        let physical = encode(&layout, &data).unwrap();
        let cut = physical.get(..physical.len() * 4 / 5).unwrap();
        assert_eq!(decode(&layout, cut, 0).body, data);
    }

    #[test]
    fn decode_keeps_the_good_shards_of_a_lost_stripe() {
        let data = body(2000);
        let layout = Layout::for_body(data.len()).unwrap();
        let mut physical = encode(&layout, &data).unwrap();
        assert_eq!((layout.data_shards, layout.parity_shards), (4, 4));
        // Data shards 0 to 2 and parity shards 4 and 5: five damaged shards, one more than parity.
        for range in [0..3 * 516, 4 * 516..6 * 516] {
            for byte in physical.get_mut(range).unwrap() {
                *byte ^= 0x55;
            }
        }
        let decoded = decode(&layout, &physical, 0);
        assert_eq!(decoded.lost_stripes, 1);
        assert_eq!(decoded.body.get(1536..), data.get(1536..));
    }

    #[test]
    fn a_unit_crc_is_the_crc_of_a_zero_payload_and_the_raw_crc_of_the_payload() {
        let table = crc_table();
        let payload = body(512);
        let raw = payload
            .iter()
            .fold(0, |crc, &byte| crc_step(&table, crc, byte));
        let crc = u32::from_le_bytes(shard_crc(2, 7, &payload));
        let zero = u32::from_le_bytes(shard_crc(2, 7, &[0; 512]));
        assert_eq!(raw ^ crc, zero);
    }

    #[test]
    fn decode_restores_a_body_with_removed_bytes() {
        for (len, at, removed) in [
            (100_000, 30_000, 1433),
            (14_000, 2_049, 1433),
            (100_000, 5, 77),
        ] {
            let data = body(len);
            let layout = Layout::for_body(data.len()).unwrap();
            let mut physical = encode(&layout, &data).unwrap();
            physical.drain(at..at + removed);
            let decoded = decode(&layout, &physical, 0);
            assert_eq!(decoded.body, data, "length {len}, {removed} bytes at {at}");
            assert_eq!(decoded.lost_stripes, 0);
        }
    }

    #[test]
    fn decode_restores_a_body_with_added_bytes() {
        let data = body(100_000);
        let layout = Layout::for_body(data.len()).unwrap();
        let mut physical = encode(&layout, &data).unwrap();
        physical.splice(40_000..40_000, body(2_500));
        physical.splice(70_000..70_000, [0xee; 300]);
        let decoded = decode(&layout, &physical, 0);
        assert_eq!(decoded.body, data);
        assert_eq!(decoded.lost_stripes, 0);
    }

    #[test]
    fn decode_finds_units_after_the_start_moved() {
        let data = body(20_000);
        let layout = Layout::for_body(data.len()).unwrap();
        let physical = encode(&layout, &data).unwrap();
        let mut file = vec![0x11; 100];
        file.extend_from_slice(&physical);
        // The header gives the offset 150 for the body. The body is at the offset 100, as after a
        // loss of 50 bytes before it.
        let decoded = decode(&layout, &file, 150);
        assert_eq!(decoded.body, data);
    }

    #[test]
    fn validate_rejects_a_hostile_layout() {
        let layout = Layout {
            body_len: 0,
            shard_size: 512,
            data_shards: 32,
            parity_shards: 16,
            stripes: u32::MAX,
        };
        assert_eq!(layout.validate(), Err(StripeError::Layout));
    }
}
