//! A frame head has a sync marker, the kind, the payload length and a CRC-32. The CRC covers the
//! kind and the length. After a damaged range, the reader finds the next frame by its sync marker.

use crate::codec::{Reader, crc32, put_u8, put_u32};

/// The sync marker: eight fixed bytes from a random source. At one offset, encrypted data is
/// equal to them with a probability of 2^-64.
pub(crate) const SYNC: [u8; 8] = [0x9e, 0x5a, 0xc3, 0x17, 0x7b, 0xe4, 0x28, 0xd1];
pub(crate) const HEAD_LEN: usize = SYNC.len() + 1 + 4 + 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Item = 1,
    Manifest = 2,
    Meta = 3,
}

impl Kind {
    pub(crate) const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Item),
            2 => Some(Self::Manifest),
            3 => Some(Self::Meta),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Frame<'a> {
    pub(crate) kind: u8,
    pub(crate) payload: &'a [u8],
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scan<'a> {
    pub(crate) frames: Vec<Frame<'a>>,
    /// Sync markers with a wrong CRC or a payload past the end of the body.
    pub(crate) broken_heads: usize,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the payload of a frame is longer than 4 GiB")]
pub(crate) struct TooLong;

pub(crate) fn write(out: &mut Vec<u8>, kind: Kind, payload: &[u8]) -> Result<(), TooLong> {
    let len = u32::try_from(payload.len()).map_err(|_| TooLong)?;
    let kind = kind as u8;
    out.extend_from_slice(&SYNC);
    put_u8(out, kind);
    put_u32(out, len);
    put_u32(out, crc32(&[&[kind], &len.to_le_bytes()]));
    out.extend_from_slice(payload);
    Ok(())
}

fn find_sync(body: &[u8], from: usize) -> Option<usize> {
    body.get(from..)?
        .windows(SYNC.len())
        .position(|window| window == SYNC)
        .map(|position| from + position)
}

fn read_at(body: &[u8], start: usize) -> Option<(Frame<'_>, usize)> {
    let mut reader = Reader::new(body.get(start..)?);
    reader.take(SYNC.len())?;
    let kind = reader.u8()?;
    let len = reader.u32()?;
    let crc = reader.u32()?;
    if crc != crc32(&[&[kind], &len.to_le_bytes()]) {
        return None;
    }
    let payload = reader.take(usize::try_from(len).ok()?)?;
    Some((Frame { kind, payload }, start + HEAD_LEN + payload.len()))
}

/// Returns each frame with a valid head. The payload of a frame can still be damaged.
pub(crate) fn scan(body: &[u8]) -> Scan<'_> {
    let mut scan = Scan::default();
    let mut position = 0;
    while let Some(start) = find_sync(body, position) {
        match read_at(body, start) {
            Some((frame, end)) => {
                scan.frames.push(frame);
                position = end;
            }
            None => {
                scan.broken_heads += 1;
                position = start + 1;
            }
        }
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> Vec<u8> {
        let mut out = Vec::new();
        write(&mut out, Kind::Manifest, b"first").unwrap();
        write(&mut out, Kind::Item, b"second").unwrap();
        write(&mut out, Kind::Item, b"third").unwrap();
        out
    }

    #[test]
    fn scan_reads_each_frame() {
        let out = body();
        let scan = scan(&out);
        assert_eq!(scan.broken_heads, 0);
        let payloads: Vec<&[u8]> = scan.frames.iter().map(|frame| frame.payload).collect();
        assert_eq!(payloads, [&b"first"[..], b"second", b"third"]);
    }

    #[test]
    fn scan_finds_the_next_frame_after_a_damaged_head() {
        let mut out = body();
        let second = HEAD_LEN + 5;
        *out.get_mut(second + SYNC.len() + 2).unwrap() ^= 0x40;
        let scan = scan(&out);
        assert_eq!(scan.broken_heads, 1);
        let payloads: Vec<&[u8]> = scan.frames.iter().map(|frame| frame.payload).collect();
        assert_eq!(payloads, [&b"first"[..], b"third"]);
    }

    #[test]
    fn scan_skips_a_frame_past_the_end() {
        let out = body();
        let cut = out.get(..out.len() - 2).unwrap();
        assert_eq!(scan(cut).frames.len(), 2);
        assert_eq!(scan(cut).broken_heads, 1);
    }
}
