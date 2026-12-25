//! Just enough ZIP to take one named file out of an archive (a 1Password 1PUX export, [EXP-4]).
//!
//! Reads the end of central directory record and the central directory, then the one entry's local header and data,
//! stored or deflated (APPNOTE 4.4.5 methods 0 and 8). Sizes come from the central directory, so an entry written
//! with a data descriptor is read as well. ZIP64, encryption and multi-disk archives are refused, the stated size is
//! checked against the import limit (`too_large`) before anything is inflated, and the inflated size must be the stated
//! one. The CRC is not checked: the JSON parser and the item checks that follow refuse what a damaged entry gives. The
//! input is untrusted and fuzzed with the other parsers.

use super::{IMPORT_LIMIT, bad};
use crate::error::{Error, Result};
use zeroize::Zeroizing;

const EOCD: u32 = 0x0605_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// Whether the bytes start like a ZIP archive.
pub(super) fn is_zip(b: &[u8]) -> bool {
    b.starts_with(b"PK\x03\x04")
}

/// `a + b`, or `bad_import` on overflow: offsets come from the archive, and `usize` is 32 bits in WebAssembly.
fn add(a: usize, b: usize) -> Result<usize> {
    a.checked_add(b).ok_or_else(bad)
}

fn u16_at(b: &[u8], i: usize) -> Result<usize> {
    let x = b.get(i..add(i, 2)?).ok_or_else(bad)?;
    Ok(usize::from(u16::from_le_bytes([x[0], x[1]])))
}

fn u32_at(b: &[u8], i: usize) -> Result<u32> {
    let x = b.get(i..add(i, 4)?).ok_or_else(bad)?;
    Ok(u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}

fn usize_at(b: &[u8], i: usize) -> Result<usize> {
    usize::try_from(u32_at(b, i)?).map_err(|_| bad())
}

/// The contents of the entry named `name`, erased when dropped: it holds every password of the export. → `bad_import`
pub(super) fn entry(b: &[u8], name: &str) -> Result<Zeroizing<Vec<u8>>> {
    // The end record is the last 22 bytes plus a comment of at most 65535 bytes.
    let lo = b.len().saturating_sub(22 + 65_535);
    let eocd = (lo..=b.len().saturating_sub(22))
        .rev()
        .find(|&i| u32_at(b, i).ok() == Some(EOCD))
        .ok_or_else(bad)?;
    if u16_at(b, eocd + 4)? != 0 || u16_at(b, eocd + 6)? != 0 {
        return Err(bad()); // multi-disk
    }
    let count = u16_at(b, eocd + 10)?;
    let mut at = usize_at(b, eocd + 16)?;
    if at == 0xFFFF_FFFF || count == 0xFFFF {
        return Err(bad()); // ZIP64
    }
    for _ in 0..count {
        if u32_at(b, at)? != CENTRAL {
            return Err(bad());
        }
        let flags = u16_at(b, at + 8)?;
        let method = u16_at(b, at + 10)?;
        let csize = usize_at(b, at + 20)?;
        let usize_ = usize_at(b, at + 24)?;
        let nlen = u16_at(b, at + 28)?;
        let elen = u16_at(b, at + 30)?;
        let clen = u16_at(b, at + 32)?;
        let local = usize_at(b, at + 42)?;
        let name_at = add(at, 46)?;
        let n = b.get(name_at..add(name_at, nlen)?).ok_or_else(bad)?;
        at = add(add(add(name_at, nlen)?, elen)?, clen)?;
        if n != name.as_bytes() {
            continue;
        }
        if flags & 1 != 0 || csize == 0xFFFF_FFFF || usize_ == 0xFFFF_FFFF {
            return Err(bad()); // encrypted or ZIP64
        }
        if usize_ > IMPORT_LIMIT {
            // As for the same file unpacked ([LIM-1]).
            return Err(Error::Rootcard(rootcard::Error::TooLarge));
        }
        if u32_at(b, local)? != LOCAL {
            return Err(bad());
        }
        let start = add(
            add(add(local, 30)?, u16_at(b, add(local, 26)?)?)?,
            u16_at(b, add(local, 28)?)?,
        )?;
        let data = b.get(start..add(start, csize)?).ok_or_else(bad)?;
        // Deflate expands at most about 1032 to 1, and stored data not at all: a stated size beyond what the data can
        // give is refused before the buffer for it is made.
        let most = if method == 0 {
            csize
        } else if method == 8 {
            csize.saturating_mul(1032)
        } else {
            return Err(bad());
        };
        if usize_ > most {
            return Err(bad());
        }
        // One buffer of the stated size, inflated into in place, so no copy is left behind unerased.
        let mut out = Zeroizing::new(vec![0u8; usize_]);
        if method == 0 {
            if data.len() != usize_ {
                return Err(bad());
            }
            out.copy_from_slice(data);
        } else {
            // A stream longer than the stated size fails (`HasMoreOutput`), a shorter one is caught below.
            let n = miniz_oxide::inflate::decompress_slice_iter_to_slice(&mut out, core::iter::once(data), false, true)
                .map_err(|_| bad())?;
            if n != usize_ {
                return Err(bad());
            }
        }
        return Ok(out);
    }
    Err(bad())
}
