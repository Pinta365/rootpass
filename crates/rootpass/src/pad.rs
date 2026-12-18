//! Padding to size classes ([PAD-1]).

use crate::error::{Error, Result};
use zeroize::Zeroizing;

/// The smallest padded size.
pub const MIN_PADDED: usize = 512;

/// Pad `p` to `be32(len) ‖ p ‖ zeros`, of the smallest power of two ≥ 512 that holds it, at most `limit`. → `too_large`
pub fn pad(p: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let need = p.len().checked_add(4).ok_or(Error::TOO_LARGE)?;
    let mut size = MIN_PADDED;
    while size < need {
        size = size.checked_mul(2).ok_or(Error::TOO_LARGE)?;
    }
    if size > limit {
        return Err(Error::TOO_LARGE);
    }
    let len = u32::try_from(p.len()).map_err(|_| Error::TOO_LARGE)?;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(p);
    out.resize(size, 0);
    Ok(out)
}

/// Remove padding: a size of the sequence, a length that fits, and zero padding bytes. → `bad_padding`
pub fn unpad(padded: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let n = padded.len();
    if n < MIN_PADDED || n > limit || !n.is_power_of_two() {
        return Err(Error::BadPadding);
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len > n - 4 {
        return Err(Error::BadPadding);
    }
    // The size class must be the smallest that holds the content, so that one plaintext has one padded form.
    if n > MIN_PADDED && len + 4 <= n / 2 {
        return Err(Error::BadPadding);
    }
    if padded[4 + len..].iter().any(|b| *b != 0) {
        return Err(Error::BadPadding);
    }
    Ok(Zeroizing::new(padded[4..4 + len].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [PAD-1]
    #[test]
    fn sizes_and_rejects() {
        assert_eq!(pad(b"", 1 << 16).unwrap().len(), 512);
        assert_eq!(pad(&[1; 508], 1 << 16).unwrap().len(), 512);
        assert_eq!(pad(&[1; 509], 1 << 16).unwrap().len(), 1024);
        assert_eq!(pad(&[1; 2000], 1024), Err(Error::TOO_LARGE));
        let p = pad(b"hello", 4096).unwrap();
        assert_eq!(&unpad(&p, 4096).unwrap()[..], b"hello");

        let mut bad = p.to_vec();
        bad[100] = 1;
        assert_eq!(unpad(&bad, 4096), Err(Error::BadPadding));
        let mut long = p.to_vec();
        long[2] = 0xff;
        assert_eq!(unpad(&long, 4096), Err(Error::BadPadding));
        assert_eq!(unpad(&[0; 600], 4096), Err(Error::BadPadding));
        let mut oversized = vec![0u8; 1024];
        oversized[3] = 5;
        assert_eq!(unpad(&oversized, 4096), Err(Error::BadPadding));
        assert_eq!(unpad(&p, 256), Err(Error::BadPadding));
    }
}
