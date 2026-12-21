//! Breach check (SPEC §13.2, [BRE-1]–[BRE-3]).
//!
//! The client hashes each password with SHA-1 through the platform and fetches the Pwned Passwords range of the hash's
//! first five hex characters; the core only splits the hash and reads the range response. SHA-1 here serves the other
//! service's protocol and never touches rootpass's keys, so the core uses only rootcard's primitives ([CRY-1]).

use crate::error::{Error, Result};
use zeroize::Zeroizing;

/// The most a range response may hold, in bytes ([BRE-2], [LIM-1]).
pub const RANGE_MAX: usize = 2 * 1024 * 1024;

/// The prefix (5 characters) and suffix (35 characters) in upper-case hex of a 20-byte SHA-1 hash ([BRE-2]). The
/// suffix is as secret as the hash, so it is erased when dropped. → `bad_field` when `sha1` is not 20 bytes.
pub fn split(sha1: &[u8]) -> Result<(String, Zeroizing<String>)> {
    if sha1.len() != 20 {
        return Err(Error::BAD_FIELD);
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = Zeroizing::new(String::with_capacity(40));
    for b in sha1 {
        hex.push(HEX[usize::from(b >> 4)] as char);
        hex.push(HEX[usize::from(b & 15)] as char);
    }
    Ok((hex[..5].to_owned(), Zeroizing::new(hex[5..].to_owned())))
}

/// The count of `suffix` in a range response, 0 when it is not listed ([BRE-3]). → `too_large` over [`RANGE_MAX`],
/// `bad_breach_range` for a malformed response or a `suffix` that is not 35 hex characters.
pub fn count(body: &str, suffix: &str) -> Result<u64> {
    if body.len() > RANGE_MAX {
        return Err(Error::TOO_LARGE);
    }
    let hex = |s: &str| s.len() == 35 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(suffix) {
        return Err(Error::BadBreachRange);
    }
    let body = body.strip_suffix('\n').unwrap_or(body);
    let body = body.strip_suffix('\r').unwrap_or(body);
    let mut found = 0;
    if body.is_empty() {
        return Ok(0);
    }
    for line in body.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let (s, n) = line.split_once(':').ok_or(Error::BadBreachRange)?;
        if !hex(s) || n.is_empty() || n.len() > 15 || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::BadBreachRange);
        }
        if s.eq_ignore_ascii_case(suffix) {
            found = n.parse::<u64>().map_err(|_| Error::BadBreachRange)?;
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0018A45C4D1DEF81644B54AB7F969B88D65";
    const B: &str = "00D4F6E8FA6EECAD2A3AA415EEC418D38EC";

    #[test]
    fn split_hash() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let h = [
            0x5B, 0xAA, 0x61, 0xE4, 0xC9, 0xB9, 0x3F, 0x3F, 0x06, 0x82, 0x25, 0x0B, 0x6C, 0xF8, 0x33, 0x1B, 0x7E, 0xE6,
            0x8F, 0xD8,
        ];
        let (p, s) = split(&h).unwrap();
        assert_eq!(p, "5BAA6");
        assert_eq!(s.as_str(), "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert!(matches!(split(&h[..19]), Err(e) if e == Error::BAD_FIELD));
    }

    #[test]
    fn accept() {
        let body = format!("{A}:10\r\n{B}:0\r\n");
        assert_eq!(count(&body, A).unwrap(), 10);
        assert_eq!(count(&body, &A.to_lowercase()).unwrap(), 10);
        assert_eq!(count(&body, B).unwrap(), 0); // padding
        assert_eq!(count(&format!("{A}:3\n{B}:4"), B).unwrap(), 4);
        assert_eq!(count(&body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8").unwrap(), 0);
        assert_eq!(count("", A).unwrap(), 0);
        assert_eq!(count(&format!("{A}:999999999999999"), A).unwrap(), 999_999_999_999_999);
    }

    #[test]
    fn reject() {
        for body in [
            format!("{A}10"),
            format!("{A}:"),
            format!("{A}:-1"),
            format!("{A}:1.5"),
            format!("{A}:1000000000000000"),
            format!("{A}X:1"),
            format!("{}:1", &A[..34]),
            format!("{A}:1\r\n\r\n"),
            format!("{A}:1\n\n{B}:2"),
            format!(" {A}:1"),
            "<html>".to_owned(),
        ] {
            assert_eq!(count(&body, A), Err(Error::BadBreachRange), "{body}");
        }
        assert_eq!(count(&format!("{A}:1"), "XYZ"), Err(Error::BadBreachRange));
        assert_eq!(count(&"0".repeat(RANGE_MAX + 1), A), Err(Error::TOO_LARGE));
    }
}
