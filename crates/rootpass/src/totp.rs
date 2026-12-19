//! One-time codes for other services (SPEC §13.1, [TOT-1]–[TOT-3]).
//!
//! The core parses and normalizes `otpauth://totp` URIs, computes the time step and truncates an HMAC to a code. The
//! HMAC itself (SHA-1, SHA-256 or SHA-512 by RFC 6238) is computed by the client with the platform (WebCrypto,
//! `javax.crypto.Mac`): it is a computation for a third party's protocol, never used for rootpass's own keys, and the
//! core uses only rootcard's primitives ([CRY-1]).

use crate::error::{Error, Result};
use zeroize::Zeroizing;

/// The longest secret accepted, in bytes ([TOT-1]).
pub const SECRET_MAX: usize = 128;
/// The longest URI accepted, in bytes ([TOT-1]).
pub const URI_MAX: usize = 2048;

/// The HMAC hash of a TOTP ([TOT-1]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl Algorithm {
    /// The name in a URI: `SHA1`, `SHA256` or `SHA512`.
    pub fn name(self) -> &'static str {
        match self {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        }
    }

    /// The length of the HMAC output in bytes.
    pub fn mac_len(self) -> usize {
        match self {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
            Algorithm::Sha512 => 64,
        }
    }
}

/// A parsed TOTP ([TOT-1]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totp {
    /// The shared secret.
    pub secret: Zeroizing<Vec<u8>>,
    /// The HMAC hash.
    pub algorithm: Algorithm,
    /// Digits of a code, 6 to 8.
    pub digits: u32,
    /// Seconds per step, 1 to 300.
    pub period: u64,
    /// The issuer, or empty.
    pub issuer: String,
    /// The label (usually the account name at the issuer), or empty.
    pub label: String,
}

fn bad() -> Error {
    Error::BadTotp
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32, case-insensitive; spaces, hyphens and `=` padding are ignored.
fn base32_decode(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        if c == b' ' || c == b'-' || c == b'=' {
            continue;
        }
        let v = B32.iter().position(|b| *b == c.to_ascii_uppercase()).ok_or_else(bad)? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn base32_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for x in b {
        acc = (acc << 8) | u32::from(*x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn percent_decode(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).ok_or_else(bad)?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| bad())?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| bad())
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parse an `otpauth://totp/…` URI or a bare base32 secret ([TOT-1]). → `bad_totp`
pub fn parse(text: &str) -> Result<Totp> {
    let text = text.trim();
    if text.is_empty() || text.len() > URI_MAX {
        return Err(bad());
    }
    let mut t = Totp {
        secret: Zeroizing::new(Vec::new()),
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        issuer: String::new(),
        label: String::new(),
    };
    let scheme = "otpauth://";
    if text.len() > scheme.len() && text.get(..scheme.len()).is_some_and(|p| p.eq_ignore_ascii_case(scheme)) {
        let rest = &text[scheme.len()..];
        let (kind, rest) = rest.split_once('/').ok_or_else(bad)?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(bad());
        }
        let (label, query) = rest.split_once('?').ok_or_else(bad)?;
        // The issuer prefix is split at a literal colon, before decoding ([TOT-1]).
        let mut seen: Vec<String> = Vec::new();
        let mut label_issuer = String::new();
        t.label = match label.split_once(':') {
            Some((i, l)) => {
                label_issuer = percent_decode(i)?.trim().into();
                percent_decode(l)?.trim().into()
            }
            None => percent_decode(label)?.trim().into(),
        };
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = k.to_ascii_lowercase();
            if seen.contains(&k) {
                return Err(bad());
            }
            seen.push(k.clone());
            let v = percent_decode(v)?;
            match k.as_str() {
                "secret" => t.secret = base32_decode(&v)?,
                "issuer" => t.issuer = v.trim().into(),
                "algorithm" => {
                    t.algorithm = match v.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(bad()),
                    }
                }
                "digits" => t.digits = small(&v, 6, 8)? as u32,
                "period" => t.period = small(&v, 1, 300)?,
                _ => {}
            }
        }
        if t.issuer.is_empty() {
            t.issuer = label_issuer;
        }
    } else {
        t.secret = base32_decode(text)?;
    }
    if t.secret.is_empty() || t.secret.len() > SECRET_MAX {
        return Err(bad());
    }
    Ok(t)
}

fn small(v: &str, lo: u64, hi: u64) -> Result<u64> {
    if v.is_empty() || v.len() > 3 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let n: u64 = v.parse().map_err(|_| bad())?;
    if (lo..=hi).contains(&n) { Ok(n) } else { Err(bad()) }
}

impl Totp {
    /// The normalized URI that a client stores in a login's `totp` field ([TOT-1]).
    pub fn to_uri(&self) -> String {
        let label = match (self.issuer.is_empty(), self.label.is_empty()) {
            (false, false) => format!("{}:{}", percent_encode(&self.issuer), percent_encode(&self.label)),
            (false, true) => format!("{}:", percent_encode(&self.issuer)),
            _ => percent_encode(&self.label),
        };
        let mut uri = format!("otpauth://totp/{label}?secret={}", base32_encode(&self.secret));
        if !self.issuer.is_empty() {
            uri.push_str(&format!("&issuer={}", percent_encode(&self.issuer)));
        }
        if self.algorithm != Algorithm::Sha1 {
            uri.push_str(&format!("&algorithm={}", self.algorithm.name()));
        }
        if self.digits != 6 {
            uri.push_str(&format!("&digits={}", self.digits));
        }
        if self.period != 30 {
            uri.push_str(&format!("&period={}", self.period));
        }
        uri
    }

    /// The HMAC message for time `now` (seconds): the step `⌊now / period⌋` as 8 bytes big-endian ([TOT-2]).
    pub fn counter(&self, now: i64) -> [u8; 8] {
        (now.max(0) as u64 / self.period).to_be_bytes()
    }

    /// Seconds until the next step ([TOT-2]).
    pub fn remaining(&self, now: i64) -> u64 {
        self.period - now.max(0) as u64 % self.period
    }

    /// The code from the HMAC of [`Totp::counter`] (RFC 4226 §5.3 dynamic truncation) ([TOT-2]). → `bad_totp`
    pub fn code(&self, mac: &[u8]) -> Result<String> {
        code(mac, self.algorithm, self.digits)
    }
}

/// Truncate an HMAC to a code of `digits` digits (RFC 4226 §5.3) ([TOT-2]). → `bad_totp` if `mac` has the wrong length
pub fn code(mac: &[u8], algorithm: Algorithm, digits: u32) -> Result<String> {
    if mac.len() != algorithm.mac_len() || !(6..=8).contains(&digits) {
        return Err(bad());
    }
    let off = (mac[mac.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(mac[off] & 0x7f) << 24)
        | (u32::from(mac[off + 1]) << 16)
        | (u32::from(mac[off + 2]) << 8)
        | u32::from(mac[off + 3]);
    let n = bin % 10u32.pow(digits);
    Ok(format!("{n:0width$}", width = digits as usize))
}

/// A new TOTP with a 20-byte secret, SHA-1, 6 digits and 30 seconds ([TOT-3]).
pub fn generate<R: crate::Random>(rng: &mut R, issuer: &str, label: &str) -> Totp {
    let mut secret = Zeroizing::new(vec![0u8; 20]);
    rng.fill(&mut secret);
    Totp {
        secret,
        algorithm: Algorithm::Sha1,
        digits: 6,
        period: 30,
        issuer: issuer.trim().into(),
        label: label.trim().into(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        rootcard::encoding::hex_decode(s).unwrap()
    }

    #[test]
    fn rfc4226_truncation() {
        // RFC 4226 Appendix D: HMAC-SHA-1 of counters 0 and 1 with the secret "12345678901234567890".
        let mac0 = hex("cc93cf18508d94934c64b65d8ba7667fb7cde4b0");
        assert_eq!(code(&mac0, Algorithm::Sha1, 6).unwrap(), "755224");
        let mac1 = hex("75a48a19d4cbe100644e8ac1397eea747a2d33ab");
        assert_eq!(code(&mac1, Algorithm::Sha1, 6).unwrap(), "287082");
        assert_eq!(code(&mac1, Algorithm::Sha1, 8).unwrap(), "94287082");
        assert_eq!(code(&mac1[..19], Algorithm::Sha1, 6).err(), Some(Error::BadTotp));
        assert_eq!(code(&mac1, Algorithm::Sha256, 6).err(), Some(Error::BadTotp));
        assert_eq!(code(&mac1, Algorithm::Sha1, 9).err(), Some(Error::BadTotp));
    }

    #[test]
    fn counter_and_remaining() {
        let t = parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(&*t.secret, b"12345678901234567890");
        // RFC 6238 Appendix B: T = 0x0000000000000001 at 59 s, 0x00000000023523EC at 1111111109 s.
        assert_eq!(t.counter(59), 1u64.to_be_bytes());
        assert_eq!(t.counter(1_111_111_109), 0x0235_23ECu64.to_be_bytes());
        assert_eq!(t.remaining(59), 1);
        assert_eq!(t.remaining(60), 30);
    }

    #[test]
    fn uris() {
        let t = parse("otpauth://totp/Example:alice%40example.com?secret=jbsw y3dp-ehpk3pxp&issuer=Example").unwrap();
        assert_eq!(t.issuer, "Example");
        assert_eq!(t.label, "alice@example.com");
        assert_eq!(
            t.to_uri(),
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
        );
        let t =
            parse("OTPAUTH://TOTP/ACME%20Co:john?SECRET=JBSWY3DPEHPK3PXP&algorithm=sha256&digits=8&period=60").unwrap();
        assert_eq!(t.issuer, "ACME Co");
        assert_eq!((t.algorithm, t.digits, t.period), (Algorithm::Sha256, 8, 60));
        assert_eq!(
            t.to_uri(),
            "otpauth://totp/ACME%20Co:john?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60"
        );
        assert_eq!(parse(&t.to_uri()).unwrap(), t);
        let bare = parse("jbswy3dpehpk3pxp").unwrap();
        assert_eq!(bare.to_uri(), "otpauth://totp/?secret=JBSWY3DPEHPK3PXP");
        assert_eq!(parse(&bare.to_uri()).unwrap(), bare);
    }

    #[test]
    fn round_trips() {
        for text in [
            "otpauth://totp/a%3Ab?secret=JBSWY3DP",
            "otpauth://totp/Issuer?secret=JBSWY3DP&issuer=Issuer",
            "otpauth://totp/x:?secret=JBSWY3DP",
            "otpauth://totp/%20a%20:%20b%20?secret=JBSWY3DP&issuer=%20c",
            "otpauth://totp/%E2%9C%93:%26%3D%3F?secret=JBSWY3DP",
            "otpauth://totp/a:b:c?secret=JBSWY3DP",
        ] {
            let t = parse(text).unwrap();
            assert_eq!(parse(&t.to_uri()).unwrap(), t, "{text}");
        }
    }

    #[test]
    fn rejects() {
        for bad in [
            "",
            "otpauth://hotp/x?secret=JBSWY3DP&counter=1",
            "otpauth://totp/x",
            "otpauth://totp/x?issuer=a",
            "otpauth://totp/x?secret=JBSWY3DP&secret=JBSWY3DP",
            "otpauth://totp/x?secret=JBSWY3DP&digits=5",
            "otpauth://totp/x?secret=JBSWY3DP&digits=9",
            "otpauth://totp/x?secret=JBSWY3DP&period=0",
            "otpauth://totp/x?secret=JBSWY3DP&period=301",
            "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5",
            "otpauth://totp/%ZZ?secret=JBSWY3DP",
            "otpauth://totp/x?secret=JBSWY3D1",
            "not a secret!",
        ] {
            assert_eq!(parse(bad).err(), Some(Error::BadTotp), "{bad}");
        }
        assert!(parse(&"A".repeat(206)).is_ok());
        assert_eq!(parse(&"A".repeat(206 + 8)).err(), Some(Error::BadTotp));
    }

    #[test]
    fn generated() {
        let mut rng = rootcard::testing::TestRandom::new(b"totp");
        let t = generate(&mut rng, "rootpass", "me");
        assert_eq!(t.secret.len(), 20);
        assert_eq!(parse(&t.to_uri()).unwrap(), t);
    }
}
