//! The emergency kit (SPEC §5).

use crate::error::{Error, Result};
use rootcard::crypto::{frame, frame_map, hkdf, sha256, x25519_public};
use rootcard::encoding::{B32, base32_decode, base32_encode, base32_normalize};
use rootcard::json::Map;
use zeroize::Zeroizing;

fn checksum(k: &[u8; 32]) -> String {
    base32_encode(&sha256(&frame("rootpass/kit/check/v1", k)))[..4].to_string()
}

/// Generate a kit code `K` ([KIT-1]).
pub fn generate<R: crate::Random>(rng: &mut R) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    rng.fill(k.as_mut());
    k
}

/// The written form `RP1-XXXX-…-CCCC`: 52 characters of `b32(K)` and a 4-character checksum, in groups of four ([KIT-1]).
pub fn format(k: &[u8; 32]) -> Zeroizing<String> {
    let mut body = Zeroizing::new(base32_encode(k));
    body.push_str(&checksum(k));
    let groups: Vec<&str> = (0..14).map(|i| &body[i * 4..i * 4 + 4]).collect();
    Zeroizing::new(format!("RP1-{}", groups.join("-")))
}

/// Parse a typed kit code ([KIT-1]): as rootcard [RK-2], with the prefix `RP1` and the kit checksum. → `bad_kit`
pub fn parse(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut s: Zeroizing<String> = Zeroizing::new(text.chars().filter(|c| *c != '-' && *c != ' ').collect());
    if s.chars().count() == 59 && s.get(..3).is_some_and(|p| p.eq_ignore_ascii_case("RP1")) {
        s = Zeroizing::new(s[3..].to_string());
    }
    if s.len() != 56 || !s.is_ascii() {
        return Err(Error::BadKit);
    }
    let n = Zeroizing::new(base32_normalize(&s));
    if !n.bytes().all(|c| B32.contains(&c)) {
        return Err(Error::BadKit);
    }
    let raw = Zeroizing::new(base32_decode(&n[..52], 32).map_err(|_| Error::BadKit)?);
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&raw);
    if n[52..] != checksum(&k) {
        return Err(Error::BadKit);
    }
    Ok(k)
}

/// The kit's X25519 secret `HKDF(K ‖ R, "", frame("rootpass/kit/box/v1", { account }))` ([KIT-3]).
pub fn kit_secret(k: &[u8; 32], r: &[u8; 32], account: &str) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(k);
    ikm[32..].copy_from_slice(r);
    hkdf(
        ikm.as_ref(),
        b"",
        &frame_map("rootpass/kit/box/v1", &Map::new().with("account", account)),
    )
}

/// The kit `box` public key ([KIT-3]). Confidential ([HED-12]).
pub fn kit_box(k: &[u8; 32], r: &[u8; 32], account: &str) -> [u8; 32] {
    x25519_public(&kit_secret(k, r, account))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::testing::TestRandom;

    /// [KIT-1]
    #[test]
    fn written_form() {
        let k = generate(&mut TestRandom::new(b"kit"));
        let w = format(&k);
        assert_eq!(w.len(), 73);
        assert!(w.starts_with("RP1-"));
        assert_eq!(*parse(&w).unwrap(), *k);
        assert_eq!(*parse(&w.to_lowercase()).unwrap(), *k);
        assert_eq!(*parse(&w[4..].replace('-', " ")).unwrap(), *k);
        let mut bad = w.to_string();
        let last = bad.pop().unwrap();
        bad.push(if last == '0' { '1' } else { '0' });
        assert_eq!(parse(&bad), Err(Error::BadKit));
        assert_eq!(parse("RP1-ABCD"), Err(Error::BadKit));
        // A rootcard recovery key is never accepted as a kit.
        let rk = rootcard::recovery::format_recovery_key(&k);
        assert_eq!(parse(&rk), Err(Error::BadKit));
    }

    /// [KIT-3]: the kit box needs both K and R.
    #[test]
    fn kit_box_needs_both() {
        let a = "0000000000000000000000000000000000000000000000000000";
        let b = kit_box(&[1; 32], &[2; 32], a);
        assert_ne!(b, kit_box(&[3; 32], &[2; 32], a));
        assert_ne!(b, kit_box(&[1; 32], &[3; 32], a));
    }
}
