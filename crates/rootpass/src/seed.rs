//! The rootcard half `R` (SPEC §3).

use crate::error::{Error, Result};
use crate::schema;
use rootcard::crypto::{frame, sha256};
use rootcard::json::{Map, Value};
use zeroize::Zeroizing;

/// The private data key that holds `R` ([RC-1]).
pub const SEED_KEY: &str = "app.rootpass.seed";

/// The rootcard half: 32 random bytes.
pub type RootcardHalf = Zeroizing<[u8; 32]>;

/// Generate `R` ([RC-1], [RC-3]).
pub fn generate<R: crate::Random>(rng: &mut R) -> RootcardHalf {
    let mut r = Zeroizing::new([0u8; 32]);
    rng.fill(r.as_mut());
    r
}

/// The private data value `{ "v": 1, "seed": "<b64u>" }` ([RC-1]).
pub fn to_value(r: &[u8; 32]) -> Value {
    Map::new().with("v", 1i64).with("seed", schema::b64(r)).into()
}

/// Parse the private data value ([RC-1]). → `bad_seed`
pub fn from_value(v: &Value) -> Result<RootcardHalf> {
    let parse = || -> Result<[u8; 32]> {
        let m = schema::obj(v)?;
        schema::members(m, &["v", "seed"], &[])?;
        schema::version(m)?;
        schema::bytes::<32>(m, "seed")
    };
    parse().map(Zeroizing::new).map_err(|_| Error::BadSeed)
}

/// `pin(R) = SHA-256(frame("rootpass/seed/pin/v1", R))` ([RC-4]).
pub fn pin(r: &[u8; 32]) -> [u8; 32] {
    sha256(&frame("rootpass/seed/pin/v1", r))
}

/// Check `R` read from the rootcard vault against a device's pin ([RC-4]). → `seed_changed`
pub fn check_pin(r: &[u8; 32], expected: &[u8; 32]) -> Result<()> {
    if rootcard::crypto::ct_eq(&pin(r), expected) {
        Ok(())
    } else {
        Err(Error::SeedChanged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::testing::TestRandom;

    /// [RC-1], [RC-4]
    #[test]
    fn value_and_pin() {
        let r = generate(&mut TestRandom::new(b"seed"));
        let v = to_value(&r);
        assert_eq!(*from_value(&v).unwrap(), *r);
        assert_eq!(from_value(&Value::Int(1)), Err(Error::BadSeed));
        let extra = Map::new()
            .with("v", 1i64)
            .with("seed", schema::b64(&*r))
            .with("x", 1i64);
        assert_eq!(from_value(&extra.into()), Err(Error::BadSeed));
        let short = Map::new().with("v", 1i64).with("seed", schema::b64(&[0; 31]));
        assert_eq!(from_value(&short.into()), Err(Error::BadSeed));
        let p = pin(&r);
        assert!(check_pin(&r, &p).is_ok());
        assert_eq!(check_pin(&[0; 32], &p), Err(Error::SeedChanged));
    }
}
