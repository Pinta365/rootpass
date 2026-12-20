//! The rootcard half `R` (SPEC §3).

use crate::error::{Error, Result};
use crate::schema;
use rootcard::crypto::{argon2id, frame, frame_map, hkdf, sha256};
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

/// Argon2id memory in KiB for a master password ([PW-2]): rootcard's default (rootcard [LCK-6]).
pub const PASSWORD_M: u32 = 65536;
/// Argon2id passes for a master password ([PW-2]).
pub const PASSWORD_T: u32 = 3;

fn nfc(password: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    Zeroizing::new(password.nfc().collect())
}

/// The master password rules ([PW-3], as rootcard [LCK-8]): at least 12 Unicode scalar values after NFC and at most
/// 1 024 UTF-8 bytes. → `weak_password`
pub fn check_password(password: &str) -> Result<()> {
    let n = nfc(password);
    if n.chars().count() < 12 || n.len() > 1024 {
        return Err(Error::Rootcard(rootcard::Error::WeakPassword));
    }
    Ok(())
}

/// `R` of a password identity ([PW-2]): `HKDF(Argon2id(UTF-8(NFC(password)), salt, 65536, 3, 1), "",
/// frame("rootpass/seed/password/v1", { account }))`, where `salt` is the 16 bytes of the account id. Nothing checks the
/// password here: a wrong one gives another `R`, which opens nothing ([PW-4]). → `bad_field` for a rootcard account
/// id, `weak_password`
pub fn from_password(password: &str, account: &str) -> Result<RootcardHalf> {
    let salt = crate::account::salt(account)?;
    check_password(password)?;
    let pw = nfc(password);
    let a = argon2id(pw.as_bytes(), &salt, PASSWORD_M, PASSWORD_T, 1)?;
    Ok(hkdf(
        a.as_ref(),
        b"",
        &frame_map("rootpass/seed/password/v1", &Map::new().with("account", account)),
    ))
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

    /// [PW-2], [PW-3]: NFC, the account and the password all matter; weak passwords and rootcard ids are refused.
    #[test]
    fn password_half() {
        let account = crate::account::generate(&mut TestRandom::new(b"pw"));
        let other = crate::account::generate(&mut TestRandom::new(b"pw2"));
        // "é" precomposed and as e + combining acute are one password after NFC.
        let r = from_password("correct horse caf\u{e9}", &account).unwrap();
        assert_eq!(*from_password("correct horse cafe\u{301}", &account).unwrap(), *r);
        assert_ne!(*from_password("correct horse cafe", &account).unwrap(), *r);
        assert_ne!(*from_password("correct horse caf\u{e9}", &other).unwrap(), *r);
        let weak = Error::Rootcard(rootcard::Error::WeakPassword);
        assert_eq!(from_password("elevenchars", &account), Err(weak));
        assert_eq!(check_password("twelve chars"), Ok(()));
        assert_eq!(check_password(&"x".repeat(1025)), Err(weak));
        assert_eq!(
            from_password(
                "correct horse battery",
                "0000000000000000000000000000000000000000000000000000"
            ),
            Err(Error::BAD_FIELD)
        );
    }
}
