//! Account ids and the source of the first half `R` (SPEC §3, §3.1).
//!
//! An identity gets `R` from one of two sources, fixed when it is made ([S1-1]): the rootcard vault of a rootcard
//! identity, or a master password. The form of the account id says which, so no key, wrap or request of one kind can be
//! taken for the other ([S1-2]).

use crate::error::{Error, Result};
use rootcard::encoding::{base32_decode, base32_encode};

/// Where an identity's `R` comes from ([S1-1]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The rootcard vault's private data ([RC-1]).
    Rootcard,
    /// A master password ([PW-2]).
    Password,
}

impl Source {
    /// The name clients store and show: `rootcard` or `password`.
    pub fn name(self) -> &'static str {
        match self {
            Source::Rootcard => "rootcard",
            Source::Password => "password",
        }
    }
}

/// The first character of a password identity's account id. It is not in rootcard's base32 alphabet, so a rootcard
/// account id never starts with it ([S1-2]).
pub const PASSWORD_PREFIX: char = 'U';

/// The source of `R` for `account`, from the id's form ([S1-2]): a rootcard account id (rootcard [ID-3]), or `U` and
/// the 26 base32 characters of 16 bytes ([PW-1]). → `bad_field`
pub fn source(account: &str) -> Result<Source> {
    match account.strip_prefix(PASSWORD_PREFIX) {
        Some(rest) => {
            // Exactly one written form per id: 26 characters leave two spare bits, which are zero.
            let raw = base32_decode(rest, 16).map_err(|_| Error::BAD_FIELD)?;
            if base32_encode(&raw) != rest {
                return Err(Error::BAD_FIELD);
            }
            Ok(Source::Password)
        }
        None => {
            rootcard::id::check_account_id(account)?;
            Ok(Source::Rootcard)
        }
    }
}

/// Check an account id of either kind ([S1-2]). → `bad_field`
pub fn check(account: &str) -> Result<()> {
    source(account).map(|_| ())
}

/// A typed password account id in strict form: case, spaces, hyphens and the look-alike letters of rootcard §3.2 are
/// forgiven ([PW-1]). → `bad_field`
pub fn parse_typed(text: &str) -> Result<String> {
    let t: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let rest = match t.chars().next() {
        Some(c) if c.eq_ignore_ascii_case(&PASSWORD_PREFIX) => &t[1..],
        _ => return Err(Error::BAD_FIELD),
    };
    let id = format!("{PASSWORD_PREFIX}{}", rootcard::encoding::base32_normalize(rest));
    check(&id)?;
    Ok(id)
}

/// A new password identity's account id ([PW-1]).
pub fn generate<R: crate::Random>(rng: &mut R) -> String {
    let salt: [u8; 16] = rng.bytes();
    format!("{PASSWORD_PREFIX}{}", base32_encode(&salt))
}

/// The 16 bytes of a password identity's account id, the Argon2id salt ([PW-2]). → `bad_field` for another kind
pub fn salt(account: &str) -> Result<[u8; 16]> {
    let rest = account.strip_prefix(PASSWORD_PREFIX).ok_or(Error::BAD_FIELD)?;
    let raw = base32_decode(rest, 16).map_err(|_| Error::BAD_FIELD)?;
    let mut s = [0u8; 16];
    s.copy_from_slice(&raw);
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::testing::TestRandom;

    const ROOTCARD: &str = "0000000000000000000000000000000000000000000000000000";

    /// [S1-2], [PW-1]: the two forms never overlap.
    #[test]
    fn forms() {
        let a = generate(&mut TestRandom::new(b"account"));
        assert_eq!(a.len(), 27);
        assert_eq!(source(&a), Ok(Source::Password));
        assert_eq!(source(ROOTCARD), Ok(Source::Rootcard));
        assert_eq!(salt(&a).unwrap().len(), 16);
        assert_eq!(generate(&mut TestRandom::new(b"account")), a);
        assert_eq!(salt(ROOTCARD), Err(Error::BAD_FIELD));
        assert_eq!(
            parse_typed(&format!(" {}-{} ", a[..9].to_lowercase(), &a[9..])),
            Ok(a.clone())
        );
        assert_eq!(parse_typed(ROOTCARD), Err(Error::BAD_FIELD));
        // A rootcard id is never a password id and the other way round.
        assert!(rootcard::id::check_account_id(&a).is_err());
        for bad in [
            "",
            "U",
            &a[1..],
            &a[..26],
            &format!("{a}0"),
            &a.to_lowercase(),
            &format!("U{ROOTCARD}"),
            &format!("V{}", &a[1..]),
            &ROOTCARD[1..],
        ] {
            assert_eq!(source(bad), Err(Error::BAD_FIELD), "{bad}");
        }
    }
}
