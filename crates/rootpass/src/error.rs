//! Error codes (SPEC §15). rootcard's codes keep their meaning ([CNV-3]).

use core::fmt;

/// A rootpass error: one of rootpass's own codes, or a rootcard code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// A rootcard error code (rootcard §20).
    Rootcard(rootcard::Error),
    /// `bad_seed`
    BadSeed,
    /// `seed_changed`
    SeedChanged,
    /// `bad_kit`
    BadKit,
    /// `store_mismatch`
    StoreMismatch,
    /// `bad_keys`
    BadKeys,
    /// `bad_rotation`
    BadRotation,
    /// `stale`
    Stale,
    /// `fork`
    Fork,
    /// `bad_body`
    BadBody,
    /// `bad_item`
    BadItem,
    /// `bad_padding`
    BadPadding,
    /// `incomplete`
    Incomplete,
    /// `not_enrolled`
    NotEnrolled,
    /// `bad_enrollment`
    BadEnrollment,
    /// `bad_import`
    BadImport,
    /// `bad_totp`
    BadTotp,
    /// `bad_signal`
    BadSignal,
    /// `bad_breach_range`
    BadBreachRange,
}

impl Error {
    /// The stable error code.
    pub fn code(self) -> &'static str {
        match self {
            Error::Rootcard(e) => e.code(),
            Error::BadSeed => "bad_seed",
            Error::SeedChanged => "seed_changed",
            Error::BadKit => "bad_kit",
            Error::StoreMismatch => "store_mismatch",
            Error::BadKeys => "bad_keys",
            Error::BadRotation => "bad_rotation",
            Error::Stale => "stale",
            Error::Fork => "fork",
            Error::BadBody => "bad_body",
            Error::BadItem => "bad_item",
            Error::BadPadding => "bad_padding",
            Error::Incomplete => "incomplete",
            Error::NotEnrolled => "not_enrolled",
            Error::BadEnrollment => "bad_enrollment",
            Error::BadImport => "bad_import",
            Error::BadTotp => "bad_totp",
            Error::BadSignal => "bad_signal",
            Error::BadBreachRange => "bad_breach_range",
        }
    }

    /// rootpass's own codes, in the order of SPEC §15 (without the rootcard codes it reuses).
    pub const OWN: &'static [Error] = &[
        Error::BadSeed,
        Error::SeedChanged,
        Error::BadKit,
        Error::StoreMismatch,
        Error::BadKeys,
        Error::BadRotation,
        Error::Stale,
        Error::Fork,
        Error::BadBody,
        Error::BadItem,
        Error::BadPadding,
        Error::Incomplete,
        Error::NotEnrolled,
        Error::BadEnrollment,
        Error::BadImport,
        Error::BadTotp,
        Error::BadSignal,
        Error::BadBreachRange,
    ];

    pub(crate) const BAD_FIELD: Error = Error::Rootcard(rootcard::Error::BadField);
    pub(crate) const UNLOCK_FAILED: Error = Error::Rootcard(rootcard::Error::UnlockFailed);
    pub(crate) const TOO_LARGE: Error = Error::Rootcard(rootcard::Error::TooLarge);
}

impl From<rootcard::Error> for Error {
    fn from(e: rootcard::Error) -> Self {
        Error::Rootcard(e)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}

/// A result with a rootpass error.
pub type Result<T> = core::result::Result<T, Error>;
