//! Signals for direct sync between devices (SPEC §11.5, [PER-1]).
//!
//! A signal carries a WebRTC session description from one device to another through the server's signal queue
//! ([SRV-17]). It is signed with the sender's device `auth` key, so the DTLS fingerprint inside the description binds the
//! connection to the two devices: the server or a relay cannot sit in the middle.

use crate::device::{DeviceId, DeviceKeys};
use crate::error::{Error, Result};
use crate::schema;
use rootcard::crypto::{ed25519_verify, frame_map};
use rootcard::json::{Map, Value, canonical, parse_limited};

/// The largest signal in bytes ([PER-1], [SRV-17]).
pub const SIGNAL_LIMIT: usize = 16 * 1024;
/// The largest session description in bytes ([PER-1]).
pub const SDP_LIMIT: usize = 12 * 1024;
/// How far a signal's time may be from the receiver's clock, in seconds ([PER-1]).
pub const SIGNAL_SKEW: i64 = 120;

/// The kind of a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The first message of a connection attempt.
    Offer,
    /// The reply to an offer, with the same `sid`.
    Answer,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Offer => "offer",
            Kind::Answer => "answer",
        }
    }

    fn parse(s: &str) -> Result<Kind> {
        match s {
            "offer" => Ok(Kind::Offer),
            "answer" => Ok(Kind::Answer),
            _ => Err(Error::BAD_FIELD),
        }
    }
}

/// A verified signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    /// The identity.
    pub account: String,
    /// The sending device.
    pub from: DeviceId,
    /// The receiving device.
    pub to: DeviceId,
    /// The connection attempt: 16 random bytes chosen by the offering device.
    pub sid: [u8; 16],
    /// Offer or answer.
    pub kind: Kind,
    /// The WebRTC session description.
    pub sdp: String,
    /// When the sender made it, in seconds.
    pub time: i64,
}

impl Signal {
    fn unsigned(&self) -> Map {
        Map::new()
            .with("v", 1i64)
            .with("account", self.account.as_str())
            .with("from", schema::b64(&self.from))
            .with("to", schema::b64(&self.to))
            .with("sid", schema::b64(&self.sid))
            .with("kind", self.kind.name())
            .with("sdp", self.sdp.as_str())
            .with("time", self.time)
    }

    /// The signed input ([PER-1]).
    pub fn input(&self) -> Vec<u8> {
        frame_map("rootpass/peer/signal/v1", &self.unsigned())
    }

    /// Sign as `keys`, which must be the device `from`, and encode as canonical JSON. → `bad_field` for a description
    /// over [`SDP_LIMIT`] or a sender that is not `keys`.
    pub fn sign(&self, keys: &DeviceKeys) -> Result<Vec<u8>> {
        if self.sdp.len() > SDP_LIMIT || self.from != keys.id || self.time < 0 {
            return Err(Error::BAD_FIELD);
        }
        rootcard::id::check_account_id(&self.account)?;
        let sig = keys.sign(&self.input());
        let bytes = canonical(&Value::from(self.unsigned().with("sig", schema::b64(&sig))));
        if bytes.len() > SIGNAL_LIMIT {
            return Err(Error::TOO_LARGE);
        }
        Ok(bytes)
    }
}

/// Verify a received signal ([PER-1]): size → `too_large`; schema → `bad_field`, `unsupported_version`; `account` →
/// `account_mismatch`; `to` is `me` and `time` within [`SIGNAL_SKEW`] of `now` → `bad_signal`; the sender's `auth` key,
/// looked up by `auth_of` among the devices the receiver trusts → `bad_signal` when unknown; the signature →
/// `bad_signature`.
pub fn verify_signal(
    bytes: &[u8],
    account: &str,
    me: &DeviceId,
    now: i64,
    auth_of: impl Fn(&DeviceId) -> Option<[u8; 32]>,
) -> Result<Signal> {
    if bytes.len() > SIGNAL_LIMIT {
        return Err(Error::TOO_LARGE);
    }
    let v = parse_limited(bytes, SIGNAL_LIMIT)?;
    let m = schema::obj(&v)?;
    schema::version(m)?;
    schema::members(
        m,
        &["v", "account", "from", "to", "sid", "kind", "sdp", "time", "sig"],
        &[],
    )?;
    let sdp = schema::string(m, "sdp")?;
    if sdp.len() > SDP_LIMIT {
        return Err(Error::BAD_FIELD);
    }
    let signal = Signal {
        account: schema::account(m, "account")?,
        from: schema::bytes::<16>(m, "from")?,
        to: schema::bytes::<16>(m, "to")?,
        sid: schema::bytes::<16>(m, "sid")?,
        kind: Kind::parse(schema::string(m, "kind")?)?,
        sdp: sdp.to_string(),
        time: schema::time(m, "time")?,
    };
    let sig = schema::bytes::<64>(m, "sig")?;
    if signal.account != account {
        return Err(rootcard::Error::AccountMismatch.into());
    }
    if signal.to != *me || signal.from == *me || (signal.time - now).abs() > SIGNAL_SKEW {
        return Err(Error::BadSignal);
    }
    let auth = auth_of(&signal.from).ok_or(Error::BadSignal)?;
    ed25519_verify(&auth, &signal.input(), &sig)?;
    Ok(signal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::testing::TestRandom;

    const ACCOUNT: &str = "0000000000000000000000000000000000000000000000000000";

    fn keys(seed: u8) -> DeviceKeys {
        let mut rng = TestRandom::new(&[seed]);
        DeviceKeys::new_device(&[seed; 32], &[seed ^ 0x55; 32], ACCOUNT, &mut rng).expect("device")
    }

    fn offer(a: &DeviceKeys, b: &DeviceKeys) -> Signal {
        Signal {
            account: ACCOUNT.into(),
            from: a.id,
            to: b.id,
            sid: [7; 16],
            kind: Kind::Offer,
            sdp: "v=0\r\n".into(),
            time: 1_000,
        }
    }

    #[test]
    fn round_trip_and_rejects() {
        let (a, b, c) = (keys(1), keys(2), keys(3));
        let bytes = offer(&a, &b).sign(&a).expect("sign");
        let auth_a = |d: &DeviceId| (*d == a.id).then_some(a.auth_public);
        let got = verify_signal(&bytes, ACCOUNT, &b.id, 1_050, auth_a).expect("verify");
        assert_eq!(got, offer(&a, &b));
        // Wrong receiver, too old, too new, unknown sender, sender's key is another device's.
        assert_eq!(
            verify_signal(&bytes, ACCOUNT, &c.id, 1_000, auth_a),
            Err(Error::BadSignal)
        );
        assert_eq!(
            verify_signal(&bytes, ACCOUNT, &b.id, 1_121, auth_a),
            Err(Error::BadSignal)
        );
        assert_eq!(
            verify_signal(&bytes, ACCOUNT, &b.id, 879, auth_a),
            Err(Error::BadSignal)
        );
        assert!(verify_signal(&bytes, ACCOUNT, &b.id, 1_120, auth_a).is_ok());
        assert_eq!(
            verify_signal(&bytes, ACCOUNT, &b.id, 1_000, |_| None),
            Err(Error::BadSignal)
        );
        assert_eq!(
            verify_signal(&bytes, ACCOUNT, &b.id, 1_000, |_| Some(c.auth_public)),
            Err(rootcard::Error::BadSignature.into())
        );
        assert_eq!(
            verify_signal(
                &bytes,
                "1111111111111111111111111111111111111111111111111111",
                &b.id,
                1_000,
                auth_a
            ),
            Err(rootcard::Error::AccountMismatch.into())
        );
    }

    #[test]
    fn tampering_and_shape() {
        let (a, b) = (keys(1), keys(2));
        let auth_a = |d: &DeviceId| (*d == a.id).then_some(a.auth_public);
        let bytes = offer(&a, &b).sign(&a).expect("sign");
        let text = String::from_utf8(bytes).expect("utf8");
        // A changed description (another DTLS fingerprint) breaks the signature.
        let changed = text.replace("v=0", "v=1");
        assert_eq!(
            verify_signal(changed.as_bytes(), ACCOUNT, &b.id, 1_000, auth_a),
            Err(rootcard::Error::BadSignature.into())
        );
        let kind = text.replace("\"offer\"", "\"hello\"");
        assert_eq!(
            verify_signal(kind.as_bytes(), ACCOUNT, &b.id, 1_000, auth_a),
            Err(Error::BAD_FIELD)
        );
        let extra = text.replacen('{', "{\"x\":1,", 1);
        assert_eq!(
            verify_signal(extra.as_bytes(), ACCOUNT, &b.id, 1_000, auth_a),
            Err(Error::BAD_FIELD)
        );
        let big = vec![b' '; SIGNAL_LIMIT + 1];
        assert_eq!(
            verify_signal(&big, ACCOUNT, &b.id, 1_000, auth_a),
            Err(Error::TOO_LARGE)
        );
        // A signal to oneself, a description too long, signing as another device.
        let mut own = offer(&a, &b);
        own.to = a.id;
        let own = own.sign(&a).expect("sign");
        assert_eq!(
            verify_signal(&own, ACCOUNT, &a.id, 1_000, auth_a),
            Err(Error::BadSignal)
        );
        let mut long = offer(&a, &b);
        long.sdp = "x".repeat(SDP_LIMIT + 1);
        assert_eq!(long.sign(&a), Err(Error::BAD_FIELD));
        assert_eq!(offer(&a, &b).sign(&b), Err(Error::BAD_FIELD));
    }
}
