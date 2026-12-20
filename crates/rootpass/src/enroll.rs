//! Enrollment requests (SPEC §9).

use crate::error::{Error, Result};
use crate::schema;
use crate::store::NewDevice;
use rootcard::crypto::{aes_gcm_decrypt, aes_gcm_encrypt, frame, frame_map, hkdf, sha256};
use rootcard::encoding::{base32_decode_lenient, base32_encode};
use rootcard::json::{Map, Value, canonical_map};
use rootcard::keys::KeyType;
use zeroize::Zeroizing;

/// The largest encrypted request ([SRV-8]).
pub const REQUEST_LIMIT: usize = 4096;

/// An enrollment code `t`: 16 random bytes ([ENR-2]).
pub type EnrollmentCode = Zeroizing<[u8; 16]>;

/// Draw an enrollment code ([ENR-2]).
pub fn new_code<R: crate::Random>(rng: &mut R) -> EnrollmentCode {
    let mut t = Zeroizing::new([0u8; 16]);
    rng.fill(t.as_mut());
    t
}

/// The code as 26 Crockford base32 characters ([ENR-2]).
pub fn format_code(t: &[u8; 16]) -> String {
    base32_encode(t)
}

/// Parse a typed code ([ENR-2]). → `bad_enrollment`
pub fn parse_code(text: &str) -> Result<EnrollmentCode> {
    let raw = base32_decode_lenient(text, 16).map_err(|_| Error::BadEnrollment)?;
    let mut t = Zeroizing::new([0u8; 16]);
    t.copy_from_slice(&raw);
    Ok(t)
}

/// The mailbox name for a code ([SRV-8]).
pub fn mailbox(t: &[u8; 16]) -> [u8; 32] {
    sha256(&frame("rootpass/enroll/mailbox/v1", t))
}

fn key_and_aad(t: &[u8; 16], account: &str) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let ctx = Map::new().with("account", account);
    (
        hkdf(t, b"", &frame_map("rootpass/enroll/key/v1", &ctx)),
        frame_map("rootpass/enroll/v1", &ctx),
    )
}

/// Encrypt the request for `device` ([ENR-3]): `{ "v": 1, "nonce", "ct" }`.
pub fn seal_request<R: crate::Random>(t: &[u8; 16], account: &str, device: &NewDevice, rng: &mut R) -> Result<Vec<u8>> {
    schema::check_label(&device.label)?;
    let mut req = Map::new()
        .with("v", 1i64)
        .with("account", account)
        .with("device", schema::b64(&device.id))
        .with("box", schema::x(&device.box_public))
        .with("auth", schema::ed(&device.auth_public))
        .with("label", device.label.as_str());
    if device.weak {
        req.insert("weak", Value::Bool(true));
    }
    // [ENR-3]: `seed` in a password identity, and only there.
    let password = crate::account::source(account)? == crate::account::Source::Password;
    match &device.seed {
        Some(s) if password => {
            req.insert("seed", schema::b64(s));
        }
        None if !password => {}
        _ => return Err(Error::BadEnrollment),
    }
    let (key, aad) = key_and_aad(t, account);
    let nonce: [u8; 12] = rng.bytes();
    let ct = aes_gcm_encrypt(&key, &nonce, &canonical_map(&req), &aad)?;
    Ok(canonical_map(
        &Map::new()
            .with("v", 1i64)
            .with("nonce", schema::b64(&nonce))
            .with("ct", schema::b64(&ct)),
    ))
}

/// Decrypt and check a request ([ENR-3]). → `bad_enrollment`, `account_mismatch`
pub fn open_request(t: &[u8; 16], account: &str, bytes: &[u8]) -> Result<NewDevice> {
    let (key, aad) = key_and_aad(t, account);
    let open = || -> Result<Map> {
        let v = rootcard::json::parse_limited(bytes, REQUEST_LIMIT)?;
        let m = schema::obj(&v)?;
        schema::version(m)?;
        schema::members(m, &["v", "nonce", "ct"], &[])?;
        let plain = aes_gcm_decrypt(&key, &schema::bytes(m, "nonce")?, &schema::bytes_vec(m, "ct")?, &aad)?;
        let v = rootcard::json::parse_json(&plain)?;
        Ok(schema::obj(&v)?.clone())
    };
    let req = open().map_err(|_| Error::BadEnrollment)?;
    let parse = || -> Result<NewDevice> {
        schema::version(&req)?;
        schema::members(
            &req,
            &["v", "account", "device", "box", "auth", "label"],
            &["weak", "seed"],
        )?;
        if schema::account(&req, "account")? != account {
            return Err(Error::Rootcard(rootcard::Error::AccountMismatch));
        }
        let seed = match req.get("seed") {
            None => None,
            Some(_) => Some(schema::bytes::<32>(&req, "seed")?),
        };
        if seed.is_some() != (crate::account::source(account)? == crate::account::Source::Password) {
            return Err(Error::BAD_FIELD);
        }
        Ok(NewDevice {
            seed,
            id: schema::id16(schema::string(&req, "device")?)?,
            box_public: schema::key(&req, "box", KeyType::X25519)?,
            auth_public: schema::key(&req, "auth", KeyType::Ed25519)?,
            label: schema::label(&req, "label")?,
            weak: match req.get("weak") {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(Error::BAD_FIELD),
            },
        })
    };
    parse().map_err(|e| {
        if e == Error::Rootcard(rootcard::Error::AccountMismatch) {
            e
        } else {
            Error::BadEnrollment
        }
    })
}
