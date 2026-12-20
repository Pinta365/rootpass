//! Schema helpers over parsed JSON (rootcard [CJ-11]–[CJ-13]). Every failure is `bad_field` unless stated otherwise.

use crate::error::{Error, Result};
use rootcard::encoding::{base64url_decode, base64url_encode};
use rootcard::json::{Map, Value};
use rootcard::keys::{KeyType, format_key, parse_key};

/// The largest `rev`, `epoch` and similar counters: 2³² ([HED-4]).
pub const MAX_COUNTER: i64 = 1 << 32;

pub fn obj(v: &Value) -> Result<&Map> {
    v.as_object().ok_or(Error::BAD_FIELD)
}

/// `v` is present and an integer (`bad_field`), and `1` (`unsupported_version`).
pub fn version(m: &Map) -> Result<()> {
    match m.get("v") {
        Some(Value::Int(1)) => Ok(()),
        Some(Value::Int(_)) => Err(Error::Rootcard(rootcard::Error::UnsupportedVersion)),
        _ => Err(Error::BAD_FIELD),
    }
}

/// Exactly the required members and possibly some of the optional ones.
pub fn members(m: &Map, required: &[&str], optional: &[&str]) -> Result<()> {
    if required.iter().any(|k| m.get(k).is_none()) || m.keys().any(|k| !required.contains(&k) && !optional.contains(&k))
    {
        return Err(Error::BAD_FIELD);
    }
    Ok(())
}

pub fn get<'a>(m: &'a Map, k: &str) -> Result<&'a Value> {
    m.get(k).ok_or(Error::BAD_FIELD)
}

pub fn string<'a>(m: &'a Map, k: &str) -> Result<&'a str> {
    get(m, k)?.as_str().ok_or(Error::BAD_FIELD)
}

pub fn int_in(m: &Map, k: &str, lo: i64, hi: i64) -> Result<i64> {
    let i = get(m, k)?.as_int().ok_or(Error::BAD_FIELD)?;
    if (lo..=hi).contains(&i) {
        Ok(i)
    } else {
        Err(Error::BAD_FIELD)
    }
}

/// A counter in `1 ..= 2³²`.
pub fn counter(m: &Map, k: &str) -> Result<u64> {
    Ok(int_in(m, k, 1, MAX_COUNTER)? as u64)
}

/// A time: a non-negative integer.
pub fn time(m: &Map, k: &str) -> Result<i64> {
    int_in(m, k, 0, rootcard::json::MAX_SAFE)
}

pub fn object<'a>(m: &'a Map, k: &str) -> Result<&'a Map> {
    get(m, k)?.as_object().ok_or(Error::BAD_FIELD)
}

pub fn array<'a>(m: &'a Map, k: &str) -> Result<&'a Vec<Value>> {
    get(m, k)?.as_array().ok_or(Error::BAD_FIELD)
}

/// A base64url string of exactly `N` bytes.
pub fn bytes<const N: usize>(m: &Map, k: &str) -> Result<[u8; N]> {
    decode_fixed(string(m, k)?)
}

/// Strict base64url of exactly `N` bytes. → `bad_field`
pub fn decode_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = base64url_decode(s).map_err(|_| Error::BAD_FIELD)?;
    v.try_into().map_err(|_| Error::BAD_FIELD)
}

/// A base64url string of any length.
pub fn bytes_vec(m: &Map, k: &str) -> Result<Vec<u8>> {
    base64url_decode(string(m, k)?).map_err(|_| Error::BAD_FIELD)
}

/// A key member: not a string is `bad_field`, a bad key `bad_key`.
pub fn key(m: &Map, k: &str, t: KeyType) -> Result<[u8; 32]> {
    Ok(parse_key(string(m, k)?, t)?)
}

/// An account id in strict form, of either kind (rootcard [ID-3], [PW-1]).
pub fn account(m: &Map, k: &str) -> Result<String> {
    let s = string(m, k)?;
    crate::account::check(s)?;
    Ok(s.to_string())
}

/// A 16-byte id (store, device, item, folder) in base64url.
pub fn id16(s: &str) -> Result<[u8; 16]> {
    decode_fixed::<16>(s)
}

/// A label or name: 1 to 64 Unicode scalar values, none below U+0020 and no U+007F (as rootcard [LCK-2]).
pub fn label(m: &Map, k: &str) -> Result<String> {
    let s = string(m, k)?;
    check_label(s)?;
    Ok(s.to_string())
}

/// See [`label`].
pub fn check_label(s: &str) -> Result<()> {
    let n = s.chars().count();
    if !(1..=64).contains(&n) || s.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err(Error::BAD_FIELD);
    }
    Ok(())
}

pub fn b64(bytes: &[u8]) -> Value {
    Value::String(base64url_encode(bytes))
}

pub fn ed(raw: &[u8; 32]) -> Value {
    Value::String(format_key(KeyType::Ed25519, raw))
}

pub fn x(raw: &[u8; 32]) -> Value {
    Value::String(format_key(KeyType::X25519, raw))
}

/// A counter as a JSON value.
pub fn int(i: u64) -> Value {
    Value::Int(i as i64)
}
