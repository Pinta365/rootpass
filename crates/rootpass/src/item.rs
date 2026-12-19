//! Items (SPEC §7).

use crate::error::{Error, Result};
use crate::keys::{StoreId, StoreKey};
use crate::pad;
use crate::plain::Plain;
use crate::schema;
use rootcard::crypto::{aes_gcm_decrypt, aes_gcm_encrypt, frame_map, sha256};
use rootcard::json::{Map, Value, canonical, canonical_map};
use zeroize::Zeroizing;

/// The largest padded item ([LIM-1]).
pub const ITEM_LIMIT: usize = 64 * 1024;
/// The largest item record, canonical: the padded item in base64url plus the other members.
pub const RECORD_LIMIT: usize = ITEM_LIMIT * 4 / 3 + 1024;

/// The most addresses a login holds ([ITM-4]); an import keeps further ones as text.
pub const URLS_LIMIT: usize = 32;

/// The item types of format version 1 ([ITM-3]).
pub const TYPES: &[&str] = &["login", "note", "card", "identity", "ssh_key", "pki_key", "passkey"];

/// An encrypted item ([ITM-1]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRecord {
    /// The store.
    pub store: StoreId,
    /// The epoch whose item key encrypts it.
    pub epoch: u64,
    /// The item id.
    pub id: [u8; 16],
    /// The item's revision.
    pub rev: u64,
    /// The nonce.
    pub nonce: [u8; 12],
    /// The encrypted, padded item with its tag.
    pub ct: Vec<u8>,
}

impl ItemRecord {
    fn aad_map(&self) -> Map {
        Map::new()
            .with("v", 1i64)
            .with("store", schema::b64(&self.store))
            .with("epoch", schema::int(self.epoch))
            .with("id", schema::b64(&self.id))
            .with("rev", schema::int(self.rev))
    }

    /// The record as JSON.
    pub fn to_map(&self) -> Map {
        self.aad_map()
            .with("nonce", schema::b64(&self.nonce))
            .with("ct", schema::b64(&self.ct))
    }

    /// `SHA-256(canonical(record))` ([ITM-1]).
    pub fn hash(&self) -> [u8; 32] {
        sha256(&canonical_map(&self.to_map()))
    }

    /// Parse a record. → `too_large`, `bad_json`, `bad_field`, `unsupported_version`
    pub fn from_value(v: &Value) -> Result<Self> {
        if canonical(v).len() > RECORD_LIMIT {
            return Err(Error::TOO_LARGE);
        }
        let m = schema::obj(v)?;
        schema::version(m)?;
        schema::members(m, &["v", "store", "epoch", "id", "rev", "nonce", "ct"], &[])?;
        Ok(ItemRecord {
            store: schema::id16(schema::string(m, "store")?)?,
            epoch: schema::counter(m, "epoch")?,
            id: schema::id16(schema::string(m, "id")?)?,
            rev: schema::counter(m, "rev")?,
            nonce: schema::bytes(m, "nonce")?,
            ct: schema::bytes_vec(m, "ct")?,
        })
    }

    /// Encrypt `item` ([ITM-2]) after checking its schema ([ITM-3]).
    #[allow(clippy::too_many_arguments)]
    pub fn seal<R: crate::Random>(
        vk: &StoreKey,
        account: &str,
        store: &StoreId,
        epoch: u64,
        id: [u8; 16],
        rev: u64,
        item: &Value,
        rng: &mut R,
    ) -> Result<Self> {
        check_item(item)?;
        let padded = pad::pad(&Zeroizing::new(canonical(item)), ITEM_LIMIT)?;
        let mut r = ItemRecord {
            store: *store,
            epoch,
            id,
            rev,
            nonce: rng.bytes(),
            ct: Vec::new(),
        };
        let key = vk.item_key(account, store, epoch, &id);
        r.ct = aes_gcm_encrypt(&key, &r.nonce, &padded, &frame_map("rootpass/item/v1", &r.aad_map()))?;
        Ok(r)
    }

    /// Decrypt ([ITM-2]) and check the schema ([ITM-3]). The item is wiped when dropped ([IMP-1]). → `bad_item`
    pub fn open(&self, vk: &StoreKey, account: &str) -> Result<Plain> {
        let key = vk.item_key(account, &self.store, self.epoch, &self.id);
        let aad = frame_map("rootpass/item/v1", &self.aad_map());
        let padded = Zeroizing::new(aes_gcm_decrypt(&key, &self.nonce, &self.ct, &aad).map_err(|_| Error::BadItem)?);
        let plain = pad::unpad(&padded, ITEM_LIMIT).map_err(|_| Error::BadItem)?;
        let v = Plain::new(rootcard::json::parse_json(&plain).map_err(|_| Error::BadItem)?);
        check_item(&v)?;
        Ok(v)
    }
}

/// The common item schema ([ITM-3]). Fields of known types are checked by `docs/ITEMS.md` once it exists; unknown
/// types are kept unchanged. → `bad_item`
pub fn check_item(v: &Value) -> Result<()> {
    let check = || -> Result<()> {
        let m = schema::obj(v)?;
        schema::version(m)?;
        schema::members(
            m,
            &["v", "type", "created", "modified", "fields"],
            &["folder", "favorite"],
        )?;
        let t = schema::string(m, "type")?;
        if t.is_empty() || t.len() > 32 || !t.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
            return Err(Error::BAD_FIELD);
        }
        schema::time(m, "created")?;
        schema::time(m, "modified")?;
        schema::object(m, "fields")?;
        if m.get("folder").is_some() {
            schema::id16(schema::string(m, "folder")?)?;
        }
        // `favorite` was written by earlier clients; it is accepted and ignored ([FLD-8]).
        if let Some(f) = m.get("favorite")
            && f != &Value::Bool(true)
        {
            return Err(Error::BAD_FIELD);
        }
        Ok(())
    };
    check().map_err(|_| Error::BadItem)
}
