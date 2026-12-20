//! Heads and bodies (SPEC §6).

use crate::error::{Error, Result};
use crate::keys::{StoreId, StoreKey, Wrap};
use crate::pad;
use crate::schema;
use rootcard::crypto::{aes_gcm_decrypt, aes_gcm_encrypt, ed25519_sign, ed25519_verify, frame, frame_map, sha256};
use rootcard::json::{Map, Value, canonical, canonical_map};
use rootcard::keys::KeyType;
use std::collections::BTreeMap;

/// The largest head, canonical ([LIM-1]).
pub const HEAD_LIMIT: usize = 1536 * 1024;
/// The largest padded body ([LIM-1]).
pub const BODY_LIMIT: usize = 1024 * 1024;
/// The most items one body lists ([LIM-1]).
pub const ITEMS_MAX: usize = 10_000;
/// The most entries in `keys` ([HED-5]).
pub const MAX_KEYS: usize = 32;
/// The id of the kit entry.
pub const KIT_ID: &str = "kit";

/// The kind of a key entry ([HED-5]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// An enrolled device.
    Device,
    /// The emergency kit.
    Kit,
}

/// One entry of `keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The device id (`b64u`) or `kit`.
    pub id: String,
    /// The kind.
    pub kind: KeyKind,
    /// `VK` wrapped to the entry's box key.
    pub wrap: Wrap,
}

/// The previous epoch's head key's signature on an epoch ([ROT-2]). Every head of the epoch carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation {
    /// The head key of the previous epoch.
    pub prev_key: [u8; 32],
    /// The hash of the last head of the previous epoch, which the first head of this epoch extends.
    pub from: [u8; 32],
    /// `Ed25519.sign(prev head key, frame("rootpass/rotate/v1", …))`.
    pub sig: [u8; 64],
}

/// An epoch's key and its rotation: what a device needs to follow the store across epochs it did not see
/// ([ROT-4]). The server and export files keep one per epoch after the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochRecord {
    /// The epoch.
    pub epoch: u64,
    /// Its head key.
    pub key: [u8; 32],
    /// Its rotation.
    pub rotation: Rotation,
}

impl Rotation {
    fn to_map(self) -> Map {
        Map::new()
            .with("from", schema::b64(&self.from))
            .with("prev_key", schema::ed(&self.prev_key))
            .with("sig", schema::b64(&self.sig))
    }

    fn from_map(m: &Map) -> Result<Self> {
        schema::members(m, &["prev_key", "from", "sig"], &[])?;
        Ok(Rotation {
            prev_key: schema::key(m, "prev_key", KeyType::Ed25519)?,
            from: schema::bytes(m, "from")?,
            sig: schema::bytes(m, "sig")?,
        })
    }
}

impl EpochRecord {
    /// The record as JSON ([ROT-4]): `{epoch, key, prev_key, from, sig}`.
    pub fn to_value(&self) -> Value {
        Map::new()
            .with("epoch", schema::int(self.epoch))
            .with("key", schema::ed(&self.key))
            .with("prev_key", schema::ed(&self.rotation.prev_key))
            .with("from", schema::b64(&self.rotation.from))
            .with("sig", schema::b64(&self.rotation.sig))
            .into()
    }

    /// Parse a record. → `bad_field`
    pub fn from_value(v: &Value) -> Result<EpochRecord> {
        let m = schema::obj(v)?;
        schema::members(m, &["epoch", "key", "prev_key", "from", "sig"], &[])?;
        Ok(EpochRecord {
            epoch: schema::counter(m, "epoch")?,
            key: schema::key(m, "key", KeyType::Ed25519)?,
            rotation: Rotation {
                prev_key: schema::key(m, "prev_key", KeyType::Ed25519)?,
                from: schema::bytes(m, "from")?,
                sig: schema::bytes(m, "sig")?,
            },
        })
    }

    /// Verify that this record follows the epoch `epoch` with head key `key` ([ROT-2]). → `bad_rotation`
    pub fn verify_after(&self, account: &str, store: &StoreId, epoch: u64, key: &[u8; 32]) -> Result<()> {
        if epoch.checked_add(1) != Some(self.epoch) || &self.rotation.prev_key != key {
            return Err(Error::BadRotation);
        }
        let input = rotation_input(account, store, self.epoch, &self.key, &self.rotation);
        ed25519_verify(key, &input, &self.rotation.sig).map_err(|_| Error::BadRotation)
    }
}

/// A head ([HED-1]–[HED-5]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The rootcard account id.
    pub account: String,
    /// The store id.
    pub store: StoreId,
    /// The epoch.
    pub epoch: u64,
    /// The revision.
    pub rev: u64,
    /// The hash of the previous head; absent only at epoch 1, rev 1.
    pub prev: Option<[u8; 32]>,
    /// The head key of this epoch.
    pub key: [u8; 32],
    /// The rotation into this epoch ([ROT-2]); present if and only if `epoch > 1`.
    pub rotated: Option<Rotation>,
    /// The key entries.
    pub keys: Vec<KeyEntry>,
    /// The body nonce.
    pub body_nonce: [u8; 12],
    /// The encrypted, padded body with its tag.
    pub body_ct: Vec<u8>,
    /// The head key's signature.
    pub sig: [u8; 64],
}

impl Head {
    /// The head as JSON, without `sig`.
    fn unsigned_map(&self) -> Map {
        let mut m = self.aad_map();
        m.insert(
            "body",
            Map::new()
                .with("ct", schema::b64(&self.body_ct))
                .with("nonce", schema::b64(&self.body_nonce))
                .into(),
        );
        m
    }

    /// The head without `body` and `sig`: the body's authenticated data ([HED-10]).
    fn aad_map(&self) -> Map {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|e| {
                Map::new()
                    .with("id", e.id.as_str())
                    .with("kind", if e.kind == KeyKind::Kit { "kit" } else { "device" })
                    .with("wrap", e.wrap.to_map())
                    .into()
            })
            .collect();
        let mut m = Map::new()
            .with("v", 1i64)
            .with("account", self.account.as_str())
            .with("store", schema::b64(&self.store))
            .with("epoch", schema::int(self.epoch))
            .with("rev", schema::int(self.rev))
            .with("key", schema::ed(&self.key))
            .with("keys", keys);
        if let Some(p) = &self.prev {
            m.insert("prev", schema::b64(p));
        }
        if let Some(r) = &self.rotated {
            m.insert("rotated", r.to_map().into());
        }
        m
    }

    /// The head as JSON.
    pub fn to_map(&self) -> Map {
        self.unsigned_map().with("sig", schema::b64(&self.sig))
    }

    /// The canonical bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        canonical_map(&self.to_map())
    }

    /// `SHA-256(frame("rootpass/head/v1", head))` ([HED-1]).
    pub fn hash(&self) -> [u8; 32] {
        sha256(&frame_map("rootpass/head/v1", &self.to_map()))
    }

    pub(crate) fn signing_input(&self) -> Vec<u8> {
        frame_map("rootpass/head/v1", &self.unsigned_map())
    }

    pub(crate) fn body_aad(&self) -> Vec<u8> {
        frame_map("rootpass/body/v1", &self.aad_map())
    }

    /// Parse and check the schema, the size and the key list ([HED-2] first steps, [HED-5]). → `too_large`,
    /// `bad_json`, `bad_field`, `unsupported_version`, `bad_key`, `bad_keys`
    pub fn parse(bytes: &[u8]) -> Result<Head> {
        let v = rootcard::json::parse_limited(bytes, HEAD_LIMIT)?;
        Self::from_value(&v)
    }

    /// See [`Head::parse`].
    pub fn from_value(v: &Value) -> Result<Head> {
        if canonical(v).len() > HEAD_LIMIT {
            return Err(Error::TOO_LARGE);
        }
        let m = schema::obj(v)?;
        schema::version(m)?;
        schema::members(
            m,
            &["v", "account", "store", "epoch", "rev", "key", "keys", "body", "sig"],
            &["prev", "rotated"],
        )?;
        let epoch = schema::counter(m, "epoch")?;
        let rev = schema::counter(m, "rev")?;
        let prev = m.get("prev").map(|_| schema::bytes::<32>(m, "prev")).transpose()?;
        let rotated = m
            .get("rotated")
            .map(|_| Rotation::from_map(schema::object(m, "rotated")?))
            .transpose()?;
        // prev is absent exactly at the first head; rotated is present exactly after the first epoch.
        if prev.is_none() != (epoch == 1 && rev == 1) || rotated.is_some() != (epoch > 1) || rev < epoch {
            return Err(Error::BAD_FIELD);
        }
        let body = schema::object(m, "body")?;
        schema::members(body, &["nonce", "ct"], &[])?;
        let mut keys = Vec::new();
        for e in schema::array(m, "keys")? {
            let e = schema::obj(e)?;
            schema::members(e, &["id", "kind", "wrap"], &[])?;
            let kind = match schema::string(e, "kind")? {
                "device" => KeyKind::Device,
                "kit" => KeyKind::Kit,
                _ => return Err(Error::BAD_FIELD),
            };
            keys.push(KeyEntry {
                id: schema::string(e, "id")?.to_string(),
                kind,
                wrap: Wrap::from_map(schema::object(e, "wrap")?)?,
            });
        }
        let head = Head {
            account: schema::account(m, "account")?,
            store: schema::id16(schema::string(m, "store")?)?,
            epoch,
            rev,
            prev,
            key: schema::key(m, "key", KeyType::Ed25519)?,
            rotated,
            keys,
            body_nonce: schema::bytes(body, "nonce")?,
            body_ct: schema::bytes_vec(body, "ct")?,
            sig: schema::bytes(m, "sig")?,
        };
        check_keys(&head.keys)?;
        Ok(head)
    }

    /// This head's epoch record, if `epoch > 1`.
    pub fn epoch_record(&self) -> Option<EpochRecord> {
        self.rotated.map(|rotation| EpochRecord {
            epoch: self.epoch,
            key: self.key,
            rotation,
        })
    }

    /// The epoch records of this head's store that a device keeps ([ROT-5]): from `epochs`, the ones that verify as a
    /// chain back from this head, which must itself be verified. Starting with the head's own record, the record of
    /// epoch `e − 1` is one whose key is the `prev_key` of the record of epoch `e` and whose rotation verifies with its
    /// own `prev_key` ([ROT-2]); the walk stops at the first epoch with no such record. Records of other epochs, of
    /// another chain or with a bad signature are left out. Returned in ascending epoch order, ending with the head's
    /// own record; empty at epoch 1.
    pub fn chain_epochs(&self, epochs: &[EpochRecord]) -> Vec<EpochRecord> {
        let mut out = Vec::new();
        let Some(own) = self.epoch_record() else {
            return out;
        };
        let follows = |r: &EpochRecord| {
            r.epoch >= 2
                && r.verify_after(&self.account, &self.store, r.epoch - 1, &r.rotation.prev_key)
                    .is_ok()
        };
        if !follows(&own) {
            return out;
        }
        out.push(own);
        let mut expected = own.rotation.prev_key;
        let mut epoch = own.epoch;
        while epoch > 2 {
            epoch -= 1;
            let Some(r) = epochs
                .iter()
                .find(|r| r.epoch == epoch && r.key == expected && follows(r))
            else {
                break;
            };
            out.push(*r);
            expected = r.rotation.prev_key;
        }
        out.reverse();
        out
    }

    /// `verify_head` ([HED-2]) after parsing: account, store, chain, rotation, signature. `previous` is the newest
    /// head the verifier holds, `epochs` the epoch records after it ([ROT-4]). → `account_mismatch`,
    /// `store_mismatch`, `stale`, `fork`, `bad_rotation`, `bad_signature`
    pub fn verify(
        &self,
        account: &str,
        store: &StoreId,
        previous: Option<&Head>,
        epochs: &[EpochRecord],
    ) -> Result<()> {
        if self.account != account {
            return Err(Error::Rootcard(rootcard::Error::AccountMismatch));
        }
        if &self.store != store {
            return Err(Error::StoreMismatch);
        }
        if let Some(p) = previous {
            if self == p {
                return Ok(());
            }
            if self.rev < p.rev {
                return Err(Error::Stale);
            }
            if self.rev == p.rev || (self.rev == p.rev + 1 && self.prev != Some(p.hash())) {
                return Err(Error::Fork);
            }
            if self.epoch < p.epoch {
                return Err(Error::BadRotation);
            }
            // Follow the epoch records from p's epoch to this head's.
            let (mut epoch, mut key) = (p.epoch, p.key);
            while epoch < self.epoch {
                let record = if epoch + 1 == self.epoch {
                    self.epoch_record().ok_or(Error::BadRotation)?
                } else {
                    *epochs.iter().find(|r| r.epoch == epoch + 1).ok_or(Error::BadRotation)?
                };
                record.verify_after(account, store, epoch, &key)?;
                (epoch, key) = (record.epoch, record.key);
            }
            if key != self.key {
                return Err(Error::BadRotation);
            }
            if self.epoch > p.epoch && self.rev == p.rev + 1 && self.rotated.map(|r| r.from) != Some(p.hash()) {
                return Err(Error::BadRotation);
            }
        }
        ed25519_verify(&self.key, &self.signing_input(), &self.sig)?;
        Ok(())
    }

    /// The device entry with this id, if any.
    pub fn entry(&self, id: &str) -> Option<&KeyEntry> {
        self.keys.iter().find(|e| e.id == id)
    }

    /// Sign with the head seed derived from `vk` ([HED-7]).
    pub(crate) fn sign(&mut self, vk: &StoreKey) {
        let seed = vk.head_seed(&self.account, &self.store, self.epoch);
        self.sig = ed25519_sign(&seed, &self.signing_input());
    }

    /// Encrypt and set the body ([HED-10]). The head's other fields must be final.
    pub(crate) fn seal_body<R: crate::Random>(&mut self, vk: &StoreKey, body: &Body, rng: &mut R) -> Result<()> {
        let padded = pad::pad(&canonical_map(&body.to_map()), BODY_LIMIT)?;
        self.body_nonce = rng.bytes();
        let key = vk.body_key(&self.account, &self.store, self.epoch);
        self.body_ct = aes_gcm_encrypt(&key, &self.body_nonce, &padded, &self.body_aad())?;
        Ok(())
    }

    /// Decrypt and check the body ([HED-6], [HED-10]). → `bad_body`
    pub fn open_body(&self, vk: &StoreKey) -> Result<Body> {
        let key = vk.body_key(&self.account, &self.store, self.epoch);
        let padded = zeroize::Zeroizing::new(
            aes_gcm_decrypt(&key, &self.body_nonce, &self.body_ct, &self.body_aad()).map_err(|_| Error::BadBody)?,
        );
        let plain = pad::unpad(&padded, BODY_LIMIT).map_err(|_| Error::BadBody)?;
        let v = rootcard::json::parse_json(&plain).map_err(|_| Error::BadBody)?;
        let body = Body::from_value(&v).map_err(|_| Error::BadBody)?;
        body.check_against(self)?;
        Ok(body)
    }
}

/// The input of the rotation signature ([ROT-2]).
pub(crate) fn rotation_input(account: &str, store: &StoreId, epoch: u64, key: &[u8; 32], r: &Rotation) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("epoch", schema::int(epoch))
        .with("from", schema::b64(&r.from))
        .with("key", schema::ed(key))
        .with("prev_key", schema::ed(&r.prev_key))
        .with("store", schema::b64(store));
    frame("rootpass/rotate/v1", &canonical_map(&m))
}

/// [HED-5]. → `bad_keys`
fn check_keys(keys: &[KeyEntry]) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    let mut kits = 0;
    let mut devices = 0;
    for e in keys {
        if !ids.insert(e.id.as_str()) {
            return Err(Error::BadKeys);
        }
        match e.kind {
            KeyKind::Kit if e.id == KIT_ID => kits += 1,
            KeyKind::Device if schema::id16(&e.id).is_ok() => devices += 1,
            _ => return Err(Error::BadKeys),
        }
    }
    if keys.is_empty() || keys.len() > MAX_KEYS || kits > 1 || devices == 0 {
        return Err(Error::BadKeys);
    }
    Ok(())
}

/// A device as the body describes it ([HED-6]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The label the user gave it.
    pub label: String,
    /// The device's box key.
    pub box_public: [u8; 32],
    /// The device's auth key.
    pub auth_public: [u8; 32],
    /// The device that added it, or `kit`.
    pub by: String,
    /// A device without user verification ([DEV-3]).
    pub weak: bool,
    /// When it was added.
    pub added: i64,
}

/// An item as the body lists it ([HED-6]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemRef {
    /// The item's revision.
    pub rev: u64,
    /// `SHA-256(canonical(record))`.
    pub hash: [u8; 32],
}

/// The decrypted body ([HED-6]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The store's name.
    pub name: String,
    /// Devices by id.
    pub devices: BTreeMap<String, DeviceInfo>,
    /// The kit's box key and when it was added, if the store has a kit entry.
    pub kit: Option<([u8; 32], i64)>,
    /// Items by id.
    pub items: BTreeMap<String, ItemRef>,
    /// Folders: id → name.
    pub folders: BTreeMap<String, String>,
    /// `pin(R)` in a password identity's store, absent otherwise ([HED-6], [PW-5]).
    pub seed: Option<[u8; 32]>,
}

impl Body {
    /// The body as JSON.
    pub fn to_map(&self) -> Map {
        let mut devices = Map::new();
        for (id, d) in &self.devices {
            let mut m = Map::new()
                .with("label", d.label.as_str())
                .with("box", schema::x(&d.box_public))
                .with("auth", schema::ed(&d.auth_public))
                .with("by", d.by.as_str())
                .with("added", d.added);
            if d.weak {
                m.insert("weak", Value::Bool(true));
            }
            devices.insert(id.as_str(), m.into());
        }
        let mut items = Map::new();
        for (id, i) in &self.items {
            items.insert(
                id.as_str(),
                Map::new()
                    .with("rev", schema::int(i.rev))
                    .with("hash", schema::b64(&i.hash))
                    .into(),
            );
        }
        let mut m = Map::new()
            .with("v", 1i64)
            .with("name", self.name.as_str())
            .with("devices", devices)
            .with("items", items);
        if let Some((b, added)) = &self.kit {
            m.insert("kit", Map::new().with("box", schema::x(b)).with("added", *added).into());
        }
        if !self.folders.is_empty() {
            let mut f = Map::new();
            for (id, name) in &self.folders {
                f.insert(id.as_str(), Map::new().with("name", name.as_str()).into());
            }
            m.insert("folders", f.into());
        }
        if let Some(s) = &self.seed {
            m.insert("seed", schema::b64(s));
        }
        m
    }

    /// Parse a body's schema ([HED-6]).
    pub fn from_value(v: &Value) -> Result<Body> {
        let m = schema::obj(v)?;
        schema::version(m)?;
        schema::members(m, &["v", "name", "devices", "items"], &["kit", "folders", "seed"])?;
        let mut devices = BTreeMap::new();
        for (id, d) in schema::object(m, "devices")?.iter() {
            schema::id16(id)?;
            let d = schema::obj(d)?;
            schema::members(d, &["label", "box", "auth", "by", "added"], &["weak"])?;
            let by = schema::string(d, "by")?;
            if by != KIT_ID {
                schema::id16(by)?;
            }
            let weak = match d.get("weak") {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(Error::BAD_FIELD),
            };
            devices.insert(
                id.to_string(),
                DeviceInfo {
                    label: schema::label(d, "label")?,
                    box_public: schema::key(d, "box", KeyType::X25519)?,
                    auth_public: schema::key(d, "auth", KeyType::Ed25519)?,
                    by: by.to_string(),
                    weak,
                    added: schema::time(d, "added")?,
                },
            );
        }
        let listed = schema::object(m, "items")?;
        if listed.len() > ITEMS_MAX {
            return Err(Error::TOO_LARGE);
        }
        let mut items = BTreeMap::new();
        for (id, i) in listed.iter() {
            schema::id16(id)?;
            let i = schema::obj(i)?;
            schema::members(i, &["rev", "hash"], &[])?;
            items.insert(
                id.to_string(),
                ItemRef {
                    rev: schema::counter(i, "rev")?,
                    hash: schema::bytes(i, "hash")?,
                },
            );
        }
        let kit = match m.get("kit") {
            None => None,
            Some(k) => {
                let k = schema::obj(k)?;
                schema::members(k, &["box", "added"], &[])?;
                Some((schema::key(k, "box", KeyType::X25519)?, schema::time(k, "added")?))
            }
        };
        let mut folders = BTreeMap::new();
        if let Some(f) = m.get("folders") {
            for (id, folder) in schema::obj(f)?.iter() {
                schema::id16(id)?;
                let folder = schema::obj(folder)?;
                schema::members(folder, &["name"], &[])?;
                folders.insert(id.to_string(), schema::label(folder, "name")?);
            }
        }
        Ok(Body {
            name: schema::label(m, "name")?,
            devices,
            kit,
            items,
            folders,
            seed: match m.get("seed") {
                None => None,
                Some(_) => Some(schema::bytes::<32>(m, "seed")?),
            },
        })
    }

    /// The body agrees with the head's key list ([HED-6]). → `bad_body`
    pub fn check_against(&self, head: &Head) -> Result<()> {
        let device_ids: Vec<&str> = head
            .keys
            .iter()
            .filter(|e| e.kind == KeyKind::Device)
            .map(|e| e.id.as_str())
            .collect();
        let has_kit = head.keys.iter().any(|e| e.kind == KeyKind::Kit);
        if device_ids.len() != self.devices.len()
            || device_ids.iter().any(|id| !self.devices.contains_key(*id))
            || has_kit != self.kit.is_some()
        {
            return Err(Error::BadBody);
        }
        Ok(())
    }
}

/// [HED-3]: whether `new` may replace `stored`: `Ok(false)` if they are equal, `Ok(true)` for a newer head that
/// verifies. → the codes of [`Head::verify`]
pub fn check_successor(stored: &Head, new: &Head, epochs: &[EpochRecord]) -> Result<bool> {
    new.verify(&stored.account, &stored.store, Some(stored), epochs)?;
    Ok(new != stored)
}
