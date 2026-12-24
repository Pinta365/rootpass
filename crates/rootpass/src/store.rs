//! Opening and changing a store: creation, unlock ([HED-8], [UNL-1] step 4, [UNL-4]), items, devices, the kit,
//! revocation and rotation (§10).

use crate::account::Source;
use crate::device::DeviceKeys;
use crate::error::{Error, Result};
use crate::head::{Body, DeviceInfo, Head, ItemRef, KIT_ID, KeyEntry, KeyKind, Rotation, rotation_input};
use crate::item::ItemRecord;
use crate::keys::{StoreId, StoreKey, Wrap};
use crate::schema;
use rootcard::crypto::{ed25519_sign, ed25519_verify};
use rootcard::json::Value;
use std::collections::BTreeMap;

/// Most folders a client adds to one store ([FLD-8]).
pub const FOLDERS_MAX: usize = 256;

/// Most items one store lists ([LIM-1]).
pub const ITEMS_MAX: usize = crate::head::ITEMS_MAX;

/// An unlocked store: the newest head it was opened from or committed, its body, and the store key.
pub struct OpenStore {
    head: Head,
    body: Body,
    vk: StoreKey,
    /// The key entries of the next head.
    keys: Vec<KeyEntry>,
    /// Set by [`OpenStore::rotate`] until the next commit.
    next_epoch: Option<(StoreKey, Rotation)>,
    dirty: bool,
}

/// A new device for [`OpenStore::add_device`], as an approver learns it from an enrollment request ([ENR-3]).
pub struct NewDevice {
    /// The device id.
    pub id: [u8; 16],
    /// Its box key.
    pub box_public: [u8; 32],
    /// Its auth key.
    pub auth_public: [u8; 32],
    /// Its label.
    pub label: String,
    /// Without user verification ([DEV-3]).
    pub weak: bool,
    /// `pin(R)` as the device derived it, in a password identity ([ENR-3], [PW-5]).
    pub seed: Option<[u8; 32]>,
}

impl NewDevice {
    /// The request of the device `keys` for `account`: with its `pin(R)` in a password identity only ([ENR-3]).
    pub fn of(keys: &DeviceKeys, account: &str, label: &str, weak: bool) -> Result<NewDevice> {
        Ok(NewDevice {
            id: keys.id,
            box_public: keys.box_public,
            auth_public: keys.auth_public,
            label: label.to_string(),
            weak,
            seed: match crate::account::source(account)? {
                Source::Password => Some(*keys.seed_pin()),
                Source::Rootcard => None,
            },
        })
    }
}

fn b64(b: &[u8]) -> String {
    rootcard::encoding::base64url_encode(b)
}

impl OpenStore {
    /// Create a store whose first device is `device` ([HED-2]: epoch 1, rev 1, no `prev`). Call [`OpenStore::head`]
    /// for the head to save.
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: crate::Random>(
        account: &str,
        name: &str,
        device: &DeviceKeys,
        label: &str,
        weak: bool,
        kit_box: Option<[u8; 32]>,
        now: i64,
        rng: &mut R,
    ) -> Result<Self> {
        let source = crate::account::source(account)?;
        schema::check_label(name)?;
        schema::check_label(label)?;
        let store: StoreId = rng.bytes();
        let vk = StoreKey::generate(rng, account, &store, 1)?;
        let id = b64(&device.id);
        let mut devices = BTreeMap::new();
        devices.insert(
            id.clone(),
            DeviceInfo {
                label: label.to_string(),
                box_public: device.box_public,
                auth_public: device.auth_public,
                by: id.clone(),
                weak,
                added: now,
            },
        );
        let mut keys = vec![KeyEntry {
            id: id.clone(),
            kind: KeyKind::Device,
            wrap: Wrap::new(&vk, &device.box_public, account, &store, 1, &id, rng)?,
        }];
        if let Some(k) = kit_box {
            keys.push(KeyEntry {
                id: KIT_ID.into(),
                kind: KeyKind::Kit,
                wrap: Wrap::new(&vk, &k, account, &store, 1, KIT_ID, rng)?,
            });
        }
        let body = Body {
            name: name.to_string(),
            devices,
            kit: kit_box.map(|k| (k, now)),
            items: BTreeMap::new(),
            folders: BTreeMap::new(),
            seed: match source {
                Source::Password => Some(*device.seed_pin()),
                Source::Rootcard => None,
            },
        };
        let mut head = Head {
            account: account.to_string(),
            store,
            epoch: 1,
            rev: 1,
            prev: None,
            key: vk.head_public(account, &store, 1),
            rotated: None,
            keys: keys.clone(),
            body_nonce: [0; 12],
            body_ct: Vec::new(),
            sig: [0; 64],
        };
        head.seal_body(&vk, &body, rng)?;
        head.sign(&vk);
        Ok(OpenStore {
            head,
            body,
            vk,
            keys,
            next_epoch: None,
            dirty: false,
        })
    }

    /// Unlock a verified head as an enrolled device ([HED-8], [UNL-1] step 4). → `not_enrolled`, `bad_key`,
    /// `unlock_failed`, `bad_body`
    pub fn open(head: Head, device: &DeviceKeys) -> Result<Self> {
        let id = b64(&device.id);
        let entry = head
            .entry(&id)
            .filter(|e| e.kind == KeyKind::Device)
            .ok_or(Error::NotEnrolled)?;
        let vk = entry
            .wrap
            .open(device.box_secret(), &head.account, &head.store, head.epoch, &id)?;
        Self::finish_open(head, vk, |body| {
            body.devices.get(&id).map(|d| d.box_public) == Some(device.box_public)
        })
    }

    /// Unlock a verified head with the kit secret ([UNL-4], [KIT-3]). → `not_enrolled` if the store has no kit entry,
    /// `bad_key`, `unlock_failed`, `bad_body`
    pub fn open_with_kit(head: Head, kit_secret: &[u8; 32]) -> Result<Self> {
        let entry = head
            .entry(KIT_ID)
            .filter(|e| e.kind == KeyKind::Kit)
            .ok_or(Error::NotEnrolled)?;
        let vk = entry
            .wrap
            .open(kit_secret, &head.account, &head.store, head.epoch, KIT_ID)?;
        let kit_box = rootcard::crypto::x25519_public(kit_secret);
        Self::finish_open(head, vk, |body| body.kit.map(|(b, _)| b) == Some(kit_box))
    }

    fn finish_open(head: Head, vk: StoreKey, listed: impl Fn(&Body) -> bool) -> Result<Self> {
        if vk.head_public(&head.account, &head.store, head.epoch) != head.key {
            return Err(Error::UNLOCK_FAILED);
        }
        let body = head.open_body(&vk)?;
        if !listed(&body) {
            return Err(Error::UNLOCK_FAILED);
        }
        // [HED-6]: `seed` in the stores of a password identity, and only there.
        if body.seed.is_some() != (crate::account::source(&head.account)? == Source::Password) {
            return Err(Error::BadBody);
        }
        let keys = head.keys.clone();
        Ok(OpenStore {
            head,
            body,
            vk,
            keys,
            next_epoch: None,
            dirty: false,
        })
    }

    /// The newest head (after [`OpenStore::commit`], the committed one).
    pub fn head(&self) -> &Head {
        &self.head
    }

    /// The decrypted body as of the last open or commit, with uncommitted changes.
    pub fn body(&self) -> &Body {
        &self.body
    }

    /// Adopt a newer head that verifies against the current one ([HED-3]), for example from the server. The store key
    /// must still open it; a rotation the device was removed in yields `not_enrolled`. → the codes of
    /// [`Head::verify`] and [`OpenStore::open`]
    pub fn adopt(self, newer: Head, device: &DeviceKeys, epochs: &[crate::head::EpochRecord]) -> Result<Self> {
        self.adopted(newer, device, epochs)
    }

    /// [`OpenStore::adopt`] as a separate view: this store is left as it was, also when the newer head is refused, so
    /// that a client can keep using it ([CLI-8]). → the codes of [`OpenStore::adopt`]
    pub fn adopted(&self, newer: Head, device: &DeviceKeys, epochs: &[crate::head::EpochRecord]) -> Result<Self> {
        if self.dirty || self.next_epoch.is_some() {
            return Err(Error::Stale);
        }
        newer.verify(&self.head.account, &self.head.store, Some(&self.head), epochs)?;
        Self::open(newer, device)
    }

    /// Decrypt an item record listed in the body ([HED-11], [ITM-2]); wiped when dropped ([IMP-1]). → `bad_item`
    pub fn read(&self, record: &ItemRecord) -> Result<crate::plain::Plain> {
        let listed = self.body.items.get(&b64(&record.id)).ok_or(Error::BadItem)?;
        if record.store != self.head.store || listed.hash != record.hash() || listed.rev != record.rev {
            return Err(Error::BadItem);
        }
        record.open(self.epoch_key().0, &self.head.account)
    }

    /// Check that `records` holds every listed item with its listed hash ([HED-11]). → `incomplete`, `bad_item`
    pub fn check_complete(&self, records: &[ItemRecord]) -> Result<()> {
        let by_id = Self::by_id(records);
        for (id, r) in &self.body.items {
            let rec = by_id.get(id.as_str()).ok_or(Error::Incomplete)?;
            if rec.hash() != r.hash {
                return Err(Error::BadItem);
            }
        }
        Ok(())
    }

    /// Index records by their id, so a check over every listed item stays linear.
    fn by_id(records: &[ItemRecord]) -> BTreeMap<String, &ItemRecord> {
        records.iter().map(|r| (b64(&r.id), r)).collect()
    }

    fn epoch_key(&self) -> (&StoreKey, u64) {
        match &self.next_epoch {
            Some((vk, _)) => (vk, self.head.epoch + 1),
            None => (&self.vk, self.head.epoch),
        }
    }

    /// Add or replace an item; `id` `None` creates a new one. Returns the record to store ([ITM-1], [ITM-2]).
    pub fn put_item<R: crate::Random>(
        &mut self,
        id: Option<[u8; 16]>,
        item: &Value,
        rng: &mut R,
    ) -> Result<ItemRecord> {
        let id = id.unwrap_or_else(|| rng.bytes());
        let key = b64(&id);
        if !self.body.items.contains_key(&key) && self.body.items.len() >= ITEMS_MAX {
            return Err(Error::TOO_LARGE);
        }
        let rev = match self.body.items.get(&key) {
            Some(r) => r
                .rev
                .checked_add(1)
                .filter(|r| *r <= schema::MAX_COUNTER as u64)
                .ok_or(Error::BAD_FIELD)?,
            None => 1,
        };
        let (vk, epoch) = self.epoch_key();
        let record = ItemRecord::seal(vk, &self.head.account, &self.head.store, epoch, id, rev, item, rng)?;
        self.body.items.insert(
            key,
            ItemRef {
                rev,
                hash: record.hash(),
            },
        );
        self.dirty = true;
        Ok(record)
    }

    /// Remove an item. Returns whether it was listed.
    pub fn remove_item(&mut self, id: &[u8; 16]) -> bool {
        let removed = self.body.items.remove(&b64(id)).is_some();
        self.dirty |= removed;
        removed
    }

    /// Enroll a device ([ENR-4]): a body entry and a fresh wrap. `by` is the approving device's id, or `None` after a
    /// kit unlock. → `bad_keys` if the device is already enrolled or the key list is full
    pub fn add_device<R: crate::Random>(
        &mut self,
        d: &NewDevice,
        by: Option<&[u8; 16]>,
        now: i64,
        rng: &mut R,
    ) -> Result<()> {
        schema::check_label(&d.label)?;
        // [PW-5]: in a password identity the new device derived the same `R` as this store's devices, or its master
        // password was mistyped.
        match (&self.body.seed, &d.seed) {
            (None, None) => {}
            (Some(a), Some(b)) if rootcard::crypto::ct_eq(a, b) => {}
            _ => return Err(Error::SeedChanged),
        }
        let id = b64(&d.id);
        if self.keys.iter().any(|e| e.id == id) || self.keys.len() >= crate::head::MAX_KEYS {
            return Err(Error::BadKeys);
        }
        let (vk, epoch) = self.epoch_key();
        let wrap = Wrap::new(vk, &d.box_public, &self.head.account, &self.head.store, epoch, &id, rng)?;
        self.keys.push(KeyEntry {
            id: id.clone(),
            kind: KeyKind::Device,
            wrap,
        });
        self.body.devices.insert(
            id,
            DeviceInfo {
                label: d.label.clone(),
                box_public: d.box_public,
                auth_public: d.auth_public,
                by: by.map(|b| b64(b)).unwrap_or_else(|| KIT_ID.into()),
                weak: d.weak,
                added: now,
            },
        );
        self.dirty = true;
        Ok(())
    }

    /// Add or replace the kit entry ([KIT-4]).
    pub fn set_kit<R: crate::Random>(&mut self, kit_box: &[u8; 32], now: i64, rng: &mut R) -> Result<()> {
        let (vk, epoch) = self.epoch_key();
        let wrap = Wrap::new(vk, kit_box, &self.head.account, &self.head.store, epoch, KIT_ID, rng)?;
        self.keys.retain(|e| e.kind != KeyKind::Kit);
        self.keys.push(KeyEntry {
            id: KIT_ID.into(),
            kind: KeyKind::Kit,
            wrap,
        });
        self.body.kit = Some((*kit_box, now));
        self.dirty = true;
        Ok(())
    }

    /// Rename the store.
    pub fn rename(&mut self, name: &str) -> Result<()> {
        schema::check_label(name)?;
        self.body.name = name.to_string();
        self.dirty = true;
        Ok(())
    }

    /// Add a folder (`id` `None`) or rename one in the body ([FLD-8]). Returns its id. → `bad_field` for a bad name or
    /// more than [`FOLDERS_MAX`] folders
    pub fn set_folder<R: crate::Random>(&mut self, id: Option<[u8; 16]>, name: &str, rng: &mut R) -> Result<[u8; 16]> {
        schema::check_label(name)?;
        let id = id.unwrap_or_else(|| rng.bytes());
        let key = b64(&id);
        if !self.body.folders.contains_key(&key) && self.body.folders.len() >= FOLDERS_MAX {
            return Err(Error::BAD_FIELD);
        }
        self.body.folders.insert(key, name.to_string());
        self.dirty = true;
        Ok(id)
    }

    /// Carry the device `id` over from `from`, the body of another view of this store, as [`OpenStore::add_device`]
    /// added it there: same keys, label, approver and time ([CLI-8]). A merge uses it for a device approved on this
    /// device since the agreed head, so that the approval is not lost. A new store takes the identity's devices from
    /// another store this way ([CLI-15] 3). → `bad_field` if `from` does not list it, and
    /// the codes of [`OpenStore::add_device`]
    pub fn carry_device<R: crate::Random>(&mut self, id: &str, from: &Body, rng: &mut R) -> Result<()> {
        let info = from.devices.get(id).ok_or(Error::BAD_FIELD)?;
        let raw = rootcard::encoding::base64url_decode(id).map_err(|_| Error::BAD_FIELD)?;
        let raw: [u8; 16] = raw.try_into().map_err(|_| Error::BAD_FIELD)?;
        let by = if info.by == KIT_ID {
            None
        } else {
            let b = rootcard::encoding::base64url_decode(&info.by).map_err(|_| Error::BAD_FIELD)?;
            Some(<[u8; 16]>::try_from(b).map_err(|_| Error::BAD_FIELD)?)
        };
        let d = NewDevice {
            id: raw,
            box_public: info.box_public,
            auth_public: info.auth_public,
            label: info.label.clone(),
            weak: info.weak,
            seed: self.body.seed,
        };
        self.add_device(&d, by.as_ref(), info.added, rng)
    }

    /// Carry the kit over from `from`, the body of another view of this store, as it was set there ([KIT-4], [CLI-8]).
    /// A merge uses it for a kit replaced on this device since the agreed head: the new kit box is taken from this
    /// device's own encrypted head, so it is never kept in the clear while it waits ([HED-12]). Returns whether the kit
    /// changed; `false` if `from` has no kit or the same one. Like [`OpenStore::set_kit`], it is wrapped for the new
    /// epoch after a rotation.
    pub fn carry_kit<R: crate::Random>(&mut self, from: &Body, rng: &mut R) -> Result<bool> {
        let Some((kit_box, added)) = from.kit else {
            return Ok(false);
        };
        if self.body.kit.map(|(b, _)| b) == Some(kit_box) {
            return Ok(false);
        }
        self.set_kit(&kit_box, added, rng)?;
        Ok(true)
    }

    /// Remove a folder. Items in it show without a folder until they are saved again ([FLD-8]). Returns whether it was
    /// listed.
    pub fn remove_folder(&mut self, id: &[u8; 16]) -> bool {
        let removed = self.body.folders.remove(&b64(id)).is_some();
        self.dirty |= removed;
        removed
    }

    /// Revoke devices and rotate the store key ([ROT-1], [ROT-2]): a new `VK` for `epoch + 1`, fresh wraps for every
    /// remaining entry, and every listed item re-encrypted. `records` must hold every listed item. Returns the new
    /// records; the next [`OpenStore::commit`] writes the new epoch. → `incomplete`, `bad_item`, `bad_keys`
    pub fn rotate<R: crate::Random>(
        &mut self,
        revoke: &[[u8; 16]],
        records: &[ItemRecord],
        rng: &mut R,
    ) -> Result<Vec<ItemRecord>> {
        if self.next_epoch.is_some() || self.dirty {
            return Err(Error::Stale);
        }
        self.check_complete(records)?;
        let revoked: Vec<String> = revoke.iter().map(|d| b64(d)).collect();
        if revoked.iter().any(|id| !self.body.devices.contains_key(id)) {
            return Err(Error::BadKeys);
        }
        if self.body.devices.len() <= revoked.len() {
            return Err(Error::BadKeys);
        }
        for id in &revoked {
            self.body.devices.remove(id);
        }
        self.rotate_unchecked(records, rng)
    }

    /// The rotation of [`OpenStore::rotate`] once its checks passed and the body lists the devices that remain: a new
    /// `VK`, a fresh wrap for every device and the kit the body lists, every listed item re-encrypted.
    fn rotate_unchecked<R: crate::Random>(&mut self, records: &[ItemRecord], rng: &mut R) -> Result<Vec<ItemRecord>> {
        let (account, store, epoch) = (self.head.account.clone(), self.head.store, self.head.epoch + 1);
        if epoch > schema::MAX_COUNTER as u64 {
            return Err(Error::BAD_FIELD);
        }
        let vk = StoreKey::generate(rng, &account, &store, epoch)?;
        let by_id = Self::by_id(records);
        let mut new_records = Vec::new();
        for (id, listed) in &self.body.items {
            let r = by_id.get(id.as_str()).ok_or(Error::Incomplete)?;
            let item = self.read(r)?;
            new_records.push(ItemRecord::seal(
                &vk, &account, &store, epoch, r.id, listed.rev, &item, rng,
            )?);
        }
        let mut keys = Vec::new();
        for (id, d) in &self.body.devices {
            keys.push(KeyEntry {
                id: id.clone(),
                kind: KeyKind::Device,
                wrap: Wrap::new(&vk, &d.box_public, &account, &store, epoch, id, rng)?,
            });
        }
        if let Some((k, _)) = self.body.kit {
            keys.push(KeyEntry {
                id: KIT_ID.into(),
                kind: KeyKind::Kit,
                wrap: Wrap::new(&vk, &k, &account, &store, epoch, KIT_ID, rng)?,
            });
        }
        for r in &new_records {
            if let Some(i) = self.body.items.get_mut(&b64(&r.id)) {
                i.hash = r.hash();
            }
        }
        let new_key = vk.head_public(&account, &store, epoch);
        let mut rotation = Rotation {
            prev_key: self.head.key,
            from: self.head.hash(),
            sig: [0; 64],
        };
        let old_seed = self.vk.head_seed(&account, &store, self.head.epoch);
        rotation.sig = ed25519_sign(&old_seed, &rotation_input(&account, &store, epoch, &new_key, &rotation));
        self.keys = keys;
        self.next_epoch = Some((vk, rotation));
        self.dirty = true;
        Ok(new_records)
    }

    /// The device entry `old` opens, checked for a password change ([PW-10], [PW-11]): a password identity, `old`
    /// listed with its own `box`, and `new` with the same account. Returns `old`'s id. → `bad_field` for a rootcard
    /// identity or the same `R` twice, `not_enrolled`
    fn own_entry(&self, old: &DeviceKeys, new: &DeviceKeys) -> Result<String> {
        if crate::account::source(&self.head.account)? != Source::Password {
            return Err(Error::BAD_FIELD);
        }
        let id = b64(&old.id);
        if self.body.devices.get(&id).map(|d| d.box_public) != Some(old.box_public) {
            return Err(Error::NotEnrolled);
        }
        if rootcard::crypto::ct_eq(old.seed_pin(), new.seed_pin()) {
            return Err(Error::BAD_FIELD);
        }
        let new_id = b64(&new.id);
        if new_id != id && self.body.devices.contains_key(&new_id) {
            return Err(Error::BadKeys);
        }
        Ok(id)
    }

    /// List the device's new keys under its entry ([PW-10], [PW-11]): the same label, approver, flag and time, under
    /// its new id if it had to draw one ([DEV-5]). Only the body; the caller wraps.
    fn replace_entry(&mut self, id: &str, new: &DeviceKeys) {
        if let Some(mut info) = self.body.devices.remove(id) {
            info.box_public = new.box_public;
            info.auth_public = new.auth_public;
            self.body.devices.insert(b64(&new.id), info);
        }
    }

    /// Change the master password in this store ([PW-10]): the device whose old keys `old` opened it moves to `new`
    /// (from `R' ‖ D`), the kit to `kit_box` (from `K' ‖ R'`), `seed` to `pin(R')`, and the store key rotates in the same
    /// head, wrapped for every other device to the `box` its entry lists. `records` must hold every listed item.
    /// Returns the re-encrypted records; the next [`OpenStore::commit`] writes the head. → `seed_changed` if the store
    /// is not at `old`'s password ([PW-13]), and the codes of [`OpenStore::rotate`]
    #[allow(clippy::too_many_arguments)]
    pub fn change_password<R: crate::Random>(
        &mut self,
        old: &DeviceKeys,
        new: &DeviceKeys,
        kit_box: &[u8; 32],
        now: i64,
        records: &[ItemRecord],
        rng: &mut R,
    ) -> Result<Vec<ItemRecord>> {
        if self.next_epoch.is_some() || self.dirty {
            return Err(Error::Stale);
        }
        let id = self.own_entry(old, new)?;
        match &self.body.seed {
            Some(s) if rootcard::crypto::ct_eq(s, old.seed_pin()) => {}
            _ => return Err(Error::SeedChanged),
        }
        self.check_complete(records)?;
        let before = self.body.clone();
        self.replace_entry(&id, new);
        self.body.kit = Some((*kit_box, now));
        self.body.seed = Some(*new.seed_pin());
        self.rotate_unchecked(records, rng).inspect_err(|_| self.body = before)
    }

    /// Move this device's entry to its keys from the new master password ([PW-11]), after a change made on another
    /// device: a fresh wrap of the current `VK` to `new`'s `box`, and its `box` and `auth` in the body. → `seed_changed`
    /// if the store's `seed` is not `pin` of `new`'s `R`, `stale` during a rotation, and the codes of `own_entry`
    pub fn rekey<R: crate::Random>(&mut self, old: &DeviceKeys, new: &DeviceKeys, rng: &mut R) -> Result<()> {
        if self.next_epoch.is_some() {
            return Err(Error::Stale);
        }
        let id = self.own_entry(old, new)?;
        match &self.body.seed {
            Some(s) if rootcard::crypto::ct_eq(s, new.seed_pin()) => {}
            _ => return Err(Error::SeedChanged),
        }
        let new_id = b64(&new.id);
        let wrap = Wrap::new(
            &self.vk,
            &new.box_public,
            &self.head.account,
            &self.head.store,
            self.head.epoch,
            &new_id,
            rng,
        )?;
        self.replace_entry(&id, new);
        self.keys.retain(|e| e.id != id);
        self.keys.push(KeyEntry {
            id: new_id,
            kind: KeyKind::Device,
            wrap,
        });
        self.dirty = true;
        Ok(())
    }

    /// Write the pending changes as the next head (`rev + 1`, `prev` = the current head's hash, [HED-2]). Returns
    /// `None` if nothing changed.
    pub fn commit<R: crate::Random>(&mut self, rng: &mut R) -> Result<Option<&Head>> {
        if !self.dirty {
            return Ok(None);
        }
        let rev = self
            .head
            .rev
            .checked_add(1)
            .filter(|r| *r <= schema::MAX_COUNTER as u64)
            .ok_or(Error::BAD_FIELD)?;
        let (epoch, key, rotated) = match &self.next_epoch {
            Some((vk, r)) => (
                self.head.epoch + 1,
                vk.head_public(&self.head.account, &self.head.store, self.head.epoch + 1),
                Some(*r),
            ),
            None => (self.head.epoch, self.head.key, self.head.rotated),
        };
        let mut head = Head {
            account: self.head.account.clone(),
            store: self.head.store,
            epoch,
            rev,
            prev: Some(self.head.hash()),
            key,
            rotated,
            keys: self.keys.clone(),
            body_nonce: [0; 12],
            body_ct: Vec::new(),
            sig: [0; 64],
        };
        // Nothing of the open store changes before the new head is built and verified: a commit that fails leaves the
        // pending key pending, so the next one still writes the rotation.
        let vk = self.next_epoch.as_ref().map_or(&self.vk, |(vk, _)| vk);
        head.seal_body(vk, &self.body, rng)?;
        head.sign(vk);
        // Our own output must satisfy what every verifier checks.
        let reparsed = Head::parse(&head.to_bytes())?;
        reparsed.verify(&self.head.account, &self.head.store, Some(&self.head), &[])?;
        if let Some((vk, _)) = self.next_epoch.take() {
            self.vk = vk;
        }
        self.head = head;
        self.dirty = false;
        Ok(Some(&self.head))
    }

    /// Sign a request to delete the store at the server ([SRV-9]).
    pub fn delete_request(&self) -> [u8; 64] {
        let seed = self.vk.head_seed(&self.head.account, &self.head.store, self.head.epoch);
        ed25519_sign(
            &seed,
            &crate::server::delete_input(&self.head.account, &self.head.store, self.head.rev),
        )
    }
}

/// Verify a delete request against the stored head ([SRV-9]). → `bad_signature`
pub fn verify_delete(head: &Head, sig: &[u8; 64]) -> Result<()> {
    Ok(ed25519_verify(
        &head.key,
        &crate::server::delete_input(&head.account, &head.store, head.rev),
        sig,
    )?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::device::DeviceKeys;
    use crate::head::check_successor;
    use rootcard::json::Map;
    use rootcard::testing::TestRandom;

    /// A commit that fails after a rotation changes nothing: the store reads and commits as before, and the next
    /// commit writes the rotation (#173).
    #[test]
    fn a_failed_commit_after_a_rotation_leaves_the_store_as_it_was() {
        let mut rng = TestRandom::new(b"commit-atomic");
        let account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
        let (r, d): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
        let keys = DeviceKeys::new_device(&r, &d, &account, &mut rng).unwrap();
        let mut store = OpenStore::create(&account, "S", &keys, "A", false, None, 1_800_000_000, &mut rng).unwrap();
        let item: Value = Map::new()
            .with("v", 1i64)
            .with("type", "login")
            .with("created", 1i64)
            .with("modified", 1i64)
            .with("fields", Map::new().with("title", "t").with("password", "pw"))
            .into();
        let old = store.put_item(None, &item, &mut rng).unwrap();
        let before = store.commit(&mut rng).unwrap().unwrap().clone();
        let rotated = store.rotate(&[], std::slice::from_ref(&old), &mut rng).unwrap();
        // A body past its limit, which no call makes, stands in for whatever stops a commit.
        let name = "x".repeat(64);
        for i in 0..20_000u32 {
            store.body.folders.insert(format!("bloat{i}"), name.clone());
        }
        assert_eq!(store.commit(&mut rng).err(), Some(Error::TOO_LARGE));
        // The rotation is still pending and the head is the old one.
        assert_eq!(store.head(), &before);
        assert_eq!(store.read(&rotated[0]).unwrap(), item);
        store.body.folders.clear();
        let after = store.commit(&mut rng).unwrap().unwrap().clone();
        assert_eq!(after.epoch, before.epoch + 1);
        assert!(check_successor(&before, &after, &[]).unwrap());
        assert_eq!(store.read(&rotated[0]).unwrap(), item);
        let again = OpenStore::open(Head::parse(&after.to_bytes()).unwrap(), &keys).unwrap();
        assert_eq!(again.read(&rotated[0]).unwrap(), item);
    }

    /// A commit without a rotation that fails leaves the changes pending too.
    #[test]
    fn a_failed_commit_keeps_the_changes_pending() {
        let mut rng = TestRandom::new(b"commit-pending");
        let account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
        let (r, d): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
        let keys = DeviceKeys::new_device(&r, &d, &account, &mut rng).unwrap();
        let mut store = OpenStore::create(&account, "S", &keys, "A", false, None, 1_800_000_000, &mut rng).unwrap();
        let before = store.head().clone();
        store.rename("T").unwrap();
        let name = "x".repeat(64);
        for i in 0..20_000u32 {
            store.body.folders.insert(format!("bloat{i}"), name.clone());
        }
        assert_eq!(store.commit(&mut rng).err(), Some(Error::TOO_LARGE));
        assert_eq!(store.head(), &before);
        store.body.folders.clear();
        let after = store.commit(&mut rng).unwrap().unwrap().clone();
        assert_eq!((after.rev, after.epoch), (before.rev + 1, before.epoch));
        assert_eq!(OpenStore::open(after, &keys).unwrap().body().name, "T");
    }
}
