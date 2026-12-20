//! UniFFI binding of the rootpass core for the Android app ([CLI-1]). It mirrors `rootpass-wasm`: structures cross the
//! boundary as canonical JSON strings and bytes as `ByteArray`; time is a parameter. Random bytes come from the
//! platform (`getrandom`), never from Kotlin. Errors are a [`CoreError`] whose `code` is the stable error code.
//!
//! The rootcard side ([RC-2], [RC-3], [SRV-3]) is here too, as [`Rootcard`]: the app does the HTTP calls and this
//! crate verifies, derives and signs, so the rootcard password, the vault key and the account seed never reach Kotlin
//! as values other than the password string the user typed.
//!
//! No `unsafe` is written here (the crate allows the lint only for UniFFI's generated scaffolding).

use std::sync::Mutex;

use rootcard::json::{Map, Value, canonical, canonical_map, parse_json};
use rootpass::device::DeviceKeys;
use rootpass::head::{EpochRecord, Head};
use rootpass::item::ItemRecord;
use rootpass::store::{NewDevice, OpenStore};
use zeroize::{Zeroize, Zeroizing};

uniffi::setup_scaffolding!();

/// A failure, with the stable code of SPEC §15 (or rootcard's, [CNV-3]), or `bad_random`, `closed`.
#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum CoreError {
    /// The operation failed with `code`.
    Failed {
        /// The stable error code.
        code: String,
    },
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CoreError::Failed { code } => f.write_str(code),
        }
    }
}

impl core::error::Error for CoreError {}

type R<T> = Result<T, CoreError>;

fn fail(code: &str) -> CoreError {
    CoreError::Failed { code: code.into() }
}

fn err(e: rootpass::Error) -> CoreError {
    fail(e.code())
}

fn rc(e: rootcard::Error) -> CoreError {
    err(e.into())
}

fn bad_field() -> CoreError {
    rc(rootcard::Error::BadField)
}

/// The platform random source.
struct OsRandom;

impl rootpass::Random for OsRandom {
    /// Every draw is checked (review B1): a failure stops the operation at that draw, before the bytes are used for a
    /// key or a nonce. `fill` cannot return an error, so it panics; UniFFI turns the panic into an exception in
    /// Kotlin and nothing the call would have produced exists.
    fn fill(&mut self, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            out.fill(0);
            panic!("bad_random: the system random source failed during an operation");
        }
    }
}

/// The random source after a probe: fails rather than use zero keys ([CLI-7]).
fn random() -> R<OsRandom> {
    let mut probe = [0u8; 32];
    if getrandom::fill(&mut probe).is_err() || probe.iter().all(|b| *b == 0) {
        return Err(fail("bad_random"));
    }
    Ok(OsRandom)
}

fn arr<const N: usize>(b: &[u8]) -> R<[u8; N]> {
    b.try_into().map_err(|_| bad_field())
}

fn secret32(b: &[u8]) -> R<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(arr::<32>(b)?))
}

fn json(s: &str) -> R<Value> {
    parse_json(s.as_bytes()).map_err(rc)
}

fn to_string(v: &Value) -> String {
    String::from_utf8(canonical(v)).unwrap_or_default()
}

fn map_string(m: &Map) -> String {
    String::from_utf8(canonical_map(m)).unwrap_or_default()
}

fn head_from(s: &str) -> R<Head> {
    Head::parse(s.as_bytes()).map_err(err)
}

fn record_from(s: &str) -> R<ItemRecord> {
    ItemRecord::from_value(&json(s)?).map_err(err)
}

fn parse_epochs(s: &str) -> R<Vec<EpochRecord>> {
    json(s)?
        .as_array()
        .ok_or_else(bad_field)?
        .iter()
        .map(|e| EpochRecord::from_value(e).map_err(err))
        .collect()
}

fn records_from(v: &Value) -> R<Vec<ItemRecord>> {
    v.as_array()
        .ok_or_else(bad_field)?
        .iter()
        .map(|r| ItemRecord::from_value(r).map_err(err))
        .collect()
}

/// Lock a mutex even if a panic poisoned it (the data is replaced or dropped, never half-written).
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ---------------------------------------------------------------------------------------------------------------------
// Devices

/// A device's keys, derived from `R ‖ D` ([DEV-5]). Call `erase()` as soon as the stores are open.
#[derive(uniffi::Object)]
pub struct Device(Mutex<Option<DeviceKeys>>);

impl Device {
    fn with<T>(&self, f: impl FnOnce(&DeviceKeys) -> R<T>) -> R<T> {
        match &*lock(&self.0) {
            Some(k) => f(k),
            None => Err(fail("closed")),
        }
    }
}

#[uniffi::export]
impl Device {
    /// Set up a new device: draws its id ([DEV-5]).
    #[uniffi::constructor]
    pub fn create(r: Vec<u8>, d: Vec<u8>, account: String) -> R<Device> {
        // Every early return happens inside the closure, so `r` and `d` are wiped on every path.
        let k = (|| DeviceKeys::new_device(&*secret32(&r)?, &*secret32(&d)?, &account, &mut random()?).map_err(err))();
        wipe(r, d);
        Ok(Device(Mutex::new(Some(k?))))
    }

    /// Derive the keys of an existing device.
    #[uniffi::constructor]
    pub fn derive(r: Vec<u8>, d: Vec<u8>, account: String, id: Vec<u8>) -> R<Device> {
        let k = (|| DeviceKeys::derive(&*secret32(&r)?, &*secret32(&d)?, &account, arr(&id)?).map_err(err))();
        wipe(r, d);
        Ok(Device(Mutex::new(Some(k?))))
    }

    /// The device id.
    pub fn id(&self) -> R<Vec<u8>> {
        self.with(|k| Ok(k.id.to_vec()))
    }

    /// The auth public key, registered at the server ([SRV-4]).
    pub fn auth_public(&self) -> R<Vec<u8>> {
        self.with(|k| Ok(k.auth_public.to_vec()))
    }

    /// `pin(R)` of the `R` these keys come from, in memory only: compared with a password identity's `seed` ([PW-11]).
    pub fn seed_pin(&self) -> R<Vec<u8>> {
        self.with(|k| Ok(k.seed_pin().to_vec()))
    }

    /// Sign the registration of the key `auth` for a password identity ([SRV-21], [SRV-22]): `by` is `device`,
    /// `approver` or `kit-key`.
    pub fn sign_register(
        &self,
        by: String,
        account: String,
        device: Vec<u8>,
        auth: Vec<u8>,
        nonce: Vec<u8>,
        url: String,
    ) -> R<Vec<u8>> {
        let by = rootpass::server::Registrar::parse(&by).map_err(err)?;
        if by == rootpass::server::Registrar::Kit {
            return Err(bad_field());
        }
        self.with(|k| {
            Ok(k.sign(&rootpass::server::register_input(
                by,
                &account,
                &arr(&device)?,
                &arr(&auth)?,
                &arr(&nonce)?,
                &url,
            ))
            .to_vec())
        })
    }

    /// Sign the request to delete a password identity's data at the server ([SRV-9]).
    pub fn sign_forget(&self, account: String, nonce: Vec<u8>, url: String) -> R<Vec<u8>> {
        self.with(|k| {
            Ok(
                k.sign(&rootpass::server::forget_input(&account, &k.id, &arr(&nonce)?, &url))
                    .to_vec(),
            )
        })
    }

    /// Sign the request to remove the device `remove` at the server ([SRV-23]).
    pub fn sign_remove(&self, account: String, remove: Vec<u8>, nonce: Vec<u8>, url: String) -> R<Vec<u8>> {
        self.with(|k| {
            Ok(k.sign(&rootpass::server::remove_input(
                &account,
                &k.id,
                &arr(&remove)?,
                &arr(&nonce)?,
                &url,
            ))
            .to_vec())
        })
    }

    /// Sign a server sign-in challenge ([SRV-5]).
    pub fn sign_login(&self, account: String, nonce: Vec<u8>, url: String) -> R<Vec<u8>> {
        self.with(|k| {
            Ok(
                k.sign(&rootpass::server::login_input(&account, &k.id, &arr(&nonce)?, &url))
                    .to_vec(),
            )
        })
    }

    /// A signed signal for direct sync ([PER-1]): `kind` is `offer` or `answer`; returns its canonical JSON bytes.
    pub fn sign_signal(
        &self,
        account: String,
        to: Vec<u8>,
        sid: Vec<u8>,
        kind: String,
        sdp: String,
        time: i64,
    ) -> R<Vec<u8>> {
        let kind = match kind.as_str() {
            "offer" => rootpass::peer::Kind::Offer,
            "answer" => rootpass::peer::Kind::Answer,
            _ => return Err(bad_field()),
        };
        self.with(|k| {
            rootpass::peer::Signal {
                account,
                from: k.id,
                to: arr(&to)?,
                sid: arr(&sid)?,
                kind,
                sdp,
                time,
            }
            .sign(k)
            .map_err(err)
        })
    }

    /// An enrollment request for this device under code `t` ([ENR-3]).
    pub fn enrollment_request(&self, t: Vec<u8>, account: String, label: String, weak: bool) -> R<Vec<u8>> {
        self.with(|k| {
            let d = NewDevice::of(k, &account, &label, weak).map_err(err)?;
            rootpass::enroll::seal_request(&arr(&t)?, &account, &d, &mut random()?).map_err(err)
        })
    }

    /// Erase the keys ([UNL-1] step 5).
    pub fn erase(&self) {
        *lock(&self.0) = None;
    }
}

fn wipe(mut r: Vec<u8>, mut d: Vec<u8>) {
    r.zeroize();
    d.zeroize();
}

// ---------------------------------------------------------------------------------------------------------------------
// Stores

/// An unlocked store. Call `erase()` when the app locks ([CLI-3]).
#[derive(uniffi::Object)]
pub struct Store(Mutex<Option<OpenStore>>);

impl Store {
    fn with<T>(&self, f: impl FnOnce(&mut OpenStore) -> R<T>) -> R<T> {
        match &mut *lock(&self.0) {
            Some(s) => f(s),
            None => Err(fail("closed")),
        }
    }

    fn new(s: OpenStore) -> Store {
        Store(Mutex::new(Some(s)))
    }
}

fn with_device<T>(device: &Device, f: impl FnOnce(&DeviceKeys) -> R<T>) -> R<T> {
    device.with(f)
}

#[uniffi::export]
impl Store {
    /// Create a store ([HED-2]). `kit_box` is empty for none.
    #[uniffi::constructor]
    pub fn create(
        account: String,
        name: String,
        device: &Device,
        label: String,
        weak: bool,
        kit_box: Vec<u8>,
        now: i64,
    ) -> R<Store> {
        let kit = if kit_box.is_empty() {
            None
        } else {
            Some(arr::<32>(&kit_box)?)
        };
        with_device(device, |d| {
            OpenStore::create(&account, &name, d, &label, weak, kit, now, &mut random()?)
                .map(Store::new)
                .map_err(err)
        })
    }

    /// Open a head as an enrolled device ([UNL-1] step 4). The caller has verified the head against what it holds
    /// ([`verify_head`]).
    #[uniffi::constructor]
    pub fn open(head: String, device: &Device) -> R<Store> {
        let h = head_from(&head)?;
        with_device(device, |d| OpenStore::open(h, d).map(Store::new).map_err(err))
    }

    /// Open a head with the kit ([UNL-4]): `kit` is the typed code, `r` the rootcard half.
    #[uniffi::constructor]
    pub fn open_with_kit(head: String, kit: String, r: Vec<u8>, account: String) -> R<Store> {
        let (kit, r) = (Zeroizing::new(kit), Zeroizing::new(r));
        let k = rootpass::kit::parse(&kit).map_err(err)?;
        let secret = rootpass::kit::kit_secret(&k, &*secret32(&r)?, &account);
        OpenStore::open_with_kit(head_from(&head)?, &secret)
            .map(Store::new)
            .map_err(err)
    }

    /// The newest head, canonical JSON.
    pub fn head(&self) -> R<String> {
        self.with(|s| Ok(String::from_utf8(s.head().to_bytes()).unwrap_or_default()))
    }

    /// The body with uncommitted changes, canonical JSON. It holds box keys: keep it inside the app.
    pub fn body(&self) -> R<String> {
        self.with(|s| Ok(map_string(&s.body().to_map())))
    }

    /// Adopt a newer head ([HED-3]) in place. `epochs` is a JSON array of epoch records, `[]` if none. On failure the
    /// store stays at the head it had.
    pub fn adopt(&self, head: String, device: &Device, epochs: String) -> R<()> {
        let h = head_from(&head)?;
        let e = parse_epochs(&epochs)?;
        let mut guard = lock(&self.0);
        let s = guard.as_ref().ok_or_else(|| fail("closed"))?;
        let next = with_device(device, |d| s.adopted(h, d, &e).map_err(err))?;
        *guard = Some(next);
        Ok(())
    }

    /// Add or replace an item (`id` empty for a new one). Returns the record, canonical JSON.
    pub fn put_item(&self, id: Vec<u8>, item: String) -> R<String> {
        let mut item = item;
        let v = json(&item).map(rootpass::plain::Plain::new);
        item.zeroize();
        let v = v?;
        let id = if id.is_empty() { None } else { Some(arr::<16>(&id)?) };
        self.with(|s| {
            let rec = s.put_item(id, &v, &mut random()?).map_err(err)?;
            Ok(map_string(&rec.to_map()))
        })
    }

    /// Remove an item.
    pub fn remove_item(&self, id: Vec<u8>) -> R<bool> {
        let id = arr(&id)?;
        self.with(|s| Ok(s.remove_item(&id)))
    }

    /// Decrypt a listed item record ([HED-11]). Returns the item, canonical JSON.
    pub fn read(&self, record: String) -> R<String> {
        let rec = record_from(&record)?;
        self.with(|s| s.read(&rec).map(|v| to_string(&v)).map_err(err))
    }

    /// Enroll a device from a decrypted request ([ENR-4]). `by` is the approving device's id, or empty after a kit
    /// unlock. Returns the new device's label.
    pub fn add_device(&self, t: Vec<u8>, request: Vec<u8>, by: Vec<u8>, now: i64) -> R<String> {
        let by = if by.is_empty() { None } else { Some(arr::<16>(&by)?) };
        let t = arr(&t)?;
        self.with(|s| {
            let account = s.head().account.clone();
            let d = rootpass::enroll::open_request(&t, &account, &request).map_err(err)?;
            s.add_device(&d, by.as_ref(), now, &mut random()?).map_err(err)?;
            Ok(d.label)
        })
    }

    /// Rename the store ([CLI-15] 2). → `bad_field` for a name outside 1–64 characters
    pub fn rename(&self, name: String) -> R<()> {
        self.with(|s| s.rename(&name).map_err(err))
    }

    /// Add a folder (`id` empty) or rename one ([FLD-8]). Returns its id. → `bad_field` for a name outside 1–64
    /// characters, `too_large` past the folder limit
    pub fn set_folder(&self, id: Vec<u8>, name: String) -> R<Vec<u8>> {
        let id = if id.is_empty() { None } else { Some(arr::<16>(&id)?) };
        self.with(|s| Ok(s.set_folder(id, &name, &mut random()?).map_err(err)?.to_vec()))
    }

    /// Carry the device `id` over from `from`, another view of this store, as it was added there ([CLI-8]), or another
    /// store of the identity into a new store ([CLI-15] 3).
    pub fn carry_device(&self, from: &Store, id: String) -> R<()> {
        let body = from.with(|s| Ok(s.body().clone()))?;
        self.with(|s| s.carry_device(&id, &body, &mut random()?).map_err(err))
    }

    /// Carry the kit over from `from`, another view of this store, as it was set there ([KIT-4], [CLI-8]). Returns
    /// whether the kit changed.
    pub fn carry_kit(&self, from: &Store) -> R<bool> {
        let body = from.with(|s| Ok(s.body().clone()))?;
        self.with(|s| s.carry_kit(&body, &mut random()?).map_err(err))
    }

    /// Remove a folder ([FLD-8]); its items stay. Returns whether it existed.
    pub fn remove_folder(&self, id: Vec<u8>) -> R<bool> {
        let id = arr::<16>(&id)?;
        self.with(|s| Ok(s.remove_folder(&id)))
    }

    /// Replace the kit entry with the kit box `kit_box` ([KIT-4]); after [`Store::rotate`] it is wrapped for the new
    /// epoch.
    pub fn set_kit(&self, kit_box: Vec<u8>, now: i64) -> R<()> {
        let mut b = kit_box;
        let k = secret32(&b);
        b.zeroize();
        let k = k?;
        self.with(|s| s.set_kit(&k, now, &mut random()?).map_err(err))
    }

    /// The head key's signature over a deletion of this store at its head's revision ([SRV-9]).
    pub fn delete_request(&self) -> R<Vec<u8>> {
        self.with(|s| Ok(s.delete_request().to_vec()))
    }

    /// Whether the store's kit is the one with box `kit_box` ([KIT-4]).
    pub fn has_kit(&self, kit_box: Vec<u8>) -> R<bool> {
        let mut b = kit_box;
        let same = self.with(|s| Ok(s.body().kit.map(|(k, _)| k[..] == b[..]).unwrap_or(false)));
        b.zeroize();
        same
    }

    /// Revoke devices (ids concatenated, 16 bytes each) and rotate the key ([ROT-1]). `records` is a JSON array of
    /// every listed item record. Returns the new records as a JSON array.
    pub fn rotate(&self, revoke: Vec<u8>, records: String) -> R<String> {
        if !revoke.len().is_multiple_of(16) {
            return Err(bad_field());
        }
        let ids: Vec<[u8; 16]> = revoke.chunks(16).map(arr::<16>).collect::<R<_>>()?;
        let recs = records_from(&json(&records)?)?;
        self.with(|s| {
            let new = s.rotate(&ids, &recs, &mut random()?).map_err(err)?;
            Ok(to_string(&Value::Array(
                new.iter().map(|r| r.to_map().into()).collect(),
            )))
        })
    }

    /// Change the master password here ([PW-10]): `old` is the device's keys that opened the store, `new` its keys from
    /// the new password, `kit_box` the new kit's box. Rotates the store key; `records` as for [`Store::rotate`]. Returns
    /// the new records as a JSON array; commit next.
    pub fn change_password(
        &self,
        old: &Device,
        new: &Device,
        kit_box: Vec<u8>,
        now: i64,
        records: String,
    ) -> R<String> {
        if std::ptr::eq(old, new) {
            return Err(bad_field());
        }
        let k = arr::<32>(&kit_box)?;
        let recs = records_from(&json(&records)?)?;
        with_device(old, |o| {
            with_device(new, |n| {
                self.with(|s| {
                    let out = s.change_password(o, n, &k, now, &recs, &mut random()?).map_err(err)?;
                    Ok(to_string(&Value::Array(
                        out.iter().map(|r| r.to_map().into()).collect(),
                    )))
                })
            })
        })
    }

    /// Move this device's entry from `old` to its keys from the new master password ([PW-11]); commit next.
    pub fn rekey(&self, old: &Device, new: &Device) -> R<()> {
        if std::ptr::eq(old, new) {
            return Err(bad_field());
        }
        with_device(old, |o| {
            with_device(new, |n| self.with(|s| s.rekey(o, n, &mut random()?).map_err(err)))
        })
    }

    /// Commit pending changes as the next head. Returns it, or `null` if nothing changed.
    pub fn commit(&self) -> R<Option<String>> {
        self.with(|s| {
            let head = s.commit(&mut random()?).map_err(err)?;
            Ok(head.map(|h| String::from_utf8(h.to_bytes()).unwrap_or_default()))
        })
    }

    /// Erase the store key and the body ([CLI-3]).
    pub fn erase(&self) {
        *lock(&self.0) = None;
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Free functions (the same as rootpass-wasm)

/// The epoch records to keep for a verified head ([ROT-5]): those of `epochs` (a JSON array; entries that do not parse
/// are skipped) that verify as a chain back from `head`, with the head's own, as a canonical JSON array.
#[uniffi::export]
pub fn chain_epochs(head: String, epochs: String) -> R<String> {
    let h = head_from(&head)?;
    let list: Vec<EpochRecord> = match json(&epochs)? {
        Value::Array(a) => a.iter().filter_map(|e| EpochRecord::from_value(e).ok()).collect(),
        _ => Vec::new(),
    };
    Ok(to_string(&Value::Array(
        h.chain_epochs(&list).iter().map(EpochRecord::to_value).collect(),
    )))
}

/// Verify a head against the newest one held (`previous` empty for first contact) ([HED-2], [HED-3]).
#[uniffi::export]
pub fn verify_head(head: String, previous: String, epochs: String, account: String, store: Vec<u8>) -> R<()> {
    let h = head_from(&head)?;
    let p = if previous.is_empty() {
        None
    } else {
        Some(head_from(&previous)?)
    };
    h.verify(&account, &arr(&store)?, p.as_ref(), &parse_epochs(&epochs)?)
        .map_err(err)
}

/// Verify a received signal ([PER-1]). `peers` is canonical JSON `{ "<device id>": "ed25519:…" }` of the devices this
/// device trusts ([PER-3]). Returns `{from, sid, kind, sdp}` as JSON.
#[uniffi::export]
pub fn verify_signal(bytes: Vec<u8>, account: String, me: Vec<u8>, now: i64, peers: String) -> R<String> {
    let peers = json(&peers)?;
    let peers = peers.as_object().ok_or_else(bad_field)?;
    let s = rootpass::peer::verify_signal(&bytes, &account, &arr(&me)?, now, |d| {
        let id = rootcard::encoding::base64url_encode(d);
        let key = peers.get(&id)?.as_str()?;
        rootcard::keys::parse_key(key, rootcard::keys::KeyType::Ed25519).ok()
    })
    .map_err(err)?;
    let kind = match s.kind {
        rootpass::peer::Kind::Offer => "offer",
        rootpass::peer::Kind::Answer => "answer",
    };
    let m = Map::new()
        .with("from", rootcard::encoding::base64url_encode(&s.from))
        .with("sid", rootcard::encoding::base64url_encode(&s.sid))
        .with("kind", kind)
        .with("sdp", s.sdp.as_str());
    Ok(map_string(&m))
}

/// A new kit code, written form ([KIT-1]).
#[uniffi::export]
pub fn kit_generate() -> R<String> {
    let k = rootpass::kit::generate(&mut random()?);
    Ok(rootpass::kit::format(&k).to_string())
}

/// The kit box key for a typed kit code ([KIT-3]). Confidential ([HED-12]).
#[uniffi::export]
pub fn kit_box(kit: String, r: Vec<u8>, account: String) -> R<Vec<u8>> {
    let (kit, r) = (Zeroizing::new(kit), Zeroizing::new(r));
    let k = rootpass::kit::parse(&kit).map_err(err)?;
    Ok(rootpass::kit::kit_box(&k, &*secret32(&r)?, &account).to_vec())
}

/// The kit `auth` public key of a password identity for a typed kit code ([KIT-5]). → `bad_key`: draw a new kit.
#[uniffi::export]
pub fn kit_auth(kit: String, r: Vec<u8>, account: String) -> R<Vec<u8>> {
    let (kit, r) = (Zeroizing::new(kit), Zeroizing::new(r));
    let k = rootpass::kit::parse(&kit).map_err(err)?;
    Ok(rootpass::kit::kit_auth(&k, &*secret32(&r)?, &account)
        .map_err(err)?
        .to_vec())
}

/// Sign, with the kit `auth` key, the registration of a device that recovers with the kit ([SRV-21]).
#[uniffi::export]
pub fn kit_sign_register(
    kit: String,
    r: Vec<u8>,
    account: String,
    device: Vec<u8>,
    auth: Vec<u8>,
    nonce: Vec<u8>,
    url: String,
) -> R<Vec<u8>> {
    let (kit, r) = (Zeroizing::new(kit), Zeroizing::new(r));
    let k = rootpass::kit::parse(&kit).map_err(err)?;
    let m = rootpass::server::register_input(
        rootpass::server::Registrar::Kit,
        &account,
        &arr(&device)?,
        &arr(&auth)?,
        &arr(&nonce)?,
        &url,
    );
    Ok(rootpass::kit::kit_sign(&k, &*secret32(&r)?, &account, &m)
        .map_err(err)?
        .to_vec())
}

/// Where an identity's first half comes from, by the form of its account id ([S1-2]): `rootcard` or `password`.
#[uniffi::export]
pub fn account_source(account: String) -> R<String> {
    Ok(rootpass::account::source(&account).map_err(err)?.name().into())
}

/// A new password identity's account id ([PW-1]).
#[uniffi::export]
pub fn account_generate() -> R<String> {
    Ok(rootpass::account::generate(&mut random()?))
}

/// A typed password account id in strict form ([PW-1]). → `bad_field`
#[uniffi::export]
pub fn account_parse(text: String) -> R<String> {
    rootpass::account::parse_typed(&text).map_err(err)
}

/// The master password rules ([PW-3]). → `weak_password`
#[uniffi::export]
pub fn password_check(password: String) -> R<()> {
    rootpass::seed::check_password(&password).map_err(err)
}

/// `R` of a password identity from its master password ([PW-2]): Argon2id, about a second. → `weak_password`
#[uniffi::export]
pub fn seed_from_password(password: String, account: String) -> R<Vec<u8>> {
    let password = Zeroizing::new(password);
    Ok(rootpass::seed::from_password(&password, &account)
        .map_err(err)?
        .to_vec())
}

/// A new rootcard half `R` ([RC-3]).
#[uniffi::export]
pub fn seed_generate() -> R<Vec<u8>> {
    Ok(rootpass::seed::generate(&mut random()?).to_vec())
}

/// The private data value for `R` ([RC-1]), canonical JSON.
#[uniffi::export]
pub fn seed_to_value(r: Vec<u8>) -> R<String> {
    let r = Zeroizing::new(r);
    Ok(to_string(&rootpass::seed::to_value(&*secret32(&r)?)))
}

/// `R` from the private data value ([RC-1]). → `bad_seed`
#[uniffi::export]
pub fn seed_from_value(value: String) -> R<Vec<u8>> {
    let v = json(&value).map_err(|_| err(rootpass::Error::BadSeed))?;
    Ok(rootpass::seed::from_value(&v).map_err(err)?.to_vec())
}

/// `pin(R)` ([RC-4]).
#[uniffi::export]
pub fn seed_pin(r: Vec<u8>) -> R<Vec<u8>> {
    let r = Zeroizing::new(r);
    Ok(rootpass::seed::pin(&*secret32(&r)?).to_vec())
}

/// Check `R` against a pin ([RC-4]). → `seed_changed`
#[uniffi::export]
pub fn seed_check_pin(r: Vec<u8>, pin: Vec<u8>) -> R<()> {
    let r = Zeroizing::new(r);
    rootpass::seed::check_pin(&*secret32(&r)?, &arr(&pin)?).map_err(err)
}

/// Encrypt `R` for the device's cache ([UNL-1] step 2): AES-256-GCM under `cache_key(D)`, aad empty. Returns
/// `nonce ‖ ct`.
#[uniffi::export]
pub fn seed_cache_seal(d: Vec<u8>, account: String, device: Vec<u8>, r: Vec<u8>) -> R<Vec<u8>> {
    let (d, r) = (Zeroizing::new(d), Zeroizing::new(r));
    let key = rootpass::device::cache_key(&*secret32(&d)?, &account, &arr(&device)?);
    let r = secret32(&r)?;
    let mut nonce = [0u8; 12];
    rootpass::Random::fill(&mut random()?, &mut nonce);
    let ct = rootcard::crypto::aes_gcm_encrypt(&key, &nonce, r.as_ref(), &[]).map_err(rc)?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt the cached `R` ([UNL-1] step 2). → `bad_key` or rootcard's decryption error for another `D`
#[uniffi::export]
pub fn seed_cache_open(d: Vec<u8>, account: String, device: Vec<u8>, sealed: Vec<u8>) -> R<Vec<u8>> {
    let d = Zeroizing::new(d);
    if sealed.len() < 12 {
        return Err(bad_field());
    }
    let key = rootpass::device::cache_key(&*secret32(&d)?, &account, &arr(&device)?);
    let (nonce, ct) = sealed.split_at(12);
    let pt = rootcard::crypto::aes_gcm_decrypt(&key, &arr(nonce)?, ct, &[]).map_err(rc)?;
    if pt.len() != 32 {
        return Err(bad_field());
    }
    Ok(pt.to_vec())
}

/// A new enrollment code ([ENR-2]), raw bytes; show it with [`enrollment_code_text`].
#[uniffi::export]
pub fn enrollment_code() -> R<Vec<u8>> {
    Ok(rootpass::enroll::new_code(&mut random()?).to_vec())
}

/// The typed form of an enrollment code ([ENR-2]).
#[uniffi::export]
pub fn enrollment_code_text(t: Vec<u8>) -> R<String> {
    Ok(rootpass::enroll::format_code(&arr(&t)?))
}

/// Parse a typed enrollment code ([ENR-2]). → `bad_enrollment`
#[uniffi::export]
pub fn enrollment_code_parse(text: String) -> R<Vec<u8>> {
    Ok(rootpass::enroll::parse_code(&text).map_err(err)?.to_vec())
}

/// Decrypt an enrollment request to show its label before the user approves it ([ENR-3]). → `bad_enrollment`,
/// `account_mismatch`
#[uniffi::export]
pub fn enrollment_open(t: Vec<u8>, account: String, request: Vec<u8>) -> R<String> {
    rootpass::enroll::open_request(&arr(&t)?, &account, &request)
        .map(|d| d.label)
        .map_err(err)
}

/// The mailbox name for a code ([SRV-8]).
#[uniffi::export]
pub fn enrollment_mailbox(t: Vec<u8>) -> R<Vec<u8>> {
    Ok(rootpass::enroll::mailbox(&arr(&t)?).to_vec())
}

/// Build an export file ([EXP-1]) from `[{head, epochs, items}]` (a JSON array: each head as JSON, the epoch records
/// the device knows, and the item records the head lists). Returns the file's bytes.
#[uniffi::export]
pub fn export_build(account: String, created: i64, stores: String) -> R<Vec<u8>> {
    let list = json(&stores)?;
    let mut out = Vec::new();
    for s in list.as_array().ok_or_else(bad_field)? {
        let m = s.as_object().ok_or_else(bad_field)?;
        let get = |k: &str| m.get(k).ok_or_else(bad_field);
        let head = Head::from_value(get("head")?).map_err(err)?;
        let epochs = parse_epochs(&to_string(get("epochs")?))?
            .into_iter()
            .filter(|e| e.epoch < head.epoch)
            .collect();
        let items = records_from(get("items")?)?;
        out.push(rootpass::export::ExportedStore { head, epochs, items });
    }
    Ok(rootpass::export::build(&account, created, &out))
}

/// Parse an export of another password manager ([EXP-4], [EXP-5]). Returns `{format, items, skipped}` as canonical
/// JSON; add each item with [`Store::put_item`]. The plaintext is erased here; the returned string is the caller's to
/// drop. → `too_large`, `bad_import`
#[uniffi::export]
pub fn import_parse(bytes: Vec<u8>, now: i64) -> R<String> {
    let mut bytes = bytes;
    let i = rootpass::import::parse(&bytes, now).map_err(err);
    bytes.zeroize();
    let i = i?;
    let p = rootpass::plain::Plain::new(
        Map::new()
            .with("format", i.format.name())
            .with("items", i.items)
            .with("skipped", i.skipped as i64)
            .into(),
    );
    String::from_utf8(p.canonical().to_vec()).map_err(|_| bad_field())
}

/// A plaintext export for another password manager ([EXP-7]).
#[derive(uniffi::Record)]
pub struct PlainExport {
    /// The file. Every secret is in it in the clear: write it and erase it.
    pub bytes: Vec<u8>,
    /// Items written.
    pub items: u32,
    /// Items left out (unknown types; in CSV every type but logins and notes).
    pub skipped: u32,
}

/// Write `items` (a JSON array of decrypted items) as `format` (`bitwarden-json` or `bitwarden-csv`) ([EXP-3],
/// [EXP-7]); `folders` is the body's `folders` object. The caller has asked for the rootcard password first.
#[uniffi::export]
pub fn export_plain(items: String, folders: String, format: String) -> R<PlainExport> {
    let format = rootpass::plain_export::PlainFormat::from_name(&format).map_err(err)?;
    let mut items = items;
    let list = json(&items).map(rootpass::plain::Plain::new);
    items.zeroize();
    let list = list?;
    let fs: Vec<(String, String)> = json(&folders)?
        .as_object()
        .ok_or_else(bad_field)?
        .iter()
        .map(|(id, f)| {
            let name = f
                .as_object()
                .and_then(|f| f.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            (id.to_string(), name.to_string())
        })
        .collect();
    let out = match &*list {
        Value::Array(a) => rootpass::plain_export::build(a, &fs, format),
        _ => return Err(bad_field()),
    };
    Ok(PlainExport {
        bytes: out.bytes.to_vec(),
        items: u32::try_from(out.items).unwrap_or(u32::MAX),
        skipped: u32::try_from(out.skipped).unwrap_or(u32::MAX),
    })
}

/// Parse an export file for `account` ([EXP-1]). Returns `{created, stores: [{head, epochs, items}]}` as canonical
/// JSON; heads are parsed, not verified: verify each with [`verify_head`] before use ([HED-3]).
#[uniffi::export]
pub fn export_parse(bytes: Vec<u8>, account: String) -> R<String> {
    let (created, stores) = rootpass::export::parse(&bytes, &account).map_err(err)?;
    let list: Vec<Value> = stores
        .iter()
        .map(|s| {
            Map::new()
                .with("head", s.head.to_map())
                .with("epochs", s.epochs.iter().map(EpochRecord::to_value).collect::<Vec<_>>())
                .with(
                    "items",
                    s.items.iter().map(|i| i.to_map().into()).collect::<Vec<Value>>(),
                )
                .into()
        })
        .collect();
    Ok(to_string(
        &Map::new().with("created", created).with("stores", list).into(),
    ))
}

/// How a freshly fetched rootcard log relates to the stored one (rootcard [VER-4], rootpass [RC-6]): `same`, `newer`,
/// `older` or `fork`. Both must be logs this client verified. → `account_mismatch`, `bad_field`
#[uniffi::export]
pub fn compare_logs(stored: String, fetched: String) -> R<String> {
    let a = json(&stored)?.as_array().cloned().ok_or_else(bad_field)?;
    let b = json(&fetched)?.as_array().cloned().ok_or_else(bad_field)?;
    Ok(rootcard::log::compare_logs(&a, &b).map_err(rc)?.as_str().to_string())
}

/// The rootcard HTTP API version segment the bound rootcard crate speaks (rootcard binding `API_VERSION`), so the app
/// never hard-codes it.
#[uniffi::export]
pub fn rootcard_api_version() -> String {
    rootcard::binding::API_VERSION.to_string()
}

/// The canonical form of a JSON text (rootcard [CNV-1]), for request bodies and for comparing heads.
#[uniffi::export]
pub fn canonical_json(text: String) -> R<String> {
    Ok(to_string(&json(&text)?))
}

/// The range prefix and the suffix, upper-case hex, of a password's SHA-1 ([BRE-2]): `[prefix, suffix]`. → `bad_field`
#[uniffi::export]
pub fn breach_split(sha1: Vec<u8>) -> R<Vec<String>> {
    let (prefix, suffix) = rootpass::breach::split(&sha1).map_err(err)?;
    Ok(vec![prefix, suffix.to_string()])
}

/// How often a suffix occurs in a Pwned Passwords range response, 0 when not listed ([BRE-3]).
/// → `bad_breach_range`, `too_large`
#[uniffi::export]
pub fn breach_count(body: String, suffix: String) -> R<u64> {
    rootpass::breach::count(&body, &suffix).map_err(err)
}

/// The site of an `https` origin for a `site` address ([ITM-4]): `https://` and the registrable domain by the Public
/// Suffix List the core ships, or null when it has none (another scheme, an IP address, a public suffix).
#[uniffi::export]
pub fn site_of(origin: String) -> Option<String> {
    rootpass::site::site_of(&origin)
}

/// The version line of the Public Suffix List the core ships.
#[uniffi::export]
pub fn psl_version() -> String {
    rootpass::site::list_version().to_string()
}

/// Parse a TOTP URI or bare base32 secret ([TOT-1]). Returns `{uri, issuer, label, algorithm, digits, period}` as
/// canonical JSON, `uri` normalized for the login's `totp` field. → `bad_totp`
#[uniffi::export]
pub fn totp_parse(text: String) -> R<String> {
    let t = rootpass::totp::parse(&text).map_err(err)?;
    Ok(to_string(
        &Map::new()
            .with("uri", t.to_uri())
            .with("issuer", t.issuer.as_str())
            .with("label", t.label.as_str())
            .with("algorithm", t.algorithm.name())
            .with("digits", i64::from(t.digits))
            .with("period", t.period as i64)
            .into(),
    ))
}

/// The secret of a TOTP URI, for the platform HMAC key ([TOT-2]). Erase the array after use.
#[uniffi::export]
pub fn totp_secret(uri: String) -> R<Vec<u8>> {
    Ok(rootpass::totp::parse(&uri).map_err(err)?.secret.to_vec())
}

/// The HMAC message for `now` (seconds) ([TOT-2]).
#[uniffi::export]
pub fn totp_counter(uri: String, now: i64) -> R<Vec<u8>> {
    Ok(rootpass::totp::parse(&uri).map_err(err)?.counter(now).to_vec())
}

/// The code from the HMAC of [`totp_counter`] ([TOT-2]). → `bad_totp`
#[uniffi::export]
pub fn totp_code(uri: String, mac: Vec<u8>) -> R<String> {
    rootpass::totp::parse(&uri).map_err(err)?.code(&mac).map_err(err)
}

/// A new TOTP URI with a random secret ([TOT-3]).
#[uniffi::export]
pub fn totp_generate(issuer: String, label: String) -> R<String> {
    Ok(rootpass::totp::generate(&mut random()?, &issuer, &label).to_uri())
}

// ---------------------------------------------------------------------------------------------------------------------
// The rootcard side

struct Signed {
    state: rootcard::log::LogState,
    lock: String,
    vault: Value,
    unlocked: rootcard::vault::Unlocked,
    /// The contents sealed by [`Rootcard::write_seed`], until the home stores them.
    pending: Option<rootcard::vault::Contents>,
}

/// A rootcard sign-in ([RC-2]): the app fetches, this object verifies and signs. Steps: [`Rootcard::verify`] the log,
/// [`Rootcard::fetch_request`] for the vault, [`Rootcard::unlock`], [`Rootcard::login_request`]; then read or write
/// `R` and make proofs. Call `erase()` as soon as `R` is read or written ([RC-7]).
#[derive(uniffi::Object)]
pub struct Rootcard {
    realm: String,
    state: Mutex<Option<(rootcard::log::LogState, Vec<Value>)>>,
    open: Mutex<Option<Signed>>,
}

fn kdf_of(lock: &Value) -> R<(String, rootcard::vault::Kdf, [u8; 16])> {
    let m = lock.as_object().ok_or_else(bad_field)?;
    let id = m.get("id").and_then(Value::as_str).ok_or_else(bad_field)?;
    let k = m.get("kdf").and_then(Value::as_object).ok_or_else(bad_field)?;
    let int = |n: &str| {
        k.get(n)
            .and_then(Value::as_int)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(bad_field)
    };
    let salt = k.get("salt").and_then(Value::as_str).ok_or_else(bad_field)?;
    let salt = rootcard::encoding::base64url_decode(salt).map_err(|_| bad_field())?;
    let kdf = rootcard::vault::Kdf {
        m: int("m")?,
        t: int("t")?,
        p: int("p")?,
    };
    Ok((id.to_string(), kdf, arr(&salt)?))
}

#[uniffi::export]
impl Rootcard {
    /// A sign-in for an identity in `realm` (normally `global`).
    #[uniffi::constructor]
    pub fn new(realm: String) -> Rootcard {
        Rootcard {
            realm,
            state: Mutex::new(None),
            open: Mutex::new(None),
        }
    }

    /// Verify the identity's log (rootcard [VER-1]): `events` is the JSON array from `GET /id/{account}/log`. Returns
    /// the verified state as JSON (`account`, `handle`, `instance.home.url`, …).
    pub fn verify(&self, events: String, now: i64) -> R<String> {
        let ev = json(&events)?.as_array().cloned().ok_or_else(bad_field)?;
        let opts = rootcard::log::VerifyOptions::new([self.realm.as_str()]).at(now);
        let state = rootcard::log::verify_log(&ev, &opts).map_err(rc)?;
        let out = to_string(&state.to_value());
        *lock(&self.state) = Some((state, ev));
        Ok(out)
    }

    /// The account id of the verified log.
    pub fn account(&self) -> R<String> {
        self.with_state(|s, _| Ok(s.account.clone()))
    }

    /// The home's address in the current instance ([LOG-4]).
    pub fn home(&self) -> R<String> {
        self.with_state(|s, _| {
            Ok(s.instance
                .as_ref()
                .ok_or_else(|| rc(rootcard::Error::NoInstance))?
                .home
                .url
                .clone())
        })
    }

    /// The vault fetch request (rootcard [FET-1]) for the password lock `lock` (an entry of `GET /locks`) and the
    /// `fetch` challenge. Returns the JSON body for `POST /fetch`. Runs Argon2id: call it off the main thread.
    pub fn fetch_request(&self, lock: String, password: String, challenge: String, url: String) -> R<String> {
        let password = Zeroizing::new(password);
        let (id, kdf, salt) = kdf_of(&json(&lock)?)?;
        let ch = rootcard::messages::Challenge::from_value(&json(&challenge)?).map_err(rc)?;
        self.with_state(|s, _| {
            let home = &s.instance.as_ref().ok_or_else(|| rc(rootcard::Error::NoInstance))?.home;
            if ch.host != home.key || ch.realm != s.realm {
                return Err(rc(rootcard::Error::WrongHost));
            }
            let secrets = rootcard::vault::derive_lock_secrets(&s.account, &id, &password, &kdf, &salt).map_err(rc)?;
            let msg = rootcard::messages::fetch_message(&s.account, &ch.host, &id, &ch.nonce, &url);
            let sig = rootcard::crypto::ed25519_sign(&secrets.auth_seed, &msg);
            Ok(to_string(
                &Map::new()
                    .with("lock", id.as_str())
                    .with("nonce", rootcard::encoding::base64url_encode(&ch.nonce))
                    .with("url", url.as_str())
                    .with("sig", rootcard::encoding::base64url_encode(&sig))
                    .into(),
            ))
        })
    }

    /// Unlock the fetched vault (rootcard [VLT-8]) with the password of lock `lock`. Runs Argon2id.
    pub fn unlock(&self, vault: String, lock_id: String, password: String) -> R<()> {
        let password = Zeroizing::new(password);
        let v = json(&vault)?;
        let state = self.with_state(|s, _| Ok(s.clone()))?;
        let unlocked = rootcard::vault::unlock_vault(
            &v,
            &state,
            &rootcard::vault::Secret::Password {
                lock: &lock_id,
                password: &password,
            },
        )
        .map_err(rc)?;
        *lock(&self.open) = Some(Signed {
            state,
            lock: lock_id,
            vault: v,
            unlocked,
            pending: None,
        });
        Ok(())
    }

    /// The login request (rootcard [LGN-1]) for a `login` challenge. Returns the JSON body for `POST /login`.
    pub fn login_request(&self, challenge: String, url: String) -> R<String> {
        let ch = rootcard::messages::Challenge::from_value(&json(&challenge)?).map_err(rc)?;
        self.with_open(|o| {
            let inst = o
                .state
                .instance
                .as_ref()
                .ok_or_else(|| rc(rootcard::Error::NoInstance))?;
            let req = rootcard::messages::LoginRequest::sign(
                &o.state.account,
                &o.state.realm,
                &inst.home.key,
                &o.state.version,
                &ch,
                &url,
                &o.lock,
                &o.unlocked.contents.account_seed,
                &o.unlocked.lock_seed,
            )
            .map_err(rc)?;
            Ok(to_string(&req.to_value()))
        })
    }

    /// The private data value under `app.rootpass.seed` as JSON, or `null` ([RC-1]).
    pub fn seed_value(&self) -> R<Option<String>> {
        self.with_open(|o| Ok(o.unlocked.contents.data.get(rootpass::seed::SEED_KEY).map(to_string)))
    }

    /// A data update that stores `value` under `app.rootpass.seed` ([RC-3]); refuses to overwrite an existing one →
    /// `bad_seed`. Returns the new vault for `PUT /session/vault`; call [`Rootcard::vault_stored`] once it is stored.
    pub fn write_seed(&self, value: String) -> R<String> {
        let v = json(&value)?;
        self.with_open_mut(|o| {
            if o.unlocked.contents.data.get(rootpass::seed::SEED_KEY).is_some() {
                return Err(err(rootpass::Error::BadSeed));
            }
            let contents = rootcard::vault::Contents {
                account_seed: o.unlocked.contents.account_seed.clone(),
                data: o.unlocked.contents.data.clone().with(rootpass::seed::SEED_KEY, v),
                known: o.unlocked.contents.known.clone(),
            };
            let mut rnd = random()?;
            let next = rootcard::vault::update_contents(&o.unlocked, &o.vault, &contents, &mut |b: &mut [u8]| {
                rootpass::Random::fill(&mut rnd, b)
            })
            .map_err(rc)?;
            o.pending = Some(contents);
            Ok(to_string(&next))
        })
    }

    /// The home stored the vault from [`Rootcard::write_seed`]: adopt it and its contents as the current ones.
    pub fn vault_stored(&self, vault: String) -> R<()> {
        let v = json(&vault)?;
        self.with_open_mut(|o| {
            let info = rootcard::vault::verify_vault(&v, &o.state).map_err(rc)?;
            let contents = o.pending.take().ok_or_else(|| fail("closed"))?;
            o.unlocked.contents = contents;
            o.unlocked.info = info;
            o.vault = v;
            Ok(())
        })
    }

    /// The verified rootcard log, JSON array, for the sync server ([SRV-3]).
    pub fn log(&self) -> R<String> {
        self.with_state(|_, e| Ok(to_string(&Value::Array(e.to_vec()))))
    }

    /// An account proof for the sync server ([SRV-3]): `challenge` raw bytes, `recipient` the server's origin.
    pub fn prove(&self, challenge: Vec<u8>, recipient: String) -> R<String> {
        let ch = arr::<32>(&challenge)?;
        self.with_open(|o| {
            rootcard::proof::prove(
                &o.state,
                rootcard::proof::ProofBy::Account,
                &o.unlocked.contents.account_seed,
                &ch,
                &recipient,
            )
            .map(|p| to_string(&p))
            .map_err(rc)
        })
    }

    /// Erase the account key and the vault key ([RC-7]).
    pub fn erase(&self) {
        *lock(&self.open) = None;
    }
}

impl Rootcard {
    fn with_state<T>(&self, f: impl FnOnce(&rootcard::log::LogState, &[Value]) -> R<T>) -> R<T> {
        match &*lock(&self.state) {
            Some((s, e)) => f(s, e),
            None => Err(fail("closed")),
        }
    }

    fn with_open<T>(&self, f: impl FnOnce(&Signed) -> R<T>) -> R<T> {
        match &*lock(&self.open) {
            Some(o) => f(o),
            None => Err(fail("closed")),
        }
    }

    fn with_open_mut<T>(&self, f: impl FnOnce(&mut Signed) -> R<T>) -> R<T> {
        match &mut *lock(&self.open) {
            Some(o) => f(o),
            None => Err(fail("closed")),
        }
    }
}
