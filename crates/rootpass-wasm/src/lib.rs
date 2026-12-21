//! WebAssembly binding of the rootpass core for the extension ([CLI-1]). Structures cross the boundary as canonical
//! JSON strings and bytes as `Uint8Array`. Randomness comes from a JS callback that fills a `Uint8Array`
//! (`crypto.getRandomValues`); time is a parameter. Errors are thrown as `Error` whose message is the stable code.

#![forbid(unsafe_code)]

use rootcard::json::{Value, canonical, canonical_map, parse_json};
use rootpass::device::DeviceKeys;
use rootpass::head::Head;
use rootpass::item::ItemRecord;
use rootpass::store::{NewDevice, OpenStore};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn err(e: rootpass::Error) -> JsError {
    JsError::new(e.code())
}

fn bad_field() -> JsError {
    err(rootcard::Error::BadField.into())
}

/// The caller's random source.
struct JsRandom<'a>(&'a js_sys::Function);

impl rootpass::Random for JsRandom<'_> {
    /// Every draw is checked (review B1): a callback that throws, or that leaves 16 bytes or more all zero, stops the
    /// operation at that draw, before the bytes are used for a key or a nonce. `fill` cannot return an error, so it
    /// panics; the call then ends with an exception in JavaScript and nothing it would have produced exists.
    fn fill(&mut self, out: &mut [u8]) {
        let buf = js_sys::Uint8Array::new_with_length(out.len() as u32);
        let called = self.0.call1(&JsValue::NULL, &buf);
        buf.copy_to(out);
        buf.fill(0, 0, out.len() as u32);
        if called.is_err() || (out.len() >= 16 && out.iter().all(|b| *b == 0)) {
            out.fill(0);
            panic!("bad_random: the random source failed during an operation");
        }
    }
}

/// Fails if the callback returned nothing random (all zero for 16 bytes or more), rather than using zero keys.
fn checked<'a>(f: &'a js_sys::Function) -> Result<JsRandom<'a>, JsError> {
    let buf = js_sys::Uint8Array::new_with_length(32);
    let called = f.call1(&JsValue::NULL, &buf);
    let mut probe = [0u8; 32];
    buf.copy_to(&mut probe);
    buf.fill(0, 0, 32);
    if called.is_err() || probe.iter().all(|b| *b == 0) {
        return Err(JsError::new("bad_random"));
    }
    Ok(JsRandom(f))
}

fn arr<const N: usize>(b: &[u8]) -> Result<[u8; N], JsError> {
    b.try_into().map_err(|_| bad_field())
}

fn secret32(b: &[u8]) -> Result<Zeroizing<[u8; 32]>, JsError> {
    Ok(Zeroizing::new(arr::<32>(b)?))
}

fn json(s: &str) -> Result<Value, JsError> {
    parse_json(s.as_bytes()).map_err(|e| err(e.into()))
}

/// Plaintext JSON for the page: copied straight into a JavaScript string, with the Rust copy wiped ([IMP-1]).
fn plain_out(v: &rootpass::plain::Plain) -> js_sys::JsString {
    let bytes = v.canonical();
    js_sys::JsString::from(core::str::from_utf8(&bytes).unwrap_or_default())
}

fn to_string(v: &Value) -> String {
    String::from_utf8(canonical(v)).unwrap_or_default()
}

fn head_from(s: &str) -> Result<Head, JsError> {
    Head::parse(s.as_bytes()).map_err(err)
}

fn record_from(s: &str) -> Result<ItemRecord, JsError> {
    ItemRecord::from_value(&json(s)?).map_err(err)
}

/// A device's keys, derived from `R ‖ D` ([DEV-5]). Free it (`free()`) as soon as the store is open.
#[wasm_bindgen]
pub struct Device(DeviceKeys);

#[wasm_bindgen]
impl Device {
    /// Set up a new device: draws its id ([DEV-5]).
    pub fn create(r: &[u8], d: &[u8], account: &str, random: &js_sys::Function) -> Result<Device, JsError> {
        DeviceKeys::new_device(&*secret32(r)?, &*secret32(d)?, account, &mut checked(random)?)
            .map(Device)
            .map_err(err)
    }

    /// Derive the keys of an existing device.
    pub fn derive(r: &[u8], d: &[u8], account: &str, id: &[u8]) -> Result<Device, JsError> {
        DeviceKeys::derive(&*secret32(r)?, &*secret32(d)?, account, arr(id)?)
            .map(Device)
            .map_err(err)
    }

    /// The device id.
    #[wasm_bindgen(getter)]
    pub fn id(&self) -> Vec<u8> {
        self.0.id.to_vec()
    }

    /// The box public key. Confidential ([HED-12]): never send it in the clear.
    #[wasm_bindgen(getter, js_name = boxPublic)]
    pub fn box_public(&self) -> Vec<u8> {
        self.0.box_public.to_vec()
    }

    /// The auth public key, registered at the server ([SRV-4]).
    #[wasm_bindgen(getter, js_name = authPublic)]
    pub fn auth_public(&self) -> Vec<u8> {
        self.0.auth_public.to_vec()
    }

    /// `pin(R)` of the `R` these keys come from, in memory only: compared with a password identity's `seed` ([PW-11]).
    #[wasm_bindgen(getter, js_name = seedPin)]
    pub fn seed_pin(&self) -> Vec<u8> {
        self.0.seed_pin().to_vec()
    }

    /// Sign a server sign-in challenge ([SRV-5]).
    #[wasm_bindgen(js_name = signLogin)]
    pub fn sign_login(&self, account: &str, nonce: &[u8], url: &str) -> Result<Vec<u8>, JsError> {
        Ok(self
            .0
            .sign(&rootpass::server::login_input(account, &self.0.id, &arr(nonce)?, url))
            .to_vec())
    }

    /// Sign the registration of the key `auth` for a password identity ([SRV-21], [SRV-22]): `by` is `device` (this
    /// device's own first registration), `approver` (the device `device` this one approved) or `kit-key` (the kit
    /// `auth` key, with this device as `device`).
    #[wasm_bindgen(js_name = signRegister)]
    pub fn sign_register(
        &self,
        by: &str,
        account: &str,
        device: &[u8],
        auth: &[u8],
        nonce: &[u8],
        url: &str,
    ) -> Result<Vec<u8>, JsError> {
        let by = rootpass::server::Registrar::parse(by).map_err(err)?;
        if by == rootpass::server::Registrar::Kit {
            return Err(bad_field());
        }
        Ok(self
            .0
            .sign(&rootpass::server::register_input(
                by,
                account,
                &arr(device)?,
                &arr(auth)?,
                &arr(nonce)?,
                url,
            ))
            .to_vec())
    }

    /// Sign the request to delete a password identity's data at the server ([SRV-9]).
    #[wasm_bindgen(js_name = signForget)]
    pub fn sign_forget(&self, account: &str, nonce: &[u8], url: &str) -> Result<Vec<u8>, JsError> {
        Ok(self
            .0
            .sign(&rootpass::server::forget_input(account, &self.0.id, &arr(nonce)?, url))
            .to_vec())
    }

    /// Sign the request to remove the device `remove` at the server ([SRV-23]).
    #[wasm_bindgen(js_name = signRemove)]
    pub fn sign_remove(&self, account: &str, remove: &[u8], nonce: &[u8], url: &str) -> Result<Vec<u8>, JsError> {
        Ok(self
            .0
            .sign(&rootpass::server::remove_input(
                account,
                &self.0.id,
                &arr(remove)?,
                &arr(nonce)?,
                url,
            ))
            .to_vec())
    }

    /// A signed signal for direct sync ([PER-1]): `kind` is `offer` or `answer`; returns its canonical JSON bytes.
    #[wasm_bindgen(js_name = signSignal)]
    pub fn sign_signal(
        &self,
        account: &str,
        to: &[u8],
        sid: &[u8],
        kind: &str,
        sdp: &str,
        time: f64,
    ) -> Result<Vec<u8>, JsError> {
        let kind = match kind {
            "offer" => rootpass::peer::Kind::Offer,
            "answer" => rootpass::peer::Kind::Answer,
            _ => return Err(bad_field()),
        };
        rootpass::peer::Signal {
            account: account.into(),
            from: self.0.id,
            to: arr(to)?,
            sid: arr(sid)?,
            kind,
            sdp: sdp.into(),
            time: time as i64,
        }
        .sign(&self.0)
        .map_err(err)
    }

    /// An enrollment request for this device under code `t` ([ENR-3]).
    #[wasm_bindgen(js_name = enrollmentRequest)]
    pub fn enrollment_request(
        &self,
        t: &[u8],
        account: &str,
        label: &str,
        weak: bool,
        random: &js_sys::Function,
    ) -> Result<Vec<u8>, JsError> {
        let d = NewDevice::of(&self.0, account, label, weak).map_err(err)?;
        rootpass::enroll::seal_request(&arr(t)?, account, &d, &mut checked(random)?).map_err(err)
    }
}

/// An unlocked store. Free it (`free()`) when the store locks ([CLI-3]).
#[wasm_bindgen]
pub struct Store(OpenStore);

#[wasm_bindgen]
impl Store {
    /// Create a store ([HED-2]). `kit_box` is empty for none.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        account: &str,
        name: &str,
        device: &Device,
        label: &str,
        weak: bool,
        kit_box: &[u8],
        now: f64,
        random: &js_sys::Function,
    ) -> Result<Store, JsError> {
        let kit = if kit_box.is_empty() {
            None
        } else {
            Some(arr::<32>(kit_box)?)
        };
        OpenStore::create(
            account,
            name,
            &device.0,
            label,
            weak,
            kit,
            now as i64,
            &mut checked(random)?,
        )
        .map(Store)
        .map_err(err)
    }

    /// Open a head as an enrolled device ([UNL-1] step 4). The caller has verified the head against what it holds
    /// ([`verify_head`]).
    pub fn open(head: &str, device: &Device) -> Result<Store, JsError> {
        OpenStore::open(head_from(head)?, &device.0).map(Store).map_err(err)
    }

    /// Open a head with the kit ([UNL-4]): `kit` is the typed code, `r` the rootcard half.
    #[wasm_bindgen(js_name = openWithKit)]
    pub fn open_with_kit(head: &str, kit: &str, r: &[u8], account: &str) -> Result<Store, JsError> {
        let k = rootpass::kit::parse(kit).map_err(err)?;
        let secret = rootpass::kit::kit_secret(&k, &*secret32(r)?, account);
        OpenStore::open_with_kit(head_from(head)?, &secret)
            .map(Store)
            .map_err(err)
    }

    /// The newest head, canonical JSON.
    pub fn head(&self) -> String {
        String::from_utf8(self.0.head().to_bytes()).unwrap_or_default()
    }

    /// The body with uncommitted changes, canonical JSON. It holds box keys: keep it inside the extension.
    pub fn body(&self) -> String {
        String::from_utf8(canonical_map(&self.0.body().to_map())).unwrap_or_default()
    }

    /// Sign a request to delete the store at the server, at its newest head ([SRV-9]).
    #[wasm_bindgen(js_name = deleteRequest)]
    pub fn delete_request(&self) -> Vec<u8> {
        self.0.delete_request().to_vec()
    }

    /// Adopt a newer head ([HED-3]) as a new view. `epochs` is a JSON array of epoch records, `[]` if none. This store
    /// is left as it was, also on failure: the caller frees it once it has the new one.
    pub fn adopt(&self, head: &str, device: &Device, epochs: &str) -> Result<Store, JsError> {
        let epochs = parse_epochs(epochs)?;
        self.0
            .adopted(head_from(head)?, &device.0, &epochs)
            .map(Store)
            .map_err(err)
    }

    /// Add or replace an item (`id` empty for a new one). Returns the record, canonical JSON.
    #[wasm_bindgen(js_name = putItem)]
    pub fn put_item(&mut self, id: &[u8], item: &str, random: &js_sys::Function) -> Result<String, JsError> {
        let id = if id.is_empty() { None } else { Some(arr::<16>(id)?) };
        let item = rootpass::plain::Plain::new(json(item)?);
        let rec = self.0.put_item(id, &item, &mut checked(random)?).map_err(err)?;
        Ok(String::from_utf8(canonical_map(&rec.to_map())).unwrap_or_default())
    }

    /// Remove an item.
    #[wasm_bindgen(js_name = removeItem)]
    pub fn remove_item(&mut self, id: &[u8]) -> Result<bool, JsError> {
        Ok(self.0.remove_item(&arr(id)?))
    }

    /// Decrypt a listed item record ([HED-11]). Returns the item, canonical JSON.
    pub fn read(&self, record: &str) -> Result<js_sys::JsString, JsError> {
        self.0.read(&record_from(record)?).map(|v| plain_out(&v)).map_err(err)
    }

    /// Carry the device `id` over from `from`, another view of this store, as it was added there ([CLI-8]), or another
    /// store of the identity into a new store ([CLI-15] 3).
    #[wasm_bindgen(js_name = carryDevice)]
    pub fn carry_device(&mut self, from: &Store, id: &str, random: &js_sys::Function) -> Result<(), JsError> {
        let body = from.0.body().clone();
        self.0.carry_device(id, &body, &mut checked(random)?).map_err(err)
    }

    /// Carry the kit over from `from`, another view of this store, as it was set there ([KIT-4], [CLI-8]). Returns
    /// whether the kit changed.
    #[wasm_bindgen(js_name = carryKit)]
    pub fn carry_kit(&mut self, from: &Store, random: &js_sys::Function) -> Result<bool, JsError> {
        let body = from.0.body().clone();
        self.0.carry_kit(&body, &mut checked(random)?).map_err(err)
    }

    /// Enroll a device from a decrypted request ([ENR-4]). `by` is the approving device's id, or empty after a kit
    /// unlock.
    #[wasm_bindgen(js_name = addDevice)]
    pub fn add_device(
        &mut self,
        t: &[u8],
        request: &[u8],
        by: &[u8],
        now: f64,
        random: &js_sys::Function,
    ) -> Result<String, JsError> {
        let account = self.0.head().account.clone();
        let d = rootpass::enroll::open_request(&arr(t)?, &account, request).map_err(err)?;
        let by = if by.is_empty() { None } else { Some(arr::<16>(by)?) };
        self.0
            .add_device(&d, by.as_ref(), now as i64, &mut checked(random)?)
            .map_err(err)?;
        Ok(d.label)
    }

    /// Rename the store ([CLI-15] 2). → `bad_field` for a name outside 1–64 characters
    pub fn rename(&mut self, name: &str) -> Result<(), JsError> {
        self.0.rename(name).map_err(err)
    }

    /// Add a folder (`id` empty) or rename one ([FLD-8]). Returns its id.
    #[wasm_bindgen(js_name = setFolder)]
    pub fn set_folder(&mut self, id: &[u8], name: &str, random: &js_sys::Function) -> Result<Vec<u8>, JsError> {
        let id = if id.is_empty() { None } else { Some(arr::<16>(id)?) };
        Ok(self
            .0
            .set_folder(id, name, &mut checked(random)?)
            .map_err(err)?
            .to_vec())
    }

    /// Remove a folder ([FLD-8]). Returns whether it was listed.
    #[wasm_bindgen(js_name = removeFolder)]
    pub fn remove_folder(&mut self, id: &[u8]) -> Result<bool, JsError> {
        Ok(self.0.remove_folder(&arr(id)?))
    }

    /// Replace the kit entry with the kit box `kit_box` ([KIT-4]); after [`Store::rotate`] it is wrapped for the new
    /// epoch.
    #[wasm_bindgen(js_name = setKit)]
    pub fn set_kit(&mut self, kit_box: &[u8], now: f64, random: &js_sys::Function) -> Result<(), JsError> {
        self.0
            .set_kit(&arr::<32>(kit_box)?, now as i64, &mut checked(random)?)
            .map_err(err)
    }

    /// Whether the store's kit is the one with box `kit_box` ([KIT-4]).
    #[wasm_bindgen(js_name = hasKit)]
    pub fn has_kit(&self, kit_box: &[u8]) -> bool {
        self.0.body().kit.map(|(b, _)| b[..] == *kit_box).unwrap_or(false)
    }

    /// Revoke devices (ids concatenated, 16 bytes each) and rotate the key ([ROT-1]). `records` is a JSON array of
    /// every listed item record. Returns the new records as a JSON array.
    pub fn rotate(&mut self, revoke: &[u8], records: &str, random: &js_sys::Function) -> Result<String, JsError> {
        if !revoke.len().is_multiple_of(16) {
            return Err(bad_field());
        }
        let ids: Vec<[u8; 16]> = revoke.chunks(16).map(arr::<16>).collect::<Result<_, _>>()?;
        let recs: Vec<ItemRecord> = json(records)?
            .as_array()
            .ok_or_else(bad_field)?
            .iter()
            .map(|v| ItemRecord::from_value(v).map_err(err))
            .collect::<Result<_, _>>()?;
        let new = self.0.rotate(&ids, &recs, &mut checked(random)?).map_err(err)?;
        Ok(to_string(&Value::Array(
            new.iter().map(|r| r.to_map().into()).collect(),
        )))
    }

    /// Change the master password here ([PW-10]): `old` is the device's keys that opened the store, `new` its keys from
    /// the new password, `kit_box` the new kit's box. Rotates the store key; `records` as for [`Store::rotate`]. Returns
    /// the new records as a JSON array; commit next.
    #[wasm_bindgen(js_name = changePassword)]
    pub fn change_password(
        &mut self,
        old: &Device,
        new: &Device,
        kit_box: &[u8],
        now: f64,
        records: &str,
        random: &js_sys::Function,
    ) -> Result<String, JsError> {
        let recs: Vec<ItemRecord> = json(records)?
            .as_array()
            .ok_or_else(bad_field)?
            .iter()
            .map(|v| ItemRecord::from_value(v).map_err(err))
            .collect::<Result<_, _>>()?;
        let out = self
            .0
            .change_password(
                &old.0,
                &new.0,
                &arr::<32>(kit_box)?,
                now as i64,
                &recs,
                &mut checked(random)?,
            )
            .map_err(err)?;
        Ok(to_string(&Value::Array(
            out.iter().map(|r| r.to_map().into()).collect(),
        )))
    }

    /// Move this device's entry from `old` to its keys from the new master password ([PW-11]); commit next.
    pub fn rekey(&mut self, old: &Device, new: &Device, random: &js_sys::Function) -> Result<(), JsError> {
        self.0.rekey(&old.0, &new.0, &mut checked(random)?).map_err(err)
    }

    /// Commit pending changes as the next head. Returns it, or `undefined` if nothing changed.
    pub fn commit(&mut self, random: &js_sys::Function) -> Result<Option<String>, JsError> {
        let head = self.0.commit(&mut checked(random)?).map_err(err)?;
        Ok(head.map(|h| String::from_utf8(h.to_bytes()).unwrap_or_default()))
    }
}

fn parse_epochs(s: &str) -> Result<Vec<rootpass::head::EpochRecord>, JsError> {
    json(s)?
        .as_array()
        .ok_or_else(bad_field)?
        .iter()
        .map(|e| rootpass::head::EpochRecord::from_value(e).map_err(err))
        .collect()
}

/// The epoch records to keep for a verified head ([ROT-5]): those of `epochs` (a JSON array; entries that do not parse
/// are skipped) that verify as a chain back from `head`, with the head's own, as a canonical JSON array.
#[wasm_bindgen(js_name = chainEpochs)]
pub fn chain_epochs(head: &str, epochs: &str) -> Result<String, JsError> {
    let h = head_from(head)?;
    let list: Vec<_> = match json(epochs)? {
        Value::Array(a) => a
            .iter()
            .filter_map(|e| rootpass::head::EpochRecord::from_value(e).ok())
            .collect(),
        _ => Vec::new(),
    };
    Ok(to_string(&Value::Array(
        h.chain_epochs(&list).iter().map(|r| r.to_value()).collect(),
    )))
}

/// Verify a head against the newest one held (`previous` empty for first contact) ([HED-2], [HED-3]).
#[wasm_bindgen(js_name = verifyHead)]
pub fn verify_head(head: &str, previous: &str, epochs: &str, account: &str, store: &[u8]) -> Result<(), JsError> {
    let h = head_from(head)?;
    let p = if previous.is_empty() {
        None
    } else {
        Some(head_from(previous)?)
    };
    h.verify(account, &arr(store)?, p.as_ref(), &parse_epochs(epochs)?)
        .map_err(err)
}

/// Verify a received signal ([PER-1]). `peers` is canonical JSON `{ "<device id>": "ed25519:…" }` of the devices this
/// device trusts ([PER-3]). Returns `{from, sid, kind, sdp}` as JSON.
#[wasm_bindgen(js_name = verifySignal)]
pub fn verify_signal(bytes: &[u8], account: &str, me: &[u8], now: f64, peers: &str) -> Result<String, JsError> {
    let peers = json(peers)?;
    let peers = peers.as_object().ok_or_else(bad_field)?;
    let s = rootpass::peer::verify_signal(bytes, account, &arr(me)?, now as i64, |d| {
        let id = rootcard::encoding::base64url_encode(d);
        let key = peers.get(&id)?.as_str()?;
        rootcard::keys::parse_key(key, rootcard::keys::KeyType::Ed25519).ok()
    })
    .map_err(err)?;
    let kind = match s.kind {
        rootpass::peer::Kind::Offer => "offer",
        rootpass::peer::Kind::Answer => "answer",
    };
    let m = rootcard::json::Map::new()
        .with("from", rootcard::encoding::base64url_encode(&s.from))
        .with("sid", rootcard::encoding::base64url_encode(&s.sid))
        .with("kind", kind)
        .with("sdp", s.sdp.as_str());
    String::from_utf8(canonical_map(&m)).map_err(|_| bad_field())
}

/// A new kit code, written form ([KIT-1]).
#[wasm_bindgen(js_name = kitGenerate)]
pub fn kit_generate(random: &js_sys::Function) -> Result<String, JsError> {
    let k = rootpass::kit::generate(&mut checked(random)?);
    Ok(rootpass::kit::format(&k).to_string())
}

/// The kit box key for a typed kit code ([KIT-3]). Confidential ([HED-12]).
#[wasm_bindgen(js_name = kitBox)]
pub fn kit_box(kit: &str, r: &[u8], account: &str) -> Result<Vec<u8>, JsError> {
    let k = rootpass::kit::parse(kit).map_err(err)?;
    Ok(rootpass::kit::kit_box(&k, &*secret32(r)?, account).to_vec())
}

/// The kit `auth` public key of a password identity for a typed kit code ([KIT-5]). → `bad_key` for an unusable
/// seed: draw a new kit.
#[wasm_bindgen(js_name = kitAuth)]
pub fn kit_auth(kit: &str, r: &[u8], account: &str) -> Result<Vec<u8>, JsError> {
    let k = rootpass::kit::parse(kit).map_err(err)?;
    Ok(rootpass::kit::kit_auth(&k, &*secret32(r)?, account)
        .map_err(err)?
        .to_vec())
}

/// Sign, with the kit `auth` key, the registration of a device that recovers with the kit ([SRV-21]).
#[wasm_bindgen(js_name = kitSignRegister)]
pub fn kit_sign_register(
    kit: &str,
    r: &[u8],
    account: &str,
    device: &[u8],
    auth: &[u8],
    nonce: &[u8],
    url: &str,
) -> Result<Vec<u8>, JsError> {
    let k = rootpass::kit::parse(kit).map_err(err)?;
    let m = rootpass::server::register_input(
        rootpass::server::Registrar::Kit,
        account,
        &arr(device)?,
        &arr(auth)?,
        &arr(nonce)?,
        url,
    );
    Ok(rootpass::kit::kit_sign(&k, &*secret32(r)?, account, &m)
        .map_err(err)?
        .to_vec())
}

/// Where an identity's first half comes from, by the form of its account id ([S1-2]): `rootcard` or `password`.
/// → `bad_field`
#[wasm_bindgen(js_name = accountSource)]
pub fn account_source(account: &str) -> Result<String, JsError> {
    Ok(rootpass::account::source(account).map_err(err)?.name().into())
}

/// A new password identity's account id ([PW-1]).
#[wasm_bindgen(js_name = accountGenerate)]
pub fn account_generate(random: &js_sys::Function) -> Result<String, JsError> {
    Ok(rootpass::account::generate(&mut checked(random)?))
}

/// A typed password account id in strict form ([PW-1]). → `bad_field`
#[wasm_bindgen(js_name = accountParse)]
pub fn account_parse(text: &str) -> Result<String, JsError> {
    rootpass::account::parse_typed(text).map_err(err)
}

/// The master password rules ([PW-3]). → `weak_password`
#[wasm_bindgen(js_name = passwordCheck)]
pub fn password_check(password: &str) -> Result<(), JsError> {
    rootpass::seed::check_password(password).map_err(err)
}

/// `R` of a password identity from its master password ([PW-2]): Argon2id, about a second. → `weak_password`,
/// `bad_field` for a rootcard account id
#[wasm_bindgen(js_name = seedFromPassword)]
pub fn seed_from_password(password: &str, account: &str) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::seed::from_password(password, account).map_err(err)?.to_vec())
}

/// A new rootcard half `R` ([RC-3]).
#[wasm_bindgen(js_name = seedGenerate)]
pub fn seed_generate(random: &js_sys::Function) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::seed::generate(&mut checked(random)?).to_vec())
}

/// The private data value for `R` ([RC-1]), canonical JSON.
#[wasm_bindgen(js_name = seedToValue)]
pub fn seed_to_value(r: &[u8]) -> Result<String, JsError> {
    Ok(to_string(&rootpass::seed::to_value(&*secret32(r)?)))
}

/// `R` from the private data value ([RC-1]). → `bad_seed`
#[wasm_bindgen(js_name = seedFromValue)]
pub fn seed_from_value(value: &str) -> Result<Vec<u8>, JsError> {
    let v = json(value).map_err(|_| err(rootpass::Error::BadSeed))?;
    Ok(rootpass::seed::from_value(&v).map_err(err)?.to_vec())
}

/// `pin(R)` ([RC-4]).
#[wasm_bindgen(js_name = seedPin)]
pub fn seed_pin(r: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::seed::pin(&*secret32(r)?).to_vec())
}

/// Check `R` against a pin ([RC-4]). → `seed_changed`
#[wasm_bindgen(js_name = seedCheckPin)]
pub fn seed_check_pin(r: &[u8], pin: &[u8]) -> Result<(), JsError> {
    rootpass::seed::check_pin(&*secret32(r)?, &arr(pin)?).map_err(err)
}

/// The WebAuthn PRF input for a device ([DEV-2]).
#[wasm_bindgen(js_name = prfInput)]
pub fn prf_input(account: &str, device: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::device::prf_input(account, &arr(device)?).to_vec())
}

/// The key that caches `R` under `D` ([UNL-1] step 2), for a non-extractable WebCrypto import.
#[wasm_bindgen(js_name = cacheKey)]
pub fn cache_key(d: &[u8], account: &str, device: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::device::cache_key(&*secret32(d)?, account, &arr(device)?).to_vec())
}

/// A new enrollment code ([ENR-2]), raw bytes; show it with [`enrollment_code_text`].
#[wasm_bindgen(js_name = enrollmentCode)]
pub fn enrollment_code(random: &js_sys::Function) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::enroll::new_code(&mut checked(random)?).to_vec())
}

/// The typed form of an enrollment code ([ENR-2]).
#[wasm_bindgen(js_name = enrollmentCodeText)]
pub fn enrollment_code_text(t: &[u8]) -> Result<String, JsError> {
    Ok(rootpass::enroll::format_code(&arr(t)?))
}

/// Parse a typed enrollment code ([ENR-2]). → `bad_enrollment`
#[wasm_bindgen(js_name = enrollmentCodeParse)]
pub fn enrollment_code_parse(text: &str) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::enroll::parse_code(text).map_err(err)?.to_vec())
}

/// Decrypt an enrollment request to show its label before the user approves it ([ENR-3]). → `bad_enrollment`,
/// `account_mismatch`
#[wasm_bindgen(js_name = enrollmentOpen)]
pub fn enrollment_open(t: &[u8], account: &str, request: &[u8]) -> Result<String, JsError> {
    rootpass::enroll::open_request(&arr(t)?, account, request)
        .map(|d| d.label)
        .map_err(err)
}

/// The mailbox name for a code ([SRV-8]).
#[wasm_bindgen(js_name = enrollmentMailbox)]
pub fn enrollment_mailbox(t: &[u8]) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::enroll::mailbox(&arr(t)?).to_vec())
}

/// Build an export file ([EXP-1]) from `[{head, epochs, items}]` (a JSON array: each head as JSON, the epoch records
/// 2 … head epoch − 1 that the device knows, and the item records the head lists). Returns the file's bytes.
#[wasm_bindgen(js_name = exportBuild)]
pub fn export_build(account: &str, created: f64, stores: &str) -> Result<Vec<u8>, JsError> {
    let list = json(stores)?;
    let mut out = Vec::new();
    for s in list.as_array().ok_or_else(bad_field)? {
        let m = s.as_object().ok_or_else(bad_field)?;
        let get = |k: &str| m.get(k).ok_or_else(bad_field);
        let head = Head::from_value(get("head")?).map_err(err)?;
        let epochs = parse_epochs(&to_string(get("epochs")?))?
            .into_iter()
            .filter(|e| e.epoch < head.epoch)
            .collect();
        let items = get("items")?
            .as_array()
            .ok_or_else(bad_field)?
            .iter()
            .map(|v| ItemRecord::from_value(v).map_err(err))
            .collect::<Result<_, _>>()?;
        out.push(rootpass::export::ExportedStore { head, epochs, items });
    }
    Ok(rootpass::export::build(account, created as i64, &out))
}

/// Parse an export file for `account` ([EXP-1]). Returns `{created, stores: [{head, epochs, items}]}` as canonical
/// JSON; heads are parsed, not verified: verify each with [`verify_head`] before use ([HED-3]).
#[wasm_bindgen(js_name = exportParse)]
pub fn export_parse(bytes: &[u8], account: &str) -> Result<String, JsError> {
    let (created, stores) = rootpass::export::parse(bytes, account).map_err(err)?;
    let list: Vec<Value> = stores
        .iter()
        .map(|s| {
            rootcard::json::Map::new()
                .with("head", s.head.to_map())
                .with(
                    "epochs",
                    s.epochs
                        .iter()
                        .map(rootpass::head::EpochRecord::to_value)
                        .collect::<Vec<_>>(),
                )
                .with(
                    "items",
                    s.items.iter().map(|i| i.to_map().into()).collect::<Vec<Value>>(),
                )
                .into()
        })
        .collect();
    Ok(to_string(
        &rootcard::json::Map::new()
            .with("created", created)
            .with("stores", list)
            .into(),
    ))
}

/// Parse an export of another password manager ([EXP-4], [EXP-5]). Returns `{format, items, skipped}` as canonical
/// JSON; add each item with [`Store::put_item`]. → `too_large`, `bad_import`
#[wasm_bindgen(js_name = importParse)]
pub fn import_parse(bytes: &[u8], now: f64) -> Result<js_sys::JsString, JsError> {
    let i = rootpass::import::parse(bytes, now as i64).map_err(err)?;
    Ok(plain_out(&rootpass::plain::Plain::new(
        rootcard::json::Map::new()
            .with("format", i.format.name())
            .with("items", i.items)
            .with("skipped", i.skipped as i64)
            .into(),
    )))
}

/// Write decrypted items as a plaintext file for another password manager ([EXP-3], [EXP-7]). `items` is a JSON array
/// of items, `folders` a JSON object of folder id to `{name}` ([FLD-8]), `format` `bitwarden-json` or `bitwarden-csv`.
/// Returns `{bytes, items, skipped}`; the Rust copy is wiped. Ask for the rootcard password first ([EXP-3]).
/// → `bad_field`
#[wasm_bindgen(js_name = exportPlain)]
pub fn export_plain(items: &str, folders: &str, format: &str) -> Result<js_sys::Object, JsError> {
    let format = rootpass::plain_export::PlainFormat::from_name(format).map_err(err)?;
    let list = rootpass::plain::Plain::new(json(items)?);
    let fs: Vec<(String, String)> = json(folders)?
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
    let o = js_sys::Object::new();
    let set = |k: &str, v: wasm_bindgen::JsValue| js_sys::Reflect::set(&o, &k.into(), &v).map(|_| ());
    set("bytes", js_sys::Uint8Array::from(&out.bytes[..]).into()).map_err(|_| bad_field())?;
    set("items", (out.items as f64).into()).map_err(|_| bad_field())?;
    set("skipped", (out.skipped as f64).into()).map_err(|_| bad_field())?;
    Ok(o)
}

/// The range prefix and the suffix, upper-case hex, of a password's SHA-1 ([BRE-2]): `[prefix, suffix]`. → `bad_field`
#[wasm_bindgen(js_name = breachSplit)]
pub fn breach_split(sha1: &[u8]) -> Result<Vec<String>, JsError> {
    let (prefix, suffix) = rootpass::breach::split(sha1).map_err(err)?;
    Ok(vec![prefix, suffix.to_string()])
}

/// How often a suffix occurs in a Pwned Passwords range response, 0 when not listed ([BRE-3]).
/// → `bad_breach_range`, `too_large`
#[wasm_bindgen(js_name = breachCount)]
pub fn breach_count(body: &str, suffix: &str) -> Result<f64, JsError> {
    Ok(rootpass::breach::count(body, suffix).map_err(err)? as f64)
}

/// The site of an `https` origin for a `site` address ([ITM-4]): `https://` and the registrable domain by the Public
/// Suffix List the core ships, or `undefined` when it has none (another scheme, an IP address, a public suffix).
#[wasm_bindgen(js_name = siteOf)]
pub fn site_of(origin: &str) -> Option<String> {
    rootpass::site::site_of(origin)
}

/// The version line of the Public Suffix List the core ships.
#[wasm_bindgen(js_name = pslVersion)]
pub fn psl_version() -> String {
    rootpass::site::list_version().to_string()
}

/// Parse a TOTP URI or bare base32 secret ([TOT-1]). Returns `{uri, issuer, label, algorithm, digits, period}` as
/// canonical JSON, `uri` normalized for the login's `totp` field. → `bad_totp`
#[wasm_bindgen(js_name = totpParse)]
pub fn totp_parse(text: &str) -> Result<String, JsError> {
    let t = rootpass::totp::parse(text).map_err(err)?;
    Ok(to_string(
        &rootcard::json::Map::new()
            .with("uri", t.to_uri())
            .with("issuer", t.issuer.as_str())
            .with("label", t.label.as_str())
            .with("algorithm", t.algorithm.name())
            .with("digits", i64::from(t.digits))
            .with("period", t.period as i64)
            .into(),
    ))
}

/// The secret of a TOTP URI, for importing an HMAC key into WebCrypto ([TOT-2]). Clear the array after use.
#[wasm_bindgen(js_name = totpSecret)]
pub fn totp_secret(uri: &str) -> Result<js_sys::Uint8Array, JsError> {
    // Copied straight into the page; the Rust copy is wiped on drop ([IMP-1]).
    Ok(js_sys::Uint8Array::from(
        &rootpass::totp::parse(uri).map_err(err)?.secret[..],
    ))
}

/// The HMAC message for `now` (seconds) ([TOT-2]).
#[wasm_bindgen(js_name = totpCounter)]
pub fn totp_counter(uri: &str, now: f64) -> Result<Vec<u8>, JsError> {
    Ok(rootpass::totp::parse(uri).map_err(err)?.counter(now as i64).to_vec())
}

/// The code from the HMAC of [`totp_counter`] ([TOT-2]). → `bad_totp`
#[wasm_bindgen(js_name = totpCode)]
pub fn totp_code(uri: &str, mac: &[u8]) -> Result<String, JsError> {
    rootpass::totp::parse(uri).map_err(err)?.code(mac).map_err(err)
}

/// A new TOTP URI with a random secret ([TOT-3]).
#[wasm_bindgen(js_name = totpGenerate)]
pub fn totp_generate(issuer: &str, label: &str, random: &js_sys::Function) -> Result<String, JsError> {
    Ok(rootpass::totp::generate(&mut checked(random)?, issuer, label).to_uri())
}
