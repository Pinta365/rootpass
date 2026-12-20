//! Test vectors (SPEC §16): deterministic outputs of the core from rootcard's `TestRandom`, compared with
//! `spec/vectors/core.json`. Regenerate with `ROOTPASS_UPDATE_VECTORS=1 cargo test --test vectors`, only for an
//! intended format change, and say so in the commit message.

#![allow(clippy::unwrap_used)]

use rootcard::encoding::{base64url_encode as b64, hex_encode};
use rootcard::json::{Map, Value, canonical};
use rootcard::testing::TestRandom;
use rootpass::device::{DeviceKeys, cache_key, prf_input};
use rootpass::store::{NewDevice, OpenStore};
use rootpass::{enroll, kit, pad, seed, server};

const NOW: i64 = 1_800_000_000;

fn generate() -> Value {
    let mut rng = TestRandom::new(b"rootpass vectors v1");
    let account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
    let r: [u8; 32] = rng.bytes();
    let d: [u8; 32] = rng.bytes();
    let k: [u8; 32] = rng.bytes();
    let dev = DeviceKeys::new_device(&r, &d, &account, &mut rng).unwrap();

    let inputs = Map::new()
        .with("account", account.as_str())
        .with("r", b64(&r))
        .with("d", b64(&d))
        .with("k", b64(&k))
        .with("device", b64(&dev.id));
    let derived = Map::new()
        .with("pin", b64(&seed::pin(&r)))
        .with("seed_value", seed::to_value(&r))
        .with("prf_input", b64(&prf_input(&account, &dev.id)))
        .with("cache_key", b64(&*cache_key(&d, &account, &dev.id)))
        .with("device_box", b64(&dev.box_public))
        .with("device_auth", b64(&dev.auth_public))
        .with("kit_written", kit::format(&k).as_str())
        .with("kit_box", b64(&kit::kit_box(&k, &r, &account)))
        .with("pad_hello", hex_encode(&pad::pad(b"hello", 4096).unwrap()[..16]));

    let kit_box = kit::kit_box(&k, &r, &account);
    let mut store = OpenStore::create(
        &account,
        "Personal",
        &dev,
        "Laptop",
        false,
        Some(kit_box),
        NOW,
        &mut rng,
    )
    .unwrap();
    let head1 = store.head().to_map();
    let item: Value = Map::new()
        .with("v", 1i64)
        .with("type", "login")
        .with("created", NOW)
        .with("modified", NOW)
        .with(
            "fields",
            Map::new()
                .with("title", "example.com")
                .with("password", "correct horse battery staple"),
        )
        .into();
    let rec = store.put_item(None, &item, &mut rng).unwrap();
    let head2 = store.commit(&mut rng).unwrap().unwrap().to_map();

    let t: [u8; 16] = rng.bytes();
    let applicant = NewDevice {
        id: rng.bytes(),
        box_public: dev.box_public,
        auth_public: dev.auth_public,
        label: "Phone".into(),
        weak: false,
        seed: None,
    };
    let request = enroll::seal_request(&t, &account, &applicant, &mut rng).unwrap();

    Map::new()
        .with("v", 1i64)
        .with("random", "TestRandom(\"rootpass vectors v1\")")
        .with("inputs", inputs)
        .with("derived", derived)
        .with(
            "store",
            Map::new()
                .with("head1", head1)
                .with("item", item)
                .with("record", rec.to_map())
                .with("head2", head2),
        )
        .with(
            "enroll",
            Map::new()
                .with("code", b64(&t))
                .with("mailbox", b64(&enroll::mailbox(&t)))
                .with("request", String::from_utf8(request).unwrap()),
        )
        .with("password", password())
        .with("password_change", password_change())
        .into()
}

/// A master password change ([PW-10], [PW-11]): device A changes the password, device B opens the password head with
/// its old keys and rekeys. From a generator of its own so that the vectors above do not move.
fn password_change() -> Map {
    let mut rng = TestRandom::new(b"rootpass vectors v1 password change");
    let account = rootpass::account::generate(&mut rng);
    let (old_pw, new_pw) = ("correct horse caf\u{e9} staple", "a new and longer master password");
    let r = seed::from_password(old_pw, &account).unwrap();
    let r2 = seed::from_password(new_pw, &account).unwrap();
    let (da, db, k, k2): ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) =
        (rng.bytes(), rng.bytes(), rng.bytes(), rng.bytes());
    let a = DeviceKeys::new_device(&r, &da, &account, &mut rng).unwrap();
    let b = DeviceKeys::new_device(&r, &db, &account, &mut rng).unwrap();
    let mut st = OpenStore::create(
        &account,
        "Personal",
        &a,
        "Laptop",
        false,
        Some(kit::kit_box(&k, &r, &account)),
        NOW,
        &mut rng,
    )
    .unwrap();
    st.add_device(
        &NewDevice::of(&b, &account, "Phone", false).unwrap(),
        Some(&a.id),
        NOW,
        &mut rng,
    )
    .unwrap();
    let before = st.commit(&mut rng).unwrap().unwrap().to_map();
    let a2 = DeviceKeys::derive(&r2, &da, &account, a.id).unwrap();
    st.change_password(&a, &a2, &kit::kit_box(&k2, &r2, &account), NOW + 60, &[], &mut rng)
        .unwrap();
    let changed = st.commit(&mut rng).unwrap().unwrap().clone();
    let body = st.body().to_map();
    let mut at_b = OpenStore::open(changed.clone(), &b).unwrap();
    let b2 = DeviceKeys::derive(&r2, &db, &account, b.id).unwrap();
    at_b.rekey(&b, &b2, &mut rng).unwrap();
    let rekeyed = at_b.commit(&mut rng).unwrap().unwrap().to_map();
    Map::new()
        .with("random", "TestRandom(\"rootpass vectors v1 password change\")")
        .with("account", account.as_str())
        .with("password", old_pw)
        .with("new_password", new_pw)
        .with("r", b64(&*r))
        .with("new_r", b64(&*r2))
        .with("device_a", b64(&a.id))
        .with("d_a", b64(&da))
        .with("device_b", b64(&b.id))
        .with("d_b", b64(&db))
        .with("k", b64(&k))
        .with("new_k", b64(&k2))
        .with("head_before", before)
        .with("head_changed", changed.to_map())
        .with("body_changed", body)
        .with("head_rekeyed", rekeyed)
}

/// A password identity ([PW-1], [PW-2], [KIT-5], [HED-6], [ENR-3], [SRV-21]), from a generator of its own so that the
/// vectors above do not move.
fn password() -> Map {
    let mut rng = TestRandom::new(b"rootpass vectors v1 password");
    let account = rootpass::account::generate(&mut rng);
    let password = "correct horse caf\u{e9} staple";
    let r = seed::from_password(password, &account).unwrap();
    let d: [u8; 32] = rng.bytes();
    let k: [u8; 32] = rng.bytes();
    let dev = DeviceKeys::new_device(&r, &d, &account, &mut rng).unwrap();
    let store = OpenStore::create(
        &account,
        "Personal",
        &dev,
        "Laptop",
        false,
        Some(kit::kit_box(&k, &r, &account)),
        1_800_000_000,
        &mut rng,
    )
    .unwrap();
    let t: [u8; 16] = rng.bytes();
    let request = enroll::seal_request(
        &t,
        &account,
        &NewDevice::of(&dev, &account, "Phone", false).unwrap(),
        &mut rng,
    )
    .unwrap();
    let nonce: [u8; 32] = rng.bytes();
    let url = "https://sync.example";
    let by_device = server::register_input(
        server::Registrar::Device,
        &account,
        &dev.id,
        &dev.auth_public,
        &nonce,
        url,
    );
    let by_kit = server::register_input(server::Registrar::Kit, &account, &dev.id, &dev.auth_public, &nonce, url);
    Map::new()
        .with("random", "TestRandom(\"rootpass vectors v1 password\")")
        .with("account", account.as_str())
        .with("password", password)
        .with("r", b64(&*r))
        .with("d", b64(&d))
        .with("k", b64(&k))
        .with("device", b64(&dev.id))
        .with("device_auth", b64(&dev.auth_public))
        .with("pin", b64(dev.seed_pin()))
        .with("kit_auth", b64(&kit::kit_auth(&k, &r, &account).unwrap()))
        .with("head", store.head().to_map())
        .with("body", store.body().to_map())
        .with("code", b64(&t))
        .with("request", String::from_utf8(request).unwrap())
        .with("nonce", b64(&nonce))
        .with("url", url)
        .with("register_sig_device", b64(&dev.sign(&by_device)))
        .with(
            "register_sig_kit",
            b64(&kit::kit_sign(&k, &r, &account, &by_kit).unwrap()),
        )
        .with(
            "forget_sig",
            b64(&dev.sign(&server::forget_input(&account, &dev.id, &nonce, url))),
        )
        .with(
            "remove_sig",
            b64(&dev.sign(&server::remove_input(&account, &dev.id, &[4; 16], &nonce, url))),
        )
}

#[test]
fn vectors_are_up_to_date() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/core.json");
    let mut out = canonical(&generate());
    out.push(b'\n');
    if std::env::var_os("ROOTPASS_UPDATE_VECTORS").is_some() {
        std::fs::write(path, &out).unwrap();
    }
    let on_disk = std::fs::read(path).unwrap_or_default();
    assert!(
        on_disk == out,
        "spec/vectors/core.json is out of date (ROOTPASS_UPDATE_VECTORS=1)"
    );
}

/// The vectors open: head2 parses, verifies against head1 and opens with the device and with the kit.
#[test]
fn vectors_verify() {
    let v = generate();
    let m = v.as_object().unwrap();
    let inputs = m.get("inputs").unwrap().as_object().unwrap();
    let get = |k: &str| -> [u8; 32] {
        rootcard::encoding::base64url_decode(inputs.get(k).unwrap().as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let account = inputs.get("account").unwrap().as_str().unwrap();
    let id: [u8; 16] = rootcard::encoding::base64url_decode(inputs.get("device").unwrap().as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let store = m.get("store").unwrap().as_object().unwrap();
    let h1 = rootpass::head::Head::from_value(store.get("head1").unwrap()).unwrap();
    let h2 = rootpass::head::Head::from_value(store.get("head2").unwrap()).unwrap();
    h2.verify(account, &h1.store, Some(&h1), &[]).unwrap();
    let dev = DeviceKeys::derive(&get("r"), &get("d"), account, id).unwrap();
    let open = OpenStore::open(h2.clone(), &dev).unwrap();
    let rec = rootpass::item::ItemRecord::from_value(store.get("record").unwrap()).unwrap();
    assert_eq!(&open.read(&rec).unwrap(), store.get("item").unwrap());
    OpenStore::open_with_kit(h2, &kit::kit_secret(&get("k"), &get("r"), account)).unwrap();

    // [PW-10], [PW-11]: the password head opens with A's new keys, B's old keys and the new kit; the rekey head with
    // B's new keys.
    let pc = m.get("password_change").unwrap().as_object().unwrap();
    let b32 = |k: &str| -> [u8; 32] {
        rootcard::encoding::base64url_decode(pc.get(k).unwrap().as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let b16 = |k: &str| -> [u8; 16] {
        rootcard::encoding::base64url_decode(pc.get(k).unwrap().as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let account = pc.get("account").unwrap().as_str().unwrap();
    let before = rootpass::head::Head::from_value(pc.get("head_before").unwrap()).unwrap();
    let changed = rootpass::head::Head::from_value(pc.get("head_changed").unwrap()).unwrap();
    let rekeyed = rootpass::head::Head::from_value(pc.get("head_rekeyed").unwrap()).unwrap();
    changed.verify(account, &before.store, Some(&before), &[]).unwrap();
    rekeyed.verify(account, &before.store, Some(&changed), &[]).unwrap();
    let a2 = DeviceKeys::derive(&b32("new_r"), &b32("d_a"), account, b16("device_a")).unwrap();
    let b = DeviceKeys::derive(&b32("r"), &b32("d_b"), account, b16("device_b")).unwrap();
    let b2 = DeviceKeys::derive(&b32("new_r"), &b32("d_b"), account, b16("device_b")).unwrap();
    let opened = OpenStore::open(changed.clone(), &a2).unwrap();
    assert_eq!(
        &opened.body().to_map(),
        pc.get("body_changed").unwrap().as_object().unwrap()
    );
    OpenStore::open(changed.clone(), &b).unwrap();
    OpenStore::open_with_kit(changed, &kit::kit_secret(&b32("new_k"), &b32("new_r"), account)).unwrap();
    OpenStore::open(rekeyed, &b2).unwrap();
}
