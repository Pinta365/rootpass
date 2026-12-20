//! Per-rule vectors (SPEC §16): inputs that a conforming implementation must accept or reject with the given code,
//! in the shape rootcard uses (`name`, `op`, `rules`, `input`, and `error` for a rejection). Generated from rootcard's
//! deterministic `TestRandom` into `spec/vectors/reject.json` and checked here from the file alone. Regenerate with
//! `ROOTPASS_UPDATE_VECTORS=1 cargo test --test reject`, only for an intended format change, and say so in the commit
//! message.

#![allow(clippy::unwrap_used)]

use rootcard::encoding::{base64url_decode, base64url_encode as b64, hex_decode, hex_encode};
use rootcard::json::{Map, Value, canonical, parse_json};
use rootcard::testing::TestRandom;
use rootpass::device::DeviceKeys;
use rootpass::head::{EpochRecord, Head};
use rootpass::item::ItemRecord;
use rootpass::store::{NewDevice, OpenStore};
use rootpass::{enroll, export, import, kit, pad, seed, totp};

const NOW: i64 = 1_800_000_000;
const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/reject.json");

fn item(title: &str) -> Value {
    Map::new()
        .with("v", 1i64)
        .with("type", "login")
        .with("created", NOW)
        .with("modified", NOW)
        .with("fields", Map::new().with("title", title).with("password", "pw"))
        .into()
}

fn set(v: &Value, k: &str, x: impl Into<Value>) -> Value {
    let mut m = v.as_object().unwrap().clone();
    m.insert(k, x.into());
    m.into()
}

fn flip_b64(s: &str) -> String {
    let mut b = base64url_decode(s).unwrap();
    b[0] ^= 1;
    b64(&b)
}

fn vector(name: &str, op: &str, rules: &[&str], input: Map, error: Option<&str>) -> Value {
    let mut m = Map::new()
        .with("name", name)
        .with("op", op)
        .with("rules", rules.iter().map(|r| Value::from(*r)).collect::<Vec<_>>())
        .with("input", input);
    if let Some(e) = error {
        m = m.with("error", e);
    }
    m.into()
}

fn verify_input(account: &str, store: &str, head: Value, previous: Option<&Head>, epochs: &[EpochRecord]) -> Map {
    let mut m = Map::new()
        .with("account", account)
        .with("store", store)
        .with("head", head)
        .with("epochs", epochs.iter().map(EpochRecord::to_value).collect::<Vec<_>>());
    if let Some(p) = previous {
        m = m.with("previous", p.to_map());
    }
    m
}

fn generate() -> Value {
    let mut rng = TestRandom::new(b"rootpass reject vectors v1");
    let account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
    let other_account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
    let r: [u8; 32] = rng.bytes();
    let d: [u8; 32] = rng.bytes();
    let k: [u8; 32] = rng.bytes();
    let dev = DeviceKeys::new_device(&r, &d, &account, &mut rng).unwrap();
    let d2: [u8; 32] = rng.bytes();
    let dev2 = DeviceKeys::new_device(&r, &d2, &account, &mut rng).unwrap();

    let mut s = OpenStore::create(
        &account,
        "Personal",
        &dev,
        "Laptop",
        false,
        Some(kit::kit_box(&k, &r, &account)),
        NOW,
        &mut rng,
    )
    .unwrap();
    let h1 = s.head().clone();
    let sid = b64(&h1.store);
    let rec = s.put_item(None, &item("one"), &mut rng).unwrap();
    let h2 = s.commit(&mut rng).unwrap().unwrap().clone();
    let rec2 = s.put_item(None, &item("two"), &mut rng).unwrap();
    let h3 = s.commit(&mut rng).unwrap().unwrap().clone();
    // Another device's change on top of h2: a fork of h3.
    let mut s2 = OpenStore::open(h2.clone(), &dev).unwrap();
    s2.put_item(None, &item("three"), &mut rng).unwrap();
    let h3b = s2.commit(&mut rng).unwrap().unwrap().clone();
    // Enroll a second device, then revoke it: epoch 2; another rotation: epoch 3.
    let nd = NewDevice {
        id: dev2.id,
        box_public: dev2.box_public,
        auth_public: dev2.auth_public,
        label: "Phone".into(),
        weak: false,
        seed: None,
    };
    s.add_device(&nd, Some(&dev.id), NOW, &mut rng).unwrap();
    let h4 = s.commit(&mut rng).unwrap().unwrap().clone();
    let mut s4 = OpenStore::open(h4.clone(), &dev).unwrap();
    let rotated = s4.rotate(&[dev2.id], &[rec.clone(), rec2], &mut rng).unwrap();
    let h5 = s4.commit(&mut rng).unwrap().unwrap().clone();
    s4.rotate(&[], &rotated, &mut rng).unwrap();
    let h6 = s4.commit(&mut rng).unwrap().unwrap().clone();
    let e2 = h5.epoch_record().unwrap();

    let mut v = Vec::new();
    let vh = |n: &str, rules: &[&str], input: Map, e: Option<&str>| vector(n, "verify_head", rules, input, e);
    v.push(vh(
        "first contact",
        &["HED-2"],
        verify_input(&account, &sid, h1.to_map().into(), None, &[]),
        None,
    ));
    v.push(vh(
        "next head",
        &["HED-2", "HED-3"],
        verify_input(&account, &sid, h2.to_map().into(), Some(&h1), &[]),
        None,
    ));
    v.push(vh(
        "a later head, skipping one",
        &["HED-3"],
        verify_input(&account, &sid, h3.to_map().into(), Some(&h1), &[]),
        None,
    ));
    v.push(vh(
        "two epochs on, with the record of the one between",
        &["HED-3", "ROT-2", "ROT-4"],
        verify_input(&account, &sid, h6.to_map().into(), Some(&h3), &[e2]),
        None,
    ));
    let h2v: Value = h2.to_map().into();
    v.push(vh(
        "signature changed",
        &["HED-2"],
        verify_input(
            &account,
            &sid,
            set(&h2v, "sig", flip_b64(&b64(&h2.sig))),
            Some(&h1),
            &[],
        ),
        Some("bad_signature"),
    ));
    v.push(vh(
        "another identity",
        &["HED-2"],
        verify_input(&other_account, &sid, h2v.clone(), Some(&h1), &[]),
        Some("account_mismatch"),
    ));
    v.push(vh(
        "another store",
        &["HED-2"],
        verify_input(&account, &flip_b64(&sid), h2v.clone(), Some(&h1), &[]),
        Some("store_mismatch"),
    ));
    v.push(vh(
        "an older head",
        &["HED-2", "HED-3"],
        verify_input(&account, &sid, h1.to_map().into(), Some(&h2), &[]),
        Some("stale"),
    ));
    v.push(vh(
        "same rev, different head",
        &["HED-2", "HED-3"],
        verify_input(&account, &sid, h3b.to_map().into(), Some(&h3), &[]),
        Some("fork"),
    ));
    v.push(vh(
        "next rev that does not chain",
        &["HED-2"],
        verify_input(&account, &sid, set(&h2v, "prev", b64(&[0u8; 32])), Some(&h1), &[]),
        Some("fork"),
    ));
    v.push(vh(
        "an epoch skipped without its record",
        &["HED-2", "ROT-4"],
        verify_input(&account, &sid, h6.to_map().into(), Some(&h3), &[]),
        Some("bad_rotation"),
    ));
    let h5v: Value = h5.to_map().into();
    let mut rot = h5v
        .as_object()
        .unwrap()
        .get("rotated")
        .unwrap()
        .as_object()
        .unwrap()
        .clone();
    let from = rot.get("from").unwrap().as_str().unwrap().to_string();
    rot.insert("from", flip_b64(&from).into());
    v.push(vh(
        "a new epoch that does not start from the previous head",
        &["HED-2", "ROT-2"],
        verify_input(&account, &sid, set(&h5v, "rotated", rot), Some(&h4), &[]),
        Some("bad_rotation"),
    ));
    v.push(vh(
        "unknown version",
        &["HED-2"],
        verify_input(&account, &sid, set(&h2v, "v", 2i64), None, &[]),
        Some("unsupported_version"),
    ));
    v.push(vh(
        "rev below epoch",
        &["HED-2"],
        verify_input(&account, &sid, set(&h5v, "rev", 1i64), None, &[]),
        Some("bad_field"),
    ));
    v.push(vh(
        "prev on the first head",
        &["HED-2"],
        verify_input(
            &account,
            &sid,
            set(&h1.to_map().into(), "prev", b64(&[0u8; 32])),
            None,
            &[],
        ),
        Some("bad_field"),
    ));
    v.push(vh(
        "an empty key list",
        &["HED-2", "HED-5"],
        verify_input(&account, &sid, set(&h2v, "keys", Vec::<Value>::new()), None, &[]),
        Some("bad_keys"),
    ));

    let dev_input = |head: &Head, d: &[u8; 32], id: &[u8; 16]| {
        Map::new()
            .with("account", account.as_str())
            .with("head", head.to_map())
            .with("r", b64(&r))
            .with("d", b64(d))
            .with("device", b64(id))
    };
    v.push(vector(
        "an enrolled device opens",
        "open_store",
        &["UNL-1", "HED-8"],
        dev_input(&h3, &d, &dev.id),
        None,
    ));
    v.push(vector(
        "a device that was never enrolled",
        "open_store",
        &["UNL-1"],
        dev_input(&h3, &d2, &dev2.id),
        Some("not_enrolled"),
    ));
    v.push(vector(
        "a revoked device",
        "open_store",
        &["ROT-1", "UNL-1"],
        dev_input(&h5, &d2, &dev2.id),
        Some("not_enrolled"),
    ));
    v.push(vector(
        "the device id with another device half",
        "open_store",
        &["DEV-5", "HED-8"],
        dev_input(&h3, &d2, &dev.id),
        Some("unlock_failed"),
    ));
    let mut body_changed = h2v.as_object().unwrap().clone();
    let ct = body_changed
        .get("body")
        .unwrap()
        .as_object()
        .unwrap()
        .get("ct")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let mut body = body_changed.get("body").unwrap().as_object().unwrap().clone();
    body.insert("ct", flip_b64(&ct).into());
    body_changed.insert("body", body.into());
    let mut bi = dev_input(&h2, &d, &dev.id);
    bi.insert("head", body_changed.into());
    v.push(vector(
        "a changed body",
        "open_store",
        &["HED-10"],
        bi,
        Some("bad_body"),
    ));

    let kit_input = |head: &Head, text: &str| {
        Map::new()
            .with("account", account.as_str())
            .with("head", head.to_map())
            .with("r", b64(&r))
            .with("kit", text)
    };
    let kit_text = kit::format(&k).to_string();
    v.push(vector(
        "the kit opens, after two rotations",
        "open_with_kit",
        &["UNL-4", "KIT-3"],
        kit_input(&h6, &kit_text),
        None,
    ));
    let other_kit = kit::format(&[7u8; 32]).to_string();
    v.push(vector(
        "another kit",
        "open_with_kit",
        &["KIT-3"],
        kit_input(&h3, &other_kit),
        Some("unlock_failed"),
    ));
    let mut typo = kit_text.clone().into_bytes();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == b'0' { b'1' } else { b'0' };
    v.push(vector(
        "a mistyped kit",
        "open_with_kit",
        &["KIT-1"],
        kit_input(&h3, &String::from_utf8(typo).unwrap()),
        Some("bad_kit"),
    ));

    let rec_v: Value = rec.to_map().into();
    let ri = |head: &Head, record: Value| {
        Map::new()
            .with("account", account.as_str())
            .with("head", head.to_map())
            .with("r", b64(&r))
            .with("d", b64(&d))
            .with("device", b64(&dev.id))
            .with("record", record)
    };
    v.push(vector(
        "a listed record",
        "read_item",
        &["HED-11", "ITM-2"],
        ri(&h2, rec_v.clone()),
        None,
    ));
    v.push(vector(
        "a changed ciphertext",
        "read_item",
        &["ITM-2"],
        ri(&h2, set(&rec_v, "ct", flip_b64(&b64(&rec.ct)))),
        Some("bad_item"),
    ));
    v.push(vector(
        "a record whose hash is not listed",
        "read_item",
        &["HED-11"],
        ri(&h2, set(&rec_v, "rev", 2i64)),
        Some("bad_item"),
    ));
    v.push(vector(
        "a record the head does not list",
        "read_item",
        &["HED-11"],
        ri(&h1, rec_v.clone()),
        Some("bad_item"),
    ));

    let sv = seed::to_value(&r);
    v.push(vector(
        "the seed value",
        "seed_from_value",
        &["RC-1"],
        Map::new().with("value", sv.clone()),
        None,
    ));
    v.push(vector(
        "a seed value of another version",
        "seed_from_value",
        &["RC-1"],
        Map::new().with("value", set(&sv, "v", 2i64)),
        Some("bad_seed"),
    ));
    v.push(vector(
        "another R against the pin",
        "check_pin",
        &["RC-4"],
        Map::new().with("r", b64(&d)).with("pin", b64(&seed::pin(&r))),
        Some("seed_changed"),
    ));

    let padded = pad::pad(b"hello", 4096).unwrap().to_vec();
    let mut nonzero = padded.clone();
    let end = nonzero.len() - 1;
    nonzero[end] = 1;
    let pi = |b: &[u8]| Map::new().with("padded", hex_encode(b)).with("limit", 4096i64);
    v.push(vector("padded hello", "unpad", &["PAD-1"], pi(&padded), None));
    v.push(vector(
        "a padding byte that is not zero",
        "unpad",
        &["PAD-1"],
        pi(&nonzero),
        Some("bad_padding"),
    ));
    v.push(vector(
        "a size not in the sequence",
        "unpad",
        &["PAD-1"],
        pi(&padded[..padded.len() - 1]),
        Some("bad_padding"),
    ));

    let t: [u8; 16] = rng.bytes();
    let request = enroll::seal_request(&t, &account, &nd, &mut rng).unwrap();
    let ei = |code: &[u8; 16], acct: &str| {
        Map::new()
            .with("code", b64(code))
            .with("account", acct)
            .with("request", String::from_utf8(request.clone()).unwrap())
    };
    v.push(vector(
        "an enrollment request",
        "open_request",
        &["ENR-3"],
        ei(&t, &account),
        None,
    ));
    let mut t2 = t;
    t2[0] ^= 1;
    v.push(vector(
        "another code",
        "open_request",
        &["ENR-3"],
        ei(&t2, &account),
        Some("bad_enrollment"),
    ));
    v.push(vector(
        "another identity",
        "open_request",
        &["ENR-3"],
        ei(&t, &other_account),
        Some("bad_enrollment"),
    ));
    // The code has no checksum: a typo gives another code, whose mailbox is empty. Only the form is checked.
    let code_typo = enroll::format_code(&t).into_bytes()[..25].to_vec();
    v.push(vector(
        "an enrollment code one character short",
        "parse_code",
        &["ENR-2"],
        Map::new().with("text", String::from_utf8(code_typo).unwrap()),
        Some("bad_enrollment"),
    ));

    let file = export::build(
        &account,
        NOW,
        &[export::ExportedStore {
            head: h2.clone(),
            epochs: Vec::new(),
            items: vec![rec.clone()],
        }],
    );
    let xi = |acct: &str| {
        Map::new()
            .with("account", acct)
            .with("file", String::from_utf8(file.clone()).unwrap())
    };
    v.push(vector("an export file", "export_parse", &["EXP-1"], xi(&account), None));
    v.push(vector(
        "another identity's export file",
        "export_parse",
        &["EXP-1"],
        xi(&other_account),
        Some("account_mismatch"),
    ));

    let ii = |text: &str| Map::new().with("file", text);
    v.push(vector(
        "a Chrome CSV",
        "import_parse",
        &["EXP-4"],
        ii("name,url,username,password\nx,https://a.example,u,p\n"),
        None,
    ));
    v.push(vector(
        "an encrypted Bitwarden export",
        "import_parse",
        &["EXP-4"],
        ii(r#"{"encrypted":true,"items":[]}"#),
        Some("bad_import"),
    ));
    v.push(vector(
        "an unknown CSV",
        "import_parse",
        &["EXP-4"],
        ii("a,b\n1,2\n"),
        Some("bad_import"),
    ));

    let ti = |text: &str| Map::new().with("text", text);
    v.push(vector(
        "a TOTP URI",
        "totp_parse",
        &["TOT-1"],
        ti("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example"),
        None,
    ));
    v.push(vector(
        "a bare setup key",
        "totp_parse",
        &["TOT-1"],
        ti("jbsw y3dp ehpk 3pxp"),
        None,
    ));
    for (name, text) in [
        ("an HOTP URI", "otpauth://hotp/x?secret=JBSWY3DP&counter=1"),
        ("no secret", "otpauth://totp/x?issuer=a"),
        (
            "a repeated parameter",
            "otpauth://totp/x?secret=JBSWY3DP&secret=JBSWY3DP",
        ),
        ("five digits", "otpauth://totp/x?secret=JBSWY3DP&digits=5"),
        ("a period over 300 s", "otpauth://totp/x?secret=JBSWY3DP&period=301"),
        ("an unknown hash", "otpauth://totp/x?secret=JBSWY3DP&algorithm=MD5"),
        ("a character outside base32", "otpauth://totp/x?secret=JBSWY3D1"),
    ] {
        v.push(vector(name, "totp_parse", &["TOT-1"], ti(text), Some("bad_totp")));
    }
    let tc = |mac: &str, digits: i64| {
        Map::new()
            .with("mac", mac)
            .with("algorithm", "SHA1")
            .with("digits", digits)
    };
    let mac1 = "75a48a19d4cbe100644e8ac1397eea747a2d33ab";
    v.push(vector(
        "RFC 4226 counter 1, 6 digits: 287082",
        "totp_code",
        &["TOT-2"],
        tc(mac1, 6).with("code", "287082"),
        None,
    ));
    v.push(vector(
        "RFC 4226 counter 1, 8 digits: 94287082",
        "totp_code",
        &["TOT-2"],
        tc(mac1, 8).with("code", "94287082"),
        None,
    ));
    v.push(vector(
        "an HMAC of the wrong length",
        "totp_code",
        &["TOT-2"],
        tc(&mac1[..38], 6),
        Some("bad_totp"),
    ));

    // [S1-2], [PW-1]–[PW-3]: the two forms of account id, and `R` from a master password.
    let pw_account = "U0123456789ABCDEFGHJKMNPQRR";
    let rc_account = "0000000000000000000000000000000000000000000000000000";
    for (name, account, error) in [
        ("a password identity's account id", pw_account, None),
        ("a rootcard identity's account id", rc_account, None),
        (
            "a password id one character short",
            &pw_account[..26],
            Some("bad_field"),
        ),
        (
            "a password id in lower case",
            "u0123456789abcdefghjkmnpqrr",
            Some("bad_field"),
        ),
        (
            "a password id with non-zero spare bits",
            "U0123456789ABCDEFGHJKMNPQR5",
            Some("bad_field"),
        ),
        (
            "a rootcard id behind the password prefix",
            "U0000000000000000000000000000000000000000000000000000",
            Some("bad_field"),
        ),
        ("another prefix", "V0123456789ABCDEFGHJKMNPQRR", Some("bad_field")),
    ] {
        v.push(vector(
            name,
            "account_source",
            &["S1-2", "PW-1"],
            Map::new().with("account", account),
            error,
        ));
    }
    let derived = seed::from_password("correct horse caf\u{e9} staple", pw_account).unwrap();
    for (name, account, password, error) in [
        ("NFC form", pw_account, "correct horse caf\u{e9} staple", None),
        (
            "the same password decomposed",
            pw_account,
            "correct horse cafe\u{301} staple",
            None,
        ),
        (
            "another password derives another R",
            pw_account,
            "correct horse cafe staple",
            Some("mismatch"),
        ),
        ("eleven characters", pw_account, "elevenchars", Some("weak_password")),
        (
            "a rootcard account id has no master password",
            rc_account,
            "correct horse caf\u{e9} staple",
            Some("bad_field"),
        ),
    ] {
        v.push(vector(
            name,
            "seed_from_password",
            &["PW-2", "PW-3"],
            Map::new()
                .with("account", account)
                .with("password", password)
                .with("r", b64(&*derived)),
            error,
        ));
    }
    password_change(&mut v);

    Map::new()
        .with("v", 1i64)
        .with("description", "Accept and reject vectors per rule (SPEC §16)")
        .with("random", "TestRandom(\"rootpass reject vectors v1\")")
        .with("vectors", v)
        .into()
}

/// [PW-10], [PW-11], [KIT-4]: who opens a store after a master password change, from a generator of its own so that
/// the vectors above do not move. `R` and `R'` are random here: the derivation from a password is vectored above.
fn password_change(v: &mut Vec<Value>) {
    let mut rng = TestRandom::new(b"rootpass reject vectors v1 password change");
    let account = rootpass::account::generate(&mut rng);
    let (r, r2): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let (da, db): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let (k, k2): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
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
    let rec = st.put_item(None, &item("example.com"), &mut rng).unwrap();
    let before = st.commit(&mut rng).unwrap().unwrap().clone();
    let a2 = DeviceKeys::derive(&r2, &da, &account, a.id).unwrap();
    st.change_password(&a, &a2, &kit::kit_box(&k2, &r2, &account), NOW, &[rec], &mut rng)
        .unwrap();
    let changed = st.commit(&mut rng).unwrap().unwrap().clone();
    let mut at_b = OpenStore::open(changed.clone(), &b).unwrap();
    let b2 = DeviceKeys::derive(&r2, &db, &account, b.id).unwrap();
    at_b.rekey(&b, &b2, &mut rng).unwrap();
    let rekeyed = at_b.commit(&mut rng).unwrap().unwrap().clone();

    let dev = |head: &Head, r: &[u8; 32], d: &[u8; 32], id: &[u8; 16]| {
        Map::new()
            .with("account", account.as_str())
            .with("head", head.to_map())
            .with("r", b64(r))
            .with("d", b64(d))
            .with("device", b64(id))
    };
    type Open<'a> = (
        &'a str,
        &'a Head,
        &'a [u8; 32],
        &'a [u8; 32],
        &'a [u8; 16],
        Option<&'a str>,
    );
    let opens: [Open; 6] = [
        ("the changing device with its new keys", &changed, &r2, &da, &a.id, None),
        (
            "the changing device with its old keys",
            &changed,
            &r,
            &da,
            &a.id,
            Some("unlock_failed"),
        ),
        (
            "another device with its old keys, before it rekeys",
            &changed,
            &r,
            &db,
            &b.id,
            None,
        ),
        (
            "another device with the new password, before it rekeys",
            &changed,
            &r2,
            &db,
            &b.id,
            Some("unlock_failed"),
        ),
        ("a rekeyed device with its new keys", &rekeyed, &r2, &db, &b.id, None),
        (
            "a rekeyed device with its old keys",
            &rekeyed,
            &r,
            &db,
            &b.id,
            Some("unlock_failed"),
        ),
    ];
    for (name, head, r, d, id, error) in opens {
        v.push(vector(
            name,
            "open_store",
            &["PW-10", "PW-11", "HED-8"],
            dev(head, r, d, id),
            error,
        ));
    }
    let with_kit = |head: &Head, k: &[u8; 32], r: &[u8; 32]| {
        Map::new()
            .with("account", account.as_str())
            .with("head", head.to_map())
            .with("kit", kit::format(k).as_str())
            .with("r", b64(r))
    };
    for (name, kk, rr, error) in [
        ("the new kit with the new password", &k2, &r2, None),
        ("the new kit with the old password", &k2, &r, Some("unlock_failed")),
        (
            "the old kit with the old password after a change",
            &k,
            &r,
            Some("unlock_failed"),
        ),
        ("the old kit with the new password", &k, &r2, Some("unlock_failed")),
    ] {
        v.push(vector(
            name,
            "open_with_kit",
            &["PW-10", "KIT-3", "KIT-4"],
            with_kit(&changed, kk, rr),
            error,
        ));
    }
    v.push(vector(
        "the old kit still opens a copy from before the change",
        "open_with_kit",
        &["PW-10", "KIT-3"],
        with_kit(&before, &k, &r),
        None,
    ));
    for (name, head, previous, error) in [
        (
            "a password head rotates from the head before it",
            &changed,
            &before,
            None,
        ),
        ("a rekey head extends the password head", &rekeyed, &changed, None),
    ] {
        let mut input = Map::new()
            .with("account", account.as_str())
            .with("store", b64(&before.store))
            .with("head", head.to_map())
            .with("epochs", Vec::<Value>::new());
        input.insert("previous", previous.to_map().into());
        v.push(vector(name, "verify_head", &["PW-10", "PW-11", "HED-2"], input, error));
    }
}

fn s<'a>(m: &'a Map, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap()
}

fn bytes<const N: usize>(m: &Map, k: &str) -> [u8; N] {
    base64url_decode(s(m, k)).unwrap().try_into().unwrap()
}

fn head(m: &Map, k: &str) -> rootpass::Result<Head> {
    Head::from_value(m.get(k).unwrap())
}

/// Run one vector through the core. `Ok` for acceptance, else the error code.
fn run(op: &str, m: &Map) -> Result<(), &'static str> {
    let account = m.get("account").and_then(Value::as_str).unwrap_or("");
    let device = |head: Head| -> rootpass::Result<OpenStore> {
        let dk = DeviceKeys::derive(&bytes(m, "r"), &bytes(m, "d"), account, bytes(m, "device"))?;
        OpenStore::open(head, &dk)
    };
    let r = match op {
        "verify_head" => (|| {
            let h = head(m, "head")?;
            let p = m.get("previous").map(Head::from_value).transpose()?;
            let epochs = m
                .get("epochs")
                .and_then(Value::as_array)
                .unwrap()
                .iter()
                .map(EpochRecord::from_value)
                .collect::<rootpass::Result<Vec<_>>>()?;
            h.verify(account, &bytes(m, "store"), p.as_ref(), &epochs)
        })(),
        "open_store" => head(m, "head").and_then(device).map(drop),
        "open_with_kit" => (|| {
            let k = kit::parse(s(m, "kit"))?;
            let secret = kit::kit_secret(&k, &bytes(m, "r"), account);
            OpenStore::open_with_kit(head(m, "head")?, &secret).map(drop)
        })(),
        "read_item" => (|| {
            let st = device(head(m, "head")?)?;
            st.read(&ItemRecord::from_value(m.get("record").unwrap())?).map(drop)
        })(),
        "seed_from_value" => seed::from_value(m.get("value").unwrap()).map(drop),
        "account_source" => rootpass::account::check(account),
        "seed_from_password" => match seed::from_password(s(m, "password"), account) {
            Ok(r) if *r == bytes::<32>(m, "r") => Ok(()),
            Ok(_) => return Err("mismatch"),
            Err(e) => Err(e),
        },
        "check_pin" => seed::check_pin(&bytes(m, "r"), &bytes(m, "pin")),
        "unpad" => pad::unpad(
            &hex_decode(s(m, "padded")).unwrap(),
            m.get("limit").and_then(Value::as_int).unwrap() as usize,
        )
        .map(drop),
        "open_request" => enroll::open_request(&bytes(m, "code"), account, s(m, "request").as_bytes()).map(drop),
        "parse_code" => enroll::parse_code(s(m, "text")).map(drop),
        "export_parse" => export::parse(s(m, "file").as_bytes(), account).map(drop),
        "import_parse" => import::parse(s(m, "file").as_bytes(), NOW).map(drop),
        "totp_parse" => totp::parse(s(m, "text")).map(drop),
        "totp_code" => {
            let mac = hex_decode(s(m, "mac")).unwrap();
            let digits = m.get("digits").and_then(Value::as_int).unwrap() as u32;
            totp::code(&mac, totp::Algorithm::Sha1, digits).and_then(|c| {
                if m.get("code").and_then(Value::as_str).is_none_or(|want| want == c) {
                    Ok(())
                } else {
                    Err(rootpass::Error::BadTotp)
                }
            })
        }
        _ => panic!("unknown op {op}"),
    };
    r.map_err(|e| e.code())
}

#[test]
fn reject_vectors_are_up_to_date() {
    let mut out = canonical(&generate());
    out.push(b'\n');
    if std::env::var_os("ROOTPASS_UPDATE_VECTORS").is_some() {
        std::fs::write(PATH, &out).unwrap();
    }
    let on_disk = std::fs::read(PATH).unwrap_or_default();
    assert!(
        on_disk == out,
        "spec/vectors/reject.json is out of date (ROOTPASS_UPDATE_VECTORS=1)"
    );
}

/// Every vector, read from the file, gives its expected result; every rejection is listed with its rules.
#[test]
fn reject_vectors_hold() {
    let file = std::fs::read(PATH).unwrap();
    let all = parse_json(&file[..file.len() - 1]).unwrap();
    let mut failed = Vec::new();
    for v in all.as_object().unwrap().get("vectors").unwrap().as_array().unwrap() {
        let m = v.as_object().unwrap();
        assert!(!m.get("rules").unwrap().as_array().unwrap().is_empty());
        let want = m.get("error").and_then(Value::as_str);
        let got = run(s(m, "op"), m.get("input").unwrap().as_object().unwrap()).err();
        if got != want {
            failed.push(format!("{} / {}: want {want:?}, got {got:?}", s(m, "op"), s(m, "name")));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
