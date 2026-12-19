//! The binding end to end, as the Android app calls it: the rootcard side against a registration made with rootcard's
//! own client functions, then device, store, sync-side helpers, kit and export.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use rootcard::json::{Map, Value, canonical, parse_json};
use rootcard::log::{Home, add_receipt};
use rootcard::testing::TestRandom;
use rootcard::vault::{Kdf, verify_vault};
use rootpass_ffi::*;

const NOW: i64 = 1_800_000_000;
const HOST_SEED: [u8; 32] = [0xa1; 32];
const HOME: &str = "https://id.example.com";
const PASSWORD: &str = "correct horse battery staple";

fn s(v: &Value) -> String {
    String::from_utf8(canonical(v)).unwrap()
}

struct Identity {
    log: Vec<Value>,
    vault: Value,
    state: rootcard::log::LogState,
}

fn identity() -> Identity {
    let mut rng = TestRandom::new(b"ffi");
    let mut random = |b: &mut [u8]| rng.fill(b);
    let home = Home {
        key: rootcard::crypto::ed25519_public(&HOST_SEED),
        url: HOME.into(),
    };
    let rk = rootcard::recovery::new_recovery_key("global", "Astra", &mut random).unwrap();
    let reg = rootcard::account::register(
        &rk,
        "global",
        "Astra",
        PASSWORD,
        "Laptop",
        &home,
        NOW,
        Kdf::MIN,
        &mut random,
    )
    .unwrap();
    let mut pending = reg.log[1].as_object().cloned().unwrap();
    add_receipt(&mut pending, &HOST_SEED);
    let log = vec![reg.log[0].clone(), Value::Object(pending)];
    let state = rootcard::log::verify_log(&log, &rootcard::log::VerifyOptions::new(["global"]).at(NOW)).unwrap();
    Identity {
        log,
        vault: reg.vault,
        state,
    }
}

fn challenge(st: &rootcard::log::LogState, nonce: u8) -> String {
    s(&rootcard::messages::Challenge {
        nonce: [nonce; 32],
        host: rootcard::crypto::ed25519_public(&HOST_SEED),
        realm: "global".into(),
        version: st.version,
        expires: NOW + 60,
    }
    .to_value())
}

fn code(e: CoreError) -> String {
    match e {
        CoreError::Failed { code } => code,
    }
}

#[test]
fn rootcard_side_reads_and_writes_the_seed() {
    let id = identity();
    let rc = Rootcard::new("global".into());
    let state = parse_json(rc.verify(s(&Value::Array(id.log.clone())), NOW).unwrap().as_bytes()).unwrap();
    assert_eq!(rc.account().unwrap(), id.state.account);
    assert!(state.as_object().is_some());
    assert_eq!(rc.home().unwrap(), HOME);

    let info = verify_vault(&id.vault, &id.state).unwrap();
    let hints = info.hints();
    let lock = &hints.as_array().unwrap()[0];
    let lock_id = lock
        .as_object()
        .unwrap()
        .get("id")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();

    // [FET-1]: the fetch signature verifies under the lock's auth key.
    let body = rc
        .fetch_request(s(lock), PASSWORD.into(), challenge(&id.state, 1), HOME.into())
        .unwrap();
    let body = parse_json(body.as_bytes()).unwrap();
    let m = body.as_object().unwrap();
    let sig = rootcard::encoding::base64url_decode(m.get("sig").unwrap().as_str().unwrap()).unwrap();
    let auth = info.password_lock(&lock_id).unwrap().auth;
    let msg = rootcard::messages::fetch_message(
        &id.state.account,
        &rootcard::crypto::ed25519_public(&HOST_SEED),
        &lock_id,
        &[1; 32],
        HOME,
    );
    rootcard::crypto::ed25519_verify(&auth, &msg, &sig).unwrap();

    // A challenge from another host is refused.
    let mut other = parse_json(challenge(&id.state, 1).as_bytes())
        .unwrap()
        .as_object()
        .cloned()
        .unwrap();
    other.insert(
        "host",
        rootcard::keys::format_key(rootcard::keys::KeyType::Ed25519, &[9; 32]).into(),
    );
    let bad = rc.fetch_request(s(lock), PASSWORD.into(), s(&Value::Object(other)), HOME.into());
    assert!(bad.is_err());

    // A wrong password does not unlock.
    assert!(
        rc.unlock(s(&id.vault), lock_id.clone(), "wrong password, long enough".into())
            .is_err()
    );
    rc.unlock(s(&id.vault), lock_id.clone(), PASSWORD.into()).unwrap();
    assert_eq!(rc.seed_value().unwrap(), None);

    // [LGN-1]
    let login = rc.login_request(challenge(&id.state, 2), HOME.into()).unwrap();
    let req = rootcard::messages::LoginRequest::from_value(&parse_json(login.as_bytes()).unwrap()).unwrap();
    assert_eq!(req.lock, lock_id);

    // [RC-3]: write R once, then refuse to overwrite.
    let r = seed_generate().unwrap();
    let value = seed_to_value(r.clone()).unwrap();
    let next = rc.write_seed(value.clone()).unwrap();
    rc.vault_stored(next.clone()).unwrap();
    assert_eq!(rc.seed_value().unwrap(), Some(value.clone()));
    assert_eq!(code(rc.write_seed(value.clone()).unwrap_err()), "bad_seed");
    assert_eq!(seed_from_value(value).unwrap(), r);

    // The stored vault unlocks again with the password and holds R ([RC-2]).
    let again = Rootcard::new("global".into());
    again.verify(s(&Value::Array(id.log.clone())), NOW).unwrap();
    again.unlock(next, lock_id, PASSWORD.into()).unwrap();
    assert!(again.seed_value().unwrap().is_some());

    // [SRV-3]: an account proof verifies against the log.
    let proof = rc.prove(vec![7; 32], "https://pass.example.org".into()).unwrap();
    let opts = rootcard::log::VerifyOptions::new(["global"]).at(NOW);
    rootcard::proof::verify_proof(
        &parse_json(proof.as_bytes()).unwrap(),
        &id.log,
        &[7; 32],
        "https://pass.example.org",
        &opts,
    )
    .unwrap();

    rc.erase();
    assert_eq!(code(rc.seed_value().unwrap_err()), "closed");
}

#[test]
fn device_store_kit_and_export() {
    let account = identity().state.account;
    let r = seed_generate().unwrap();
    let d = vec![5u8; 32];
    let dev = Device::create(r.clone(), d.clone(), account.clone()).unwrap();
    let dev_id = dev.id().unwrap();
    let again = Device::derive(r.clone(), d.clone(), account.clone(), dev_id.clone()).unwrap();
    assert_eq!(again.auth_public().unwrap(), dev.auth_public().unwrap());

    // [UNL-1] step 2: the cached R opens only with the same D.
    let sealed = seed_cache_seal(d.clone(), account.clone(), dev_id.clone(), r.clone()).unwrap();
    assert_eq!(
        seed_cache_open(d.clone(), account.clone(), dev_id.clone(), sealed.clone()).unwrap(),
        r
    );
    assert!(seed_cache_open(vec![6; 32], account.clone(), dev_id.clone(), sealed).is_err());
    let pin = seed_pin(r.clone()).unwrap();
    seed_check_pin(r.clone(), pin.clone()).unwrap();
    assert_eq!(code(seed_check_pin(vec![1; 32], pin).unwrap_err()), "seed_changed");

    let kit = kit_generate().unwrap();
    let kb = kit_box(kit.clone(), r.clone(), account.clone()).unwrap();
    let store = Store::create(
        account.clone(),
        "Personal".into(),
        &dev,
        "Phone".into(),
        false,
        kb.clone(),
        NOW,
    )
    .unwrap();
    let h1 = store.head().unwrap();
    let sid = {
        let v = parse_json(h1.as_bytes()).unwrap();
        rootcard::encoding::base64url_decode(v.as_object().unwrap().get("store").unwrap().as_str().unwrap()).unwrap()
    };
    verify_head(h1.clone(), String::new(), "[]".into(), account.clone(), sid.clone()).unwrap();

    let item = r#"{"v":1,"type":"login","created":1,"modified":1,"fields":{"title":"Example","password":"pw"}}"#;
    let rec = store.put_item(vec![], item.into()).unwrap();
    let h2 = store.commit().unwrap().unwrap();
    assert!(store.commit().unwrap().is_none());
    verify_head(h2.clone(), h1, "[]".into(), account.clone(), sid.clone()).unwrap();
    assert!(store.read(rec.clone()).unwrap().contains("Example"));

    // Reopen as the device, and with the kit ([UNL-4]).
    let reopened = Store::open(h2.clone(), &again).unwrap();
    assert!(reopened.read(rec.clone()).unwrap().contains("Example"));
    let by_kit = Store::open_with_kit(h2.clone(), kit.clone(), r.clone(), account.clone()).unwrap();
    assert!(by_kit.read(rec.clone()).unwrap().contains("Example"));

    // Enrollment of a second device ([ENR-2]–[ENR-4]).
    let other = Device::create(r.clone(), vec![8; 32], account.clone()).unwrap();
    let t = enrollment_code().unwrap();
    let text = enrollment_code_text(t.clone()).unwrap();
    assert_eq!(enrollment_code_parse(text).unwrap(), t);
    assert_eq!(enrollment_mailbox(t.clone()).unwrap().len(), 32);
    let req = other
        .enrollment_request(t.clone(), account.clone(), "Tablet".into(), false)
        .unwrap();
    assert_eq!(
        enrollment_open(t.clone(), account.clone(), req.clone()).unwrap(),
        "Tablet"
    );
    assert_eq!(store.add_device(t, req, dev_id.clone(), NOW).unwrap(), "Tablet");
    let h3 = store.commit().unwrap().unwrap();
    let as_other = Store::open(h3.clone(), &other).unwrap();
    assert!(as_other.read(rec.clone()).unwrap().contains("Example"));

    // Adopt in place ([HED-3]).
    reopened.adopt(h3.clone(), &again, "[]".into()).unwrap();
    assert_eq!(reopened.head().unwrap(), h3);

    // Revoke the second device and rotate ([ROT-1]).
    let rotated = store.rotate(other.id().unwrap(), format!("[{rec}]")).unwrap();
    let h4 = store.commit().unwrap().unwrap();
    assert_eq!(code(Store::open(h4.clone(), &other).err().unwrap()), "not_enrolled");
    let new_rec = s(&parse_json(rotated.as_bytes()).unwrap().as_array().unwrap()[0]);
    assert!(store.read(new_rec.clone()).unwrap().contains("Example"));

    // Folders live in the body ([FLD-8]).
    let folder = store.set_folder(vec![], "Work".into()).unwrap();
    assert_eq!(store.set_folder(folder.clone(), "Jobb".into()).unwrap(), folder);
    assert!(store.body().unwrap().contains("Jobb"));
    assert!(store.set_folder(vec![], String::new()).is_err());
    assert!(store.remove_folder(folder.clone()).unwrap());
    assert!(!store.remove_folder(folder).unwrap());
    store.commit().unwrap();

    // A new kit always rotates ([KIT-4], [ROT-3]): the old kit opens nothing written after it.
    let kit2 = kit_generate().unwrap();
    let kb2 = kit_box(kit2.clone(), r.clone(), account.clone()).unwrap();
    assert!(store.has_kit(kb.clone()).unwrap());
    assert!(!store.has_kit(kb2.clone()).unwrap());
    let rotated = store.rotate(vec![], format!("[{new_rec}]")).unwrap();
    store.set_kit(kb2.clone(), NOW).unwrap();
    let h5 = store.commit().unwrap().unwrap();
    assert!(store.has_kit(kb2).unwrap());
    assert_eq!(code(store.set_kit(vec![1; 31], NOW).unwrap_err()), "bad_field");
    let kit_rec = s(&parse_json(rotated.as_bytes()).unwrap().as_array().unwrap()[0]);
    let by_new = Store::open_with_kit(h5.clone(), kit2, r.clone(), account.clone()).unwrap();
    assert!(by_new.read(kit_rec).unwrap().contains("Example"));
    assert!(Store::open_with_kit(h5, kit, r.clone(), account.clone()).is_err());

    // Export and parse ([EXP-1]).
    let stores = format!(r#"[{{"head":{h4},"epochs":[],"items":[{new_rec}]}}]"#);
    let file = export_build(account.clone(), NOW, stores).unwrap();
    let parsed = export_parse(file, account.clone()).unwrap();
    assert!(parsed.contains(r#""created":1800000000"#));
    assert!(export_parse(b"{}".to_vec(), account).is_err());

    // A closed store and device refuse further use ([CLI-3]).
    store.erase();
    assert_eq!(code(store.head().unwrap_err()), "closed");
    dev.erase();
    assert_eq!(code(dev.id().unwrap_err()), "closed");
}

#[test]
fn compare_logs_for_the_instance_check() {
    let id = identity();
    let full = s(&Value::Array(id.log.clone()));
    assert!(id.log.len() >= 2);
    let short = s(&Value::Array(id.log[..id.log.len() - 1].to_vec()));
    assert_eq!(compare_logs(full.clone(), full.clone()).unwrap(), "same");
    assert_eq!(compare_logs(short.clone(), full.clone()).unwrap(), "newer");
    assert_eq!(compare_logs(full.clone(), short).unwrap(), "older");
    assert!(compare_logs("{}".into(), full.clone()).is_err());
    // [RC-6]: the verified state names the current instance by its hash.
    let rc = Rootcard::new("global".into());
    let state = parse_json(rc.verify(full, NOW).unwrap().as_bytes()).unwrap();
    let hash = state
        .as_object()
        .unwrap()
        .get("instance")
        .unwrap()
        .as_object()
        .unwrap()
        .get("hash")
        .unwrap();
    assert!(hash.as_str().is_some_and(|h| !h.is_empty()));
}

#[test]
fn rootcard_api_version_is_the_crates() {
    assert_eq!(rootcard_api_version(), rootcard::binding::API_VERSION);
    assert_eq!(rootcard_api_version(), "v0");
}

#[test]
fn canonical_json_and_bad_input() {
    assert_eq!(
        canonical_json(r#"{ "b": 1, "a": "x\/y" }"#.into()).unwrap(),
        r#"{"a":"x/y","b":1}"#
    );
    assert!(canonical_json("{".into()).is_err());
    assert!(Device::create(vec![1; 31], vec![1; 32], "a".into()).is_err());
    assert_eq!(code(seed_from_value(r#"{"v":2}"#.into()).unwrap_err()), "bad_seed");
    let _ = Map::new();
}

#[test]
fn totp_through_the_binding() {
    // [TOT-1]: a bare secret is normalized; [TOT-2]: RFC 6238 Appendix B, SHA-1 at T = 59 with the HMAC done here.
    let info = totp_parse("jbsw y3dp ehpk 3pxp".into()).unwrap();
    assert!(info.contains(r#""uri":"otpauth://totp/?secret=JBSWY3DPEHPK3PXP""#));
    let uri = "otpauth://totp/RFC:test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8".to_string();
    let counter = totp_counter(uri.clone(), 59).unwrap();
    assert_eq!(counter, 1u64.to_be_bytes());
    assert_eq!(code(totp_code(uri.clone(), vec![0; 3]).unwrap_err()), "bad_totp");
    assert_eq!(totp_secret(uri).unwrap(), b"12345678901234567890");
    assert_eq!(
        code(totp_parse("otpauth://hotp/x?secret=JBSWY3DP".into()).unwrap_err()),
        "bad_totp"
    );
    let made = totp_generate("Shop".into(), "me".into()).unwrap();
    assert_eq!(totp_secret(made).unwrap().len(), 20);
}

#[test]
fn signals_for_direct_sync() {
    let account = identity().state.account;
    let r = seed_generate().unwrap();
    let a = Device::create(r.clone(), vec![1; 32], account.clone()).unwrap();
    let b = Device::create(r, vec![2; 32], account.clone()).unwrap();
    let (a_id, b_id) = (a.id().unwrap(), b.id().unwrap());
    let sid = vec![9u8; 16];
    let msg = a
        .sign_signal(
            account.clone(),
            b_id.clone(),
            sid.clone(),
            "offer".into(),
            "v=0".into(),
            NOW,
        )
        .unwrap();
    let key = format!(
        "ed25519:{}",
        rootcard::encoding::base64url_encode(&a.auth_public().unwrap())
    );
    let peers = format!(r#"{{"{}":"{key}"}}"#, rootcard::encoding::base64url_encode(&a_id));
    let got = verify_signal(msg.clone(), account.clone(), b_id.clone(), NOW + 5, peers.clone()).unwrap();
    let v = parse_json(got.as_bytes()).unwrap();
    let m = v.as_object().unwrap();
    assert_eq!(m.get("kind").unwrap().as_str(), Some("offer"));
    assert_eq!(m.get("sdp").unwrap().as_str(), Some("v=0"));
    // Not for us, too old, from a device we do not trust, or a bad kind.
    assert_eq!(
        code(verify_signal(msg.clone(), account.clone(), a_id, NOW, peers.clone()).unwrap_err()),
        "bad_signal"
    );
    assert_eq!(
        code(verify_signal(msg.clone(), account.clone(), b_id.clone(), NOW + 600, peers).unwrap_err()),
        "bad_signal"
    );
    assert_eq!(
        code(verify_signal(msg, account.clone(), b_id.clone(), NOW, "{}".into()).unwrap_err()),
        "bad_signal"
    );
    assert!(
        a.sign_signal(account, b_id, sid, "hello".into(), String::new(), NOW)
            .is_err()
    );
}

#[test]
fn import_through_the_binding() {
    let csv = b"name,url,username,password\nExample,https://example.com/login,me,pw\n".to_vec();
    let out = import_parse(csv, NOW).unwrap();
    let v = parse_json(out.as_bytes()).unwrap();
    let m = v.as_object().unwrap();
    assert_eq!(m.get("format").unwrap().as_str(), Some("chrome-csv"));
    assert_eq!(m.get("items").unwrap().as_array().unwrap().len(), 1);
    assert!(out.contains("https://example.com"));
    assert_eq!(
        code(import_parse(b"not an export".to_vec(), NOW).unwrap_err()),
        "bad_import"
    );
}

#[test]
fn plaintext_export_through_the_binding() {
    let items = r#"[{"v":1,"type":"login","created":1,"modified":2,"folder":"F","fields":{"title":"Example","username":"me","password":"pw","urls":[{"url":"https://example.com","match":"origin"}]}},{"v":1,"type":"card","created":1,"modified":1,"fields":{"title":"Card"}}]"#;
    let folders = r#"{"F":{"name":"Work"}}"#;
    let json_out = export_plain(items.into(), folders.into(), "bitwarden-json".into()).unwrap();
    assert_eq!((json_out.items, json_out.skipped), (2, 0));
    // rootpass's own import reads it back ([EXP-7]).
    let back = import_parse(json_out.bytes, NOW).unwrap();
    assert!(back.contains("Example") && back.contains("bitwarden-json"));
    let csv = export_plain(items.into(), folders.into(), "bitwarden-csv".into()).unwrap();
    assert_eq!((csv.items, csv.skipped), (1, 1));
    assert!(export_plain(items.into(), folders.into(), "keepass".into()).is_err());
    assert!(export_plain("{}".into(), "{}".into(), "bitwarden-json".into()).is_err());
}
