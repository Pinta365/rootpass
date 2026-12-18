//! The server through its HTTP router, each test naming the rules it exercises.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use rootcard::crypto::ed25519_public;
use rootcard::encoding::base64url_encode;
use rootcard::json::{Map, Value, canonical, parse_json};
use rootcard::keys::{KeyType, format_key};
use rootcard::log::{Home, LogState, VerifyOptions, add_receipt, verify_log};
use rootcard::proof::{ProofBy, prove};
use rootcard::recovery::derive_recovery_keys;
use rootcard::testing::TestRandom;
use rootcard::vault::{Secret, unlock_vault};
use rootpass::device::DeviceKeys;
use rootpass::item::ItemRecord;
use rootpass::store::OpenStore;
use rootpass_server::http::{Request, route};
use rootpass_server::{Config, Server, State};

const ORIGIN: &str = "https://sync.example";
const T0: i64 = 1_800_000_000;
const HOST_SEED: [u8; 32] = [0x42; 32];

struct Who {
    account: String,
    log: Vec<Value>,
    state: LogState,
    seed: [u8; 32],
    rk: [u8; 32],
    vault: Value,
}

fn home() -> Home {
    Home {
        key: ed25519_public(&HOST_SEED),
        url: "https://id.example".into(),
    }
}

/// A new rootcard instance of `who` (rootcard [KT-3]), as after a lost password.
fn next_instance(who: &Who, rng: &mut TestRandom) -> Who {
    let keys = derive_recovery_keys(&who.rk, "global", "Astra");
    let old = unlock_vault(&who.vault, &who.state, &Secret::Recovery(&keys)).unwrap();
    let mut random = |x: &mut [u8]| rng.fill(x);
    let ni = rootcard::account::new_instance(
        &who.state,
        &keys,
        Some(&old),
        None,
        rootcard::account::InstanceMode::Restore,
        &home(),
        T0 - 50,
        &mut random,
    )
    .unwrap();
    let mut event = ni.event;
    add_receipt(&mut event, &HOST_SEED);
    let mut log = who.log.clone();
    log.push(event.into());
    let state = verify_log(&log, &VerifyOptions::new(["global"])).unwrap();
    let u = unlock_vault(&ni.vault, &state, &Secret::Recovery(&keys)).unwrap();
    Who {
        account: who.account.clone(),
        log,
        state,
        seed: *u.contents.account_seed,
        rk: who.rk,
        vault: ni.vault,
    }
}

fn identity(rng: &mut TestRandom) -> Who {
    let rk = rng.bytes::<32>();
    let home = home();
    let mut random = |x: &mut [u8]| rng.fill(x);
    let reg = rootcard::account::register(
        &rk,
        "global",
        "Astra",
        "correct horse battery staple",
        "Laptop",
        &home,
        T0 - 100,
        rootcard::vault::Kdf::MIN,
        &mut random,
    )
    .unwrap();
    let mut log = reg.log.clone();
    let mut inst = log[1].as_object().unwrap().clone();
    add_receipt(&mut inst, &HOST_SEED);
    log[1] = inst.into();
    let state = verify_log(&log, &VerifyOptions::new(["global"])).unwrap();
    let keys = derive_recovery_keys(&rk, "global", "Astra");
    let u = unlock_vault(&reg.vault, &state, &Secret::Recovery(&keys)).unwrap();
    Who {
        account: reg.account,
        log,
        state,
        seed: *u.contents.account_seed,
        rk,
        vault: reg.vault,
    }
}

struct T {
    server: Server,
    rng: TestRandom,
    now: i64,
}

impl T {
    fn new(seed: &[u8]) -> T {
        T {
            server: Server::new(Config::new(ORIGIN), State::default()),
            rng: TestRandom::new(seed),
            now: T0,
        }
    }

    fn call(&mut self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let req = Request {
            method: method.into(),
            path: path.into(),
            bearer: token.map(str::to_string),
            client: "198.51.100.7".into(),
            body: body.map(|b| canonical(&b)).unwrap_or_default(),
        };
        let rng = &mut self.rng;
        let res = route(&mut self.server, &req, self.now, &mut |b| rng.fill(b));
        let v = res
            .body
            .map(|b| parse_json(&b).unwrap())
            .unwrap_or_else(|| Map::new().into());
        (res.status, v)
    }

    fn challenge(&mut self, account: &str) -> [u8; 32] {
        let (s, v) = self.call(
            "POST",
            "/v0/challenge",
            None,
            Some(Map::new().with("account", account).into()),
        );
        assert_eq!(s, 200);
        rootcard::encoding::base64url_decode_fixed(str_of(&v, "challenge")).unwrap()
    }

    fn register(&mut self, who: &Who, dev: &DeviceKeys) -> (u16, Value) {
        let c = self.challenge(&who.account);
        let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, ORIGIN).unwrap();
        self.call(
            "POST",
            "/v0/register",
            None,
            Some(
                Map::new()
                    .with("log", who.log.clone())
                    .with("proof", proof)
                    .with("device", base64url_encode(&dev.id))
                    .with("auth", format_key(KeyType::Ed25519, &dev.auth_public))
                    .into(),
            ),
        )
    }
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.as_object().unwrap().get(k).unwrap().as_str().unwrap()
}

fn code(v: &Value) -> &str {
    str_of(v, "code")
}

fn device(rng: &mut TestRandom, account: &str) -> (DeviceKeys, [u8; 32]) {
    let r = rng.bytes::<32>();
    let d = rng.bytes::<32>();
    (DeviceKeys::new_device(&r, &d, account, rng).unwrap(), r)
}

fn item(title: &str) -> Value {
    Map::new()
        .with("v", 1i64)
        .with("type", "note")
        .with("created", T0)
        .with("modified", T0)
        .with("fields", Map::new().with("title", title))
        .into()
}

fn put_body(store: &OpenStore, records: &[ItemRecord]) -> Value {
    let present: Vec<Value> = store.body().items.keys().map(|k| k.as_str().into()).collect();
    Map::new()
        .with("head", parse_json(&store.head().to_bytes()).unwrap())
        .with("present", present)
        .with(
            "records",
            records.iter().map(|r| r.to_map().into()).collect::<Vec<Value>>(),
        )
        .into()
}

/// [SRV-3] [SRV-4] [SRV-5] [SRV-12]: first sign-in with a rootcard proof, later sign-ins with the device key, and what
/// is refused.
#[test]
fn sign_in() {
    let mut t = T::new(b"server-sign-in");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (s, v) = t.register(&who, &dev);
    assert_eq!(s, 200, "{v:?}");
    let token = str_of(&v, "token").to_string();
    let (s, v) = t.call("GET", "/v0/devices", Some(&token), None);
    assert_eq!(s, 200);
    assert_eq!(
        v.as_object().unwrap().get("devices").unwrap().as_array().unwrap().len(),
        1
    );

    // A proof for another recipient ([PRF-3]) or a reused challenge is refused.
    let c = t.challenge(&who.account);
    let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, "https://evil.example").unwrap();
    let body: Value = Map::new()
        .with("log", who.log.clone())
        .with("proof", proof)
        .with("device", base64url_encode(&dev.id))
        .with("auth", format_key(KeyType::Ed25519, &dev.auth_public))
        .into();
    let (s, v) = t.call("POST", "/v0/register", None, Some(body.clone()));
    assert_eq!((s, code(&v)), (400, "wrong_recipient"));
    let (s, v) = t.call("POST", "/v0/register", None, Some(body));
    assert_eq!((s, code(&v)), (401, "unauthorized"));

    // [SRV-5] login with the device's auth key.
    let nonce = t.challenge(&who.account);
    let sig = dev.sign(&rootpass::server::login_input(&who.account, &dev.id, &nonce, ORIGIN));
    let login: Value = Map::new()
        .with("account", who.account.as_str())
        .with("device", base64url_encode(&dev.id))
        .with("nonce", base64url_encode(&nonce))
        .with("sig", base64url_encode(&sig))
        .into();
    let (s, v) = t.call("POST", "/v0/login", None, Some(login.clone()));
    assert_eq!(s, 200, "{v:?}");
    let token2 = str_of(&v, "token").to_string();
    // The nonce is single use.
    let (s, _) = t.call("POST", "/v0/login", None, Some(login));
    assert_eq!(s, 401);
    // A signature for another server's url is refused.
    let nonce = t.challenge(&who.account);
    let sig = dev.sign(&rootpass::server::login_input(
        &who.account,
        &dev.id,
        &nonce,
        "https://other.example",
    ));
    let (s, _) = t.call(
        "POST",
        "/v0/login",
        None,
        Some(
            Map::new()
                .with("account", who.account.as_str())
                .with("device", base64url_encode(&dev.id))
                .with("nonce", base64url_encode(&nonce))
                .with("sig", base64url_encode(&sig))
                .into(),
        ),
    );
    assert_eq!(s, 401);

    // [SRV-12] logout ends one session; sessions expire.
    let (s, _) = t.call("POST", "/v0/logout", Some(&token2), Some(Map::new().into()));
    assert_eq!(s, 200);
    assert_eq!(t.call("GET", "/v0/stores", Some(&token2), None).0, 401);
    assert_eq!(t.call("GET", "/v0/stores", Some(&token), None).0, 200);
    t.now += rootpass_server::SESSION_SECONDS;
    assert_eq!(t.call("GET", "/v0/stores", Some(&token), None).0, 401);
    // No token at all.
    assert_eq!(t.call("GET", "/v0/stores", None, None).0, 401);
    // A challenge expires after 60 s.
    let c = t.challenge(&who.account);
    t.now += 61;
    let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, ORIGIN).unwrap();
    let (s, _) = t.call(
        "POST",
        "/v0/register",
        None,
        Some(
            Map::new()
                .with("log", who.log.clone())
                .with("proof", proof)
                .with("device", base64url_encode(&dev.id))
                .with("auth", format_key(KeyType::Ed25519, &dev.auth_public))
                .into(),
        ),
    );
    assert_eq!(s, 401);
}

/// [SRV-6] [SRV-7] [SRV-14] [SRV-9]: storing heads and records, refusing stale and forked heads, and deleting.
#[test]
fn storage() {
    let mut t = T::new(b"server-storage");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();

    let mut store = OpenStore::create(&who.account, "Personal", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let sid = base64url_encode(&store.head().store);
    let path = format!("/v0/stores/{sid}");
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &[])));
    assert_eq!(s, 200, "{v:?}");

    // A new head with two items.
    let a = store.put_item(None, &item("a"), &mut t.rng).unwrap();
    let b = store.put_item(None, &item("b"), &mut t.rng).unwrap();
    store.commit(&mut t.rng).unwrap();
    let rev2 = store.head().to_bytes();
    let (s, v) = t.call(
        "PUT",
        &path,
        Some(&token),
        Some(put_body(&store, &[a.clone(), b.clone()])),
    );
    assert_eq!(s, 200, "{v:?}");

    // A head that lists a record nobody sent → incomplete.
    let c = store.put_item(None, &item("c"), &mut t.rng).unwrap();
    store.commit(&mut t.rng).unwrap();
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &[])));
    assert_eq!((s, code(&v)), (400, "incomplete"));
    // A record of another store → bad_item.
    let mut wrong = c.clone();
    wrong.store = [9; 16];
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &[wrong])));
    assert_eq!((s, code(&v)), (400, "bad_item"));
    let (s, _) = t.call(
        "PUT",
        &path,
        Some(&token),
        Some(put_body(&store, std::slice::from_ref(&c))),
    );
    assert_eq!(s, 200);

    // [SRV-7] removing an item drops its record.
    store.remove_item(&a.id);
    store.commit(&mut t.rng).unwrap();
    let (s, _) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &[])));
    assert_eq!(s, 200);
    let (s, v) = t.call("GET", &path, Some(&token), None);
    assert_eq!(s, 200);
    let got = v.as_object().unwrap();
    assert_eq!(got.get("records").unwrap().as_array().unwrap().len(), 2);
    assert_eq!(got.get("head").unwrap(), &parse_json(&store.head().to_bytes()).unwrap());

    // [SRV-14] an older head is answered with stale and the stored head.
    let old: Value = Map::new()
        .with("head", parse_json(&rev2).unwrap())
        .with("present", Vec::<Value>::new())
        .with("records", Vec::<Value>::new())
        .into();
    let (s, v) = t.call("PUT", &path, Some(&token), Some(old));
    assert_eq!((s, code(&v)), (409, "stale"));
    assert_eq!(
        v.as_object().unwrap().get("head").unwrap(),
        &parse_json(&store.head().to_bytes()).unwrap()
    );

    // Another store's head at this store's path → store_mismatch; a store first uploaded after offline changes is
    // accepted at a later rev.
    let mut other = OpenStore::create(&who.account, "Other", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&other, &[])));
    assert_eq!((s, code(&v)), (400, "store_mismatch"));
    other.rename("Other 2").unwrap();
    other.commit(&mut t.rng).unwrap();
    let opath = format!("/v0/stores/{}", base64url_encode(&other.head().store));
    let (s, v) = t.call("PUT", &opath, Some(&token), Some(put_body(&other, &[])));
    assert_eq!(s, 200, "{v:?}");

    // [SRV-9] delete needs the head key's signature over the current rev.
    let sig = store.delete_request();
    let stale: Value = Map::new()
        .with("rev", (store.head().rev - 1) as i64)
        .with("sig", base64url_encode(&sig))
        .into();
    let (s, _) = t.call("POST", &format!("{path}/delete"), Some(&token), Some(stale));
    assert_eq!(s, 409);
    let ok: Value = Map::new()
        .with("rev", store.head().rev as i64)
        .with("sig", base64url_encode(&sig))
        .into();
    let (s, _) = t.call("POST", &format!("{path}/delete"), Some(&token), Some(ok));
    assert_eq!(s, 200);
    assert_eq!(t.call("GET", &path, Some(&token), None).0, 404);

    // The durable state survives a round trip.
    let saved = t.server.state.to_value();
    let loaded = State::from_value(&saved).unwrap();
    assert_eq!(canonical(&loaded.to_value()), canonical(&saved));
}

/// [ROT-4] [SRV-6]: after a rotation the server keeps the epoch record, and a device that missed it can follow.
#[test]
fn rotation() {
    let mut t = T::new(b"server-rotation");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let mut store = OpenStore::create(&who.account, "Personal", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let path = format!("/v0/stores/{}", base64url_encode(&store.head().store));
    let a = store.put_item(None, &item("a"), &mut t.rng).unwrap();
    store.commit(&mut t.rng).unwrap();
    assert_eq!(
        t.call(
            "PUT",
            &path,
            Some(&token),
            Some(put_body(&store, std::slice::from_ref(&a)))
        )
        .0,
        200
    );
    let recs = store.rotate(&[], &[a], &mut t.rng).unwrap();
    store.commit(&mut t.rng).unwrap();
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &recs)));
    assert_eq!(s, 200, "{v:?}");
    let (_, v) = t.call("GET", &path, Some(&token), None);
    let epochs = v.as_object().unwrap().get("epochs").unwrap().as_array().unwrap();
    assert_eq!(epochs.len(), 1);
    assert_eq!(rootpass::head::EpochRecord::from_value(&epochs[0]).unwrap().epoch, 2);
}

/// [SRV-8]: a mailbox holds one message for 10 minutes, per identity, and is emptied when read.
#[test]
fn mailbox() {
    let mut t = T::new(b"server-mailbox");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let name = base64url_encode(&[7u8; 32]);
    let path = format!("/v0/mailbox/{name}");
    let msg: Value = Map::new().with("msg", base64url_encode(b"request")).into();
    assert_eq!(t.call("PUT", &path, Some(&token), Some(msg.clone())).0, 200);
    let (s, v) = t.call("GET", &path, Some(&token), None);
    assert_eq!((s, str_of(&v, "msg")), (200, base64url_encode(b"request").as_str()));
    assert_eq!(t.call("GET", &path, Some(&token), None).0, 404);
    assert_eq!(t.call("PUT", &path, Some(&token), Some(msg)).0, 200);
    t.now += rootpass_server::MAILBOX_SECONDS;
    assert_eq!(t.call("GET", &path, Some(&token), None).0, 404);
    let big: Value = Map::new().with("msg", base64url_encode(&[0u8; 4097])).into();
    assert_eq!(t.call("PUT", &path, Some(&token), Some(big)).0, 413);
}

/// [SRV-10]: sign-in endpoints are rate limited per identity and per address.
#[test]
fn rate_limits() {
    let mut t = T::new(b"server-rates");
    let who = identity(&mut t.rng);
    let body: Value = Map::new().with("account", who.account.as_str()).into();
    for _ in 0..rootpass_server::RATE_LIMIT {
        assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    }
    let (s, v) = t.call("POST", "/v0/challenge", None, Some(body.clone()));
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    t.now += rootpass_server::RATE_WINDOW;
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body)).0, 200);
}

/// [SRV-4] [SRV-9]: removing a device ends its sessions; forgetting needs a fresh proof and deletes everything.
#[test]
fn devices_and_forget() {
    let mut t = T::new(b"server-forget");
    let who = identity(&mut t.rng);
    let (a, _) = device(&mut t.rng, &who.account);
    let (b, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &a);
    let ta = str_of(&v, "token").to_string();
    let (_, v) = t.register(&who, &b);
    let tb = str_of(&v, "token").to_string();
    let (s, _) = t.call(
        "POST",
        &format!("/v0/devices/{}/remove", base64url_encode(&b.id)),
        Some(&ta),
        Some(Map::new().into()),
    );
    assert_eq!(s, 200);
    assert_eq!(t.call("GET", "/v0/stores", Some(&tb), None).0, 401);

    let c = t.challenge(&who.account);
    let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, ORIGIN).unwrap();
    let body: Value = Map::new().with("log", who.log.clone()).with("proof", proof).into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&ta), Some(body)).0, 200);
    assert!(t.server.state.identities.is_empty());
    assert_eq!(t.call("GET", "/v0/stores", Some(&ta), None).0, 401);
}

/// [SRV-4] [VER-4]: a newer rootcard instance ends every registration and session; an older log than the server's
/// does not bring the old instance back.
#[test]
fn new_instance_drops_devices() {
    let mut t = T::new(b"server-instance");
    let who = identity(&mut t.rng);
    let (a, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &a);
    let ta = str_of(&v, "token").to_string();
    let who2 = next_instance(&who, &mut t.rng);
    let (b, _) = device(&mut t.rng, &who.account);
    let (s, v) = t.register(&who2, &b);
    assert_eq!(s, 200, "{v:?}");
    assert_eq!(t.call("GET", "/v0/stores", Some(&ta), None).0, 401);
    let tb = str_of(&v, "token").to_string();
    let (_, v) = t.call("GET", "/v0/devices", Some(&tb), None);
    assert_eq!(
        v.as_object().unwrap().get("devices").unwrap().as_array().unwrap().len(),
        1
    );
    // A proof by the old instance's key, with the old log, is checked against the newest log → stale_version.
    let (s, v) = t.register(&who, &a);
    assert_eq!((s, code(&v)), (400, "stale_version"));
}
