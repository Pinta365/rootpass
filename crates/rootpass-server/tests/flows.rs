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
use rootpass::kit;
use rootpass::server::{self, Registrar};
use rootpass::store::{NewDevice, OpenStore};
use rootpass_server::http::{Request, route};
use rootpass_server::{Config, Limit, Server, State};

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
    client: String,
    /// The `Origin` header of the requests, if any ([SRV-27]).
    origin: Option<String>,
}

impl T {
    fn new(seed: &[u8]) -> T {
        T {
            server: Server::new(Config::new(ORIGIN), State::default()),
            rng: TestRandom::new(seed),
            now: T0,
            client: "198.51.100.7".into(),
            origin: None,
        }
    }

    fn call(&mut self, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let req = Request {
            method: method.into(),
            path: path.into(),
            bearer: token.map(str::to_string),
            client: self.client.clone(),
            origin: self.origin.clone(),
            body: body.map(|b| canonical(&b)).unwrap_or_default(),
            announced: None,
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
        self.register_with(who, dev, &c)
    }

    /// Register with a challenge issued before.
    fn register_with(&mut self, who: &Who, dev: &DeviceKeys, c: &[u8; 32]) -> (u16, Value) {
        let proof = prove(&who.state, ProofBy::Account, &who.seed, c, ORIGIN).unwrap();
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

    // [SRV-6] [SRV-16]: a rotated store uploaded to a server that lacks it (after direct sync) needs its epoch
    // records chained from epoch 2; without them, or with a broken chain, it is refused.
    let recs2 = store.rotate(&[], &recs, &mut t.rng).unwrap();
    store.commit(&mut t.rng).unwrap();
    let mut fresh = T::new(b"server-rotation-again");
    let (_, v) = fresh.register(&who, &dev);
    let token2 = str_of(&v, "token").to_string();
    let e2 = epochs[0].clone();
    let body = |epochs: Vec<Value>| {
        let mut m = put_body(&store, &recs2).as_object().unwrap().clone();
        m.insert("epochs", epochs.into());
        Value::from(m)
    };
    let (s, v) = fresh.call("PUT", &path, Some(&token2), Some(put_body(&store, &recs2)));
    assert_eq!((s, code(&v)), (400, "bad_rotation"));
    let mut broken = e2.as_object().unwrap().clone();
    broken.insert("sig", base64url_encode(&[1u8; 64]).into());
    let (s, v) = fresh.call("PUT", &path, Some(&token2), Some(body(vec![broken.into()])));
    assert_eq!((s, code(&v)), (400, "bad_rotation"));
    let (s, v) = fresh.call("PUT", &path, Some(&token2), Some(body(vec![e2])));
    assert_eq!(s, 200, "{v:?}");
    let (_, v) = fresh.call("GET", &path, Some(&token2), None);
    assert_eq!(
        v.as_object().unwrap().get("epochs").unwrap().as_array().unwrap().len(),
        2
    );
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

/// [SRV-8] (review C2): the first message in a mailbox stays until it is read or expires; another one under the same
/// name is refused, with or without a session, and the same one again is accepted.
#[test]
fn mailbox_first_write_wins() {
    let mut t = T::new(b"server-mailbox-first");
    let account = rootpass::account::generate(&mut t.rng);
    let (a, _) = device(&mut t.rng, &account);
    let (s, v) = register_password(&mut t, Registrar::Device, &account, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let token = str_of(&v, "token").to_string();
    let name = base64url_encode(&[9u8; 32]);
    let open = format!("/v0/accounts/{account}/mailbox/{name}");
    let msg = |b: &[u8]| -> Value { Map::new().with("msg", base64url_encode(b)).into() };
    assert_eq!(t.call("PUT", &open, None, Some(msg(b"applicant"))).0, 200);
    assert_eq!(t.call("PUT", &open, None, Some(msg(b"applicant"))).0, 200);
    let (s, v) = t.call("PUT", &open, None, Some(msg(b"someone else")));
    assert_eq!((s, code(&v)), (409, "taken"));
    let with_session = format!("/v0/mailbox/{name}");
    assert_eq!(
        t.call("PUT", &with_session, Some(&token), Some(msg(b"someone else"))).0,
        409
    );
    let (s, v) = t.call("GET", &with_session, Some(&token), None);
    assert_eq!((s, str_of(&v, "msg")), (200, base64url_encode(b"applicant").as_str()));
    // Read or expired, the name is free again.
    assert_eq!(t.call("PUT", &open, None, Some(msg(b"next"))).0, 200);
    t.now += rootpass_server::MAILBOX_SECONDS;
    assert_eq!(t.call("PUT", &open, None, Some(msg(b"after"))).0, 200);
}

/// Review S5: an identity's sessions hold at most `MAX_MAILBOXES` at once; one held is replaced, an expired one does
/// not count.
#[test]
fn mailbox_cap() {
    let mut t = T::new(b"server-mailbox-cap");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let msg: Value = Map::new().with("msg", base64url_encode(b"request")).into();
    let path = |i: u8| format!("/v0/mailbox/{}", base64url_encode(&[i; 32]));
    for i in 0..rootpass_server::MAX_MAILBOXES as u8 {
        assert_eq!(t.call("PUT", &path(i), Some(&token), Some(msg.clone())).0, 200);
    }
    let (s, v) = t.call("PUT", &path(100), Some(&token), Some(msg.clone()));
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    assert_eq!(t.call("PUT", &path(0), Some(&token), Some(msg.clone())).0, 200);
    assert_eq!(t.call("GET", &path(1), Some(&token), None).0, 200);
    assert_eq!(t.call("PUT", &path(100), Some(&token), Some(msg.clone())).0, 200);
    t.now += rootpass_server::MAILBOX_SECONDS;
    assert_eq!(t.call("PUT", &path(101), Some(&token), Some(msg)).0, 200);
}

/// Review S5: a rootcard identity registers at most `MAX_DEVICES`; a device already registered signs in again.
#[test]
fn rootcard_device_cap() {
    let mut t = T::new(b"server-device-cap");
    let who = identity(&mut t.rng);
    let mut first = None;
    for i in 0..rootpass_server::MAX_DEVICES {
        let (dev, _) = device(&mut t.rng, &who.account);
        assert_eq!(t.register(&who, &dev).0, 200);
        if i == 0 {
            first = Some(dev);
        }
        t.now += 5; // two sign-in requests each, under the per-address rate limit
    }
    let (extra, _) = device(&mut t.rng, &who.account);
    let (s, v) = t.register(&who, &extra);
    assert_eq!((s, code(&v)), (507, "quota"));
    assert_eq!(t.register(&who, &first.unwrap()).0, 200);
}

/// [SRV-10]: sign-in endpoints are rate limited per address, and an identity is not charged for requests that prove
/// nothing: one address that floods an account id's challenges does not stop the owner from signing in (review S1).
#[test]
fn rate_limits() {
    let mut t = T::new(b"server-rates");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let body: Value = Map::new().with("account", who.account.as_str()).into();
    t.client = "203.0.113.66".into();
    for _ in 0..rootpass_server::RATE_LIMIT {
        assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    }
    let (s, v) = t.call("POST", "/v0/challenge", None, Some(body.clone()));
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    // The same address is refused on every sign-in endpoint, a mailbox without a session included.
    let open = format!("/v0/accounts/{}/mailbox/{}", who.account, base64url_encode(&[7u8; 32]));
    assert_eq!(t.call("PUT", &open, None, Some(Map::new().into())).0, 429);
    assert_eq!(t.call("POST", "/v0/login", None, Some(Map::new().into())).0, 429);
    // The owner, from another address, signs in in the same minute.
    t.client = "198.51.100.7".into();
    let (s, v) = t.register(&who, &dev);
    assert_eq!(s, 200, "{v:?}");
    let nonce = t.challenge(&who.account);
    let sig = dev.sign(&server::login_input(&who.account, &dev.id, &nonce, ORIGIN));
    let login: Value = Map::new()
        .with("account", who.account.as_str())
        .with("device", base64url_encode(&dev.id))
        .with("nonce", base64url_encode(&nonce))
        .with("sig", base64url_encode(&sig))
        .into();
    assert_eq!(t.call("POST", "/v0/login", None, Some(login)).0, 200);
    // The flooding address gets in again in the next window.
    t.client = "203.0.113.66".into();
    t.now += rootpass_server::RATE_WINDOW;
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body)).0, 200);
}

/// [SRV-10]: only the method an endpoint handles is counted, so what a browser loads as an image or follows as a link
/// (a `GET`) takes nothing from the address's sign-ins (review of 2026-12-24, S1).
#[test]
fn a_get_is_not_counted_against_the_sign_in_limit() {
    let mut t = T::new(b"server-rate-get");
    let who = identity(&mut t.rng);
    let body: Value = Map::new().with("account", who.account.as_str()).into();
    let open = format!("/v0/accounts/{}/mailbox/{}", who.account, base64url_encode(&[7u8; 32]));
    for _ in 0..rootpass_server::RATE_LIMIT + 5 {
        for path in [
            "/v0/challenge",
            "/v0/login",
            "/v0/register",
            "/v0/forget",
            open.as_str(),
        ] {
            let (s, v) = t.call("GET", path, None, None);
            assert!(s == 404 || s == 401, "{path}: {s} {v:?}");
        }
    }
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    // The methods that are handled still count, each of them.
    for _ in 1..rootpass_server::RATE_LIMIT {
        assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    }
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 429);
    assert_eq!(t.call("PUT", &open, None, Some(Map::new().into())).0, 429);
    assert_eq!(t.call("POST", "/v0/forget", None, Some(Map::new().into())).0, 429);
}

/// [SRV-27]: a request from a web page is refused before it is counted or handled, and the answer carries no CORS
/// header; an extension's origin and a request without `Origin` are served as before (review of 2026-12-24, S1).
#[test]
fn requests_from_web_pages_are_refused() {
    let mut t = T::new(b"server-web-origin");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let body: Value = Map::new().with("account", who.account.as_str()).into();
    let ask = |t: &mut T, method: &str, origin: Option<&str>| {
        let req = Request {
            method: method.into(),
            path: "/v0/challenge".into(),
            bearer: None,
            client: t.client.clone(),
            origin: origin.map(str::to_string),
            body: canonical(&body),
            announced: None,
        };
        let rng = &mut t.rng;
        route(&mut t.server, &req, t.now, &mut |x| rng.fill(x))
    };
    let cors = |r: &rootpass_server::http::Response| r.headers.iter().any(|(k, _)| k.starts_with("Access-Control-"));
    // Reject: a site, a site over http, a page without an origin of its own, in any case, and the preflight too.
    for origin in [
        "https://evil.example",
        "http://127.0.0.1:8080",
        "null",
        "HTTPS://EVIL.EXAMPLE",
        " https://evil.example",
    ] {
        for method in ["POST", "GET", "OPTIONS"] {
            let r = ask(&mut t, method, Some(origin));
            assert_eq!(r.status, 403, "{method} from {origin}");
            assert_eq!(code(&parse_json(&r.body.clone().unwrap()).unwrap()), "web_origin");
            assert!(!cors(&r), "{method} from {origin} is answered without CORS headers");
            assert!(!r.changed);
        }
    }
    // More of them than the limit of the address: none was counted.
    for _ in 0..rootpass_server::RATE_LIMIT * 2 {
        assert_eq!(ask(&mut t, "POST", Some("https://evil.example")).status, 403);
    }
    // Accept: the extension in Chrome and Edge, in Firefox, and a client that sends no Origin (the Android app).
    for origin in [
        Some("chrome-extension://acopaaadbgidpgfkfaneiiplmgnmlbnb"),
        Some("moz-extension://0d2c1ad5-4d8a-4e31-9a6b-0b7f6a3c1e55"),
        None,
    ] {
        let r = ask(&mut t, "POST", origin);
        assert_eq!(r.status, 200, "{origin:?}");
        assert!(cors(&r));
        assert_eq!(ask(&mut t, "OPTIONS", origin).status, 204);
    }
    // With a session too: a page that got hold of a token is still refused.
    let (s, v) = t.register(&who, &dev);
    assert_eq!(s, 200, "{v:?}");
    let token = v
        .as_object()
        .unwrap()
        .get("token")
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(t.call("GET", "/v0/stores", Some(&token), None).0, 200);
    t.origin = Some("https://evil.example".into());
    let (s, v) = t.call("GET", "/v0/stores", Some(&token), None);
    assert_eq!((s, code(&v)), (403, "web_origin"));
}

/// [SRV-10]: the operator may set another per-address limit.
#[test]
fn rate_limit_is_configurable() {
    let mut t = T::new(b"server-rate-config");
    t.server.config.rate_limit = 2;
    let who = identity(&mut t.rng);
    let body: Value = Map::new().with("account", who.account.as_str()).into();
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body.clone())).0, 200);
    assert_eq!(t.call("POST", "/v0/challenge", None, Some(body)).0, 429);
}

/// Review S3: a sign-in names an account id of the right form before anything is kept for it, and a long client
/// string is cut before it becomes a rate key.
#[test]
fn unauthenticated_keys_are_bounded() {
    let mut t = T::new(b"server-keys");
    let long = "x".repeat(10_000);
    let login: Value = Map::new()
        .with("account", long.as_str())
        .with("device", base64url_encode(&[1u8; 16]))
        .with("nonce", base64url_encode(&[2u8; 32]))
        .with("sig", base64url_encode(&[3u8; 64]))
        .into();
    t.client = "y".repeat(10_000);
    let (s, v) = t.call("POST", "/v0/login", None, Some(login));
    assert_eq!((s, code(&v)), (400, "bad_field"));
    assert!(t.server.state.rates.keys().all(|k| k.len() <= 64 + "client:".len()));
    assert!(t.server.state.rates.keys().all(|k| !k.contains("xxxx")));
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

    // Review S7: a proof for another identity is refused before it touches that identity.
    let other = identity(&mut t.rng);
    let (c_dev, _) = device(&mut t.rng, &other.account);
    assert_eq!(t.register(&other, &c_dev).0, 200);
    let other2 = next_instance(&other, &mut t.rng);
    let c = t.challenge(&other.account);
    let proof = prove(&other2.state, ProofBy::Account, &other2.seed, &c, ORIGIN).unwrap();
    let body: Value = Map::new().with("log", other2.log.clone()).with("proof", proof).into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&ta), Some(body)).0, 401);
    assert_eq!(t.server.state.identities[&other.account].log, other.log);
    assert!(t.server.state.identities.contains_key(&who.account));

    let c = t.challenge(&who.account);
    let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, ORIGIN).unwrap();
    let body: Value = Map::new().with("log", who.log.clone()).with("proof", proof).into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&ta), Some(body)).0, 200);
    assert!(!t.server.state.identities.contains_key(&who.account));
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

/// [SRV-16]: the sync mode; `direct` needs an empty identity and then refuses head writes; it survives a restart and
/// a state file without a mode loads as `copy`.
#[test]
fn direct_mode() {
    let mut t = T::new(b"server-direct");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let (s, v) = t.call("GET", "/v0/settings", Some(&token), None);
    assert_eq!((s, str_of(&v, "mode")), (200, "copy"));
    let direct: Value = Map::new().with("mode", "direct").into();
    let copy: Value = Map::new().with("mode", "copy").into();
    let (s, v) = t.call("PUT", "/v0/settings", Some(&token), Some(direct.clone()));
    assert_eq!((s, str_of(&v, "mode")), (200, "direct"));
    let bad: Value = Map::new().with("mode", "relay").into();
    assert_eq!(t.call("PUT", "/v0/settings", Some(&token), Some(bad)).0, 400);
    assert_eq!(t.call("GET", "/v0/settings", None, None).0, 401);

    let store = OpenStore::create(&who.account, "Personal", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let path = format!("/v0/stores/{}", base64url_encode(&store.head().store));
    let (s, v) = t.call("PUT", &path, Some(&token), Some(put_body(&store, &[])));
    assert_eq!((s, code(&v)), (409, "direct"));
    assert!(t.server.state.identities[&who.account].stores.is_empty());

    // The mode is durable; a file from before [SRV-16] means copy.
    let saved = t.server.state.to_value();
    let loaded = State::from_value(&saved).unwrap();
    assert_eq!(loaded.identities[&who.account].mode, rootpass_server::Mode::Direct);
    let text = String::from_utf8(canonical(&saved))
        .unwrap()
        .replace(",\"mode\":\"direct\"", "");
    let old = State::from_value(&parse_json(text.as_bytes()).unwrap()).unwrap();
    assert_eq!(old.identities[&who.account].mode, rootpass_server::Mode::Copy);

    // Back to copy, upload, and direct is refused while a store is held.
    assert_eq!(t.call("PUT", "/v0/settings", Some(&token), Some(copy)).0, 200);
    assert_eq!(t.call("PUT", &path, Some(&token), Some(put_body(&store, &[]))).0, 200);
    let (s, v) = t.call("PUT", "/v0/settings", Some(&token), Some(direct));
    assert_eq!((s, code(&v)), (409, "not_empty"));
}

/// [SRV-17] [SRV-18]: signals between registered devices of one identity, held briefly and handed out once; the
/// operator's ICE servers.
#[test]
fn signals() {
    let mut t = T::new(b"server-signals");
    t.server.config.ice = vec![Map::new().with("urls", "stun:stun.example:3478").into()];
    let who = identity(&mut t.rng);
    let (a, _) = device(&mut t.rng, &who.account);
    let (b, _) = device(&mut t.rng, &who.account);
    let (stranger, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &a);
    let ta = str_of(&v, "token").to_string();
    let (_, v) = t.register(&who, &b);
    let tb = str_of(&v, "token").to_string();
    let to_b = format!("/v0/signals/{}", base64url_encode(&b.id));
    let msg = |m: &[u8]| -> Value { Map::new().with("msg", base64url_encode(m)).into() };

    assert_eq!(t.call("POST", &to_b, Some(&ta), Some(msg(b"offer"))).0, 200);
    let (s, v) = t.call("GET", "/v0/signals", Some(&tb), None);
    assert_eq!(s, 200);
    let list = v.as_object().unwrap().get("signals").unwrap().as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(str_of(&list[0], "from"), base64url_encode(&a.id));
    assert_eq!(str_of(&list[0], "msg"), base64url_encode(b"offer"));
    // Handed out once; nothing for the sender.
    let (_, v) = t.call("GET", "/v0/signals", Some(&tb), None);
    assert!(
        v.as_object()
            .unwrap()
            .get("signals")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (_, v) = t.call("GET", "/v0/signals", Some(&ta), None);
    assert!(
        v.as_object()
            .unwrap()
            .get("signals")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Not to oneself, not to an unregistered device, not too large, not unlimited, not without a session.
    let to_a = format!("/v0/signals/{}", base64url_encode(&a.id));
    assert_eq!(t.call("POST", &to_a, Some(&ta), Some(msg(b"x"))).0, 404);
    let to_stranger = format!("/v0/signals/{}", base64url_encode(&stranger.id));
    assert_eq!(t.call("POST", &to_stranger, Some(&ta), Some(msg(b"x"))).0, 404);
    let big = vec![0u8; rootpass::peer::SIGNAL_LIMIT + 1];
    assert_eq!(t.call("POST", &to_b, Some(&ta), Some(msg(&big))).0, 413);
    assert_eq!(t.call("POST", &to_b, None, Some(msg(b"x"))).0, 401);
    for _ in 0..rootpass_server::SIGNAL_QUEUE {
        assert_eq!(t.call("POST", &to_b, Some(&ta), Some(msg(b"x"))).0, 200);
    }
    let (s, v) = t.call("POST", &to_b, Some(&ta), Some(msg(b"x")));
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    // Expired signals are gone; signals are never written to the state file.
    assert!(
        !String::from_utf8(canonical(&t.server.state.to_value()))
            .unwrap()
            .contains("signals")
    );
    t.now += rootpass_server::SIGNAL_SECONDS;
    let (_, v) = t.call("GET", "/v0/signals", Some(&tb), None);
    assert!(
        v.as_object()
            .unwrap()
            .get("signals")
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );

    // A removed device loses its queue.
    assert_eq!(t.call("POST", &to_b, Some(&ta), Some(msg(b"x"))).0, 200);
    let remove = format!("/v0/devices/{}/remove", base64url_encode(&b.id));
    assert_eq!(t.call("POST", &remove, Some(&ta), Some(Map::new().into())).0, 200);
    assert!(t.server.state.signals.is_empty());

    let (s, v) = t.call("GET", "/v0/ice", Some(&ta), None);
    assert_eq!(s, 200);
    let servers = v.as_object().unwrap().get("servers").unwrap().as_array().unwrap();
    assert_eq!(str_of(&servers[0], "urls"), "stun:stun.example:3478");
    assert_eq!(t.call("GET", "/v0/ice", None, None).0, 401);
}

/// [SRV-19]: the server names the identities a request touched, each identity's file loads on its own, the files
/// together give the whole state back, and a forgotten identity is named so that its file goes.
#[test]
fn per_identity_files() {
    let mut t = T::new(b"server-per-identity");
    let one = identity(&mut t.rng);
    let two = identity(&mut t.rng);
    let (d1, _) = device(&mut t.rng, &one.account);
    let (d2, _) = device(&mut t.rng, &two.account);
    let (_, v) = t.register(&one, &d1);
    let token = str_of(&v, "token").to_string();
    t.register(&two, &d2);
    let mut touched = t.server.take_touched();
    touched.sort();
    let mut both = vec![one.account.clone(), two.account.clone()];
    both.sort();
    assert_eq!(touched, both);
    assert!(t.server.take_touched().is_empty());

    // A store write touches only its own identity.
    let store = OpenStore::create(&one.account, "Personal", &d1, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let path = format!("/v0/stores/{}", base64url_encode(&store.head().store));
    assert_eq!(t.call("PUT", &path, Some(&token), Some(put_body(&store, &[]))).0, 200);
    assert_eq!(t.server.take_touched(), vec![one.account.clone()]);

    // The files of each identity add up to the whole state; a duplicate is refused.
    let mut merged = State::default();
    for account in &both {
        let file = t.server.state.identity_value(account).unwrap();
        let alone = State::from_value(&file).unwrap();
        assert_eq!(alone.identities.len(), 1);
        merged.merge_value(&file).unwrap();
    }
    assert_eq!(canonical(&merged.to_value()), canonical(&t.server.state.to_value()));
    let again = t.server.state.identity_value(&one.account).unwrap();
    assert!(merged.merge_value(&again).is_err());
    assert!(t.server.state.identity_value("nobody").is_none());

    // Forgetting names the identity, which then has no file.
    let c = t.challenge(&one.account);
    let proof = prove(&one.state, ProofBy::Account, &one.seed, &c, ORIGIN).unwrap();
    let body: Value = Map::new().with("log", one.log.clone()).with("proof", proof).into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&token), Some(body)).0, 200);
    assert!(t.server.take_touched().contains(&one.account));
    assert!(t.server.state.identity_value(&one.account).is_none());
}

/// [SRV-10] [SRV-15]: the operator's quotas on stores and bytes are answered with 507 `quota`.
#[test]
fn quotas() {
    let mut t = T::new(b"server-quotas");
    t.server.config.max_stores = 1;
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let put = |t: &mut T, store: &OpenStore, records: &[ItemRecord]| {
        let path = format!("/v0/stores/{}", base64url_encode(&store.head().store));
        t.call("PUT", &path, Some(&token), Some(put_body(store, records)))
    };
    let mut first = OpenStore::create(&who.account, "One", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    assert_eq!(put(&mut t, &first, &[]).0, 200);
    let second = OpenStore::create(&who.account, "Two", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let (s, v) = put(&mut t, &second, &[]);
    assert_eq!((s, code(&v)), (507, "quota"));

    // Bytes: a head with an item that does not fit is refused, and the stored head stays.
    t.server.config.max_bytes = 24 * 1024;
    let stored = parse_json(&first.head().to_bytes()).unwrap();
    let big = first.put_item(None, &item(&"x".repeat(8000)), &mut t.rng).unwrap();
    first.commit(&mut t.rng).unwrap();
    let (s, v) = put(&mut t, &first, &[big]);
    assert_eq!((s, code(&v)), (507, "quota"));
    let path = format!("/v0/stores/{}", base64url_encode(&first.head().store));
    let (_, v) = t.call("GET", &path, Some(&token), None);
    assert_eq!(v.as_object().unwrap().get("head").unwrap(), &stored);
}

/// [SRV-25]: limits of the whole server refuse new identities and stores, and deleting makes room again.
#[test]
fn server_limits() {
    let mut t = T::new(b"server-limits");
    let create = |t: &mut T| {
        let account = rootpass::account::generate(&mut t.rng);
        let (dev, _) = device(&mut t.rng, &account);
        let (s, v) = register_password(t, Registrar::Device, &account, &dev, |m| dev.sign(m));
        (account, dev, s, v)
    };
    let (account, dev, s, v) = create(&mut t);
    assert_eq!(s, 200);
    let token = str_of(&v, "token").to_string();

    // Identities: the second is refused, by password and by rootcard; the first still signs in.
    t.server.config.max_identities = Some(1);
    let (_, _, s, v) = create(&mut t);
    assert_eq!((s, code(&v)), (507, "quota"));
    let who = identity(&mut t.rng);
    let (rc, _) = device(&mut t.rng, &who.account);
    let (s, v) = t.register(&who, &rc);
    assert_eq!((s, code(&v)), (507, "quota"));
    assert_eq!(t.server.state.identities.len(), 1);
    t.server.config.max_identities = None;

    // Bytes: a full server takes no new identity.
    t.server.config.max_total_bytes = Some(t.server.held());
    assert_eq!(create(&mut t).2, 507);
    assert_eq!(t.server.take_refused(), Some(Limit::TotalBytes));
    let first = OpenStore::create(&account, "One", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &first, &[]), (507, "quota".into()));
    assert!(t.server.state.identities[&account].stores.is_empty());
    t.server.config.max_total_bytes = None;
    assert_eq!(put_store(&mut t, &token, &first, &[]).0, 200);

    // A restart counts the same, and deleting the store makes room again.
    let mut again = rootpass_server::Server::new(t.server.config.clone(), t.server.state.clone());
    assert_eq!(again.held(), t.server.held());
    again.config.max_total_bytes = Some(again.held());
    t.server = again;
    assert_eq!(create(&mut t).2, 507);
    let path = format!("/v0/stores/{}/delete", base64url_encode(&first.head().store));
    let delete: Value = Map::new()
        .with("rev", first.head().rev as i64)
        .with("sig", base64url_encode(&first.delete_request()))
        .into();
    assert_eq!(t.call("POST", &path, Some(&token), Some(delete)).0, 200);
    assert_eq!(create(&mut t).2, 200);
}

fn put_store(t: &mut T, token: &str, store: &OpenStore, records: &[ItemRecord]) -> (u16, String) {
    let path = format!("/v0/stores/{}", base64url_encode(&store.head().store));
    let (s, v) = t.call("PUT", &path, Some(token), Some(put_body(store, records)));
    let code = if s == 200 { String::new() } else { code(&v).to_string() };
    (s, code)
}

/// [SRV-10], [SRV-25]: at the limit of bytes, of the whole server or of the identity, also one lowered below what is
/// held, what grows is refused and leaves the stored head; reading, editing, deleting and rotating go on. Once the limit is raised
/// the refused head is taken.
#[test]
fn a_full_store_is_edited_and_rotated_but_does_not_grow() {
    for whole in [true, false] {
        let mut t = T::new(b"server-hard-limit");
        let who = identity(&mut t.rng);
        let (dev, _) = device(&mut t.rng, &who.account);
        let (phone, _) = device(&mut t.rng, &who.account);
        let (_, v) = t.register(&who, &dev);
        let token = str_of(&v, "token").to_string();
        let mut s = OpenStore::create(&who.account, "One", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
        let new = NewDevice::of(&phone, &who.account, "Phone", false).unwrap();
        s.add_device(&new, Some(&dev.id), T0, &mut t.rng).unwrap();
        let mut a = s.put_item(None, &item("Mail"), &mut t.rng).unwrap();
        let b = s.put_item(None, &item(&"x".repeat(3000)), &mut t.rng).unwrap();
        s.commit(&mut t.rng).unwrap();
        assert_eq!(put_store(&mut t, &token, &s, &[a.clone(), b.clone()]).0, 200);
        let limit = |t: &mut T, n: usize| {
            if whole {
                t.server.config.max_total_bytes = Some(n);
            } else {
                t.server.config.max_bytes = n;
            }
        };
        limit(&mut t, 1);

        // An edit of the same size, and removing a device ([ROT-1]) or a new store key ([ROT-3]), take no more room.
        a = s.put_item(Some(a.id), &item("Post"), &mut t.rng).unwrap();
        s.commit(&mut t.rng).unwrap();
        assert_eq!(put_store(&mut t, &token, &s, &[a.clone()]).0, 200);
        let mut records = vec![a, b];
        for n in 0..10 {
            let gone = if n == 0 { vec![phone.id] } else { vec![] };
            records = s.rotate(&gone, &records, &mut t.rng).unwrap();
            s.commit(&mut t.rng).unwrap();
            assert_eq!(put_store(&mut t, &token, &s, &records).0, 200);
        }
        assert_eq!(s.head().epoch, 11);

        // One more item does, and the stored head stays.
        let stored = s.head().to_bytes();
        let more = s.put_item(None, &item("More"), &mut t.rng).unwrap();
        s.commit(&mut t.rng).unwrap();
        t.server.take_refused();
        assert_eq!(
            put_store(&mut t, &token, &s, std::slice::from_ref(&more)),
            (507, "quota".into())
        );
        let expected = if whole { Limit::TotalBytes } else { Limit::Bytes };
        assert_eq!(t.server.take_refused(), Some(expected));
        let path = format!("/v0/stores/{}", base64url_encode(&s.head().store));
        let (status, v) = t.call("GET", &path, Some(&token), None);
        assert_eq!(status, 200);
        assert_eq!(
            v.as_object().unwrap().get("head").unwrap(),
            &parse_json(&stored).unwrap()
        );

        // Raised, also over a restart, the same head is taken as it is.
        t.server = rootpass_server::Server::new(t.server.config.clone(), {
            let mut state = rootpass_server::State::from_value(&t.server.state.to_value()).unwrap();
            state.sessions = t.server.state.sessions.clone();
            state
        });
        limit(&mut t, 64 * 1024 * 1024);
        assert_eq!(put_store(&mut t, &token, &s, std::slice::from_ref(&more)).0, 200);

        // Lowered again: removing an item is taken though the store is still over the limit.
        limit(&mut t, 1);
        assert!(s.remove_item(&more.id));
        s.commit(&mut t.rng).unwrap();
        assert_eq!(put_store(&mut t, &token, &s, &[]).0, 200);
    }
}

/// [SRV-25]: a full server refuses a rootcard log that takes another step, keeps the one it has, and still forgets the
/// identity with it.
#[test]
fn a_full_server_refuses_a_much_longer_log_but_not_forgetting() {
    let mut t = T::new(b"server-log-limit");
    let mut who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    assert_eq!(t.register(&who, &dev).0, 200);
    let held = t.server.held();
    t.server.config.max_total_bytes = Some(held);
    // The next instance fits the step already counted; many of them do not.
    who = next_instance(&who, &mut t.rng);
    let (s, v) = t.register(&who, &dev);
    assert_eq!(s, 200);
    let token = str_of(&v, "token").to_string();
    assert_eq!(t.server.held(), held);
    let kept = who.log.len();
    while 4 * who.log.iter().map(|e| canonical(e).len()).sum::<usize>() <= 8 * 1024 + 4096 {
        who = next_instance(&who, &mut t.rng);
    }
    let (s, v) = t.register(&who, &dev);
    assert_eq!((s, code(&v)), (507, "quota"));
    assert_eq!(t.server.state.identities[&who.account].log.len(), kept);
    let c = t.challenge(&who.account);
    let proof = prove(&who.state, ProofBy::Account, &who.seed, &c, ORIGIN).unwrap();
    let body: Value = Map::new().with("log", who.log.clone()).with("proof", proof).into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&token), Some(body)).0, 200);
    assert_eq!(t.server.held(), 0);
}

/// [SRV-10]: the addresses of one IPv6 /64 share a limit; another /64 and IPv4 addresses have their own.
#[test]
fn rate_limit_counts_an_ipv6_network() {
    let mut t = T::new(b"server-rate-v6");
    t.server.config.rate_limit = 1;
    let who = identity(&mut t.rng);
    let mut from = |client: &str| {
        t.client = client.into();
        let body: Value = Map::new().with("account", who.account.as_str()).into();
        t.call("POST", "/v0/challenge", None, Some(body)).0
    };
    assert_eq!(from("2001:db8:0:1::1"), 200);
    assert_eq!(from("2001:db8:0:1:ffff::2"), 429);
    assert_eq!(from("2001:db8:0:2::1"), 200);
    assert_eq!(from("203.0.113.1"), 200);
    assert_eq!(from("::ffff:203.0.113.1"), 429);
    assert_eq!(from("203.0.113.2"), 200);
}

/// [SRV-10]: one address makes only so many password identities an hour; other addresses and existing identities are
/// not held back by it.
#[test]
fn new_password_identities_are_limited() {
    let mut t = T::new(b"server-new-identities");
    let create = |t: &mut T| {
        let account = rootpass::account::generate(&mut t.rng);
        let (dev, _) = device(&mut t.rng, &account);
        register_password(t, Registrar::Device, &account, &dev, |m| dev.sign(m))
    };
    t.client = "2001:db8::1".into();
    for _ in 0..rootpass_server::RATE_LIMIT / 3 {
        assert_eq!(create(&mut t).0, 200);
    }
    t.now += rootpass_server::RATE_WINDOW;
    let known = t.server.state.identities.len();
    t.client = "2001:db8::2".into();
    let (s, v) = create(&mut t);
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    assert_eq!(t.server.state.identities.len(), known);
    // A rootcard identity needs a rootcard proof and is not counted.
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    assert_eq!(t.register(&who, &dev).0, 200);
    t.client = "203.0.113.1".into();
    assert_eq!(create(&mut t).0, 200);
    t.client = "2001:db8::1".into();
    t.now += rootpass_server::NEW_WINDOW;
    assert_eq!(create(&mut t).0, 200);
}

/// A password identity's request to register `auth` for `device`, signed by `sign` ([SRV-21], [SRV-22]).
fn signed(
    t: &mut T,
    by: Registrar,
    account: &str,
    device: &[u8; 16],
    auth: &[u8; 32],
    sign: impl Fn(&[u8]) -> [u8; 64],
) -> Map {
    let nonce = t.challenge(account);
    let sig = sign(&server::register_input(by, account, device, auth, &nonce, ORIGIN));
    Map::new()
        .with("auth", format_key(KeyType::Ed25519, auth))
        .with("nonce", base64url_encode(&nonce))
        .with("sig", base64url_encode(&sig))
}

fn register_password(
    t: &mut T,
    by: Registrar,
    account: &str,
    dev: &DeviceKeys,
    sign: impl Fn(&[u8]) -> [u8; 64],
) -> (u16, Value) {
    let m = signed(t, by, account, &dev.id, &dev.auth_public, sign)
        .with("account", account)
        .with("by", by.name())
        .with("device", base64url_encode(&dev.id));
    t.call("POST", "/v0/register", None, Some(m.into()))
}

/// [SRV-20]: both kinds of identity are served by default; one the operator turns off is refused at every way in, also
/// for an identity the server already holds, while the other kind goes on. Turned on again, its data is still there.
#[test]
fn kinds_of_identity_can_be_turned_off() {
    let mut t = T::new(b"server-kinds");
    let pw = rootpass::account::generate(&mut t.rng);
    let (a, _) = device(&mut t.rng, &pw);
    let who = identity(&mut t.rng);
    let (b, _) = device(&mut t.rng, &who.account);
    let (s, v) = register_password(&mut t, Registrar::Device, &pw, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let token = str_of(&v, "token").to_string();
    assert_eq!(t.register(&who, &b).0, 200);

    let challenge = |t: &mut T, account: &str| {
        let body: Value = Map::new().with("account", account).into();
        let (s, v) = t.call("POST", "/v0/challenge", None, Some(body));
        (s, code(&v).to_string())
    };
    let refused = (403, "not_allowed".to_string());
    let login = |t: &mut T, account: &str, dev: &DeviceKeys, nonce: &[u8; 32]| {
        let sig = dev.sign(&server::login_input(account, &dev.id, nonce, ORIGIN));
        let body: Value = Map::new()
            .with("account", account)
            .with("device", base64url_encode(&dev.id))
            .with("nonce", base64url_encode(nonce))
            .with("sig", base64url_encode(&sig))
            .into();
        let (s, v) = t.call("POST", "/v0/login", None, Some(body));
        (
            s,
            v.as_object()
                .unwrap()
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        )
    };

    // Master passwords off: no challenge, no sign-in with one issued before, no session opened before, no open
    // mailbox. rootcard goes on.
    let nonce = t.challenge(&pw);
    t.server.config.password_accounts = false;
    assert_eq!(challenge(&mut t, &pw), refused);
    assert_eq!(login(&mut t, &pw, &a, &nonce), refused);
    let (s, v) = t.call("GET", "/v0/stores", Some(&token), None);
    assert_eq!((s, code(&v)), (403, "not_allowed"));
    let open = format!("/v0/accounts/{pw}/mailbox/{}", base64url_encode(&[7u8; 32]));
    let msg: Value = Map::new().with("msg", base64url_encode(b"request")).into();
    let (s, v) = t.call("PUT", &open, None, Some(msg));
    assert_eq!((s, code(&v)), (403, "not_allowed"));
    let nonce = t.challenge(&who.account);
    assert_eq!(login(&mut t, &who.account, &b, &nonce).0, 200);

    // rootcard off: the same for it, and master passwords are served again.
    let nonce = t.challenge(&who.account);
    let proof_nonce = t.challenge(&who.account);
    t.server.config.password_accounts = true;
    t.server.config.rootcard_accounts = false;
    assert_eq!(challenge(&mut t, &who.account), refused);
    assert_eq!(login(&mut t, &who.account, &b, &nonce), refused);
    let (s, v) = t.register_with(&who, &b, &proof_nonce);
    assert_eq!((s, code(&v)), (403, "not_allowed"));
    let nonce = t.challenge(&pw);
    assert_eq!(login(&mut t, &pw, &a, &nonce).0, 200);

    t.server.config.rootcard_accounts = true;
    let nonce = t.challenge(&who.account);
    assert_eq!(login(&mut t, &who.account, &b, &nonce).0, 200);
}

/// [SRV-21], [SRV-22], [SRV-9], [KIT-5]: a password identity is created by its first device, grows through
/// an enrolled device's signed request or the kit key, and never through a session token or a claim alone.
#[test]
fn password_identity() {
    let mut t = T::new(b"server-password");
    let account = rootpass::account::generate(&mut t.rng);
    let (a, r) = device(&mut t.rng, &account);
    let (b, _) = device(&mut t.rng, &account);
    let (c, _) = device(&mut t.rng, &account);

    // An open mailbox exists only for an identity the server knows.
    let name = base64url_encode(&[7u8; 32]);
    let open = format!("/v0/accounts/{account}/mailbox/{name}");
    let msg: Value = Map::new().with("msg", base64url_encode(b"request")).into();
    assert_eq!(t.call("PUT", &open, None, Some(msg.clone())).0, 404);

    // [SRV-21]: the first device creates the identity; the signature must be its own.
    assert_eq!(
        register_password(&mut t, Registrar::Device, &account, &a, |m| b.sign(m)).0,
        401
    );
    let (s, v) = register_password(&mut t, Registrar::Device, &account, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let ta = str_of(&v, "token").to_string();
    // No second device comes in the same way, and none by the kit before a kit key is set.
    assert_eq!(
        register_password(&mut t, Registrar::Device, &account, &b, |m| b.sign(m)).0,
        401
    );
    assert_eq!(
        register_password(&mut t, Registrar::Kit, &account, &b, |m| b.sign(m)).0,
        401
    );
    // A rootcard proof is not a way in either: the account id is not a rootcard identity's.
    let who = identity(&mut t.rng);
    assert_eq!(t.register(&who, &a).0, 200);
    assert!(!t.server.state.identities[&account].devices.contains_key(&b.id));

    // [SRV-8], [SRV-22]: the applicant posts without a session, the approver reads with one.
    assert_eq!(t.call("PUT", &open, None, Some(msg)).0, 200);
    let (s, v) = t.call("GET", &format!("/v0/mailbox/{name}"), Some(&ta), None);
    assert_eq!((s, str_of(&v, "msg")), (200, base64url_encode(b"request").as_str()));

    // [SRV-22]: a session token alone adds no device; the session's device signs a fresh challenge.
    let unsigned = signed(&mut t, Registrar::Approver, &account, &b.id, &b.auth_public, |m| {
        b.sign(m)
    })
    .with("device", base64url_encode(&b.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(unsigned.into())).0, 401);
    let wrong_kind = signed(&mut t, Registrar::Device, &account, &b.id, &b.auth_public, |m| {
        a.sign(m)
    })
    .with("device", base64url_encode(&b.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(wrong_kind.into())).0, 401);
    let ok = signed(&mut t, Registrar::Approver, &account, &b.id, &b.auth_public, |m| {
        a.sign(m)
    })
    .with("device", base64url_encode(&b.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(ok.into())).0, 200);
    // The approved device signs in like any other ([SRV-5]).
    let nonce = t.challenge(&account);
    let sig = b.sign(&server::login_input(&account, &b.id, &nonce, ORIGIN));
    let login: Value = Map::new()
        .with("account", account.as_str())
        .with("device", base64url_encode(&b.id))
        .with("nonce", base64url_encode(&nonce))
        .with("sig", base64url_encode(&sig))
        .into();
    assert_eq!(t.call("POST", "/v0/login", None, Some(login)).0, 200);

    // [KIT-5], [SRV-22]: the kit key is set by a signed request, and then registers a device that holds K and R.
    let k = [9u8; 32];
    let kit_auth = kit::kit_auth(&k, &r, &account).unwrap();
    let set = signed(&mut t, Registrar::KitKey, &account, &a.id, &kit_auth, |m| a.sign(m));
    assert_eq!(t.call("PUT", "/v0/kit", Some(&ta), Some(set.into())).0, 200);
    let wrong_r = [1u8; 32];
    let (s, _) = register_password(&mut t, Registrar::Kit, &account, &c, |m| {
        kit::kit_sign(&k, &wrong_r, &account, m).unwrap()
    });
    assert_eq!(s, 401);
    let (s, v) = register_password(&mut t, Registrar::Kit, &account, &c, |m| {
        kit::kit_sign(&k, &r, &account, m).unwrap()
    });
    assert_eq!(s, 200);
    let tc = str_of(&v, "token").to_string();
    assert_eq!(t.call("GET", "/v0/devices", Some(&tc), None).0, 200);

    // The state file keeps the kit key and the three devices.
    let again = State::from_value(&t.server.state.to_value()).unwrap();
    assert_eq!(again.identities[&account].kit, Some(kit_auth));
    assert_eq!(again.identities[&account].devices.len(), 3);

    // A rootcard identity has neither endpoint.
    let (_, v) = t.register(&who, &a);
    let tw = str_of(&v, "token").to_string();
    let m = signed(&mut t, Registrar::Approver, &who.account, &b.id, &b.auth_public, |m| {
        a.sign(m)
    })
    .with("device", base64url_encode(&b.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&tw), Some(m.into())).0, 403);

    // [SRV-9]: forgetting needs the session's device to sign a fresh challenge.
    let nonce = t.challenge(&account);
    let forget = |sig: [u8; 64]| -> Value {
        Map::new()
            .with("nonce", base64url_encode(&nonce))
            .with("sig", base64url_encode(&sig))
            .into()
    };
    let bad = forget(b.sign(&server::forget_input(&account, &a.id, &nonce, ORIGIN)));
    assert_eq!(t.call("POST", "/v0/forget", Some(&ta), Some(bad)).0, 401);
    let nonce = t.challenge(&account);
    let good: Value = Map::new()
        .with("nonce", base64url_encode(&nonce))
        .with(
            "sig",
            base64url_encode(&a.sign(&server::forget_input(&account, &a.id, &nonce, ORIGIN))),
        )
        .into();
    assert_eq!(t.call("POST", "/v0/forget", Some(&ta), Some(good)).0, 200);
    assert!(!t.server.state.identities.contains_key(&account));
}

/// A signed removal of `remove`, by `signer`'s key, for the session's device `by` ([SRV-23]).
fn remove_body(t: &mut T, account: &str, by: &DeviceKeys, signer: &DeviceKeys, remove: &[u8; 16]) -> Value {
    let nonce = t.challenge(account);
    let sig = signer.sign(&server::remove_input(account, &by.id, remove, &nonce, ORIGIN));
    Map::new()
        .with("nonce", base64url_encode(&nonce))
        .with("sig", base64url_encode(&sig))
        .into()
}

/// [SRV-23] (review S2): a session token alone removes no device of a password identity; the session's device signs
/// a fresh challenge naming the device removed. A rootcard identity may still send `{}`, and a signature it sends is
/// checked.
#[test]
fn remove_needs_signature() {
    let mut t = T::new(b"server-remove");
    let account = rootpass::account::generate(&mut t.rng);
    let (a, _) = device(&mut t.rng, &account);
    let (b, _) = device(&mut t.rng, &account);
    let (s, v) = register_password(&mut t, Registrar::Device, &account, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let ta = str_of(&v, "token").to_string();
    let ok = signed(&mut t, Registrar::Approver, &account, &b.id, &b.auth_public, |m| {
        a.sign(m)
    })
    .with("device", base64url_encode(&b.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(ok.into())).0, 200);
    let path = format!("/v0/devices/{}/remove", base64url_encode(&b.id));

    // A token alone, another device's signature, or a signature for another device: refused.
    let (s, v) = t.call("POST", &path, Some(&ta), Some(Map::new().into()));
    assert_eq!((s, code(&v)), (400, "bad_field"));
    let wrong_signer = remove_body(&mut t, &account, &a, &b, &b.id);
    assert_eq!(t.call("POST", &path, Some(&ta), Some(wrong_signer)).0, 401);
    let wrong_target = remove_body(&mut t, &account, &a, &a, &a.id);
    assert_eq!(t.call("POST", &path, Some(&ta), Some(wrong_target)).0, 401);
    assert!(t.server.state.identities[&account].devices.contains_key(&b.id));
    // A used challenge is not taken twice.
    let good = remove_body(&mut t, &account, &a, &a, &b.id);
    assert_eq!(t.call("POST", &path, Some(&ta), Some(good.clone())).0, 200);
    assert!(!t.server.state.identities[&account].devices.contains_key(&b.id));
    assert_eq!(t.call("POST", &path, Some(&ta), Some(good)).0, 401);

    // A rootcard identity: `{}` as before, and a signature that is sent must verify.
    let who = identity(&mut t.rng);
    let (c, _) = device(&mut t.rng, &who.account);
    let (d, _) = device(&mut t.rng, &who.account);
    let (e, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &c);
    let tc = str_of(&v, "token").to_string();
    assert_eq!(t.register(&who, &d).0, 200);
    assert_eq!(t.register(&who, &e).0, 200);
    let path = |x: &DeviceKeys| format!("/v0/devices/{}/remove", base64url_encode(&x.id));
    let bad = remove_body(&mut t, &who.account, &c, &d, &d.id);
    assert_eq!(t.call("POST", &path(&d), Some(&tc), Some(bad)).0, 401);
    let good = remove_body(&mut t, &who.account, &c, &c, &d.id);
    assert_eq!(t.call("POST", &path(&d), Some(&tc), Some(good)).0, 200);
    assert_eq!(t.call("POST", &path(&e), Some(&tc), Some(Map::new().into())).0, 200);
}

/// [SRV-24]: the server keeps when each device last signed in, rounded down to the hour, returns it in the device
/// list and in the state file, writes it at most once an hour per device, and drops it with the device.
#[test]
fn last_seen() {
    let mut t = T::new(b"server-seen");
    let who = identity(&mut t.rng);
    let (a, _) = device(&mut t.rng, &who.account);
    let (b, _) = device(&mut t.rng, &who.account);
    let hour = |now: i64| now - now.rem_euclid(3600);
    let (_, v) = t.register(&who, &a);
    let ta = str_of(&v, "token").to_string();
    t.now += 7200;
    let (_, v) = t.register(&who, &b);
    let tb = str_of(&v, "token").to_string();
    let seen = |t: &mut T, token: &str| -> std::collections::BTreeMap<String, Option<i64>> {
        let (_, v) = t.call("GET", "/v0/devices", Some(token), None);
        v.as_object()
            .unwrap()
            .get("devices")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                let m = d.as_object().unwrap();
                (str_of(d, "id").to_string(), m.get("seen").and_then(Value::as_int))
            })
            .collect()
    };
    let list = seen(&mut t, &tb);
    assert_eq!(list[&base64url_encode(&a.id)], Some(hour(T0)));
    assert_eq!(list[&base64url_encode(&b.id)], Some(hour(t.now)));

    // A second sign-in in the same hour changes nothing durable; one in a later hour does.
    let login = |t: &mut T, dev: &DeviceKeys| {
        let nonce = t.challenge(&who.account);
        let sig = dev.sign(&server::login_input(&who.account, &dev.id, &nonce, ORIGIN));
        let body: Value = Map::new()
            .with("account", who.account.as_str())
            .with("device", base64url_encode(&dev.id))
            .with("nonce", base64url_encode(&nonce))
            .with("sig", base64url_encode(&sig))
            .into();
        let req = Request {
            method: "POST".into(),
            path: "/v0/login".into(),
            bearer: None,
            client: t.client.clone(),
            origin: None,
            body: canonical(&body),
            announced: None,
        };
        t.server.take_touched();
        let rng = &mut t.rng;
        let res = route(&mut t.server, &req, t.now, &mut |x| rng.fill(x));
        assert_eq!(res.status, 200);
        res.changed
    };
    assert!(!login(&mut t, &b));
    t.now += 3600;
    assert!(login(&mut t, &a));
    assert_eq!(seen(&mut t, &tb)[&base64url_encode(&a.id)], Some(hour(t.now)));

    // The state file keeps it, and a file without it loads.
    let again = State::from_value(&t.server.state.to_value()).unwrap();
    assert_eq!(again.identities[&who.account].seen[&a.id], hour(t.now));
    let mut old = t.server.state.clone();
    old.identities.get_mut(&who.account).unwrap().seen.clear();
    let file = canonical(&old.to_value());
    assert!(!String::from_utf8(file).unwrap().contains("seen"));
    assert!(
        State::from_value(&old.to_value()).unwrap().identities[&who.account]
            .seen
            .is_empty()
    );

    // A removed device takes its time with it.
    let path = format!("/v0/devices/{}/remove", base64url_encode(&b.id));
    assert_eq!(t.call("POST", &path, Some(&ta), Some(Map::new().into())).0, 200);
    assert!(!t.server.state.identities[&who.account].seen.contains_key(&b.id));
}

/// [PW-12], [SRV-22]: after a master password change a device replaces its own `auth` key, signed by the registered
/// one; its session stays open, the old key signs in no more, and a stolen session token replaces nothing.
#[test]
fn password_change_replaces_auth() {
    let mut t = T::new(b"server-password-change");
    let account = rootpass::account::generate(&mut t.rng);
    let r = t.rng.bytes::<32>();
    let d = t.rng.bytes::<32>();
    let a = DeviceKeys::new_device(&r, &d, &account, &mut t.rng).unwrap();
    let (s, v) = register_password(&mut t, Registrar::Device, &account, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let ta = str_of(&v, "token").to_string();
    let a2 = DeviceKeys::derive(&t.rng.bytes::<32>(), &d, &account, a.id).unwrap();

    // Signed by the new key alone (a session token and a key that is not registered) → refused.
    let by_new = signed(&mut t, Registrar::Approver, &account, &a.id, &a2.auth_public, |m| {
        a2.sign(m)
    })
    .with("device", base64url_encode(&a.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(by_new.into())).0, 401);
    let by_old = signed(&mut t, Registrar::Approver, &account, &a.id, &a2.auth_public, |m| {
        a.sign(m)
    })
    .with("device", base64url_encode(&a.id));
    assert_eq!(t.call("POST", "/v0/devices", Some(&ta), Some(by_old.into())).0, 200);
    assert_eq!(t.call("GET", "/v0/devices", Some(&ta), None).0, 200);
    assert_eq!(t.server.state.identities[&account].devices[&a.id], a2.auth_public);

    let login = |t: &mut T, k: &DeviceKeys| {
        let nonce = t.challenge(&account);
        let sig = k.sign(&server::login_input(&account, &k.id, &nonce, ORIGIN));
        let m: Value = Map::new()
            .with("account", account.as_str())
            .with("device", base64url_encode(&k.id))
            .with("nonce", base64url_encode(&nonce))
            .with("sig", base64url_encode(&sig))
            .into();
        t.call("POST", "/v0/login", None, Some(m)).0
    };
    assert_eq!(login(&mut t, &a), 401);
    assert_eq!(login(&mut t, &a2), 200);
}

/// [SRV-26]: signals and mailbox messages are bounded for the whole server, each on its own, and have room again once
/// they expire.
#[test]
fn signals_and_mailboxes_are_bounded_in_all() {
    let mut t = T::new(b"server-transient");
    let account = rootpass::account::generate(&mut t.rng);
    let (a, _) = device(&mut t.rng, &account);
    let (s, v) = register_password(&mut t, Registrar::Device, &account, &a, |m| a.sign(m));
    assert_eq!(s, 200);
    let token = str_of(&v, "token").to_string();
    let to = [7; 16];
    let id = t.server.state.identities.get_mut(&account).unwrap();
    id.devices.insert(to, a.auth_public);
    let msg = || -> Value { Map::new().with("msg", base64url_encode(b"hello")).into() };
    let signal = format!("/v0/signals/{}", base64url_encode(&to));
    let mailbox = |n: u8| format!("/v0/mailbox/{}", base64url_encode(&[n; 32]));

    // Other identities fill the signals: refused, while a mailbox still takes a message.
    let full = rootpass_server::state::Signal {
        from: [1; 16],
        msg: vec![0; rootpass_server::MAX_SIGNAL_BYTES - 256],
        expires: t.now + 60,
    };
    t.server.state.signals.insert(("other".into(), [1; 16]), vec![full]);
    let (s, v) = t.call("POST", &signal, Some(&token), Some(msg()));
    assert_eq!((s, code(&v)), (429, "rate_limited"));
    assert_eq!(t.call("PUT", &mailbox(1), Some(&token), Some(msg())).0, 200);

    // The same for mailboxes.
    let full = rootpass_server::state::Mailbox {
        msg: vec![0; rootpass_server::MAX_MAILBOX_BYTES - 256],
        expires: t.now + 60,
        open: true,
    };
    t.server.state.mailboxes.insert(("other".into(), [1; 32]), full);
    let (s, v) = t.call("PUT", &mailbox(2), Some(&token), Some(msg()));
    assert_eq!((s, code(&v)), (429, "rate_limited"));

    t.now += 60;
    assert_eq!(t.call("POST", &signal, Some(&token), Some(msg())).0, 200);
    assert_eq!(t.call("PUT", &mailbox(2), Some(&token), Some(msg())).0, 200);
}

/// [SRV-26]: a body of very many tiny values is refused before it is parsed; as many as the largest store has are not.
#[test]
fn a_body_of_many_tiny_values_is_refused() {
    let mut t = T::new(b"server-parts");
    let mut send = |n: usize| {
        let log = vec![Value::from(0i64); n];
        let (s, v) = t.call("POST", "/v0/register", None, Some(Map::new().with("log", log).into()));
        (s, code(&v).to_string())
    };
    assert_eq!(send(rootpass_server::http::MAX_PARTS), (413, "too_large".into()));
    assert_eq!(send(100_000), (400, "bad_field".into()));
}

/// [SRV-11]: a store of more than 8 MiB goes up in one request, first and again when a device is removed ([ROT-1]), and
/// comes back whole in what a client reads (#137). Few large items stand in for the 10 000 small ones it may list.
#[test]
fn a_store_over_8_mib_is_uploaded_and_rotated() {
    let mut t = T::new(b"server-largest-store");
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (phone, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let mut s = OpenStore::create(&who.account, "One", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let new = NewDevice::of(&phone, &who.account, "Phone", false).unwrap();
    s.add_device(&new, Some(&dev.id), T0, &mut t.rng).unwrap();
    // Padded to 64 KiB.
    let note = item(&"x".repeat(40_000));
    let mut records: Vec<ItemRecord> = (0..150).map(|_| s.put_item(None, &note, &mut t.rng).unwrap()).collect();
    s.commit(&mut t.rng).unwrap();
    let size = canonical(&put_body(&s, &records)).len();
    assert!(size > rootpass_server::MAX_BODY, "{size}");
    assert_eq!(put_store(&mut t, &token, &s, &records), (200, String::new()));

    // A quota lowered since does not hold up the rotation, but the same size as another store is refused by its length
    // ([SRV-26]).
    t.server.config.max_bytes = 1024 * 1024;
    let other = format!("/v0/stores/{}", base64url_encode(&[9; 16]));
    let (status, v) = t.call("PUT", &other, Some(&token), Some(put_body(&s, &records)));
    assert_eq!((status, code(&v)), (507, "quota"));
    assert_eq!(t.server.take_refused(), Some(Limit::Bytes));
    records = s.rotate(&[phone.id], &records, &mut t.rng).unwrap();
    s.commit(&mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &s, &records), (200, String::new()));
    let path = format!("/v0/stores/{}", base64url_encode(&s.head().store));
    let (status, v) = t.call("GET", &path, Some(&token), None);
    assert_eq!(status, 200);
    assert!(canonical(&v).len() < rootpass_server::MAX_STORE_BODY);
    let got = v.as_object().unwrap().get("records").unwrap().as_array().unwrap();
    assert_eq!(got.len(), records.len());
}

/// [SRV-28]: whatever the quota, a store does not grow past what a client reads and sends whole (#158). At the limit it is
/// still edited, rotated and made smaller, in requests and answers a client can take.
#[test]
fn a_store_does_not_outgrow_what_a_client_reads() {
    let mut t = T::new(b"server-store-limit");
    // A small limit stands in for the 63 MiB, which take minutes in a debug build.
    let most = 2 * 1024 * 1024;
    assert_eq!(t.server.config.max_store_json, 63 * 1024 * 1024);
    t.server.config.max_store_json = most;
    let who = identity(&mut t.rng);
    let (dev, _) = device(&mut t.rng, &who.account);
    let (phone, _) = device(&mut t.rng, &who.account);
    let (_, v) = t.register(&who, &dev);
    let token = str_of(&v, "token").to_string();
    let mut s = OpenStore::create(&who.account, "One", &dev, "Laptop", false, None, T0, &mut t.rng).unwrap();
    let new = NewDevice::of(&phone, &who.account, "Phone", false).unwrap();
    s.add_device(&new, Some(&dev.id), T0, &mut t.rng).unwrap();
    let small = s.put_item(None, &item("Mail"), &mut t.rng).unwrap();
    s.commit(&mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &s, std::slice::from_ref(&small)).0, 200);
    let stored = |t: &T| t.server.state.identities[&who.account].stores[&s_id(t, &who.account)].json_len();
    // What the server computes is what a client would send, with an empty `epochs` and a comma after the last entries.
    let one = canonical(&put_body(&s, std::slice::from_ref(&small))).len();
    assert_eq!(stored(&t), one + 14);

    // Padded to 64 KiB, in steps that each fit in a request, until the server says stop.
    let note = item(&"x".repeat(40_000));
    let mut records = vec![small.clone()];
    let refused = loop {
        let step: Vec<ItemRecord> = (0..10).map(|_| s.put_item(None, &note, &mut t.rng).unwrap()).collect();
        s.commit(&mut t.rng).unwrap();
        let (status, code) = put_store(&mut t, &token, &s, &step);
        if status != 200 {
            assert_eq!((status, code.as_str()), (413, "too_large"));
            break step;
        }
        records.extend(step);
    };
    assert_eq!(t.server.take_refused(), None); // no setting of the operator's
    let kept = stored(&t);
    assert!(kept <= most && kept > most / 2, "{kept}");

    // Fewer of the refused items fit: the device's next head is taken, right below the limit.
    let each = (kept - one) / (records.len() - 1);
    let fits = (most - kept) / each;
    for r in &refused[fits..] {
        assert!(s.remove_item(&r.id));
    }
    s.commit(&mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &s, &refused[..fits]).0, 200);
    records.extend_from_slice(&refused[..fits]);

    // An edit of the same size, and a rotation, which sends everything in one request ([SRV-11]).
    records[0] = s.put_item(Some(small.id), &item("Post"), &mut t.rng).unwrap();
    s.commit(&mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &s, &records[..1]).0, 200);
    records = s.rotate(&[phone.id], &records, &mut t.rng).unwrap();
    s.commit(&mut t.rng).unwrap();
    let whole = canonical(&put_body(&s, &records)).len();
    let room = rootpass_server::MAX_STORE_BODY - rootpass_server::MAX_STORE_JSON;
    assert!(whole > most - each && whole < most + room, "{whole}");
    assert_eq!(put_store(&mut t, &token, &s, &records).0, 200);
    let path = format!("/v0/stores/{}", base64url_encode(&s.head().store));
    let (status, v) = t.call("GET", &path, Some(&token), None);
    assert_eq!(status, 200);
    assert!(canonical(&v).len() < most + room);

    // Smaller again, and there is room.
    assert!(s.remove_item(&records.pop().unwrap().id));
    s.commit(&mut t.rng).unwrap();
    assert_eq!(put_store(&mut t, &token, &s, &[]).0, 200);
}

/// The only store the server holds for `account`.
fn s_id(t: &T, account: &str) -> [u8; 16] {
    *t.server.state.identities[account].stores.keys().next().unwrap()
}
