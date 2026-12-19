//! A throwaway rootcard identity for the app's JVM sync test against a local rootpassd: prints
//! `{ "log", "vault", "lock", "password" }`. The host receipt is signed with a fixed test key; nothing here is for real
//! use. `cargo run -p rootpass-ffi --example test_identity > identity.json`
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use rootcard::json::{Map, Value, canonical};
use rootcard::log::{Home, add_receipt};
use rootcard::testing::TestRandom;
use rootcard::vault::{Kdf, verify_vault};

fn main() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let host_seed = [0xa1; 32];
    let password = "correct horse battery staple";
    let mut rng = TestRandom::new(&now.to_be_bytes());
    let mut random = |b: &mut [u8]| rng.fill(b);
    let home = Home {
        key: rootcard::crypto::ed25519_public(&host_seed),
        url: "https://id.example.com".into(),
    };
    let rk = rootcard::recovery::new_recovery_key("global", "Android", &mut random).unwrap();
    let reg = rootcard::account::register(
        &rk,
        "global",
        "Android",
        password,
        "Phone",
        &home,
        now - 60,
        Kdf::MIN,
        &mut random,
    )
    .unwrap();
    let mut pending = reg.log[1].as_object().cloned().unwrap();
    add_receipt(&mut pending, &host_seed);
    let log = vec![reg.log[0].clone(), Value::Object(pending)];
    let state = rootcard::log::verify_log(&log, &rootcard::log::VerifyOptions::new(["global"]).at(now)).unwrap();
    let lock = verify_vault(&reg.vault, &state).unwrap().slots[0].id.clone();
    let out = Map::new()
        .with("log", Value::Array(log))
        .with("vault", reg.vault)
        .with("lock", lock.as_str())
        .with("password", password);
    println!("{}", String::from_utf8(canonical(&out.into())).unwrap());
}
