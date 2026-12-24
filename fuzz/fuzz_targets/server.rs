//! The server's request parsing and its state file: every endpoint that takes a body without a session, a session
//! endpoint with a forged token, and `State::from_value`. None may panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use rootpass_server::http::{Request, route};
use rootpass_server::{Config, Server, State};

fuzz_target!(|data: &[u8]| {
    let mut server = Server::new(Config::new("https://sync.example"), State::default());
    let mut counter = 0u8;
    let mut random = |b: &mut [u8]| {
        for x in b.iter_mut() {
            counter = counter.wrapping_add(1);
            *x = counter;
        }
    };
    for (method, path) in [
        ("POST", "/v0/challenge"),
        ("POST", "/v0/register"),
        ("POST", "/v0/login"),
        ("PUT", "/v0/stores/AAAAAAAAAAAAAAAAAAAAAA"),
    ] {
        let req = Request {
            method: method.into(),
            path: path.into(),
            bearer: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            client: "fuzz".into(),
            origin: None,
            body: data.to_vec(),
            announced: None,
        };
        let _ = route(&mut server, &req, 1_800_000_000, &mut random);
    }
    if let Ok(v) = rootcard::json::parse_json(data) {
        let _ = State::from_value(&v);
    }
});
