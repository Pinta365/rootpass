//! Every parser of untrusted input in the core: heads, bodies, item records and items, export files, enrollment
//! requests, kit codes, the seed value, padding, imports, TOTP URIs, breach-check ranges, origins for site matching
//! and direct-sync signals. None may panic, every accepted head round-trips and every
//! imported item is valid ([EXP-5]).

#![no_main]

use libfuzzer_sys::fuzz_target;
use rootpass::head::{Body, Head};
use rootpass::item::{ItemRecord, check_item};

const ACCOUNT: &str = "0000000000000000000000000000000000000000000000000000";

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Head::parse(data) {
        assert_eq!(Head::parse(&h.to_bytes()).ok(), Some(h));
    }
    if let Ok(v) = rootcard::json::parse_json(data) {
        let _ = Body::from_value(&v);
        let _ = ItemRecord::from_value(&v);
        let _ = check_item(&v);
        let _ = rootpass::seed::from_value(&v);
    }
    let _ = rootpass::export::parse(data, ACCOUNT);
    let _ = rootpass::enroll::open_request(&[0; 16], ACCOUNT, data);
    if let Ok(s) = core::str::from_utf8(data) {
        let _ = rootpass::kit::parse(s);
        let _ = rootpass::enroll::parse_code(s);
        let _ = rootpass::breach::count(s, "0018A45C4D1DEF81644B54AB7F969B88D65");
        let _ = rootpass::site::site_of(s);
        if let Ok(t) = rootpass::totp::parse(s) {
            assert_eq!(rootpass::totp::parse(&t.to_uri()).ok(), Some(t));
        }
    }
    let _ = rootpass::peer::verify_signal(data, ACCOUNT, &[1; 16], 1_800_000_000, |_| Some([7; 32]));
    let _ = rootpass::pad::unpad(data, 1 << 20);
    if let Ok(i) = rootpass::import::parse(data, 1_800_000_000) {
        for it in &i.items {
            assert!(check_item(it).is_ok());
        }
    }
});
