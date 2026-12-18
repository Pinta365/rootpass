//! Messages a device signs for the sync server (SPEC §11).

use crate::keys::StoreId;
use crate::schema;
use rootcard::crypto::frame_map;
use rootcard::json::Map;

/// The message a device signs for a later sign-in ([SRV-5]).
pub fn login_input(account: &str, device: &[u8; 16], nonce: &[u8; 32], url: &str) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("device", schema::b64(device))
        .with("nonce", schema::b64(nonce))
        .with("url", url);
    frame_map("rootpass/server/login/v1", &m)
}

/// Verify a device's sign-in answer ([SRV-5]). → `bad_signature`
pub fn verify_login(
    auth: &[u8; 32],
    account: &str,
    device: &[u8; 16],
    nonce: &[u8; 32],
    url: &str,
    sig: &[u8; 64],
) -> crate::Result<()> {
    Ok(rootcard::crypto::ed25519_verify(
        auth,
        &login_input(account, device, nonce, url),
        sig,
    )?)
}

/// The message the head key signs to delete a store ([SRV-9]).
pub fn delete_input(account: &str, store: &StoreId, rev: u64) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("rev", schema::int(rev))
        .with("store", schema::b64(store));
    frame_map("rootpass/server/delete/v1", &m)
}
