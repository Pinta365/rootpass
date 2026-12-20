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

/// Who signs a registration of a password identity ([SRV-21]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registrar {
    /// The new device itself: the identity's first device.
    Device,
    /// The kit `auth` key ([KIT-5]): a device recovering with the kit.
    Kit,
    /// An enrolled device with a session, registering the device it approved ([SRV-22]).
    Approver,
    /// An enrolled device with a session, setting the kit `auth` key; `device` is then the signing device ([SRV-22]).
    KitKey,
}

impl Registrar {
    /// Parse a name. → `bad_field`
    pub fn parse(name: &str) -> crate::Result<Registrar> {
        [
            Registrar::Device,
            Registrar::Kit,
            Registrar::Approver,
            Registrar::KitKey,
        ]
        .into_iter()
        .find(|r| r.name() == name)
        .ok_or(crate::Error::BAD_FIELD)
    }

    /// The name in requests and in the signed message.
    pub fn name(self) -> &'static str {
        match self {
            Registrar::Device => "device",
            Registrar::Kit => "kit",
            Registrar::Approver => "approver",
            Registrar::KitKey => "kit-key",
        }
    }
}

/// The message signed to register the key `auth` for a password identity ([SRV-21], [SRV-22]): a device's `auth` key
/// for the device `device`, or with [`Registrar::KitKey`] the kit `auth` key, signed by the device `device`.
pub fn register_input(
    by: Registrar,
    account: &str,
    device: &[u8; 16],
    auth: &[u8; 32],
    nonce: &[u8; 32],
    url: &str,
) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("auth", schema::ed(auth))
        .with("by", by.name())
        .with("device", schema::b64(device))
        .with("nonce", schema::b64(nonce))
        .with("url", url);
    frame_map("rootpass/server/register/v1", &m)
}

/// Verify a registration ([SRV-21]) against `key`: the device's own `auth` key or the kit `auth` key. → `bad_signature`
#[allow(clippy::too_many_arguments)]
pub fn verify_register(
    key: &[u8; 32],
    by: Registrar,
    account: &str,
    device: &[u8; 16],
    auth: &[u8; 32],
    nonce: &[u8; 32],
    url: &str,
    sig: &[u8; 64],
) -> crate::Result<()> {
    Ok(rootcard::crypto::ed25519_verify(
        key,
        &register_input(by, account, device, auth, nonce, url),
        sig,
    )?)
}

/// The message a device signs to delete a password identity's data at the server ([SRV-9]).
pub fn forget_input(account: &str, device: &[u8; 16], nonce: &[u8; 32], url: &str) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("device", schema::b64(device))
        .with("nonce", schema::b64(nonce))
        .with("url", url);
    frame_map("rootpass/server/forget/v1", &m)
}

/// The message a device signs to remove a device of its identity at the server ([SRV-23]): `device` is the signing
/// device, `remove` the device removed.
pub fn remove_input(account: &str, device: &[u8; 16], remove: &[u8; 16], nonce: &[u8; 32], url: &str) -> Vec<u8> {
    let m = Map::new()
        .with("account", account)
        .with("device", schema::b64(device))
        .with("nonce", schema::b64(nonce))
        .with("remove", schema::b64(remove))
        .with("url", url);
    frame_map("rootpass/server/remove/v1", &m)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [SRV-21], [DS-1]: a registration signature is bound to its signer kind, device, key, challenge and server, and
    /// is never a sign-in or a forget signature.
    #[test]
    fn register_is_bound() {
        let a = "U0000000000000000000000000";
        let seed = [7u8; 32];
        let key = rootcard::crypto::ed25519_public(&seed);
        let m = register_input(Registrar::Device, a, &[1; 16], &key, &[2; 32], "https://s.example");
        let sig = rootcard::crypto::ed25519_sign(&seed, &m);
        let ok = |by, dev: [u8; 16], nonce: [u8; 32], url| verify_register(&key, by, a, &dev, &key, &nonce, url, &sig);
        assert!(ok(Registrar::Device, [1; 16], [2; 32], "https://s.example").is_ok());
        assert!(ok(Registrar::Kit, [1; 16], [2; 32], "https://s.example").is_err());
        assert!(ok(Registrar::Approver, [1; 16], [2; 32], "https://s.example").is_err());
        assert!(ok(Registrar::KitKey, [1; 16], [2; 32], "https://s.example").is_err());
        assert!(ok(Registrar::Device, [3; 16], [2; 32], "https://s.example").is_err());
        assert!(ok(Registrar::Device, [1; 16], [3; 32], "https://s.example").is_err());
        assert!(ok(Registrar::Device, [1; 16], [2; 32], "https://t.example").is_err());
        assert_ne!(m, login_input(a, &[1; 16], &[2; 32], "https://s.example"));
        assert_ne!(
            forget_input(a, &[1; 16], &[2; 32], "https://s.example"),
            login_input(a, &[1; 16], &[2; 32], "https://s.example")
        );
    }

    /// [SRV-23], [DS-1]: a removal signature names the signer, the device removed, the challenge and the server, and
    /// is never a forget or a sign-in signature.
    #[test]
    fn remove_is_bound() {
        let a = "U0000000000000000000000000";
        let url = "https://s.example";
        let m = remove_input(a, &[1; 16], &[4; 16], &[2; 32], url);
        assert_ne!(m, remove_input(a, &[1; 16], &[5; 16], &[2; 32], url));
        assert_ne!(m, remove_input(a, &[4; 16], &[1; 16], &[2; 32], url));
        assert_ne!(m, remove_input(a, &[1; 16], &[4; 16], &[3; 32], url));
        assert_ne!(m, remove_input(a, &[1; 16], &[4; 16], &[2; 32], "https://t.example"));
        assert_ne!(m, forget_input(a, &[1; 16], &[2; 32], url));
        assert_ne!(m, login_input(a, &[1; 16], &[2; 32], url));
    }
}
