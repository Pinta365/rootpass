//! Devices: the device half and the keys derived from `R ‖ D` (SPEC §4, [UNL-1] step 2).

use crate::error::{Error, Result};
use crate::schema;
use rootcard::crypto::{ed25519_public, frame_map, hkdf, sha256, usable_seed, x25519_public};
use rootcard::json::Map;
use zeroize::Zeroizing;

/// A device id: 16 random bytes ([DEV-1]).
pub type DeviceId = [u8; 16];

fn ctx(account: &str, device: &DeviceId) -> Map {
    Map::new().with("account", account).with("device", schema::b64(device))
}

/// The WebAuthn PRF evaluation input `first` ([DEV-2]).
pub fn prf_input(account: &str, device: &DeviceId) -> [u8; 32] {
    sha256(&frame_map("rootpass/device/prf/v1", &ctx(account, device)))
}

/// The key that caches `R` on the device under `D` ([UNL-1] step 2).
pub fn cache_key(d: &[u8; 32], account: &str, device: &DeviceId) -> Zeroizing<[u8; 32]> {
    hkdf(d, b"", &frame_map("rootpass/device/cache/v1", &ctx(account, device)))
}

/// A device's secrets, derived from `R ‖ D` ([DEV-5]). Held only while needed.
pub struct DeviceKeys {
    /// The device id.
    pub id: DeviceId,
    box_secret: Zeroizing<[u8; 32]>,
    auth_seed: Zeroizing<[u8; 32]>,
    /// The device's `box` public key. Confidential ([DEV-6], [HED-12]).
    pub box_public: [u8; 32],
    /// The device's `auth` public key.
    pub auth_public: [u8; 32],
    /// `pin(R)` of the `R` these keys were derived from, kept in memory only. A password identity's stores carry it in
    /// their encrypted bodies so that a device with a mistyped password is not enrolled ([PW-5]).
    pub(crate) seed_pin: Zeroizing<[u8; 32]>,
}

impl DeviceKeys {
    /// Derive the device keys ([DEV-5]). An unusable `auth_seed` (rootcard [CRY-9]) → `bad_key`; a device being set up
    /// then draws a new id ([`DeviceKeys::new_device`]).
    pub fn derive(r: &[u8; 32], d: &[u8; 32], account: &str, id: DeviceId) -> Result<Self> {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(r);
        ikm[32..].copy_from_slice(d);
        let c = ctx(account, &id);
        let box_secret = hkdf(ikm.as_ref(), b"", &frame_map("rootpass/device/box/v1", &c));
        let auth_seed = hkdf(ikm.as_ref(), b"", &frame_map("rootpass/device/auth/v1", &c));
        if !usable_seed(&auth_seed) {
            return Err(Error::Rootcard(rootcard::Error::BadKey));
        }
        Ok(DeviceKeys {
            id,
            box_public: x25519_public(&box_secret),
            auth_public: ed25519_public(&auth_seed),
            seed_pin: Zeroizing::new(crate::seed::pin(r)),
            box_secret,
            auth_seed,
        })
    }

    /// Set up a new device: draw device ids until the auth seed is usable ([DEV-5]).
    pub fn new_device<R: crate::Random>(r: &[u8; 32], d: &[u8; 32], account: &str, rng: &mut R) -> Result<Self> {
        for _ in 0..rootcard::crypto::DRAW_ATTEMPTS {
            match Self::derive(r, d, account, rng.bytes()) {
                Err(Error::Rootcard(rootcard::Error::BadKey)) => continue,
                other => return other,
            }
        }
        Err(Error::Rootcard(rootcard::Error::BadKey))
    }

    /// The X25519 secret for unwrapping.
    pub(crate) fn box_secret(&self) -> &[u8; 32] {
        &self.box_secret
    }

    /// `pin(R)` for an enrollment request of a password identity ([ENR-3], [PW-5]).
    pub fn seed_pin(&self) -> &[u8; 32] {
        &self.seed_pin
    }

    /// Sign with the device auth key (server sign-in, [SRV-5]).
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        rootcard::crypto::ed25519_sign(&self.auth_seed, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::testing::TestRandom;

    const ACCOUNT: &str = "0000000000000000000000000000000000000000000000000000";

    /// [DEV-5], [DEV-6]: both halves matter, and the context separates devices.
    #[test]
    fn keys_need_both_halves() {
        let mut rng = TestRandom::new(b"device");
        let r: [u8; 32] = rng.bytes();
        let d: [u8; 32] = rng.bytes();
        let k = DeviceKeys::new_device(&r, &d, ACCOUNT, &mut rng).unwrap();
        let again = DeviceKeys::derive(&r, &d, ACCOUNT, k.id).unwrap();
        assert_eq!(k.box_public, again.box_public);
        assert_eq!(k.auth_public, again.auth_public);
        for (r2, d2) in [([1u8; 32], d), (r, [1u8; 32])] {
            let other = DeviceKeys::derive(&r2, &d2, ACCOUNT, k.id).unwrap();
            assert_ne!(k.box_public, other.box_public);
            assert_ne!(k.auth_public, other.auth_public);
        }
        let mut id2 = k.id;
        id2[0] ^= 1;
        assert_ne!(
            DeviceKeys::derive(&r, &d, ACCOUNT, id2).unwrap().box_public,
            k.box_public
        );
        assert_ne!(prf_input(ACCOUNT, &k.id), prf_input(ACCOUNT, &id2));
        assert_ne!(*cache_key(&d, ACCOUNT, &k.id), *cache_key(&d, ACCOUNT, &id2));
    }

    /// [DEV-5]: an unusable auth seed (about one id in 256) is refused with `bad_key`, and setting up a device draws
    /// another id.
    #[test]
    fn an_unusable_auth_seed_draws_another_id() {
        /// Gives `first` as the first draw, then the seeded bytes.
        struct First(Option<DeviceId>, TestRandom);
        impl crate::Random for First {
            fn fill(&mut self, out: &mut [u8]) {
                match self.0.take() {
                    Some(id) => out.copy_from_slice(&id),
                    None => self.1.fill(out),
                }
            }
        }
        let (r, d) = ([1u8; 32], [2u8; 32]);
        let mut rng = TestRandom::new(b"unusable");
        let bad = (0..10_000)
            .map(|_| rng.bytes::<16>())
            .find(|id| DeviceKeys::derive(&r, &d, ACCOUNT, *id).is_err())
            .unwrap();
        assert_eq!(
            DeviceKeys::derive(&r, &d, ACCOUNT, bad).err(),
            Some(Error::Rootcard(rootcard::Error::BadKey))
        );
        let k = DeviceKeys::new_device(&r, &d, ACCOUNT, &mut First(Some(bad), rng)).unwrap();
        assert_ne!(k.id, bad);
    }
}
