//! Keys derived from the store key ([HED-7], [ITM-2]) and wrapping ([HED-8]).

use crate::error::{Error, Result};
use crate::schema;
use rootcard::crypto::{
    aes_gcm_decrypt, aes_gcm_encrypt, ed25519_public, frame_map, hkdf, usable_seed, x25519, x25519_public,
};
use rootcard::json::Map;
use zeroize::Zeroizing;

/// A store id: 16 random bytes.
pub type StoreId = [u8; 16];

/// The store key `VK` of one epoch.
pub struct StoreKey(Zeroizing<[u8; 32]>);

fn epoch_ctx(account: &str, store: &StoreId, epoch: u64) -> Map {
    Map::new()
        .with("account", account)
        .with("epoch", schema::int(epoch))
        .with("store", schema::b64(store))
}

impl StoreKey {
    /// A new store key for `epoch`: drawn until its head seed is usable ([HED-7], rootcard [CRY-9]).
    pub fn generate<R: crate::Random>(rng: &mut R, account: &str, store: &StoreId, epoch: u64) -> Result<Self> {
        for _ in 0..rootcard::crypto::DRAW_ATTEMPTS {
            let mut vk = Zeroizing::new([0u8; 32]);
            rng.fill(vk.as_mut());
            let k = StoreKey(vk);
            if usable_seed(&k.head_seed(account, store, epoch)) {
                return Ok(k);
            }
        }
        Err(Error::Rootcard(rootcard::Error::BadKey))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `head_seed` ([HED-7]).
    pub(crate) fn head_seed(&self, account: &str, store: &StoreId, epoch: u64) -> Zeroizing<[u8; 32]> {
        hkdf(
            self.0.as_ref(),
            b"",
            &frame_map("rootpass/head/key/v1", &epoch_ctx(account, store, epoch)),
        )
    }

    /// The head key's public part ([HED-7]).
    pub fn head_public(&self, account: &str, store: &StoreId, epoch: u64) -> [u8; 32] {
        ed25519_public(&self.head_seed(account, store, epoch))
    }

    /// `body_key` ([HED-7]).
    pub(crate) fn body_key(&self, account: &str, store: &StoreId, epoch: u64) -> Zeroizing<[u8; 32]> {
        hkdf(
            self.0.as_ref(),
            b"",
            &frame_map("rootpass/body/key/v1", &epoch_ctx(account, store, epoch)),
        )
    }

    /// `item_key` ([ITM-2]).
    pub(crate) fn item_key(&self, account: &str, store: &StoreId, epoch: u64, item: &[u8; 16]) -> Zeroizing<[u8; 32]> {
        let ctx = epoch_ctx(account, store, epoch).with("id", schema::b64(item));
        hkdf(self.0.as_ref(), b"", &frame_map("rootpass/item/key/v1", &ctx))
    }
}

/// A wrap of `VK` to a box key ([HED-8]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrap {
    /// The ephemeral X25519 public key.
    pub epk: [u8; 32],
    /// The AES-GCM nonce.
    pub nonce: [u8; 12],
    /// `VK` encrypted, with the tag: 48 bytes.
    pub ct: [u8; 48],
}

fn wrap_key(
    s: &[u8; 32],
    e: &[u8; 32],
    b: &[u8; 32],
    account: &str,
    store: &StoreId,
    epoch: u64,
    id: &str,
) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(e);
    salt[32..].copy_from_slice(b);
    let ctx = epoch_ctx(account, store, epoch).with("id", id);
    hkdf(s, &salt, &frame_map("rootpass/wrap/v1", &ctx))
}

impl Wrap {
    /// Wrap `vk` to the box public key `b` of entry `id` ([HED-8]).
    pub fn new<R: crate::Random>(
        vk: &StoreKey,
        b: &[u8; 32],
        account: &str,
        store: &StoreId,
        epoch: u64,
        id: &str,
        rng: &mut R,
    ) -> Result<Self> {
        let mut e = Zeroizing::new([0u8; 32]);
        rng.fill(e.as_mut());
        let epk = x25519_public(&e);
        let s = x25519(&e, b)?;
        let wk = wrap_key(&s, &epk, b, account, store, epoch, id);
        let nonce: [u8; 12] = rng.bytes();
        let ct = aes_gcm_encrypt(&wk, &nonce, vk.bytes(), b"")?;
        Ok(Wrap {
            epk,
            nonce,
            ct: ct.try_into().map_err(|_| Error::TOO_LARGE)?,
        })
    }

    /// Unwrap with the secret `secret` ([HED-8] first steps; the caller checks the head key and the body). →
    /// `bad_key`, `unlock_failed`
    pub fn open(&self, secret: &[u8; 32], account: &str, store: &StoreId, epoch: u64, id: &str) -> Result<StoreKey> {
        let b = x25519_public(secret);
        let s = x25519(secret, &self.epk)?;
        let wk = wrap_key(&s, &self.epk, &b, account, store, epoch, id);
        // The decrypted buffer holds the store key: wiped as soon as it is copied ([IMP-1]).
        let vk = Zeroizing::new(aes_gcm_decrypt(&wk, &self.nonce, &self.ct, b"")?);
        if vk.len() != 32 {
            return Err(Error::UNLOCK_FAILED);
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&vk);
        Ok(StoreKey(k))
    }

    pub(crate) fn to_map(&self) -> Map {
        Map::new()
            .with("ct", schema::b64(&self.ct))
            .with("epk", schema::x(&self.epk))
            .with("nonce", schema::b64(&self.nonce))
    }

    pub(crate) fn from_map(m: &Map) -> Result<Self> {
        schema::members(m, &["epk", "nonce", "ct"], &[])?;
        Ok(Wrap {
            epk: schema::key(m, "epk", rootcard::keys::KeyType::X25519)?,
            nonce: schema::bytes(m, "nonce")?,
            ct: schema::bytes(m, "ct")?,
        })
    }
}
