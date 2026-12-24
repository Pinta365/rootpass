//! The server's state. Identities and stores are durable ([`State::to_value`], [`State::from_value`]); challenges,
//! sessions, mailboxes, signals and rate windows live in memory only, so a restart signs every device out.

use rootcard::encoding::{base64url_decode_fixed, base64url_encode};
use rootcard::json::{Map, Value, canonical};
use rootcard::keys::{KeyType, format_key, parse_key};
use rootpass::head::{EpochRecord, Head};
use rootpass::item::ItemRecord;
use rootpass::keys::StoreId;
use std::collections::BTreeMap;

/// A store at the server: its newest head, its epoch records and the records the head lists ([SRV-6], [SRV-7]).
#[derive(Debug, Clone)]
pub struct StoredStore {
    /// The newest head.
    pub head: Head,
    /// The epoch records after the first epoch, in order ([ROT-4]).
    pub epochs: Vec<EpochRecord>,
    /// The item records, by item id.
    pub records: BTreeMap<[u8; 16], ItemRecord>,
}

/// The step in which the parts of a store and an identity that security changes add to are counted
/// ([SRV-10], [SRV-25]).
pub const STEP: usize = 16 * 1024;

/// What an identity takes besides its stores: its rootcard log, counted four times since it is held parsed, and 8 KiB
/// for its registered devices and keys, in whole [`STEP`]s.
pub(crate) fn base_bytes(log: &[Value]) -> usize {
    let log: usize = log.iter().map(|e| canonical(e).len()).sum();
    (8 * 1024 + 4 * log).next_multiple_of(STEP)
}

impl StoredStore {
    /// The bytes it takes, for quotas ([SRV-10], [SRV-25]): the encrypted body and records, and the rest of the head
    /// (keys, signatures) with the epoch records in whole [`STEP`]s. A rotation or an enrollment adds a few hundred bytes to
    /// that rest, so counted this way it takes no more room except when a step is full.
    pub fn bytes(&self) -> usize {
        let body = self.head.body_ct.len();
        let epochs: usize = self.epochs.iter().map(|e| canonical(&e.to_value()).len()).sum();
        let rest = self.head.to_bytes().len().saturating_sub(body.div_ceil(3) * 4) + epochs;
        body + rest.next_multiple_of(STEP) + self.records.values().map(|r| r.ct.len() + 128).sum::<usize>()
    }

    /// The bytes of a head write that carries the whole store ([SRV-28]), which is a little more than the answer to a
    /// read. The records' are computed, not encoded: a store can be tens of MiB.
    pub fn json_len(&self) -> usize {
        let base64 = |n: usize| (n * 4).div_ceil(3);
        let digits = |n: u64| n.checked_ilog10().unwrap_or(0) as usize + 1;
        // `{"ct":"","epoch":,"id":"","nonce":"","rev":,"store":"","v":1}` and a comma; the id again in `present`.
        let fixed = 61 + 1 + 2 * base64(16) + base64(12) + base64(16) + 3;
        let records: usize = self
            .records
            .values()
            .map(|r| fixed + base64(r.ct.len()) + digits(r.epoch) + digits(r.rev))
            .sum();
        let epochs: usize = self.epochs.iter().map(|e| canonical(&e.to_value()).len() + 1).sum();
        // `{"epochs":[],"head":,"present":[],"records":[]}`
        47 + self.head.to_bytes().len() + epochs + records
    }
}

/// An identity at the server.
#[derive(Debug, Clone)]
pub struct Identity {
    /// The newest rootcard log the server has verified (rootcard [VER-4]).
    pub log: Vec<Value>,
    /// The hash of its current instance ([SRV-4]).
    pub instance: [u8; 32],
    /// Registered devices: id → auth key.
    pub devices: BTreeMap<[u8; 16], [u8; 32]>,
    /// Stores by id.
    pub stores: BTreeMap<StoreId, StoredStore>,
    /// Whether the server keeps a copy of the stores ([SRV-16]).
    pub mode: Mode,
    /// The kit `auth` key of a password identity ([KIT-5], [SRV-22]).
    pub kit: Option<[u8; 32]>,
    /// When each registered device last signed in, rounded down to the hour ([SRV-24]).
    pub seen: BTreeMap<[u8; 16], i64>,
}

impl Identity {
    /// The bytes its stores take ([`StoredStore::bytes`]), for its own quota.
    pub fn bytes(&self) -> usize {
        self.stores.values().map(StoredStore::bytes).sum()
    }

    /// Everything durable it takes, for the limit of the whole server: its stores, log and devices.
    pub fn held(&self) -> usize {
        self.bytes() + base_bytes(&self.log)
    }
}

/// The sync mode of an identity ([SRV-16]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// The server keeps the newest head and records of each store (the default).
    #[default]
    Copy,
    /// The server keeps no store; devices sync directly with each other ([SRV-17]).
    Direct,
}

impl Mode {
    /// The name in requests and the state file.
    pub fn name(self) -> &'static str {
        match self {
            Mode::Copy => "copy",
            Mode::Direct => "direct",
        }
    }

    /// Parse a name.
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "copy" => Some(Mode::Copy),
            "direct" => Some(Mode::Direct),
            _ => None,
        }
    }
}

/// A queued signal for direct sync ([SRV-17]).
#[derive(Debug, Clone)]
pub struct Signal {
    /// The sending device.
    pub from: [u8; 16],
    /// The opaque message.
    pub msg: Vec<u8>,
    /// When it expires.
    pub expires: i64,
}

/// An issued challenge.
#[derive(Debug, Clone)]
pub struct Challenge {
    /// The identity it was issued for.
    pub account: String,
    /// When it expires.
    pub expires: i64,
}

/// A session ([SRV-12]).
#[derive(Debug, Clone)]
pub struct Session {
    /// The identity.
    pub account: String,
    /// The device.
    pub device: [u8; 16],
    /// The rootcard instance it was opened in.
    pub instance: [u8; 32],
    /// When it ends.
    pub expires: i64,
}

/// A mailbox message ([SRV-8]).
#[derive(Debug, Clone)]
pub struct Mailbox {
    /// The opaque message.
    pub msg: Vec<u8>,
    /// When it expires.
    pub expires: i64,
    /// Whether it was posted without a session ([SRV-22]); those do not count against the identity's cap.
    pub open: bool,
}

/// Everything the server holds.
#[derive(Debug, Clone, Default)]
pub struct State {
    /// Identities by account id.
    pub identities: BTreeMap<String, Identity>,
    /// Challenges by value.
    pub challenges: BTreeMap<[u8; 32], Challenge>,
    /// Sessions by SHA-256 of the token.
    pub sessions: BTreeMap<[u8; 32], Session>,
    /// Mailboxes by identity and name.
    pub mailboxes: BTreeMap<(String, [u8; 32]), Mailbox>,
    /// Signals by identity and receiving device ([SRV-17]).
    pub signals: BTreeMap<(String, [u8; 16]), Vec<Signal>>,
    /// Rate windows: key → (window, count).
    pub rates: BTreeMap<String, (i64, u32)>,
}

fn bad() -> rootpass::Error {
    rootpass::Error::Rootcard(rootcard::Error::BadField)
}

fn get<'a>(m: &'a Map, k: &str) -> rootpass::Result<&'a Value> {
    m.get(k).ok_or_else(bad)
}

fn arr<'a>(m: &'a Map, k: &str) -> rootpass::Result<&'a Vec<Value>> {
    get(m, k)?.as_array().ok_or_else(bad)
}

fn text<'a>(m: &'a Map, k: &str) -> rootpass::Result<&'a str> {
    get(m, k)?.as_str().ok_or_else(bad)
}

fn fixed<const N: usize>(m: &Map, k: &str) -> rootpass::Result<[u8; N]> {
    Ok(base64url_decode_fixed::<N>(text(m, k)?)?)
}

fn identity_to_value(account: &str, id: &Identity) -> Value {
    let devices: Vec<Value> = id
        .devices
        .iter()
        .map(|(d, k)| {
            let mut m = Map::new()
                .with("id", base64url_encode(d))
                .with("auth", format_key(KeyType::Ed25519, k));
            if let Some(t) = id.seen.get(d) {
                m.insert("seen", (*t).into());
            }
            m.into()
        })
        .collect();
    let stores: Vec<Value> = id
        .stores
        .values()
        .map(|s| {
            Map::new()
                .with(
                    "head",
                    rootcard::json::parse_json(&s.head.to_bytes()).unwrap_or_else(|_| Map::new().into()),
                )
                .with("epochs", s.epochs.iter().map(EpochRecord::to_value).collect::<Vec<_>>())
                .with(
                    "records",
                    s.records.values().map(|r| r.to_map().into()).collect::<Vec<Value>>(),
                )
                .into()
        })
        .collect();
    let mut m = Map::new()
        .with("account", account)
        .with("log", id.log.clone())
        .with("instance", base64url_encode(&id.instance))
        .with("devices", devices)
        .with("stores", stores)
        .with("mode", id.mode.name());
    if let Some(k) = &id.kit {
        m.insert("kit", format_key(KeyType::Ed25519, k).into());
    }
    m.into()
}

impl State {
    /// The durable part as JSON: identities with their logs, devices and stores.
    pub fn to_value(&self) -> Value {
        let ids: Vec<Value> = self.identities.iter().map(|(a, id)| identity_to_value(a, id)).collect();
        Map::new().with("v", 1i64).with("identities", ids).into()
    }

    /// One identity as a file of its own ([SRV-19]): `{ "v": 1, "identities": [ … ] }` with that identity only, so a
    /// directory of them reads like one state file per identity.
    pub fn identity_value(&self, account: &str) -> Option<Value> {
        let id = self.identities.get(account)?;
        Some(
            Map::new()
                .with("v", 1i64)
                .with("identities", vec![identity_to_value(account, id)])
                .into(),
        )
    }

    /// Add the identities of a state file (or of one identity's file) to this state. → `bad_field` on a duplicate
    pub fn merge_value(&mut self, v: &Value) -> rootpass::Result<()> {
        for (account, id) in State::from_value(v)?.identities {
            if self.identities.insert(account, id).is_some() {
                return Err(bad());
            }
        }
        Ok(())
    }

    /// Load the durable part. Heads and records are parsed again; logs were verified when they were stored.
    pub fn from_value(v: &Value) -> rootpass::Result<State> {
        let m = v.as_object().ok_or_else(bad)?;
        if get(m, "v")?.as_int() != Some(1) {
            return Err(rootpass::Error::Rootcard(rootcard::Error::UnsupportedVersion));
        }
        let mut state = State::default();
        for iv in arr(m, "identities")? {
            let im = iv.as_object().ok_or_else(bad)?;
            let mut devices = BTreeMap::new();
            let mut seen = BTreeMap::new();
            for dv in arr(im, "devices")? {
                let dm = dv.as_object().ok_or_else(bad)?;
                let id = fixed::<16>(dm, "id")?;
                devices.insert(id, parse_key(text(dm, "auth")?, KeyType::Ed25519)?);
                // Files written before [SRV-24] have no `seen`.
                if let Some(v) = dm.get("seen") {
                    seen.insert(id, v.as_int().ok_or_else(bad)?);
                }
            }
            let mut stores = BTreeMap::new();
            for sv in arr(im, "stores")? {
                let sm = sv.as_object().ok_or_else(bad)?;
                let head = Head::from_value(get(sm, "head")?)?;
                let epochs = arr(sm, "epochs")?
                    .iter()
                    .map(EpochRecord::from_value)
                    .collect::<rootpass::Result<_>>()?;
                let mut records = BTreeMap::new();
                for rv in arr(sm, "records")? {
                    let r = ItemRecord::from_value(rv)?;
                    records.insert(r.id, r);
                }
                stores.insert(head.store, StoredStore { head, epochs, records });
            }
            state.identities.insert(
                text(im, "account")?.to_string(),
                Identity {
                    log: arr(im, "log")?.clone(),
                    instance: fixed::<32>(im, "instance")?,
                    devices,
                    stores,
                    // Files written before [SRV-16] have no mode.
                    mode: match im.get("mode") {
                        None => Mode::Copy,
                        Some(v) => v.as_str().and_then(Mode::parse).ok_or_else(bad)?,
                    },
                    seen,
                    kit: match im.get("kit") {
                        None => None,
                        Some(_) => Some(parse_key(text(im, "kit")?, KeyType::Ed25519)?),
                    },
                },
            );
        }
        Ok(state)
    }
}
