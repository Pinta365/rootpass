//! # rootpass-server
//!
//! The rootpass sync server (SPEC §11): per identity, the newest head of each store, its epoch records and the item
//! records it lists, device registrations and sessions, enrollment mailboxes and signals for direct sync. It sees
//! ciphertext only ([SRV-1]); in direct mode it keeps no store at all ([SRV-16]).
//!
//! The server is a state machine: [`Server::handle`] (through [`http::route`]) takes a request, the time and a random
//! source, and changes [`State`]. The application stores the state ([`State::to_value`]) after every change and gives
//! each request its client address for rate limits ([SRV-10]).

#![forbid(unsafe_code)]

pub mod http;
pub mod state;

use rootcard::crypto::sha256;
use rootcard::encoding::{base64url_decode, base64url_decode_fixed, base64url_encode};
use rootcard::json::{Map, Value, canonical, parse_json};
use rootcard::keys::{KeyType, format_key, parse_key};
use rootcard::log::{LogOrder, VerifyOptions, compare_logs, verify_log};
use rootpass::account::Source;
use rootpass::head::{EpochRecord, Head, check_successor};
use rootpass::item::ItemRecord;
use rootpass::keys::StoreId;
use rootpass::server::Registrar;
pub use state::Mode;
pub use state::State;
use state::{Challenge, Identity, Mailbox, Session, Signal, StoredStore};
use std::collections::{BTreeMap, BTreeSet};

/// Challenge lifetime ([SRV-3]).
pub const CHALLENGE_SECONDS: i64 = 60;
/// Session lifetime ([SRV-12]).
pub const SESSION_SECONDS: i64 = 12 * 3600;
/// Mailbox lifetime ([SRV-8]).
pub const MAILBOX_SECONDS: i64 = 600;
/// Largest mailbox message ([SRV-8]).
pub const MAILBOX_LIMIT: usize = rootpass::enroll::REQUEST_LIMIT;
/// Signal lifetime ([SRV-17]).
pub const SIGNAL_SECONDS: i64 = 60;
/// Signals queued per receiving device ([SRV-17]).
pub const SIGNAL_QUEUE: usize = 16;
/// Largest request body, except for a store ([SRV-11]).
pub const MAX_BODY: usize = 8 * 1024 * 1024;
/// Largest body of a head write ([SRV-11]): what a client reads at most of a store ([LIM-1]), since a first upload and a
/// rotation carry every record of it.
pub const MAX_STORE_BODY: usize = 64 * 1024 * 1024;
/// The most a store may take as JSON to grow ([SRV-28]): what a client reads and sends at most ([LIM-1]), less room for
/// what a rotation or an enrollment adds to a store at the limit.
pub const MAX_STORE_JSON: usize = MAX_STORE_BODY - 1024 * 1024;
/// Rate limit window and the requests per window per address for sign-in endpoints ([SRV-10]). An identity is never
/// charged for a request that proves nothing, so that whoever knows an account id cannot lock it out.
pub const RATE_WINDOW: i64 = 60;
/// See [`RATE_WINDOW`].
pub const RATE_LIMIT: u32 = 30;
/// Seconds over which new password identities per address are counted ([SRV-10]).
pub const NEW_WINDOW: i64 = 3600;
/// Most devices an identity registers ([SRV-21], [SRV-22], [SRV-4]): as many as a head has key entries ([HED-5]).
pub const MAX_DEVICES: usize = 32;
/// Most mailboxes an identity's sessions hold at once ([SRV-8]); enrollment needs one or two.
pub const MAX_MAILBOXES: usize = 8;

/// Bytes of signals, and apart from them of mailbox messages, that the whole server holds at once ([SRV-26]); each entry
/// counts [`ENTRY`] bytes more than its message.
pub const MAX_SIGNAL_BYTES: usize = 16 * 1024 * 1024;
/// See [`MAX_SIGNAL_BYTES`].
pub const MAX_MAILBOX_BYTES: usize = 8 * 1024 * 1024;
/// What an entry takes besides its message.
const ENTRY: usize = 256;

/// The server's configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// The server's origin (`https://sync.example.com`): the proof recipient and sign-in `url` ([SRV-11]).
    pub origin: String,
    /// The rootcard realms the server accepts (rootcard [RLM-3]).
    pub realms: Vec<String>,
    /// Stores per identity ([SRV-15] `quota`).
    pub max_stores: usize,
    /// Bytes of heads and records per identity ([SRV-15] `quota`).
    pub max_bytes: usize,
    /// STUN and TURN servers for direct sync, as WebRTC `RTCIceServer` objects ([SRV-18]).
    pub ice: Vec<Value>,
    /// Whether identities with a master password are served here ([SRV-20]). On unless the operator turns it off.
    pub password_accounts: bool,
    /// Whether rootcard identities are served here ([SRV-20]). On unless the operator turns it off.
    pub rootcard_accounts: bool,
    /// Sign-in requests per address per [`RATE_WINDOW`] ([SRV-10]); [`RATE_LIMIT`] unless the operator sets another.
    pub rate_limit: u32,
    /// Identities on the whole server; a new one beyond it is refused with `quota` ([SRV-25]). None: no limit.
    pub max_identities: Option<usize>,
    /// Bytes the whole server holds at most, counted as [`Identity::held`] does: a request that would take more is
    /// refused with `quota` ([SRV-25]), one that takes no more than before never is. None: no limit.
    pub max_total_bytes: Option<usize>,
    /// The most a store may take as JSON to grow ([SRV-28]): [`MAX_STORE_JSON`]. Not an operator's setting, since it
    /// follows from what clients read; tests lower it.
    pub max_store_json: usize,
}

impl Config {
    /// A configuration with the default realm `global` and quotas of 16 stores and 64 MiB per identity.
    pub fn new(origin: impl Into<String>) -> Config {
        Config {
            origin: origin.into(),
            realms: vec!["global".into()],
            max_stores: 16,
            max_bytes: 64 * 1024 * 1024,
            ice: Vec::new(),
            password_accounts: true,
            rootcard_accounts: true,
            rate_limit: RATE_LIMIT,
            max_identities: None,
            max_total_bytes: None,
            max_store_json: MAX_STORE_JSON,
        }
    }
}

/// The operator's limit a request was refused over ([SRV-10], [SRV-25]), for the operator's log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// [`Config::max_stores`].
    Stores,
    /// [`Config::max_bytes`].
    Bytes,
    /// [`Config::max_identities`].
    Identities,
    /// [`Config::max_total_bytes`].
    TotalBytes,
}

/// An error answer: an HTTP status and a stable code ([SRV-15]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// The status.
    pub status: u16,
    /// The code.
    pub code: &'static str,
    /// Extra members of the answer (the stored head on `stale`, [SRV-14]).
    pub extra: Option<Map>,
}

impl ApiError {
    pub(crate) fn new(status: u16, code: &'static str) -> ApiError {
        ApiError {
            status,
            code,
            extra: None,
        }
    }

    /// The answer body.
    pub fn to_value(&self) -> Value {
        let m = self.extra.clone().unwrap_or_default();
        m.with("code", self.code).into()
    }
}

impl From<rootcard::Error> for ApiError {
    fn from(e: rootcard::Error) -> ApiError {
        match e {
            rootcard::Error::TooLarge => ApiError::new(413, "too_large"),
            e => ApiError::new(400, e.code()),
        }
    }
}

impl From<rootpass::Error> for ApiError {
    fn from(e: rootpass::Error) -> ApiError {
        match e {
            rootpass::Error::Rootcard(e) => e.into(),
            rootpass::Error::Stale | rootpass::Error::Fork => ApiError::new(409, e.code()),
            e => ApiError::new(400, e.code()),
        }
    }
}

const UNAUTHORIZED: ApiError = ApiError {
    status: 401,
    code: "unauthorized",
    extra: None,
};
const NOT_FOUND: ApiError = ApiError {
    status: 404,
    code: "not_found",
    extra: None,
};
const BAD_FIELD: ApiError = ApiError {
    status: 400,
    code: "bad_field",
    extra: None,
};

/// The result of a handler.
pub type ApiResult<T> = Result<T, ApiError>;

/// A random source: fills the buffer from a secure generator.
pub type Random<'a> = &'a mut dyn FnMut(&mut [u8]);

/// A verified session ([SRV-12]).
#[derive(Debug, Clone)]
pub struct Auth {
    /// The identity.
    pub account: String,
    /// The device.
    pub device: [u8; 16],
    token_hash: [u8; 32],
}

/// The server.
#[derive(Debug)]
pub struct Server {
    /// The configuration.
    pub config: Config,
    /// The state; persist it after a change.
    pub state: State,
    /// Identities whose durable state may have changed since [`Server::take_touched`] ([SRV-19]).
    touched: std::collections::BTreeSet<String>,
    /// The bytes each identity holds and their sum, for the limit of the whole server ([`Server::measure`]).
    sizes: BTreeMap<String, usize>,
    total: usize,
    /// The limit the last refused request met, until [`Server::take_refused`].
    refused: Option<Limit>,
    /// New password identities by client address in the current [`NEW_WINDOW`]: address → (window, count).
    created: BTreeMap<String, (i64, u32)>,
}

fn obj(v: &Value) -> ApiResult<&Map> {
    v.as_object().ok_or(BAD_FIELD)
}

fn field<'a>(m: &'a Map, k: &str) -> ApiResult<&'a Value> {
    m.get(k).ok_or(BAD_FIELD)
}

fn string<'a>(m: &'a Map, k: &str) -> ApiResult<&'a str> {
    field(m, k)?.as_str().ok_or(BAD_FIELD)
}

fn fixed<const N: usize>(s: &str) -> ApiResult<[u8; N]> {
    base64url_decode_fixed::<N>(s).map_err(|_| BAD_FIELD)
}

fn members(m: &Map, allowed: &[&str]) -> ApiResult<()> {
    if m.keys().all(|k| allowed.contains(&k)) {
        Ok(())
    } else {
        Err(BAD_FIELD)
    }
}

fn b64(bytes: &[u8]) -> Value {
    base64url_encode(bytes).into()
}

fn value_of(bytes: &[u8]) -> Value {
    parse_json(bytes).unwrap_or_else(|_| Map::new().into())
}

impl Server {
    /// A server over `state`.
    pub fn new(config: Config, state: State) -> Server {
        let sizes: BTreeMap<String, usize> = state.identities.iter().map(|(a, i)| (a.clone(), i.held())).collect();
        Server {
            config,
            total: sizes.values().sum(),
            sizes,
            state,
            refused: None,
            touched: Default::default(),
            created: Default::default(),
        }
    }

    /// Count the touched identities' bytes again, after a change.
    pub(crate) fn measure(&mut self) {
        for account in &self.touched {
            let old = match self.state.identities.get(account) {
                Some(id) => {
                    let bytes = id.held();
                    self.total += bytes;
                    self.sizes.insert(account.clone(), bytes)
                }
                None => self.sizes.remove(account),
            };
            self.total -= old.unwrap_or(0);
        }
    }

    /// The bytes the whole server holds, as [`Config::max_total_bytes`] counts them.
    pub fn held(&self) -> usize {
        self.total
    }

    /// The operator's limit a request was refused over since the last call, if any.
    pub fn take_refused(&mut self) -> Option<Limit> {
        self.refused.take()
    }

    fn refuse(&mut self, limit: Limit) -> ApiError {
        self.refused = Some(limit);
        ApiError::new(507, "quota")
    }

    /// Refuse what would grow from `old` to `new` bytes when the whole server has no room for the difference
    /// ([SRV-25]). What does not grow always passes, also when the operator lowered the limit. → 507 `quota`
    fn check_total(&mut self, old: usize, new: usize) -> ApiResult<()> {
        let max = self.config.max_total_bytes.unwrap_or(usize::MAX);
        if new > old && self.total.saturating_add(new - old) > max {
            return Err(self.refuse(Limit::TotalBytes));
        }
        Ok(())
    }

    /// Refuse a new identity, or a longer log of one held here, when the whole server is at one of the operator's
    /// limits ([SRV-25]). → 507 `quota`
    fn check_room(&mut self, account: &str, log: &[Value]) -> ApiResult<()> {
        let old = self.state.identities.get(account).map(|id| state::base_bytes(&id.log));
        let max = self.config.max_identities.unwrap_or(usize::MAX);
        if old.is_none() && self.state.identities.len() >= max {
            return Err(self.refuse(Limit::Identities));
        }
        self.check_total(old.unwrap_or(0), state::base_bytes(log))
    }

    /// The identities whose durable state may have changed since the last call, so that an application that stores
    /// identities apart writes only those ([SRV-19]). An identity that no longer exists was forgotten.
    pub fn take_touched(&mut self) -> Vec<String> {
        std::mem::take(&mut self.touched).into_iter().collect()
    }

    /// Mark identities as changed, so that the next [`Server::take_touched`] names them (to write them all out).
    pub fn touch(&mut self, accounts: &[String]) {
        self.touched.extend(accounts.iter().cloned());
    }

    fn options(&self, now: i64) -> VerifyOptions {
        VerifyOptions::new(self.config.realms.iter().cloned()).at(now)
    }

    /// Count a request against the rate limit of `key` ([SRV-10]). → `rate_limited`
    pub fn rate(&mut self, key: &str, now: i64) -> ApiResult<()> {
        let window = now.div_euclid(RATE_WINDOW);
        let e = self.state.rates.entry(key.to_string()).or_insert((window, 0));
        if e.0 != window {
            *e = (window, 0);
        }
        e.1 += 1;
        if e.1 > self.config.rate_limit {
            return Err(ApiError::new(429, "rate_limited"));
        }
        Ok(())
    }

    /// Count a new password identity from `client`: an hour allows a third of what the rate limit allows a minute, 10
    /// by default, so that one address cannot fill the server with them ([SRV-10]). → `rate_limited`
    fn count_new(&mut self, client: &str, now: i64) -> ApiResult<()> {
        let window = now.div_euclid(NEW_WINDOW);
        let e = self.created.entry(client.to_string()).or_insert((window, 0));
        if e.0 != window {
            *e = (window, 0);
        }
        if e.1 >= (self.config.rate_limit / 3).max(1) {
            return Err(ApiError::new(429, "rate_limited"));
        }
        e.1 += 1;
        Ok(())
    }

    /// Drop expired challenges, sessions, mailboxes and rate windows.
    pub fn sweep(&mut self, now: i64) {
        let s = &mut self.state;
        s.challenges.retain(|_, c| c.expires > now);
        s.sessions.retain(|_, x| x.expires > now);
        s.mailboxes.retain(|_, m| m.expires > now);
        for q in s.signals.values_mut() {
            q.retain(|x| x.expires > now);
        }
        s.signals.retain(|_, q| !q.is_empty());
        let window = now.div_euclid(RATE_WINDOW);
        s.rates.retain(|_, (w, _)| *w == window);
        let window = now.div_euclid(NEW_WINDOW);
        self.created.retain(|_, (w, _)| *w == window);
    }

    /// The kind of `account`, refusing a kind the operator has turned off ([SRV-20]).
    /// → `bad_field`, 403 `not_allowed`
    fn check_kind(&self, account: &str) -> ApiResult<Source> {
        let source = rootpass::account::source(account)?;
        let allowed = match source {
            Source::Password => self.config.password_accounts,
            Source::Rootcard => self.config.rootcard_accounts,
        };
        if !allowed {
            return Err(ApiError::new(403, "not_allowed"));
        }
        Ok(source)
    }

    /// `POST /v0/challenge` ([SRV-3], [SRV-5]).
    pub fn challenge(&mut self, body: &Value, now: i64, random: Random) -> ApiResult<Value> {
        let m = obj(body)?;
        members(m, &["account"])?;
        let account = string(m, "account")?;
        self.check_kind(account)?;
        let mut c = [0u8; 32];
        random(&mut c);
        let expires = now + CHALLENGE_SECONDS;
        self.state.challenges.insert(
            c,
            Challenge {
                account: account.to_string(),
                expires,
            },
        );
        Ok(Map::new().with("challenge", b64(&c)).with("expires", expires).into())
    }

    /// Use a challenge once for `account` ([SRV-3]). → `unauthorized`
    fn take_challenge(&mut self, c: &[u8; 32], account: &str, now: i64) -> ApiResult<()> {
        match self.state.challenges.remove(c) {
            Some(ch) if ch.account == account && ch.expires > now => Ok(()),
            _ => Err(UNAUTHORIZED),
        }
    }

    /// Verify a log and a rootcard account proof against the newest log the server knows ([SRV-3], rootcard [VER-4],
    /// [PRF-4]), and keep the newer log. Drops registrations and sessions at a newer instance ([SRV-4]). Returns the
    /// account.
    ///
    /// With `keep_room` a log too long for the server's limit is refused ([SRV-25]); forgetting passes `false`, so that
    /// a full server never stops a deletion.
    fn check_proof(&mut self, m: &Map, now: i64, keep_room: bool) -> ApiResult<String> {
        let log = field(m, "log")?.as_array().ok_or(BAD_FIELD)?.clone();
        let proof = field(m, "proof")?;
        let pm = obj(proof)?;
        if string(pm, "by")? != "account" {
            return Err(BAD_FIELD);
        }
        let account = string(pm, "account")?.to_string();
        self.check_kind(&account)?;
        let challenge = fixed::<32>(string(pm, "challenge")?)?;
        self.take_challenge(&challenge, &account, now)?;
        let options = self.options(now);
        let given = verify_log(&log, &options)?;
        if given.account != account {
            return Err(rootcard::Error::AccountMismatch.into());
        }
        let newest = match self.state.identities.get(&account) {
            Some(id) => match compare_logs(&id.log, &log)? {
                LogOrder::Newer => log,
                LogOrder::Same | LogOrder::Older => id.log.clone(),
                LogOrder::Fork => return Err(rootcard::Error::Fork.into()),
            },
            None => log,
        };
        let state = rootcard::proof::verify_proof(proof, &newest, &challenge, &self.config.origin, &options)?;
        let instance = state
            .instance
            .as_ref()
            .map(|i| i.hash)
            .ok_or(rootcard::Error::NoInstance)?;
        if keep_room {
            self.check_room(&account, &newest)?;
        }
        self.touched.insert(account.clone());
        let id = self
            .state
            .identities
            .entry(account.clone())
            .or_insert_with(|| Identity {
                kit: None,
                log: Vec::new(),
                instance,
                devices: BTreeMap::new(),
                stores: BTreeMap::new(),
                mode: Mode::Copy,
                seen: BTreeMap::new(),
            });
        id.log = newest;
        if id.instance != instance {
            // [SRV-4]: a newer rootcard instance ends every registration and session of the identity.
            id.instance = instance;
            id.devices.clear();
            id.seen.clear();
            self.state.sessions.retain(|_, s| s.account != account);
            self.state.signals.retain(|(a, _), _| *a != account);
        }
        Ok(account)
    }

    /// Note a device's sign-in ([SRV-24]), rounded down to the hour so that the identity is written at most once an
    /// hour for it.
    fn mark_seen(&mut self, account: &str, device: [u8; 16], now: i64) {
        let hour = now - now.rem_euclid(3600);
        if let Some(id) = self.state.identities.get_mut(account)
            && id.devices.contains_key(&device)
            && id.seen.get(&device) != Some(&hour)
        {
            id.seen.insert(device, hour);
            self.touched.insert(account.to_string());
        }
    }

    /// Whether a durable change is waiting to be stored ([`Server::take_touched`]).
    pub fn has_touched(&self) -> bool {
        !self.touched.is_empty()
    }

    fn open_session(&mut self, account: &str, device: [u8; 16], now: i64, random: Random) -> Value {
        self.mark_seen(account, device, now);
        let mut token = [0u8; 32];
        random(&mut token);
        let expires = now + SESSION_SECONDS;
        let instance = self
            .state
            .identities
            .get(account)
            .map(|i| i.instance)
            .unwrap_or_default();
        self.state.sessions.insert(
            sha256(&token),
            Session {
                account: account.to_string(),
                device,
                instance,
                expires,
            },
        );
        Map::new().with("token", b64(&token)).with("expires", expires).into()
    }

    /// `POST /v0/register` for a password identity ([SRV-21]): its first device, signed by that device's own `auth`
    /// key, which creates the identity; or a device recovering with the kit, signed by the identity's kit `auth` key
    /// ([KIT-5]). Nothing in it depends on the master password alone ([PW-4]).
    fn register_password(&mut self, m: &Map, client: Option<&str>, now: i64, random: Random) -> ApiResult<Value> {
        members(m, &["account", "device", "auth", "by", "nonce", "sig"])?;
        let account = string(m, "account")?.to_string();
        if self.check_kind(&account)? != Source::Password {
            return Err(BAD_FIELD);
        }
        let device = fixed::<16>(string(m, "device")?)?;
        let auth = parse_key(string(m, "auth")?, KeyType::Ed25519)?;
        let nonce = fixed::<32>(string(m, "nonce")?)?;
        let sig = fixed::<64>(string(m, "sig")?)?;
        let by = match string(m, "by")? {
            "device" => Registrar::Device,
            "kit" => Registrar::Kit,
            _ => return Err(BAD_FIELD),
        };
        self.take_challenge(&nonce, &account, now)?;
        let existing = self.state.identities.get(&account);
        let key = match (by, existing) {
            // First come: the id is 128 random bits that the first device made, so there is nothing to take over.
            (Registrar::Device, None) => auth,
            (Registrar::Kit, Some(id)) => id.kit.ok_or(UNAUTHORIZED)?,
            _ => return Err(UNAUTHORIZED),
        };
        rootpass::server::verify_register(&key, by, &account, &device, &auth, &nonce, &self.config.origin, &sig)
            .map_err(|_| UNAUTHORIZED)?;
        self.check_room(&account, &[])?;
        if let (Registrar::Device, Some(client)) = (by, client) {
            self.count_new(client, now)?;
        }
        let id = self
            .state
            .identities
            .entry(account.clone())
            .or_insert_with(|| Identity {
                log: Vec::new(),
                instance: [0; 32],
                devices: Default::default(),
                stores: Default::default(),
                mode: Default::default(),
                kit: None,
                seen: BTreeMap::new(),
            });
        if id.devices.len() >= MAX_DEVICES && !id.devices.contains_key(&device) {
            return Err(ApiError::new(507, "quota"));
        }
        id.devices.insert(device, auth);
        self.touched.insert(account.clone());
        Ok(self.open_session(&account, device, now, random))
    }

    /// [SRV-22]: a key is registered for a password identity only with the session's device signing a fresh challenge,
    /// so that a stolen session token alone cannot add a device or replace the kit key.
    fn check_signed(
        &mut self,
        auth: &Auth,
        m: &Map,
        by: Registrar,
        device: &[u8; 16],
        key: &[u8; 32],
        now: i64,
    ) -> ApiResult<()> {
        if rootpass::account::source(&auth.account)? != Source::Password {
            return Err(ApiError::new(403, "not_allowed"));
        }
        let nonce = fixed::<32>(string(m, "nonce")?)?;
        let sig = fixed::<64>(string(m, "sig")?)?;
        self.take_challenge(&nonce, &auth.account, now)?;
        let signer = *self.identity(auth)?.devices.get(&auth.device).ok_or(UNAUTHORIZED)?;
        rootpass::server::verify_register(
            &signer,
            by,
            &auth.account,
            device,
            key,
            &nonce,
            &self.config.origin,
            &sig,
        )
        .map_err(|_| UNAUTHORIZED)
    }

    /// `POST /v0/devices` ([SRV-22]): a session registers another device of its password identity, as the approver of
    /// an enrollment does ([ENR-4]). A rootcard identity's devices register with a proof instead ([SRV-3]).
    pub fn add_device(&mut self, auth: &Auth, body: &Value, now: i64) -> ApiResult<Value> {
        let m = obj(body)?;
        members(m, &["device", "auth", "nonce", "sig"])?;
        let device = fixed::<16>(string(m, "device")?)?;
        let key = parse_key(string(m, "auth")?, KeyType::Ed25519)?;
        self.check_signed(auth, m, Registrar::Approver, &device, &key, now)?;
        let id = self.identity(auth)?;
        if id.devices.len() >= MAX_DEVICES && !id.devices.contains_key(&device) {
            return Err(ApiError::new(507, "quota"));
        }
        id.devices.insert(device, key);
        Ok(Map::new().into())
    }

    /// `PUT /v0/kit` ([SRV-22], [KIT-5]): a session sets the kit `auth` key of its password identity.
    pub fn put_kit(&mut self, auth: &Auth, body: &Value, now: i64) -> ApiResult<Value> {
        let m = obj(body)?;
        members(m, &["auth", "nonce", "sig"])?;
        let key = parse_key(string(m, "auth")?, KeyType::Ed25519)?;
        self.check_signed(auth, m, Registrar::KitKey, &auth.device, &key, now)?;
        self.identity(auth)?.kit = Some(key);
        Ok(Map::new().into())
    }

    /// `PUT /v0/accounts/<account>/mailbox/<name>` ([SRV-8], [SRV-22]): a device of a password identity that is not
    /// enrolled yet has no session, so it posts its enrollment request by the identity and the mailbox name alone.
    pub fn put_mailbox_open(&mut self, account: &str, name: &str, body: &Value, now: i64) -> ApiResult<Value> {
        if rootpass::account::source(account).map_err(|_| NOT_FOUND)? != Source::Password
            || !self.state.identities.contains_key(account)
        {
            return Err(NOT_FOUND);
        }
        self.check_kind(account)?;
        let auth = Auth {
            account: account.to_string(),
            device: [0; 16],
            token_hash: [0; 32],
        };
        self.store_mailbox(&auth, name, body, now, true)
    }

    /// [`Server::register_from`] for an application that does not know the client's address: it limits new password
    /// identities itself.
    pub fn register(&mut self, body: &Value, now: i64, random: Random) -> ApiResult<Value> {
        self.register_from(body, None, now, random)
    }

    /// `POST /v0/register` ([SRV-3], [SRV-4]; [SRV-21] for a password identity).
    pub fn register_from(&mut self, body: &Value, client: Option<&str>, now: i64, random: Random) -> ApiResult<Value> {
        let m = obj(body)?;
        if m.get("log").is_none() {
            return self.register_password(m, client, now, random);
        }
        members(m, &["log", "proof", "device", "auth"])?;
        let device = fixed::<16>(string(m, "device")?)?;
        let auth = parse_key(string(m, "auth")?, KeyType::Ed25519)?;
        let account = self.check_proof(m, now, true)?;
        if let Some(id) = self.state.identities.get_mut(&account) {
            if id.devices.len() >= MAX_DEVICES && !id.devices.contains_key(&device) {
                return Err(ApiError::new(507, "quota"));
            }
            id.devices.insert(device, auth);
            self.touched.insert(account.clone());
        }
        Ok(self.open_session(&account, device, now, random))
    }

    /// `POST /v0/login` ([SRV-5]).
    pub fn login(&mut self, body: &Value, now: i64, random: Random) -> ApiResult<Value> {
        let m = obj(body)?;
        members(m, &["account", "device", "nonce", "sig"])?;
        let account = string(m, "account")?.to_string();
        self.check_kind(&account)?;
        let device = fixed::<16>(string(m, "device")?)?;
        let nonce = fixed::<32>(string(m, "nonce")?)?;
        let sig = fixed::<64>(string(m, "sig")?)?;
        self.take_challenge(&nonce, &account, now)?;
        let auth = self
            .state
            .identities
            .get(&account)
            .and_then(|i| i.devices.get(&device))
            .copied()
            .ok_or(UNAUTHORIZED)?;
        rootpass::server::verify_login(&auth, &account, &device, &nonce, &self.config.origin, &sig)
            .map_err(|_| UNAUTHORIZED)?;
        Ok(self.open_session(&account, device, now, random))
    }

    /// Check a bearer token ([SRV-12]). → `unauthorized`, 403 `not_allowed` ([SRV-20])
    pub fn session(&self, token: Option<&str>, now: i64) -> ApiResult<Auth> {
        let token = fixed::<32>(token.ok_or(UNAUTHORIZED)?).map_err(|_| UNAUTHORIZED)?;
        let token_hash = sha256(&token);
        let s = self.state.sessions.get(&token_hash).ok_or(UNAUTHORIZED)?;
        let id = self.state.identities.get(&s.account).ok_or(UNAUTHORIZED)?;
        if s.expires <= now || id.instance != s.instance || !id.devices.contains_key(&s.device) {
            return Err(UNAUTHORIZED);
        }
        self.check_kind(&s.account)?;
        Ok(Auth {
            account: s.account.clone(),
            device: s.device,
            token_hash,
        })
    }

    /// `POST /v0/logout`.
    pub fn logout(&mut self, auth: &Auth) -> Value {
        self.state.sessions.remove(&auth.token_hash);
        Map::new().into()
    }

    fn identity(&mut self, auth: &Auth) -> ApiResult<&mut Identity> {
        self.touched.insert(auth.account.clone());
        self.state.identities.get_mut(&auth.account).ok_or(UNAUTHORIZED)
    }

    /// `GET /v0/devices`, with each device's last sign-in where known ([SRV-24]).
    pub fn devices(&mut self, auth: &Auth) -> ApiResult<Value> {
        let id = self.identity(auth)?;
        let list: Vec<Value> = id
            .devices
            .iter()
            .map(|(d, k)| {
                let mut m = Map::new()
                    .with("id", b64(d))
                    .with("auth", format_key(KeyType::Ed25519, k));
                if let Some(t) = id.seen.get(d) {
                    m.insert("seen", (*t).into());
                }
                m.into()
            })
            .collect();
        Ok(Map::new().with("devices", list).into())
    }

    /// `POST /v0/devices/<id>/remove`: the device's sessions end with it ([SRV-4], [SRV-12]). The session's device
    /// signs a fresh challenge ([SRV-23]), so that a stolen session token alone cannot remove a device; a rootcard
    /// identity may still send `{}`, since its devices come back with a rootcard proof.
    pub fn remove_device(&mut self, auth: &Auth, device: &str, body: &Value, now: i64) -> ApiResult<Value> {
        let device = fixed::<16>(device).map_err(|_| NOT_FOUND)?;
        let m = obj(body)?;
        members(m, &["nonce", "sig"])?;
        let password = rootpass::account::source(&auth.account)? == Source::Password;
        if password || !m.is_empty() {
            let nonce = fixed::<32>(string(m, "nonce")?)?;
            let sig = fixed::<64>(string(m, "sig")?)?;
            self.take_challenge(&nonce, &auth.account, now)?;
            let key = *self.identity(auth)?.devices.get(&auth.device).ok_or(UNAUTHORIZED)?;
            let input =
                rootpass::server::remove_input(&auth.account, &auth.device, &device, &nonce, &self.config.origin);
            rootcard::crypto::ed25519_verify(&key, &input, &sig).map_err(|_| UNAUTHORIZED)?;
        }
        let id = self.identity(auth)?;
        id.devices.remove(&device).ok_or(NOT_FOUND)?;
        id.seen.remove(&device);
        let account = auth.account.clone();
        self.state
            .sessions
            .retain(|_, s| !(s.account == account && s.device == device));
        self.state.signals.remove(&(account, device));
        Ok(Map::new().into())
    }

    /// `GET /v0/stores`.
    pub fn stores(&mut self, auth: &Auth) -> ApiResult<Value> {
        let id = self.identity(auth)?;
        let list: Vec<Value> = id
            .stores
            .values()
            .map(|s| {
                Map::new()
                    .with("store", b64(&s.head.store))
                    .with("epoch", s.head.epoch)
                    .with("rev", s.head.rev)
                    .into()
            })
            .collect();
        Ok(Map::new().with("stores", list).into())
    }

    fn store_answer(s: &StoredStore) -> Map {
        Map::new()
            .with("head", value_of(&s.head.to_bytes()))
            .with("epochs", s.epochs.iter().map(EpochRecord::to_value).collect::<Vec<_>>())
    }

    /// `GET /v0/stores/<store>` ([SRV-14]).
    pub fn get_store(&mut self, auth: &Auth, store: &str) -> ApiResult<Value> {
        let store = fixed::<16>(store).map_err(|_| NOT_FOUND)?;
        let s = self.identity(auth)?.stores.get(&store).ok_or(NOT_FOUND)?;
        let records: Vec<Value> = s.records.values().map(|r| r.to_map().into()).collect();
        Ok(Self::store_answer(s).with("records", records).into())
    }

    /// Whether a head write of `length` bytes may be read and parsed ([SRV-26]). One that cannot fit in the identity's
    /// quota is refused before it takes any memory: a store's JSON is under one and a half times what the quota counts.
    /// What the server holds of the store counts too, so that a store over a quota lowered since can still be rotated
    /// ([SRV-25]). → 413 `too_large`, 507 `quota`
    pub fn check_store_length(&mut self, auth: &Auth, store: &str, length: usize) -> ApiResult<()> {
        if length > MAX_STORE_BODY {
            return Err(ApiError::new(413, "too_large"));
        }
        let store: StoreId = fixed::<16>(store).map_err(|_| NOT_FOUND)?;
        let held = self.identity(auth)?.stores.get(&store).map_or(0, StoredStore::bytes);
        let most = self.config.max_bytes.max(held);
        if length > MAX_BODY.max(most.saturating_add(most / 2)) {
            return Err(self.refuse(Limit::Bytes));
        }
        Ok(())
    }

    /// `PUT /v0/stores/<store>` ([SRV-6], [SRV-7], [SRV-14]).
    pub fn put_store(&mut self, auth: &Auth, store: &str, body: &Value) -> ApiResult<Value> {
        let store_id: StoreId = fixed::<16>(store).map_err(|_| NOT_FOUND)?;
        let m = obj(body)?;
        members(m, &["head", "present", "records", "epochs"])?;
        let head = Head::from_value(field(m, "head")?)?;
        let present: BTreeSet<[u8; 16]> = field(m, "present")?
            .as_array()
            .ok_or(BAD_FIELD)?
            .iter()
            .map(|v| v.as_str().ok_or(BAD_FIELD).and_then(fixed::<16>))
            .collect::<ApiResult<_>>()?;
        let mut sent = BTreeMap::new();
        for v in field(m, "records")?.as_array().ok_or(BAD_FIELD)? {
            let r = ItemRecord::from_value(v)?;
            if r.store != store_id || r.epoch != head.epoch || !present.contains(&r.id) {
                return Err(rootpass::Error::BadItem.into());
            }
            sent.insert(r.id, r);
        }
        let mut epochs_sent = Vec::new();
        if let Some(list) = m.get("epochs") {
            for v in list.as_array().ok_or(BAD_FIELD)? {
                epochs_sent.push(EpochRecord::from_value(v)?);
            }
        }
        if head.account != auth.account {
            return Err(rootcard::Error::AccountMismatch.into());
        }
        if head.store != store_id {
            return Err(rootpass::Error::StoreMismatch.into());
        }
        if self.identity(auth)?.mode == Mode::Direct {
            return Err(ApiError::new(409, "direct"));
        }
        let (max_stores, max_bytes) = (self.config.max_stores, self.config.max_bytes);
        let max_store_json = self.config.max_store_json;
        let id = self.identity(auth)?;
        let held = id.stores.get(&store_id).map_or(0, StoredStore::bytes);
        let used: usize = id
            .stores
            .iter()
            .filter(|(k, _)| **k != store_id)
            .map(|(_, s)| s.bytes())
            .sum();
        let (mut epochs, mut old_records) = match id.stores.get(&store_id) {
            Some(stored) => {
                let mut known = stored.epochs.clone();
                for e in &epochs_sent {
                    if !known.iter().any(|k| k.epoch == e.epoch) {
                        known.push(*e);
                    }
                }
                match check_successor(&stored.head, &head, &known) {
                    Ok(false) => return Ok(Map::new().with("rev", head.rev).into()),
                    Ok(true) => {}
                    Err(rootpass::Error::Stale) => {
                        return Err(ApiError {
                            status: 409,
                            code: "stale",
                            extra: Some(Self::store_answer(stored)),
                        });
                    }
                    Err(e) => return Err(e.into()),
                }
                // Only what the new head keeps and the device did not send: a rotation sends all of it, and a store can
                // be tens of MiB.
                let kept = stored
                    .records
                    .iter()
                    .filter(|(k, _)| present.contains(*k) && !sent.contains_key(*k))
                    .map(|(k, r)| (*k, r.clone()))
                    .collect();
                (stored.epochs.clone(), kept)
            }
            None => {
                if id.stores.len() >= max_stores {
                    return Err(self.refuse(Limit::Stores));
                }
                // A store that was created and changed offline arrives at a later rev; its chain before the first upload
                // is the devices' to check ([HED-3]). A later epoch (a store uploaded again after direct sync,
                // [SRV-16]) needs the epoch records from epoch 2, chained from the first record's previous key, as a new
                // store at epoch 1 is taken on first use too.
                let mut chain = Vec::new();
                let mut key = None;
                for epoch in 2..=head.epoch {
                    let rec = if epoch == head.epoch {
                        head.epoch_record()
                    } else {
                        epochs_sent.iter().find(|e| e.epoch == epoch).copied()
                    }
                    .ok_or(rootpass::Error::BadRotation)?;
                    let prev = key.unwrap_or(rec.rotation.prev_key);
                    rec.verify_after(&auth.account, &store_id, epoch - 1, &prev)?;
                    key = Some(rec.key);
                    chain.push(rec);
                }
                if key.is_some_and(|k| k != head.key) {
                    return Err(rootpass::Error::BadRotation.into());
                }
                head.verify(&auth.account, &store_id, None, &[])?;
                (chain, BTreeMap::new())
            }
        };
        // Epoch records from the stored epoch up to the head's ([ROT-4]); the head carries its own.
        let from = epochs.last().map(|e| e.epoch).unwrap_or(1).max(1);
        for epoch in from + 1..=head.epoch {
            let rec = if epoch == head.epoch {
                head.epoch_record()
            } else {
                epochs_sent.iter().find(|e| e.epoch == epoch).copied()
            };
            match rec {
                Some(r) if !epochs.iter().any(|e| e.epoch == r.epoch) => epochs.push(r),
                Some(_) => {}
                None => return Err(rootpass::Error::BadRotation.into()),
            }
        }
        // [SRV-7]: keep exactly the records the head lists.
        let mut records = BTreeMap::new();
        for item in &present {
            let r = sent
                .remove(item)
                .or_else(|| old_records.remove(item))
                .ok_or(rootpass::Error::Incomplete)?;
            records.insert(*item, r);
        }
        let next = StoredStore { head, epochs, records };
        // [SRV-10], [SRV-25]: only what grows is refused, so that at a limit, also one lowered since, the owner can
        // still edit, delete and rotate.
        let bytes = next.bytes();
        // [SRV-28]: whatever the quota, a store does not grow past what a client reads and can send whole.
        if bytes > held && next.json_len() > max_store_json {
            return Err(ApiError::new(413, "too_large"));
        }
        if bytes > held && used + bytes > max_bytes {
            return Err(self.refuse(Limit::Bytes));
        }
        self.check_total(held, bytes)?;
        let rev = next.head.rev;
        self.identity(auth)?.stores.insert(store_id, next);
        Ok(Map::new().with("rev", rev).into())
    }

    /// `POST /v0/stores/<store>/delete` ([SRV-9]).
    pub fn delete_store(&mut self, auth: &Auth, store: &str, body: &Value) -> ApiResult<Value> {
        let store_id = fixed::<16>(store).map_err(|_| NOT_FOUND)?;
        let m = obj(body)?;
        members(m, &["rev", "sig"])?;
        let rev = field(m, "rev")?.as_int().ok_or(BAD_FIELD)?;
        let sig = fixed::<64>(string(m, "sig")?)?;
        let id = self.identity(auth)?;
        let s = id.stores.get(&store_id).ok_or(NOT_FOUND)?;
        if u64::try_from(rev).ok() != Some(s.head.rev) {
            return Err(rootpass::Error::Stale.into());
        }
        rootpass::store::verify_delete(&s.head, &sig)?;
        id.stores.remove(&store_id);
        Ok(Map::new().into())
    }

    fn mailbox_key(auth: &Auth, name: &str) -> ApiResult<(String, [u8; 32])> {
        Ok((auth.account.clone(), fixed::<32>(name).map_err(|_| NOT_FOUND)?))
    }

    /// `PUT /v0/mailbox/<name>` ([SRV-8]): at most [`MAX_MAILBOXES`] at once per identity. → 429 `rate_limited`
    pub fn put_mailbox(&mut self, auth: &Auth, name: &str, body: &Value, now: i64) -> ApiResult<Value> {
        self.store_mailbox(auth, name, body, now, false)
    }

    /// Store a mailbox message. One posted without a session (`open`) is bounded by the per-address rate limit of
    /// the router instead of the identity's cap, so that a stranger cannot fill the cap ([SRV-10]).
    fn store_mailbox(&mut self, auth: &Auth, name: &str, body: &Value, now: i64, open: bool) -> ApiResult<Value> {
        let key = Self::mailbox_key(auth, name)?;
        let m = obj(body)?;
        members(m, &["msg"])?;
        let msg = base64url_decode(string(m, "msg")?).map_err(|_| BAD_FIELD)?;
        if msg.is_empty() || msg.len() > MAILBOX_LIMIT {
            return Err(ApiError::new(413, "too_large"));
        }
        // [SRV-8] (review C2): the first message stays until it is read or expires; another one under the same name is
        // refused, so someone who sees the enrollment code after the applicant posted cannot replace its request. The
        // same message again (a retry) is accepted.
        if let Some(held) = self.state.mailboxes.get(&key)
            && held.expires > now
        {
            if held.msg == msg {
                return Ok(Map::new().into());
            }
            return Err(ApiError::new(409, "taken"));
        }
        if !open && !self.state.mailboxes.get(&key).is_some_and(|x| !x.open) {
            let held = self
                .state
                .mailboxes
                .iter()
                .filter(|((a, _), x)| *a == auth.account && !x.open && x.expires > now)
                .count();
            if held >= MAX_MAILBOXES {
                return Err(ApiError::new(429, "rate_limited"));
            }
        }
        let held: usize = self.state.mailboxes.values().map(|x| x.msg.len() + ENTRY).sum();
        if held + msg.len() + ENTRY > MAX_MAILBOX_BYTES {
            return Err(ApiError::new(429, "rate_limited"));
        }
        self.state.mailboxes.insert(
            key,
            Mailbox {
                msg,
                expires: now + MAILBOX_SECONDS,
                open,
            },
        );
        Ok(Map::new().into())
    }

    /// `GET /v0/mailbox/<name>` ([SRV-8]): the message, once.
    pub fn take_mailbox(&mut self, auth: &Auth, name: &str, now: i64) -> ApiResult<Value> {
        let key = Self::mailbox_key(auth, name)?;
        match self.state.mailboxes.remove(&key) {
            Some(m) if m.expires > now => Ok(Map::new().with("msg", b64(&m.msg)).into()),
            _ => Err(NOT_FOUND),
        }
    }

    /// `POST /v0/forget` ([SRV-9]): needs a session and a fresh rootcard proof, or for a password identity the
    /// session's device signing a fresh challenge.
    pub fn forget(&mut self, auth: &Auth, body: &Value, now: i64) -> ApiResult<Value> {
        let m = obj(body)?;
        let account = if rootpass::account::source(&auth.account)? == Source::Password {
            members(m, &["nonce", "sig"])?;
            let nonce = fixed::<32>(string(m, "nonce")?)?;
            let sig = fixed::<64>(string(m, "sig")?)?;
            self.take_challenge(&nonce, &auth.account, now)?;
            let key = *self.identity(auth)?.devices.get(&auth.device).ok_or(UNAUTHORIZED)?;
            let input = rootpass::server::forget_input(&auth.account, &auth.device, &nonce, &self.config.origin);
            rootcard::crypto::ed25519_verify(&key, &input, &sig).map_err(|_| UNAUTHORIZED)?;
            auth.account.clone()
        } else {
            members(m, &["log", "proof"])?;
            // A proof for another identity is refused before it can change that identity's log (review S7).
            if string(obj(field(m, "proof")?)?, "account")? != auth.account {
                return Err(UNAUTHORIZED);
            }
            self.check_proof(m, now, false)?
        };
        if account != auth.account {
            return Err(UNAUTHORIZED);
        }
        self.state.identities.remove(&account);
        self.touched.insert(account.clone());
        self.state.sessions.retain(|_, s| s.account != account);
        self.state.mailboxes.retain(|(a, _), _| *a != account);
        self.state.signals.retain(|(a, _), _| *a != account);
        Ok(Map::new().into())
    }

    /// `GET /v0/settings` ([SRV-16]).
    pub fn settings(&mut self, auth: &Auth) -> ApiResult<Value> {
        let mode = self.identity(auth)?.mode;
        Ok(Map::new().with("mode", mode.name()).into())
    }

    /// `PUT /v0/settings` ([SRV-16]): `direct` only once the identity holds no store. → `not_empty`
    pub fn put_settings(&mut self, auth: &Auth, body: &Value) -> ApiResult<Value> {
        let m = obj(body)?;
        members(m, &["mode"])?;
        let mode = Mode::parse(string(m, "mode")?).ok_or(BAD_FIELD)?;
        let id = self.identity(auth)?;
        if mode == Mode::Direct && !id.stores.is_empty() {
            return Err(ApiError::new(409, "not_empty"));
        }
        id.mode = mode;
        Ok(Map::new().with("mode", mode.name()).into())
    }

    /// `POST /v0/signals/<device>` ([SRV-17]): queue an opaque signal for another registered device of the identity.
    pub fn post_signal(&mut self, auth: &Auth, to: &str, body: &Value, now: i64) -> ApiResult<Value> {
        let to = fixed::<16>(to).map_err(|_| NOT_FOUND)?;
        let m = obj(body)?;
        members(m, &["msg"])?;
        let msg = base64url_decode(string(m, "msg")?).map_err(|_| BAD_FIELD)?;
        if msg.is_empty() || msg.len() > rootpass::peer::SIGNAL_LIMIT {
            return Err(ApiError::new(413, "too_large"));
        }
        if to == auth.device || !self.identity(auth)?.devices.contains_key(&to) {
            return Err(NOT_FOUND);
        }
        let held: usize = self.state.signals.values().flatten().map(|x| x.msg.len() + ENTRY).sum();
        if held + msg.len() + ENTRY > MAX_SIGNAL_BYTES {
            return Err(ApiError::new(429, "rate_limited"));
        }
        let q = self.state.signals.entry((auth.account.clone(), to)).or_default();
        if q.len() >= SIGNAL_QUEUE {
            return Err(ApiError::new(429, "rate_limited"));
        }
        q.push(Signal {
            from: auth.device,
            msg,
            expires: now + SIGNAL_SECONDS,
        });
        Ok(Map::new().into())
    }

    /// `GET /v0/signals` ([SRV-17]): the signals queued for this device, once.
    pub fn take_signals(&mut self, auth: &Auth) -> Value {
        let q = self
            .state
            .signals
            .remove(&(auth.account.clone(), auth.device))
            .unwrap_or_default();
        let list: Vec<Value> = q
            .iter()
            .map(|s| Map::new().with("from", b64(&s.from)).with("msg", b64(&s.msg)).into())
            .collect();
        Map::new().with("signals", list).into()
    }

    /// `GET /v0/ice` ([SRV-18]).
    pub fn ice(&self) -> Value {
        Map::new().with("servers", self.config.ice.clone()).into()
    }
}

/// Canonical JSON of a value, for answers.
pub fn to_bytes(v: &Value) -> Vec<u8> {
    canonical(v)
}
