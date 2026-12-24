//! `rootpassd`: the rootpass sync server on the standard library. HTTP/1.1, no TLS: run it behind a TLS proxy. Each
//! connection is read and answered on its own thread (at most [`MAX_CONNECTIONS`] at once); the requests are handled one
//! at a time. Settings come from the environment:
//!
//! - `ROOTPASSD_URL`: the server's origin as clients connect to it (default `http://127.0.0.1:<port>`) ([SRV-11])
//! - `ROOTPASSD_PORT`: the port on 127.0.0.1 (default 8788; `0`: any free one, named in the log at start);
//!   `ROOTPASSD_LISTEN` overrides the whole address
//! - `ROOTPASSD_DATA`: where the state is kept; without it the state lives in memory only. A directory (an existing one,
//!   or a path ending in `/`) holds one file per identity, `<account id>.json`, and a change rewrites only the identity it
//!   touched ([SRV-19]); any other path is a single state file, rewritten on every change (for small and test servers)
//! - `ROOTPASSD_PASSWORD_ACCOUNTS`, `ROOTPASSD_ROOTCARD_ACCOUNTS`: whether identities with a master password and rootcard
//!   identities are served, `1` or `0` (both default `1`; at least one must stay on) ([SRV-20])
//! - `ROOTPASSD_REALMS`: accepted rootcard realms, comma separated (default `global`)
//! - `ROOTPASSD_ICE`: STUN and TURN servers for direct sync, a JSON array of WebRTC `RTCIceServer` objects such as
//!   `[{"urls":"stun:turn.example.com:3478"},{"urls":"turn:turn.example.com:3478","username":"u","credential":"p"}]`
//!   ([SRV-18]); without it devices find each other only on the same network
//! - `ROOTPASSD_MAX_STORES`, `ROOTPASSD_MAX_MIB`: the quotas per identity, stores and MiB of heads and records
//!   (default 16 and 64) ([SRV-10])
//! - `ROOTPASSD_MAX_IDENTITIES`, `ROOTPASSD_MAX_TOTAL_MIB`: limits for the whole server (default none). At the first, new
//!   identities are refused; at the second, everything that would take more room, while reading, deleting and changes that
//!   take no more go on. Any limit can be raised or lowered with a restart: nothing held is lost, and clients that were
//!   refused upload what they kept at their next sync. A refusal is logged with the setting that caused it
//! - `ROOTPASSD_MAX_IN_FLIGHT_MIB`: MiB of large requests and answers held in memory at once (default 64, at least 8); one
//!   more is answered with 503 `busy` ([SRV-26])
//! - `ROOTPASSD_RATE_LIMIT`: sign-in requests per client address (IPv6: per /64) and minute (default 30) ([SRV-10]); a test server
//!   that many tests reach from one address sets it higher
//! - `ROOTPASSD_TRUST_PROXY=1`: take the client address from `X-Forwarded-For`, its last element, the one your proxy
//!   added (only behind your own proxy)
//!
//! Request bodies are never logged ([SRV-10]).

use rootpass_server::http::{Request, Response, body_limit, origin_refusal, refusal, route};
use rootpass_server::{Config, Limit, MAX_BODY, Server, State};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Connections read and answered at once; one more is closed at once (AR-P11). A connection that sends nothing, such
/// as one a browser opens ahead of time, holds only its own thread until [`IO_TIMEOUT`], not the server.
const MAX_CONNECTIONS: usize = 64;
/// How long a connection may go without sending more of its request or taking more of the answer.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a whole request may take to arrive; the clients give up an upload after the same time. A body over
/// [`MAX_BODY`] gets more as it arrives ([`time_for`]).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// A request or answer up to this size is not counted against the [`Budget`], and needs no session to be read.
const SMALL: usize = 64 * 1024;
/// How far a body's buffer grows ahead of what has arrived.
const GROW: usize = 512 * 1024;
/// MiB of large requests and answers held at once unless the operator sets another ([SRV-26]).
const IN_FLIGHT_MIB: usize = 64;

fn fail(msg: &str) -> ! {
    eprintln!("rootpassd: {msg}");
    std::process::exit(1)
}

/// Load a state file into `state`; in a directory the file holds only the identity it is named after ([SRV-19]).
fn parse_file(path: &Path, bytes: &[u8], state: &mut State, account: Option<&str>) {
    let v = rootcard::json::parse_json(bytes).unwrap_or_else(|e| {
        fail(&format!(
            "cannot load {}: {}",
            path.display(),
            rootpass::Error::Rootcard(e).code()
        ))
    });
    if let Some(account) = account {
        let one = State::from_value(&v)
            .ok()
            .is_some_and(|s| s.identities.len() == 1 && s.identities.contains_key(account));
        if !one {
            fail(&format!(
                "cannot load {}: it must hold only the identity {account}",
                path.display()
            ));
        }
    }
    state
        .merge_value(&v)
        .unwrap_or_else(|e| fail(&format!("cannot load {}: {}", path.display(), e.code())));
}

/// Where the state lives ([SRV-19]).
enum Store {
    File(PathBuf),
    Dir(PathBuf),
}

impl Store {
    fn open(path: PathBuf) -> Store {
        if path.is_dir() || path.as_os_str().to_string_lossy().ends_with('/') {
            std::fs::create_dir_all(&path).unwrap_or_else(|e| fail(&format!("cannot create {}: {e}", path.display())));
            Store::Dir(path)
        } else {
            Store::File(path)
        }
    }

    fn load(&self) -> State {
        let mut state = State::default();
        match self {
            Store::File(path) => match std::fs::read(path) {
                Ok(bytes) => parse_file(path, &bytes, &mut state, None),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => fail(&format!("cannot read {}: {e}", path.display())),
            },
            Store::Dir(dir) => {
                let entries =
                    std::fs::read_dir(dir).unwrap_or_else(|e| fail(&format!("cannot read {}: {e}", dir.display())));
                for entry in entries {
                    let path = entry
                        .unwrap_or_else(|e| fail(&format!("cannot read {}: {e}", dir.display())))
                        .path();
                    if path.extension().is_some_and(|x| x == "json") {
                        let account = path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or_default()
                            .to_string();
                        let bytes = std::fs::read(&path)
                            .unwrap_or_else(|e| fail(&format!("cannot read {}: {e}", path.display())));
                        parse_file(&path, &bytes, &mut state, Some(&account));
                    }
                }
            }
        }
        state
    }

    /// Make the changes of the last request durable: the whole file, or the touched identities' files.
    fn save(&self, server: &mut Server) -> std::io::Result<()> {
        let touched = server.take_touched();
        match self {
            Store::File(path) => write_atomic(path, &rootcard::json::canonical(&server.state.to_value())),
            Store::Dir(dir) => {
                for account in touched {
                    // Only a strict account id (rootcard [ID-3], [PW-1]) ever names a file.
                    if rootpass::account::check(&account).is_err() {
                        continue;
                    }
                    let path = dir.join(format!("{account}.json"));
                    match server.state.identity_value(&account) {
                        Some(v) => write_atomic(&path, &rootcard::json::canonical(&v))?,
                        None => match std::fs::remove_file(&path) {
                            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                            _ => {}
                        },
                    }
                }
                std::fs::File::open(dir)?.sync_all()
            }
        }
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn random(b: &mut [u8]) {
    if getrandom::fill(b).is_err() {
        fail("the system random source failed");
    }
}

/// Longest request line or header line, and most header lines, before the request is refused with 431 (review S6).
const MAX_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;

/// Read one line of at most [`MAX_LINE`] bytes. `None` on a read error or end of input, `Some(Err(431))` when longer.
fn read_line_limited(reader: &mut impl BufRead) -> Option<Result<String, u16>> {
    let mut line = Vec::new();
    let n = reader.take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line).ok()?;
    if n == 0 {
        return None;
    }
    if line.len() > MAX_LINE || !line.ends_with(b"\n") {
        return Some(Err(431));
    }
    Some(String::from_utf8(line).map_err(|_| 400))
}

/// The client address from `X-Forwarded-For`: the last element, the one the trusted proxy added. Every element
/// before it came from the client, which could otherwise pick its own rate-limit bucket (review S4).
fn forwarded_client(v: &str) -> &str {
    v.rsplit(',').next().unwrap_or("").trim()
}

/// The bytes of large requests and answers that all connections hold at once ([SRV-26]).
struct Budget {
    max: usize,
    used: AtomicUsize,
}

/// A connection's part of the [`Budget`], given back when dropped.
struct Share {
    budget: Arc<Budget>,
    held: usize,
}

impl Share {
    fn new(budget: &Arc<Budget>) -> Share {
        Share {
            budget: Arc::clone(budget),
            held: 0,
        }
    }

    /// Hold `n` bytes in all. What is at most [`SMALL`] is not counted, since [`MAX_CONNECTIONS`] of them are little.
    /// One connection alone may pass the budget, so that a store larger than it can still be read.
    fn hold(&mut self, n: usize) -> bool {
        let more = (if n > SMALL { n } else { 0 }).saturating_sub(self.held);
        if more == 0 {
            return true;
        }
        let used = &self.budget.used;
        let mut now = used.load(Ordering::SeqCst);
        loop {
            if now + more > self.budget.max && now != self.held {
                return false;
            }
            match used.compare_exchange(now, now + more, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => break,
                Err(other) => now = other,
            }
        }
        self.held += more;
        true
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.held, Ordering::SeqCst);
    }
}

/// Reads until a time, whatever pace the client sends at: a read timeout alone starts again at every byte.
struct Until<'a> {
    stream: &'a TcpStream,
    end: Instant,
}

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left.min(IO_TIMEOUT)))?;
        self.stream.read(buf)
    }
}

/// How long a request may take of whose body `arrived` bytes are here ([SRV-26]): past [`MAX_BODY`], more at the pace
/// that a body of that size needs to arrive in [`REQUEST_TIMEOUT`]. It counts what has arrived and not what is
/// announced, so that a client that sends slowly gets no more time than before.
fn time_for(arrived: usize) -> Duration {
    REQUEST_TIMEOUT.mul_f64((arrived as f64 / MAX_BODY as f64).max(1.0))
}

/// Whether a body over [`SMALL`] is expected, and whether it needs a session: a store ([SRV-6]) and forgetting
/// ([SRV-9]) do, the first sign-in with a rootcard log ([SRV-3]) cannot.
fn large(method: &str, path: &str) -> Option<bool> {
    match (method, path) {
        ("PUT", p) if p.starts_with("/v0/stores/") => Some(true),
        ("POST", "/v0/forget") => Some(true),
        ("POST", "/v0/register") => Some(false),
        _ => None,
    }
}

/// Read a request, its body held in `share`. `ask` has the state's thread answer a request, to check the session before a
/// large body is read. `None` when the connection ends, `Some(Err(…))` with the answer to a refused request.
fn read_request(
    stream: &TcpStream,
    trust_proxy: bool,
    share: &mut Share,
    ask: impl Fn(Request) -> Option<Response>,
) -> Option<Result<Request, Response>> {
    let started = Instant::now();
    let mut reader = BufReader::new(Until {
        stream,
        end: started + REQUEST_TIMEOUT,
    });
    let bare = |status| Response {
        status,
        ..Response::default()
    };
    let line = match read_line_limited(&mut reader)? {
        Ok(l) => l,
        Err(status) => return Some(Err(bare(status))),
    };
    let mut parts = line.split_whitespace();
    let mut req = Request {
        method: parts.next()?.to_string(),
        path: parts.next()?.to_string(),
        client: stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default(),
        ..Request::default()
    };
    let mut length = 0usize;
    let mut count = 0usize;
    loop {
        let h = match read_line_limited(&mut reader)? {
            Ok(h) => h,
            Err(status) => return Some(Err(bare(status))),
        };
        if h.trim().is_empty() {
            break;
        }
        count += 1;
        if count > MAX_HEADERS {
            return Some(Err(bare(431)));
        }
        let Some((k, v)) = h.split_once(':') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "content-length" => length = v.parse().ok()?,
            "authorization" => req.bearer = v.strip_prefix("Bearer ").map(str::to_string),
            "origin" => req.origin = Some(v.to_string()),
            "x-forwarded-for" if trust_proxy => req.client = forwarded_client(v).to_string(),
            _ => {}
        }
    }
    if length > body_limit(&req.method, &req.path) {
        return Some(Err(refusal(413, "too_large")));
    }
    // A web page's request is refused whatever it is ([SRV-27]): its body is read and dropped, never held.
    let mut refused = origin_refusal(&req);
    if refused.is_none() && length > SMALL {
        match large(&req.method, &req.path) {
            None => refused = Some(refusal(413, "too_large")),
            Some(false) => {}
            Some(true) => {
                // The session, and for a store whether the identity may hold this much. Forgetting is limited by
                // address when it is handled, so only its session is asked for here.
                let store = req.method == "PUT";
                let res = ask(Request {
                    method: if store { "PUT" } else { "GET" }.into(),
                    path: if store { req.path.clone() } else { "/v0/ice".into() },
                    bearer: req.bearer.clone(),
                    client: req.client.clone(),
                    origin: None, // checked above
                    body: Vec::new(),
                    announced: Some(length),
                })?;
                if res.status != 200 {
                    refused = Some(res);
                }
            }
        }
    }
    // Counted as it arrives, so that a length that is only announced holds nothing.
    let mut chunk = vec![0u8; length.min(SMALL)];
    let mut left = length;
    while left > 0 {
        let n = reader.read(&mut chunk[..left.min(SMALL)]).ok().filter(|n| *n > 0)?;
        left -= n;
        reader.get_mut().end = started + time_for(length - left);
        if refused.is_none() && !share.hold(req.body.len() + n) {
            refused = Some(refusal(503, "busy"));
            req.body = Vec::new();
        }
        // The rest of a refused body is read and dropped, or the client would not get the answer.
        if refused.is_none() {
            // Exactly: doubling could take twice what is counted.
            req.body.reserve_exact(if req.body.capacity() < req.body.len() + n {
                (length - req.body.len()).min(GROW)
            } else {
                0
            });
            req.body.extend_from_slice(&chunk[..n]);
        }
    }
    match refused {
        Some(res) => Some(Err(res)),
        None => Some(Ok(req)),
    }
}

fn write_response(mut stream: &TcpStream, res: &Response) {
    let body = res.body.as_deref().unwrap_or_default();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        res.status,
        if res.status < 400 { "OK" } else { "Error" },
        body.len()
    );
    if !body.is_empty() {
        head.push_str("Content-Type: application/json\r\n");
    }
    for (k, v) in &res.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

/// A positive whole number from the environment, if set.
fn limit(name: &str) -> Option<usize> {
    let v = std::env::var(name).ok()?;
    match v.trim().parse::<usize>() {
        Ok(n) if n > 0 => Some(n),
        _ => fail(&format!("{name} must be a positive whole number")),
    }
}

/// A switch from the environment: `1` or `0`, on if not set. Anything else is refused rather than guessed at, so that a
/// typo never leaves on what the operator meant to turn off.
fn switch(name: &str) -> bool {
    match std::env::var_os(name) {
        None => true,
        Some(v) if v == "1" => true,
        Some(v) if v == "0" => false,
        Some(_) => fail(&format!("{name} must be 1 or 0")),
    }
}

fn parse_ice(text: &str) -> Option<Vec<rootcard::json::Value>> {
    let v = rootcard::json::parse_json(text.as_bytes()).ok()?;
    let list = v.as_array()?;
    list.iter()
        .all(|s| s.as_object().is_some_and(|m| m.get("urls").is_some()))
        .then(|| list.clone())
}

/// `rootpassd split <state file> <directory>`: write a single state file out as one file per identity ([SRV-19]).
fn split(args: &[String]) {
    let [file, dir] = args else {
        fail("usage: rootpassd split <state file> <directory>")
    };
    let state = Store::File(PathBuf::from(file)).load();
    let Store::Dir(dir) = Store::open(PathBuf::from(format!("{}/", dir.trim_end_matches('/')))) else {
        fail("not a directory")
    };
    if std::fs::read_dir(&dir).map(|mut d| d.next().is_some()).unwrap_or(true) {
        fail(&format!("{} must be an empty directory", dir.display()));
    }
    let mut server = Server::new(Config::new(String::new()), state);
    let accounts: Vec<String> = server.state.identities.keys().cloned().collect();
    server.touch(&accounts);
    Store::Dir(dir.clone())
        .save(&mut server)
        .unwrap_or_else(|e| fail(&format!("cannot write {}: {e}", dir.display())));
    eprintln!("rootpassd: wrote {} identities to {}", accounts.len(), dir.display());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == "split") {
        return split(&args[1..]);
    }
    let port = std::env::var("ROOTPASSD_PORT").unwrap_or_else(|_| "8788".into());
    let listen = std::env::var("ROOTPASSD_LISTEN").unwrap_or_else(|_| format!("127.0.0.1:{port}"));
    let url = std::env::var("ROOTPASSD_URL").ok();
    let origin = url.clone().unwrap_or_else(|| format!("http://127.0.0.1:{port}"));
    if origin.ends_with('/') || origin.matches('/').count() != 2 {
        fail("ROOTPASSD_URL must be an origin such as https://sync.example.com, without a path");
    }
    let mut config = Config::new(origin);
    if let Ok(realms) = std::env::var("ROOTPASSD_REALMS") {
        config.realms = realms.split(',').map(|r| r.trim().to_string()).collect();
    }
    if let Ok(ice) = std::env::var("ROOTPASSD_ICE") {
        config.ice =
            parse_ice(&ice).unwrap_or_else(|| fail("ROOTPASSD_ICE must be a JSON array of objects with \"urls\""));
    }
    if let Some(n) = limit("ROOTPASSD_RATE_LIMIT") {
        config.rate_limit = u32::try_from(n).unwrap_or_else(|_| fail("ROOTPASSD_RATE_LIMIT is too large"));
    }
    if let Some(n) = limit("ROOTPASSD_MAX_STORES") {
        config.max_stores = n;
    }
    if let Some(n) = limit("ROOTPASSD_MAX_MIB") {
        config.max_bytes = n
            .checked_mul(1024 * 1024)
            .unwrap_or_else(|| fail("ROOTPASSD_MAX_MIB is too large"));
    }
    config.max_identities = limit("ROOTPASSD_MAX_IDENTITIES");
    config.max_total_bytes = limit("ROOTPASSD_MAX_TOTAL_MIB").map(|n| {
        n.checked_mul(1024 * 1024)
            .unwrap_or_else(|| fail("ROOTPASSD_MAX_TOTAL_MIB is too large"))
    });
    config.password_accounts = switch("ROOTPASSD_PASSWORD_ACCOUNTS");
    config.rootcard_accounts = switch("ROOTPASSD_ROOTCARD_ACCOUNTS");
    if !config.password_accounts && !config.rootcard_accounts {
        fail("ROOTPASSD_PASSWORD_ACCOUNTS and ROOTPASSD_ROOTCARD_ACCOUNTS cannot both be 0: nobody could sign in");
    }
    let in_flight = limit("ROOTPASSD_MAX_IN_FLIGHT_MIB").unwrap_or(IN_FLIGHT_MIB);
    if in_flight < MAX_BODY / (1024 * 1024) {
        fail("ROOTPASSD_MAX_IN_FLIGHT_MIB must be at least 8, the size of the largest request that is not a store");
    }
    let budget = Arc::new(Budget {
        max: in_flight.saturating_mul(1024 * 1024),
        used: AtomicUsize::new(0),
    });
    let trust_proxy = std::env::var("ROOTPASSD_TRUST_PROXY").is_ok_and(|v| v == "1");
    let data = std::env::var_os("ROOTPASSD_DATA").map(|p| Store::open(PathBuf::from(p)));
    let state = data.as_ref().map(Store::load).unwrap_or_default();
    let mut server = Server::new(config, state);
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| fail(&format!("cannot listen on {listen}: {e}")));
    // The address it really has: with port 0 the system chose one.
    let bound = listener
        .local_addr()
        .unwrap_or_else(|e| fail(&format!("cannot listen on {listen}: {e}")));
    if url.is_none() && port == "0" {
        server.config.origin = format!("http://127.0.0.1:{}", bound.port());
    }
    eprintln!("rootpassd at {} (listening on {bound})", server.config.origin);
    eprintln!("rootpassd: holds {}", usage(&server));
    let mut logged = None;
    let (jobs, queue) = mpsc::channel::<Job>();
    let answers = Arc::clone(&budget);
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let slot = Slot::take(&active);
            if slot.is_none() {
                continue; // dropping the stream closes it
            }
            let jobs = jobs.clone();
            let budget = Arc::clone(&budget);
            // A thread that cannot start drops its closure, the slot with it.
            let _ = std::thread::Builder::new().spawn(move || {
                let _slot = slot;
                serve(&stream, trust_proxy, &jobs, &budget);
            });
        }
    });
    for (req, share, reply) in queue {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut res = route(&mut server, &req, now, &mut random);
        // Done with: the body of a large store is not held while the state is written, nor while the answer is counted.
        drop((req, share));
        if res.changed
            && let Some(store) = &data
            && let Err(e) = store.save(&mut server)
        {
            // The change is not durable: refuse to go on rather than lose writes silently.
            fail(&format!("cannot write the state: {e}"));
        }
        if !res.changed {
            server.take_touched();
        }
        if let Some(limit) = server.take_refused()
            && logged.is_none_or(|t| now - t >= REFUSED_LOG_SECONDS)
        {
            logged = Some(now);
            eprintln!(
                "rootpassd: refused a request over {}; holds {}",
                setting(limit),
                usage(&server)
            );
        }
        // A change has a small answer, so none is lost here.
        let mut share = Share::new(&answers);
        if !share.hold(res.body.as_ref().map_or(0, Vec::len)) {
            res = refusal(503, "busy");
        }
        let _ = reply.send((res, share));
    }
}

/// Seconds between two log lines about a limit, so that whoever keeps meeting one does not fill the log.
const REFUSED_LOG_SECONDS: i64 = 60;

/// The setting that raises a limit.
fn setting(limit: Limit) -> &'static str {
    match limit {
        Limit::Stores => "ROOTPASSD_MAX_STORES",
        Limit::Bytes => "ROOTPASSD_MAX_MIB",
        Limit::Identities => "ROOTPASSD_MAX_IDENTITIES",
        Limit::TotalBytes => "ROOTPASSD_MAX_TOTAL_MIB",
    }
}

/// How much the server holds of what its limits count; no identity is named.
fn usage(server: &Server) -> String {
    let of = |max: Option<usize>| max.map(|n| format!(" of {n}")).unwrap_or_default();
    format!(
        "{}{} identities and {}{} MiB",
        server.state.identities.len(),
        of(server.config.max_identities),
        server.held().div_ceil(1024 * 1024),
        of(server.config.max_total_bytes.map(|n| n / (1024 * 1024)))
    )
}

/// A request for the thread that owns the state, what its body holds of the [`Budget`], and where the answer goes with what
/// that holds.
type Job = (Request, Share, mpsc::Sender<(Response, Share)>);

/// One of the [`MAX_CONNECTIONS`]; given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(active: &Arc<AtomicUsize>) -> Option<Slot> {
        let slot = Slot(Arc::clone(active));
        (active.fetch_add(1, Ordering::SeqCst) < MAX_CONNECTIONS).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Read one request from `stream`, have the state's thread handle it, and write the answer.
fn serve(stream: &TcpStream, trust_proxy: bool, jobs: &mpsc::Sender<Job>, budget: &Arc<Budget>) {
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let ask = |req: Request, share: Share| {
        let (reply, answer) = mpsc::channel();
        jobs.send((req, share, reply)).ok()?;
        answer.recv().ok()
    };
    let mut share = Share::new(budget);
    let req = match read_request(stream, trust_proxy, &mut share, |req| {
        ask(req, Share::new(budget)).map(|(res, _)| res)
    }) {
        Some(Ok(r)) => r,
        Some(Err(res)) => return write_response(stream, &res),
        None => return,
    };
    // The answer's share is held until it is written.
    if let Some((res, _share)) = ask(req, share) {
        write_response(stream, &res);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review S4: the proxy's own element counts, not one the client sent ahead of it.
    #[test]
    fn forwarded_client_is_the_last_element() {
        assert_eq!(forwarded_client("203.0.113.9"), "203.0.113.9");
        assert_eq!(forwarded_client("1.2.3.4, 203.0.113.9"), "203.0.113.9");
        assert_eq!(forwarded_client("spoofed,  2001:db8::1 "), "2001:db8::1");
    }

    /// Review S6: a line longer than [`MAX_LINE`] is refused with 431, one at the limit is read.
    #[test]
    fn lines_are_bounded() {
        let mut ok = vec![b'a'; MAX_LINE - 1];
        ok.push(b'\n');
        assert_eq!(read_line_limited(&mut &ok[..]).unwrap().unwrap().len(), MAX_LINE);
        let mut long = vec![b'a'; MAX_LINE];
        long.push(b'\n');
        assert_eq!(read_line_limited(&mut &long[..]), Some(Err(431)));
        assert_eq!(read_line_limited(&mut &b"no end"[..]), Some(Err(431)));
        assert_eq!(read_line_limited(&mut &b""[..]), None);
    }

    /// [SRV-26]: a body over 8 MiB gets time as it arrives, a smaller one 120 s.
    #[test]
    fn a_large_body_gets_time_as_it_arrives() {
        assert_eq!(time_for(0), REQUEST_TIMEOUT);
        assert_eq!(time_for(MAX_BODY), REQUEST_TIMEOUT);
        assert_eq!(time_for(2 * MAX_BODY), 2 * REQUEST_TIMEOUT);
    }

    /// [SRV-26]: large requests and answers share a budget, small ones pass, and one alone may be larger than it.
    #[test]
    fn a_budget_bounds_what_is_in_flight() {
        let budget = Arc::new(Budget {
            max: 4 * SMALL,
            used: AtomicUsize::new(0),
        });
        let mut a = Share::new(&budget);
        assert!(a.hold(2 * SMALL) && a.hold(3 * SMALL));
        let mut b = Share::new(&budget);
        assert!(b.hold(SMALL), "small ones are not counted");
        assert!(!b.hold(2 * SMALL));
        assert_eq!(budget.used.load(Ordering::SeqCst), 3 * SMALL);
        drop(a);
        assert!(b.hold(100 * SMALL), "alone");
        assert!(!Share::new(&budget).hold(2 * SMALL));
        drop(b);
        assert_eq!(budget.used.load(Ordering::SeqCst), 0);
    }
}
