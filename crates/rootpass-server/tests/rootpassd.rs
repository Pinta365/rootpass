//! The rootpassd binary over TCP: connections that send nothing do not hold up others (AR-P11), and the switches for the
//! kinds of identity ([SRV-20]).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::time::{Duration, Instant};

const PASSWORD: &str = "ROOTPASSD_PASSWORD_ACCOUNTS";
const ROOTCARD: &str = "ROOTPASSD_ROOTCARD_ACCOUNTS";

/// A running rootpassd and the rest of its log. The log is kept open, since rootpassd cannot write to a closed one.
struct Daemon {
    child: Child,
    log: BufReader<ChildStderr>,
}

impl Daemon {
    /// Stop it and return what it logged after it started.
    fn stop(mut self) -> String {
        let _ = self.child.kill();
        let mut text = String::new();
        self.log.read_to_string(&mut text).unwrap();
        text
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start rootpassd in memory, on a port the system gives it, and return the address it listens on.
fn start() -> (Daemon, String) {
    start_with(&[])
}

/// The port comes from rootpassd's own log: one picked here and released again could be taken by another test before
/// rootpassd binds it (#156).
fn start_with(env: &[(&str, &str)]) -> (Daemon, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rootpassd"))
        .env("ROOTPASSD_PORT", "0")
        .env_remove("ROOTPASSD_LISTEN")
        .env_remove("ROOTPASSD_URL")
        .env_remove("ROOTPASSD_DATA")
        .env_remove(PASSWORD)
        .env_remove(ROOTCARD)
        .envs(env.iter().copied())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let log = BufReader::new(child.stderr.take().unwrap());
    let mut daemon = Daemon { child, log };
    let mut text = String::new();
    // Ends when rootpassd does, should it not start. It listens before it writes the line.
    while daemon.log.read_line(&mut text).unwrap() > 0 {
        if let Some((_, rest)) = text.split_once("(listening on ") {
            let addr = rest.split(')').next().unwrap().to_string();
            return (daemon, addr);
        }
    }
    panic!("rootpassd did not start: {text}");
}

fn get(addr: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET /v0/settings HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// One request with these extra header lines; returns the whole answer.
fn challenge_with(addr: &str, headers: &str) -> String {
    let body = "{\"account\":\"x\"}";
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let len = body.len();
    s.write_all(
        format!("POST /v0/challenge HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {len}\r\n\r\n{body}").as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// [SRV-27]: rootpassd reads the `Origin` header: a web page is refused without CORS headers, an extension is served.
#[test]
fn a_web_page_is_refused_over_tcp() {
    let (_daemon, addr) = start();
    for origin in [
        "Origin: https://evil.example\r\n",
        "origin: null\r\n",
        "ORIGIN:http://localhost:3000\r\n",
    ] {
        let out = challenge_with(&addr, origin);
        assert!(
            out.starts_with("HTTP/1.1 403 ") && out.contains("web_origin"),
            "{origin}: {out}"
        );
        assert!(!out.contains("Access-Control-Allow-Origin"), "{out}");
    }
    for origin in [
        "",
        "Origin: chrome-extension://acopaaadbgidpgfkfaneiiplmgnmlbnb\r\n",
        "Origin: moz-extension://0d2c1ad5\r\n",
    ] {
        let out = challenge_with(&addr, origin);
        // The account is not one: the request was handled, not refused for where it came from.
        assert!(
            out.starts_with("HTTP/1.1 400 ") && !out.contains("web_origin"),
            "{origin}: {out}"
        );
        assert!(out.contains("Access-Control-Allow-Origin: *"), "{out}");
    }
}

#[test]
fn idle_connections_do_not_hold_up_requests() {
    let (_daemon, addr) = start();
    // Browsers open connections ahead of time and may send nothing on them for a while.
    let idle: Vec<TcpStream> = (0..3).map(|_| TcpStream::connect(&addr).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    let answer = get(&addr);
    assert!(answer.starts_with("HTTP/1.1 "), "{answer}");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    drop(idle);
}

#[test]
fn connections_beyond_the_limit_are_closed() {
    let (_daemon, addr) = start();
    let idle: Vec<TcpStream> = (0..64).map(|_| TcpStream::connect(&addr).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(200));
    let mut extra = TcpStream::connect(&addr).unwrap();
    extra.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(extra.read(&mut buf).unwrap_or(0), 0, "the 65th connection is closed");
    drop(idle);
    std::thread::sleep(Duration::from_millis(200));
    assert!(get(&addr).starts_with("HTTP/1.1 "));
}

/// Whether a challenge is issued to a password identity and to a rootcard identity.
fn served(addr: &str) -> (bool, bool) {
    let ask = |account: &str| {
        let body = format!("{{\"account\":\"{account}\"}}");
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let len = body.len();
        s.write_all(
            format!("POST /v0/challenge HTTP/1.1\r\nHost: x\r\nContent-Length: {len}\r\n\r\n{body}").as_bytes(),
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        let ok = out.starts_with("HTTP/1.1 200 ");
        assert!(
            ok || out.starts_with("HTTP/1.1 403 ") && out.contains("not_allowed"),
            "{out}"
        );
        ok
    };
    let password = rootpass::account::generate(&mut rootcard::testing::TestRandom::new(b"rootpassd-kinds"));
    let rootcard = rootcard::id::account_id(&rootcard::json::Map::new());
    (ask(&password), ask(&rootcard))
}

/// [SRV-20]: both kinds are on by default, each has its switch, and `1` (what turned password identities on before) keeps
/// its meaning.
#[test]
fn kinds_of_identity_have_switches() {
    for (env, expected) in [
        (&[][..], (true, true)),
        (&[(PASSWORD, "1"), (ROOTCARD, "1")][..], (true, true)),
        (&[(PASSWORD, "0")][..], (false, true)),
        (&[(ROOTCARD, "0")][..], (true, false)),
    ] {
        let (_daemon, addr) = start_with(env);
        assert_eq!(served(&addr), expected, "{env:?}");
    }
}

/// [SRV-20]: a server that would serve nobody, and a value that is neither `1` nor `0`, stop the start with a message
/// that names the variable.
#[test]
fn bad_switches_stop_the_start() {
    for env in [
        &[(PASSWORD, "0"), (ROOTCARD, "0")][..],
        &[(PASSWORD, "false")][..],
        &[(ROOTCARD, "")][..],
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_rootpassd"))
            .env("ROOTPASSD_LISTEN", "127.0.0.1:0")
            .env_remove("ROOTPASSD_DATA")
            .env_remove(PASSWORD)
            .env_remove(ROOTCARD)
            .envs(env.iter().copied())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if started.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                panic!("rootpassd started with {env:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut err = String::new();
        child.stderr.take().unwrap().read_to_string(&mut err).unwrap();
        assert!(!status.success() && err.contains(env[0].0), "{env:?}: {err}");
    }
}

/// Make a password identity with one device ([SRV-21]). Returns its account id and the answer.
fn register(addr: &str, rng: &mut rootcard::testing::TestRandom) -> (String, String) {
    register_at(addr, &format!("http://{addr}"), rng)
}

/// [`register`] at a server whose origin is not its address.
fn register_at(addr: &str, origin: &str, rng: &mut rootcard::testing::TestRandom) -> (String, String) {
    let post = |path: &str, body: &str| {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(format!("POST {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
            .unwrap();
        answer(s)
    };
    let account = rootpass::account::generate(rng);
    let dev = rootpass::device::DeviceKeys::new_device(&rng.bytes::<32>(), &rng.bytes::<32>(), &account, rng).unwrap();
    let challenge = post("/v0/challenge", &format!("{{\"account\":\"{account}\"}}"));
    let nonce = member(&challenge, "challenge");
    let n = rootcard::encoding::base64url_decode_fixed::<32>(nonce).unwrap();
    let by = rootpass::server::Registrar::Device;
    let input = rootpass::server::register_input(by, &account, &dev.id, &dev.auth_public, &n, origin);
    let id = rootcard::encoding::base64url_encode(&dev.id);
    let auth = rootcard::keys::format_key(rootcard::keys::KeyType::Ed25519, &dev.auth_public);
    let sig = rootcard::encoding::base64url_encode(&dev.sign(&input));
    let body = format!(
        "{{\"account\":\"{account}\",\"auth\":\"{auth}\",\"by\":\"device\",\"device\":\"{id}\",\"nonce\":\"{nonce}\",\"sig\":\"{sig}\"}}"
    );
    (account, post("/v0/register", &body))
}

/// For deploy/test.sh: make an identity at the server it installed.
#[test]
#[ignore = "needs an installed server"]
fn an_installed_server_takes_an_identity() {
    let (addr, origin) = (
        std::env::var("TEST_ADDR").unwrap(),
        std::env::var("TEST_ORIGIN").unwrap(),
    );
    let mut rng = rootcard::testing::TestRandom::new(b"rootpassd-installed");
    let (_, answer) = register_at(&addr, &origin, &mut rng);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
}

/// The string member `name` of the JSON in an answer.
fn member<'a>(answer: &'a str, name: &str) -> &'a str {
    let rest = answer.split_once(&format!("\"{name}\":\"")).unwrap().1;
    rest.split('"').next().unwrap()
}

/// [SRV-10], [SRV-25]: a refusal is logged with the setting that raises the limit, once a minute, and names no
/// identity.
#[test]
fn a_refusal_names_the_setting() {
    let (daemon, addr) = start_with(&[("ROOTPASSD_MAX_IDENTITIES", "1")]);
    let mut rng = rootcard::testing::TestRandom::new(b"rootpassd-refusal");
    let mut register = || register(&addr, &mut rng);
    let (_, first) = register();
    assert!(first.starts_with("HTTP/1.1 200 "), "{first}");
    let refused = [register(), register()];
    for (_, answer) in &refused {
        assert!(answer.starts_with("HTTP/1.1 507 "), "{answer}");
    }
    let text = daemon.stop();
    assert_eq!(text.matches("ROOTPASSD_MAX_IDENTITIES").count(), 1, "{text}");
    assert!(text.contains("holds 1 of 1 identities"), "{text}");
    assert!(
        refused.iter().all(|(account, _)| !text.contains(account.as_str())),
        "{text}"
    );
}

/// Send a request whose head announces `length` bytes and whose body has `sent` of them.
fn begin(addr: &str, method: &str, path: &str, length: usize, sent: usize) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(format!("{method} {path} HTTP/1.1\r\nContent-Length: {length}\r\n\r\n").as_bytes())
        .unwrap();
    s.write_all(&vec![b'x'; sent]).unwrap();
    s
}

fn answer(mut s: TcpStream) -> String {
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// [SRV-26]: a large body is read only where one is expected, and for a store only with a session.
#[test]
fn large_bodies_are_read_only_where_expected() {
    let (_daemon, addr) = start();
    let n = 1024 * 1024;
    let out = answer(begin(&addr, "POST", "/v0/challenge", n, n));
    assert!(out.starts_with("HTTP/1.1 413 ") && out.contains("too_large"), "{out}");
    let out = answer(begin(&addr, "PUT", "/v0/stores/AAAAAAAAAAAAAAAAAAAAAA", n, n));
    assert!(
        out.starts_with("HTTP/1.1 401 ") && out.contains("unauthorized"),
        "{out}"
    );
    // The browser shows the code only with the CORS headers ([SRV-11]).
    assert!(out.contains("Access-Control-Allow-Origin"), "{out}");
    let out = answer(begin(&addr, "POST", "/v0/register", n, n));
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
}

/// [SRV-26]: large bodies on several connections share a budget, a length that is only announced holds nothing, small
/// requests go on, and the room is given back when a connection ends.
#[test]
fn bodies_in_flight_share_a_budget() {
    let (_daemon, addr) = start_with(&[("ROOTPASSD_MAX_IN_FLIGHT_MIB", "8")]);
    let n = 5 * 1024 * 1024;
    let announced = begin(&addr, "POST", "/v0/register", n, 0);
    let first = begin(&addr, "POST", "/v0/register", n, n - 1);
    std::thread::sleep(Duration::from_millis(500));
    let out = answer(begin(&addr, "POST", "/v0/register", n, n));
    assert!(out.starts_with("HTTP/1.1 503 ") && out.contains("busy"), "{out}");
    assert_eq!(served(&addr), (true, true));
    drop((first, announced));
    std::thread::sleep(Duration::from_millis(500));
    let out = answer(begin(&addr, "POST", "/v0/register", n, n));
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
}

/// [SRV-11]: a body over 8 MiB is read for a store and refused elsewhere, one over 64 MiB is refused before it is read
/// (#137).
#[test]
fn a_store_may_be_larger_than_other_bodies() {
    let (_daemon, addr) = start();
    let mut rng = rootcard::testing::TestRandom::new(b"rootpassd-store-body");
    let (_, registered) = register(&addr, &mut rng);
    let store = format!(
        "/v0/stores/AAAAAAAAAAAAAAAAAAAAAA HTTP/1.1\r\nAuthorization: Bearer {}\r\nX:",
        member(&registered, "token")
    );
    let n = 9 * 1024 * 1024;
    let out = answer(begin(&addr, "PUT", &store, n, n));
    assert!(out.starts_with("HTTP/1.1 400 ") && out.contains("bad_json"), "{out}");
    let out = answer(begin(&addr, "PUT", &store, 64 * 1024 * 1024 + 1, 0));
    assert!(out.starts_with("HTTP/1.1 413 ") && out.contains("too_large"), "{out}");
    let out = answer(begin(&addr, "POST", "/v0/register", n, 0));
    assert!(out.starts_with("HTTP/1.1 413 ") && out.contains("too_large"), "{out}");
}

/// [SRV-26]: a store that cannot fit in the identity's quota is refused by its length, before it is read: the budget for
/// bodies would otherwise refuse it as `busy`.
#[test]
fn a_store_over_the_quota_is_refused_unread() {
    let (_daemon, addr) = start_with(&[("ROOTPASSD_MAX_MIB", "8"), ("ROOTPASSD_MAX_IN_FLIGHT_MIB", "8")]);
    let mut rng = rootcard::testing::TestRandom::new(b"rootpassd-over-quota");
    let (_, registered) = register(&addr, &mut rng);
    let store = format!(
        "/v0/stores/AAAAAAAAAAAAAAAAAAAAAA HTTP/1.1\r\nAuthorization: Bearer {}\r\nX:",
        member(&registered, "token")
    );
    let n = 5 * 1024 * 1024;
    let first = begin(&addr, "POST", "/v0/register", n, n - 1);
    std::thread::sleep(Duration::from_millis(500));
    let over = 13 * 1024 * 1024;
    let out = answer(begin(&addr, "PUT", &store, over, over));
    assert!(out.starts_with("HTTP/1.1 507 ") && out.contains("quota"), "{out}");
    let within = 11 * 1024 * 1024;
    let out = answer(begin(&addr, "PUT", &store, within, within));
    assert!(out.starts_with("HTTP/1.1 503 ") && out.contains("busy"), "{out}");
    drop(first);
}
