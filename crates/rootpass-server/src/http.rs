//! The HTTP binding ([SRV-11]–[SRV-15]) as a framework-independent router: a request in, a response out.

use crate::{ApiError, ApiResult, MAX_BODY, MAX_STORE_BODY, Random, Server};
use rootcard::json::{Map, Value, canonical, parse_limited};

/// An HTTP request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `GET`, `POST`, `PUT` or `OPTIONS`.
    pub method: String,
    /// The path relative to the base URL, starting with `/v0`.
    pub path: String,
    /// The token of `Authorization: Bearer <token>`.
    pub bearer: Option<String>,
    /// The client's address, for rate limits ([SRV-10]).
    pub client: String,
    /// The `Origin` header, if the request has one ([SRV-27]).
    pub origin: Option<String>,
    /// The body.
    pub body: Vec<u8>,
    /// Set to ask, before a large body is read, whether one of this many bytes would be: only the session and the length
    /// are checked ([SRV-26]), and nothing is changed.
    pub announced: Option<usize>,
}

/// The most `[`, `{` and `,` in a body ([SRV-26]). Parsed, a body of tiny values takes over 40 times its size; the
/// largest store ([LIM-1]) has about 100 000 of them.
pub const MAX_PARTS: usize = 500_000;

/// An HTTP response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Response {
    /// The status.
    pub status: u16,
    /// The canonical JSON body, if any.
    pub body: Option<Vec<u8>>,
    /// Headers: `Cache-Control` and CORS ([SRV-11]).
    pub headers: Vec<(String, String)>,
    /// Whether the request changed durable state, so the application stores it.
    pub changed: bool,
}

/// The largest body of a request ([SRV-11]).
pub fn body_limit(method: &str, path: &str) -> usize {
    let path = path.split('?').next().unwrap_or("");
    if method == "PUT" && path.starts_with("/v0/stores/") {
        MAX_STORE_BODY
    } else {
        MAX_BODY
    }
}

fn headers() -> Vec<(String, String)> {
    vec![
        ("Cache-Control".into(), "no-store".into()),
        ("Access-Control-Allow-Origin".into(), "*".into()),
        (
            "Access-Control-Allow-Headers".into(),
            "Authorization, Content-Type".into(),
        ),
        ("Access-Control-Allow-Methods".into(), "GET, POST, PUT, OPTIONS".into()),
    ]
}

fn answer(r: ApiResult<Value>, changes: bool) -> Response {
    match r {
        Ok(v) => Response {
            status: 200,
            body: Some(canonical(&v)),
            headers: headers(),
            changed: changes,
        },
        Err(e) => Response {
            status: e.status,
            body: Some(canonical(&e.to_value())),
            headers: headers(),
            changed: false,
        },
    }
}

/// The answer to a request refused before it is handled, such as one there is no memory for ([SRV-26]).
pub fn refusal(status: u16, code: &'static str) -> Response {
    answer(Err(ApiError::new(status, code)), false)
}

/// Whether an `Origin` header names a web page ([SRV-27]): an `http` or `https` origin, or `null`, which a browser sends
/// for a page without an origin of its own (a sandboxed frame, a file, a `data:` URL). The clients are not web pages:
/// an extension sends its own origin (`chrome-extension://…`, `moz-extension://…`) and an app sends none.
fn web_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == "null" || o.starts_with("http://") || o.starts_with("https://")
}

/// The answer to a request from a web page ([SRV-27]): refused before it is counted, read or handled, and without the
/// CORS headers, so the page cannot read even the refusal. `None` for every other request.
pub fn origin_refusal(req: &Request) -> Option<Response> {
    req.origin.as_deref().filter(|o| web_origin(o)).map(|_| Response {
        status: 403,
        body: Some(canonical(&ApiError::new(403, "web_origin").to_value())),
        headers: vec![("Cache-Control".into(), "no-store".into())],
        changed: false,
    })
}

/// Whom a request counts against ([SRV-10]): the IPv4 address, or the /64 network of an IPv6 address, since one
/// connection commonly has a whole /64 to choose addresses from. Anything else (from a proxy header) is cut to 64
/// characters rather than kept whole as a key.
fn rate_client(client: &str) -> String {
    use std::net::{IpAddr, Ipv6Addr};
    match client.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V6(a)) => {
            let s = a.segments();
            format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        Ok(a) => a.to_string(),
        Err(_) => client.chars().take(64).collect(),
    }
}

/// Route a request. `now` is the time in seconds; `random` fills buffers from a secure generator.
pub fn route(server: &mut Server, req: &Request, now: i64, random: Random) -> Response {
    if let Some(refused) = origin_refusal(req) {
        return refused;
    }
    if req.method == "OPTIONS" {
        return Response {
            status: 204,
            body: None,
            headers: headers(),
            changed: false,
        };
    }
    server.sweep(now);
    let path = req.path.split('?').next().unwrap_or("");
    let Some(rest) = path.strip_prefix("/v0/") else {
        return answer(Err(ApiError::new(404, "not_found")), false);
    };
    let parts: Vec<&str> = rest.split('/').collect();
    let body = || -> ApiResult<Value> {
        let limit = body_limit(&req.method, &req.path);
        if req.body.len() > limit {
            return Err(ApiError::new(413, "too_large"));
        }
        if req.body.iter().filter(|b| matches!(b, b'[' | b'{' | b',')).count() > MAX_PARTS {
            return Err(ApiError::new(413, "too_large"));
        }
        Ok(parse_limited(&req.body, limit)?)
    };
    let method = req.method.as_str();
    // Sign-in endpoints are rate limited per address ([SRV-10]). Only the method an endpoint handles is counted: what a
    // browser sends for an image or a link (`GET`) costs the address nothing.
    if matches!(
        (method, parts.as_slice()),
        ("POST", ["challenge" | "register" | "login" | "forget"]) | ("PUT", ["accounts", _, "mailbox", _])
    ) && let Err(e) = server.rate(&format!("client:{}", rate_client(&req.client)), now)
    {
        return answer(Err(e), false);
    }
    let open = match (method, parts.as_slice()) {
        ("POST", ["challenge"]) => Some((body().and_then(|b| server.challenge(&b, now, random)), false)),
        ("POST", ["register"]) => Some((
            body().and_then(|b| server.register_from(&b, Some(&rate_client(&req.client)), now, random)),
            true,
        )),
        ("POST", ["login"]) => {
            let r = body().and_then(|b| server.login(&b, now, random));
            // A sign-in changes durable state only when it moves the device's last sign-in to a new hour ([SRV-24]).
            let changes = r.is_ok() && server.has_touched();
            Some((r, changes))
        }
        ("PUT", ["accounts", a, "mailbox", n]) => {
            Some((body().and_then(|b| server.put_mailbox_open(a, n, &b, now)), false))
        }
        _ => None,
    };
    if let Some((r, changes)) = open {
        if changes && r.is_ok() {
            server.measure();
        }
        return answer(r, changes);
    }
    let auth = match server.session(req.bearer.as_deref(), now) {
        Ok(a) => a,
        Err(e) => {
            let known = matches!(
                (method, parts.as_slice()),
                ("POST", ["logout" | "forget"])
                    | ("GET", ["devices" | "stores"])
                    | ("POST", ["devices"])
                    | ("PUT", ["kit"])
                    | ("POST", ["devices", _, "remove"])
                    | ("GET" | "PUT", ["stores", _] | ["mailbox", _] | ["settings"])
                    | ("GET", ["signals" | "ice"])
                    | ("POST", ["signals", _])
                    | ("POST", ["stores", _, "delete"])
            );
            return answer(Err(if known { e } else { ApiError::new(404, "not_found") }), false);
        }
    };
    // A store's length is checked against the identity's quota before the body is parsed ([SRV-26]).
    if let ("PUT", ["stores", s]) = (method, parts.as_slice())
        && let Err(e) = server.check_store_length(&auth, s, req.announced.unwrap_or(req.body.len()))
    {
        return answer(Err(e), false);
    }
    if req.announced.is_some() {
        return answer(Ok(Map::new().into()), false);
    }
    let (r, changes) = match (method, parts.as_slice()) {
        ("POST", ["logout"]) => (Ok(server.logout(&auth)), false),
        ("GET", ["devices"]) => (server.devices(&auth), false),
        ("POST", ["devices"]) => (body().and_then(|b| server.add_device(&auth, &b, now)), true),
        ("PUT", ["kit"]) => (body().and_then(|b| server.put_kit(&auth, &b, now)), true),
        ("POST", ["devices", id, "remove"]) => (body().and_then(|b| server.remove_device(&auth, id, &b, now)), true),
        ("GET", ["stores"]) => (server.stores(&auth), false),
        ("GET", ["stores", s]) => (server.get_store(&auth, s), false),
        ("PUT", ["stores", s]) => (body().and_then(|b| server.put_store(&auth, s, &b)), true),
        ("POST", ["stores", s, "delete"]) => (body().and_then(|b| server.delete_store(&auth, s, &b)), true),
        ("PUT", ["mailbox", n]) => (body().and_then(|b| server.put_mailbox(&auth, n, &b, now)), false),
        ("GET", ["mailbox", n]) => (server.take_mailbox(&auth, n, now), false),
        ("POST", ["forget"]) => (body().and_then(|b| server.forget(&auth, &b, now)), true),
        ("GET", ["settings"]) => (server.settings(&auth), false),
        ("PUT", ["settings"]) => (body().and_then(|b| server.put_settings(&auth, &b)), true),
        ("POST", ["signals", d]) => (body().and_then(|b| server.post_signal(&auth, d, &b, now)), false),
        ("GET", ["signals"]) => (Ok(server.take_signals(&auth)), false),
        ("GET", ["ice"]) => (Ok(server.ice()), false),
        _ => (Err(ApiError::new(404, "not_found")), false),
    };
    if changes && r.is_ok() {
        server.measure();
    }
    answer(r, changes)
}
