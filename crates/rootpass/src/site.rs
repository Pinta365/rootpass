//! Whole-site matching of login addresses ([ITM-4]): the registrable domain of a host by the Public Suffix List the
//! core ships (`data/public_suffix_list.dat`, both its ICANN and private sections, refreshed with
//! `scripts/update-psl.py`).
//!
//! A `site` address matches a page only when both are `https` and have the same registrable domain. A host that is an
//! IP address, a public suffix itself, or not a plain DNS name has no registrable domain, and then `site` matches
//! nothing beyond its own origin.

use std::collections::HashSet;
use std::sync::OnceLock;

const LIST: &str = include_str!("../data/public_suffix_list.dat");

/// The list's `VERSION` line, for the clients' about screens and the tests.
pub fn list_version() -> &'static str {
    LIST.lines()
        .find_map(|l| l.strip_prefix("// VERSION: "))
        .unwrap_or("unknown")
}

struct Rules {
    /// Plain rules (`co.uk`).
    plain: HashSet<&'static str>,
    /// Wildcard rules without their `*.` (`*.ck` → `ck`).
    wild: HashSet<&'static str>,
    /// Exception rules without their `!` (`!www.ck` → `www.ck`).
    except: HashSet<&'static str>,
}

fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut r = Rules {
            plain: HashSet::new(),
            wild: HashSet::new(),
            except: HashSet::new(),
        };
        for line in LIST.lines().map(str::trim) {
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(e) = line.strip_prefix('!') {
                r.except.insert(e);
            } else if let Some(w) = line.strip_prefix("*.") {
                r.wild.insert(w);
            } else {
                r.plain.insert(line);
            }
        }
        r
    })
}

/// Whether `label` is a DNS label as hosts reach the clients: 1–63 lowercase ASCII letters, digits and hyphens, not
/// starting or ending with a hyphen (non-ASCII names arrive in their `xn--` form).
fn dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The public suffix of `labels` by the PSL algorithm: the matching exception rule if any (minus its first label),
/// else the longest matching rule, else the last label (the default rule `*`). Returned as a number of labels.
fn suffix_len(labels: &[&str]) -> usize {
    let r = rules();
    let n = labels.len();
    for i in 0..n {
        if r.except.contains(labels[i..].join(".").as_str()) {
            return n - i - 1;
        }
    }
    for i in 0..n {
        let s = labels[i..].join(".");
        if r.plain.contains(s.as_str()) {
            return n - i;
        }
        if i + 1 < n && r.wild.contains(labels[i + 1..].join(".").as_str()) {
            return n - i;
        }
    }
    1
}

/// The registrable domain of `host` (the public suffix and one more label), or `None` for an IP address, a public
/// suffix itself, or a host that is not a lowercase DNS name.
pub fn registrable_domain(host: &str) -> Option<String> {
    if host.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| dns_label(l)) {
        return None;
    }
    // An IPv4 address (its last label is all digits, which no top-level domain is).
    if labels.last().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    let s = suffix_len(&labels);
    if s >= labels.len() {
        return None;
    }
    Some(labels[labels.len() - s - 1..].join("."))
}

/// The site of an `https` origin (`https://host` or `https://host:port`): `https://` and the host's registrable
/// domain. `None` for any other scheme or a host without a registrable domain ([ITM-4]). The port is not part of the
/// site, as on Android, which reports none.
pub fn site_of(origin: &str) -> Option<String> {
    let rest = origin.strip_prefix("https://")?;
    let host = match rest.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => rest,
    };
    registrable_domain(host).map(|d| format!("https://{d}"))
}

/// Whether a `site` address with origin `address` matches a page with origin `page` ([ITM-4]): both `https` with the
/// same registrable domain.
pub fn same_site(address: &str, page: &str) -> bool {
    matches!((site_of(address), site_of(page)), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domains() {
        let r = |h: &str| registrable_domain(h);
        assert_eq!(r("example.com").as_deref(), Some("example.com"));
        assert_eq!(r("www.example.com").as_deref(), Some("example.com"));
        assert_eq!(r("a.b.example.co.uk").as_deref(), Some("example.co.uk"));
        // Wildcard and exception rules (*.ck, !www.ck).
        assert_eq!(r("a.b.ck").as_deref(), Some("a.b.ck"));
        assert_eq!(r("b.ck"), None);
        assert_eq!(r("www.ck").as_deref(), Some("www.ck"));
        assert_eq!(r("x.www.ck").as_deref(), Some("www.ck"));
        // Private section: tenants of a hosting platform are separate sites.
        assert_eq!(r("alice.github.io").as_deref(), Some("alice.github.io"));
        assert_ne!(r("alice.github.io"), r("mallory.github.io"));
        // Non-ASCII rules in their xn-- form (公司.cn).
        assert_eq!(r("shop.xn--55qx5d.cn").as_deref(), Some("shop.xn--55qx5d.cn"));
        // An unlisted top-level domain falls back to the default rule.
        assert_eq!(r("a.example.notatld").as_deref(), Some("example.notatld"));
        // Reject: suffixes, IP addresses, single labels and anything that is not a lowercase DNS name.
        for bad in [
            "com",
            "co.uk",
            "github.io",
            "localhost",
            "127.0.0.1",
            "[::1]",
            "Example.com",
            "a..com",
            ".a.com",
            "a.com.",
            "-a.com",
            "a_b.com",
            "",
        ] {
            assert_eq!(r(bad), None, "{bad}");
        }
    }

    #[test]
    fn sites() {
        assert!(same_site("https://example.com", "https://login.example.com"));
        assert!(same_site("https://www.example.com", "https://example.com:8443"));
        // Reject: http, another site, a suffix, a lookalike, IPs.
        assert!(!same_site("http://example.com", "http://www.example.com"));
        assert!(!same_site("https://example.com", "http://example.com"));
        assert!(!same_site("https://example.com", "https://example.com.evil.test"));
        assert!(!same_site("https://alice.github.io", "https://mallory.github.io"));
        assert!(!same_site("https://co.uk", "https://a.co.uk"));
        assert!(!same_site("https://10.0.0.1", "https://10.0.0.1"));
        assert!(!same_site("https://example.com:x", "https://example.com"));
        assert!(list_version().starts_with("20"));
    }
}
