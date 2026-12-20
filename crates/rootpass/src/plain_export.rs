//! Plaintext export for another password manager ([EXP-3], [EXP-7]).
//!
//! [`build`] turns decrypted items (SPEC [ITM-3], docs/ITEMS.md) into Bitwarden's unencrypted JSON or CSV export, the
//! formats most password managers import (and rootpass's own import reads, [EXP-4]). It is pure: the items, the store's
//! folders and nothing else come in; the file's bytes come out, wiped when dropped. Asking for the rootcard password
//! first and warning that the file is unprotected is the client's part ([EXP-3]).

use crate::error::{Error, Result};
use rootcard::json::{Map, Value, canonical};
use zeroize::Zeroizing;

/// The output format ([EXP-7]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlainFormat {
    /// Bitwarden's unencrypted JSON export: every item type.
    BitwardenJson,
    /// Bitwarden's CSV export: logins and notes only.
    BitwardenCsv,
}

impl PlainFormat {
    /// The format named `bitwarden-json` or `bitwarden-csv`. → `bad_field`
    pub fn from_name(name: &str) -> Result<PlainFormat> {
        match name {
            "bitwarden-json" => Ok(PlainFormat::BitwardenJson),
            "bitwarden-csv" => Ok(PlainFormat::BitwardenCsv),
            _ => Err(Error::BAD_FIELD),
        }
    }
}

/// A plaintext export: the file's bytes, how many items it holds and how many had no place in the format.
pub struct PlainExport {
    /// The file. It holds every secret in the clear and is wiped when dropped.
    pub bytes: Zeroizing<Vec<u8>>,
    /// Items written.
    pub items: usize,
    /// Items left out: unknown types, and in CSV every type but logins and notes.
    pub skipped: usize,
}

fn text<'a>(m: &'a Map, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

/// `YYYY-MM-DDTHH:MM:SS.000Z` for seconds since the epoch (H. Hinnant's civil-from-days).
pub fn iso_time(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// One item's parts as the formats need them.
struct Parts<'a> {
    kind: &'a str,
    item: &'a Map,
    fields: &'a Map,
    /// Custom fields, then values the format has no place for, as `(name, value, secret)`.
    custom: Vec<(String, String, bool)>,
}

fn parts(v: &Value) -> Option<Parts<'_>> {
    let item = v.as_object()?;
    let fields = item.get("fields")?.as_object()?;
    let kind = item.get("type")?.as_str()?;
    let mut custom = Vec::new();
    for c in fields
        .get("custom")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
    {
        if let Some(c) = c.as_object() {
            let secret = c.get("secret") == Some(&Value::Bool(true));
            custom.push((text(c, "name").to_string(), text(c, "value").to_string(), secret));
        }
    }
    Some(Parts {
        kind,
        item,
        fields,
        custom,
    })
}

impl Parts<'_> {
    fn f(&self, k: &str) -> &str {
        text(self.fields, k)
    }

    fn extra(&mut self, name: &str, k: &str, secret: bool) {
        let v = self.f(k).to_string();
        if !v.is_empty() {
            self.custom.push((name.to_string(), v, secret));
        }
    }

    fn urls(&self) -> Vec<&str> {
        let list = self
            .fields
            .get("urls")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        list.iter()
            .filter_map(|u| u.as_object().map(|u| text(u, "url")))
            .filter(|u| !u.is_empty())
            .collect()
    }

    fn folder<'f>(&self, folders: &'f [(String, String)]) -> Option<&'f (String, String)> {
        let id = text(self.item, "folder");
        folders.iter().find(|(f, _)| !id.is_empty() && f == id)
    }

    fn time(&self, k: &str) -> String {
        iso_time(self.item.get(k).and_then(Value::as_int).unwrap_or(0))
    }
}

fn put(m: Map, k: &str, v: &str) -> Map {
    if v.is_empty() { m } else { m.with(k, v) }
}

fn json_item(mut p: Parts, folders: &[(String, String)]) -> Option<Value> {
    let (ty, body): (i64, Option<(&str, Map)>) = match p.kind {
        "login" => {
            let uris: Vec<Value> = p.urls().into_iter().map(|u| Map::new().with("uri", u).into()).collect();
            let mut l = put(Map::new(), "username", p.f("username"));
            l = put(l, "password", p.f("password"));
            l = put(l, "totp", p.f("totp"));
            (1, Some(("login", l.with("uris", uris))))
        }
        "note" => (2, Some(("secureNote", Map::new().with("type", 0i64)))),
        "card" => {
            let exp = p.f("expiry").to_string();
            let mut c = put(Map::new(), "cardholderName", p.f("holder"));
            c = put(c, "number", p.f("number"));
            c = put(c, "code", p.f("cvc"));
            if let Some((m, y)) = exp.split_once('/') {
                c = c
                    .with("expMonth", m.trim_start_matches('0'))
                    .with("expYear", format!("20{y}"));
            }
            p.extra("PIN", "pin", true);
            (3, Some(("card", c)))
        }
        "identity" => {
            let mut i = put(Map::new(), "firstName", p.f("name"));
            i = put(i, "email", p.f("email"));
            i = put(i, "phone", p.f("phone"));
            i = put(i, "address1", p.f("address"));
            p.extra("Birth date", "birthdate", false);
            (4, Some(("identity", i)))
        }
        "ssh_key" => {
            let mut k = put(Map::new(), "privateKey", p.f("private_key"));
            k = put(k, "publicKey", p.f("public_key"));
            k = put(k, "keyFingerprint", p.f("fingerprint"));
            p.extra("Passphrase", "passphrase", true);
            (5, Some(("sshKey", k)))
        }
        "pki_key" => {
            // No such type in Bitwarden: a secure note with the parts as fields.
            p.extra("Certificate", "certificate", false);
            p.extra("Chain", "chain", false);
            p.extra("Private key", "private_key", true);
            p.extra("Passphrase", "passphrase", true);
            (2, Some(("secureNote", Map::new().with("type", 0i64))))
        }
        _ => return None,
    };
    let custom: Vec<Value> = p
        .custom
        .iter()
        .map(|(n, v, s)| {
            Map::new()
                .with("name", n.as_str())
                .with("value", v.as_str())
                .with("type", i64::from(*s))
                .into()
        })
        .collect();
    let mut m = Map::new()
        .with("type", ty)
        .with("name", p.f("title"))
        .with("favorite", false)
        .with("fields", custom)
        .with("creationDate", p.time("created"))
        .with("revisionDate", p.time("modified"));
    m = put(m, "notes", p.f("note"));
    if let Some((id, _)) = p.folder(folders) {
        m = m.with("folderId", id.as_str());
    }
    if let Some((k, v)) = body {
        m = m.with(k, v);
    }
    Some(m.into())
}

/// The characters that make a spreadsheet read a cell as a formula.
pub(crate) const FORMULA_START: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];

/// A CSV field; with `guard`, a value a spreadsheet would run as a formula starts with `'` ([EXP-7]).
fn csv_field(out: &mut Vec<u8>, v: &str, guard: bool) {
    let guarded;
    let v = if guard && v.starts_with(FORMULA_START) {
        guarded = Zeroizing::new(format!("'{v}"));
        guarded.as_str()
    } else {
        v
    };
    if v.contains([',', '"', '\n', '\r']) || v.starts_with(' ') || v.ends_with(' ') {
        out.push(b'"');
        out.extend_from_slice(v.replace('"', "\"\"").as_bytes());
        out.push(b'"');
    } else {
        out.extend_from_slice(v.as_bytes());
    }
}

const CSV_HEADER: [&str; 11] = [
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

/// Write `items` in `format` ([EXP-7]). `folders` are the store's folders as `(id, name)` ([FLD-8]).
pub fn build(items: &[Value], folders: &[(String, String)], format: PlainFormat) -> PlainExport {
    let mut written = 0;
    let mut skipped = 0;
    let bytes = match format {
        PlainFormat::BitwardenJson => {
            let mut list = Vec::new();
            for v in items {
                match parts(v).and_then(|p| json_item(p, folders)) {
                    Some(i) => {
                        list.push(i);
                        written += 1;
                    }
                    None => skipped += 1,
                }
            }
            let fs: Vec<Value> = folders
                .iter()
                .map(|(id, name)| Map::new().with("id", id.as_str()).with("name", name.as_str()).into())
                .collect();
            let mut file: Value = Map::new()
                .with("encrypted", false)
                .with("folders", fs)
                .with("items", list)
                .into();
            let out = Zeroizing::new(canonical(&file));
            crate::plain::wipe(&mut file);
            out
        }
        PlainFormat::BitwardenCsv => {
            let mut out = Zeroizing::new(Vec::new());
            out.extend_from_slice(CSV_HEADER.join(",").as_bytes());
            out.extend_from_slice(b"\r\n");
            for v in items {
                let Some(p) = parts(v).filter(|p| p.kind == "login" || p.kind == "note") else {
                    skipped += 1;
                    continue;
                };
                let fields: Vec<String> = p.custom.iter().map(|(n, v, _)| format!("{n}: {v}")).collect();
                let fields = Zeroizing::new(fields.join("\n"));
                let urls = p.urls().join(",");
                let login = p.kind == "login";
                let row = [
                    p.folder(folders).map(|(_, n)| n.as_str()).unwrap_or(""),
                    "",
                    p.kind,
                    p.f("title"),
                    p.f("note"),
                    &fields,
                    "0",
                    if login { &urls } else { "" },
                    if login { p.f("username") } else { "" },
                    if login { p.f("password") } else { "" },
                    if login { p.f("totp") } else { "" },
                ];
                for (i, v) in row.iter().enumerate() {
                    if i > 0 {
                        out.push(b',');
                    }
                    // The password and the TOTP secret stay exact: a changed one no longer signs in.
                    csv_field(&mut out, v, i < 9);
                }
                out.extend_from_slice(b"\r\n");
                written += 1;
            }
            out
        }
    };
    PlainExport {
        bytes,
        items: written,
        skipped,
    }
}

#[cfg(test)]
mod tests;
