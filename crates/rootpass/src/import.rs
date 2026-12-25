//! Import from other password managers ([EXP-4], [EXP-5]).
//!
//! [`parse`] reads an unencrypted export of another password manager and returns new decrypted items (SPEC [ITM-3],
//! docs/ITEMS.md) for the client to add with `OpenStore::put_item`. It is pure: the file's bytes and the current time
//! come in, item values come out. The input is untrusted and fuzzed (`fuzz/fuzz_targets/parsers.rs`).

use crate::error::{Error, Result};
use rootcard::json::{Map, Value, parse_response_json};

/// The largest import file ([LIM-1]).
pub const IMPORT_LIMIT: usize = 64 * 1024 * 1024;

/// The most items one import returns ([LIM-1], items per store).
pub const ITEM_LIMIT: usize = crate::head::ITEMS_MAX;

/// The most fields in one row of a CSV file ([LIM-1]): no export has near as many, and a file of separators alone
/// would otherwise take many times its size in memory.
pub const CSV_FIELDS_MAX: usize = 256;

/// Longest title, in UTF-16 code units as the extension counts them (docs/ITEMS.md [FLD-2]).
const TITLE_MAX: usize = 256;

/// Longest name of a custom field, and longest folder or vault name kept, in UTF-16 code units (docs/ITEMS.md [FLD-3]).
const NAME_MAX: usize = 256;

/// The most custom fields of one item (docs/ITEMS.md [FLD-3]).
const CUSTOM_MAX: usize = 64;

/// The most text, in bytes, in the custom fields of all items of one import ([LIM-1]). Only custom fields repeat text
/// of the file (a vault's or section's name), so this bounds what a small file can grow to (T-P19).
const CUSTOM_TEXT_MAX: usize = IMPORT_LIMIT;

/// A recognised source format ([EXP-4]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Bitwarden, unencrypted JSON export.
    BitwardenJson,
    /// Bitwarden, CSV export.
    BitwardenCsv,
    /// Proton Pass, unencrypted JSON (`data.json` of the export).
    ProtonJson,
    /// Proton Pass, CSV export.
    ProtonCsv,
    /// KeePassXC CSV export.
    KeepassXcCsv,
    /// KeePass 2 CSV export.
    Keepass2Csv,
    /// Chrome or Edge CSV export.
    ChromeCsv,
    /// Firefox CSV export.
    FirefoxCsv,
    /// 1Password 8, 1PUX export (a ZIP archive) or its `export.data`.
    OnePasswordPux,
    /// 1Password 8, CSV export.
    OnePasswordCsv,
    /// Apple Passwords or Safari, CSV export.
    AppleCsv,
}

impl Format {
    /// The stable name of the format.
    pub fn name(self) -> &'static str {
        match self {
            Format::BitwardenJson => "bitwarden-json",
            Format::BitwardenCsv => "bitwarden-csv",
            Format::ProtonJson => "proton-json",
            Format::ProtonCsv => "proton-csv",
            Format::KeepassXcCsv => "keepassxc-csv",
            Format::Keepass2Csv => "keepass2-csv",
            Format::ChromeCsv => "chrome-csv",
            Format::FirefoxCsv => "firefox-csv",
            Format::OnePasswordPux => "1password-1pux",
            Format::OnePasswordCsv => "1password-csv",
            Format::AppleCsv => "apple-csv",
        }
    }
}

/// The result of an import.
#[derive(Debug)]
pub struct Imported {
    /// The format that was recognised.
    pub format: Format,
    /// New items, each valid by [ITM-3], without ids.
    pub items: Vec<Value>,
    /// Entries left out ([EXP-5]): trashed, aliases, or with nothing to keep.
    pub skipped: usize,
}

fn bad() -> Error {
    Error::BadImport
}

/// Parse an export of another password manager ([EXP-4], [EXP-5]). `now` is the current time in seconds.
/// → `too_large`, `bad_import`
pub fn parse(bytes: &[u8], now: i64) -> Result<Imported> {
    if bytes.len() > IMPORT_LIMIT {
        return Err(Error::Rootcard(rootcard::Error::TooLarge));
    }
    let unzipped;
    let bytes = if zip::is_zip(bytes) {
        unzipped = zip::entry(bytes, "export.data")?;
        &unzipped[..]
    } else {
        bytes
    };
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = core::str::from_utf8(bytes).map_err(|_| bad())?;
    let mut out = Out {
        items: Vec::new(),
        skipped: 0,
        custom_text: 0,
        now: now.max(0),
    };
    let format = if text.trim_start().starts_with('{') {
        let v = parse_response_json(text.as_bytes())
            .map_err(|_| bad())?
            .ok_or_else(bad)?;
        let m = v.as_object().ok_or_else(bad)?;
        if m.get("encrypted").and_then(Value::as_bool) == Some(true)
            || m.get("passwordProtected").and_then(Value::as_bool) == Some(true)
        {
            return Err(bad());
        }
        if m.get("vaults").is_some() {
            proton_json(m, &mut out)?;
            Format::ProtonJson
        } else if m.get("items").is_some() {
            bitwarden_json(m, &mut out)?;
            Format::BitwardenJson
        } else if m.get("accounts").is_some() {
            onepassword::pux_json(m, &mut out)?;
            Format::OnePasswordPux
        } else {
            return Err(bad());
        }
    } else {
        let rows = csv(text)?;
        let (head, rows) = rows.split_first().ok_or_else(bad)?;
        let t = Table::new(head);
        let format = t.format().ok_or_else(bad)?;
        for r in rows {
            if r.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            let row = Row { t: &t, r };
            match format {
                Format::BitwardenCsv => bitwarden_csv(&row, &mut out),
                Format::ProtonCsv => proton_csv(&row, &mut out),
                Format::KeepassXcCsv => keepassxc_csv(&row, &mut out),
                Format::Keepass2Csv => keepass2_csv(&row, &mut out),
                Format::ChromeCsv => chrome_csv(&row, &mut out),
                // Apple's columns (`Title, URL, Username, Password, Notes, OTPAuth`) are a subset of 1Password's.
                Format::OnePasswordCsv | Format::AppleCsv => onepassword::csv_row(&row, &mut out),
                _ => firefox_csv(&row, &mut out),
            }
            out.limit()?;
        }
        format
    };
    out.limit()?;
    Ok(Imported {
        format,
        items: out.items,
        skipped: out.skipped,
    })
}

struct Out {
    items: Vec<Value>,
    skipped: usize,
    /// Bytes of text in the custom fields of `items`.
    custom_text: usize,
    now: i64,
}

impl Out {
    fn draft(&self, kind: &'static str) -> Draft {
        Draft {
            kind,
            created: None,
            modified: None,
            fields: Map::new(),
            custom: Vec::new(),
            more: String::new(),
            more_secret: false,
            urls: Vec::new(),
            title: String::new(),
            now: self.now,
        }
    }

    fn push(&mut self, d: Draft) {
        let text = d.custom_text();
        match d.finish() {
            Some(v) => {
                self.custom_text = self.custom_text.saturating_add(text);
                self.items.push(v);
            }
            None => self.skipped += 1,
        }
    }

    fn limit(&self) -> Result<()> {
        if self.items.len() > ITEM_LIMIT || self.custom_text > CUSTOM_TEXT_MAX {
            return Err(Error::Rootcard(rootcard::Error::TooLarge));
        }
        Ok(())
    }
}

/// A custom field ([FLD-3]).
struct Custom {
    name: String,
    value: String,
    secret: bool,
}

/// An item being built ([EXP-5]).
struct Draft {
    kind: &'static str,
    created: Option<i64>,
    modified: Option<i64>,
    title: String,
    fields: Map,
    custom: Vec<Custom>,
    /// The fields that do not fit in `custom`, one `<name>: <value>` per line.
    more: String,
    more_secret: bool,
    urls: Vec<Value>,
    now: i64,
}

impl Draft {
    fn title(&mut self, s: &str) {
        self.title = s.trim().into();
    }

    /// A known field of the type; empty values are left out ([FLD-1]).
    fn set(&mut self, k: &str, v: &str) {
        let v = if k == "note" || k == "password" || k == "address" {
            v
        } else {
            v.trim()
        };
        if !v.trim().is_empty() {
            self.fields.insert(k, v.into());
        }
    }

    /// A custom field ([FLD-3]), its name cut at the limit. Those past the 64th, and the 64th itself, are kept
    /// together as the text of one field.
    fn custom(&mut self, name: &str, v: &str, secret: bool) {
        if v.trim().is_empty() {
            return;
        }
        let name = if name.trim().is_empty() { "Field" } else { name.trim() };
        let name = cut(name, NAME_MAX);
        if self.more.is_empty() && self.custom.len() < CUSTOM_MAX {
            self.custom.push(Custom {
                name: name.into(),
                value: v.into(),
                secret,
            });
            return;
        }
        if self.more.is_empty()
            && let Some(last) = self.custom.pop()
        {
            self.add_more(&last.name, &last.value, last.secret);
        }
        self.add_more(name, v, secret);
    }

    /// Once the text alone is over the item limit the item cannot be stored ([LIM-1]), so no more is added to it.
    fn add_more(&mut self, name: &str, v: &str, secret: bool) {
        if self.more.len() > crate::item::ITEM_LIMIT {
            return;
        }
        if !self.more.is_empty() {
            self.more.push('\n');
        }
        self.more.push_str(name);
        self.more.push_str(": ");
        self.more.push_str(v);
        self.more_secret |= secret;
    }

    fn custom_text(&self) -> usize {
        let fields: usize = self.custom.iter().map(|c| c.name.len() + c.value.len()).sum();
        fields + self.more.len()
    }

    /// A field that is kept only if it matches `ok`, else as a custom field.
    fn checked(&mut self, k: &str, v: &str, ok: fn(&str) -> bool, label: &str, secret: bool) {
        let v = v.trim();
        if ok(v) {
            self.set(k, v);
        } else {
            self.custom(label, v, secret);
        }
    }

    /// An address: http(s) URLs (a bare host gets `https://`) become `urls` ([ITM-4]), up to the limit; others, and
    /// those past the limit, a custom field.
    fn url(&mut self, s: &str) {
        let s = s.trim();
        if s.is_empty() {
            return;
        }
        let Some(u) = normalize_url(s) else {
            return self.custom("Address", s, false);
        };
        let known = self
            .urls
            .iter()
            .any(|x| x.as_object().and_then(|m| m.get("url")).and_then(Value::as_str) == Some(u.as_str()));
        if !known && self.urls.len() >= crate::item::URLS_LIMIT {
            self.custom("Address", &u, false);
        } else if !known {
            self.urls.push(Map::new().with("url", u).with("match", "origin").into());
        }
    }

    fn totp(&mut self, s: &str) {
        let s = s.trim();
        if s.len() > 10 && s.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
            self.set("totp", s);
        } else {
            self.custom("TOTP", s, true);
        }
    }

    fn times(&mut self, created: Option<i64>, modified: Option<i64>) {
        self.created = created;
        self.modified = modified;
    }

    fn finish(mut self) -> Option<Value> {
        let has_content = !self.fields.is_empty() || !self.custom.is_empty() || !self.urls.is_empty();
        if self.title.is_empty() && !has_content {
            return None;
        }
        if self.kind == "login" && !has_content {
            return None;
        }
        if self.title.is_empty() {
            self.title = self
                .urls
                .first()
                .and_then(|u| u.as_object()?.get("url")?.as_str())
                .and_then(host_of)
                .unwrap_or("Untitled")
                .into();
        }
        let mut fields = self.fields.with("title", cut(&self.title, TITLE_MAX));
        if !self.urls.is_empty() {
            fields.insert("urls", self.urls.into());
        }
        if !self.more.is_empty() {
            self.custom.push(Custom {
                name: "More fields".into(),
                value: self.more,
                secret: self.more_secret,
            });
        }
        if !self.custom.is_empty() {
            let custom: Vec<Value> = self
                .custom
                .into_iter()
                .map(|c| {
                    let m = Map::new().with("name", c.name).with("value", c.value);
                    if c.secret { m.with("secret", true) } else { m }.into()
                })
                .collect();
            fields.insert("custom", custom.into());
        }
        let clamp = |t: Option<i64>| t.filter(|t| *t >= 0 && *t <= self.now);
        let modified = clamp(self.modified).or(clamp(self.created)).unwrap_or(self.now);
        let created = clamp(self.created).unwrap_or(modified).min(modified);
        let m = Map::new()
            .with("v", 1i64)
            .with("type", self.kind)
            .with("created", created)
            .with("modified", modified)
            .with("fields", fields);
        let v: Value = m.into();
        crate::item::check_item(&v).ok()?;
        Some(v)
    }
}

/// The start of `s`, at most `max` UTF-16 code units long.
fn cut(s: &str, max: usize) -> &str {
    let mut n = 0;
    for (at, c) in s.char_indices() {
        n += c.len_utf16();
        if n > max {
            return &s[..at];
        }
    }
    s
}

/// `<a><sep><b><end>` as a custom field's name, each part cut before they are joined so that a long one is never
/// copied: `a` to half the limit, `b` to what is left.
fn joined_name(a: &str, sep: &str, b: &str, end: &str) -> String {
    let a = cut(a, NAME_MAX / 2);
    let used = a.encode_utf16().count() + sep.len() + end.len();
    let b = cut(b, NAME_MAX.saturating_sub(used));
    format!("{a}{sep}{b}{end}")
}

fn normalize_url(s: &str) -> Option<String> {
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https://", &s[8..])
    } else if lower.starts_with("http://") {
        ("http://", &s[7..])
    } else if !s.contains("://") && !s.contains(':') && s.contains('.') && !s.starts_with('.') {
        ("https://", s)
    } else {
        return None;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let tail = &rest[host.len()..];
    Some(format!(
        "{scheme}{}{}",
        host.to_ascii_lowercase(),
        if tail.is_empty() { "/" } else { tail }
    ))
}

fn host_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once(':').map_or(
        host,
        |(h, p)| if p.bytes().all(|b| b.is_ascii_digit()) { h } else { host },
    );
    (!host.is_empty()).then_some(host)
}

fn digits(lo: usize, hi: usize, s: &str) -> bool {
    (lo..=hi).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn card_number(s: &str) -> bool {
    digits(8, 19, s)
}

fn cvc(s: &str) -> bool {
    digits(3, 4, s)
}

fn pin(s: &str) -> bool {
    digits(4, 12, s)
}

fn birthdate(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// `MM/YY` from a month and a year of two or four digits.
fn expiry(month: &str, year: &str) -> Option<String> {
    let m: u32 = month.trim().parse().ok()?;
    let y = year.trim();
    if !(1..=12).contains(&m) || !(y.len() == 2 || y.len() == 4) || !y.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(format!("{m:02}/{}", &y[y.len() - 2..]))
}

fn card_number_clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect()
}

/// Seconds since the epoch from `YYYY-MM-DD[T ]HH:MM:SS[.frac][Z|±HH:MM]` (no zone means UTC).
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || !(b[10] == b'T' || b[10] == b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let num = |r: core::ops::Range<usize>| -> Option<i64> {
        let p = s.get(r)?;
        p.bytes().all(|c| c.is_ascii_digit()).then(|| p.parse().ok())?
    };
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = &r[n..];
    }
    let offset = match rest {
        "" | "Z" | "z" => 0,
        _ => {
            let r = rest.as_bytes();
            if r.len() != 6 || !(r[0] == b'+' || r[0] == b'-') || r[3] != b':' {
                return None;
            }
            let oh: i64 = rest.get(1..3)?.parse().ok()?;
            let om: i64 = rest.get(4..6)?.parse().ok()?;
            if oh > 23 || om > 59 {
                return None;
            }
            let o = oh * 3600 + om * 60;
            if r[0] == b'+' { o } else { -o }
        }
    };
    // Days from the civil date (H. Hinnant's algorithm).
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se - offset)
}

// ---- CSV ([EXP-5]: RFC 4180, with LF, CRLF or CR line ends) ----

fn csv(text: &str) -> Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    let mut any = false;
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => {
                quoted = true;
                any = true;
            }
            ',' => {
                row.push(core::mem::take(&mut field));
                any = true;
                if row.len() >= CSV_FIELDS_MAX {
                    return Err(Error::Rootcard(rootcard::Error::TooLarge));
                }
            }
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(core::mem::take(&mut field));
                rows.push(core::mem::take(&mut row));
                any = false;
                if rows.len() > ITEM_LIMIT + 1 {
                    return Err(Error::Rootcard(rootcard::Error::TooLarge));
                }
            }
            c => {
                field.push(c);
                any = true;
            }
        }
    }
    if quoted {
        return Err(bad());
    }
    if any || !field.is_empty() {
        row.push(field);
        rows.push(row);
    }
    if rows.len() > ITEM_LIMIT + 1 {
        return Err(Error::Rootcard(rootcard::Error::TooLarge));
    }
    Ok(rows)
}

struct Table {
    names: Vec<String>,
}

impl Table {
    fn new(head: &[String]) -> Self {
        Table {
            names: head.iter().map(|h| h.trim().to_ascii_lowercase()).collect(),
        }
    }

    fn has(&self, names: &[&str]) -> bool {
        names.iter().all(|n| self.names.iter().any(|h| h == n))
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.names.iter().position(|h| h == name)
    }

    fn format(&self) -> Option<Format> {
        Some(
            if self.has(&["login_uri", "login_username", "login_password", "name"]) {
                Format::BitwardenCsv
            } else if self.has(&[
                "name",
                "url",
                "username",
                "password",
                "createtime",
                "modifytime",
                "vault",
            ]) {
                Format::ProtonCsv
            } else if self.has(&["group", "title", "username", "password", "url", "notes"]) {
                Format::KeepassXcCsv
            } else if self.has(&["account", "login name", "password", "web site"]) {
                Format::Keepass2Csv
            } else if self.has(&[
                "title", "url", "username", "password", "otpauth", "favorite", "archived",
            ]) {
                Format::OnePasswordCsv
            } else if self.has(&["title", "url", "username", "password", "notes", "otpauth"]) {
                Format::AppleCsv
            } else if self.has(&["url", "username", "password", "httprealm"]) {
                Format::FirefoxCsv
            } else if self.has(&["name", "url", "username", "password"]) {
                Format::ChromeCsv
            } else {
                return None;
            },
        )
    }
}

struct Row<'a> {
    t: &'a Table,
    r: &'a [String],
}

impl Row<'_> {
    fn get(&self, name: &str) -> &str {
        self.t
            .index(name)
            .and_then(|i| self.r.get(i))
            .map_or("", String::as_str)
    }

    fn int(&self, name: &str) -> Option<i64> {
        let s = self.get(name).trim();
        (!s.is_empty() && s.len() <= 15 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
    }
}

fn folder(d: &mut Draft, name: &str) {
    // One name goes into every item of the folder, so it is cut like a field's name (T-P19).
    d.custom("Folder", cut(name.trim(), NAME_MAX), false);
}

/// Undo the formula guard of rootpass's own CSV export ([EXP-7]).
fn unguard(v: &str) -> &str {
    match v.strip_prefix('\'') {
        Some(rest) if rest.starts_with(crate::plain_export::FORMULA_START) => rest,
        _ => v,
    }
}

fn bitwarden_csv(r: &Row, out: &mut Out) {
    let kind = match r.get("type").trim() {
        "" | "login" => "login",
        "note" => "note",
        _ => {
            out.skipped += 1;
            return;
        }
    };
    let mut d = out.draft(kind);
    d.title(unguard(r.get("name")));
    d.set("note", unguard(r.get("notes")));
    folder(&mut d, unguard(r.get("folder")));
    if kind == "login" {
        d.set("username", unguard(r.get("login_username")));
        d.set("password", r.get("login_password"));
        for u in unguard(r.get("login_uri")).split(',') {
            d.url(u);
        }
        d.totp(r.get("login_totp"));
    }
    for line in unguard(r.get("fields")).lines() {
        match line.split_once(": ") {
            Some((k, v)) => d.custom(k, v, false),
            None => d.custom("Field", line, false),
        }
    }
    out.push(d);
}

fn proton_csv(r: &Row, out: &mut Out) {
    let kind = match r.get("type").trim() {
        "" | "login" => "login",
        "note" => "note",
        _ => {
            out.skipped += 1;
            return;
        }
    };
    let mut d = out.draft(kind);
    d.title(r.get("name"));
    d.set("note", r.get("note"));
    proton_login_names(&mut d, r.get("username"), r.get("email"));
    if kind == "login" {
        d.set("password", r.get("password"));
        for u in r.get("url").split(',') {
            d.url(u);
        }
        d.totp(r.get("totp"));
    }
    folder(&mut d, r.get("vault"));
    d.times(r.int("createtime"), r.int("modifytime"));
    out.push(d);
}

fn proton_login_names(d: &mut Draft, username: &str, email: &str) {
    if username.trim().is_empty() {
        d.set("username", email);
    } else {
        d.set("username", username);
        if email.trim() != username.trim() {
            d.custom("Email", email, false);
        }
    }
}

fn keepassxc_csv(r: &Row, out: &mut Out) {
    let group = r.get("group").trim();
    if group.split('/').any(|g| g == "Recycle Bin") {
        out.skipped += 1;
        return;
    }
    let mut d = out.draft("login");
    d.title(r.get("title"));
    d.set("username", r.get("username"));
    d.set("password", r.get("password"));
    d.url(r.get("url"));
    d.set("note", r.get("notes"));
    d.totp(r.get("totp"));
    let group = group.strip_prefix("Root/").unwrap_or(group);
    if group != "Root" {
        folder(&mut d, group);
    }
    d.times(parse_time(r.get("created")), parse_time(r.get("last modified")));
    out.push(d);
}

fn keepass2_csv(r: &Row, out: &mut Out) {
    let mut d = out.draft("login");
    d.title(r.get("account"));
    d.set("username", r.get("login name"));
    d.set("password", r.get("password"));
    d.url(r.get("web site"));
    d.set("note", r.get("comments"));
    out.push(d);
}

fn chrome_csv(r: &Row, out: &mut Out) {
    let mut d = out.draft("login");
    d.title(r.get("name"));
    d.set("username", r.get("username"));
    d.set("password", r.get("password"));
    d.url(r.get("url"));
    d.set("note", r.get("note"));
    out.push(d);
}

fn firefox_csv(r: &Row, out: &mut Out) {
    let url = r.get("url");
    if url.trim().starts_with("chrome://") {
        out.skipped += 1;
        return;
    }
    let mut d = out.draft("login");
    d.set("username", r.get("username"));
    d.set("password", r.get("password"));
    d.url(url);
    let ms = |k: &str| r.int(k).map(|t| t / 1000);
    d.times(ms("timecreated"), ms("timepasswordchanged"));
    out.push(d);
}

// ---- JSON ----

fn s<'a>(m: &'a Map, k: &str) -> &'a str {
    m.get(k).and_then(Value::as_str).unwrap_or("")
}

fn obj<'a>(m: &'a Map, k: &str) -> Option<&'a Map> {
    m.get(k).and_then(Value::as_object)
}

fn arr<'a>(m: &'a Map, k: &str) -> &'a [Value] {
    m.get(k).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn bitwarden_json(top: &Map, out: &mut Out) -> Result<()> {
    let items = top.get("items").and_then(Value::as_array).ok_or_else(bad)?;
    let folders: Vec<(&str, &str)> = arr(top, "folders")
        .iter()
        .filter_map(|f| f.as_object())
        .map(|f| (s(f, "id"), s(f, "name")))
        .collect();
    for it in items {
        let Some(it) = it.as_object() else {
            out.skipped += 1;
            continue;
        };
        if it.get("deletedDate").and_then(Value::as_str).is_some() {
            out.skipped += 1;
            continue;
        }
        let ty = it.get("type").and_then(Value::as_int).unwrap_or(0);
        let kind = match ty {
            1 => "login",
            2 => "note",
            5 => "ssh_key",
            3 => "card",
            4 => "identity",
            _ => {
                out.skipped += 1;
                continue;
            }
        };
        let mut d = out.draft(kind);
        d.title(s(it, "name"));
        d.set("note", s(it, "notes"));
        let fid = s(it, "folderId");
        if let Some((_, name)) = folders.iter().find(|(id, _)| !fid.is_empty() && *id == fid) {
            folder(&mut d, name);
        }
        d.times(parse_time(s(it, "creationDate")), parse_time(s(it, "revisionDate")));
        match ty {
            1 => {
                if let Some(l) = obj(it, "login") {
                    d.set("username", s(l, "username"));
                    d.set("password", s(l, "password"));
                    for u in arr(l, "uris").iter().filter_map(Value::as_object) {
                        d.url(s(u, "uri"));
                    }
                    d.totp(s(l, "totp"));
                }
            }
            3 => {
                if let Some(c) = obj(it, "card") {
                    d.set("holder", s(c, "cardholderName"));
                    d.checked(
                        "number",
                        &card_number_clean(s(c, "number")),
                        card_number,
                        "Card number",
                        true,
                    );
                    match expiry(s(c, "expMonth"), s(c, "expYear")) {
                        Some(e) => d.set("expiry", &e),
                        None => {
                            let e = format!("{} {}", s(c, "expMonth"), s(c, "expYear"));
                            d.custom("Expiry", e.trim(), false)
                        }
                    }
                    d.checked("cvc", s(c, "code"), cvc, "CVC", true);
                    d.custom("Brand", s(c, "brand"), false);
                }
            }
            4 => {
                if let Some(i) = obj(it, "identity") {
                    let name = join(&[s(i, "firstName"), s(i, "middleName"), s(i, "lastName")], " ");
                    d.set("name", &name);
                    d.set("email", s(i, "email"));
                    d.set("phone", s(i, "phone"));
                    let city = join(&[s(i, "postalCode"), s(i, "city")], " ");
                    let addr = join(
                        &[
                            s(i, "address1"),
                            s(i, "address2"),
                            s(i, "address3"),
                            &city,
                            s(i, "state"),
                            s(i, "country"),
                        ],
                        "\n",
                    );
                    d.set("address", &addr);
                    for (k, label, secret) in [
                        ("title", "Title", false),
                        ("company", "Company", false),
                        ("username", "Username", false),
                        ("ssn", "Social security number", true),
                        ("passportNumber", "Passport number", true),
                        ("licenseNumber", "License number", true),
                    ] {
                        d.custom(label, s(i, k), secret);
                    }
                }
            }
            5 => {
                if let Some(k) = obj(it, "sshKey") {
                    d.set("private_key", s(k, "privateKey"));
                    d.set("public_key", s(k, "publicKey"));
                    d.set("fingerprint", s(k, "keyFingerprint"));
                }
            }
            _ => {}
        }
        for f in arr(it, "fields").iter().filter_map(Value::as_object) {
            let ftype = f.get("type").and_then(Value::as_int).unwrap_or(0);
            if ftype != 3 {
                d.custom(s(f, "name"), s(f, "value"), ftype == 1);
            }
        }
        out.push(d);
        out.limit()?;
    }
    Ok(())
}

fn join(parts: &[&str], sep: &str) -> String {
    parts
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join(sep)
}

fn proton_json(top: &Map, out: &mut Out) -> Result<()> {
    let vaults = obj(top, "vaults").ok_or_else(bad)?;
    for (_, vault) in vaults.iter() {
        let Some(vault) = vault.as_object() else {
            return Err(bad());
        };
        let vname = s(vault, "name");
        for it in arr(vault, "items") {
            let Some(it) = it.as_object() else {
                out.skipped += 1;
                continue;
            };
            // state 2: in the trash.
            if it.get("state").and_then(Value::as_int) == Some(2) {
                out.skipped += 1;
                continue;
            }
            let Some(data) = obj(it, "data") else {
                out.skipped += 1;
                continue;
            };
            let ty = s(data, "type");
            let kind = match ty {
                "login" => "login",
                "note" => "note",
                "creditCard" => "card",
                "identity" => "identity",
                "sshKey" => "ssh_key",
                _ => {
                    out.skipped += 1;
                    continue;
                }
            };
            let mut d = out.draft(kind);
            if let Some(meta) = obj(data, "metadata") {
                d.title(s(meta, "name"));
                d.set("note", s(meta, "note"));
            }
            folder(&mut d, vname);
            d.times(
                it.get("createTime").and_then(Value::as_int),
                it.get("modifyTime").and_then(Value::as_int),
            );
            let empty = Map::new();
            let c = obj(data, "content").unwrap_or(&empty);
            match kind {
                "login" => {
                    let user = if s(c, "itemUsername").is_empty() {
                        s(c, "username")
                    } else {
                        s(c, "itemUsername")
                    };
                    proton_login_names(&mut d, user, s(c, "itemEmail"));
                    d.set("password", s(c, "password"));
                    for u in arr(c, "urls") {
                        d.url(u.as_str().unwrap_or(""));
                    }
                    d.totp(s(c, "totpUri"));
                }
                "card" => {
                    d.set("holder", s(c, "cardholderName"));
                    d.checked(
                        "number",
                        &card_number_clean(s(c, "number")),
                        card_number,
                        "Card number",
                        true,
                    );
                    let e = s(c, "expirationDate");
                    match e.split_once('-').and_then(|(y, m)| expiry(m, y)) {
                        Some(x) => d.set("expiry", &x),
                        None => d.custom("Expiry", e, false),
                    }
                    d.checked("cvc", s(c, "verificationCode"), cvc, "CVC", true);
                    d.checked("pin", s(c, "pin"), pin, "PIN", true);
                }
                "identity" => {
                    d.set("name", s(c, "fullName"));
                    d.set("email", s(c, "email"));
                    d.set("phone", s(c, "phoneNumber"));
                    let city = join(&[s(c, "zipOrPostalCode"), s(c, "city")], " ");
                    let addr = join(
                        &[
                            s(c, "streetAddress"),
                            &city,
                            s(c, "stateOrProvince"),
                            s(c, "countryOrRegion"),
                        ],
                        "\n",
                    );
                    d.set("address", &addr);
                    d.checked("birthdate", s(c, "birthdate"), birthdate, "Birth date", false);
                    for (k, label, secret) in [
                        ("company", "Company", false),
                        ("jobTitle", "Job title", false),
                        ("socialSecurityNumber", "Social security number", true),
                        ("passportNumber", "Passport number", true),
                        ("licenseNumber", "License number", true),
                    ] {
                        d.custom(label, s(c, k), secret);
                    }
                }
                "ssh_key" => {
                    d.set("private_key", s(c, "privateKey"));
                    d.set("public_key", s(c, "publicKey"));
                }
                _ => {}
            }
            for f in arr(data, "extraFields").iter().filter_map(Value::as_object) {
                let v = obj(f, "data").map_or("", |x| s(x, "content"));
                let ft = s(f, "type");
                d.custom(s(f, "fieldName"), v, ft == "hidden" || ft == "totp");
            }
            out.push(d);
            out.limit()?;
        }
    }
    Ok(())
}

mod onepassword;
mod zip;

#[cfg(test)]
mod tests;
