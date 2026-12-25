//! 1Password: the 1PUX export of 1Password 8 (`export.data`, [EXP-4]) and its CSV export.
//!
//! A 1PUX file is a ZIP archive; [`super::zip`] takes `export.data` out of it, and a user may also pick that file on its
//! own. Its items carry their values in sections of typed fields (`{ "string": … }`, `{ "concealed": … }`, …), which
//! are mapped to the item types of docs/ITEMS.md where 1Password's field ids say what they are, and kept as custom
//! fields otherwise ([EXP-5]).

use super::*;
use std::collections::BTreeSet;

/// The item type of a 1Password category (`categoryUuid`).
fn kind(category: &str) -> &'static str {
    match category {
        "001" | "005" => "login",
        "002" => "card",
        "004" => "identity",
        "114" => "ssh_key",
        // Secure note (003); document (006), whose file is not imported (attachments, #33) but whose note and fields
        // are; bank account, database, driver's licence, outdoor licence, membership, passport, rewards, social
        // security number, wireless router, server, email account, API credential, medical record, software licence
        // (100–113); and any category 1Password adds later: notes whose fields are all kept as custom fields, so no
        // secret is left behind.
        _ => "note",
    }
}

/// `YYYY-MM-DD` of a time in seconds (UTC). 1Password keeps a picked date at about noon UTC (its sample stores
/// 1981-01-01 as 347198460, 12:01 UTC), so the UTC day is the one the user picked in any time zone.
fn date(t: i64) -> String {
    // Civil date from days (H. Hinnant's algorithm).
    let z = t.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A field value as text, and whether 1Password treats it as secret. `None` for a value with no text form.
fn text(v: &Map) -> Option<(String, bool)> {
    let str_of = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    if let Some(x) = str_of("concealed") {
        return Some((x, true));
    }
    if let Some(x) = str_of("totp") {
        return Some((x, true));
    }
    if let Some(x) = str_of("creditCardNumber") {
        return Some((x, true));
    }
    for k in [
        "string",
        "phone",
        "url",
        "menu",
        "gender",
        "creditCardType",
        "reference",
    ] {
        if let Some(x) = str_of(k) {
            return Some((x, false));
        }
    }
    if let Some(e) = v.get("email") {
        // `{ "email_address", "provider" }`, or a plain string in older exports.
        let x = e
            .as_str()
            .map(str::to_string)
            .or_else(|| e.as_object().map(|m| s(m, "email_address").to_string()))?;
        return Some((x, false));
    }
    if let Some(t) = v.get("date").and_then(Value::as_int) {
        return Some((date(t), false));
    }
    if let Some(ym) = v.get("monthYear").and_then(Value::as_int) {
        return Some((format!("{:02}/{:04}", ym % 100, ym / 100), false));
    }
    if let Some(a) = obj(v, "address") {
        return Some((address(a), false));
    }
    None
}

/// Calls `f` for every text and whole number in a value of a kind this importer does not know, nested ones too, with
/// the path of member names (or array positions) that leads to it, cut at the limit of a name. One at a time, not as a
/// list: a small file may hold very many (T-P19). The JSON parser bounds the nesting.
fn leaves(v: &Value, path: &str, f: &mut dyn FnMut(&str, &str)) {
    let join = |k: &str| {
        let k = cut(k, NAME_MAX);
        cut(&format!("{path}.{k}"), NAME_MAX).to_string()
    };
    match v {
        Value::String(x) => f(path, x),
        Value::Int(n) => f(path, &n.to_string()),
        Value::Object(m) => {
            for (k, x) in m.iter() {
                leaves(x, &join(k), f);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                leaves(x, &join(&i.to_string()), f);
            }
        }
        _ => {}
    }
}

fn address(a: &Map) -> String {
    let city = join(&[s(a, "zip"), s(a, "city")], " ");
    join(&[s(a, "street"), &city, s(a, "state"), s(a, "country")], "\n")
}

/// The items of a 1PUX `export.data` ([EXP-4], [EXP-5]).
pub(super) fn pux_json(top: &Map, out: &mut Out) -> Result<()> {
    let accounts = top.get("accounts").and_then(Value::as_array).ok_or_else(bad)?;
    for account in accounts {
        let account = account.as_object().ok_or_else(bad)?;
        for vault in arr(account, "vaults") {
            let vault = vault.as_object().ok_or_else(bad)?;
            let vname = obj(vault, "attrs").map_or("", |a| s(a, "name"));
            for it in arr(vault, "items") {
                match it.as_object() {
                    Some(it) => item(it, vname, out),
                    None => out.skipped += 1,
                }
                out.limit()?;
            }
        }
    }
    Ok(())
}

fn item(it: &Map, vault: &str, out: &mut Out) {
    // Deleted items are not exported; `trashed` is checked in case a version does.
    let state = s(it, "state");
    if state == "trashed" || state == "deleted" {
        out.skipped += 1;
        return;
    }
    let category = s(it, "categoryUuid");
    let kind = kind(category);
    let empty = Map::new();
    let overview = obj(it, "overview").unwrap_or(&empty);
    let details = obj(it, "details").unwrap_or(&empty);
    let mut d = out.draft(kind);
    d.title(s(overview, "title"));
    d.set("note", s(details, "notesPlain"));
    folder(&mut d, vault);
    d.times(
        it.get("createdAt").and_then(Value::as_int),
        it.get("updatedAt").and_then(Value::as_int),
    );
    if state == "archived" {
        d.custom("1Password", "Archived", false);
    }
    let tags: Vec<&str> = arr(overview, "tags").iter().filter_map(Value::as_str).collect();
    d.custom("Tags", &tags.join(", "), false);
    if category == "006" {
        let file = obj(details, "documentAttributes").map_or("", |a| s(a, "fileName"));
        d.custom(
            "Attachment not imported",
            if file.is_empty() { "a document" } else { file },
            false,
        );
    }

    if kind == "login" {
        let mut any = false;
        for u in arr(overview, "urls").iter().filter_map(Value::as_object) {
            d.url(s(u, "url"));
            any = true;
        }
        if !any {
            d.url(s(overview, "url"));
        }
        // 005 Password keeps its value in `details.password`.
        d.set("password", s(details, "password"));
        for f in arr(details, "loginFields").iter().filter_map(Value::as_object) {
            let v = s(f, "value");
            match s(f, "designation") {
                "username" if !d.fields.get("username").is_some() => d.set("username", v),
                "password" if !d.fields.get("password").is_some() => d.set("password", v),
                _ => {
                    // Other fields of the saved form; an unticked checkbox is empty and so dropped. A second password
                    // stays secret whatever its field type.
                    let secret = s(f, "fieldType") == "P" || s(f, "designation") == "password";
                    let name = if s(f, "name").is_empty() {
                        s(f, "id")
                    } else {
                        s(f, "name")
                    };
                    d.custom(name, v, secret);
                }
            }
        }
    }

    // A field's name is its title, or its id; when two fields of the item share one (a password each for incoming and
    // outgoing mail), it is put after its section's title.
    let sections: Vec<&Map> = arr(details, "sections").iter().filter_map(Value::as_object).collect();
    let fields = || {
        sections.iter().flat_map(|sec| {
            arr(sec, "fields")
                .iter()
                .filter_map(Value::as_object)
                .map(move |f| (*sec, f))
        })
    };
    // Sets, not lists: a hostile file may give one item many fields (T-P19).
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut twice: BTreeSet<&str> = BTreeSet::new();
    for (_, f) in fields() {
        let l = label(f);
        if !seen.insert(l) {
            twice.insert(l);
        }
    }
    let mut name_parts: Vec<String> = Vec::new();
    for (sec, f) in fields() {
        let Some(v) = obj(f, "value") else { continue };
        let l = label(f);
        let section = s(sec, "title").trim();
        let name = if twice.contains(&l) && !section.is_empty() {
            joined_name(section, ": ", l, "")
        } else {
            cut(l, NAME_MAX).to_string()
        };
        field(&mut d, kind, f, v, &name, &mut name_parts);
    }
    if kind == "identity" {
        d.set(
            "name",
            &join(&name_parts.iter().map(String::as_str).collect::<Vec<_>>(), " "),
        );
    }
    out.push(d);
}

/// A section field's own name: its title, else its id.
fn label(f: &Map) -> &str {
    if s(f, "title").is_empty() {
        s(f, "id")
    } else {
        s(f, "title")
    }
}

/// One field of a section, named `label` if it becomes a custom field.
fn field(d: &mut Draft, kind: &str, f: &Map, v: &Map, label: &str, name_parts: &mut Vec<String>) {
    let id = s(f, "id");
    if let Some(k) = obj(v, "sshKey") {
        if kind == "ssh_key" && !d.fields.get("private_key").is_some() {
            d.set("private_key", s(k, "privateKey"));
            if let Some(m) = obj(k, "metadata") {
                d.set("public_key", s(m, "publicKey"));
                d.set("fingerprint", s(m, "fingerprint"));
            }
        } else {
            d.custom(label, s(k, "privateKey"), true);
        }
        return;
    }
    // "Sign in with" another account: kept as the provider's name, since the linked item is 1Password's own.
    if let Some(sso) = obj(v, "ssoLogin") {
        d.custom("Sign in with", s(sso, "provider"), false);
        return;
    }
    // An attached file: rootpass has no attachments (#33), so the item says which file was left behind.
    if let Some(file) = obj(v, "file") {
        d.custom("Attachment not imported", s(file, "fileName"), false);
        return;
    }
    if let Some(t) = v.get("totp").and_then(Value::as_str) {
        if !d.fields.get("totp").is_some() && kind == "login" {
            d.totp(t);
        } else {
            d.custom(label, t, true);
        }
        return;
    }
    let Some((x, secret)) = text(v) else {
        // A kind of value this importer does not know (or a known one in an unknown form): every text and number in
        // it is kept, as a secret since nothing says it is not; with several, each is named after its path.
        let mut found = 0usize;
        for (k, x) in v.iter() {
            leaves(x, cut(k, NAME_MAX), &mut |_, _| found += 1);
        }
        for (k, x) in v.iter() {
            leaves(x, cut(k, NAME_MAX), &mut |path, x| {
                if found == 1 {
                    d.custom(label, x, true);
                } else {
                    d.custom(&joined_name(label, " (", path, ")"), x, true);
                }
            });
        }
        return;
    };
    match (kind, id) {
        ("card", "cardholder") => d.set("holder", &x),
        ("card", "ccnum") => d.checked("number", &card_number_clean(&x), card_number, "Card number", true),
        ("card", "cvv") => d.checked("cvc", &x, cvc, "CVC", true),
        ("card", "pin") => d.checked("pin", &x, pin, "PIN", true),
        ("card", "expiry") => {
            let ym = v.get("monthYear").and_then(Value::as_int);
            match ym.and_then(|ym| expiry(&(ym % 100).to_string(), &(ym / 100).to_string())) {
                Some(e) => d.set("expiry", &e),
                None => d.custom("Expiry", &x, false),
            }
        }
        ("identity", "firstname" | "initial" | "lastname") => name_parts.push(x),
        ("identity", "birthdate") => d.checked("birthdate", &x, birthdate, "Birth date", false),
        ("identity", "address") if !d.fields.get("address").is_some() => d.set("address", &x),
        ("identity", "email") if !d.fields.get("email").is_some() => d.set("email", &x),
        ("identity", "defphone") if !d.fields.get("phone").is_some() => d.set("phone", &x),
        _ => d.custom(
            label,
            &x,
            secret || f.get("guarded").and_then(Value::as_bool) == Some(true),
        ),
    }
}

/// 1Password 8's CSV export: logins and passwords only (`Title, Url, Username, Password, OTPAuth, Favorite, Archived,
/// Tags, Notes`).
pub(super) fn csv_row(r: &Row, out: &mut Out) {
    let mut d = out.draft("login");
    d.title(r.get("title"));
    d.set("username", r.get("username"));
    d.set("password", r.get("password"));
    // One address: 1Password writes only the first, and a comma inside it is part of the URL.
    d.url(r.get("url"));
    d.totp(r.get("otpauth"));
    d.set("note", r.get("notes"));
    d.custom("Tags", r.get("tags"), false);
    if r.get("archived").trim().eq_ignore_ascii_case("true") {
        d.custom("1Password", "Archived", false);
    }
    out.push(d);
}

#[cfg(test)]
mod tests {
    use super::date;

    #[test]
    fn dates() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(347_198_460), "1981-01-01");
        assert_eq!(date(951_782_400), "2000-02-29");
        assert_eq!(date(-86_400), "1969-12-31");
    }
}
