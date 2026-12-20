use super::*;
use crate::import;
use rootcard::json::parse_json;

fn items() -> Vec<Value> {
    let text = r#"[
      {"v":1,"type":"login","created":1700000000,"modified":1700000100,"folder":"AAAAAAAAAAAAAAAAAAAAAA","favorite":true,
       "fields":{"title":"Git, \"main\"","username":"me","password":"p,w\"x\ny","note":"line 1\nline 2",
         "urls":[{"url":"https://git.example/","match":"origin"},{"url":"https://git2.example/","match":"origin"}],
         "totp":"otpauth://totp/?secret=JBSWY3DPEHPK3PXP","password_changed":1700000000,
         "custom":[{"name":"PIN","value":"1234","secret":true}]}},
      {"v":1,"type":"note","created":1700000000,"modified":1700000000,"fields":{"title":"Note","note":"secret text"}},
      {"v":1,"type":"card","created":1700000000,"modified":1700000000,
       "fields":{"title":"Visa","holder":"A B","number":"4111111111111111","expiry":"09/29","cvc":"123","pin":"9876"}},
      {"v":1,"type":"identity","created":1700000000,"modified":1700000000,
       "fields":{"title":"Me","name":"Astra Nilsson","email":"a@example.com","birthdate":"1990-01-02"}},
      {"v":1,"type":"ssh_key","created":1700000000,"modified":1700000000,
       "fields":{"title":"Key","public_key":"ssh-ed25519 AAAA x","private_key":"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----","passphrase":"pp"}},
      {"v":1,"type":"pki_key","created":1700000000,"modified":1700000000,"fields":{"title":"Cert","private_key":"k"}},
      {"v":1,"type":"future","created":1,"modified":1,"fields":{"title":"Unknown"}}
    ]"#;
    parse_json(text.as_bytes()).unwrap().as_array().unwrap().clone()
}

fn folders() -> Vec<(String, String)> {
    vec![("AAAAAAAAAAAAAAAAAAAAAA".into(), "Work".into())]
}

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.as_object()
        .unwrap()
        .get("fields")
        .unwrap()
        .as_object()
        .unwrap()
        .get(k)
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn custom(v: &Value) -> Vec<(String, String)> {
    let f = v.as_object().unwrap().get("fields").unwrap().as_object().unwrap();
    f.get("custom")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .map(|c| {
                    let c = c.as_object().unwrap();
                    (text(c, "name").to_string(), text(c, "value").to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn iso_times() {
    assert_eq!(iso_time(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso_time(1_700_000_000), "2023-11-14T22:13:20.000Z");
    assert_eq!(iso_time(951_782_400), "2000-02-29T00:00:00.000Z");
    for t in [0, 1, 86_399, 951_782_400, 1_700_000_000, 4_102_444_800] {
        assert_eq!(import::parse_time(&iso_time(t)), Some(t));
    }
}

/// [EXP-7]: Bitwarden JSON holds every known type and reads back through rootpass's own import ([EXP-4]).
#[test]
fn json_round_trip() {
    let out = build(&items(), &folders(), PlainFormat::BitwardenJson);
    assert_eq!((out.items, out.skipped), (6, 1));
    let back = import::parse(&out.bytes, 2_000_000_000).unwrap();
    assert_eq!(back.format, import::Format::BitwardenJson);
    assert_eq!(back.items.len(), 6);
    let login = &back.items[0];
    assert_eq!(field(login, "title"), "Git, \"main\"");
    assert_eq!(field(login, "password"), "p,w\"x\ny");
    assert_eq!(field(login, "totp"), "otpauth://totp/?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(field(login, "note"), "line 1\nline 2");
    let m = login.as_object().unwrap();
    assert_eq!(m.get("created").and_then(Value::as_int), Some(1_700_000_000));
    assert_eq!(m.get("modified").and_then(Value::as_int), Some(1_700_000_100));
    assert_eq!(m.get("favorite"), None);
    assert!(custom(login).contains(&("PIN".into(), "1234".into())));
    assert!(custom(login).contains(&("Folder".into(), "Work".into())));
    let card = &back.items[2];
    assert_eq!(
        (field(card, "number"), field(card, "expiry"), field(card, "cvc")),
        ("4111111111111111", "09/29", "123")
    );
    assert!(custom(card).contains(&("PIN".into(), "9876".into())));
    let id = &back.items[3];
    assert_eq!(field(id, "name"), "Astra Nilsson");
    assert!(custom(id).contains(&("Birth date".into(), "1990-01-02".into())));
    let key = &back.items[4];
    assert!(field(key, "private_key").starts_with("-----BEGIN OPENSSH"));
    assert!(custom(key).contains(&("Passphrase".into(), "pp".into())));
    assert!(custom(&back.items[5]).contains(&("Private key".into(), "k".into())));
}

/// [EXP-7]: Bitwarden CSV holds logins and notes, quoted where needed, and reads back.
#[test]
fn csv_round_trip() {
    let out = build(&items(), &folders(), PlainFormat::BitwardenCsv);
    assert_eq!((out.items, out.skipped), (2, 5));
    let text = std::str::from_utf8(&out.bytes).unwrap();
    assert!(text.starts_with("folder,favorite,type,name,notes,fields,reprompt,login_uri,"));
    let back = import::parse(&out.bytes, 2_000_000_000).unwrap();
    assert_eq!(back.format, import::Format::BitwardenCsv);
    assert_eq!(back.items.len(), 2);
    let login = &back.items[0];
    assert_eq!(field(login, "title"), "Git, \"main\"");
    assert_eq!(field(login, "password"), "p,w\"x\ny");
    assert_eq!(field(login, "username"), "me");
    let f = login.as_object().unwrap().get("fields").unwrap().as_object().unwrap();
    assert_eq!(f.get("urls").and_then(Value::as_array).map(Vec::len), Some(2));
    assert!(custom(login).contains(&("PIN".into(), "1234".into())));
    assert!(custom(login).contains(&("Folder".into(), "Work".into())));
    assert_eq!(field(&back.items[1], "note"), "secret text");
}

/// [EXP-7]: text a spreadsheet would run as a formula starts with `'` in the CSV, except the password and TOTP, which
/// stay exact; rootpass's import takes the `'` off again.
#[test]
fn csv_guards_formulas() {
    let text = r#"[{"v":1,"type":"login","created":1,"modified":1,
      "fields":{"title":"=HYPERLINK(\"https://evil.example\")","username":"@me","password":"=pw","note":"+1",
        "totp":"-x"}}]"#;
    let items = parse_json(text.as_bytes()).unwrap().as_array().unwrap().clone();
    let out = build(&items, &[], PlainFormat::BitwardenCsv);
    let csv = std::str::from_utf8(&out.bytes).unwrap();
    let row = csv.lines().nth(1).unwrap();
    assert!(
        row.starts_with(",,login,\"'=HYPERLINK(\"\"https://evil.example\"\")\",'+1,,0,,'@me,=pw,-x"),
        "{row}"
    );
    let back = import::parse(&out.bytes, 2_000_000_000).unwrap();
    let login = &back.items[0];
    assert_eq!(field(login, "title"), "=HYPERLINK(\"https://evil.example\")");
    assert_eq!(field(login, "username"), "@me");
    assert_eq!(field(login, "note"), "+1");
    assert_eq!(field(login, "password"), "=pw");
}

#[test]
fn formats_by_name() {
    assert_eq!(
        PlainFormat::from_name("bitwarden-json").unwrap(),
        PlainFormat::BitwardenJson
    );
    assert_eq!(
        PlainFormat::from_name("bitwarden-csv").unwrap(),
        PlainFormat::BitwardenCsv
    );
    assert!(PlainFormat::from_name("csv").is_err());
    let empty = build(&[], &[], PlainFormat::BitwardenCsv);
    assert_eq!((empty.items, empty.skipped), (0, 0));
}
