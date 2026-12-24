use super::*;
use rootcard::json::canonical;

const NOW: i64 = 1_800_000_000;

fn run(text: &str) -> Imported {
    match parse(text.as_bytes(), NOW) {
        Ok(i) => i,
        Err(e) => panic!("import failed: {}", e.code()),
    }
}

fn code(text: &str) -> &'static str {
    match parse(text.as_bytes(), NOW) {
        Ok(_) => "ok",
        Err(e) => e.code(),
    }
}

fn fields(v: &Value) -> &Map {
    v.as_object()
        .and_then(|m| m.get("fields"))
        .and_then(Value::as_object)
        .unwrap()
}

fn f<'a>(v: &'a Value, k: &str) -> &'a str {
    fields(v).get(k).and_then(Value::as_str).unwrap_or("")
}

fn custom(v: &Value) -> Vec<(String, String, bool)> {
    fields(v)
        .get("custom")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|c| {
                    let m = c.as_object().unwrap();
                    (
                        m.get("name").and_then(Value::as_str).unwrap().to_string(),
                        m.get("value").and_then(Value::as_str).unwrap().to_string(),
                        m.get("secret") == Some(&Value::Bool(true)),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn urls(v: &Value) -> Vec<String> {
    fields(v)
        .get("urls")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|u| {
                    u.as_object()
                        .unwrap()
                        .get("url")
                        .and_then(Value::as_str)
                        .unwrap()
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn top<'a>(v: &'a Value, k: &str) -> Option<&'a Value> {
    v.as_object().unwrap().get(k)
}

#[test]
fn chrome_csv() {
    let i = run("name,url,username,password,note\r\n\
                 example.com,https://Example.com/login,alice,\"p,w\"\"1\",\"line1\nline2\"\r\n\
                 ,https://empty.example,bob,pw,\r\n\
                 ,,,,\r\n");
    assert_eq!(i.format, Format::ChromeCsv);
    assert_eq!(i.items.len(), 2);
    assert_eq!(i.skipped, 0);
    let a = &i.items[0];
    assert_eq!(top(a, "type"), Some(&Value::from("login")));
    assert_eq!(f(a, "title"), "example.com");
    assert_eq!(f(a, "username"), "alice");
    assert_eq!(f(a, "password"), "p,w\"1");
    assert_eq!(f(a, "note"), "line1\nline2");
    assert_eq!(urls(a), ["https://example.com/login"]);
    assert_eq!(top(a, "created"), Some(&Value::Int(NOW)));
    // An empty title becomes the host.
    assert_eq!(f(&i.items[1], "title"), "empty.example");
    for it in &i.items {
        crate::item::check_item(it).unwrap();
    }
}

#[test]
fn bom_and_lf_and_no_final_newline() {
    let i = run("\u{feff}name,url,username,password\nx,https://a.example,u,p");
    assert_eq!(i.items.len(), 1);
    assert_eq!(f(&i.items[0], "password"), "p");
}

#[test]
fn firefox_csv() {
    let i = run(
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
                 \"https://site.example:8443\",\"u\",\"p\",,\"\",\"{1}\",\"1600000000000\",\"1700000000000\",\"1650000000000\"\n\
                 \"chrome://FirefoxAccounts\",\"x\",\"y\",,,,,,\n",
    );
    assert_eq!(i.format, Format::FirefoxCsv);
    assert_eq!(i.items.len(), 1);
    assert_eq!(i.skipped, 1);
    let a = &i.items[0];
    assert_eq!(f(a, "title"), "site.example");
    assert_eq!(urls(a), ["https://site.example:8443/"]);
    assert_eq!(top(a, "created"), Some(&Value::Int(1_600_000_000)));
    assert_eq!(top(a, "modified"), Some(&Value::Int(1_650_000_000)));
}

#[test]
fn keepassxc_csv() {
    let i = run(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
                 \"Root/Email\",\"Mail\",\"me\",\"pw\",\"mail.example.com\",\"n\",\"otpauth://totp/x?secret=ABC\",\"0\",\"2024-02-01T10:00:00Z\",\"2023-01-01T00:00:00Z\"\n\
                 \"Root\",\"Bank\",\"me\",\"pw2\",\"ftp://files.example\",\"\",\"JBSWY3DP\",\"0\",\"bad\",\"2023-01-01 00:00:00+01:00\"\n\
                 \"Root/Recycle Bin\",\"Old\",\"me\",\"x\",\"\",\"\",\"\",\"0\",\"\",\"\"\n",
    );
    assert_eq!(i.format, Format::KeepassXcCsv);
    assert_eq!(i.items.len(), 2);
    assert_eq!(i.skipped, 1);
    let a = &i.items[0];
    assert_eq!(urls(a), ["https://mail.example.com/"]);
    assert_eq!(f(a, "totp"), "otpauth://totp/x?secret=ABC");
    assert_eq!(custom(a), [("Folder".into(), "Email".into(), false)]);
    assert_eq!(top(a, "created"), Some(&Value::Int(1_672_531_200)));
    assert_eq!(top(a, "modified"), Some(&Value::Int(1_706_781_600)));
    let b = &i.items[1];
    assert!(urls(b).is_empty());
    assert_eq!(
        custom(b),
        [
            ("Address".into(), "ftp://files.example".into(), false),
            ("TOTP".into(), "JBSWY3DP".into(), true)
        ]
    );
    // Modified unparseable: taken from created.
    assert_eq!(top(b, "modified"), Some(&Value::Int(1_672_527_600)));
}

#[test]
fn keepass2_csv() {
    let i = run(
        "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"A\",\"u\",\"p\",\"http://intranet.example/\",\"c\"\n",
    );
    assert_eq!(i.format, Format::Keepass2Csv);
    assert_eq!(urls(&i.items[0]), ["http://intranet.example/"]);
    assert_eq!(f(&i.items[0], "note"), "c");
}

#[test]
fn addresses_past_the_limit_stay_text() {
    let list: Vec<String> = (0..=crate::item::URLS_LIMIT)
        .map(|n| format!("https://a{n}.example"))
        .collect();
    let csv = format!(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
         ,,login,Many,,,0,\"{}\",me,pw,\n",
        list.join(",")
    );
    let i = run(&csv);
    let a = &i.items[0];
    assert_eq!(urls(a).len(), crate::item::URLS_LIMIT);
    assert_eq!(urls(a)[1], "https://a1.example/");
    let last = format!("https://a{}.example/", crate::item::URLS_LIMIT);
    assert_eq!(custom(a), [("Address".into(), last, false)]);
}

#[test]
fn bitwarden_csv() {
    let i = run(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
                 Work,1,login,Git,,\"pin: 1234\nplain\",0,\"https://git.example,https://git.example,androidapp://x\",me,pw,\n\
                 ,,note,Secret note,body,,0,,,,\n\
                 ,,card,Card,,,0,,,,\n",
    );
    assert_eq!(i.format, Format::BitwardenCsv);
    assert_eq!(i.items.len(), 2);
    assert_eq!(i.skipped, 1);
    let a = &i.items[0];
    assert_eq!(top(a, "favorite"), None); // favorites are not kept
    assert_eq!(urls(a), ["https://git.example/"]);
    assert_eq!(
        custom(a),
        [
            ("Folder".into(), "Work".into(), false),
            ("Address".into(), "androidapp://x".into(), false),
            ("pin".into(), "1234".into(), false),
            ("Field".into(), "plain".into(), false),
        ]
    );
    assert_eq!(top(&i.items[1], "type"), Some(&Value::from("note")));
    assert_eq!(f(&i.items[1], "note"), "body");
}

#[test]
fn proton_csv() {
    let i = run(
        "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\n\
                 login,Shop,https://shop.example,a@b.example,,pw,,,1600000000,1999999999,Personal\n\
                 alias,Alias,,x@alias.example,,,,,1,1,Personal\n",
    );
    assert_eq!(i.format, Format::ProtonCsv);
    assert_eq!(i.items.len(), 1);
    assert_eq!(i.skipped, 1);
    let a = &i.items[0];
    assert_eq!(f(a, "username"), "a@b.example");
    assert_eq!(top(a, "created"), Some(&Value::Int(1_600_000_000)));
    // A modified time in the future falls back to created.
    assert_eq!(top(a, "modified"), Some(&Value::Int(1_600_000_000)));
}

const BITWARDEN: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Banking"}],"items":[
 {"type":1,"name":"Bank","notes":null,"favorite":true,"folderId":"f1","creationDate":"2023-05-01T08:00:00.000Z",
  "revisionDate":"2024-05-01T08:00:00.123Z","login":{"username":"me","password":"pw","totp":null,
  "uris":[{"match":null,"uri":"https://bank.example"}],"fido2Credentials":[]},
  "fields":[{"name":"Hidden","value":"h","type":1},{"name":"Linked","value":null,"type":3},{"name":"Bool","value":"true","type":2}]},
 {"type":3,"name":"Visa","card":{"cardholderName":"Me","brand":"Visa","number":"4111 1111 1111 1111","expMonth":"3","expYear":"2029","code":"123"}},
 {"type":3,"name":"Odd card","card":{"number":"12ab","expMonth":"13","expYear":"29","code":"12345"}},
 {"type":4,"name":"Me","identity":{"firstName":"Ada","middleName":null,"lastName":"Lovelace","address1":"1 Road",
  "postalCode":"123 45","city":"Town","country":"SE","email":"ada@example.com","ssn":"19000101-0000"}},
 {"type":5,"name":"Key","sshKey":{"privateKey":"-----BEGIN","publicKey":"ssh-ed25519 AAA","keyFingerprint":"SHA256:x"}},
 {"type":2,"name":"Gone","notes":"x","deletedDate":"2024-01-01T00:00:00Z"},
 {"type":9,"name":"Future"}
]}"#;

#[test]
fn bitwarden_json() {
    let i = run(BITWARDEN);
    assert_eq!(i.format, Format::BitwardenJson);
    assert_eq!(i.items.len(), 5);
    assert_eq!(i.skipped, 2);
    let bank = &i.items[0];
    assert_eq!(top(bank, "favorite"), None);
    assert_eq!(top(bank, "modified"), Some(&Value::Int(1_714_550_400)));
    assert_eq!(
        custom(bank),
        [
            ("Folder".into(), "Banking".into(), false),
            ("Hidden".into(), "h".into(), true),
            ("Bool".into(), "true".into(), false)
        ]
    );
    let visa = &i.items[1];
    assert_eq!(top(visa, "type"), Some(&Value::from("card")));
    assert_eq!(f(visa, "number"), "4111111111111111");
    assert_eq!(f(visa, "expiry"), "03/29");
    assert_eq!(f(visa, "cvc"), "123");
    let odd = &i.items[2];
    assert_eq!(f(odd, "number"), "");
    assert_eq!(
        custom(odd),
        [
            ("Card number".into(), "12ab".into(), true),
            ("Expiry".into(), "13 29".into(), false),
            ("CVC".into(), "12345".into(), true)
        ]
    );
    let me = &i.items[3];
    assert_eq!(f(me, "name"), "Ada Lovelace");
    assert_eq!(f(me, "address"), "1 Road\n123 45 Town\nSE");
    assert_eq!(
        custom(me),
        [("Social security number".into(), "19000101-0000".into(), true)]
    );
    let key = &i.items[4];
    assert_eq!(top(key, "type"), Some(&Value::from("ssh_key")));
    assert_eq!(f(key, "private_key"), "-----BEGIN");
    assert_eq!(f(key, "public_key"), "ssh-ed25519 AAA");
    assert_eq!(f(key, "fingerprint"), "SHA256:x");
    assert!(custom(key).is_empty());
}

const PROTON: &str = r#"{"version":"1.21.0","userId":"u","encrypted":false,"vaults":{"v1":{"name":"Personal","items":[
 {"itemId":"i1","state":1,"pinned":true,"createTime":1600000000,"modifyTime":1700000000,"data":{"type":"login",
  "metadata":{"name":"Mail","note":"n"},"content":{"itemEmail":"me@example.com","itemUsername":"me","password":"pw",
  "urls":["https://mail.example.com/"],"totpUri":"otpauth://totp/m?secret=X"},"extraFields":[
  {"fieldName":"Recovery","type":"hidden","data":{"content":"code"}}]}},
 {"itemId":"i2","state":1,"data":{"type":"creditCard","metadata":{"name":"Card","note":""},"content":{
  "cardholderName":"Me","number":"5555555555554444","verificationCode":"999","expirationDate":"2030-07","pin":"0000"}}},
 {"itemId":"i3","state":2,"data":{"type":"note","metadata":{"name":"Trashed","note":"x"}}},
 {"itemId":"i4","state":1,"data":{"type":"alias","metadata":{"name":"Alias","note":""},"content":{}}},
 {"itemId":"i5","state":1,"data":{"type":"identity","metadata":{"name":"ID","note":""},"content":{"fullName":"A B",
  "birthdate":"1990-01-31","streetAddress":"Street 1","city":"City"}}},
 {"itemId":"i6","state":1,"data":{"type":"sshKey","metadata":{"name":"Server","note":""},"content":{
  "privateKey":"-----BEGIN OPENSSH PRIVATE KEY-----","publicKey":"ssh-ed25519 AAAA me"}}}
]}}}"#;

#[test]
fn proton_json() {
    let i = run(PROTON);
    assert_eq!(i.format, Format::ProtonJson);
    assert_eq!(i.items.len(), 4);
    assert_eq!(i.skipped, 2);
    let mail = &i.items[0];
    assert_eq!(f(mail, "username"), "me");
    assert_eq!(f(mail, "totp"), "otpauth://totp/m?secret=X");
    assert_eq!(top(mail, "favorite"), None);
    assert_eq!(
        custom(mail),
        [
            ("Folder".into(), "Personal".into(), false),
            ("Email".into(), "me@example.com".into(), false),
            ("Recovery".into(), "code".into(), true)
        ]
    );
    let card = &i.items[1];
    assert_eq!(f(card, "expiry"), "07/30");
    assert_eq!(f(card, "pin"), "0000");
    let id = &i.items[2];
    assert_eq!(f(id, "birthdate"), "1990-01-31");
    assert_eq!(f(id, "address"), "Street 1\nCity");
    let ssh = &i.items[3];
    assert_eq!(top(ssh, "type"), Some(&Value::from("ssh_key")));
    assert_eq!(f(ssh, "private_key"), "-----BEGIN OPENSSH PRIVATE KEY-----");
    assert_eq!(f(ssh, "public_key"), "ssh-ed25519 AAAA me");
}

#[test]
fn rejects() {
    assert_eq!(code(r#"{"encrypted":true,"items":[]}"#), "bad_import");
    assert_eq!(
        code(r#"{"encrypted":true,"passwordProtected":true,"data":"x"}"#),
        "bad_import"
    );
    assert_eq!(code(r#"{"encrypted":true,"vaults":{}}"#), "bad_import");
    assert_eq!(code(r#"{"other":1}"#), "bad_import");
    assert_eq!(code(r#"{"items":"x"}"#), "bad_import");
    assert_eq!(code(r#"{"vaults":{"a":1}}"#), "bad_import");
    assert_eq!(code("{"), "bad_import");
    assert_eq!(code(r#"{"items":[],"items":[]}"#), "bad_import");
    assert_eq!(code("title,secret\nx,y\n"), "bad_import");
    assert_eq!(code(""), "bad_import");
    assert_eq!(code("name,url,username,password\n\"unterminated,x,y,z\n"), "bad_import");
    assert!(parse(&[0xff, 0xfe], NOW).is_err());
    let big = vec![b' '; IMPORT_LIMIT + 1];
    assert_eq!(parse(&big, NOW).err().map(|e| e.code()), Some("too_large"));
    let mut many = String::from("name,url,username,password\n");
    for _ in 0..=ITEM_LIMIT {
        many.push_str("a,,u,p\n");
    }
    assert_eq!(code(&many), "too_large");
    // [LIM-1]: a row holds at most 256 fields, in the header or below it, quoted or not.
    let head = "name,url,username,password";
    let row = |fields: usize| format!("{head}\n{}\n", vec!["a"; fields].join(","));
    assert_eq!(run(&row(CSV_FIELDS_MAX)).items.len(), 1);
    assert_eq!(code(&row(CSV_FIELDS_MAX + 1)), "too_large");
    assert_eq!(
        code(&format!("{head}{}\na,,u,p\n", ",x".repeat(CSV_FIELDS_MAX - 3))),
        "too_large"
    );
    assert_eq!(
        run(&format!("{head}{}\na,,u,p\n", ",x".repeat(CSV_FIELDS_MAX - 4)))
            .items
            .len(),
        1
    );
    assert_eq!(code(&format!("{head}\n{}", ",".repeat(1 << 20))), "too_large");
    assert_eq!(
        code(&format!("{head}\n{}", "\"\",".repeat(CSV_FIELDS_MAX))),
        "too_large"
    );
}

#[test]
fn titles_are_cut() {
    let long = "é".repeat(300);
    let i = run(&format!("name,url,username,password\n{long},,u,p\n"));
    assert_eq!(f(&i.items[0], "title").chars().count(), 256);
    let emoji = "😀".repeat(200);
    let i = run(&format!("name,url,username,password\n{emoji},,u,p\n"));
    assert_eq!(f(&i.items[0], "title").encode_utf16().count(), 256);
}

#[test]
fn urls_are_checked() {
    for (input, out) in [
        ("https://a.example", Some("https://a.example/")),
        ("HTTPS://A.Example/Path?q=1", Some("https://a.example/Path?q=1")),
        ("http://a.example:80/x", Some("http://a.example:80/x")),
        ("a.example", Some("https://a.example/")),
        ("https://user:pw@a.example/", None),
        ("javascript:alert(1)", None),
        ("https://", None),
        ("https://a b.example", None),
        ("localhost", None),
    ] {
        assert_eq!(normalize_url(input).as_deref(), out, "{input}");
    }
}

#[test]
fn totp_with_multibyte_prefix() {
    let i = run("name,url,username,password,note\nx,,u,p,\n");
    assert_eq!(i.items.len(), 1);
    let mut d = Out {
        items: Vec::new(),
        skipped: 0,
        now: NOW,
    }
    .draft("login");
    d.totp("otpauth:/éé-secret");
    d.totp("OTPAUTH://totp/x?secret=A");
    assert_eq!(d.custom.len(), 1);
    assert_eq!(
        d.fields.get("totp").and_then(Value::as_str),
        Some("OTPAUTH://totp/x?secret=A")
    );
}

#[test]
fn times() {
    assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_time("2000-03-01T00:00:00Z"), Some(951_868_800));
    assert_eq!(parse_time("2024-02-29T12:34:56.789+02:00"), Some(1_709_202_896));
    assert_eq!(parse_time("2024-02-29 12:34:56"), Some(1_709_210_096));
    for bad in [
        "",
        "2024-13-01T00:00:00Z",
        "2024-01-01T00:00:00+2",
        "2024-01-01",
        "2024-01-01T00:00:00.Z",
        "x",
    ] {
        assert_eq!(parse_time(bad), None, "{bad}");
    }
}

#[test]
fn output_is_canonical_and_valid() {
    for text in [BITWARDEN, PROTON] {
        for it in run(text).items {
            crate::item::check_item(&it).unwrap();
            let bytes = canonical(&it);
            assert_eq!(rootcard::json::parse_json(&bytes).unwrap(), it);
        }
    }
}

/// A cheap stand-in for the fuzz target in `cargo test`: truncations and byte changes of the samples never panic and
/// never give an invalid item.
#[test]
fn mutations() {
    let samples = [
        BITWARDEN.to_string(),
        PROTON.to_string(),
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n\
         \"Root/A\",\"T\",\"u\",\"p\",\"a.example\",\"n\",\"\",\"0\",\"2024-02-01T10:00:00Z\",\"2023-01-01T00:00:00Z\"\n"
            .to_string(),
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let alphabet = b"{}[]\",:\n\r 0123456789-TZ.ab\\";
    for s in &samples {
        let b = s.as_bytes();
        for cut in 0..b.len() {
            if let Ok(i) = parse(&b[..cut], NOW) {
                i.items.iter().for_each(|it| crate::item::check_item(it).unwrap());
            }
        }
        for _ in 0..3000 {
            let mut m = b.to_vec();
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % m.len();
                m[at] = alphabet[(next() as usize) % alphabet.len()];
            }
            if let Ok(i) = parse(&m, NOW) {
                i.items.iter().for_each(|it| crate::item::check_item(it).unwrap());
            }
        }
    }
}
