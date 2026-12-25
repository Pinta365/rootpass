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
        custom_text: 0,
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

// ---- 1Password ----

/// A 1PUX `export.data` written for these tests from the format's documented shape: one login with a username, a
/// password, two addresses, a TOTP seed and a section field; a card; an identity; an SSH key; a bank account (kept as
/// a note); a document (left out); an archived password item.
const ONEPASSWORD: &str = r#"{"accounts":[{"attrs":{"accountName":"A","name":"A","avatar":"","email":"a@example.test",
"uuid":"ACCOUNT","domain":"https://my.1password.com/"},"vaults":[{"attrs":{"uuid":"v1","desc":"","avatar":"",
"name":"Personal","type":"P"},"items":[
{"uuid":"i1","favIndex":1,"createdAt":1600000000,"updatedAt":1650000000,"state":"active","categoryUuid":"001",
 "details":{"loginFields":[
   {"value":"alice@example.test","id":"","name":"email","fieldType":"E","designation":"username"},
   {"value":"hunter2","id":"","name":"password","fieldType":"P","designation":"password"},
   {"value":"","id":"terms","name":"terms","fieldType":"C"},
   {"value":"1234","id":"pin","name":"pin","fieldType":"P"},
   {"value":"s3cond","id":"","name":"pw2","fieldType":"T","designation":"password"}],
  "notesPlain":"a note",
  "sections":[{"title":"Extra","name":"s1","fields":[
   {"title":"one-time password","id":"TOTP_x","value":{"totp":"otpauth://totp/A?secret=JBSWY3DPEHPK3PXP"},"guarded":false,
    "multiline":false,"dontGenerate":false,"inputTraits":{"keyboard":"default","correction":"default","capitalization":"default"}},
   {"title":"recovery","id":"r","value":{"concealed":"r3c0v3ry"},"guarded":true},
   {"title":"member since","id":"m","value":{"date":347198460},"guarded":false},
   {"title":"","id":"sso","value":{"ssoLogin":{"provider":"github","item":{"itemUuid":"x","vaultUuid":"y"}}}},
   {"title":"scan","id":"f","value":{"file":{"fileName":"scan.pdf","documentId":"d1","decryptedSize":10}}},
   {"title":"empty date","id":"e","value":{"date":null}},
   {"title":"pet","id":"pet","value":{"aKindNotKnownYet":"rex"}},
   {"title":"pin code","id":"pc","value":{"pinNumber":1234}},
   {"title":"wallet","id":"w","value":{"newKind":{"secret":"abc","label":"main","n":[7,true]}}}]}],
  "passwordHistory":[{"value":"old","time":1640000000}]},
 "overview":{"subtitle":"alice","title":"Example","url":"https://example.com",
  "urls":[{"label":"website","url":"https://example.com/login"},{"label":"","url":"login.example.org"}],
  "ps":54,"pbe":0.0,"pgrng":false,"tags":["work","mail"]}},
{"uuid":"i2","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"002",
 "details":{"sections":[{"title":"","fields":[
   {"title":"cardholder name","id":"cardholder","value":{"string":"Alice A"}},
   {"title":"type","id":"type","value":{"creditCardType":"visa"}},
   {"title":"number","id":"ccnum","value":{"creditCardNumber":"4111 1111 1111 1111"}},
   {"title":"verification number","id":"cvv","value":{"concealed":"123"}},
   {"title":"expiry date","id":"expiry","value":{"monthYear":209912}},
   {"title":"valid from","id":"validFrom","value":{"monthYear":202001}}]},
  {"title":"Additional Details","fields":[{"title":"PIN","id":"pin","value":{"concealed":"9876"}}]}]},
 "overview":{"subtitle":"4111 ****","title":"Visa"}},
{"uuid":"i3","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"004",
 "details":{"sections":[{"title":"Identification","fields":[
   {"title":"first name","id":"firstname","value":{"string":"Alice"}},
   {"title":"initial","id":"initial","value":{"string":"B"}},
   {"title":"last name","id":"lastname","value":{"string":"Example"}},
   {"title":"birth date","id":"birthdate","value":{"date":347198460}},
   {"title":"company","id":"company","value":{"string":"Acme"}}]},
  {"title":"Address","fields":[
   {"title":"address","id":"address","value":{"address":{"street":"1 Main St","city":"Town","country":"se","zip":"12345","state":""}}},
   {"title":"default phone","id":"defphone","value":{"phone":"+46 1"}},
   {"title":"email","id":"email","value":{"email":{"email_address":"alice@example.test","provider":null}}}]}]},
 "overview":{"title":"Me"}},
{"uuid":"i4","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"114",
 "details":{"sections":[{"title":"SSH Key Section","fields":[{"title":"private key","id":"private_key","value":{"sshKey":{
   "privateKey":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n","metadata":{
   "privateKey":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n","publicKey":"ssh-ed25519 AAAAC3 x",
   "fingerprint":"SHA256:abc","keyType":"ed25519"}}},"guarded":true}]}]},
 "overview":{"title":"Key"}},
{"uuid":"i5","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"101",
 "details":{"sections":[{"title":"","fields":[
   {"title":"bank name","id":"bankName","value":{"string":"Bank"}},
   {"title":"account number","id":"accountNo","value":{"string":"123"}},
   {"title":"PIN","id":"telephonePin","value":{"concealed":"0000"}}]}]},
 "overview":{"title":"Bank"}},
{"uuid":"i6","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"006",
 "details":{"documentAttributes":{"fileName":"a.pdf","documentId":"d","decryptedSize":3},"notesPlain":"doc note",
  "sections":[{"title":"","fields":[{"title":"code","id":"code","value":{"concealed":"c0de"}}]}]},
 "overview":{"title":"Doc"}},
{"uuid":"i7","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"archived","categoryUuid":"005",
 "details":{"password":"generated"},"overview":{"title":"Old password"}},
{"uuid":"i8","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"999",
 "details":{"sections":[{"title":"","fields":[
   {"title":"recovery phrase","id":"seed","value":{"concealed":"abandon ability"}}]}]},
 "overview":{"title":"Wallet"}},
{"uuid":"i9","favIndex":0,"createdAt":1600000000,"updatedAt":1600000000,"state":"active","categoryUuid":"111",
 "details":{"sections":[
  {"title":"Incoming","fields":[{"title":"server","id":"in_server","value":{"string":"imap.example"}},
   {"title":"password","id":"in_pw","value":{"concealed":"in-pw"}}]},
  {"title":"Outgoing","fields":[{"title":"password","id":"out_pw","value":{"concealed":"out-pw"}}]}]},
 "overview":{"title":"Mail"}}
]}]}]}"#;

fn by_title<'a>(i: &'a Imported, t: &str) -> &'a Value {
    i.items.iter().find(|v| f(v, "title") == t).unwrap()
}

#[test]
fn onepassword_pux_json() {
    let i = run(ONEPASSWORD);
    assert_eq!(i.format, Format::OnePasswordPux);
    assert_eq!(i.items.len(), 9);
    assert_eq!(i.skipped, 0);
    let a = by_title(&i, "Example");
    assert_eq!(top(a, "type"), Some(&Value::from("login")));
    assert_eq!(f(a, "username"), "alice@example.test");
    assert_eq!(f(a, "password"), "hunter2");
    assert_eq!(f(a, "note"), "a note");
    assert_eq!(f(a, "totp"), "otpauth://totp/A?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(urls(a), ["https://example.com/login", "https://login.example.org/"]);
    assert_eq!(top(a, "created"), Some(&Value::Int(1_600_000_000)));
    assert_eq!(top(a, "modified"), Some(&Value::Int(1_650_000_000)));
    let c = custom(a);
    assert!(c.contains(&("Folder".into(), "Personal".into(), false)));
    assert!(c.contains(&("Tags".into(), "work, mail".into(), false)));
    assert!(c.contains(&("pin".into(), "1234".into(), true)));
    assert!(c.contains(&("recovery".into(), "r3c0v3ry".into(), true)));
    assert!(c.contains(&("member since".into(), "1981-01-01".into(), false)));
    assert!(!c.iter().any(|(n, _, _)| n == "terms"));
    assert!(c.contains(&("Sign in with".into(), "github".into(), false)));
    assert!(c.contains(&("Attachment not imported".into(), "scan.pdf".into(), false)));
    // A second password field stays hidden, whatever its field type.
    assert!(c.contains(&("pw2".into(), "s3cond".into(), true)));
    // A kind of value this importer does not know is kept, as a secret.
    assert!(c.contains(&("pet".into(), "rex".into(), true)));
    // Numbers and nested values too, each named after its path when there are several.
    assert!(c.contains(&("pin code".into(), "1234".into(), true)));
    assert!(c.contains(&("wallet (newKind.secret)".into(), "abc".into(), true)));
    assert!(c.contains(&("wallet (newKind.label)".into(), "main".into(), true)));
    assert!(c.contains(&("wallet (newKind.n.0)".into(), "7".into(), true)));
    assert!(!c.iter().any(|(n, _, _)| n.starts_with("wallet (newKind.n.1")));
    assert!(!c.iter().any(|(n, _, _)| n == "empty date"));

    let card = by_title(&i, "Visa");
    assert_eq!(top(card, "type"), Some(&Value::from("card")));
    assert_eq!(f(card, "holder"), "Alice A");
    assert_eq!(f(card, "number"), "4111111111111111");
    assert_eq!(f(card, "cvc"), "123");
    assert_eq!(f(card, "expiry"), "12/99");
    assert_eq!(f(card, "pin"), "9876");
    let c = custom(card);
    assert!(c.contains(&("type".into(), "visa".into(), false)));
    assert!(c.contains(&("valid from".into(), "01/2020".into(), false)));

    let me = by_title(&i, "Me");
    assert_eq!(top(me, "type"), Some(&Value::from("identity")));
    assert_eq!(f(me, "name"), "Alice B Example");
    assert_eq!(f(me, "birthdate"), "1981-01-01");
    assert_eq!(f(me, "address"), "1 Main St\n12345 Town\nse");
    assert_eq!(f(me, "phone"), "+46 1");
    assert_eq!(f(me, "email"), "alice@example.test");
    assert!(custom(me).contains(&("company".into(), "Acme".into(), false)));

    let key = by_title(&i, "Key");
    assert_eq!(top(key, "type"), Some(&Value::from("ssh_key")));
    assert!(f(key, "private_key").starts_with("-----BEGIN PRIVATE KEY-----"));
    assert_eq!(f(key, "public_key"), "ssh-ed25519 AAAAC3 x");
    assert_eq!(f(key, "fingerprint"), "SHA256:abc");

    let bank = by_title(&i, "Bank");
    assert_eq!(top(bank, "type"), Some(&Value::from("note")));
    let c = custom(bank);
    assert!(c.contains(&("bank name".into(), "Bank".into(), false)));
    assert!(c.contains(&("PIN".into(), "0000".into(), true)));

    let old = by_title(&i, "Old password");
    assert_eq!(f(old, "password"), "generated");
    assert!(custom(old).contains(&("1Password".into(), "Archived".into(), false)));

    // A document keeps its note and fields, and names the file that was not imported.
    let doc = by_title(&i, "Doc");
    assert_eq!(top(doc, "type"), Some(&Value::from("note")));
    assert_eq!(f(doc, "note"), "doc note");
    let c = custom(doc);
    assert!(c.contains(&("Attachment not imported".into(), "a.pdf".into(), false)));
    assert!(c.contains(&("code".into(), "c0de".into(), true)));

    // Fields of the same name in two sections are told apart by the section's title; a unique one keeps its own.
    let c = custom(by_title(&i, "Mail"));
    assert!(c.contains(&("server".into(), "imap.example".into(), false)));
    assert!(c.contains(&("Incoming: password".into(), "in-pw".into(), true)));
    assert!(c.contains(&("Outgoing: password".into(), "out-pw".into(), true)));

    // A category this importer does not know is kept as a note, its secrets with it.
    let wallet = by_title(&i, "Wallet");
    assert_eq!(top(wallet, "type"), Some(&Value::from("note")));
    assert!(custom(wallet).contains(&("recovery phrase".into(), "abandon ability".into(), true)));
    for it in &i.items {
        crate::item::check_item(it).unwrap();
    }
}

#[test]
fn onepassword_csv() {
    let i = run("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
                 Example,https://example.com,alice,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,true,false,a,n\n\
                 Old,https://old.example,bob,pw2,,false,true,,\n\
                 Comma,\"https://a.example/x?next=b,evil.example/y\",c,pw3,,false,false,,\n");
    assert_eq!(i.format, Format::OnePasswordCsv);
    assert_eq!(i.items.len(), 3);
    let a = &i.items[0];
    assert_eq!(f(a, "username"), "alice");
    assert_eq!(f(a, "totp"), "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(f(a, "note"), "n");
    assert_eq!(urls(a), ["https://example.com/"]);
    assert!(custom(&i.items[1]).contains(&("1Password".into(), "Archived".into(), false)));
    // A comma inside the address does not make a second autofill address.
    assert_eq!(urls(&i.items[2]), ["https://a.example/x?next=b,evil.example/y"]);
}

#[test]
fn apple_csv() {
    // Apple Passwords and Safari: the columns 1Password's CSV has but `Favorite` and `Archived`.
    let i = run("Title,URL,Username,Password,Notes,OTPAuth
                 Example,https://example.com/,alice,pw,n,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP
");
    assert_eq!(i.format, Format::AppleCsv);
    assert_eq!(i.format.name(), "apple-csv");
    let a = &i.items[0];
    assert_eq!(f(a, "username"), "alice");
    assert_eq!(f(a, "password"), "pw");
    assert_eq!(f(a, "note"), "n");
    assert_eq!(f(a, "totp"), "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    assert_eq!(urls(a), ["https://example.com/"]);
    // 1Password's CSV needs its own columns too.
    let i = run("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes
A,,u,p,,false,false,,
");
    assert_eq!(i.format, Format::OnePasswordCsv);
}

/// A ZIP archive with the given entries, stored (`deflate` false) or deflated.
fn zip_of(entries: &[(&str, &[u8])], deflate: bool, flags: u16) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let body = if deflate {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        } else {
            data.to_vec()
        };
        let method: u16 = if deflate { 8 } else { 0 };
        let local = out.len() as u32;
        let mut h = Vec::new();
        h.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        h.extend_from_slice(&20u16.to_le_bytes());
        h.extend_from_slice(&flags.to_le_bytes());
        h.extend_from_slice(&method.to_le_bytes());
        h.extend_from_slice(&[0; 8]); // time, date, crc
        h.extend_from_slice(&(body.len() as u32).to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&(name.len() as u16).to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        h.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(&body);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&[20, 0, 20, 0]);
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(body.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]); // extra, comment, disk, internal and external attributes
        central.extend_from_slice(&local.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn onepassword_pux_zip() {
    let attrs: &[u8] = br#"{"version":3,"description":"1Password Unencrypted Export","createdAt":1700000000}"#;
    for deflate in [false, true] {
        let z = zip_of(
            &[
                ("export.attributes", attrs),
                ("files/d___a.pdf", b"%PDF"),
                ("export.data", ONEPASSWORD.as_bytes()),
            ],
            deflate,
            0,
        );
        let i = parse(&z, NOW).unwrap();
        assert_eq!(i.format, Format::OnePasswordPux);
        assert_eq!(i.items.len(), 9);
    }
}

#[test]
fn onepassword_rejects() {
    let code_of = |b: &[u8]| match parse(b, NOW) {
        Ok(_) => "ok",
        Err(e) => e.code(),
    };
    let data = ONEPASSWORD.as_bytes();
    // No export.data in the archive.
    assert_eq!(code_of(&zip_of(&[("other", data)], true, 0)), "bad_import");
    // An encrypted entry.
    assert_eq!(code_of(&zip_of(&[("export.data", data)], false, 1)), "bad_import");
    // Truncated archives, and a size that does not match.
    let z = zip_of(&[("export.data", data)], true, 0);
    for cut in [4, 30, z.len() / 2, z.len() - 1] {
        assert_eq!(code_of(&z[..cut]), "bad_import");
    }
    let mut wrong = z.clone();
    let central = wrong.len() - 22 - 46 - "export.data".len();
    wrong[central + 24] ^= 1;
    assert_eq!(code_of(&wrong), "bad_import");
    // An entry that would inflate past the import limit is too large, as the same file unpacked would be.
    let mut big = z.clone();
    big[central + 24..central + 28].copy_from_slice(&((IMPORT_LIMIT + 1) as u32).to_le_bytes());
    assert_eq!(code_of(&big), "too_large");
    // A stated size beyond what the data can inflate to (deflate, at most 1032 to 1) is refused before it is allocated.
    let csize = u32::from_le_bytes(z[central + 20..central + 24].try_into().unwrap());
    let mut bomb = z.clone();
    bomb[central + 24..central + 28].copy_from_slice(&(csize * 1032 + 1).to_le_bytes());
    assert_eq!(code_of(&bomb), "bad_import");
    let mut stored = zip_of(&[("export.data", data)], false, 0);
    let at = stored.len() - 22 - 46 - "export.data".len();
    stored[at + 24..at + 28].copy_from_slice(&(data.len() as u32 + 1).to_le_bytes());
    assert_eq!(code_of(&stored), "bad_import");
    // Offsets and lengths near the top of the range must not overflow (usize is 32 bits in WebAssembly).
    for (field, value) in [(42, u32::MAX - 8), (20, u32::MAX - 1), (42, u32::MAX)] {
        let mut far = z.clone();
        far[central + field..central + field + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(code_of(&far), "bad_import");
    }
    // ZIP64 markers.
    let mut z64 = z.clone();
    let n = z64.len();
    z64[n - 6..n - 2].copy_from_slice(&[0xFF; 4]);
    assert_eq!(code_of(&z64), "bad_import");
    // export.data that is not 1PUX.
    assert_eq!(
        code_of(&zip_of(&[("export.data", br#"{"x":1}"#)], false, 0)),
        "bad_import"
    );
    assert_eq!(code(r#"{"accounts":"x"}"#), "bad_import");
    assert_eq!(code(r#"{"accounts":[1]}"#), "bad_import");
    assert_eq!(code(r#"{"accounts":[{"vaults":[1]}]}"#), "bad_import");
}

#[test]
fn onepassword_mutations() {
    let z = zip_of(&[("export.data", ONEPASSWORD.as_bytes())], true, 0);
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for sample in [ONEPASSWORD.as_bytes().to_vec(), z] {
        for cut in (0..sample.len()).step_by(7) {
            if let Ok(i) = parse(&sample[..cut], NOW) {
                i.items.iter().for_each(|it| crate::item::check_item(it).unwrap());
            }
        }
        for _ in 0..3000 {
            let mut m = sample.clone();
            for _ in 0..1 + next() % 4 {
                let at = (next() as usize) % m.len();
                m[at] = (next() & 0xff) as u8;
            }
            if let Ok(i) = parse(&m, NOW) {
                i.items.iter().for_each(|it| crate::item::check_item(it).unwrap());
            }
        }
    }
}

#[test]
fn onepassword_many_fields() {
    // One item with many fields of different names: the check for names used twice must not take quadratic time
    // (T-P19). 40 000 fields took seconds with lists; with sets it is immediate.
    let fields: Vec<String> = (0..40_000)
        .map(|n| format!(r#"{{"title":"f{n}","id":"f{n}","value":{{"string":"v"}}}}"#))
        .collect();
    let json = format!(
        r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"V"}},"items":[{{"categoryUuid":"003","state":"active",
        "overview":{{"title":"Many"}},"details":{{"sections":[{{"title":"S","fields":[{}]}}]}}}}]}}]}}]}}"#,
        fields.join(",")
    );
    let started = std::time::Instant::now();
    let r = parse(json.as_bytes(), NOW);
    assert_eq!(r.map(|i| i.items.len()).ok(), Some(1));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
}

/// A 1PUX `export.data` of `count` secure notes with these sections, in a vault with this name.
fn pux(vault: &str, sections: &str, count: usize) -> String {
    let item = format!(
        r#"{{"categoryUuid":"003","state":"active","overview":{{"title":"T"}},"details":{{"sections":[{sections}]}}}}"#
    );
    format!(
        r#"{{"accounts":[{{"vaults":[{{"attrs":{{"name":"{vault}"}},"items":[{}]}}]}}]}}"#,
        vec![item; count].join(",")
    )
}

fn output(i: &Imported) -> usize {
    i.items.iter().map(|v| canonical(v).len()).sum()
}

#[test]
fn long_folder_names_are_cut() {
    // T-P19: one name goes into every item (#198).
    let long = "n".repeat(50_000);
    let proton = format!(
        r#"{{"vaults":{{"a":{{"name":"{long}","items":[{}]}}}}}}"#,
        vec![r#"{"data":{"type":"note","metadata":{"name":"T"}}}"#; 1000].join(",")
    );
    let bitwarden = format!(
        r#"{{"folders":[{{"id":"f","name":"{long}"}}],"items":[{}]}}"#,
        vec![r#"{"type":2,"name":"T","folderId":"f"}"#; 1000].join(",")
    );
    for json in [proton, bitwarden, pux(&long, "", 1000)] {
        let i = run(&json);
        assert_eq!(i.items.len(), 1000);
        assert_eq!(custom(&i.items[0]), [("Folder".into(), "n".repeat(256), false)]);
        assert!(output(&i) < 1_000_000);
    }
}

#[test]
fn custom_field_names_are_cut() {
    let long = "😀".repeat(200);
    let i = run(&format!(
        r#"{{"items":[{{"type":2,"name":"T","fields":[{{"name":"{long}","value":"v","type":1}},
        {{"name":"{}","value":"w","type":0}}]}}]}}"#,
        "e".repeat(256)
    ));
    assert_eq!(
        custom(&i.items[0]),
        [
            ("😀".repeat(128), "v".into(), true),
            ("e".repeat(256), "w".into(), false)
        ]
    );
}

#[test]
fn joined_names_are_cut() {
    let long = "n".repeat(50_000);
    // A section's title goes into every field that shares a name; the field's own name stays readable.
    let section = format!(
        r#"{{"title":"{long}","fields":[{}]}}"#,
        vec![r#"{"title":"pin","value":{"string":"v"}}"#; 40].join(",")
    );
    let i = run(&pux("", &section, 1));
    let c = custom(&i.items[0]);
    assert_eq!(c.len(), 40);
    assert!(c.iter().all(|x| x.0 == format!("{}: pin", "n".repeat(128))));
    // Both parts long.
    let two = format!(r#"{{"title":"{long}","value":{{"string":"v"}}}}"#);
    let i = run(&pux("", &format!(r#"{{"title":"{long}","fields":[{two},{two}]}}"#), 1));
    assert_eq!(custom(&i.items[0])[0].0.len(), 256);
    // A field's title and the names of unknown members, nested ones too, go into each of its values.
    let field = format!(r#"{{"title":"{long}","value":{{"new":{{"{long}":[1,"b"]}}}}}}"#);
    let i = run(&pux("", &format!(r#"{{"fields":[{field}]}}"#), 1));
    let c = custom(&i.items[0]);
    assert_eq!((c[0].1.as_str(), c[1].1.as_str()), ("1", "b"));
    assert!(
        c.iter()
            .all(|x| x.0.len() == 256 && x.0.contains(" (new.n") && x.0.ends_with(')'))
    );
}

#[test]
fn custom_fields_past_the_limit_become_one() {
    let import = |n: usize, secret: usize| {
        let fields: Vec<String> = (0..n)
            .map(|k| format!(r#"{{"name":"f{k}","value":"v{k}","type":{}}}"#, u8::from(k == secret)))
            .collect();
        let i = run(&format!(
            r#"{{"items":[{{"type":2,"name":"T","fields":[{}]}}]}}"#,
            fields.join(",")
        ));
        custom(&i.items[0])
    };
    let c = import(64, 0);
    assert_eq!(c.len(), 64);
    assert_eq!(c[63], ("f63".into(), "v63".into(), false));
    let c = import(66, 63);
    assert_eq!(c.len(), 64);
    assert_eq!(c[62], ("f62".into(), "v62".into(), false));
    assert_eq!(
        c[63],
        ("More fields".into(), "f63: v63\nf64: v64\nf65: v65".into(), true)
    );
    assert!(!import(66, 0)[63].2);
}

#[test]
fn many_small_values_stay_bounded() {
    // Two bytes each in the file, a name each in the item. The rest is left out only when the item is already too
    // large to be stored, so nothing is lost silently.
    let long = "n".repeat(300);
    let values = vec!["0"; 100_000].join(",");
    let section = format!(r#"{{"fields":[{{"title":"{long}","value":{{"{long}":[{values}]}}}}]}}"#);
    let i = run(&pux("", &section, 1));
    assert_eq!(custom(&i.items[0]).len(), 64);
    assert!((crate::item::ITEM_LIMIT + 1..200_000).contains(&output(&i)));
}

#[test]
fn custom_text_of_an_import_is_limited() {
    // Items within the limits of one item each, but far more than the file together.
    let long = "n".repeat(300);
    let values = vec!["0"; 200].join(",");
    let section = format!(r#"{{"fields":[{{"title":"{long}","value":{{"{long}":[{values}]}}}}]}}"#);
    assert_eq!(run(&pux("", &section, 100)).items.len(), 100);
    let json = pux("", &section, 5000);
    assert!(json.len() < IMPORT_LIMIT / 10);
    assert_eq!(code(&json), "too_large");
}
