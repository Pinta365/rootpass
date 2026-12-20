//! Rules that no single module owns: the spec's own conventions ([CNV-2]) and fresh wraps ([HED-9]).

#![allow(clippy::unwrap_used)]

use rootcard::testing::TestRandom;
use rootpass::device::DeviceKeys;
use rootpass::store::{NewDevice, OpenStore};
use std::collections::{BTreeMap, BTreeSet};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
/// Prefixes only rootpass defines; rootcard's own (CRY, DS, IMP, CNV, …) are referenced too and not checked here.
const OWN: &[&str] = &[
    "CLI", "DEV", "ENR", "EXP", "FLD", "HED", "ITM", "KIT", "LIM", "PAD", "PER", "RC", "ROT", "SRV", "TOT", "UNL",
];

fn ids(text: &str, defined: bool) -> Vec<String> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    while let Some(off) = text[i..].find('[') {
        let start = i + off + 1;
        let end = start + b[start..].iter().take_while(|c| c.is_ascii_uppercase()).count();
        let n = end
            + 1
            + b.get(end + 1..)
                .map_or(0, |r| r.iter().take_while(|c| c.is_ascii_digit()).count());
        if end > start && b.get(end) == Some(&b'-') && n > end + 1 && b.get(n) == Some(&b']') {
            let bold = start >= 3 && &b[start - 3..start - 1] == b"**" && b.get(n + 1..n + 3) == Some(b"**");
            if !defined || bold {
                out.push(text[start..n].to_string());
            }
        }
        i = start;
    }
    out
}

fn files(dir: &str, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        if p.is_dir() {
            if !["target", "vendor", "wasm", "node_modules", ".git", "build", ".gradle"].contains(&name.as_str()) {
                files(p.to_str().unwrap(), out);
            }
        } else if [".rs", ".js", ".mjs", ".md", ".kt", ".html", ".yml"]
            .iter()
            .any(|x| name.ends_with(x))
        {
            out.push(p);
        }
    }
}

/// [CNV-2]: every rule is defined once, and every reference to a rootpass rule names a defined one.
#[test]
fn rule_ids_are_unique_and_every_reference_exists() {
    let spec = std::fs::read_to_string(format!("{ROOT}/spec/SPEC.md")).unwrap();
    let items = std::fs::read_to_string(format!("{ROOT}/docs/ITEMS.md")).unwrap();
    let mut defined: BTreeMap<String, usize> = BTreeMap::new();
    for id in ids(&spec, true).into_iter().chain(ids(&items, true)) {
        *defined.entry(id).or_default() += 1;
    }
    assert!(
        defined.len() > 90 && defined.contains_key("HED-2") && defined.contains_key("FLD-6"),
        "{}",
        defined.len()
    );
    assert_eq!(
        ids("see [HED-2] and **[XYZ-1]** but not [hed-2] or [HED-]", false),
        ["HED-2", "XYZ-1"]
    );
    assert_eq!(ids("**[ABC-12]** defines, [ABC-13] refers", true), ["ABC-12"]);
    let twice: Vec<_> = defined
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(id, _)| id.clone())
        .collect();
    assert!(twice.is_empty(), "defined more than once: {twice:?}");

    let mut all = Vec::new();
    for d in ["spec", "docs", "crates", "apps", "fuzz", ".github"] {
        files(&format!("{ROOT}/{d}"), &mut all);
    }
    let mut missing = BTreeSet::new();
    for p in all {
        let text = std::fs::read_to_string(&p).unwrap_or_default();
        for id in ids(&text, false) {
            let prefix = id.split('-').next().unwrap();
            if OWN.contains(&prefix) && !defined.contains_key(&id) {
                missing.insert(format!("{id} in {}", p.strip_prefix(ROOT).unwrap_or(&p).display()));
            }
        }
    }
    assert!(missing.is_empty(), "references to undefined rules: {missing:?}");
}

/// [HED-9]: a wrap is made fresh for each new entry and for every entry in a new epoch; none is copied.
#[test]
fn wraps_are_fresh() {
    let mut rng = TestRandom::new(b"rootpass rules");
    let account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
    let (r, d1, d2): ([u8; 32], [u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes(), rng.bytes());
    let a = DeviceKeys::new_device(&r, &d1, &account, &mut rng).unwrap();
    let b = DeviceKeys::new_device(&r, &d2, &account, &mut rng).unwrap();
    let mut s = OpenStore::create(&account, "S", &a, "A", false, Some([9u8; 32]), 1, &mut rng).unwrap();
    let wraps = |s: &OpenStore| -> BTreeMap<String, [u8; 32]> {
        s.head().keys.iter().map(|k| (k.id.clone(), k.wrap.epk)).collect()
    };
    let w1 = wraps(&s);
    let nd = NewDevice {
        id: b.id,
        box_public: b.box_public,
        auth_public: b.auth_public,
        label: "B".into(),
        weak: false,
        seed: None,
    };
    s.add_device(&nd, Some(&a.id), 2, &mut rng).unwrap();
    s.commit(&mut rng).unwrap();
    let w2 = wraps(&s);
    // Entries already there keep their wraps within the epoch; the new entry's is fresh.
    for (id, epk) in &w1 {
        assert_eq!(w2.get(id), Some(epk));
    }
    let new: BTreeSet<_> = w2.values().collect();
    assert_eq!(new.len(), w2.len(), "two entries share an ephemeral key");
    s.rotate(&[], &[], &mut rng).unwrap();
    s.commit(&mut rng).unwrap();
    let w3 = wraps(&s);
    assert_eq!(w3.len(), w2.len());
    for (id, epk) in &w3 {
        assert_ne!(w2.get(id), Some(epk), "wrap of {id} carried into the new epoch");
    }
}
