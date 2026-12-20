//! End-to-end flows of the core, each naming the rules it exercises.

#![allow(clippy::unwrap_used)]

use rootcard::json::{Map, Value};
use rootcard::testing::TestRandom;
use rootpass::device::DeviceKeys;
use rootpass::head::{Head, check_successor};
use rootpass::item::ItemRecord;
use rootpass::store::{NewDevice, OpenStore, verify_delete};
use rootpass::{Error, enroll, export, kit, server};

const NOW: i64 = 1_800_000_000;

fn account(rng: &mut TestRandom) -> String {
    rootcard::encoding::base32_encode(&rng.bytes::<32>())
}

struct Setup {
    rng: TestRandom,
    account: String,
    r: [u8; 32],
    a: DeviceKeys,
    b: DeviceKeys,
}

fn setup(seed: &[u8]) -> Setup {
    let mut rng = TestRandom::new(seed);
    let account = account(&mut rng);
    let r: [u8; 32] = rng.bytes();
    let da: [u8; 32] = rng.bytes();
    let db: [u8; 32] = rng.bytes();
    let a = DeviceKeys::new_device(&r, &da, &account, &mut rng).unwrap();
    let b = DeviceKeys::new_device(&r, &db, &account, &mut rng).unwrap();
    Setup { rng, account, r, a, b }
}

fn login(title: &str) -> Value {
    Map::new()
        .with("v", 1i64)
        .with("type", "login")
        .with("created", NOW)
        .with("modified", NOW)
        .with(
            "fields",
            Map::new()
                .with("title", title)
                .with("password", "correct horse battery staple"),
        )
        .into()
}

fn new_device(k: &DeviceKeys, label: &str) -> NewDevice {
    NewDevice {
        id: k.id,
        box_public: k.box_public,
        auth_public: k.auth_public,
        label: label.into(),
        weak: false,
        seed: None,
    }
}

fn reparse(h: &Head) -> Head {
    Head::parse(&h.to_bytes()).unwrap()
}

/// [HED-2], [HED-7], [HED-8], [HED-10], [ITM-2], [UNL-1] step 4: create, write, reopen, read.
#[test]
fn create_write_open_read() {
    let mut s = setup(b"create");
    let mut store = OpenStore::create(&s.account, "Personal", &s.a, "Laptop", false, None, NOW, &mut s.rng).unwrap();
    let first = reparse(store.head());
    assert_eq!(first, *store.head());
    first.verify(&s.account, &first.store, None, &[]).unwrap();

    let rec = store.put_item(None, &login("example.com"), &mut s.rng).unwrap();
    let second = store.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!((second.rev, second.prev), (2, Some(first.hash())));
    assert!(check_successor(&first, &second, &[]).unwrap());
    assert!(store.commit(&mut s.rng).unwrap().is_none());

    let reopened = OpenStore::open(reparse(&second), &s.a).unwrap();
    assert_eq!(reopened.body().name, "Personal");
    let rec2 = ItemRecord::from_value(&rec.to_map().into()).unwrap();
    assert_eq!(reopened.read(&rec2).unwrap(), login("example.com"));
    reopened.check_complete(&[rec]).unwrap();
    assert_eq!(reopened.check_complete(&[]), Err(Error::Incomplete));

    // [HED-8]: a device without an entry, and a wrong device half.
    assert_eq!(OpenStore::open(second.clone(), &s.b).err(), Some(Error::NotEnrolled));
    let wrong = DeviceKeys::derive(&s.r, &[9; 32], &s.account, s.a.id).unwrap();
    assert!(matches!(
        OpenStore::open(second, &wrong),
        Err(Error::Rootcard(rootcard::Error::UnlockFailed))
    ));
}

/// [HED-2], [HED-3], [HED-10], [HED-11], [ITM-2]: tampering, rollback and forks are rejected.
#[test]
fn tampering_rollback_fork() {
    let mut s = setup(b"tamper");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let h1 = store.head().clone();
    let r1 = store.put_item(None, &login("one"), &mut s.rng).unwrap();
    let r2 = store.put_item(None, &login("two"), &mut s.rng).unwrap();
    let h2 = store.commit(&mut s.rng).unwrap().unwrap().clone();

    // A changed field breaks the signature.
    let mut bad = h2.clone();
    bad.rev += 1;
    assert_eq!(
        bad.verify(&s.account, &h2.store, None, &[]),
        Err(rootcard::Error::BadSignature.into())
    );
    let mut bad = h2.clone();
    bad.body_ct[0] ^= 1;
    assert_eq!(
        bad.verify(&s.account, &h2.store, None, &[]),
        Err(rootcard::Error::BadSignature.into())
    );
    // A body that does not decrypt fails the unlock.
    assert!(OpenStore::open(bad, &s.a).is_err());
    assert_eq!(
        h2.verify("x", &h2.store, None, &[]),
        Err(rootcard::Error::AccountMismatch.into())
    );
    assert_eq!(h2.verify(&s.account, &[0; 16], None, &[]), Err(Error::StoreMismatch));

    // Rollback and fork.
    assert_eq!(check_successor(&h2, &h1, &[]), Err(Error::Stale));
    let mut other = OpenStore::open(h1.clone(), &s.a).unwrap();
    other.put_item(None, &login("fork"), &mut s.rng).unwrap();
    let h2b = other.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(check_successor(&h2, &h2b, &[]), Err(Error::Fork));

    // An item record moved to another id, or an older revision, is not the listed item.
    let open = OpenStore::open(h2, &s.a).unwrap();
    let mut moved = r1.clone();
    moved.id = r2.id;
    assert_eq!(open.read(&moved), Err(Error::BadItem));
    let mut flipped = r2.clone();
    flipped.ct[3] ^= 1;
    assert_eq!(open.read(&flipped), Err(Error::BadItem));
    let mut store2 = open;
    let r2v2 = store2.put_item(Some(r2.id), &login("two v2"), &mut s.rng).unwrap();
    store2.commit(&mut s.rng).unwrap();
    assert_eq!(store2.read(&r2), Err(Error::BadItem));
    assert_eq!(store2.read(&r2v2).unwrap(), login("two v2"));
}

/// [ENR-2]–[ENR-4], [SRV-8]: enrollment through an encrypted request, then the new device opens the store.
#[test]
fn enrollment() {
    let mut s = setup(b"enroll");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let rec = store.put_item(None, &login("x"), &mut s.rng).unwrap();
    store.commit(&mut s.rng).unwrap();

    let t = enroll::new_code(&mut s.rng);
    let typed = enroll::format_code(&t);
    assert_eq!(typed.len(), 26);
    assert_eq!(*enroll::parse_code(&typed.to_lowercase()).unwrap(), *t);
    assert_ne!(enroll::mailbox(&t), [0; 32]);

    let req = enroll::seal_request(&t, &s.account, &new_device(&s.b, "Phone"), &mut s.rng).unwrap();
    assert_eq!(
        enroll::open_request(&[0; 16], &s.account, &req).err(),
        Some(Error::BadEnrollment)
    );
    let other = account(&mut s.rng);
    assert_eq!(enroll::open_request(&t, &other, &req).err(), Some(Error::BadEnrollment));
    let d = enroll::open_request(&t, &s.account, &req).unwrap();
    assert_eq!(d.label, "Phone");

    store.add_device(&d, Some(&s.a.id), NOW, &mut s.rng).unwrap();
    assert_eq!(
        store.add_device(&d, Some(&s.a.id), NOW, &mut s.rng),
        Err(Error::BadKeys)
    );
    let head = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let on_b = OpenStore::open(reparse(&head), &s.b).unwrap();
    assert_eq!(on_b.read(&rec).unwrap(), login("x"));
    assert_eq!(on_b.body().devices.len(), 2);
}

/// [ROT-1], [ROT-2], [ROT-4], [HED-2] step 2: revocation rotates the key; the revoked device is out, a device that
/// missed epochs follows them with epoch records.
#[test]
fn revoke_and_rotate() {
    let mut s = setup(b"rotate");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    store
        .add_device(&new_device(&s.b, "B"), Some(&s.a.id), NOW, &mut s.rng)
        .unwrap();
    let rec = store.put_item(None, &login("secret"), &mut s.rng).unwrap();
    let before = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let on_b = OpenStore::open(before.clone(), &s.b).unwrap();

    assert_eq!(store.rotate(&[s.b.id], &[], &mut s.rng).err(), Some(Error::Incomplete));
    assert_eq!(
        store
            .rotate(&[s.a.id, s.b.id], std::slice::from_ref(&rec), &mut s.rng)
            .err(),
        Some(Error::BadKeys)
    );
    let new_records = store.rotate(&[s.b.id], std::slice::from_ref(&rec), &mut s.rng).unwrap();
    let e2 = store.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(e2.epoch, 2);
    assert!(check_successor(&before, &e2, &[]).unwrap());
    assert_eq!(store.read(&new_records[0]).unwrap(), login("secret"));
    assert_eq!(store.read(&rec), Err(Error::BadItem));

    // B is out of the new epoch.
    assert_eq!(on_b.adopt(reparse(&e2), &s.b, &[]).err(), Some(Error::NotEnrolled));

    // A head key change without a valid rotation is rejected.
    let mut forged = e2.clone();
    if let Some(r) = forged.rotated.as_mut() {
        r.sig[0] ^= 1;
    }
    assert_eq!(check_successor(&before, &forged, &[]), Err(Error::BadRotation));

    // Two more epochs; a device holding `before` follows with the epoch record of epoch 2.
    let r3 = store.rotate(&[], &new_records, &mut s.rng).unwrap();
    store.put_item(None, &login("later"), &mut s.rng).ok();
    let e3 = store.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(e3.epoch, 3);
    let _ = r3;
    assert_eq!(check_successor(&before, &e3, &[]), Err(Error::BadRotation));
    let records = [e2.epoch_record().unwrap()];
    assert!(check_successor(&before, &e3, &records).unwrap());
}

/// [ROT-5]: a device keeps only epoch records that verify as a chain back from a verified head; junk, a forged
/// signature, another epoch or another chain is left out, and the walk stops at a gap.
#[test]
fn chain_epochs_keeps_only_the_verified_chain() {
    let mut s = setup(b"chain");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let e1 = store.head().clone();
    assert!(e1.chain_epochs(&[]).is_empty());
    let mut heads = vec![];
    for _ in 0..3 {
        store.rotate(&[], &[], &mut s.rng).unwrap();
        heads.push(store.commit(&mut s.rng).unwrap().unwrap().clone());
    }
    let e4 = heads[2].clone();
    assert_eq!(e4.epoch, 4);
    let r2 = heads[0].epoch_record().unwrap();
    let r3 = heads[1].epoch_record().unwrap();
    let r4 = e4.epoch_record().unwrap();
    // Accept: the full chain, in any order and with duplicates, ends with the head's own record.
    assert_eq!(e4.chain_epochs(&[r3, r2, r3]), vec![r2, r3, r4]);
    // Reject: a forged signature, a record of another store's chain, and a gap.
    let mut forged = r2;
    forged.rotation.sig[0] ^= 1;
    assert_eq!(e4.chain_epochs(&[forged, r3]), vec![r3, r4]);
    let mut other = setup(b"chain-other");
    let mut o = OpenStore::create(&other.account, "S", &other.a, "A", false, None, NOW, &mut other.rng).unwrap();
    o.rotate(&[], &[], &mut other.rng).unwrap();
    let foreign = o.commit(&mut other.rng).unwrap().unwrap().epoch_record().unwrap();
    assert_eq!(e4.chain_epochs(&[foreign, r3]), vec![r3, r4]);
    assert_eq!(e4.chain_epochs(&[r2]), vec![r4]);
    // A device that kept the chain follows it from epoch 1.
    assert!(check_successor(&e1, &e4, &e4.chain_epochs(&[r2, r3])).unwrap());
}

/// [KIT-1], [KIT-3], [UNL-4]: every device lost; the kit, R and a copy bring the store back.
#[test]
fn kit_recovery() {
    let mut s = setup(b"kit");
    let k = kit::generate(&mut s.rng);
    let kit_box = kit::kit_box(&k, &s.r, &s.account);
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, Some(kit_box), NOW, &mut s.rng).unwrap();
    let rec = store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let head = store.commit(&mut s.rng).unwrap().unwrap().clone();

    let typed = kit::format(&k);
    let k2 = kit::parse(&typed).unwrap();
    let mut recovered = OpenStore::open_with_kit(reparse(&head), &kit::kit_secret(&k2, &s.r, &s.account)).unwrap();
    assert_eq!(recovered.read(&rec).unwrap(), login("x"));
    // The kit needs R.
    assert!(OpenStore::open_with_kit(head.clone(), &kit::kit_secret(&k2, &[0; 32], &s.account)).is_err());
    // A new device enrolls itself after the kit unlock.
    recovered
        .add_device(&new_device(&s.b, "New"), None, NOW, &mut s.rng)
        .unwrap();
    let h = recovered.commit(&mut s.rng).unwrap().unwrap().clone();
    let on_b = OpenStore::open(h, &s.b).unwrap();
    assert_eq!(
        on_b.body().devices[&rootcard::encoding::base64url_encode(&s.b.id)].by,
        "kit"
    );

    // A store without a kit entry.
    let plain = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    assert_eq!(
        OpenStore::open_with_kit(plain.head().clone(), &kit::kit_secret(&k, &s.r, &s.account)).err(),
        Some(Error::NotEnrolled)
    );
}

/// [KIT-4], [ROT-3]: a new kit rotates the store key and replaces the kit wrap; the old kit opens nothing new.
#[test]
fn kit_replacement() {
    let mut s = setup(b"kit-replace");
    let old = kit::generate(&mut s.rng);
    let old_box = kit::kit_box(&old, &s.r, &s.account);
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, Some(old_box), NOW, &mut s.rng).unwrap();
    let rec = store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let h1 = store.commit(&mut s.rng).unwrap().unwrap().clone();

    let new = kit::generate(&mut s.rng);
    let new_box = kit::kit_box(&new, &s.r, &s.account);
    let records = store.rotate(&[], &[rec], &mut s.rng).unwrap();
    store.set_kit(&new_box, NOW + 1, &mut s.rng).unwrap();
    let h2 = store.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(h2.epoch, h1.epoch + 1);
    assert_eq!(store.body().kit, Some((new_box, NOW + 1)));
    assert!(check_successor(&h1, &h2, &[]).unwrap());

    // The new kit opens the new epoch and reads the re-encrypted item; the old kit does not.
    let by_new = OpenStore::open_with_kit(reparse(&h2), &kit::kit_secret(&new, &s.r, &s.account)).unwrap();
    assert_eq!(by_new.read(&records[0]).unwrap(), login("x"));
    assert!(OpenStore::open_with_kit(reparse(&h2), &kit::kit_secret(&old, &s.r, &s.account)).is_err());
    // The device still opens it.
    assert!(OpenStore::open(reparse(&h2), &s.a).is_ok());
    // set_kit on a dirty store before a rotation: the rotation refuses, so the order is rotate, then set_kit.
    let mut again = OpenStore::open(reparse(&h2), &s.a).unwrap();
    again.set_kit(&old_box, NOW + 2, &mut s.rng).unwrap();
    assert_eq!(again.rotate(&[], &records, &mut s.rng).err(), Some(Error::Stale));
}

/// [KIT-4], [CLI-8], [HED-12]: a kit replaced here is carried onto another head from this device's own body, with no
/// kit box kept outside it; the carried kit opens the merged head after its rotation.
#[test]
fn carry_kit_onto_another_head() {
    let mut s = setup(b"carry-kit");
    let old = kit::generate(&mut s.rng);
    let old_box = kit::kit_box(&old, &s.r, &s.account);
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, Some(old_box), NOW, &mut s.rng).unwrap();
    let rec = store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let base = store.commit(&mut s.rng).unwrap().unwrap().clone();
    // Here: a new kit with a rotation. There: another view of the base adds an item.
    let new = kit::generate(&mut s.rng);
    let new_box = kit::kit_box(&new, &s.r, &s.account);
    store.rotate(&[], std::slice::from_ref(&rec), &mut s.rng).unwrap();
    store.set_kit(&new_box, NOW + 5, &mut s.rng).unwrap();
    store.commit(&mut s.rng).unwrap();
    let mut there = OpenStore::open(reparse(&base), &s.a).unwrap();
    let rec2 = there.put_item(None, &login("y"), &mut s.rng).unwrap();
    there.commit(&mut s.rng).unwrap();
    let records = there.rotate(&[], &[rec, rec2], &mut s.rng).unwrap();
    assert!(there.carry_kit(store.body(), &mut s.rng).unwrap());
    let merged = there.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(there.body().kit, Some((new_box, NOW + 5)));
    // The new kit opens the merged head and reads its items; the old one does not.
    let by_new = OpenStore::open_with_kit(reparse(&merged), &kit::kit_secret(&new, &s.r, &s.account)).unwrap();
    assert_eq!(by_new.read(&records[1]).unwrap(), login("y"));
    assert!(OpenStore::open_with_kit(reparse(&merged), &kit::kit_secret(&old, &s.r, &s.account)).is_err());
    // Nothing to carry: the same kit again, or a view without a kit.
    assert!(!there.carry_kit(store.body(), &mut s.rng).unwrap());
    let plain = OpenStore::create(&s.account, "P", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    assert!(!there.carry_kit(plain.body(), &mut s.rng).unwrap());
    assert_eq!(there.body().kit, Some((new_box, NOW + 5)));
}

/// [HED-3], [CLI-8]: adopting as a separate view leaves the store usable when the newer head is refused.
#[test]
fn adopted_keeps_the_store_on_refusal() {
    let mut s = setup(b"adopted");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let h1 = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let mut ahead = OpenStore::open(reparse(&h1), &s.a).unwrap();
    ahead.put_item(None, &login("y"), &mut s.rng).unwrap();
    let h2 = ahead.commit(&mut s.rng).unwrap().unwrap().clone();
    // Reject: a head that does not verify; the store still stands at its own head and takes changes.
    let mut forged = h2.clone();
    forged.sig[0] ^= 1;
    assert!(store.adopted(forged, &s.a, &[]).is_err());
    assert_eq!(store.head(), &h1);
    // Accept: the newer head as a new view.
    let next = store.adopted(reparse(&h2), &s.a, &[]).unwrap();
    assert_eq!(next.head(), &h2);
    assert_eq!(next.body().items.len(), 2);
    store.put_item(None, &login("z"), &mut s.rng).unwrap();
    assert!(store.commit(&mut s.rng).unwrap().is_some());
}

/// [FLD-8]: folders live in the body; added, renamed, removed, and limited.
#[test]
fn folders() {
    let mut s = setup(b"folders");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let work = store.set_folder(None, "Work", &mut s.rng).unwrap();
    let home = store.set_folder(None, "Home", &mut s.rng).unwrap();
    assert_eq!(store.set_folder(Some(work), "Job", &mut s.rng).unwrap(), work);
    assert_eq!(
        store.set_folder(None, "", &mut s.rng).err(),
        Some(Error::Rootcard(rootcard::Error::BadField))
    );
    assert!(store.remove_folder(&home));
    assert!(!store.remove_folder(&home));
    let head = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let again = OpenStore::open(reparse(&head), &s.a).unwrap();
    let names: Vec<&str> = again.body().folders.values().map(String::as_str).collect();
    assert_eq!(names, ["Job"]);
    let mut full = again;
    for i in full.body().folders.len()..rootpass::store::FOLDERS_MAX {
        full.set_folder(None, &format!("f{i}"), &mut s.rng).unwrap();
    }
    assert_eq!(
        full.set_folder(None, "one more", &mut s.rng).err(),
        Some(Error::Rootcard(rootcard::Error::BadField))
    );
    assert!(full.set_folder(Some(work), "renamed at the limit", &mut s.rng).is_ok());
}

/// [LIM-1]: a store lists at most 10 000 items; the full body still commits and opens, an old item still saves.
#[test]
fn item_limit() {
    let mut s = setup(b"item-limit");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let item = login("x");
    let first = store.put_item(None, &item, &mut s.rng).unwrap();
    for _ in 1..rootpass::store::ITEMS_MAX {
        store.put_item(None, &item, &mut s.rng).unwrap();
    }
    assert_eq!(
        store.put_item(None, &item, &mut s.rng).err(),
        Some(Error::Rootcard(rootcard::Error::TooLarge))
    );
    assert!(store.put_item(Some(first.id), &login("y"), &mut s.rng).is_ok());
    let head = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let again = OpenStore::open(reparse(&head), &s.a).unwrap();
    assert_eq!(again.body().items.len(), rootpass::store::ITEMS_MAX);
}

/// [EXP-1], [SRV-5], [SRV-9]
#[test]
fn export_and_server_messages() {
    let mut s = setup(b"export");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let rec = store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let head = store.commit(&mut s.rng).unwrap().unwrap().clone();
    let file = export::build(
        &s.account,
        NOW,
        &[export::ExportedStore {
            head: head.clone(),
            epochs: vec![],
            items: vec![rec.clone()],
        }],
    );
    let (created, stores) = export::parse(&file, &s.account).unwrap();
    assert_eq!(created, NOW);
    assert_eq!(stores[0].head, head);
    assert_eq!(stores[0].items, vec![rec]);
    let other = account(&mut s.rng);
    assert_eq!(
        export::parse(&file, &other).err(),
        Some(rootcard::Error::AccountMismatch.into())
    );

    let nonce: [u8; 32] = s.rng.bytes();
    let sig = s.a.sign(&server::login_input(
        &s.account,
        &s.a.id,
        &nonce,
        "https://pass.example",
    ));
    server::verify_login(
        &s.a.auth_public,
        &s.account,
        &s.a.id,
        &nonce,
        "https://pass.example",
        &sig,
    )
    .unwrap();
    assert!(
        server::verify_login(
            &s.a.auth_public,
            &s.account,
            &s.a.id,
            &nonce,
            "https://evil.example",
            &sig
        )
        .is_err()
    );

    let del = store.delete_request();
    verify_delete(&head, &del).unwrap();
    let mut wrong = del;
    wrong[0] ^= 1;
    assert!(verify_delete(&head, &wrong).is_err());
}

/// [HED-5], [HED-6], [ITM-3]: schema rejects.
#[test]
fn schema_rejects() {
    let mut s = setup(b"schema");
    let store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    let mut m = store.head().to_map();
    m.insert("keys", Value::Array(vec![]));
    assert!(Head::from_value(&m.clone().into()).is_err());
    let mut m = store.head().to_map();
    m.insert(
        "prev",
        rootcard::json::Value::String(rootcard::encoding::base64url_encode(&[0; 32])),
    );
    assert_eq!(
        Head::from_value(&m.into()).err(),
        Some(rootcard::Error::BadField.into())
    );
    let mut m = store.head().to_map();
    m.insert("extra", Value::Int(1));
    assert_eq!(
        Head::from_value(&m.into()).err(),
        Some(rootcard::Error::BadField.into())
    );

    let mut store = store;
    let bad_item: Value = Map::new().with("v", 1i64).with("type", "login").into();
    assert_eq!(store.put_item(None, &bad_item, &mut s.rng).err(), Some(Error::BadItem));
    assert!(OpenStore::create(&s.account, "", &s.a, "A", false, None, NOW, &mut s.rng).is_err());
}

/// A password identity: account id, `R` from the master password, a first device and a store with a kit.
fn password_setup(seed: &[u8], password: &str) -> (TestRandom, String, [u8; 32], DeviceKeys, OpenStore, [u8; 32]) {
    let mut rng = TestRandom::new(seed);
    let account = rootpass::account::generate(&mut rng);
    let r = *rootpass::seed::from_password(password, &account).unwrap();
    let a = DeviceKeys::new_device(&r, &rng.bytes(), &account, &mut rng).unwrap();
    let k: [u8; 32] = rng.bytes();
    let store = OpenStore::create(
        &account,
        "Personal",
        &a,
        "Laptop",
        false,
        Some(kit::kit_box(&k, &r, &account)),
        NOW,
        &mut rng,
    )
    .unwrap();
    (rng, account, r, a, store, k)
}

/// [PW-2], [PW-4], [PW-5], [ENR-3], [HED-6], [KIT-3], [UNL-4]: a password identity enrolls a second device that typed
/// the same master password, refuses one that mistyped it, and recovers with the kit and the password.
#[test]
fn password_identity() {
    let (mut rng, account, r, a, mut store, k) = password_setup(b"password", "a long master password");
    assert_eq!(
        rootpass::account::source(&account),
        Ok(rootpass::account::Source::Password)
    );
    assert_eq!(store.body().seed, Some(rootpass::seed::pin(&r)));

    // A second device with the same password is enrolled and opens the store.
    let r2 = rootpass::seed::from_password("a long master password", &account).unwrap();
    let b = DeviceKeys::new_device(&r2, &rng.bytes(), &account, &mut rng).unwrap();
    let t = enroll::new_code(&mut rng);
    let req = enroll::seal_request(
        &t,
        &account,
        &NewDevice::of(&b, &account, "Phone", false).unwrap(),
        &mut rng,
    )
    .unwrap();
    let nd = enroll::open_request(&t, &account, &req).unwrap();
    assert_eq!(nd.seed, Some(rootpass::seed::pin(&r)));
    store.add_device(&nd, Some(&a.id), NOW, &mut rng).unwrap();
    let head = store.commit(&mut rng).unwrap().unwrap().clone();
    assert_eq!(OpenStore::open(reparse(&head), &b).unwrap().body().devices.len(), 2);

    // [PW-5]: a device that typed another password derived another R and is refused before it gets a wrap.
    let wrong = rootpass::seed::from_password("a wrong master password", &account).unwrap();
    let c = DeviceKeys::new_device(&wrong, &rng.bytes(), &account, &mut rng).unwrap();
    let req = enroll::seal_request(
        &t,
        &account,
        &NewDevice::of(&c, &account, "Tablet", false).unwrap(),
        &mut rng,
    )
    .unwrap();
    let nd = enroll::open_request(&t, &account, &req).unwrap();
    assert_eq!(
        store.add_device(&nd, Some(&a.id), NOW, &mut rng),
        Err(Error::SeedChanged)
    );
    // A request without `seed` is not one of a password identity, and one with it is not a rootcard identity's.
    let mut bare = new_device(&c, "Tablet");
    assert_eq!(
        enroll::seal_request(&t, &account, &bare, &mut rng),
        Err(Error::BadEnrollment)
    );
    assert_eq!(
        store.add_device(&bare, Some(&a.id), NOW, &mut rng),
        Err(Error::SeedChanged)
    );
    bare.seed = Some([0; 32]);
    let rootcard_account = rootcard::encoding::base32_encode(&rng.bytes::<32>());
    assert_eq!(
        enroll::seal_request(&t, &rootcard_account, &bare, &mut rng),
        Err(Error::BadEnrollment)
    );

    // [PW-4]: the wrong password opens nothing, with the device half or with the kit.
    let a_wrong = DeviceKeys::derive(&wrong, &[0; 32], &account, a.id).unwrap();
    assert!(OpenStore::open(reparse(&head), &a_wrong).is_err());
    assert!(OpenStore::open_with_kit(reparse(&head), &kit::kit_secret(&k, &wrong, &account)).is_err());
    // [UNL-4]: the kit and the password do.
    let recovered = OpenStore::open_with_kit(reparse(&head), &kit::kit_secret(&k, &r, &account)).unwrap();
    assert_eq!(recovered.body().seed, Some(rootpass::seed::pin(&r)));
}

/// [S1-2], [HED-6]: the two kinds of identity do not mix. A rootcard identity's store has no `seed`, and the same
/// halves under the other kind's account id derive other keys.
#[test]
fn sources_do_not_mix() {
    let mut s = setup(b"mix");
    let store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    assert_eq!(store.body().seed, None);
    let pw = rootpass::account::generate(&mut s.rng);
    let d: [u8; 32] = s.rng.bytes();
    let one = DeviceKeys::derive(&s.r, &d, &s.account, s.a.id).unwrap();
    let other = DeviceKeys::derive(&s.r, &d, &pw, s.a.id).unwrap();
    assert_ne!(one.box_public, other.box_public);
    assert_ne!(one.auth_public, other.auth_public);
    assert_ne!(
        kit::kit_box(&[1; 32], &s.r, &s.account),
        kit::kit_box(&[1; 32], &s.r, &pw)
    );
    // A head is bound to its account: a rootcard store never verifies as a password identity's.
    assert!(store.head().verify(&pw, &store.head().store, None, &[]).is_err());
    // No master password for a rootcard identity.
    assert_eq!(
        rootpass::seed::from_password("a long master password", &s.account),
        Err(Error::Rootcard(rootcard::Error::BadField))
    );
}

/// [CLI-8]: a merge carries a device approved here since the agreed head onto the other side's head; the carried
/// device opens the merged head. An id the other view does not list is refused.
#[test]
fn carry_device_onto_another_head() {
    let mut s = setup(b"carry");
    let mut store = OpenStore::create(&s.account, "S", &s.a, "A", false, None, NOW, &mut s.rng).unwrap();
    store.put_item(None, &login("x"), &mut s.rng).unwrap();
    let base = store.commit(&mut s.rng).unwrap().unwrap().clone();
    // Here: B is approved. There: another view of the base adds an item.
    store
        .add_device(&new_device(&s.b, "B"), Some(&s.a.id), NOW + 5, &mut s.rng)
        .unwrap();
    store.commit(&mut s.rng).unwrap();
    let mut there = OpenStore::open(reparse(&base), &s.a).unwrap();
    there.put_item(None, &login("y"), &mut s.rng).unwrap();
    there.commit(&mut s.rng).unwrap();
    let id = rootcard::encoding::base64url_encode(&s.b.id);
    there.carry_device(&id, store.body(), &mut s.rng).unwrap();
    let merged = there.commit(&mut s.rng).unwrap().unwrap().clone();
    let on_b = OpenStore::open(reparse(&merged), &s.b).unwrap();
    assert_eq!(on_b.body().devices[&id], store.body().devices[&id]);
    assert_eq!(on_b.body().items.len(), 2);
    // Reject: a device the other view does not list, and one already there.
    let other = rootcard::encoding::base64url_encode(&[9u8; 16]);
    assert_eq!(
        there.carry_device(&other, store.body(), &mut s.rng),
        Err(Error::Rootcard(rootcard::Error::BadField))
    );
    assert_eq!(there.carry_device(&id, store.body(), &mut s.rng), Err(Error::BadKeys));
}

/// [CLI-15] 3, [HED-8], [KIT-3]: a second store of the identity gets every device of the first, carried over unchanged,
/// and the kit. Each carried device opens it with its own wrap, the kit opens it, and its name can be changed. In a
/// password identity the new store also holds `pin(R)` ([PW-5]). Reject: a name outside 1–64 characters.
#[test]
fn new_store_carries_the_devices() {
    let mut s = setup(b"second store");
    let kit_box = kit::kit_box(&[7; 32], &s.r, &s.account);
    let mut first =
        OpenStore::create(&s.account, "Personal", &s.a, "A", false, Some(kit_box), NOW, &mut s.rng).unwrap();
    first
        .add_device(&new_device(&s.b, "B"), Some(&s.a.id), NOW + 5, &mut s.rng)
        .unwrap();
    first.commit(&mut s.rng).unwrap();

    let body = first.body().clone();
    let mut second = OpenStore::create(
        &s.account,
        "Work",
        &s.a,
        &body.devices[&rootcard::encoding::base64url_encode(&s.a.id)].label,
        false,
        body.kit.map(|(k, _)| k),
        NOW + 10,
        &mut s.rng,
    )
    .unwrap();
    let b_id = rootcard::encoding::base64url_encode(&s.b.id);
    second.carry_device(&b_id, &body, &mut s.rng).unwrap();
    let head = second.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_ne!(head.store, first.head().store);
    let on_b = OpenStore::open(reparse(&head), &s.b).unwrap();
    assert_eq!(on_b.body().devices[&b_id], body.devices[&b_id]);
    assert_eq!(on_b.body().name, "Work");
    OpenStore::open_with_kit(reparse(&head), &kit::kit_secret(&[7; 32], &s.r, &s.account)).unwrap();

    second.rename("Work and side projects").unwrap();
    let renamed = second.commit(&mut s.rng).unwrap().unwrap().clone();
    assert_eq!(
        OpenStore::open(reparse(&renamed), &s.a).unwrap().body().name,
        "Work and side projects"
    );
    assert!(second.rename("").is_err());
    assert!(second.rename(&"x".repeat(65)).is_err());

    // A password identity: the carried device's `pin(R)` matches, so it is carried, and the new store holds the pin.
    let (mut rng, account, r, a, mut store, _) = password_setup(b"second store pw", "a long master password");
    let b = DeviceKeys::new_device(&r, &rng.bytes(), &account, &mut rng).unwrap();
    store
        .add_device(
            &NewDevice::of(&b, &account, "Phone", false).unwrap(),
            Some(&a.id),
            NOW,
            &mut rng,
        )
        .unwrap();
    store.commit(&mut rng).unwrap();
    let mut work = OpenStore::create(&account, "Work", &a, "Laptop", false, None, NOW, &mut rng).unwrap();
    work.carry_device(&rootcard::encoding::base64url_encode(&b.id), store.body(), &mut rng)
        .unwrap();
    let head = work.commit(&mut rng).unwrap().unwrap().clone();
    let on_b = OpenStore::open(reparse(&head), &b).unwrap();
    assert_eq!(on_b.body().seed, Some(rootpass::seed::pin(&r)));
}

/// [PW-8]–[PW-14]: a master password change. The changing device moves its own keys and the kit to the new password and
/// rotates the store key in one head; the other device still opens it with its old keys and then rekeys itself; the
/// old kit and the old password open nothing written after the change, and a new device needs the new password.
#[test]
fn password_change() {
    let mut rng = TestRandom::new(b"password change");
    let account = rootpass::account::generate(&mut rng);
    let r = *rootpass::seed::from_password("the old master password", &account).unwrap();
    let r2 = *rootpass::seed::from_password("the new master password", &account).unwrap();
    let (da, db): ([u8; 32], [u8; 32]) = (rng.bytes(), rng.bytes());
    let a = DeviceKeys::new_device(&r, &da, &account, &mut rng).unwrap();
    let b = DeviceKeys::new_device(&r, &db, &account, &mut rng).unwrap();
    let k: [u8; 32] = rng.bytes();
    let mut store = OpenStore::create(
        &account,
        "Personal",
        &a,
        "Laptop",
        false,
        Some(kit::kit_box(&k, &r, &account)),
        NOW,
        &mut rng,
    )
    .unwrap();
    store
        .add_device(
            &NewDevice::of(&b, &account, "Phone", false).unwrap(),
            Some(&a.id),
            NOW,
            &mut rng,
        )
        .unwrap();
    let rec = store.put_item(None, &login("example.com"), &mut rng).unwrap();
    let before = store.commit(&mut rng).unwrap().unwrap().clone();

    // [PW-8]: the same password twice is no change; a dirty store is committed first.
    let a2 = DeviceKeys::derive(&r2, &da, &account, a.id).unwrap();
    let k2: [u8; 32] = rng.bytes();
    let kit2 = kit::kit_box(&k2, &r2, &account);
    let same = DeviceKeys::derive(&r, &da, &account, a.id).unwrap();
    assert_eq!(
        store
            .change_password(&a, &same, &kit2, NOW, std::slice::from_ref(&rec), &mut rng)
            .err(),
        Some(Error::Rootcard(rootcard::Error::BadField))
    );
    // Keys that are not the ones listed for the device are refused.
    assert_eq!(
        store
            .change_password(&b, &a2, &kit2, NOW, std::slice::from_ref(&rec), &mut rng)
            .err(),
        Some(Error::BadKeys)
    );
    assert_eq!(
        store.change_password(&a, &a2, &kit2, NOW, &[], &mut rng).err(),
        Some(Error::Incomplete)
    );

    // [PW-10]: one head rotates the key, moves A to its new keys and the kit to the new kit, and sets the new pin.
    let recs = store
        .change_password(&a, &a2, &kit2, NOW + 1, std::slice::from_ref(&rec), &mut rng)
        .unwrap();
    let changed = store.commit(&mut rng).unwrap().unwrap().clone();
    reparse(&changed)
        .verify(&account, &before.store, Some(&before), &[])
        .unwrap();
    assert_eq!(changed.epoch, before.epoch + 1);
    let body = store.body().clone();
    assert_eq!(body.seed, Some(rootpass::seed::pin(&r2)));
    assert_eq!(body.devices[&b64(&a.id)].box_public, a2.box_public);
    assert_eq!(body.devices[&b64(&a.id)].auth_public, a2.auth_public);
    assert_eq!(body.devices[&b64(&b.id)].box_public, b.box_public);
    assert_eq!(body.kit.map(|(k, _)| k), Some(kit2));
    assert!(OpenStore::open(reparse(&changed), &a2).is_ok());
    assert!(OpenStore::open(reparse(&changed), &a).is_err());
    // B is not locked out: it opens the new epoch with its old keys and reads the re-encrypted item.
    let mut at_b = OpenStore::open(reparse(&changed), &b).unwrap();
    assert_eq!(at_b.read(&recs[0]).unwrap(), login("example.com"));
    // The new kit opens only with the new password; the old kit opens nothing of the new epoch ([KIT-4]).
    assert!(OpenStore::open_with_kit(reparse(&changed), &kit::kit_secret(&k2, &r2, &account)).is_ok());
    for (kk, rr) in [(k, r), (k, r2), (k2, r)] {
        assert!(OpenStore::open_with_kit(reparse(&changed), &kit::kit_secret(&kk, &rr, &account)).is_err());
    }
    // The old keys are no longer listed: the change cannot be made twice.
    assert_eq!(
        store.change_password(&a, &a2, &kit2, NOW, &recs, &mut rng).err(),
        Some(Error::NotEnrolled)
    );

    // [PW-11]: B learns of the change from `seed`, and only the new password rekeys it.
    assert_ne!(at_b.body().seed, Some(rootpass::seed::pin(&r)));
    let b_wrong = DeviceKeys::derive(&[9; 32], &db, &account, b.id).unwrap();
    assert_eq!(at_b.rekey(&b, &b_wrong, &mut rng), Err(Error::SeedChanged));
    let b2 = DeviceKeys::derive(&r2, &db, &account, b.id).unwrap();
    at_b.rekey(&b, &b2, &mut rng).unwrap();
    let rekeyed = at_b.commit(&mut rng).unwrap().unwrap().clone();
    reparse(&rekeyed)
        .verify(&account, &before.store, Some(&changed), &[])
        .unwrap();
    assert_eq!(rekeyed.epoch, changed.epoch);
    assert!(OpenStore::open(reparse(&rekeyed), &b2).is_ok());
    assert!(OpenStore::open(reparse(&rekeyed), &b).is_err());
    assert!(OpenStore::open(reparse(&rekeyed), &a2).is_ok());
    // Rekeying twice is no change.
    let mut again = OpenStore::open(reparse(&rekeyed), &b2).unwrap();
    assert_eq!(
        again.rekey(&b2, &b2, &mut rng),
        Err(Error::Rootcard(rootcard::Error::BadField))
    );

    // [PW-14]: a new device that typed the old password is refused; one with the new password is enrolled.
    let c_old = DeviceKeys::new_device(&r, &rng.bytes(), &account, &mut rng).unwrap();
    assert_eq!(
        again.add_device(
            &NewDevice::of(&c_old, &account, "Tablet", false).unwrap(),
            Some(&b.id),
            NOW,
            &mut rng
        ),
        Err(Error::SeedChanged)
    );
    let c = DeviceKeys::new_device(&r2, &rng.bytes(), &account, &mut rng).unwrap();
    again
        .add_device(
            &NewDevice::of(&c, &account, "Tablet", false).unwrap(),
            Some(&b.id),
            NOW,
            &mut rng,
        )
        .unwrap();

    // [PW-13]: two changes from the same head are a fork; the store keeps the first one the server accepted.
    let mut other = OpenStore::open(reparse(&before), &b).unwrap();
    let r3 = *rootpass::seed::from_password("another new master password", &account).unwrap();
    let b3 = DeviceKeys::derive(&r3, &db, &account, b.id).unwrap();
    let k3: [u8; 32] = rng.bytes();
    other
        .change_password(&b, &b3, &kit::kit_box(&k3, &r3, &account), NOW, &[rec], &mut rng)
        .unwrap();
    let lost = other.commit(&mut rng).unwrap().unwrap().clone();
    assert_eq!(
        reparse(&lost).verify(&account, &before.store, Some(&changed), &[]),
        Err(Error::Fork)
    );
    // B, whose change lost, opens the winner's head with its old keys and sees another pin than either of its own.
    let winner = OpenStore::open(reparse(&changed), &b).unwrap();
    let seed = winner.body().seed.unwrap();
    assert!(seed != rootpass::seed::pin(&r) && seed != rootpass::seed::pin(&r3));
    // A rekey to its own losing password is refused; to the winning one it is made.
    let mut winner = winner;
    assert_eq!(winner.rekey(&b, &b3, &mut rng), Err(Error::SeedChanged));
    winner.rekey(&b, &b2, &mut rng).unwrap();

    // [DEV-5]: a device whose new auth seed is unusable moves to a new id; the entry keeps its label and approver.
    let mut moved = OpenStore::open(reparse(&rekeyed), &a2).unwrap();
    let r4 = *rootpass::seed::from_password("a fourth master password", &account).unwrap();
    let a4 = DeviceKeys::new_device(&r4, &da, &account, &mut rng).unwrap();
    let all: Vec<ItemRecord> = recs.clone();
    moved
        .change_password(&a2, &a4, &kit::kit_box(&k2, &r4, &account), NOW, &all, &mut rng)
        .unwrap();
    let head = moved.commit(&mut rng).unwrap().unwrap().clone();
    let body = moved.body();
    assert!(!body.devices.contains_key(&b64(&a.id)));
    assert_eq!(body.devices[&b64(&a4.id)].label, "Laptop");
    assert!(OpenStore::open(reparse(&head), &a4).is_ok());
    assert!(OpenStore::open(reparse(&head), &b2).is_ok());
}

fn b64(b: &[u8]) -> String {
    rootcard::encoding::base64url_encode(b)
}
