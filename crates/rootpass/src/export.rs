//! Export files ([EXP-1]).

use crate::error::{Error, Result};
use crate::head::{EpochRecord, Head};
use crate::item::ItemRecord;
use crate::schema;
use rootcard::json::{Map, Value, canonical_map};

/// The largest export file ([LIM-1]).
pub const EXPORT_LIMIT: usize = 64 * 1024 * 1024;

/// One store in an export: its newest head, the epoch records after epoch 1 ([ROT-4]) and its item records.
pub struct ExportedStore {
    /// The newest head.
    pub head: Head,
    /// Epoch records 2 … `head.epoch − 1` (the head carries its own).
    pub epochs: Vec<EpochRecord>,
    /// The item records the head lists.
    pub items: Vec<ItemRecord>,
}

/// Build an export file ([EXP-1]).
pub fn build(account: &str, created: i64, stores: &[ExportedStore]) -> Vec<u8> {
    let stores: Vec<Value> = stores
        .iter()
        .map(|s| {
            let epochs: Vec<Value> = s.epochs.iter().map(epoch_to_value).collect();
            let items: Vec<Value> = s.items.iter().map(|i| i.to_map().into()).collect();
            Map::new()
                .with("head", s.head.to_map())
                .with("epochs", epochs)
                .with("items", items)
                .into()
        })
        .collect();
    canonical_map(
        &Map::new()
            .with("v", 1i64)
            .with("kind", "rootpass-export")
            .with("account", account)
            .with("created", created)
            .with("stores", stores),
    )
}

fn epoch_to_value(r: &EpochRecord) -> Value {
    Map::new()
        .with("epoch", schema::int(r.epoch))
        .with("key", schema::ed(&r.key))
        .with("prev_key", schema::ed(&r.rotation.prev_key))
        .with("from", schema::b64(&r.rotation.from))
        .with("sig", schema::b64(&r.rotation.sig))
        .into()
}

fn epoch_from_value(v: &Value) -> Result<EpochRecord> {
    use rootcard::keys::KeyType::Ed25519;
    let m = schema::obj(v)?;
    schema::members(m, &["epoch", "key", "prev_key", "from", "sig"], &[])?;
    Ok(EpochRecord {
        epoch: schema::counter(m, "epoch")?,
        key: schema::key(m, "key", Ed25519)?,
        rotation: crate::head::Rotation {
            prev_key: schema::key(m, "prev_key", Ed25519)?,
            from: schema::bytes(m, "from")?,
            sig: schema::bytes(m, "sig")?,
        },
    })
}

/// Parse an export file for `account` ([EXP-1]). Heads are parsed, not verified: the caller verifies each against
/// what it holds ([HED-3]). → `too_large`, `bad_json`, `bad_field`, `account_mismatch`, and the codes of
/// [`Head::from_value`] and [`ItemRecord::from_value`]
pub fn parse(bytes: &[u8], account: &str) -> Result<(i64, Vec<ExportedStore>)> {
    let v = rootcard::json::parse_limited(bytes, EXPORT_LIMIT)?;
    let m = schema::obj(&v)?;
    schema::version(m)?;
    schema::members(m, &["v", "kind", "account", "created", "stores"], &[])?;
    if schema::string(m, "kind")? != "rootpass-export" {
        return Err(Error::BAD_FIELD);
    }
    if schema::account(m, "account")? != account {
        return Err(Error::Rootcard(rootcard::Error::AccountMismatch));
    }
    let created = schema::time(m, "created")?;
    let mut out = Vec::new();
    for s in schema::array(m, "stores")? {
        let s = schema::obj(s)?;
        schema::members(s, &["head", "epochs", "items"], &[])?;
        let head = Head::from_value(schema::get(s, "head")?)?;
        if head.account != account {
            return Err(Error::Rootcard(rootcard::Error::AccountMismatch));
        }
        let epochs = schema::array(s, "epochs")?
            .iter()
            .map(epoch_from_value)
            .collect::<Result<_>>()?;
        let items = schema::array(s, "items")?
            .iter()
            .map(ItemRecord::from_value)
            .collect::<Result<_>>()?;
        out.push(ExportedStore { head, epochs, items });
    }
    Ok((created, out))
}
