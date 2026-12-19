//! Decrypted values that overwrite themselves ([IMP-1]).

use rootcard::json::Value;
use zeroize::Zeroize;

/// Overwrite every string in `v`, member values included, and leave `v` empty ([IMP-1]). Member names are not
/// secret and are dropped as they are.
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => {
            for x in a.iter_mut() {
                wipe(x);
            }
            a.clear();
        }
        Value::Object(m) => {
            let names: Vec<String> = m.keys().map(String::from).collect();
            for name in names {
                if let Some(mut x) = m.remove(&name) {
                    wipe(&mut x);
                }
            }
        }
        Value::Int(i) => *i = 0,
        Value::Bool(b) => *b = false,
    }
}

/// A decrypted item (or other plaintext JSON) that is wiped when dropped ([IMP-1]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plain(Value);

impl Plain {
    /// Take ownership of `v`, so that it is wiped when this is dropped.
    pub fn new(v: Value) -> Self {
        Plain(v)
    }

    /// The value, as canonical JSON in a buffer that is wiped when dropped.
    pub fn canonical(&self) -> zeroize::Zeroizing<Vec<u8>> {
        zeroize::Zeroizing::new(rootcard::json::canonical(&self.0))
    }
}

impl core::ops::Deref for Plain {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

impl PartialEq<Value> for Plain {
    fn eq(&self, other: &Value) -> bool {
        &self.0 == other
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rootcard::json::{Map, parse_json};

    /// [IMP-1]: every string and number is overwritten, nested ones too.
    #[test]
    fn wipe_clears_everything() {
        let mut v = parse_json(br#"{"a":"secret","b":[{"c":"x","d":5},true],"e":{"f":"y"}}"#).unwrap();
        wipe(&mut v);
        assert_eq!(v, Value::Object(Map::new()));
        let mut s = Value::String("pw".into());
        wipe(&mut s);
        assert_eq!(s, Value::String(String::new()));
    }

    #[test]
    fn plain_compares_and_derefs() {
        let p = Plain::new(Value::String("x".into()));
        assert_eq!(p, Value::String("x".into()));
        assert_eq!(&*p, &Value::String("x".into()));
        assert_eq!(&p.canonical()[..], b"\"x\"");
    }
}
