use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

/// Maximum JSON nesting depth accepted for tool arguments.
pub const MAX_DEPTH: usize = 64;

/// Maximum size of a tool-argument document. Larger payloads are refused rather
/// than inspected, so they cannot be used to starve the firewall.
pub const MAX_ARGS_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum SchemaError {
    #[error("arguments are not valid JSON: {0}")]
    InvalidJson(String),
    #[error("duplicate object key {0:?} (ambiguous arguments are rejected)")]
    DuplicateKey(String),
    #[error("arguments nested deeper than {MAX_DEPTH} levels")]
    TooDeep,
    #[error("arguments must be a JSON object")]
    NotAnObject,
    #[error("streamed arguments must be text")]
    NotText,
    #[error("arguments larger than {MAX_ARGS_BYTES} bytes")]
    TooLarge,
}

/// Tool arguments in a stable canonical form: object keys sorted, strings
/// Unicode-normalized (NFC), integers and floats rendered in one fixed way,
/// compact encoding. Two argument documents that mean the same thing always
/// produce the same bytes, and therefore the same hash.
///
/// Parsing is strict: duplicate keys (which different JSON parsers resolve
/// differently, a classic filter-bypass) are rejected, as are keys that become
/// equal after normalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct CanonicalArgs(Value);

impl CanonicalArgs {
    /// Parse and canonicalize a raw JSON argument string.
    pub fn parse(raw: &str) -> Result<Self, SchemaError> {
        if raw.len() > MAX_ARGS_BYTES {
            return Err(SchemaError::TooLarge);
        }
        // An empty string is what some providers send for "no arguments".
        let raw = if raw.trim().is_empty() { "{}" } else { raw };
        let strict: Strict = serde_json::from_str(raw).map_err(|e| classify(e.to_string()))?;
        Self::from_value(strict.0)
    }

    /// Canonicalize an already-parsed value (duplicate keys can no longer be
    /// detected at this point, so prefer [`CanonicalArgs::parse`] on raw text).
    pub fn from_value(value: Value) -> Result<Self, SchemaError> {
        if !value.is_object() {
            return Err(SchemaError::NotAnObject);
        }
        Ok(Self(canonicalize(value, 0)?))
    }

    pub fn as_value(&self) -> &Value {
        &self.0
    }

    /// Compact canonical JSON bytes (keys sorted).
    pub fn to_bytes(&self) -> Vec<u8> {
        // Serializing a `Value` cannot fail.
        serde_json::to_vec(&self.0).unwrap_or_default()
    }

    /// Hex SHA-256 of the canonical bytes. This is what approvals bind to.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(self.to_bytes()))
    }
}

fn classify(msg: String) -> SchemaError {
    if let Some(rest) = msg.strip_prefix("duplicate key:") {
        // serde error text looks like `duplicate key:"x" at line ...`
        let key = rest
            .split(" at line")
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        return SchemaError::DuplicateKey(key.to_string());
    }
    if msg.contains("recursion limit") {
        return SchemaError::TooDeep;
    }
    SchemaError::InvalidJson(msg)
}

fn canonicalize(value: Value, depth: usize) -> Result<Value, SchemaError> {
    if depth > MAX_DEPTH {
        return Err(SchemaError::TooDeep);
    }
    Ok(match value {
        Value::String(s) => Value::String(s.nfc().collect()),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| canonicalize(v, depth + 1))
                .collect::<Result<_, _>>()?,
        ),
        Value::Object(map) => {
            // BTreeMap guarantees sorted keys regardless of serde_json's
            // `preserve_order` feature being enabled somewhere in the graph.
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                let k: String = k.nfc().collect();
                if sorted.contains_key(&k) {
                    return Err(SchemaError::DuplicateKey(k));
                }
                sorted.insert(k, canonicalize(v, depth + 1)?);
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Number(n) => Value::Number(normalize_number(n)),
        other => other,
    })
}

/// Integral floats (`1.0`, `1e3`) become integers so `{"n": 1}` and
/// `{"n": 1.0}` hash identically.
fn normalize_number(n: Number) -> Number {
    if n.is_f64() {
        if let Some(f) = n.as_f64() {
            if f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e15 {
                if f >= 0.0 {
                    return Number::from(f as u64);
                }
                return Number::from(f as i64);
            }
        }
    }
    n
}

/// Parse JSON that every reader understands the same way: an object that names
/// a key twice is refused.
pub fn parse_strict(raw: &str) -> Result<Value, SchemaError> {
    let strict: Strict = serde_json::from_str(raw).map_err(|e| classify(e.to_string()))?;
    Ok(strict.0)
}

/// A JSON value whose objects reject duplicate keys while parsing.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::from(v))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
                Ok(Number::from_f64(v).map_or(Value::Null, Value::Number))
            }
            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }
            fn visit_some<D2: Deserializer<'de>>(self, d: D2) -> Result<Value, D2::Error> {
                Strict::deserialize(d).map(|s| s.0)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Value::Array(out))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut out = Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate key:\"{k}\"")));
                    }
                    let Strict(v) = map.next_value()?;
                    out.insert(k, v);
                }
                Ok(Value::Object(out))
            }
        }
        d.deserialize_any(V).map(Strict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_order_does_not_change_hash() {
        let a = CanonicalArgs::parse(r#"{"b":1,"a":[1,2],"c":{"y":1,"x":2}}"#).unwrap();
        let b = CanonicalArgs::parse(r#"{ "c": {"x":2, "y":1}, "a": [1, 2], "b": 1 }"#).unwrap();
        assert_eq!(a.hash(), b.hash());
        assert_eq!(
            String::from_utf8(a.to_bytes()).unwrap(),
            r#"{"a":[1,2],"b":1,"c":{"x":2,"y":1}}"#
        );
    }

    #[test]
    fn numbers_are_normalized() {
        let a = CanonicalArgs::parse(r#"{"n":1}"#).unwrap();
        let b = CanonicalArgs::parse(r#"{"n":1.0}"#).unwrap();
        let c = CanonicalArgs::parse(r#"{"n":1e0}"#).unwrap();
        assert_eq!(a.hash(), b.hash());
        assert_eq!(a.hash(), c.hash());
        let d = CanonicalArgs::parse(r#"{"n":1.5}"#).unwrap();
        assert_ne!(a.hash(), d.hash());
    }

    #[test]
    fn unicode_is_nfc_normalized() {
        // "é" precomposed vs "e" + combining acute.
        let a = CanonicalArgs::parse("{\"p\":\"caf\\u00e9\"}").unwrap();
        let b = CanonicalArgs::parse("{\"p\":\"cafe\\u0301\"}").unwrap();
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        let err = CanonicalArgs::parse(r#"{"path":"/tmp/ok","path":"/etc/passwd"}"#).unwrap_err();
        assert_eq!(err, SchemaError::DuplicateKey("path".into()));
    }

    #[test]
    fn keys_equal_after_normalization_are_rejected() {
        let err = CanonicalArgs::parse("{\"caf\\u00e9\":1,\"cafe\\u0301\":2}").unwrap_err();
        assert!(matches!(err, SchemaError::DuplicateKey(_)));
    }

    #[test]
    fn nested_duplicates_are_rejected() {
        let err = CanonicalArgs::parse(r#"{"a":{"k":1,"k":2}}"#).unwrap_err();
        assert!(matches!(err, SchemaError::DuplicateKey(_)));
    }

    #[test]
    fn empty_string_means_no_arguments() {
        let a = CanonicalArgs::parse("").unwrap();
        assert_eq!(a.to_bytes(), b"{}");
    }

    #[test]
    fn non_objects_and_garbage_are_rejected() {
        assert_eq!(
            CanonicalArgs::parse("[1]").unwrap_err(),
            SchemaError::NotAnObject
        );
        assert!(matches!(
            CanonicalArgs::parse("{\"a\":").unwrap_err(),
            SchemaError::InvalidJson(_)
        ));
    }

    #[test]
    fn oversized_arguments_are_rejected() {
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_ARGS_BYTES + 1));
        assert_eq!(
            CanonicalArgs::parse(&big).unwrap_err(),
            SchemaError::TooLarge
        );
    }

    #[test]
    fn excessive_depth_is_rejected() {
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        let raw = format!("{{\"a\":{deep}}}");
        assert!(CanonicalArgs::parse(&raw).is_err());
    }
}
