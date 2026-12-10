//! Strict JSON for envelopes: objects, strings and unsigned integers only.
//!
//! - A duplicate key is an error (most parsers keep the last one silently, so two readers of one
//!   file could see two intents).
//! - `null`, booleans, arrays, negative numbers and fractions are errors.
//! - An object must have exactly the keys asked for: none missing, none extra.
//! - Every field has one accepted spelling (decimal with no leading zero, lowercase hex, an
//!   address in lowercase or with a correct EIP-55 checksum).

use crate::error::{Error, Result, malformed};
use alloc::string::String;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, U256, hex};
use core::fmt;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};

pub(crate) enum Node {
    Str(String),
    Num(u64),
    Obj(Vec<(String, Node)>),
}

/// The most keys any object of an envelope has.
const MAX_KEYS: usize = 16;

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Node;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object, a string or an unsigned integer")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> core::result::Result<Node, E> {
                Ok(Node::Str(String::from(v)))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> core::result::Result<Node, E> {
                Ok(Node::Num(v))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> core::result::Result<Node, A::Error> {
                let mut out: Vec<(String, Node)> = Vec::new();
                while let Some(k) = map.next_key::<String>()? {
                    if out.len() >= MAX_KEYS {
                        return Err(serde::de::Error::custom("too many keys"));
                    }
                    if out.iter().any(|(have, _)| *have == k) {
                        return Err(serde::de::Error::custom("duplicate key"));
                    }
                    let v = map.next_value::<Node>()?;
                    out.push((k, v));
                }
                Ok(Node::Obj(out))
            }
        }
        d.deserialize_any(V)
    }
}

/// Parses `text` (at most `max` bytes) as one strict JSON object.
pub(crate) fn parse(text: &str, max: usize) -> Result<Obj> {
    if text.len() > max {
        return Err(Error::TooLong { field: "envelope", max });
    }
    match serde_json::from_str::<Node>(text) {
        Ok(Node::Obj(fields)) => Ok(Obj { name: "envelope", fields }),
        Ok(_) => malformed("envelope", "not a JSON object"),
        Err(_) => malformed("envelope", "not strict JSON (objects, strings and unsigned integers; no duplicate keys)"),
    }
}

pub(crate) struct Obj {
    name: &'static str,
    fields: Vec<(String, Node)>,
}

impl Obj {
    /// The object must have exactly `keys`.
    pub(crate) fn exactly(&self, keys: &[&str]) -> Result<()> {
        if self.fields.len() != keys.len() || !keys.iter().all(|k| self.fields.iter().any(|(have, _)| have == k)) {
            return malformed(self.name, "missing or unknown fields");
        }
        Ok(())
    }

    fn get(&self, key: &'static str) -> Result<&Node> {
        match self.fields.iter().find(|(k, _)| k == key) {
            Some((_, n)) => Ok(n),
            None => malformed(key, "missing"),
        }
    }

    pub(crate) fn str(&self, key: &'static str) -> Result<&str> {
        match self.get(key)? {
            Node::Str(s) => Ok(s),
            _ => malformed(key, "not a string"),
        }
    }

    pub(crate) fn num(&self, key: &'static str) -> Result<u64> {
        match self.get(key)? {
            Node::Num(n) => Ok(*n),
            _ => malformed(key, "not an unsigned integer"),
        }
    }

    pub(crate) fn small<T: TryFrom<u64>>(&self, key: &'static str) -> Result<T> {
        T::try_from(self.num(key)?).or(malformed(key, "out of range"))
    }

    /// Takes the nested object `key` out (each is read once).
    pub(crate) fn obj(&mut self, key: &'static str) -> Result<Obj> {
        let Some(at) = self.fields.iter().position(|(k, _)| k == key) else { return malformed(key, "missing") };
        match core::mem::replace(&mut self.fields[at].1, Node::Num(0)) {
            Node::Obj(fields) => Ok(Obj { name: key, fields }),
            _ => malformed(key, "not an object"),
        }
    }

    /// A `uint256` as decimal digits: no sign, no leading zero, at most 78 digits.
    pub(crate) fn u256(&self, key: &'static str) -> Result<U256> {
        let s = self.str(key)?;
        if s.is_empty() || s.len() > 78 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
            return malformed(key, "not a canonical decimal number");
        }
        U256::from_str_radix(s, 10).or(malformed(key, "above 2^256 - 1"))
    }

    /// `0x` and 40 hex characters: all lowercase, or with a correct EIP-55 checksum.
    pub(crate) fn address(&self, key: &'static str) -> Result<Address> {
        let s = self.str(key)?;
        let Some(body) = s.strip_prefix("0x") else { return malformed(key, "not an address") };
        if body.len() != 40 || !body.bytes().all(|b| b.is_ascii_hexdigit()) {
            return malformed(key, "not an address");
        }
        if body.bytes().any(|b| b.is_ascii_uppercase()) {
            return Address::parse_checksummed(s, None).or(malformed(key, "wrong address checksum"));
        }
        let mut out = [0u8; 20];
        hex::decode_to_slice(body, &mut out).or(malformed(key, "not an address"))?;
        Ok(Address::from(out))
    }

    /// `0x` and 64 lowercase hex characters.
    pub(crate) fn b256(&self, key: &'static str) -> Result<B256> {
        let b = lower_hex(self.str(key)?, key, 32)?;
        match <[u8; 32]>::try_from(b.as_slice()) {
            Ok(a) => Ok(B256::from(a)),
            Err(_) => malformed(key, "not 32 bytes"),
        }
    }

    /// `0x` and an even number of lowercase hex characters, at most `max` bytes.
    pub(crate) fn bytes(&self, key: &'static str, max: usize) -> Result<Bytes> {
        Ok(Bytes::from(lower_hex(self.str(key)?, key, max)?))
    }
}

fn lower_hex(s: &str, key: &'static str, max: usize) -> Result<Vec<u8>> {
    let Some(body) = s.strip_prefix("0x") else { return malformed(key, "not 0x-prefixed hex") };
    if body.len() > 2 * max {
        return Err(Error::TooLong { field: key, max });
    }
    if body.len() % 2 != 0 || !body.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return malformed(key, "not lowercase hex");
    }
    hex::decode(body).or(malformed(key, "not hex"))
}
