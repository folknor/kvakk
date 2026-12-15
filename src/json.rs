//! Strict JSON for post bodies: one JSON object, with no member name twice in
//! any object at any depth (the sender contract, "The answers", step 3), so
//! two parsers can never read different `host` or `id` values out of one
//! body. Names are compared decoded, so `host` spelled with a JSON escape
//! collides with `host` spelled plainly. Trailing input is refused.
//!
//! Two passes over the bytes: one that only checks member names, then
//! `serde_json`'s own parse into a [`Value`]. Two limits of serde_json's are
//! the contract's too (step 3): a number beyond what an `f64` holds
//! (`1e400`) is refused, and so is nesting of 128 or more arrays and
//! objects, the body's own object counted. An integer too large for 64 bits
//! is still JSON (it reads as a float). `arbitrary_precision` would lift the
//! first limit but cannot be used: under it serde_json cannot tell a number
//! from a wire object whose member is named `$serde_json::private::Number`,
//! so a sender could post `{"$serde_json::private::Number": "0"}` and have
//! it read as the integer 0.

use std::fmt;

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value};

/// Parses `bytes` as one JSON object. The refusal body uses fixed text
/// because deserializer diagnostics can include data from the request.
pub(crate) fn parse_object(bytes: &[u8]) -> Result<Map<String, Value>, &'static str> {
    let invalid = "the body is not valid JSON under kvakk's input rules";
    let mut de = serde_json::Deserializer::from_slice(bytes);
    Checked::deserialize(&mut de).map_err(|_| invalid)?;
    de.end().map_err(|_| invalid)?;
    // Keep validation separate from Value construction: Value's map visitor
    // would collapse duplicate names, while Checked rejects decoded repeats
    // at every depth. The second pass builds the owned values used by ingest;
    // a one-pass Value visitor would reimplement serde_json's value builder.
    // Both passes are bounded by the contract's 1 MiB body limit.
    match serde_json::from_slice(bytes).map_err(|_| invalid)? {
        Value::Object(map) => Ok(map),
        _ => Err("the body is not a JSON object"),
    }
}

/// A value whose objects, at every depth, name each member once.
struct Checked;

impl<'de> Deserialize<'de> for Checked {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CheckVisitor)
    }
}

struct CheckVisitor;

impl<'de> Visitor<'de> for CheckVisitor {
    type Value = Checked;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_str<E>(self, _: &str) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_unit<E>(self) -> Result<Checked, E> {
        Ok(Checked)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Checked, A::Error> {
        while seq.next_element::<Checked>()?.is_some() {}
        Ok(Checked)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Checked, A::Error> {
        let mut names = std::collections::HashSet::new();
        while let Some(name) = access.next_key::<String>()? {
            if !names.insert(name) {
                return Err(de::Error::custom(
                    "a member name appears twice in one object",
                ));
            }
            access.next_value::<Checked>()?;
        }
        Ok(Checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_an_object() {
        let m = parse_object(br#"{"host":"qa","a":[1,{"b":null}],"n":-2.5}"#).expect("object");
        assert_eq!(m.get("host"), Some(&Value::String("qa".to_owned())));
    }

    #[test]
    fn number_limits() {
        let m = parse_object(br#"{"id":5,"big":123456789012345678901234567890}"#).expect("object");
        assert_eq!(m.get("id").and_then(Value::as_u64), Some(5));
        assert_eq!(m.get("big").and_then(Value::as_u64), None);
        assert!(parse_object(br#"{"future":1e400}"#).is_err());
        let fake =
            parse_object(br#"{"queue":{"$serde_json::private::Number":"0"}}"#).expect("object");
        assert!(fake.get("queue").is_some_and(Value::is_object));
    }

    #[test]
    fn nesting_limit_counts_the_body() {
        let nested = |n: usize| format!("{{\"a\":{}1{}}}", "[".repeat(n - 1), "]".repeat(n - 1));
        assert!(parse_object(nested(127).as_bytes()).is_ok());
        assert!(parse_object(nested(128).as_bytes()).is_err());
    }

    #[test]
    fn refuses_duplicates_at_any_depth_and_escaped() {
        assert_eq!(
            parse_object(br#"{"host":"a","host":"b"}"#),
            Err("the body is not valid JSON under kvakk's input rules")
        );
        assert!(parse_object(br#"{"x":[{"y":1,"y":2}]}"#).is_err());
        let escaped = format!("{{\"host\":\"a\",\"{}u0068ost\":\"b\"}}", '\\');
        assert!(parse_object(escaped.as_bytes()).is_err());
    }

    #[test]
    fn refuses_non_objects_and_trailing_input() {
        assert!(parse_object(b"[]").is_err());
        assert!(parse_object(b"\"x\"").is_err());
        assert!(parse_object(b"{} {}").is_err());
        assert!(parse_object(b"{").is_err());
        assert!(parse_object(b"\xff").is_err());
    }
}
