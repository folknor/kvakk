//! A stored post's body: its bytes, and what they say, parsed when something
//! first asks. Deciding a post, checking it, taking it into the index and
//! rendering its alerts, and replay in its turn, so all read one tree, and a
//! post that nothing asks about is never parsed. The bytes are the body: they
//! alone are stored, compared and hashed.
//!
//! Ingest has the tree already and does not hand it over: it can be many times
//! the size of its bytes, and several posts wait for the writer at once, which
//! holds the tree of one at a time.

use std::{fmt, sync::OnceLock};

use serde_json::{Map, Value};

/// See the module.
pub(crate) struct Body {
    bytes: Vec<u8>,
    object: OnceLock<Option<Map<String, Value>>>,
}

impl Body {
    /// The body as an object, none if it is not one. Ingest stored nothing
    /// [`crate::json::parse_object`] refuses, so member names are not checked again.
    pub(crate) fn object(&self) -> Option<&Map<String, Value>> {
        let parse = || match serde_json::from_slice(&self.bytes) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        };
        self.object.get_or_init(parse).as_ref()
    }

    /// Its `events`, as posted; none if it lists none.
    pub(crate) fn events(&self) -> &[Value] {
        self.object()
            .and_then(|o| o.get("events"))
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
}

impl From<Vec<u8>> for Body {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            object: OnceLock::new(),
        }
    }
}

impl std::ops::Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl PartialEq for Body {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Body {}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.bytes.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Missing evidence reads the same whether the body has no list, one
    /// that is none, or is no object.
    #[test]
    fn a_body_is_its_bytes_and_lists_what_it_lists() {
        let body = |text: &str| Body::from(text.as_bytes().to_vec());
        let listed = body(r#"{"events":[1,{}]}"#);
        let unread = body(r#"{"events":[1,{}]}"#);
        assert_eq!(listed.events().len(), 2);
        assert_eq!(listed, unread);
        assert_ne!(listed, body(r#"{"events":[1, {}]}"#));
        for (text, object) in [
            ("{}", true),
            (r#"{"events":{}}"#, true),
            ("[]", false),
            ("x", false),
        ] {
            let body = body(text);
            assert_eq!(body.object().is_some(), object, "{text}");
            assert!(body.events().is_empty(), "{text}");
        }
    }
}
