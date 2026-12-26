//! What the index keeps of every stored post, for good: the answer an exact
//! resend gets, and the `id`s accepted posts were stored under. With the event
//! identities it is most of what the index takes in memory
//! (`reference/performance.md`), so host and path are kept once and not with
//! each post, and a post is two digests and its answer without the `id` that
//! answer echoes.
//!
//! SHA-256 digests stand in for the bodies and the `id`s: two that differ are
//! taken never to share one.

use std::collections::{HashMap, HashSet};

use super::Answer;
use crate::{
    content::{self, Endpoint, Prepared, Problem},
    record::{Outcome, Post},
};

type Digest = [u8; 32];

/// The stored posts by the name each was stored under.
#[derive(Default)]
pub(super) struct Posts(HashMap<String, HashMap<Endpoint, OnPath>>);

/// One host's posts on one path.
#[derive(Default)]
struct OnPath {
    /// By the exact body. An identical body is a retry whatever its
    /// envelope: looked up before the body's envelope is judged, so a retry
    /// gets the answer stored with the original even if a later kvakk would
    /// judge that envelope differently. (An accepted body fixes its `id`, so
    /// this is the contract's (host, path, `id`) retry with a byte-identical
    /// body.)
    answers: HashMap<Digest, Stored>,
    /// Of accepted posts alone, for "first copy" and `id` reuse.
    ids: HashSet<Digest>,
}

/// A stored post's answer, but for the `id` of an accepted one.
enum Stored {
    /// Boxed twice for a thin pointer: refusals are few, and the rest pay
    /// for the widest.
    Refused(Box<Box<[Problem]>>),
    /// A heartbeat, which counts nothing.
    Accepted,
    Counted {
        new: u32,
        known: u32,
    },
}

// One for every post there ever was: it grows only on purpose.
const _: () = assert!(size_of::<Stored>() == 16);

impl Posts {
    /// Takes in a committed post. The first answer to a body stands.
    pub(super) fn fold(&mut self, p: &Post) {
        // Its host's name is copied only the first time.
        if !self.0.contains_key(&p.host) {
            self.0.insert(p.host.clone(), HashMap::new());
        }
        let Some(paths) = self.0.get_mut(&p.host) else {
            return;
        };
        let on = paths.entry(p.endpoint).or_default();
        let stored = match &p.outcome {
            Outcome::Refused(problems) => Stored::Refused(Box::new(problems.as_slice().into())),
            Outcome::Accepted { id, detail, .. } => {
                on.ids.insert(content::digest(id.as_bytes()));
                detail
                    .counts()
                    .map_or(Stored::Accepted, |(new, known)| Stored::Counted {
                        new,
                        known,
                    })
            }
        };
        on.answers.entry(p.digest).or_insert(stored);
    }

    /// The answer stored for exactly `body` under the first of `names` that
    /// has it. `prepared` is what the body reads as now.
    ///
    /// An accepted post was stored under the string its body has as `id`,
    /// as written, by every kvakk there was, so the resend has it too. It is
    /// read past the envelope's rules where those now refuse the body.
    pub(super) fn retry<'a>(
        &self,
        mut names: impl Iterator<Item = &'a str>,
        endpoint: Endpoint,
        body: &[u8],
        prepared: &Prepared,
    ) -> Option<Answer> {
        let digest = content::digest(body);
        let stored =
            names.find_map(|name| self.0.get(name)?.get(&endpoint)?.answers.get(&digest))?;
        let counts = match stored {
            Stored::Refused(problems) => return Some(Answer::Refused(problems.to_vec())),
            Stored::Accepted => None,
            Stored::Counted { new, known } => Some((*new, *known)),
        };
        let id = match prepared {
            Prepared::Accepted(a) => Some(a.id.clone()),
            Prepared::Refused(_) => crate::json::parse_object(body)
                .ok()
                .and_then(|o| o.get("id")?.as_str().map(str::to_owned)),
        };
        // No accepted body lacks one; storing it again would be the worse
        // answer.
        Some(id.map_or(Answer::Unavailable, |id| Answer::Stored {
            id,
            counts,
            mail_open: Vec::new(),
        }))
    }

    /// Whether an accepted post was stored under `id` and one of `names`.
    pub(super) fn reused<'a>(
        &self,
        mut names: impl Iterator<Item = &'a str>,
        endpoint: Endpoint,
        id: &str,
    ) -> bool {
        let id = content::digest(id.as_bytes());
        names.any(|name| {
            self.0
                .get(name)
                .and_then(|paths| paths.get(&endpoint))
                .is_some_and(|on| on.ids.contains(&id))
        })
    }

    /// Drops every post stored under `name`.
    pub(super) fn purge(&mut self, name: &str) {
        self.0.remove(name);
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
