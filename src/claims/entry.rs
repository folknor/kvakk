//! What the claims journal holds, and its binary encoding, built as the
//! store's is ([`crate::record`]): a format byte, little-endian integers,
//! strings with a `u32` length, codes appended and never reused, 0 reserved.
//!
//! An entry holds decisions, never their reasons: a takeover names the
//! claims it took from, so replay does not judge again whether they had
//! lapsed. Decoding asks for the structure alone, never for what a request
//! may hold today ([`super::PER_CLAIM`], a label's or a message's length):
//! so limits, spellings and terms can change, either way, without making a
//! journal unreadable. Whoever shows what was stored escapes it.

use super::{Actor, ClaimId, Kvakk, Kvakks, Label, Message, Verdict};
use crate::{
    journal::Stored,
    record::{Dec, Enc, stored_codes},
    time::Ticks,
};

const VERSION: u8 = 1;

stored_codes! {
enum Tag: u8, inventory TAGS, cfg(test) {
    Begun = 1,
    Boot = 2,
    Granted = 3,
    Renewed = 4,
    Released = 5,
    Resolved = 6,
}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) seq: u64,
    /// kvakk's clock, for people to read: nothing is decided by it but the
    /// time across a boot of kvakk's host.
    pub(super) at: Ticks,
    /// That host's time since boot, which no clock step moves.
    pub(super) up: Ticks,
    pub(super) event: Event,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Event {
    /// The first entry, once: from which store frame on alerts are on the
    /// ledger, and what the store held before it.
    Begun(Begun),
    /// The host's boot the entries after it were made in, by its id.
    /// Stored before anything else in a new one.
    Boot([u8; 16]),
    Granted(Box<Granted>),
    Renewed {
        claim: ClaimId,
        /// The claim's renewals with this one.
        renewals: u32,
    },
    Released {
        claim: ClaimId,
        kvakks: Kvakks,
    },
    Resolved {
        claim: ClaimId,
        kvakks: Kvakks,
        verdict: Verdict,
        message: Message,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Begun {
    /// The store's publication identity.
    pub(super) identity: [u8; 16],
    /// The first store sequence number on the ledger.
    pub(super) from: u64,
    /// [`super::service`]'s fingerprint of every store frame before it.
    pub(super) before: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Granted {
    pub(super) actor: Actor,
    pub(super) claim: ClaimId,
    pub(super) by: Option<Label>,
    pub(super) kvakks: Kvakks,
    /// The lapsed claims that held any of them until now, each once, in
    /// order.
    pub(super) from: Vec<ClaimId>,
}

impl Stored for Entry {
    const JOURNAL: &'static str = "claims";
    const REWRITE_LAST: bool = true;

    fn seq(&self) -> u64 {
        self.seq
    }

    fn arrival(&self) -> Ticks {
        self.at
    }

    fn kind(&self) -> &'static str {
        match self.event {
            Event::Begun(_) => "claims begun",
            Event::Boot(_) => "boot",
            Event::Granted(_) => "claim",
            Event::Renewed { .. } => "renewal",
            Event::Released { .. } => "release",
            Event::Resolved { .. } => "resolution",
        }
    }

    fn encode(&self, limit: usize) -> Option<Vec<u8>> {
        let mut e = Enc::new(limit);
        e.u8(VERSION);
        e.u64(self.seq);
        e.i64(self.at);
        e.i64(self.up);
        match &self.event {
            Event::Begun(b) => {
                e.u8(Tag::Begun.code());
                e.bytes(&b.identity);
                e.u64(b.from);
                e.bytes(&b.before);
            }
            Event::Boot(id) => {
                e.u8(Tag::Boot.code());
                e.bytes(id);
            }
            Event::Granted(g) => {
                e.u8(Tag::Granted.code());
                e.str(&g.actor.node);
                e.str(&g.actor.name);
                e.bytes(&g.claim.0);
                e.opt_str(g.by.as_ref().map(Label::as_str));
                kvakks(&mut e, &g.kvakks);
                e.len(g.from.len());
                for c in &g.from {
                    e.bytes(&c.0);
                }
            }
            Event::Renewed { claim, renewals } => {
                e.u8(Tag::Renewed.code());
                e.bytes(&claim.0);
                e.u32(*renewals);
            }
            Event::Released { claim, kvakks: k } => {
                e.u8(Tag::Released.code());
                e.bytes(&claim.0);
                kvakks(&mut e, k);
            }
            Event::Resolved {
                claim,
                kvakks: k,
                verdict,
                message,
            } => {
                e.u8(Tag::Resolved.code());
                e.bytes(&claim.0);
                kvakks(&mut e, k);
                e.u8(verdict.code());
                e.str(&message.0);
            }
        }
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut d = Dec(bytes);
        if d.u8()? != VERSION {
            return None;
        }
        let (seq, at, up) = (d.u64()?, d.i64()?, d.i64()?);
        let event = match Tag::from_code(d.u8()?)? {
            Tag::Begun => Event::Begun(Begun {
                identity: array(&mut d)?,
                from: d.u64().filter(|&n| n > 0)?,
                before: array(&mut d)?,
            }),
            Tag::Boot => Event::Boot(array(&mut d)?),
            Tag::Granted => Event::Granted(Box::new(granted(&mut d)?)),
            Tag::Renewed => Event::Renewed {
                claim: ClaimId(array(&mut d)?),
                renewals: d.u32().filter(|&n| n > 0)?,
            },
            Tag::Released => Event::Released {
                claim: ClaimId(array(&mut d)?),
                kvakks: decode_kvakks(&mut d)?,
            },
            Tag::Resolved => Event::Resolved {
                claim: ClaimId(array(&mut d)?),
                kvakks: decode_kvakks(&mut d)?,
                verdict: Verdict::from_code(d.u8()?)?,
                message: Message(filled(&mut d)?),
            },
        };
        (d.0.is_empty() && up >= 0).then_some(Self { seq, at, up, event })
    }
}

fn kvakks(e: &mut Enc, k: &Kvakks) {
    e.len(k.0.len());
    for k in k.iter() {
        e.bytes(&k.id);
        e.bytes(&k.tag);
    }
}

fn array<const N: usize>(d: &mut Dec<'_>) -> Option<[u8; N]> {
    d.take(N)?.try_into().ok()
}

/// A string that is there; what else it holds was for its request to be
/// judged by.
fn filled(d: &mut Dec<'_>) -> Option<String> {
    d.str().filter(|s| !s.is_empty())
}

/// A list as [`Kvakks`] keeps it: any other order is not one kvakk wrote.
fn decode_kvakks(d: &mut Dec<'_>) -> Option<Kvakks> {
    let n = d.u32()?;
    let list: Vec<Kvakk> = (0..n)
        .map(|_| {
            let id: [u8; crate::publish::ID_LEN] = array(d)?;
            let tag = array(d)?;
            id.iter()
                .all(u8::is_ascii_alphanumeric)
                .then_some(Kvakk { id, tag })
        })
        .collect::<Option<_>>()?;
    let kept = Kvakks::of(list.clone())?;
    (kept.0 == list).then_some(kept)
}

fn granted(d: &mut Dec<'_>) -> Option<Granted> {
    let actor = Actor {
        node: filled(d)?,
        name: filled(d)?,
    };
    let claim = ClaimId(array(d)?);
    let by = match d.opt_str()? {
        Some(s) => Some(Label((!s.is_empty()).then_some(s)?)),
        None => None,
    };
    let kvakks = decode_kvakks(d)?;
    let n = d.u32()?;
    let from: Vec<ClaimId> = (0..n)
        .map(|_| array(d).map(ClaimId))
        .collect::<Option<_>>()?;
    from.windows(2).all(|w| w[0] < w[1]).then_some(Granted {
        actor,
        claim,
        by,
        kvakks,
        from,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kvakk(n: u8) -> Kvakk {
        Kvakk {
            id: *b"aB3dE6gH9jK2",
            tag: [n; 8],
        }
    }

    fn entry(event: Event) -> Entry {
        Entry {
            seq: 7,
            at: -3,
            up: 11,
            event,
        }
    }

    fn list(n: &[u8]) -> Kvakks {
        Kvakks::new(n.iter().map(|&n| kvakk(n)).collect()).expect("list")
    }

    fn every() -> Vec<Event> {
        let claim = ClaimId([9; 16]);
        vec![
            Event::Begun(Begun {
                identity: [1; 16],
                from: 5,
                before: [2; 32],
            }),
            Event::Boot([3; 16]),
            Event::Granted(Box::new(Granted {
                actor: Actor {
                    node: "nAg1CNTRL".to_owned(),
                    name: "Ops".to_owned(),
                },
                claim,
                by: Label::parse("triage-1"),
                kvakks: list(&[1, 2]),
                from: vec![ClaimId([4; 16]), ClaimId([5; 16])],
            })),
            Event::Renewed { claim, renewals: 1 },
            Event::Released {
                claim,
                kvakks: list(&[2]),
            },
            Event::Resolved {
                claim,
                kvakks: list(&[1]),
                verdict: Verdict::Fixed,
                message: Message::new("Patched,\nrebooted").expect("message"),
            },
        ]
    }

    /// The layout and every code, fixed: a journal in use holds them.
    #[test]
    fn entries_round_trip_under_fixed_codes() {
        let tags: Vec<u8> = every()
            .into_iter()
            .map(|event| {
                let e = entry(event);
                let bytes = e.encode(usize::MAX).expect("encode");
                assert_eq!(Entry::decode(&bytes), Some(e));
                // No prefix of an entry, and nothing after one, is one.
                for cut in 0..bytes.len() {
                    assert_eq!(Entry::decode(&bytes[..cut]), None);
                }
                let mut longer = bytes.clone();
                longer.push(0);
                assert_eq!(Entry::decode(&longer), None);
                assert_eq!(bytes[0], 1);
                bytes[25]
            })
            .collect();
        assert_eq!(tags, [1, 2, 3, 4, 5, 6]);
        // Every layout, byte for byte.
        let all: Vec<u8> = every()
            .into_iter()
            .flat_map(|e| entry(e).encode(usize::MAX).expect("encode"))
            .collect();
        let digest: String = crate::content::digest(&all)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            "6d77ace927eafba907973dd3662748dc8c152fce7937205d5189f44f967f7d53"
        );
        assert_eq!(TAGS.len(), tags.len());
        assert_eq!(
            super::super::VERDICTS
                .iter()
                .map(|v| (v.code(), v.wire()))
                .collect::<Vec<_>>(),
            [(1, "harmless"), (2, "fixed"), (3, "escalated")]
        );
        assert_eq!(Tag::from_code(0), None);
        let bytes = entry(Event::Renewed {
            claim: ClaimId([9; 16]),
            renewals: 2,
        })
        .encode(usize::MAX)
        .expect("encode");
        let mut want = vec![1];
        want.extend_from_slice(&7u64.to_le_bytes());
        want.extend_from_slice(&(-3i64).to_le_bytes());
        want.extend_from_slice(&11i64.to_le_bytes());
        want.push(4);
        want.extend_from_slice(&[9; 16]);
        want.extend_from_slice(&2u32.to_le_bytes());
        assert_eq!(bytes, want);
    }

    #[test]
    fn only_what_kvakk_writes_decodes() {
        let encoded = |event| entry(event).encode(usize::MAX).expect("encode");
        let claim = ClaimId([9; 16]);
        for bad in [
            Event::Renewed { claim, renewals: 0 },
            Event::Released {
                claim,
                kvakks: Kvakks(vec![kvakk(2), kvakk(1)]),
            },
            Event::Released {
                claim,
                kvakks: Kvakks(vec![kvakk(1), kvakk(1)]),
            },
            Event::Released {
                claim,
                kvakks: Kvakks(Vec::new()),
            },
            Event::Resolved {
                claim,
                kvakks: list(&[1]),
                verdict: Verdict::Fixed,
                message: Message(String::new()),
            },
        ] {
            assert_eq!(Entry::decode(&encoded(bad)), None);
        }
    }

    /// What today's requests may not hold still reads, so that a limit can
    /// be lowered, or raised and kvakk then gone back to an older one.
    #[test]
    fn no_limit_of_a_request_is_one_of_the_journal() {
        let claim = ClaimId([9; 16]);
        let many: Vec<Kvakk> = (0..1000u64)
            .map(|n| Kvakk {
                id: *b"aB3dE6gH9jK2",
                tag: n.to_be_bytes(),
            })
            .collect();
        let many = Kvakks::of(many).expect("list");
        assert!(Kvakks::new(many.0.clone()).is_none());
        for event in [
            Event::Granted(Box::new(Granted {
                actor: Actor {
                    node: "n-old id".to_owned(),
                    name: "a name with spaces".repeat(9),
                },
                claim,
                by: Some(Label("john.doe ".repeat(20))),
                kvakks: many.clone(),
                from: Vec::new(),
            })),
            Event::Resolved {
                claim,
                kvakks: many,
                verdict: Verdict::Fixed,
                message: Message("\u{0}x".repeat(9000)),
            },
        ] {
            let e = entry(event);
            assert_eq!(
                Entry::decode(&e.encode(usize::MAX).expect("encode")),
                Some(e)
            );
        }
    }

    #[test]
    fn wire_spellings_are_exact() {
        let k = kvakk(0xa5);
        assert_eq!(k.to_string(), "aB3dE6gH9jK2-a5a5a5a5a5a5a5a5");
        assert_eq!(Kvakk::parse(&k.to_string()), Some(k));
        for bad in [
            "aB3dE6gH9jK2",
            "aB3dE6gH9jK2-A5a5a5a5a5a5a5a5",
            "aB3dE6gH9jK2-a5a5a5a5a5a5a5",
            "aB3dE6gH9j_2-a5a5a5a5a5a5a5a5",
            "aB3dE6gH9jK-a5a5a5a5a5a5a5a5",
        ] {
            assert_eq!(Kvakk::parse(bad), None, "{bad}");
        }
        assert!(ClaimId::parse(&"0f".repeat(16)).is_some());
        assert!(ClaimId::parse(&"0F".repeat(16)).is_none());
        assert!(ClaimId::parse("0f").is_none());
        assert_eq!(format!("{:?}", ClaimId([1; 16])), "ClaimId");
        assert!(Label::parse("a b").is_none());
        assert_eq!(Verdict::parse("fixed"), Some(Verdict::Fixed));
        assert_eq!(Verdict::parse("Fixed"), None);
        assert!(Kvakks::new(vec![k, k]).is_none());
        let many = |n: u8| Kvakks::new((0..n).map(kvakk).collect());
        assert!(many(100).is_some());
        assert!(many(101).is_none());
    }
}
