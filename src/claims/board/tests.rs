use super::*;
use crate::journal::Stored;

const MIN: Ticks = TICKS_PER_MINUTE;

/// A board fed through its own check and codec, as the service feeds it.
struct Ledger {
    board: Board,
    entries: Vec<Entry>,
    up: Ticks,
    at: Ticks,
}

fn k(n: u8) -> Kvakk {
    Kvakk {
        id: *b"aB3dE6gH9jK2",
        tag: [n; 8],
    }
}

fn ks(n: &[u8]) -> Kvakks {
    Kvakks::new(n.iter().map(|&n| k(n)).collect()).expect("list")
}

fn id(n: u8) -> ClaimId {
    ClaimId([n; 16])
}

fn machine(n: u8) -> Actor {
    Actor::new(&format!("nAg{n}"), &format!("ops-{n}")).expect("machine")
}

fn message(s: &str) -> Message {
    Message::new(s).expect("message")
}

fn claim(n: u8, of: &[u8]) -> Request {
    Request::Claim {
        claim: id(n),
        by: Label::parse(&format!("session-{n}")),
        kvakks: ks(of),
    }
}

fn renew(n: u8, renewals: u32) -> Request {
    Request::Renew {
        claim: id(n),
        renewals,
    }
}

fn release(n: u8, of: Option<&[u8]>) -> Request {
    Request::Release {
        claim: id(n),
        kvakks: of.map(ks),
    }
}

fn resolve(n: u8, of: &[u8], verdict: Verdict, words: &str) -> Request {
    Request::Resolve {
        claim: id(n),
        kvakks: ks(of),
        verdict,
        message: message(words),
    }
}

impl Ledger {
    /// Begun, booted, and with kvakks 1 to `n` open.
    fn new(n: u8) -> Self {
        let mut l = Self {
            board: Board::default(),
            entries: Vec::new(),
            up: 1000 * MIN,
            at: 50_000 * MIN,
        };
        l.store(Event::Begun(Begun {
            identity: [1; 16],
            from: 1,
            before: [0; 32],
        }));
        l.store(Event::Boot([1; 16]));
        l.publish(n);
        l
    }

    fn publish(&mut self, n: u8) {
        for n in 1..=n {
            assert!(
                self.board
                    .publications(&[(0, k(n))], u64::from(n), u64::from(n))
            );
        }
    }

    fn store(&mut self, event: Event) {
        let e = Entry {
            seq: self.entries.len() as u64 + 1,
            at: self.at,
            up: self.up,
            event,
        };
        let stored = e.encode(usize::MAX).expect("encode");
        assert_eq!(Entry::decode(&stored).as_ref(), Some(&e));
        self.board.check(&e).expect("check");
        self.board.fold(&e);
        self.entries.push(e);
    }

    fn reading(&self) -> Reading {
        Reading {
            at: self.at,
            up: self.up,
        }
    }

    fn ask(&mut self, who: u8, request: &Request) -> Answer {
        if let Decision::Store(event) = self.decide(who, request) {
            self.store(event);
        }
        match self.decide(who, request) {
            Decision::Answer(a) => a,
            Decision::Store(_) => panic!("a stored request decides to store again"),
        }
    }

    fn decide(&self, who: u8, request: &Request) -> Decision {
        self.board.decide(&machine(who), request, self.reading())
    }

    /// Time passes: both clocks.
    fn pass(&mut self, t: Ticks) {
        self.up += t;
        self.at += t;
    }

    /// The same history read by a new process.
    fn replayed(&self, n: u8) -> Self {
        let mut board = Board::default();
        for e in &self.entries {
            board.check(e).expect("replay");
            board.fold(e);
        }
        let mut l = Self {
            board,
            entries: self.entries.clone(),
            up: self.up,
            at: self.at,
        };
        l.publish(n);
        l
    }

    fn states(&self) -> Vec<(Kvakk, State)> {
        self.board
            .list(None, self.reading())
            .expect("list")
            .map(|l| (l.kvakk, l.state))
            .collect()
    }
}

fn holds(of: &[u8], renewals: u32, minutes: u64) -> Answer {
    Answer::Holds(Standing {
        kvakks: ks(of).0,
        renewals,
        lapses_in: minutes * crate::time::SECONDS_PER_MINUTE.unsigned_abs(),
    })
}

fn held_by(l: &Ledger, answer: &Answer) -> Vec<(Kvakk, String, Option<Label>)> {
    let Answer::Refused(why) = answer else {
        panic!("not refused: {answer:?} at {}", l.up);
    };
    why.iter()
        .map(|(k, w)| match w {
            Why::Held(h) => (*k, h.machine.clone(), h.by.clone()),
            w => panic!("{w:?}"),
        })
        .collect()
}

#[test]
fn a_claim_takes_all_or_none_and_the_loser_learns_who() {
    let mut l = Ledger::new(4);
    assert_eq!(l.ask(1, &claim(1, &[1, 2])), holds(&[1, 2], 0, 15));
    let lost = l.ask(2, &claim(2, &[2, 3]));
    assert_eq!(
        held_by(&l, &lost),
        [(k(2), "ops-1".to_owned(), Label::parse("session-1"))]
    );
    // Nothing of it was taken, nor from another session of the same machine.
    assert_eq!(l.ask(1, &claim(3, &[3])), holds(&[3], 0, 15));
    assert!(matches!(l.ask(1, &claim(4, &[1])), Answer::Refused(_)));
    // What is no alert message on the ledger is named too.
    assert_eq!(
        l.ask(2, &claim(5, &[4, 9])),
        Answer::Refused(vec![(k(9), Why::Unknown)])
    );
    assert_eq!(l.entries.len(), 4);
}

#[test]
fn a_lapsed_claim_works_until_another_takes_over_and_never_after() {
    let mut l = Ledger::new(3);
    l.ask(1, &claim(1, &[1, 2, 3]));
    l.pass(15 * MIN - 1);
    assert!(matches!(l.ask(2, &claim(2, &[1])), Answer::Refused(_)));
    l.pass(1);
    assert!(
        l.states()
            .iter()
            .all(|(_, s)| matches!(s, State::Lapsed(h) if h.machine == "ops-1"))
    );
    // Late, but nobody else came: its verdict counts.
    assert_eq!(
        l.ask(1, &resolve(1, &[3], Verdict::Harmless, "test")),
        Answer::Done
    );
    assert_eq!(l.ask(2, &claim(3, &[1])), holds(&[1], 0, 15));
    // The first keeps what was not taken and has lost what was.
    let Answer::Refused(why) = l.ask(1, &resolve(1, &[1, 2], Verdict::Fixed, "done")) else {
        panic!("a lost kvakk was resolved");
    };
    assert!(matches!(&why[..], [(q, Why::Held(h))] if *q == k(1) && h.machine == "ops-2"));
    assert_eq!(l.ask(1, &renew(1, 0)), holds(&[2], 1, 15));
    // Not even once the other has let go.
    assert_eq!(l.ask(2, &release(3, None)), Answer::Done);
    assert_eq!(
        l.ask(1, &resolve(1, &[1], Verdict::Fixed, "done")),
        Answer::Refused(vec![(k(1), Why::Free)])
    );
    let again = l.replayed(3);
    assert_eq!(again.states(), l.states());
}

#[test]
fn requests_sent_again_do_nothing_twice() {
    let mut l = Ledger::new(3);
    let first = claim(1, &[1, 2]);
    assert_eq!(l.ask(1, &first), l.ask(1, &first));
    // The same id for anything else, or by anyone else, is refused.
    assert_eq!(l.ask(1, &claim(1, &[1])), Answer::Conflict);
    assert_eq!(l.ask(2, &first), Answer::Conflict);
    l.pass(5 * MIN);
    assert_eq!(l.ask(1, &renew(1, 0)), holds(&[1, 2], 1, 15));
    // A late copy extends nothing, however late.
    l.pass(10 * MIN);
    assert_eq!(l.ask(1, &renew(1, 0)), holds(&[1, 2], 1, 5));
    assert_eq!(l.ask(1, &renew(1, 2)), Answer::Ahead);
    let done = resolve(1, &[1], Verdict::Fixed, "patched");
    assert_eq!(l.ask(1, &done), Answer::Done);
    let stored = l.entries.len();
    assert_eq!(l.ask(1, &done), Answer::Done);
    // Final: not with other words, nor for anyone else.
    assert!(matches!(
        l.ask(1, &resolve(1, &[1], Verdict::Harmless, "patched")),
        Answer::Refused(_)
    ));
    assert!(matches!(
        l.ask(2, &claim(2, &[1])),
        Answer::Refused(w) if matches!(&w[..], [(_, Why::Resolved { machine, verdict: Verdict::Fixed, .. })] if machine == "ops-1")
    ));
    assert_eq!(l.entries.len(), stored);
    assert_eq!(l.ask(1, &release(1, Some(&[1, 2]))), Answer::Done);
    assert_eq!(l.ask(1, &release(1, None)), Answer::Done);
    // Holding nothing, it never holds again, and its requests are known.
    for l in [&mut l.replayed(3), &mut l] {
        assert_eq!(l.ask(1, &first), Answer::Over);
        assert_eq!(l.ask(1, &claim(1, &[3])), Answer::Conflict);
        assert_eq!(l.ask(1, &renew(1, 1)), Answer::Over);
        assert_eq!(l.ask(1, &done), Answer::Done);
        // The id alone is not enough: the node is part of the authority.
        assert_eq!(l.ask(2, &done), Answer::NoClaim);
        assert_eq!(l.ask(2, &release(1, None)), Answer::NoClaim);
        assert_eq!(l.states(), [(k(3), State::Free), (k(2), State::Free)]);
    }
}

/// A label can spell the bytes of a kvakk's name.
#[test]
fn a_label_is_never_read_as_one_more_kvakk() {
    let spelled = Kvakk {
        id: *b"zzzzzzzzzzzz",
        tag: *b"AAAAAAAA",
    };
    let ask = |kvakks: Vec<Kvakk>, by: &str| Request::Claim {
        claim: id(1),
        by: Label::parse(by),
        kvakks: Kvakks::new(kvakks).expect("list"),
    };
    let mut l = Ledger::new(1);
    let first = ask(vec![k(1)], "zzzzzzzzzzzzAAAAAAAAx");
    assert_eq!(l.ask(1, &first), holds(&[1], 0, 15));
    assert_eq!(l.ask(1, &ask(vec![k(1), spelled], "x")), Answer::Conflict);
}

#[test]
fn a_resolution_takes_all_or_none() {
    let mut l = Ledger::new(3);
    l.ask(1, &claim(1, &[1, 2, 3]));
    let fixed = |of: &[u8]| resolve(1, of, Verdict::Fixed, "patched");
    assert_eq!(l.ask(1, &fixed(&[1])), Answer::Done);
    l.pass(15 * MIN);
    l.ask(2, &claim(2, &[3]));
    // One done before, one held, one lost: the held one is not touched.
    let Answer::Refused(why) = l.ask(1, &fixed(&[1, 2, 3])) else {
        panic!("resolved what another holds");
    };
    assert!(matches!(&why[..], [(q, Why::Held(_))] if *q == k(3)));
    assert_eq!(l.board.open(), 2);
    // Without the lost one it goes through, the one done before included.
    assert_eq!(l.ask(1, &fixed(&[1, 2])), Answer::Done);
    assert_eq!(l.board.open(), 1);
}

/// A store restored from a backup lacks some of what claims are on.
#[test]
fn a_claim_on_what_the_store_lacks_is_inert() {
    let mut l = Ledger::new(2);
    l.ask(1, &claim(1, &[1, 2]));
    let all: Vec<Kvakk> = (1_000..1_050u64)
        .map(|n| {
            let mut kvakk = k(0);
            kvakk.tag = n.to_be_bytes();
            assert!(l.board.publications(&[(0, kvakk)], n, 0));
            kvakk
        })
        .collect();
    let one = |n: u8, kvakk| Request::Claim {
        claim: id(n),
        by: None,
        kvakks: Kvakks::new(vec![kvakk]).expect("one"),
    };
    for (n, kvakk) in (100u8..).zip(&all[..LIVE - 1]) {
        assert!(matches!(l.ask(1, &one(n, *kvakk)), Answer::Holds(_)));
    }
    assert_eq!(l.ask(1, &one(99, all[LIVE - 1])), Answer::Busy(Limit::Live));
    l.pass(5 * MIN);
    // Of all these only the first kvakk is left.
    let mut l = l.replayed(1);
    assert_eq!(l.ask(1, &claim(1, &[1, 2])), holds(&[1], 0, 10));
    assert_eq!(l.ask(1, &renew(1, 0)), holds(&[1], 1, 15));
    assert_eq!(l.ask(1, &renew(100, 0)), Answer::Over);
    assert_eq!(l.ask(1, &one(100, all[0])), Answer::Over);
    // They count as live until they lapse, since the store can come back,
    // and then stand in the way of nothing.
    assert!(l.board.publications(&[(0, k(9))], 9, 9));
    assert_eq!(l.ask(1, &claim(2, &[9])), Answer::Busy(Limit::Live));
    l.pass(10 * MIN);
    assert_eq!(l.ask(1, &claim(2, &[9])), holds(&[9], 0, 15));
}

#[test]
fn authority_follows_the_node_and_not_the_name() {
    let mut l = Ledger::new(1);
    l.ask(1, &claim(1, &[1]));
    let renamed = Actor::new("nAg1", "renamed").expect("machine");
    let namesake = Actor::new("nAg2", "ops-1").expect("machine");
    assert!(Actor::new("nAg1", "ops one").is_none());
    let of = |who: &Actor| l.board.decide(who, &renew(1, 0), l.reading());
    assert!(matches!(of(&renamed), Decision::Answer(Answer::Holds(_))));
    assert!(matches!(of(&namesake), Decision::Answer(Answer::NoClaim)));
}

#[test]
fn a_claim_ends_a_day_after_its_grant_however_often_renewed() {
    let mut l = Ledger::new(2);
    l.ask(1, &claim(1, &[1, 2]));
    let mut n = 0;
    while l.up + 10 * MIN < l.entries[2].up + LIFE {
        l.pass(10 * MIN);
        assert!(matches!(l.ask(1, &renew(1, n)), Answer::Holds(_)));
        n += 1;
    }
    // The last renewal reaches no further than the day.
    l.pass(10 * MIN - 1);
    assert!(matches!(
        l.ask(1, &renew(1, n)),
        Answer::Holds(Standing { lapses_in: 1, .. })
    ));
    l.pass(1);
    assert_eq!(l.ask(1, &renew(1, n + 1)), Answer::Ended);
    assert_eq!(
        l.ask(1, &resolve(1, &[1], Verdict::Fixed, "late")),
        Answer::Ended
    );
    assert!(l.states().iter().all(|(_, s)| *s == State::Free));
    assert_eq!(l.ask(2, &claim(2, &[1])), holds(&[1], 0, 15));
    // To others too: nobody holds it, though nobody has taken it over.
    assert_eq!(
        l.ask(2, &resolve(2, &[2], Verdict::Fixed, "x")),
        Answer::Refused(vec![(k(2), Why::Free)])
    );
    assert_eq!(l.ask(1, &release(1, None)), Answer::Done);
}

#[test]
fn no_wall_clock_step_moves_a_claim() {
    let mut l = Ledger::new(1);
    l.ask(1, &claim(1, &[1]));
    for step in [-600 * MIN, 9000 * MIN] {
        l.at += step;
        assert!(matches!(l.ask(2, &claim(2, &[1])), Answer::Refused(_)));
        assert!(matches!(
            l.replayed(1).ask(2, &claim(2, &[1])),
            Answer::Refused(_)
        ));
    }
    l.pass(15 * MIN);
    l.at -= 900 * MIN;
    assert!(matches!(
        l.replayed(1).ask(2, &claim(2, &[1])),
        Answer::Holds(_)
    ));
    assert!(matches!(l.ask(2, &claim(2, &[1])), Answer::Holds(_)));
}

#[test]
fn across_a_boot_the_wall_clock_counts_but_never_less_than_the_new_boot() {
    let boot = |l: &mut Ledger, down: Ticks, up: Ticks| {
        l.at += down;
        l.up = up;
        l.store(Event::Boot([2; 16]));
    };
    // Four minutes away: eleven left, and they stay however the clock goes.
    let mut l = Ledger::new(1);
    l.ask(1, &claim(1, &[1]));
    boot(&mut l, 4 * MIN, MIN);
    l.at += 500 * MIN;
    assert_eq!(l.replayed(1).ask(1, &claim(1, &[1])), holds(&[1], 0, 11));
    // A clock set back across the boot: still at least the new boot's time.
    let mut l = Ledger::new(1);
    l.ask(1, &claim(1, &[1]));
    boot(&mut l, -90 * MIN, 6 * MIN);
    assert_eq!(l.ask(1, &claim(1, &[1])), holds(&[1], 0, 9));
    boot_twice_is_refused(&l);
}

fn boot_twice_is_refused(l: &Ledger) {
    let e = Entry {
        seq: 9,
        at: l.at,
        up: l.up,
        event: Event::Boot([2; 16]),
    };
    assert!(l.board.check(&e).is_err());
}

#[test]
fn a_machine_can_claim_only_so_much() {
    let publish = |l: &mut Ledger, n: usize| -> Vec<Kvakk> {
        (0..n)
            .map(|i| {
                let mut kvakk = k(0);
                kvakk.tag[..8].copy_from_slice(&(1_000 + i as u64).to_be_bytes());
                assert!(l.board.publications(&[(0, kvakk)], 1_000 + i as u64, 0));
                kvakk
            })
            .collect()
    };
    let ask = |l: &mut Ledger, who: u8, n: u8, of: &[Kvakk]| {
        let request = Request::Claim {
            claim: id(n),
            by: None,
            kvakks: Kvakks::new(of.to_vec()).expect("list"),
        };
        l.ask(who, &request)
    };
    // Kvakks in a day, released at once or not.
    let mut l = Ledger::new(0);
    let all = publish(&mut l, BUDGET + 1);
    for (n, of) in (1u8..).zip(all[..BUDGET].chunks(PER_CLAIM_TEST)) {
        assert!(matches!(ask(&mut l, 1, n, of), Answer::Holds(_)));
        assert_eq!(l.ask(1, &release(n, None)), Answer::Done);
    }
    assert_eq!(
        ask(&mut l, 1, 90, &all[BUDGET..]),
        Answer::Busy(Limit::Budget)
    );
    assert!(matches!(
        ask(&mut l, 2, 91, &all[BUDGET..]),
        Answer::Holds(_)
    ));
    l.ask(2, &release(91, None));
    l.pass(LIFE);
    assert!(matches!(
        ask(&mut l, 1, 90, &all[BUDGET..]),
        Answer::Holds(_)
    ));

    // Claims at once: a lapsed one is none, and coming back counts.
    let mut l = Ledger::new(0);
    let all = publish(&mut l, LIVE + 1);
    for (n, kvakk) in (1u8..).zip(&all[..LIVE]) {
        assert!(matches!(ask(&mut l, 1, n, &[*kvakk]), Answer::Holds(_)));
    }
    assert_eq!(ask(&mut l, 1, 90, &all[LIVE..]), Answer::Busy(Limit::Live));
    l.pass(15 * MIN);
    for n in 2..=50 {
        assert!(matches!(l.ask(1, &renew(n, 0)), Answer::Holds(_)));
    }
    assert!(matches!(ask(&mut l, 1, 90, &all[LIVE..]), Answer::Holds(_)));
    assert_eq!(l.ask(1, &renew(1, 0)), Answer::Busy(Limit::Live));
}

const PER_CLAIM_TEST: usize = super::super::PER_CLAIM;

#[test]
fn replay_refuses_entries_that_do_not_fit_each_other() {
    let mut l = Ledger::new(4);
    l.ask(1, &claim(1, &[1, 2]));
    l.ask(1, &resolve(1, &[2], Verdict::Fixed, "x"));
    let grant = |n: u8, of: &[u8], from: Vec<ClaimId>| {
        Event::Granted(Box::new(Granted {
            actor: machine(2),
            claim: id(n),
            by: None,
            kvakks: ks(of),
            from,
        }))
    };
    let check = |l: &Ledger, event: Event| {
        l.board.check(&Entry {
            seq: 9,
            at: l.at,
            up: l.up,
            event,
        })
    };
    for (event, why) in [
        (grant(2, &[1], Vec::new()), "another claim holds"),
        (grant(2, &[3], vec![id(1)]), "another claim holds"),
        (grant(2, &[2], Vec::new()), "resolved"),
        (grant(1, &[3], Vec::new()), "granted twice"),
        (
            Event::Released {
                claim: id(1),
                kvakks: ks(&[2]),
            },
            "does not hold",
        ),
        (
            Event::Renewed {
                claim: id(1),
                renewals: 2,
            },
            "out of order",
        ),
        (
            Event::Renewed {
                claim: id(7),
                renewals: 1,
            },
            "holds nothing",
        ),
        (
            Event::Begun(Begun {
                identity: [1; 16],
                from: 1,
                before: [0; 32],
            }),
            "begun twice",
        ),
    ] {
        let refused = check(&l, event).expect_err(why);
        assert!(refused.contains(why), "{refused}");
    }
    // A takeover that names whom it took from passes, whenever it was: that
    // the claim had lapsed was decided once.
    assert!(check(&l, grant(2, &[1], vec![id(1)])).is_ok());
    // A kvakk the store no longer makes does not stop a journal.
    assert!(check(&l, grant(3, &[200], Vec::new())).is_ok());
    l.up -= 1;
    assert!(check(&l, grant(2, &[3], Vec::new())).is_err());
}

#[test]
fn the_list_is_newest_first_and_goes_on_from_a_resolved_row() {
    let mut l = Ledger::new(5);
    l.ask(1, &claim(1, &[2, 4]));
    let order = |l: &Ledger, before: Option<Kvakk>| -> Vec<Kvakk> {
        l.board
            .list(before.as_ref(), l.reading())
            .expect("known")
            .map(|r| r.kvakk)
            .collect()
    };
    assert_eq!(order(&l, None), [k(5), k(4), k(3), k(2), k(1)]);
    let claimed: Vec<bool> = l
        .states()
        .iter()
        .map(|(_, s)| matches!(s, State::Claimed(_)))
        .collect();
    assert_eq!(claimed, [false, true, false, true, false]);
    l.ask(1, &resolve(1, &[4], Verdict::Escalated, "told the owner"));
    assert_eq!(order(&l, Some(k(4))), [k(3), k(2), k(1)]);
    assert_eq!(l.board.open(), 4);
    assert!(l.board.list(Some(&k(99)), l.reading()).is_none());
}

/// A claim made when one could name more is released whole all the same.
#[test]
fn a_release_lets_go_of_however_many_are_held() {
    let mut l = Ledger::new(0);
    let all: Vec<(usize, Kvakk)> = (0..PER_CLAIM_TEST + 20)
        .map(|n| {
            let mut kvakk = k(0);
            kvakk.tag = (n as u64).to_be_bytes();
            (n, kvakk)
        })
        .collect();
    assert!(l.board.publications(&all, 1, 0));
    l.store(Event::Granted(Box::new(Granted {
        actor: machine(1),
        claim: id(1),
        by: None,
        kvakks: Kvakks::of(all.iter().map(|&(_, k)| k).collect()).expect("list"),
        from: Vec::new(),
    })));
    assert_eq!(l.ask(1, &release(1, None)), Answer::Done);
    assert!(l.states().iter().all(|(_, s)| *s == State::Free));
}

/// A frame's names are taken in all or not at all.
#[test]
fn a_name_there_twice_takes_nothing_in() {
    let mut l = Ledger::new(1);
    assert!(!l.board.publications(&[(0, k(2)), (1, k(2))], 5, 0));
    assert!(!l.board.publications(&[(0, k(3)), (1, k(1))], 5, 0));
    assert_eq!(l.board.open(), 1);
    assert!(l.board.publications(&[(0, k(2)), (1, k(3))], 5, 0));
}

/// A host whose time since boot goes back within a boot is as one booted
/// again, but for the time it says it has run, which was counted before.
#[test]
fn time_since_boot_going_back_starts_again_from_there() {
    let mut l = Ledger::new(2);
    l.ask(1, &claim(1, &[1]));
    l.at += 4 * MIN;
    l.up -= 300 * MIN;
    assert!(l.board.went_back(l.reading()));
    l.store(Event::Boot([1; 16]));
    assert!(!l.board.went_back(l.reading()));
    assert_eq!(l.ask(1, &claim(1, &[1])), holds(&[1], 0, 11));
    // The wall clock went back too: no time has passed, and time goes on.
    l.at -= 500 * MIN;
    l.up -= 300 * MIN;
    l.store(Event::Boot([1; 16]));
    assert_eq!(l.ask(1, &claim(1, &[1])), holds(&[1], 0, 11));
    l.pass(11 * MIN);
    assert_eq!(l.ask(2, &claim(2, &[1])), holds(&[1], 0, 15));
    assert_eq!(l.replayed(2).states(), l.states());
}
