use std::{path::Path, sync::atomic::AtomicI64};

use super::*;
use crate::{
    claims::{ClaimId, Kvakks, Label, Message, State, Verdict, Why},
    data::{DataFile, in_dir},
    journal::{
        Journal,
        tests::{Recovery, dir, fail_recovery, written},
    },
    record::{Dedup, Evidence, Silence},
    rules::Class,
    time::{TICKS_PER_MINUTE, Ticks},
};

/// A store written directly, and claims following it.
struct Bench {
    dir: PathBuf,
    store: Journal,
    /// Time since boot and boot number.
    up: Arc<AtomicI64>,
    boot: u8,
}

fn frame(seq: u64, record: Record) -> Frame {
    Frame {
        seq,
        arrival: 1_000 * TICKS_PER_MINUTE,
        record,
        dedup: Dedup::default(),
    }
}

fn silence(host: &str) -> Record {
    Record::Silence(Silence {
        host: host.to_owned(),
        class: Class::Server,
        since: 0,
        heard: true,
        started: 0,
        evidence: Evidence::default(),
    })
}

fn open_store(d: &Path) -> Journal {
    Journal::open(&in_dir(d, DataFile::Store), |_| Ok(())).expect("store")
}

impl Bench {
    fn new(name: &str) -> Self {
        let dir = dir(name);
        let mut b = Self {
            store: open_store(&dir),
            dir,
            up: Arc::new(AtomicI64::new(100 * TICKS_PER_MINUTE)),
            boot: 1,
        };
        b.put(Record::Identity([7; 16]));
        b
    }

    fn put(&mut self, record: Record) {
        let f = frame(self.store.next_seq(), record);
        self.store.append(&f).expect("append");
    }

    fn setup(&self) -> Setup {
        Setup {
            journal: in_dir(&self.dir, DataFile::Claims),
            store: in_dir(&self.dir, DataFile::Store),
            synced: self.store.synced(),
            from: self.store.next_seq(),
            names: HashMap::from([("qa".to_owned(), "QA".to_owned())]),
        }
    }

    fn start(&self) -> Service {
        let up = Arc::clone(&self.up);
        let boot = [self.boot; 16];
        let mut s = Service::with_host(
            self.setup(),
            Box::new(move || {
                let up = up.load(Ordering::Relaxed);
                Ok(Reading { at: up, up })
            }),
            Box::new(move || Ok(boot)),
        );
        s.reserve = 0;
        s.retry = Duration::ZERO;
        s.serve(|_, _| Ok(()));
        s
    }

    fn pass(&self, t: Ticks) {
        self.up.fetch_add(t, Ordering::Relaxed);
    }
}

fn who(n: u8) -> Actor {
    Actor::new(&format!("nAg{n}"), &format!("ops-{n}")).expect("machine")
}

fn claim(n: u8, of: &[Kvakk]) -> Request {
    Request::Claim {
        claim: ClaimId([n; 16]),
        by: Label::parse(&format!("s{n}")),
        kvakks: Kvakks::new(of.to_vec()).expect("list"),
    }
}

fn resolve(n: u8, of: &[Kvakk]) -> Request {
    Request::Resolve {
        claim: ClaimId([n; 16]),
        kvakks: Kvakks::new(of.to_vec()).expect("list"),
        verdict: Verdict::Harmless,
        message: Message::new("a test").expect("message"),
    }
}

fn page(s: &mut Service, before: Option<Kvakk>) -> Page {
    match s.list(before) {
        Listing::Page(p) => p,
        other => panic!("{other:?}"),
    }
}

fn open(s: &mut Service) -> Vec<Kvakk> {
    page(s, None).rows.iter().map(|r| r.kvakk).collect()
}

fn entries(b: &Bench) -> Vec<Entry> {
    let mut v = Vec::new();
    drop(
        Framed::open(&in_dir(&b.dir, DataFile::Claims), |e: Entry| {
            v.push(e);
            Ok(())
        })
        .expect("claims"),
    );
    v
}

/// The kvakk listed just before `k`, to start a page at `k`.
fn before_of(all: &[Kvakk], k: Kvakk) -> Option<Kvakk> {
    let at = all.iter().position(|q| *q == k)?;
    at.checked_sub(1).map(|at| all[at])
}

/// The owner's rule: however close together two machines ask, exactly one
/// holds a kvakk, the other learns who, and so it stays after a restart.
/// Every round lets two threads go at once on lists that share one kvakk.
#[test]
fn of_two_at_once_exactly_one_wins() {
    const ROUNDS: usize = 40;
    let mut b = Bench::new("claims-race");
    let from = b.setup();
    for _ in 0..3 * ROUNDS {
        b.put(silence("qa"));
    }
    let handle = spawn(from).expect("spawn");
    let rt = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    };
    let until = Instant::now() + RETRY;
    let mut all = Vec::new();
    let mut before = None;
    loop {
        let Some(Listing::Page(p)) = rt().block_on(handle.list(before, until)) else {
            panic!("no page");
        };
        all.extend(p.rows.iter().map(|r| r.kvakk));
        before = all.last().copied();
        if !p.more {
            break;
        }
    }
    assert_eq!(all.len(), 3 * ROUNDS);
    let id = |round: usize, side: u8| {
        let mut id = [side; 16];
        id[..8].copy_from_slice(&(round as u64).to_le_bytes());
        ClaimId(id)
    };
    let mut won = Vec::new();
    for (round, three) in all.chunks(3).enumerate() {
        let gate = std::sync::Barrier::new(2);
        let ask = |side: u8, of: [Kvakk; 2]| {
            let (handle, gate) = (handle.clone(), &gate);
            move || {
                let request = Request::Claim {
                    claim: id(round, side),
                    by: None,
                    kvakks: Kvakks::new(of.to_vec()).expect("list"),
                };
                let rt = rt();
                gate.wait();
                rt.block_on(handle.ask(who(side), request, until))
                    .expect("in time")
            }
        };
        let (one, two) = std::thread::scope(|s| {
            let one = s.spawn(ask(1, [three[0], three[1]]));
            let two = s.spawn(ask(2, [three[1], three[2]]));
            (one.join().expect("one"), two.join().expect("two"))
        });
        let (winner, lost) = match (&one, &two) {
            (Answer::Holds(s), Answer::Refused(r)) if s.kvakks.len() == 2 => (1u8, r),
            (Answer::Refused(r), Answer::Holds(s)) if s.kvakks.len() == 2 => (2, r),
            both => panic!("round {round}: {both:?}"),
        };
        assert!(
            matches!(&lost[..], [(k, Why::Held(h))] if *k == three[1] && h.machine == format!("ops-{winner}")),
            "{lost:?}"
        );
        won.push((three[1], winner));
        // All or none: what only the loser asked for is free.
        let left = if winner == 1 { three[2] } else { three[0] };
        let Some(Listing::Page(p)) = rt().block_on(handle.list(before_of(&all, left), until))
        else {
            panic!("no page");
        };
        assert_eq!((p.rows[0].kvakk, &p.rows[0].state), (left, &State::Free));
    }
    assert_eq!(won.len(), ROUNDS);
    drop(handle);
    // A new process holds the same: the winner again, for every one.
    let mut s = Service::new(b.setup());
    for (kvakk, winner) in &won {
        let Answer::Refused(why) = s.ask(&who(3), &claim(3, &[*kvakk])) else {
            panic!("a held kvakk was granted");
        };
        assert!(
            matches!(&why[..], [(_, Why::Held(h))] if h.machine == format!("ops-{winner}")),
            "{why:?}"
        );
    }
    drop(s);
    // And the journal holds one grant for each shared kvakk.
    let granted = entries(&b);
    for (kvakk, winner) in won {
        let holders: Vec<&str> = granted
            .iter()
            .filter_map(|e| match &e.event {
                Event::Granted(g) if g.kvakks.iter().any(|k| *k == kvakk) => {
                    Some(g.actor.name.as_str())
                }
                _ => None,
            })
            .collect();
        assert_eq!(holders, [format!("ops-{winner}")]);
    }
}

/// Room in the queue that comes only as the wait ends is not used: the
/// machine has been told that nothing is known, and may have moved on.
#[tokio::test(start_paused = true)]
async fn nothing_is_asked_once_the_wait_has_ended() {
    let (handle, mut rx) = Handle::stand_in();
    let until = Instant::now() + Duration::from_secs(13);
    let mut waiting: Vec<_> = (0..QUEUE)
        .map(|_| Box::pin(handle.list(None, until)))
        .collect();
    for list in &mut waiting {
        assert!(pends(list).await);
    }
    let mut late = Box::pin(handle.ask(who(1), claim(1, &[KVAKK]), until));
    assert!(pends(&mut late).await);
    tokio::time::advance(Duration::from_secs(13)).await;
    drop(rx.try_recv().expect("the first"));
    assert_eq!(late.await, None);
    let left = std::iter::from_fn(|| rx.try_recv().ok());
    assert_eq!(
        left.map(|c| matches!(c, Command::List { .. }))
            .collect::<Vec<_>>(),
        [true; QUEUE - 1]
    );
}

/// Polls `f` once: whether it still waits.
async fn pends<T>(f: &mut std::pin::Pin<Box<impl Future<Output = T>>>) -> bool {
    std::future::poll_fn(|cx| std::task::Poll::Ready(f.as_mut().poll(cx).is_pending())).await
}

const KVAKK: Kvakk = Kvakk {
    id: *b"cDW7KRTryIis",
    tag: [1; TAG],
};

/// The sender's half of an answer whose asker has gone.
fn gone<T>() -> oneshot::Sender<T> {
    let (reply, _) = oneshot::channel();
    reply
}

/// A list nobody waits for any more is not made; a change still is.
#[test]
fn only_a_list_is_dropped_with_its_asker() {
    let mut b = Bench::new("claims-gone");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    // How often the clocks are read, once for each thing the thread does
    // and more.
    let reads = |s: &mut Service| {
        let reads = Arc::new(AtomicI64::new(0));
        let (up, seen) = (Arc::clone(&b.up), Arc::clone(&reads));
        s.clocks = Box::new(move || {
            seen.fetch_add(1, Ordering::Relaxed);
            let up = up.load(Ordering::Relaxed);
            Ok(Reading { at: up, up })
        });
        reads
    };
    let run = |mut s: Service, command: Option<Command>| {
        let seen = reads(&mut s);
        let (tx, rx) = mpsc::channel(QUEUE);
        if let Some(command) = command {
            tx.try_send(command).expect("queued");
        }
        drop(tx);
        s.run(rx);
        seen.load(Ordering::Relaxed)
    };
    let idle = run(s, None);
    let list = |reply| Command::List {
        before: None,
        reply,
    };
    let (reply, kept) = oneshot::channel();
    assert!(run(b.start(), Some(list(reply))) > idle);
    drop(kept);
    assert_eq!(run(b.start(), Some(list(gone()))), idle);
    let change = Command::Ask {
        asked: Box::new((who(1), claim(1, &all))),
        reply: gone(),
    };
    run(b.start(), Some(change));
    assert!(matches!(
        &entries(&b).last().expect("an entry").event,
        Event::Granted(_)
    ));
}

#[test]
fn claims_and_resolutions_survive_a_restart() {
    let mut b = Bench::new("claims-restart");
    b.put(silence("before"));
    let mut s = b.start();
    // Only what came after the ledger began is on it.
    assert!(open(&mut s).is_empty());
    for _ in 0..3 {
        b.put(silence("qa"));
    }
    let all = open(&mut s);
    assert_eq!(all.len(), 3);
    assert!(matches!(
        s.ask(&who(1), &claim(1, &all[..2])),
        Answer::Holds(_)
    ));
    assert_eq!(s.ask(&who(1), &resolve(1, &all[..1])), Answer::Done);
    let before = page(&mut s, None);
    assert_eq!(before.open, 2);
    assert_eq!(before.rows[0].publication.title, "QA: critical");
    assert!(matches!(before.rows[0].state, State::Claimed(_)));
    assert_eq!(before.rows[1].state, State::Free);
    drop(s);

    // A deploy: the same boot, the same state, what was held still held.
    let mut s = b.start();
    assert_eq!(page(&mut s, None), before);
    let Answer::Refused(why) = s.ask(&who(2), &claim(2, &all[..2])) else {
        panic!("held and resolved kvakks were granted");
    };
    assert!(why.iter().any(|(_, w)| matches!(w, Why::Resolved { .. })));
    assert!(why.iter().any(|(_, w)| matches!(w, Why::Held(_))));
    // Every request sent again across it gets what it got.
    assert_eq!(s.ask(&who(1), &resolve(1, &all[..1])), Answer::Done);
    assert!(matches!(
        s.ask(&who(1), &claim(1, &all[..2])),
        Answer::Holds(_)
    ));
    drop(s);

    // The machine boots, later than the claim lasts.
    b.boot = 2;
    b.pass(20 * TICKS_PER_MINUTE);
    let mut s = b.start();
    assert!(matches!(
        s.ask(&who(2), &claim(2, &all[1..2])),
        Answer::Holds(_)
    ));
    assert!(matches!(
        s.ask(&who(1), &resolve(1, &all[1..2])),
        Answer::Refused(_)
    ));
    drop(s);
    let kinds: Vec<&str> = entries(&b)
        .iter()
        .map(crate::journal::Stored::kind)
        .collect();
    assert_eq!(
        kinds,
        [
            "claims begun",
            "boot",
            "claim",
            "resolution",
            "boot",
            "claim"
        ]
    );
}

#[test]
fn a_store_put_back_never_closes_another_alert() {
    let mut b = Bench::new("claims-restored");
    let mut s = b.start();
    b.put(silence("qa"));
    let backup = std::fs::read(in_dir(&b.dir, DataFile::Store)).expect("read");
    b.put(silence("qa"));
    let was = open(&mut s);
    s.ask(&who(1), &claim(1, &was[..1]));
    assert_eq!(s.ask(&who(1), &resolve(1, &was[..1])), Answer::Done);
    drop(s);
    // Restored to before the resolved alert, then another alert takes its
    // sequence number and so its message id.
    std::fs::write(in_dir(&b.dir, DataFile::Store), &backup).expect("restore");
    b.store = open_store(&b.dir);
    let mut other = frame(b.store.next_seq(), silence("qa"));
    other.arrival += 1;
    b.store.append(&other).expect("append");
    let mut s = b.start();
    let now = open(&mut s);
    assert_eq!(now.len(), 2);
    assert_eq!(now[0].id(), was[0].id());
    assert_ne!(now[0], was[0]);
    // A machine that read the old one cannot claim the new one with it.
    assert_eq!(
        s.ask(&who(1), &claim(2, &was[..1])),
        Answer::Refused(vec![(was[0], Why::Unknown)])
    );
}

#[test]
fn a_ledger_refuses_a_store_without_the_history_it_began_on() {
    let mut b = Bench::new("claims-history");
    let backup = std::fs::read(in_dir(&b.dir, DataFile::Store)).expect("read");
    b.put(silence("qa"));
    drop(b.start());
    // Shorter than where the ledger began, then as long but another.
    std::fs::write(in_dir(&b.dir, DataFile::Store), &backup).expect("restore");
    b.store = open_store(&b.dir);
    assert_eq!(b.start().list(None), Listing::Unavailable);
    b.put(silence("other"));
    b.put(silence("other"));
    assert_eq!(b.start().list(None), Listing::Unavailable);
    // Moved away, a new one begins.
    std::fs::remove_file(in_dir(&b.dir, DataFile::Claims)).expect("remove");
    let mut s = b.start();
    assert!(open(&mut s).is_empty());
    b.put(silence("other"));
    assert_eq!(open(&mut s).len(), 1);
}

#[test]
fn no_room_and_a_broken_journal_refuse_for_now() {
    let mut b = Bench::new("claims-faults");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    // The reserve, then the write itself; reading goes on.
    s.reserve = u64::MAX;
    assert_eq!(s.ask(&who(1), &claim(1, &all)), Answer::Unavailable);
    assert_eq!(open(&mut s), all);
    s.reserve = 0;
    let refuse = |s: &mut Service, errno| {
        s.running.as_mut().expect("running").journal.refuse_next = Some(errno);
    };
    refuse(&mut s, libc::ENOSPC);
    assert_eq!(s.ask(&who(1), &claim(1, &all)), Answer::Unavailable);
    assert!(matches!(s.ask(&who(1), &claim(1, &all)), Answer::Holds(_)));
    b.put(silence("qa"));
    assert_eq!(open(&mut s).len(), 2);
    assert_eq!(s.ask(&who(1), &resolve(1, &all)), Answer::Done);
    drop(s);
    // The other outcome of a write nobody could tell: it was stored whole,
    // and the next start knows it.
    let last = open(&mut b.start())[0];
    let mut journal =
        Framed::open(&in_dir(&b.dir, DataFile::Claims), |_: Entry| Ok(())).expect("claims");
    let Request::Claim {
        claim: id,
        by,
        kvakks,
    } = claim(5, &[last])
    else {
        panic!("a claim");
    };
    let up = b.up.load(Ordering::Relaxed);
    let entry = Entry {
        seq: journal.next_seq(),
        at: up,
        up,
        event: Event::Granted(Box::new(crate::claims::entry::Granted {
            actor: who(1),
            claim: id,
            by,
            kvakks,
            from: Vec::new(),
        })),
    };
    journal.append(&entry).expect("append");
    drop(journal);
    let mut s = b.start();
    assert!(matches!(
        s.ask(&who(2), &claim(6, &[last])),
        Answer::Refused(_)
    ));
    assert!(matches!(
        s.ask(&who(1), &claim(5, &[last])),
        Answer::Holds(_)
    ));
    let last_open = last;
    drop(s);
    // Damage: the same, and nothing is cut or written.
    let path = in_dir(&b.dir, DataFile::Claims);
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[14] ^= 1;
    std::fs::write(&path, &bytes).expect("write");
    let mut s = b.start();
    assert_eq!(s.list(None), Listing::Unavailable);
    assert_eq!(std::fs::read(&path).expect("read"), bytes);
    // Not looked at again at every request, but it is once repaired.
    bytes[14] ^= 1;
    std::fs::write(&path, &bytes).expect("write");
    let last = s.next_try;
    s.next_try = Some(Instant::now() + RETRY);
    assert_eq!(s.list(None), Listing::Unavailable);
    s.next_try = last;
    assert_eq!(open(&mut s), [last_open]);
}

/// The day of a claim can end while its renewal is synced: stored, and so
/// answered as done.
#[test]
fn a_renewal_stored_as_its_day_ends_is_answered_as_stored() {
    let mut b = Bench::new("claims-day-end");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    s.ask(&who(1), &claim(1, &all));
    b.pass(crate::claims::board::LIFE - TICKS_PER_MINUTE);
    // Each reading from here on is 25 seconds after the last: two before
    // the decision, one after it is stored.
    let up = Arc::clone(&b.up);
    s.clocks = Box::new(move || {
        let up =
            up.fetch_add(TICKS_PER_MINUTE * 5 / 12, Ordering::Relaxed) + TICKS_PER_MINUTE * 5 / 12;
        Ok(Reading { at: up, up })
    });
    let renew = Request::Renew {
        claim: ClaimId([1; 16]),
        renewals: 0,
    };
    let Answer::Holds(standing) = s.ask(&who(1), &renew) else {
        panic!("a stored renewal was refused");
    };
    assert_eq!((standing.renewals, standing.lapses_in), (1, 0));
    assert_eq!(s.ask(&who(1), &renew), Answer::Ended);
}

#[test]
fn a_new_ledger_that_finds_no_room_begins_where_it_started() {
    let mut b = Bench::new("claims-begin");
    let mut s = Service::with_host(
        b.setup(),
        Box::new(|| Ok(Reading { at: 1, up: 1 })),
        Box::new(|| Ok([1; 16])),
    );
    s.reserve = u64::MAX;
    s.retry = Duration::ZERO;
    s.serve(|_, _| Ok(()));
    assert!(!in_dir(&b.dir, DataFile::Claims).exists());
    b.put(silence("qa"));
    assert_eq!(s.list(None), Listing::Unavailable);
    // Another reason after the first is the one kept, and so logged.
    let first = s.paused.clone().expect("paused");
    s.reserve = 0;
    s.boot = Box::new(|| Err("no boot id".to_owned()));
    assert_eq!(s.list(None), Listing::Unavailable);
    assert_ne!(s.paused, Some(first));
    s.boot = Box::new(|| Ok([1; 16]));
    assert_eq!(open(&mut s).len(), 1);
    assert_eq!(s.paused, None);
}

#[test]
fn a_long_list_comes_in_pages() {
    let mut b = Bench::new("claims-pages");
    let mut s = b.start();
    for _ in 0..ROWS + 3 {
        b.put(silence("qa"));
    }
    let first = page(&mut s, None);
    assert_eq!(
        (first.rows.len(), first.more, first.open),
        (ROWS, true, ROWS + 3)
    );
    let last = first.rows[ROWS - 1].kvakk;
    // What arrives meanwhile does not move the pages after it.
    b.put(silence("qa"));
    let rest = page(&mut s, Some(last));
    assert_eq!((rest.rows.len(), rest.more), (3, false));
    // Fewer where the rows are large, and always one.
    s.page_bytes = 1;
    let one = page(&mut s, Some(last));
    assert_eq!((one.rows.len(), one.more), (1, true));
    assert_eq!(one.rows[0].kvakk, rest.rows[0].kvakk);
    let mut unknown = last;
    unknown.tag = [0; TAG];
    assert_eq!(s.list(Some(unknown)), Listing::NoCursor);
}

/// A frame as a store holds it: one post of ten events, nine unrecognised
/// and, sixth, a logon.
const STORED: &str = "\
CwIAAAAAAAAAAKDOz+PZPwABAgAAAHFhAXM0XrdAFjv+Dsoi15G0lbqppkpXYjroCNISp0tebeHLAgEAAABnAAAAAAABCgAA\
AAH1A1I0KWot6xR591D3gfWCoaNyREQqBokrx2fRL6yu4QYAAQAAAEMBAAAAUAEAAAAAAAAAAVXeN35cepBxWPfy1ZG1wn1f\
gRvvCFxGFSZWnD0HGZULBgABAAAAQwEAAABQAgAAAAAAAAABbPP9ZNLmQl5gLMfGKfpmJFrJ26dJkn1oenI5leoFgBsGAAEA\
AABDAQAAAFADAAAAAAAAAAHMo8U/ECD7MSS5So3luDxa+cSsuYDX1prfKxMAl983vwYAAQAAAEMBAAAAUAQAAAAAAAAAAXKV\
/0GgcuMLYGUcUAPMxSiiIUEMqXJQ+kuMzvUGMtLABgABAAAAQwEAAABQBQAAAAAAAAABrFEk4hTgl5kqPvhyraaF5U80yYs3\
tU5di65MTUI/hDkHAAgAAABTZWN1cml0eSMAAABNaWNyb3NvZnQtV2luZG93cy1TZWN1cml0eS1BdWRpdGluZxASAAAAAAAA\
AQmACuUtWU9/c/hRtPyYU97V7+oTO2b0eGgDvHZBhSeZBgABAAAAQwEAAABQBwAAAAAAAAABlZXmjoRR5NRlxGBkyBSvUf3R\
UeQw0rce+zVTjyznRN4GAAEAAABDAQAAAFAIAAAAAAAAAAEDjZvZm1pKgTQ4HrhE6cNDYD9rUXI/7xo3PNPz9k8gMwYAAQAA\
AEMBAAAAUAkAAAAAAAAAAfEOm7LHaowNp0iXc2I1/WDzUfBYTcBPddYvDgKCIxpNBgABAAAAQwEAAABQCgAAAAAAAADzBAAA\
eyJpZCI6ImciLCJob3N0IjoicWEiLCJzZW50IjoiMjAyNi0xMi0xNFQxMjowMDowMFoiLCJzZW5kZXIiOiJzIiwiZXZlbnRz\
IjpbeyJjaGFubmVsIjoiQyIsInByb3ZpZGVyIjoiUCIsImlkIjoxLCJyZWNvcmQiOjEsInRpbWUiOiIyMDI2LTEyLTE0VDEy\
OjAwOjAwWiIsImxldmVsIjo0LCJmaWVsZHMiOltdfSx7ImNoYW5uZWwiOiJDIiwicHJvdmlkZXIiOiJQIiwiaWQiOjIsInJl\
Y29yZCI6MiwidGltZSI6IjIwMjYtMTItMTRUMTI6MDA6MDBaIiwibGV2ZWwiOjQsImZpZWxkcyI6W119LHsiY2hhbm5lbCI6\
IkMiLCJwcm92aWRlciI6IlAiLCJpZCI6MywicmVjb3JkIjozLCJ0aW1lIjoiMjAyNi0xMi0xNFQxMjowMDowMFoiLCJsZXZl\
bCI6NCwiZmllbGRzIjpbXX0seyJjaGFubmVsIjoiQyIsInByb3ZpZGVyIjoiUCIsImlkIjo0LCJyZWNvcmQiOjQsInRpbWUi\
OiIyMDI2LTEyLTE0VDEyOjAwOjAwWiIsImxldmVsIjo0LCJmaWVsZHMiOltdfSx7ImNoYW5uZWwiOiJDIiwicHJvdmlkZXIi\
OiJQIiwiaWQiOjUsInJlY29yZCI6NSwidGltZSI6IjIwMjYtMTItMTRUMTI6MDA6MDBaIiwibGV2ZWwiOjQsImZpZWxkcyI6\
W119LHsiY2hhbm5lbCI6IlNlY3VyaXR5IiwicHJvdmlkZXIiOiJNaWNyb3NvZnQtV2luZG93cy1TZWN1cml0eS1BdWRpdGlu\
ZyIsImlkIjo0NjI0LCJyZWNvcmQiOjYsInRpbWUiOiIyMDI2LTEyLTE0VDEyOjAwOjAwWiIsImxldmVsIjowLCJmaWVsZHMi\
OltbIlRhcmdldFVzZXJTaWQiLCJTLTEtNS0yMS0xLTItMy01MDAiXSxbIlRhcmdldFVzZXJOYW1lIiwiYWRtIl0sWyJUYXJn\
ZXREb21haW5OYW1lIiwiTEFCIl0sWyJMb2dvblR5cGUiLCIxMCJdLFsiSXBBZGRyZXNzIiwiMTkyLjAuMi45Il1dfSx7ImNo\
YW5uZWwiOiJDIiwicHJvdmlkZXIiOiJQIiwiaWQiOjcsInJlY29yZCI6NywidGltZSI6IjIwMjYtMTItMTRUMTI6MDA6MDBa\
IiwibGV2ZWwiOjQsImZpZWxkcyI6W119LHsiY2hhbm5lbCI6IkMiLCJwcm92aWRlciI6IlAiLCJpZCI6OCwicmVjb3JkIjo4\
LCJ0aW1lIjoiMjAyNi0xMi0xNFQxMjowMDowMFoiLCJsZXZlbCI6NCwiZmllbGRzIjpbXX0seyJjaGFubmVsIjoiQyIsInBy\
b3ZpZGVyIjoiUCIsImlkIjo5LCJyZWNvcmQiOjksInRpbWUiOiIyMDI2LTEyLTE0VDEyOjAwOjAwWiIsImxldmVsIjo0LCJm\
aWVsZHMiOltdfSx7ImNoYW5uZWwiOiJDIiwicHJvdmlkZXIiOiJQIiwiaWQiOjEwLCJyZWNvcmQiOjEwLCJ0aW1lIjoiMjAy\
Ni0xMi0xNFQxMjowMDowMFoiLCJsZXZlbCI6NCwiZmllbGRzIjpbXX1dfQkAAAABAgAAAHFhAQYBAAAAQwEAAABQAQAAAAAA\
AAAAAQAIkzHs2T8AAAAAAAECAAAAcWEBBgEAAABDAQAAAFACAAAAAAAAAAABAAiTMezZPwAAAAAAAQIAAABxYQEGAQAAAEMB\
AAAAUAMAAAAAAAAAAAEACJMx7Nk/AAAAAAABAgAAAHFhAQYBAAAAQwEAAABQBAAAAAAAAAAAAQAIkzHs2T8AAAAAAAECAAAA\
cWEBBgEAAABDAQAAAFAFAAAAAAAAAAABAAiTMezZPwAAAAAAAQIAAABxYQEGAQAAAEMBAAAAUAcAAAAAAAAAAAEACJMx7Nk/\
AAAAAAABAgAAAHFhAQYBAAAAQwEAAABQCAAAAAAAAAAAAQAIkzHs2T8AAAAAAAECAAAAcWEBBgEAAABDAQAAAFAJAAAAAAAA\
AAABAAiTMezZPwAAAAAAAQIAAABxYQEGAQAAAEMBAAAAUAoAAAAAAAAAAAEACJMx7Nk/AAAAAAAAAAAAAAAAAAAAAAA=";

/// What a stored frame's kvakks are named, and which alerts each holds, is
/// for good: claims name them and the phone knows their ids. This frame is
/// bytes, so whatever kvakk comes to decide or word otherwise for new posts
/// must still read the same from it.
#[test]
fn a_stored_frame_keeps_its_kvakks() {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(STORED)
        .expect("base64");
    let stored = Frame::decode(&bytes).expect("an old frame still decodes");
    assert_eq!(stored.encode(usize::MAX).as_ref(), Some(&bytes));
    let events = |of: &[u32]| of.iter().map(|&n| Some(n)).collect::<Vec<_>>();
    assert_eq!(
        publish::events(&stored),
        [
            events(&[5]),
            events(&[0, 1, 2, 3, 4, 6, 7, 8]),
            events(&[9])
        ]
    );
    let mut b = Bench::new("claims-frozen");
    let mut s = b.start();
    b.store.append(&stored).expect("append");
    let all = page(&mut s, None);
    let shown: Vec<(String, &str, usize)> = all
        .rows
        .iter()
        .map(|r| {
            let p = &r.publication;
            (
                r.kvakk.to_string(),
                p.title.as_str(),
                p.message.lines().count(),
            )
        })
        .collect();
    let row = |kvakk: &str, title, lines| (kvakk.to_owned(), title, lines);
    assert_eq!(
        shown,
        [
            row("6Z1WeGti8xtT-4bf954129cb59c24", "QA: critical (2 of 2)", 1),
            row("qJjDIi8BEoOQ-2fe4aac33e6ddfb5", "QA: critical (1 of 2)", 8),
            row("3XiwLql7lxDo-c60cbf0d032b6e61", "QA: logon", 1),
        ]
    );
    // One message at a time, a page can end and go on within a frame.
    s.page_bytes = 1;
    let mut before = None;
    for want in &all.rows {
        let one = page(&mut s, before);
        assert_eq!(one.rows, std::slice::from_ref(want));
        before = Some(want.kvakk);
    }
}

/// An append nobody can tell the outcome of, its write or its sync having
/// failed: nothing is decided until the very same entry is stored, and it is
/// what counts then, once.
#[test]
fn an_entry_in_doubt_is_settled_before_anything_is_decided() {
    for sync in [false, true] {
        let mut b = Bench::new("claims-doubt");
        let mut s = b.start();
        b.put(silence("qa"));
        let all = open(&mut s);
        let fail = |s: &mut Service| {
            let journal = &mut s.running.as_mut().expect("running").journal;
            if sync {
                journal.fail_sync = Some(libc::EIO);
            } else {
                journal.refuse_next = Some(libc::EIO);
            }
        };
        let refuse = |s: &mut Service, errno| {
            s.running.as_mut().expect("running").journal.refuse_next = Some(errno);
        };
        fail(&mut s);
        assert_eq!(s.ask(&who(1), &claim(1, &all)), Answer::Unavailable);
        // Another would get it if the entry were forgotten; and one try to
        // settle that finds no room, or fails, leaves it owed.
        for errno in [libc::ENOSPC, libc::EIO] {
            refuse(&mut s, errno);
            assert_eq!(s.ask(&who(2), &claim(2, &all)), Answer::Unavailable);
            refuse(&mut s, errno);
            assert_eq!(s.list(None), Listing::Unavailable);
        }
        // Nor does it take the room kept for the store.
        s.room = Box::new(|_| Ok(0));
        s.reserve = 1;
        assert_eq!(s.ask(&who(2), &claim(2, &all)), Answer::Unavailable);
        s.reserve = 0;
        // Emptied as the room is asked for, nothing is written into the hole.
        let path = in_dir(&b.dir, DataFile::Claims);
        let whole = std::fs::read(&path).expect("read");
        let empty = path.clone();
        s.room = Box::new(move |_| {
            std::fs::write(&empty, b"").expect("empty");
            Ok(1)
        });
        assert_eq!(s.ask(&who(2), &claim(2, &all)), Answer::Unavailable);
        assert_eq!(std::fs::read(&path).expect("read"), b"");
        std::fs::write(&path, &whole).expect("write");
        s.room = Box::new(|_| Ok(1));
        // Not at every request.
        s.next_try = Some(Instant::now() + RETRY);
        assert_eq!(s.ask(&who(2), &claim(2, &all)), Answer::Unavailable);
        s.next_try = None;
        assert!(matches!(
            s.ask(&who(2), &claim(2, &all)),
            Answer::Refused(w) if matches!(&w[..], [(_, Why::Held(h))] if h.machine == "ops-1")
        ));
        assert!(matches!(s.ask(&who(1), &claim(1, &all)), Answer::Holds(_)));
        assert_eq!(s.ask(&who(1), &resolve(1, &all)), Answer::Done);
        drop(s);
        let kinds: Vec<&str> = entries(&b)
            .iter()
            .map(crate::journal::Stored::kind)
            .collect();
        assert_eq!(kinds, ["claims begun", "boot", "claim", "resolution"]);
    }
}

/// Claims whose journal cannot be recovered wait, and the same service opens
/// it again from the start: nothing of the failed try stays, and the last
/// entry is written again before it counts.
#[test]
fn a_recovery_that_failed_is_tried_again() {
    let mut b = Bench::new("claims-again");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    assert!(matches!(s.ask(&who(1), &claim(1, &all)), Answer::Holds(_)));
    drop(s);
    let path = in_dir(&b.dir, DataFile::Claims);
    let before = std::fs::read(&path).expect("read");
    for (step, errno) in [(Recovery::Write, libc::ENOSPC), (Recovery::Sync, libc::EIO)] {
        fail_recovery(step, errno);
        let mut s = b.start();
        assert!(s.running.is_none(), "{step:?}");
        let at = written();
        assert!(matches!(
            s.ask(&who(2), &claim(2, &all)),
            Answer::Refused(w) if matches!(&w[..], [(_, Why::Held(h))] if h.machine == "ops-1")
        ));
        assert!(written() > at, "the last entry is written again");
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }
}

/// Moved, removed, replaced or written to by something else, the journal is
/// not what a restart would read: nothing is confirmed, stored or not, until
/// it is back.
#[test]
fn a_journal_that_is_not_at_its_path_confirms_nothing() {
    let mut b = Bench::new("claims-moved");
    let mut s = b.start();
    b.put(silence("qa"));
    b.put(silence("qa"));
    let all = open(&mut s);
    assert!(matches!(
        s.ask(&who(1), &claim(1, &all[..1])),
        Answer::Holds(_)
    ));
    let path = in_dir(&b.dir, DataFile::Claims);
    let away = b.dir.join("claims.away");
    let refuses = |s: &mut Service| {
        // A copy of what is stored, something new, and a list.
        assert_eq!(s.ask(&who(1), &claim(1, &all[..1])), Answer::Unavailable);
        assert_eq!(s.ask(&who(2), &claim(2, &all[1..])), Answer::Unavailable);
        assert_eq!(s.list(None), Listing::Unavailable);
    };
    let works = |s: &mut Service| {
        assert!(matches!(
            s.ask(&who(1), &claim(1, &all[..1])),
            Answer::Holds(_)
        ));
    };
    std::fs::rename(&path, &away).expect("move");
    refuses(&mut s);
    assert!(
        !path.exists(),
        "a new ledger was begun beside a running one"
    );
    std::fs::copy(&away, &path).expect("copy");
    refuses(&mut s);
    std::fs::rename(&away, &path).expect("back");
    works(&mut s);
    // The same file, longer or shorter than it was left.
    let whole = std::fs::read(&path).expect("read");
    for other in [[&whole[..], b"x"].concat(), Vec::new()] {
        std::fs::write(&path, &other).expect("write");
        refuses(&mut s);
        std::fs::write(&path, &whole).expect("write");
        works(&mut s);
    }
    // At one reading of the clocks from here on, something becomes of it.
    let at_reading = |s: &mut Service, nth: i64, does: Box<dyn Fn() + Send>| {
        let up = Arc::clone(&b.up);
        let mut n = 0;
        s.clocks = Box::new(move || {
            n += 1;
            if n == nth {
                does();
            }
            let up = up.load(Ordering::Relaxed);
            Ok(Reading { at: up, up })
        });
    };
    let moves = || -> Box<dyn Fn() + Send> {
        let (from, to) = (path.clone(), away.clone());
        Box::new(move || std::fs::rename(&from, &to).expect("move"))
    };
    // The second reading is the last thing before a decision: what was stored
    // before is not confirmed, nor listed.
    at_reading(&mut s, 2, moves());
    assert_eq!(s.ask(&who(1), &claim(1, &all[..1])), Answer::Unavailable);
    std::fs::rename(&away, &path).expect("back");
    at_reading(&mut s, 2, moves());
    assert_eq!(s.list(None), Listing::Unavailable);
    std::fs::rename(&away, &path).expect("back");
    // Emptied then, nothing is written into the hole.
    let empty = path.clone();
    at_reading(
        &mut s,
        2,
        Box::new(move || std::fs::write(&empty, b"").expect("empty")),
    );
    assert_eq!(s.ask(&who(2), &claim(2, &all[1..])), Answer::Unavailable);
    assert_eq!(std::fs::read(&path).expect("read"), b"");
    std::fs::write(&path, &whole).expect("write");
    // The third is after an entry is stored.
    at_reading(&mut s, 3, moves());
    assert_eq!(s.ask(&who(2), &claim(2, &all[1..])), Answer::Unavailable);
    std::fs::rename(&away, &path).expect("back");
    let last = entries(&b);
    assert!(matches!(
        last.last().map(|e| &e.event),
        Some(Event::Granted(_))
    ));
    // It was, and its asker finds it once the file is back.
    assert!(matches!(
        s.ask(&who(2), &claim(2, &all[1..])),
        Answer::Holds(_)
    ));
    assert_eq!(entries(&b).len(), last.len());
}

/// What cannot be read for a while pauses the claims, and they go on from
/// where they were: no frame of the store is passed over, none taken twice.
#[test]
fn a_failed_reading_is_made_again() {
    let mut b = Bench::new("claims-reads");
    let mut s = b.start();
    b.put(silence("qa"));
    let first = open(&mut s);
    // The second alert's frame reads wrong, then right.
    let path = in_dir(&b.dir, DataFile::Store);
    b.put(silence("qa"));
    b.put(silence("qa"));
    let good = std::fs::read(&path).expect("read");
    let mut bad = good.clone();
    let at = good.len() / 4 * 3;
    bad[at] ^= 1;
    std::fs::write(&path, &bad).expect("write");
    assert_eq!(s.list(None), Listing::Unavailable);
    assert_eq!(s.ask(&who(1), &claim(1, &first)), Answer::Unavailable);
    std::fs::write(&path, &good).expect("write");
    let all = open(&mut s);
    assert_eq!(all.len(), 3);
    assert_eq!(all[2], first[0]);
    // One read whole, but which cannot be taken in: it is not stepped over.
    let last = path.metadata().expect("metadata").len();
    b.put(silence("qa"));
    let good = std::fs::read(&path).expect("read");
    let mut bad = good.clone();
    let frame = usize::try_from(last).expect("small");
    bad[frame + 12] = 0;
    let crc = crc32fast::hash(&bad[frame + 12..]).to_le_bytes();
    bad[frame + 8..frame + 12].copy_from_slice(&crc);
    std::fs::write(&path, &bad).expect("write");
    assert_eq!(s.list(None), Listing::Unavailable);
    assert_eq!(s.list(None), Listing::Unavailable);
    std::fs::write(&path, &good).expect("write");
    let all = open(&mut s);
    assert_eq!(all.len(), 4);
    let mut bad = good.clone();
    bad[at] ^= 1;
    // A page's own reading.
    std::fs::write(&path, &bad).expect("write");
    assert_eq!(s.list(None), Listing::Unavailable);
    std::fs::write(&path, &good).expect("write");
    assert_eq!(open(&mut s), all);
    // The clocks: before a decision nothing is decided, after it the entry
    // counts though its asker is told nothing.
    for (fails, stored) in [(0, false), (1, false), (2, true)] {
        let before = entries(&b).len();
        let up = Arc::clone(&b.up);
        let mut n = 0;
        s.clocks = Box::new(move || {
            n += 1;
            if n == fails + 1 {
                return Err("no clock".to_owned());
            }
            let up = up.load(Ordering::Relaxed);
            Ok(Reading { at: up, up })
        });
        let ask = claim(10 + fails, &all[usize::from(fails)..=usize::from(fails)]);
        assert_eq!(s.ask(&who(1), &ask), Answer::Unavailable);
        assert_eq!(entries(&b).len() > before, stored);
        assert!(matches!(s.ask(&who(1), &ask), Answer::Holds(_)));
        assert_eq!(entries(&b).len(), before + 1);
    }
}

/// A virtual machine's memory resumed over a newer disk: the same boot, run
/// for less time. A claim still lapses, and changes still go through.
#[test]
fn time_since_boot_going_back_does_not_stop_the_claims() {
    let mut b = Bench::new("claims-resumed");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    assert!(matches!(s.ask(&who(1), &claim(1, &all)), Answer::Holds(_)));
    b.pass(-50 * TICKS_PER_MINUTE);
    assert!(matches!(
        s.ask(&who(2), &claim(2, &all)),
        Answer::Refused(_)
    ));
    b.pass(15 * TICKS_PER_MINUTE);
    assert!(matches!(s.ask(&who(2), &claim(2, &all)), Answer::Holds(_)));
    // After a restart too.
    b.pass(-20 * TICKS_PER_MINUTE);
    let mut s = b.start();
    assert_eq!(s.ask(&who(2), &resolve(2, &all)), Answer::Done);
}

/// The room left to the store is what the contract says, and a page is not
/// read on past its bound.
#[test]
fn the_real_reserve_and_the_most_read_for_a_page() {
    let mut b = Bench::new("claims-bounds");
    let mut s = b.start();
    b.put(silence("qa"));
    b.put(silence("qa"));
    let all = open(&mut s);
    s.reserve = Service::new(b.setup()).reserve;
    for (free, held) in [(RESERVE - 1, false), (RESERVE, true)] {
        s.room = Box::new(move |_| Ok(free));
        let got = s.ask(&who(1), &claim(1, &all));
        assert_eq!(matches!(got, Answer::Holds(_)), held, "{free}");
    }
    assert_eq!(s.page_read, PAGE_READ);
    // Past it once the first frame is read, and still that one is given.
    s.page_read = 1;
    let one = page(&mut s, None);
    assert_eq!((one.rows.len(), one.more), (1, true));
    assert_eq!(page(&mut s, Some(all[0])).rows[0].kvakk, all[1]);
}

/// A panic ends the claims and nothing else: whoever waits, and everyone
/// after, is told they are not served.
#[test]
fn a_panic_ends_the_claims_alone() {
    let b = Bench::new("claims-panic");
    let setup = b.setup();
    let handle = run_on_thread(move || {
        let mut read = 0;
        let clocks = move || {
            read += 1;
            assert!(read < 3, "a clock that panics");
            Ok(Reading { at: 1, up: 1 })
        };
        let mut s = Service::with_host(setup, Box::new(clocks), Box::new(|| Ok([1; 16])));
        s.reserve = 0;
        s
    })
    .expect("spawn");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime");
    let until = Instant::now() + RETRY;
    for _ in 0..2 {
        let got = rt.block_on(handle.ask(who(1), claim(1, &[KVAKK]), until));
        assert_eq!(got, Some(Answer::Unavailable));
    }
}

/// The same for a frame of every other kind that alerts, each stored as
/// this kvakk stores it: which messages it makes, how many alerts are in
/// each, and what those that can be claimed are named.
#[test]
fn stored_frames_of_every_kind_keep_their_kvakks() {
    use base64::Engine as _;
    type Named = &'static [(usize, &'static str)];
    let want: [(&str, &[usize], Named); 13] = [
        // "Back", nine findings and two rules reported cleared.
        (
            "heartbeat",
            &[8, 4],
            &[
                (0, "5mXyJGbJAjoG-cba3fb93fd1db972"),
                (1, "uUcCHZkPGGrf-daef69d031e36c2f"),
            ],
        ),
        // The clearing has a message of its own, which nobody claims.
        ("tail", &[8, 1], &[(0, "5mXyJGbJAjoG-6ffecef20c7066c3")]),
        ("good-news", &[2], &[]),
        // Of two hosts and the ntfy token, the first host's two apart.
        (
            "summaries",
            &[2, 1, 1],
            &[
                (0, "5mXyJGbJAjoG-87b6b17f56dd1ec1"),
                (1, "1nNnpYsqSG1B-202342a3ff79c279"),
                (2, "hkwg9feTF8pf-af33f65f55063c71"),
            ],
        ),
        ("path", &[1], &[(0, "xXpHimRIyw4h-dbf982b220acbbff")]),
        ("host", &[1], &[(0, "5mXyJGbJAjoG-c4b1c315901fae52")]),
        ("peer", &[1], &[(0, "LXBbq3C7ygGc-b10538705febd22d")]),
        ("address", &[1], &[(0, "mg4hTuurRc81-25b5961cdad53b4a")]),
        ("envelope", &[1], &[(0, "5mXyJGbJAjoG-0f4a406c3cd260f5")]),
        // The new host, and what its first heartbeat found.
        ("enrollment", &[2], &[(0, "R1JeBxAJxGm9-af17effabc6cb5e9")]),
        ("class", &[1], &[(0, "R1JeBxAJxGm9-7d653612dc180e1e")]),
        ("silence", &[1], &[(0, "5mXyJGbJAjoG-26d55c686e436aea")]),
        ("gap", &[1], &[(0, "5mXyJGbJAjoG-1c09f269caa2b5d7")]),
    ];
    let mut lines = include_str!("frozen.txt").lines();
    for (kind, messages, named) in want {
        let (name, bytes) = lines
            .next()
            .and_then(|l| l.split_once(' '))
            .expect("a frame");
        assert_eq!(name, kind);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(bytes)
            .expect("base64");
        let f = Frame::decode(&bytes).expect("an old frame still decodes");
        let made: Vec<usize> = publish::events(&f).iter().map(Vec::len).collect();
        assert_eq!(made, messages, "{kind}");
        let got: Vec<(usize, String)> = names(&bytes, &f, &[7; 16])
            .into_iter()
            .map(|(at, k)| (at, k.expect("a name").to_string()))
            .collect();
        let named: Vec<(usize, String)> = named.iter().map(|&(at, k)| (at, k.to_owned())).collect();
        assert_eq!(got, named, "{kind}");
    }
    assert_eq!(lines.next(), None);
}

/// A page of what has been, once the messages from before the ledger are
/// marked.
fn past(s: &mut Service, feed: Feed, span: &Span) -> Option<crate::claims::past::Sheet> {
    for _ in 0..2_000 {
        match s.past(feed, span) {
            Listing::Page(plan) => return Some(plan.render().expect("read")),
            Listing::NoCursor => return None,
            Listing::Unavailable => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("no history");
}

/// Every row, however small the pages.
fn walked(s: &mut Service, feed: Feed) -> Vec<serde_json::Value> {
    let mut span = Span::ALL;
    let mut all = Vec::new();
    loop {
        let page = past(s, feed, &span).expect("cursors that hold");
        all.extend(page.rows);
        if !page.more {
            return all;
        }
        let last = all.last().expect("a row")["cursor"].as_str();
        span.after = crate::claims::past::Cursor::parse(last.expect("cursor"));
        span.through = page.through;
    }
}

fn cursor(row: &serde_json::Value) -> Option<crate::claims::past::Cursor> {
    crate::claims::past::Cursor::parse(row["cursor"].as_str()?)
}

/// The history has what is from before the ledger, in one order with what
/// came after, and the same after a restart; only what is on the ledger has a
/// name to claim it by.
#[test]
fn the_history_is_of_the_whole_store() {
    use base64::Engine as _;
    let mut b = Bench::new("claims-history-feed");
    b.put(silence("before"));
    let mut s = b.start();
    b.put(silence("qa"));
    let stored = base64::engine::general_purpose::STANDARD
        .decode(STORED)
        .expect("base64");
    // Whole, with the decisions that say which of its alerts show.
    let mut stored = Frame::decode(&stored).expect("frame");
    stored.seq = b.store.next_seq();
    b.store.append(&stored).expect("append");
    let whole = past(&mut s, Feed::History, &Span::ALL).expect("page");
    assert!(!whole.more);
    let titles: Vec<&str> = whole
        .rows
        .iter()
        .map(|r| r["message"]["title"].as_str().expect("title"))
        .collect();
    assert_eq!(
        titles,
        [
            "before: critical",
            "QA: critical",
            "QA: logon",
            "QA: critical (1 of 2)",
            "QA: critical (2 of 2)"
        ]
    );
    assert!(whole.rows[0].get("kvakk").is_none());
    let mut named: Vec<&str> = whole.rows[1..]
        .iter()
        .map(|r| r["kvakk"].as_str().expect("name"))
        .collect();
    named.reverse();
    let open: Vec<String> = open(&mut s).iter().map(Kvakk::to_string).collect();
    assert_eq!(named, open);
    assert_eq!(
        whole.rows[1]["about"],
        serde_json::json!({"kind": "host", "name": "QA"})
    );
    assert_eq!(whole.rows[1]["type"], "alert");
    // In pages of one row, which end within a record too.
    s.page_bytes = 1;
    let one = past(&mut s, Feed::History, &Span::ALL).expect("page");
    assert_eq!((one.rows.len(), one.more), (1, true));
    assert_eq!(walked(&mut s, Feed::History), whole.rows);
    s.page_bytes = PAGE_BYTES;
    s.page_read = 1;
    let one = past(&mut s, Feed::History, &Span::ALL).expect("page");
    assert_eq!((one.rows.len(), one.more), (1, true));
    assert_eq!(walked(&mut s, Feed::History), whole.rows);
    drop(s);
    let mut s = b.start();
    assert_eq!(walked(&mut s, Feed::History), whole.rows);
    let end = whole.through;
    assert_eq!(end, cursor(&whole.rows[4]));
    let none = Span {
        after: end,
        ..Span::ALL
    };
    let page = past(&mut s, Feed::History, &none).expect("page");
    assert_eq!((page.rows.len(), page.more, page.through), (0, false, end));
}

/// A store restored to before a message and written to again has another past:
/// a cursor from after the two parted holds no longer, even at a record that
/// is the same in both, and one from before it still does.
#[test]
fn a_cursor_ends_with_the_past_it_was_of() {
    let mut b = Bench::new("claims-history-fork");
    b.put(silence("qa"));
    let backup = std::fs::read(in_dir(&b.dir, DataFile::Store)).expect("read");
    b.put(silence("one"));
    b.put(silence("same"));
    let mut s = b.start();
    let was = past(&mut s, Feed::History, &Span::ALL).expect("page").rows;
    drop(s);
    std::fs::write(in_dir(&b.dir, DataFile::Store), &backup).expect("restore");
    std::fs::remove_file(in_dir(&b.dir, DataFile::Claims)).expect("remove");
    b.store = open_store(&b.dir);
    b.put(silence("two"));
    b.put(silence("same"));
    let mut s = b.start();
    let now = past(&mut s, Feed::History, &Span::ALL).expect("page").rows;
    assert_eq!(now[2]["message"], was[2]["message"]);
    let after = |row| Span {
        after: cursor(row),
        ..Span::ALL
    };
    assert!(past(&mut s, Feed::History, &after(&was[2])).is_none());
    assert!(past(&mut s, Feed::History, &after(&was[1])).is_none());
    let rest = past(&mut s, Feed::History, &after(&was[0])).expect("common");
    assert_eq!(rest.rows, now[1..]);
}

/// A resolution has a row for each alert it was of, all under its number,
/// with whose it was though the claim is over; one the store lacks has no
/// message.
#[test]
fn a_verdict_has_a_row_for_each_alert() {
    let mut b = Bench::new("claims-verdict-feed");
    let mut s = b.start();
    assert!(past(&mut s, Feed::Verdicts, &Span::ALL).is_some_and(|p| p.through.is_none()));
    for host in ["qa", "dc", "qa"] {
        b.put(silence(host));
    }
    let backup = std::fs::read(in_dir(&b.dir, DataFile::Store)).expect("read");
    b.put(silence("late"));
    let all = open(&mut s);
    s.ask(&who(1), &claim(1, &all));
    assert_eq!(s.ask(&who(1), &resolve(1, &all[1..])), Answer::Done);
    let first = past(&mut s, Feed::Verdicts, &Span::ALL).expect("page");
    assert_eq!(first.rows.len(), 3);
    assert_eq!(s.ask(&who(1), &resolve(1, &all[..1])), Answer::Done);
    let after = Span {
        after: first.through,
        ..Span::ALL
    };
    let second = past(&mut s, Feed::Verdicts, &after).expect("page").rows;
    assert_eq!(second.len(), 1);
    assert_eq!(second[0]["about"]["name"], "late");
    assert_eq!(second[0]["kvakk"], all[0].to_string());
    for row in &first.rows {
        assert_eq!(row["resolution"], first.rows[0]["resolution"]);
        assert_ne!(row["resolution"], second[0]["resolution"]);
        assert_eq!(
            (&row["machine"], &row["by"], &row["verdict"], &row["said"]),
            (
                &serde_json::json!("ops-1"),
                &serde_json::json!("s1"),
                &serde_json::json!("harmless"),
                &serde_json::json!("a test")
            )
        );
        let id = row["message"]["id"].as_str().expect("id");
        assert!(row["kvakk"].as_str().is_some_and(|k| k.starts_with(id)));
    }
    let whole = [first.rows, second].concat();
    s.page_bytes = 1;
    let one = past(&mut s, Feed::Verdicts, &Span::ALL).expect("page");
    assert_eq!((one.rows.len(), one.more), (1, true));
    assert_eq!(walked(&mut s, Feed::Verdicts), whole);
    drop(s);
    std::fs::write(in_dir(&b.dir, DataFile::Store), &backup).expect("restore");
    b.store = open_store(&b.dir);
    let mut s = b.start();
    let lacks = walked(&mut s, Feed::Verdicts);
    assert_eq!(lacks[..3], whole[..3]);
    assert_eq!(lacks[3]["cursor"], whole[3]["cursor"]);
    assert!(lacks[3]["message"].is_null() && lacks[3]["about"].is_null());
}

/// What cannot be read of the past before the ledger costs the history alone.
#[test]
fn claims_go_on_without_a_history() {
    let mut b = Bench::new("claims-history-damaged");
    let at = std::fs::metadata(in_dir(&b.dir, DataFile::Store))
        .expect("store")
        .len();
    b.put(silence("before"));
    let path = in_dir(&b.dir, DataFile::Store);
    let mut bytes = std::fs::read(&path).expect("read");
    let in_payload = usize::try_from(at).expect("small") + 14;
    bytes[in_payload] ^= 1;
    std::fs::write(&path, &bytes).expect("write");
    let mut s = b.start();
    b.put(silence("qa"));
    let all = open(&mut s);
    assert!(matches!(s.ask(&who(1), &claim(1, &all)), Answer::Holds(_)));
    assert_eq!(s.ask(&who(1), &resolve(1, &all)), Answer::Done);
    let verdicts = past(&mut s, Feed::Verdicts, &Span::ALL).expect("page");
    assert_eq!(verdicts.rows.len(), 1);
    std::thread::sleep(Duration::from_millis(200));
    assert!(matches!(
        s.past(Feed::History, &Span::ALL),
        Listing::Unavailable
    ));
    assert!(s.paused.is_none());
}
