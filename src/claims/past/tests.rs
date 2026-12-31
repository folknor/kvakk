use super::*;
use crate::{
    claims::{Actor, Message, Verdict, entry::Granted},
    journal::Framed,
    time::ticks_from_seconds,
};

fn mark(seq: u64, at: i64, count: usize) -> Mark {
    Mark {
        seq,
        offset: seq * 100,
        at: ticks_from_seconds(at),
        tag: seq.to_be_bytes(),
        count,
    }
}

fn span(since: i64, after: Option<Cursor>, through: Option<Cursor>) -> Span {
    Span {
        since,
        after,
        through,
    }
}

/// The rows picked, as sequence numbers and places, and whether more follow.
fn rows(marks: &[Mark], s: &Span) -> (Vec<Place>, bool) {
    let picked = pick(marks, s).expect("cursors that hold");
    let rows = picked
        .rows
        .into_iter()
        .flat_map(|(i, places)| places.map(move |at| (marks[i].seq, at)))
        .collect();
    (rows, picked.rest)
}

/// The clock set back between records: each is judged by its own time, and
/// the order stays that of the store.
#[test]
fn since_is_no_place() {
    let marks = [mark(2, 100, 1), mark(5, 20, 2), mark(6, 90, 1)];
    let since = |s| rows(&marks, &span(s, None, None)).0;
    assert_eq!(since(90), [(2, 0), (6, 0)]);
    assert_eq!(since(i64::MIN), [(2, 0), (5, 0), (5, 1), (6, 0)]);
    assert_eq!(since(101), []);
    // Both hold.
    let after = Some(marks[0].cursor(0));
    assert_eq!(rows(&marks, &span(90, after, None)).0, [(6, 0)]);
    // Nothing found still says where to go on from.
    let picked = pick(&marks, &span(101, None, None)).expect("picked");
    assert_eq!(picked.through, Some(marks[2].cursor(0)));
    assert!(!picked.rest);
}

#[test]
fn a_span_ends_where_it_was_said_to_within_a_record_too() {
    let marks = [mark(2, 0, 3), mark(4, 0, 3), mark(9, 0, 1)];
    let (after, through) = (Some(marks[0].cursor(1)), Some(marks[1].cursor(1)));
    let within = span(0, after, through);
    assert_eq!(rows(&marks, &within), (vec![(2, 2), (4, 0), (4, 1)], false));
    assert_eq!(rows(&marks, &span(0, through, through)), (vec![], false));
    assert_eq!(
        rows(&marks, &span(0, Some(marks[1].cursor(0)), through)),
        (vec![(4, 1)], false)
    );
    // A poll from the end.
    let end = Some(marks[2].cursor(0));
    let picked = pick(&marks, &span(i64::MIN, end, None)).expect("picked");
    assert_eq!((picked.rows.len(), picked.through), (0, end));
    let none = pick(&[], &Span::ALL).expect("nothing");
    assert_eq!((none.through, none.rest), (None, false));
}

#[test]
fn more_is_said_only_of_rows_that_are_there() {
    let full = [mark(2, 5, ROWS - 1), mark(3, 5, 1), mark(4, 0, 7)];
    assert_eq!(rows(&full, &span(0, None, None)).0.len(), ROWS);
    assert!(rows(&full, &span(0, None, None)).1);
    // What follows is not asked for.
    assert!(!rows(&full, &span(5, None, None)).1);
    let over = [mark(2, 5, ROWS - 1), mark(3, 5, 2)];
    let (got, rest) = rows(&over, &Span::ALL);
    assert_eq!((got.len(), got.last(), rest), (ROWS, Some(&(3, 0)), true));
    let after = Some(over[1].cursor(0));
    assert_eq!(rows(&over, &span(0, after, None)), (vec![(3, 1)], false));
}

#[test]
fn a_cursor_is_of_one_row_and_one_past() {
    let marks = [mark(2, 0, 2), mark(5, 0, 1)];
    let good = marks[0].cursor(1);
    assert_eq!(good.to_string(), "2.1-0000000000000002");
    assert_eq!(Cursor::parse(&good.to_string()), Some(good));
    let holds = |c: Cursor| {
        pick(&marks, &span(0, Some(c), None)).is_some()
            && pick(&marks, &span(0, None, Some(c))).is_some()
    };
    assert!(holds(good));
    for bad in [
        Cursor {
            tag: [9; TAG],
            ..good
        },
        Cursor { place: 2, ..good },
        Cursor { seq: 3, ..good },
        Cursor { seq: 6, ..good },
    ] {
        assert!(!holds(bad), "{bad}");
    }
    for bad in [
        "",
        "2-0000000000000002",
        "2.1",
        "02.1-0000000000000002",
        "+2.1-0000000000000002",
        "2.1-000000000000000A",
        "2.1-00000000000002",
        "2.1-0000000000000002&",
    ] {
        assert_eq!(Cursor::parse(bad), None, "{bad}");
    }
}

/// What is stored while the first reading goes on is not passed over when that
/// is done: no page is given until it is taken in, and that in steps.
#[test]
fn no_page_is_given_that_lacks_what_was_stored() {
    let path = crate::journal::tests::dir("past-handoff").join("claims");
    let mut journal = Framed::open(&path, |_: Entry| Ok(())).expect("open");
    let kvakk = |n: u64| Kvakk::parse(&format!("cDW7KRTryIis-{n:016x}")).expect("name");
    let resolves = |journal: &mut Framed<Entry>, n: u8| {
        let kvakks = Kvakks::new(vec![kvakk(n.into())]).expect("list");
        let claim = ClaimId([n; 16]);
        let granted = Event::Granted(Box::new(Granted {
            actor: Actor::new("nTest1", "Ops").expect("actor"),
            claim,
            by: None,
            kvakks: kvakks.clone(),
            from: Vec::new(),
        }));
        let resolved = Event::Resolved {
            claim,
            kvakks,
            verdict: Verdict::Fixed,
            message: Message::new("m").expect("message"),
        };
        for event in [granted, resolved] {
            let seq = journal.next_seq();
            let entry = Entry {
                seq,
                at: 0,
                up: 0,
                event,
            };
            journal.append(&entry).expect("append");
        }
    };
    resolves(&mut journal, 1);
    let file = journal.file().try_clone().expect("file");
    let mut first = Resolutions::new(Prefix::over(file, "claims journal"));
    first.follow(journal.end(), usize::MAX).expect("read");
    let (tx, rx) = mpsc::channel();
    let mut verdicts = Verdicts(Made::Coming(rx));
    let rows = |verdicts: &mut Verdicts, end| {
        let planned = verdicts
            .plan(&Board::default(), end, &Span::ALL)
            .expect("read");
        planned.map(|p| match p.expect("no cursor given").0 {
            Rows::Verdicts { rows, .. } => rows.len(),
            Rows::History { .. } => panic!("the history"),
        })
    };
    // One more than a step after the first reading, which then comes between
    // the catching up and the plan.
    let more = u8::try_from(CATCH_UP / 2 + 1).expect("small");
    for n in 0..more {
        resolves(&mut journal, 2 + n);
    }
    let end = journal.end();
    verdicts.follow(end).expect("nothing yet");
    assert!(tx.send(first).is_ok());
    assert_eq!(rows(&mut verdicts, end), None);
    verdicts.follow(end).expect("a step");
    assert_eq!(rows(&mut verdicts, end), None);
    verdicts.follow(end).expect("the rest");
    assert_eq!(rows(&mut verdicts, end), Some(usize::from(more) + 1));
}
