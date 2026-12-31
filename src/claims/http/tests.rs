use super::*;
use crate::publish::{Presentation, Publication};

const K: &str = "cDW7KRTryIis-0f3a9c51d27be486";
const OTHER: &str = "9fQ2LmXw07Bd-51d27be4860f3a9c";
const ID: &str = "0123456789abcdef0123456789abcdef";

fn kvakk(s: &str) -> Kvakk {
    Kvakk::parse(s).expect("a name")
}

fn list(of: &[&str]) -> Kvakks {
    Kvakks::new(of.iter().map(|k| kvakk(k)).collect()).expect("list")
}

fn claim() -> ClaimId {
    ClaimId::parse(ID).expect("id")
}

fn change(route: Route, body: &Value) -> Result<Request, String> {
    match read(route, None, body.to_string().as_bytes())? {
        Ask::Change(r) => Ok(*r),
        Ask::List(_) | Ask::Past(..) => panic!("a list"),
    }
}

#[test]
fn a_path_is_a_route_with_its_method_only() {
    for (method, name, want) in [
        (Method::GET, "open", Route::Open),
        (Method::GET, "history", Route::History),
        (Method::GET, "verdicts", Route::Verdicts),
        (Method::POST, "claim", Route::Claim),
        (Method::POST, "renew", Route::Renew),
        (Method::POST, "release", Route::Release),
        (Method::POST, "resolve", Route::Resolve),
    ] {
        let path = format!("/v1/{name}");
        assert_eq!(route(&method, &path), Some(want));
        for other in [Method::GET, Method::POST, Method::PUT, Method::HEAD] {
            if other != method {
                assert_eq!(route(&other, &path), None);
            }
        }
        assert_eq!(route(&method, &format!("{path}/")), None);
        assert_eq!(route(&method, &format!("/{name}")), None);
    }
}

#[test]
fn every_field_is_read_as_the_contract_has_it() {
    assert_eq!(
        change(
            Route::Claim,
            &json!({"claim": ID, "kvakks": [K, OTHER], "by": "triage-1", "later": {"a": 1}})
        ),
        Ok(Request::Claim {
            claim: claim(),
            by: Label::parse("triage-1"),
            kvakks: list(&[OTHER, K]),
        })
    );
    assert_eq!(
        change(
            Route::Renew,
            &json!({"claim": ID, "renewals": 4_294_967_295u32})
        ),
        Ok(Request::Renew {
            claim: claim(),
            renewals: u32::MAX,
        })
    );
    assert_eq!(
        change(Route::Release, &json!({"claim": ID, "all": true})),
        Ok(Request::Release {
            claim: claim(),
            kvakks: None,
        })
    );
    assert_eq!(
        change(Route::Release, &json!({"claim": ID, "kvakks": [K]})),
        Ok(Request::Release {
            claim: claim(),
            kvakks: Some(list(&[K])),
        })
    );
    assert_eq!(
        change(
            Route::Resolve,
            &json!({"claim": ID, "kvakks": [K], "verdict": "escalated", "message": "a\nb"})
        ),
        Ok(Request::Resolve {
            claim: claim(),
            kvakks: list(&[K]),
            verdict: Verdict::Escalated,
            message: Message::new("a\nb").expect("message"),
        })
    );
    // Everything only when it says so.
    for unclear in [
        json!({"claim": ID}),
        json!({"claim": ID, "kvakk": [K]}),
        json!({"claim": ID, "all": false}),
        json!({"claim": ID, "all": null}),
        json!({"claim": ID, "all": true, "kvakks": [K]}),
        json!({"claim": ID, "all": true, "kvakks": null}),
    ] {
        assert!(change(Route::Release, &unclear).is_err(), "{unclear}");
    }
    // Both that are wrong are named.
    let both = json!({"claim": ID, "all": false, "kvakks": ["x"]});
    let why = change(Route::Release, &both).expect_err("wrong");
    assert_eq!(
        why,
        "the request is invalid: all is not true, or is beside kvakks; \
         kvakks is not a list of 1 to 100 kvakks' names, each once"
    );
    // As many as a claim may name.
    let many =
        |n: usize| -> Vec<String> { (0..n).map(|i| format!("cDW7KRTryIis-{i:016x}")).collect() };
    let named = |n| change(Route::Claim, &json!({"claim": ID, "kvakks": many(n)}));
    let most = super::super::PER_CLAIM;
    assert!(named(most).is_ok());
    let why = named(most + 1).expect_err("too many");
    assert!(why.contains(&format!("a list of 1 to {most} ")), "{why}");
}

#[test]
fn what_is_wrong_is_named_and_never_quoted() {
    let bad = change(
        Route::Claim,
        &json!({"claim": ID.to_uppercase(), "kvakks": [K, K], "by": "a b"}),
    )
    .expect_err("wrong");
    assert_eq!(
        bad,
        "the request is invalid: claim is not 32 lowercase hexadecimal digits; \
         kvakks is not a list of 1 to 100 kvakks' names, each once; \
         by is not 1 to 64 letters, digits, hyphens and underscores"
    );
    // One wrong member at a time, on each path: refused, naming it alone.
    let good = [
        (Route::Claim, json!({"claim": ID, "kvakks": [K], "by": "a"})),
        (Route::Renew, json!({"claim": ID, "renewals": 0})),
        (Route::Release, json!({"claim": ID, "kvakks": [K]})),
        (
            Route::Resolve,
            json!({"claim": ID, "kvakks": [K], "verdict": "fixed", "message": "m"}),
        ),
    ];
    let wrong = [
        ("claim", vec![json!(null), json!(5), json!("0f")]),
        (
            "kvakks",
            vec![
                json!(null),
                json!([]),
                json!(K),
                json!([5]),
                json!(["cDW7KRTryIis"]),
            ],
        ),
        ("by", vec![json!(null), json!(""), json!("a".repeat(65))]),
        (
            "renewals",
            vec![
                json!(null),
                json!(-1),
                json!(0.0),
                json!("0"),
                json!(4_294_967_296u64),
            ],
        ),
        ("verdict", vec![json!(null), json!("Fixed"), json!("")]),
        (
            "message",
            vec![
                json!(null),
                json!(" "),
                json!("a\u{0}"),
                json!("x".repeat(4097)),
            ],
        ),
    ];
    for (route, body) in good {
        assert!(change(route, &body).is_ok(), "{route:?}");
        for (field, values) in &wrong {
            if body.get(field).is_none() {
                continue;
            }
            for value in values {
                let mut body = body.clone();
                body[*field] = value.clone();
                let why = change(route, &body).expect_err(field);
                let prefix = format!("the request is invalid: {field} is ");
                assert!(why.starts_with(&prefix), "{route:?} {why}");
                assert!(!why.contains(';'), "{route:?} {why}");
            }
            // Only this one can be left out.
            let mut without = body.clone();
            without.as_object_mut().expect("object").remove(*field);
            let optional = *field == "by";
            assert_eq!(
                change(route, &without).is_ok(),
                optional,
                "{route:?} {field}"
            );
        }
    }
    let twice = [
        format!(
            r#"{{"claim":"{ID}","renewals":0,"claim":"{}"}}"#,
            "0".repeat(32)
        ),
        format!(r#"{{"claim":"{ID}","renewals":0,"later":{{"a":1,"a":2}}}}"#),
    ];
    for body in ["", "[]", "{", &twice[0], &twice[1]] {
        assert!(read(Route::Renew, None, body.as_bytes()).is_err(), "{body}");
    }
}

#[test]
fn only_open_takes_a_query_and_only_the_others_a_body() {
    let open = |q| read(Route::Open, q, b"");
    assert_eq!(open(None), Ok(Ask::List(None)));
    assert_eq!(open(Some("")), Ok(Ask::List(None)));
    let before = format!("before={K}");
    assert_eq!(open(Some(&before)), Ok(Ask::List(Some(kvakk(K)))));
    let wrong = [
        "before=".to_owned(),
        "before".to_owned(),
        "after=1".to_owned(),
        format!("{before}&{before}"),
        format!("{before}&limit=5"),
        format!("limit=5&{before}"),
        before.replace('-', "%2D"),
    ];
    for bad in &wrong {
        assert!(open(Some(bad)).is_err(), "{bad}");
    }
    assert!(read(Route::Open, None, b"{}").is_err());
    let body = json!({"claim": ID, "all": true}).to_string();
    let query = format!("kvakks={K}");
    assert!(read(Route::Release, Some(&query), body.as_bytes()).is_err());
    assert!(read(Route::Release, Some(""), body.as_bytes()).is_ok());
}

#[test]
fn a_span_is_said_once_and_forwards() {
    let ask = |q: Option<&str>| read(Route::History, q, b"");
    let (one, two) = ("7.0-00000000000000aa", "7.1-00000000000000bb");
    let at = |c| Cursor::parse(c);
    assert_eq!(ask(None), Ok(Ask::Past(Feed::History, Span::ALL)));
    assert_eq!(
        read(Route::Verdicts, Some(""), b""),
        Ok(Ask::Past(Feed::Verdicts, Span::ALL))
    );
    let all = Span {
        since: -5,
        after: at(one),
        through: at(two),
    };
    for q in [
        format!("since=-5&after={one}&through={two}"),
        format!("through={two}&since=-5&after={one}"),
    ] {
        assert_eq!(ask(Some(&q)), Ok(Ask::Past(Feed::History, all)));
    }
    assert!(ask(Some(&format!("after={one}&through={one}"))).is_ok());
    for bad in [
        "since=".to_owned(),
        "since=1e9".to_owned(),
        "since=1&since=1".to_owned(),
        "limit=5".to_owned(),
        "since=1&".to_owned(),
        format!("after={}", one.replace('-', "%2D")),
        format!("before={one}"),
        format!("after={two}&through={one}"),
    ] {
        assert!(ask(Some(&bad)).is_err(), "{bad}");
    }
    assert!(read(Route::History, None, b"{}").is_err());
}

fn holder(by: Option<&str>) -> Holder {
    Holder {
        machine: "Ops".to_owned(),
        by: by.and_then(Label::parse),
        at: 0,
        lapses_in: 540,
    }
}

async fn told(r: Response) -> (u16, Value) {
    let code = r.status().as_u16();
    let body = r.into_body().bytes();
    if body.is_empty() {
        return (code, Value::Null);
    }
    (code, serde_json::from_slice(&body).expect("JSON"))
}

/// Every answer the ledger can give, as the contract writes it.
#[tokio::test]
async fn every_answer_has_the_contracts_status_and_members() {
    let standing = super::super::Standing {
        kvakks: vec![kvakk(K)],
        renewals: 3,
        lapses_in: 900,
    };
    assert_eq!(
        told(answer(&Answer::Holds(standing))).await,
        (
            200,
            json!({"ok": true, "kvakks": [K], "renewals": 3, "lapses_in": 900})
        )
    );
    assert_eq!(
        told(answer(&Answer::Done)).await,
        (200, json!({"ok": true}))
    );
    assert_eq!(told(answer(&Answer::Unavailable)).await, (503, Value::Null));
    for (a, code, why) in [
        (Answer::Over, 409, "over"),
        (Answer::Ended, 409, "ended"),
        (Answer::NoClaim, 409, "no-claim"),
        (Answer::Conflict, 409, "conflict"),
        (Answer::Ahead, 409, "ahead"),
        (Answer::Busy(Limit::Budget), 429, "budget"),
        (Answer::Busy(Limit::Live), 429, "live"),
    ] {
        let (got, mut body) = told(answer(&a)).await;
        let words = body["refused"].take();
        let words = words.as_str().expect("words");
        assert!(!words.is_empty());
        // The figure a machine is held to is the one it is told.
        match a {
            Answer::Busy(Limit::Budget) => assert!(words.contains(&format!(" {BUDGET} "))),
            Answer::Busy(Limit::Live) => assert!(words.contains(&format!(" {LIVE} "))),
            _ => {}
        }
        assert_eq!(
            (got, body),
            (code, json!({"ok": false, "refused": null, "why": why}))
        );
    }
    let resolved = Why::Resolved {
        machine: "Ops".to_owned(),
        verdict: Verdict::Fixed,
        at: 0,
    };
    let at = rfc3339(0);
    let (code, body) = told(answer(&Answer::Refused(vec![
        (kvakk(K), Why::Held(holder(Some("triage-2")))),
        (kvakk(OTHER), resolved),
        (kvakk(K), Why::Unknown),
        (kvakk(K), Why::Free),
        (kvakk(K), Why::Held(holder(None))),
    ])))
    .await;
    assert_eq!((code, &body["why"]), (409, &json!("kvakks")));
    assert_eq!(
        body["kvakks"],
        json!([
            {"kvakk": K, "why": "held", "machine": "Ops", "by": "triage-2", "at": at, "lapses_in": 540},
            {"kvakk": OTHER, "why": "resolved", "machine": "Ops", "verdict": "fixed", "at": at},
            {"kvakk": K, "why": "unknown"},
            {"kvakk": K, "why": "free"},
            {"kvakk": K, "why": "held", "machine": "Ops", "at": at, "lapses_in": 540},
        ])
    );
}

/// The ledger ends a page by its messages' lines and a fixed room for the
/// rest of each row: the rest is never more, the page's own members
/// included.
#[test]
fn a_row_keeps_to_its_room() {
    let holder = Holder {
        machine: "m".repeat(63),
        by: Label::parse(&"b".repeat(64)),
        at: crate::time::now(),
        lapses_in: u64::MAX,
    };
    let publication = Publication {
        id: K[..12].to_owned(),
        time: i64::MAX,
        title: "t\u{1}".repeat(9),
        message: "\u{1}\"\\\u{e9}\n".repeat(999),
        presentation: Presentation::Digest,
        about: crate::publish::About::Address("a".repeat(63)),
        origin: Default::default(),
    };
    let line = publication.line().len();
    let page = page(Page {
        open: usize::MAX,
        rows: vec![super::super::Row {
            kvakk: kvakk(K),
            state: State::Claimed(holder),
            publication,
        }],
        more: false,
    });
    let rest = page.to_string().len() - line;
    assert!(rest <= super::super::service::ROW_ROOM, "{rest}");
}

#[tokio::test]
async fn a_page_shows_each_message_as_the_phone_gets_it() {
    let publication = Publication {
        id: K[..12].to_owned(),
        time: 1_800_000_000,
        title: "server-01: critical".to_owned(),
        message: "a \"quoted\"\nline".to_owned(),
        presentation: Presentation::alert(crate::rules::Severity::Critical, false),
        about: crate::publish::About::Host("server-01".to_owned()),
        origin: Default::default(),
    };
    let row = |state| super::super::Row {
        kvakk: kvakk(K),
        state,
        publication: publication.clone(),
    };
    let (code, body) = told(listing(Listing::Page(Page {
        open: 12,
        rows: vec![
            row(State::Free),
            row(State::Claimed(holder(Some("x")))),
            row(State::Lapsed(holder(None))),
        ],
        more: true,
    })))
    .await;
    let message: Value = serde_json::from_str(&publication.line()).expect("line");
    let about = json!({"kind": "host", "name": "server-01"});
    let at = rfc3339(0);
    assert_eq!(code, 200);
    assert_eq!(
        body,
        json!({"ok": true, "open": 12, "more": true, "kvakks": [
            {"kvakk": K, "state": "free", "about": about, "message": message},
            {"kvakk": K, "state": "claimed", "machine": "Ops", "by": "x", "at": at,
             "lapses_in": 540, "about": about, "message": message},
            {"kvakk": K, "state": "lapsed", "machine": "Ops", "at": at,
             "lapses_in": 540, "about": about, "message": message},
        ]})
    );
    let (code, body) = told(listing(Listing::NoCursor)).await;
    assert_eq!((code, &body["why"]), (409, &json!("no-cursor")));
    assert_eq!(
        told(listing(Listing::Unavailable)).await,
        (503, Value::Null)
    );
}

/// Every figure of "Claims" in the contract is the one kvakk goes by.
#[test]
fn the_contract_states_the_numbers_of_the_claims() {
    use super::super::{board, service};
    use crate::{
        publish::doc::{minutes, seconds},
        time::duration_from_ticks,
    };
    let doc = include_str!("../../../reference/protocol.md")
        .split_once("\n## Claims\n")
        .expect("the section")
        .1
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let span = |t: crate::time::Ticks| minutes(duration_from_ticks(t.unsigned_abs()));
    let (term, after) = (span(board::TERM), span(board::RENEW_AFTER));
    let day = board::LIFE / crate::time::TICKS_PER_HOUR;
    let budget = format!("{},{:03}", BUDGET / 1000, BUDGET % 1000);
    let most = super::super::PER_CLAIM;
    let budget_wait = seconds(crate::ingest::REQUEST_BUDGET);
    for phrase in [
        format!("keeps others off for {term} minutes"),
        format!("extended at most every {after} minutes"),
        format!("{day} hours after its grant a claim can only be released"),
        format!("at most {budget} kvakks in {day} hours, {most} in one claim"),
        format!("at most {LIVE} claims at once that have not lapsed"),
        format!("array of 1 to {most} strings"),
        format!("at most {} KiB", BODY_MAX / 1024),
        format!("one of {CONNECTIONS} of its machine's own"),
        format!("one of its machine's {PLACES} places"),
        format!("waits up to {} seconds", seconds(ADMIT)),
        format!(
            "end {} seconds before the {budget_wait}-second deadline",
            seconds(ANSWER_ROOM)
        ),
        format!("at most {} kvakks and 1 MiB", service::ROWS),
        format!("less than {} MiB free", service::RESERVE >> 20),
        format!("at most once every {} seconds", seconds(service::RETRY)),
        format!(
            "\"lapses_in\": {}",
            seconds(duration_from_ticks(board::TERM.unsigned_abs()))
        ),
        "\"at\": \"2026-12-23T10:00:00.0000000Z\"".to_owned(),
    ] {
        assert!(
            doc.contains(&phrase),
            "protocol.md no longer says: {phrase}"
        );
    }
    assert_eq!(service::PAGE_BYTES, 1 << 20);
}
