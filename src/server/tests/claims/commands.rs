//! The claim commands as someone runs them, their own code from the
//! arguments to the exit status, against the real listener, writer and
//! claims thread; and `kvakk --verdicts` beside those.

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::Mutex,
};

use super::*;
use crate::claims::verdicts::{self, Form};

/// What becomes of a connection on its way to the receiver.
#[derive(Clone)]
enum Fate {
    /// The request never arrives.
    Dropped,
    /// It is answered, and the answer never arrives.
    Unanswered,
    /// It never arrives, and something else answers: a status and a body.
    Taken(u16, String),
    /// It is answered, and the answer waits at a gate.
    Late(Gate),
}

/// Where an answer waits: passed once as it is there, and once as it may go
/// on.
#[derive(Clone)]
struct Gate(Arc<std::sync::Barrier>);

impl Gate {
    fn new() -> Self {
        Self(Arc::new(std::sync::Barrier::new(2)))
    }

    async fn pass(&self) {
        let gate = Arc::clone(&self.0);
        let passed = tokio::task::spawn_blocking(move || {
            gate.wait();
        });
        tokio::time::timeout(Duration::from_secs(20), passed)
            .await
            .expect("at the gate")
            .expect("passed");
    }
}

/// The way to a receiver, on which the posts to come meet their fates in
/// turn, and those after them none. A list always gets through.
struct Way {
    to: String,
    fates: Arc<Mutex<VecDeque<Fate>>>,
}

impl Way {
    fn new(receiver: SocketAddr) -> Self {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
        let to = format!("http://{}", listener.local_addr().expect("address"));
        let fates: Arc<Mutex<VecDeque<Fate>>> = Arc::default();
        let next = Arc::clone(&fates);
        // It ends with the test's process.
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // Each by itself, so that none waits for another's answer.
                let fates = Arc::clone(&next);
                std::thread::spawn(move || carry(stream, receiver, &fates));
            }
        });
        Self { to, fates }
    }

    /// The next command's posts all do, as often as it sends one again.
    fn fails(&self, fate: Fate) {
        let fates = std::iter::repeat_n(fate, 4);
        self.fates.lock().expect("fates").extend(fates);
    }

    /// The next post does.
    fn meets(&self, fate: Fate) {
        self.fates.lock().expect("fates").push_back(fate);
    }
}

fn carry(mut client: std::net::TcpStream, to: SocketAddr, fates: &Mutex<VecDeque<Fate>>) {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).unwrap_or(0) == 0 {
            return;
        }
        request.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&request).to_ascii_lowercase();
    let length = head
        .split_once("content-length: ")
        .and_then(|(_, rest)| rest.split("\r\n").next()?.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    client.read_exact(&mut body).expect("body");
    let fate = if head.starts_with("post") {
        fates.lock().expect("fates").pop_front()
    } else {
        None
    };
    if matches!(fate, Some(Fate::Dropped)) {
        return;
    }
    if let Some(Fate::Taken(status, body)) = fate {
        let length = body.len();
        write!(
            client,
            "HTTP/1.1 {status} X\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
        )
        .expect("answer");
        return;
    }
    let mut server = std::net::TcpStream::connect(to).expect("receiver");
    server.write_all(&request).expect("head");
    server.write_all(&body).expect("body");
    let mut answer = Vec::new();
    server.read_to_end(&mut answer).expect("answer");
    if let Some(Fate::Late(gate)) = &fate {
        gate.0.wait();
        gate.0.wait();
    }
    if !matches!(fate, Some(Fate::Unanswered)) {
        client.write_all(&answer).expect("answer");
    }
}

/// What a command gave: its exit status, output and what it told beside.
struct Ran {
    code: u8,
    out: String,
    told: String,
}

/// Someone at a terminal of the machine `Ops`.
#[derive(Clone)]
struct Person {
    name: &'static str,
    kept: PathBuf,
    to: String,
}

impl Person {
    async fn types(&self, line: &[&str]) -> Ran {
        self.types_with(line, "").await
    }

    async fn types_with(&self, line: &[&str], input: &str) -> Ran {
        let person = self.clone();
        let line: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
        let input = input.as_bytes().to_vec();
        let ran = tokio::task::spawn_blocking(move || {
            let (mut out, mut told) = (Vec::new(), String::new());
            let code = crate::commands::with(
                &mut crate::commands::Host {
                    to: Some(person.to),
                    user: Some(person.name.to_owned()),
                    kept: Ok(person.kept),
                    width: Some(80),
                    pauses: &[Duration::ZERO; 3],
                    input: &mut input.as_slice(),
                    out: &mut out,
                    tell: &mut |text| {
                        told.push_str(text);
                        told.push('\n');
                    },
                },
                &line[0],
                &line[1..],
            );
            let out = String::from_utf8(out).expect("text");
            Ran { code, out, told }
        });
        ran.await.expect("ran")
    }

    /// Claims `kvakks` and gives the claim's handle.
    async fn claims(&self, kvakks: &[&str]) -> String {
        let ran = self.types(&[&["claim"], kvakks].concat()).await;
        assert_eq!(ran.code, 0, "{}", ran.told);
        handle(&ran)
    }
}

/// The claim a command said it was making.
fn handle(ran: &Ran) -> String {
    let (_, rest) = ran.told.split_once("as claim ").expect("a claim");
    rest.lines().next().expect("a handle").to_owned()
}

fn short(kvakk: &str) -> &str {
    &kvakk[13..25]
}

struct Office {
    live: Live,
    dir: PathBuf,
    way: Way,
}

impl Office {
    async fn new(name: &str, alerts: usize) -> Self {
        let live = Live::new(name).await;
        for n in 0..alerts {
            live.alert(n).await;
        }
        let root = live.fixture.store.parent().and_then(Path::parent);
        let dir = root.expect("root").to_owned();
        let way = Way::new(live.address);
        Self { live, dir, way }
    }

    /// Someone with an account of their own.
    fn person(&self, name: &'static str) -> Person {
        Person {
            name,
            kept: self.dir.join("home").join(name).join("kvakk"),
            to: self.way.to.clone(),
        }
    }

    fn verdicts(&self, form: Form) -> String {
        let root = crate::data::Root::at(&self.dir).expect("root");
        verdicts::read(&root, i64::MIN, form).expect("verdicts")
    }
}

/// A whole session of two people with an account each, as they see it, and
/// the owner reading what came of it while kvakk runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_from_the_list_to_the_verdict() {
    let office = Office::new("commands-session", 3).await;
    let (kim, noor) = (office.person("kim"), office.person("noor"));
    let told = office.live.fixture.outbox.end();
    let mut all = office.live.open().await;
    all.reverse();
    let list = kim.types(&["open"]).await;
    assert_eq!((list.code, list.told.as_str()), (0, ""));
    let rows: Vec<&str> = list.out.lines().filter(|l| !l.starts_with(' ')).collect();
    for (row, kvakk) in rows.iter().zip(&all) {
        assert!(row.starts_with(&format!("{}  2", short(kvakk))), "{row}");
        assert!(row.ends_with(" UTC  H0: critical"), "{row}");
    }
    assert_eq!(rows[3], "3 alerts open; the newest is last");
    assert!(list.out.lines().all(|l| l.chars().count() <= 100));

    let ran = kim.types(&["claim", short(&all[0]), short(&all[1])]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let claim = handle(&ran);
    let want = format!(
        "Claim {claim} holds these for 15 minutes:\n  {}  H0: critical\n  {}  H0: critical\n",
        short(&all[0]),
        short(&all[1])
    );
    assert!(ran.out.starts_with(&want), "{}", ran.out);

    // The other learns who has it, and what is left to take.
    let ran = noor.types(&["claim", short(&all[1]), short(&all[2])]).await;
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    let want = format!(
        "\nkvakk claim: nothing was done, because of this one:\n  {}  H0: critical\n      claimed by kim on Ops, 15 minutes left\nFor the others: kvakk claim {}\n",
        short(&all[1]),
        short(&all[2])
    );
    assert!(ran.told.ends_with(&want), "{}", ran.told);
    // It is no claim of hers.
    let ran = noor.types(&["claims"]).await;
    assert!(
        ran.out
            .starts_with("No claim made here is known to hold anything.\n1 more")
    );
    let ran = noor
        .types(&["resolve", &claim, "fixed", "x", "--all"])
        .await;
    assert_eq!(ran.code, 2);
    let list = noor.types(&["open", &all[1]]).await;
    let row = list.out.lines().next().expect("row");
    assert!(row.starts_with(&all[1]) && row.ends_with("(kim on Ops, 15 minutes left)"));

    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    // What is for good says of which: nothing is left to be understood.
    let ran = kim.types(&["resolve", &claim, "fixed", "x"]).await;
    assert_eq!(ran.code, 2);
    assert!(ran.told.contains("made for 2 alerts: say --all, or --only"));
    let only = kim
        .types(&[
            "resolve",
            &claim,
            "harmless",
            "A drill",
            "--only",
            short(&all[0]),
        ])
        .await;
    assert_eq!(only.code, 0, "{}", only.told);
    let said = "Removed the task.\nPassword \u{1b}[31mchanged\n";
    // No character of a terminal's own gets in.
    let bad = kim
        .types_with(&["resolve", &claim, "fixed", "-", "--all"], said)
        .await;
    assert_eq!(bad.code, 2);
    let said = "Removed the task.\n\u{202e}Password changed\n";
    let rest = kim
        .types_with(&["resolve", &claim, "fixed", "-", "--all"], said)
        .await;
    assert_eq!(
        (rest.code, rest.out),
        (
            0,
            format!("Resolved as fixed:\n  {}  H0: critical\n", short(&all[1]))
        )
    );
    let again = kim.types(&["resolve", &claim, "fixed", "x", "--all"]).await;
    assert_eq!(again.code, 1);
    assert!(again.told.contains("resolved or released already"));
    let gone = kim.types(&["claim", short(&all[0])]).await;
    assert_eq!(gone.code, 2);
    // By its whole name kvakk says why.
    let gone = noor.types(&["claim", &all[0]]).await;
    assert_eq!(gone.code, 1);
    assert!(
        gone.told
            .contains("resolved already as harmless, on Ops at 2")
    );

    the_owner_reads(&office, &all, said);
    // Nothing of it reached the phone or the alert store.
    assert_eq!(office.live.fixture.outbox.end(), told);
    let records = office.live.finish().await;
    assert!(!records.iter().any(|r| matches!(r, Record::PathRefused(..))));
}

/// Both resolutions of the session, beside the running kvakk.
fn the_owner_reads(office: &Office, all: &[String], said: &str) {
    let text = office.verdicts(Form::Text(Some(80)));
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines[0].ends_with(" UTC  harmless, by kim on Ops"),
        "{text}"
    );
    assert_eq!(lines[1], "  | A drill");
    assert!(lines[2].starts_with(&format!("  {}  2", all[0])));
    assert!(lines[2].ends_with(" UTC  H0: critical"));
    assert!(lines[3].starts_with("      | ") && lines[3].contains("other-0"));
    assert!(text.contains("\n  | Removed the task.\n  | \\u{202e}Password changed\n"));
    let json = office.verdicts(Form::Json);
    let second: Value = serde_json::from_str(json.lines().nth(1).expect("two")).expect("JSON");
    assert_eq!(second["message"], said);
    assert_eq!(
        (&second["verdict"], &second["by"]),
        (&json!("fixed"), &json!("kim"))
    );
    assert_eq!(second["kvakks"][0]["kvakk"], all[1]);
    assert_eq!(second["kvakks"][0]["message"]["title"], "H0: critical");
}

/// Two with one account, and so one folder, at the same moment: one gets the
/// alert, and nothing the other can type then acts for that claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_on_one_account_one_wins() {
    let office = Office::new("commands-race", 6).await;
    let shared = office.person("shared");
    let all = office.live.open().await;
    let mut said = String::new();
    for kvakk in &all {
        let line = ["claim", kvakk, "--json"];
        let (one, two) = tokio::join!(shared.types(&line), shared.types(&line));
        let (won, lost) = if one.code == 0 {
            (one, two)
        } else {
            (two, one)
        };
        assert_eq!((won.code, lost.code), (0, 1), "{}{}", won.told, lost.told);
        for ran in [&won, &lost] {
            said.push_str(&format!("{}{}", ran.out, ran.told));
        }
        let (won_as, lost_as) = (handle(&won), handle(&lost));
        assert_ne!(won_as, lost_as);
        let answer: Value = serde_json::from_str(&won.out).expect("a line of JSON");
        assert_eq!(
            (&answer["claim"], &answer["status"]),
            (&json!(won_as), &json!(200))
        );
        assert_eq!(answer["answer"]["kvakks"], json!([kvakk]));
        let answer: Value = serde_json::from_str(&lost.out).expect("a line of JSON");
        assert_eq!(
            (&answer["status"], &answer["answer"]["why"]),
            (&json!(409), &json!("kvakks"))
        );
        // The loser's own claim is good for nothing.
        for line in [
            vec!["resolve", &lost_as, "fixed", "x"],
            vec!["renew", &lost_as],
            vec!["release", &lost_as],
        ] {
            let ran = shared.types(&line).await;
            assert_eq!(ran.code, 1, "{line:?}");
            said.push_str(&format!("{}{}", ran.out, ran.told));
            assert!(ran.told.contains("knows no claim"), "{}", ran.told);
        }
        assert_eq!(
            shared.types(&["resolve", &won_as, "fixed", "x"]).await.code,
            0
        );
    }
    assert!(office.live.open().await.is_empty());
    let file = shared.kept.join("claims.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(file).expect("read")).expect("JSON");
    // No claim id reaches a screen, whatever is asked.
    let shown = shared.types(&["claims", "--all", "--json"]).await.out;
    said.push_str(&shown);
    for claim in kept["claims"].as_array().expect("claims") {
        assert!(!said.contains(claim["id"].as_str().expect("id")));
    }
    assert_eq!(shown.lines().count(), 2 * all.len());
    office.live.finish().await;
}

/// The answer to a claim is lost, all four times it is sent, and everything
/// someone may do next comes out right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_whose_answer_is_lost_still_works() {
    let office = Office::new("commands-lost-claim", 4).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let lost = async |kvakk: &str| {
        office.way.fails(Fate::Unanswered);
        let ran = kim.types(&["claim", kvakk]).await;
        assert_eq!(ran.code, 75);
        let claim = handle(&ran);
        let what = format!("To find out: kvakk retry {claim}\n");
        assert!(ran.told.ends_with(&what), "{}", ran.told);
        claim
    };

    // It is known here, though not how it stands.
    let claim = lost(&all[0]).await;
    let ran = kim.types(&["claims"]).await;
    assert!(ran.out.contains(&format!(
        "no answer yet, so it may hold these: kvakk retry {claim}"
    )));
    // Claimed anew it is refused, and which claim may be in the way is
    // said, but not used.
    let ran = kim.types(&["claim", &all[0]]).await;
    assert_eq!(ran.code, 1);
    assert!(
        ran.told
            .contains(&format!("If that one is yours: kvakk retry {claim}"))
    );
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert!(
        ran.out
            .starts_with(&format!("Claim {claim} holds these for 15 minutes:"))
    );
    // Once told, there is nothing to find out.
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!((ran.code, ran.told.as_str()), (0, ""));

    // Resolved, renewed and released without a word of it before.
    let claim = lost(&all[1]).await;
    let ran = kim.types(&["resolve", &claim, "harmless", "a drill"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let claim = lost(&all[2]).await;
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    assert_eq!(kim.types(&["release", &claim]).await.code, 0);

    // One that never arrived: only a retry claims it then.
    office.way.fails(Fate::Dropped);
    let ran = kim.types(&["claim", &all[3]]).await;
    assert_eq!(ran.code, 75);
    let claim = handle(&ran);
    let refused = kim.types(&["renew", &claim]).await;
    assert_eq!(refused.code, 1);
    assert!(refused.told.contains("knows no claim"));
    let refused = kim.types(&["resolve", &claim, "fixed", "x"]).await;
    assert_eq!(refused.code, 1);
    assert!(office.live.open().await.contains(&all[3]));
    // A resolution that got no answer is not dropped for that, only given up.
    office.way.fails(Fate::Dropped);
    let ran = kim.types(&["resolve", &claim, "fixed", "x"]).await;
    assert_eq!(ran.code, 75);
    let refused = kim.types(&["retry", &claim]).await;
    assert_eq!(refused.code, 1);
    let what = format!("To give it up: kvakk retry {claim} --forget\n");
    assert!(refused.told.ends_with(&what), "{}", refused.told);
    let forget = ["retry", &claim, "--forget"];
    assert_eq!(kim.types(&forget).await.code, 0);
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert_eq!(kim.types(&["resolve", &claim, "fixed", "x"]).await.code, 0);
    office.live.finish().await;
}

/// The answer to a resolution is lost: the very words can be sent again
/// though nobody could type them a second time, nothing else is resolved
/// meanwhile, and a release says what it cannot know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resolution_whose_answer_is_lost_is_found_again() {
    let office = Office::new("commands-lost-verdict", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let names: Vec<&str> = all.iter().map(String::as_str).collect();
    let claim = kim.claims(&names).await;
    let resolve = ["resolve", &claim, "fixed", "-", "--only", short(&all[0])];
    office.way.fails(Fate::Unanswered);
    let ran = kim.types_with(&resolve, "Report of 10:01\n").await;
    assert_eq!((ran.code, ran.out.as_str()), (75, ""));
    assert!(ran.told.contains("It is not known whether it was done"));
    assert_eq!(ran.told.matches("trying again").count(), 3);
    let shown = kim.types(&["claims"]).await.out;
    let want = format!("  Resolving 1 alert as fixed got no answer yet: kvakk retry {claim}\n");
    assert!(shown.contains(&want), "{shown}");
    // Other words, or another alert, would leave two to choose between.
    let ran = kim.types_with(&resolve, "Report of 10:02\n").await;
    assert_eq!(ran.code, 1);
    assert!(
        ran.told
            .contains("nothing was sent, as the resolution of 1 alert as fixed")
    );
    let other = ["resolve", &claim, "fixed", "x", "--only", short(&all[1])];
    assert_eq!(kim.types(&other).await.code, 1);
    // With no word of the claim either, what asks after the claim must not
    // send the resolution.
    let ran = kim.types(&["claims"]).await;
    assert!(!ran.out.contains("may hold these"), "{}", ran.out);
    // Renewing goes on, and so does releasing, which cannot tell.
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    let ran = kim.types(&["release", &claim]).await;
    assert_eq!(ran.code, 0);
    assert!(ran.out.contains("may have been stored"), "{}", ran.out);
    // The claim is over, and the retry still proves it was stored.
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert_eq!(
        ran.out,
        format!("Resolved as fixed:\n  {}  H0: critical\n", short(&all[0]))
    );
    assert_eq!(kim.types(&other).await.code, 1);
    assert_eq!(office.verdicts(Form::Json).lines().count(), 1);

    // One that never arrived is given up for another.
    let claim = kim.claims(&names[1..]).await;
    office.way.fails(Fate::Dropped);
    let wrong = ["resolve", &claim, "harmless", "x", "--all"];
    assert_eq!(kim.types(&wrong).await.code, 75);
    assert_eq!(kim.types(&["retry", &claim, "--forget"]).await.code, 0);
    assert_eq!(kim.types(&["retry", &claim, "--forget"]).await.code, 1);
    let right = ["resolve", &claim, "escalated", "Told Noor", "--all"];
    assert_eq!(kim.types(&right).await.code, 0);
    let verdicts = office.verdicts(Form::Text(None));
    assert!(!verdicts.contains("harmless"));
    assert!(verdicts.contains("Told Noor"));
    office.live.finish().await;
}

/// A claim refused once and sent again when its alert is free: if that
/// answer is lost it is listed, as it may hold the alert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_claim_sent_again_is_open_business() {
    let office = Office::new("commands-refused", 1).await;
    let (kim, noor) = (office.person("kim"), office.person("noor"));
    let all = office.live.open().await;
    let first = kim.claims(&[&all[0]]).await;
    let second = handle(&noor.types(&["claim", &all[0]]).await);
    assert_eq!(kim.types(&["release", &first]).await.code, 0);
    office.way.fails(Fate::Unanswered);
    assert_eq!(noor.types(&["retry", &second]).await.code, 75);
    let shown = noor.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("may hold these: kvakk retry {second}")));
    let ran = noor.types(&["resolve", &second, "harmless", "x"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    office.live.finish().await;
}

/// A refusal that arrives late says nothing of what was sent since: not that
/// a claim granted meanwhile is refused, nor that a resolution stored
/// meanwhile need not be found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_read_late_settles_nothing_sent_since() {
    let office = Office::new("commands-late", 2).await;
    let (kim, noor) = (office.person("kim"), office.person("noor"));
    let all = office.live.open().await;
    let first = kim.claims(&[&all[0]]).await;
    let second = handle(&noor.types(&["claim", &all[0]]).await);
    let gate = Gate::new();
    office.way.meets(Fate::Late(gate.clone()));
    let retry = ["retry", second.as_str()];
    let (late, ()) = tokio::join!(noor.types(&retry), async {
        gate.pass().await;
        assert_eq!(kim.types(&["release", &first]).await.code, 0);
        office.way.fails(Fate::Unanswered);
        assert_eq!(noor.types(&retry).await.code, 75);
        gate.pass().await;
    });
    assert_eq!(late.code, 1);
    let shown = noor.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("may hold these: kvakk retry {second}")));

    // The claim itself is what comes late here, after a resolution of it.
    office.way.fails(Fate::Dropped);
    let claim = handle(&kim.types(&["claim", &all[1]]).await);
    let file = std::fs::read(kim.kept.join("claims.json")).expect("read");
    let kept: Value = serde_json::from_slice(&file).expect("JSON");
    let kept = kept["claims"]
        .as_array()
        .and_then(|c| c.last())
        .expect("one");
    let sent = json!({"claim": kept["id"], "by": "kim", "kvakks": [all[1]]});
    office.way.meets(Fate::Late(gate.clone()));
    let resolve = ["resolve", claim.as_str(), "fixed", "-"];
    let retry = ["retry", claim.as_str()];
    let (late, ()) = tokio::join!(kim.types_with(&resolve, "Seen 10:01"), async {
        gate.pass().await;
        assert_eq!(office.live.post(1, "claim", &sent).await.0, 200);
        office.way.fails(Fate::Unanswered);
        assert_eq!(kim.types(&retry).await.code, 75);
        gate.pass().await;
    });
    assert_eq!(late.code, 1);
    let ran = kim.types(&retry).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert!(ran.out.starts_with("Resolved as fixed:"), "{}", ran.out);
    office.live.finish().await;
}

/// Neither the claim nor a resolution under it got an answer. Whatever asks
/// after the claim leads to finding that out, never to resolving; the retry
/// that does is named beside the resolution, and sends all of it or nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advice_about_a_claim_never_resolves() {
    let office = Office::new("commands-advice", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    office.way.fails(Fate::Unanswered);
    let line = ["claim", &all[0], &all[1], &all[2]];
    let claim = handle(&kim.types(&line).await);
    office.way.fails(Fate::Dropped);
    let two = format!("{},{}", all[0], all[1]);
    let resolve = ["resolve", &claim, "harmless", "x", "--only", &two];
    assert_eq!(kim.types(&resolve).await.code, 75);

    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("may hold these: kvakk renew {claim}\n")));
    assert!(shown.contains(&format!("got no answer yet: kvakk retry {claim}\n")));
    let ran = kim.types(&["claim", &all[2]]).await;
    let want = format!("If that one is yours: kvakk renew {claim}\n");
    assert!(ran.told.ends_with(&want), "{}", ran.told);
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    assert_eq!(office.live.open().await.len(), 3);

    // One of the two let go: the retry is still of both, and so of none.
    let line = ["release", &claim, "--only", &all[0]];
    assert_eq!(kim.types(&line).await.code, 0);
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!(ran.code, 1);
    assert!(ran.told.contains("nobody holds it, this claim included"));
    let rest = format!(
        "For the others: kvakk resolve {claim} harmless MESSAGE --only {}",
        short(&all[1])
    );
    assert!(ran.told.contains(&rest), "{}", ran.told);
    assert_eq!(office.live.open().await.len(), 3);
    office.live.finish().await;
}

/// A store restored from before an alert gives the next one the same message
/// id. The verdict on the first is never shown as one on the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_is_shown_with_its_own_alert_or_none() {
    let office = Office::new("commands-restored", 0).await;
    let kim = office.person("kim");
    let store = office.live.fixture.store.clone();
    let before = std::fs::read(&store).expect("store");
    office.live.alert(1).await;
    let old = office.live.open().await.remove(0);
    let claim = kim.claims(&[&old]).await;
    let resolve = ["resolve", &claim, "fixed", "Dealt with"];
    assert_eq!(kim.types(&resolve).await.code, 0);
    assert!(office.verdicts(Form::Json).contains("other-1"));
    let Office { live, dir, way } = office;
    live.finish().await;
    std::fs::write(&store, before).expect("restore");
    std::fs::remove_file(dir.join("whois.sock")).expect("socket");
    let live = Live::over(TailnetFixture::open(&dir, PINNED, MACHINES).await).await;
    live.alert(2).await;
    let lines = live.fixture.outbox.poll_lines(&crate::publish::Since::All);
    let new: Value = serde_json::from_slice(lines.last().expect("alert")).expect("line");
    assert_eq!(new["id"], old[..12], "not the same id, so nothing is tried");
    let office = Office { live, dir, way };
    let text = office.verdicts(Form::Text(None));
    assert!(text.contains("Dealt with") && !text.contains("other-2"));
    assert!(text.contains(&format!("  {old}  (not in the store any more)\n")));
    office.live.finish().await;
}

/// What cannot be kept is not sent; an answer that cannot be kept is told
/// all the same, and the claim is no worse for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_is_sent_that_cannot_be_kept() {
    let office = Office::new("commands-full", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0]]).await;
    let new = kim.kept.join("claims.json.new");
    std::fs::create_dir(&new).expect("in the way");
    for line in [
        vec!["claim", &all[1]],
        vec!["resolve", &claim, "fixed", "x"],
    ] {
        let ran = kim.types(&line).await;
        assert_eq!(ran.code, 74, "{line:?}");
        assert!(ran.told.contains("cannot write in"), "{}", ran.told);
    }
    let (_, page) = office.live.ask(1, "GET /v1/open", "").await;
    assert_eq!(page["open"], 2);
    assert_eq!(page["kvakks"][1]["state"], "free", "a claim was sent");
    let ran = kim.types(&["renew", &claim]).await;
    assert_eq!(ran.code, 0);
    assert!(ran.told.contains("could not be noted here"), "{}", ran.told);
    std::fs::remove_dir(&new).expect("out of the way");
    std::fs::write(kim.kept.join("claims.json"), "{").expect("damage");
    let ran = kim.types(&["claim", &all[1]]).await;
    assert_eq!(ran.code, 74);
    let (_, page) = office.live.ask(2, "GET /v1/open", "").await;
    assert_eq!(page["kvakks"][1]["state"], "free");
    // The list needs nothing kept.
    assert_eq!(kim.types(&["open"]).await.code, 0);
    // Nobody there.
    let ran = kim.types(&["open", "--to", "http://127.0.0.1:1"]).await;
    assert_eq!(ran.code, 75);
    office.live.finish().await;
}

/// More than a page, and none missing or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_page_of_the_list_is_read() {
    let office = Office::new("commands-pages", 103).await;
    let ran = office.person("kim").types(&["open", "--json"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let rows: Vec<Value> = ran
        .out
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line of JSON"))
        .collect();
    assert_eq!(rows.len(), 103);
    for (n, row) in rows.iter().enumerate() {
        let text = row["message"]["message"].as_str().expect("text");
        assert!(text.contains(&format!("other-{n}\"")), "{n}: {text}");
    }
    office.live.finish().await;
}

/// Something that answers for kvakk, about alerts nobody asked of or with
/// more than belongs there: nothing is taken for done or refused, and what is
/// kept stays whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_is_not_kvakks_settles_nothing() {
    let office = Office::new("commands-not-kvakk", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0], &all[1]]).await;
    let strange = "9fQ2LmXw07Bd-51d27be4860f3a9c";
    let refusal = |why: &str, kvakk: &str| {
        json!({"ok": false, "refused": "no", "why": why,
               "kvakks": [{"kvakk": kvakk, "why": "free"}]})
        .to_string()
    };
    let resolve = ["resolve", &claim, "fixed", "x", "--only", &all[0]];
    for body in [
        refusal("kvakks", strange),
        // Of the claim, but not of what was asked.
        refusal("kvakks", &all[1]),
        r#"{"ok":false,"refused":"no"}"#.to_owned(),
        "<html>".to_owned(),
    ] {
        office.way.meets(Fate::Taken(409, body.clone()));
        assert_eq!(kim.types(&resolve).await.code, 75, "{body}");
        let shown = kim.types(&["claims"]).await;
        assert!(shown.out.contains("got no answer yet"), "{body}");
    }
    let none = json!({"ok": true, "kvakks": [], "renewals": 0, "lapses_in": 900});
    let other = json!({"ok": true, "kvakks": [strange], "renewals": 0, "lapses_in": 900});
    for body in [none, other] {
        office.way.fails(Fate::Taken(200, body.to_string()));
        assert_eq!(kim.types(&["renew", &claim]).await.code, 75, "{body}");
    }
    // Nor does a word that means something in a 409 mean it elsewhere.
    office.way.fails(Fate::Dropped);
    let lost = handle(&kim.types(&["claim", &all[0]]).await);
    office
        .way
        .meets(Fate::Taken(400, refusal("kvakks", &all[0])));
    let ran = kim.types(&["resolve", &lost, "fixed", "x"]).await;
    assert_eq!(ran.code, 1);
    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("may hold these: kvakk retry {lost}")));
    // A refusal for good with names it has no use for: those are not kept.
    office
        .way
        .meets(Fate::Taken(400, refusal("kvakks", strange)));
    assert_eq!(kim.types(&resolve).await.code, 1);
    office.way.meets(Fate::Taken(409, refusal("over", strange)));
    assert_eq!(kim.types(&resolve).await.code, 1);
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    assert_eq!(kim.types(&resolve).await.code, 0);
    assert_eq!(office.live.open().await, all[1..]);
    office.live.finish().await;
}
