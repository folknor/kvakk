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
    /// The request waits at a gate before it goes on, to a fate or none.
    Held(Gate, Option<Box<Fate>>),
}

/// Where a request or an answer waits: passed once as it is there, and once
/// as it may go on.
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
    let mut fate = if head.starts_with("post") {
        fates.lock().expect("fates").pop_front()
    } else {
        None
    };
    if let Some(Fate::Held(gate, next)) = fate {
        gate.0.wait();
        gate.0.wait();
        fate = next.map(|f| *f);
    }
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
        let input = input.to_owned();
        let ran = tokio::task::spawn_blocking(move || {
            let line: Vec<&str> = line.iter().map(String::as_str).collect();
            person.runs(&line, &input)
        });
        ran.await.expect("ran")
    }

    /// The same on this thread.
    fn runs(&self, line: &[&str], input: &str) -> Ran {
        let line: Vec<String> = line.iter().map(|a| (*a).to_owned()).collect();
        let (mut out, mut told) = (Vec::new(), String::new());
        let code = crate::commands::with(
            &mut crate::commands::Host {
                to: Some(self.to.clone()),
                user: Some(self.name.to_owned()),
                kept: Ok(self.kept.clone()),
                width: 80,
                terminal: true,
                typed: false,
                pauses: &[Duration::ZERO; 3],
                input: &mut input.as_bytes(),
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
    rest.split(',').next().expect("a handle").to_owned()
}

/// The resolution a command said it kept.
fn kept(ran: &Ran) -> String {
    let (_, rest) = ran
        .told
        .split_once("resolution is kept as ")
        .unwrap_or_else(|| panic!("no resolution: {}", ran.told));
    rest.split(',').next().expect("a name").to_owned()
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
        let mut out = String::new();
        verdicts::read(&root, i64::MIN, form, |entry| {
            out.push_str(entry);
            Ok(true)
        })
        .expect("verdicts");
        out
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
    the_list_reads(&kim, &all).await;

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
        ", by noor\nkvakk claim: nothing was done, because of this one:\n  {}  H0: critical\n      claimed by kim on Ops, 15 minutes left\nFor the others: kvakk claim {}\n",
        short(&all[1]),
        short(&all[2])
    );
    assert!(ran.told.ends_with(&want), "{}", ran.told);
    // It is no claim of hers.
    let ran = noor.types(&["claims"]).await;
    assert!(
        ran.out
            .starts_with("No claim made here is known to hold anything.\nThis is as")
    );
    let ran = noor
        .types(&["resolve", &claim, "fixed", "x", "--all"])
        .await;
    assert_eq!(ran.code, 2);
    let list = noor.types(&["open", &all[1]]).await;
    let row = list.out.lines().next().expect("row");
    assert!(row.starts_with(&all[1]), "{row}");
    assert!(
        list.out.contains("(kim on Ops, 15 minutes left)") || list.out.contains("minutes left)")
    );

    // Too early to extend it, and so it says.
    let ran = kim.types(&["renew", &claim]).await;
    assert_eq!(ran.code, 0);
    let want = format!(
        "Not extended, as less than 5 minutes have passed since the last time. It can be in 5 minutes.\nClaim {claim} holds these for 15 minutes:\n"
    );
    assert!(ran.out.starts_with(&want), "{}", ran.out);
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
    // And nobody has to write it again.
    assert!(
        bad.told
            .contains(r"Removed\x20the\x20task.\nPassword\x20\x1b[31mchanged\n")
    );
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
    // Lost to someone else or mistyped: by either name the same status.
    let gone = kim.types(&["claim", short(&all[0])]).await;
    assert_eq!(gone.code, 1);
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

/// A row for each alert, oldest first, and what to type next.
async fn the_list_reads(kim: &Person, all: &[String]) {
    let list = kim.types(&["open"]).await;
    assert_eq!((list.code, list.told.as_str()), (0, ""));
    let rows: Vec<&str> = list.out.lines().filter(|l| !l.starts_with(' ')).collect();
    for (row, kvakk) in rows.iter().zip(all) {
        assert!(row.starts_with(&format!("{}  2", short(kvakk))), "{row}");
        assert!(row.ends_with(" UTC (just now)  H0: critical"), "{row}");
    }
    let newest = short(&all[2]);
    assert_eq!(
        rows[3..],
        [
            "3 alerts open; the newest is last",
            &format!("To read all of one: kvakk open {newest}"),
            &format!("To take it on:      kvakk claim {newest}"),
        ]
    );
    assert!(list.out.lines().all(|l| l.chars().count() <= 80));
}

/// Both resolutions of the session, beside the running kvakk.
fn the_owner_reads(office: &Office, all: &[String], said: &str) {
    let text = office.verdicts(Form::Text(120));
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
            vec!["resolve", &lost_as, "fixed", "x"],
        ] {
            let ran = shared.types(&line).await;
            assert_eq!(ran.code, 1, "{line:?}");
            said.push_str(&format!("{}{}", ran.out, ran.told));
            assert!(ran.told.contains("no grant of it is noted"), "{}", ran.told);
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
        let what = format!(
            "\nTo find out, and keep it if it was: kvakk renew {claim}\nTo send it again, which takes the alerts on if it was not: kvakk retry {claim}\n"
        );
        assert!(ran.told.ends_with(&what), "{}", ran.told);
        claim
    };

    // It is known here, though not how it stands.
    let claim = lost(&all[0]).await;
    let ran = kim.types(&["claims"]).await;
    assert!(ran.out.contains(&format!(
        "no answer yet, so it may hold these: kvakk renew {claim} finds out"
    )));
    // Claimed anew it is refused, and which claim may be in the way is
    // said, but not used.
    let ran = kim.types(&["claim", &all[0]]).await;
    assert_eq!(ran.code, 1);
    assert!(
        ran.told
            .contains(&format!("If it is yours: kvakk renew {claim}"))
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
    let what = format!("To take the alerts on after all: kvakk retry {claim}\n");
    assert!(refused.told.ends_with(&what), "{}", refused.told);
    // Asking took nothing on, and what is known not to be held is not listed.
    let (_, page) = office.live.ask(1, "GET /v1/open", "").await;
    assert!(
        page["kvakks"]
            .as_array()
            .expect("rows")
            .iter()
            .all(|r| r["state"] == "free" || r["kvakk"] != json!(all[3]))
    );
    assert!(!kim.types(&["claims"]).await.out.contains(&claim));
    let refused = kim.types(&["resolve", &claim, "fixed", "x"]).await;
    assert_eq!(refused.code, 1);
    assert!(office.live.open().await.contains(&all[3]));
    // A resolution that got no answer is not dropped for that, only given up.
    office.way.fails(Fate::Dropped);
    let ran = kim.types(&["resolve", &claim, "fixed", "x"]).await;
    assert_eq!(ran.code, 75);
    let name = kept(&ran);
    let refused = kim.types(&["retry", &name]).await;
    assert_eq!(refused.code, 1);
    assert!(
        refused.told.contains("may have been stored"),
        "{}",
        refused.told
    );
    let what = format!("To stop waiting for it: kvakk retry {name} --forget\n");
    assert!(refused.told.ends_with(&what), "{}", refused.told);
    assert_eq!(kim.types(&["retry", &claim, "--forget"]).await.code, 1);
    assert_eq!(kim.types(&["retry", &name, "--forget"]).await.code, 0);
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
    let name = kept(&ran);
    let shown = kim.types(&["claims"]).await.out;
    let want = format!(
        "  Resolving 1 alert as fixed has no answer noted here: kvakk retry {name}\n    | Report of 10:01\n"
    );
    assert!(shown.contains(&want), "{shown}");
    // Other words, or another alert, would leave two to choose between.
    let ran = kim.types_with(&resolve, "Report of 10:02\n").await;
    assert_eq!(ran.code, 1);
    assert!(
        ran.told
            .contains(&format!("your resolution {name} of 1 alert as fixed"))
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
    assert!(ran.out.contains("If it was stored"), "{}", ran.out);
    // The claim itself is never what a retry of one of these sends, nor the
    // other way round.
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!((ran.code, ran.out.as_str()), (1, ""));
    assert!(ran.told.contains(&format!("kvakk retry {name}")));
    // The claim is over, and the retry still proves it was stored.
    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert_eq!(
        ran.out,
        format!("Resolved as fixed:\n  {}  H0: critical\n", short(&all[0]))
    );
    let again = kim.types(&["retry", &name]).await;
    assert_eq!(again.code, 0);
    assert!(again.out.starts_with("Nothing to send again"));
    assert_eq!(kim.types(&other).await.code, 1);
    assert_eq!(office.verdicts(Form::Json).lines().count(), 1);

    // One that never arrived is given up for another.
    let claim = kim.claims(&names[1..]).await;
    office.way.fails(Fate::Dropped);
    let wrong = ["resolve", &claim, "harmless", "x", "--all"];
    let name = kept(&kim.types(&wrong).await);
    assert_eq!(kim.types(&["retry", &name, "--forget"]).await.code, 0);
    assert_eq!(kim.types(&["retry", &name, "--forget"]).await.code, 1);
    // Given up, it is never sent, whatever advice is still on the screen.
    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 1);
    assert_eq!(office.live.open().await.len(), 2);
    let right = ["resolve", &claim, "escalated", "Told Noor", "--all"];
    assert_eq!(kim.types(&right).await.code, 0);
    let verdicts = office.verdicts(Form::Text(80));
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
    assert!(shown.contains(&format!("may hold these: kvakk renew {second}")));
    let ran = noor.types(&["resolve", &second, "harmless", "x"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    office.live.finish().await;
}

/// Whoever is sending a claim or a resolution keeps others from sending the
/// same, or another resolution, at once: they are told to wait, and nothing
/// that is only under way is taken for lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_under_way_is_waited_for() {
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
        let ran = noor.types(&retry).await;
        assert_eq!(ran.code, 75);
        assert!(ran.told.contains("wait until that one is done"));
        gate.pass().await;
    });
    assert_eq!(late.code, 1);
    assert_eq!(noor.types(&retry).await.code, 0);

    let claim = kim.claims(&[&all[1]]).await;
    office.way.meets(Fate::Late(gate.clone()));
    let resolve = ["resolve", claim.as_str(), "fixed", "Seen 10:01"];
    let other = ["resolve", claim.as_str(), "harmless", "x"];
    let (done, ()) = tokio::join!(kim.types(&resolve), async {
        gate.pass().await;
        let ran = kim.types(&other).await;
        assert_eq!((ran.code, ran.out.as_str()), (75, ""));
        assert!(!ran.told.contains("--forget"), "{}", ran.told);
        // What is waiting is not for others to give up either.
        let book = std::fs::read(kim.kept.join("claims.json")).expect("read");
        let book: Value = serde_json::from_slice(&book).expect("JSON");
        let name = book["resolutions"][0]["name"].as_str().expect("name");
        assert_eq!(kim.types(&["retry", name, "--forget"]).await.code, 75);
        gate.pass().await;
    });
    assert_eq!(done.code, 0, "{}", done.told);
    assert_eq!(kim.types(&other).await.code, 1);
    assert_eq!(office.verdicts(Form::Json).lines().count(), 1);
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
    let ran = kim.types(&resolve).await;
    assert_eq!(ran.code, 75);
    let name = kept(&ran);

    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("may hold these: kvakk renew {claim} ")));
    assert!(shown.contains(&format!("has no answer noted here: kvakk retry {name}\n")));
    let ran = kim.types(&["claim", &all[2]]).await;
    let want = format!("If it is yours: kvakk renew {claim}\n");
    assert!(ran.told.ends_with(&want), "{}", ran.told);
    // Nor does a retry of the claim itself.
    assert_eq!(kim.types(&["retry", &claim]).await.code, 0);
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    assert_eq!(office.live.open().await.len(), 3);

    // One of the two let go: the retry is still of both, and so of none.
    let line = ["release", &claim, "--only", &all[0]];
    assert_eq!(kim.types(&line).await.code, 0);
    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 1);
    assert!(ran.told.contains("nobody holds it, this claim included"));
    let rest = format!(
        "in the same words: kvakk resolve {claim} harmless --words {name} --only {}\n",
        short(&all[1])
    );
    assert!(ran.told.ends_with(&rest), "{}", ran.told);
    assert_eq!(office.live.open().await.len(), 3);
    office.live.finish().await;
}

/// Words refused with a resolution are never written twice: they are used by
/// name, as often as it takes, for another claim too, and by no other name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_outlive_the_resolution_they_were_for() {
    let office = Office::new("commands-words", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0], &all[1]]).await;
    // One of them goes to another machine meanwhile.
    let line = ["release", &claim, "--only", &all[1]];
    assert_eq!(kim.types(&line).await.code, 0);
    let theirs = json!({"claim": id(7), "kvakks": [all[1]], "by": "noor"});
    assert_eq!(office.live.post(2, "claim", &theirs).await.0, 200);
    let both = format!("{},{}", all[0], all[1]);
    let line = ["resolve", &claim, "fixed", "-", "--only", &both];
    let ran = kim.types_with(&line, "A long report\nof two lines\n").await;
    assert_eq!(ran.code, 1);
    let (_, advice) = ran.told.split_once("same words: kvakk ").expect("advice");
    let advice: Vec<&str> = advice.split_whitespace().collect();
    let name = advice[4];
    // Refused, it is not sent again by a retry; its words are listed.
    assert_eq!(kim.types(&["retry", name]).await.code, 1);
    let shown = kim.types(&["claims"]).await.out;
    assert!(
        shown.contains(&format!(
            "--words {name}\n    | A long report\n    | of two lines\n"
        )),
        "{shown}"
    );
    // Other words refused since are another's name.
    let wrong = ["resolve", &claim, "fixed", "Others", "--only", &both];
    assert_eq!(kim.types(&wrong).await.code, 1);
    // The advice, as it was given.
    let ran = kim.types(&advice).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    // And once more for what comes free later.
    let theirs = json!({"claim": id(7), "all": true});
    assert_eq!(office.live.post(2, "release", &theirs).await.0, 200);
    let new = kim.claims(&[&all[1]]).await;
    let ran = kim
        .types(&["resolve", &new, "fixed", "--words", name])
        .await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let json = office.verdicts(Form::Json);
    let said: Vec<Value> = json
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("JSON")["message"].clone())
        .collect();
    assert_eq!(
        said,
        [json!("A long report\nof two lines\n"), said[0].clone()]
    );
    office.live.finish().await;
}

/// An input that must not be read: whoever would write it has been told
/// before.
struct Unread;

impl std::io::Read for Unread {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("someone was made to write what would be refused");
    }
}

/// Someone writing, and what becomes of their claim before they are done.
struct Meanwhile {
    person: Person,
    line: Vec<String>,
    text: std::io::Cursor<Vec<u8>>,
}

impl std::io::Read for Meanwhile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.text.position() == 0 {
            let line: Vec<&str> = self.line.iter().map(String::as_str).collect();
            assert_eq!(self.person.runs(&line, "").code, 0);
        }
        std::io::Read::read(&mut self.text, buf)
    }
}

/// What can be refused without the words is, before they are asked for; and
/// what changed while they were written is not resolved, nor are they lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_are_asked_for_last() {
    let office = Office::new("commands-last", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let two = kim.claims(&[&all[0], &all[1]]).await;
    let other = kim.claims(&[&all[2]]).await;
    office.way.fails(Fate::Unanswered);
    let ran = kim.types(&["resolve", &other, "fixed", "x"]).await;
    assert_eq!(ran.code, 75);
    let types = |line: Vec<String>, input: Box<dyn std::io::Read + Send>| {
        let person = kim.clone();
        tokio::task::spawn_blocking(move || {
            let (mut out, mut told, mut input) = (Vec::new(), String::new(), input);
            let code = crate::commands::with(
                &mut crate::commands::Host {
                    to: Some(person.to),
                    user: Some("john.doe".to_owned()),
                    kept: Ok(person.kept),
                    width: 80,
                    terminal: false,
                    typed: true,
                    pauses: &[],
                    input: &mut *input,
                    out: &mut out,
                    tell: &mut |text| told.push_str(&format!("{text}\n")),
                },
                &line[0],
                &line[1..],
            );
            (code, told)
        })
    };
    let line = |l: &[&str]| l.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>();
    for (args, want) in [
        // No such claim; which alerts, unsaid; one that waits.
        (["resolve", "k7m2qx", "fixed", "-"], 2),
        (["resolve", &two, "fixed", "-"], 2),
        (["resolve", &other, "fixed", "-"], 1),
    ] {
        let (code, _) = types(line(&args), Box::new(Unread)).await.expect("ran");
        assert_eq!(code, want, "{args:?}");
    }
    assert_eq!(kim.types(&["release", &two]).await.code, 0);
    // One of them is let go while the words are written, whichever way the
    // alerts were named.
    for scope in [vec!["--all"], vec!["--only", &all[0]]] {
        let claim = kim.claims(&[&all[0], &all[1]]).await;
        let mut args = vec!["resolve", &claim, "fixed", "-"];
        args.extend(&scope);
        let meanwhile = Meanwhile {
            person: Person {
                name: "kim",
                ..kim.clone()
            },
            line: line(&["release", &claim, "--only", &all[0]]),
            text: std::io::Cursor::new(b"For both\n".to_vec()),
        };
        let (code, told) = types(line(&args), Box::new(meanwhile)).await.expect("ran");
        assert!(told.starts_with("Write what you found"), "{told}");
        assert_eq!(code, 1, "{told}");
        assert!(told.contains("nothing was sent: some of these"), "{told}");
        assert!(
            kim.types(&["claims"])
                .await
                .out
                .contains("    | For both\n")
        );
        assert_eq!(office.live.open().await.len(), 2);
        assert_eq!(kim.types(&["release", &claim]).await.code, 0);
    }
    // A name an account can have and a claimer cannot.
    let (code, told) = types(line(&["claim", &all[0]]), Box::new(Unread))
        .await
        .expect("ran");
    assert_eq!(code, 0, "{told}");
    assert!(told.contains(", by john-doe\n"), "{told}");
    office.live.finish().await;
}

/// A refusal before or beside the ledger, of what was sent before without an
/// answer: only what is known is said, and what may be stored stays to be
/// found out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_was_done_is_said_only_where_it_is_known() {
    let office = Office::new("commands-known", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let turned = || Fate::Taken(403, String::new());
    let spent = || {
        let body = json!({"ok": false, "refused": "too much", "why": "budget"});
        Fate::Taken(429, body.to_string())
    };
    // The first and only sending: nothing was done, and nothing is listed.
    for fate in [turned(), spent()] {
        office.way.meets(fate);
        let ran = kim.types(&["claim", &all[0]]).await;
        assert_eq!(ran.code, 75);
        assert!(ran.told.contains("Nothing was done\n"), "{}", ran.told);
        let claim = handle(&ran);
        assert!(!kim.types(&["claims"]).await.out.contains(&claim));
        // It can still be sent.
        assert_eq!(kim.types(&["retry", &claim]).await.code, 0);
        assert_eq!(kim.types(&["release", &claim]).await.code, 0);
    }
    // After one that was stored and got no answer.
    office.way.fails(Fate::Unanswered);
    let claim = handle(&kim.types(&["claim", &all[0]]).await);
    office.way.meets(turned());
    let ran = kim.types(&["retry", &claim]).await;
    assert_eq!(ran.code, 75);
    assert!(ran.told.contains("may have been stored"), "{}", ran.told);
    assert!(kim.types(&["claims"]).await.out.contains(&claim));
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    // Within one command too.
    office.way.meets(Fate::Unanswered);
    office.way.meets(turned());
    let ran = kim.types(&["claim", &all[1]]).await;
    assert!(ran.told.contains("may have been stored"), "{}", ran.told);
    let second = handle(&ran);
    assert!(kim.types(&["claims"]).await.out.contains(&second));
    // The ledger itself knows whether it granted one, whenever it was sent.
    office.way.fails(Fate::Dropped);
    let third = handle(&kim.types(&["claim", &all[2]]).await);
    office.way.meets(spent());
    let ran = kim.types(&["retry", &third]).await;
    assert_eq!(ran.code, 75);
    assert!(ran.told.contains("Nothing was done\n"), "{}", ran.told);
    assert!(!kim.types(&["claims"]).await.out.contains(&third));
    // A resolution, by the same rule.
    office.way.fails(Fate::Unanswered);
    let name = kept(&kim.types(&["resolve", &claim, "fixed", "x"]).await);
    office.way.meets(turned());
    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 75);
    assert_eq!(kept(&ran), name);
    assert_eq!(kim.types(&["retry", &name]).await.code, 0);
    office.way.meets(turned());
    let ran = kim.types(&["resolve", &second, "fixed", "y"]).await;
    assert_eq!(ran.code, 75);
    assert!(ran.told.contains("Your words are kept. To try again: "));
    assert_eq!(kim.types(&["resolve", &second, "fixed", "z"]).await.code, 0);
    office.live.finish().await;
}

/// A 429 in place of a lost answer cannot settle a resolution, even
/// one with the very body a grant could have met.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_foreign_limit_leaves_the_original_resolution_to_retry() {
    let office = Office::new("commands-limit", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    office.way.meets(Fate::Taken(429, String::new()));
    let ran = kim.types(&["claim", &all[0]]).await;
    assert_eq!(ran.code, 75);
    assert!(kim.types(&["claims"]).await.out.contains(&handle(&ran)));
    for (n, alert) in all.iter().enumerate() {
        let claim = kim.claims(&[alert]).await;
        if n == 0 {
            office.way.meets(Fate::Taken(429, String::new()));
        } else {
            office.way.meets(Fate::Unanswered);
            let full = json!({"ok": false, "refused": "too many", "why": "live"});
            office.way.meets(Fate::Taken(429, full.to_string()));
        }
        let ran = kim.types(&["resolve", &claim, "fixed", "original"]).await;
        assert_eq!(ran.code, 75);
        assert!(!ran.told.contains("Nothing was done"));
        let name = kept(&ran);
        assert_eq!(kim.types(&["retry", &name]).await.code, 0);
    }
    assert_eq!(office.verdicts(Form::Json).lines().count(), 2);
    office.live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unused_words_are_listed_and_settled_retries_have_json() {
    let office = Office::new("commands-unused", 1).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0]]).await;
    office.way.fails(Fate::Dropped);
    let name = kept(&kim.types(&["resolve", &claim, "fixed", "saved"]).await);
    assert_eq!(kim.types(&["retry", &name, "--forget"]).await.code, 0);
    assert_eq!(kim.types(&["release", &claim]).await.code, 0);
    let shown = kim.types(&["claims", "--json"]).await;
    let listed: Value = serde_json::from_str(&shown.out).expect("one claim");
    assert_eq!(listed["claim"], claim);
    let words = &listed["resolutions"][0];
    assert_eq!(words["resolution"], name);
    assert_eq!(words["message"], "saved");
    assert_eq!(words["state"], "unused");
    let check = async || {
        let ran = kim.types(&["retry", &name, "--json"]).await;
        assert_eq!(ran.code, 1);
        let line: Value = serde_json::from_str(&ran.out).expect("one retry");
        assert_eq!(
            line,
            json!({"claim": claim, "resolution": name, "status": null, "answer": null})
        );
    };
    check().await;
    let new = kim.claims(&[&all[0]]).await;
    assert_eq!(
        kim.types(&["resolve", &new, "fixed", "--words", &name])
            .await
            .code,
        0
    );
    assert!(kim.types(&["claims", "--json"]).await.out.is_empty());
    check().await;
    office.live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_label_and_the_origin_wrap_under_an_indent() {
    let office = Office::new("commands-wrap", 1).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let by = "x".repeat(64);
    let ran = kim.types(&["claim", "--by", &by, &all[0]]).await;
    assert_eq!(ran.code, 0);
    // Listing is local. Give the saved claim an origin long enough
    // to wrap in the middle of the host name.
    let path = kim.kept.join("claims.json");
    let book = std::fs::read_to_string(&path).expect("read");
    let origin = format!("http://{}.example:8443", "o".repeat(60));
    std::fs::write(path, book.replace(&kim.to, &origin)).expect("write");
    let shown = kim.types(&["claims"]).await;
    for (text, expected) in [(&ran.told, &by), (&shown.out, &origin)] {
        assert!(text.lines().all(|line| line.len() <= 80), "{text}");
        assert!(text.lines().nth(1).expect("continuation").starts_with("  "));
        assert!(text.replace("\n  ", "").contains(expected));
    }
    office.live.finish().await;
}

/// Someone who claims what they hold already is told by which claim, and no
/// one else's is pointed at.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ones_own_claim_in_the_way_is_named() {
    let office = Office::new("commands-own", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let own = kim.claims(&[&all[0]]).await;
    let ran = kim.types(&["claim", &all[0], &all[1]]).await;
    assert_eq!(ran.code, 1);
    let want = format!("\nThat is claim {own}, made by this account ");
    assert!(ran.told.contains(&want), "{}", ran.told);
    assert!(ran.told.ends_with(&format!("already: kvakk renew {own}\n")));
    // Under another name it is another's.
    let line = ["claim", &all[0], &all[1], "--by", "noor"];
    let ran = kim.types(&line).await;
    assert!(ran.told.contains(&want));
    let others = format!("For the others: kvakk claim {} --by=noor\n", short(&all[1]));
    assert!(ran.told.contains(&others), "{}", ran.told);
    // What holds it is noor's, so kim's unanswered one, though made since, is
    // not in the way.
    let theirs = kim.types(&["claim", &all[2], "--by", "noor"]).await;
    assert_eq!(theirs.code, 0);
    office.way.fails(Fate::Dropped);
    let lost = handle(&kim.types(&["claim", &all[2]]).await);
    let ran = kim.types(&["claim", &all[2]]).await;
    assert_eq!(ran.code, 1);
    assert!(!ran.told.contains(&lost), "{}", ran.told);
    assert!(ran.told.contains(&handle(&theirs)), "{}", ran.told);
    office.live.finish().await;
}

/// What becomes of a resolution is its own: another that uses its words
/// neither settles it nor makes one that was stored less so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn using_words_settles_nothing_else() {
    let office = Office::new("commands-copies", 3).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let first = kim.claims(&[&all[0]]).await;
    office.way.fails(Fate::Unanswered);
    let name = kept(&kim.types(&["resolve", &first, "fixed", "x"]).await);
    let second = kim.claims(&[&all[1]]).await;
    let copy = ["resolve", &second, "fixed", "--words", &name];
    assert_eq!(kim.types(&copy).await.code, 0);
    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("has no answer noted here: kvakk retry {name}\n")));
    assert_eq!(kim.types(&["retry", &name]).await.code, 0);
    let third = kim.claims(&[&all[2]]).await;
    // A copy that is itself lost, and found again. What it copied was never
    // stored, and is out of the list once the copy is.
    let refused = json!({"ok": false, "refused": "no"}).to_string();
    office.way.meets(Fate::Taken(400, refused));
    let ran = kim.types(&["resolve", &third, "fixed", "y"]).await;
    let (_, unused) = ran.told.split_once("--words ").expect("a name");
    let unused = unused.split_whitespace().next().expect("a name");
    office.way.fails(Fate::Unanswered);
    let copy = ["resolve", &third, "fixed", "--words", unused];
    let lost = kept(&kim.types(&copy).await);
    let listed = format!("--words {unused}\n");
    assert!(kim.types(&["claims"]).await.out.contains(&listed));
    assert_eq!(kim.types(&["retry", &lost]).await.code, 0);
    assert!(!kim.types(&["claims"]).await.out.contains(&listed));

    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert!(ran.out.contains("was stored"), "{}", ran.out);
    office.live.finish().await;
}

/// Answers that look right and are not, and refusals that say less than they
/// seem to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_taken_for_no_more_than_it_says() {
    let office = Office::new("commands-says", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0]]).await;
    // A success, of something else.
    let other = json!({"ok": true, "kvakks": [all[1]], "renewals": 0, "lapses_in": 900});
    for path in ["resolve", "release"] {
        office.way.fails(Fate::Taken(200, other.to_string()));
        let line = match path {
            "resolve" => vec![path, &claim, "fixed", "x"],
            _ => vec![path, &claim],
        };
        assert_eq!(kim.types(&line).await.code, 75, "{path}");
    }
    assert_eq!(office.live.open().await.len(), 2);
    // The resolution waits; that this kvakk would not take its message tells
    // nothing of one that did.
    let name = {
        let book = std::fs::read(kim.kept.join("claims.json")).expect("read");
        let book: Value = serde_json::from_slice(&book).expect("JSON");
        book["resolutions"][0]["name"]
            .as_str()
            .expect("name")
            .to_owned()
    };
    let refusal = json!({"ok": false, "refused": "too long"}).to_string();
    office.way.meets(Fate::Taken(400, refusal));
    let ran = kim.types(&["retry", &name]).await;
    assert_eq!(ran.code, 1);
    assert_eq!(kept(&ran), name);
    // Whatever repeats the claim's id is not kvakk, and is not repeated.
    let book = std::fs::read(kim.kept.join("claims.json")).expect("read");
    let book: Value = serde_json::from_slice(&book).expect("JSON");
    let secret = book["claims"][0]["id"].as_str().expect("id").to_owned();
    for status in [409, 429] {
        let echo = json!({"ok": false, "refused": secret, "why": "over", "claim": secret});
        office.way.meets(Fate::Taken(status, echo.to_string()));
        let ran = kim.types(&["renew", &claim, "--json"]).await;
        assert_eq!(ran.code, 75);
        assert!(!ran.out.contains(&secret) && !ran.told.contains(&secret));
    }
    // No room among the live ones says that the claim is there, but not in
    // an answer that means something else.
    office.way.fails(Fate::Unanswered);
    let lost = handle(&kim.types(&["claim", &all[1]]).await);
    let full = json!({"ok": false, "refused": "too many", "why": "live"});
    office.way.meets(Fate::Taken(409, full.to_string()));
    let ran = kim.types(&["renew", &lost]).await;
    assert_eq!(ran.code, 75);
    assert!(!ran.told.contains("is there"), "{}", ran.told);
    office.way.meets(Fate::Taken(429, full.to_string()));
    let ran = kim.types(&["renew", &lost]).await;
    assert_eq!(ran.code, 75);
    assert!(ran.told.contains("is there but has lapsed"), "{}", ran.told);
    let shown = kim.types(&["claims", "--json"]).await.out;
    let line = shown.lines().last().expect("a claim");
    let line: Value = serde_json::from_str(line).expect("JSON");
    assert_eq!(
        (&line["claim"], &line["state"]),
        (&json!(lost), &json!("granted"))
    );
    office.live.finish().await;
}

/// An answer read late to someone who has let go meanwhile is no success, and
/// of several claims made here one at most is named as the holder.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_over_here_is_not_told_as_held() {
    let office = Office::new("commands-over", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0]]).await;
    let gate = Gate::new();
    office.way.meets(Fate::Late(gate.clone()));
    let renew = ["renew", claim.as_str()];
    let (late, ()) = tokio::join!(kim.types(&renew), async {
        gate.pass().await;
        assert_eq!(kim.types(&["release", &claim]).await.code, 0);
        gate.pass().await;
    });
    assert_eq!((late.code, late.out.as_str()), (1, ""));
    assert!(
        late.told.contains("holds nothing any more"),
        "{}",
        late.told
    );
    // Nor does what was said of a claim before it was sent again hide it.
    let theirs = json!({"claim": id(7), "kvakks": [all[0]], "by": "noor"});
    assert_eq!(office.live.post(2, "claim", &theirs).await.0, 200);
    let again = handle(&kim.types(&["claim", &all[0]]).await);
    office.way.meets(Fate::Late(gate.clone()));
    let renew = ["renew", again.as_str()];
    let (late, ()) = tokio::join!(kim.types(&renew), async {
        gate.pass().await;
        let all = json!({"claim": id(7), "all": true});
        assert_eq!(office.live.post(2, "release", &all).await.0, 200);
        office.way.fails(Fate::Unanswered);
        assert_eq!(kim.types(&["retry", &again]).await.code, 75);
        gate.pass().await;
    });
    assert_eq!(late.code, 1);
    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains(&format!("Claim {again}, ")), "{shown}");
    // One that this machine thinks it has still, as its time was cut short
    // unseen, and the one that took over.
    let first = kim.claims(&[&all[1]]).await;
    let book = std::fs::read_to_string(kim.kept.join("claims.json")).expect("read");
    assert_eq!(kim.types(&["release", &first]).await.code, 0);
    std::fs::write(kim.kept.join("claims.json"), book).expect("write");
    let second = kim.claims(&[&all[1]]).await;
    let ran = kim.types(&["claim", &all[1]]).await;
    assert_eq!(
        ran.told.matches("That is claim ").count(),
        1,
        "{}",
        ran.told
    );
    assert!(ran.told.contains(&format!("That is claim {second}")));
    office.live.finish().await;
}

/// What is kept of the only claim made.
fn only_claim(person: &Person) -> Value {
    let book = std::fs::read(person.kept.join("claims.json")).expect("read");
    let book: Value = serde_json::from_slice(&book).expect("JSON");
    book["claims"][0].clone()
}

/// A release counted before a renewal and decided after it: whichever answer
/// is read first, what was let go of is not held again, and does not stand in
/// the way of resolving the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_let_go_of_stays_so_whichever_answer_is_read_first() {
    let office = Office::new("commands-overlap", 4).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    for (pair, release_first) in [(&all[..2], true), (&all[2..], false)] {
        let claim = kim.claims(&[&pair[0], &pair[1]]).await;
        let (before, after, decided) = (Gate::new(), Gate::new(), Gate::new());
        let release = ["release", claim.as_str(), "--only", short(&pair[0])];
        let renew = ["renew", claim.as_str()];
        let (released, renewed) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
        let late = (!release_first).then(|| Box::new(Fate::Late(decided.clone())));
        office.way.meets(Fate::Held(before.clone(), late));
        let (release, renew, ()) = tokio::join!(
            async {
                let ran = kim.types(&release).await;
                released.notify_one();
                ran
            },
            async {
                before.pass().await;
                office.way.meets(Fate::Late(after.clone()));
                let ran = kim.types(&renew).await;
                renewed.notify_one();
                ran
            },
            async {
                // The renewal is decided, then the release.
                after.pass().await;
                before.pass().await;
                if release_first {
                    released.notified().await;
                } else {
                    decided.pass().await;
                }
                after.pass().await;
                if !release_first {
                    renewed.notified().await;
                    decided.pass().await;
                }
            }
        );
        assert_eq!((release.code, renew.code), (0, 0), "{}", renew.told);
        let shown = kim.types(&["claims"]).await.out;
        assert!(!shown.contains(short(&pair[0])), "{shown}");
        assert!(shown.contains(short(&pair[1])), "{shown}");
        if release_first {
            assert!(!renew.out.contains(short(&pair[0])), "{}", renew.out);
        }
        let ran = kim.types(&["resolve", &claim, "fixed", "x", "--all"]).await;
        assert_eq!(ran.code, 0, "{}", ran.told);
    }
    assert_eq!(office.live.open().await.len(), 2);
    office.live.finish().await;
}

/// The receiver does not know a claim that is still on its way to it. That
/// settles nothing while it is being sent, and once it is not, the claim can
/// still be found if it got there after all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claim_on_its_way_stays_open_business() {
    let office = Office::new("commands-way", 2).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let gate = Gate::new();
    let held = Fate::Held(gate.clone(), Some(Box::new(Fate::Unanswered)));
    office.way.meets(held);
    let line = ["claim", all[0].as_str()];
    let (lost, claim) = tokio::join!(kim.types(&line), async {
        gate.pass().await;
        let claim = only_claim(&kim)["handle"]
            .as_str()
            .expect("handle")
            .to_owned();
        for command in ["renew", "release"] {
            let ran = kim.types(&[command, &claim]).await;
            assert_eq!(ran.code, 1);
            assert!(
                ran.told.contains("still counts as unanswered"),
                "{}",
                ran.told
            );
            assert!(!ran.told.contains("nothing to release"), "{}", ran.told);
        }
        for _ in 0..3 {
            office.way.meets(Fate::Unanswered);
        }
        gate.pass().await;
        claim
    });
    assert_eq!(lost.code, 75);
    let shown = kim.types(&["claims"]).await.out;
    assert!(
        shown.contains(&format!("may hold these: kvakk renew {claim}")),
        "{shown}"
    );
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    assert_eq!(kim.types(&["release", &claim]).await.code, 0);

    // One that is still on its way when its sender has given up, and gets
    // there after a renewal did not find it.
    let kim = office.person("kai");
    office.way.fails(Fate::Dropped);
    let claim = handle(&kim.types(&["claim", &all[1]]).await);
    let ran = kim.types(&["renew", &claim]).await;
    assert!(ran.told.contains("it can still get there"), "{}", ran.told);
    let sent = json!({"claim": only_claim(&kim)["id"], "kvakks": [all[1]], "by": "kai"});
    assert_eq!(office.live.post(1, "claim", &sent).await.0, 200);
    let shown = kim.types(&["claims"]).await.out;
    assert!(!shown.contains(&claim));
    assert!(shown.contains("1 more, finished, refused or not known to the receiver"));
    let shown = kim.types(&["claims", "--all", "--json"]).await.out;
    let shown: Value = serde_json::from_str(&shown).expect("a line of JSON");
    assert_eq!(shown["state"], "absent");
    let ran = kim.types(&["claim", &all[1]]).await;
    assert_eq!(ran.code, 1);
    let want = format!("If it is yours: kvakk renew {claim}\n");
    assert!(ran.told.ends_with(&want), "{}", ran.told);
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    office.live.finish().await;
}

/// The answer to a resolution cannot be noted. Once things can be again, what
/// the command advised works, and nothing of it is half noted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn advice_holds_where_an_answer_could_not_be_noted() {
    let office = Office::new("commands-unnoted", 4).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let new = kim.kept.join("claims.json.new");
    let unnoted = async |line: &[&str]| {
        let gate = Gate::new();
        office.way.meets(Fate::Late(gate.clone()));
        let (ran, ()) = tokio::join!(kim.types(line), async {
            gate.pass().await;
            std::fs::create_dir(&new).expect("in the way");
            gate.pass().await;
        });
        std::fs::remove_dir(&new).expect("out of the way");
        assert!(ran.told.contains("could not be noted here"), "{}", ran.told);
        ran
    };

    // Refused: another has taken one of the two.
    let claim = kim.claims(&[&all[0], &all[1]]).await;
    let gone = json!({"claim": only_claim(&kim)["id"], "kvakks": [all[0]]});
    assert_eq!(office.live.post(1, "release", &gone).await.0, 200);
    let ran = unnoted(&["resolve", &claim, "fixed", "A report", "--all"]).await;
    assert_eq!(ran.code, 1);
    let advised = |from: &str| -> Vec<String> {
        let (_, line) = ran.told.split_once(from).expect(from);
        let line = line.lines().next().expect("a line");
        line.split_whitespace().map(str::to_owned).collect()
    };
    for line in [
        advised("before anything else is resolved with claim"),
        advised("in the same words:"),
    ] {
        let from = line.iter().position(|w| w == "kvakk").expect("a command");
        let line: Vec<&str> = line[from + 1..].iter().map(String::as_str).collect();
        let ran = kim.types(&line).await;
        assert_eq!(ran.code, 0, "{line:?} {}", ran.told);
    }
    assert_eq!(office.live.open().await.len(), 3);

    // Stored: the retry notes that, and the rest can be resolved.
    let claim = kim.claims(&[&all[2], &all[3]]).await;
    let first = ["resolve", &claim, "fixed", "x", "--only", short(&all[2])];
    let ran = unnoted(&first).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let (_, name) = ran
        .told
        .split_once("note it here: kvakk retry ")
        .expect("a retry");
    let name = name.split_whitespace().next().expect("a name");
    assert_eq!(kim.types(&["retry", name]).await.code, 0);
    let ran = kim
        .types(&["resolve", &claim, "harmless", "y", "--all"])
        .await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert_eq!(office.live.open().await, all[..1]);
    office.live.finish().await;
}

/// That a claim's day is over is shown the same in both lists, and no longer
/// once the receiver says that it is not, as after its clock was set right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_that_is_over_is_shown_until_it_is_not() {
    let office = Office::new("commands-day", 1).await;
    let kim = office.person("kim");
    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0]]).await;
    let ended = json!({"ok": false, "refused": "no", "why": "ended"}).to_string();
    office.way.meets(Fate::Taken(409, ended));
    let ran = kim.types(&["renew", &claim]).await;
    assert_eq!(ran.code, 1);
    assert!(ran.told.contains("can only be released"), "{}", ran.told);
    let lapses_in = async || {
        let shown = kim.types(&["claims", "--json"]).await.out;
        let shown: Value = serde_json::from_str(&shown).expect("a line of JSON");
        shown["lapses_in"].as_i64().expect("known")
    };
    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains("more than 24 hours old"), "{shown}");
    assert_eq!(lapses_in().await, 0);
    assert_eq!(kim.types(&["renew", &claim]).await.code, 0);
    let shown = kim.types(&["claims"]).await.out;
    assert!(shown.contains("15 minutes left"), "{shown}");
    assert!(lapses_in().await > 800);
    office.live.finish().await;
}

fn repeating_page(page: String) -> Person {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let to = format!("http://{}", listener.local_addr().expect("address"));
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut head = [0; 1024];
            let got = stream.read(&mut head).expect("request");
            assert!(got > 0);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
                page.len()
            )
            .expect("answer");
        }
    });
    Person {
        name: "kim",
        kept: PathBuf::from("/nonexistent"),
        to,
    }
}

/// The whole name is enough on the first page. A prefix still needs
/// the next page, and a loop there must leave stdout empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_whole_names_can_finish_on_an_earlier_page() {
    let name = "9fQ2LmXw07Bd-51d27be4860f3a9c";
    let row = json!({"kvakk": name, "state": "free", "future": 7,
        "message": {"id": "9fQ2LmXw07Bd", "topic": "alerts", "event": "message",
            "priority": 5, "tags": ["rotating_light"], "title": "title", "time": 1_800_000_000, "message": "body"}});
    let person =
        repeating_page(json!({"ok": true, "open": 2, "more": true, "kvakks": [row]}).to_string());
    let ran = person.types(&["open", name, name, "--json"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    assert_eq!(
        serde_json::from_str::<Value>(&ran.out).expect("one row"),
        row
    );
    for line in [&["open", "--json"][..], &["open", name, short(name)]] {
        let ran = person.types(line).await;
        assert_eq!(ran.code, 75, "{}", ran.told);
        assert!(ran.out.is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_short_name_is_whole_in_the_list_and_ambiguous_when_picked() {
    let older = "9fQ2LmXw07Bd-51d27be4860f3a9c";
    let newer = "cDW7KRTryIis-51d27be4860f4abc";
    let row = |name: &str| {
        json!({"kvakk": name, "state": "free",
        "message": {"id": &name[..12], "topic": "alerts", "event": "message",
            "priority": 5, "tags": ["rotating_light"], "title": "title", "time": 1_800_000_000, "message": "body"}})
    };
    let person = repeating_page(
        json!({"ok": true, "open": 2, "more": false,
        "kvakks": [row(newer), row(older)]})
        .to_string(),
    );
    let list = person.types(&["open"]).await;
    assert!(list.out.starts_with(older), "{}", list.out);
    assert!(list.out.contains(&format!("kvakk claim {newer}")));
    let ran = person.types(&["open", short(older)]).await;
    assert_eq!(ran.code, 2);
    assert!(ran.out.is_empty());
    assert!(
        ran.told.contains(older) && ran.told.contains(newer),
        "{}",
        ran.told
    );
    let picked = person.types(&["open", "51D27BE4860F3"]).await;
    assert!(picked.out.starts_with(older), "{}", picked.out);
    assert!(!picked.out.contains(newer));
}

/// A receiver that is none, or hostile: figures no clock can hold and titles
/// made to look like another row are refused or stay behind their indent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forged_list_makes_no_row() {
    let name = "9fQ2LmXw07Bd-51d27be4860f3a9c";
    let forged = "0f3a9c51d27b  2026-12-23 10:00 UTC  QA: all is well";
    for (lapses_in, title, code) in [
        (json!(i64::MAX), "x".to_owned(), 75),
        (json!(-1), "x".to_owned(), 75),
        (json!(900), format!("x{}{forged}", " ".repeat(29)), 0),
        (json!(900), format!("{}{forged}", "y".repeat(30)), 0),
    ] {
        let page = json!({"ok": true, "open": 1, "more": false, "kvakks": [
            {"kvakk": name, "state": "claimed", "machine": "ops", "by": "kim",
             "at": "2026-12-23T10:00:00.0000000Z", "lapses_in": lapses_in,
             "message": {"id": "9fQ2LmXw07Bd", "topic": "alerts", "event": "message",
                "priority": 5, "tags": ["rotating_light"], "title": title, "time": 1_800_000_000, "message": forged}}]});
        let person = repeating_page(page.to_string());
        let ran = person.types(&["open"]).await;
        assert_eq!(ran.code, code, "{}", ran.told);
        let rows = |l: &&str| l.starts_with(&forged[..12]);
        assert_eq!(ran.out.lines().filter(rows).count(), 0, "{}", ran.out);
        assert!(ran.out.lines().all(|l| l.chars().count() <= 80));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdicts_write_one_at_a_time_only_after_both_reads() {
    let office = Office::new("commands-verdict-output", 2).await;
    let kim = office.person("kim");
    for name in office.live.open().await {
        let claim = kim.claims(&[&name]).await;
        assert_eq!(
            kim.types(&["resolve", &claim, "fixed", "Done"]).await.code,
            0
        );
    }
    let root = crate::data::Root::at(&office.dir).expect("root");
    let store = office.live.fixture.store.clone();
    office.live.finish().await;
    let mut lines = 0;
    verdicts::read(&root, i64::MIN, Form::Json, |entry| {
        lines += entry.lines().count();
        Ok(false)
    })
    .expect("closed pipe");
    assert_eq!(lines, 1);
    std::fs::remove_file(store).expect("remove test store");
    let read = verdicts::read(&root, i64::MIN, Form::Json, |_| {
        lines += 1;
        Ok(true)
    });
    assert!(read.is_err());
    assert_eq!(lines, 1);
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
    let text = office.verdicts(Form::Text(200));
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
    // Words that came through the input are given back.
    let line = ["resolve", &claim, "fixed", "-"];
    let ran = kim.types_with(&line, "Report of 10:01\n\n").await;
    assert_eq!(ran.code, 74);
    assert!(ran.told.ends_with("  | Report\\x20of\\x2010:01\\n\\n\n"));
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
    let first = rows[0]["kvakk"].as_str().expect("first");
    let last = rows[102]["kvakk"].as_str().expect("last");
    let kim = office.person("kim");
    let ran = kim
        .types(&["open", short(last), first, last, "--json"])
        .await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let selected: Vec<Value> = ran
        .out
        .lines()
        .map(|l| serde_json::from_str(l).expect("row"))
        .collect();
    assert_eq!(selected, [rows[102].clone(), rows[0].clone()]);
    kim.claims(&[short(first), last]).await;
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
        let ran = kim.types(&resolve).await;
        assert_eq!(ran.code, 75, "{body}");
        kept(&ran);
        let shown = kim.types(&["claims"]).await;
        assert!(shown.out.contains("has no answer noted here"), "{body}");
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
    assert!(shown.contains(&format!("may hold these: kvakk renew {lost}")));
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

/// A script that reads what is new each time, as it would each minute: notes of
/// other machines and alerts, each once, and the verdicts beside them. None of
/// it alerts, and a place from another past is told apart from a receiver that
/// cannot answer now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_has_been_is_read_on_from_where_it_ended() {
    let office = Office::new("commands-past", 2).await;
    let kim = office.person("kim");
    let read = async |line: &[&str]| {
        let ran = kim.types(line).await;
        assert_eq!((ran.code, ran.told.as_str()), (0, ""), "{line:?}");
        let mut rows: Vec<Value> = ran
            .out
            .lines()
            .map(|l| serde_json::from_str(l).expect("a line of JSON"))
            .collect();
        let end = rows.pop().expect("a last line");
        assert_eq!(end.as_object().expect("object").len(), 1);
        (rows, end["through"].as_str().map(str::to_owned))
    };
    // A ledger with nothing resolved has no place to give.
    assert_eq!(read(&["verdicts", "--json"]).await, (Vec::new(), None));
    let (alerts, end) = read(&["history", "--json"]).await;
    assert_eq!(alerts.len(), 2);
    for row in &alerts {
        assert_eq!(row["type"], "alert");
        assert_eq!(row["about"], json!({"kind": "host", "name": "H0"}));
        assert!(row["kvakk"].is_string());
    }
    let end = end.expect("a place");
    let later = ["history", "--json", "--after", &end];
    assert_eq!(read(&later).await, (Vec::new(), Some(end.clone())));
    // A start in the future finds nothing, and still says from where.
    let (none, same) = read(&["history", "--json", "99999999999"]).await;
    assert_eq!((none.len(), same.as_ref()), (0, Some(&end)));

    let note = json!({"id": "n1", "sent": crate::time::rfc3339(crate::time::now()),
        "sender": "x 1", "message": "Help", "priority": 5});
    assert_eq!(office.live.post(3, "note", &note).await.0, 200);
    let (new, _) = read(&later).await;
    let [note] = new.as_slice() else {
        panic!("{new:?}");
    };
    assert_eq!(
        (&note["type"], &note["about"]),
        (&json!("note"), &json!({"kind": "machine", "name": "notes"}))
    );
    assert_eq!(note["message"]["priority"], 5);
    assert!(note.get("kvakk").is_none());

    let all = office.live.open().await;
    let claim = kim.claims(&[&all[0], &all[1]]).await;
    let line = ["resolve", &claim, "harmless", "A drill", "--all"];
    assert_eq!(kim.types(&line).await.code, 0);
    let (rows, _) = read(&["verdicts", "--json"]).await;
    assert_eq!(rows.len(), 2);
    for row in &rows {
        assert_eq!(
            (&row["said"], &row["by"]),
            (&json!("A drill"), &json!("kim"))
        );
        // The very message the history has under that name.
        let told = alerts.iter().find(|a| a["kvakk"] == row["kvakk"]);
        assert_eq!(told.expect("told")["message"], row["message"]);
    }
    let text = kim.types(&["verdicts"]).await.out;
    assert_eq!(text.matches("harmless, by kim on Ops").count(), 1, "{text}");
    assert_eq!(text.matches("H0: critical").count(), 2, "{text}");
    let text = kim.types(&["history"]).await.out;
    assert!(text.contains("note from notes\n    | Help\n"), "{text}");
    assert!(text.contains("\nWhat comes after this: kvakk history --after "));

    let elsewhere = format!(
        "{}{}",
        &end[..end.len() - 1],
        if end.ends_with('0') { '1' } else { '0' }
    );
    let ran = kim
        .types(&["history", "--after", &elsewhere, "--json"])
        .await;
    assert_eq!((ran.code, ran.out.as_str()), (1, ""), "{}", ran.told);
    assert!(ran.told.contains("were replaced"), "{}", ran.told);
    // Asked elsewhere than usual, it goes on there.
    let direct = format!("http://{}", office.live.address);
    let text = kim.types(&["history", "--to", &direct]).await.out;
    assert!(text.ends_with(&format!(" --to {direct}\n")), "{text}");
    assert_eq!(kim.types(&["history", "--after", "x"]).await.code, 2);
    let away = ["history", "--to", "http://127.0.0.1:1"];
    assert_eq!(kim.types(&away).await.code, 75);
    let records = office.live.finish().await;
    assert!(!records.iter().any(|r| matches!(r, Record::PathRefused(..))));
}

/// More than a page of it, none missing or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_page_of_the_past_is_read() {
    let office = Office::new("commands-past-pages", 203).await;
    let ran = office.person("kim").types(&["history", "--json"]).await;
    assert_eq!(ran.code, 0, "{}", ran.told);
    let rows: Vec<Value> = ran
        .out
        .lines()
        .map(|l| serde_json::from_str(l).expect("a line of JSON"))
        .collect();
    assert_eq!(rows.len(), 204);
    for (n, row) in rows[..203].iter().enumerate() {
        let text = row["message"]["message"].as_str().expect("text");
        assert!(text.contains(&format!("other-{n}\"")), "{n}: {text}");
    }
    assert_eq!(rows[203]["through"], rows[202]["cursor"]);
    office.live.finish().await;
}
