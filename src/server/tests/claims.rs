//! Claims over the listener's own connection code: what is answered, over
//! real sockets against a real store and ledger; and what requests may
//! hold, for how long, over in-memory streams on paused time.

use std::net::IpAddr;

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream},
    sync::mpsc,
    time::Instant,
};

mod commands;

use super::*;
use crate::{
    claims::{self, Listing},
    ingest::REQUEST_BUDGET,
    record::{Claim, Principal, Record},
};

/// Machines on `nTest1` and `nTest2` that may use claims, and one on `nTest3`
/// that may not. Node `nTestN` connects from 127.0.0.N.
const MACHINES: &str = "\
[[machine]]\nname = \"Ops\"\nnode = \"nTest1\"\nclaims = true\n\
[[machine]]\nname = \"night\"\nnode = \"nTest2\"\nclaims = true\n\
[[machine]]\nname = \"notes\"\nnode = \"nTest3\"\n";

const PINNED: &str = "node = \"nTest9\"\n";

/// A tailscaled that knows each peer by the last part of its address.
fn identify(whois: &Arc<tokio::net::UnixListener>) {
    let whois = Arc::clone(whois);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = whois.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                match socket.read_u8().await {
                    Ok(b) => request.push(b),
                    Err(_) => break,
                }
            }
            let request = String::from_utf8_lossy(&request).into_owned();
            let peer = request
                .split_once("addr=127.0.0.")
                .and_then(|(_, rest)| rest.split_once("%3A"))
                .expect("a peer's address")
                .0
                .to_owned();
            let body = format!(
                r#"{{"Node":{{"StableID":"nTest{peer}","Addresses":["127.0.0.{peer}/32"]}}}}"#
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            drop(socket.write_all(response.as_bytes()).await);
        }
    });
}

fn raw(line: &str, body: &str) -> Vec<u8> {
    format!(
        "{line} HTTP/1.1\r\nHost: kvakk\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// The status and the JSON body, null for none.
fn parsed(answer: &str) -> (u16, Value) {
    let code = answer.get(9..12).and_then(|c| c.parse().ok()).unwrap_or(0);
    let body = answer.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    if body.is_empty() {
        return (code, Value::Null);
    }
    let body: Value = serde_json::from_str(body).expect("a body that is JSON");
    assert!(body.is_object(), "{body}");
    (code, body)
}

fn id(n: usize) -> String {
    format!("{n:032x}")
}

/// Real sockets, store, writer and claims thread.
struct Live {
    fixture: TailnetFixture,
    address: SocketAddr,
    tail: tokio::task::JoinHandle<bool>,
}

impl Live {
    async fn new(name: &str) -> Self {
        Self::over(TailnetFixture::of(name, PINNED, MACHINES).await).await
    }

    async fn over(fixture: TailnetFixture) -> Self {
        identify(&fixture.whois);
        let socket = test_socket().await;
        let address = socket.local_addr().expect("address");
        drop(socket);
        let tail = fixture.serve(address, BIND_RETRY);
        wait_for_unbound(&fixture.health, false).await;
        Self {
            fixture,
            address,
            tail,
        }
    }

    /// An alert, and so a kvakk, of its own.
    async fn alert(&self, n: usize) {
        let (done, stored) = tokio::sync::oneshot::channel();
        let record = Record::HostRefused {
            host: "h0".to_owned(),
            endpoint: crate::content::Endpoint::Events,
            claimed: Some(Claim {
                shown: format!("other-{n}"),
                digest: crate::content::digest(&n.to_le_bytes()),
            }),
        };
        self.fixture
            .tx
            .send(Command::Refusal { record, done })
            .await
            .expect("writer");
        stored.await.expect("stored");
    }

    async fn send(&self, node: u8, raw: Vec<u8>) -> String {
        let answer = async {
            let socket = tokio::net::TcpSocket::new_v4().expect("socket");
            let from = IpAddr::from([127, 0, 0, node]);
            socket.bind(SocketAddr::new(from, 0)).expect("bind");
            let mut stream = socket.connect(self.address).await.expect("connect");
            stream.write_all(&raw).await.expect("write");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.expect("read");
            answer
        };
        tokio::time::timeout(Duration::from_secs(20), answer)
            .await
            .expect("answered")
    }

    async fn ask(&self, node: u8, line: &str, body: &str) -> (u16, Value) {
        parsed(&self.send(node, raw(line, body)).await)
    }

    async fn post(&self, node: u8, path: &str, body: &Value) -> (u16, Value) {
        self.ask(node, &format!("POST /v1/{path}"), &body.to_string())
            .await
    }

    /// The names of the open kvakks, newest first.
    async fn open(&self) -> Vec<String> {
        let (code, page) = self.ask(1, "GET /v1/open", "").await;
        assert_eq!(code, 200);
        let rows = page["kvakks"].as_array().expect("rows");
        rows.iter()
            .map(|r| r["kvakk"].as_str().expect("name").to_owned())
            .collect()
    }

    async fn finish(self) -> Vec<Record> {
        let frames = self.fixture.finish(self.tail).await;
        frames.into_iter().map(|f| f.record).collect()
    }
}

/// The owner's rule, from two machines at once: exactly one gets the kvakk,
/// the other learns who has it and keeps nothing of what it asked beside
/// it. And neither the conflict nor anything after it reaches the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_machines_claiming_at_once_one_wins() {
    const ROUNDS: usize = 6;
    let live = Live::new("server-claims-race").await;
    for n in 0..3 * ROUNDS {
        live.alert(n).await;
    }
    let all = live.open().await;
    assert_eq!(all.len(), 3 * ROUNDS);
    let told = live.fixture.outbox.end();
    for (round, three) in all.chunks(3).enumerate() {
        let (ids, names) = ([id(2 * round + 1), id(2 * round + 2)], ["Ops", "night"]);
        let of = [[&three[0], &three[1]], [&three[1], &three[2]]];
        let bodies =
            [0, 1].map(|i| json!({"claim": ids[i], "kvakks": of[i], "by": format!("s{i}")}));
        let (one, two) = tokio::join!(
            live.post(1, "claim", &bodies[0]),
            live.post(2, "claim", &bodies[1])
        );
        let answers = [one, two];
        let won = usize::from(answers[0].0 != 200);
        let lost = 1 - won;
        assert_eq!((answers[won].0, answers[lost].0), (200, 409), "{answers:?}");
        let mut held: Vec<&Value> = answers[won].1["kvakks"]
            .as_array()
            .expect("held")
            .iter()
            .collect();
        held.sort_by_key(|k| *k != of[won][0]);
        assert_eq!(held, of[won]);
        assert_eq!(answers[won].1["renewals"], 0);
        // The grant was synced since, so a second can have gone.
        let left = answers[won].1["lapses_in"].as_u64().expect("seconds");
        assert!((880..=900).contains(&left), "{left}");
        let refusal = &answers[lost].1;
        assert_eq!(refusal["why"], "kvakks");
        let blocked = refusal["kvakks"].as_array().expect("blocked");
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0]["kvakk"], json!(three[1]));
        assert_eq!(blocked[0]["why"], "held");
        assert_eq!(blocked[0]["machine"], names[won]);
        assert_eq!(blocked[0]["by"], format!("s{won}"));
        // The winner's id is nobody else's to learn, and is no use to them.
        assert!(!refusal.to_string().contains(&ids[won]));
        let nodes = [1, 2];
        let steal =
            json!({"claim": ids[won], "kvakks": [three[1]], "verdict": "fixed", "message": "x"});
        let (code, body) = live.post(nodes[lost], "resolve", &steal).await;
        assert_eq!((code, &body["why"]), (409, &json!("no-claim")));
        // What only the loser asked for is free.
        let left = json!({"claim": id(100 + round), "kvakks": [of[lost][lost]]});
        assert_eq!(live.post(nodes[lost], "claim", &left).await.0, 200);
        // The same bytes again get the same, from both.
        let (code, again) = live.post(nodes[won], "claim", &bodies[won]).await;
        assert_eq!((code, &again["kvakks"]), (200, &answers[won].1["kvakks"]));
        assert_eq!(live.post(nodes[lost], "claim", &bodies[lost]).await.0, 409);
        let (code, _) = live.post(nodes[won], "resolve", &steal).await;
        assert_eq!(code, 200);
        assert_eq!(live.post(nodes[won], "resolve", &steal).await.0, 200);
        let (_, body) = live.post(nodes[lost], "claim", &bodies[lost]).await;
        let blocked = body["kvakks"].as_array().expect("blocked");
        let shared = blocked.iter().find(|b| b["kvakk"] == json!(three[1]));
        let shared = shared.expect("the shared one");
        assert_eq!(shared["why"], "resolved");
        assert_eq!(shared["verdict"], "fixed");
    }
    assert_eq!(live.open().await.len(), 2 * ROUNDS);
    // Nothing was stored or published beside the alerts.
    assert_eq!(live.fixture.outbox.end(), told);
    let records = live.finish().await;
    let refusals = |r: &&Record| matches!(r, Record::HostRefused { .. });
    assert_eq!(records.iter().filter(refusals).count(), 3 * ROUNDS);
    assert!(
        !records
            .iter()
            .any(|r| matches!(r, Record::PathRefused(..) | Record::PeerRefused { .. }))
    );
}

/// A verdict whose answer never arrived is there after a restart, and the
/// same bytes again find it so; so does a claim, whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_answer_is_found_again_after_a_restart() {
    let live = Live::new("server-claims-lost").await;
    let dir = live
        .fixture
        .store
        .parent()
        .and_then(std::path::Path::parent);
    let dir = dir.expect("root").to_owned();
    live.alert(1).await;
    live.alert(2).await;
    let all = live.open().await;
    let claim = json!({"claim": id(1), "kvakks": all});
    assert_eq!(live.post(1, "claim", &claim).await.0, 200);
    let verdict =
        json!({"claim": id(1), "kvakks": [all[0]], "verdict": "harmless", "message": "a drill"});
    // The answer has come as far as this machine, and nobody reads it.
    let mut client = tokio::net::TcpStream::connect(live.address)
        .await
        .expect("connect");
    let bytes = raw("POST /v1/resolve", &verdict.to_string());
    client.write_all(&bytes).await.expect("write");
    assert_eq!(client.peek(&mut [0]).await.expect("an answer"), 1);
    drop(client);
    live.finish().await;

    std::fs::remove_file(dir.join("whois.sock")).expect("socket");
    let live = Live::over(TailnetFixture::open(&dir, PINNED, MACHINES).await).await;
    assert_eq!(live.open().await, all[1..]);
    assert_eq!(
        live.post(1, "resolve", &verdict).await,
        (200, json!({"ok": true}))
    );
    let (code, body) = live.post(1, "claim", &claim).await;
    assert_eq!((code, &body["kvakks"]), (200, &json!([all[1]])));
    live.finish().await;
}

/// What is listed is what the phone got: every message, newest first, each
/// the very object the subscriber has, under a name made of its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_open_list_is_what_the_phone_got() {
    let live = Live::new("server-claims-list").await;
    for n in 0..3 {
        live.alert(n).await;
    }
    let (_, page) = live.ask(1, "GET /v1/open?", "").await;
    assert_eq!((&page["open"], &page["more"]), (&json!(3), &json!(false)));
    let mut phone: Vec<Value> = live
        .fixture
        .outbox
        .poll_lines(&crate::publish::Since::All)
        .iter()
        .map(|l| serde_json::from_slice(l).expect("line"))
        .collect();
    phone.reverse();
    assert_eq!(phone[0]["title"], "H0: critical");
    let rows = page["kvakks"].as_array().expect("rows");
    let shown: Vec<Value> = rows.iter().map(|r| r["message"].clone()).collect();
    assert_eq!(shown, phone);
    for row in rows {
        let name = row["kvakk"].as_str().expect("name");
        let id = row["message"]["id"].as_str().expect("id");
        assert!(name.starts_with(&format!("{id}-")), "{row}");
        assert_eq!(row["state"], "free");
    }
    let second = rows[1]["kvakk"].as_str().expect("name");
    let (_, rest) = live
        .ask(2, &format!("GET /v1/open?before={second}"), "")
        .await;
    assert_eq!(rest["kvakks"], json!([rows[2]]));
    live.finish().await;
}

/// Every path in turn and every status an allowed request can get, none of
/// which alerts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_to_an_allowed_request_alerts() {
    let live = Live::new("server-claims-paths").await;
    for n in 0..51 {
        live.alert(n).await;
    }
    let told = live.fixture.outbox.end();
    let stored = std::fs::read(&live.fixture.store).expect("store");
    let all = live.open().await;
    let why = |(code, body): (u16, Value)| (code, body["why"].as_str().unwrap_or("").to_owned());
    let got = |code: u16, why: &str| (code, why.to_owned());

    let claim = json!({"claim": id(1), "kvakks": [all[0], all[1]]});
    assert_eq!(live.post(1, "claim", &claim).await.0, 200);
    let (code, renewed) = live
        .post(1, "renew", &json!({"claim": id(1), "renewals": 0}))
        .await;
    assert_eq!((code, &renewed["renewals"]), (200, &json!(0)));
    let ahead = json!({"claim": id(1), "renewals": 9});
    assert_eq!(why(live.post(1, "renew", &ahead).await), got(409, "ahead"));
    let one = json!({"claim": id(1), "kvakks": [all[0]]});
    assert_eq!(
        live.post(1, "release", &one).await,
        (200, json!({"ok": true}))
    );
    assert_eq!(why(live.post(1, "claim", &one).await), got(409, "conflict"));
    // That one is free for others now, and the one beside it is not.
    let theirs = |k: &String| json!({"claim": id(3), "kvakks": [k]});
    let held = live.post(2, "claim", &theirs(&all[1])).await;
    assert_eq!(why(held), got(409, "kvakks"));
    assert_eq!(live.post(2, "claim", &theirs(&all[0])).await.0, 200);
    let theirs = json!({"claim": id(3), "all": true});
    assert_eq!(live.post(2, "release", &theirs).await.0, 200);
    let rest = json!({"claim": id(1), "all": true});
    assert_eq!(live.post(1, "release", &rest).await.0, 200);
    assert_eq!(why(live.post(1, "claim", &claim).await), got(409, "over"));
    let nobodys = json!({"claim": id(77), "all": true});
    assert_eq!(
        why(live.post(1, "release", &nobodys).await),
        got(409, "no-claim")
    );
    let absent = "GET /v1/open?before=cDW7KRTryIis-0f3a9c51d27be486";
    assert_eq!(why(live.ask(1, absent, "").await), got(409, "no-cursor"));
    for (n, kvakk) in all.iter().take(50).enumerate() {
        let body = json!({"claim": id(1000 + n), "kvakks": [kvakk]});
        assert_eq!(live.post(1, "claim", &body).await.0, 200);
    }
    let more = json!({"claim": id(2000), "kvakks": [all[50]]});
    assert_eq!(why(live.post(1, "claim", &more).await), got(429, "live"));
    let done =
        json!({"claim": id(1000), "kvakks": [all[0]], "verdict": "fixed", "message": "done"});
    assert_eq!(live.post(1, "resolve", &done).await.0, 200);
    let secret = "deadbeefdeadbeefdeadbeefdeadbeef";
    for (line, body) in [
        ("POST /v1/claim", "{}".to_owned()),
        ("POST /v1/claim", String::new()),
        ("POST /v1/release?all", rest.to_string()),
        ("GET /v1/open?after=1", String::new()),
        ("GET /v1/open", "{}".to_owned()),
        (
            "POST /v1/renew",
            format!(r#"{{"claim":"{secret}","renewals":-1}}"#),
        ),
    ] {
        let (code, answer) = live.ask(1, line, &body).await;
        assert_eq!(code, 400, "{line}");
        assert_eq!(answer["ok"], false);
        assert!(answer["refused"].is_string());
        assert!(!answer.to_string().contains(secret));
    }
    // Too large, declared and in chunks.
    let large = " ".repeat(64 * 1024 + 1);
    let declared = "POST /v1/claim HTTP/1.1\r\nHost: kvakk\r\nContent-Length: 65537\r\n\r\n";
    let chunked = format!(
        "POST /v1/claim HTTP/1.1\r\nHost: kvakk\r\nTransfer-Encoding: chunked\r\n\r\n10001\r\n{large}\r\n"
    );
    for raw in [declared.to_owned(), chunked] {
        let (code, body) = parsed(&live.send(1, raw.into_bytes()).await);
        assert_eq!(
            (code, &body["refused"]),
            (413, &json!("the body is over 65536 bytes"))
        );
    }
    assert_eq!(live.fixture.outbox.end(), told);
    let after = std::fs::read(&live.fixture.store).expect("store");
    assert!(after == stored, "a claims request is in the alert store");
    // Every connection has ended once the listener has.
    let Live { fixture, tail, .. } = live;
    fixture.stop.send_replace(true);
    assert!(tail.await.expect("listener"));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !fixture.ingest.claims_idle() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a place was kept");
}

/// A claims path is as closed as any other to a machine whose pin does not
/// allow it, to a host and with another method, and says so to the owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_is_not_allowed_alerts() {
    let live = Live::new("server-claims-refused").await;
    let told = live.fixture.outbox.end();
    // Refused by the path: stored, without the query, and alerted, for who
    // asked. The host's are refused as the host's.
    let mut want = Vec::new();
    for (node, who, line) in [
        (
            3,
            Principal::Machine("notes".to_owned()),
            "GET /v1/open?x=1",
        ),
        (
            3,
            Principal::Machine("notes".to_owned()),
            "POST /v1/resolve",
        ),
        (3, Principal::Machine("notes".to_owned()), "GET /v1/history"),
        (1, Principal::Machine("ops".to_owned()), "POST /v1/history"),
        (1, Principal::Machine("ops".to_owned()), "POST /v1/open"),
        (1, Principal::Machine("ops".to_owned()), "GET /v1/claim"),
        (2, Principal::Machine("night".to_owned()), "POST /v1/claims"),
        (9, Principal::Host("h0".to_owned()), "POST /v1/claim"),
    ] {
        assert_eq!(live.ask(node, line, "").await, (403, Value::Null), "{line}");
        let path = line.split_once(' ').expect("path").1;
        let path = path.split_once('?').map_or(path, |(p, _)| p);
        want.push(Record::PathRefused(who, Some(path.to_owned())));
    }
    // One opening alert for each of the four.
    assert_eq!(live.fixture.outbox.end(), told + 4);
    let refused: Vec<Record> = live
        .finish()
        .await
        .into_iter()
        .filter(|r| matches!(r, Record::PathRefused(..)))
        .collect();
    assert_eq!(refused, want);
}

/// Connections driven as the listener drives them, over in-memory streams;
/// the test is the store's writer and the claims' thread.
struct Paused {
    parts: Parts,
    writer: mpsc::Receiver<Command>,
    claims: mpsc::Receiver<claims::Command>,
    general: Arc<Semaphore>,
    drops: Arc<DropCounts>,
}

/// What a client got and when its connection ended.
type Got = tokio::task::JoinHandle<(String, Instant)>;

const LIST: &str = "GET /v1/open";

impl Paused {
    fn new(name: &str) -> Self {
        let dir = crate::journal::tests::dir(name);
        let config = tailnet_config(&dir, PINNED, MACHINES);
        let (tx, writer) = mpsc::channel(4);
        let (handle, claims) = claims::Handle::stand_in();
        Self {
            parts: parts(&config, tx, &links(), Some(handle)),
            writer,
            claims,
            general: Arc::new(Semaphore::new(TAILNET_CONNECTIONS)),
            drops: Arc::default(),
        }
    }

    /// Opens a connection from `node` and writes `raw` to it.
    async fn connect(&self, node: u8, raw: &[u8]) -> (DuplexStream, tokio::task::JoinHandle<()>) {
        let (client, driver) = self.undriven(node, raw, 64 * 1024).await;
        (client, tokio::spawn(driver))
    }

    /// The same, for the test to drive, with `room` bytes each way.
    async fn undriven(
        &self,
        node: u8,
        raw: &[u8],
        room: usize,
    ) -> (DuplexStream, impl Future<Output = ()> + Send + use<>) {
        let (mut client, server) = tokio::io::duplex(room);
        client.write_all(raw).await.expect("write");
        let permit = Arc::clone(&self.general)
            .try_acquire_owned()
            .expect("a general connection");
        let peer = SocketAddr::from(([127, 0, 0, node], 4000));
        let driver = connection(
            server,
            permit,
            Arc::clone(&self.parts.ingest),
            self.parts.stop.subscribe(),
            Arc::clone(&self.drops),
            HEADER_READ,
            Listener::Tailnet(peer),
        );
        (client, driver)
    }

    /// As [`Self::connect`], and reads to the end.
    async fn request(&self, node: u8, raw: &[u8]) -> Got {
        let (mut client, _) = self.connect(node, raw).await;
        tokio::spawn(async move {
            let mut out = Vec::new();
            drop(client.read_to_end(&mut out).await);
            (String::from_utf8_lossy(&out).into_owned(), Instant::now())
        })
    }

    async fn list(&self) -> Got {
        self.request(1, &raw(LIST, "")).await
    }

    /// The next request to reach the thread.
    async fn next(&mut self) -> claims::Command {
        self.claims.recv().await.expect("a command")
    }

    fn general_free(&self) -> usize {
        self.general.available_permits()
    }
}

/// Answers a list with `bytes` of message.
fn answer_list(command: claims::Command, bytes: usize) {
    let claims::Command::List { reply, .. } = command else {
        panic!("a list expected");
    };
    drop(reply.send(Listing::Page(claims::Page {
        open: 1,
        rows: vec![claims::Row {
            kvakk: claims::Kvakk::parse("cDW7KRTryIis-0f3a9c51d27be486").expect("name"),
            state: claims::State::Free,
            publication: crate::publish::Publication {
                id: "cDW7KRTryIis".to_owned(),
                time: 0,
                title: "h0: critical".to_owned(),
                message: "x".repeat(bytes),
                presentation: crate::publish::Presentation::Digest,
                about: Default::default(),
                origin: Default::default(),
            },
        }],
        more: false,
    })));
}

/// Long enough for everything that is ready to run, on paused time.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(1)).await;
}

/// Readers that take nothing of a page hold their places until their
/// deadline and not past it, and no post or note waits for any of them.
#[tokio::test(start_paused = true)]
async fn a_stalled_reader_loses_its_place_at_the_deadline() {
    let mut p = Paused::new("server-claims-stalled");
    identify(&p.parts.whois);
    let start = Instant::now();
    let mut stalled = Vec::new();
    for _ in 0..4 {
        stalled.push(p.connect(1, &raw(LIST, "")).await);
        let list = p.next().await;
        answer_list(list, 900 * 1024);
    }
    // Two wait for a place: one too long before the deadline, one not.
    let early = p.list().await;
    tokio::time::sleep_until(start + Duration::from_secs(8)).await;
    let in_time = p.list().await;
    settle().await;
    assert!(p.claims.is_empty(), "a fifth place");
    // Meanwhile not one general connection is theirs, and a note of the
    // same machine and a host's post get to the writer at once.
    assert_eq!(p.general_free(), TAILNET_CONNECTIONS);
    assert_eq!(p.parts.ingest.bodies_free(), 8);
    let at = Instant::now();
    let note = format!(
        r#"{{"id":"n1","sent":"{}","sender":"ops 1","message":"On it!"}}"#,
        crate::time::rfc3339(crate::time::now())
    );
    let note = p.request(1, &raw("POST /v1/note", &note)).await;
    let Some(Command::Note { reply, permits, .. }) = p.writer.recv().await else {
        panic!("a note expected");
    };
    drop((reply, permits));
    let beat = p
        .request(9, &raw("POST /v1/heartbeat", &heartbeat_body()))
        .await;
    let Some(Command::Admit { reply, .. }) = p.writer.recv().await else {
        panic!("an admission expected");
    };
    drop(reply.send(crate::ledger::Admitted::Host {
        key: "h0".to_owned(),
        names: vec!["h0".to_owned()],
    }));
    let Some(Command::Post { reply, permits, .. }) = p.writer.recv().await else {
        panic!("a post expected");
    };
    drop((reply, permits));
    assert!(at.elapsed() < Duration::from_secs(1), "a post waited");
    drop((note, beat));

    let (answer, at) = early.await.expect("early");
    assert_eq!(parsed(&answer).0, 503);
    assert_eq!((at - start).as_secs(), 10);
    // The first place is free as its connection is cut, with no word from
    // its reader.
    let list = p.next().await;
    assert_eq!((Instant::now() - start).as_secs(), REQUEST_BUDGET.as_secs());
    answer_list(list, 1);
    assert_eq!(parsed(&in_time.await.expect("in time").0).0, 200);
    for (mut client, driver) in stalled {
        driver.await.expect("driver");
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.expect("read");
        assert!(got.starts_with(b"HTTP/1.1 200"));
        assert!(got.ends_with(b"xxxx"), "nothing of the message");
        assert!(got.len() < 900 * 1024, "a whole page");
    }
    assert_eq!(p.drops.tailnet.cut.load(Ordering::Relaxed), 4);
    assert!(p.parts.ingest.claims_idle());
}

/// A reader that takes some just as the time is up gets no more: the cut
/// goes before the write, though both are ready.
#[tokio::test(start_paused = true)]
async fn at_the_deadline_the_cut_goes_first() {
    const ROOM: usize = 500;
    let mut p = Paused::new("server-claims-tie");
    identify(&p.parts.whois);
    let start = Instant::now();
    let (mut client, driver) = p.undriven(1, &raw(LIST, ""), ROOM).await;
    tokio::pin!(driver);
    let list = tokio::select! {
        () = &mut driver => panic!("ended"),
        list = p.next() => list,
    };
    // An answer larger than the room and smaller than twice it.
    answer_list(list, 300);
    tokio::select! {
        () = &mut driver => panic!("written whole"),
        () = settle() => {}
    }
    // Its timer fires while nobody looks at the connection.
    tokio::time::sleep_until(start + REQUEST_BUDGET + Duration::from_secs(1)).await;
    let mut got = [0; ROOM];
    tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut got))
        .await
        .expect("the room was not filled")
        .expect("the first of it");
    assert!(got.starts_with(b"HTTP/1.1 200"));
    driver.await;
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).await.expect("the end");
    assert_eq!(rest, b"");
    assert_eq!(p.drops.tailnet.cut.load(Ordering::Relaxed), 1);
}

/// What a spent note budget is answered is deployed, whatever kvakk calls a
/// machine since.
#[tokio::test(start_paused = true)]
async fn a_spent_note_budget_keeps_its_words() {
    let mut p = Paused::new("server-note-words");
    identify(&p.parts.whois);
    let note = format!(
        r#"{{"id":"n1","sent":"{}","sender":"ops 1","message":"On it!"}}"#,
        crate::time::rfc3339(crate::time::now())
    );
    let got = p.request(1, &raw("POST /v1/note", &note)).await;
    let Some(Command::Note { reply, .. }) = p.writer.recv().await else {
        panic!("a note expected");
    };
    drop(reply.send(Answer::Busy));
    let (answer, _) = got.await.expect("task");
    assert!(answer.starts_with("HTTP/1.1 429"), "{answer}");
    let words =
        r#"{"ok":false,"refused":"the agent has published its 100 notes for the last 24 hours"}"#;
    assert!(answer.ends_with(&format!("\r\n\r\n{words}")), "{answer}");
}

/// Past its own connections a claims request is closed, unanswered, rather
/// than kept on a general one, and those waiting get 503.
#[tokio::test(start_paused = true)]
async fn claims_never_fill_the_listener() {
    let mut p = Paused::new("server-claims-crowd");
    identify(&p.parts.whois);
    let mut waiting = Vec::new();
    for _ in 0..16 {
        waiting.push(p.list().await);
    }
    settle().await;
    assert_eq!(p.claims.len(), 4);
    let start = Instant::now();
    // As many at once as the listener takes, then one more.
    let mut crowd = Vec::new();
    for _ in 0..TAILNET_CONNECTIONS {
        crowd.push(p.list().await);
    }
    settle().await;
    crowd.push(p.list().await);
    for got in crowd {
        let (answer, at) = got.await.expect("task");
        assert_eq!(answer, "");
        assert!(at - start < Duration::from_secs(1));
    }
    assert_eq!(p.general_free(), TAILNET_CONNECTIONS);
    assert_eq!(
        p.drops.tailnet.crowded.load(Ordering::Relaxed),
        TAILNET_CONNECTIONS as u64 + 1
    );
    // None of that is another machine's: it has places of its own, and its
    // request is at the thread at once.
    let other = p.request(2, &raw(LIST, "")).await;
    settle().await;
    assert_eq!(p.claims.len(), 5);
    // The thread answers nobody: 503 to those without a place after ten
    // seconds, and to those with one two seconds before the cut.
    let mut waited = Vec::new();
    for got in waiting {
        let (answer, at) = got.await.expect("task");
        assert_eq!(parsed(&answer).0, 503);
        waited.push(at - start);
    }
    waited.sort_unstable();
    // They began a few milliseconds before `start`.
    let wants = [vec![10; 12], vec![13; 4]].concat();
    for (waited, want) in waited.into_iter().zip(wants) {
        let off = waited.abs_diff(Duration::from_secs(want));
        assert!(off < Duration::from_millis(50), "{waited:?}, not {want} s");
    }
    assert_eq!(parsed(&other.await.expect("other").0).0, 503);
    assert!(p.parts.ingest.claims_idle());
    assert!(p.writer.try_recv().is_err(), "something was stored");
    drop(p.next().await);
}

/// A client that goes away gives its place up at once; one that sends its
/// body too slowly gets no answer and asks nothing.
#[tokio::test(start_paused = true)]
async fn a_place_goes_with_its_client() {
    let p = Paused::new("server-claims-gone");
    identify(&p.parts.whois);
    let start = Instant::now();
    let mut gone = Vec::new();
    for _ in 0..4 {
        gone.push(p.connect(1, &raw(LIST, "")).await);
    }
    settle().await;
    let next = p.list().await;
    settle().await;
    assert_eq!(p.claims.len(), 4);
    drop(gone.swap_remove(0).0);
    settle().await;
    assert_eq!(p.claims.len(), 5);
    drop(gone);
    settle().await;
    let slow = b"POST /v1/claim HTTP/1.1\r\nHost: kvakk\r\nContent-Length: 9\r\n\r\n{";
    let (answer, at) = p.request(2, slow).await.await.expect("slow");
    assert_eq!(answer, "", "a stalled body gets no answer");
    assert_eq!((at - start).as_secs(), 13);
    assert_eq!(p.claims.len(), 5);
    assert_eq!(p.drops.tailnet.body_timeout.load(Ordering::Relaxed), 1);
    assert_eq!(parsed(&next.await.expect("next").0).0, 503);
    assert!(p.parts.ingest.claims_idle());
}

/// A thread not yet ready is waited for; one that ended or never started
/// is a 503, and no path refusal. A request that is wrong is told so
/// either way.
#[tokio::test(start_paused = true)]
async fn without_a_ledger_the_answer_is_503_and_no_alert() {
    let mut p = Paused::new("server-claims-none");
    identify(&p.parts.whois);
    let start = Instant::now();
    let patient = p.list().await;
    tokio::time::sleep_until(start + Duration::from_secs(12)).await;
    let list = p.next().await;
    answer_list(list, 1);
    assert_eq!(parsed(&patient.await.expect("patient").0).0, 200);
    let ended = p.list().await;
    // Ended with a request in its queue, then for good.
    settle().await;
    let (_, closed) = mpsc::channel(1);
    drop(std::mem::replace(&mut p.claims, closed));
    assert_eq!(parsed(&ended.await.expect("ended").0), (503, Value::Null));
    assert_eq!(parsed(&p.list().await.await.expect("after").0).0, 503);
    let wrong = p.request(1, &raw("POST /v1/claim", "{}")).await;
    assert_eq!(parsed(&wrong.await.expect("wrong").0).0, 400);

    let dir = crate::journal::tests::dir("server-claims-unstarted");
    let config = tailnet_config(&dir, PINNED, MACHINES);
    let (tx, writer) = mpsc::channel(4);
    p.parts = parts(&config, tx, &links(), None);
    let alerts = std::mem::replace(&mut p.writer, writer);
    identify(&p.parts.whois);
    assert_eq!(parsed(&p.list().await.await.expect("none").0).0, 503);
    let wrong = p.request(1, &raw("POST /v1/claim", "{}")).await;
    assert_eq!(parsed(&wrong.await.expect("wrong").0).0, 400);
    assert!(alerts.is_empty() && p.writer.is_empty());
}

/// Shutdown drops claims requests at once, whatever they wait for, and
/// takes none after it, so the drain waits for none. An answered page
/// still being written goes too.
#[tokio::test(start_paused = true)]
async fn shutdown_does_not_wait_for_claims() {
    let mut p = Paused::new("server-claims-stop");
    let whois = Arc::clone(&p.parts.whois);
    identify(&whois);
    let mut drivers = Vec::new();
    drivers.push(p.connect(1, &raw(LIST, "")).await);
    let list = p.next().await;
    answer_list(list, 900 * 1024);
    for _ in 0..5 {
        drivers.push(p.connect(1, &raw(LIST, "")).await);
    }
    settle().await;
    // Four places, one with an answer: three wait for the thread and two
    // for a place.
    assert_eq!(p.claims.len(), 3);
    settle().await;
    let start = Instant::now();
    p.parts.stop.send_replace(true);
    for (client, driver) in drivers {
        driver.await.expect("driver");
        drop(client);
    }
    assert_eq!(Instant::now(), start);
    assert!(p.parts.ingest.claims_idle());
    assert_eq!(p.claims.len(), 3);

    // One not yet known as a claims request drains as any other, until it
    // is.
    let mut p = Paused::new("server-claims-stop-late");
    let (mut late, late_driver) = p.connect(1, &raw(LIST, "")).await;
    let mut socket = whois_request(&p.parts.whois).await;
    let start = Instant::now();
    p.parts.stop.send_replace(true);
    tokio::task::yield_now().await;
    assert!(!late_driver.is_finished());
    let body = r#"{"Node":{"StableID":"nTest1","Addresses":["127.0.0.1/32"]}}"#;
    let known = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    socket.write_all(known.as_bytes()).await.expect("answer");
    late_driver.await.expect("driver");
    let mut got = Vec::new();
    late.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"");
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(p.claims.try_recv().is_err(), "asked after the stop");
    assert_eq!(p.general_free(), TAILNET_CONNECTIONS);
}
