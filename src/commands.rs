//! The claim commands (`reference/protocol.md`, "The claim commands"): what
//! someone types on a pinned machine to see the open alerts, take some on,
//! and say what became of them. The receiver's tailnet listener answers
//! them, the machine's node being the credential, as for `kvakk note`.
//!
//! The receiver decides everything. What is kept here ([`kept`]) is what it
//! takes to go on after a lost answer: a claim's id, from before it is
//! sent, and the exact words of a resolution. No answer has one remedy,
//! `kvakk retry` with the name of what got none, and only that sends it
//! again; nothing is asked for that was not said. Whether a claim is there
//! is asked with `kvakk renew`, which never takes on an alert.
//!
//! Who runs a command cannot be told from anyone else with the same
//! account, so a claim is always named, by a handle nobody else's comes
//! near, and none is ever picked for someone by the alert they name. A
//! claim id is never an argument, shown or logged.
//!
//! What a person reads goes to stdout when it was done and to the other
//! stream when it was not. With `--json` stdout has the receiver's own
//! answer instead. That nothing was done is said only where it is known:
//! an earlier sending of the same that got no answer may have been.

mod args;
mod ask;
mod kept;
mod show;

use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    fs::File,
    io::{self, IsTerminal as _, Read, Write},
    os::fd::AsRawFd as _,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use serde_json::{Value, json};

use crate::claims::{
    past::{Feed, Span},
    verdicts::{heading, resolved},
};
use args::{Again, Args, Pick, Scope, Words};
use ask::{Asked, Open, Read as Reading, Receiver, Row, Told, Why};
use kept::{Kept, Moment, Named, News, Remains, Resolution, Said, Secret, Sending, Shelf, State};

/// Refused as things stand, or nothing left to do it to.
const REFUSED: u8 = 1;
/// A command line that is wrong for certain, or names several alerts.
const USAGE: u8 = 2;
/// The output or what is kept could not be written. sysexits' `EX_IOERR`.
const CANNOT: u8 = 74;
/// Not known to be stored, or refused for now. sysexits' `EX_TEMPFAIL`.
const LATER: u8 = 75;

/// Below this many seconds left a renewal is due (`reference/protocol.md`,
/// "The ledger"): a term of 15 minutes less the 5 it is not extended for.
const DUE: i64 = 600;
/// The longest a claim keeps others off, in seconds.
const TERM: i64 = 900;

/// The most of a message read from the input: well over what one may be, so
/// that one too long can be given back.
const INPUT_MAX: u64 = 1 << 20;

/// What is known where the last sending was turned away and one before it got
/// no answer.
const AGAIN: &str = "Nothing was done this time, but it was sent before without an answer, and that one may have been stored";

const COMMANDS: [&str; 9] = [
    "open", "claim", "claims", "renew", "release", "resolve", "retry", "history", "verdicts",
];

/// Whether `name` is one of these commands.
pub(crate) fn is(name: &str) -> bool {
    COMMANDS.contains(&name)
}

/// What a command runs with.
pub(crate) struct Host<'a> {
    /// What the environment says of the receiver ([`crate::client::TO`]).
    pub(crate) to: Option<String>,
    /// The account's name, for `--by`.
    pub(crate) user: Option<String>,
    /// The folder the claims made here are kept in.
    pub(crate) kept: Result<PathBuf, String>,
    /// The columns to break lines at.
    pub(crate) width: usize,
    /// Whether the output goes to a terminal.
    pub(crate) terminal: bool,
    /// Whether the input comes from one.
    pub(crate) typed: bool,
    /// The pauses before each time a request is sent again.
    pub(crate) pauses: &'a [Duration],
    pub(crate) input: &'a mut dyn Read,
    pub(crate) out: &'a mut dyn Write,
    pub(crate) tell: &'a mut dyn FnMut(&str),
}

/// Runs `kvakk <name>` with the arguments after it.
pub(crate) fn run(name: &str, args: &[String]) -> ExitCode {
    let var = |name: &str| std::env::var(name).ok();
    let out = io::stdout();
    let input = io::stdin();
    let mut host = Host {
        to: var(crate::client::TO),
        user: var("USER"),
        kept: folder(var("XDG_STATE_HOME"), var("HOME")),
        width: width(),
        terminal: out.is_terminal(),
        typed: input.is_terminal(),
        pauses: &crate::client::BACKOFF,
        input: &mut input.lock(),
        out: &mut out.lock(),
        tell: &mut crate::log::tell,
    };
    ExitCode::from(with(&mut host, name, args))
}

/// Prints `text` for a command-line mode whose reader may leave before the
/// end, as `head` does: that is no failure.
pub(crate) fn print(text: &str) -> Result<(), String> {
    print_on(text).map(drop)
}

/// The same, and whether the reader is still there.
pub(crate) fn print_on(text: &str) -> Result<bool, String> {
    let mut out = io::stdout().lock();
    put(&mut out, text).map_err(|e| e.text)
}

/// Someone else's text for [`print()`], behind an indent and a bar and broken
/// at `width`.
pub(crate) fn quoted(text: &str, indent: usize, width: usize) -> String {
    show::quoted(text, indent, width, true)
}

/// A line for [`print()`] that has some of someone else's text in it, broken at
/// `width`, its rest under `indent`.
pub(crate) fn lines(line: &str, indent: usize, width: usize) -> String {
    show::lines(line, indent, width)
}

/// The columns a command-line mode breaks lines at: its output's terminal, or a
/// usual one's where that goes elsewhere, or the narrower one that what it
/// tells beside goes to.
pub(crate) fn width() -> usize {
    let out = show::width(io::stdout().as_raw_fd()).unwrap_or(show::WIDTH);
    let told = show::width(libc::STDERR_FILENO).unwrap_or(out);
    // On less, no line has room for what it stands behind.
    out.min(told).max(20)
}

/// `kvakk` in the folder the account keeps programs' state in.
fn folder(state: Option<String>, home: Option<String>) -> Result<PathBuf, String> {
    let set = |v: Option<String>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    set(state)
        .or_else(|| set(home).map(|h| h.join(".local/state")))
        .map(|d| d.join("kvakk"))
        .ok_or_else(|| "HOME is not set, so there is nowhere to keep a claim".to_owned())
}

/// Why a command stops short of what was asked.
#[derive(Debug)]
struct Stop {
    code: u8,
    text: String,
}

impl Stop {
    fn new(code: u8, text: &str) -> Self {
        Self {
            code,
            text: text.to_owned(),
        }
    }

    /// With one more line.
    fn and(mut self, line: &str) -> Self {
        self.text.push('\n');
        self.text.push_str(line);
        self
    }
}

/// As [`run`], with everything given; the exit status.
pub(crate) fn with(host: &mut Host<'_>, name: &str, args: &[String]) -> u8 {
    let done = match args::read(name, args) {
        Ok(Args::Help) => put(host.out, args::usage(name)).map(drop),
        Ok(args) => Command { host, name }.run(args),
        Err(e) => Err(Stop {
            code: USAGE,
            text: format!("{e}\nFor how to use it: kvakk {name} --help"),
        }),
    };
    match done {
        Ok(()) => 0,
        Err(stop) => {
            (host.tell)(&format!("kvakk {name}: {}", stop.text.trim_end()));
            stop.code
        }
    }
}

/// Writes `text`; false if its reader has left.
fn put(out: &mut dyn Write, text: &str) -> Result<bool, Stop> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(Stop::new(CANNOT, &format!("cannot write the output: {e}"))),
    }
}

/// This machine's clock, in Unix seconds: for what is kept and shown.
fn now() -> i64 {
    crate::time::unix_seconds(crate::time::now())
}

/// A request about a claim.
enum Asking<'r> {
    Claim,
    /// With the renewals it is known to have.
    Renew(u32),
    /// Of these, or of all it holds.
    Release(Option<&'r [String]>),
    Resolve(&'r Resolution),
}

impl Asking<'_> {
    const fn path(&self) -> &'static str {
        match self {
            Self::Claim => "claim",
            Self::Renew(_) => "renew",
            Self::Release(_) => "release",
            Self::Resolve(_) => "resolve",
        }
    }

    /// Whether it is answered with how the claim stands.
    const fn stands(&self) -> bool {
        matches!(self, Self::Claim | Self::Renew(_))
    }

    fn body(&self, claim: &Kept) -> Value {
        let id = &claim.id.0;
        match self {
            Self::Claim => {
                let mut body = json!({"claim": id, "kvakks": claim.names()});
                if let Some(by) = &claim.by {
                    body["by"] = json!(by);
                }
                body
            }
            Self::Renew(renewals) => json!({"claim": id, "renewals": renewals}),
            Self::Release(None) => json!({"claim": id, "all": true}),
            Self::Release(Some(names)) => json!({"claim": id, "kvakks": names}),
            Self::Resolve(r) => json!({
                "claim": id,
                "kvakks": r.kvakks,
                "verdict": r.verdict,
                "message": r.message,
            }),
        }
    }
}

/// What a request about a claim came to.
struct Answered {
    asked: Asked,
    /// Whether an earlier sending of the same got no answer, by an earlier
    /// command or this one: that one may have been stored, whatever became of
    /// the last.
    earlier: bool,
    /// Whether the resolution it was goes on waiting for an answer.
    waits: bool,
    /// The claim with what this answer told, and what others told of it
    /// meanwhile.
    claim: Kept,
    /// Whether that is noted.
    noted: bool,
}

/// What the answer `asked` to `asking` tells of the claim, if anything.
/// `earlier` is whether a sending of the same before got no answer, `sent`
/// when it was sent, or a moment before, and `alone` as in [`News::Absent`].
fn news<'a>(
    asking: &Asking<'_>,
    asked: &'a Asked,
    earlier: bool,
    (sent, alone): (Option<Moment>, bool),
) -> Option<News<'a>> {
    if matches!(asking, Asking::Claim) && turned_down(asked, earlier) {
        return Some(News::Refused { earlier });
    }
    match asked {
        Asked::Done {
            standing: Some(s), ..
        } => Some(News::Stands(s)),
        Asked::Done { .. } => match asking {
            Asking::Release(Some(names)) => Some(News::Finished(names.to_vec())),
            Asking::Resolve(r) => Some(News::Finished(r.kvakks.clone())),
            _ => None,
        },
        Asked::Refused { why, blocked, .. } => match (why.as_str(), asking) {
            ("over", _) => Some(News::Lost(None)),
            ("ended", _) => Some(News::Ended),
            ("no-claim", _) => Some(News::Absent { alone }),
            ("ahead", Asking::Renew(renewals)) => Some(News::Behind {
                renewals: *renewals,
            }),
            // Alerts are looked at only once the claim is found.
            ("kvakks", Asking::Resolve(_)) => {
                let names = blocked.iter().map(|b| b.kvakk.clone()).collect();
                Some(News::Lost(Some(names)))
            }
            _ => None,
        },
        // Said only of a claim that is there, within its day and lapsed, with
        // just so many renewals.
        Asked::Later { .. } => match asking {
            Asking::Renew(renewals) if limit(asked) == Some("live") => Some(News::Lapsed {
                renewals: *renewals,
                sent,
            }),
            _ => None,
        },
    }
}

/// The limit that the ledger says the machine has met.
fn limit(asked: &Asked) -> Option<&str> {
    match asked {
        Asked::Later {
            status: Some(429),
            answer,
            ..
        } => answer["why"].as_str(),
        _ => None,
    }
}

/// Whether the ledger said that it had not granted this claim by then: it
/// looks the id up first, so what it says of the alerts, or of how much
/// the machine has claimed, it says of a claim it does not know.
fn unknown_by_then(asked: &Asked) -> bool {
    match asked {
        Asked::Refused { why, .. } => why == "kvakks",
        _ => matches!(limit(asked), Some("budget" | "live")),
    }
}

/// Whether a claim that was sent is not granted, as far as its answer can
/// tell; `earlier` is whether a sending before got none.
fn turned_down(asked: &Asked, earlier: bool) -> bool {
    match asked {
        Asked::Done { .. } => false,
        // Said of one that was granted.
        Asked::Refused { why, .. } if why == "over" || why == "ended" => false,
        Asked::Later { turned: false, .. } => false,
        _ => !earlier || unknown_by_then(asked),
    }
}

struct Command<'a, 'h> {
    host: &'a mut Host<'h>,
    name: &'a str,
}

impl Command<'_, '_> {
    fn run(&mut self, args: Args) -> Result<(), Stop> {
        match args {
            Args::Help => Ok(()),
            Args::Open { to, picks, json } => self.open(to.as_deref(), &picks, json),
            Args::Past {
                to,
                feed,
                span,
                json,
            } => self.past(to.as_deref(), (feed, *span), json),
            Args::Claim {
                to,
                by,
                picks,
                json,
            } => self.claim(to.as_deref(), by, &picks, json),
            Args::Claims { all, json } => self.claims(all, json),
            Args::Renew { claim, json } => self.renew(&claim, json),
            Args::Release { claim, only, json } => self.release(&claim, &only, json),
            Args::Resolve {
                claim,
                verdict,
                words,
                scope,
                json,
            } => self.resolve(&claim, &verdict, words, &scope, json),
            Args::Retry {
                what: Again::Claim(claim),
                forget: false,
                json,
            } => self.retry_claim(&claim, json),
            Args::Retry {
                what: Again::Claim(claim),
                ..
            } => self.nothing_to_forget(&claim),
            Args::Retry {
                what: Again::Resolution(name),
                forget: false,
                json,
            } => self.retry_resolution(&name, json),
            Args::Retry {
                what: Again::Resolution(name),
                json,
                ..
            } => self.forget(&name, json),
        }
    }

    fn shelf(&self) -> Result<Shelf, Stop> {
        let dir = self.host.kept.clone();
        dir.map(Shelf::at).map_err(|e| Stop::new(CANNOT, &e))
    }

    fn receiver(&self, to: &str) -> Receiver {
        Receiver::new(to, self.host.pauses)
    }

    fn origin(&self, given: Option<&str>) -> Result<String, Stop> {
        crate::client::origin(given, self.host.to.as_deref()).map_err(|e| Stop::new(USAGE, &e))
    }

    fn say(&mut self, text: &str) -> Result<(), Stop> {
        put(self.host.out, text).map(drop)
    }

    /// `why` as a sentence, or a line and the receiver's own words behind a
    /// bar, for what follows to begin after either.
    fn told(&self, why: &Why) -> String {
        match why.said.as_deref().filter(|s| !s.is_empty()) {
            None => format!("{}. ", why.text),
            Some(said) => format!(
                "{}:\n{}",
                why.text,
                show::quoted(said, 2, self.host.width, true)
            ),
        }
    }

    /// One alert of `claim` on a line of its own.
    fn alert(&self, claim: &Kept, kvakk: &str) -> String {
        show::alert(claim.call(kvakk), claim.title(kvakk), self.host.width)
    }

    /// Project each wanted row to just what this command needs. Nothing
    /// goes to stdout until the last page and every pick have checked out.
    fn list<T>(
        &mut self,
        to: &str,
        picks: &[Pick],
        keep: impl Fn(Row, &Value) -> T,
        missing: impl Fn(String) -> Result<T, Stop>,
    ) -> Result<Vec<T>, Stop> {
        let receiver = self.receiver(to);
        let mut all = Vec::new();
        let mut index = Picks::new(picks);
        let mut found = HashMap::new();
        let visit = |row: Row, whole: &Value| {
            if picks.is_empty() {
                all.push(keep(row, whole));
                return false;
            }
            if index.note(&row.kvakk) {
                found.insert(row.kvakk.clone(), keep(row, whole));
            }
            index.whole.is_empty() && index.prefixes.is_empty()
        };
        let (code, why) = match receiver.open(self.host.tell, visit) {
            Open::Done if picks.is_empty() => {
                all.reverse();
                return Ok(all);
            }
            Open::Done => {
                // Ambiguities list the oldest first too.
                for names in index.prefixes.values_mut() {
                    names.reverse();
                }
                let picked = index.complete(picks, "open alert").map_err(Miss::of_open)?;
                return picked
                    .into_iter()
                    .map(|k| match found.remove(&k) {
                        Some(row) => Ok(row),
                        None => missing(k),
                    })
                    .collect();
            }
            Open::Refused(why) => (REFUSED, why),
            Open::Later(why) => (LATER, why),
        };
        let what = match self.name {
            "claim" => "The open alerts could not be read, so nothing was claimed",
            _ => "The open alerts could not be read",
        };
        let text = format!(
            "{}{what}. The receiver asked was {to}: if that is right, try again in a minute",
            self.told(&why)
        );
        Err(Stop { code, text })
    }

    fn open(&mut self, to: Option<&str>, picks: &[Pick], json: bool) -> Result<(), Stop> {
        let to = self.origin(to)?;
        let missing = |k: String| Miss::none("open alert", &k).of_open();
        if json {
            let line = |_: Row, whole: &Value| format!("{}\n", crate::text::json(whole));
            for line in self.list(&to, picks, line, |k| Err(missing(k)))? {
                if !put(self.host.out, &line)? {
                    break;
                }
            }
            return Ok(());
        }
        let whole = !picks.is_empty();
        let width = self.host.width;
        // The ordinary list needs only a one-line preview of each body.
        let display = |mut row: Row, _: &Value| {
            row.message = show::quoted(&row.message, 4, width, whole);
            row
        };
        let rows = self.list(&to, picks, display, |k| Err(missing(k)))?;
        let counts = short_counts(&rows);
        let up = Moment::now();
        for row in &rows {
            let name = if whole {
                &row.kvakk
            } else {
                call(row, &counts)
            };
            let text = self.row(row, name, up.as_ref());
            if !put(self.host.out, &text)? {
                return Ok(());
            }
        }
        if !whole {
            self.say(&footer(&rows, &counts, self.host.terminal, up.as_ref()))?;
        }
        Ok(())
    }

    /// What has been, printed as it comes: there can be years of it. That it
    /// was all is said in a last line, which also says where to go on from.
    fn past(
        &mut self,
        to: Option<&str>,
        (feed, span): (Feed, Span),
        json: bool,
    ) -> Result<(), Stop> {
        let to = self.origin(to)?;
        let receiver = self.receiver(&to);
        let width = self.host.width;
        let (out, tell) = (&mut *self.host.out, &mut *self.host.tell);
        let (mut last, mut together) = (None, None);
        let read = receiver.past((feed, span), tell, |row, whole| {
            let text = if json {
                format!("{}\n", crate::text::json(whole))
            } else {
                past_row(row, together, width)
            };
            together = row.resolved.as_ref().map(|r| r.resolution);
            last = Some(row.cursor);
            put(out, &text)
        })?;
        let (code, why) = match read {
            Reading::Left => return Ok(()),
            Reading::Done(through) => {
                let through = through.map(|c| c.to_string());
                let nothing = if last.is_none() {
                    "Nothing there.\n"
                } else {
                    ""
                };
                return self.say(&match through {
                    _ if json => format!("{}\n", json!({"through": through})),
                    Some(c) => format!(
                        "{nothing}What comes after this: kvakk {} --after {c}{}\n",
                        self.name,
                        self.at(&to)
                    ),
                    None => nothing.to_owned(),
                });
            }
            Reading::Replaced => {
                let void = if last.is_some() {
                    " What was printed may be void too."
                } else {
                    ""
                };
                return Err(Stop::new(
                    REFUSED,
                    &format!(
                        "the receiver's store or claims were replaced, by an older copy or new ones, and a place this went by is not there any more.{void} Go on with --after an older place, if one still holds, or read from the beginning"
                    ),
                ));
            }
            Reading::Refused(why) => (REFUSED, why),
            Reading::Later(why) => (LATER, why),
        };
        let rest = match last {
            Some(c) => format!(
                "What was printed is not all. For the rest, the same command with --after {c}"
            ),
            None => format!("Nothing was read. The receiver asked was {to}"),
        };
        Err(Stop {
            code,
            text: format!("{}{rest}", self.told(&why)),
        })
    }

    /// One open alert: a line of its own, and its text behind a bar.
    fn row(&self, row: &Row, name: &str, up: Option<&Moment>) -> String {
        let held = row
            .holder
            .as_ref()
            .map(|h| h.description(up))
            .unwrap_or_default();
        let line = format!(
            "{name}  {}  {}{held}",
            stamp(row.time),
            crate::text::visible(&row.title)
        );
        let mut out = show::lines(&line, 2 + show::SHORT, self.host.width);
        out.push_str(&row.message);
        out
    }

    /// Who a claim is by if `--by` does not say: the account's name, with a
    /// hyphen for what a claimer's name may not hold.
    fn by(&self) -> Option<String> {
        let user = self.host.user.as_ref()?;
        let fits = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
        let by: String = user
            .chars()
            .map(|c| if fits(c) { c } else { '-' })
            .take(64)
            .collect();
        let named = by.bytes().any(|b| b.is_ascii_alphanumeric());
        (named && crate::content::valid_id(&by)).then_some(by)
    }

    fn claim(
        &mut self,
        to: Option<&str>,
        by: Option<String>,
        picks: &[Pick],
        json: bool,
    ) -> Result<(), Stop> {
        let to = self.origin(to)?;
        let shelf = self.shelf()?;
        // Before anything is asked: what cannot be kept is not sent.
        shelf.book()?;
        // A whole name goes to the receiver even if no longer listed.
        let alerts = self.list(
            &to,
            picks,
            |row, _| Named {
                kvakk: row.kvakk,
                title: Some(row.title),
            },
            |kvakk| Ok(Named { kvakk, title: None }),
        )?;
        let id = Secret(crate::entropy::hex().map_err(|e| Stop::new(CANNOT, &e))?);
        let claim = shelf.add(Kept::new(to, id, by.or_else(|| self.by()), alerts))?;
        let sending = shelf.sending(&claim.handle, Sending::Claim)?;
        // Now, so that whoever is cut off here knows which one was theirs.
        let announcement = format!(
            "claiming {} as claim {}, {}",
            show::count(claim.alerts.len(), "alert"),
            claim.handle,
            claim.by.as_ref().map_or_else(
                || "by someone: --by NAME would say who".to_owned(),
                |by| format!("by {by}")
            )
        );
        (self.host.tell)(show::lines(&announcement, 2, self.host.width).trim_end());
        self.grant(&shelf, &claim.handle, &sending, json)
    }

    /// Sends the claim itself, for the first time or again. The lock is held
    /// until what came of it is noted.
    fn grant(
        &mut self,
        shelf: &Shelf,
        handle: &str,
        _sending: &File,
        json: bool,
    ) -> Result<(), Stop> {
        // Noted first: cut off, it may have been granted. And what cannot be
        // noted is not sent.
        let mut set_out = None;
        let claim = shelf
            .change(handle, |c| {
                set_out = c.set_out();
                Ok(())
            })
            .map_err(|stop| {
                stop.and(&format!(
                    "Nothing was sent. To send claim {handle}: kvakk retry {handle}"
                ))
            })?;
        let Some(counted) = set_out else {
            return self.granted_already(shelf, &claim, json);
        };
        let mut a = self.ask(shelf, &claim, &Asking::Claim, counted);
        if unknown_by_then(&a.asked) {
            a.earlier = false;
        }
        self.standing(&a, true, json)
    }

    fn renew(&mut self, handle: &str, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        let mut renewals = claim.renewals;
        // Three at the most: one that finds the count is behind, or ahead
        // of a restored ledger, and the one that then extends the claim.
        let mut tries = 0;
        let a = loop {
            tries += 1;
            let a = self.count_and_ask(&shelf, &claim, &Asking::Renew(renewals), false);
            match &a.asked {
                Asked::Done {
                    standing: Some(s), ..
                } if tries < 3 && s.renewals > renewals && s.lapses_in <= DUE => {
                    renewals = s.renewals;
                }
                Asked::Refused { why, .. } if tries < 3 && why == "ahead" && renewals > 0 => {
                    renewals = 0;
                }
                _ => break a,
            }
        };
        if limit(&a.asked) == Some("live") {
            if json {
                self.say(&line(&a.claim, None, &a.asked))?;
            }
            return Err(Stop::new(
                LATER,
                &format!(
                    "claim {handle} is there but has lapsed, so others can take its alerts, and this machine has as many other claims as it may at once. Release one, or wait until one lapses, and run the same command again"
                ),
            ));
        }
        let extended = matches!(
            &a.asked,
            Asked::Done { standing: Some(s), .. } if s.renewals > renewals
        );
        self.standing(&a, extended, json)
    }

    /// Tells how a claim stands after it was sent or renewed: `fresh`, if
    /// that gave it the time it has. It goes by all that is known here once
    /// the answer is noted, not by the answer alone: another command can
    /// have let go of some meanwhile.
    fn standing(&mut self, a: &Answered, fresh: bool, json: bool) -> Result<(), Stop> {
        let Asked::Done {
            standing: Some(s), ..
        } = &a.asked
        else {
            return self.stopped(a, json);
        };
        let claim = &a.claim;
        if json {
            self.say(&line(claim, None, &a.asked))?;
        }
        let h = &claim.handle;
        let (names, held) = (claim.left(), claim.held());
        if held.is_empty() {
            return Err(Stop::new(REFUSED, &over(h)));
        }
        // What is left now, not when it was answered.
        let left = match claim.remains(Moment::now().as_ref()) {
            Remains::Ended => return Err(Stop::new(REFUSED, &self.ended(claim))),
            Remains::For(left) => left,
            Remains::Unknown => s.left(),
        };
        if left <= 0 {
            return Err(Stop::new(
                REFUSED,
                &format!(
                    "claim {h} has lapsed, or is about to: others can take its alerts. To keep them off again: kvakk renew {h}. A claim more than 24 hours old cannot: kvakk release {h}, and claim them anew"
                ),
            ));
        }
        if json {
            return Ok(());
        }
        let mut text = if fresh {
            format!("Claim {h} holds these for {}:\n", show::left(left))
        } else if s.lapses_in > DUE {
            format!(
                "Not extended, as less than 5 minutes have passed since the last time. It can be in {}.\nClaim {h} holds these for {}:\n",
                show::left(s.lapses_in - DUE),
                show::left(left)
            )
        } else {
            format!(
                "Not extended: a claim ends 24 hours after it was made.\nClaim {h} holds these for {}:\n",
                show::left(left)
            )
        };
        for k in &held {
            text.push_str(&self.alert(claim, k));
        }
        let lost: Vec<&String> = names.iter().filter(|k| !held.contains(k)).collect();
        if !lost.is_empty() {
            text.push_str("It does not hold these any more; kvakk open shows who does:\n");
            for k in &lost {
                text.push_str(&self.alert(claim, k));
            }
        }
        // Everything would be refused for what is lost.
        let of = if claim.alerts.len() == 1 {
            String::new()
        } else if lost.is_empty() {
            " --all".to_owned()
        } else {
            format!(" --only {}", called(claim, &held))
        };
        if fresh {
            writeln!(text, "To keep it longer: kvakk renew {h}").ok();
        }
        writeln!(
            text,
            "When you know: kvakk resolve {h} VERDICT \"MESSAGE\"{of}, the verdict being harmless, fixed or escalated"
        )
        .ok();
        self.say(&text)
    }

    fn release(&mut self, handle: &str, only: &[Pick], json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        let only = if only.is_empty() {
            None
        } else {
            Some(among(&claim, only)?)
        };
        let of = Asking::Release(only.as_deref());
        let a = self.count_and_ask(&shelf, &claim, &of, false);
        if !matches!(a.asked, Asked::Done { .. }) {
            return self.stopped(&a, json);
        }
        if json {
            return self.say(&line(&a.claim, None, &a.asked));
        }
        let h = &claim.handle;
        // Of a bare release, what was not known to be let go of before.
        let names = only.clone().unwrap_or_else(|| claim.left());
        let mut text = if names.is_empty() {
            format!("Claim {h} holds nothing: you had resolved or released all of it.\n")
        } else {
            format!("Claim {h} does not hold these any more:\n")
        };
        for k in &names {
            text.push_str(&self.alert(&claim, k));
        }
        let book = shelf.book();
        if let Some(r) = book.as_ref().ok().and_then(|b| b.waiting(h))
            && only.is_none_or(|only| r.kvakks.iter().any(|k| only.contains(k)))
        {
            writeln!(
                text,
                "No answer to your resolution {0} of {1} as {2} is noted here. If it was stored, they are resolved and not open. To find out: kvakk retry {0}",
                r.name,
                show::count(r.kvakks.len(), "alert"),
                r.verdict
            )
            .ok();
        } else {
            text.push_str("What is open, and who is on it: kvakk open\n");
        }
        self.say(&text)
    }

    /// Everything that can be refused here is looked at before the input is
    /// read, and again once it is: it can take someone minutes to write.
    fn resolve(
        &mut self,
        handle: &str,
        verdict: &str,
        words: Words,
        scope: &Scope,
        json: bool,
    ) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        scoped(&claim, scope)?;
        // Held to the end, so whoever finds one waiting with nobody at it
        // knows that its answer was lost.
        let _sending = shelf.sending(handle, Sending::Resolution)?;
        let book = shelf.book()?;
        let claim = book.claim(handle)?;
        let kvakks = scoped(claim, scope)?;
        let same = |r: &Resolution, message: &str| {
            (&r.kvakks, &*r.verdict, &*r.message) == (&kvakks, verdict, message)
        };
        let mut from = None;
        let message = match words {
            Words::Given(message) => {
                sayable(&message).map_err(|e| Stop::new(USAGE, &e))?;
                message
            }
            Words::Of(name) => {
                let r = book.resolution(&name)?;
                from = Some(name);
                r.message.clone()
            }
            Words::Input => {
                if let Some(r) = book.waiting(handle) {
                    return Err(waiting(r));
                }
                self.input()?
            }
        };
        if let Some(r) = book.waiting(handle) {
            if !same(r, &message) {
                return Err(waiting(r));
            }
            // The very same, so it is that one sent again.
            return self.settle(&shelf, claim, r, true, json);
        }
        let new = Resolution {
            name: String::new(),
            claim: handle.to_owned(),
            kvakks,
            verdict: verdict.to_owned(),
            message,
            from,
            at: now(),
            noted: now(),
            state: Said::Waiting,
        };
        let message = new.message.clone();
        let r = match shelf.say(new, claim) {
            Ok(r) => r,
            Err(stop) => return Err(self.given_back(stop, message.as_bytes())),
        };
        if r.state != Said::Waiting {
            return Err(Stop::new(
                REFUSED,
                &format!(
                    "nothing was sent: some of these alerts were resolved or released since you began. Your words are kept. To resolve with them: kvakk resolve {handle} {verdict} --words {}, and --all or --only",
                    r.name
                ),
            ));
        }
        self.settle(&shelf, claim, &r, false, json)
    }

    /// `stop`, and the message that could not be kept, for whoever wrote it.
    fn given_back(&self, stop: Stop, message: &[u8]) -> Stop {
        let words = show::recovery(message, self.host.width);
        stop.and(&format!(
            "Your message could not be kept either. Here are the first {} bytes, escaped:\n{words}",
            message.len()
        ))
    }

    /// Sends the resolution `r`, for the first time or again, and notes what
    /// became of it.
    fn settle(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        r: &Resolution,
        again: bool,
        json: bool,
    ) -> Result<(), Stop> {
        let a = self.count_and_ask(shelf, claim, &Asking::Resolve(r), again);
        if json {
            self.say(&line(claim, Some(r), &a.asked))?;
        }
        if !matches!(a.asked, Asked::Done { .. }) {
            return Err(self.unresolved(shelf, &a, r));
        }
        if !a.noted && still_waits(shelf, &r.name) != Some(false) {
            (self.host.tell)(&format!(
                "It was done. To confirm that and note it here: kvakk retry {} sends the same again",
                r.name
            ));
        }
        if json {
            return Ok(());
        }
        let mut text = format!("Resolved as {}:\n", r.verdict);
        for k in &r.kvakks {
            text.push_str(&self.alert(claim, k));
        }
        self.say(&text)
    }

    /// Why a resolution was not done as far as is known, and how to go on in
    /// the same words.
    fn unresolved(&self, shelf: &Shelf, a: &Answered, r: &Resolution) -> Stop {
        let mut stop = self.why(a);
        let claim = &a.claim;
        let (h, name) = (&claim.handle, &r.name);
        if a.waits {
            return stop.and(&format!(
                "Your resolution is kept as {name}, words and all. To send it again, which resolves the alerts if it is not done yet: kvakk retry {name}\nTo stop waiting for it: kvakk retry {name} --forget"
            ));
        }
        // While it counts as waiting, no other is sent for the claim.
        if !a.noted {
            let when = match still_waits(shelf, name) {
                Some(false) => None,
                Some(true) => Some(
                    "As that could not be noted, it still counts here as waiting for an answer"
                        .to_owned(),
                ),
                None => Some(format!(
                    "If kvakk claims still shows {name} without an answer"
                )),
            };
            if let Some(when) = when {
                stop = stop.and(&format!(
                    "{when}: before anything else is resolved with claim {h}, kvakk retry {name} --forget"
                ));
            }
        }
        let (verdict, blocked) = (&r.verdict, blocked_of(&a.asked));
        let rest: Vec<String> = r
            .kvakks
            .iter()
            .filter(|k| !blocked.iter().any(|b| b.kvakk == **k))
            .cloned()
            .collect();
        let ended = matches!(&a.asked, Asked::Refused { why, .. } if why == "ended" || why == "over" || why == "no-claim");
        if ended || rest.is_empty() {
            return stop.and(&format!(
                "Your words are kept. Once a claim holds the alerts: kvakk resolve CLAIM {verdict} --words {name}"
            ));
        }
        let what = if blocked.is_empty() {
            "Your words are kept. To try again"
        } else {
            "For the others, in the same words"
        };
        stop.and(&format!(
            "{what}: kvakk resolve {h} {verdict} --words {name} --only {}",
            called(claim, &rest)
        ))
    }

    /// Sends a claim again that got no answer or was refused, and never
    /// anything else.
    fn retry_claim(&mut self, handle: &str, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        shelf.find(handle)?;
        let sending = shelf.sending(handle, Sending::Claim)?;
        let claim = shelf.find(handle)?;
        if claim.state == State::Granted {
            return self.granted_already(&shelf, &claim, json);
        }
        self.grant(&shelf, handle, &sending, json)
    }

    /// Ends a retry of a claim that is known to be granted.
    fn granted_already(&mut self, shelf: &Shelf, claim: &Kept, json: bool) -> Result<(), Stop> {
        let handle = &claim.handle;
        if json {
            self.say(&format!(
                "{}\n",
                json!({"claim": claim.handle, "status": null, "answer": null})
            ))?;
        }
        if let Some(r) = shelf.book()?.waiting(handle) {
            return Err(Stop::new(
                REFUSED,
                &format!(
                    "nothing was sent: claim {handle} got its answer, but none to your resolution {0} of it is noted here. To send that again: kvakk retry {0}",
                    r.name
                ),
            ));
        }
        if json {
            return Ok(());
        }
        let next = if claim.held().is_empty() {
            "It holds nothing any more. What is open: kvakk open".to_owned()
        } else {
            format!("To see how it stands, and keep it: kvakk renew {handle}")
        };
        self.say(&format!(
            "Nothing to send again: claim {handle} got its answer. {next}\n"
        ))
    }

    /// Sends a resolution again that got no answer, and never anything else.
    fn retry_resolution(&mut self, name: &str, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let handle = shelf.book()?.resolution(name)?.claim.clone();
        let _sending = shelf.sending(&handle, Sending::Resolution)?;
        // Another may have settled it before the lock was free.
        let book = shelf.book()?;
        let (claim, r) = (book.claim(&handle)?, book.resolution(name)?);
        if json && r.state != Said::Waiting {
            self.say(&format!(
                "{}\n",
                json!({"claim": handle, "resolution": name, "status": null, "answer": null})
            ))?;
        }
        match r.state {
            Said::Waiting => self.settle(&shelf, claim, r, true, json),
            Said::Stored if json => Ok(()),
            Said::Stored => self.say(&format!(
                "Nothing to send again: resolution {name} of claim {handle} was stored, as {}.\n",
                r.verdict
            )),
            Said::Unused | Said::Used => Err(Stop::new(
                REFUSED,
                &format!(
                    "nothing was sent: resolution {name} waits for no answer. To resolve in its words: kvakk resolve {handle} {} --words {name}, and --all or --only",
                    r.verdict
                ),
            )),
        }
    }

    fn nothing_to_forget(&self, handle: &str) -> Result<(), Stop> {
        let book = self.shelf()?.book()?;
        book.claim(handle)?;
        let text = match book.waiting(handle) {
            Some(r) => format!(
                "nothing was forgotten: a claim cannot be, only a resolution. The one of claim {handle} without an answer is {0}: kvakk retry {0} --forget",
                r.name
            ),
            None => format!(
                "nothing to forget: no resolution of claim {handle} waits for an answer. To let go of the claim: kvakk release {handle}"
            ),
        };
        Err(Stop::new(REFUSED, &text))
    }

    fn forget(&mut self, name: &str, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let handle = shelf.book()?.resolution(name)?.claim.clone();
        let _sending = shelf.sending(&handle, Sending::Resolution)?;
        let book = shelf.book()?;
        let r = book.resolution(name)?;
        if r.state != Said::Waiting {
            return Err(Stop::new(
                REFUSED,
                &format!("nothing to forget: resolution {name} waits for no answer"),
            ));
        }
        shelf.settle(name, Said::Unused)?;
        if json {
            return Ok(());
        }
        self.say(&format!(
            "No longer waiting for resolution {name}, of {} as {}. Nothing was sent and nothing undone: it may be stored, or be stored yet. Its words are kept: kvakk resolve {handle} VERDICT --words {name}, and --all or --only\n",
            show::count(r.kvakks.len(), "alert"),
            r.verdict
        ))
    }

    /// The message from the input. One that cannot be sent is given back.
    fn input(&mut self) -> Result<String, Stop> {
        if self.host.typed {
            (self.host.tell)(
                "Write what you found and did. End it with Ctrl-D on a line of its own; Ctrl-C gives up.",
            );
        }
        let mut bytes = Vec::new();
        let read = (&mut *self.host.input)
            .take(INPUT_MAX)
            .read_to_end(&mut bytes);
        if let Err(e) = read {
            let stop = Stop::new(USAGE, &format!("cannot read the message: {e}"));
            return Err(self.given_back(stop, &bytes));
        }
        let why = match std::str::from_utf8(&bytes) {
            Ok(message) => match sayable(message) {
                Ok(()) => return Ok(message.to_owned()),
                Err(why) => why,
            },
            Err(_) => "the message is not UTF-8".to_owned(),
        };
        let stop = Stop::new(USAGE, &format!("{why}. Nothing was sent"));
        Err(self.given_back(stop, &bytes))
    }

    /// Counts a request about a claim, sends it and notes what is answered.
    /// Where it cannot be counted it is sent all the same: what it asks for
    /// is on the ledger whatever is kept here. Its answer then undoes nothing
    /// that is.
    fn count_and_ask(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        asking: &Asking<'_>,
        earlier: bool,
    ) -> Answered {
        let mut ask = 0;
        let counted = shelf.change(&claim.handle, |c| {
            ask = c.count();
            Ok(())
        });
        match counted {
            Ok(claim) => self.ask(shelf, &claim, asking, (ask, earlier)),
            Err(_) => self.ask(shelf, claim, asking, (0, earlier)),
        }
    }

    /// Sends the request counted as `ask` and notes what is answered, all at
    /// once. `earlier` is whether a sending of the same before got no answer.
    fn ask(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        asking: &Asking<'_>,
        (ask, earlier): (u64, bool),
    ) -> Answered {
        let handle = &claim.handle;
        let sent = Moment::now();
        // Asked after it was counted and before it is sent. Asked before, a
        // command could begin to send the claim and count that between the
        // two, and would then seem to be over when this is sent.
        let alone = shelf.idle(handle, Sending::Claim);
        let (path, body) = (asking.path(), asking.body(claim));
        let receiver = self.receiver(&claim.to);
        let asked = receiver.change(path, &body, &claim.names(), asking.stands(), self.host.tell);
        let earlier = match &asked {
            Asked::Refused { unsure, .. } | Asked::Later { unsure, .. } => earlier || *unsure,
            Asked::Done { .. } => false,
        };
        let mut news = news(asking, &asked, earlier, (sent, alone));
        if matches!(
            (asking, &asked),
            (Asking::Release(None), Asked::Done { .. })
        ) {
            // It holds none of them, whatever was known here.
            news = Some(News::Finished(claim.names()));
        }
        let waits = matches!(asking, Asking::Resolve(_)) && goes_on_waiting(&asked, earlier);
        let settled = match asking {
            Asking::Resolve(r) if !waits => Some((
                r.name.as_str(),
                if matches!(asked, Asked::Done { .. }) {
                    Said::Stored
                } else {
                    Said::Unused
                },
            )),
            _ => None,
        };
        let (mut claim, mut noted) = (claim.clone(), true);
        if news.is_some() || settled.is_some() {
            let (heard, written) = shelf.hear(&claim.handle, ask, news.clone(), settled);
            if let Err(stop) = written {
                noted = false;
                self.unnoted(&stop, heard.is_some());
            }
            if let Some(heard) = heard {
                claim = heard;
            } else if let Some(news) = news {
                claim.hear(ask, news);
            }
        }
        Answered {
            asked,
            earlier,
            waits,
            claim,
            noted,
        }
    }

    /// Tells that an answer could not be noted. What was asked is done either
    /// way, so the command goes on. `read` is whether what is kept could at
    /// least be read.
    fn unnoted(&mut self, stop: &Stop, read: bool) {
        let alone = if read {
            ""
        } else {
            "\nWhat follows goes by that answer, without what other commands here did meanwhile"
        };
        (self.host.tell)(&format!(
            "kvakk {}: the receiver answered, but that could not be noted here: {}{alone}",
            self.name, stop.text
        ));
    }

    /// Ends a command whose claim, renewal or release was not done as far as
    /// is known.
    fn stopped(&mut self, a: &Answered, json: bool) -> Result<(), Stop> {
        let claim = &a.claim;
        if json {
            self.say(&line(claim, None, &a.asked))?;
        }
        let stop = self.why(a);
        let sent = matches!(self.name, "claim" | "retry");
        let text = match &a.asked {
            Asked::Done { .. } => return Ok(()),
            Asked::Refused { .. } if sent => self.advice(claim, blocked_of(&a.asked)),
            Asked::Later { turned: true, .. } if sent && !a.earlier => {
                format!("To send it again later: kvakk retry {}", claim.handle)
            }
            Asked::Later { .. } if sent => format!(
                "To find out, and keep it if it was: kvakk renew {0}\nTo send it again, which takes the alerts on if it was not: kvakk retry {0}",
                claim.handle
            ),
            Asked::Later { turned: false, .. } => {
                "To find out, run the same command again".to_owned()
            }
            _ => String::new(),
        };
        if text.is_empty() {
            return Err(stop);
        }
        Err(stop.and(&text))
    }

    /// What is known of a request that was not answered with a success, in
    /// words.
    fn why(&self, a: &Answered) -> Stop {
        let claim = &a.claim;
        let h = &claim.handle;
        let known = |turned: bool| match (turned, a.earlier) {
            (true, false) => "Nothing was done",
            (true, true) => AGAIN,
            (false, _) => "It is not known whether it was done",
        };
        match &a.asked {
            Asked::Done { .. } => Stop::new(0, ""),
            Asked::Later { why, turned, .. } => Stop {
                code: LATER,
                text: format!("{}{}", self.told(why), known(*turned)),
            },
            Asked::Refused {
                told, why, blocked, ..
            } => {
                let text = match why.as_str() {
                    "over" => over(h),
                    "ended" => self.ended(claim),
                    "no-claim" => self.unknown(a),
                    "kvakks" => {
                        let mut text =
                            format!("nothing was done, because of {}:\n", these(blocked.len()));
                        for b in blocked {
                            text.push_str(&self.alert(claim, &b.kvakk));
                            let words = format!("      {}", b.words);
                            text.push_str(&show::lines(&words, 8, self.host.width));
                        }
                        text.trim_end().to_owned()
                    }
                    "conflict" => format!(
                        "the receiver has claim {h} for another request, or for another machine, as this one may have been before. {}",
                        known(true)
                    ),
                    _ => format!("{}{}", self.told(told), known(true)),
                };
                Stop {
                    code: REFUSED,
                    text,
                }
            }
        }
    }

    fn ended(&self, claim: &Kept) -> String {
        let h = &claim.handle;
        format!(
            "claim {h} is more than 24 hours old and can only be released. To go on with its alerts: kvakk release {h}, then kvakk claim {}{}",
            named(claim),
            self.same(claim)
        )
    }

    /// The receiver knew no such claim: what that means depends on whether it
    /// is known here to have been granted.
    fn unknown(&self, a: &Answered) -> String {
        let claim = &a.claim;
        let h = &claim.handle;
        let release = self.name == "release";
        if claim.state == State::Granted {
            let was = format!(
                "the receiver knows no claim {h} of this machine any more, though it granted it: the machine or the receiver's claims have changed since"
            );
            return if a.waits {
                format!("{was}. {AGAIN}")
            } else if release {
                format!("{was}. There is nothing to release. What is open: kvakk open")
            } else {
                format!(
                    "{was}. To take the alerts on again: kvakk claim {}{}",
                    named(claim),
                    self.same(claim)
                )
            };
        }
        let mut text = format!(
            "the receiver knew no claim {h} of this machine when it answered, and no grant of it is noted here"
        );
        if a.waits {
            return format!("{text}. {AGAIN}");
        }
        let later = if release {
            format!("kvakk release {h} lets go of it then")
        } else {
            format!("kvakk renew {h} asks again")
        };
        match claim.state {
            State::Absent => {
                text.push_str(&format!(
                    ". If it was sent just now it can still get there: in a minute, {later}"
                ));
            }
            State::Asked => {
                text.push_str(&format!(
                    ". It may be on its way yet, so it still counts as unanswered: in a minute, {later}"
                ));
            }
            State::Granted | State::Refused => {}
        }
        if release {
            format!("{text}. What is open: kvakk open")
        } else {
            format!("{text}. To take the alerts on after all: kvakk retry {h}")
        }
    }

    /// What a command about `claim`'s alerts has to add to ask the same
    /// receiver as the same claimer.
    fn same(&self, claim: &Kept) -> String {
        let mut text = String::new();
        if let Some(by) = &claim.by
            && self.by().as_ref() != Some(by)
        {
            text.push_str(&format!(" --by={by}"));
        }
        text.push_str(&self.at(&claim.to));
        text
    }

    /// What a command has to add to ask the receiver at `to`.
    fn at(&self, to: &str) -> String {
        match self.origin(None) {
            Ok(default) if default == to => String::new(),
            _ => format!(" --to {to}"),
        }
    }

    /// After a claim was refused: what of it is still to be had, and which
    /// claim made here may be the one in the way.
    fn advice(&self, claim: &Kept, blocked: &[ask::Blocked]) -> String {
        let mut text = Vec::new();
        let names = claim.names();
        let free: Vec<&str> = names
            .iter()
            .filter(|k| !blocked.iter().any(|b| b.kvakk == **k))
            .map(|k| claim.call(k))
            .collect();
        if !blocked.is_empty() && !free.is_empty() {
            text.push(format!(
                "For the others: kvakk claim {}{}",
                free.join(" "),
                self.same(claim)
            ));
        }
        // Of several that had it one can have it still: not one whose time was
        // over, and rather one that was granted or got no answer than one
        // the receiver did not know; of those the last made.
        let shelf = self.shelf().and_then(|s| s.book());
        let claims = shelf.map(|b| b.claims).unwrap_or_default();
        let up = Moment::now();
        let lapsed =
            |c: &Kept| matches!(c.remains(up.as_ref()), Remains::Ended | Remains::For(..=0));
        let theirs = |c: &&Kept| {
            let holds = c.held();
            c.handle != claim.handle
                && c.to == claim.to
                && c.state != State::Refused
                && !lapsed(c)
                && blocked
                    .iter()
                    .any(|b| b.held.as_ref() == Some(&c.by) && holds.contains(&b.kvakk))
        };
        let fit: Vec<&Kept> = claims.iter().rev().filter(theirs).collect();
        let first = fit.iter().find(|c| c.state != State::Absent);
        if let Some(c) = first.or(fit.first()) {
            let (h, made) = (&c.handle, stamp(c.made));
            text.push(match c.state {
                State::Granted => format!(
                    "That is claim {h}, made by this account {made}, as far as is known here. If it is yours, you have the alert already: kvakk renew {h}"
                ),
                State::Absent => format!(
                    "Claim {h}, made by this account {made}, was not known to the receiver when it last answered, but can have got there since and be what holds it. If it is yours: kvakk renew {h}"
                ),
                State::Asked | State::Refused => format!(
                    "Claim {h}, made by this account {made}, never got an answer and may be what holds it. If it is yours: kvakk renew {h}"
                ),
            });
        }
        if fit.len() > 1 {
            text.push(
                "More than one claim made here may be in the way: kvakk claims --all".to_owned(),
            );
        }
        text.join("\n")
    }

    fn claims(&mut self, all: bool, json: bool) -> Result<(), Stop> {
        let mut book = self.shelf()?.book()?;
        let kept = book.claims.len();
        let listed: Vec<String> = book
            .resolutions
            .iter()
            .filter(|r| r.state == Said::Waiting || (json && r.state == Said::Unused))
            .map(|r| r.claim.clone())
            .collect();
        if !all {
            book.claims.retain(|c| {
                listed.contains(&c.handle)
                    || match c.state {
                        State::Asked => true,
                        State::Granted => !c.held().is_empty(),
                        State::Refused | State::Absent => false,
                    }
            });
        }
        let up = Moment::now();
        let mut text = String::new();
        for c in &book.claims {
            let mut of = book.resolutions.iter().filter(|r| r.claim == c.handle);
            if json {
                let line = kept_json(c, &mut of, up.as_ref());
                writeln!(text, "{}", crate::text::json(&line)).ok();
            } else {
                text.push_str(&self.kept(c, up.as_ref()));
                for r in of.filter(|r| r.state == Said::Waiting) {
                    writeln!(
                        text,
                        "  Resolving {} as {} has no answer noted here: kvakk retry {}",
                        show::count(r.kvakks.len(), "alert"),
                        r.verdict,
                        r.name
                    )
                    .ok();
                    text.push_str(&show::quoted(&r.message, 4, self.host.width, true));
                }
            }
        }
        if json {
            return self.say(&text);
        }
        if book.claims.is_empty() {
            text.push_str("No claim made here is known to hold anything.\n");
        }
        for r in book.resolutions.iter().filter(|r| r.state == Said::Unused) {
            writeln!(
                text,
                "Words not used, for {} of claim {}, {}: kvakk resolve CLAIM {} --words {}",
                show::count(r.kvakks.len(), "alert"),
                r.claim,
                stamp(r.at),
                r.verdict,
                r.name
            )
            .ok();
            text.push_str(&show::quoted(&r.message, 4, self.host.width, true));
        }
        text.push_str("This is as last heard. How things stand now: kvakk open\n");
        if kept > book.claims.len() {
            writeln!(
                text,
                "{} more, finished, refused or not known to the receiver: kvakk claims --all",
                kept - book.claims.len()
            )
            .ok();
        }
        self.say(&text)
    }

    fn kept(&self, c: &Kept, up: Option<&Moment>) -> String {
        let held = c.held();
        let h = &c.handle;
        let how = match (c.state, c.remains(up)) {
            (State::Asked, _) => {
                format!("no answer yet, so it may hold these: kvakk renew {h} finds out")
            }
            (State::Refused, _) => "not granted when the receiver was last asked".to_owned(),
            (State::Absent, _) => format!(
                "not known to the receiver when it last answered, and no grant is noted here: kvakk renew {h} asks again"
            ),
            _ if held.is_empty() => "holds nothing any more".to_owned(),
            (_, Remains::Ended) => format!(
                "more than 24 hours old, so others can take these and it can only be released: kvakk release {h}"
            ),
            (_, Remains::For(left)) if left > 0 => format!("{} left", show::left(left)),
            (_, Remains::For(_)) => {
                format!("lapsed, so others can take these: kvakk renew {h} if none has")
            }
            // This machine has booted since, or it is known to be granted and
            // no more, as after a release of some.
            (_, Remains::Unknown) => format!("granted; for how long still: kvakk renew {h}"),
        };
        let heading = format!("Claim {h}, made {}, at {}:", stamp(c.made), c.to);
        let mut text = show::lines(&heading, 2, self.host.width);
        text.push_str(&show::lines(&format!("  {how}"), 2, self.host.width));
        let shown = if held.is_empty() { c.names() } else { held };
        for k in &shown {
            text.push_str(&self.alert(c, k));
        }
        text
    }
}

/// A row of what has been, for a person. `together` is the resolution the row
/// before it was of: what is resolved together stands under one heading.
fn past_row(row: &Told, together: Option<u64>, width: usize) -> String {
    let message = row
        .message
        .as_ref()
        .map(|(time, title, text)| (*time, title.as_str(), text.as_str()));
    let kvakk = row.kvakk.as_deref();
    if let Some(r) = &row.resolved {
        let mut out = String::new();
        if together != Some(r.resolution) {
            let when = (r.at, r.verdict.as_str());
            out = heading(when, r.by.as_deref(), &r.machine, &r.said, width);
        }
        out.push_str(&resolved(kvakk.unwrap_or_default(), message, width));
        return out;
    }
    let (time, title, text) = message.unwrap_or_default();
    let name = kvakk.map(|k| format!("{k}  ")).unwrap_or_default();
    let line = format!("{name}{}  {}", stamp(time), crate::text::visible(title));
    let mut out = show::lines(&line, 2, width);
    out.push_str(&show::quoted(text, 4, width, true));
    out
}

fn blocked_of(asked: &Asked) -> &[ask::Blocked] {
    match asked {
        Asked::Refused { blocked, .. } => blocked,
        _ => &[],
    }
}

/// `kvakks` as `--only` takes them.
fn called(claim: &Kept, kvakks: &[String]) -> String {
    let mut names = claim.names();
    names.retain(|k| kvakks.contains(k));
    let called: Vec<&str> = names.iter().map(|k| claim.call(k)).collect();
    called.join(",")
}

/// What is left of a claim's alerts, as `kvakk claim` takes them.
fn named(claim: &Kept) -> String {
    called(claim, &claim.held()).replace(',', " ")
}

fn over(handle: &str) -> String {
    format!(
        "claim {handle} holds nothing any more: its alerts are resolved, released or taken over. What is open: kvakk open"
    )
}

/// Whether a resolution that got this answer goes on waiting for one.
///
/// A machine under another node, or a ledger begun anew, knows no claim
/// that was granted, and a refusal before the ledger knows nothing of what
/// it stored, be it that a later kvakk takes less in one message. That can be
/// put right, and then the same words still find out whether an `earlier`
/// sending was stored. Any other refusal settles that not all of it was:
/// what is resolved in these very words is passed over.
fn goes_on_waiting(asked: &Asked, earlier: bool) -> bool {
    match asked {
        Asked::Done { .. } => false,
        Asked::Refused { status, why, .. } => earlier && (*status != 409 || why == "no-claim"),
        Asked::Later { turned, .. } => !turned || earlier,
    }
}

/// Whether the resolution `name` is kept as one that waits for an answer; none
/// if that cannot be read.
fn still_waits(shelf: &Shelf, name: &str) -> Option<bool> {
    let book = shelf.book().ok()?;
    let r = book.resolution(name).ok()?;
    Some(r.state == Said::Waiting)
}

fn these(n: usize) -> &'static str {
    if n == 1 { "this one" } else { "these" }
}

/// A time as it is shown: by UTC, which the alerts go by, and how long ago.
fn stamp(seconds: i64) -> String {
    let at = crate::time::show(crate::time::ticks_from_seconds(seconds));
    show::ago(now().saturating_sub(seconds)).map_or(at.clone(), |ago| format!("{at} ({ago})"))
}

/// Refuses a resolution while another has no answer: sent both, which of
/// them a retry should send again could only be guessed.
fn waiting(r: &Resolution) -> Stop {
    Stop::new(
        REFUSED,
        &format!(
            "nothing was sent: your resolution {n} of {} as {}, from {}, has no answer noted here. To send that again, which resolves its alerts if it is not done yet: kvakk retry {n}. To stop waiting for it: kvakk retry {n} --forget",
            show::count(r.kvakks.len(), "alert"),
            r.verdict,
            stamp(r.at),
            n = r.name
        ),
    )
}

/// Whether `message` can be sent, or what is wrong with it.
fn sayable(message: &str) -> Result<(), String> {
    if crate::note::message_ok(message) {
        return Ok(());
    }
    let max = crate::note::MESSAGE_MAX;
    Err(if message.trim().is_empty() {
        "the message is blank".to_owned()
    } else if message.len() > max {
        format!(
            "the message has {} bytes, and at most {max} can be sent",
            message.len()
        )
    } else {
        "the message holds a control character other than a newline or tab, perhaps a colour copied from a terminal".to_owned()
    })
}

/// A name that stands for no alert, or for several.
struct Miss {
    several: bool,
    text: String,
}

impl Miss {
    fn none(what: &str, name: &str) -> Self {
        Self {
            several: false,
            text: format!("no {what} is {name}"),
        }
    }

    /// Of the open alerts: one that is not there may have been until now, so
    /// that is as things stand and no mistake of the command line.
    fn of_open(self) -> Stop {
        if self.several {
            return Stop::new(USAGE, &self.text);
        }
        Stop::new(
            REFUSED,
            &format!(
                "{}. It may have been resolved since you read its name: kvakk open shows those that are open",
                self.text
            ),
        )
    }
}

/// Whole names still to find, and all the names to list if a requested
/// prefix is ambiguous. Only its first match can ever need a title or body.
struct Picks<'a> {
    whole: HashSet<&'a str>,
    prefixes: HashMap<&'a str, Vec<String>>,
}

impl<'a> Picks<'a> {
    fn new(picks: &'a [Pick]) -> Self {
        let mut whole = HashSet::new();
        let mut prefixes = HashMap::new();
        for pick in picks {
            match pick {
                Pick::Whole(k) => {
                    whole.insert(k.as_str());
                }
                Pick::Digits(d) => {
                    prefixes.insert(d.as_str(), Vec::new());
                }
            }
        }
        Self { whole, prefixes }
    }

    fn note(&mut self, name: &str) -> bool {
        let mut keep = self.whole.remove(name);
        let digits = show::digits(name);
        for n in show::SHORT..=digits.len() {
            if let Some(matches) = self.prefixes.get_mut(&digits[..n]) {
                keep |= matches.is_empty();
                matches.push(name.to_owned());
            }
        }
        keep
    }

    /// Each once, in argument order.
    fn complete(&self, picks: &[Pick], what: &str) -> Result<Vec<String>, Miss> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for pick in picks {
            let name = match pick {
                Pick::Whole(name) => name,
                Pick::Digits(digits) => match self.prefixes[digits.as_str()].as_slice() {
                    [one] => one,
                    [] => return Err(Miss::none(what, digits)),
                    several => {
                        return Err(Miss {
                            several: true,
                            text: format!(
                                "{digits} fits more than one {what}. Give the whole name: {}",
                                several.join(" or ")
                            ),
                        });
                    }
                },
            };
            if seen.insert(name) {
                out.push(name.clone());
            }
        }
        Ok(out)
    }
}

/// `only` among the names a claim was made with: one resolved long ago is
/// still among those, and no other alert is.
fn among(claim: &Kept, only: &[Pick]) -> Result<Vec<String>, Stop> {
    let names = claim.names();
    let mut index = Picks::new(only);
    for name in &names {
        index.note(name);
    }
    let what = format!("alert of claim {}", claim.handle);
    let picked = index
        .complete(only, &what)
        .map_err(|e| Stop::new(USAGE, &e.text))?;
    match picked.iter().find(|k| index.whole.contains(k.as_str())) {
        Some(k) => Err(Stop::new(USAGE, &Miss::none(&what, k).text)),
        None => Ok(picked),
    }
}

/// What a resolution is of. For good, so everything has to be said, unless
/// the claim was made for one alert alone.
fn scoped(claim: &Kept, scope: &Scope) -> Result<Vec<String>, Stop> {
    let h = &claim.handle;
    let names = match scope {
        Scope::Only(only) => return among(claim, only),
        Scope::Unsaid if claim.alerts.len() > 1 => {
            return Err(Stop::new(
                USAGE,
                &format!(
                    "claim {h} was made for {}: say --all, or --only {}",
                    show::count(claim.alerts.len(), "alert"),
                    called(claim, &claim.left())
                ),
            ));
        }
        // What this claim's own user finished before is not asked again;
        // what others took is, and refused: that is for the user to know.
        Scope::Unsaid | Scope::All => claim.left(),
    };
    if names.is_empty() {
        return Err(Stop::new(
            REFUSED,
            &format!(
                "nothing was sent: everything claim {h} was made for is resolved or released already. What is open: kvakk open"
            ),
        ));
    }
    Ok(names)
}

/// The line `--json` prints of an answer.
fn line(claim: &Kept, r: Option<&Resolution>, asked: &Asked) -> String {
    let (status, answer) = asked.told();
    let mut line = json!({"claim": claim.handle, "status": status, "answer": answer});
    if let Some(r) = r {
        line["resolution"] = json!(r.name);
    }
    format!("{}\n", crate::text::json(&line))
}

fn short_counts(rows: &[Row]) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for row in rows {
        *counts.entry(show::short(&row.kvakk)).or_default() += 1;
    }
    counts
}

fn call<'a>(row: &'a Row, counts: &HashMap<&str, usize>) -> &'a str {
    let short = show::short(&row.kvakk);
    if counts.get(short) == Some(&1) {
        short
    } else {
        &row.kvakk
    }
}

fn footer(
    rows: &[Row],
    counts: &HashMap<&str, usize>,
    terminal: bool,
    up: Option<&Moment>,
) -> String {
    let Some(newest) = rows.last() else {
        return "No open alerts.\n".to_owned();
    };
    let held = |r: &&Row| r.holder.as_ref().is_some_and(|h| h.left(up).is_some());
    let mut text = format!("{} open", show::count(rows.len(), "alert"));
    match rows.iter().filter(held).count() {
        0 => {}
        n => text.push_str(&format!(", {n} of them claimed")),
    }
    if rows.len() > 1 {
        text.push_str("; the newest is last");
    }
    text.push('\n');
    if terminal {
        // One nobody is on, if there is any.
        let free = rows.iter().rev().find(|r| !held(r));
        let name = call(free.unwrap_or(newest), counts);
        text.push_str(&format!(
            "To read all of one: kvakk open {name}\nTo take it on:      kvakk claim {name}\n"
        ));
    }
    text
}

fn kept_json(c: &Kept, of: &mut dyn Iterator<Item = &Resolution>, up: Option<&Moment>) -> Value {
    let held = c.held();
    let alerts: Vec<Value> = c
        .alerts
        .iter()
        .map(|a| {
            json!({
                "kvakk": a.kvakk,
                "title": a.title,
                "held": c.state == State::Granted && held.contains(&a.kvakk),
            })
        })
        .collect();
    let utc = |s: i64| crate::time::rfc3339(crate::time::ticks_from_seconds(s));
    let resolutions: Vec<Value> = of
        .map(|r| {
            json!({
                "resolution": r.name,
                "state": match r.state {
                    Said::Waiting => "unanswered",
                    Said::Unused => "unused",
                    Said::Used => "used",
                    Said::Stored => "stored",
                },
                "kvakks": r.kvakks,
                "verdict": r.verdict,
                "message": r.message,
                "at": utc(r.at),
            })
        })
        .collect();
    json!({
        "claim": c.handle,
        "to": c.to,
        "by": c.by,
        "made": utc(c.made),
        "state": match c.state {
            State::Asked => "unanswered",
            State::Granted => "granted",
            State::Refused => "refused",
            State::Absent => "absent",
        },
        "lapses_in": match c.remains(up) {
            Remains::Ended => Some(0),
            Remains::For(left) => Some(left.max(0)),
            Remains::Unknown => None,
        },
        "kvakks": alerts,
        "resolutions": resolutions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsendable_input_comes_back_byte_for_byte() {
        let returned = |mut input: &[u8]| {
            let mut host = Host {
                to: None,
                user: None,
                kept: Err(String::new()),
                width: 20,
                terminal: false,
                typed: false,
                pauses: &[],
                input: &mut input,
                out: &mut io::sink(),
                tell: &mut |_| {},
            };
            let stop = Command {
                host: &mut host,
                name: "resolve",
            }
            .input()
            .expect_err("unsendable");
            assert_eq!(stop.code, USAGE);
            stop.text
                .lines()
                .filter_map(|line| line.strip_prefix("  | "))
                .collect::<String>()
        };
        assert_eq!(returned(b" \t\n\n"), r"\x20\t\n\n");
        assert_eq!(returned(b"\\n\xff\x00\n\n"), r"\\n\xff\x00\n\n");
        let max = usize::try_from(INPUT_MAX).expect("size");
        let huge = vec![b'x'; max + 1];
        assert_eq!(returned(&huge), "x".repeat(max));
    }

    struct Fails(io::ErrorKind);

    impl Write for Fails {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A reader who leaves early, as `head` does, is no failure, and known: a
    /// long list stops there. A full disk is one.
    #[test]
    fn a_reader_who_leaves_is_no_failure() {
        let put = |kind| put(&mut Fails(kind), "x").map_err(|e| e.code);
        assert_eq!(put(io::ErrorKind::BrokenPipe), Ok(false));
        assert_eq!(put(io::ErrorKind::StorageFull), Err(CANNOT));
        assert_eq!(
            super::put(&mut Vec::new(), "x").map_err(|e| e.code),
            Ok(true)
        );
    }
}
