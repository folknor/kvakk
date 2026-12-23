//! The claim commands (`reference/protocol.md`, "The claim commands"): what
//! someone types on a pinned machine to see the open alerts, take some on,
//! and say what became of them. The receiver's tailnet listener answers
//! them, the machine's node being the credential, as for `kvakk note`.
//!
//! The receiver decides everything. What is kept here ([`kept`]) is what it
//! takes to go on after a lost answer: a claim's id, from before it is
//! sent, and the exact words of a resolution. No answer has one remedy,
//! `kvakk retry`, and only that sends a claim again; nothing is asked for
//! that was not said.
//!
//! Who runs a command cannot be told from anyone else with the same
//! account, so a claim is always named, by a handle nobody else's comes
//! near, and none is ever picked for someone by the alert they name. A
//! claim id is never an argument, shown or logged.
//!
//! What a person reads goes to stdout when it was done and to the other
//! stream when it was not. With `--json` stdout has the receiver's own
//! answer instead.

mod args;
mod ask;
mod kept;
mod show;

use std::{
    fmt::Write as _,
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use serde_json::{Value, json};

use args::{Args, Pick, Scope};
use ask::{Asked, Open, Receiver, Row};
use kept::{Kept, Named, Pending, Secret, Shelf, State};

/// Refused as things stand, or nothing left to do it to.
const REFUSED: u8 = 1;
/// A command line that is wrong, or names no or several alerts or claims.
const USAGE: u8 = 2;
/// The output or what is kept could not be written. sysexits' `EX_IOERR`.
const CANNOT: u8 = 74;
/// Not known to be stored, or refused for now. sysexits' `EX_TEMPFAIL`.
const LATER: u8 = 75;

/// Below this many seconds left a renewal is due (`reference/protocol.md`,
/// "The ledger"): a term of 15 minutes less the 5 it is not extended for.
const DUE: i64 = 600;

const COMMANDS: [&str; 7] = [
    "open", "claim", "claims", "renew", "release", "resolve", "retry",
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
    /// The terminal's width; none for no terminal.
    pub(crate) width: Option<usize>,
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
    let mut host = Host {
        to: var(crate::client::TO),
        user: var("USER"),
        kept: folder(var("XDG_STATE_HOME"), var("HOME")),
        width: show::width(&out),
        pauses: &crate::client::BACKOFF,
        input: &mut io::stdin().lock(),
        out: &mut out.lock(),
        tell: &mut tell,
    };
    ExitCode::from(with(&mut host, name, args))
}

/// Prints `text` for a command-line mode whose reader may leave before the
/// end, as `head` does: that is no failure.
pub(crate) fn print(text: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    put(&mut out, text).map_err(|e| e.text)
}

/// Someone else's text for [`print()`], behind an indent and a bar and broken
/// to the terminal's `width`.
pub(crate) fn quoted(text: &str, indent: usize, width: Option<usize>) -> String {
    show::quoted(text, indent, width, true)
}

/// The width of the terminal [`print()`] prints to, if it is one.
pub(crate) fn width() -> Option<usize> {
    show::width(&io::stdout())
}

#[allow(clippy::print_stderr)]
fn tell(text: &str) {
    eprintln!("{text}");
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
}

/// As [`run`], with everything given; the exit status.
pub(crate) fn with(host: &mut Host<'_>, name: &str, args: &[String]) -> u8 {
    let done = match args::read(name, args) {
        Ok(Args::Help) => put(host.out, args::usage(name)),
        Ok(args) => Command { host, name }.run(args),
        Err(e) => Err(Stop {
            code: USAGE,
            text: format!("{e}\nFor how to use it: kvakk {name} --help"),
        }),
    };
    match done {
        Ok(()) => 0,
        Err(stop) => {
            (host.tell)(&format!("kvakk {name}: {}", stop.text));
            stop.code
        }
    }
}

fn put(out: &mut dyn Write, text: &str) -> Result<(), Stop> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
            Err(Stop::new(CANNOT, &format!("cannot write the output: {e}")))
        }
        _ => Ok(()),
    }
}

/// This machine's clock, in Unix seconds: for what is kept and shown.
fn now() -> i64 {
    crate::time::unix_seconds(crate::time::now())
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
                message,
                scope,
                json,
            } => self.resolve(&claim, (verdict, message), &scope, json),
            Args::Retry {
                claim,
                forget,
                json,
            } => self.retry(&claim, forget, json),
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
        put(self.host.out, text)
    }

    fn list(&mut self, to: &str) -> Result<Vec<Row>, Stop> {
        let receiver = self.receiver(to);
        match receiver.open(self.host.tell) {
            Open::All(rows) => Ok(rows),
            Open::Refused(why) => Err(Stop::new(REFUSED, &why)),
            Open::Later(why) => Err(Stop::new(
                LATER,
                &format!("{why}. The open alerts could not be read, and nothing else was asked"),
            )),
        }
    }

    fn open(&mut self, to: Option<&str>, picks: &[Pick], json: bool) -> Result<(), Stop> {
        let to = self.origin(to)?;
        let rows = self.list(&to)?;
        let chosen: Vec<&Row> = if picks.is_empty() {
            rows.iter().collect()
        } else {
            let names: Vec<&str> = rows.iter().map(|r| r.kvakk.as_str()).collect();
            let picked = complete(picks, &names, "open alert").map_err(|e| missed(&e))?;
            let one = |k: &String| rows.iter().find(|r| r.kvakk == *k);
            if let Some(gone) = picked.iter().find(|k| one(k).is_none()) {
                return Err(missed(&format!("no open alert is {gone}")));
            }
            picked.iter().filter_map(one).collect()
        };
        let mut text = String::new();
        if json {
            for row in &chosen {
                writeln!(text, "{}", crate::text::json(&row.whole)).ok();
            }
            return self.say(&text);
        }
        for row in &chosen {
            text.push_str(&self.row(row, &rows, !picks.is_empty()));
        }
        if picks.is_empty() {
            text.push_str(&footer(&rows, self.host.width.is_some()));
        }
        self.say(&text)
    }

    /// One open alert: a line of its own, and its text behind a bar.
    fn row(&self, row: &Row, all: &[Row], whole: bool) -> String {
        let alike = |r: &&Row| show::short(&r.kvakk) == show::short(&row.kvakk);
        // The whole name where the short one is not one alert's alone.
        let name = if whole || all.iter().filter(alike).count() > 1 {
            &*row.kvakk
        } else {
            show::short(&row.kvakk)
        };
        let held = match &row.holder {
            None => String::new(),
            Some(h) if h.lapsed => format!("  (free, lapsed from {})", h.who),
            Some(h) => format!("  ({}, {} left)", h.who, show::left(h.lapses_in)),
        };
        let mut out = format!(
            "{name}  {}  {}{held}\n",
            crate::time::show(crate::time::ticks_from_seconds(row.time)),
            crate::text::visible(&row.title)
        );
        out.push_str(&show::quoted(&row.message, 4, self.host.width, whole));
        out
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
        shelf.claims()?;
        let rows = self.list(&to)?;
        let names: Vec<&str> = rows.iter().map(|r| r.kvakk.as_str()).collect();
        let picked = complete(picks, &names, "open alert").map_err(|e| missed(&e))?;
        let titled = |kvakk: String| Named {
            title: rows
                .iter()
                .find(|r| r.kvakk == kvakk)
                .map(|r| r.title.clone()),
            kvakk,
        };
        let by = by.or_else(|| {
            let user = self.host.user.clone();
            user.filter(|u| crate::content::valid_id(u))
        });
        let claim = shelf.add(Kept {
            handle: String::new(),
            to: to.clone(),
            id: Secret(crate::entropy::hex().map_err(|e| Stop::new(CANNOT, &e))?),
            by,
            made: now(),
            noted: now(),
            alerts: picked.into_iter().map(titled).collect(),
            state: State::Asked,
            renewals: 0,
            lapses: None,
            done: Vec::new(),
            missing: Vec::new(),
            heard: 0,
            sends: 1,
            ended: false,
            pending: None,
        })?;
        // Now, so that whoever is cut off here knows which one was theirs.
        (self.host.tell)(&format!(
            "claiming {} as claim {}",
            show::count(claim.alerts.len(), "alert"),
            claim.handle
        ));
        self.grant(&shelf, &claim, json)
    }

    /// Sends the claim itself, for the first time or again.
    fn grant(&mut self, shelf: &Shelf, claim: &Kept, json: bool) -> Result<(), Stop> {
        let mut body = json!({"claim": claim.id.0, "kvakks": claim.names()});
        if let Some(by) = &claim.by {
            body["by"] = json!(by);
        }
        let asked = self.ask(claim, "claim", &body, true);
        match &asked {
            Asked::Done { .. } => {}
            // Both are said only of a claim that was granted.
            Asked::Refused { why, sent, .. } if why == "over" || why == "ended" => {
                self.keep(shelf, claim, |c| gone(c, why, *sent));
            }
            Asked::Refused { .. } => self.keep(shelf, claim, |c| {
                // Another command may have found it granted meanwhile, or
                // sent it again.
                if c.state == State::Asked && c.sends == claim.sends {
                    c.state = State::Refused;
                }
            }),
            Asked::Later { .. } => {}
        }
        self.standing(shelf, claim, &asked, json)
    }

    fn renew(&mut self, handle: &str, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        let mut renewals = claim.renewals;
        // Three at the most: one that finds the count is behind, or ahead
        // of a restored ledger, and the one that then extends the claim.
        let mut tries = 0;
        let asked = loop {
            tries += 1;
            let body = json!({"claim": claim.id.0, "renewals": renewals});
            let asked = self.ask(&claim, "renew", &body, true);
            match &asked {
                Asked::Done {
                    standing: Some(s), ..
                } if tries < 3 && s.renewals > renewals && s.lapses_in <= DUE => {
                    renewals = s.renewals;
                    // The next may get no such answer.
                    self.keep(&shelf, &claim, |c| c.stands(s));
                }
                Asked::Refused { why, .. } if tries < 3 && why == "ahead" && renewals > 0 => {
                    renewals = 0;
                    self.keep(&shelf, &claim, |c| {
                        c.renewals = 0;
                        c.lapses = None;
                    });
                }
                _ => break asked,
            }
        };
        if let Asked::Refused { why, sent, .. } = &asked
            && (why == "over" || why == "ended")
        {
            self.keep(&shelf, &claim, |c| gone(c, why, *sent));
        }
        self.standing(&shelf, &claim, &asked, json)
    }

    /// Tells how a claim stands after it was sent or renewed.
    fn standing(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        asked: &Asked,
        json: bool,
    ) -> Result<(), Stop> {
        let Asked::Done {
            standing: Some(s), ..
        } = asked
        else {
            return self.stopped(shelf, claim, asked, json);
        };
        let claim = self.keep_and_read(shelf, claim, |c| c.stands(s));
        if json {
            self.say(&line(&claim, asked))?;
        }
        if s.lapses_in <= 0 {
            return Err(Stop::new(
                REFUSED,
                &format!(
                    "claim {} has lapsed: others can take its alerts",
                    claim.handle
                ),
            ));
        }
        if json {
            return Ok(());
        }
        // Another command here can have finished some meanwhile.
        let names = claim.left();
        // As far as it is known when this is read.
        let left = crate::time::unix_seconds(s.sent) + s.lapses_in - now();
        let mut text = if left > 0 {
            format!(
                "Claim {} holds these for {}:\n",
                claim.handle,
                show::left(left)
            )
        } else {
            format!(
                "Claim {} held these when it was asked, but others may take them by now: renew it before you go on.\n",
                claim.handle
            )
        };
        for k in names.iter().filter(|k| s.kvakks.contains(k)) {
            text.push_str(&show::alert(claim.call(k), claim.title(k)));
        }
        let lost: Vec<&String> = names.iter().filter(|k| !s.kvakks.contains(k)).collect();
        if !lost.is_empty() {
            text.push_str("It does not hold these any more:\n");
            for k in lost {
                text.push_str(&show::alert(claim.call(k), claim.title(k)));
            }
        }
        // Everything would be refused for what is lost.
        let of = if claim.alerts.len() == 1 {
            String::new()
        } else if names.iter().all(|k| s.kvakks.contains(k)) {
            " --all".to_owned()
        } else {
            let held: Vec<&str> = names
                .iter()
                .filter(|k| s.kvakks.contains(k))
                .map(|k| claim.call(k))
                .collect();
            format!(" --only {}", held.join(","))
        };
        writeln!(
            text,
            "Keep it longer with: kvakk renew {0}\nWhen you know: kvakk resolve {0} VERDICT \"MESSAGE\"{of}, the verdict being harmless, fixed or escalated",
            claim.handle
        )
        .ok();
        self.say(&text)
    }

    fn release(&mut self, handle: &str, only: &[Pick], json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        let (body, names) = if only.is_empty() {
            (json!({"claim": claim.id.0, "all": true}), claim.left())
        } else {
            let names = among(&claim, only)?;
            (json!({"claim": claim.id.0, "kvakks": names}), names)
        };
        let asked = self.ask(&claim, "release", &body, false);
        if !matches!(asked, Asked::Done { .. }) {
            return self.stopped(&shelf, &claim, &asked, json);
        }
        let claim = self.keep_and_read(&shelf, &claim, |c| c.finish(&names));
        if json {
            return self.say(&line(&claim, &asked));
        }
        let mut text = format!("Claim {} holds none of these now:\n", claim.handle);
        for k in &names {
            text.push_str(&show::alert(claim.call(k), claim.title(k)));
        }
        if let Some(p) = &claim.pending
            && p.kvakks.iter().any(|k| names.contains(k))
        {
            writeln!(
                text,
                "Your resolution of {} as {} never got an answer and may have been stored, in which case they are resolved and not open. To find out: kvakk retry {}",
                show::count(p.kvakks.len(), "alert"),
                p.verdict,
                claim.handle
            )
            .ok();
        }
        self.say(&text)
    }

    fn resolve(
        &mut self,
        handle: &str,
        (verdict, message): (String, String),
        scope: &Scope,
        json: bool,
    ) -> Result<(), Stop> {
        let message = self.message(message)?;
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        let kvakks = scoped(&claim, scope)?;
        let new = Pending {
            kvakks,
            verdict,
            message,
            at: now(),
        };
        // Decided under the lock, so of two at once the second sees the
        // first.
        let mut first = false;
        let claim = shelf.change(handle, |c| {
            match &c.pending {
                Some(p) if !p.same(&new) => return Err(waiting(c, p)),
                Some(_) => {}
                None => {
                    first = true;
                    c.pending = Some(new.clone());
                }
            }
            c.sends += 1;
            Ok(())
        })?;
        self.settle(&shelf, &claim, (&new, first), json)
    }

    /// Sends a resolution that is kept, and forgets it once answered. `new`
    /// is whether it was never sent before.
    fn settle(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        (p, new): (&Pending, bool),
        json: bool,
    ) -> Result<(), Stop> {
        let body = json!({
            "claim": claim.id.0,
            "kvakks": p.kvakks,
            "verdict": p.verdict,
            "message": p.message,
        });
        let asked = self.ask(claim, "resolve", &body, false);
        let settled = |c: &mut Kept| {
            if c.pending.as_ref().is_some_and(|now| now.same(p)) {
                c.pending = None;
            }
        };
        // A machine under another node, or a ledger restored, knows no claim
        // that was granted. That can be put right, and then the same words
        // still find out whether one sent before was stored.
        let waits = matches!(
            &asked,
            Asked::Refused { why, unsure, .. } if why == "no-claim" && (*unsure || !new)
        );
        match &asked {
            Asked::Done { .. } => self.keep(shelf, claim, |c| {
                settled(c);
                c.finish(&p.kvakks);
            }),
            Asked::Refused {
                why, blocked, sent, ..
            } => self.keep(shelf, claim, |c| {
                if !waits && c.sends == claim.sends {
                    settled(c);
                }
                match why.as_str() {
                    "over" | "ended" => gone(c, why, *sent),
                    // Alerts are looked at only once the claim is found.
                    "kvakks" => {
                        let names: Vec<String> = blocked.iter().map(|b| b.kvakk.clone()).collect();
                        c.lost(Some(&names), *sent);
                    }
                    _ => {}
                }
            }),
            Asked::Later { .. } => {}
        }
        if !matches!(asked, Asked::Done { .. }) {
            let told = self.unresolved(shelf, claim, &asked, p, json);
            return told.map_err(|mut stop| {
                if waits {
                    write!(
                        stop.text,
                        ". The resolution is kept, in case that is put right. To give it up: kvakk retry {} --forget",
                        claim.handle
                    )
                    .ok();
                }
                stop
            });
        }
        if json {
            return self.say(&line(claim, &asked));
        }
        let mut text = format!("Resolved as {}:\n", p.verdict);
        for k in &p.kvakks {
            text.push_str(&show::alert(claim.call(k), claim.title(k)));
        }
        self.say(&text)
    }

    /// As [`Self::stopped`], and how to resolve what nothing was said
    /// against.
    fn unresolved(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        asked: &Asked,
        p: &Pending,
        json: bool,
    ) -> Result<(), Stop> {
        let stopped = self.stopped(shelf, claim, asked, json);
        let Asked::Refused { blocked, .. } = asked else {
            return stopped;
        };
        let rest: Vec<&str> = p
            .kvakks
            .iter()
            .filter(|k| !blocked.iter().any(|b| b.kvakk == **k))
            .map(|k| claim.call(k))
            .collect();
        stopped.map_err(|mut stop| {
            if !blocked.is_empty() && !rest.is_empty() {
                write!(
                    stop.text,
                    "\nFor the others: kvakk resolve {} {} MESSAGE --only {}",
                    claim.handle,
                    p.verdict,
                    rest.join(",")
                )
                .ok();
            }
            stop
        })
    }

    fn retry(&mut self, handle: &str, forget: bool, json: bool) -> Result<(), Stop> {
        let shelf = self.shelf()?;
        let claim = shelf.find(handle)?;
        if forget {
            let Some(p) = &claim.pending else {
                return Err(Stop::new(
                    REFUSED,
                    &format!("claim {handle} has no resolution without an answer to forget"),
                ));
            };
            shelf.change(handle, |c| {
                if !c.pending.as_ref().is_some_and(|now| now.same(p)) {
                    return Err(Stop::new(
                        REFUSED,
                        "another command has just settled or replaced that resolution: nothing was forgotten",
                    ));
                }
                c.pending = None;
                Ok(())
            })?;
            let text = format!(
                "Forgot the resolution of {} as {}. Nothing was sent, and nothing undone: it may have been stored before.\n",
                show::count(p.kvakks.len(), "alert"),
                p.verdict
            );
            return if json { Ok(()) } else { self.say(&text) };
        }
        if let Some(p) = &claim.pending {
            // Never another one, or the claim instead: that is not what was
            // asked for.
            let claim = shelf.change(handle, |c| {
                if !c.pending.as_ref().is_some_and(|now| now.same(p)) {
                    return Err(Stop::new(
                        REFUSED,
                        "another command has just settled or replaced that resolution: nothing was sent",
                    ));
                }
                c.sends += 1;
                Ok(())
            })?;
            return self.settle(&shelf, &claim, (p, false), json);
        }
        if claim.state != State::Granted {
            // Noted first, so that one of long ago is kept once granted.
            let claim = shelf.change(handle, |c| {
                if c.state == State::Refused {
                    c.state = State::Asked;
                }
                c.sends += 1;
                Ok(())
            })?;
            return self.grant(&shelf, &claim, json);
        }
        if json {
            return self.say(&format!(
                "{}\n",
                json!({"claim": claim.handle, "status": null, "answer": null})
            ));
        }
        self.say(&format!(
            "Everything of claim {handle} that is kept for sending again got its answer. To see how it stands: kvakk renew {handle}\n"
        ))
    }

    /// The message as given, or from the input for `-`.
    fn message(&mut self, given: String) -> Result<String, Stop> {
        let message = if given == "-" {
            let mut bytes = Vec::new();
            let max = crate::note::MESSAGE_MAX as u64 + 1;
            (&mut *self.host.input)
                .take(max)
                .read_to_end(&mut bytes)
                .map_err(|e| Stop::new(USAGE, &format!("cannot read the message: {e}")))?;
            String::from_utf8(bytes)
                .map_err(|_| Stop::new(USAGE, "the message is not UTF-8, or is over 4096 bytes"))?
        } else {
            given
        };
        if crate::note::message_ok(&message) {
            Ok(message)
        } else {
            Err(Stop::new(
                USAGE,
                "the message is blank, over 4096 bytes, or holds a control character other than a newline or tab",
            ))
        }
    }

    fn ask(&mut self, claim: &Kept, path: &str, body: &Value, stands: bool) -> Asked {
        let receiver = self.receiver(&claim.to);
        receiver.change(path, body, &claim.names(), stands, self.host.tell)
    }

    /// Keeps what an answer told. What was asked is done either way, so a
    /// failure is told and no more.
    fn keep(&mut self, shelf: &Shelf, claim: &Kept, f: impl FnOnce(&mut Kept)) {
        self.keep_and_read(shelf, claim, f);
    }

    fn keep_and_read(&mut self, shelf: &Shelf, claim: &Kept, f: impl FnOnce(&mut Kept)) -> Kept {
        let changed = shelf.change(&claim.handle, |c| {
            f(c);
            Ok(())
        });
        changed.unwrap_or_else(|stop| {
            (self.host.tell)(&format!(
                "kvakk {}: the receiver answered, but that could not be noted here: {}",
                self.name, stop.text
            ));
            claim.clone()
        })
    }

    /// What a claim's request came to that was not done, and what to do.
    fn stopped(
        &mut self,
        shelf: &Shelf,
        claim: &Kept,
        asked: &Asked,
        json: bool,
    ) -> Result<(), Stop> {
        if json {
            self.say(&line(claim, asked))?;
        }
        let handle = &claim.handle;
        match asked {
            Asked::Done { .. } => Ok(()),
            Asked::Later {
                why, undone: true, ..
            } => {
                let again = match self.name {
                    "renew" | "release" => "Nothing was done".to_owned(),
                    _ => format!(
                        "Nothing was done. To send it again later: kvakk {} {handle}",
                        again(shelf, claim)
                    ),
                };
                Err(Stop::new(LATER, &format!("{why}. {again}")))
            }
            Asked::Later { why, .. } => {
                let again = match self.name {
                    "renew" | "release" => "Run the same command again to find out".to_owned(),
                    _ => format!("To find out: kvakk {} {handle}", again(shelf, claim)),
                };
                Err(Stop::new(
                    LATER,
                    &format!("{why}. It is not known whether it was done. {again}"),
                ))
            }
            Asked::Refused {
                words,
                why,
                blocked,
                ..
            } => {
                let mut text = match why.as_str() {
                    "over" => format!("claim {handle} holds nothing any more"),
                    "ended" => format!(
                        "claim {handle} is more than 24 hours old and can only be released: kvakk release {handle}, then claim again"
                    ),
                    "no-claim" => format!(
                        "nothing was done: the receiver knows no claim {handle} of this machine. Claim the alerts again"
                    ),
                    "kvakks" => format!("nothing was done, because of {}:", these(blocked.len())),
                    _ => words.clone(),
                };
                for b in blocked {
                    text.push('\n');
                    text.push_str(
                        show::alert(claim.call(&b.kvakk), claim.title(&b.kvakk)).trim_end(),
                    );
                    write!(text, "\n      {}", b.words).ok();
                }
                if self.name == "claim" || self.name == "retry" {
                    text.push_str(&self.advice(shelf, claim, blocked));
                }
                Err(Stop::new(REFUSED, &text))
            }
        }
    }

    /// What a command about `claim`'s alerts has to add to ask its receiver.
    fn to(&self, claim: &Kept) -> String {
        match self.origin(None) {
            Ok(to) if to == claim.to => String::new(),
            _ => format!(" --to {}", claim.to),
        }
    }

    /// After a claim was refused: what of it is still to be had, and which
    /// claim made here may be the one in the way.
    fn advice(&self, shelf: &Shelf, claim: &Kept, blocked: &[ask::Blocked]) -> String {
        let mut text = String::new();
        let names = claim.names();
        let free: Vec<&str> = names
            .iter()
            .filter(|k| !blocked.iter().any(|b| b.kvakk == **k))
            .map(|k| claim.call(k))
            .collect();
        if !blocked.is_empty() && !free.is_empty() && claim.pending.is_none() {
            write!(
                text,
                "\nFor the others: kvakk claim {}{}",
                free.join(" "),
                self.to(claim)
            )
            .ok();
        }
        let unanswered = |c: &&Kept| {
            c.state == State::Asked
                && c.handle != claim.handle
                && c.to == claim.to
                && blocked
                    .iter()
                    .any(|b| b.held && c.alerts.iter().any(|a| a.kvakk == b.kvakk))
        };
        for c in shelf.claims().unwrap_or_default().iter().filter(unanswered) {
            write!(
                text,
                "\nClaim {0}, made by this account at {1}, never got an answer and may be what holds it. If that one is yours: kvakk {2} {0}",
                c.handle,
                stamp(c.made),
                find_out(c)
            )
            .ok();
        }
        text
    }

    fn claims(&mut self, all: bool, json: bool) -> Result<(), Stop> {
        let mut claims = self.shelf()?.claims()?;
        let kept = claims.len();
        if !all {
            claims.retain(|c| {
                c.pending.is_some()
                    || match c.state {
                        State::Asked => true,
                        State::Granted => !c.held().is_empty(),
                        State::Refused => false,
                    }
            });
        }
        let mut text = String::new();
        for c in &claims {
            if json {
                writeln!(text, "{}", crate::text::json(&kept_json(c))).ok();
            } else {
                text.push_str(&kept_text(c, now()));
            }
        }
        if !json {
            if claims.is_empty() {
                text.push_str("No claim made here is known to hold anything.\n");
            } else {
                text.push_str("This is as last heard. How things stand now: kvakk open\n");
            }
            if kept > claims.len() {
                writeln!(
                    text,
                    "{} more, finished or refused: kvakk claims --all",
                    kept - claims.len()
                )
                .ok();
            }
        }
        self.say(&text)
    }
}

/// The command that finds out whether a claim without an answer was granted:
/// not a retry if that would send a resolution instead.
const fn find_out(c: &Kept) -> &'static str {
    if c.pending.is_some() {
        "renew"
    } else {
        "retry"
    }
}

/// What to run for a claim or a resolution sent as `claim` had it: a retry,
/// unless that would send something else by now.
fn again(shelf: &Shelf, claim: &Kept) -> &'static str {
    let Ok(now) = shelf.find(&claim.handle) else {
        return "retry";
    };
    match (&claim.pending, &now.pending) {
        (Some(sent), Some(waits)) if sent.same(waits) => "retry",
        (Some(_), _) => "renew",
        (None, _) => find_out(&now),
    }
}

/// Notes a refusal said only of a claim that was granted.
fn gone(c: &mut Kept, why: &str, sent: crate::time::Ticks) {
    if why == "over" {
        c.lost(None, sent);
    } else {
        c.state = State::Granted;
        c.ended = true;
    }
}

fn these(n: usize) -> &'static str {
    if n == 1 { "this one" } else { "these" }
}

fn stamp(seconds: i64) -> String {
    crate::time::show(crate::time::ticks_from_seconds(seconds))
}

fn missed(why: &str) -> Stop {
    Stop::new(
        USAGE,
        &format!("{why}. It may have been resolved since: kvakk open shows those that are open"),
    )
}

/// Refuses a resolution while another has no answer: sent both, which of
/// them a retry should send again could only be guessed.
fn waiting(claim: &Kept, p: &Pending) -> Stop {
    Stop::new(
        REFUSED,
        &format!(
            "nothing was sent, as the resolution of {} as {} from {} has no answer yet. To send it again and find out: kvakk retry {h}. To give it up, which does not undo it: kvakk retry {h} --forget",
            show::count(p.kvakks.len(), "alert"),
            p.verdict,
            stamp(p.at),
            h = claim.handle
        ),
    )
}

/// The whole names `picks` stand for among `names`, each once.
fn complete(picks: &[Pick], names: &[&str], what: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for pick in picks {
        let name = match pick {
            // The receiver knows better than a list why it is not on one.
            Pick::Whole(name) => name.clone(),
            Pick::Digits(digits) => {
                let fits: Vec<&&str> = names
                    .iter()
                    .filter(|n| show::digits(n).starts_with(digits.as_str()))
                    .collect();
                match fits.as_slice() {
                    [one] => (**one).to_owned(),
                    [] => return Err(format!("no {what} is {digits}")),
                    several => {
                        let several: Vec<&str> = several.iter().map(|n| **n).collect();
                        return Err(format!(
                            "{digits} fits more than one {what}: {}",
                            several.join(", ")
                        ));
                    }
                }
            }
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// `only` among the names a claim was made with: one resolved long ago is
/// still among those, and no other alert is.
fn among(claim: &Kept, only: &[Pick]) -> Result<Vec<String>, Stop> {
    let names = claim.names();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let what = format!("alert of claim {}", claim.handle);
    let picked = complete(only, &refs, &what).map_err(|e| Stop::new(USAGE, &e))?;
    match picked.iter().find(|k| !names.contains(k)) {
        Some(k) => Err(Stop::new(USAGE, &format!("no {what} is {k}"))),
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
                    "claim {h} was made for {}: say --all, or --only KVAKK,...",
                    show::count(claim.alerts.len(), "alert")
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
            &format!("everything claim {h} was made for is resolved or released already"),
        ));
    }
    Ok(names)
}

/// The line `--json` prints of an answer.
fn line(claim: &Kept, asked: &Asked) -> String {
    let (status, answer) = asked.told();
    let line = json!({"claim": claim.handle, "status": status, "answer": answer});
    format!("{}\n", crate::text::json(&line))
}

fn footer(rows: &[Row], terminal: bool) -> String {
    if rows.is_empty() {
        return "No open alerts.\n".to_owned();
    }
    let held = |r: &&Row| r.holder.as_ref().is_some_and(|h| !h.lapsed);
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
        text.push_str(
            "By those 12 digits kvakk open shows all of one, and kvakk claim takes it on.\n",
        );
    }
    text
}

fn kept_json(c: &Kept) -> Value {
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
    json!({
        "claim": c.handle,
        "to": c.to,
        "by": c.by,
        "made": utc(c.made),
        "state": match c.state {
            State::Asked => "unanswered",
            State::Granted => "granted",
            State::Refused => "refused",
        },
        "lapses": c.lapses.map(utc),
        "kvakks": alerts,
        "unanswered": c.pending.as_ref().map(|p| json!({
            "kvakks": p.kvakks,
            "verdict": p.verdict,
            "message": p.message,
            "at": utc(p.at),
        })),
    })
}

fn kept_text(c: &Kept, now: i64) -> String {
    let held = c.held();
    let h = &c.handle;
    let how = match (c.state, c.lapses) {
        (State::Asked, _) => {
            format!(
                "no answer yet, so it may hold these: kvakk {} {h}",
                find_out(c)
            )
        }
        (State::Refused, _) => "refused".to_owned(),
        _ if held.is_empty() => "holds nothing any more".to_owned(),
        _ if c.ended => {
            "more than 24 hours old, so others can take these and it can only be released"
                .to_owned()
        }
        (_, Some(at)) if at > now => format!("{} left", show::left(at - now)),
        (_, Some(_)) => {
            format!("lapsed, so others can take these: kvakk renew {h} if none has")
        }
        // Known to be granted and no more, as after a release of some.
        (_, None) => format!("granted; for how long: kvakk renew {h}"),
    };
    let mut text = format!("Claim {h}, {}, at {}: {how}\n", stamp(c.made), c.to);
    let shown = if held.is_empty() { c.names() } else { held };
    for k in &shown {
        text.push_str(&show::alert(c.call(k), c.title(k)));
    }
    if let Some(p) = &c.pending {
        writeln!(
            text,
            "  Resolving {} as {} got no answer yet: kvakk retry {h}",
            show::count(p.kvakks.len(), "alert"),
            p.verdict
        )
        .ok();
    }
    text
}
