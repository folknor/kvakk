//! The command lines of the claim commands.

use super::{kept, show};
use crate::claims::{
    Kvakk, Verdict,
    past::{Cursor, Feed, Span},
};

/// An alert as someone names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Pick {
    Whole(String),
    /// The beginning of the digits after the hyphen, [`show::SHORT`] at the
    /// least.
    Digits(String),
}

/// Which alerts of a claim a resolution is of.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scope {
    Unsaid,
    All,
    Only(Vec<Pick>),
}

/// Where the message of a resolution comes from.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Words {
    Given(String),
    /// The input.
    Input,
    /// The resolution of that name, kept here.
    Of(String),
}

/// What is sent again.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Again {
    Claim(String),
    Resolution(String),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Args {
    Help,
    Open {
        to: Option<String>,
        picks: Vec<Pick>,
        json: bool,
    },
    Claim {
        to: Option<String>,
        by: Option<String>,
        picks: Vec<Pick>,
        json: bool,
    },
    Past {
        to: Option<String>,
        feed: Feed,
        span: Box<Span>,
        json: bool,
    },
    Claims {
        all: bool,
        json: bool,
    },
    Renew {
        claim: String,
        json: bool,
    },
    Release {
        claim: String,
        only: Vec<Pick>,
        json: bool,
    },
    Resolve {
        claim: String,
        verdict: String,
        words: Words,
        scope: Scope,
        json: bool,
    },
    Retry {
        what: Again,
        forget: bool,
        json: bool,
    },
}

/// What `kvakk <name> --help` prints.
pub(super) fn usage(name: &str) -> &'static str {
    match name {
        "open" => {
            "\
usage: kvakk open [--to http://HOST:PORT] [--json] [KVAKK...]
Lists the open alerts, or shows all of those named.
  KVAKK   the name an alert is listed with, such as 0f3a9c51d27b, or its whole one
  --to    the receiver; can be left out if KVAKK_TO holds it
  --json  one line of JSON for each
"
        }
        "claim" => {
            "\
usage: kvakk claim [--to http://HOST:PORT] [--by NAME] [--json] KVAKK...
Takes on every alert named, or none, for 15 minutes, so that nobody else does.
It gives the claim a name, such as k7m2qx: the commands that go on with it take that.
  KVAKK   the name kvakk open lists an alert with, such as 0f3a9c51d27b
  --by    who you are to the others who can claim; your account's name if left out
  --to    the receiver; can be left out if KVAKK_TO holds it
  --json  the receiver's answer as one line of JSON
"
        }
        "claims" => {
            "\
usage: kvakk claims [--all] [--json]
Lists the claims this account made on this machine, as last heard of, and the
words of resolutions that were not stored as far as is known.
  --all   claims finished or refused too, for a week or more
  --json  one line of JSON for each
"
        }
        "renew" => {
            "\
usage: kvakk renew [--json] CLAIM
Keeps others off a claim's alerts for 15 minutes from now, and tells how it stands.
It says so if it is too early: a claim is extended at most every 5 minutes, and ends
24 hours after it was made. One that has lapsed can be renewed until someone else
takes its alerts. It never takes on an alert the claim did not have.
"
        }
        "release" => {
            "\
usage: kvakk release [--json] CLAIM [--all | --only KVAKK[,KVAKK...]]
Lets go of a claim, so that others can take its alerts.
  --only  these alerts alone
  --all   everything it holds, as without either
"
        }
        "resolve" => {
            "\
usage: kvakk resolve [--json] CLAIM VERDICT MESSAGE [--all | --only KVAKK[,KVAKK...]]
       kvakk resolve [--json] CLAIM VERDICT --words NAME [--all | --only ...]
Says for good what became of a claim's alerts, and takes them off the open list.
  VERDICT  harmless   nothing was wrong
           fixed      something was, and has been dealt with
           escalated  you have passed it on: this tells nobody
  MESSAGE  what you found and did, in quotes; - lets you type it or pipe it in
  --all    every alert of the claim, less those you resolved or released before
  --only   these alone. A claim made for one alert needs neither
  --words  the message of an earlier resolution that was not stored, by its name:
           kvakk claims lists them
"
        }
        "history" => {
            "\
usage: kvakk history [--to http://HOST:PORT] [--json] [SINCE] [--after CURSOR]
Prints the messages kvakk has made, oldest first: alerts, whether open or not, good
news, the daily digest and every machine's notes.
  SINCE    only what the receiver stored then or later, in Unix seconds
  --after  only what comes after this place, which the last line gives
  --to     the receiver; can be left out if KVAKK_TO holds it
  --json   one line of JSON for each, and a last one when that was all
"
        }
        "verdicts" => {
            "\
usage: kvakk verdicts [--to http://HOST:PORT] [--json] [SINCE] [--after CURSOR]
Prints how alerts were resolved, by whom and with what words, oldest first.
  SINCE    only what was resolved then or later, in Unix seconds
  --after  only what comes after this place, which the last line gives
  --to     the receiver; can be left out if KVAKK_TO holds it
  --json   one line of JSON for each alert, and a last one when that was all
"
        }
        _ => {
            "\
usage: kvakk retry [--json] NAME [--forget]
Sends again what got no answer. It is never done twice.
  NAME      of a claim, such as k7m2qx: takes its alerts on if they are free
            of a resolution, such as d8fr4pz: resolves its alerts, in its words
  --forget  only stops waiting for a resolution's answer, which does not undo it:
            it may be stored, or be stored yet. Its words are kept
"
        }
    }
}

/// Options and the rest, in order.
struct Line {
    options: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
    rest: Vec<String>,
}

impl Line {
    /// Takes `args` apart. Of the options with a value only `--only` can be
    /// given again.
    fn new(
        args: &[String],
        valued: &[&'static str],
        plain: &[&'static str],
    ) -> Result<Self, String> {
        let mut w = Self {
            options: Vec::new(),
            flags: Vec::new(),
            rest: Vec::new(),
        };
        let mut args = args.iter();
        while let Some(a) = args.next() {
            if a == "--" {
                w.rest.extend(args.cloned());
                break;
            }
            let (option, joined) = match a.split_once('=') {
                Some((o, v)) if a.starts_with("--") => (o, Some(v)),
                _ => (a.as_str(), None),
            };
            if let Some(name) = valued.iter().find(|n| **n == option) {
                if *name != "--only" && w.options.iter().any(|(n, _)| n == name) {
                    return Err(format!("{name} is given twice"));
                }
                // The next option is never one's value.
                let next = || args.next().filter(|v| !v.starts_with('-')).cloned();
                let value = joined.map(str::to_owned).or_else(next);
                let value = value.ok_or_else(|| {
                    format!("{name} needs a value; one that begins with a hyphen goes as {name}=-x")
                })?;
                w.options.push((name, value));
            } else if let Some(name) = plain.iter().find(|n| *n == a) {
                w.flags.push(name);
            } else if a.starts_with('-') && a != "-" {
                let about = if a == "--help" || a == "-h" {
                    " here: it goes alone"
                } else {
                    ""
                };
                return Err(format!(
                    "unknown option {}{about}. Put -- before a word that begins with a hyphen and is no option",
                    given(a)
                ));
            } else {
                w.rest.push(a.clone());
            }
        }
        Ok(w)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(&name)
    }

    fn option(&self, name: &str) -> Option<String> {
        let found = self.options.iter().find(|(n, _)| *n == name);
        found.map(|(_, v)| v.clone())
    }

    fn only(&self) -> Result<Vec<Pick>, String> {
        let values = self.options.iter().filter(|(n, _)| *n == "--only");
        values.flat_map(|(_, v)| v.split(',')).map(pick).collect()
    }

    /// The rest, exactly `names`.
    fn exactly<const N: usize>(&mut self, names: [&str; N]) -> Result<[String; N], String> {
        if let Some(missing) = names.get(self.rest.len()) {
            return Err(format!("{missing} is missing"));
        }
        let rest = std::mem::take(&mut self.rest);
        <[String; N]>::try_from(rest).map_err(|rest| format!("{} is one too many", given(&rest[N])))
    }

    fn picks(&self) -> Result<Vec<Pick>, String> {
        self.rest.iter().map(|s| pick(s)).collect()
    }
}

/// A word as it was given, but one that may be a claim's id, which is shown
/// nowhere.
fn given(s: &str) -> String {
    if s.len() >= 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        "what you gave".to_owned()
    } else {
        crate::text::shown(s)
    }
}

/// The digits are taken in capitals too: whoever types them means the same.
fn pick(s: &str) -> Result<Pick, String> {
    if let Some((id, digits)) = s.split_once('-') {
        let whole = format!("{id}-{}", digits.to_ascii_lowercase());
        if Kvakk::parse(&whole).is_some() {
            return Ok(Pick::Whole(whole));
        }
    }
    let digits = s.bytes().all(|b| b.is_ascii_hexdigit());
    if digits && (show::SHORT..=16).contains(&s.len()) {
        return Ok(Pick::Digits(s.to_ascii_lowercase()));
    }
    Err(format!(
        "{} names no alert. An alert's name is the {} characters kvakk open lists it with, such as 0f3a9c51d27b",
        given(s),
        show::SHORT
    ))
}

fn claim(s: &str) -> Result<String, String> {
    let lower = s.to_ascii_lowercase();
    if kept::is_handle(&lower) {
        return Ok(lower);
    }
    if pick(s).is_ok() {
        return Err(format!(
            "{s} is an alert, and this takes the name of a claim. To take the alert on: kvakk claim {s}. If you have, kvakk claims shows what your claim is called"
        ));
    }
    Err(format!(
        "{} names no claim. A claim's name is six characters, such as k7m2qx: kvakk claims shows what yours is called",
        given(s)
    ))
}

/// The claim that stands first, before anything is said of what follows: with
/// it wrong, that is likely to be right.
fn claim_first(w: &Line) -> Result<String, String> {
    claim(w.rest.first().ok_or("CLAIM is missing")?)
}

fn resolution(s: &str) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    kept::is_resolution(&lower).then_some(lower)
}

/// Reads the arguments after `kvakk <name>`.
pub(super) fn read(name: &str, args: &[String]) -> Result<Args, String> {
    // Alone only: a message can be these words, and would then be taken for
    // resolved with the status of a success.
    if let [one] = args
        && (one == "--help" || one == "-h")
    {
        return Ok(Args::Help);
    }
    let (valued, plain): (&[&str], &[&str]) = match name {
        "open" => (&["--to"], &["--json"]),
        "claim" => (&["--to", "--by"], &["--json"]),
        "history" | "verdicts" => (&["--to", "--after"], &["--json"]),
        "claims" => (&[], &["--all", "--json"]),
        "release" => (&["--only"], &["--all", "--json"]),
        "resolve" => (&["--only", "--words"], &["--all", "--json"]),
        "retry" => (&[], &["--forget", "--json"]),
        _ => (&[], &["--json"]),
    };
    let mut w = Line::new(args, valued, plain)?;
    let json = w.flag("--json");
    Ok(match name {
        "open" => Args::Open {
            to: w.option("--to"),
            picks: w.picks()?,
            json,
        },
        "claim" => claiming(&w, json)?,
        "history" => reading(&w, Feed::History, json)?,
        "verdicts" => reading(&w, Feed::Verdicts, json)?,
        "claims" => {
            w.exactly([])?;
            Args::Claims {
                all: w.flag("--all"),
                json,
            }
        }
        "release" => {
            let only = w.only()?;
            if w.flag("--all") && !only.is_empty() {
                return Err("it is --all or --only, not both".to_owned());
            }
            let claim = claim_first(&w)?;
            if let Some(more) = w.rest.get(1..).filter(|m| !m.is_empty())
                && more.iter().all(|m| pick(m).is_ok())
            {
                return Err(format!(
                    "to release only some of a claim: kvakk release {claim} --only {}",
                    more.join(",")
                ));
            }
            w.exactly(["CLAIM"])?;
            Args::Release { claim, only, json }
        }
        "resolve" => resolving(&w, json)?,
        "retry" => {
            let [name] = w.exactly(["NAME"])?;
            let what = match resolution(&name) {
                Some(r) => Again::Resolution(r),
                None => Again::Claim(claim(&name)?),
            };
            Args::Retry {
                what,
                forget: w.flag("--forget"),
                json,
            }
        }
        _ => {
            let claim = claim_first(&w)?;
            w.exactly(["CLAIM"])?;
            Args::Renew { claim, json }
        }
    })
}

fn reading(w: &Line, feed: Feed, json: bool) -> Result<Args, String> {
    let since = match w.rest.as_slice() {
        [] => None,
        [one] => Some(one.as_str()),
        [_, more, ..] => return Err(format!("{} is one too many", given(more))),
    };
    let since = crate::history::since(since)
        .ok_or("SINCE is Unix seconds, and -- goes before one that begins with a hyphen")?;
    let after = w
        .option("--after")
        .map(|c| {
            Cursor::parse(&c)
                .ok_or_else(|| format!("{} is no place that this command gave", given(&c)))
        })
        .transpose()?;
    Ok(Args::Past {
        to: w.option("--to"),
        feed,
        span: Box::new(Span {
            since,
            after,
            through: None,
        }),
        json,
    })
}

fn claiming(w: &Line, json: bool) -> Result<Args, String> {
    let by = w.option("--by");
    if by.as_ref().is_some_and(|b| !crate::content::valid_id(b)) {
        return Err("--by is 1 to 64 letters, digits, hyphens and underscores".to_owned());
    }
    let picks = w.picks()?;
    if picks.is_empty() {
        return Err("KVAKK is missing: kvakk open lists the alerts with their names".to_owned());
    }
    if !(1..=crate::claims::PER_CLAIM).contains(&picks.len()) {
        return Err(format!(
            "a claim is of 1 to {} alerts",
            crate::claims::PER_CLAIM
        ));
    }
    Ok(Args::Claim {
        to: w.option("--to"),
        by,
        picks,
        json,
    })
}

fn resolving(w: &Line, json: bool) -> Result<Args, String> {
    let only = w.only()?;
    let scope = match (w.flag("--all"), only.is_empty()) {
        (true, false) => return Err("it is --all or --only, not both".to_owned()),
        (true, true) => Scope::All,
        (false, false) => Scope::Only(only),
        (false, true) => Scope::Unsaid,
    };
    let claim = claim_first(w)?;
    let verdict = w.rest.get(1).ok_or(
        "VERDICT and MESSAGE are missing. The verdict is harmless, fixed or escalated, and the message what you found and did, in quotes",
    )?;
    if Verdict::parse(verdict).is_none() {
        return Err(format!(
            "{} is no verdict: harmless, fixed or escalated",
            given(verdict)
        ));
    }
    let verdict = verdict.clone();
    let words = match (w.option("--words"), &w.rest[2..]) {
        (Some(_), [_, ..]) => {
            return Err("it is a message or --words, not both".to_owned());
        }
        (Some(name), []) => Words::Of(resolution(&name).ok_or_else(|| {
            format!(
                "{} names no resolution: kvakk claims shows those whose words are kept",
                given(&name)
            )
        })?),
        (None, []) => {
            return Err(
                "MESSAGE is missing: what you found and did, in quotes, or - to type it".to_owned(),
            );
        }
        (None, [one]) if one == "-" => Words::Input,
        (None, [one]) => Words::Given(one.clone()),
        (None, _) => {
            return Err(format!(
                "the message goes in quotes, as one: kvakk resolve {claim} {verdict} \"...\""
            ));
        }
    };
    Ok(Args::Resolve {
        claim,
        verdict,
        words,
        scope,
        json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "cDW7KRTryIis-0f3a9c51d27be486";
    const D: &str = "0f3a9c51d27b";

    fn args(name: &str, a: &[&str]) -> Result<Args, String> {
        read(name, &a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    fn digits() -> Pick {
        Pick::Digits(D.to_owned())
    }

    #[test]
    fn an_alert_is_named_whole_or_by_enough_digits() {
        assert_eq!(pick(K), Ok(Pick::Whole(K.to_owned())));
        assert_eq!(pick(D), Ok(digits()));
        assert_eq!(pick(&K[13..]), Ok(Pick::Digits(K[13..].to_owned())));
        assert_eq!(pick(&D.to_uppercase()), Ok(digits()));
        let whole = format!("{}{}", &K[..13], K[13..].to_uppercase());
        assert_eq!(pick(&whole), Ok(Pick::Whole(K.to_owned())));
        for bad in [
            "",
            &D[..11],
            "0F3A9C51D27G",
            "cDW7KRTryIis",
            &K[..25],
            "x\u{1b}",
        ] {
            let e = pick(bad).expect_err(bad);
            assert!(!e.contains('\u{1b}'));
        }
    }

    #[test]
    fn a_resolution_says_what_it_is_of() {
        let resolve = |scope| Args::Resolve {
            claim: "k7m2qx".to_owned(),
            verdict: "fixed".to_owned(),
            words: Words::Given("- done".to_owned()),
            scope,
            json: false,
        };
        assert_eq!(
            args("resolve", &["k7m2qx", "fixed", "--", "- done"]),
            Ok(resolve(Scope::Unsaid))
        );
        assert_eq!(
            args("resolve", &["--all", "k7m2qx", "fixed", "--", "- done"]),
            Ok(resolve(Scope::All))
        );
        let two = format!("{D},{K}");
        let only = Scope::Only(vec![digits(), Pick::Whole(K.to_owned()), digits()]);
        assert_eq!(
            args(
                "resolve",
                &[
                    "--only", &two, "k7m2qx", "fixed", "--only", D, "--", "- done"
                ]
            ),
            Ok(resolve(only))
        );
        for bad in [
            // An empty shell variable, quoted or not, is never everything.
            &["k7m2qx", "fixed", "m", "--only", ""][..],
            &["k7m2qx", "fixed", "m", "--only"],
            &["k7m2qx", "fixed", "m", "--only", "--all"],
            &["k7m2qx", "fixed", "m", "--only", D, "--all"],
            &["k7m2qx", "fixed"],
            &["k7m2qx", "fixed", "m", "more"],
            &["k7m2qx", "Fixed", "m"],
            &["37", "fixed", "m"],
            &["k7m2qx", "fixed", "-m"],
        ] {
            assert!(args("resolve", bad).is_err(), "{bad:?}");
        }
        let release = args("release", &["k7m2qx"]);
        assert!(matches!(release, Ok(Args::Release { only, .. }) if only.is_empty()));
        assert!(args("release", &["k7m2qx", "--only", ""]).is_err());
        assert!(args("release", &["k7m2qx", D]).is_err());
    }

    #[test]
    fn the_others_take_what_they_say() {
        assert_eq!(
            args("claim", &["--by", "kim", D, "--to", "http://h:1"]),
            Ok(Args::Claim {
                to: Some("http://h:1".to_owned()),
                by: Some("kim".to_owned()),
                picks: vec![digits()],
                json: false,
            })
        );
        assert!(args("claim", &[]).is_err());
        assert!(args("claim", &[D, "--by", "a b"]).is_err());
        assert!(args("claim", &[D, "--to", "a", "--to", "b"]).is_err());
        let many = vec![D; 101];
        assert!(args("claim", &many).is_err());
        assert_eq!(
            args("claims", &["--json"]),
            Ok(Args::Claims {
                all: false,
                json: true
            })
        );
        assert!(args("claims", &["x"]).is_err());
        assert!(args("renew", &["k7m2qx", "--to", "http://h:1"]).is_err());
        assert!(matches!(
            args("retry", &["k7m2qx", "--forget"]),
            Ok(Args::Retry { what: Again::Claim(c), forget: true, .. }) if c == "k7m2qx"
        ));
        assert!(matches!(
            args("retry", &["d8fr4pz"]),
            Ok(Args::Retry { what: Again::Resolution(r), forget: false, .. }) if r == "d8fr4pz"
        ));
        for name in super::super::COMMANDS {
            assert_eq!(args(name, &["-h"]), Ok(Args::Help));
            assert_eq!(args(name, &["--help"]), Ok(Args::Help));
            let usage = usage(name);
            assert!(
                usage.starts_with(&format!("usage: kvakk {name} ")),
                "{usage}"
            );
        }
    }

    /// What a script puts in the place of a message, a claim or a name is
    /// never a question that ends well, nor the next option a value.
    #[test]
    fn nothing_is_taken_for_help_or_for_a_value() {
        for (name, line) in [
            ("resolve", &["k7m2qx", "fixed", "--help"][..]),
            ("resolve", &["k7m2qx", "fixed", "-h"]),
            ("resolve", &["--help", "k7m2qx", "fixed", "m"]),
            ("claim", &[D, "--help"]),
            ("claim", &[D, "--by", "--json"]),
            ("claim", &[D, "--to", "--json"]),
            ("claim", &["--by"]),
            ("resolve", &["k7m2qx", "fixed", "m", "--only", "--json"]),
            ("resolve", &["k7m2qx", "fixed", "--words", "--json"]),
            ("resolve", &["k7m2qx", "fixed", "--words", "k7m2qx"]),
            ("resolve", &["k7m2qx", "fixed", "m", "--words", "d8fr4pz"]),
        ] {
            assert!(args(name, line).is_err(), "{line:?}");
        }
        assert!(matches!(
            args("claim", &[D, "--by=-x"]),
            Ok(Args::Claim { by: Some(by), .. }) if by == "-x"
        ));
        assert!(matches!(
            args("resolve", &["k7m2qx", "fixed", "--", "--help"]),
            Ok(Args::Resolve { words: Words::Given(m), .. }) if m == "--help"
        ));
        assert!(matches!(
            args("resolve", &["k7m2qx", "fixed", "--words", "d8fr4pz"]),
            Ok(Args::Resolve { words: Words::Of(r), .. }) if r == "d8fr4pz"
        ));
        assert!(matches!(
            args("resolve", &["k7m2qx", "fixed", "-"]),
            Ok(Args::Resolve {
                words: Words::Input,
                ..
            })
        ));
    }

    /// A line that is nearly right is told what to type.
    #[test]
    fn a_near_miss_is_told_what_was_meant() {
        for (name, line, want) in [
            (
                "resolve",
                &["k7m2qx", "fixed", "Removed", "the", "task"][..],
                "in quotes, as one: kvakk resolve k7m2qx fixed \"",
            ),
            (
                "release",
                &["k7m2qx", D],
                "kvakk release k7m2qx --only 0f3a9c51d27b",
            ),
            ("resolve", &[D, "fixed", "m"], "kvakk claim 0f3a9c51d27b"),
            ("resolve", &[K], "kvakk claim cDW7KRTryIis-"),
            ("renew", &[D], "kvakk claims shows"),
            ("resolve", &["k7m2qx"], "harmless, fixed or escalated"),
            ("resolve", &["k7m2qx", "all fine"], "is no verdict"),
            ("claim", &[], "kvakk open lists"),
        ] {
            let e = args(name, line).expect_err("wrong");
            assert!(e.contains(want), "{e}");
        }
        let id = "0f".repeat(16);
        for name in ["renew", "open", "retry"] {
            let e = args(name, &[&id]).expect_err("an id");
            assert!(!e.contains("0f0f"), "{e}");
        }
        for line in [
            &["k7m2qx", "fixed", "--words", &id][..],
            &["k7m2qx", &id, "m"],
            &["k7m2qx", "fixed", "m", "--only", &id],
        ] {
            let e = args("resolve", line).expect_err("an id");
            assert!(!e.contains("0f0f"), "{e}");
        }
        let e = args("renew", &["k7m2qx", &id]).expect_err("an id");
        assert!(!e.contains("0f0f"), "{e}");
        assert!(matches!(
            args("release", &["k7m2qx", "--all"]),
            Ok(Args::Release { only, .. }) if only.is_empty()
        ));
        assert!(args("release", &["k7m2qx", "--all", "--only", D]).is_err());
    }
}
