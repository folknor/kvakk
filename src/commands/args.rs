//! The command lines of the claim commands.

use super::{kept, show};
use crate::claims::{Kvakk, Verdict};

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
        /// `-` for the input.
        message: String,
        scope: Scope,
        json: bool,
    },
    Retry {
        claim: String,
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
  KVAKK   the 12 digits an alert is listed with, or its whole name
  --to    the receiver; can be left out if KVAKK_TO holds it
  --json  one line of JSON for each
"
        }
        "claim" => {
            "\
usage: kvakk claim [--to http://HOST:PORT] [--by NAME] [--json] KVAKK...
Takes on every alert named, or none, for 15 minutes, so that nobody else does.
  KVAKK   the 12 digits an alert is listed with by kvakk open, or its whole name
  --by    who you are to the others who can claim; your account's name if left out
  --to    the receiver; can be left out if KVAKK_TO holds it
  --json  the receiver's answer as one line of JSON
"
        }
        "claims" => {
            "\
usage: kvakk claims [--all] [--json]
Lists the claims this account made on this machine, as last heard of.
  --all   those finished or refused too, until a week after their last use
  --json  one line of JSON for each
"
        }
        "renew" => {
            "\
usage: kvakk renew [--json] CLAIM
Keeps others off a claim's alerts for 15 minutes from now, and tells how it stands.
It does nothing within 5 minutes of the last time, and a claim ends after 24 hours.
A claim that has lapsed can be renewed until someone else takes its alerts.
"
        }
        "release" => {
            "\
usage: kvakk release [--json] CLAIM [--only KVAKK[,KVAKK...]]
Lets go of a claim, or only of some of its alerts, so that others can take them.
"
        }
        "resolve" => {
            "\
usage: kvakk resolve [--json] CLAIM VERDICT MESSAGE [--all | --only KVAKK[,KVAKK...]]
Says for good what became of a claim's alerts, and takes them off the open list.
  VERDICT  harmless   nothing was wrong
           fixed      something was, and has been dealt with
           escalated  you have passed it on: this tells nobody
  MESSAGE  what you found and did; - reads it from the input
  --all    every alert of the claim, less those you resolved or released before
  --only   these alone. A claim made for one alert needs neither
"
        }
        _ => {
            "\
usage: kvakk retry [--json] CLAIM [--forget]
Sends again what of a claim got no answer: how you resolved it, or the claim.
It is never done twice. A claim that was refused is tried anew, and may be yours then.
  --forget  sends nothing and forgets the resolution, which does not undo it
"
        }
    }
}

/// Options and the rest, in order.
struct Words {
    options: Vec<(&'static str, String)>,
    flags: Vec<&'static str>,
    rest: Vec<String>,
}

impl Words {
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
            if let Some(name) = valued.iter().find(|n| *n == a) {
                if *name != "--only" && w.options.iter().any(|(n, _)| n == name) {
                    return Err(format!("{name} is given twice"));
                }
                let value = args.next().ok_or_else(|| format!("{name} needs a value"))?;
                w.options.push((name, value.clone()));
            } else if let Some(name) = plain.iter().find(|n| *n == a) {
                w.flags.push(name);
            } else if a.starts_with('-') && a != "-" {
                return Err(format!("unknown option {}", crate::text::shown(a)));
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
        <[String; N]>::try_from(rest)
            .map_err(|rest| format!("{} is one too many", crate::text::shown(&rest[N])))
    }

    fn picks(&self) -> Result<Vec<Pick>, String> {
        self.rest.iter().map(|s| pick(s)).collect()
    }
}

fn pick(s: &str) -> Result<Pick, String> {
    if Kvakk::parse(s).is_some() {
        return Ok(Pick::Whole(s.to_owned()));
    }
    let digits = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if digits && (show::SHORT..=16).contains(&s.len()) {
        return Ok(Pick::Digits(s.to_owned()));
    }
    Err(format!(
        "{} names no alert: that takes the {} digits kvakk open lists it with, or its whole name",
        crate::text::shown(s),
        show::SHORT
    ))
}

fn claim(s: String) -> Result<String, String> {
    if kept::is_handle(&s) {
        return Ok(s);
    }
    Err(format!(
        "{} names no claim: kvakk claims shows what yours is called",
        crate::text::shown(&s)
    ))
}

/// Reads the arguments after `kvakk <name>`.
pub(super) fn read(name: &str, args: &[String]) -> Result<Args, String> {
    let before = args.iter().take_while(|a| *a != "--");
    if before.clone().any(|a| a == "--help" || a == "-h") {
        return Ok(Args::Help);
    }
    let (valued, plain): (&[&str], &[&str]) = match name {
        "open" => (&["--to"], &["--json"]),
        "claim" => (&["--to", "--by"], &["--json"]),
        "claims" => (&[], &["--all", "--json"]),
        "release" => (&["--only"], &["--json"]),
        "resolve" => (&["--only"], &["--all", "--json"]),
        "retry" => (&[], &["--forget", "--json"]),
        _ => (&[], &["--json"]),
    };
    let mut w = Words::new(args, valued, plain)?;
    let json = w.flag("--json");
    Ok(match name {
        "open" => Args::Open {
            to: w.option("--to"),
            picks: w.picks()?,
            json,
        },
        "claim" => claiming(&w, json)?,
        "claims" => {
            w.exactly([])?;
            Args::Claims {
                all: w.flag("--all"),
                json,
            }
        }
        "release" => {
            let only = w.only()?;
            let [handle] = w.exactly(["CLAIM"])?;
            Args::Release {
                claim: claim(handle)?,
                only,
                json,
            }
        }
        "resolve" => resolving(&mut w, json)?,
        "retry" => {
            let [handle] = w.exactly(["CLAIM"])?;
            Args::Retry {
                claim: claim(handle)?,
                forget: w.flag("--forget"),
                json,
            }
        }
        _ => {
            let [handle] = w.exactly(["CLAIM"])?;
            Args::Renew {
                claim: claim(handle)?,
                json,
            }
        }
    })
}

fn claiming(w: &Words, json: bool) -> Result<Args, String> {
    let by = w.option("--by");
    if by.as_ref().is_some_and(|b| !crate::content::valid_id(b)) {
        return Err("--by is 1 to 64 letters, digits, hyphens and underscores".to_owned());
    }
    let picks = w.picks()?;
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

fn resolving(w: &mut Words, json: bool) -> Result<Args, String> {
    let only = w.only()?;
    let scope = match (w.flag("--all"), only.is_empty()) {
        (true, false) => return Err("it is --all or --only, not both".to_owned()),
        (true, true) => Scope::All,
        (false, false) => Scope::Only(only),
        (false, true) => Scope::Unsaid,
    };
    let [handle, verdict, message] = w.exactly(["CLAIM", "VERDICT", "MESSAGE"])?;
    if Verdict::parse(&verdict).is_none() {
        return Err(format!(
            "{} is no verdict: harmless, fixed or escalated",
            crate::text::shown(&verdict)
        ));
    }
    Ok(Args::Resolve {
        claim: claim(handle)?,
        verdict,
        message,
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
        for bad in [
            "",
            &D[..11],
            "0F3A9C51D27B",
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
            message: "- done".to_owned(),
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
            Ok(Args::Retry { forget: true, .. })
        ));
        for name in super::super::COMMANDS {
            assert_eq!(args(name, &["-h"]), Ok(Args::Help));
            let usage = usage(name);
            assert!(
                usage.starts_with(&format!("usage: kvakk {name} ")),
                "{usage}"
            );
        }
    }
}
