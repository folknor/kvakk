//! What the commands keep of the claims made here (`reference/protocol.md`,
//! "The claim commands"): one file in a folder of the
//! account that runs them, `claims.json`.
//!
//! The claim id is in it before the claim is sent, so a claim whose answer
//! is lost can still be used, and so are the words of a resolution, so that
//! the very same one can be sent again. The rest is what the receiver last
//! said, to show and to fill in what a person leaves out: nothing is
//! granted or refused by it, the receiver decides. So answers can be taken
//! in whatever order they come, and the lock is held for a change of the
//! file alone and never while anything is asked.
//!
//! The file is replaced whole, by a rename, so a reader needs no lock and
//! sees the old one or the new. Whoever can read it can act for its claims.

use std::{
    collections::HashSet,
    fmt,
    fs::{DirBuilder, File, OpenOptions},
    io::{self, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::PathBuf,
};

use serde::{Deserialize, Serialize};

use super::{CANNOT, Stop, show};
use crate::{
    claims::{ClaimId, Kvakk, Verdict},
    time::{SECONDS_PER_DAY, Ticks, unix_seconds},
};

const FILE: &str = "claims.json";
const NEW: &str = "claims.json.new";
const LOCK: &str = "claims.lock";

const FORMAT: u32 = 1;

/// How long a claim is kept after something was last noted of it: well past
/// the day after which the receiver lets it do nothing.
const KEEP: i64 = 7 * SECONDS_PER_DAY;

/// Characters of a [`Kept::handle`].
const HANDLE: usize = 6;
/// What one is made of: no vowel, so no word, and nothing that looks like
/// another.
const LETTERS: &[u8; 27] = b"bcdfghjkmnpqrstvwxz23456789";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Book {
    format: u32,
    claims: Vec<Kept>,
}

/// One claim made here.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Kept {
    /// What a person calls it. Random, so that no other claim is ever
    /// called the same: a count would begin again with a lost file.
    pub(super) handle: String,
    pub(super) to: String,
    pub(super) id: Secret,
    pub(super) by: Option<String>,
    /// Unix seconds, by this machine's clock, as the times below.
    pub(super) made: i64,
    /// When something was last noted of it.
    pub(super) noted: i64,
    pub(super) alerts: Vec<Named>,
    pub(super) state: State,
    /// The most renewals an answer has told of.
    pub(super) renewals: u32,
    /// When others can take it, going by the answer that told of them.
    pub(super) lapses: Option<i64>,
    /// The names a command here has resolved or released for certain.
    pub(super) done: Vec<String>,
    /// The names the last answer about them says this claim does not hold.
    /// A restored store can bring one back, so it is only ever shown.
    pub(super) missing: Vec<String>,
    /// When what was answered with [`Self::missing`] was sent, in ticks.
    pub(super) heard: Ticks,
    /// How often a command set out to send the claim or a resolution. A
    /// refusal settles only the last of those: one read late says nothing of
    /// what was sent since.
    pub(super) sends: u64,
    /// Whether an answer said that its day is over.
    pub(super) ended: bool,
    pub(super) pending: Option<Pending>,
}

/// An alert as the claim names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Named {
    pub(super) kvakk: String,
    /// Its title when it was claimed, if it was on the list.
    pub(super) title: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum State {
    /// Sent, or about to be; no answer has settled it.
    Asked,
    Granted,
    Refused,
}

/// A resolution sent, or about to be, that no answer has settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pending {
    pub(super) kvakks: Vec<String>,
    pub(super) verdict: String,
    pub(super) message: String,
    pub(super) at: i64,
}

impl Pending {
    /// Whether it asks for the same.
    pub(super) fn same(&self, other: &Self) -> bool {
        (&self.kvakks, &self.verdict, &self.message)
            == (&other.kvakks, &other.verdict, &other.message)
    }
}

/// A claim id, which `Debug` never shows.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Secret(pub(super) String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}

/// What an answer says a claim holds.
pub(super) struct Standing {
    pub(super) kvakks: Vec<String>,
    pub(super) renewals: u32,
    pub(super) lapses_in: i64,
    /// When what it answers was sent.
    pub(super) sent: Ticks,
}

impl Kept {
    pub(super) fn names(&self) -> Vec<String> {
        self.alerts.iter().map(|a| a.kvakk.clone()).collect()
    }

    /// All it was made with but what is done.
    pub(super) fn left(&self) -> Vec<String> {
        let mut names = self.names();
        names.retain(|n| !self.done.contains(n));
        names
    }

    /// What it holds as last known.
    pub(super) fn held(&self) -> Vec<String> {
        let mut names = self.left();
        names.retain(|n| !self.missing.contains(n));
        names
    }

    /// What to call one of its alerts: the short name, unless another of them
    /// has the same.
    pub(super) fn call<'a>(&self, kvakk: &'a str) -> &'a str {
        let short = show::short(kvakk);
        let alike = |a: &&Named| show::short(&a.kvakk) == short;
        if self.alerts.iter().filter(alike).count() > 1 {
            kvakk
        } else {
            short
        }
    }

    pub(super) fn title(&self, kvakk: &str) -> Option<&str> {
        let found = self.alerts.iter().find(|a| a.kvakk == kvakk);
        found.and_then(|a| a.title.as_deref())
    }

    /// Takes in how it stands. The more renewals an answer knows of, the
    /// later its end counts; with as many, the earlier end holds. What it
    /// holds is by the answer to what was sent last. Of two under way at
    /// once that can be the older by a moment, and the next one tells.
    pub(super) fn stands(&mut self, s: &Standing) {
        self.state = State::Granted;
        if s.sent >= self.heard {
            self.heard = s.sent;
            self.missing = self.left();
            self.missing.retain(|n| !s.kvakks.contains(n));
        }
        if s.renewals < self.renewals {
            return;
        }
        let lapses = unix_seconds(s.sent).saturating_add(s.lapses_in);
        self.lapses = Some(match self.lapses {
            Some(at) if s.renewals == self.renewals => at.min(lapses),
            _ => lapses,
        });
        self.renewals = s.renewals;
    }

    /// Notes that `names` are resolved or released.
    pub(super) fn finish(&mut self, names: &[String]) {
        self.state = State::Granted;
        for n in names {
            if !self.done.contains(n) {
                self.done.push(n.clone());
            }
        }
    }

    /// Notes that, by the answer to what was sent at `sent`, `names` are not
    /// this claim's any more; none for all of them.
    pub(super) fn lost(&mut self, names: Option<&[String]>, sent: Ticks) {
        self.state = State::Granted;
        if sent < self.heard {
            return;
        }
        self.heard = sent;
        for n in self.left() {
            if names.is_none_or(|l| l.contains(&n)) && !self.missing.contains(&n) {
                self.missing.push(n);
            }
        }
    }

    /// Whether it is as this module writes one.
    fn sound(&self) -> bool {
        let names = self.names();
        let known = |list: &[String]| list.iter().all(|n| names.contains(n));
        is_handle(&self.handle)
            && ClaimId::parse(&self.id.0).is_some()
            && crate::client::bare(&self.to, "to").as_deref() == Ok(&self.to)
            && self.by.as_deref().is_none_or(crate::content::valid_id)
            && !self.alerts.is_empty()
            && self.alerts.iter().all(|a| Kvakk::parse(&a.kvakk).is_some())
            && known(&self.done)
            && known(&self.missing)
            && self.pending.as_ref().is_none_or(|p| {
                known(&p.kvakks)
                    && !p.kvakks.is_empty()
                    && Verdict::parse(&p.verdict).is_some()
                    && crate::note::message_ok(&p.message)
            })
    }
}

/// Whether `claims` are as this module writes them, no two called the same.
fn sound(claims: &[Kept]) -> bool {
    let mut handles = HashSet::new();
    claims
        .iter()
        .all(|c| c.sound() && handles.insert(c.handle.as_str()))
}

/// Whether `s` is spelled as a handle is.
pub(super) fn is_handle(s: &str) -> bool {
    s.len() == HANDLE && s.bytes().all(|b| LETTERS.contains(&b))
}

/// Whether `a` and `b` are the same but for one character at the most.
fn near(a: &str, b: &str) -> bool {
    a.bytes().zip(b.bytes()).filter(|(a, b)| a != b).count() < 2
}

/// A handle that is [`near`] none kept, so that one wrong character is never
/// another claim.
fn handle(claims: &[Kept]) -> Result<String, String> {
    // Each try fails only if a kept one is near, of hundreds of millions.
    for _ in 0..100 {
        let mut n = u128::from_le_bytes(crate::entropy::bytes()?);
        let mut new = String::with_capacity(HANDLE);
        for _ in 0..HANDLE {
            // 27 fits the low byte.
            new.push(char::from(LETTERS[usize::from((n % 27).to_le_bytes()[0])]));
            n /= 27;
        }
        if !claims.iter().any(|c| near(&c.handle, &new)) {
            return Ok(new);
        }
    }
    Err("no free name for a new claim".to_owned())
}

/// The folder and its file.
pub(super) struct Shelf(PathBuf);

impl Shelf {
    pub(super) const fn at(dir: PathBuf) -> Self {
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join(FILE)
    }

    /// Every claim kept, oldest first.
    pub(super) fn claims(&self) -> Result<Vec<Kept>, Stop> {
        let path = self.file();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(cannot(&format!("cannot read {}: {e}", path.display()))),
        };
        let book = serde_json::from_slice::<Book>(&bytes)
            .ok()
            .filter(|b| b.format == FORMAT && sound(&b.claims));
        book.map(|b| b.claims).ok_or_else(|| {
            cannot(&format!(
                "{} is damaged, or a later kvakk's. Move it away to go on without the claims in it: those lapse by themselves within 15 minutes",
                path.display()
            ))
        })
    }

    pub(super) fn find(&self, handle: &str) -> Result<Kept, Stop> {
        let found = self.claims()?.into_iter().find(|c| c.handle == handle);
        found.ok_or_else(|| none(handle))
    }

    /// Keeps a new claim, giving it its handle, and drops those of long ago.
    pub(super) fn add(&self, mut claim: Kept) -> Result<Kept, Stop> {
        self.write(|claims| {
            let now = super::now();
            claims.retain(|c| now.saturating_sub(c.noted) < KEEP);
            claim.handle = handle(claims).map_err(|e| cannot(&e))?;
            claims.push(claim.clone());
            Ok(())
        })?;
        Ok(claim)
    }

    /// Changes the claim `handle` and gives it as it then is.
    pub(super) fn change(
        &self,
        handle: &str,
        f: impl FnOnce(&mut Kept) -> Result<(), Stop>,
    ) -> Result<Kept, Stop> {
        let mut changed = None;
        self.write(|claims| {
            let claim = claims.iter_mut().find(|c| c.handle == handle);
            let claim = claim.ok_or_else(|| none(handle))?;
            f(claim)?;
            claim.noted = super::now();
            changed = Some(claim.clone());
            Ok(())
        })?;
        changed.ok_or_else(|| none(handle))
    }

    fn write(&self, f: impl FnOnce(&mut Vec<Kept>) -> Result<(), Stop>) -> Result<(), Stop> {
        let failed = |e: &io::Error| cannot(&format!("cannot write in {}: {e}", self.0.display()));
        // Dropped, and so released, at the end.
        let _lock = self.lock().map_err(|e| failed(&e))?;
        let mut claims = self.claims()?;
        f(&mut claims)?;
        // What could not be read again would cost every claim in the file.
        if !sound(&claims) {
            return Err(cannot(
                "this would damage what is kept, so it was not noted",
            ));
        }
        let book = Book {
            format: FORMAT,
            claims,
        };
        let bytes = serde_json::to_vec(&book).map_err(|e| cannot(&e.to_string()))?;
        self.replace(&bytes).map_err(|e| failed(&e))
    }

    fn lock(&self) -> io::Result<File> {
        if let Some(parent) = self.0.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match DirBuilder::new().mode(0o700).create(&self.0) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        let file = private().truncate(false).open(self.0.join(LOCK))?;
        file.lock()?;
        Ok(file)
    }

    fn replace(&self, bytes: &[u8]) -> io::Result<()> {
        let new = self.0.join(NEW);
        // One left by a kill; made anew, it has this module's mode.
        match std::fs::remove_file(&new) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut file = private().create_new(true).open(&new)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&new, self.file())?;
        File::open(&self.0)?.sync_all()
    }
}

fn private() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.create(true).write(true).mode(0o600);
    o
}

fn cannot(why: &str) -> Stop {
    Stop::new(CANNOT, why)
}

fn none(handle: &str) -> Stop {
    Stop::new(
        super::USAGE,
        &format!(
            "no claim {} was made here, by this account on this machine; kvakk claims shows those that were",
            crate::text::shown(handle)
        ),
    )
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt as _, path::Path};

    use super::*;

    fn kvakk(n: usize) -> String {
        format!("cDW7KRTryIis-{n:016x}")
    }

    fn claim(of: &[usize]) -> Kept {
        Kept {
            handle: String::new(),
            to: "http://h:1".to_owned(),
            id: Secret("0f".repeat(16)),
            by: None,
            made: super::super::now(),
            noted: super::super::now(),
            alerts: of
                .iter()
                .map(|&n| Named {
                    kvakk: kvakk(n),
                    title: None,
                })
                .collect(),
            state: State::Asked,
            renewals: 0,
            lapses: None,
            done: Vec::new(),
            missing: Vec::new(),
            heard: 0,
            sends: 1,
            ended: false,
            pending: None,
        }
    }

    fn standing(of: &[usize], renewals: u32, sent: i64, lapses_in: i64) -> Standing {
        Standing {
            kvakks: of.iter().map(|&n| kvakk(n)).collect(),
            renewals,
            lapses_in,
            sent: crate::time::ticks_from_seconds(sent),
        }
    }

    #[test]
    fn what_is_kept_is_private_and_comes_back() {
        let dir = crate::journal::tests::dir("kept-private")
            .join("a")
            .join("kvakk");
        let shelf = Shelf::at(dir.clone());
        assert!(shelf.claims().expect("none").is_empty());
        assert!(!dir.exists(), "reading made a folder");
        let one = shelf.add(claim(&[1, 2])).expect("add");
        let two = shelf.add(claim(&[3])).expect("add");
        assert!(is_handle(&one.handle) && one.handle != two.handle);
        let mode = |p: &Path| std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(mode(&dir.join(LOCK)), 0o600);
        // A file someone opened up is closed again as it is replaced.
        std::fs::set_permissions(dir.join(FILE), std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        let done = shelf.change(&one.handle, |c| {
            c.finish(&[kvakk(1)]);
            Ok(())
        });
        assert_eq!(done.expect("change").left(), [kvakk(2)]);
        assert_eq!(mode(&dir.join(FILE)), 0o600);
        assert_eq!(shelf.find(&one.handle).expect("one").done, [kvakk(1)]);
        assert!(!format!("{one:?}").contains("0f0f"), "{one:?}");
        assert_eq!(
            shelf.find("zzzzzz").expect_err("none").code,
            super::super::USAGE
        );
        // One left alone for long goes, with the next that is made; one used
        // since stays, however old it is.
        let mut old = [claim(&[4]), claim(&[5])];
        for c in &mut old {
            c.made -= 2 * KEEP;
            c.noted -= 2 * KEEP;
        }
        let [gone, used] = old;
        let used = shelf.add(used).expect("add");
        let used = shelf.change(&used.handle, |_| Ok(())).expect("use");
        let gone = shelf.add(gone).expect("add");
        assert_eq!(
            shelf.find(&gone.handle).expect("until then").names(),
            [kvakk(4)]
        );
        shelf.add(claim(&[6])).expect("add");
        assert!(shelf.find(&gone.handle).is_err());
        assert_eq!(shelf.find(&used.handle).expect("used").made, used.made);
        assert_eq!(shelf.claims().expect("claims").len(), 4);
    }

    #[test]
    fn a_damaged_file_is_never_written_over() {
        let dir = crate::journal::tests::dir("kept-damaged");
        let shelf = Shelf::at(dir.clone());
        shelf.add(claim(&[1])).expect("add");
        let good = std::fs::read_to_string(dir.join(FILE)).expect("read");
        let one = &good[good.find("[{").expect("list") + 1..good.len() - 2];
        for bad in [
            format!("{},{one}]}}", &good[..good.len() - 2]),
            good.replace(
                "\"pending\":null",
                &format!(
                    "\"pending\":{{\"kvakks\":[\"{}\"],\"verdict\":\"\\u001b\",\"message\":\"m\",\"at\":1}}",
                    kvakk(1)
                ),
            ),
            String::new(),
            good[..good.len() / 2].to_owned(),
            good.replace("\"format\":1", "\"format\":2"),
            good.replace("0f0f", "0F0F"),
            good.replace("http://", "https://"),
            good.replace("\"done\":[]", "\"done\":[\"x\"]"),
            good.replace("\"by\"", "\"later\":1,\"by\""),
        ] {
            assert_ne!(bad, good);
            std::fs::write(dir.join(FILE), &bad).expect("write");
            let e = shelf.add(claim(&[2])).expect_err("damaged");
            assert_eq!(e.code, CANNOT);
            assert!(e.text.contains("Move it away"), "{}", e.text);
            assert!(!e.text.contains("0f0f"));
            assert_eq!(std::fs::read_to_string(dir.join(FILE)).expect("read"), bad);
        }
    }

    #[test]
    fn a_disk_that_takes_nothing_keeps_what_was() {
        let dir = crate::journal::tests::dir("kept-full");
        let shelf = Shelf::at(dir.clone());
        let one = shelf.add(claim(&[1])).expect("add");
        // Nothing can be made under the new file's name.
        std::fs::create_dir(dir.join(NEW)).expect("in the way");
        assert_eq!(shelf.add(claim(&[2])).expect_err("full").code, CANNOT);
        assert_eq!(shelf.claims().expect("claims").len(), 1);
        assert_eq!(shelf.find(&one.handle).expect("one").names(), [kvakk(1)]);
    }

    /// Commands at once each keep theirs.
    #[test]
    fn changes_at_once_are_all_kept() {
        let dir = crate::journal::tests::dir("kept-at-once");
        std::thread::scope(|s| {
            for n in 0..8 {
                let shelf = Shelf::at(dir.clone());
                s.spawn(move || shelf.add(claim(&[n])).expect("add"));
            }
        });
        let claims = Shelf::at(dir).claims().expect("claims");
        let mut names: Vec<String> = claims.iter().flat_map(Kept::names).collect();
        names.sort_unstable();
        assert_eq!(names, (0..8).map(kvakk).collect::<Vec<_>>());
    }

    #[test]
    fn no_handle_is_one_slip_from_another() {
        assert!(near("k7m2qx", "k7m2qx") && near("k7m2qx", "k7m2qz"));
        assert!(!near("k7m2qx", "k7m2xq"));
        let near_all: Vec<Kept> = LETTERS
            .iter()
            .map(|&l| {
                let mut c = claim(&[1]);
                c.handle = char::from(l).to_string().repeat(HANDLE);
                c
            })
            .collect();
        let new = handle(&near_all).expect("one is left");
        assert!(is_handle(&new) && !near_all.iter().any(|c| near(&c.handle, &new)));
    }

    #[test]
    fn two_that_share_a_short_name_are_called_whole() {
        let mut c = claim(&[1, 2]);
        // They differ in the last digit alone.
        assert_eq!(c.call(&c.alerts[0].kvakk.clone()), kvakk(1));
        c.alerts.pop();
        assert_eq!(c.call(&kvakk(1)), "000000000000");
    }

    /// Two answers taken in either order leave the same behind.
    #[test]
    fn an_older_answer_never_replaces_a_newer() {
        let old = standing(&[1, 2], 0, 1000, 700);
        let new = standing(&[1], 1, 1400, 900);
        let mut kept = claim(&[1, 2]);
        kept.stands(&new);
        kept.stands(&old);
        assert_eq!((kept.renewals, kept.lapses), (1, Some(2300)));
        assert_eq!(
            (kept.held(), kept.missing.clone()),
            (vec![kvakk(1)], vec![kvakk(2)])
        );
        // As many renewals: the earlier end, never a term begun again.
        kept.stands(&standing(&[1], 1, 2000, 301));
        assert_eq!(kept.lapses, Some(2300));
        kept.stands(&standing(&[1], 1, 1400, 899));
        assert_eq!(kept.lapses, Some(2299));
        // One taken by another in between does not come back with the answer
        // to an earlier request, however late that is read.
        kept.stands(&standing(&[1, 2], 1, 1999, 300));
        assert_eq!(kept.held(), [kvakk(1)]);
        // A store restored later on can show again what one before lacked.
        kept.stands(&standing(&[1, 2], 1, 2000, 299));
        assert_eq!(kept.held(), [kvakk(1), kvakk(2)]);
        // What is done here stays done.
        kept.finish(&[kvakk(2)]);
        kept.stands(&standing(&[1, 2], 2, 2100, 900));
        assert_eq!((kept.held(), kept.left()), (vec![kvakk(1)], vec![kvakk(1)]));
        kept.lost(
            Some(&[kvakk(1), kvakk(2), kvakk(9)]),
            crate::time::ticks_from_seconds(2200),
        );
        assert_eq!((kept.held(), kept.left()), (vec![], vec![kvakk(1)]));
        // Nor does an answer to something sent before bring back what a
        // refusal said was lost.
        let mut kept = claim(&[1]);
        kept.lost(None, crate::time::ticks_from_seconds(3000));
        kept.stands(&standing(&[1], 0, 2990, 0));
        assert!(kept.held().is_empty());
        kept.lost(None, crate::time::ticks_from_seconds(2000));
        kept.stands(&standing(&[1], 0, 3010, 0));
        assert_eq!(kept.held(), [kvakk(1)]);
    }
}
