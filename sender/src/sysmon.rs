//! File activity reports (contract "File activity reports", sender event
//! 3, kvakk#26): every Sysmon 11 is counted per `ProcessGuid` over a
//! sliding window of the configured minutes. `files` files within it open a
//! burst, reported at once and again when the burst reaches 10, 100, ...
//! times that; `notes` distinct folders a README.md was written into
//! within it open a notes burst, reported once. A burst ends once a whole
//! window passes with no record at which its window held. Every rule reads
//! only the stream of counted records, so how reads are sliced into runs
//! changes when a report goes out, never whether.

use crate::{
    event::{Parsed, WireEvent, pair},
    select::{ascii_lower, final_name},
    state::{Activity, Burst, NotesBurst, Process},
    time,
};

/// Ticks of 100 ns in one millisecond.
const TICKS_PER_MS: i64 = 10_000;

/// How far a record's time may run behind the latest counted before it is
/// a clock discontinuity, and how far behind its own process's latest it
/// is counted at that latest.
pub(crate) const TOLERANCE_MS: i64 = 60_000;

/// The largest count kept: JSON integers both senders read exactly.
const COUNT_MAX: u64 = (1 << 53) - 1;

/// Milliseconds since 1970 of an RFC 3339 time, truncated.
pub(crate) fn millis(s: &str) -> Option<i64> {
    time::parse_rfc3339(s).map(|t| t.div_euclid(TICKS_PER_MS))
}

/// `yyyy-MM-ddTHH:mm:ss.fffZ` of a time in milliseconds.
pub(crate) fn format_millis(ms: i64) -> String {
    let s = time::format_utc(ms.saturating_mul(TICKS_PER_MS));
    // format_utc writes seven fractional digits; keep three.
    format!("{}Z", &s[..23])
}

/// Is `n` `base` times a power of ten, the power at least one?
fn escalation(n: u64, base: u64) -> bool {
    let mut m = base;
    loop {
        match m.checked_mul(10) {
            Some(next) if next <= n => m = next,
            _ => return m == n && m != base,
        }
    }
}

struct Report<'a> {
    reason: &'static str,
    guid: &'a str,
    count: u64,
    first: i64,
    time: &'a str,
}

fn report(p: &Parsed, a: &Activity, r: &Report<'_>) -> WireEvent {
    let f = |name| p.first(name).unwrap_or_default().to_owned();
    let threshold = match r.reason {
        "files" => a.settings.files,
        _ => a.settings.notes,
    };
    WireEvent::sender(
        3,
        r.time.to_owned(),
        vec![
            pair("reason", r.reason),
            pair("ProcessGuid", r.guid),
            pair("Image", f("Image")),
            pair("User", f("User")),
            pair("count", r.count.to_string()),
            pair("record", p.record.to_string()),
            pair("first", format_millis(r.first)),
            pair("target", f("TargetFilename")),
            pair("threshold", threshold.to_string()),
            pair("minutes", a.settings.minutes.to_string()),
        ],
    )
}

impl Activity {
    fn window_ms(&self) -> i64 {
        i64::try_from(self.settings.minutes)
            .unwrap_or(i64::MAX)
            .saturating_mul(60_000)
    }

    /// Whether `p` expired: the latest counted time has run a window and
    /// the tolerance past its own latest.
    fn expired(&self, p: &Process) -> bool {
        self.watermark.is_some_and(|w| {
            w.saturating_sub(p.newest) >= self.window_ms().saturating_add(TOLERANCE_MS)
        })
    }

    /// Drops every expired process: equivalent to forgetting each at the
    /// record that expired it, since the watermark only rises between
    /// resets.
    pub(crate) fn prune(&mut self) {
        let expired: Vec<String> = self
            .processes
            .iter()
            .filter(|(_, p)| self.expired(p))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.processes.remove(&k);
        }
    }

    /// Counts one Sysmon 11 and returns the reports it makes. A record with
    /// no `ProcessGuid`, or no time in Sysmon's `UtcTime` or the record's
    /// own, is not counted.
    pub(crate) fn count(&mut self, p: &Parsed) -> Vec<WireEvent> {
        let Some(guid) = p.first("ProcessGuid").filter(|g| !g.is_empty()) else {
            return Vec::new();
        };
        let utc = p
            .first("UtcTime")
            .and_then(time::sysmon_time)
            .or_else(|| p.time.clone())
            .unwrap_or_default();
        let Some(t) = millis(&utc) else {
            return Vec::new();
        };
        // A clock discontinuity, or a record later than the tolerance:
        // everything starts afresh, this record first.
        match self.watermark {
            Some(w) if t < w.saturating_sub(TOLERANCE_MS) => {
                self.processes.clear();
                self.watermark = Some(t);
            }
            Some(w) => self.watermark = Some(w.max(t)),
            None => self.watermark = Some(t),
        }
        if self.processes.get(guid).is_some_and(|p| self.expired(p)) {
            self.processes.remove(guid);
        }
        let window = self.window_ms();
        let (n_files, n_notes) = (self.settings.files, self.settings.notes);
        let target = p.first("TargetFilename").unwrap_or_default();
        let (image, user, one_target) = (p.one("Image"), p.one("User"), p.one("TargetFilename"));
        let excluded = self.excluded(image, one_target)
            || edge_update(image, user, one_target)
            || firefox_profile(image, user, one_target);
        let fresh = !self.processes.contains_key(guid);
        let proc = self.processes.entry(guid.to_owned()).or_default();
        // Within the tolerance of its own latest: counted at that latest.
        let e = if fresh { t } else { t.max(proc.newest) };
        proc.newest = e;
        // Notes past the window go with any file, so none is kept stale.
        let stale = excess(&proc.notes, |x| x.1, e.saturating_sub(window), usize::MAX);
        proc.notes.drain(..stale);
        let reported = |reason, (count, first)| Report {
            reason,
            guid,
            count,
            first,
            time: &utc,
        };
        let mut reports = Vec::new();
        // An excluded file still moves the clock and its process's time
        // above; it only stays out of the files burst.
        if !excluded && let Some(r) = proc.file(e, t, n_files, window) {
            reports.push(reported("files", r));
        }
        if final_name(Some(target)) == "readme.md" {
            let dir = ascii_lower(folder(target));
            if let Some(r) = proc.note(dir, (e, t), n_notes, window) {
                reports.push(reported("notes", r));
            }
        }
        reports.iter().map(|r| report(p, self, r)).collect()
    }

    /// Whether a file of `image` at `target` is excluded from files bursts
    /// (kvakk#31): each field present exactly once, an exclusion's image and
    /// folder, ASCII case-insensitively, with a nonempty name after the
    /// folder.
    fn excluded(&self, image: Option<&str>, target: Option<&str>) -> bool {
        let (Some(image), Some(target)) = (image.filter(|i| !i.is_empty()), target) else {
            return false;
        };
        let Some(i) = target.rfind('\\').filter(|&i| i + 1 < target.len()) else {
            return false;
        };
        let dir = &target[..i];
        self.settings
            .exclude
            .iter()
            .any(|x| x.image.eq_ignore_ascii_case(image) && x.folder.eq_ignore_ascii_case(dir))
    }
}

/// Edge's installer folder, by component.
const EDGE_INSTALL: [&str; 5] = [
    "C:",
    "Program Files (x86)",
    "Microsoft",
    "EdgeUpdate",
    "Install",
];

/// The folders Edge's installer writes a new version into, by component;
/// each is followed by the version's own folder.
const EDGE_PROGRAMS: [&[&str]; 2] = [
    &["C:", "Program Files (x86)", "Microsoft", "EdgeCore"],
    &[
        "C:",
        "Program Files (x86)",
        "Microsoft",
        "Edge",
        "Application",
    ],
];

/// Whether a file is Edge installing a new version of itself (kvakk#36),
/// kept out of files bursts as an exclusion is: `Image`, `User` and
/// `TargetFilename` each exactly once; `User` `NT AUTHORITY\SYSTEM`;
/// `Image` exactly `EDGE_INSTALL\{GUID}\EDGEMITMP_<name>.tmp\setup.exe`;
/// and `TargetFilename` below an [`EDGE_PROGRAMS`] folder's version folder.
/// Compared ASCII case-insensitively, component by component, on the path
/// Sysmon reports; a `/` or an empty, `.` or `..` component matches
/// nothing.
fn edge_update(image: Option<&str>, user: Option<&str>, target: Option<&str>) -> bool {
    let (Some(image), Some(user), Some(target)) = (image, user, target) else {
        return false;
    };
    if !user.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM") {
        return false;
    }
    let (Some(image), Some(target)) = (components(image), components(target)) else {
        return false;
    };
    let installer = match image.as_slice() {
        [head @ .., guid, tmp, exe] => {
            prefix(head, &EDGE_INSTALL) == Some(0)
                && is_braced_guid(guid)
                && is_edge_temp(tmp)
                && exe.eq_ignore_ascii_case("setup.exe")
        }
        _ => false,
    };
    installer
        && EDGE_PROGRAMS.iter().any(|root| {
            prefix(&target, root).is_some_and(|rest| rest >= 2) && is_version(target[root.len()])
        })
}

/// Firefox's executable, by component.
const FIREFOX: [&str; 4] = ["C:", "Program Files", "Mozilla Firefox", "firefox.exe"];

/// Whether a file is Firefox writing below a Firefox profile path of the
/// account's name (kvakk#52), kept out of files bursts as an exclusion is:
/// `Image`, `User` and `TargetFilename` each exactly once; `Image` exactly
/// [`FIREFOX`]; `TargetFilename` below a folder directly in
/// `C:\Users\<name>\AppData\{Roaming,Local}\Mozilla\Firefox\Profiles`,
/// where `User` is `DOMAIN\account` and `<name>` is `account` or
/// `account.DOMAIN`. Compared as [`edge_update`] compares.
fn firefox_profile(image: Option<&str>, user: Option<&str>, target: Option<&str>) -> bool {
    let (Some(image), Some(user), Some(target)) = (image, user, target) else {
        return false;
    };
    let (Some(image), Some(user), Some(target)) =
        (components(image), components(user), components(target))
    else {
        return false;
    };
    let ([domain, account], [drive, users, name, app_data, kind, rest @ ..]) =
        (user.as_slice(), target.as_slice())
    else {
        return false;
    };
    prefix(&image, &FIREFOX) == Some(0)
        && drive.eq_ignore_ascii_case("C:")
        && users.eq_ignore_ascii_case("Users")
        && (name.eq_ignore_ascii_case(account)
            || name.eq_ignore_ascii_case(&format!("{account}.{domain}")))
        && app_data.eq_ignore_ascii_case("AppData")
        && ["Roaming", "Local"]
            .iter()
            .any(|k| kind.eq_ignore_ascii_case(k))
        && prefix(rest, &["Mozilla", "Firefox", "Profiles"]).is_some_and(|below| below >= 2)
}

/// A path's `\`-separated components, or none if it has a `/` or an
/// empty, `.` or `..` component.
fn components(path: &str) -> Option<Vec<&str>> {
    if path.contains('/') {
        return None;
    }
    let parts: Vec<&str> = path.split('\\').collect();
    parts
        .iter()
        .all(|c| !matches!(*c, "" | "." | ".."))
        .then_some(parts)
}

/// How many components of `path` follow `root`, if it starts with it.
fn prefix(path: &[&str], root: &[&str]) -> Option<usize> {
    (path.len() >= root.len()
        && path
            .iter()
            .zip(root)
            .all(|(a, b)| a.eq_ignore_ascii_case(b)))
    .then(|| path.len() - root.len())
}

/// `{` 8, 4, 4, 4 and 12 ASCII hex digits separated by `-`, `}`.
fn is_braced_guid(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<&str> = inner.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `EDGEMITMP_`, one or more ASCII letters or digits, `.tmp`.
fn is_edge_temp(s: &str) -> bool {
    let b = s.as_bytes();
    let (head, tail) = ("EDGEMITMP_".len(), ".tmp".len());
    b.len() > head + tail
        && b[..head].eq_ignore_ascii_case(b"EDGEMITMP_")
        && b[b.len() - tail..].eq_ignore_ascii_case(b".tmp")
        && b[head..b.len() - tail]
            .iter()
            .all(u8::is_ascii_alphanumeric)
}

/// Four `.`-separated groups of one or more ASCII digits.
fn is_version(s: &str) -> bool {
    let groups: Vec<&str> = s.split('.').collect();
    groups.len() == 4
        && groups
            .iter()
            .all(|g| !g.is_empty() && g.bytes().all(|b| b.is_ascii_digit()))
}

/// `path` up to its last `\`, or `""` without one.
fn folder(path: &str) -> &str {
    path.rfind('\\').map_or("", |i| &path[..i])
}

/// How many of `times`, oldest first, to drop from the front: those at or
/// before `cut`, and any beyond the newest `keep`.
fn excess<T>(times: &[T], at: impl Fn(&T) -> i64, cut: i64, keep: usize) -> usize {
    times
        .iter()
        .take_while(|x| at(x) <= cut)
        .count()
        .max(times.len().saturating_sub(keep))
}

impl Process {
    /// Counts one file at effective time `e`, real time `t`, under a
    /// threshold of `n` files within `window` ms. The report it makes, if
    /// any, as its count and first time.
    fn file(&mut self, e: i64, t: i64, n: u64, window: i64) -> Option<(u64, i64)> {
        // A whole window with no record at which the window held ends the
        // burst, before this record counts.
        if self
            .burst
            .as_ref()
            .is_some_and(|b| e.saturating_sub(b.last_hit) >= window)
        {
            self.burst = None;
        }
        self.files.push((e, t));
        let keep = usize::try_from(n).unwrap_or(usize::MAX);
        let drop = excess(&self.files, |x| x.0, e.saturating_sub(window), keep);
        self.files.drain(..drop);
        let holds = self.files.len() == keep;
        match &mut self.burst {
            None if holds => {
                let first = self.files.iter().map(|x| x.1).min().unwrap_or(t);
                self.burst = Some(Burst {
                    count: n,
                    first,
                    last_hit: e,
                });
                Some((n, first))
            }
            None => None,
            Some(b) => {
                if holds {
                    b.last_hit = e;
                }
                if b.count >= COUNT_MAX {
                    return None;
                }
                b.count += 1;
                escalation(b.count, n).then_some((b.count, b.first))
            }
        }
    }

    /// Counts one README.md written into `dir`, at effective and real
    /// times `at`, under a threshold of `n` folders within `window` ms.
    fn note(&mut self, dir: String, at: (i64, i64), n: u64, window: i64) -> Option<(u64, i64)> {
        let (e, t) = at;
        if self
            .notes_burst
            .as_ref()
            .is_some_and(|b| e.saturating_sub(b.last_hit) >= window)
        {
            self.notes_burst = None;
        }
        self.notes.retain(|x| x.0 != dir);
        self.notes.push((dir, e, t));
        let keep = usize::try_from(n).unwrap_or(usize::MAX);
        let drop = excess(&self.notes, |x| x.1, e.saturating_sub(window), keep);
        self.notes.drain(..drop);
        if self.notes.len() != keep {
            return None;
        }
        if let Some(b) = &mut self.notes_burst {
            b.last_hit = e;
            return None;
        }
        let first = self.notes.iter().map(|x| x.2).min().unwrap_or(t);
        self.notes_burst = Some(NotesBurst { last_hit: e });
        Some((n, first))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalations() {
        let hits: Vec<u64> = (1..=60_000).filter(|n| escalation(*n, 500)).collect();
        assert_eq!(hits, [5_000, 50_000]);
        assert!(escalation(20, 2) && escalation(200, 2) && !escalation(2, 2));
        assert!(!escalation(u64::MAX, 7));
    }

    const MIN: i64 = 60_000;

    /// The reports of files at these minutes, as (count, first minute).
    fn files(n: u64, at: &[f64]) -> Vec<(u64, f64)> {
        let mut p = Process::default();
        #[expect(clippy::cast_possible_truncation, reason = "test minutes are small")]
        let ms = |m: f64| (m * 60_000.0) as i64;
        at.iter()
            .filter_map(|&m| p.file(ms(m), ms(m), n, 10 * MIN))
            .map(|(c, f)| {
                #[expect(clippy::cast_precision_loss, reason = "test times are small")]
                let f = f as f64 / 60_000.0;
                (c, f)
            })
            .collect()
    }

    #[test]
    fn n_files_within_the_window_open_a_burst() {
        // Three within ten minutes, the window's edge excluded.
        assert_eq!(files(3, &[0.0, 1.0, 9.9]), [(3, 0.0)]);
        assert_eq!(files(3, &[0.0, 1.0, 10.0]), []);
        // A steady writer under the threshold never reports.
        let steady: Vec<f64> = (0..1000).map(|i| f64::from(i) * 5.0).collect();
        assert_eq!(files(3, &steady), []);
        // A hover at the threshold keeps one burst; the counter runs on.
        let hover: Vec<f64> = (0..40).map(|i| f64::from(i) * 4.9).collect();
        assert_eq!(files(3, &hover), [(3, 0.0), (30, 0.0)]);
        // A whole window with no record at which it held rearms.
        assert_eq!(files(1, &[0.0, 10.0]), [(1, 0.0), (1, 10.0)]);
        assert_eq!(files(1, &[0.0, 9.0, 18.5]), [(1, 0.0)]);
        // A file can count in two successive bursts' windows.
        assert_eq!(
            files(3, &[0.0, 1.0, 2.0, 11.5, 12.1, 12.2]),
            [(3, 0.0), (3, 11.5)]
        );
    }

    #[test]
    fn a_burst_escalates_tenfold() {
        let fast: Vec<f64> = (0..5_001).map(|i| f64::from(i) * 0.001).collect();
        assert_eq!(files(50, &fast), [(50, 0.0), (500, 0.0), (5_000, 0.0)]);
    }

    #[test]
    fn notes_count_distinct_folders_within_the_window_once() {
        let mut p = Process::default();
        let note = |p: &mut Process, dir: &str, m: i64| {
            p.note(dir.to_owned(), (m * MIN, m * MIN), 3, 10 * MIN)
        };
        assert_eq!(note(&mut p, "c:\\a", 0), None);
        assert_eq!(note(&mut p, "c:\\a", 1), None, "the same folder again");
        assert_eq!(note(&mut p, "c:\\b", 2), None);
        assert_eq!(note(&mut p, "c:\\c", 3), Some((3, MIN)));
        // Held: no second report while the window keeps holding.
        assert_eq!(note(&mut p, "c:\\d", 4), None);
        assert_eq!(p.notes.len(), 3, "capped at the threshold");
        // A folder leaving the window and coming back counts again.
        assert_eq!(note(&mut p, "c:\\a", 20), None);
        assert_eq!(note(&mut p, "c:\\b", 21), None);
        assert_eq!(note(&mut p, "c:\\c", 22), Some((3, 20 * MIN)));
    }

    #[test]
    fn only_edges_installer_writing_its_own_version_is_an_update() {
        const SETUP: &str = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\\
            {D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\EDGEMITMP_EF8C9.tmp\\setup.exe";
        const SYSTEM: &str = "NT AUTHORITY\\SYSTEM";
        const CORE: &str = "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72\\\
            VisualElements\\resources.officehub.pri";
        fn ok(image: &str, user: &str, target: &str) -> bool {
            edge_update(Some(image), Some(user), Some(target))
        }
        assert!(ok(SETUP, SYSTEM, CORE));
        let lower = SETUP.to_ascii_lowercase();
        assert!(ok(
            &lower,
            "nt authority\\system",
            "c:\\program files (x86)\\microsoft\\edge\\application\\1.2.3.4\\msedge.dll"
        ));
        // Another account, a missing field, or a lookalike installer.
        assert!(!ok(SETUP, "HOST\\admin", CORE));
        assert!(!edge_update(None, Some(SYSTEM), Some(CORE)));
        assert!(!edge_update(Some(SETUP), None, Some(CORE)));
        for image in [
            "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\staging\\worker.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\EDGEMITMP_EF8C9.tmp\\other.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{D39C659C-EE4F-43CE-BCF3-3C5CE582266}\\EDGEMITMP_EF8C9.tmp\\setup.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\EDGEMITMP_.tmp\\setup.exe",
            "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\{D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\x\\EDGEMITMP_EF8C9.tmp\\setup.exe",
            "C:\\Users\\x\\EdgeUpdate\\Install\\{D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\EDGEMITMP_EF8C9.tmp\\setup.exe",
        ] {
            assert!(!ok(image, SYSTEM, CORE), "{image}");
        }
        // Anywhere but below a version folder of Edge's own.
        for target in [
            "C:\\Users\\a\\Documents\\x.docx",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\x.pri",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402\\x.pri",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72\\..\\..\\..\\..\\Users\\x.docx",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72\\a/../../x.docx",
            "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72\\\\x.pri",
            "C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\1.2.3.4\\x.dll",
        ] {
            assert!(!ok(SETUP, SYSTEM, target), "{target}");
        }
    }

    #[test]
    fn only_firefox_below_a_profile_of_its_accounts_name_is_left_out() {
        const FF: &str = "C:\\Program Files\\Mozilla Firefox\\firefox.exe";
        const USER: &str = "CORP\\alice";
        const ROAMING: &str = "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\\
            x1.default-release\\datareporting\\glean\\db\\data.safe.tmp";
        fn ok(image: &str, user: &str, target: &str) -> bool {
            firefox_profile(Some(image), Some(user), Some(target))
        }
        assert!(ok(FF, USER, ROAMING));
        assert!(ok(
            &FF.to_ascii_uppercase(),
            "corp\\ALICE",
            "c:\\users\\Alice.Corp\\appdata\\local\\mozilla\\firefox\\profiles\\p\\cache2\\entries\\A1"
        ));
        assert!(!firefox_profile(None, Some(USER), Some(ROAMING)));
        assert!(!firefox_profile(Some(FF), None, Some(ROAMING)));
        assert!(!firefox_profile(Some(FF), Some(USER), None));
        for user in [
            "CORP\\bob",
            "alice",
            "\\alice",
            "CORP\\",
            "A\\CORP\\alice",
            "NT AUTHORITY\\SYSTEM",
        ] {
            assert!(!ok(FF, user, ROAMING), "{user}");
        }
        for image in [
            "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe",
            "C:\\Program Files\\Mozilla Firefox\\updater.exe",
            "C:\\Program Files\\Mozilla Firefox\\x\\firefox.exe",
            "C:\\Users\\alice\\AppData\\Local\\Mozilla Firefox\\firefox.exe",
            "D:\\Program Files\\Mozilla Firefox\\firefox.exe",
            "firefox.exe",
        ] {
            assert!(!ok(image, USER, ROAMING), "{image}");
        }
        for target in [
            "C:\\Users\\alice\\Documents\\x.docx",
            "C:\\Users\\alice.smith\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\x",
            "C:\\Users\\alice.corp.000\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\x",
            "C:\\Users\\bob\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\x",
            "C:\\Users\\alice\\AppData\\LocalLow\\Mozilla\\Firefox\\Profiles\\p\\x",
            "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\x",
            "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\profiles.ini",
            "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\..\\..\\x",
            "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\a/x",
            "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\",
            "D:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\p\\x",
        ] {
            assert!(!ok(FF, USER, target), "{target}");
        }
    }

    #[test]
    fn millisecond_times() {
        assert_eq!(
            millis("2025-01-01T00:00:01.2345678Z"),
            Some(1_735_689_601_234)
        );
        assert_eq!(format_millis(1_735_689_601_234), "2025-01-01T00:00:01.234Z");
        assert_eq!(millis("not a time"), None);
    }
}
