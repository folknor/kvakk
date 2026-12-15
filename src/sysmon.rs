//! kvakk#4: Sysmon process and file events from the web servers, the
//! sender's file-activity reports, and SQL Server stops
//! (`reference/protocol.md`, "Sysmon and services").
//!
//! The sender selects these events by the predicates the contract states;
//! kvakk does not judge them again (every one but a SQL Server stop is
//! critical whatever the predicate said). What kvakk decides here, once, at
//! commit, is each event's R5 threat, so a storm folds into meaningful
//! buckets. A file-activity report is the exception: its threat is built
//! from its own fields, so those are validated first and a malformed one
//! gets a bounded defect word instead of an arbitrary key.

use crate::{
    defect::{Defect, DefectReason},
    numbers,
    rules::Fields,
    time,
};

/// The non-empty final component of a Windows path, ASCII lowercased. The
/// recognized image names and extensions are ASCII; non-ASCII characters
/// stay as written so bucket keys do not depend on Unicode tables.
/// A path ending in a separator has no file name and must not make an empty
/// R5 bucket.
fn file_name(path: &str) -> Option<String> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    (!name.is_empty()).then(|| name.to_ascii_lowercase())
}

/// Sysmon 1: the image's file name, prefixed `w3wp.exe > ` when the parent
/// is IIS's worker. A renamed binary opens its own bucket; accepted.
pub(crate) fn process_threat(fields: Fields<'_>) -> Option<String> {
    let image = fields.first("Image").filter(|v| !v.is_empty())?;
    let Some(image) = file_name(image) else {
        return Some(Defect::prefixed_field("", "Image", DefectReason::Invalid).to_string());
    };
    match fields.first("ParentImage").and_then(file_name).as_deref() {
        Some("w3wp.exe") => Some(format!("w3wp.exe > {image}")),
        _ => Some(image),
    }
}

/// A process the config says is known to run on one host (a site's
/// scheduled job started from a web pool, say): a Sysmon 1 matching it is
/// counted, never alerted. Every field is required, and an event matches
/// only with each of `ParentImage`, `User`, `Image` and `CommandLine`
/// present exactly once: `ParentImage`'s final component equal to
/// `parent_name` ASCII case-insensitively (as [`process_threat`] reads the
/// parent, so any directory qualifies), the other three byte for byte. Any
/// other command line, account, image or parent stays critical.
#[derive(Clone)]
pub(crate) struct KnownProcess {
    /// ASCII lowercased.
    parent_name: String,
    user: String,
    image: String,
    command_line: String,
}

impl KnownProcess {
    /// Refuses an empty field, and a `parent_name` that is not a bare file
    /// name. The error names the field, never its value.
    pub(crate) fn new(
        parent_name: &str,
        user: String,
        image: String,
        command_line: String,
    ) -> Result<Self, &'static str> {
        if parent_name.is_empty() || parent_name.contains(['\\', '/']) {
            return Err("parent_name must be a file name, without a directory");
        }
        for (value, why) in [
            (&user, "user must not be empty"),
            (&image, "image must not be empty"),
            (&command_line, "command_line must not be empty"),
        ] {
            if value.is_empty() {
                return Err(why);
            }
        }
        Ok(Self {
            parent_name: parent_name.to_ascii_lowercase(),
            user,
            image,
            command_line,
        })
    }

    pub(crate) fn matches(&self, fields: Fields<'_>) -> bool {
        fields
            .one("ParentImage")
            .ok()
            .and_then(file_name)
            .is_some_and(|p| p == self.parent_name)
            && fields.one("User") == Ok(self.user.as_str())
            && fields.one("Image") == Ok(self.image.as_str())
            && fields.one("CommandLine") == Ok(self.command_line.as_str())
    }
}

/// Sysmon 11: the extension of the created file's name, lowercased, so
/// every `*.sorry` on a host is one bucket. A name without a dot is its own
/// threat.
pub(crate) fn file_threat(fields: Fields<'_>) -> Option<String> {
    let path = fields.first("TargetFilename").filter(|v| !v.is_empty())?;
    let Some(name) = file_name(path) else {
        return Some(
            Defect::prefixed_field("", "TargetFilename", DefectReason::Invalid).to_string(),
        );
    };
    Some(match name.rsplit_once('.') {
        Some((_, ext)) => format!(".{ext}"),
        None => name,
    })
}

/// System 7036: the service's display name as Windows wrote it.
pub(crate) fn service_threat(fields: Fields<'_>) -> Option<String> {
    fields
        .first("param1")
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
}

/// The first milestone of each report reason; later ones are ten times the
/// one before (`reference/protocol.md`, "Sysmon and services"). The sender
/// computes the same sequence; the contract is the only shared source.
const FILES: u64 = 500;
const NOTES: u64 = 20;

/// A `kvakk-sender` 3 report: `"<reason> <milestone> <guid>"`, so each
/// milestone of each process alerts once. A report kvakk cannot read gets
/// `burst <field> missing|repeated|invalid` instead, still critical.
pub(crate) fn burst_threat(fields: Fields<'_>) -> String {
    match burst(fields) {
        Ok(t) => t,
        Err(why) => why.to_string(),
    }
}

fn burst(fields: Fields<'_>) -> Result<String, Defect> {
    let one = |name: &'static str| {
        fields
            .one(name)
            .map_err(|reason| Defect::burst(name, reason))
    };
    let invalid = |name: &'static str| Defect::burst(name, DefectReason::Invalid);
    let reason = one("reason")?;
    let base = match reason {
        "files" => FILES,
        "notes" => NOTES,
        _ => return Err(invalid("reason")),
    };
    let guid = guid(one("ProcessGuid")?).ok_or_else(|| invalid("ProcessGuid"))?;
    let count = numbers::windows_decimal(one("count")?)
        .filter(|c| milestone(base, *c))
        .ok_or_else(|| invalid("count"))?;
    numbers::windows_decimal(one("record")?).ok_or_else(|| invalid("record"))?;
    time::parse(one("first")?).ok_or_else(|| invalid("first"))?;
    Ok(format!("{reason} {count} {guid}"))
}

fn milestone(base: u64, count: u64) -> bool {
    let mut m = base;
    loop {
        if m == count {
            return true;
        }
        match m.checked_mul(10) {
            Some(next) if next <= count => m = next,
            _ => return false,
        }
    }
}

/// A nonzero GUID, with or without braces, in its canonical lowercase
/// spelling. Its accepted syntax is ASCII hex, so this canonicalization uses
/// ASCII lowercasing and does not depend on Unicode tables. The all-zero GUID
/// identifies neither a process nor a subcategory.
pub(crate) fn guid(s: &str) -> Option<String> {
    let s = s
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(s);
    let shape = s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    let zero = s.bytes().all(|b| b == b'0' || b == b'-');
    (shape && !zero).then(|| s.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "{1A2B3C4D-0000-1111-2222-33334444AAAA}";

    fn report<'a>(reason: &'a str, count: &'a str) -> Vec<(&'a str, &'a str)> {
        vec![
            ("reason", reason),
            ("ProcessGuid", G),
            ("Image", "C:\\x.exe"),
            ("count", count),
            ("record", "77"),
            ("first", "2026-12-10T20:14:03Z"),
        ]
    }

    #[test]
    fn process_and_file_threats() {
        let f = [
            ("Image", "C:\\Windows\\System32\\CMD.EXE"),
            ("ParentImage", "c:\\windows\\system32\\inetsrv\\W3WP.exe"),
        ];
        assert_eq!(
            process_threat(Fields(&f)).as_deref(),
            Some("w3wp.exe > cmd.exe")
        );
        let f = [("Image", "C:\\Windows\\Microsoft.NET\\MSBuild.exe")];
        assert_eq!(process_threat(Fields(&f)).as_deref(), Some("msbuild.exe"));
        assert_eq!(process_threat(Fields(&[])), None);
        let f = [("Image", "C:\\Windows\\System32\\")];
        assert_eq!(
            process_threat(Fields(&f)).as_deref(),
            Some("defect: Image invalid")
        );
        let f = [("TargetFilename", "D:\\data\\a.mdf.SORRY")];
        assert_eq!(file_threat(Fields(&f)).as_deref(), Some(".sorry"));
        let f = [("TargetFilename", "D:\\data\\.sorry")];
        assert_eq!(file_threat(Fields(&f)).as_deref(), Some(".sorry"));
        let f = [("TargetFilename", "D:\\data\\NOTE")];
        assert_eq!(file_threat(Fields(&f)).as_deref(), Some("note"));
        let f = [("TargetFilename", "D:\\data\\")];
        assert_eq!(
            file_threat(Fields(&f)).as_deref(),
            Some("defect: TargetFilename invalid")
        );
    }

    #[test]
    fn reports_are_validated() {
        let g = "1a2b3c4d-0000-1111-2222-33334444aaaa";
        assert_eq!(
            burst_threat(Fields(&report("files", "500"))),
            format!("files 500 {g}")
        );
        assert_eq!(
            burst_threat(Fields(&report("files", "5000"))),
            format!("files 5000 {g}")
        );
        assert_eq!(
            burst_threat(Fields(&report("notes", "200"))),
            format!("notes 200 {g}")
        );
        assert_eq!(
            burst_threat(Fields(&report("notes", "20"))),
            format!("notes 20 {g}")
        );
        assert_eq!(
            burst_threat(Fields(&report("notes", "2"))),
            "burst count invalid"
        );
        assert_eq!(
            burst_threat(Fields(&report("files", "501"))),
            "burst count invalid"
        );
        assert_eq!(
            burst_threat(Fields(&report("files", "0500"))),
            "burst count invalid"
        );
        assert_eq!(
            burst_threat(Fields(&report("files", "20"))),
            "burst count invalid"
        );
        assert_eq!(
            burst_threat(Fields(&report("bytes", "500"))),
            "burst reason invalid"
        );
        let mut f = report("files", "500");
        f[1] = ("ProcessGuid", "{00000000-0000-0000-0000-000000000000}");
        assert_eq!(burst_threat(Fields(&f)), "burst ProcessGuid invalid");
        f.push(("reason", "files"));
        assert_eq!(burst_threat(Fields(&f)), "burst reason repeated");
        assert_eq!(
            burst_threat(Fields(&report("files", "500")[1..])),
            "burst reason missing"
        );
    }
}
