//! A record's rendered XML, read as the contract's "POST events" says: the
//! System values copied as the XML spells them, and `fields` as `[name,
//! value]` pairs in XML order, `""` for a `Data` without a name, every leaf
//! of `UserData` by element name. Repeated names stay repeated.
//!
//! Windows writes an event's text into that XML as it is, characters XML 1.0
//! does not allow included, and any program can put one in an event, such as
//! a control character in its command line. They are replaced before the XML
//! is parsed ([`visible`]), so such an event is read like any other
//! (kvakk#64).

use std::borrow::Cow;

use roxmltree::{Document, Node};
use serde::Serialize;

use crate::{
    error::{Error, Result},
    time,
    wire::channels,
};

const NS: &str = "http://schemas.microsoft.com/win/2004/08/events/event";

/// An event as it goes on the wire.
#[derive(Clone, Serialize)]
pub(crate) struct WireEvent {
    pub(crate) channel: Option<String>,
    pub(crate) provider: Option<String>,
    pub(crate) id: i64,
    pub(crate) record: u64,
    pub(crate) time: Option<String>,
    pub(crate) level: i64,
    pub(crate) fields: Vec<[String; 2]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) message: Option<String>,
}

impl WireEvent {
    /// An event the sender reports about itself (contract "Collection
    /// gaps"): channel and provider `kvakk-sender`, record 0, level 1.
    pub(crate) fn sender(id: i64, time: String, fields: Vec<[String; 2]>) -> Self {
        Self {
            channel: Some(channels::SENDER.to_owned()),
            provider: Some(channels::SENDER.to_owned()),
            id,
            record: 0,
            time: Some(time),
            level: 1,
            fields,
            message: None,
        }
    }
}

/// A `[name, value]` pair from two strings.
pub(crate) fn pair(name: &str, value: impl Into<String>) -> [String; 2] {
    [name.to_owned(), value.into()]
}

/// What capture reads out of one record's XML.
pub(crate) struct Parsed {
    pub(crate) channel: Option<String>,
    pub(crate) provider: Option<String>,
    pub(crate) id: i64,
    pub(crate) record: u64,
    pub(crate) time: Option<String>,
    pub(crate) level: i64,
    pub(crate) fields: Vec<[String; 2]>,
    /// `EventData/Binary`'s text, when there is one.
    pub(crate) binary: Option<String>,
    /// The System numbers the XML does not give, which are 0 above.
    absent: Vec<&'static str>,
}

/// UTF-16 as Windows returns it: without the NULs that end the buffer, and
/// with U+FFFD for an unpaired surrogate. A NUL before the end is text, and
/// stays: what follows it is not lost.
pub(crate) fn from_units(units: &[u16]) -> String {
    let end = units.iter().rposition(|u| *u != 0).map_or(0, |i| i + 1);
    String::from_utf16_lossy(&units[..end])
}

/// What stands for a character XML 1.0 does not allow: a control character's
/// picture (U+2407 for 0x07), U+FFFD for any other. None for one it allows.
/// Never a `\` or `/`, which would move a path's final component.
fn stand_in_for(code: u32) -> Option<char> {
    match code {
        0x09 | 0x0A | 0x0D => None,
        0..=0x1F => char::from_u32(0x2400 + code),
        0xD800..=0xDFFF | 0xFFFE | 0xFFFF => Some(char::REPLACEMENT_CHARACTER),
        _ => None,
    }
}

/// The text with every character XML 1.0 does not allow replaced.
pub(crate) fn visible(s: &str) -> Cow<'_, str> {
    if s.chars().all(|c| stand_in_for(u32::from(c)).is_none()) {
        return Cow::Borrowed(s);
    }
    s.chars()
        .map(|c| stand_in_for(u32::from(c)).unwrap_or(c))
        .collect::<String>()
        .into()
}

/// The code of the numeric character reference `s` starts with, and the
/// reference's length.
fn reference(s: &str) -> Option<(u32, usize)> {
    let body = s.strip_prefix("&#")?;
    // A sign, which from_str_radix would take, ends it too.
    let end = body.find(|c: char| !c.is_ascii_alphanumeric())?;
    if !body[end..].starts_with(';') {
        return None;
    }
    let digits = &body[..end];
    let (digits, radix) = digits
        .strip_prefix('x')
        .map_or((digits, 10), |hex| (hex, 16));
    let code = u32::from_str_radix(digits, radix).ok()?;
    Some((code, "&#;".len() + end))
}

/// An event's XML as a parser takes it: [`visible`], and the same for
/// references to such characters.
fn clean(xml: &str) -> Cow<'_, str> {
    let xml = visible(xml);
    if !xml.contains("&#") {
        return xml;
    }
    let mut out = String::with_capacity(xml.len());
    let mut rest: &str = &xml;
    while let Some(at) = rest.find("&#") {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let fixed = reference(rest).and_then(|(code, len)| Some((stand_in_for(code)?, len)));
        let taken = if let Some((c, len)) = fixed {
            out.push(c);
            len
        } else {
            out.push_str("&#");
            "&#".len()
        };
        rest = &rest[taken..];
    }
    out.push_str(rest);
    out.into()
}

/// `System/TimeCreated/@SystemTime` as the XML spells it, found without
/// parsing, so a record whose XML does not parse still has its time. `System`
/// comes first and Windows escapes `<` in text, so no event's text can stand
/// for it.
pub(crate) fn time_of(xml: &str) -> Option<&str> {
    let (_, rest) = xml.split_once("<TimeCreated")?;
    let (tag, _) = rest.split_once('>')?;
    let (_, value) = tag.split_once("SystemTime")?;
    let value = value.trim_start().strip_prefix('=')?.trim_start();
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let (time, _) = value[1..].split_once(quote)?;
    Some(time)
}

fn child<'a>(n: Node<'a, 'a>, name: &str) -> Option<Node<'a, 'a>> {
    n.children().find(|c| {
        c.is_element() && c.tag_name().name() == name && c.tag_name().namespace() == Some(NS)
    })
}

/// Every descendant text node, in document order: what .NET's InnerText is.
fn inner_text(n: Node<'_, '_>) -> String {
    n.descendants()
        .filter(Node::is_text)
        .filter_map(|d| d.text())
        .collect()
}

/// A System value as a number; absent or empty is 0 and noted in `absent`.
fn number<T: std::str::FromStr + Default>(
    system: Node<'_, '_>,
    name: &'static str,
    absent: &mut Vec<&'static str>,
) -> Result<T> {
    let text = child(system, name).map(inner_text).unwrap_or_default();
    let t = text.trim();
    if t.is_empty() {
        absent.push(name);
        return Ok(T::default());
    }
    t.parse()
        .map_err(|_| Error::new(format!("event XML: {name} is not a number: {t}")))
}

impl Parsed {
    pub(crate) fn new(xml: &str) -> Result<Self> {
        let xml = clean(xml);
        let doc = Document::parse(&xml).map_err(|e| Error::new(format!("event XML: {e}")))?;
        let root = doc.root_element();
        let system = (root.tag_name().name() == "Event" && root.tag_name().namespace() == Some(NS))
            .then(|| child(root, "System"))
            .flatten()
            .ok_or_else(|| Error::new("event XML has no Event/System"))?;
        let event_data = child(root, "EventData");
        let mut absent = Vec::new();
        Ok(Self {
            channel: child(system, "Channel").map(inner_text),
            provider: child(system, "Provider")
                .and_then(|p| p.attribute("Name"))
                .map(str::to_owned),
            id: number(system, "EventID", &mut absent)?,
            record: number(system, "EventRecordID", &mut absent)?,
            time: child(system, "TimeCreated")
                .and_then(|t| t.attribute("SystemTime"))
                .map(str::to_owned),
            level: number(system, "Level", &mut absent)?,
            fields: fields(root, event_data),
            binary: event_data.and_then(|d| child(d, "Binary")).map(inner_text),
            absent,
        })
    }

    /// The record number, if the XML gives one.
    pub(crate) fn number(&self) -> Option<u64> {
        (!self.absent.contains(&"EventRecordID")).then_some(self.record)
    }

    /// The event ID, an error when the XML does not give one.
    pub(crate) fn event_id(&self) -> Result<u32> {
        if self.absent.contains(&"EventID") {
            return Err(Error::new("event XML has no EventID"));
        }
        u32::try_from(self.id)
            .map_err(|_| Error::new(format!("event XML: EventID is not an ID: {}", self.id)))
    }

    /// An error when a System value an event is sent with is missing or
    /// malformed: kvakk refuses such an event.
    pub(crate) fn whole(&self) -> Result<()> {
        let given = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.trim().is_empty());
        let missing = self.absent.first().copied().or_else(|| {
            [
                ("Channel", &self.channel),
                ("Provider/@Name", &self.provider),
                ("TimeCreated/@SystemTime", &self.time),
            ]
            .into_iter()
            .find(|(_, v)| !given(v))
            .map(|(name, _)| name)
        });
        if let Some(name) = missing {
            return Err(Error::new(format!("event XML has no {name}")));
        }
        if self.id < 0 || self.level < 0 {
            return Err(Error::new("event XML: a negative EventID or Level"));
        }
        let time = self.time.as_deref().unwrap_or_default();
        if time::parse_rfc3339(time).is_none() {
            return Err(Error::new(format!(
                "event XML: SystemTime is not a time: {time}"
            )));
        }
        Ok(())
    }

    /// The first value of a field named `name`, compared ordinally.
    pub(crate) fn first(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|[n, _]| n == name)
            .map(|[_, v]| v.as_str())
    }

    /// The value of the field named `name` when it occurs exactly once.
    pub(crate) fn one(&self, name: &str) -> Option<&str> {
        let mut it = self.fields.iter().filter(|[n, _]| n == name);
        match (it.next(), it.next()) {
            (Some([_, v]), None) => Some(v.as_str()),
            _ => None,
        }
    }

    /// Into its wire form, with the message Windows rendered, if any.
    pub(crate) fn into_wire(self, message: Option<String>) -> WireEvent {
        WireEvent {
            channel: self.channel,
            provider: self.provider,
            id: self.id,
            record: self.record,
            time: self.time,
            level: self.level,
            fields: self.fields,
            message: message
                .filter(|m| !m.is_empty())
                .map(|m| visible(&m).into_owned()),
        }
    }
}

fn fields(root: Node<'_, '_>, event_data: Option<Node<'_, '_>>) -> Vec<[String; 2]> {
    if let Some(ed) = event_data {
        return ed
            .children()
            .filter(|d| d.is_element() && d.tag_name().name().eq_ignore_ascii_case("Data"))
            .map(|d| {
                [
                    d.attribute("Name").unwrap_or_default().to_owned(),
                    inner_text(d),
                ]
            })
            .collect();
    }
    let Some(ud) = child(root, "UserData") else {
        return Vec::new();
    };
    ud.descendants()
        .skip(1)
        .filter(|n| n.is_element() && !n.children().any(|c| c.is_element()))
        .map(|n| [n.tag_name().name().to_owned(), inner_text(n)])
        .collect()
}

/// Why a System 7036's `Binary` could not be read (contract "Sysmon and
/// services").
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unreadable {
    /// No `Binary`, or an empty one.
    Missing,
    Undecodable,
}

impl Unreadable {
    pub(crate) const fn wire(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Undecodable => "undecodable",
        }
    }
}

/// System 7036's `EventData/Binary`, hex-decoded as UTF-16LE up to the
/// first NUL. Only the code units before it count, whatever follows; they
/// are decoded strictly, so an unpaired surrogate, or an odd byte left
/// over with no NUL, cannot be decoded.
pub(crate) fn decode_7036(binary: Option<&str>) -> std::result::Result<String, Unreadable> {
    let hex = binary.map(str::trim).unwrap_or_default();
    if hex.is_empty() {
        return Err(Unreadable::Missing);
    }
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Unreadable::Undecodable);
    }
    let bytes: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .filter_map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect();
    let units: Vec<u16> = bytes
        .chunks(2)
        .map_while(|c| match c {
            [lo, hi] => Some(u16::from_le_bytes([*lo, *hi])),
            _ => None,
        })
        .take_while(|u| *u != 0)
        .collect();
    let ended = units.len() * 2 < bytes.len().saturating_sub(1);
    if !ended && !bytes.len().is_multiple_of(2) {
        return Err(Unreadable::Undecodable);
    }
    String::from_utf16(&units).map_err(|_| Unreadable::Undecodable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16hex(s: &str) -> String {
        let mut out = String::new();
        for u in s.encode_utf16().chain([0]) {
            for b in u.to_le_bytes() {
                out.push_str(&format!("{b:02X}"));
            }
        }
        out
    }

    #[test]
    fn reads_system_and_fields_in_order() {
        let xml = format!(
            r#"<Event xmlns="{NS}"><System><Provider Name="P"/><EventID Qualifiers="1">1102</EventID><Level>4</Level><TimeCreated SystemTime="2025-01-01T00:00:10.1234567Z"/><EventRecordID>10</EventRecordID><Channel>Security</Channel></System><EventData><Data>unnamed</Data><Data Name="x">1</Data><Data Name="x"> </Data><Binary>00</Binary></EventData></Event>"#
        );
        let p = Parsed::new(&xml).ok();
        let p = p.as_ref();
        assert_eq!(p.map(|p| p.id), Some(1102));
        assert_eq!(p.map(|p| p.record), Some(10));
        assert_eq!(p.and_then(|p| p.provider.as_deref()), Some("P"));
        assert_eq!(
            p.and_then(|p| p.time.as_deref()),
            Some("2025-01-01T00:00:10.1234567Z")
        );
        assert_eq!(
            p.map(|p| p.fields.clone()),
            Some(vec![pair("", "unnamed"), pair("x", "1"), pair("x", " ")])
        );
        assert_eq!(p.and_then(|p| p.first("x")), Some("1"));
        assert_eq!(p.and_then(|p| p.binary.as_deref()), Some("00"));
    }

    #[test]
    fn characters_xml_does_not_allow_are_replaced() {
        assert_eq!(visible("a\tb\r\n\u{7f}\u{85}"), "a\tb\r\n\u{7f}\u{85}");
        assert_eq!(
            visible("\0\u{7}\u{1f}\u{fffe}\u{ffff}"),
            "\u{2400}\u{2407}\u{241f}\u{fffd}\u{fffd}"
        );
        for (raw, want) in [
            ("&#7;&#x07;&#x1F;", "\u{2407}\u{2407}\u{241f}"),
            ("&#xD800;&#xdfff;&#65535;", "\u{fffd}\u{fffd}\u{fffd}"),
            ("&#9;&#x41;&amp;#7;", "&#9;&#x41;&amp;#7;"),
            ("&#X7;&#+7;&#;&#7", "&#X7;&#+7;&#;&#7"),
            ("&#x110000;&#99999999999;", "&#x110000;&#99999999999;"),
        ] {
            assert_eq!(clean(raw), want, "{raw}");
        }
    }

    #[test]
    fn units_keep_a_nul_inside_and_an_unpaired_surrogate() {
        assert_eq!(from_units(&[0x61, 0, 0xD800, 0x62, 0, 0]), "a\0\u{fffd}b");
        assert_eq!(from_units(&[0, 0]), "");
    }

    #[test]
    fn a_time_needs_no_parse() {
        for (xml, want) in [
            ("<a><TimeCreated SystemTime='t1'/>\u{7}", Some("t1")),
            ("<TimeCreated  SystemTime = \"t2\" /><", Some("t2")),
            ("<TimeCreated/><x SystemTime='t'/>", None),
            ("<TimeCreated SystemTime='t", None),
            ("", None),
        ] {
            assert_eq!(time_of(xml), want, "{xml}");
        }
    }

    #[test]
    fn user_data_leaves_by_element_name() {
        let xml = format!(
            r#"<Event xmlns="{NS}"><System><EventID>104</EventID></System><UserData><L xmlns="urn:x"><Channel>Security</Channel><Who><Name>a</Name></Who></L></UserData></Event>"#
        );
        let p = Parsed::new(&xml).ok();
        assert_eq!(
            p.map(|p| p.fields),
            Some(vec![pair("Channel", "Security"), pair("Name", "a")])
        );
    }

    #[test]
    fn decodes_7036_binaries() {
        assert_eq!(
            decode_7036(Some(&utf16hex("MSSQL$INST/1"))),
            Ok("MSSQL$INST/1".to_owned())
        );
        assert_eq!(decode_7036(Some("4100420000004300")), Ok("AB".to_owned()));
        assert_eq!(decode_7036(None), Err(Unreadable::Missing));
        assert_eq!(decode_7036(Some("  ")), Err(Unreadable::Missing));
        assert_eq!(decode_7036(Some("ABC")), Err(Unreadable::Undecodable));
        assert_eq!(decode_7036(Some("zz")), Err(Unreadable::Undecodable));
        assert_eq!(decode_7036(Some("410042")), Err(Unreadable::Undecodable));
        assert_eq!(decode_7036(Some("00D8")), Err(Unreadable::Undecodable));
    }
}
