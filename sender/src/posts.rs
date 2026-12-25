//! Building posts and queueing them (contract "The envelope", "POST
//! events", "What the sender owes"). A queued post is sent later byte for
//! byte, so its bytes are fixed here, once.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use crate::{
    error::{Error, Result},
    event::WireEvent,
    files,
    log::log,
    root::Root,
    tailnet::Host,
    time,
    wire::EVENTS_MAX,
};

/// The reporter's name, in every post's `sender` and the heartbeat's
/// `version`.
pub(crate) const REPORTER: &str = "kvakk-sender";
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Posts are kept to this many bytes, whole body: the contract asks
/// clients to stay within 512 KiB.
const POST_MAX: usize = 512 * 1024;
/// How long a run waits for queue.lock.
const QUEUE_LOCK_WAIT: Duration = Duration::from_secs(30);

/// `<name> <version>`, the envelope's `sender`.
pub(crate) fn sender() -> String {
    format!("{REPORTER} {VERSION}")
}

#[derive(Serialize)]
pub(crate) struct Envelope {
    pub(crate) id: String,
    pub(crate) host: String,
    pub(crate) sent: String,
    pub(crate) sender: String,
}

impl Envelope {
    pub(crate) fn new(host: &str) -> Result<Self> {
        Ok(Self {
            id: crate::entropy::guid()?,
            host: host.to_owned(),
            sent: time::format_utc(time::now()),
            sender: sender(),
        })
    }
}

/// An events post for `host` from events already serialised: the
/// envelope's JSON with `"events":[...]` spliced in, so each event is
/// serialised once. `boot` is the host's last boot when the events were read
/// ([`crate::boot`]). Returns the post's id and its bytes.
pub(crate) fn event_post<S: AsRef<str>>(
    host: &str,
    boot: Option<&str>,
    events: &[S],
) -> Result<(String, Vec<u8>)> {
    let env = Envelope::new(host)?;
    let mut text = serde_json::to_string(&env)?;
    text.pop();
    if let Some(boot) = boot {
        text.push_str(",\"boot\":");
        text.push_str(&serde_json::to_string(boot)?);
    }
    text.push_str(",\"events\":[");
    for (i, e) in events.iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        text.push_str(e.as_ref());
    }
    text.push_str("]}");
    Ok((env.id, text.into_bytes()))
}

/// A queue file's name: its number, kind and id.
pub(crate) fn queue_name(n: u64, kind: &str, id: &str) -> String {
    format!("{n:012}-{kind}-{id}.json")
}

/// Takes queue.lock.
pub(crate) fn queue_lock(root: &Root) -> Result<files::Lock> {
    files::lock(&root.queue_lock(), QUEUE_LOCK_WAIT)?
        .ok_or_else(|| Error::new("queue.lock not available in 30 s"))
}

/// Puts a post in the queue under the next number. Built, numbered and
/// published under queue.lock, so a higher number never shows before a lower
/// one and the host is the one of that moment ([`Host::name`]); a counter, not
/// the clock, which can be set back. `build` gives the post's id and bytes.
pub(crate) fn enqueue(
    root: &Root,
    kind: &str,
    build: impl FnOnce(&files::Lock) -> Result<(String, Vec<u8>)>,
) -> Result<PathBuf> {
    let lock = queue_lock(root)?;
    let (id, bytes) = build(&lock)?;
    let counter = root.file("queue.counter");
    let last = match std::fs::read(&counter) {
        Ok(bytes) => files::text(bytes)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or_else(|| Error::new("queue.counter is not a number"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let n = last + 1;
    files::write_durable(&counter, n.to_string().as_bytes())?;
    let path = root.queue().join(queue_name(n, kind, &id));
    files::write_durable(&path, &bytes)?;
    drop(lock);
    Ok(path)
}

/// Queues events as posts within the event count and the whole-body byte
/// limit. An event too big alone loses its optional `message`; if still too
/// big it goes straight to rejected\ (counted in heartbeats, so kvakk
/// alerts), never left to block the queue. Each file queued is added to `paths`
/// at once, so one that fails takes none before it along.
pub(crate) fn queue_events(
    root: &Root,
    host: &Host,
    events: Vec<WireEvent>,
    paths: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut batch: Vec<String> = Vec::new();
    // GUIDs and sent have fixed widths. Measure the boot and the longest the
    // host can be once, and use that boot throughout this capture slice.
    let boot = crate::boot::time();
    let boot = boot.as_deref();
    let overhead = event_post::<String>(&host.longest(), boot, &[])?.1.len();
    let mut size = overhead;
    for mut e in events {
        let mut j = serde_json::to_string(&e)?;
        if j.len() + overhead > POST_MAX && e.message.is_some() {
            e.message = None;
            j = serde_json::to_string(&e)?;
        }
        let b = j.len();
        if b + overhead > POST_MAX {
            let (id, bytes) = event_post(&host.now(root)?, boot, &[j])?;
            files::write_durable(&root.rejected().join(queue_name(0, "events", &id)), &bytes)?;
            let ch = e.channel.as_deref().unwrap_or_default();
            log!(
                "event {ch}/{} too large ({b} bytes): to rejected\\",
                e.record
            );
            continue;
        }
        if !batch.is_empty() && (batch.len() >= EVENTS_MAX || size + 1 + b > POST_MAX) {
            paths.push(flush(root, host, boot, &mut batch)?);
            size = overhead;
        }
        size += usize::from(!batch.is_empty()) + b;
        batch.push(j);
    }
    if !batch.is_empty() {
        paths.push(flush(root, host, boot, &mut batch)?);
    }
    Ok(())
}

fn flush(root: &Root, host: &Host, boot: Option<&str>, batch: &mut Vec<String>) -> Result<PathBuf> {
    let events = std::mem::take(batch);
    enqueue(root, "events", |held| {
        event_post(&host.name(held)?, boot, &events)
    })
}

/// The host a post names, `None` when it names none that can be read.
pub(crate) fn host_of(bytes: &[u8]) -> Option<String> {
    #[derive(Deserialize)]
    struct Named {
        host: String,
    }
    serde_json::from_slice::<Named>(bytes).ok().map(|n| n.host)
}

/// A post in the queue.
pub(crate) struct Queued {
    pub(crate) path: PathBuf,
    /// An events post no run has tried yet. A heartbeat is queued only once
    /// its first try has failed, so it is never new.
    pub(crate) new: bool,
}

/// What the queue folder holds.
pub(crate) struct Queue {
    /// Oldest first.
    pub(crate) posts: Vec<Queued>,
    /// `*.json` files that are none of the sender's.
    pub(crate) unexpected: Vec<PathBuf>,
}

/// The empty file beside a queued events post that says that a try of it
/// failed. A file of its own and not part of the post's name, which an older
/// sender would then not know and leave in the queue for good.
pub(crate) fn tried_mark(post: &Path) -> PathBuf {
    post.with_extension("tried")
}

/// Lists the queue. A mark whose post is gone, as after an older sender sent
/// it, is deleted.
pub(crate) fn queued(dir: &Path) -> Result<Queue> {
    let (mut unexpected, mut tried) = (Vec::new(), HashSet::new());
    let mut posts = files::json_files(dir)?;
    posts.retain(|path| {
        let ours = parse_name(path).is_some();
        if !ours {
            unexpected.push(path.clone());
        }
        ours
    });
    // After the posts: a mark made meanwhile is seen, and one of a post that is
    // not in the list is no use to it.
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "tried") && entry.file_type()?.is_file() {
            tried.insert(path);
        }
    }
    let posts = posts
        .into_iter()
        .map(|path| Queued {
            new: !tried.remove(&tried_mark(&path))
                && matches!(parse_name(&path), Some(("events", _))),
            path,
        })
        .collect();
    for mark in tried {
        // Its post may have come after the list was made, so it is asked for.
        let post = mark.with_extension("json");
        if parse_name(&post).is_some() && matches!(post.try_exists(), Ok(false)) {
            std::fs::remove_file(&mark).ok();
        }
    }
    Ok(Queue { posts, unexpected })
}

/// A queue or rejected file's kind and id from its name, if it is one of
/// the sender's.
pub(crate) fn parse_name(path: &Path) -> Option<(&'static str, String)> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_suffix(".json")?;
    let (number, rest) = rest.split_at_checked(12)?;
    let rest = rest.strip_prefix('-')?;
    if !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (kind, id) = if let Some(id) = rest.strip_prefix("events-") {
        ("events", id)
    } else {
        ("heartbeat", rest.strip_prefix("heartbeat-")?)
    };
    ((1..=64).contains(&id.len()) && id.bytes().all(crate::wire::is_base64url_byte))
        .then(|| (kind, id.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_names_round_trip() {
        let n = queue_name(42, "events", "ab-c_1");
        assert_eq!(n, "000000000042-events-ab-c_1.json");
        assert_eq!(
            parse_name(Path::new(&n)),
            Some(("events", "ab-c_1".to_owned()))
        );
        for bad in [
            "000000000042-linux-x.json",
            "42-events-x.json",
            "000000000042-events-.json",
            "000000000042-events-a.b.json",
            "000000000042-heartbeat-x.json.tmp",
        ] {
            assert_eq!(parse_name(Path::new(bad)), None, "{bad}");
        }
    }

    #[test]
    fn event_post_splices_events_into_the_envelope() {
        let events = ["{\"a\":1}", "{\"b\":2}"];
        let (id, bytes) = event_post("h", Some("t"), &events).unwrap_or_default();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(v["id"], id.as_str());
        assert_eq!(v["host"], "h");
        assert_eq!(v["boot"], "t");
        assert_eq!(v["events"], serde_json::json!([{"a": 1}, {"b": 2}]));
    }
}
