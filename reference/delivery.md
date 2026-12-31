# Delivery: alerts and the daily digest

How kvakk gets alerts to the owner's phone and keeps the daily digest for
`kvakk --history` (R1, R6 in `requirements.md`). kvakk is its own ntfy server: the official ntfy app on
Android subscribes to it directly, and no other service carries the alerts.
`protocol.md` is the senders' contract; this is the subscriber's.

## Subscribing

One topic, `alerts`, on kvakk's domain. In the app: add a subscription to
`https://<kvakk domain>/alerts` with a user whose password is the ntfy
token from kvakk's config (the user name is ignored). The token may also
be sent as `Authorization: Bearer`. It can read and nothing else; on any
other path it is refused with 403 and alerts, as a host token is on these.
The journal stores the URI path without the query string, and the opening
alert shows the path. Repeat counts are grouped by token principal across
paths.
These paths are every request the official app makes for this one
subscription; it probes no `/v1/` path, so the refusal fires only when the
token is used for something else (a publish from the app, a second topic
on this domain, which the app joins into one stream).

| Path (`GET` only) | What |
|---|---|
| `/alerts/json` | Newline-delimited JSON: an `open` event, then messages, a `keepalive` after 45 seconds without handing off a line, ending after 10 minutes. With `poll=1`, the retained messages at once |
| `/alerts/ws` | The same as WebSocket text frames, the app's default connection |
| `/alerts/auth` | `{"success":true}`, the app's credential check |

`since` is a message id, `all`, `none` or Unix seconds. kvakk departs from
ntfy in one place: `none`, like no `since` at all, replays everything
retained, because the app sends `none` on a live reconnect when it has not
saved an id yet. The app drops a message whose id it still holds, so
replaying more than it needs costs bandwidth, not a second notification.

There are eight subscription slots shared by JSON and WebSocket streams.
When all are occupied, a new stream replaces the oldest. Polls take no
slot, and WebSockets take one after the upgrade. Each stream reads the
shared log at its own position. A WebSocket takes its next line when the
last is written. A JSON stream takes them through a capacity-one handoff
to the connection. Replacement drops a WebSocket or ends a JSON feed, whose
body can still have buffered data to send.

A live JSON stream keeps its HTTP connection open, so live JSON streams
are also capped at sixteen open at once, apart from the server's general
connection limit: eight in slots, with room for eight replaced ones whose
bodies are still closing. Past the cap a new live JSON request is answered
503 before it takes a slot, so it never replaces a live subscriber; the
app retries. Polls and WebSockets do not count against it.

WebSocket streams send a ping every 30 seconds and end when the oldest one
unanswered has waited 2 minutes for a pong, to it or to a later one. The
wait begins when the ping is written. kvakk reads what the app sends during
a write too, so a pong in time counts however slow the write is. One write in
progress can delay a ping, never two: a due ping goes before the next
line. A missed
pong ends the stream and gives its slot back without touching health by
itself: a phone that lost its network is routine, and a message it did not
confirm keeps waiting ("Health"). A phone gone without a word so keeps its
slot for up to about two and a half minutes after its last pong, and longer
by the write in progress when the next ping is due and by that ping's own,
each with a deadline of 60 seconds. The
time without a subscriber counts from there. A JSON stream cannot be
probed that way, since Caddy and TCP can
keep taking writes after the phone is gone, so kvakk ends every JSON
stream after 10 minutes; the app reconnects with its saved id and the
margin above replays what it might have missed. A vanished phone's JSON
stream therefore holds its slot, and counts as subscribed, for at most
10 minutes, unless a close or a stalled handoff ends it sooner. Its
connection can outlast the slot, but a line the reader does not take within
120 seconds ends that too.

The journal identifies each live stream by route and a process-local id,
and records its initial publication position and why it ended. Each advance
logs the last publication position handed on, once per JSON publication or
per WebSocket pong covering new publications. End reasons
include replacement, connection close, shutdown, JSON lifetime, missed
pong and delivery timeouts. Lag records the skipped message count and
where the stream resumes. The publication log's stderr copy also reports
how many messages it skipped if it fell behind. WebSocket receive and send
errors are logged with their underlying transport error. A
connection that fails before its 101 is out is only counted, with the other
HTTP failures.

On shutdown the JSON feed stops producing lines. The HTTP server drops
connections still carrying a live JSON response, even if a write is
stalled. A JSON response whose body finished before the server handles
the stop can end cleanly. WebSockets drop without a close handshake
when they see the stop, and process exit closes any still open.

### When the app stays away

The official Android app (read at 1.25.2 and 1.26.0) can stay without a
stream for an hour or more while it runs, with unrestricted battery use too
(kvakk#65), and kvakk can neither wake it nor see why it is away:

- When its connection breaks it sets an alarm for the reconnect, 5 seconds
  to 2 minutes ahead, with Android's `setExact`. Android holds such an alarm
  back while the phone dozes, until a maintenance window or until someone
  uses the phone (ntfy issue 1634).
- It takes no notice of a WebSocket Close: it neither answers nor
  reconnects, and stays "connected" until a ping of its own fails, which
  takes minutes of the phone being awake, and then the alarm above. A
  dropped connection it notices at once. So on shutdown,
  replacement, a missed pong or a missed write deadline kvakk drops the
  connection without a Close. Its WebSocket library does try to answer a
  Close it gets, and to send one to a peer that breaks the protocol or
  leaves a frame unfinished for a minute; the connection is dropped after
  either.
  Caddy sends one to every WebSocket whenever it loads its config again.
- It counts a broken connection as no error and shows nothing. Its own
  "connection lost" notification comes only with other errors.

So a stream is best not ended at all: that is why a late pong is given 2
minutes, and why the proxy in front should not be reloaded without need.
Opening the app can be enough to bring it back; after a Close it took
restarting the subscription in the app. The owner learns of it by the watcher's
mail ("Health").

## Messages

Every committed record that alerts becomes one or more messages. Its alerts
are grouped by the host they are about, in the order they first appear,
and cut into messages of at most eight; a message's tag is its worst
alert's (critical `rotating_light`, warning `warning`, "back"
`white_check_mark`) and its priority the highest of its alerts' own:
critical 5, warning 4, notice and "back" 3, a critical's R5 summary 4 and
any other 2, at which the app makes no sound: it adds a count to an alert
sent up to a window earlier (`requirements.md`, point 5, says why a
critical's still sounds). A summary grouped with a louder alert sounds with
it. Priority is rendering, not
stored, so replay and `--history` give older summaries the same priority.
A summary says how many more came in the window and when kvakk received the
last of them, by its own clock and to the minute (`1 more in the window (60
minutes), last received 2026-12-30 09:33 UTC: ...`): not when it happened,
since a sender can have kept it queued. One stored before kvakk kept that
time does not give it.
A logon (`protocol.md`, "Logons") is
the exception: each is a message of its own at priority 3 with `key`,
never grouped, so every logon is a notification, except that R5 folds the
repeats of one a program asked for into a summary, grouped like any
other. Within a record, all standalone logons come first, in record order,
even if a grouped alert appeared earlier. Each message counts against the
retention's limit. Which alerts share a message is
fixed by those counts and the stored decisions alone, never by how long
the text is, so a later kvakk that words an alert differently publishes it
under the same id. Within one message, alerts whose lines are identical
(same severity, same text, compared before any cut) share one line ending
in how many they are (` (2x)`), at the first one's place: Windows can log
two events for one change whose lines read the same. Only lines within a
message merge, never across messages or posts, and merging changes no
message's alerts or id. The messages a stored record makes, their order,
their ids and which alerts each holds are therefore fixed for good: claims
(`protocol.md`, "Claims") name them long after. A change of that grouping
applies to records stored after it and leaves earlier ones theirs. A post
that ends held SQL Server stops (`protocol.md`, "Sysmon and services") or
held firewall rule deletes (`protocol.md`, "Security settings") makes
their warnings in its own record, ahead of its other alerts; in older stores
such a warning is a record, and so a message, of its own.

A message's title is the host's name and its worst severity
(`server-01: critical`), or for a logon `server-01: logon`. Each alert is one
line saying what happened in plain words; the post's route and id, the event's
channel and
number, and its R5 threat stay in the store, where the post is found by
host and time (an event's own fields still show, and an unrecognised
event names its channel and number). A line starts with its severity
(`critical: `) only in a message that mixes severities. A post that is
refused or breaks the contract still names its route (`/v1/events: ...`).

A machine's note (`protocol.md`, "Machines and notes") is a message of its
own too, never grouped: titled `note from <name>` or `note from <name>:
<title>`, its message the note's as written, with `robot` and the
priority the note asked for, all four as stored with the note. Its id is
derived as below, with the machine in place of the host, in a namespace no
group shares. Notes
count against the retention's message limit like any other message.

A collection gap that pages after its grace includes the opening report's
error when present, escaped and cut like other alert values. Previously
stored pages without an error keep their original wording on replay.

Each value an alert shows is cut to 200 characters, except where
`protocol.md` says otherwise (a 5007's setting, a logon's values and a
firewall rule's, at 80). Linux events show the first 200 characters of
the device, pool, vdev path and state. In alerts, summaries and digest
lines, kvakk escapes each deceptive character, one that would let a value
read as another: a control or line-separating character, any whitespace
but the plain space, and what Unicode shows as nothing or uses to turn text
around, such as U+202E, shown as `\u{202e}`, and zero-width characters.
Letters of every script show as written, so look-alike letters, and the
reordering right-to-left letters bring by themselves, are not marked. A
value shown in quotes and cut at 200 also has its quotes, backslashes and
combining marks escaped. The cuts count a value's own characters, before escaping. Only
the text is escaped: what is stored, matched and used as an R5 key is the
value as sent. A note is not a value here, and is published as
written. An alert or digest line longer than 16 KiB of UTF-8 as rendered
is cut at a character boundary. The shortened text ends in ` [alert cut at 16 KiB]`.
Any repetition count follows that marker and fits within the same 16 KiB.
The alert stays in its message under the same id, and its R5 key was decided
from the whole event. Eight alerts at that bound, JSON-escaped, still fit
one poll's 1 MiB, so a poll always moves past every message.

A message id is 12 base62 characters of SHA-256 over the store's
publication identity (16 random bytes stored once in the store), the
record's sequence number, the host and the part's index (for a logon, the host and the event's place in
its post, in a namespace no group shares). Ids therefore
repeat exactly when the same record is published again, and a new store
reuses one only by chance (71 bits). A store restored from a backup and
then written to again can reuse ids the phone has seen, and those messages
would be dropped by the app; that is accepted. If two retained messages
share an id after applying the time and count limits of an append, kvakk
keeps both, finds the later one by that id, and reports the collision in
its health until restart. The publication logger writes both messages'
subjects, record sequence numbers and part indices outside the store
writer. It accepts up to 64 pending collision diagnostics, including
ones from startup replay, and logs a count if further diagnostics were
skipped. The health warning stays even after either message expires: the
phone may already have dropped one, and kvakk cannot recover it under a
distinct id. Restart resets the warning; if replay retains both colliding
messages, kvakk detects and reports the collision again.

## Replay

A payload's format is named by the version byte `record.rs` writes first in
it. kvakk writes format 11, or 12 for a post that ended held SQL Server
stops or firewall rule deletes, which adds them, and also reads format 10. Every stored tag namespace
reserves code 0. On startup a complete frame with any other format byte makes kvakk refuse to start and report the
frame's file offset. Replay uses the dedup decisions stored in each frame.
Each frame must have one mark per distinct R5 key determined by its
record and the holds it ended. The subject, stored verdicts and findings, and their code
semantics determine those keys. Replay retains the stored window deadlines and classification.
Whether a heartbeat became current, its findings and a queue it found back
at zero are stored decisions too, never decided again. An older kvakk
could make a heartbeat current again that `protocol.md` "POST heartbeat"
retires for good, and so store the next fresh one as not current, or compare a queue
with the retired one's. Those records and their digests stay as stored, and
after replay such a host can have no current state until its next fresh
heartbeat.
A keyed alert appears only when its frame opened that key's window, and
only the first occurrence of the key in the frame appears.

kvakk keeps no delivery cursor; the phone's `since=<id>` is the cursor.
Messages stay for replay for 7 days, at most 10,000 of them, the oldest
by sequence leaving first when there are more. Both are the defaults of
the receiver config's optional `[outbox]` table: `retain_days`, 1 to 90,
and `cap`, 1,000 to 50,000 messages, validated at startup and applied
from the next start on. The cap is what bounds the log's memory: a
message usually takes a few KiB with its rendered line, but one at the
alert bound below can take over 1 MiB, so a larger cap is a larger worst
case. Unless the cap evicts it first, a message published while kvakk
runs stays the retention in elapsed time, so setting kvakk's clock
forward or back never removes it early. After a restart kvakk publishes again the stored records that
arrived within the retention of its clock as read once at start, each
until the retention after its arrival (a record dated ahead of that
reading gets all of it), then ages them by elapsed time. A message never
leaves before one ahead of it in sequence, so after the clock was set
back between two arrivals the later-stored one can stay longer than its
own retention, never shorter, within one run. An alert committed just
before a crash is therefore there for the phone when it reconnects,
within the replay rules below. The one thing kvakk cannot tell apart: a
restart while its clock is wrong ahead looks like a restart after that
much real downtime, so the alerts the wrong clock puts outside the
retention are not published again.

Startup applies the same message cap while collecting replay drafts,
before handing them to the writer to publish.

A known id replays from before it: at least 50 messages and at least 10
minutes earlier, the id's own message included, because the app can save
a later id before it has stored an earlier message. That margin is a
heuristic: an earlier message the app dropped further back is not
repeated, with one exception. A live stream from a known id starts no later
than the oldest retained message still waited on ("Health"), however far
back: a poll cuts off older messages at its 1 MiB and the app saves the
newest id all the same, so the id does not prove that the app has them. What
the app already holds in between it drops, but a fresh message comes after
all of it. Polls keep the margin. Since message ids have 12 base62
characters, a 12-digit value
is checked as an id first. An id kvakk does not hold, if all digits, is
read as Unix seconds: replay starts at the first retained message at or
after it in publication order. After a backward clock step, that can
include subsequent messages with timestamps below the cursor. A live
stream also sends all new publications, including those dated before a
`since` that lies in the future. Any other unknown id replays everything
retained. Relative durations such as `10m` are not supported; they also
replay everything retained.

The ntfy `time` field uses the Unix second containing the timestamp.
An instant one tick before 1970 has `time: -1`.

A poll answers at most 1 MiB. After a known id it answers the messages
after it first, oldest first, and only if all of them fit, as much of the
id's own message and then the margin before it as still fits, so neither
crowds out what follows the id. Since one message always fits, a poll
from a retained id with any message after it answers at least one of
them, so polling again from the last id returned moves on; from the
newest id it answers that one and its margin again. Otherwise it answers the newest messages that fit. A live
stream has no such cut. The 1 MiB is fixed, not configurable.

Each poll selects and captures its rendered lines from one view of the
retained log. It assembles the response body after releasing the log lock.

What replay cannot recover: anything older than the retention, and, after
a poll without a known id, the older messages its 1 MiB cut off. Both are
still in the store, and `kvakk --history` prints them (below).

## Retained history

Alert text carries host names, account names, IP addresses and paths. It
is kept in three places, each with its own readers:

- The store in `./data` on the receiver host keeps every accepted post and every
  decision for good (R7); whoever can read kvakk's data directory or its
  backups can read all of it. `kvakk --history [SINCE]`, run in the
  receiver's directory as its user, prints every message the store
  renders, as the ntfy JSON lines above, in store order, of the records
  that arrived at or after `SINCE` (Unix seconds) or all of them. It
  needs no token and serves nothing, and reads the store without
  writing to it, alongside a running kvakk or without one. It is a
  rendering, not a delivery receipt: today's wording and host names
  under the ids the phone got, including records the phone never got
  (every daily digest, which is never pushed; others aged out unread, or
  committed just before a crash) and a record whose
  append is still in flight. It checks frames as recovery does but not
  the stored decisions' consistency, which only startup checks. A
  failed run can leave a valid prefix of its output and exits nonzero. A
  reader that closes the output early, as `head` does, ends it, which is no
  failure.
  A repeat of a state rule absorbed by its open episode
  (`requirements.md`, point 5) renders no message here either: it is
  kept only in its stored post.
- The retained log above holds the last 7 days of messages, at most
  10,000, by default; anyone holding the ntfy token can read all of it
  with `since=all`. The phone's app keeps what it received for as long as
  the app is set to.
- The system journal, where it captures kvakk's stderr, gets no alert
  text. Each new publication is logged by id, priority, record sequence
  number and part only, enough to find it in the store. This includes
  publications made while settling the old watch at startup. Replay
  alone adds no such lines. If publications leave retention before the
  logger reads them, it reports how many it skipped. Stream lifecycle lines carry route, stream id and
  positions. A collision line names both messages' subjects, which are
  host names, machine names, `ntfy`, or a refused node's ID or peer's
  address (and, for a logon, the event's place in its post), not alert
  text.

A machine whose pin says `claims = true` can read all that `--history` prints,
over the tailnet with `kvakk history`, and what `--verdicts` prints with `kvakk
verdicts` (`protocol.md`, "Claims"). `data/claims`
holds no alert text, but what was said of the alerts as they were resolved.
`kvakk --history` does not print it; `kvakk --verdicts` does.

## Verdicts

`kvakk --verdicts [SINCE] [--json]`, run in the receiver's directory as its
user, prints every resolution of claimed alerts (`protocol.md`, "Claims")
made at or after `SINCE` (Unix seconds), or all of them, in the order they were
stored. Like `--history` it needs no token, serves nothing, and reads the
store and `data/claims` without writing to them, alongside a running kvakk or
without one.

```
2026-12-23 10:14 UTC  harmless, by kim on ops
  | The monthly restore test. The task is ours.
  cDW7KRTryIis-0f3a9c51d27be486  2026-12-23 10:01 UTC  server-01: critical
      | Security log cleared, SubjectUserName "backup"
```

First when, the verdict, what they who claimed called themselves
(`someone` if they gave no name) and the machine by its name as it claimed;
then what was said; then each alert with its name,
when it arrived, its title and its text, in today's words and host names. An
alert that the store lacks, as after it was restored from a backup, is given by
its name alone, never by another alert under the same message id. Text
that someone else wrote stands behind a `|` and is escaped and broken for the
terminal, as `protocol.md`, "The claim commands" has it.

With `--json` it is one line for each resolution:

```json
{"at": "2026-12-23T10:14:07.0000000Z", "verdict": "harmless", "machine": "ops",
 "by": "kim", "message": "The monthly restore test. The task is ours.",
 "kvakks": [{"kvakk": "cDW7KRTryIis-0f3a9c51d27be486",
             "about": {"kind": "host", "name": "server-01"}, "message": {"id": "cDW7KRTryIis"}}]}
```

`message` in a kvakk is the whole object the subscriber gets and `about` what it
is about, as `GET open` has it (`protocol.md`, "What is answered"). Both are `null` for an
alert the store lacks, and `by` is `null` if none was given.

It shows whole entries as recovery would keep them, and so perhaps one whose
append is still in flight, or that kvakk is still trying to store after a
write that failed. It checks them as `--history` does. A ledger that
was moved away is not read. Without `data/claims` it fails. The command keeps
the selected resolutions and their alerts in memory until the reads finish,
then formats and writes one resolution at a time. A failure exits
nonzero, and one to read has printed nothing on stdout.

## Watched hosts

`kvakk --hosts`, run in the receiver's directory as its user, prints the
hosts the store watches and the tailnet nodes it has bound, as one JSON
document, for an operator's check from outside that every device that
should report does. Like `--history` it needs no token, serves nothing,
and reads the store without writing to it, alongside a running kvakk or
without one. It reads no config.

```json
{
  "writer_lock": "held",
  "last_seq": 48213,
  "hosts": [
    {"host": "lap", "node": "nL1", "class": null, "state": "forgotten", "last_fresh": null},
    {"host": "qa", "node": null, "class": "server", "state": "watched", "last_fresh": 1800000000}
  ]
}
```

- `writer_lock` is `held` or `free`, sampled on its own: it says whether
  a receiver holds the store, not that it is ready or healthy.
- `last_seq` is the sequence number of the last whole frame read, or null
  when there is none; a missing store or data directory fails the
  command.
- `hosts` holds a row per host the store watches and a row per bound
  node not watched under its own name, together sorted by `host` and
  then `node`. A host key alone does not identify a row: a node whose
  name a pin gave to another node can share that name with its
  successor's row.
- `host` is the stored host key, lowercase. On a watched row `node` is
  the stable ID of the node bound to the host now, pinned or enrolled,
  or null; on a row not watched it is that row's own node.
- `class` is `server` or `client`, the class a watched host is judged
  by, its rises included; null for a node not watched.
- `state` is `watched`, `silent` (a server's silence is open), `absent` (a
  client's long absence is open), `forgotten` or `displaced`. The episode
  is read on its own, not from `class`: a class rise stored before the
  escalation it makes due shows a server `absent` until that escalation
  is stored, and a receiver start that stored a promotion's escalation
  shows a client `silent` until it stores the watch that promotes it, or
  for good if that watch is never stored. `forgotten`
  is a node that owns its name and is not watched; the receiver leaves
  such a node out of a watch only when `[tailnet] forget` lists it, so it
  was forgotten and has not enrolled again since, whether or not the
  config still lists it. `displaced` is a node not watched whose last
  name a pin gave to another node.
- `last_fresh` is the Unix second the host's last fresh heartbeat
  arrived in its current watch period, or null if none has since its
  watch began (a host removed from the watch and watched again, a
  re-enrolled node, or a name a pin gave to a new node starts afresh);
  always null for a node not watched. It is the host's liveness, not
  proof the bound node sent it: a pinned host may also post by token.

It is a replay of the whole frames the store shows when it is read,
through the same fold the receiver's index makes of them, not a
projection of the config on disk: a config edit shows once a started
receiver has stored the watch it makes. Like `--history`, it can include
a frame whose append is still in flight, so it can be a frame ahead of
what the running receiver has synced and acts on, and it checks frames
as recovery does but not the stored decisions' consistency. It shows
only the silences and absences stored: one a stopped or failing receiver
has not stored shows as `watched`, and neither `last_fresh` nor anything
else here says when one falls due, since a host never heard from runs
from the start of its watch, which the listing does not give. A failure
to probe the lock or read the store prints nothing on stdout and exits
nonzero; the document is printed only after a complete read.

## Checking a config against the store

`kvakk --check [CONFIG]`, run in the receiver's directory as its user, says
whether the store lets kvakk start with a config: the one in place, or the file
named, such as an edit not yet in place (`/dev/stdin` for one sent over ssh).
It asks what kvakk asks at start (`protocol.md`, "The tailnet listener" and
"Machines and notes"): that no `[[host]]` without `node` has a name that belongs to a tailnet
node, an earlier name or a forgotten node's included, and that no
`[[machine]]` pins a node bound to a host and not forgotten. `kvakk --hosts`
cannot tell the first, since it lists no earlier names. A config that kvakk
could not load, or a watcher's, is refused too.

A pin may give another node's name to its own node. For each such name
the check warns on standard output, naming the host and both stable IDs.
This includes earlier names and names of forgotten nodes. The host starts
afresh at restart ("Binding" in `protocol.md`). The old records stay in the
store. A first pin on a name with no bound node or a return to a name the
node still owns keeps that name's history and draws no warning.

Like `--hosts` it serves nothing, and reads the store without
writing to it, alongside a running kvakk or without one. It exits 0 and names the
store and the last record it read, or says that there is no store yet, whose
names are all free. Otherwise it exits nonzero, naming the host and the node,
or the file it could not use. It never prints a token.

It is no promise that kvakk starts: the start also checks the stored decisions
and needs its port, lock and disk. And a running receiver does not know the
new config, so a node can still enroll under a name of it after the store was
read.

## The daily digest

A digest is due every day at its slot, a time of day in UTC that kvakk's
configuration sets (06:00 by default), and is a stored decision like a
silence: what it reports, the hosts' order and which log clears it lists
are fixed when it is committed. Publication shows each host by its
display name in the current configuration, or by its stored key if it is
no longer configured. The first
is due at the first slot after the store's publication identity was
written. It includes every host in the latest committed watch, even if
the host has yet to post. On startup, before committing a changed watch,
kvakk settles overdue silences, pages for pending holds (all of those of a
host the change removes, renames or replaces; `protocol.md`, "Collection
gaps"), R5 summaries and any due digest. A host
that the change removes can therefore appear in that startup digest.
Committing the changed watch discards recent digest history for removed
hosts. A host added back starts with empty digest history.

The digest is never pushed to the phone (kvakk#34): it takes no place in
the retained log, live or after a restart, and no subscription or poll
is ever served it. `kvakk --history` renders it, and `kvakk history` on a machine
that may claim, as one or more messages
per watched host (the host's summary, then its alerts not cleared, then its staff, known logon,
brief gap and version lines, then its log clears, then its audit policy additions, then its
strengthened Defender settings, then its known LSASS accesses, eight lines to a
message, the host's summary counting as one) and one for kvakk itself,
all at priority 3 with `calendar`. Digest lines read like alert lines: one
fact per line, a fragment with no full stop, and no host name, which the
title carries. The host's summary holds several facts in that one line's
place, so how a digest splits into messages, and so their ids, never depends on its
wording; `--history` shows every stored digest in this form.

- per host: its last fresh heartbeat, whether it is silent, the state its
  current heartbeat showed, and the new events of an alerting or counted
  kind received in the 24 hours before the slot, counted per kind by
  kvakk's arrival time (interactive logons among them, and the kinds
  `protocol.md` "Security settings" counts without alerting; repeats,
  excluded logons, second halves of linked logons and events kvakk
  could not judge not counted). A host
  that is not silent, has a current state with nothing wrong, no alert not
  cleared (below) and no such
  events of an alerting kind reads "all quiet": counted kinds are routine
  and still show their counts after it, while any alerting kind's event,
  a notice-level logon or one R5 held back included, breaks it (on a
  client, what the client filter counted does not; below). A host
  with no current state never reads it. A host whose
  staff logged on (`protocol.md`, "Logons") gets a line listing each staff
  account by its config entry, in byte order, with its logons and its
  session reconnects counted apart, and one with known logons (there too)
  a line for each account and address, and for each account, program and
  caller, whole and counted the same way. The digest keeps every stored
  label across configuration changes in the window, even when they add up
  to more than one configuration allows. A digest with any known logons
  is stored in a layout of its own. So is one with known programs blocked from opening
  LSASS (`protocol.md`, "Attack surface reduction blocks"), which get a
  line for each program and user, and each service in `svchost.exe`, whole, with
  how many times, at most 32
  per host, the first 32 that host's window met, in byte order of the
  stored threat, and at most 256 across all hosts, allocated as log clears
  are, with a count of the attempts beyond the rows. A host whose Defender installed a new
  platform reads "Defender updated to" and each version once, instead of
  a count of platform updates, followed by the counts of Defender's own
  firewall rule rewrites and of the network sensor flags it set while
  updating in the window, which are otherwise counted like
  any routine kind (`protocol.md`, "Security settings"). Flags held for an
  update that came are counted in the window of the post that brought
  it; a hold that ended with none counts as one warning, a Defender
  setting change, in the window of its page. A SQL Server stop held for a
  restart of its host (`protocol.md`, "Sysmon and services") counts the same
  way, as a stop by a restart or as a stop, and so does a firewall rule's
  delete held for the rule to be put back, as one followed by the rule's
  return or as a firewall change. A host whose
  sender reported a channel unreadable and showed it read again within
  the collection-gap grace gets a "briefly unreadable" line naming each
  such channel (counted by its full stored name, cut to 200 characters
  for display) with how many times and the
  longest span until it was read again, by the sender's clock, at most 8
  channels with a count of the rest, in the digest whose window holds the
  heartbeat that showed the read; it does not break "all quiet". A gap
  that paged instead counts as one collection gap, by the page's arrival
  (`protocol.md`, "Collection gaps"). Each log clear in that window listed with `SubjectUserName`,
  `Channel` and `BackupPath` where the event has them (each cut to 200
  characters, as alerts show them), at most 200 per host and 1,000 across
  all hosts, with a count of the rest. The 1,000 are allocated to hosts
  in byte order of their configured display names, using the stored
  host key for a host that is no longer configured. Audit policy
  additions (`protocol.md`, "Security settings") in that window, every
  one counted, are listed earliest first, at most 50 per host and 200
  across all hosts, allocated in the same host order, with a count of the
  rest: each with its arrival, subject, subcategory and changes, then the
  changes in words, each value cut to 200 characters. A counted kind,
  they do not break "all quiet". A digest listing one, or counting one
  beyond the list, is stored in a layout of its own. Strengthened
  Defender settings (`protocol.md`, "Security settings"), every one
  counted, are listed by their stored threat as written (so a new side
  in its `Default\` form, or a GUID with braces, is a row of its own),
  each with how many events in that window had it, shown as an R5
  summary names a 5007's: at most 16 rows per host, the first 16 that
  host's window met, in byte order of the threat (cut to 200 characters), and at most 64 across all hosts,
  allocated in the same host order, with a count of the events beyond the
  rows. What Defender logged, never a claim about effective policy. A
  counted kind, they do not break "all quiet"; a digest listing one, or
  counting one beyond the rows, is stored in a layout of its own;
- for kvakk: the window, the requests without a known token on the
  public listener since the last digest this run of kvakk stored, or since
  its start before the first (the count lives in memory, so a restart
  starts it again and what was counted since the last digest is in none;
  `protocol.md`, "The answers"), with that time by kvakk's clock, shown to
  the minute, and how
  many earlier slots have no digest recorded (kvakk not running, a store
  it could not write, a clock step). After such a gap only the latest due
  slot gets a digest.

An alert can be owed a clearing while current state shows nothing of it, since
what a heartbeat leaves out ends nothing (`protocol.md`, "`POST heartbeat`"): a
pool alerted as DEGRADED and then exported, a filesystem taken out of the
reporter's config, a channel the sender stopped reading, a mail failure no
longer reported, any state alert of a host that has no current state, or the
lost class of a node whose posts are refused since. The digest names each such
alert of the host on a line, "alerted" when "and not cleared", in the words a
summary has for it, and the host does not read "all quiet". The time is that of
the record that alerted, for a held collection gap its page. A pool has the
name the alert gave it, and its `guid`, since another pool can have the name by
now. An alert is left out where a finding of the current heartbeat is about the
same rule and resource, or about the other fill level of the same resource. So is
one on a rule the host's Defender expectation has taken back, no Defender state
or Tamper Protection off: it stays open, but the host is judged without it, and
on a host without Defender nothing could clear the first. What the client filter only
counted never alerted and is not listed; an alert from when the host was a
server is. Critical alerts come first, then the order of
their keys, at most 16 per host and 256 across all hosts, allocated as log
clears are, with a count of the rest. It goes on until a heartbeat shows the
condition gone: for a pool destroyed or a filesystem removed for good, whose
alert was open, that is in every digest as long as the host is watched under
that name. A digest that names or counts one is stored in a layout of its own;
one stored before says nothing of them.

A clock set back past the slot of the last digest makes a digest due at
once, for the slot the clock now reads, with no slot counted as missed:
a date can so get a second digest, which is preferred to a missing one.
At most one digest is committed per command the store handles, so a
clock wandering across the slot cannot loop. Counts are kept per host per
digest window (slot to slot, by arrival), and old windows are
dropped whole: an accepted post drops its own host's, a stored digest
every watched host's. What stays is the window holding the moment two
days before that arrival and every later window. A post or digest stored while the clock was
ahead can so drop windows a clock set back then revisits; those windows
start again empty, and their digests undercount.

A changed slot takes effect at the next start, and every digest still
covers the 24 hours before its own slot. Windows are rebuilt from the
store under the new slot; stored digests never change. The first digest
on the new schedule can therefore repeat part of a day the last digest
on the old one covered, or leave the hours from the last old slot to 24
hours before the first new slot in neither, and the count of slots without a digest runs on the new
schedule from the last stored slot, so it can count a slot of the new
schedule that fell before the change.

A digest whose stored record would exceed the store's frame limit is not
stored or sent. kvakk logs it, does not try that slot again in this run
(not even when a clock set back makes it due again), and reports "the daily digest was too large to store" in its health until
a later digest is stored. Within the run the 401 count keeps running from
the last digest the run stored, or from its start. A restart starts the
count again and lets kvakk try the slot again while it is still the latest
one due. Missed slots are counted from the last stored digest's slot, which
a restart keeps, so under an unchanged schedule and a steady clock the next
slot's digest counts the refused one. The
clear lists are capped, but nothing caps the number of hosts, so only a
very large fleet, configured or enrolled, could reach this.

A client (`requirements.md` point 17) reads `client` first.
Its events of alerting kinds that the client filter counted are listed
apart, per kind ("counted on a client"), and the warning state rules its
current heartbeats opened, per rule and once per opening ("warnings
opened on a client"); neither breaks "all quiet", which a client reads
by the same rule as a server. A client long absent reads `ABSENT`
instead of `SILENT` and never reads "all quiet". Each host keeps both
counts for its window across a class change. A digest that names a
client or holds such a count is stored in a layout of its own; every
other digest keeps its earlier layout byte for byte.

A host whose current heartbeat reports a reporter or Tailscale version
below the newest in the fleet gets a "versions behind the fleet" line
naming each with the newest (`protocol.md`, "Heartbeat additions"). It
is compared when the digest is committed, like the state shown, and
does not break "all quiet". A digest listing one is stored in a layout
of its own; one that would be too large to store with these lines is
decided again without them.

A host whose class rose in the window (`requirements.md` point 16) reads
"class rose (N times), now server". It does not break "all quiet". A
digest naming one is stored in a layout of its own.

A host whose current heartbeats found the sender's queue back at zero
after one current heartbeat with posts in it, with no queue warning owed
(`protocol.md`, "`POST heartbeat`", the queue), reads "sender queue back at zero by the next
current heartbeat (N times)", counted by the arrival of the heartbeat that
found it empty. It does not break "all quiet". A digest counting one is
stored in a layout of its own.

kvakk's health cannot vouch for the phone, and with the digest no longer
pushed nothing the phone receives on a quiet day proves the whole chain
works.

## Health

The heartbeat answer (`protocol.md`) reports delivery as degraded when no
subscription slot has been occupied for over 15 minutes (counted from kvakk's
start after a restart, so a deploy gives the phone that long to
reconnect), when a priority 5 message published since kvakk started
has not been handed to any stream for over 2 minutes, or a priority 4 one
for over 5 minutes, when a stream
missed a 60-second handoff (JSON) or write (WebSocket) deadline or fell
behind the retained log in the last 15 minutes, or when two messages retained
together got the same id. The write deadline is that of one message or ping.
If a write times out and a pong is also overdue, the earlier deadline
decides why the stream ends, a tie going to the pong; a missed pong adds no
failure.

The checks of priority 5 and 4 do not wait for the 15 minutes without a
subscriber: an alert or a note waiting for the phone shows at the watcher's
next probe after its 2 or 5 minutes, and the watcher mails it, also when it
has already mailed that no one is subscribed (`protocol.md`, "The answer
carries kvakk's health"). One taken before a probe
sees it shows nowhere. Priority 4 is a warning, the summary of a
critical's repeats, or a note sent at 4; it waits longer because phones often
come back by themselves within minutes. The mail names the priority and
nothing of the message: no service but kvakk carries the alerts.

A message counts as handed over a WebSocket when the app answers a ping
kvakk sent after it. The official app reads in order and passes a message on
before it reads the next frame, so it has then read the message; whether it
stored and showed it kvakk cannot know. A stream that ends before that
leaves the message waiting. A JSON stream has no such answer: there it counts once its line is
handed to the connection, and may still sit in a buffer on the way. Any
stream with the ntfy token counts, the phone's or not, and polls do not.
The check holds whether or
not a subscription is held, since a stream that started after the
message, or one stuck behind it, has not taken it either; it ends when
some stream has handed over that exact message. Messages replayed at
startup are not watched, since
kvakk keeps no record of what streams took before it restarted. One
that leaves the retained log before that counts as a
stream that fell behind, with or without a subscription held, from when
kvakk next appends or reports health, and is itself reported from the end of
its 2 or 5 minutes until 15 minutes after it left. A missed pong and a JSON
stream's lifetime end a stream but are not failures; a phone that stays
away shows as no subscription once its last slot is given back. A digest
too large to store (above) is reported in the same answer.
