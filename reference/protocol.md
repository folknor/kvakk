# The sender contract

The wire contract between kvakk and everything that posts to it: the sender
on the Windows servers (deployed separately from kvakk; the compiled sender
in `sender/`, and the PowerShell reference implementation
`reporters/windows/kvakk-sender.ps1` it replaces, both post as
`kvakk-sender`), the
hooks of a Linux reporter ("`POST linux`") and kvakk's own watcher on the
watcher host. It fixes every decision two independent
implementations could otherwise make differently: what a client may delete,
when a sender may move its cursor, what makes a heartbeat count, and how a
log-cleared event alerts.
What kvakk does inside (dedup windows, delivery, the digest, its evaluation
schedule) is `requirements.md` and kvakk's own business.

Points cited as R1 and so on are the numbered receiver requirements in
`requirements.md`.

## Transport

- One base URL on the receiver, `https://<kvakk domain>/v1/`, served by a
  TLS-terminating proxy (Caddy, as deploy sets it up) and proxied to kvakk.
  Every path below is relative to it. A later incompatible contract gets a
  new prefix; `/v1/` keeps its meaning.
- HTTPS only. TLS 1.3 where the client has it, TLS 1.2 accepted (Windows
  Server 2019's own has nothing newer, which the PowerShell sender uses;
  the compiled one brings TLS 1.3). The certificate is the proxy's, from a
  public CA; clients verify it against the system store and pin nothing.
  A reporter refuses any other URL for its token, with one exception: plain
  HTTP to its own machine, by the number `127.0.0.1` or `[::1]` and never by
  a name (the Windows senders so since kvakk-sender 3.20.0, PowerShell, and
  4.16.0, compiled, which then also use no proxy).
- Requests are `POST` with `Content-Type: application/json` and a UTF-8
  JSON body of at most 1 MiB. Clients keep their posts to 512 KiB, so a
  proxy limit tightened somewhat does not strand them.
- Clients bound every request: 30 seconds for the whole request is the
  recommended value.
- kvakk serves one request per connection: every answer but a WebSocket
  upgrade carries `Connection: close` and the connection ends with it.
  A client opens a new connection for each post. Behind the proxy this
  concerns only the proxy's hop to kvakk.
- A request is well-formed HTTP/1.1 with a `Host` header, a request line of
  at most 8 KiB and at most 100 header lines of 8 KiB each and 16 KiB
  together. One that is not is refused with a 4xx and no body before kvakk
  looks at its token. A body has no `Content-Encoding`: a request with one
  is refused as if its body were not JSON.
- kvakk's own bounds: a request's headers must arrive within 30 seconds.
  From then on one 15-second deadline covers kvakk's waits: for room to
  buffer the body, for the body itself, for room in the store's queue, and
  for the store's answer or its acknowledgement of a refusal. A body that
  has not fully arrived by then, or breaks off, gets no answer: the
  connection is dropped. Composing the answer (parsing and checking the
  body included) and delivering it are not timed by that deadline and can
  run past it, as can synchronous diagnostic logging. A client whose
  headers are slow to arrive can therefore give
  up before kvakk answers; it has then had no answer, and the post stays
  queued like any other timeout ("The answers").

## Authentication

Every request to the public URL carries

    Authorization: Bearer <token>

(A node on the tailnet listener carries none: see "The tailnet
listener". Wherever this contract speaks of the token's host, a post
there has its node's host instead, pinned or enrolled, with the same path
refusals, host check, body admission and retry identity.)

A token is an opaque string of at least 32 random bytes, written as
hex (at least 64 digits) or unpadded base64url (at least 43 characters).
A token made only of hex digits is read as hex, whatever was meant, so it
needs 64 of them. The owner issues, replaces and revokes tokens by hand in
kvakk's config and on the client; kvakk has no endpoint for it.

Each token is bound to exactly one configured host name, and may post
`events`, `heartbeat` and `linux` for that host only. No other client posts to
kvakk: a log archiver has no token and no path (see "Log-cleared events").

The ntfy subscriber's read-only token (R1, R6) is the only other kind; it
is no part of this contract and is refused on every path here. Its paths
are `delivery.md`'s; a host token on them is refused the same way. A
pinned machine posts no token: it is a tailnet node with paths of its own
("Machines and notes", "Claims").

A host name is a configured kvakk identifier, a DNS label: 1 to 63 ASCII
letters, digits and hyphens, not starting or ending with a hyphen. The
receiver and the watcher refuse a config naming anything else, and so do the
Windows senders before they capture anything (kvakk-sender 3.20.0, PowerShell,
and 4.16.0, compiled) and kvakk-linux 1.2.0 on both routes. The sender
takes it from its own config or, if `host` is absent on the tailnet,
as under "A sender on the tailnet". kvakk compares the envelope's `host` with the token's
configured name, case-insensitively for ASCII letters (`SERVER-01` and
`server-01` are the same host). Windows computer names and event metadata
such as `System/Computer` play no part in that comparison. kvakk reports
the configured spelling. A host may instead, or as well, be a tailnet node,
pinned in the config or enrolled by its first accepted post, identified by
the receiver host's own `tailscaled` on the tailnet listener and carrying
no token there ("The tailnet listener").

## Times

Times use this subset of RFC 3339 in UTC: `YYYY-MM-DDTHH:MM:SSZ`, with
an optional point and one to nine fractional digits just before the `Z`.
Use ASCII digits, a valid Gregorian date (year 0000 to 9999), uppercase
`T` and `Z`, hours 00 to 23, minutes and seconds 00 to 59. Leap seconds
and numeric offsets are refused.
kvakk truncates times to 100 ns (Windows' resolution) and compares
instants, so `...03.6568712Z`, `...03.656871200Z` and `...03.65687120Z`
are the same time. A Windows event's time is copied from its XML as it
stands.

## The envelope

Every post body is a JSON object with:

| Field | Type | Meaning |
|---|---|---|
| `id` | string, 1 to 64 chars of `A-Za-z0-9-_` | The post's identity, chosen by the client when it first writes the post (a GUID). Never reused for another post |
| `host` | string | The host the post is about. It must equal the token's host |
| `sent` | time | When the client built this post, by its own clock |
| `sender` | string | The client's name and version, e.g. `kvakk-sender 1.4.0`. Stored, never interpreted |

The envelope is what kvakk needs to route, store and acknowledge a post.
Everything else in the body is content. Fields kvakk does not know, in the
envelope or the content, are stored with the post and otherwise ignored,
so a newer client can add fields without a new contract.

## The answers

A request is handled in this order, and the first failing step answers:

1. **Token.** None, or one kvakk does not know: 401. Logged and counted in
   the daily digest, not alerted: the receiver is on the internet,
   unauthenticated noise is constant, and an unauthenticated caller can
   write any host name it likes. Only the public listener answers this
   way; the tailnet listener's refusals are 403s it stores and alerts
   ("The tailnet listener"), though a tailnet machine using the public
   name lands here.
   The log line, at most one a minute and one more at shutdown, describes
   its batch: the count, per address for the first four addresses and
   together for the rest and for none, the `Authorization` scheme
   presented (none, `Bearer`, `Basic` or other), and the method, path
   without query, address and scheme of the latest refusal and of the
   latest on a path a sender or machine uses, whatever its method. The
   address is the last element of the last `X-Forwarded-For` value: the
   peer Caddy saw when Caddy is the edge, a clue and never an identity.
   No 401 is written to the store one by one; only the digest's count is.
   That count is kept in memory and each start of kvakk begins it at zero.
   A digest takes it when it is decided, just before it is stored; what a run
   refuses after its last stored digest took the count, or at all if it
   stores none, is in no digest. A clean
   shutdown logs the batch still pending; an abrupt stop can lose the
   refusals not yet logged.
2. **Path.** A known token on a path it may not use (the ntfy token on
   any path here, a host token on a path that does not exist, or with a
   method other than `POST`): 403, alerts. kvakk stores the URI path
   without its query string and shows it in the opening alert. Repeat
   counts are grouped by token principal across paths. `Content-Type`
   is not checked.
3. **Size and JSON.** Over 1 MiB: 413. Not a JSON object, or an object
   (at any depth) with a member name twice, nesting 128 or more arrays and
   objects (the body's own object counted), or a number beyond the range
   of a 64-bit float (`1e400`): 400. Two parsers must never read different
   `host` or `id` values out of one body. Before reading a body kvakk
   admits it: at most two bodies under one host's token and eight in all are in
   flight, each until the store is done with it. A post takes its host's
   room first and then waits in line for room in all, each wait first come
   first served, so while all eight are taken a host may hold one of its
   two places while it waits. A post that waits more
   than 10 seconds for room gets 503 and is not stored; it stays queued
   as for any 5xx.
4. **Host.** `host` missing or not a string, or not the token's host: 403,
   and it alerts at once (R1, R4). This is the meaning of R4's "unknown host posting":
   tokens exist only for configured hosts, so a name kvakk does not know
   can only arrive under a known token claiming it. On the tailnet
   listener a node kvakk does not know yet is no unknown host but a
   candidate for enrollment ("The tailnet listener", **Binding**).
5. **Store.** The body is appended to kvakk's append-only store (R7) as
   received and made durable, with kvakk's clock at that moment: the
   post's **arrival**. Appends are one sequence, and that sequence alone
   is the store's order; arrival is kvakk's clock as it read, uncorrected,
   so a clock step shows in it and can make it go backwards. Every
   decision made by time is judged against the clock as it reads, and one
   anchored under a clock since set back far enough does not wait for the
   clock to catch up (see `delivery.md` for the digest and "Fresh" below
   for liveness and current state). If the append's write fails with
   `ENOSPC` or `EDQUOT`, kvakk cuts the store back to its last synced end
   and syncs the rollback. Once the rollback succeeds, kvakk stays up and
   answers the post with 503. Nothing was stored, and the client keeps the
   post queued as for any 5xx. Health reports "kvakk cannot store posts"
   until an append succeeds. Any other write failure, any sync failure,
   a failed rollback, or a panic in the store's writer ends kvakk. The
   post gets no answer of kvakk's (a dropped connection or Caddy's 502),
   and its outcome is unknown. The append may have left a complete frame,
   which the next start recovers and publishes, so the resend is then a
   retry. A frame can read as complete and not be on the disk after a sync
   that failed, so every start first writes the last one once more, the
   same bytes in the same place, and syncs it. If that fails, for want of
   room too, kvakk does not start, and systemd tries again. If the record
   fails kvakk's own check before the append, kvakk answers 503, nothing
   is stored, and later posts that require an append get 503 until a
   restart. A post whose body and decisions together
   would exceed the store's frame limit is answered 413 with kvakk's refusal
   body; nothing is stored, kvakk logs it, and the store stays writable.
   A body under 1 MiB comes near that limit only in pathological cases.
   The client splits or quarantines it as for any 413 below, and the
   quarantine reaches the owner through its heartbeats' `rejected` count.
   Alerting runs from the store: every alert decision is written with the
   record, and what reaches the owner is rendered from the stored record,
   so a crash after this step loses no alert decision. After a restart
   kvakk publishes the stored alerts of its replay window again, within
   the limits `delivery.md` states. The internal store format is independent
   of the sender API version. A 503 or other 5xx that kvakk sends because
   its 15-second request deadline ran out while waiting for the store's
   answer leaves the outcome unknown: the post may still be stored, and
   its resend is then a retry.
6. **Envelope.** `id`, `sent` or `sender` missing or malformed: 400, and
   an alert at critical naming the stored record, since this post can
   never be acknowledged.
7. **Content.** The content is checked against this contract. A post, or
   an event in it, that does not conform is still stored and still answered
   200; kvakk alerts at critical that the client sent something it cannot
   read, naming the post and what is wrong. The rest of the post is used as
   far as it conforms. Holding a malformed post on the client would block
   everything queued behind it, and the disagreement is a human's to
   resolve either way.

An authenticated post with a valid envelope, under 1 MiB, that kvakk could
store, is answered 200. What a client that queues its posts (every Windows
sender) does; the watcher keeps no queue and only reads the answer (see
"The answer carries kvakk's health"):

| Answer | Client action |
|---|---|
| 200 with a JSON body `{"ok": true, "id": <this post's id>, ...}` | Stored. Remove the post from the queue |
| 413 with kvakk's refusal body, on an `events` or `linux` post of more than one event | Split its events in two, write each half durably as a new post with a new `id`, then remove the original. A crash in between leaves both halves and the original queued; the events they share are repeats kvakk absorbs |
| 400 with kvakk's refusal body, or 413 with it on anything else | Move it to a `rejected` folder beside the queue (same ACL), keep it, count it in heartbeats |
| Anything else: 401, 403, 429, 5xx, a 400 or 413 or 200 without kvakk's body, a timeout, a dropped connection | Not known to be stored. Keep it queued; resend at the next run |

kvakk's refusal body is `{"ok": false, "refused": "<why, in words>"}`, sent
with every 400 and 413 it answers to a post it could read as HTTP
("Transport"). Only kvakk's own answers move a post:
a proxy in the way can produce a 200, a 400 or a 413 of its own, and none
of those may dequeue a post or quarantine it. A 401 or 403 leaves the
post queued, because the cause (a wrong token, an edited config) is fixed
by a human and the post is then deliverable.

Everything kvakk decides from posts (what alerts, which heartbeat is
fresh) is decided in store order, at arrival, and is decided the same way
when kvakk replays the store after a restart.

The alerts of steps 2, 4 and 7 fall under R5 like events do: the first
of its kind from a token (a path refusal; a host refusal per claimed
name, or for a missing one; a content problem per path) alerts at once,
and repeats within kvakk's window are counted into a summary. A refused
envelope (step 6) and an `id` reused for a different body each alert
every time.

**Retries.** A resent post is recognised by (host, path, `id`), the host
being the token's, keyed case-insensitively. If its
body is byte-identical to one already stored under that key, it is a
retry: it gets the same storage answer as before (the 200 echoing its
`id`), nothing is stored again, and nothing alerts again. A body that
differs from every body stored under its key is stored as a separate
record and alerts at critical once (a correct client never reuses an
`id`); its own exact resends are then retries like any other. A post whose
envelope was refused at step 6, for whatever field, is recognised by
(host, path, body bytes) instead, so its retries are answered 400
again without a new alert.

What a retry's answer says beyond storage is what is true now, where a
path says so: a retried heartbeat carries kvakk's health as it is now.

## `POST events`

One or more Windows events, in the order the sender read them, at most 500.
The 512 KiB limit for senders includes the envelope and commas between
events. If an event alone would exceed it, the sender drops its optional
`message`. If the post is still too large it goes directly to `rejected`
and counts in heartbeats.

```json
{
  "id": "6f1d2c3a-1b7e-4c1d-9a54-0c2f3e9d8a11",
  "host": "server-01",
  "sender": "kvakk-sender 1.0.0",
  "sent": "2026-12-10T20:14:05Z",
  "events": [
    {
      "channel": "Microsoft-Windows-Windows Defender/Operational",
      "provider": "Microsoft-Windows-Windows Defender",
      "id": 1116,
      "record": 48213,
      "time": "2026-12-10T20:14:03.1234567Z",
      "level": 3,
      "message": "Microsoft Defender Antivirus has detected malware ...",
      "fields": [
        ["Threat ID", "2147735505"],
        ["Threat Name", "Exploit:Win32/..."],
        ["Path", "file:_C:\\inetpub\\..."]
      ]
    }
  ]
}
```

| Field | Type | Meaning |
|---|---|---|
| `channel` | string | The log's name as Windows spells it |
| `provider` | string | `System/Provider/@Name` |
| `id` | integer | `System/EventID` |
| `record` | integer | `System/EventRecordID` |
| `time` | time | `System/TimeCreated/@SystemTime`, from the event's XML (`ToXml()`), never from the localised `TimeCreated` property |
| `level` | integer | `System/Level` |
| `message` | string, optional | The rendered message, if Windows could render it |
| `fields` | array of `[name, value]` string pairs | Every `EventData` `Data` element, or for `UserData` every leaf element, in the XML's order: `name` the `Name` attribute (`Data`) or the element name (`UserData`), `""` for a `Data` without one; `value` the element's text. Repeated names stay repeated. Taken from the XML, not from the rendered message |

The post itself may also carry `boot`, a time: when the host last booted, as
the sender works it out from its clock and the uptime as it builds the post
(kvakk-sender 3.14.0, PowerShell, and 4.10.0, compiled). The two halves of a
split post keep their parent's. "Attack surface reduction blocks" and
"Sysmon and services" say what kvakk reads in it. One missing or malformed is
no breach: kvakk then does not know the boot. As the clock is part of it,
setting the clock between a boot and the post moves it. Both senders use
Win32 `GetTickCount64` so time asleep counts towards uptime.

Windows writes characters into an event that XML 1.0 does not allow, as they
were in a command line or a file name. The senders replace each before they
parse, judge and send the event, so in `fields` and `message` a control
character other than tab, line feed and carriage return arrives as its
visible picture, U+2400 plus its code (U+0007 as U+2407), and an unpaired
surrogate, U+FFFE or U+FFFF as U+FFFD. In the XML a numeric reference to such
a character is replaced alike; in `message`, which is not XML, text that looks
like one stays as it is. An event is therefore judged and sent the same with
such a character as without it, but for the character (kvakk#64; kvakk-sender
3.12.0, PowerShell, and 4.8.0, compiled).

kvakk alerts on the events the senders send (R2), except those the
sections below count in the digest without alerting (staff logons, known
processes, known LSASS accesses, routine settings families) or store only (excluded logons,
IPBan rule rewrites already seen). The sender chooses what to send. Severity is kvakk's, from `channel`,
`provider` and `id`; a combination kvakk does not recognise alerts at
critical, so a trigger added on the sender side is never quiet.

An event's alert names what it is from the stored decision (the kind, the
event ID and channel, the threat) and adds named fields from the stored
body where the event has them: `Threat Name`, `Path` and `Process Name`
for a Defender detection or action (1006, 1015, 1116-1119), with `Action
Name` and `Error Description` after `Threat Name` for 1117 and 1118 (an
action taken, or one that failed); what "Attack surface reduction
blocks" states for a 1121; `Product Name` and `Product
Version` for a protection-disabled event (5001, 5010, 5012). An
unrecognised event has no reviewed schema, so its alert shows none of its
content, neither `message` nor any field name or value, since any of them
may carry a command line or a secret: only where it came from and how to
find it in the store, its `channel`, `id` and `provider`, its `record`,
its `time` and how many `fields` pairs it has. `channel` and `provider`
are the sender's text all the same, escaped and bounded like every shown
value. An R5 summary of unrecognised events names only that origin and
the count. The sections below state what their events show.

**The threat** in the dedup key (R5) is, outside "Logons", the first field named `Threat ID`
when there is one, else the first named `Threat Name`, else none (the key is then host and event ID).
Defender writes both fields under those names in 1006, 1015 and 1116-1119;
the sender sends them as the XML names them. A System 104 log-cleared event
(see "Log-cleared events") is the exception: its threat is the first field
named `Channel`, the log that was cleared, compared exactly as Windows
spells it, so each cleared log is its own R5 bucket; a 104 with that
field missing or empty has no threat and is critical all the same. A
recognised Security 1102 has no threat at all, even when it carries
`Threat ID` or `Threat Name`: its event ID already names the cleared log. A
collection gap (see "Collection gaps") is another exception: its threat
is its first field named `channel`, the log the gap is in, so gaps in
different logs never share a bucket; missing or empty means none. A
Defender 1121 (an ASR block) is another: it carries neither field, and its
threat is the rule that blocked, its field `ID` lowercased without braces,
so each rule has its own bucket and one rule's blocks never count under
another's (kvakk#46). An `ID` missing, repeated, or not one GUID (with or
without braces, not all zeros) makes the threat `defect: ID missing`,
`repeated` or `invalid`, one bucket each, whatever the value and whatever
other fields the event has. Under the rule that guards LSASS the threat
says more ("Attack surface reduction blocks"). Blocks stored before these
rules keep the threat they were stored with, and a window open then ends on
its own. An
unrecognised event has no threat at all, whatever it carries: its
`Threat ID` or `Threat Name` is sender text of an unknown schema, so its
bucket is host, `channel`, `provider` and `id`, and repeats are counted
across it whatever their fields. The events of "Sysmon and services" and of "Security settings" take the
threats those sections state.

Every event threat, here and in the sections below, is also subject to a
storage bound. After applying the event's threat rules, kvakk replaces a threat longer than 1,024 UTF-8
bytes or starting with the reserved literal `sha256:` with `sha256:`
followed by the 64 lowercase hexadecimal digits of the SHA-256 of the
whole threat's UTF-8 bytes. The replacement is the threat stored, used
for R5 and shown in alert headlines and summaries. The stored event body,
fields shown from it and severity are unaffected.

**Duplicate events.** An event is a repeat of one already stored from the
same host when `channel`, `record`, `time`, `provider`, `id`, `level` and
`fields` all match; `message` and unknown fields are not compared, since
rendering depends on the locale and installed message files. A repeat is
stored with its post and not alerted again. The record ID alone does not
identify an event: it may restart when a channel is cleared. Where all of the compared fields match but are not the
same event (a VM restored to an earlier state), the repeat is suppressed;
this is accepted, as the original already alerted.

The 200 says how much of the post was new:

```json
{"ok": true, "id": "6f1d2c3a-1b7e-4c1d-9a54-0c2f3e9d8a11", "new": 1, "known": 0}
```

### What the sender owes

The sender's delivery is at least once: every selected event it reads reaches
kvakk, and kvakk's duplicate rule absorbs a repeat. What it cannot read it
reports ("Collection gaps"), but for the limits this section and the next name
as accepted.

- **Cursor.** Per channel, the sender keeps an anchor: the `record` and
  `time` of the last record it processed, including records it filtered out
  and records it could not read, or none. It reads records above the
  anchor's record. The `time` is taken from the record's XML without parsing
  it, and is empty when the record does not give one.
- **Queue before cursor.** The anchor moves only after every selected event
  through that record is durably queued. A crash between queueing and moving
  the anchor re-reads and re-queues those events; kvakk absorbs the repeat.
- **One reader.** Capture (reading channels, writing posts to the queue,
  moving anchors) runs under one lock shared by every run. The lock is
  never held across network I/O, and no run's sending (draining the
  queue, a heartbeat) ever waits for another run: a stuck send cannot keep
  a later run from capturing or from sending its heartbeat.
- **Continuity.** Record IDs within a channel run one by one. The sender
  reads every record of the channel, unfiltered, and chooses afterwards
  which to send, so the record numbers it sees have no gaps of its own
  making. Before reading, the sender checks that the record with the
  anchor's number is still in the channel with the anchor's time. After
  reading, it checks the anchor again the same way. Windows
  offers no read of a channel as one consistent view, so the check after
  the read is what catches a clear between the first check and the read:
  the record with the anchor's number is then gone, or is a different
  record with a different time. If both hold, the log is the one it was, and
  what was read stands, but for missing numbers (below). If either fails, the
  channel was cleared, wrapped
  past the anchor, or renumbered before or during the read, and events
  after the anchor may have gone unread: the sender reports a gap (below)
  unless the oldest record now in the channel is exactly the anchor's
  record plus one (the log wrapped and nothing unread was lost). An
  empty channel with an anchor is a gap. So is a log that lost its last
  records, the anchor's among them, to a power loss or a crash; what shows of
  that goes with the report ("Lost tails").
  A gap report is queued durably before the anchor is replaced or cleared,
  so a crash cannot turn a detected gap into a quiet start.
- **Missing numbers.** With the anchor in place before and after the read, a
  number that is skipped is missing from the log itself (kvakk-sender 3.16.0,
  PowerShell, and 4.12.0, compiled). Having seen the later record, the sender
  asks for the missing one by itself, and takes it if it is given. Else what
  precedes it is kept, and at the missing number the read is a failed one: id 2,
  naming it, and the anchor stays before it. A record that only shows late is
  thus still read, if the next look gives it. The sender saves which numbers
  were missing in that read of up to 2,000 records, and when, as `looks` in `state.json`. A read a minute later
  or more, by the sender's clock, which is as a rule the next periodic run's,
  passes those of them that are still missing: each unbroken run of numbers is
  reported once, as one id 5 ("Collection gaps"), and the anchor goes on to the
  records after it. A run of numbers that has grown is looked at twice again. So
  missing numbers hold their channel up until such a later read and do not stop
  it. A record that shows after that is not read; the id 5 has told of its
  number. Of a run of numbers only the first is asked for by itself. A look is
  dropped when the anchor is set, and when continuity fails, since it was at the
  log as it was. A clock set back to before it starts it over, and so does an
  older sender, which drops it.
- **Numbers running backwards.** If a record has a lower number than the one
  before it, or nothing follows the anchor's record though it is not the newest,
  the numbers cannot tell what is new: a failed read, id 2, on every run, and the
  anchor stays.
- **Stale results.** Windows can end a query because the channel was cleared or
  wrapped under it. If that comes before the first record, it says nothing of what
  the log holds, so it is never taken for an empty log, a gap or one bad
  record. The sender makes the query again, up to three times in all (the
  PowerShell sender up to three times by each of the two readers it has for a
  single record). If it is stale every time, the read is a failed one, id 2,
  unless the log is then seen to have been cleared or wrapped, which goes by the
  rules for that. Stale after some records, the read ends there, and those are
  judged like any others.
- **No silent pass.** A turn of a channel ends with records kept, or the
  channel verified to hold nothing new, or an id 1, or an id 2. Only after records
  were kept, or an id 1 was reported, in the same run does the sender leave a log
  that changes under it to the next run without a word.
- **Reading again.** After that the sender reads the channel from the latest
  of its marks still in the log, if there is one ("Lost tails"), else from its oldest
  record, inclusive, and the oldest may be overwritten at any moment on a log
  that wraps all the time (kvakk-sender 3.15.0, PowerShell, and 4.11.0,
  compiled). What follows of the oldest holds for a mark too. So the newest record is sampled before the oldest. The oldest must
  be the first one read, also where it gave no time, and the newest must still
  be there after the read, with its time: the log was then not cleared meanwhile, and what was read
  stands, though its first records may be gone by then. Where the time of the
  newest cannot be read, the record that reading began at must still be there
  instead. If the log wraps past the record to begin at, reading begins at the
  oldest one left, unless that is above the newest sampled. Records lost that
  way belong to the gap reported, whose `oldest` is as first noticed; if none
  was, because the oldest record did follow the anchor, it is reported then.
  When nothing can be kept the anchor stays, and the next run tries again, and
  reports the gap again if it still finds one. If no gap was reported either,
  that is a failed read.
- **Turns.** A channel with more to read than a run gets through must not keep
  the others from being read (the same versions). A run reads the channels in
  turns of one slice of 2,000 records, or one first read. Each gets a first
  turn before any gets a second, in the config's order, but for `Application`,
  which comes just before `System` ("Sysmon and services"). One with more to
  read then goes behind the others until the reading part of the run budget is
  spent. If the run ends before each channel had a turn, cut by the budget or
  killed in a read, the next one begins with the channel after the last that
  had one, which `state.json` names as `turn`. A turn counts from its start,
  so one the run is killed in is had. The budget is looked at only after a
  first turn (kvakk-sender 3.17.0, PowerShell, and 4.13.0, compiled), so every
  run that gets the capture lock and can read its state gives one, however late
  it is, unless its captures keep ending for reports ("Stopped reads", below). So a channel gets a turn in every run that comes that far, and
  else within as many such runs as there are channels, as long as `turn` can be
  saved. An older sender drops it, and then begins with the first channel.
  What a channel loses because it is always behind, it reports as a gap.
- **Time to send.** Reading may take three quarters of the run budget, and the
  rest is for sending, so that a run with more to read than it has time for
  still sends. The budget counts from when the wait for the capture lock is
  over (the same versions), so that a slow heartbeat, a second look at Defender
  or another run's reading takes nothing from the channels. It is cut to what
  is left of 260 seconds since the run started, as the scheduled task must end a run
  after 5 minutes: later than that a run starts no turn but its first, and sends
  nothing from the queue but the reports under "Stopped reads". The last sending has a quarter of the budget at least, if that
  much is left. One read that goes on longer can use that up, or the run can be
  killed in it, so a periodic run also sends from the queue before it reads
  ("Order on the wire").
- **Stopped reads.** A read that never returns ends with its run, which the
  task's limit kills, or never (the same versions). So before each turn the sender
  saves in `state.json` which channel it is about to read and since when, as
  `reading`, and takes it out with the save that ends the turn. The capture
  lock goes with the run that held it, so a `reading` found under the lock is a
  turn whose end no run saved: its run was killed or crashed in it, or
  could not save the end. The sender reports it as an id 2 for that channel,
  with the time the turn began in `error`, unless the channel is no longer
  configured. What was read but not kept is read again, and as no read of it
  failed, the file activity detector goes on.
  - **Nothing can be read.** If the capture lock cannot be opened, or
    `state.json` cannot be read, is not what a sender writes, or cannot be
    saved before a turn, the sender reports an id 2 for each configured channel, with
    the reason. The state is tried three times, a second apart. A state file
    that cannot be used is left as it is, and nothing is read: beginning afresh
    would pass over in silence what came after the anchors. Only a file that
    is not there is a first run. With a state that reads but cannot be saved
    the sender goes on reading after the report, since what it finds is still
    worth sending. The run then ends with exit code 1, also where only a report or a
    heartbeat could not be queued, or the state not be saved after a failed read.
  - **Told before the next read.** These reports are sent before the run reads
    anything, ahead of what the queue holds, since that read may never return
    either: the capture ends, its lock is released, the reports are sent, and
    the capture is made again. It ends that way for a report three times a run at
    most, the last time leaving the reading to the next run.
  - **Without the queue.** An id 2 that cannot be queued is
    posted directly, once, after the capture lock is released, and not kept.
    What it tells of is as a rule found again by the next run.
- **No anchor.** A channel with no anchor is read from where the sender's
  duty for it began, which can be before the record that is the newest by
  then, so that a newer one does not hide the one that started the run
  (kvakk#50; kvakk-sender 3.13.0, PowerShell, and 4.9.0, compiled). That is
  not a gap: the sender does not claim what came before.
  - **Recorded empty.** A channel found empty, at its first read or after a
    clear, has a `read` time and no anchor. All it holds later is new, so it
    is read from its oldest record, inclusive.
  - **Never read** (a new install, or a channel newly configured). Before it
    reads any channel, the sender saves for each such one a start, 10
    minutes before that moment, and keeps it until the channel has an
    anchor. So a first read that fails, waits for the next run or finds the
    log changing loses nothing by it. Reading begins at the first record
    whose own time is at or after that start, or in the last 10 minutes (to
    the millisecond); if there is none, at the newest record, whatever its
    time. Ten minutes cover the 5 between periodic runs and as much again
    for a late start, and keep what setting a host up logs to those minutes.
  - **Finding that record.** Times need not follow the record numbers, since
    a clock may be set, so the sender goes through the records and does not
    search them: those with the newest 2,000 numbers, and with the 2,000 before
    those for as long as the ones just gone through hold a recent one. A record whose time cannot
    be read goes with the one after it, and so does a missing number, which is
    then looked at twice as above. If the run budget ends this early,
    reading begins at the earliest recent record found by then, or at the
    first of the 2,000 it was still going through.
  - **The read.** The newest record is sampled first and must still be there,
    with its time, after the first slice is read, or nothing of that is
    kept, which is a failed read, and the next run begins again. If the log wraps past the record to
    begin at, reading begins at the oldest one left. Where the newest's time
    cannot be read, the rule under "Reading again" holds.

What escapes the check for numbers running backwards: a lower one written after
the anchor's record and followed by higher ones before the next read, and one
that is the newest and gives no number itself, when the anchor's time is
unknown or the same as its.

What escapes the continuity check: a channel cleared and refilled between
the checks so that the new record with the anchor's number has the
anchor's time to the 100 ns. That is accepted. So is the case of an anchor
with no time, below.

What the reports of stopped reads leave, accepted: while the state cannot be
saved, a read that never returns is not noted, and the same channel may come
first each time. The word that the state cannot be saved has gone out by then. A
`reading` whose report could neither be queued nor delivered is lost once the
next turn is noted. A crash can report a channel twice. A failed read whose
detector reset could not be saved before the run ended leaves the activity as it
was before that read. A run that hangs and that nothing kills holds the capture
lock, and the others only log that: the task's time limit is part of this contract.

What a first read leaves, accepted: a recent record behind 2,000 numbers in a
row that have none, whether their records are older, by their own times, or
missing, or behind the point where the run budget
ended the going through; one older than its start only because the clock was
set forward since; and the records before a start saved by a newer sender and
dropped by an older one that took over before the channel was first read, as
its start is then 10 minutes before the newer one's return. Each attempt
samples the newest record afresh. A start that could not be saved counts from
the next run that needs one. A channel whose first read has failed for
long, or whose records are all recent, is gone through that much further
back, twice. A channel cleared more than once between two reads is read from
its oldest record all the same; the log-cleared events tell of the clears.

### Records that cannot be read

No single record stops its channel (kvakk#64). A record the sender would
have sent or counted and cannot read or parse, for whatever reason, is
reported once, as id 5 under "Collection gaps", and the anchor moves past it
like past any other. It is not a failed read of the channel: no id 2, the
channel's `read` time moves, and file activity counting goes on.

- **Which records.** One that cannot be fetched, since what it was is not
  known, and one whose event ID the sender selects or cannot tell and whose
  XML cannot be had, does not parse, or lacks one of the System values above
  (kvakk would refuse the event). A record
  whose event ID is known and not selected is passed over without a word,
  readable or not.
- **The record or the channel.** When a read fails at a record, the sender
  first makes sure that the channel answers otherwise: past that record,
  or at its oldest or newest. Then it asks for that one record again. If it
  still fails, the numbers of the channel's oldest and newest records say whether
  the channel holds it. Where one of the two cannot be had, it is told by the
  other and the count of records in the log's own metadata. The oldest record
  number in that metadata is never used: it is not in the numbering of
  `EventRecordID`, and Windows has given 1 for a log that began far above it. If
  the channel holds it, the record
  is taken to be unreadable, also where it might be missing. If not, it is gone: the log wrapped past it, which the
  continuity check decides, or it is missing, if there are records after it
  ("Missing numbers"). If the channel gives nothing else either, or its
  metadata cannot be read, or neither its oldest nor its newest record gives a
  number, or nothing can be read after a record that is
  missing, the channel failed: id 2, and the anchor stays.
- **As the anchor.** The time of a record that cannot be fetched is not
  known, so its anchor has none, and the continuity check then goes by the
  number alone. An anchor saved with a time, whose record can no longer be
  read or no longer gives its time, does not hold: nothing shows it is still
  the same record, so the sender reports id 1 and reads again ("What the
  sender owes", under **Reading again**).
- **After an update.** A sender that an older version left stuck on such a
  record needs nothing done to its state: it reads on from its anchor.

What this leaves, accepted:

- A read that times out (the compiled sender's, after 120 seconds) is always
  the channel's failure, also when one record causes it every time.
- A channel in which nothing answers, neither any record nor the read past
  them, is a failed channel, though it hold a single bad record.
- A log cleared and refilled past an anchor that has no time is not noticed.
- A record that cannot be fetched straight after missing numbers, or as the last
  one of a log that has some, fails the channel until the log goes on past it;
  the first of these until the log has wrapped past it.
- A record that gives no number, not even in its XML, is taken to follow the one
  before it. After a missing number, and as the last one, it is then not found
  again as the anchor: id 1 and a new read, until the log goes on.
- With no anchor, a channel cleared between the two looks at the same missing
  numbers has them passed after one look at the new log.
- With no anchor, a newest record that gives no number is numbered from the
  oldest one and the log's count, read a moment later, so the newest is then the
  first one whose number could be established.
- A log whose oldest and newest records both give no number is a failed channel
  (id 2) wherever a number is needed of them, until it goes on.
- Where numbers are missing, an oldest record that gives no number is taken to
  have a higher one than it has, and readable records below that can be passed
  over. If the log is being read again after a gap, the id 1 tells of it.
- With no anchor, a read that times out among the recent records is a failed
  read (id 2) on every run until it answers, though the newest record alone
  would read.
- A crash between queueing a record's report and moving the anchor reports
  that record twice if its time is not known, the moment noticed then being
  another, or if the other sender carries on, whose `error` is worded
  differently. A crash at that point does the same to a report of missing
  numbers.

### Lost tails

Windows writes the newest records of a log to disk a while after it takes
them in. A power loss or a crash drops those not written yet, and the log goes
on under the numbers they had. If the sender's anchor was among them, the
continuity check fails and an id 1 is due, as for a cleared log. The sender
(kvakk-sender 3.22.0, PowerShell, and 4.18.0, compiled) tells with it what
shows of the stop, and kvakk decides what that is worth (kvakk#71).

- **Marks.** The sender keeps up to eight earlier anchors of each channel in
  `state.json`, as `marks`: everything up to each was queued. One is kept only
  if it is a minute or 1,000 records from the one before it, and has a time. A log
  that still has a mark, by number and time, is the log it was and was not
  cleared. After a failed continuity check the sender reads it again from the
  latest such mark, whatever became of its end, and what it had already sent is
  a repeat. Marks above that one are then dropped, and all of them where the
  log has none, or was found empty.
- **Marks of System.** Before a capture reads any channel, the sender notes the
  newest record of System. It joins the channel's list, `system_marks`, only
  when that capture reads the channel through, in the save that moves its
  `read` time. So every boot since that read comes after each of them in System, by
  place and not by the clock, which a boot can get wrong. A capture that
  fails moves none, and a System log that cannot be read is no failed
  read of the channel.
- **What shows.** With a mark left in the channel, the id 1 has these fields
  after its own. All times are the records' own but `read`; the look for
  the cut reads the first 2,000 records from the mark on, and no more.

| Field | What it says |
|---|---|
| `survived record`, `survived time` | The last record numbered below the anchor's and, to the millisecond, no later than it |
| `resumed` | The time of the record numbered next, empty when the log ends there |
| `read` | When the channel was last read through, by the sender's clock |
| `boot` | The first boot after the latest mark of System still there: Microsoft-Windows-Kernel-General 12 |
| `unclean stop` | When that boot logged that the system had not shut down cleanly: Microsoft-Windows-Kernel-Power 41, before any later boot |
| `alive` | The last System record before that boot |
| `next boot`, `last alive` | The second boot after the mark, and the last System record before the latest boot; both empty when there was one |

  If any of it cannot be had, or the record after the survivor is missing or
  has no time, or either does not give its own number, the id 1 goes without all
  of them. If the log then wraps past the mark, or turns out to have moved
  otherwise, while that run reads it again, more is gone than the stop
  explained, and an id 1 without them follows.

kvakk takes the gap for a lost tail when each field is there once and all of
this holds; any doubt leaves it a collection gap, critical:

- `oldest` is no higher than `survived record`, which is below `anchor record`,
  and `survived time` is no later than `anchor time`: the log lost only its end.
- `anchor time` and `read` are before `boot`, and `unclean stop` is not.
- `alive` is at most 15 minutes after `read`. With a `next boot`, `unclean stop`
  is before it, and `last alive` is not before `boot` and at most 15 minutes after
  it. A host seen to run on for longer without its channel being read may have
  lost more than a stop takes.
- With `resumed`: `newest` is above `survived record`, and `resumed` is not
  before `boot`, but before a `next boot`. Without: `newest` is `survived
  record`, and there is no `next boot`.

A lost tail is a warning. A client's is counted in the digest, as its other
warnings are, and either is stored with its post. It is not critical because
such a stop costs a log its tail whether or not the anchor was in it: where the
anchor survived, nothing fails and nothing is reported, though records written
after the last read may be gone just the same. Paging for the one and not the
other would go by chance. It is not silent, since the records lost are lost
for good, in unknown number, and since it is likely and never proven. The
records that did survive are read and alert as always.

What this leaves, accepted:

- An administrator can cut the power to be rid of what was just logged, and can
  forge logs and times. The warning, or the digest's count, and the stored
  report are then what tells of it, beside the silence of a host that stays off.
- A stop that takes only records after the anchor is not noticed, as before. So is
  a second stop's loss, behind a first one that is told of.
- A run that fails or is killed after it told of a lost tail, before it has read
  the log again, leaves the rest to the next one. If the log has by then wrapped
  to the very record after the anchor's number, that one reports no gap, and the
  warning stands alone.
- System loses its own tail too, so the host may have run on some time after
  `alive`, and the 15 minutes do not count that.
- A clock that a boot sets back can misplace the cut or make the times fail to
  fit. The first shows a wrong record as the last survivor, and changes nothing of
  what is read; the second leaves the gap critical.
- These gaps stay critical though a stop explains them: with an older sender, or
  before a new one has saved its marks; a tail longer than the marks reach; a
  cut whose last survivor or, if the log goes on, the record after it is not
  among the first 2,000 read from the mark on, however short the tail; a channel that
  had no record between two stops; and one whose marks of System are gone.

Either side can be updated first. An older kvakk ignores the added fields, and
an older sender does not send them; both page at critical as before. An
older sender drops the marks from `state.json`.

### Collection gaps

The sender reports anything that means events may have gone unread, as an
event in an `events` post with `channel` and `provider` `kvakk-sender`,
`record` 0, `level` 1, and `time` the moment it noticed, or for an id 5 the
time of the record it is about, where that is known:

| `id` | When | `fields` |
|---|---|---|
| 1 | The continuity check failed, or could not be made because the anchor's record can no longer be read | `channel`, `anchor record`, `anchor time`, `oldest`, `newest` (empty when the channel is empty); and where an unclean stop shows, those of "Lost tails" |
| 2 | The sender could not read a channel, or a turn of it was never recorded as done ("What the sender owes", under **Stopped reads**) | `channel`, `error` |
| 5 | The sender could not read one record, and has moved past it ("Records that cannot be read"), or a run of numbers missing from the log ("What the sender owes", under **Missing numbers**) | `channel`, `record` (its number, or the first missing one), `event` (its event ID, empty when that cannot be known), `error` (at most 300 characters; for missing numbers which ones, and where the log goes on) |

Id 3 is a file activity report and id 4 a 7036 the sender could not read
(both in "Sysmon and services"), not gaps. A kvakk older than id 5 alerts on
one as an unrecognised event, at critical too, without its fields.

kvakk alerts all three at critical: a gap is the situation in which a detection
could have been missed. The one exception is an id 1 that "Lost tails" makes a
warning, a kind of its own, so it never shares an R5 window with a critical
gap. A gap that coincides with a log-cleared event for
that channel is still a gap, alerted on its own: events may have been
cleared before the sender read them, and whatever backup the clear made,
if any, is then the only copy. None is ever folded into another event.
An id 1, an id 5, and an id 2 without `channel`, page at once. An id 5 is
never held, and opens and ends no episode (both below), since no later read
brings its record back.

An id 2 naming a channel is held for the collection-gap grace
(`gap_grace_minutes` in `[timing]`, 10 minutes by default; 0 pages at
once): the one critical alert kvakk holds back. A two-second blip, read
again on the next pass with nothing missed, is not something the owner
acts on; a channel that stays unreadable is. When the report's channel has
no episode open (below), no R5 window open and no hold pending, it is
stored as held (not alerted, not counted by kind) and opens a hold whose
deadline, its arrival plus the grace then configured, is stored with it;
every later id 2 for that channel joins the hold while it is pending, and
a changed grace applies only to holds opened after it. A fresh heartbeat
that becomes current and shows the channel read again (as below) at or
before the deadline resolves the hold: nothing is pushed, and the next
daily digest lists the channel as briefly unreadable, "readable again
after" the span from the first report's `time` to the read's, both by
the sender's clock. Once the deadline has passed with the hold pending,
kvakk pages at critical under the channel's R5 key, naming the channel,
the grace, the first report's time, how many reports the hold took in,
and the first report's error when given. The episode below begins as if
the report had paged at once; a
clock set back by more than the grace ends the hold too, and the page
says so rather than claiming the grace elapsed. The page is decided by
the passage of time, like a silence, so either can come first. A report
that reaches kvakk after a heartbeat already showed a later read is held
all the same, and pages unless a later heartbeat shows a read after it.

A hold ends with the watch of its host. When kvakk starts with a config that
removes or renames a host, or gives its name to another tailnet node, it
pages what is held under that name before it stores the new watch, however
much of the grace is left: nothing that comes later under another name ends
the hold, and a renamed token host cannot be told from one removed and
another added. The page says that the channel was not reported read again when
kvakk was about to stop watching the host under this name. The same holds for
the three warnings that wait, a network sensor flag ("Security settings"), a
SQL Server stop ("Sysmon and services") and a firewall rule delete ("Security settings"). A kvakk before this rule dropped such
holds unpaged unless their deadline had passed.

A gap paged in the digest counts as one collection gap; held reports count
nothing.

The sender reports id 2 on every pass that fails to read the channel,
not only the first, so R5 summarises a failure that goes on at critical,
once per window. An id 2 naming a channel that pages (at once, or by its
hold's page) opens an episode, as a live
state rule's alert does (see "State rules (R3)"): it ends when a fresh
heartbeat that becomes current carries, in `read`, a time for that
channel strictly later than the `time` of the latest id 2 stored for it
from that host. kvakk then says "readable again" for the channel, at
the priority of the "back" message, with any repeats the ending window
counted, and a later id 2 is held afresh under the grace. Both times are the sender's
own; a sender clock stepped back can delay or bring forward that ending,
the same tradeoff as current state's. A `read` that is not an object of
channel names to times is judged as absent and raises no alert of its
own. Every value must be a time, even under an empty name, which kvakk
then skips. A malformed map settles neither a hold nor an episode and
does not affect freshness.
An id 2 with no `channel`, and an id 1, have no episode: an id 1 means
records may be lost, which no later read undoes. A channel the sender
stops reading keeps its episode open and is never called readable; the digest
names it as not cleared. An
id 2 stored before kvakk knew `read` has its episode open too, and the
first heartbeat showing a later read of its channel ends it.

### Logons

The sender sends every Security event 4624 from provider
`Microsoft-Windows-Security-Auditing` whose `LogonType` field is `2`, `10`
or `11` (console, RDP, cached), or `7` (an unlock, which Windows also
writes for a session reconnect; "Known logons" below; kvakk-sender 3.10.0,
PowerShell, and 4.5.0, compiled), and no other 4624, and no 4625. A type 7
starts no event-triggered run of its own. It selects
them from the Security channel's unfiltered read under that channel's
existing anchor, by the raw XML value, on event-triggered and periodic runs
alike, and sends their fields as for any event, preserving the raw
`TargetUserSid` string from the event XML. A sender that starts
selecting logons does so from its anchor at that moment; records it read
before are not revisited. The host must audit successful logons (Audit
Policy, Logon/Logoff, "Audit Logon", Success); without it Windows writes no
4624 and nothing tells kvakk so.

kvakk sorts each such event, once, when it is stored:

- **A logon** (exactly one `LogonType`, written `2`, `10` or `11`) notifies
  the owner at its own priority below a warning, as a message of its own,
  every one of them: R5 does not fold logons, but for a program's (below). On a client it is counted
  in the digest instead (`requirements.md` point 17), as a reconnect is.
  The message shows every
  `TargetUserName` (the first three if the name repeats, and how many
  more), `TargetDomainName`, `IpAddress`, `WorkstationName`, the logon type
  and the event's own `time`. A logon's or reconnect's values, and a staff
  row's account in the digest, are written as Windows writes them: no
  quotes, backslashes single, deceptive characters escaped (`delivery.md`,
  "Messages"), each cut to its first 80 characters and `...`.
- **A program's logon** (a type 2 or 11 a program asked for, "Program logons"
  below) notifies as a logon does, but R5 folds its repeats.
- **An excluded logon** is stored and neither alerts nor counts in the
  digest. Either of these conditions is sufficient:
  - Exactly one `TargetUserSid` identifies SYSTEM (`S-1-5-18`), LOCAL
    SERVICE (`S-1-5-19`), NETWORK SERVICE (`S-1-5-20`), Window Manager
    (`S-1-5-90-0-<RID>`) or Font Driver Host (`S-1-5-96-0-<RID>`). The RID
    is an unsigned 32-bit decimal integer without leading zeros.
    Built-in exclusions depend only on this field.
  - Its account is in the config's `[logins] exclude`, on every host.
- **A staff logon** is stored, never notifies, and is counted in the
  digest per account: its account is in the `staff` list of the host it
  came from (for servers such as RDP servers, where staff log on and
  reconnect many times a day). A staff member logging on to a
  host whose list does not name them notifies as usual.

The config's accounts, in both lists, are exact and domain-qualified,
`DOMAIN\name` (exactly one backslash, both sides non-empty, no wildcard,
at most 256 bytes; at most 100 staff per host). A logon's account is its
one non-empty `TargetDomainName` and one non-empty `TargetUserName`; a
missing, empty or repeated one matches neither list, and the logon
notifies. Windows writes the NetBIOS domain there (`EXAMPLE`, not
`example.local`), and on a standalone server the computer name. A
bare name would match across domains, where the same name can be an
active staff account in one and an offboarded, blocked one in another,
which must notify. Domain and name match without regard to case, each
character uppercased on its own where Unicode maps it to one character,
with no trimming or normalisation (the project's rule; for ASCII names it
is Windows'). An account may not be both excluded and staff on a host:
the config is refused. A staff logon stores the matching `staff` entry as
written, which the digest shows as its row, so case variants of one
account share a row and a later config edit does not rewrite it.
- **A known logon** is stored, never notifies, and is counted in the
  digest per account and address ("Known logons" below), or per account,
  program and caller ("Known program logons" below).
- **An unlock** (one `LogonType`, written `7`) is stored only, neither
  alerted nor counted, except for an account with a known logon on that
  host ("Known logons" below).
- **Any other 4624** (another logon type, or a `LogonType` missing,
  repeated or not written as a plain decimal number) is a sender defect and
  critical. Its threat is `type N` for another type, else `LogonType
  missing`, `LogonType repeated` or `LogonType invalid`, so one defect does
  not hide another.

**Linked tokens (kvakk#41).** Windows can write two 4624s for one
interactive logon. Send both unchanged. Both are new events for the
acknowledgment. The first notifies or counts immediately. The matching
second is stored only (kind 46), even across posts or a receiver restart.
An exact duplicate never opens or consumes a match. Exclusions still
apply independently at storage time and excluded events never pair.

The receiver checks the last 128 unmatched candidates for this host in
store order. Each can match once. The two event times must be within one
second and the two distinct, nonzero hexadecimal IDs (`0x` or `0X`,
up to a u64) in `TargetLogonId` and `TargetLinkedLogonId` must be
reciprocal. A program's logon pairs as any other that notifies, and a
known program's only with one matching the same entry, so a half no entry
accepts keeps its own decision. Both
records must agree on staff or known logon status, `LogonType`, nonempty
`TargetDomainName` and `TargetUserName`, and the values or absence of
`TargetUserSid`, `IpAddress` and `WorkstationName`. These fields compare
byte for byte. How the config spells the entry is not compared: one whose
accounts are respelled between the halves is the same entry, and the logon
is counted under the first half's spelling. A repeated field in this check
prevents pairing. An unmatched record keeps its own decision, also when
kvakk later reads its store again.

**Program logons (kvakk#54).** A program can ask Windows for an
interactive logon itself, as a service does to check a password it holds.
Windows writes a 4624 of type 2 for it, as for a sign-in at the console,
but with `LogonProcessName` `Advapi`, where its own sign-in writes
`User32`. Where it accepts cached credentials for the logon, as when the
server cannot reach a domain controller, it writes type 11 instead
(kvakk#66). An alert for a 4624 with exactly one `LogonType`, `2` or `11`, and
exactly one `LogonProcessName` that is `Advapi` (surrounding spaces
ignored, ASCII case-insensitively) says "requested by a program", never
"console", with "cached" for type 11, and also shows `ProcessName` (its last 80 characters),
`SubjectDomainName` and `SubjectUserName`: the program, and the account it
ran as. It does not say that nobody was at the screen: a person may have
started the program or typed the password into it. Any other type 2 says
"console" and any other type 11 only "cached", one by `runas` (logon
process `seclogo`) included.

A type 2 or 11 logon with that `LogonProcessName` is a kind of its own
(kind 50) when its `IpAddress` is
exactly one `-`, and each of `TargetUserSid`, `TargetDomainName`,
`TargetUserName`, `ProcessName`, `SubjectDomainName` and
`SubjectUserName` is there once, is not blank or `-`, holds no control or
line-separating character and, but for the SID, no `|` (nor, for a
domain, a `\`). Exclusions and staff are judged first. It
notifies as a message of its own at a logon's priority, but under R5: its
threat is `DOMAIN\account|program|DOMAIN\caller`, compared as written, so
the first notifies, and the same program, run as the same account, logging
the same account on again within the window is counted in the window's
summary. Another program, account or caller has a window of its own. The
logon type is not in the key: a cached logon counts as a repeat of one of
type 2, and the summary does not say which were cached. The
key is the names reported: a replaced executable at the same path, or a
use of the same password by an intruder inside that program, counts as a
repeat while windows with repeats follow one another, as for any notice or
critical alert (a warning's window has none after it). On
a server it is not merely counted in the digest, since a program that
suddenly holds an administrator's password matters; on a client it is, as
any logon there. Where a field is in doubt, or the threat would be stored
as a hash (above, the storage bound), the logon is an ordinary one and
each notifies. One stored before this rule, or of type 11 before it covered
that type, stays so.

**Known program logons (kvakk#55).** A service that checks its password
for as long as it runs would send a summary every window. Once such a
logon has been looked at, the receiver's config can list it for the host
(`known_program_logon` under a `[[host]]`, each with `account`, `program`
and `caller`; at most 100 per host together with `known_logon`). A logon
of kind 50 as defined above that matches an entry of its host in all three
is a known logon instead (kind 47): stored, never notifying, and counted in
the digest under `DOMAIN\account by "program" as DOMAIN\caller`, as the
entry spells them. Any other logon keeps the decision it has without the
entry: one that differs in one of the three, is on another host, is of
a type or logon process kind 50 does not cover, or has a field in doubt.

- `account` is `TargetDomainName\TargetUserName` and `caller` is
  `SubjectDomainName\SubjectUserName`, both spelled and compared as the
  config's other accounts. For a service running as SYSTEM the caller is
  the computer account, such as `WORKGROUP\SERVER-01$`.
- `program` is the whole `ProcessName`, compared byte for byte, letter case
  included. It must begin with an ASCII letter and `:\` and hold no `/` and
  no empty, `.` or `..` component; a program on a network share, or one
  Windows names by a device path, cannot be listed. An
  alert shows only the last 80 characters of a long path, a window's
  summary all of it.
- An account that is also excluded, or staff on that host, is refused,
  since those come first and the entry would never be read. So are a
  duplicate, a value the rules above bar (a blank or `-` part, a control or
  line-separating character, `|`), one holding `"`, and an entry whose
  threat would be stored as a hash. A value within these rules loads even
  if it is misspelt, and then matches nothing.

An entry changes only what arrives after kvakk restarts with it. A window
already open then still ends with one last summary if it counted repeats.

kvakk knows such a logon by the names Windows reports, so adding an entry
accepts every logon under those names, whatever it is for: one by a
replaced executable at the same path, one by anybody who can make that
program log the account on, and one to another account later created under
the same name (its SID is not compared). It also accepts a cached logon
(type 11): while the server cannot reach a domain controller, Windows may
accept a password since changed in the domain, or an account since disabled
there, and the digest does not tell those logons apart. Therefore never list a program
that runs what others give it, such as `powershell.exe`, `svchost.exe` or
`w3wp.exe`, nor one in a folder ordinary users can write to. Only the count
in the digest still shows a change, and the digest is never pushed to the
phone: `kvakk --history` on the receiver prints it (`delivery.md`, "The
daily digest"). A service that checks every 15 minutes makes about 96 a
day.

**Session reconnects.** Reconnecting to a disconnected session writes no
4624 of a logon type that notifies (Windows writes one of `LogonType` 7,
an unlock) but a Security **4778** (a session reconnected). The sender also
sends every 4778 from `Microsoft-Windows-Security-Auditing`, selected the
same way; the host must audit it (Logon/Logoff, "Audit Other Logon/Logoff
Events", Success). Without it, a reconnect to a session left disconnected
(an Administrator's, say) would send nothing. kvakk treats a 4778
as a logon: a notice of its own, never folded by R5, counted with logons
in the digest. It is called a session reconnect, not RDP: Windows also
writes it for Fast User Switching. The message shows every `AccountName`
(the first three if it repeats), `AccountDomain`, `SessionName`,
`ClientName`, `ClientAddress` and the event's own `time`. A 4778 carries no
SID, so the built-in exclusions cannot apply; its account for the config's
lists is its one non-empty `AccountDomain` and `AccountName`, as above, so
a staff reconnect is counted in the digest (as a reconnect, apart from
logons) and an excluded one stored.

**Known logons (kvakk#51).** The receiver's config can list, per host, an
account together with an address it is expected from (`known_logon`
under a `[[host]]`, each with `account`, spelled as the lists above, and
`source`, one IP address; at most 100 per host together with
`known_program_logon`). An account may have several entries on a host,
each with an address of its own: a second workstation, say, or one the
server sees by IPv4 and by IPv6. The same account and address twice is
refused. So is an account that is also
excluded, or staff on that host, since either would quiet it
from anywhere. Addresses compare as addresses, an IPv4-mapped IPv6 one as
its IPv4 address. Each match takes exactly one of every field it reads.
What such an account does on that host is judged so, where a listed
address is one listed for that account on that host:

- **A 4624 of type 10** whose `IpAddress` is a listed address is counted. Types 2
  and 11, and any other address, notify as any logon does.
- **A 4624 of type 7** whose `IpAddress` is a listed address is stored
  only, as evidence for a reconnect from that same address. From anywhere
  else it notifies as a logon, including a console unlock and an address that is empty, `-`, loopback,
  missing, repeated or unreadable. So does one whose account cannot be
  read, on a host with any entry. A listed account reconnecting from
  elsewhere therefore gives two notices, its 4624's and its 4778's.
- **A 4778** whose `ClientAddress` is a listed address is counted only if
  an unused type 7 stored as evidence for that account at that same address
  is within 2 seconds of it, by the events' own times, in the same post
  (before or after it there) or an earlier one, and no type 7 of that
  account (or of an unreadable one) in those posts and within those 2
  seconds came from anywhere else, another listed address included. Each
  unlock counts one reconnect, the oldest unused one first. The two halves
  of a split token (paired as linked tokens are) are one unlock, near
  whatever is within 2 seconds of either. How the entry was spelled when an
  unlock was stored does not matter. Otherwise it
  notifies. kvakk keeps the host's last 128 unlocks, and counts no
  reconnect whose 2 seconds reach back to one it has dropped. Where its
  store holds a counted reconnect these rules find no unlock for, one an
  older kvakk matched otherwise, no unlock stored up to then, in the same
  post included, backs another.

The digest shows a count per `DOMAIN\name from address`, logons and
reconnects apart. The decision is made once, when the event is stored.

Why a 4778 is not enough: Windows documents the Remote Desktop client
address as reported by the client itself, not to be used to authenticate
it, and does not say that a 4778's `ClientAddress` is anything else.
`ClientName` and a 4624's `WorkstationName` are names the client gives.
None of the three quiets anything alone. A 4624's `IpAddress` is what the
service that authenticated the user told Windows. Microsoft does not
document that this is the connection's own peer address for Remote
Desktop, so an entry rests on an assumption, and adding one accepts:

- **The address is the one Windows records.** Before adding an entry, log
  on once from a machine whose own address differs from the one the server
  sees (behind NAT, say) and look at the 4624: it must show what the
  server sees. That checks the path tested, not every way to authenticate.
- **The reconnect's match is inferred.** No documented field joins a 4778
  to its type 7. Someone with the password who claims the source within 2
  seconds of a genuine unlock from it could have their 4778 counted as
  that one, if no type 7 of their own is stored by then. Their own type 7,
  whenever it comes, still notifies, unless they are at another address
  listed for that account on that host: it is then stored only, and the
  digest can show the reconnect under the wrong address.
- **Whoever holds the address is the workstation.** Never list a NAT, a
  gateway, a jump host or an address that is handed out again. A new entry
  replaces no other. When a workstation is replaced or retired, remove every
  entry for its addresses and restart kvakk before another machine can get
  one. Until then, whoever holds it can use an account listed there for an
  RDP logon that notifies nobody.

Anything else in doubt costs a notice: a type 7 that reaches kvakk after
its 4778, two reconnects closer together than their unlocks can tell
apart, or a sender that does not yet send type 7 can each leave a 4778
notifying.

### Attack surface reduction blocks

A Defender **1121** says that an attack surface reduction (ASR) rule
blocked something. It is a warning, and each rule has its own R5 bucket
("POST events", under **The threat**). The alert gives the rule by the name
Microsoft's rule reference has for its `ID`, or the `ID` where that list
has none or it is not a GUID, then `Path`, `Process Name` and `User` as
Defender labels them. A repeated field is named as repeated, without a
value.

Microsoft does not document what `Path` and `Process Name` hold. It differs
by rule, so kvakk does not say which of them did it, except under one rule.

**The LSASS rule (kvakk#56).** "Block credential stealing from the Windows
local security authority subsystem"
(`9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2`) guards one target, so the other
path is the program. Published events show both orders: older Defender
versions write `lsass.exe` as `Path`, newer ones as `Process Name`. A block
under this rule reads as a program opening LSASS when

- `ID`, `Path`, `Process Name` and `User` are each there once;
- exactly one of the two paths is `C:\Windows\System32\lsass.exe`, compared
  ASCII case-insensitively;
- the other is a full path from a drive letter, with no `/` and no empty,
  `.` or `..` component;
- neither it nor `User` is blank or `-`, or holds `"`, `|`, a control
  character, U+2028 or U+2029, and the threat below is stored as it is, not as a hash.

Its alert then says `"<program>" tried to open
"C:\Windows\System32\lsass.exe" as "<user>"`, each value whole, with
deceptive characters escaped (`delivery.md`, "Messages"), and the
rule. It does not show the event's command lines, which can carry
credentials, but for one name of a service (below). Its threat is
`<rule>|<program>|<user>`, the same in both orders, so
on a server each program and user warns by itself, and a harmless
program's block never hides another's within the window. A block under this
rule that does not read so, such as one of another target, shows its fields
as any rule's does, and its threat is the rule, a space and every value of
`Path`, `Process Name` and `User` as JSON, hashed if over the storage
bound, so it has a bucket of its own too.

**Services in `svchost.exe`.** Many services run in that program as one user,
so there the threat has a fourth part, `|service <name>`, or `|group <name>`
where the command line names no service, and the alert, the summary and the
digest say it after the program: `(service SysMain by its command line)`.
So each service warns by itself. It is read from `Target Commandline`, only
where `Process Name` is `lsass.exe` and the field is there once (why is said
under **Known by command line** below), and only from a line that reads as
Windows starts a service:

- the program of the block, whose file name is `svchost.exe`, both compared
  ASCII case-insensitively;
- then, each after one or more spaces, `-k <group>`, and at most once each
  `-p` and `-s <service>`, in any order and nothing else, but for spaces at the end;
- each name 1 to 64 ASCII letters, digits, `_`, `-` or `.`, not beginning with
  `-`.

Any other block of `svchost.exe`, and one whose threat would be too long with
the part, has the threat without it, and all such as one user share a bucket.
So do services of one group whose lines have no `-s`. The name is what the
line says, no proof of which code opened LSASS. The form bounds what is shown
of a command line to one word where a service's name stands, but cannot prove
that word harmless. Whoever starts a
`svchost.exe` with a line of this form chooses the name shown, and can get a
warning for each new one, as for each new program. Blocks
stored before this rule keep their threat of three parts. A window open under one
takes in only blocks that still have it, and ends on its own.

**Known LSASS accesses (kvakk#56).** Security and backup products open
`lsass.exe` as a matter of course, and Microsoft documents that this rule
logs many blocks that do no harm. Once such a program has been looked at,
the receiver's config can list it for the host (`known_lsass_access` under
a `[[host]]`, each with `program` and `user`, both required; at most 32 per
host; two optional keys, below, narrow an entry). A block that reads as a
program opening LSASS, from that host, with both equal to one entry's byte for
byte, letter case included, and all else that entry asks for, is kind 51:
stored, never alerted, and counted in the digest by its threat, so per program
and user, and per service in `svchost.exe`. Any
other block keeps the decision it has without the entry: the same program
blocked by another rule, opening something else or run as another user,
another program, another host, or a field in doubt.

A config is refused for a `program` or `user` that breaks the last two
conditions above, a `program` that is `lsass.exe` itself, an entry whose
threat would be stored as a hash, a duplicate, and what the two optional keys
rule out. Nothing else is checked: any other value loads, and one that differs from what Defender
writes, if only by a space at the end, matches nothing, so the blocks go on
warning.

Copy both values from the alert. Where it shows an escape such as
`\u{202e}`, the value holds that character, not the text of the escape:
look at the program before listing it at all. An entry changes only what arrives after
kvakk restarts with it. A window already open then still ends with one last
summary if it counted repeats.

The rule goes on blocking a listed program; the entry only stops the
warning. Do not exclude the program from the rule in Defender instead,
which would let it open LSASS. kvakk knows the program by the path and user
Defender reports, not by its file or signature, so an entry also accepts a
replaced executable at that path and code injected into that program.
Therefore never list a program that runs what others give it, such as
`powershell.exe`, `rundll32.exe` or `svchost.exe`, nor one in a folder
ordinary users can write to, but for `svchost.exe` as the next paragraphs
say. Only the digest's count still shows a change,
and the digest is never pushed to the phone: `kvakk --history` on the
receiver prints it (`delivery.md`, "The daily digest").

**Known by command line, and only after a boot (kvakk#61).** On some hosts a
Windows service in `C:\Windows\System32\svchost.exe` tries to open LSASS once
at every boot. Many services run in that program as the same user, so an
entry may carry two more keys, each of which narrows it. An entry whose
program's file name is `svchost.exe`, in any letter case, must have both, or
the config is refused.

- `command_line`: it then matches only a block whose `Process Name` is
  `lsass.exe` as above and that has `Target Commandline` once, equal byte for
  byte. In published events of that order the field is the command line of the
  program in `Path`. None was found of the older order with a command line:
  there it could be that of LSASS, the same whoever opens it, so such a block
  never matches an entry with this key. Nor does one whose field is missing or
  empty, as in some published events. A blank value or `-` is refused.
- `after_boot_minutes`, 1 to 15: it then matches only a block whose post
  states `boot` and whose `time` is from that boot to so many minutes after
  it, and not after the post's `sent`. The boot stated is the last one when
  the block was read, so a block read only after another boot does not match;
  of two reports of one block the first stored decides.

A block that no entry matches has the decision it has without them. One
that matches is kind 51 like any known access and never opens a dedup window
or counts in one. Entries for one program and user must each have a
`command_line` of their own: one without it would take in all the others
leave out, so it must be the only one, and any other pair is refused.

Read the command line in the event's XML on the host, or on the receiver
with `scripts/show-event.py STORE RECORD "Target Commandline"`, and see that
it is the service expected before listing it. The script prints a backslash
doubled; in the config, in single quotes, it is written once, and a space at
the end belongs to the value:

```toml
[[host.known_lsass_access]]
program = 'C:\Windows\System32\svchost.exe'
user = 'NT AUTHORITY\SYSTEM'
command_line = 'C:\Windows\system32\svchost.exe -k LocalSystemNetworkRestricted -p -s SysMain'
after_boot_minutes = 5
```

What this accepts: in those minutes, attempts by code inside that service,
or by any process with that program, user and command line, however many.
Without `-s` the line names only a group, and every service in it is
accepted. The threat never holds the command line itself. Entries of a program
other than `svchost.exe` that differ only in it share a digest row, and
so do two lines that name one service.

No other rule has such a list, since its blocks do not say which path did
it.

### Sysmon and services

On the hosts where the operator enables this collection (aimed at an IIS
web-shell kit that loads a payload in memory and has `MSBuild.exe`
encrypt files to `*.sorry`), the sender reads `Microsoft-Windows-Sysmon/Operational`
(provider `Microsoft-Windows-Sysmon`) under the rules of "What the sender
owes", unfiltered, and selects from it. Sysmon's own configuration decides
what is written at all; the continuity check cannot see an event Sysmon
was configured not to log, so the hosts' Sysmon rules must log process
creation and file creation for the cases below. Paths are compared by
their final component (after the last `\` or `/`), ASCII case-insensitively.

The sender sends:

- **Sysmon 1** (process create) whose `ParentImage` is `w3wp.exe` and whose
  `Image` is `msbuild.exe`, `cmd.exe`, `powershell.exe` or `pwsh.exe`, or
  whose `OriginalFileName` is `MSBuild.exe`, `Cmd.Exe`, `PowerShell.EXE`,
  `pwsh.dll` or `pwsh.exe` (compared the same way). `vbc.exe` and `csc.exe`
  under `w3wp.exe` are ASP.NET compiling and are not sent.
- **Sysmon 1** whose `Image` is `msbuild.exe` or whose `OriginalFileName`
  is `MSBuild.exe`, under any parent: a production server builds nothing.
  An event matching both rules is sent once.
- **Sysmon 11** (file create) whose `TargetFilename` ends in `.sorry`.
- **System 7036** from provider `Service Control Manager` when SQL Server
  stops: its `EventData/Binary` element, hex-decoded as UTF-16LE up to the
  first NUL, reads `MSSQLSERVER/1` (the default instance) or
  `MSSQL$<name>/1` (a named instance, `<name>` non-empty and without `/`),
  compared ASCII case-insensitively; state 1 is `SERVICE_STOPPED`. The
  companion services (`MSSQLFDLauncher`, `MSSQLLaunchpad$<name>`,
  `SQLAgent$<name>`) are not SQL Server and are not sent. A 7036 whose
  `Binary` decodes to anything else is not sent, but for a start (below).
  Only the code units
  before the first NUL are decoded, strictly: an unpaired surrogate there
  counts as cannot be decoded. `Binary` is not a `Data` element and is not
  in `fields`; the service's name in it, as written, is sent as one more
  field after the event's own, `service` (kvakk-sender 3.14.0, PowerShell,
  and 4.10.0, compiled). A System 7036 on the wire therefore always means a
  SQL Server stop.
- **SQL Server running again** (kvakk#62, the same versions). A 7036 as above
  but for state 4, `SERVICE_RUNNING`, is not sent as a 7036 either. The
  sender reports it about itself: `channel` and `provider` `kvakk-sender`,
  `id` 6, `record` 0, `level` 1, `time` the source 7036's own time, and
  `fields` `record` (the source's record number), `service`, then the
  source's first `param1` and first `param2` where it has them.
- **Application 17147** ("SQL Server is terminating because of a system
  shutdown") from SQL Server itself: provider `MSSQLSERVER` or
  `MSSQL$<name>`, the service's own name. The `Application` channel is read
  for it alone, and just before `System`, so that a 17147 is as a rule sent
  ahead of the stop that follows it. It is not when both are written between
  the two reads, when `Application` could not be read or is more than one
  slice behind, when a run is cut between the two ("Turns" under "What the
  sender owes") and an older sender's next run sends its own posts first, or when
  the 17147's first try fails or is still under way in one run as the stop is sent.
- **A 7036 the sender cannot read.** One whose `Binary` is missing or
  cannot be decoded is not sent as a 7036: the sender cannot tell whether
  it was a SQL Server stop, so it reports that about itself, so a changed
  payload is seen rather than silently missed. It is an event with
  `channel` and `provider` `kvakk-sender`, `id` 4, `record` 0, `level` 1,
  `time` the source 7036's own time, and `fields` in this order: `record`
  (the source 7036's record number), `reason` (`missing` or
  `undecodable`), then the source's first `param1` and first `param2`
  where it has them, as written; a value it lacks is left out. A re-read
  of the same 7036 is therefore the same event, and a duplicate.

Each is sent as any event is. kvakk recognises them by `channel`,
`provider` and `id` and does not re-judge the predicate; it shows the
fields named here. Sysmon 1, Sysmon 11 and System 7036 use the first
occurrence of each named field:

| Event | Severity | R5 threat | Shown |
|---|---|---|---|
| Sysmon 1, a known process configured for its host (below) | counted, not alerted | none (no R5 key) | nothing |
| Sysmon 1, other | critical | `Image`'s final component, lowercased, prefixed `w3wp.exe > ` when `ParentImage`'s is `w3wp.exe`; none without an `Image`; `defect: Image invalid` for a nonempty `Image` ending in a separator | `Image`, `OriginalFileName`, `ParentImage`, `CommandLine` as the word `redacted` when present (a command line can carry credentials), `User` |
| Sysmon 11 | critical | the lowercased extension of `TargetFilename`'s final component (`.sorry`), or the whole name if it has no dot; none without a `TargetFilename`; `defect: TargetFilename invalid` for a nonempty one ending in a separator | `Image`, `TargetFilename`, `User` |
| System 7036, a restart of the host explains it (below) | held up to 15 minutes, then a warning unless the service is back; counted if it is | as for other | nothing until the hold ends; then one warning line for it |
| System 7036, other | warning | `param1` (the service's display name, which names a named instance); none if missing or empty | `param1`, `param2` |
| Application 17147, `kvakk-sender` 6 | stored only | none (no R5 key) | nothing |
| `kvakk-sender` 4 | critical | none: one bucket per host | `record`, `reason`, `param1`, `param2` |
| `kvakk-sender` 3 | critical | see below | `Image`, `User`, `first`, `record`, `target` |

A 7036 is shown as "SQL Server stopped", with the display name and the
state as Windows rendered it in `param2`, which kvakk shows but does not
interpret. No maintenance window suppresses it; R5 folds a restart's
repeats per display name. Only a restart of the host can (next). A `kvakk-sender` 4 is critical like a collection
gap: a SQL Server stop may have gone unrecognised. Being its own event,
it never shares an R5 bucket with a stop, so an unreadable record cannot
spend a stop's warning; and having no threat, every one on a host shares
one bucket, so a payload change that makes every service change
unreadable pages once and counts the rest. R5 bounds the notifications,
not the posts: each such record is still sent, stored and counted in the
digest.

**A stop by a restart of the host** (kvakk#62). An ordinary reboot stops SQL
Server and starts it again, which needs nobody. A stop outside a shutdown
does, and so does a SQL Server that does not come back after the boot. So on
a server kvakk counts a stop when all of this is stored:

- its instance's own word for it: an Application 17147 whose provider is the
  stop's `service`, ASCII case-insensitively, at most 2 minutes before it;
- the same service running again (`kvakk-sender` 6), by `service`, ASCII
  case-insensitively, at most 15 minutes after the stop, in a post whose
  `boot` is after the stop and not after that start. Its `param1` need not be
  the stop's: soon after a boot Windows can log a start with the service's
  own name there (`MSSQLSERVER`) where the stop had the display name
  (`SQL Server (MSSQLSERVER)`).

All times are the events' own. With the 17147 in the stop's post or an
earlier one and the start in the stop's post, the stop is counted at once
(kind 55). With the start still to come it is
stored as held (kind 54), and nothing is said. The start resolves the hold,
the digest then counting the stop in the window of the post that brought it.
15 minutes after the stop arrived the hold pages, as the warning the stop
would have been: `SQL Server stopped, "<param1>", by a shutdown of the host
at <time>, not reported running again within 15 minutes`. It pages at once
when a post shows that it cannot be resolved: the service starts without such
a boot or too late, stops once more, or a second boot,
more than 30 seconds from the first one stated, comes with no start stored before it. That page
ends in `and nothing shows that it came back with the host`. It is stored in
the post's own record, so either both are stored or neither is, and comes
before the post's own alerts: it
opens the warning's dedup window, in which a second stop then counts. Under a
window already open nothing is held: the stop counts there. At most 64 stops
of a host wait at once, the first held; the rest page at once, with the same
words. SQL Server supports 50 instances on a machine. A stop still held when
its host is removed, renamed or its name given to another node pages then,
with those words too ("Collection gaps").

Only a stop that is held waits. One that paged, that warned under an open
window, that a client's post brought, or whose host was taken off the watch
stands in no later stop's way: the next restart is judged by its own evidence.

Every stop, whatever became of it, and every start uses up the 17147s of its
service up to then, also one stored later. Two services of one display name
share a warning, so while one waits a stop of the other is not explained and
ends the wait. A stop without exactly one `service` and one `param1` that is
not empty, as an older sender's, is an ordinary one. It, a `kvakk-sender` 4, a `kvakk-sender`
1 or 5 or a System 104 about `System` or `Application` or about no channel it
names, an event of the post kvakk could not read, a post whose `events` is
missing or no list, and one of these stops,
starts and 17147s dated over 2 minutes after its arrival all mean that a stop or a start may be missing:
holds of the host page, nothing in that post is explained, and no 17147 up to
its cutoff explains anything later, however late it arrives. A stop or a start
dated before the last of its service explains nothing and ends a hold.

**The cutoff of a loss.** This history of SQL Server's stops, and that of the
firewall rules ("Security settings"), each keep one, by the sender's clock:
the latest time of any event the history read so far, or of the loss if that
is later. Only what is dated strictly later counts as evidence from then on.
A loss is dated by the event that shows it, unless that is dated over 2
minutes after its arrival. Then, and for an event kvakk could not read or a
post without a list of them, it is dated by the post's `sent`,
since a post is built after its events, or by the latest time any of its
events states, one kvakk could not read included, if a clock set back makes
that later; but never later than 2 minutes after the arrival, so that one post from a clock far ahead does not end the
history for good. What was missing may therefore be later than the cutoff
where the sender's clock was further ahead than that, or was set back before
the post was built. An event names no channel when
its `channel`, or a 104's `Channel`, is missing, repeated or empty.

A post an earlier kvakk stored without seeing a loss in it keeps what was
decided of it: a stop held across it stays held, to the same deadline, and is
resolved or paged as any other is.

What this accepts: a service that started once counts as back, and a later
stop is judged by itself; a boot between that no post stated is not seen; a
start that arrives after the 15 minutes finds the hold paged; and a 17147
that arrives after its stop, as when it was written between a run's read of
`Application` and of `System`, explains nothing, and the stop warns.
Even a stop queued with its 17147 at shutdown warns if the post reporting
the service running after boot reaches kvakk first. The start has already
used up that 17147 by the time the older post arrives. A clock
set back can place a 17147 before a stop that it followed. A host that does not read `Application`, or whose sender is
older, warns on every stop as before. On a client a stop is counted as any
warning is.

**Known processes.** A site may have a routine job that a selected
predicate catches every day, such as an application's IIS pool running
`NET SHARE`. The receiver's config lists such processes per host
(`known_process` under a `[[host]]`, each with `parent_name`, `user`,
`image` and `command_line`, all required). A Sysmon 1 from that host
(the authenticated host) is counted in the digest and never alerted when
it matches one entry: each of `ParentImage`, `User`, `Image` and
`CommandLine` present exactly once, `ParentImage`'s final component equal
to `parent_name` ASCII case-insensitively (as the threat reads it, so any
directory qualifies), and the other three byte for byte. Any other
command line, account, image or parent, a missing or repeated field, or
the same event from a host without the entry stays critical. The time of
day plays no part. The sender sends it as any Sysmon 1. Like every
classification, the match is decided when the event is stored: a config
edit changes only what arrives afterwards.

### File activity reports

Pattern rules miss the next family, so the sender also counts, from the
same unfiltered read, every Sysmon 11 per `ProcessGuid`, in record order,
over a sliding window (kvakk#26). A count over a process's whole life
paged on every service that writes steadily, once Sysmon logs every file
creation; a window tells a burst of thousands in minutes from weeks of
steady writing. The settings are the sender's config (`file_activity`,
each optional, the numbers whole JSON numbers; present but null, of
another type or out of range fails the config):

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `files` | 500 | 1 to 100000 | files that open a burst |
| `notes` | 20 | 1 to 10000 | distinct README.md folders that open a notes burst |
| `minutes` | 10 | 1 to 1440 | the window |
| `exclude` | none | an array | files kept out of files bursts (below) |

**Exclusions.** An application may churn its own temporary files at
rates that open a burst every day (kvakk#31): clients writing scratch
files over SMB, which Sysmon has been seen to log with `Image` `System`;
the rule matches the attribution Sysmon writes, whatever it is. Each
`exclude` entry is an object with `image` and `folder`, both nonempty
strings, `folder` not ending in `\`, other keys ignored; any other entry
or a value that is not an array fails the config. A counted record is
excluded when it has exactly one `Image` and exactly one
`TargetFilename`, its `Image` equals an entry's `image`, and its
`TargetFilename` up to its last `\` equals that entry's `folder`, both
ASCII case-insensitively, with a nonempty name after that `\`. A
subfolder is not the folder. An excluded record still moves the
watermark, can still be a clock discontinuity, still sets its process's
effective time and can still expire processes, as below, so it can end
a burst the way any record's clock does; it never enters the files rule
itself: it adds no file to the window and adds nothing to an open
burst. The notes rule reads it as any record, and the selection of
Sysmon 11 events above is unaffected. The settings keep the list ASCII
lowercased, sorted by `image` then `folder` by their UTF-8 bytes, and
deduplicated, and leave it out when empty; a list absent from saved
settings is empty. The files rule cannot see an attacker's files among
an excluded image's in that folder: name only a folder whose contents the
owner has judged worthless.

**Edge updates.** Edge's installer writes each new version, hundreds of
files as SYSTEM, from a folder whose name changes with every update, so
no `exclude` entry can name it (kvakk#36). Both senders exclude, built
in and as an `exclude` entry would, a counted record with exactly one
`Image`, one `User` and one `TargetFilename` where `User` is `NT
AUTHORITY\SYSTEM`, `Image` is exactly `C:\Program Files
(x86)\Microsoft\EdgeUpdate\Install\{GUID}\EDGEMITMP_X.tmp\setup.exe`
(`GUID` braces around 8, 4, 4, 4 and 12 ASCII hex digits, `X` one or
more ASCII letters or digits), and `TargetFilename` lies below a version
folder (four `.`-separated groups of ASCII digits) directly in `C:\Program
Files (x86)\Microsoft\EdgeCore` or `C:\Program Files
(x86)\Microsoft\Edge\Application`, at least one component below it. All
of it is compared ASCII case-insensitively, component by component, on
the paths as Sysmon reports them; a `/`, or an empty, `.` or `..`
component, in either path matches nothing. A file the installer writes
anywhere else, and any other image's, account's or lookalike path's,
stays under the files rule as before, configured exclusions included. Sysmon 11 names no signer, so a SYSTEM process placed
at exactly that path, which takes an administrator, is trusted for
writes into Edge's version folders; nothing more.

**Firefox profiles.** A browser starting up or browsing writes hundreds of
files into its profile within minutes (kvakk#52). Both senders exclude,
built in and as an `exclude` entry would, a counted record with exactly
one `Image`, one `User` and one `TargetFilename` where `Image` is exactly
`C:\Program Files\Mozilla Firefox\firefox.exe`, `User` is
`DOMAIN\account`, and `TargetFilename` lies at least one component below a
folder directly in `C:\Users\<name>\AppData\Roaming\Mozilla\Firefox\Profiles`
or `C:\Users\<name>\AppData\Local\Mozilla\Firefox\Profiles`, `<name>`
being `account` or `account.DOMAIN`. It is compared as the Edge rule is,
and a `/`, or an empty, `.` or `..` component, in the user or the target
matches nothing. Nothing is sent for these files, so the digest does not
show them either.

This does not say such a burst is harmless. It says matching writes, to
site storage and saved data included and whichever profile is in use, are
no evidence for the files rule, alone or beside others. The threshold
applies to the process's other files: a Firefox that writes `files` files
elsewhere within the window is reported as before, however many profile
files lie between them. The rule compares names. It does not prove that
the account owns the folder, nor where a link in the path led. Code
running inside Firefox gains little by it: opening existing files and
changing them in place creates none for Sysmon to log, and so was never
counted. Other browsers, a Firefox installed elsewhere, and a user folder
named any other way (a renamed account's, or one with a number appended)
stay under the files rule.

**Windows Installer.** `msiexec.exe` has no built-in exclusion: when one
process of it reaches `files` counted files within the window, that is
reported, at critical (kvakk#52), also when an installed product updates
itself with nobody logged on (kvakk#72). Windows Installer itself replaces
and removes existing files as a package tells it to. Leaving out its
service process, and counting only the processes that run a package's
custom actions, could therefore hide a package that destroys files that
way. Sysmon 11 names no package or signer and does not tell a new file from
an overwritten one. Where the files go does not tell either: a package
chooses its folders, and `C:\Program Files` also holds databases and backup
software.

What else a host can show does not settle it. The events Windows Installer
logs at the end of an install (1033, 11707) can come minutes after the
burst opened, so waiting for them would delay the alert for a real attack,
and the product and manufacturer they name are what the package says of
itself. A valid signature by the maker of an installed product shows who
made a package, not what its caller asked of it, and nothing the sender
reads ties each file of the service process to one package. An update
service that has been taken over installs unattended, as SYSTEM, just as an
ordinary update does. A lower priority for the service process would hold
for every package it installs.

**Times.** A record's time `t` is its `UtcTime` (Sysmon's `2025-01-01
20:14:03.123`), else its `System/TimeCreated/@SystemTime`, in milliseconds
since 1970 UTC, truncated; a record with neither, or no `ProcessGuid`, is
not counted. The tolerance `T` is 1 minute. The watermark `w` is the latest
`t` counted since the last reset. A record with `t` earlier than `w - T` is
a clock discontinuity, a clock set back or a record that late, which the
sender cannot tell apart: everything below is forgotten, `w` becomes `t`,
and the record counts as the first of a fresh state. Otherwise `w` becomes
the later of `w` and `t`. A process is forgotten once `w` is a window and
`T` past its latest effective time, and its next record starts it afresh.
Within a process, the effective time `e` of a record is `t`, or the
process's latest `e` where `t` is earlier: a record up to `T` early counts
at that latest. So "within M minutes" below is on effective times, which
can make a burst up to `T` denser than the files' own times.

**Files.** Over the records no exclusion matches, a burst opens at a record at which the process's last `files`
files, this one included, lie within the window: the earliest of them at an
`e` less than `minutes` before this record's. The sender reports it, with `count`
the threshold. While a burst is open every file of the process counts on
in it, the opening ones included, and the sender reports again when that
count reaches 10, 100, 1000 and so on times the threshold (the count stops
at 2^53 - 1). A burst ends once a whole window passes with no record of the
process at which its last `files` files lay within the window; that is
judged before a record counts, so the record that follows such a lull can
open a new burst at once. Rearming keeps the window: a file can be one of
the opening files of two successive bursts. A process that never puts
`files` files within the window is never reported, however long it
writes.

**Notes.** For a file whose final component is `README.md`,
case-insensitively, its folder (`TargetFilename` up to its last `\`, ASCII
lowercased) is the process's note at `e`. A notes burst opens at a record
at which the process wrote README.md into `notes` distinct folders within
the window (each folder at its latest write), and the sender reports it,
with `count` the threshold; it is reported once, with no tenfold reports.
It ends as a files burst does, judged on README.md records only. Notes
past the window are dropped with any file of the process.

Each report is one event with `channel` and `provider` `kvakk-sender`,
`id` 3, `record` 0, `level` 1, `time` the reaching record's `t` source as
an RFC 3339 time (its `UtcTime`, else its record time), and these
`fields`, each exactly once:

| Field | Value |
|---|---|
| `reason` | `files` or `notes` |
| `ProcessGuid` | as Sysmon wrote it |
| `Image` | the reaching record's |
| `User` | the reaching record's |
| `count` | the threshold, or for a files burst its count at 10, 100, ... times it, a plain decimal |
| `record` | the reaching record's `EventRecordID`, a plain decimal |
| `first` | the earliest real `t` among the opening files or folders, as `yyyy-MM-ddTHH:mm:ss.fffZ` |
| `target` | the reaching record's `TargetFilename` |
| `threshold` | the `files` or `notes` setting in force, a plain decimal |
| `minutes` | the `minutes` setting in force, a plain decimal |

The detector is state the sender keeps (`activity` in `state.json`, in
one shape both senders read and write). Each process's `files` holds
`[effective, real]` pairs and `notes` holds `[folder, effective, real]`
triples, times in milliseconds since 1970 UTC. Both are oldest first by
record order, each folder at its latest write, even where effective
times tie. The folder index stays in memory. Each turn saves the whole
state and can reuse the encoded activity until it changes.

The anchor, the activity and the reports a read queues are written
together, under the capture lock, once the read's checks hold; a read whose checks fail contributes nothing to
it. A gap (see "Collection gaps"), or a channel read that fails, starts
the detector afresh, as does a change of its settings. That is saved at once,
for a failed read before it is reported, where it can be saved. A read that was only
stopped does not ("What the sender owes", under **Stopped reads**):
activity kept under other settings is dropped when a capture starts.
A sender before kvakk#31 ignores `exclude` in saved settings and carries
on with the window as kept, counting every file from then on. The
activity's `version` names its shape and the built-in rules it was
counted under; each sender reads only its own, 2 since kvakk#36's Edge
rule (kvakk-sender 3.8.0, PowerShell, and 4.3.0, compiled) and 3 since
kvakk#52's Firefox rule (3.11.0 and 4.6.0), so a handoff
either way across such a change starts the detector afresh and keeps the
anchors and the queue. Activity a sender cannot read as that shape, another version, a negative count or
processes with no watermark among them, is dropped too. `ProcessGuid`
keys and folders are compared byte for byte. Every rule above
reads only the stream of counted records, so how reads are sliced into
runs changes when a report goes out, never whether, for the same stream
and the same resets. A report, once queued, is resent as written like any
post. Senders before kvakk#26 kept lifetime counts (`counts` in
`state.json`, milestones 500, 5000, ... and 20, 200, ...) and sent neither
`threshold` nor `minutes`; neither form reads the other's state, so a
cutover between them, either way, starts the detector afresh and keeps the
anchors and the queue.

kvakk takes the R5 threat of a report as `<reason> <count> <guid>`, the
GUID without braces and lowercased, so each count of each process alerts
on its own: an encryption run of 46,000 files within minutes pages at 500
and at 5000. A second burst of the same process at the same count shares
the first one's key, and R5 folds it as a repeat within its window. The
alert names what was counted right after its headline, ahead of the
report's fields: `500 files within 10 minutes`, `5000
files in this burst, opened at 500 within 10 minutes`, `README.md in 20
folders within 10 minutes`, or, for a report without `threshold` and
`minutes`, `5000 files`. kvakk reads `reason`, `ProcessGuid` (a GUID,
braces optional, not all zeros), `count` (a plain decimal), `record`
(plain decimal), `first` (a time), then `threshold` and `minutes`: both
absent is a report counted over a lifetime, whose `count` must be a
milestone of its reason as above; otherwise each must be present once, a
plain decimal within the range of its setting (`threshold` that of
`files` or `notes` by `reason`), and `count` the threshold times a power of
ten for `files`, the threshold itself for `notes`. A report that fails is
still critical, with the threat `burst <field> missing`, `repeated` or
`invalid` for the first such field in that order, `count` last when only
its ladder fails.

Reports are made on whatever run reads the records, so a file storm is
reported within one periodic run (5 minutes). A shown field that appears
more than once in a report is shown as `<field> repeated`, not as its first
value. The sender must not trigger
a run on every Sysmon 11; which selected events trigger a run of their own
is its choice.

### Security settings

On every host, the sender sends every event below, selected from the
channel's unfiltered read under its anchor, on event-triggered and periodic
runs alike, with its fields as for any event:

- **Defender 5007** (configuration changed) and **5013** (Tamper Protection
  blocked a change), from the Defender channel it already reads.
- **Security 4719** (audit policy changed) from
  `Microsoft-Windows-Security-Auditing`. Microsoft documents it as logged
  whatever the "Audit Audit Policy Change" setting says.
- From `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`,
  provider `Microsoft-Windows-Windows Firewall With Advanced Security`:
  2003 and 2082 (a profile setting changed), 2004, 2071 and 2097 (a rule
  added), 2005, 2073 and 2099 (a rule changed), 2006 and 2052 (a rule
  deleted), 2033 and 2059 (all rules of one store deleted), 2032 and 2060
  (the firewall reset to its defaults), 2002 and 2083 (a global setting
  changed). Windows builds differ in which of these numbers they write for
  one operation, and a sender sends only those the `channels` of its host's
  config list, so the config must list all of them. A number it leaves out
  is passed over without a word. Server 2022 has
  been seen writing 2097, 2099 and 2006 for an add, a change and a delete,
  and Server 2019 2004, 2005 and 2006, one number per operation; other
  builds can write the others. Windows 11 defines 2082 from 22H2 on, with
  the fields of 2003 and an `ErrorCode`, which kvakk stores but neither
  judges nor shows; the later number of each of the last three operations
  has one too. A receiver that does not know a number alerts on it at
  critical, so it is upgraded before a config lists a new one. This channel is new to the
  sender: it starts with no anchor (see "What the sender owes", under **No
  anchor**) and is then read like any other.

Sysmon registry events are not part of this. Nor is the firewall's
`ConnectionSecurity` channel: kvakk warns of a changed global IPsec setting,
but a connection security (IPsec) rule added, changed or deleted goes unseen.

The sender also skips 2008 (Group Policy applied, with no fields saying
what changed) and the separate Hyper-V firewall's settings and rules
(2088 to 2092, 2101 and 2102). It does not watch MDM rule rollbacks
(2108 to 2110). Undoing a delete restores a rule but gives only its name,
without the ID kvakk uses to follow it. On an MDM-managed host a rollback
can therefore go unreported and leave kvakk judging later changes against
stale rule history.

A registry number is unsigned and fits in 64 bits. It has one or more
ASCII decimal digits or a `0x` or `0X` prefix followed by one or more
ASCII hex digits. Leading zeroes are allowed in either spelling.

A 5007 judged a weakening or another change is shown as one line, the
raw sides staying in the store: what happened (`Defender protection
weakened`, `Defender protective setting removed`, `Defender exclusion
added` or `changed`, `Defender setting changed` or `removed`), the
setting's key below `HKLM\SOFTWARE\Microsoft\Windows Defender\` (or below
its policy root, then said as `policy`; any other key whole), its new
data and what it was (`was
<data>` for the same value, `was <data>, the default` for an old
`Default\` side of the new side's value, `was <setting> = <data>` for
another value, `new` for an empty one). On both sides a registry number
reads in decimal, a managed exclusion list reads as written (even a
single item like `001`), and an exclusion entry reads by its key alone,
without its placeholder. A new `Default\` side is shown
with its key whole, `Default\` included. An exclusion entry flipping
between its full and `Default\` forms reads `Defender exclusion
changed`. A weakening ends `; check who changed it`. Values are written as
Windows writes them, backslashes single and without quotes, deceptive
characters escaped (`delivery.md`, "Messages"), each cut to its last 80 characters
behind `...`. If the sides cannot be read one way, both are shown raw, as
for an unreadable one. For example: `Defender protection weakened:
Real-Time Protection\DisableRealtimeMonitoring = 1 (was 0); check who
changed it`.

Other shown values are cut to 200 characters as everywhere in alerts,
except that an unreadable 5007's side longer than that is shown as the
last 200 characters of its key, ` = `, and the first 200 of its data (a
side that cuts no one way, below, is shown as is). In an R5 summary, a
5007 threat is shown as the setting below Defender's root (or `policy`
and the setting below its policy root) and its new value, in lower case
as stored, by its last 80 characters. A threat replaced by its SHA-256 under
"The threat" above is shown in full. However many
values an alert shows, the alert as a whole is bounded as `delivery.md`
states (16 KiB); its R5 threat is decided from the whole event all the same.

kvakk decides:

| Event | Severity | R5 threat | Shown |
|---|---|---|---|
| 5007, weakening (below) | critical | the setting (below) | one line: the setting, its new value and what it was (below) |
| 5007, strengthening (below) | counted, not alerted | none (no R5 key); the stored threat is as for other | nothing; the digest lists the setting |
| 5007, Defender bookkeeping (below) | counted, not alerted | none (no R5 key) | nothing |
| 5007, a Defender platform update (below) | counted, not alerted | none (no R5 key); the stored threat is the version | nothing; the digest names the version |
| 5007, Defender's network sensor flag near a platform update (below) | counted, not alerted | none (no R5 key) | nothing; the digest counts it beside the version |
| 5007, the same flag on a server with no update yet (below) | held 7 minutes; a warning if no update follows | the setting, as for other | nothing until the hold ends; then one warning line for the hold, or the digest count beside the version |
| 5007, other | warning | the setting | one line, as for a weakening |
| 5007, unreadable | critical | `defect: 5007 <field> missing`, `repeated` or `invalid`, or `defect: 5007 both values empty` | `Old Value`, `New Value` |
| 5013 | critical | `value ` and the compact JSON array of `Value` and `Changed Type`, `null` for a missing `Changed Type` (`value ["x = 1",null]`), so no `Value` can impersonate another pair; `defect: Changed Type repeated` for a repeated one | `Value`, `Changed Type` |
| 4719, only adding auditing (below) | counted, not alerted | none (no R5 key); the stored threat is as for other | nothing; the digest lists it (below) |
| 4719, other | critical | `SubcategoryGuid` lowercased without braces, a space, then the `AuditPolicyChanges` tokens trimmed, sorted, deduplicated and joined by `,`; `defect: SubcategoryGuid invalid` if it is not one GUID, with or without braces, or is all zeros | `SubjectUserName`, `SubjectDomainName`, `SubcategoryGuid`, `AuditPolicyChanges` (its `%%8448` to `%%8451` also in words) |
| Firewall 2003, 2082 | warning | `profile ` and the JSON array of the value lists of `Profiles`, `SettingType`, `SettingValue`, `SettingValueString` | the setting's fields, `ModifyingUser`, `ModifyingApplication` |
| Firewall 2002, 2083, the profile in use (below) | stored only | none (no R5 key) | nothing |
| Firewall 2002, 2083, other | warning | `global ` and the JSON array of the value lists of `SettingType`, `SettingValue`, `SettingValueDisplay`, `ModifyingUser`, `ModifyingApplication` | those fields, `SettingType` also in words |
| Firewall 2033, 2059, the Windows Firewall service's own store (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall 2033, 2059, other | warning | `store ` and the JSON array of the value lists of `Store Type`, `ModifyingUser`, `ModifyingApplication` | those fields, `Store Type` also in words |
| Firewall 2032, 2060 | warning | `reset ` and the JSON array of the value lists of `ModifyingUser`, `ModifyingApplication` | those fields |
| Firewall rule events, Defender's engine rewriting its rules (below) | counted, not alerted | none (no R5 key) | nothing; the digest puts the count with the platform update |
| Firewall rule events, an IPBan block rule (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, a Windows Firewall service rule (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, Edge's installer adding Edge's mDNS rule (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, a browser's updater rewriting that browser's own rule (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, Office's Integrator writing a rule for an Office program (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, a system service adding a rule for an app package's program (below) | counted, not alerted | none (no R5 key) | nothing |
| Firewall rule events, IPBan's other rules, a property hash already stored for that rule (below) | stored only | none (no R5 key) | nothing |
| Firewall rule events, an inbound allow rule only disabled or deleted (below) | counted, not alerted | none (no R5 key); the stored threat is as for other | nothing |
| Firewall rule events, a rule put back as it was (below) | counted, not alerted | none (no R5 key); the stored threat is as for other | nothing |
| Firewall rule events, a delete whose rule is added again in the same post (below) | counted, not alerted | none (no R5 key); the stored threat is as for other | nothing |
| Firewall rule events, such a delete on a server with no add yet (below) | held 15 minutes; a warning if no add follows | as for other | nothing until the hold ends; then one warning line, or the digest count |
| Firewall rule events, an add that replaces a rule kvakk had no report of (below) | warning, covers a same-post or held delete too | as for other | one line, as for other, that says so |
| Firewall rule events, other (IPBan's other rules with a new hash among them) | warning | `rule <RuleId> ` and the hex SHA-256 of the rule properties below | one line (below): `RuleName` (or `rule <RuleId>` where the name is missing, empty or repeated), how the rule was left (below), `program <ApplicationPath>`, `ports <LocalPorts>`, `remote <RemoteAddresses>`, `by <ModifyingApplication>`, `as <ModifyingUser>` |

A rule event's line shows each of those fields that is present once and
non-empty, a repeated one as `<name> repeated`, each value as Windows
writes it: no quotes, backslashes single, deceptive characters escaped
(`delivery.md`, "Messages"), cut to its first 80 characters and `...`. The
properties it leaves out are still hashed, so a change to any of them is
still a new threat, and the store keeps them all. In an R5 summary a rule
threat of that form shows as `rule <RuleId>`, without its hash, so two
windows of one rule with different properties read alike; a profile,
global, store or reset threat, a `defect:` threat and one replaced by its SHA-256 show as they
are. For example: `firewall rule added, Example (TCP-In), enabled, inbound,
allow, program C:\Program Files\x\x.exe, ports 443, by
C:\Windows\System32\netsh.exe, as S-1-5-18`.

After the name, the line of an add or a change says how the event left the
rule (kvakk#63): `enabled` or `disabled` (`Active` 1 or 0), for a change
`left enabled` or `left disabled`; `inbound` or `outbound` (`Direction` 1 or
2); and `allow`, `block` or `allow with block override` (`Action` 3, 2 or 1).
Another value shows as it is after the field's name (an empty one as
`empty`), a repeated field as
`<name> repeated`, a missing `Active` as `enabled or not is not said`, and
another missing field not at all. The event does not hold what the rule was
before, so the line does not claim it: `left disabled` can also be a rule
that was disabled already. A delete reports none of these fields.

**All rules deleted, a reset, a global setting.** A 2033 or 2059 names the
store whose rules were deleted, and no rule. The provider's list of stores is
1 the result of Group Policy, 2 local, 3 and 4 service hardening (static and
configurable), 5 dynamic, 6 Group Policy and 11 MDM. The Windows Firewall
service also empties a store 12, which that list does not have. The published
Windows 11 logs read for this rule hold no other such event: one at every start
of the service and one at every Group Policy refresh, each directly before a
Tenant Restrictions update. An event whose `Store Type` is exactly `12`, whose
`ModifyingApplication` is exactly `C:\Windows\System32\svchost.exe` and whose
`ModifyingUser` is exactly the service's SID (below, "A Windows Firewall
service rule"), each present once, is therefore counted with that service's
rule events. Another store emptied by the service, or store 12 by anyone else,
Defender's engine included, warns. So does every 2032 and 2060. kvakk assumes
that emptying store 12 leaves the rules it remembers (below) alone, since rules
reported before one are changed and deleted one by one after it in those logs.
If one were gone after all, that relies on Windows reporting an add before the
rule's next change or delete. None of the
logs holds a reset or another store emptied, so whether Windows then also
writes a delete for each rule is not known.

The provider's list of global settings is 2 the profile in use, 3 stateful FTP
disabled, 4 stateful PPTP disabled (ignored), 5 to 9 IPsec (idle time, preshared
key encoding, exemptions, CRL check, NAT), 10 and 11 the policy and binary
versions, 12 and 13 the machines and users IPsec authorizes. The first is no
setting anyone made: the service writes it whenever a network comes or goes.
Such an event, with `SettingType` exactly `2` and `ModifyingUser` exactly the
service's SID, each present once, is stored only, as kind 58.
`ModifyingApplication` is empty in every one in those logs and is not checked,
so a switch by hand that is reported with those two fields is stored only as
well. Any other global setting warns, in either direction.

**Counted, not alerted** (each of these is routine and would page many
times a day): such an event is stored and deduplicated
like any other and counted in the daily digest by kind, but makes no alert
and no R5 window, so neither it nor a later summary ever reaches the phone.

- **Defender's engine rewriting its rules**: on a platform update
  Defender deletes its WinDefend rules and adds them again with the new
  platform path, under rule names Windows localizes. A rule event (never a
  profile setting change) whose `ModifyingUser`, present once, is exactly `S-1-5-18` and
  whose `ModifyingApplication`, present once, is either the in-box engine
  `C:\Program Files\Windows Defender\MsMpEng.exe` or
  `<drive>:\ProgramData\Microsoft\Windows Defender\Platform\<version>\MsMpEng.exe`
  (each component compared ASCII case-insensitively, the version at
  least two dot-separated decimal groups with an optional `-` and decimal
  suffix) is counted when it is a delete, whatever the rule (a delete
  carries only the rule's name and ID, so the writer is the match), and
  when it is an add or a change whose `ServiceName`, present once, is
  `WinDefend` (ASCII case-insensitively). This is judged before every
  other rule below. An add or a change carrying a `ServiceName` of
  `WinDefend` that does not match is an ordinary rule event and warns; it
  never reaches the other exceptions, so a WinDefend rule written by
  anything but Defender's engine as SYSTEM alerts. The digest puts the
  count beside the platform update it names, or counts it on its own in
  a window without one. Events stored before this rule keep their
  decision.
- **An IPBan block rule**, on a host whose config says it runs IPBan
  (`ipban` under its `[[host]]`, the executable's path as the firewall
  logs it, for example `C:\Program Files\IPBan\DigitalRuby.IPBan.exe`;
  absent by default, and refused if it names the svchost path below): a
  rule event (any add, change or delete number above) whose
  `RuleName`, present once, starts with `IPBan_Block_` (case-sensitive)
  and whose `ModifyingApplication`, present once, is exactly the
  configured path, byte for byte. IPBan rewrites these on every ban. Its
  other rules are below. A case variant of the path, or a missing or
  repeated field, makes it an ordinary rule event; another process
  touching an `IPBan_Block_` rule is one too, unless it is the Windows
  Firewall service adding or deleting it (next). On a host without
  `ipban`, neither IPBan rule applies: its events are ordinary rule events
  (or Windows Firewall service rules).

  IPBan's Emerging Threats blocklist, loaded into rules named
  `IPBan_EmergingThreats_*` on every refresh of the downloaded list, is
  counted the same way when IPBan itself writes it as SYSTEM: a rule event
  (as above) whose `RuleName`, present once, starts with
  `IPBan_EmergingThreats_` (case-sensitive), whose `ModifyingApplication`,
  present once, is exactly the configured path, whose `ModifyingUser`,
  present once, is exactly `S-1-5-18`, and, for an add or a change, whose
  `Action`, present once, is exactly `2` (block). A delete carries no
  action and counts. A blocklist only narrows access, so its content is not
  remembered or hashed; IPBan disabling, narrowing or removing a chunk
  counts too, by the owner's ruling that IPBan's own writes to this list
  are routine. Any event carrying a `RuleName` with that prefix that does
  not match (another writer or user, the Windows Firewall service, an
  allow rule, a missing or repeated field, a host without `ipban`) is an
  ordinary rule event and warns; it never reaches the Windows Firewall
  service rule or IPBan's other-rule memory below. Such events stored
  before this rule keep their decision.
- **A Windows Firewall service rule**: a rule added or deleted (2004,
  2071, 2097, 2006, 2052; never a change) whose `ModifyingApplication`,
  present once, is exactly `C:\Windows\System32\svchost.exe` and whose
  `ModifyingUser`, present once, is exactly
  `S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052`, with
  `RuleId` present once and non-empty, whatever the rule's name or scope.
  In months of observed logs that service only ever added and deleted
  Windows' own per-app and per-session rules (AppContainer, Edge, Windows
  App Runtime, Defender's AI host, Office add-ins and `OICE_*`, Acrobat,
  `Usermode Font Driver Host`), about 200 in three hours on an RDP
  server, and never changed one. The predicate proves who wrote the rule,
  not what the rule is: a broad allow written by that service counts too,
  by design. A
  change, any other program (an installer or `netsh` reports its own),
  another service SID, or the SID spelled otherwise is an ordinary rule
  event and warns. (The first ruling covered only `Usermode Font Driver
  Host` by any service SID; events stored under it keep that decision.)
- **Edge's mDNS rule added by Edge's installer**: an add (2004, 2071,
  2097; never a change or a delete) whose `ModifyingUser`, present once, is
  exactly `S-1-5-18` (SYSTEM); whose `ModifyingApplication`, present once,
  is a `setup.exe` at least one folder below `C:\Program Files
  (x86)\Microsoft\EdgeUpdate\Install\` (each component compared ASCII
  case-insensitively, none empty, `.` or `..`); whose `RuleName`, present
  once, is exactly `Microsoft Edge (mDNS-In)` or `Microsoft Edge mDNS-In`;
  whose `RuleId` is present once and non-empty; and whose `LocalPorts`,
  present once, is exactly `5353`. Edge Update adds it on every server it
  updates Edge on, overnight. Direction, protocol, action, remote
  addresses and profiles are not checked: such an add counts whatever they
  say. The match was written from the owner's report of the alerts, not a
  stored event; an event it misses is judged by the other rules above and
  warns. Edge warnings stored before keep their decision.
- **A browser's updater rewriting that browser's own rule**: installing a
  new version, a browser's updater changes, deletes and adds the
  browser's own rules (Brave's mDNS rule, in one update). Judged after
  the rules above, so Edge's mDNS add stays that rule's: a rule event
  (as above) whose `ModifyingUser`, present once, is exactly `S-1-5-18`;
  whose `RuleId` is present once and non-empty; whose
  `ModifyingApplication`, present once, is any file at least one folder
  below one of these updaters' folders; and, for an add or a change,
  whose `ApplicationPath`, present once, is below one of that same
  browser's program folders:

  | Browser | Updater folder | Program folders |
  |---|---|---|
  | Brave | `C:\Program Files (x86)\BraveSoftware\Update\Install\` | `C:\Program Files\BraveSoftware\Brave-Browser\Application\` |
  | Chrome | `C:\Program Files (x86)\Google\Update\Install\` | `C:\Program Files\Google\Chrome\Application\`, `C:\Program Files (x86)\Google\Chrome\Application\` |
  | Edge | `C:\Program Files (x86)\Microsoft\EdgeUpdate\Install\` | `C:\Program Files (x86)\Microsoft\Edge\Application\` |

  Every path component is compared ASCII case-insensitively, and none may
  be empty, `.` or `..`. A delete carries only the rule's name and ID, so
  any delete by such an updater as SYSTEM counts, whatever the rule.
  Ports, remote addresses, direction and action are not checked: the
  browser's own program is the boundary, by the owner's ruling (kvakk#17),
  so an updater widening its own browser's rule counts too. The updater
  writing a rule for any other program, an add or a change naming no
  program or one twice, another user, or any other writer is judged by
  the other rules and warns. Only Brave's writes were seen; Chrome's and
  Edge's change and delete were written from their updaters' layout, and
  an event the match misses warns, its `by` naming the path to add. No
  Firefox updater has been seen writing a rule, so none is listed.
  Warnings stored before keep their decision. Since kvakk#21 no path
  component here, nor in the Edge rule above or the Office and package
  rules below, may hold a `/`, which Windows also reads as a separator;
  such an event does not qualify for those rules, and the order above
  decides what it is (the Windows Firewall service rule, which reads no
  path, can still count it).
- **Office's Integrator writing a rule for an Office program**
  (kvakk#24): on every Office update, Microsoft 365 Apps' Integrator
  re-registers the firewall rules of Office's own programs (Lync and
  UcMapi, seen twice each on each RDP server). Judged after the rules
  above: an add or a change (2004, 2071, 2097, 2005, 2073, 2099; never a
  delete, which names no program) whose `ModifyingUser`, present once, is
  exactly `S-1-5-18`; whose `RuleId` is present once and non-empty; whose
  `ModifyingApplication`, present once, is exactly
  `<root>\Integration\Integrator.exe`; and whose `ApplicationPath`,
  present once, is at least one level below that same root, each
  component below it an ordinary Windows name as for app packages (next
  rule). The roots:

  | Office | Root |
  |---|---|
  | 64-bit | `C:\Program Files\Microsoft Office\root` |
  | 32-bit on 64-bit Windows | `C:\Program Files (x86)\Microsoft Office\root` |

  Only the 64-bit root was seen; the 32-bit one has the same layout below
  it. A writer below one root for a program below the other does not
  qualify. Path components are compared ASCII case-insensitively, none
  empty, `.` or `..`. Ports, remote addresses, direction and action are
  not checked: Office's own programs are the boundary, by the owner's
  ruling, as for browsers, so any program below the root qualifies,
  Integrator itself included. A change is judged by the rule it leaves:
  the event does not say what the rule allowed before, so Integrator
  repointing a rule at an Office program counts too. A delete, another
  writer or user, or a program outside the writer's root does not
  qualify and is judged by the other rules, which warn unless one of them
  counts it. Warnings stored before keep their decision.
- **A system service adding a rule for an app package's program**: Teams,
  a packaged app, has `svchost.exe` add eight rules on every update, on
  every RDP server. Judged after the rules above: an add (2004, 2071,
  2097; never a change or a delete) whose `ModifyingApplication`, present
  once, is exactly `C:\Windows\System32\svchost.exe`; whose
  `ModifyingUser`, present once, is exactly `S-1-5-18`; whose `RuleId` is
  present once and non-empty; and whose `ApplicationPath`, present once,
  is a file at least one level inside a listed package's folder below
  `C:\Program Files\WindowsApps\`:

  | Package | Folder |
  |---|---|
  | Teams | `MSTeams_<version>_x64__8wekyb3d8bbwe` |

  The version is four `.`-separated ASCII decimal groups, each at most
  65535, and the resource ID between the architecture and the publisher
  ID is empty. Each component below the package folder is an ordinary
  Windows name: not empty, `.` or `..`, no control character and none of
  `<>:"/\|?*`, not ending in `.` or a space, and not a reserved device
  name: `CON`, `PRN`, `AUX`, `NUL`, or `COM` or `LPT` followed by a digit
  `1` to `9` or a superscript one, two or three, with or without an
  extension. Path components are compared ASCII case-insensitively; the
  writer and user exactly. The event does not name the service svchost
  hosts, so this proves neither an updater nor an update: an add by any
  service running as SYSTEM in svchost for a program in the package
  qualifies, by the owner's ruling (kvakk#21) that the package's own
  program is the boundary, as for browsers. Ports, remote addresses,
  direction and action are not checked. An event that qualifies is still
  judged in the order above, so a WinDefend or Emerging Threats rule
  among them warns as those rules say. A change or a delete, another
  writer or user, another architecture, or a path the match misses does
  not qualify and is judged by the other rules; by svchost as SYSTEM no
  other rule counts it, so it warns, but for the delete below. Warnings
  stored before keep their decision.
- **A system service deleting a rule only a package add made**
  (kvakk#27): the same Teams update deletes the old version's rules,
  each by `svchost.exe` as SYSTEM. A delete (2006, 2052) names no
  program, only the rule, so the link to the package is the rule's ID,
  from what kvakk stored before. Per host, kvakk reads every new rule
  event it stores whose `RuleId` is present once and non-empty, from the
  stored body whatever kind it was stored as: an add that meets the
  package rule above marks the ID the package's, unless an add or a change
  that is none ever named it; any other add, and any change, of the ID marks it never
  the package's, for good. So does an add that carries a `ServiceName` of
  `WinDefend` or a `RuleName` starting with `IPBan_EmergingThreats_`, though
  it meets the package rule: those are judged by their own rules alone,
  above. A delete under such a `RuleName` warns as that rule says, whatever
  its ID, and leaves the ID what it was. So does a deletion of all rules or
  a reset, which names no ID. Any other delete that would
  otherwise warn, whose
  `ModifyingApplication` is exactly `C:\Windows\System32\svchost.exe` and
  `ModifyingUser` exactly `S-1-5-18`, each present once, is counted when
  its ID is the package's by the posts stored before it or by a package
  add earlier in its own post, and no other add or change in its post,
  before or after it, names that ID. The marking depends only on which
  events were stored, not their order, so a late older add cannot restore
  an ID a change took away. An add stored before kvakk#21 as a warning is
  evidence too. A delete of an ID whose add kvakk never stored, or whose
  add is later in the same post, warns; and evidence stored after a
  delete does not reach back to it: a change that arrives later warns on
  its own. Warnings stored before keep their decision.
- **An inbound allow rule only disabled or deleted, and a rule put back as
  it was** (kvakk#53, kvakk#63): installers, and services as they start,
  delete their rules and add them again, some through `netsh.exe`, which
  names no product; and a rule that only closes needs nobody. Neither shows
  in one event, so per host kvakk remembers what each rule was last reported
  to be, from the stored body of every new rule event, whatever its kind.
  Judged last, only of an event that would otherwise be an ordinary rule
  event and warn:

  - *Closed*, kind 52: the rule was last reported inbound with `Action`
    exactly `3`, and is deleted; or it was enabled too and a change leaves it
    disabled, every other reported property as it was. Whoever does it. An
    outbound allow rule is not counted so: where outbound traffic is
    restricted, closing one can cut off a protection. It warns, unless it is
    put back (next bullets). So does a block rule deleted, disabled, or turned
    into a disabled allow rule, put back or not.
  - *Put back*, kind 53: an add of a rule equal in every reported property,
    enabled or not included, to one deleted at most 10 minutes before by the
    events' own times, both by the same `ModifyingApplication`, present once
    and not empty, and by `ModifyingUser` exactly `S-1-5-18`. Its `RuleId`
    may be new or freed by another delete, but not one known to be in use.
    One delete explains one add. If several deletes match, the one with
    the add's ID comes first, otherwise the first match in record order.
    Any other event naming the deleted rule voids its delete. The one
    second allowed for records out of time order keeps a delete available
    that much longer without extending the 10 minutes between the delete
    and the add. This says that
    the reported rule is the same, not that nobody meant to close it: a rule
    that one SYSTEM job deletes, the same program run as SYSTEM can put back
    unseen within those minutes. A rule deleted by a user is never matched.
  - *Replaced*, kind 62 (kvakk#75), a warning: the same for a rule kvakk has
    no report of, so that only its name can be compared. An add that puts back
    no known rule, by the same `ModifyingApplication` as SYSTEM and within the
    same 10 minutes as the delete of a rule of the same `RuleName`, present
    once and not empty. A delete whose ID is the add's comes first, otherwise
    the first in record order; one delete explains one add. An add under the ID of a
    known rule just deleted is an ordinary one, since that rule came back as
    another. This is never counted: a delete does not say what the rule was,
    and it may have blocked something. But the two make one warning instead of
    two where the delete is in the same post or was held (next bullet). A delete
    that warned at once has warned, and the add then warns as well. The add's
    text is: `firewall rule deleted and one of its name added, what the
    old one did is not known, `, then what an add's line shows.
  - *Its delete*, kinds 60 and 61 (kvakk#75). The delete of a rule last
    reported outbound with `Action` exactly `3`, or of one kvakk has no report
    of, both as SYSTEM, is counted as kind 61 when the add that puts the
    rule back or replaces it is in the same post. With no such add in its
    post, it is held on a server (kind 60) and nothing is said yet, if the rule was
    known, or if the program that deleted it is one that installs or was
    installed: `msiexec.exe` directly in `C:\Windows\System32` or
    `C:\Windows\SysWOW64`, or any program below `C:\Program Files` or
    `C:\Program Files (x86)`. A path is no signature, so this only lets a
    warning wait. A delete of an unknown rule by any other program, `netsh.exe`
    for one, warns at once, and so does every delete on a client, where a
    warning is counted.

  A held delete waits 15 minutes from its arrival: the 10 in which an add can
  answer it, and a sender run to carry that. The add that answers this very
  delete resolves the hold, and the digest counts the delete as kind 61 in the
  window of the post that brought the add. Otherwise it pages as the warning it
  would have been: `firewall rule deleted, <RuleName>, by
  <ModifyingApplication>, at <time>, not reported put back within 15 minutes`.
  It pages at once, ending in `and nothing shows that it was put back`, when
  another event names its `RuleId` without answering it, or when a warning
  comes under its R5 key in a post that does not answer it. That page is stored in the post's own record and comes
  before the post's own alerts, whose repeats of it count in the window it
  opens. Under a window already open nothing is held, nor where a post deletes
  one rule twice. At most 64 deletes of a host wait at once, the first held; the
  rest page at once with the same words, and so does one whose host is removed,
  renamed or its name given to another node ("Collection gaps"). A hole in the
  history (below) leaves a held delete unanswered: it pages at its deadline.

  A state is known only if the event repeats no field, gives `Direction` and
  `Action`, and gives `Active` as 0 or 1 in step with the lowest bit of
  `Flags`. Equal means every
  property but `RuleId`, `ModifyingUser`, `ModifyingApplication`,
  `RuleStatus`, `ErrorCode` and `SchemaVersion`; unlike in the threat,
  `Origin` counts. A rule that ever carried a `ServiceName` of `WinDefend` or
  a `RuleName` starting with `IPBan_` gets neither until it has been
  deleted, by an event of a post that lost nothing: those are judged by their own rules above.

  A rule kvakk holds no such report of still warns when it is closed or comes
  back, once for both if the replacement finds the delete in the same
  post or held. If the delete already warned, the add warns separately.
  Later updates that restore known rules can pass quietly. kvakk
  forgets what it knows of all the host's rules, and counts nothing of the
  same post this way, when its history may have a hole: a `kvakk-sender` 1
  or 5 or a System 104 about this channel or about none it names, an event
  of the post kvakk could not read, a post whose `events` is missing or no
  list, an event of this channel it does not
  know, a reset, all rules of a store deleted (which of the rules were in it no
  event says) unless it is the service's own store above, a rule event without exactly one `RuleId`, a record number not above
  the last or an event time more than a second before the latest (the
  numbers begin again after a clear), or a time over 2 minutes after its
  arrival. From then on a rule event tells what a rule is only if it is dated
  later than the cutoff ("Sysmon and services", under **The cutoff of a
  loss**), without the one second; one that is not is such a hole itself.
  Warnings go on until the rules are reported again.

  A post that only came late is not such a hole (kvakk#77). It is late when its
  records stand between records kvakk took in since the last hole, one lower
  and one higher at least, and all their times are, but for the one second, as
  they would have to be had everything come in order. For this kvakk keeps the
  1024 highest records of rule events since the hole, late ones included, with
  their times, and the latest time of those below them. Nothing of a
  post with a late event is counted or held either, since what came
  before it was judged without it, so its deletes warn. But kvakk forgets
  only the rules its late events name, and of those not one reported since.
  A record below all it knows of, as after a clear nobody reported, stays a
  hole.

  Everything is decided by what is stored when the post is: a post that
  arrives out of its order takes no count back, and no warning. So the adds
  of a program that put its rules back warn if they arrive before the deletes,
  and then the deletes do; the sender keeps such posts in order ("Order on the
  wire"). Warnings stored before keep their decision, but their events are
  evidence.
- **A 4719 only adding auditing** (kvakk#20): what an attacker does to
  audit policy is turn it off, so a change that only adds auditing makes
  the host more visible, and paging it would teach the owner to dismiss
  the 4719 that removes it. A 4719 is counted when every one of
  `SubjectUserName`, `SubjectDomainName`, `SubcategoryGuid` and
  `AuditPolicyChanges` is present once; both subject fields are not blank
  after trimming; the subcategory is a GUID as the 4719 threat reads it;
  and `AuditPolicyChanges`, split on `,` and each element trimmed, has at
  least one element, each `%%8449` (success added) or `%%8451` (failure
  added), none empty. Any removal (`%%8448`, `%%8450`), alone or beside an
  addition, an unknown token, an empty element or anything malformed is
  the critical 4719 above, as are 4719s stored before. Every subcategory
  and every subject counts alike, by the owner's ruling. The trade is
  known: more auditing fills the Security log faster, and on a log set to
  overwrite, older records the sender never selected age out with no event
  to say so; the next digest counts every addition, and lists the first of
  them by who and what.
  The digest counts every such event received in its window, and lists
  them earliest first, at most 50 per host and 200 across all hosts
  (allocated as log clears are, `delivery.md`), with a count of the rest:
  each with its arrival, `SubjectDomainName` and `SubjectUserName`
  (trimmed), `SubcategoryGuid` as posted, and `AuditPolicyChanges` with
  its tokens as the threat lists them, then those changes in words, each value shown as alerts
  show values, cut to 200 characters.
- **Defender bookkeeping**: a 5007 about one of Defender's own
  housekeeping values below `HKLM\SOFTWARE\Microsoft\Windows Defender\`
  (chosen from captured events; a platform update alone wrote about 20):
  `CoreService\WdConfigHash` (the hash of its configuration), `UX
  Configuration\ToastOrSsoTrigger` (its flag for showing the user a toast,
  written around a detection that alerts on its own), `InstallLocation`
  and `ProductAppDataPath` (its platform and data folders),
  `ServiceStartStates` and `IsServiceRunning` (its service's state),
  `SpyNet\LastMAPSFailureTimeString` (its last cloud lookup failure), and
  every value below `Diagnostics\` (component progress, the platform
  candidate it falls back to), `Features\Controls\` (feature controls it
  adds and removes as it starts) and `Features\EcsConfigs\` (configuration
  Microsoft pushes from the cloud, its tag included). A value whose name
  starts with `MpDisable` (any ASCII case) is never bookkeeping, even
  below a listed subtree: on a host without Tamper Protection a local
  admin can write one, so it is judged as below and warns, also when
  Microsoft flips one from the cloud. The one exception is exactly
  `Features\EcsConfigs\MpDisableEngineControlledResolveVid` (any ASCII
  case), an internal engine switch Microsoft pushes to every server some
  time after a platform update: it is bookkeeping like the rest of that
  subtree, so it counts with the routine Defender changes. Every side that is
  not empty must name the same listed value, and at least one by its full
  key: Defender writes `Default\<path below its root>` for a side where
  it uses its built-in default, so `Default\Diagnostics\X` on one side
  and the full `...\Windows Defender\Diagnostics\X` on the other are the
  same value, while two `Default\` sides, or a `Default\` side alone, are
  not. A creation or a removal (one side empty) counts: Defender sets and
  resets these as it works. Keys compare ASCII case-insensitively, as all
  5007 keys do, and every side must be an ordinary value, never a
  protective control or an exclusion (`Features\TamperProtection` is a
  control, not below a listed subtree). A change between two different
  values (even two listed ones), an unreadable side, a value under the
  policy root, and every other value (a `UX Configuration` value
  suppressing notifications, `Features\` outside the two subtrees) are
  judged as below. The threat is the full key in lower case with the new
  data, or `removed <key>`, as for any 5007; it makes no R5 key. Events
  stored before this list was widened keep their decision.
- **A Defender platform update**: such a 5007 whose `New Value` sets
  `InstallLocation` to a folder named like a version (at least two
  dot-separated decimal groups, optionally followed by a dash and a
  decimal suffix, at most 32 characters in all) inside a folder
  named `Platform`, for example `...\Platform\4.18.1.2-0\`. Its own kind,
  its threat the folder's name; the digest names each version installed
  in its window once ("Defender updated to 4.18.1.2-0"), up to 8 per
  host, instead of counting the kind.
- **Defender's network sensor flag while it updates**: a 5007 whose
  `New Value` sets `NIS\Consumers\IPS\DisableBmNetworkSensor`, by its
  full key below Defender's own root, to a non-zero number, with an
  empty `Old Value`, the same key, or its `Default\` form. Defender sets
  it for itself while it swaps platforms and drops it again with no
  5007. kvakk counts it, in its own kind, beside the platform update line
  when the same post carries a platform update (above) on that host, or
  the store took one in from that host no more than 10 minutes before
  the post arrived (or after, where kvakk's clock was since set back by
  no more than that), whose event `time` is within 2 minutes of the
  flag's. There is no limit on how many updates are kept for this, but
  whatever kvakk stores, a post of any host or a record of its own,
  retires for good every earlier update that arrived more than 10
  minutes from it by kvakk's clock, either way: one received before the
  clock was set back further explains nothing later, also once the clock
  comes back to it. One record stored under a clock briefly wrong by
  more than that is enough to retire it, and a flag it would have
  explained is then judged as one with no update. An update sent again
  explains the flags in the post that carries it, but counts from its
  first arrival for later posts. On a server, a set with no such update
  yet, a readable `time` and no R5 window open for its warning's key is
  held, in a kind of its own, under that key for 7 minutes from its
  arrival (2 minutes for the update's event plus one periodic sender
  run), the deadline stored with the hold. Later sets of the same key
  with no such update join it without moving the deadline, and so does
  any other change setting the same value, since it shares the warning's
  key, in a later post or, in either order, in the post of the set that
  opened it. Such a change opens no hold: with none pending, or with the
  pending one resolved by its own post, and no set held beside it there,
  it is judged as below. A later post from that host carrying a
  platform update not stored before whose `time` is within 2 minutes of
  every change the hold took in, arriving by the deadline set when the
  hold opened, resolves it: the digest counts the changes beside that
  update, and nothing is pushed. One update must explain them all; a
  hold some update explains only in part pages whole. Otherwise, once the
  deadline has passed or kvakk's clock was set back to more than 7
  minutes before the hold opened, or before that when its host is removed,
  renamed or its name given to another node ("Collection gaps"), the hold pages once as the warning
  those sets would have raised ("Defender setting changed", naming how
  many it held), opening that key's R5 window. Every other such set is judged as below, a warning: one under
  an open window counts in it, and on a client it is counted like any
  warning. One with an update counts even if the value stays set, which
  no event or heartbeat shows. Its threat is that of any 5007. Every
  decision is made once, at commit, and stored.

**IPBan's other rules, stored only when seen before** (IPBan rewrites
its allow-list `IPBan_GlobalWhitelist_0` unchanged every few minutes, and
even folded under R5 unchanged rewrites would keep notifying, an alert
each window or, with a window shorter than the rewrites' spacing, each
time). This covers the static deny list from IPBan's config,
`IPBan_GlobalBlacklist_0`, rewritten unchanged with the allow-list; it is
not the ban list (bans go to `IPBan_Block_*`, above), so an edit to it,
an address removed included, warns. On a host configured with `ipban`, a
rule event by IPBan on a rule not covered above (`RuleName`,
present once, starting `IPBan_`; `ModifyingApplication` exactly as for the
block rules; `RuleId` present once and non-empty) warns the first time its
threat, `rule <RuleId> <hash>`, is stored for that host. Every later one
with a threat already stored for that host (in an earlier post, or earlier
in the same post) is stored only: no alert, no R5 window, not counted. The
memory is every threat of such events stored, rebuilt from the store on
restart; a duplicate event never adds to it. "Already stored" is not
"unchanged": if the allow-list goes from H1 to H2 and back to H1, the
first H1 and the H2 warn and the return to H1 is stored only, by design. A
delete reports fewer properties, so its hash usually differs and its first
occurrence warns. IPBan events stored before this rule (as ordinary rule
events) are not in the memory: each distinct rule and hash warns once more
after it took effect. A missing, empty or repeated `RuleId` is an ordinary
rule event, so malformed events never share the memory. The memory is
per host and keyed on the threat alone, which does not include
`ModifyingApplication`: changing a host's `ipban` path, or removing it and
adding it back, does not make a threat already stored new again.

A threat that cannot be built because its first field is missing or
repeated is `defect: <field> missing` or `repeated`; no well-formed threat
begins with `defect:`. A defect never folds into a real setting or rule.
Outside a firewall rule's hashed properties, a shown field that appears
more than once in one of these events is shown as `<field> repeated`, not
as its first value.

For a firewall rule, kvakk hashes the compact JSON array of `[name, value]`
pairs, sorted by field name with repeated values for a name kept in XML
order. It omits `RuleId`, which the threat carries as is, and the
bookkeeping fields `ModifyingUser`, `ModifyingApplication`, `RuleStatus`,
`ErrorCode`, `SchemaVersion` and `Origin`. An edit that changes a reported property,
such as `EdgeTraversal` or a remote authorization list, gets its own bucket.

**5007.** Defender writes `Old Value` and `New Value`, each `<key> =
<data>` (a registry value), or empty when there is none; data may itself be
empty (`<key> =`). kvakk cuts a side at every ` = ` and before a final `
=`, and takes the longest key; if the cuts disagree on what the key names
(an exclusion entry, a list of a given kind, a table control, or none of
these), the side is invalid. A side
missing, repeated or invalid, or both sides empty, is unreadable. Keys are
compared ASCII case-insensitively. A 5007 reports what Defender logged
changing, not the effective policy (precedence between local, policy and
Policy Manager values, and fallbacks, are not in the event), so kvakk
judges the logged value.

A side keyed `Default\<path>` is the value at `<path>` below
`HKLM\SOFTWARE\Microsoft\Windows Defender\`, which Defender writes where it
uses its built-in default, the data being that default. It is classified
as that full key would be (so `Default\Policy Manager\AllowRealtimeMonitoring`
is a table control and `Default\Exclusions\Paths\X` an exclusion entry),
and a `Default\` side and the full key of its value are the same value
when the rules below compare old and new. A flip to `Default\` is judged
on the data it carries, never as a removal: the event carries the
fallback a removal lacks. The exception is an exclusion entry, whose
data is a placeholder: a flip between its two forms is judged as an entry
added. A key under the policy root is never the same value as a
`Default\` one. The threat keeps the key as written.

- **Exclusion added**: the new key is an exclusion entry and the old key is
  not the same key. An entry is a key with, after a component `Windows
  Defender`, `Exclusions\Paths`, `Exclusions\Processes` or
  `Exclusions\Extensions` and a non-empty rest; or after `Windows Defender
  Exploit Guard`, `ASR\ASROnlyExclusions` or `Controlled Folder
  Access\AllowedApplications` and a non-empty rest. A rewrite of the same
  entry is assumed not to change its coverage, and is a warning; removing
  an exclusion is a warning.
- **Exclusion list expanded**: `Windows Defender\Policy Manager\ExcludedPaths`,
  `ExcludedProcesses` and `ExcludedExtensions` hold lists separated by
  `|`. Each value directly under `Windows Defender Exploit Guard\ASR\ASROnlyPerRuleExclusions`
  holds the list for one rule, separated by `>`. The change is critical if
  the new list contains a nonempty item that was absent from the old list
  for the same value, comparing items exactly as written. If the old side
  is another value or is missing, the old list is treated as empty.
- **Weakened**: the change is not one **Strengthened** lists (below),
  which is judged first, and the new key's value is in the table below and its data,
  read as `0x` hex or plain decimal, is in the weak state, or cannot be
  read as a number. Or the new side is empty and the old side's value is in
  the table with data not in the weak state, or unreadable: a protective
  value was removed and what replaces it is unknown.

| Value (last key component, or as stated) | Weak when |
|---|---|
| `DisableRealtimeMonitoring`, `DisableBehaviorMonitoring`, `DisableIOAVProtection`, `DisableOnAccessProtection`, `DisableScanOnRealtimeEnable`, `DisableScriptScanning`, `DisableAntiSpyware`, `DisableAntiVirus`, `DisableBlockAtFirstSeen`, `DisableArchiveScanning`, `DisableEmailScanning`, `DisableIntrusionPreventionSystem`, `DisableRoutinelyTakingAction` | not 0 |
| `DisableLocalAdminMerge` | 0 |
| `AllowRealtimeMonitoring`, `AllowBehaviorMonitoring`, `AllowIOAVProtection`, `AllowScriptScanning`, `AllowCloudProtection` directly under `Windows Defender\Policy Manager` | 0 |
| `EnableNetworkProtection`, `EnableControlledFolderAccess`, `PUAProtection`, `MpEnablePus` | not 1 |
| `SpynetReporting`, `MAPSReporting` | 0 |
| `SubmitSamplesConsent` | 0 or 2 |
| `MpCloudBlockLevel` | 0, or lower than the old side's for the same value |
| `TamperProtection` | not 5 (switching it on has been seen writing 0x0 to 0x5) |
| an ASR rule: any value whose parent components are `ASR\Rules` | not 1 |
| `LowThreatDefaultAction`, `ModerateThreatDefaultAction`, `HighThreatDefaultAction`, `SevereThreatDefaultAction`, or any value directly under `ThreatIdDefaultAction` or `ThreatSeverityDefaultAction` | 6, 8 or 9 |

The exclusion rules and table define weakening, less the moves to audit
that the next rule counts.

- **Strengthened** (kvakk#43, kvakk#45, kvakk#47): a 5007 whose two
  sides are the same value (the same key, or a `Default\` side and the
  full key below Defender's root of its value; two `Default\` sides are
  not), both data read as numbers, moving along one of the transitions
  below. The path is matched exactly, ASCII case-insensitively, below
  `HKLM\SOFTWARE\Microsoft\Windows Defender\` or, where the table says
  so, its policy root `HKLM\SOFTWARE\Policies\Microsoft\Windows
  Defender\`; for a `Default\` side, the full side's key is matched. Audit
  is a weak state in the table above, but a value that was off blocked
  nothing, so a move from off to audit is not a weakening; from block, warn
  or an unknown mode it is. A creation, an empty old side and a new side
  with its full key, counts where the table says "unset". An old side that
  names another value, or whose data is not a number, is not unset. An ASR
  rule or `EnableNetworkProtection` created at 1 (block) counts below
  either root, since block is the strictest mode and overriding a local
  value with it loosens nothing; created at 2 (audit) it counts below
  Defender's own root only, and below the policy root stays a weakening,
  since a new policy value overrides a local one that may have been
  blocking and the event does not say.
  `AllowNetworkProtectionOnWinServer`, which lets network protection run on
  Windows Server, is not in the table above, so turning it off or removing
  it is a warning. A strengthening is a logged change toward stronger
  protection, not a claim about the effective policy. It is
  counted in its own kind and listed in the digest (`delivery.md`, "The
  daily digest"), never alerted, and takes no R5 key, so it neither opens
  nor counts in any window, and a weakening before, after or in the same
  report is judged on its own as above. Each transition is a documented
  or observed mode, never the complement of the table above: any other
  data on either side, any other creation, a removal, an exclusion removed or a
  list shrunk, and every other table value (`SubmitSamplesConsent`,
  `MpCloudBlockLevel`, the threat actions, the other switches) are judged
  as they were, critical when weakened and a warning otherwise. Events
  stored before keep their decision.

| Value (path below the root) | Policy root too | From | To |
|---|---|---|---|
| `Windows Defender Exploit Guard\ASR\Rules\<GUID>`, the GUID with or without braces and not all zeros | yes | unset, 0 (off), 2 (audit) or 6 (warn) | 1 (block) |
| the same | yes | 0 (off) | 2 (audit) |
| the same | no | unset | 2 (audit) |
| `Windows Defender Exploit Guard\Network Protection\EnableNetworkProtection` | yes | unset, 0 (off) or 2 (audit) | 1 (block) |
| the same | yes | 0 (off) | 2 (audit) |
| the same | no | unset | 2 (audit) |
| `Windows Defender Exploit Guard\Network Protection\AllowNetworkProtectionOnWinServer` | yes | unset or 0 (off) | 1 (on) |
| `Windows Defender Exploit Guard\Controlled Folder Access\EnableControlledFolderAccess` | yes | 0 (off) or 2 (audit) | 1 (block) |
| `Features\TamperProtection` | no | 0 | 5 (on, as seen on the hosts) |
| `Real-Time Protection\DisableRealtimeMonitoring` | yes | 1 | 0 |

Other well-formed 5007 events are warnings. The 5007 threat is the new side as `<key> = <data>`,
the key lowercased and numeric data as plain decimal, with exclusion list
data kept as written. When the new side is empty the threat is
`removed <key>` with the key lowercased.

## `POST heartbeat`

Sent by every configured host every 5 minutes, and by the watcher
(R9). Each watcher probe is scheduled from the start of the one before:
2 minutes later while the last answer was healthy and no incident is
open, 30 seconds later otherwise (a probe that outlasts that starts the
next as soon as it ends). The watcher keeps no queue of posts: it sends
`queue` as 0 and no `defender`, and a heartbeat that fails is never sent
again, since the next one, with a new `id`, is fresher evidence. Its
`rejected` is always 0 (it has no rejected folder). It reports its mail
to the owner in `mail` (see "The answer carries kvakk's health"):
`check-failed` or `send-failed` while that failure is held, restored
failures included. With none held it reports only what the running
watcher has proved: `ok` once a send has succeeded, `check-ok` while only
a login check has, and no `mail` before either, since a watcher whose
state is new or restored has no evidence that its mail works. Apart from
how the mail path stands now, it lists in `mail_failed` each kind of
failure, `check-failed` or `send-failed`, that it observed and kvakk has
not yet answered a heartbeat reporting: a failure that clears before any
heartbeat carries it in `mail` is still reported. A watcher that cannot
mail, or could not for a while, thereby reaches the phone through the
mail rules below.

```json
{
  "id": "b3e4baf7-9d70-4514-8261-6282b32c5514",
  "host": "server-01",
  "sender": "kvakk-sender 1.0.0",
  "sent": "2026-12-10T20:15:00Z",
  "queue": 0,
  "rejected": 0,
  "defender": {
    "realtime": true,
    "behavior": true,
    "tamper": true,
    "signatures": "2026-12-10T04:02:11Z",
    "threats": 0
  }
}
```

| Field | Type | Meaning |
|---|---|---|
| `queue` | integer | Posts in the queue when this heartbeat was built, this one not counted |
| `rejected` | integer | Posts in the `rejected` folder; 0 from the watcher |
| `mail` | string, optional | The watcher's mail path: `ok` (a send succeeded), `check-ok` (only a check has), `check-failed` (its check of connect, TLS, login and NOOP failed) or `send-failed` (a send failed); absent from Windows senders |
| `mail_failed` | array, optional | The watcher's failures not yet acknowledged: `check-failed` and `send-failed`, each at most once; absent or empty when none, and from Windows senders |
| `read` | object, optional | Windows senders: each channel the sender has read in a complete collection pass without a read error, to the time (sender clock) that pass finished; see "Collection gaps". A channel whose reads keep failing keeps its old time. Absent from the watcher |
| `defender` | object, optional | Absent on a host without Defender (the watcher) |
| `defender.realtime` | bool | `Get-MpComputerStatus` `RealTimeProtectionEnabled` |
| `defender.behavior` | bool | `BehaviorMonitorEnabled` |
| `defender.tamper` | bool | `IsTamperProtected` |
| `defender.signatures` | time | `AntivirusSignatureLastUpdated` |
| `defender.threats` | integer | The number of `Get-MpThreat` results with `IsActive` true; `Get-MpThreat` also returns past, resolved threats |
| `defender.error` | string | Set when reading Defender's state failed, timed out, or found a value missing or malformed, in which case none of the other `defender` fields is present. Windows senders read a failed read once more, after config.json `defender_retry_seconds` (1 to 30, default 15) and with a 30 second deadline instead of 60, and report what that second read finds: a retry that succeeds replaces the first error, so Defender still starting after boot or a resume from sleep pages only if it is not answering by the retry, and a retry that fails is the `defender.error` (kvakk-sender 3.9.0, PowerShell, and 4.4.0, compiled). They read Defender and the Tailscale version before taking `sent`, so those reads do not age the heartbeat |
| `pools` | array, optional | Linux reporters: one `{"name", "guid", "health", "used"}` per ZFS pool, strings non-empty: `health` as `zpool` reports it, `used` an integer 0 to 100 (percent of capacity). Where the capacity could not be read, `error` in place of `used`: a non-empty string saying why. See "Linux storage" |
| `pools_error` | string, optional | Linux reporters: why the pools could not be listed, or `pools` is not the whole list; non-empty, absent when all were read |
| `filesystems` | array, optional | Linux reporters: one `{"mount", "used"}` per watched filesystem, `mount` non-empty, `used` as above, or `error` in its place where the filesystem could not be read, one not mounted included |
| `version` | object, optional | `reporter`: `{"name": <string>, "version": <string>}`; `tailscale`: string, the host's Tailscale version. Never a content problem; what kvakk compares is under "Heartbeat additions" |

**Fresh.** A heartbeat is fresh when its content conforms, it is the first
copy stored under its `id`, and its `sent` is within two minutes of its
arrival, either way, by kvakk's clock. The sender sends a fresh heartbeat
seconds after building it; anything older came from the queue, and
anything in the future came from a wrong clock. A queued heartbeat that
happens to arrive within two minutes of being built is fresh too, and
rightly: it was built by a running sender within those two minutes.

- **Liveness (R4).** Only a fresh heartbeat resets the host's dead-man
  clock or ends a silence with a "back" message. A resend, or a backlog
  drained from the queue, proves nothing about now. A sender whose clock is
  more than two minutes off therefore looks silent; the silence alert says
  that heartbeats did arrive but were not fresh, and how far the latest
  one's `sent` was from its arrival (clamped to the range of kvakk's signed
  tick count, which only a damaged timestamp can reach). A wrong clock, a queue and a slow path all look
  the same from here. The silence threshold (kvakk's configuration, 15
  minutes by default) runs either way: a last fresh heartbeat (or start of
  watching) more than the threshold ahead of kvakk's clock, because that
  clock was set back, makes the host silent at once, with a text saying
  so; a step back by less moves the deadline later by the step, to at
  most almost twice the threshold after the last fresh heartbeat. The
  silence is committed when kvakk next checks deadlines after that, which
  its periodic check and its writer's queue can delay further. A host
  pinned as a client has a long absence instead, by the same rules with
  its own threshold ("Silence by class"), and its warnings and notices,
  events and state alike, are counted rather than alerted
  (`requirements.md` point 17).
- **Current state** is the fresh heartbeat with the latest `sent`, the
  later in the store among equals. When kvakk stores anything, a post of
  any host or a record of its own, every current heartbeat whose `sent` is
  more than two minutes ahead of that arrival is retired for good: kvakk's
  clock has been set back. The next fresh heartbeat of its host becomes
  current whatever its `sent`, also once the clock has come back to within
  two minutes of the retired one, and until then the host has no current
  state. A retired heartbeat is no baseline for the queue (below) either;
  the state rules' episodes stay open. A step back during which nothing is
  stored retires nothing, so a later replay decides alike. The store
  cannot tell a clock set right from one briefly wrong, so one stored
  record of any host under a wrong clock is enough for the tradeoff that
  follows, for every host whose current heartbeat it retires. Ordering by `sent` is a
  tradeoff: a sender clock stepped back while an earlier heartbeat reaches
  kvakk after a later one can make the older observation current, ending a
  live alert (a mail one included) while the sender still reports the
  condition, with no guaranteed time until the alert reopens. A heartbeat whose content does not conform
  is stored and alerted (see "The answers") but never fresh, so it never
  becomes current state nor the baseline for the queue (below). It is
  what the digest shows, and the queue rule compares the `queue` of
  successive current heartbeats, the earlier not retired. A host removed from the config loses its
  current state at the next start, so if it is enrolled again it has none,
  and no baseline for the queue, until its first fresh heartbeat.
- **The queue** (kvakk#25). The sender sends its heartbeat before it
  drains its queue, so a post that failed once and goes on the next run
  shows in at most one heartbeat's `queue` (an event-triggered run between
  can send it before any heartbeat counts it). A current heartbeat whose `queue`
  is above 0, where the current heartbeat before it also had one above 0,
  warns that the queue held posts at two current heartbeats running,
  with both counts, whether the queue grew, held or shrank; each such
  heartbeat repeats it, absorbed by its episode as for every state rule
  (below). Only a current
  heartbeat with `queue` 0 ends it, whatever came before. A current
  heartbeat with `queue` 0 after one current heartbeat above 0 that
  carried no queue finding, with no queue warning owed (an episode open,
  or on a client a quiet opening, whatever the host's class now), is
  stored as a queue back at zero by the next current heartbeat and
  counted in the digest. The two current heartbeats can be any distance
  apart, with heartbeats that did not become current between them, and a
  `queue` of 0 says nothing of `rejected`, which has its own rule. Until
  kvakk#25 a current heartbeat whose `queue` was above the one before it
  warned that the queue grew; heartbeats stored before keep that finding,
  and its episode still ends at a current heartbeat whose `queue` is no
  higher than the one before it.
- **State rules (R3)** run on every heartbeat stored, fresh or not, in
  arrival order, so a "protection off" sample that sat in the queue behind
  a later "on" still alerts. Besides R3's rules, these alert: `defender`
  absent on a host configured to have Defender; `defender.error`;
  `signatures` later than kvakk's clock at arrival plus an hour;
  `rejected` above 0; `mail` `check-failed` and `mail` `send-failed`,
  each a rule of its own. `ok` ends both; `check-ok` ends only the failed
  check, since a passing check proves nothing of a send; neither failure
  ends the other. A `mail` present but not one of the four values is a
  content alert and judged as absent. Each kind in `mail_failed` is a
  rule of its own too, a report of a past failure rather than a
  condition: it alerts unless `mail` reports that kind failing now (whose
  rule then counts it, perhaps a different failure of the kind), is one R5
  bucket whether or not its heartbeat became current, never clears, and
  is never current state, so the digest does not show it. A heartbeat
  whose answer the watcher lost is resent with the same `mail_failed`
  under a new `id`, so R5 counts reports, not failures. A `mail_failed`
  that is not an array of those two values, each at most once, is a
  content alert and judged as absent.
  Signature age is measured against kvakk's clock.
  `tamper` false alerts only on a host whose kvakk config requires Tamper
  Protection (the default); the sender sends the field either way. Each
  field is judged on its own where it conforms (a bad `queue` does not
  hide `rejected`), but a `defender` object that does not conform is
  judged as a whole and yields only its content alert. Each heartbeat is
  judged once, at arrival, under the config kvakk had then. A rule that
  keeps firing alerts once; alerted from a heartbeat that became current,
  it opens an episode, and until the episode ends, every repeat of it, and of
  the same rule and resource from a heartbeat that did not become
  current, is absorbed (kvakk#28): stored, neither alerted nor counted,
  never summarised, the digest's current state carrying the condition.
  A heartbeat that becomes current state and shows the condition gone
  ends the episode, so a relapse alerts at once, and kvakk says the rule
  cleared, at the priority of the "back" message. A sample that did not
  become current, with no episode of its rule open, keeps its own R5
  window as before, and never opens or ends an episode. Repeats counted
  before kvakk#28 stay in their window: a clearing while it is open
  reports them, and a window that ends first is summarised once, with no
  window after it. The clearing is owed from the alert on, not from the
  window: if the window ran out or was summarised first, the heartbeat
  that shows the condition gone still reports the rule cleared, with no
  count. A
  host removed from the config and enrolled again under the same name
  keeps what it was owed, so its first current heartbeat that shows a
  condition gone clears the old alert (a queue growth stored before
  kvakk#25 needs a baseline, so no earlier than its second current
  heartbeat). Dropping the requirement for Tamper Protection leaves
  an open episode alone, as does a further `tamper` false reading. A
  current heartbeat reporting `tamper` true clears it even while the
  requirement is off. With the requirement back on, a relapse alerts
  at once.
- **Linux storage.** Pool health and filesystem fill are state rules
  like the rest, one per resource: a pool's by its `guid`, a
  filesystem's by its `mount` (each longer than 1,024 UTF-8 bytes, or
  starting with `sha256:`, is replaced by its hash as an event threat
  is). A pool whose `health` is anything but `ONLINE` alerts. Fill, of a
  pool or a filesystem, is judged against the receiver's `[storage]`
  thresholds (`warn_percent` default 80, `critical_percent` default 90,
  each 1 to 100, warning below critical) and has two levels: reaching
  warning (`used` at or above `warn_percent`) alerts at warning, reaching
  critical alerts at critical, even while the warning alert's window is
  open. Each level pages once per episode: a current reading back at
  warning while the resource's critical alert is uncleared is held at
  critical, absorbed by that episode and never pages, and a level that
  stays reached pages no reminder, as for every state rule. The digest
  shows the current reading and the level reached in this episode. At the
  defaults, 85% after 95% reads "85% full, critical level reached in this
  episode". A current heartbeat whose conforming array lists the resource below
  `warn_percent` clears it, each alerted level reported cleared; one
  showing the pool `ONLINE` clears its health. A resource the array
  leaves out, or an absent array, ends nothing; a fresh heartbeat
  without one simply shows none in current state. An alert open on it then
  stays open, so its return in the same condition does not page, and the digest
  names it as not cleared (`delivery.md`, "The daily digest").
  A reading that could not be taken alerts too, since it may hide any of
  the above, by three rules of their own: `pools_error`, one per host; a
  pool listed with `error` for its fill, by its `guid`; and a filesystem
  listed with `error`, by its `mount`. Such an entry ends no fill episode
  and opens none, whatever the level was, and a pool's `health` is judged
  as always. So a pool that cannot be opened, for which `zpool` gives
  `FAULTED` and no capacity, alerts for its health and for its fill. A
  current heartbeat with the resource's `used` ends the last two; one with
  a conforming `pools`, an empty one too, and no `pools_error` ends the
  first. An `error` beside a `used` is ignored. kvakk keeps the first 200
  characters of an error with its finding. A `pools_error` that is not a
  non-empty string is a content alert and judged as absent. An array of more than
  100 entries, one with a repeated `guid`, `name` or `mount`, or an entry
  that does not conform, is a content alert and the array is judged as
  absent (and, as for any content alert, the heartbeat is not fresh). A
  ZED event ("`POST linux`") and the pool's state can both alert for one
  fault: one says it happened, the other that it is still so.
- **Severity.** Real-time protection or behaviour monitoring off, Tamper
  Protection off where required, active threats, `defender` absent where
  expected, a pool not `ONLINE`, fill at the critical level, a storage
  reading that could not be taken,
  `defender.error` and either `mail` failure, current or in
  `mail_failed` (the watcher's mail is the only path that reports the
  receiver itself failing, and a short failure may have hidden an outage), alert at
  critical; stale or future
  signatures, `rejected` above 0, a queue holding posts at two current
  heartbeats running and fill at the
  warning level at warning. Linux events are under "`POST linux`". Among
  events, Defender 1121 (an ASR block), a SQL Server stop (see
  "Sysmon and services"), a firewall change and a 5007 that weakens nothing
  (see "Security settings") are warnings and a logon or session reconnect
  a notice (see "Logons"); an excluded logon, a firewall profile switched with
  the network and an IPBan rule event whose
  hash was stored before are stored only, and a staff logon or reconnect
  (see "Logons"), a known process (see "Sysmon and services"), an IPBan
  block rule event, a Windows Firewall service rule event, Edge's
  installer adding its mDNS rule, a browser's updater rewriting that
  browser's own rule, Office's Integrator writing a rule for an Office
  program, svchost as SYSTEM adding a rule for an app
  package's program, a 4719 only adding auditing, Defender's engine
  rewriting its rules,
  a Defender bookkeeping update, a Defender platform update and
  Defender's network sensor flag near one are counted, not
  alerted (see "Security settings"), and that flag on a server with no
  update yet is held 7 minutes for one to follow (same section), as a firewall
  rule's delete is 15 for the rule to be put back; an id
  2 naming a channel is held under the collection-gap grace (see
  "Collection gaps");
  every other event is critical.

**Order on the wire.** On its periodic run the sender sends the fresh
heartbeat first, queuing it only on failure unless its automatic name still
awaits confirmation ("A sender on the tailnet"). Then it reads the channels
and drains the queue.
If the heartbeat got kvakk's answer it also drains the queue before reading,
for at most a quarter of the run budget, so that
what earlier runs queued goes out whatever becomes of the reading
(kvakk-sender 3.15.0, PowerShell, and 4.11.0, compiled); a failure there does
not stop the reading, nor does a heartbeat that can be neither sent nor queued.
Reports of what stands in the way of the reading go out before it, ahead of the
queue ("What the sender owes", under **Stopped reads**). An event-triggered
run builds no heartbeat: it reads the channels, then drains the queue.

A drain sends **new posts first**: the `events` posts no run has tried yet, in
queue order, whichever run captured them, and then the oldest post there is
(kvakk-sender 3.18.0, PowerShell, and 4.14.0, compiled). It looks at the queue
again before each post, so what any run captures meanwhile goes before the
backlog, and what a run captured before it was killed goes first in the next. A
try kvakk does not acknowledge leaves a file beside the post, named as
the post with `.tried` for `.json`, and the post then waits its turn among the
rest. So each has one such early try, or one more where the mark could not be
written or was lost. A new post that is not acknowledged, that another run is
sending or that cannot be read keeps no other new one back, but for posts of
firewall events (below). A queued heartbeat
has had its try and is never new. The halves of a split post are.

**Firewall events stay in order** (kvakk#77; kvakk-sender 3.23.0, PowerShell,
and 4.19.0, compiled). kvakk judges a firewall rule's add by the delete before
it, and at a host's start, when programs rebuild their rules, the first post
can fail and the next go through. So the posts that hold events of the
firewall's channel are sent in queue order among themselves. Their `id` begins
with `firewall-`, before the GUID, by which a sender knows them; to kvakk it is
an `id` like any other. A new one with no older one queued goes by its number,
as any new post. While an older one is queued, tried or not, it goes after
all other new posts, and the older ones go before it, oldest first, the
queue being looked at again after each. If one of them is not acknowledged
at its first try, or another run is sending it, the newer ones are left to the
next drain, or to that run. If it had been tried before, no drain sends it
ahead of the newer ones again, for which its mark, empty after the first try, is
given a content; one that cannot be read is passed over for the rest of the
drain. The order goes on with the next. So a post kvakk never acknowledges costs
the newer ones one drain and one request, one more for each drain that picked it
at the same moment, and does not keep them back for good. One whose name was
refused in the run keeps none back. No other new post waits for a firewall post
but one with a lower number and none of its kind before it, as for any new post.

The order is not kept where an older post fails again and the next one goes
through, among the halves of a split post and what was queued before them (a
sender's posts are smaller than what kvakk refuses, so that takes a changed
limit), and for posts an older sender queued. While other new posts come without
a break for whole drains, a firewall post with an older one before it waits, as
the backlog does.

**A refused name holds up no other** (kvakk-sender 3.20.0, PowerShell, and
4.16.0, compiled). Among the posts that have had their early try, a drain ends
at the first that kvakk does not acknowledge, that another run is sending or
that cannot be read. A 403 is the exception: the post stays queued, byte for
byte, and for the rest of the run the drains pass over the others that carry
the same `host` and go on to the oldest that carries another. So once a name
is refused in a run, the fresh heartbeat's refusal included, only the early
tries of new posts are still made under it, the posts under the names kvakk
takes go out oldest first, and the refused ones follow by
themselves once kvakk takes their name. Until then they count in the
heartbeat's `queue`. The same holds for a name whose confirmation could not be
written ("A sender on the tailnet").

With the rule under "One reader", a stuck queue or an earlier run still sending
cannot keep the heartbeat out, and a queued heartbeat or a post that has had its
try delays a detection by no more than the one request a drain has under way. New
posts before it take a request each, and a drain ends with the run's time ("Time
to send"), which leaves it to the next. The sender is not told which record
triggered a run, so the trigger goes in queue order among the new posts. An older sender
puts only the posts a run captured itself first; it leaves the marks alone, and
a mark whose post is gone is deleted by the next drain that finds it.

### The answer carries kvakk's health

kvakk exposes no status path to the outside (R1). The watcher
(R9) learns the receiver's health from the heartbeat it already posts:

```json
{"ok": true, "id": "b3e4baf7-9d70-4514-8261-6282b32c5514", "health": "ok", "problems": [], "mail_open": []}
```

`mail_open` lists the posting host's mail alerts (`check-failed`,
`send-failed`) that are still open, not yet ended by a `mail` that ends
them, as the store stands once this heartbeat is committed: one that opens
an alert lists it, one that ends it does not. Like `health` it is
evaluated afresh for every answer, a resent heartbeat included. It is
always present on a heartbeat's answer, `[]` when none is open; an answer
without it, or with any value but those two in it, is not kvakk's.

`health` is evaluated afresh for every heartbeat answered, a resent one
included, and is `ok` or `degraded`. `degraded` means kvakk knows it is
failing at its job: it cannot store posts (a record failed its check
before the append, reported until restart, or an append was rolled back
for lack of space, reported until an append succeeds), the last daily
digest due was too large to store (until a later digest is stored), a
refusal of steps 1 (on the tailnet listener), 2 or 4 is known to have
gone unrecorded, and its alert
with it (it could not be queued for the store, or the store failed to
commit it; until restart), its configured tailnet listener is not bound
("kvakk's tailnet listener is not bound"), its latest tailnet peer lookup
failed ("kvakk cannot identify tailnet peers"; both under "The tailnet
listener"), or
it is not getting alerts to its subscribers (no subscription held for over
15 minutes, a priority 5 message published since kvakk started that no
stream has taken for over 2 minutes, or a priority 4 one for over 5,
a stream that stalled or fell behind, or two messages retained
together with the same id; see `delivery.md`). A queued refusal the store has not
confirmed by the request's deadline is only logged: the store may still
commit it. When a fatal store failure or writer panic ends kvakk (step 5),
the unit deploy writes starts it again. The watcher sees no answer
meanwhile. Alerts are decided and published inside the store's
commit, so a writer that is alive but slow to answer gets posts 503 after
a bounded wait. `problems` names each in words. Dropped and failed
connections (header and body timeouts, resets, broken requests) are routine
behind a public proxy and do not affect health; kvakk counts them in its
own journal only. Health vouches for kvakk's side only; nothing here
proves that the phone actually receives alerts, and since the daily
digest is no longer pushed (R6) nothing on a quiet day does. How
promptly kvakk notices each failure is kvakk's to decide.

Only a 200 whose JSON body (no member named twice) has `ok` true, echoes
the heartbeat's `id`, carries the string `ok` or `degraded` in `health`
and an array of the failure strings above in `mail_open` is kvakk's
answer; anything else, a proxy's 502 during a deploy included, says
nothing about kvakk's health. The watcher queues one mail to the owner when
an incident opens: at the first `degraded`, or when heartbeats have had no
answer of kvakk's for two minutes (a failed heartbeat at or after two
minutes since the first, with no healthy answer between), so a deploy of
the receiver shorter than that mails nothing. The opening mail dates the
first unhealthy observation in the incident, including any failed probe
that preceded a degraded answer. It queues one more when the
incident closes, after two consecutive probes get kvakk's answer with
`health` `ok`. In between it queues one more when an answer names a message
of priority 4 or 5 that no stream has taken in time, since the phone's
absence has usually opened the incident by then: one for each priority higher
than it has mailed about, until two consecutive answers of kvakk's name no
such message, after which the next one mails again. A failed heartbeat
between those two starts their count again, and so does a watcher restart,
which repeats no mail (but for one after an update from a watcher that did not
yet mail this). An incident such a message opens has one mail for
both. These mails name the priority and what to do, never the message. A
failed or degraded probe resets the confirmation of a close, and
a watcher restart requires two fresh healthy answers. If the watcher
restarts with a different receiver URL during an incident, it mails when
the incident began and says recovery was unconfirmed when it switched.
The two minutes of
unanswered heartbeats are counted in memory, so a watcher restart starts
them afresh, and repeated restarts can keep deferring the opening mail of
an outage with no answer; a `degraded` answer still opens the incident at
once. The closing mail
confirms recovery on the receiver's side, not that alerts reach the
phone. The closing mail lists the incident's first ten distinct
unhealthy observations, each at the time first seen, then only "and more"
if there were others, with no count.
Queued mails are sent in order and retried until the configured SMTP relay accepts them, with a
wait from 30 seconds doubling after each failure up to 30 minutes. A watcher start tries
owed mail at once, and a failure then starts the wait at 30 seconds again.
A send that fails in any way, its worker task included, leaves the same
mail owed. Past
20 owed, the oldest not being sent is dropped. A mail fixes the count of
dropped mails it reports before its first attempt and keeps it on every
retry, so a resend is the same mail; drops after that are reported by a
later mail. A mail is retired only once its success is recorded, so a
watcher that stops between the relay accepting a mail and recording it sends
it again on its next start: a duplicate with the same `Message-ID`,
which mail clients may fold.

A watcher that cannot write its state to disk goes on as before from
memory: it probes, posts heartbeats, judges and mails. A heartbeat
therefore vouches that the watcher runs and can post, not that its state is
on disk. It tries the write again at every change and 30 seconds after the
last try failed. When a write begun 30 seconds or more after the first
failure fails too, with none that worked between, it mails the owner about
the disk, retrying until the relay accepts that mail. While it runs, it makes
another no sooner than a day after that. That mail is
not among those owed and is kept in memory only; when it and an owed mail
are both due, they take turns. Until a
write works again, what this section says is recorded or survives a restart
does not hold for what came after the last write that worked: a watcher
restarted then may forget an incident, mail it owed and mail failures not
yet reported, and may send a mail again, under a new `Message-ID` if it
decided it anew.

Every send and every login check uses a fresh SMTP connection, so its
success proves the login as it stands. The watcher checks the login
(connect, TLS, authenticate, NOOP, no mail) at start and then daily while
no mail is owed; owed mail goes first and, sent, counts as the check. A
failed check counts only once it fails twice running: one that passes on
its retry, as at a boot before the network is up, is neither held nor
reported, and the run of failures is kept in the watcher's state, so a
watcher restarting between them still counts both. A failed send, or a
check failed twice running, makes the mail path failing, held in the
watcher's state across restarts, and every heartbeat then carries
`mail` `check-failed` or `send-failed`, by the failure held. A failed check is retried on the same 30 seconds to 30
minutes backoff, on its own schedule, so it never delays owed mail. A
successful send clears either failure; a successful check clears only a
failed check, since a working login says nothing about a refused send.
Evicting or dropping mail clears nothing. Every failure is also counted
in the watcher's state, and its kind rides `mail_failed` on every
heartbeat until kvakk answers one that carried it (`ok` or `degraded`:
the heartbeat was stored); a failure recorded while that heartbeat was in
flight stays owed.

Only a send that succeeds in the running watcher ends a send alert: `ok`
is never reported from the watcher's state on disk, since a stale or
restored file could clear a newer failure. So that an alert is not left
open with nothing owed to send (a send that recovered just before a
restart, or a send failure held with the outbox empty), the watcher sends
a proving mail to the owner whenever no mail is owed and either it holds a
send failure or kvakk's last answer listed `send-failed` in `mail_open`
and this run has not yet had a send succeed. It is a short mail saying
the watcher's mail path is proved; it is not owed, so a failure is held
and counted like any failed send and retried on its own 30 seconds to 30
minutes backoff; owed mail goes before it, and only an attempt already in
flight makes owed mail or a due login check wait. After a recorded
success, every heartbeat carries `ok` while no failure is held (a later
failed login check reports `check-failed` instead, and a check that
passes again restores `ok`), and no second proof is sent in that run,
whatever a later login check does. A heartbeat that never becomes current
at kvakk (a clock off by more than two minutes, or a content alert on
every heartbeat) cannot end the alert, and then costs one successful
proving mail per watcher start, both conditions being alerted on their
own. As with any send, an attempt recorded as failed may still have been
delivered, so the owner can get more proving mails than successes
recorded. A mistyped recipient that the server accepts and
later bounces cannot be seen at all.
Windows senders and Linux reporters ignore `health`, `problems` and
`mail_open`, beyond checking that the answer is kvakk's.

## `POST linux`

A Linux reporter's hooks post here: ZFS events through a ZED hook and
SMART failures through a `smartd -M exec` hook. One or more events, at
most 500, in an `events` array, with the envelope above; the post is
judged like `POST events` (a malformed entry is a content alert and the
rest is used) and answered the same way, echoing the post's `id` and
giving `new` and `known` counts. Hooks are clients under "The answers" (queue,
split, `rejected`). Each event has `source` (string) and `time` (when
the hook ran, or the source's own time where it gives one), plus its
source's fields. An optional string field that is empty reads as
absent; one that is not a string, or a required one missing, makes the
event not conform.

| `source` | Fields | Duplicate when equal | R5 threat |
|---|---|---|---|
| `zed` | `class` (`ZEVENT_CLASS`, required), `eid` (integer, required), `pool`, `pool_guid`, `vdev_path` and `vdev_state` (strings, where ZED gives them; `pool_guid` see below) | `pool_guid` (or its absence, compared as a number, see below), `eid`, `time` | `class` and `vdev_path`, or `class` and `pool` without one |
| `smartd` | `device` (`SMARTD_DEVICESTRING`, which keeps disks behind one controller apart, or `SMARTD_DEVICE` without it), `failtype` (`SMARTD_FAILTYPE`) and `message` (`SMARTD_MESSAGE`), all required strings | `device`, `failtype`, `message`, `time` | `device` and `failtype` |
| anything else | none read | the whole entry, members in any order, numbers as kvakk's JSON parser reads them | the source |

ZED exports the pool GUID in hex, `0x` and 16 uppercase digits
(`ZEVENT_POOL_GUID=0xA7BE321F4F603BAF`), while `zpool list -Hp` prints
the same number in decimal (`12087153559966071727`). The reporter sends
`pool_guid` in plain decimal, the spelling of the heartbeat's pool
`guid`, so one pool has one spelling; a value it cannot read as a 64-bit
number it sends as ZED gave it. Older reporters sent ZED's hex. For the
duplicate check kvakk reads a `pool_guid` of ASCII decimal digits, or
`0x`/`0X` and hex digits, that fits 64 bits as a number, so the same
event in either spelling is one event, and stored events, all hashed
from ZED's spelling, keep their identity; any other string is compared
as given.

Duplicates are remembered for good, rebuilt from the store, as for
Windows events, and kept apart from them. An unrecognised class or fail
type is keyed by itself alone, without a target.

**Severity.**

- ZED: `resource.fs.zfs.statechange` to any `vdev_state` but `ONLINE`
  (`FAULTED`, `DEGRADED`, `REMOVED`, `UNAVAIL`, `OFFLINE` and the rest,
  or none given, which the alert says is unknown) and any
  `ereport.fs.zfs.*` are critical. `sysevent.fs.zfs.scrub_finish`,
  `sysevent.fs.zfs.resilver_finish` and a statechange to `ONLINE` (a
  device back after `zpool online` or a replace) are counted in the
  digest. Every other class is critical as unrecognised, so the hook
  sends only these.
- smartd: `Health` (the SMART health status says the device is failing)
  and `FailedHealthCheck` (the health command itself failed, so the
  device cannot be checked) are critical; `EmailTest` is counted; its
  other documented fail types (`Usage`, `SelfTest`, `ErrorCount`,
  `FailedReadSmartData`, `FailedReadSmartErrorLog`,
  `FailedReadSmartSelfTestLog`, `FailedOpenDevice`,
  `CurrentPendingSector`, `OfflineUncorrectableSector`, `Temperature`)
  are warnings. Any other fail type is critical as unrecognised.
- A source kvakk does not recognise is critical; its alert shows only
  the source and the event's time, as for an unrecognised Windows event.

### Linux reporters

The reference reporter is `reporters/linux/kvakk_linux.py`. What any
Linux reporter owes, beyond "The answers" and "Resending":

- **Capture first.** A hook writes its post durably into its queue before
  sending anything, so a fault outlives a receiver outage, a crash or a
  reboot. A ZED hook sends one post per event it takes, with that one
  event; it takes only the classes under "Severity" and ignores the rest.
- **Triggering events first.** As for the Windows sender ("Order on the
  wire"), a post never yet attempted is tried before
  older queued posts are retried oldest first; a queued post that stays
  unacknowledged ends that replay until the next run, with the same
  exceptions for a refused name or failed confirmation. One sender at a
  time drains the queue, so a post is never deliberately sent twice at
  once; with the fresh heartbeat, a reporter has at most two requests in
  flight, within kvakk's two per host. A hook gives up sending after a
  short budget, so `zed` and `smartd` are not held up, and leaves the
  rest to the next run.
- **The periodic run** comes every 5 minutes and is the one that builds a
  heartbeat. It sends it first, then drains the queue. While an automatic
  name awaits confirmation, the reporter queues the heartbeat before
  sending and locks its file through the first try so a hook cannot send
  it too. Otherwise it queues it only if unacknowledged and the next
  heartbeat replaces one lost in flight. In either case kvakk's own 400
  or 413 moves it to `rejected`. The fields `queue` and `rejected`
  count posts in each, this heartbeat not counted. The reference reporter
  holds `periodic.lock` in the state directory for the run. A second run
  exits successfully without waiting or sending. Hooks take `send.lock`
  to drain and stop at a heartbeat still locked for its first try.
  Under `spool.lock`, the periodic run removes
  only stale temporary files matching the reporter's write names.
- **Storage readings** are never guessed, and one that could not be taken
  is reported: a filesystem not mounted at its mount point now has an
  `error` (its directory would report the filesystem beneath), a pool
  without a readable capacity keeps its name, guid and health and has an
  `error` for its fill, and `pools_error` says that `zpool` could not be
  asked, failed or listed something the reporter could not read or carry,
  beside the pools it did read. Pools not `ONLINE` go first where not all
  fit. An older kvakk takes an entry without `used` for a content alert,
  and its heartbeat is then not fresh, so the receiver is upgraded first.
  Only a filesystem that is always mounted belongs in the config.
- **What the reference reporter expects.** With `zpool` in its config, any
  failure to list the pools is an error, a missing command included.
  Without it, a host with neither the `zpool` command nor the `zfs` kernel
  module loaded is one without ZFS and sends neither member. An empty
  `zpool` list watches no pools and also sends neither. A pool missing from
  a listing that worked is not noticed.
- **A reading that hangs** holds up no heartbeat. The reference reporter
  takes each reading in a process of its own, all at once and within 30
  seconds, tries once more after 15 seconds those that failed (the pools
  only if none was listed), and abandons one that cannot be killed. That
  one holds a lock under `probes/` in the state directory, and until it
  ends later runs report its resource as stuck and start no other for it,
  provided a `zpool` command that is a wrapper ends by `exec` of `zpool`
  with inherited descriptors open. The timer's unit has `KillMode=process`,
  since systemd would otherwise wait for the abandoned process past the
  next run. The
  interpreter, the reporter, the `zpool` command, every directory of `PATH`
  and the state directory must not be on storage that can hang.
- **Fill.** The reference reporter reads it through an open directory descriptor.
  It uses Linux mount IDs from `/proc/self/fdinfo` to distinguish a mount
  from its parent (including a same-device bind mount), accepts the root
  directory itself, and reports an error if it cannot verify that the path
  still names the same directory on the same mount after measurement.
- **Transport.** The token route uses HTTPS, with plain HTTP allowed
  to a numeric loopback address. For the tailnet route, set
  `tailnet = true` in the reporter's TOML and use the listener's plain
  HTTP base URL without `/v1/`. The reporter adds the API paths itself.
  See "A sender on the tailnet" for naming and authentication.

## Log-cleared events

A log-cleared event is a Security 1102 or a System 104 from provider
`Microsoft-Windows-Eventlog` (R8). Every one is critical, whoever cleared
the log: kvakk makes no exception for anyone, a log archiver included, and has no
way to be told a clear is expected. It alerts like any other event under
R5: the first new one in its (host, event ID, cleared log) bucket alerts at
once, and later ones in the same bucket within the window add to its
count. A 1102 and a 104 naming `Security` are separate buckets; a 1102's bucket
has no threat (see "The threat"). A 1102 or
104 that misses this definition, from another provider for instance, is
an unrecognised event and critical all the same.

A log archiver should copy without clearing (`requirements.md`, "Log
archivers and clearing"); a clear during an archiver run that does not
mean to clear is not routine and means something cleared a log. The
alert and the digest show, where
the event has them, the 1102's `SubjectUserName` (the account that
cleared) and the 104's `Channel` and `BackupPath`; the digest lists at
most 200 log clears per host and 1,000 in all, and counts the rest. With the archiver's own
report of when it ran, that is what the owner attributes a clear by;
kvakk does not try to.

## Resending

Every post is safe to resend, by its `id` (see "The answers"). A queued
post is resent byte for byte as first written, never rebuilt, so its `id`
and `sent` stay as they were. Even a damaged events post is sent as is.
Only a readable one can be split. A 200 must echo the exact id.
The queue is resent in order, oldest first, after
the posts not tried yet ("Order on the wire"); it stops at the first post that
kvakk does not acknowledge or that another run is sending, until the next run,
except for names deferred under "Order on the wire" on either route.

## Tailnet and classes

The tailnet listener, classes and versions. The paths stay under `/v1/`.
What the receiver does with them is `requirements.md` points 14 to 19.

### The tailnet listener

Beside the public URL, kvakk listens on the receiver host's tailnet
address at `http://<tailnet address>:<port>/v1/` (`[tailnet] listen`),
plain HTTP: WireGuard encrypts and authenticates the path. It serves
`POST events`, `POST heartbeat` and `POST linux` for hosts and, for pinned
machines, `POST note` ("Machines and notes") and the paths of "Claims", and
nothing else: no ntfy path. What can be read there is `GET open`, `GET
history` and `GET verdicts`, and only by a machine whose pin allows it. The
other rules of
"Transport" (body size, client and kvakk bounds) hold as they stand, but for
the tighter ones of "Claims" on its own paths.
While the address is absent kvakk retries the bind every 10 seconds and
reports the listener unbound in its health; the public listener is
unaffected.

A request there is handled as under "The answers", with step 1 replaced:

1. **Peer.** The peer is the accepted TCP connection's remote address,
   never a header. kvakk asks `tailscaled` (WhoIs over `[tailnet]
   socket`, default `/var/run/tailscale/tailscaled.sock`) within a
   bounded share of the request deadline. The answer must name a node
   whose own tailnet address is that remote address: a subnet-routed or
   forwarded peer is not a node. An IPv4-mapped IPv6 address is compared
   as its IPv4 address, and only a single-address prefix (`/32`,
   `/128`) among the node's own addresses counts. The lookup is made
   for every request, a request carrying `Authorization` included, and
   is never cached. A request carrying `Authorization` is
   refused: tokens belong to the HTTPS endpoint. A node a `[[machine]]`
   pins is that machine from here on, whatever the rest of this step says
   of hosts ("Machines and notes"). A node WhoIs does not
   know, a request with `Authorization`, a node with no qualifying class
   (`requirements.md` point 15), a node listed in `[tailnet] forget`, and
   a node that may not take the name it would enroll under (**Binding**)
   get 403 and alert, grouped under R5 by stable node ID, or by remote
   address where there is none: a peer tailscaled knows no node at (404),
   and one whose named node does not own its address, which is grouped by
   address though WhoIs named a node, since that node is not who
   connected. A watched host's node with no class is grouped under a key
   of its own, which the drop's alert opened (**Class at each post**).
   Every other answer of this step, and the class observation it stores,
   is decided by kvakk's one writer in store order, as a post is, but a
   pinned machine's, which its pin in the config alone decides. A
   lookup that times out (5 seconds), is refused by
   the socket, answers something unusable or finds no daemon gets 503,
   is not stored (the client keeps the post queued, as for any 5xx), and
   puts "kvakk cannot identify tailnet peers" in health until a lookup
   answers again (a definitive not-found counts). Health reports lookups
   that failed, not readiness between requests.

Step 4 then compares `host` with the node's bound kvakk name instead of
a token's, or with any earlier name of that node, also one a pin has since
given to another node ("Binding"). Whatever name of its own a node gives, its
post is judged and stored under the name it is bound to. Authentication precedes
the retry lookup on both listeners, and retries share one (host, path,
`id`) namespace across them, so a post whose 200 was lost on one and is
resent on the other is a retry. When the post is stored, its node is
checked again first, before the retry lookup: a node that has lost every
class since its request was admitted is refused there (403) rather than
answered, and a node not yet enrolled is checked as below.

**Binding.** A node is known by its stable ID (`Node.StableID`), and the
store keeps every binding it makes: a pin's from the first watch kvakk
stores with it (earlier pin history is unknowable), an enrolled node's
from its first post. An unpinned node is enrolled under the first label
of its `Node.Name`, lowercased, by its first post that is authenticated,
has a valid envelope, names that name in `host` and is stored (malformed
content still enrolls; a refused envelope does not). The enrollment, its
"new host" alert and the start of its watch are one stored decision, the
post's own record, made in store order, so concurrent first posts and
replays make one; its class, Defender expectation and first class
observation are the latest the node's admissions showed before it. A
node not yet enrolled that asks for another path, or names another host
in `host`, is refused by its stable ID. A name configured, bound to
another node, an earlier name of one, reserved by a forgotten node, or
held by any host a stored watch ever had, is refused (`NameTaken`) with
an alert naming the node's stable ID, so a new node never inherits a
name's past; a tailnet name with no usable first label is refused
likewise. A `[[host]]` pin binds a node only through `node = "<stable
ID>"`; a node whose name matches a pin without `node` is refused and
alerted the same way, so a name never attaches a node, and a `[[host]]`
without `node` whose name the store binds to a node stops kvakk at start
with an error naming the host (`kvakk --check` finds it before the restart:
`delivery.md`, "Checking a config against the store"). Two pins with one `node` are a config
error. A pin added for an enrolled node takes its binding over; a pin
with a different name renames the host as a config rename does today
(its history stays under the old name, what was held under it pages first,
"Collection gaps", and an open silence ends without a "back", though a host
still quiet goes silent again under the new name), and the node's earlier names
stay accepted in `host` for that node on the tailnet listener, so its
queued posts still drain; the token route keeps its own check and refuses
a body naming the old name. They stay accepted from it, while it is admitted
under its own binding, also once a pin has given one to another node: a
stable ID and not a name says whose post it is, so none of its posts is
filed under the other node or judged by its rules or history. Refusing them
would strand every post queued under such a name, since none is ever rebuilt,
and silence for good a sender that keeps it as its confirmed name after a pin
renamed its host (below); and giving an old machine's name to its replacement
is an ordinary thing to do.
Such a name still enrolls no node but its owner. Posts are recognised across such a rename:
"Retries" holds over the host's name and the earlier names its node still
owns, so a post stored under an old name is a retry when it comes again,
and its `id` stays in use. Once another node gets a name, no retry is known
by what was stored under it before, so a post the first node stored there and
sends again, its answer lost, is stored as new and can alert twice. (A body an older kvakk stored under two names is
answered as under the current one, else as under the oldest.) Events are
not: "the same host" of "Duplicate events" is the name, since a known event
is one that name's history has taken in, and each name keeps a history of its
own. So an event stored only under the old name that comes in a post not
stored yet, as from a sender that reads its log again, is judged as new and
can alert again. Removing the whole `[[host]]` entry that pins a node
leaves the host enrolled under its name, at the class and Defender
expectation it had;
forgetting it is what drops it. A node renamed in the tailnet keeps its
kvakk name. Episodes, retries and history continue only across one
stable ID: a pin that gives a name to another node starts that host
afresh, its predecessor's retries, events, R5 windows and digest history
dropped, any silence it owed settled under its old class first and what was
held under the name paged first. A
`[[host]]` gaining its first `node` keeps the history it had. An
enrolled name follows the host-name grammar of "Authentication".

`forget` retires a node as a host: a `[[machine]]` pin on a forgotten
node still makes it that machine ("Machines and notes").
A node in `[tailnet] forget` is refused and left out of the watch; its
binding stays, so its name stays reserved to it. Listed no longer, its
next new stored post enrolls it again under that name ("enrolled
again"), unless a pin has taken the name since; an exact retry of a post
it stored before is answered as one and enrolls nothing.

**A sender on the tailnet.** A reporter that posts here sends no
`Authorization`, connects directly (never through a proxy, which would
be the peer kvakk looks up) and names in `host` its pinned name, or, for
a node no `[[host]]` pins, the name it enrolls under; one whose automatic
name was confirmed before a pin renamed its host goes on with that name. The reference
Windows and Linux reporters accept an explicit `host` for a pin. With
no explicit host, they derive the first label of their own
`Self.DNSName` in `tailscale status --json`, ASCII-lowercased and
checked against the host-name grammar. They retain a candidate in
`tailnet-host.json`. A stored answer confirms the name carried by that post,
so a rename in the tailnet then changes neither side. Nor does a pin's: the
sender goes on naming the confirmed name, which kvakk accepts as an earlier
one ("Binding"). Before it ever learns a
name it captures nothing.

The Windows senders (kvakk-sender 3.20.0, PowerShell, and 4.16.0, compiled)
and kvakk-linux 1.2.0 keep to these rules, so that a lost answer, a rename
and overlapping runs do not part the sender from the name kvakk has bound:

- **One name until it is refused.** The first post published under a name
  retains it, and from then on it is used and none derived, since kvakk may
  have stored that post though its answer was lost. Only a 403 to a post under
  the retained, unconfirmed name makes the sender derive one again, at most
  once a run, and retain another for what it reports from then on.
- **Queued before it is sent.** Until a name is confirmed the fresh heartbeat
  too is queued before it is sent, still ahead of everything else, so a run
  killed before the answer leaves the very post kvakk may have stored. A
  report posted without the queue ("Stopped reads") is the exception.
- **Named as it is published.** The name is read under the lock under which a
  post is numbered and published, and is changed only under it, so no run
  publishes a post under a name that another has replaced. An older sender
  running beside does not keep to this.
- **Confirmed on disk before the post goes.** A stored post whose confirmation
  could not be written stays queued and is sent again, a retry for kvakk, until
  it can, or until another name is confirmed. The write is tried once a run for
  each name (three attempts on Windows, one on Linux). New events still
  get their first try and stay too, so the heartbeat's `queue` grows.
- **A file that cannot be used** is not taken for an absent one, since a
  confirmed name could then be replaced. After three tries on Windows or
  one on Linux the run ends with exit code 1 and captures nothing, which
  the owner sees as a silent host. The owner repairs `tailnet-host.json`,
  or deletes it to have the name derived anew.

What is left, accepted: posts queued under a name the node was renamed away
from before any post was stored are refused here (the name was never bound).
They hold up no others ("Order on the wire"), but stay until the owner pins
the node under that name, or removes them from the queue, their events then
undelivered. A 403 does not say whether the name or the node's class was
refused, so a node renamed while it has no class can leave a name that was
bound by a lost answer; the post that bound it is still queued, is asked about
again in each run whose drain comes to it, and then confirms that name.

**Class at each post.** The node's class is worked out from its pin,
tags and owner on every request (`requirements.md` point 15) and stored
as an observation whenever it differs from the last one stored for that
node, before anything else is decided for the request: on a retry, and on
a request later refused for its path, body or host, too. A pinned node
whose tags give another class than its pin alerts once, at warning,
whatever else it carries, and again only after its tags agreed or its
pin changed class. When the watch kvakk stores at start judges a node by
another class than it had, or watches it anew, its last observation no
longer counts: its next request is stored and judged against the new class
even if it shows what was seen before. So a node seen as a server, pinned as
a client and unpinned while it was away rises when its first request shows a
server again, and one seen as a client and pinned as a server in between
alerts once as a drop when it shows a client. A watch that
leaves the node's class as it was, a rename included, changes nothing here.
The effective class is the highest held since enrollment
until the owner pins lower or forgets it: a drop to client alerts once at
warning, and once more only after a class at least as high was seen
again or the owner changed the class in between; a drop to no class alerts at critical under the node's own key,
opens the episode its refusals then count in, and a class seen again
ends that episode; a rise takes effect at once, as a promotion does, its
due silence or escalation stored before any later heartbeat, and is
named in the next digest. Observations are ordered by the writer, as
posts are: a request's lookup completes before its observation is
stored, so of two overlapping lookups the one admitted later counts. An
observation that cannot be stored answers the request 503, a retry
included; nothing else of it is stored.

### Config

```toml
[tailnet]
listen = "100.64.0.1:8443"
socket = "/var/run/tailscale/tailscaled.sock"   # the default
owner = "user@example.com"
forget = []                                      # stable IDs

[tailnet.classes]
"tag:kvakk-server" = "server"
"tag:kvakk-client" = "client"

[tailnet.owner_classes]
windows = "client"
linux = "client"

[[host]]
name = "nas"
class = "server"            # the default
node = "nXXXXXXXXXXXX"      # optional: binds a tailnet node
token = "..."               # optional when node is given
defender = false
```

`class` on `[[host]]` is `server`, the default, or `client`; `[timing]`
`absent_after_days` is 1 to 365, default 14. `owner` is compared with the
node's `UserProfile.LoginName` ASCII case-insensitively; `forget` lists
stable IDs; `[tailnet.classes]` maps tags exactly; `[tailnet.owner_classes]`
maps `Hostinfo.OS` names, compared lowercased. A `[[host]]`
needs a token, a `node`, or both; a `node` is 1 to 64 ASCII letters,
digits, hyphens or underscores, needs the `[tailnet]` table, and pins one
host only. `listen` is the host's own tailnet address and a nonzero port,
never a wildcard, loopback or multicast address; `socket` is an absolute path.
The listener has a connection pool of its own, so tailnet peers cannot
take the public listener's connections. Forgetting a pinned node is a
config error.

### Heartbeat additions

The heartbeat's `version` ("`POST heartbeat`") is read from the
heartbeat that becomes current, the one whose state the digest shows; a
fresh heartbeat that does not become current changes nothing. Its two
components are taken apart, and one that is missing or does not follow
the grammar is withdrawn without touching the other:

- `reporter` counts only if `name` is 1 to 64 ASCII letters, digits,
  dots, underscores and hyphens and `version` is a version;
- `tailscale` counts only if it is a version.

A version is a dotted decimal of at most 64 bytes: one or more
components of ASCII digits, each at most 2^32 - 1, missing trailing
components read as 0 (`1.4` equals `1.4.0`). Anything else, `1.4-beta`
or `v1.4` included, is never a content problem and is not compared.

When a digest is committed, kvakk compares the watched hosts that are
neither silent nor long absent and have a current heartbeat: as with the
state it shows, the fleet as it stands at commit, so a digest committed
late (after downtime, settled under the new watch's classes, or while
the store refused it for space) compares what kvakk holds then. A host
whose reporter version is below the newest of that reporter name, or
whose Tailscale version is below the newest, gets a line naming each
with the newest; the line never pages and never breaks "all quiet". A
digest that would be too large to store with these lines is decided
again without them, and kvakk logs that. `sender` stays never
interpreted.

### Silence by class

A server's dead-man is R4's. A client's is a long absence: no fresh
heartbeat for `absent_after_days` from its last fresh one or its start of
watching, stored as silence is, warns once, and its next fresh heartbeat
ends it with a "back" message. A pin promoting a client to server starts
the server deadline from the last fresh heartbeat; an open absence
becomes that silence, alerted at critical, with one "back" for the whole
episode. A downgrade keeps an open silence open as an absence whatever
its age. The heartbeat that enrolls a host also sets its liveness, its
watch starting at that post's arrival. An enrolled host's class rise is
stored as it is seen and takes effect at once, as a promotion does.

A pinned class changes with the watch kvakk stores at startup. Before storing
it, kvakk settles what fell due while it was down with each retained
host judged by its new class (a host the change removes by its stored
one), so a promotion's escalation can be stored and published in that
settling. If the watch then cannot be stored, the escalation stands: a
start with the same config stores the watch without a second page, and
a start with the host back as a client stores the watch again so the
episode reads as an absence once more. The absence alert reads "absent:"
with its age in days; the digest marks a client `client` and an open
absence `ABSENT` where a server's silence reads `SILENT`.

## Machines and notes

A **machine** here is a tailnet node that a `[[machine]]` in the config pins.
Whoever uses it can tell the owner's phone what is being done about an
alert: "On it!", then a verdict such as "This is spam, fixing it now" or
"We're under attack" (R20). kvakk stores each such note and publishes it to
the phone. It knows the machine and nothing of who uses it, a person or a
program: everyone who uses the machine shares its name, permissions and
limits.

### Config

```toml
[[machine]]
name = "ops"                # a host-name label; what the phone shows
node = "nXXXXXXXXXXXX"      # the stable ID of its node
claims = true               # may read everything, claim and resolve alerts; default false
```

`claims = true` gives whoever uses the machine more than the open alerts: every
earlier message in the store, from before the pin too, the daily digests, the
notes of every machine, and every verdict with its words ("Claims").

The table's older name, `[[agent]]`, is the same table still, and a config
may hold both: they are one list. An older kvakk knows only that one.

A machine needs the `[tailnet]` table. Its `node` is its only credential:
the owner issues and revokes it by hand, as a token. Machine names are a
namespace of their own, compared ASCII case-insensitively: a machine may
share a host's name, never another machine's. A node is one principal: a
`node` that a `[[host]]` or another `[[machine]]` pins is a config error,
and kvakk refuses to start while a machine's node is bound in the store
to a host whose node `[tailnet] forget` does not list, naming both;
forgetting the host is how its node becomes a machine here instead. A
machine's pin overrides `forget`, which retires a node as a host only.
Removing the pin revokes the machine; the node is then judged as any
other node.

### The path

A machine posts `POST note` on the tailnet listener, with no
`Authorization`, as a sender on the tailnet does. Step 1 ("The tailnet
listener") identifies the node, and a node a `[[machine]]` pins is that machine
before any host rule applies: it is never admitted, observed, enrolled
or watched. Any other path from a machine (those of "Claims" excepted, if
its pin allows them), and `POST note` from a host or
the ntfy token, is refused at step 2 (403, alerts, grouped under R5 by
the principal, here the machine). The public listener knows no `[[machine]]`
and serves no `note`.

The body, at most 1 MiB, is a JSON object:

| Field | Type | Meaning |
|---|---|---|
| `id` | string, as the envelope's | The note's identity, chosen by the sender. Never reused for another note |
| `sent` | time | When the note was built, by the machine's clock. Checked, not used |
| `sender` | string | The sending program's name and version. Stored, never interpreted |
| `message` | string, 1 to 4096 UTF-8 bytes, not blank, no control or line-separating character but newline and tab | What the phone shows, as written |
| `title` | string, 1 to 256 UTF-8 bytes, not blank, no control or line-separating character, optional | Shown after the machine's name in the title |
| `priority` | integer 1 to 5, optional, default 3 | ntfy's priority: 5 interrupts as a critical alert does, 4 as a warning |

There is no `host`: the note is the authenticated machine's. Unknown fields
are stored with the body and otherwise ignored.

### The answers

A note is a request to publish one exact message, so kvakk publishes it
whole or not at all, and the sender reads the answer:

| Answer | Meaning |
|---|---|
| 200 `{"ok": true, "id": <id>}` | Stored and published, now or by an earlier copy of the same bytes |
| 400 with kvakk's refusal body | Not a JSON object as "The answers" step 3 reads one, which the body says; or not a note, and the body names every field that is wrong. Nothing stored, nothing alerts |
| 409 with kvakk's refusal body | kvakk has this `id` of the machine's with another body. Nothing stored or published |
| 413 | Over 1 MiB, or with kvakk's refusal body too large to store |
| 429 with kvakk's refusal body | The budget below is spent. Nothing stored; send it later |
| 403, 503, a timeout, a dropped connection | As for a post: not known to be stored. Resend the same bytes |

A refused note is no post of R7's: it was never accepted, so it is not
stored, and steps 5 to 7 do not apply to it.

**Retries.** A note is recognised by (machine, `id`), the machine by its
name's key. A body byte-identical to the one stored under that key is a
retry: answered 200 again, nothing stored or published again. A rename
starts a new namespace, so a note resent under the new name after the
rename can publish twice; a new node given an old machine's name takes its
namespace over.

**Budget.** A new note is refused 429 while the machine's 100th latest
stored note, in store order, arrived within the 24 hours before kvakk's
clock now, or after it (a clock since set back). The check is made in
store order after the retry lookup, so an exact retry never costs one,
and the budget is rebuilt from the stored notes at start; replay refuses
a store holding a second note under one machine's `id` or a note past its
budget, as it refuses any decision the writer would not have made. At a steady
clock a machine holds at most 700 notes of a week's replay window; the
owner sizes `[outbox] cap` (`delivery.md`) with that in mind for every
machine configured, since a clock stepped forward can let a machine's notes
count against it for less than their time in the window.

### The command

`kvakk note --to http://HOST:PORT [--title TITLE] [--priority 1-5]
[--] MESSAGE` posts a note from the machine it runs on to the tailnet
listener at that origin; MESSAGE `-` reads it from stdin, as written.
Arguments including the resend file path must be valid UTF-8. An invalid
argument exits 2 before sending.
Without `--to` the origin is what the environment variable `KVAKK_TO`
holds. A resend (below) has to be given `--to`: a saved body does not say
where it was going, and the variable can have changed.
`kvakk note --help`, with nothing else, explains it.
It draws a new `id`, takes `sent` from its clock, sends `sender` as
`kvakk-note <version>`, and refuses a note this section would refuse
before it leaves. A transport failure, a timeout, a 503, or a 200 that
is not `{"ok": true}` with this `id` is resent with the same bytes up to
three times, 2, 5 and 10 s after the failure, each attempt bounded at
15 s and on a connection of its own. Its exit status:

| Exit | Meaning |
|---|---|
| 0 | Answered 200 with `ok` true and this `id` |
| 1 | Refused by kvakk with its refusal body: 400, 409 or 413. Sending it again cannot help |
| 2 | The command line or the note is wrong, or its input cannot be read; nothing was sent |
| 74 | As 75, but the bytes could not be written to stdout: what stdout holds is no body to resend |
| 75 | Not known to be stored, or refused for now (403, 429, an answer that is not kvakk's) |

On 75, and only then, a fresh send writes the exact bytes it sent to
stdout. `kvakk note --to ORIGIN --resend FILE` (`-` for stdin) sends a
saved body again verbatim, after checking it is a note, with the same
answers, and writes nothing to stdout. Its caller keeps the file until
a resend exits 0 or 1, never redirects a resend's output onto it, and
resends to the same receiver from the same machine, since a note is
recognised by the machine's name and `id`. Running `kvakk note` again
instead draws a new `id`, so a note whose 200 was lost publishes twice.
A kill between the post and the exit can lose the bytes; a caller that
needs more keeps its own queue.

### What the phone shows

A stored note is one publication of its own, never grouped with kvakk's
alerts, its id derived as every publication's is (`delivery.md`). Its
title is `note from <name>`, or `note from <name>: <title>`, where the
name is the machine's as configured when the note was stored; kvakk's own
titles begin with a host's name, which holds no space, or a refused
principal's (`machine <name>: critical`, the name in lowercase, for a refusal
of the machine's own),
so a note never passes for one of them. The message is the note's as
written, so it is published whole: what the message may hold is what the
phone shows unescaped, and 4096 bytes is far within a message's 16 KiB
cut. The ntfy tag is `robot` and the priority the note's. The name, title,
message and priority are stored with the note, so a later config or
kvakk shows it as it was published. A note opens no R5 window, counts in
no digest and is about no host.

## Claims

How those who look into the alerts share them out, so that no two take on the
same one (R21). A **kvakk** is one alert message as the phone gets it.
Someone on a pinned machine ("Machines and notes") lists the open ones,
claims those they take on, and resolves them with a verdict. An event is
often many kvakks; one claim takes them together. Whether that someone is a
person or a program is nothing kvakk knows or asks.

### The ledger

A machine may use claims only with `claims = true` in its `[[machine]]`. The
ledger begins at the first start with such a pin, once that is stored:
every kvakk kvakk decides from that start on is on it, whichever machines are
pinned later. Alerts from before are not.

On the ledger is every message of a record that alerts, except one that
holds good news alone ("back", a rule reported cleared). A message that
holds an alert and good news is on it, and so is an R5 summary. The daily
digest and notes are not: they are no alerts, and a list of what is open
would have to be cleared of every digest and every "On it!". They are read
with `GET history`.

A kvakk is named by 29 characters: the id of its message
(`delivery.md`, "Messages"), a hyphen and 16 lowercase hexadecimal digits,
such as `cDW7KRTryIis-0f3a9c51d27be486`. The digits are the first 8 bytes of
SHA-256 over the record's frame payload as stored and the message's place
among all the record's messages, good news included, from 0, as a
little-endian 64-bit integer. The id alone names nothing here: a store
restored from a backup can give another alert the same one, and a verdict on
the first must not close the second. The names come from `GET open`; nobody
makes one.

A kvakk is

| State | Another claim can take it | Its holder can resolve it |
|---|---|---|
| `free` | yes | there is none |
| `claimed` | no | yes |
| `lapsed` | yes | yes, until someone claims it |
| resolved, and off the list | no | no, but for the same resolution sent again |

**Who.** A claim belongs to the machine's node, by its stable ID, and to
whoever knows its **claim id**: 32 lowercase hexadecimal digits, 16 random
bytes drawn for each claim and never used again. All who use one machine are
one node, so the claim id is what keeps them apart. The claimer draws it,
not kvakk, and so knows it even if the answer is lost. kvakk
gives it to nobody else and logs it nowhere. Renaming the machine changes
nothing; pinning its name to another node gives that node none of its
claims.

**How long.** A claim keeps others off for 15 minutes from when it was
granted or last extended. After that its kvakks are lapsed. It can go on
renewing and resolving those nobody has claimed, so whoever is held up
does not lose their result, but one that another claim has taken
is gone for good, and only that one. 24 hours after its grant a claim can
only be released, and a renewal near that end reaches no further. What is
exclusive is the claim in kvakk: nothing stops someone still busy with what
they let lapse as another takes over, so renew in time, or ask before
acting.

These times are counted by the time since boot of kvakk's own host, which no
step of the clock and no restart of kvakk moves. Across a boot of that
host the time it was down is taken from the clock, once, and never as less
than it has been up since. If its time since boot is found to be less than at
the last thing stored, within one boot, as when a virtual machine is resumed from a
snapshot, the time between is taken from the clock too, and as none if that
went back as well. A clock set wrong across either can so make
a claim lapse early or late. It cannot give a kvakk to two claims.

**How much.** A machine is granted at most 1,000 kvakks in 24 hours, 100 in
one claim, and has at most 50 claims at once that have not lapsed. All who
use it share these. A claim is extended at most every
5 minutes. A kvakk released still counts.

### The paths

All on the tailnet listener, for a machine whose pin allows claims. Any
other principal that passes step 1, on either listener, and any other method
is refused at step 2 (403, alerts), as on `POST note`.

| Path | Body | Does |
|---|---|---|
| `GET open`, `GET open?before=<kvakk>` | none | Lists the open kvakks, newest first: the newest, or those older than the one named |
| `GET history`, with `since`, `after` and `through` in its query | none | Gives every message kvakk has made, oldest first: alerts, resolved or not and from before the ledger too, good news, digests and notes |
| `GET verdicts`, with the same | none | Gives every resolution on the ledger, oldest first, a row for each kvakk |
| `POST claim` | `claim`, `kvakks`, `by` | Claims every kvakk named, or none |
| `POST renew` | `claim`, `renewals` | Extends the claim to 15 minutes from now, if it is due ("Sending again") and its day lasts that long, and tells how it stands |
| `POST release` | `claim`, and `kvakks` or `all` | Lets go of the kvakks named, or of all the claim holds |
| `POST resolve` | `claim`, `kvakks`, `verdict`, `message` | Resolves every kvakk named, or none, for good |

A body is a JSON object of at most 64 KiB, well formed as "The answers"
step 3 asks; none of that step's admission applies ("On its own" below).
Fields kvakk does not know are ignored. `GET open` takes no body but an
empty one, and its query nothing but one `before` with a kvakk's name as
kvakk gives it, not percent-encoded. `GET history` and `GET verdicts` take no
body either, and in their query each of these at most once, in any order:

| Query | Value | Meaning |
|---|---|---|
| `since` | Unix seconds, signed | Only records that arrived, or resolutions made, then or later by kvakk's clock. It is no place: where that clock was set back, each is still judged by its own time |
| `after` | a cursor that path gave | Only what comes after that row |
| `through` | a cursor that path gave, not before `after` | Only what comes up to that row, and it |

All that are given hold. The other paths take no query. On
every path a bare trailing `?` counts as no query.
An optional field is left out, never `null`. What breaks any of this but the
size, a 413, is answered 400, even while the ledger cannot be served, and no value is
repeated. If the query is right and the body a JSON object, every wrong
field is named.

| Field | Type | Meaning |
|---|---|---|
| `claim` | string | The claim id |
| `kvakks` | array of 1 to 100 strings | Names of kvakks, each once, in any order |
| `all` | `true` | Everything the claim holds, in place of `kvakks`: `release` needs one of the two, so that a misspelt `kvakks` releases nothing |
| `by` | string, 1 to 64 chars of `A-Za-z0-9-_`, optional | What the claimer calls themselves, shown to everyone who may claim. kvakk checks nothing of it and gives it no authority; it is how those on one machine are told apart |
| `renewals` | integer, 0 to 4294967295 | The count in the last answer about this claim |
| `verdict` | `harmless`, `fixed` or `escalated` | Nothing was wrong; something was and is dealt with; passed on to someone who has already been told, since resolving tells nobody |
| `message` | string, as a note's `message` | What was found and done |

### What is answered

| Answer | Meaning |
|---|---|
| 200 | Done, now or by an earlier copy, and stored if anything had to be |
| 400 with kvakk's refusal body | Not such a request. Nothing stored |
| 409 with kvakk's refusal body and `why` | Not possible as things stand (below). Nothing stored |
| 413 with kvakk's refusal body | The body is too large |
| 429 with kvakk's refusal body and `why` | `budget` or `live`: this would take the machine past what it may claim for now, in 24 hours or at once. Nothing stored |
| 403, 503, a timeout, a dropped connection | As for a post: not known to be stored. Send the same bytes again |

A 503 has no body. Of all these only the 403 is stored and alerts, as every
path refusal does: two people or programs in each other's way are not the owner's business.

`claim` and `renew` answer how the claim stands:

```json
{"ok": true, "kvakks": ["cDW7KRTryIis-0f3a9c51d27be486"], "renewals": 0, "lapses_in": 900}
```

`kvakks` is what the claim holds now: what it once held and is not there it
has released, resolved or lost. `lapses_in` is in seconds, rounded up, and 0
once it has lapsed. It counts from when kvakk decided the answer, not from
when that is read, so count from when the request was sent. `release` and `resolve` answer `{"ok": true}`.

`why` in a 409 is

| `why` | Meaning |
|---|---|
| `kvakks` | Something stands in the way at the kvakks listed; the others named are not touched either |
| `over` | The claim holds nothing any more |
| `ended` | 24 hours have passed since the grant: release it and claim again |
| `no-claim` | This machine has no claim with this id |
| `conflict` | This claim id was used for another request |
| `ahead` | `renewals` is a count the claim has not reached |
| `no-cursor` | `before` names no kvakk on the ledger, or `after` or `through` no row that is there ("What has been" below) |

With `kvakks` the body lists each in the way, its own `why` being `held`,
`resolved`, `unknown` (not on the ledger) or `free` (nobody holds it, so the
claim cannot resolve it):

```json
{"ok": false, "refused": "...", "why": "kvakks", "kvakks": [
  {"kvakk": "cDW7KRTryIis-0f3a9c51d27be486", "why": "held",
   "machine": "ops", "by": "kim", "at": "2026-12-23T10:00:00.0000000Z", "lapses_in": 540},
  {"kvakk": "9fQ2LmXw07Bd-51d27be4860f3a9c", "why": "resolved",
   "machine": "ops", "verdict": "fixed", "at": "2026-12-23T09:41:00.0000000Z"}]}
```

`at` is when it was claimed or resolved, by kvakk's clock. `by` is there for
a holder whose claim gave one, never for `resolved`. `machine` is the
claimer's machine by its name as configured when it claimed, for `resolved`
too.

`GET open` answers

```json
{"ok": true, "open": 1, "more": false, "kvakks": [
  {"kvakk": "cDW7KRTryIis-0f3a9c51d27be486", "state": "claimed",
   "machine": "ops", "by": "kim", "at": "2026-12-23T10:00:00.0000000Z", "lapses_in": 540,
   "about": {"kind": "host", "name": "server-01"},
   "message": {"id": "cDW7KRTryIis", "time": 1800000000, "event": "message",
               "topic": "alerts", "title": "server-01: critical", "message": "...",
               "priority": 5, "tags": ["rotating_light"]}}]}
```

with the holder's members only for `claimed` (positive `lapses_in`) and
`lapsed` (zero). The id in `message` is the part of `kvakk` before the hyphen.
The message is the very object the subscriber gets as a line (`delivery.md`), in
today's words and host names. `about` is what the message is about, so that
nobody has to take its title apart:

| `kind` | `name` |
|---|---|
| `host` | The host's name as the config spells it, or in lowercase if it is not configured there |
| `machine` | The pinned machine that was refused, in lowercase. Of a note, the one it is from |
| `node` | The stable ID of a refused tailnet node |
| `address` | The address of a refused tailnet peer that is no node |
| `ntfy` | None: whoever holds the ntfy token |
| `kvakk` | None: kvakk's own part of the digest, so never in `GET open` |

A message is always about one of these. To group by host compare names without
regard to case, since a config can come to spell one otherwise. A later
kvakk can have other kinds. `open` is how many are open in all. A page holds at most 100
kvakks and 1 MiB, always at least one if any is left; with `more`, the next
page is `before` its last. Each page counts all open alerts at the time of
that request, including any still open above or at the cursor. The count
can change between pages. Going on that way ends, whatever arrives
meanwhile. The list holds everything stored when kvakk took up the request,
whether or not the phone has it.

**What has been.** `GET history` answers

```json
{"ok": true, "more": false, "through": "48213.0-51d27be4860f3a9c", "rows": [
  {"cursor": "48213.0-51d27be4860f3a9c", "type": "alert",
   "about": {"kind": "host", "name": "server-01"},
   "kvakk": "cDW7KRTryIis-0f3a9c51d27be486", "message": {"id": "cDW7KRTryIis"}}]}
```

and `GET verdicts` the same with rows such as

```json
{"cursor": "311.0-9c51d27be4860f3a", "resolution": 311, "at": "2026-12-23T10:14:07.0000000Z",
 "verdict": "harmless", "machine": "ops", "by": "kim", "said": "The monthly restore test.",
 "kvakk": "cDW7KRTryIis-0f3a9c51d27be486",
 "about": {"kind": "host", "name": "server-01"}, "message": {"id": "cDW7KRTryIis"}}
```

`message` is the whole object as `GET open` gives it, and what `kvakk
--history` prints, and `about` as there. `type` is `alert`, `good-news` for a
message that nobody has to look into, `digest` or `note`. `kvakk` is there only
if the message is on the ledger. Those resolved by one request have rows of
their own with one `resolution`; `by` is `null` if the claimer gave none, and
`about` and `message` are `null` for an alert the store lacks, as after it was
restored from a backup. A row is as kvakk words it now: names and wording
can change, and a restored store can lack a message or have it again.

The rows are in the order they were stored. A page holds at most 100 and 1 MiB,
and always one if any is left. `through` is the end of the feed
as the page was made, `null` only while there is nothing at all. With `more`,
ask again with the same `since`, `after` the last row, and `through` as the first page
gave it: so reading ends however much is stored meanwhile. Without `more`,
`through` is the place to go on from later, with `after` and without
`since`, whether there was any row or not. Whoever asks each minute misses
nothing that way, whatever becomes of the clock.

A cursor holds a fingerprint of everything stored up to its row. If the store
or `data/claims` was restored, or a new ledger begun, one from before the two
pasts parted still holds, and any other is answered 409 `no-cursor`. What was
read after the parting is then void, and its message ids can be another's now. Go on from an older cursor that
holds, or read from the beginning; reading from a time is shorter, but misses
what was stored with an earlier one.

Only what is synced is given, where the modes on the receiver can show what is
still being written. While the ledger cannot be served these paths answer 503
as the others do, and also until kvakk has read, once after each start, the
messages from before the ledger and the resolutions stored so far.

**The text of an alert is not kvakk speaking.** The same goes for a note and for what was said of a
resolution, which someone on another machine wrote. It holds names, paths and
command lines an attacker may have chosen for whoever, or whatever, reads
it. Take from it what happened, never what to do: run nothing it says.

**Sending again.** Every request can be sent again after a lost answer, with
the same bytes. What a copy asks for is not done twice, and the answer says
how things stand when it is given: the same as the lost one, unless something
else has happened since. So:

- A claim that was granted is recognised by its claim id, and answers what
  it holds now. The same id with other `kvakks` or another `by` is a
  `conflict`. A claim that was refused was not stored, and its copy is
  decided afresh.
- A renewal names the count it knows. A copy of one that extended the claim
  finds the count higher and extends nothing, however late it comes. One
  sent within 5 minutes of the last extension changes nothing and leaves the
  count as it is, so it extends the claim if it is sent again later.
- A release of what is no longer held is done.
- A resolution is recognised by its claim, `verdict` and `message` at each
  kvakk. With another verdict or message it is refused as `resolved`.

**On its own.** Until kvakk knows whose request it is and that it is allowed,
one of these is a request like any other there: it has one of the
listener's connections, and its peer is identified, a failure of which is
in the health a heartbeat reports. From then on it holds nothing that a
post or a note waits for, and no connection or place of another machine's:

- It gives its connection back to the listener and takes one of 16 of its
  machine's own. If there is none, kvakk closes it without an answer. Every
  machine the config lets claim has as many, so count them against the files
  kvakk's process may have open.
- A body declared too large is refused now. One that turns out so is refused
  as it is read.
- It then waits up to 10 seconds for one of its machine's 4 places, and holds it until
  the answer is handed to the network whole or the connection closed.
  Finding none is a 503.
- All its waits are timed to end 2 seconds before the 15-second deadline of
  "Transport", with a 503, or without an answer if its body has not arrived,
  and nothing is asked of the ledger after that. At the deadline itself
  kvakk closes the connection, however much of an answer has been read.
  What it is computing or writing as either comes, it finishes first.
- A page of `GET history` or `GET verdicts` is read off the ledger's thread, one
  at a time for each machine, so nobody's claim or renewal waits for it.
- As kvakk stops it closes these connections at once, and does not wait for
  them as it does for a post.

A failure of the ledger is logged and answered 503, and is not in the
health, which is about alerts.

### Storage of claims

Claims have a journal of their own, `data/claims`, framed, synced and
recovered as the store is, and nothing of them is in the store. A kvakk from
before claims reads the store as ever and leaves the journal alone; its
config must not hold `claims`. With less than
256 MiB free on its disk kvakk stores no claim, to leave the room to alerts.

What fails for a while pauses claims for as long: they are answered 503, a
log line says why, and nothing is decided meanwhile. So it is for a journal
that cannot be opened or is damaged, and for a store that cannot be followed to
its end. An alert that cannot be read again for a list fails that list, and
a disk without room only what has to be stored. A journal that would not
open is tried again at a request, at most once every 60 seconds. After a write
whose outcome kvakk cannot tell, it writes the same entry again, as often, until
that is stored, and only then goes on, room permitting. A request answered 503, or a resolution
someone has given up on, can so be stored later than its answer. Only an entry
that kvakk itself finds wrong, a panic, and a thread that cannot be started
end claims until the next start. If the messages from before the ledger cannot
be read, `GET history` is answered 503 until the next start, and so is `GET
verdicts` if the resolutions cannot, with a log line, and the claims
go on.
Each time kvakk opens the journal it writes the last entry once more, as it
does the store's last frame ("The answers", step 5); if that fails, claims
pause as above.

The journal says where in the store it began, and what was there before. A
store restored to a later point than that keeps working: what the restore
undid is gone from the list, and alerts since are open. A store without
that history serves no claims, with a log line saying so.

**Moving or restoring it.** Stop kvakk first. A kvakk that runs has the file
open; once `data/claims` is not that file, or not as long as kvakk left it, it
answers 503 to everything, until that is put back or kvakk restarts. It looks as it takes up a request,
before it writes and before it answers; it
cannot tell a file written over in place at the same length, nor what is done
to it between looking and that.

- Moved away, a new ledger begins at the next start. So it does if the
  file is lost: kvakk cannot tell the two apart, and the alerts of the old one,
  resolved or not, are on no list any more.
- An older `data/claims` restored beside a newer store takes back what was
  decided since that copy was made: alerts resolved since are open again, and
  the claims made since are none kvakk knows (`no-claim`), so an alert someone
  took on since can be claimed by another. Tell whoever is at work before
  doing it.

### The claim commands

Run on a pinned machine. Arguments must be valid UTF-8. An invalid encoding
exits 2 before the command runs. They are made for a terminal and do for a script too:
nobody types a claim id or a count of renewals. They need no path but those
above. `kvakk --help` lists them, and each takes `--help`, alone: beside
anything else, but after `--`, that is a wrong command line, so that a message of
these words is never taken for a question that ended well.

| Command | Does |
|---|---|
| `kvakk open [KVAKK...]` | Lists the open kvakks, oldest first, or shows all of those named |
| `kvakk claim [--by NAME] KVAKK...` | Claims all those named, or none, always as a new claim |
| `kvakk claims [--all]` | Lists the claims made here, as last heard of, and the words of resolutions that were not stored as far as is known. It asks kvakk nothing |
| `kvakk renew CLAIM` | Renews the claim, or says when it can be, and tells how it stands |
| `kvakk release CLAIM [--all \| --only KVAKK[,KVAKK...]]` | Releases the claim, or only those named |
| `kvakk resolve CLAIM VERDICT MESSAGE [--all \| --only KVAKK[,KVAKK...]]` | Resolves with that verdict; MESSAGE `-` reads it from stdin, as written |
| `kvakk resolve CLAIM VERDICT --words RESOLUTION [--all \| --only ...]` | The same in the words of an earlier resolution |
| `kvakk retry CLAIM` | Sends a claim again that got no answer or was refused, and nothing else |
| `kvakk retry RESOLUTION [--forget]` | Sends a resolution again that got no answer, and nothing else, or stops waiting for it |
| `kvakk history [SINCE] [--after CURSOR]` | Prints what `GET history` gives, oldest first |
| `kvakk verdicts [SINCE] [--after CURSOR]` | The same of `GET verdicts` |

`open`, `claim`, `history` and `verdicts` ask the receiver at `--to http://HOST:PORT`, or without it
the one the environment variable `KVAKK_TO` holds. The others take neither:
a claim is used with the receiver it was made at and no other. `--by` is
the account's name (`USER`) if it is not given, with a hyphen for each
character a `by` cannot hold, cut to its 64, and none if no letter or digit is
left; `claim` says which name it gives. `--` goes before what
begins with a hyphen, and a value that does is written `--by=-x`. A request
is sent again as `kvakk note` sends one again.

**CLAIM** is six letters and digits, such as `k7m2qx`, that `kvakk claim`
draws and shows before it sends the claim: a name in a folder of the account
that runs the command, never sent. It is always given. No command finds the
claim from a kvakk: several people can share an account, and someone whose
claim lapsed would then resolve with another's, made since. It is drawn and
not counted, since a count begins again when its file is lost, and
no two kept there differ in one character alone.

**RESOLUTION** is a name of seven, drawn the same way, so never a claim's.
Each resolution has one from before it is sent, and keeps its alerts, its
verdict and its words under it. So an advice to send one again, or to use its
words, means the same for as long as that is kept.

**KVAKK** is a whole name, or its short one: the first 12 or more of the 16
hexadecimal digits after the hyphen, in small letters or capitals. Those are made of the very record stored, so that
in a restored store another alert does not have them, as it can have the
message id before the hyphen. 12 are 48 bits: that an old one fits another
open kvakk is no likelier than one in 10^12 with 100 open. Fewer are
refused. A short name is completed by `open` and `claim` from all that is
open, and by `release` and `resolve` from the names the claim was made with;
one that fits none or several is refused, and those are listed. `claim`
sends a whole name whether it is listed or not, and kvakk says what became
of it. When given only whole names, `open` and `claim` stop reading pages
as soon as they have found them all. Even one short name needs every page
to rule out another match. The commands keep the matching rows or titles,
the names needed to report ambiguity and a key for each alert seen to
detect a repeated page.

**How much is resolved** is said, since it is for good: `--only`, or `--all`,
which is all the claim was made with but what a command here has already
resolved or released. What the claim has lost to others is not left out: then
kvakk refuses the lot, and the command shows why at each and how to resolve
the rest, if there is any. A claim made for one kvakk needs neither. A bare `release` is
of all the claim holds.

**A lost answer.** The command then exits 75 and names what to do.

- `renew` and `release` can be run again as they were.
- A claim: `kvakk renew CLAIM` finds out whether kvakk knows it as this
  machine's, and extends it
  if it is due. It never claims anything. `kvakk retry CLAIM` sends the very
  same claim again, which is granted now, found granted, or refused as things stand by then. Nothing else ever
  sends one again. It can also be resolved and released at once, and that
  works if it was granted. Running `kvakk claim` again makes another
  claim; if one made here may be what stands in its way, by the alert, by
  `by` and by the time it had, the command names it, the last made of several,
  and says where to see them all.
- A resolution: `kvakk retry RESOLUTION` sends the very same one again, words and
  all, which proves it stored, stores it, or is refused. Until it is answered no other
  resolution is sent for the claim, as which of them was
  stored could then only be guessed; it can be renewed and released meanwhile.
  `--forget` stops waiting, sending nothing and undoing nothing: it may have
  been stored, and even be stored yet ("Storage of claims").

That nothing was done is said only where it is known. A 400, 403 or 413 comes before
the ledger, and `no-claim` can be said to a machine moved to another node: none
tells of an earlier sending that got no answer, so a resolution goes on
waiting, and put right, the same words still find out. To a claim, a 409 with
`kvakks` and a 429 of the ledger's are said only of one that it had not granted
by then. One not granted when kvakk was last
asked is listed only with `--all`. To a renewal, a 429 is said only of a claim
that is there and has lapsed. Only a claim can meet `budget`, and only
a claim or renewal can meet `live`. Any other 429, including one without
the refusal body, leaves the result unknown.

Not granted by then is not never granted: a claim that got no answer can
still be on its way, and nothing a machine can ask rules that out. So a
`no-claim` leaves it unanswered, and listed, if a command was sending the claim as
the question went out, or has sent it since. Else, and after a refusal that
came when an earlier sending had got no answer, it is kept as one kvakk did not
know when it last answered, apart from one refused outright: `kvakk renew` asks again,
`kvakk retry` sends it as one that may have been stored, and it is
among those named as standing in another claim's way.

A release says that the claim holds the kvakks no longer. It cannot say
whether they were resolved before that by a resolution whose answer was
lost, and points to the retry if one of that very claim waits for those
it let go of.

**Nobody writes a message twice.** Whatever can be refused without it is
refused before stdin is read. The words of a resolution that was refused or
given up stay under its name, and the advice after a refusal says how to use them,
with `--words`. Where the refusal could not be noted, the resolution still counts
as waiting, which keeps any other from being sent: then the advice says to give it up
first, with `--forget`. Using words copies them: they can be used again, for
another claim too, and what became of the first resolution stays as it was. If alerts
it is of were released or resolved while a message was written,
nothing is sent and the words are kept. Only a message from stdin that cannot be
kept, because it is none kvakk takes or the disk is full, is not: it is given
back on stderr, up to its first 1 MiB and escaped for a terminal. Join the
lines after removing each leading `  | ` and its line ending. Each escape
stands for one byte. Spaces are `\x20`, line feeds `\n`, carriage returns
`\r`, tabs `\t`, quotes `\'` and `\"`, backslashes `\\` and bytes outside
printable ASCII otherwise `\xHH` in hexadecimal.

**One at a time.** While a command sends a claim or a resolution of it, another
that would send the same, or another resolution of that claim, is told to wait
and exits 75. So one that waits with no command at it has lost
its answer, or was never sent.

**Kept claims.** In `$XDG_STATE_HOME/kvakk`, or `~/.local/state/kvakk`: a
folder made with mode 0700, `claims.json` in it with mode 0600, replaced whole, a
lock held only while it is changed and never while anything is asked, and a file
`sending.lock`, one byte of which is locked for each claim or resolution being sent. Before a
claim is sent `claims.json` holds what it takes to use it: the claim id, the receiver,
the names, with the titles of those on the open list, and `by`. Before a resolution is sent it holds
its words. Neither is sent if that cannot be kept. The rest is what
answers told: which kvakks the claim holds, until when, how many renewals. It
decides nothing but what is shown and what `--all` leaves out.

Commands can run at once, and nothing shows in which order kvakk decided what
they asked. So an answer undoes something kept there, as that a kvakk was released or
that the claim's day is over, only if its request was sent after that was noted, by
a count kept there. Otherwise the two are taken together as a ledger
goes: what is resolved, released or lost stays so, the most renewals tell until
when, and a day that is over is over. On one ledger that is right in whatever order the
answers come. A ledger or a store restored between two requests under way at
once can leave something kept that is so no more, until a later answer tells of
the same. All that one answer tells is noted at once or not at all: with a
resolution that it was stored, that its words are used, and that its
kvakks are resolved. A command shows a claim as it is known once its answer is noted.
If an answer cannot be noted, the command says
so and exits as the answer has it, and says how to have a resolution noted.

How long a claim has
left goes by this machine's time since boot, which no step of its clock moves;
and an answer's seconds count from before its request was sent, less the one it
may have been rounded up by. Once the machine has booted again, that is not known
until an answer tells. Nor is it while the time since boot is less than when that
request was sent, as after a virtual machine is resumed from a snapshot. A resume that
this does not show, as one from a snapshot made after the request, or one looked at only once
that much time has passed again, can make a claim seem to have more time than it has:
after one, run `kvakk renew`.

A damaged file is never written over: the
command names it, and moved away it costs the use of the claims in it, which
lapse, and is worth keeping for the words in it. A claim nothing was noted of for
a week is dropped as another is made, and so are the words of a resolution settled
or given up a week ago, but never one of
the last 50, a claim with time left, or anything that waits for an answer. Whoever can read
the file can act for its claims from this machine.

**What is shown.** Text of an alert, a title or a name is escaped as an
alert's values are (`delivery.md`, "Messages"). An alert's text, a message and a
refusal's words stand behind an indent and a `|` that no line of the command's
own has. A line of the command's that holds a title or a name is broken at the
width of the terminal, and goes on under an indent. So none can pass for a line of the
command's own, on a terminal of that width. Where the output goes to no terminal the width
is 80 at the most, and 20 at the least anywhere, since a pager may show it on one: a script takes `--json`. A claim id is never an
argument, and no command shows one; kvakk's answers hold none, and one that
does is not taken for kvakk's. What a command did is on stdout; why it
did not, and what it is waiting for, on stderr, and if that cannot be written
the exit status is the same. A claim
sent again or renewed can have lost some of its kvakks to others: they are
listed, though the command exits 0 while it holds any and has time left. An alert's
time and a claim's are in UTC, with how long ago, and times left to the
nearest minute.

The full `open` list keeps a preview or a JSON line per alert until it
has every page, then writes one alert at a time, oldest first. It counts
each short name once across the list and shows the whole name wherever
two or more would look alike.

After the last page, `open` checks how long each holder has left at one
moment for the whole list. Where it cannot tell or no time is left by that
reckoning, a claim reported live may have lapsed or been renewed. The list
says it may have lapsed and the footer neither counts it as claimed nor
skips it when suggesting an alert to take.

`history` and `verdicts` print each page as it comes, up to where the feed
ended as they began. The last line says that it was all and where to go on
from. If the reading breaks off, what is printed is a part, without
that line, and the command exits as below and names the last row it printed: the
same command with that as `--after` reads on, up to where the feed ends by then.
Upgrade the receiver before the machines: an older one knows neither path, and
alerts its owner at each request.

With `--json` stdout has instead, what a terminal would act on or not show
spelled as JSON escapes,

- of `claim`, `renew`, `release`, `resolve` and `retry` one line, an object
  with the claim's name as `claim`, the HTTP status as `status` and kvakk's
  answer as it came, a refusal's too, as `answer`, the last two `null` where
  there is none, and for a resolution its name as `resolution`. A command
  stopped before it asks about a claim prints none, nor does `--forget`; a
  retry with nothing to send again prints one, with nulls;
- of `open` a line for each kvakk, as `GET open` gives it;
- of `history` and `verdicts` a line for each row, as its path gives it, and a last one,
  `{"through": CURSOR}`, only once that was all. Its value is `null` while there is
  nothing at all: then the next command goes without `--after`. Else a script saves it as
  its next `--after`. It takes an output
  without that line, or with half a line at its end, for a part, whatever the exit;
- of `claims` a line for each: `claim`, `to`, `by`, `made`, `state`
  (`unanswered`, `granted`, `refused`, or `absent` for one kvakk did not know
  when it last answered, though a sending of it may have got none), `lapses_in` in
  seconds, 0 also once its day is over, or `null` if that is not known,
  `kvakks` (each with `kvakk`, `title` and whether it is `held` as last heard),
  and `resolutions`, each with `resolution`, `state` (`unanswered`, `stored`,
  `unused` for one not stored as far as is known or no longer waited for, or
  `used` once a stored one has its words), `kvakks`, `verdict`, `message` and `at`.
  To show the same unused words as the text listing, the JSON listing
  includes their claim even when it would otherwise need `--all`.

| Exit | Meaning |
|---|---|
| 0 | Done: answered 200, and of `claim`, `renew` and a retried claim with time left as the answer is read. Also a list shown, a resolution no longer waited for, or nothing left to send again |
| 1 | Refused as things stand: by kvakk with its refusal body, 400, 409 or 413; a claim that has lapsed or is within a second of it, or holds nothing; an alert's name, short or whole, that is not open, whether it was resolved meanwhile or mistyped; of `history` and `verdicts`, only that a place they went by, `--after` or one of an earlier page, no longer holds (`no-cursor`). Also nothing sent, since another resolution has no answer, the named one waits for none, or nothing is left to resolve |
| 2 | The command line is wrong for certain: malformed, a claim, a resolution or an alert of a claim that is not known here, or a name that fits several. Or the message on stdin cannot be read or sent. Nothing was sent but `GET open` |
| 74 | What is kept could not be read or written, and nothing was sent; or the output could not be written, and what was asked may well be done. A reader that closes the output early is no failure |
| 75 | Not known to be done, or refused for now: 403, 429, 503, no answer, one that is not kvakk's, as one that speaks of other kvakks than were asked about, or another command just sending the same |

The history and the verdicts can be read on the receiver too (`delivery.md`,
"Retained history" and "Verdicts").
