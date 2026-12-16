# kvakk: security alerts from the servers to the owner

What the receiver must do. kvakk is the receiver; the sender on each
Windows server is built and deployed separately, and `protocol.md` is the
wire contract it implements. "The owner" throughout is the person kvakk
alerts: whoever runs the deployment and holds the phone.

## Why

A Defender detection on a server is recorded in its event log and tells
nobody. Without something pushing it out, an exploit detected in the
evening is found the next morning, or when someone next reads the logs.
Defender, Sysmon and the Security log record events; a log archiver may
collect them days later. kvakk closes that gap: a detection, a disabled
protection, a cleared log or a server that goes silent reaches the owner
within minutes.

## Shape: push to the receiver, heartbeat as dead-man switch

```
 Windows server (scheduled task)               receiver host (public, behind a TLS proxy)
 - event trigger --+                           +- authenticated endpoint
 - every 5 min ----+-> HTTPS POST -----------> |  per-server token
   (events + state)    one fixed destination   +- rules, dedup, rate limit
   queue on failure                            +- dead-man per server
                                               +-> notification to owner
                                                    + daily "all quiet"
 watcher host --> heartbeat to the receiver (watches the watcher)
```

Push, not pull, because the receiver is the one internet-facing host:

- The receiver needs to reach nothing on the private network; pulling
  would need a path from it to every server.
- Pulling would put credentials to every Windows server on the one
  internet-facing host. With push, **the receiver holds no credential
  that opens any server**: taking it gives an attacker the alert stream
  and the senders' tokens, which only let them post alerts.
- The heartbeat replaces pull's dead-man property: a sender an attacker
  stops, a server that crashes, and a network cut all look the same,
  and all alert.

## The sender

A scheduled task on each Windows server, running as SYSTEM, built and
deployed by the operator. Its obligations on the wire are `protocol.md`'s;
the operator's own tooling should check that the task is present, enabled,
last ran successfully and last posted recently.

Triggers:

- **Event triggers** (Task Scheduler XML subscriptions) on:
  - `Microsoft-Windows-Windows Defender/Operational`: 1006, 1015 (malware
    or suspicious behaviour), 1116, 1117, 1118, 1119 (detected, action
    taken, action failed, critical failure), 5001, 5010, 5012 (real-time
    protection, antispyware or antivirus scanning disabled);
  - `Security` 1102 and `System` 104 (log cleared);
  - where the operator enables them, the Sysmon and service events of
    point 12, selected as `protocol.md` "Sysmon and services" states;
  - Defender 5007 and 5013 and Security 4719, as `protocol.md` "Security
    settings" states. The Windows Firewall's profile and rule events are
    not a trigger (a burst of them would start one run per event); the
    periodic run reads them like any selected event.
  - Possible later: Defender 1121 (ASR block) once ASR rules move from
    audit to block; Sysmon 25 (process tampering). kvakk today treats a
    Sysmon 25 as an unrecognised event, critical.
- **Every 5 minutes**: heartbeat carrying state from
  `Get-MpComputerStatus`: real-time protection, behaviour monitoring,
  Tamper Protection, antivirus signature age, count of active threats
  (`Get-MpThreat`), plus the sender's own version and queue length.

Behaviour:

- Each post carries host, event channel, ID, record ID, time (UTC), and
  the event's rendered fields, so the receiver can deduplicate and the
  owner can read the alert without logging in.
- Sends to one fixed URL on the receiver over HTTPS (TLS 1.3 where
  Schannel has it; Windows Server 2019 has TLS 1.2 only). Bounded timeout.
- On failure, queue to a local folder (ACL SYSTEM and Administrators) and
  resend in order at the next run; never drop. Queue length goes in the
  heartbeat.
- A per-server token, stored readable by SYSTEM only. Admin on the server
  can read it; that only lets them post as that server (and a forged "all
  quiet" heartbeat doesn't hide events sent before they got admin).
- Where the server restricts outbound traffic, an allow rule for the
  sender to the receiver's address on 443 only.
- Reads events with record-ID cursors (per channel), so a missed trigger
  is caught by the next heartbeat run. Delivery is at least once; kvakk
  absorbs a repeat (`protocol.md`, "Duplicate events").

## The receiver (this project)

Requirements, not design; how it's built is this project's business.

1. **Endpoint** behind a TLS-terminating proxy (Caddy, as `deploy` sets
   it up). Accepts only authenticated posts; a token is bound to one host
   name, and a post for another host is rejected and itself alerts. The
   only other API reachable from outside is the ntfy subscription the
   owner's phone reads alerts through (point 6), behind its own token,
   which can read and nothing else.
2. **Alert at once** on the events the senders send. Severity at least
   two levels: critical (1006, 1015, 1116-1119, protection disabled, log
   cleared, point 12's process and file events, a service change the
   sender could not tell from a SQL Server stop, and any event kvakk does
   not recognise) and warning (ASR blocks, stale signatures, a SQL Server
   stop, point 13's other changes). Point 13's weakening settings changes
   are critical. Logons (point 11) notify below both. Some events are
   counted in the digest and never alerted: staff logons (point 11),
   known processes (point 12) and point 13's routine families. Some are
   stored only, neither alerted nor counted: excluded logons (point 11)
   and IPBan rule rewrites already seen (point 13).
3. **State rules** on each heartbeat: alert if real-time protection or
   behaviour monitoring is off, Tamper Protection is off on a host whose
   config requires it, signatures are older than the configured age (3
   days by default), active threats >
   0, or the sender's queue is growing. Tamper Protection is a per-host
   expectation: it cannot be set by script, and Windows Server 2019 cannot
   have it without Defender for Endpoint, so a global rule would alert on
   every heartbeat from such hosts forever. A host's `tamper = false` in
   kvakk's config suppresses the "Tamper Protection off" alert (the sender
   still sends the field, as the contract requires); the default requires
   it. A host without Defender at all (`defender = false`, a watcher host
   for instance) sends no Defender state. Real-time protection and
   behaviour monitoring have no such setting.
4. **Dead-man per host**: no heartbeat for the configured threshold (15
   minutes by default, at least 12: two sender intervals plus a margin)
   -> alert; recovery
   -> a "back" message. The silence text compares kvakk's wall-clock
   readings at detection and at the last fresh heartbeat or start of
   watching. When it reports kvakk's own start, that comparison also uses
   the detection time, including on replay. Every server with a sender,
   and the watcher, is a configured host. An unknown host posting is an
   alert, not a new host.
5. **Dedup and rate limiting**: one alert per (host, event ID, threat)
   within a window (configured, an hour by default), with a count; a
   storm (e.g. a scanner tripping ASR hundreds of times) becomes one alert
   plus a summary. The summary gives the count and stored window length.
   After a clock rollback, a counted repeat can have a timestamp earlier
   than the opening alert. Logons (point 11)
   are the exception: every one notifies. Events counted without alerting
   never open a window.
6. **Delivery** to the owner's phone for alerts, and a **daily digest**
   (per host: last fresh heartbeat, current state, and counts of new events
   with an alerting or counted kind by arrival in the 24 h before the
   digest slot, a configured time of day, 06:00 UTC by default).
   A non-silent host with healthy current state and no such events of an
   alerting kind shows "all quiet"; routine counted events keep their
   counts beside it. The digest proves the whole chain works. kvakk is its own
   ntfy server: it serves the part of ntfy's subscription API the official
   ntfy app uses, so the app subscribes to kvakk directly and no other
   service carries the alerts. The ntfy app on Android holds its own
   connection to each server it subscribes to, so no push relay is
   involved.
7. **Storage**: every post kept (append-only) for later reading; it is a
   second, independent record next to any log archive. Retention at least
   as long as the archive's interval plus margin.
8. **Log-cleared events**: every 1102 and 104 is critical, without
   exception, and alerts as point 5 has every event alert. kvakk makes no
   exception for a log archiver's clears, and an archiver posts nothing to
   kvakk. An archiver that clears the logs it collects raises critical
   alerts on every run that clears (see "Log archivers and clearing").
9. **Watching the watcher**: kvakk also runs on a second host, the same
   binary run as `kvakk --watcher` with a watcher config in its own
   directory under the account's home, and the two watch each other. The
   watcher opens every connection, so the receiver needs no path to it: it
   posts heartbeats to the receiver every few minutes like any configured
   host, so the receiver's dead-man (point 4) covers the watcher, and the
   answer to each heartbeat carries the receiver's health. When the
   receiver fails to answer or reports itself unhealthy, the watcher mails
   the owner, and mails again when the receiver is back. The watcher has
   no path to the phone, so it serves no ntfy and receives no posts.
10. **Hardening**: the receiver host is internet-facing: the receiver
    runs as its own user (deploy does this), holds no credentials to any
    other host, and needs no outbound credential. The watcher holds its
    sender token for the receiver and its SMTP login. A mail provider's
    app password is often not send-only (it may also open the mailbox over
    IMAP), so the watcher belongs on a host reachable only over the
    private network.

11. **Logons**: a push notification for every interactive logon outside
    the exclusions below, on every host whose sender collects them:
    Security 4624 with logon type 2, 10 or 11 (console, RDP, cached) only;
    network logons (type 3) and failed logons (4625) are out. kvakk uses a
    single `TargetUserSid` to exclude the built-in Windows identities
    listed in `protocol.md` ("Logons"). The config adds exclusions by
    exact `DOMAIN\name` account, on every host. Staff accounts listed for
    a host (useful on servers where staff log on many times a day, such as
    RDP servers) are counted in the digest per account and never notify;
    the list is per host and domain-qualified, since the same name can be
    active staff in one domain and a blocked account in another. The
    sender forwards all selected events with their raw `TargetUserSid`
    fields. A reconnect to a disconnected session (Security 4778, which
    writes no selected 4624) notifies the same way, its config exclusions
    matched on its `AccountName`.

12. **Web shells and ransomware**: on the hosts where the operator
    enables this collection (a web server, a database server), alert at
    critical on a shell or `MSBuild.exe` started by IIS's `w3wp.exe`, on
    `MSBuild.exe` started at all, on files created as `*.sorry`, and on
    one process creating hundreds of files or `README.md` notes in many
    directories; at warning on SQL Server stopping, default or named
    instance, with no maintenance window; at critical when the sender
    cannot tell whether a service change was SQL Server stopping. The
    sender selects these from Sysmon and the System log and counts the
    file activity (`protocol.md`, "Sysmon and services"). The receiver
    classifies what arrives; it has no per-host switch for this. Processes
    the config lists as known on a host are counted, not alerted, matched
    exactly as `protocol.md` "Known processes" states (the parent by file
    name, account, image and command line byte for byte); any other
    command line stays critical.

13. **Security settings**: alert when Windows security settings change.
    Defender 5007 (configuration changed) is critical when it adds an
    exclusion (path, process or extension) or weakens a setting, and also
    when it cannot be read (an old or new value missing, repeated or
    invalid, or both empty), since an unreadable change could hide either;
    a warning for any other change. The alert is one line naming the
    setting, its new value and what it was, the raw values staying in the
    store (`protocol.md`, "Security settings"); Defender 5013 (Tamper Protection
    blocked a change) and Security 4719 (audit policy changed) are
    critical; Windows Firewall profile setting changes and rules added,
    changed or deleted (2003 to 2006, and the numbers newer Windows builds
    write for the same operations) are warnings. Not Sysmon registry
    events. Routine families are counted in the digest and never alerted:
    IPBan rewriting its own block rules (`IPBan_Block_*`, by IPBan's
    executable exactly, on a host whose config gives that executable's
    path), the Windows Firewall service (svchost as one exact service SID)
    adding and deleting rules, which it does for Windows' own per-app and
    per-session rules (a change still warns), Edge's installer, run as
    SYSTEM by Edge Update, adding Edge's mDNS rule, Defender writing its own
    housekeeping values (its configuration hash, toast flag, diagnostics,
    feature controls, cloud-pushed configuration, install and data
    folders, service state and last cloud failure time; the list is
    `protocol.md`'s, "Security settings"), and Defender updating its own
    platform, which the digest names by version, so an update that writes
    some 20 values never pages.
    IPBan's other rules (its allow-list and its static deny list) warn on
    a property hash not stored before for that rule and are stored only,
    neither alerted nor summarised, on one already stored, a return to an
    earlier list included. The sender forwards these on every host
    (`protocol.md`, "Security settings"), where the table of what counts
    as weakening is.

The timings above are the receiver config's optional `[timing]` table,
each validated at startup and applied from the next start on, never to
decisions already stored: `digest_at`, the digest slot as `HH:MM` UTC
(point 6, default `"06:00"`); `dedup_window_minutes`, 1 to 1440 (point 5,
default 60); `silent_after_minutes`, 12 to 1440 (point 4, default 15);
`signatures_stale_days`, 1 to 365 (point 3, default 3). The phone's
replay window is the optional `[outbox]` table (`delivery.md`, "Replay").

## Log archivers and clearing

A log archiver should **copy without clearing**: export incrementally by
record ID per host and channel and never change the live log. Every
1102/104 alerts with no exceptions either way (point 8), so with an
archiver that does not clear, a log-cleared alert means something cleared
a log. That needs every collected channel sized to hold more than the
interval between the archiver's runs (Sysmon's channel can fill fast on a
busy server: check its maximum), and runs at least weekly, ideally
scheduled, so the servers keep their own history between runs. An
archiver that does clear makes each of its runs raise critical alerts,
expected and attributable by its own report of when it ran.

## Later

- **Laptops**: often offline, so a missing heartbeat is normal; they'd
  need "alert on events, report silence only in the digest". Not in the
  first version.
- Linux hosts (the receiver and watcher hosts among them): different
  sources (auditd, sshd, journal); not in the first version.

## Decisions

Besides those recorded at their points above:

- **Mail**: the watcher sends through the `bifrost-smtp` crate to a
  configured SMTP relay (implicit TLS and a login, for example Gmail with
  an app password), with the login in the watcher's config (see point
  10).
- **Tokens**: the owner issues, replaces and revokes tokens by hand, in
  kvakk's config and on the servers. kvakk has no machinery for it.
