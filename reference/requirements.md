# kvakk: security alerts from the servers to the owner

What the receiver must do. kvakk is the receiver; the sender on each
Windows server is deployed by the operator's own tooling, `protocol.md` is
the wire contract it implements, and its reference implementation lives
in this repository ("The sender"). "The owner" throughout is the person kvakk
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

A scheduled task on each Windows server, running as SYSTEM, deployed by
the operator. Its obligations on the wire are `protocol.md`'s;
the operator's own tooling should check that the task is present, enabled,
last ran successfully and last posted recently.

There are two implementations, one state folder and one wire behaviour:

- The compiled sender, `sender/` (the `kvakk-sender` package, a member of
  this workspace that is never published): one executable,
  `kvakk-sender.exe periodic` or `events`, that reads the event log
  through the Windows Event Log API and Defender's state over WMI, so a
  run writes nothing to PowerShellCore/Operational. Its crate
  documentation gives the task action, the state folder and the config.
- The PowerShell reference sender, `reporters/windows/kvakk-sender.ps1`,
  which the compiled one replaces. Under script block logging, which the
  servers keep on, every run of it writes dozens of records of itself to
  PowerShellCore/Operational, the channel that logging exists for.

The config keys `run_budget_seconds`, `defender_retry_seconds` and
`tailnet` take defaults only when absent, and `host` may be absent only with
`tailnet`. Both senders refuse explicit nulls, a `host` that is no host name,
and a `url` that is neither HTTPS nor plain HTTP to `127.0.0.1` or `[::1]`
(with `tailnet`, one that is not plain HTTP), before they capture anything.

They share the trigger query (`subscription.xml`) and the channel
selection that goes with it (`config.example.json`), and every file of
the state folder, read and written the same way, locks and sharing
included, so either takes over from the other: the cutover and its
rollback both keep the queue and the anchors. Installing either (the
tasks, the folder's ACL, the token) and updating it are the operator's
tooling and stay out of this repository.

`reporters/windows/test_kvakk_sender.py` is the conformance suite of both:
the shared cases run against the PowerShell sender
and against the compiled one (`--exe`), whose binary `brokkr check` builds
before its tests; the `windows-senders` check runs both at once. With a local
proxy set in the environment, the suite checks that both senders post
directly over plain HTTP on loopback and in tailnet mode. For HTTPS it
checks that the compiled sender asks the proxy for a tunnel without
giving it the bearer token. The proxy refuses CONNECT before the TLS
handshake, since the test build off Windows has no TLS.

Off Windows the compiled sender answers the event
log and Defender's classes from the same scenario files as the
PowerShell stand-in module (`sender/src/stand_in.rs`, never in the
Windows build). Its Windows code is linted from Linux by brokkr's
`windows-msvc` lint sweep; the COM and WMI surface it uses is generated
by `tools/wmi-bindgen` into a checked-in file that a test keeps current.
On Windows itself, `.github/workflows/windows.yml` builds the release
executable and its SHA-256, runs the native tests (the event log, and the
state folder's locks, claims and renames under Windows sharing) and an
end-to-end run (`reporters/windows/test/e2e.ps1`): the executable
installed in a versioned folder under Program Files, run as SYSTEM from
both scheduled tasks against the runner's real Application channel and
Defender, posting to a test receiver. It runs only when started by hand;
started on a tag `sender-v<version>`, it also publishes the executable and
its SHA-256 as a release, which the servers pin.

The PowerShell sender is PowerShell 7 only, never Windows PowerShell 5.1: the servers run
the 7.6 LTS line, the task's action is `pwsh.exe` 7, and the script
starts with `#Requires -Version 7`. Its tests in `brokkr check`
(`reporters/windows/test_kvakk_sender.py`) run it under the installed
PowerShell at `/opt/microsoft/powershell/7/pwsh`, which must be a
release of a line that `reporters/windows/powershell-lines.psd1` accepts,
with PSScriptAnalyzer 1.25.0. A missing tool, a preview, or a line not
accepted fails the gate. Each case runs the script in a fresh process as
the task does, against a test receiver. Only the Windows-only commands are stood in for
(`reporters/windows/stub/`): Get-WinEvent with raw event XML, the .NET
call that gives a log's metadata, and Get-CimInstance with Defender's `MSFT_MpComputerStatus` and
`MSFT_MpThreat`, in the sender's Defender child process too. HTTP, JSON,
the queue, the state file and the locks are the script's own. Off Windows
the suite can add 260 seconds to the age both senders use to cap the run
budget (`KVAKK_STUB_AGED`). It checks that an events run that old gives
its first turn, leaves the post queued and starts no second turn. A crash
between a split's writes and the original's removal is a real kill at
that unlink through strace's signal injection, so the gate also needs
strace and fails without it. `scripts/session.py local` runs it against
kvakk itself. It posts with its token to the public endpoint, or with
none to the tailnet listener (`protocol.md` "The tailnet listener").

The accepted lines are the one the servers run and any newer line
Microsoft has shipped since. The code must keep to the oldest accepted
line. When a new line ships, it is added to `powershell-lines.psd1`
together with what it adds or changes. When the servers move on, the
oldest line is dropped. A pass on a newer line therefore does not show
that the code works on the oldest. The `windows-compat` check
(`reporters/windows/test/compat.ps1`) covers what of that shows in the
source: it fails on any use, in the sender, its stand-in module or the
harness's scripts, of a construct the file lists as new or changed since
the oldest accepted line. It is a static scan of a hand-written list, and
it has these limits:

- It cannot see a .NET API that only a newer line's runtime has (7.6
  runs on .NET 10, 7.7 on .NET 11).
- It cannot see behaviour that differs only at run time.
- It cannot see indirect use, such as computed names or splatting.
- It cannot see what nobody has listed.

Those, like every Windows-only path, are left to review and the
Windows acceptance run.

The operator's deploy reads these files, and every change keeps them as
it reads them (the gate's `OperatorContract` cases check the second and
third):

- The compiled sender is the release asset `kvakk-sender.exe` of the tag
  `sender-v<version>`, `<version>` being `sender/Cargo.toml`'s, beside
  `kvakk-sender.exe.sha256`, the hash as lowercase hexadecimal, two
  spaces and the file name.
- The PowerShell sender's version is the one line matching
  `^$ReporterVersion = '[0-9.]+'`; another form makes the deploy refuse.
- `subscription.xml` is one plain `<QueryList>` holding one
  `<Query Id="0">` of plain `<Select Path="...">` elements with query
  text only: no DTD, no namespaces; comments outside them are fine. The
  installer drops the Sysmon `<Select>`s, matched on the exact path
  `Microsoft-Windows-Sysmon/Operational`, on hosts without Sysmon, and
  every other `<Select>` names a channel the host's config reads. A new
  channel or event ID is told to the operator before it ships.
- The operator deploys these files as committed at HEAD, never a working
  tree.

What neither the Linux gate nor the CI runner can show is left to a
recorded acceptance run on a disposable Windows instance like the
servers, before a release of a sender is called supported there: the
trigger query through the native query engine on real Defender, Security
and Sysmon events, trigger delivery and overlapping runs, the token and
queue ACLs, HTTPS with normal certificate validation on the oldest
supported Windows, the HTTP fault cases against a real network, agreement of both senders'
`boot` after resume from sleep, Defender
with its protections on (the compiled sender gets no exclusion: whether
Defender blocks or quarantines the unsigned executable is found out
there, before any server runs it), and how much PowerShellCore log a day
of runs writes. Nothing of it is repeated under `powershell.exe`.

### Switching Windows senders

1. Complete the disposable Windows acceptance above. Check the SYSTEM
   account can reach the receiver directly or through the configured
   environment proxy. The executable does not inherit WinINet settings.
   Tailnet posts must go directly. Verify the downloaded executable
   against the operator's pinned SHA-256 and install it in a versioned
   folder writable only by administrators and SYSTEM.
2. Save the existing task definitions. Disable both tasks and wait for
   running instances and their children to exit. Keep the protected
   state directory, including the config, queue, anchors and locks.
3. Change both SYSTEM actions to the versioned `kvakk-sender.exe`, with
   argument `periodic` or `events` respectively and the same state
   directory as working directory. Keep the triggers. Enable both tasks.
4. Confirm the receiver sees a fresh heartbeat with the expected reporter
   version, advancing channel read times and a draining queue. On a
   Sysmon host verify a selected event also arrives through the event
   trigger before the next periodic run.
5. To roll back, disable both tasks, wait again, restore both saved
   actions and re-enable them with the same state directory. Verify the
   previous version and repeat the delivery checks. A change in detector
   version or settings can reset file activity counts.

### Triggers

- **Event triggers** (Task Scheduler XML subscriptions) on:
  - `Microsoft-Windows-Windows Defender/Operational`: 1006, 1015 (malware
    or suspicious behaviour), 1116, 1117, 1118, 1119 (detected, action
    taken, action failed, critical failure), 1121 (an ASR rule blocked),
    5001, 5010, 5012 (real-time
    protection, antispyware or antivirus scanning disabled);
  - `Security` 1102 and `System` 104 (log cleared);
  - where the operator enables them, the Sysmon and service events of
    point 12, selected as `protocol.md` "Sysmon and services" states;
  - Defender 5007 and 5013 and Security 4719, as `protocol.md` "Security
    settings" states. The Windows Firewall's profile and rule events are
    not a trigger (a burst of them would start one run per event); the
    periodic run reads them like any selected event.
  - Possible later: Sysmon 25 (process tampering). kvakk today treats a
    Sysmon 25 as an unrecognised event, critical.
- **Every 5 minutes**: heartbeat carrying Defender's state as
  `Get-MpComputerStatus` reports it: real-time protection, behaviour
  monitoring, Tamper Protection, antivirus signature age, count of active
  threats (`Get-MpThreat`), plus the sender's queue length. Both senders
  read the WMI classes behind those cmdlets (`MSFT_MpComputerStatus`,
  `MSFT_MpThreat`) instead, in a child process the run kills at its
  deadline: under PowerShell 7 the cmdlets load through the Windows
  PowerShell compatibility layer, which floods the PowerShellCore log. A
  status read requires exactly one instance with boolean protection flags.
  The deadlines for Defender and Tailscale include reading the helper's
  output even after it exits. A failed, hung or malformed Defender query
  is read once more after the sender's
  `defender_retry_seconds` (default 15), and a retry that succeeds
  replaces the first error, so Defender still starting after boot or a
  resume pages only if it is not answering by then; one that fails twice
  is the heartbeat's `defender.error`, never a lost heartbeat. Its version rides
  the envelope's `sender` text, never interpreted; the heartbeat's
  `version` field is what the digest compares (point 19).

Behaviour:

- Each post carries host, event channel, ID, record ID, time (UTC), and
  the event's rendered fields, so the receiver can deduplicate and the
  owner can read the alert without logging in.
- Sends to one fixed URL on the receiver over HTTPS (TLS 1.3 from
  the compiled sender; from the PowerShell one where Schannel has it, and
  Windows Server 2019 has TLS 1.2 only). Bounded timeout.
- On failure, queue to a local folder (ACL SYSTEM and Administrators) and
  resend in order at the next run, after what was captured since and not
  tried yet; never drop. Queue length goes in the heartbeat.
- A per-server token, stored readable by SYSTEM only. Admin on the server
  can read it; that only lets them post as that server (and a forged "all
  quiet" heartbeat doesn't hide events sent before they got admin).
- Where the server restricts outbound traffic, an allow rule for the
  sender to the receiver's address on 443 only.
- Reads events with record-ID cursors (per channel), so a missed trigger
  is caught by the next heartbeat run. Delivery is at least once; kvakk
  absorbs a repeat (`protocol.md`, "POST events", under **Duplicate events**).
- Fresh heartbeats never hide channels that go unread. A slow heartbeat takes
  no time from the reading, and a read that never returns, a state file that
  cannot be used and a capture lock that cannot be opened are each reported as
  channels that could not be read, before the next read begins
  (`protocol.md`, "What the sender owes", under **Stopped reads**). The task
  must end a run after 5 minutes, or a run that hangs keeps the others from
  reading.
- The first read of a channel goes back to 10 minutes before the sender
  first set out to read it, and a log it found empty is read whole after, so
  a later record does not hide the one that started a run (kvakk#50;
  `protocol.md`, "What the sender owes", under **No anchor**).
- No single event stops a channel, whatever is in it (kvakk#64), since
  anyone who can start a process can put any character into one. A
  character XML does not allow is replaced by a visible one and the event
  judged and sent like any other. A record that cannot be read at all is
  reported once, by channel, record and event ID, and passed
  (`protocol.md`, "Records that cannot be read"). Nor does a record missing
  from its log: it is looked for again by a later run, then reported and passed.
  A record that shows only after that is not sent
  (`protocol.md`, "What the sender owes", under **Missing numbers**).
- A power loss or crash costs a log the records Windows had not written to
  disk yet, and the sender its place in it. The sender finds its place again by
  an earlier one, sends what survived, and reports the gap with what shows of
  the stop (kvakk#71; `protocol.md`, "Lost tails").

## The receiver (this project)

Requirements, not design; how it's built is this project's business.

1. **Endpoint** behind a TLS-terminating proxy (Caddy, as `deploy` sets
   it up). Accepts only authenticated posts; a token is bound to one host
   name, and a post for another host is rejected and itself alerts. The
   only other API reachable from outside is the ntfy subscription the
   owner's phone reads alerts through (point 6), behind its own token,
   which can read and nothing else. (On the tailnet a node's identity
   takes a token's place, point 14, and a pinned machine may publish
   notes, point 20, and with the owner's leave read what kvakk has told
   and claim open alerts, point 21.)
2. **Alert at once** on the events the senders send. Severity at least
   two levels: critical (1006, 1015, 1116-1119, protection disabled, log
   cleared, point 12's process and file events, a service change the
   sender could not tell from a SQL Server stop, a collection gap, an event
   the sender could not read, and any event kvakk does not recognise) and warning (ASR blocks, stale signatures, a SQL Server
   stop, a collection gap that is the end of a log lost to a power loss or
   crash (kvakk#71; `protocol.md`, "Lost tails"), point 13's other changes). Point 13's weakening settings changes
   are critical. Logons (point 11) notify below both. Some events are
   counted in the digest and never alerted: staff and known logons (point 11),
   known processes (point 12), known programs an ASR rule blocked from
   opening LSASS (kvakk#56: the config lists each per host by program and
   user, and can limit an entry to one command line and to the first minutes
   after a boot, both of which one for `svchost.exe` must have, kvakk#61;
   any other block is judged as without the entry, `protocol.md`, "Attack surface
   reduction blocks") and point 13's routine families. Some are
   stored only, neither alerted nor counted: excluded logons and most unlocks (point 11)
   and IPBan rule rewrites already seen (point 13). One critical alert
   is held back, and only this one: a channel the sender reports it could
   not read pages only if it is not read again within the configured
   collection-gap grace (10 minutes by default, 0 pages at once); one read
   again in time is listed in the digest as briefly unreadable, and one
   still unreadable at the end of the grace pages at critical
   (`protocol.md`, "Collection gaps"). Three warnings are held back too:
   Defender's network sensor flag on a server with no platform update to
   explain it yet waits 7 minutes for one (point 13), and warns only if
   none follows. So is a SQL Server stop that a shutdown of the host
   explains: it waits up to 15 minutes for the service to run again after the
   boot (point 12). And so is the delete of a firewall rule by a program run
   as SYSTEM that may put it back: it waits up to 15 minutes for that
   (point 13). None of these is dropped unsaid when its host is
   renamed or removed: it then alerts at once (`protocol.md`, "Collection
   gaps").
3. **State rules** on each heartbeat: alert if real-time protection or
   behaviour monitoring is off, Tamper Protection is off on a host whose
   config requires it, signatures are older than the configured age (3
   days by default), active threats >
   0, or the sender's queue held posts at two current heartbeats running
   (a queue back at zero by the next current heartbeat is routine and
   counted in the digest). Tamper Protection is a per-host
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
   and the watcher, is a configured or enrolled host. An unknown host
   posting with a token is an alert, not a new host; a tailnet node with a
   class is enrolled by its first accepted post and alerts once (point
   16). A client has a long absence instead (point 17).
5. **Dedup and rate limiting**: one alert per (host, event ID, threat)
   within a window (configured, an hour by default), with a count; a
   storm (e.g. a scanner tripping one ASR rule hundreds of times) becomes
   one alert plus a summary. An ASR block's threat is its rule, so each
   rule's first block notifies; under the rule that guards LSASS it is the
   program and user too, and for `svchost.exe` the service its command line
   names, so each one's first block does (kvakk#56). The summary gives the count, the stored
   window length and when kvakk received the last repeat. It comes when the
   window ends, long after an alert that has often been looked at, so a
   warning's makes no sound (kvakk#76), and the warning's next occurrence
   alerts afresh: a storm of them that goes on alerts once per window, each
   time of something that just happened. A critical's summary sounds, one
   priority below its alert, since a repeat can differ in what the alert told
   and nothing else says so: a log cleared a second time, by someone else, is
   one. After it, as after a notice's silent one, the next window follows at
   once, and what comes in it is only counted.
   After a clock rollback, a counted repeat can have a timestamp earlier
   than the opening alert. Logons (point 11)
   are the exception: every one notifies (on a client each is counted
   instead, point 17), but for one a program asked for, which is folded
   per account, program and caller, and those the config lists as staff's
   or known, which are counted. Events counted without alerting
   never open a window. A state rule (point 3) that stays the same pages
   once, when it begins, and again only when a current heartbeat shows it
   cleared and it then returns: in between its repeats, including those
   from heartbeats that did not become current, are neither paged nor
   summarised, and the digest's current state carries it (kvakk#28), or, once
   heartbeats no longer say how it stands, the digest names it as not cleared.
6. **Delivery** to the owner's phone for alerts, and a **daily digest**
   (per host: last fresh heartbeat, current state, and counts of new events
   with an alerting or counted kind by arrival in the 24 h before the
   digest slot, a configured time of day, 06:00 UTC by default).
   A non-silent host with healthy current state, no alert not cleared that
   this state does not show (`delivery.md`, "The daily digest") and no such
   events of an alerting kind shows "all quiet"; routine counted events keep their
   counts beside it. The digest is stored and read with `kvakk --history`;
   it is never pushed to the phone (kvakk#34), so nothing the phone
   receives on a quiet day proves the whole chain works. kvakk is its own
   ntfy server: it serves the part of ntfy's subscription API the official
   ntfy app uses, so the app subscribes to kvakk directly and no other
   service carries the alerts. The ntfy app on Android holds its own
   connection to each server it subscribes to, so no push relay is
   involved.
7. **Storage**: every post kept (append-only) for later reading; it is a
   second, independent record next to any log archive. A note
   is kept once it conforms; one refused before that is not (point 20). Retention at least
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
   the owner, and mails again when the receiver is back. It also mails when
   an alert of priority 4 or 5 waits for the phone and no stream has taken
   it within minutes, saying that one waits and not what it is (kvakk#65).
   A disk that does not take the watcher's state stops none of this, and
   is mailed about too.
   The watcher has
   no path to the phone, so it serves no ntfy and receives no posts.
10. **Hardening**: the receiver host is internet-facing: the receiver
    runs as its own user (deploy does this), holds no credentials to any
    other host, and needs no outbound credential. The watcher holds its
    sender token for the receiver and its SMTP login. A mail provider's
    app password is often not send-only (it may also open the mailbox over
    IMAP), so the watcher belongs on a host reachable only over the
    private network.

11. **Logons**: a push notification for every interactive logon outside
    the exclusions below, on every server whose sender collects them (a
    client counts them in the digest, point 17):
    Security 4624 with logon type 2, 10 or 11 (console, RDP, cached), and 7 only as stated below;
    network logons (type 3) and failed logons (4625) are out. kvakk uses a
    single `TargetUserSid` to exclude the built-in Windows identities
    listed in `protocol.md` ("Logons"). The config adds exclusions by
    exact `DOMAIN\name` account, on every host. Staff accounts listed for
    a host (useful on servers where staff log on many times a day, such as
    RDP servers) are counted in the digest per account and never notify;
    the list is per host and domain-qualified, since the same name can be
    active staff in one domain and a blocked account in another. The
    sender forwards all selected events with their raw `TargetUserSid`
    fields. Two reciprocally linked 4624 tokens for the same logon
    (as defined in `protocol.md`, "Logons") notify or count once, including
    for staff and clients. Both records are kept. A type 2 logon that a
    program asked Windows for, such as a service checking a password
    (kvakk#54), or a type 11 one, where Windows accepted cached credentials
    for it (kvakk#66), names the program, never the console, and alerts once
    per account, program and caller within R5's window, with a count
    (`protocol.md`, "Logons", under **Program logons**). The config can
    list those three for a host (kvakk#55): once the owner has accepted
    such a logon there, it is counted in the digest and never notifies,
    while one that differs in any of them, or is on another host, is
    judged as without the entry (there, under **Known program logons**). A reconnect to a disconnected session (Security 4778, which
    writes only a 4624 of type 7) notifies the same way, its config exclusions
    matched on its `AccountName`. The config can also list, per host, an
    account with an address it is expected from (kvakk#51), in several
    entries if it has several: its RDP logons from a listed address are
    counted in the digest, and from anywhere else its logons and
    reconnects notify. An address the client reports is never
    enough: a reconnect is counted only with a type 7 4624 of that account
    showing that address beside it and none there from elsewhere,
    and a type 7 of such an account from an address not listed for it
    notifies by itself (`protocol.md`, "Logons", under **Known logons**).
    The sender forwards type 7 for this; any other account's is stored only.

12. **Web shells and ransomware**: on the hosts where the operator
    enables this collection (a web server, a database server), alert at
    critical on a shell or `MSBuild.exe` started by IIS's `w3wp.exe`, on
    `MSBuild.exe` started at all, on files created as `*.sorry`, and on
    one process creating hundreds of files, or `README.md` notes in many
    directories, within minutes (a sliding window, so a service writing
    steadily for weeks is no burst; Edge installing its own update and
    Firefox writing its profile are left out of the count, an MSI install
    is not, `protocol.md` "File activity reports"); at warning on SQL Server stopping, default or named
    instance, with no maintenance window, except one by a restart of the
    host: where SQL Server itself says that a shutdown ends it and the same
    service runs again within 15 minutes, after the boot, the digest counts
    it (kvakk#62). One that does not come back warns, and so does one whose
    evidence is in doubt because events may be missing; at critical when the sender
    cannot tell whether a service change was SQL Server stopping. The
    sender selects these from Sysmon and the System log and counts the
    file activity (`protocol.md`, "Sysmon and services" and "File activity
    reports"). The receiver
    classifies what arrives; it has no per-host switch for this. Processes
    the config lists as known on a host are counted, not alerted, matched
    exactly as `protocol.md` "Sysmon and services" states under **Known processes**
    (the parent by file name, account, image and command line byte for
    byte); any other command line stays critical.

13. **Security settings**: alert when Windows security settings change.
    Defender 5007 (configuration changed) is critical when it adds an
    exclusion (path, process or extension) or weakens a setting, and also
    when it cannot be read (an old or new value missing, repeated or
    invalid, or both empty), since an unreadable change could hide either;
    a warning for any other change, except one that only strengthens a
    setting along a transition `protocol.md` lists (an ASR rule from audit
    or unset to block, say), which is
    counted and listed in the digest by setting.
    The alert is one line naming the
    setting, its new value and what it was, the raw values staying in the
    store (`protocol.md`, "Security settings"); Defender 5013 (Tamper Protection
    blocked a change) and Security 4719 (audit policy changed) are
    critical, except a well-formed 4719 that only adds auditing, which is
    counted in the digest, the digest listing the first of them, up to its
    caps, by who, which subcategory and what;
    Windows Firewall profile setting changes and rules added,
    changed or deleted (2003 to 2006, and the numbers newer Windows builds
    write for the same operations) are warnings, and so are all rules of a
    store deleted at once (2033), a reset of the firewall (2032) and a
    changed global setting (2002). Not Sysmon registry
    events, nor connection security (IPsec) rules. The profile in use
    changing with the network, which Windows reports as a global setting, is
    stored only. Routine families are counted in the digest and never alerted:
    IPBan rewriting its own block rules (`IPBan_Block_*`, by IPBan's
    executable exactly, on a host whose config gives that executable's
    path) and refreshing its Emerging Threats blocklist
    (`IPBan_EmergingThreats_*` block rules, by that executable as SYSTEM;
    an allow rule or another writer warns), the Windows Firewall service (svchost as one exact service SID)
    adding and deleting rules, which it does for Windows' own per-app and
    per-session rules (a change still warns), and emptying a store of its own
    at every start (any other store warns), Edge's installer, run as
    SYSTEM by Edge Update, adding Edge's mDNS rule, a browser's updater
    (Brave's, Google's or Edge's), as SYSTEM, writing a rule for that
    browser's own program or deleting a rule (a rule for any other program
    warns), Office's Integrator, as SYSTEM, adding or changing a rule for
    a program in its own Office root (a delete or another writer is judged
    by the other rules),
    svchost as SYSTEM adding a rule for a program inside a listed
    app package (Teams; a change, a delete or another writer is judged by
    the other rules, and a WinDefend or Emerging Threats rule by its own),
    and deleting a rule whose ID kvakk stored only such
    adds for (`protocol.md`, a system service deleting a rule only a
    package add made),
    an inbound allow rule only being disabled or deleted, by whatever
    program (kvakk#63), and a rule added again by the program that deleted it
    as SYSTEM within the 10 minutes before, every reported property as it
    was (kvakk#53), both judged by what kvakk stored of the host's rules and
    warning wherever that history is in doubt, and the delete of an outbound
    allow rule that such an add undoes (kvakk#75). A delete of one that is not
    put back warns, on a server after 15 minutes, a block rule's at once. A
    rule kvakk had no report of, replaced by one of its name, is one warning
    for the two, never none, since nothing says what the old one did, and two
    where the delete came in an earlier post and was not held
    (`protocol.md`, "Security settings"),
    Defender writing its own
    housekeeping values (its configuration hash, toast flag, diagnostics,
    feature controls, cloud-pushed configuration, install and data
    folders, service state and last cloud failure time; the list is
    `protocol.md`'s, "Security settings", which also lists the one
    cloud-pushed `MpDisable` value counted), Defender updating its own
    platform, which the digest names by version, so an update that writes
    some 20 values never pages, and Defender's engine, as SYSTEM, deleting
    firewall rules and adding or changing its WinDefend rules, which it
    does on every platform update (a WinDefend rule written by anything
    else warns), and the network sensor flag Defender sets for itself
    within 2 minutes of a platform update kvakk already holds or receives
    in the same post, or, on a server, of one that arrives in a later
    post while the flag is held, by 7 minutes after the first flag of its
    hold arrived (`protocol.md`, "Security settings", has the rule; the
    same flag set anywhere else warns).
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
`signatures_stale_days`, 1 to 365 (point 3, default 3);
`gap_grace_minutes`, 0 to less than the silence threshold (point 2,
default 10; each hold keeps the deadline it was given);
`absent_after_days`, 1 to 365 (point 17, default 14). The phone's
replay window is the optional `[outbox]` table (`delivery.md`, "Replay"),
and the fill thresholds Linux storage is judged against the optional
`[storage]` table (point 18).

## Tailnet, classes, Linux hosts and versions

Where a point below qualifies an earlier one (R1, R2, R3, R4, R5, R6 and
R11 above, and in `protocol.md` "Transport", "Authentication", "The
envelope", "The answers" and "Resending"), the earlier text keeps holding
for hosts the qualification does not reach. The wire paths stay under
`/v1/`: nothing here changes what an existing client sends or receives.

kvakk then accepts reporters on a Tailscale tailnet, knows who they are
from the tailnet itself rather than from a token, and judges each host by
its class. Putting reporters on machines (install scripts, update
channels, which machine runs which version) is the operator's tooling,
not kvakk's. The receiver only receives: it never serves anything another
machine executes, so a compromised receiver is no way onto the machines
that report to it.

14. **Tailnet identity.** kvakk listens on the receiver host's tailnet
    address beside the public listener and asks the host's own
    `tailscaled` who each peer is (WhoIs over its local API socket), on
    every request, uncached: no embedded Tailscale node. A host is
    identified by its node's stable ID, bound once to a kvakk host name
    and kept in the store, never by its name alone. Tokens become
    optional: a host with a token keeps the public endpoint as a fallback
    for when its Tailscale is broken. kvakk's user needs only read access
    to the socket and must not be a Tailscale operator, and the tailnet's
    access policy grants reporters the receiver's tailnet port and the
    receiver nothing outward, so R10 and "the receiver holds no
    credential that opens any server" still hold. `protocol.md` "Tailnet
    and classes" is the wire contract. A pin's binding is stored from the
    first watch kvakk stores with it; earlier pin history is unknowable.

15. **Classes.** Every host has a class, `server` or `client`; the class
    is the host's role, whatever it runs and posts. A server is judged as
    every host is today. A client is a machine that is often off: no
    dead-man (R4) and a quieter rule set (point 17). The class comes from,
    in order:
    1. a pin: a `[[host]]` entry's `class` (default `server`, so every
       configuration written before keeps its meaning) fixes it whatever
       the tags say; a pinned node carrying a tag that maps to another
       class alerts;
    2. tags: `[tailnet.classes]` maps tailnet tags, named by the
       operator, to classes; a node with several mapped tags takes the
       highest (`server` over `client`);
    3. the owner's untagged devices: a tagged node has no owner in
       Tailscale, so an untagged node owned by `[tailnet] owner` takes
       the class `[tailnet.owner_classes]` gives its OS.

    A node with no qualifying class is refused and alerts. A host's
    Defender expectation (R3) is its pin's; for an unpinned host it is
    fixed at enrollment from the OS WhoIs reports (Windows: Defender
    present and Tamper Protection required; any other OS: no Defender),
    survives later OS changes until a pin overrides it, and is never
    lowered by a reporter leaving a field out. A host whose pin is removed
    keeps the expectation it had under the pin.

16. **Enrollment and class changes.** A new node with a class is
    enrolled by its first accepted post and alerts once ("new host" and
    its class); from then on it is accepted with no config edit. A
    known host whose effective class drops (server to client, or to
    none) alerts once per drop and keeps its higher class, for events and
    silence alike, until the owner pins it lower or forgets it; a node
    with no class at all is refused, the drop's alert opening that
    refusal's R5 bucket. A rise takes effect at once and is named in the
    digest. A host is never silenced by losing a tag. `[tailnet] forget`
    lists stable IDs the owner has retired: such a node is refused and
    unwatched while listed, and its name stays reserved to it, so another
    node takes that name only by an explicit pin. A pinned host cannot be
    forgotten; unpinning it is the config edit. The new-host, drop-to-client
    and pin-disagreement alerts are warnings; a drop to no class is
    critical, as every tailnet refusal is.

17. **Client rules.** On a client, what the rules decide for an
    event or a heartbeat is filtered once, at commit: critical stays
    critical and alerts as on a server; warning and notice become counted
    in the digest (logons, reconnects, firewall changes, a reset included, 5007s that
    weaken nothing, ASR blocks, a SQL Server stop, stale signatures,
    `rejected`, a queue backlog, storage warnings), each warning state
    rule counted once per opening; counted and stored-only decisions are
    unchanged. Content, envelope, identity, enrollment and kvakk's own
    health stay outside the filter. A post is judged by the class the
    committed watch holds for its host when it is stored. An opening is
    the first current heartbeat of a client showing a warning state rule
    (per pool or filesystem for the storage rules); it ends only when a
    later current heartbeat shows the condition gone, as an alerted rule's
    episode does, and a warning seen only in a heartbeat that did not
    become current is neither alerted nor counted. The count is once per
    opening within one continuous period as a client: a host that is
    pinned a server and back starts afresh. A filtered warning opens no R5
    window or episode, so it is never summarised or reported cleared; an
    episode opened while the host was a server still clears as before.
    Silence: the digest gives each client's last fresh heartbeat, and a
    client without one for `absent_after_days` (in `[timing]`, 1 to 365,
    default 14) warns once; its next fresh heartbeat ends that with a
    "back" message.

18. **Linux hosts.** Through a host's token or its node: a Linux reporter
    posts its own event shape (ZFS events through a ZED hook, SMART
    failures through a `smartd -M exec` hook) to `POST linux`, not a
    mapping onto the Windows one, and pool health and filesystem fill
    ride its heartbeat as state, judged against the receiver's
    `[storage]` thresholds (`warn_percent` default 80, `critical_percent`
    default 90, each 1 to 100, warning below critical; read at start and
    applied to heartbeats committed from then on). Fill is state rather
    than an event, so one full disk is one alert per level reached, and
    clears. A pool or a watched filesystem the reporter could not read is
    state too, at critical, since it may hide either (`protocol.md`, "`POST heartbeat`" and "`POST linux`"). A Linux server is configured with `defender =
    false`. The reference reporter, the two hooks and the heartbeat with
    its pools and filesystems, is `reporters/linux/kvakk_linux.py`; its
    client side is `protocol.md` "Linux reporters". A Linux server is class
    `server` and a Linux laptop is a client, pinned `class = "client"` or
    given that class by its tags or as the owner's device (point 15).

19. **Versions.** A heartbeat may carry the reporter's version
    and the host's Tailscale version. The digest lists hosts whose
    current heartbeat reports a version below the newest among the
    watched hosts that are neither silent nor long absent, compared when
    it is committed (`protocol.md`, "Heartbeat additions"); a lag never
    pages and never denies "all quiet".

20. **Notes from a machine.** Whoever uses a machine the owner has pinned
    (to say "On it!" on taking up an alert, then their verdict) publishes
    notes to the owner's phone through kvakk. Such a machine is a
    `[[machine]]` in the config, pinned by its node's stable ID, which is
    its only credential, and is no host: nothing of it is watched,
    classed, enrolled or counted in the digest. kvakk knows the machine and
    not who uses it: nothing it does depends on that being a person or a
    program. The machine posts on the tailnet
    listener only, so R1's public surface is unchanged, and it may use
    `POST note`, and point 21's paths if its pin allows them, and nothing
    else; any other path from it, and a machine's path from any other
    principal that authenticates, is a path refusal that alerts. A conforming note is
    stored (R7) and published as a message of its own, titled with the
    machine's name so it never reads as kvakk's own alert, at the ntfy
    priority its sender gives, up to 5: a note may interrupt the owner as
    a critical alert does. A note that does not conform is refused and
    not stored. A machine has a budget of 100 notes in 24 hours, so it
    cannot crowd the phone's replay window. `protocol.md` "Machines and
    notes" is the contract.

21. **Claims.** A kvakk is one alert message as the phone gets it. Whoever
    uses a machine whose pin says `claims = true` can list the kvakks that
    are open, claim one or more of them, and resolve them with a verdict
    (kvakk#57), so that no two take on the same one. Reading the
    alerts of every host and closing them is far more than publishing a
    note, so a pin allows it only when it says so. `protocol.md` "Claims"
    is the contract. What must hold:
    - However close together two ask, exactly one gets a kvakk, and
      the other learns who has it. A claim names one or more kvakks and
      takes all or none, since one event is often many. It lapses 15
      minutes after it was made or last renewed: others may then take
      over, so whoever is gone holds nothing up. A claim that lost a kvakk
      to another never acts on it again, and one resolved stays resolved.
    - Open is every kvakk since the ledger began that is not resolved,
      claimed or not. A message of good news alone (a host that is back, a
      rule that cleared) asks for nothing and is not on the ledger; a
      summary of repeats is. The digest and notes are no alerts
      and cannot be claimed.
    - Such a machine can also read every message kvakk has made, resolved
      alerts, digests and all machines' notes included and from before it was
      pinned, and every resolution (kvakk#74), so that nobody needs a login on
      the receiver to learn what came before an alert, or to act on a note or a
      digest. Whoever asks again and again learns of each once and misses none,
      though the clock is set back, and is told when a restored store or
      ledger makes that impossible. Each message says as data what it is about
      (kvakk#73).
    - Nothing here silences, delays or changes an alert, its dedup or its
      priority. Claims depend on the store and the store on no claim: they
      have a journal, a thread and limits of their own, nothing kvakk
      decides about a post reads them, and when they fail kvakk alerts as
      before. A machine that reads its answers slowly takes no connection
      or place of another's. What is left
      shared is the machine kvakk runs on, its process
      and its log, and the tailnet listener until it knows that a request is
      an allowed one for these paths.
    - Resolving takes a kvakk off the open list and nothing more. A machine
      allowed to claim is trusted with that: one that is compromised, or
      whose user is talked into it by text in an alert, can read all that and
      resolve what it likes. The phone has every alert all the same, and each resolution is
      stored for good with its machine, when it was, the verdict and what
      was said. The owner reads them on such a machine, or on the receiver
      with `kvakk --verdicts` (`delivery.md`, "Verdicts").
    - Commands on the machine do all of this (`protocol.md`, "The claim
      commands"), for a person at a terminal and for a script. A claim whose
      answer was lost can still be used, what someone wrote about an alert is
      never lost with it, no command picks a claim for
      whoever runs it, since they may share an account, and a shortened
      name never stands for another alert than the one it was read off.

The watcher (point 9) needs no change: it stays a pinned server
(`[[host]]` with its token and `defender = false`) posting to the public
URL, and new receiver health problems reach it through the answer it
already reads.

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

- Other Linux sources (auditd, sshd, the journal): not specified.

## Decisions

Besides those recorded at their points above:

- **Mail**: the watcher sends through the `bifrost-smtp` crate to a
  configured SMTP relay (implicit TLS and a login, for example Gmail with
  an app password), with the login in the watcher's config (see point
  10). Both config loading and mail startup check the relay name with
  the TLS library before connecting. It must fit in 253 bytes and use
  only ASCII letters, digits, hyphens and dots. A DNS name may end in
  one root dot. An IPv4 address is also accepted.
- **Tokens**: the owner issues, replaces and revokes tokens by hand, in
  kvakk's config and on the servers. kvakk has no machinery for it.
