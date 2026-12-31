# kvakk

kvakk receives security alerts from Windows servers and gets them to the
operator's phone within minutes: Microsoft Defender detections, disabled
protection, cleared event logs, suspicious process and file activity,
security settings changes, interactive logons, and servers that go silent.

It is one Linux binary with two roles:

- the **receiver**, an HTTP service behind a TLS-terminating reverse proxy.
  Senders on the Windows servers post events and heartbeats to it. The
  receiver stores accepted posts, classifies their content, and serves
  alerts directly to the official ntfy app. It keeps a daily digest in
  its store, read with `kvakk --history`.
- the **watcher**, run on a second host as `kvakk --watcher`. It posts its
  own heartbeats to the receiver, reads the receiver's health from each
  answer, and mails the operator when the receiver stops answering or
  reports itself unhealthy, and again when it recovers.

Operators deploy a scheduled task on each Windows server; the sender it
runs is the compiled one in [`sender/`](sender/), which replaces the
PowerShell reference sender in [`reporters/windows/`](reporters/windows/).
Its wire contract is in [`reference/protocol.md`](reference/protocol.md).

```
 Windows server (SYSTEM task)          receiver host (public, reverse proxy)
 - event triggers --+                  +- authenticated /v1/ endpoint
 - every 5 min -----+-> HTTPS POST --> |  one token per host
   (events + state)                    +- append-only store
   queue on failure                    +- rules, dedup, dead-man, digest
                                       +-> ntfy subscription --> phone
 watcher host --> heartbeat + health check --> receiver
              --> mail to the operator when the receiver is down
```

Push, not pull: the receiver holds no credential that opens any other host
and needs no outbound credential. Taking it gives an attacker the alert
stream and the senders' tokens, which only let them post alerts. A stopped
sender, a crashed server and a cut network all look the same to the
receiver: missing heartbeats, which alert.

## What the receiver does

- **Ingest and authentication.** `POST /v1/events`,
  `POST /v1/heartbeat` and `POST /v1/linux` take a JSON envelope (`id`, `host`, `sent`,
  `sender`) and content in a UTF-8 JSON body of at most 1 MiB. Each
  sender request carries a bearer token bound to one configured host name.
  Claiming a different or unknown host causes a refusal and an alert. On
  the tailnet listener a node is identified by its stable ID instead, and
  a new node with a class from tags or the owner's devices is enrolled by
  its first accepted post, which alerts once.
  Requests without a known token get a 401 and count toward the aggregated
  refusal totals in the log and digest (the digest count starts at zero
  whenever kvakk starts); each log line also names the
  listener, the forwarded addresses, the authorization scheme and the
  latest requests. Unknown fields are stored
  and otherwise ignored, so newer senders can add fields.
- **Append-only store.** Accepted posts and alerting refusals go through
  the append-only store in `data/store`. kvakk syncs new records to disk
  before acknowledging storage or publishing alerts. Exact retries reuse
  the stored outcome. Records are framed with CRCs. At startup kvakk
  truncates an incomplete final frame, refuses other damage, replays
  the intact records and writes the last one to disk once more, since a
  failed sync can leave it readable but not stored. A single writer lock
  (`data/kvakk.lock`) keeps a second instance out.
- **Rules.** Each event gets a kind and a disposition: alert at critical,
  alert at warning, notify (logons, below both), count in the digest, or
  store only. Covered sources:
  - Defender detections (1006, 1015, 1116 to 1119) and protection
    disabled (5001, 5010, 5012) are critical. An attack surface reduction
    block (1121) is a warning, but counts in the digest where a host's
    `known_lsass_access` lists the program and user that tried to open
    LSASS, if need be only with one command line or soon after a boot.
  - Log cleared (Security 1102, System 104) is always critical.
  - Sysmon and service events: a shell or `MSBuild.exe` started by IIS's
    `w3wp.exe`, `MSBuild.exe` started at all, `*.sorry` files, and one
    process writing many files or ransom notes within minutes are
    critical. A SQL Server
    stop is a warning, unless a restart of the host explains it and the
    service is back after the boot. A service change the sender cannot distinguish
    from a SQL Server stop is critical. Known processes configured for a
    host are counted in the digest.
  - Security settings: Defender 5007 is critical when it adds an exclusion
    or weakens a setting, or when the change cannot be read. Other changes
    warn, with known strengthenings and routine Defender housekeeping
    counted in the digest and a
    Defender platform update named there by version. Defender
    5013 and Security 4719 are critical, except a 4719 that only adds
    auditing, which the digest lists. Windows Firewall setting and rule
    changes, a reset and the deletion of all rules are warnings, with
    exceptions for network changes, for rules a program puts back as they
    were, and for routine service, updater,
    Office, app package and IPBan rule activity. The protocol describes which changes count in the digest
    or are stored only.
  - Interactive logons (4624 types 2, 10, 11) and session reconnects (4778)
    notify. Built-in Windows identities (by SID) and configured exclusions
    are stored only. Per-host staff logons count in the digest, and so do
    an account's RDP logons from an address a host's `known_logon` lists
    for it, its reconnects that Windows' own unlock record shows came from
    there, and the logons a program asks Windows for
    itself where a host's `known_program_logon` lists that account,
    program and caller.
    Two matching linked tokens for one logon notify or count once.
  - Linux (`POST /v1/linux`): ZFS faults from a ZED hook and SMART
    failures from a smartd hook are critical, other SMART fail types warn,
    and finished scrubs and resilvers count in the digest.
- **Heartbeat state rules.** Alert when real-time protection or behaviour
  monitoring is off, Tamper Protection is off on a host that requires it,
  signatures are older than the configured age (3 days by default),
  active threats are above zero, or the sender's queue held posts at two
  current heartbeats running; a queue back at zero by the next current
  heartbeat counts in the digest. On a
  Linux host, when a ZFS pool is not `ONLINE` or a pool or filesystem
  reaches or exceeds a `[storage]` threshold, once per level, until it clears,
  or when a pool or watched filesystem could not be read.
  A state that stays the same pages once, when it begins, and again only
  after it has cleared; in between the digest carries it.
- **Dedup.** One alert per host, event ID and threat within a configured
  window (one hour by default). A storm becomes one alert plus a summary,
  which says how many more came and when the last did. Only a critical alert's
  summary makes a sound; after a warning's, the next one alerts again.
  Logons classified for notification are sent individually, but for
  repeated logons by one program, such as a service checking a password.
- **Dead-man.** A host alerts after going without a fresh heartbeat for
  the configured threshold (15 minutes by default). The next fresh
  heartbeat sends a "back" message.
- **Clients.** A host configured as a client (a laptop, often off) pages
  only on critical alerts; its warnings and notices are counted in the
  digest. Instead of the dead-man it warns once after a long absence (14
  days by default), and the next fresh heartbeat says "back".
- **Daily digest.** At the configured slot (06:00 UTC by default), each
  host's entry shows its last fresh heartbeat, current state and counts of
  new alerting or counted events received in the preceding 24 hours. A
  healthy host that is still sending heartbeats and has nothing to report
  shows "all quiet". The digest is stored and printed by `kvakk --history`,
  never pushed to the phone.
- **Delivery.** kvakk serves the part of ntfy's subscription API the
  official ntfy app uses (`/alerts/json`, `/alerts/ws`, `/alerts/auth`) on
  one topic, `alerts`, behind a read-only token. Retained messages are
  replayed to a reconnecting app. See
  [`reference/delivery.md`](reference/delivery.md).
- **Receiver health.** The watcher reads the receiver's health in each
  successful heartbeat response.

## What the watcher does

- **Probe.** Posts a heartbeat to the receiver as its own configured host,
  every two minutes while the receiver is healthy and every 30 seconds
  while it is not. The receiver's dead-man therefore covers the watcher
  host like any server.
- **Judge.** Decides from the answers (or their absence) when an incident
  opens and closes.
- **Mail.** Sends one mail when an incident opens and one when it closes,
  and in between when an alert the phone should have by then has not been
  taken (`reference/protocol.md` says how often), over SMTP with
  implicit TLS and a login. Gmail with an app password is one example.
  Mail owed and the open incident survive a restart, unless the disk does
  not take them: the watcher then goes on from memory and mails that. Mail
  failures are reported in the watcher's heartbeats, so the receiver alerts
  on them through the phone.

The watcher serves nothing, receives no posts and keeps no store. Its
clock must be within two minutes of the receiver's, or its heartbeats are
never fresh.

## Building

kvakk runs only on Linux (Rust edition 2024, Rust 1.97 or later).

```
cargo build --release
```

The watcher's mail (through `bifrost-smtp`) and its HTTPS client both use
`straumr-tls`, which is pure Rust, with the system's root certificates.
Nothing is compiled from C, and building needs no OpenSSL.

## Configuration

Both roles read a `config.toml` at their root. A file with a top-level
`[watcher]` table is a watcher config; anything else is a receiver config.
Each role refuses unknown fields and refuses a config of the other role.
The config holds secrets; kvakk never prints a value from it, and reports
parse errors by position only. Each process reads its config at startup.
Changes take effect on restart.

Tokens are at least 32 random bytes, written as at least 64 hex digits or
at least 43 unpadded base64url characters. They are issued, replaced and
revoked by hand in the config and on the client; kvakk has no machinery for
it. The receiver requires distinct tokens. A token made entirely of hex
digits is interpreted as hex and needs at least 64 digits.

Receiver config, in the working directory:

```toml
[[host]]
name = "server-01"          # a DNS label: 1 to 63 ASCII letters, digits, hyphens
token = "<64+ hex digits or 43+ base64url chars>"
# defender = true           # default; false for a host without Defender
# tamper = false            # this host need not have Tamper Protection
# class = "server"          # default; "client" counts warnings, absence after days
# staff = ["DOMAIN\\user"]  # logons counted in the digest, never notified
# ipban = 'C:\Program Files\IPBan\DigitalRuby.IPBan.exe'
# Enable per-host IPBan handling with the exact path the firewall logs.
# Block-list rewrites count in the digest. Other IPBan rules warn on a new
# property hash and are stored only when that hash has already been seen.

# A process known to run on this host: a Sysmon 1 matching all four is
# counted in the digest. Repeat the table for more.
# [[host.known_process]]
# parent_name = "w3wp.exe"  # ParentImage's file name, any directory, any case
# user = 'IIS APPPOOL\App'  # these three byte for byte
# image = 'C:\Windows\System32\cmd.exe'
# command_line = '"cmd.exe" /c NET SHARE App'

# An account's RDP logons and reconnects on this host from its usual address
# are counted in the digest; from anywhere else they notify. Read "Known
# logons" in reference/protocol.md first. Repeat the table for another account
# or for another address of the same one. A new entry replaces no other: remove
# a workstation's entry before another machine can get its address.
# [[host.known_logon]]
# account = 'DOMAIN\admin'   # as Windows writes it; the computer name if local
# source = "192.0.2.10"      # one address only that workstation holds

# A program that logs an account on by itself on this host, such as a backup
# service checking its password (type 2, or 11 if cached; logon process
# Advapi), is counted in the digest if all three match; any other logon is
# judged as without this.
# Read "Known program logons" in reference/protocol.md first. Repeat the
# table for more.
# [[host.known_program_logon]]
# account = 'SERVER-01\Administrator'            # TargetDomainName\TargetUserName
# program = 'C:\Program Files\Agent\service.exe' # ProcessName, whole, byte for byte
# caller = 'WORKGROUP\SERVER-01$'                # SubjectDomainName\SubjectUserName

# A program Defender's LSASS rule keeps blocking on this host, such as a
# backup or security service, is counted in the digest if both match; any other
# block is judged as without this. Read "Attack surface reduction blocks" in
# reference/protocol.md first. Repeat the table for more.
# [[host.known_lsass_access]]
# program = 'C:\Program Files\Agent\service.exe' # both as the alert shows them,
# user = 'NT AUTHORITY\SYSTEM'                   # byte for byte
# These two narrow an entry further. One for svchost.exe must have both.
# command_line = 'C:\Windows\system32\svchost.exe -k Group -p -s Service' # the
#                           # event's "Target Commandline", whole, byte for byte
# after_boot_minutes = 5    # 1 to 15: only that soon after a boot

[[host]]
name = "watcher-01"
token = "<another token>"
defender = false

# A host on the tailnet: posts to the tailnet listener with no token,
# identified by its node's stable ID. A token as well keeps the public
# endpoint as its fallback. Needs the [tailnet] table.
# [[host]]
# name = "nas"
# node = "<the node's stable ID>"
# defender = false

# A machine that posts notes, on a tailnet node of its own. Requires
# [tailnet]. [[agent]] is this table's older name and still works.
# [[machine]]
# name = "ops"
# node = "<its node's stable ID>"
# claims = true   # may also claim and resolve open alerts, and read all messages; default false

[ntfy]
token = "<the phone's read-only token>"

[logins]
exclude = ["DOMAIN\\svc-account"]   # logons stored only, on every host

# [timing]                       # all optional, defaults shown
# digest_at = "06:00"             # daily digest slot, HH:MM UTC
# dedup_window_minutes = 60       # 1 to 1440
# silent_after_minutes = 15       # 12 to 1440
# signatures_stale_days = 3       # 1 to 365
# gap_grace_minutes = 10          # 0 (page at once) to below silent_after_minutes
# absent_after_days = 14          # 1 to 365; a client's long absence

# [outbox]                       # the phone's replay; optional, defaults shown
# retain_days = 7                 # 1 to 90
# cap = 10000                     # messages, 1000 to 50000; bounds its memory

# [storage]                      # Linux fill thresholds; optional, defaults shown
# warn_percent = 80               # 1 to 100, below critical_percent
# critical_percent = 90           # 1 to 100

# [tailnet]                      # the tailnet listener; optional
# listen = "100.64.0.1:8443"      # this host's own tailnet address and a port
# socket = "/var/run/tailscale/tailscaled.sock"   # the default
# owner = "operator@example.org"  # whose untagged devices take a class by OS
# forget = []                     # stable IDs of retired nodes
#
# [tailnet.classes]              # tags that enroll a node at a class
# "tag:kvakk-server" = "server"
# "tag:kvakk-client" = "client"
#
# [tailnet.owner_classes]        # the owner's untagged devices, by OS
# windows = "client"
```

Watcher config, at `~/.local/share/kvakk/config.toml`:

```toml
[watcher]
url = "https://kvakk.example.org/v1/"
host = "watcher-01"
token = "<the watcher host's token, as in the receiver's config>"

[mail]
server = "smtp.gmail.com"
user = "sender@example.org"      # also the SMTP login
password = "<app password>"
to = "operator@example.org"
```

What every field means for alerting is in
[`reference/requirements.md`](reference/requirements.md) and
[`reference/protocol.md`](reference/protocol.md).

From a source checkout, edit the example `HOSTS` roster in
[`scripts/make-config.py`](scripts/make-config.py) and run the script with
Python 3 to generate the receiver's `config.toml` and private token files
under `.secrets/`. For Gmail, save the app password in
`.secrets/gmail-app-password` and run:

```sh
python3 scripts/make-watcher-config.py https://kvakk.example.org/v1/ watcher-01 sender@example.org operator@example.org
```

Use the same watcher host name as in the receiver roster. The script
uses that host's token file and writes `watcher-config.toml` and
`kvakk.service` under `.secrets/`. Install the generated config and unit
at the paths in the watcher runbook below. The source checkout has the
setup scripts and full reference. The crate package includes the
delivery reference.

## Running

### Receiver

```
PORT=8080 kvakk
```

- Listens on `127.0.0.1` and `::1` at `$PORT` (required). A reverse proxy
  terminates TLS and forwards every path, so every path kvakk serves is
  public: the `/v1/` sender API and the `/alerts/` ntfy subscription.
- With `[tailnet]`, also listens on the host's tailnet address, plain HTTP,
  for host posts, notes and claims, binding once the address is up (health reports
  it unbound meanwhile). It asks the host's own `tailscaled` who each peer
  is over its local API socket, so kvakk's user needs read access to that
  socket and must not be a Tailscale operator. A node with no host or machine pin
  is enrolled under its tailnet name by its first accepted post if its
  tags or owner give it a class, and refused with an alert otherwise.
  Automatic enrollment sends a one-time priority-4 new-host alert,
  including for clients.
- Runtime data lives in `./data` under the working directory.
- Stops cleanly on SIGTERM or when `~/.restart-requested` appears.
- `kvakk --status` prints what only kvakk can tell: the config on disk and
  whether the writer lock is held. It prints no secret.
- `kvakk --history [SINCE]` prints every message the store renders, as
  ntfy JSON lines, from `SINCE` (Unix seconds) or from the start, beyond
  what the phone's replay keeps. Run it in the same directory as the
  receiver's user; it needs no token and never writes to the store
  (`reference/delivery.md`, "Retained history").
- `kvakk --hosts` prints the hosts the store watches and the tailnet
  nodes it has bound, as one JSON document: each host's key, node,
  class, watch state and last fresh heartbeat. Run it the same way
  (`reference/delivery.md`, "Watched hosts").
- `kvakk --check [CONFIG]` says whether the names and pins of a config fit
  that store, so that a changed config does not keep kvakk from starting: a
  tailnet node keeps its earlier names. It warns when a pin takes a name from
  another node and the host will start afresh. Run it before the restart
  (`reference/delivery.md`, "Checking a config against the store").
- `kvakk --verdicts [SINCE] [--json]` prints how the claimed alerts were
  resolved, by whom and with what words. Run it the same way
  (`reference/delivery.md`, "Verdicts").

A `[[machine]]` pin allows only `POST /v1/note`, unless it says `claims = true`
([Claims](reference/protocol.md#claims)). From that node, run
`kvakk note --to http://HOST:PORT "Investigation started"` using the
receiver's tailnet address. Check `kvakk --hosts` before adding a pin.
A node already reporting as a host cannot also be pinned as a machine. See
[Machines and notes](reference/protocol.md#machines-and-notes) for the
binding rules, delivery budget and retry command.

With `claims = true` whoever uses the machine can also share out the open
alerts, so that no two take on the same one:

```sh
export KVAKK_TO=http://HOST:PORT    # the receiver's tailnet listener
kvakk open                          # what is open, and who is on it
kvakk claim 0f3a9c51d27b            # take it on for 15 minutes; shows the claim's name
kvakk renew k7m2qx                  # 15 minutes from now
kvakk resolve k7m2qx fixed "Removed the task and changed the password"
```

`kvakk history` prints what kvakk has told so far, the daily digest and every
machine's notes too, and `kvakk verdicts` how alerts were resolved, without a login on
the receiver.
`kvakk release` gives a claim up, `kvakk claims` lists those made here, and `kvakk
retry` sends again what got no answer. `kvakk --help` lists them all and each explains
itself with `--help`. [Sharing out the alerts](docs/claims.md) is the guide, and
[The claim commands](reference/protocol.md#the-claim-commands) has the exact
rules.

For a laptop you are deploying yourself, pin it before enabling its
sender. Add a `[[host]]` to the receiver's `config.toml` with the laptop's
Tailscale stable node ID (`node`), the sender's configured host name
(`name`), `class = "client"`, and the appropriate Defender settings.
Restart the receiver with that config and verify the name, stable ID
and class with `kvakk --hosts`, then enable the sender. The pin creates
the binding ahead of the first post, so no new-host alert is generated.
A tag that maps to a different class can still warn, and normal alert
rules still apply. A pin added after enrollment cannot retract the
recorded alert.

For a managed deployment, give the receiver a fixed working directory,
preserve `config.toml` and `data/` across releases, and configure the
supervisor to restart it on failure.

To read alerts, add a subscription in the ntfy app to
`https://<receiver domain>/alerts`, with any user name and the ntfy token
as the password.

### Watcher

```
mkdir -p ~/.local/share/kvakk/data
chmod 700 ~/.local/share/kvakk
"$EDITOR" ~/.local/share/kvakk/config.toml
chmod 600 ~/.local/share/kvakk/config.toml
kvakk --watcher
```

The watcher root is fixed at `$HOME/.local/share/kvakk`. To use the
built-in deploy hook, reserve `kvakk.service` as a systemd user unit with
`Type=notify` in the watcher account. kvakk reports ready before its first
probe, so it starts while the receiver is down. The full unit, fixed
paths and startup steps are in [the watcher runbook](src/watcher.rs).

- `kvakk --status --watcher` prints the watcher's lock, open incident and
  owed mail, without touching the network.
- `kvakk deploy` restarts the watcher's user unit (`kvakk.service`) if this
  account has a valid watcher config and the loaded `Type=notify` unit is
  `active`, `reloading` or `failed`. An account without a watcher config
  gets a successful no-op. Run the post-install hook as the service account.

## The sender contract

The sender is a SYSTEM scheduled task on each Windows server. The
compiled sender, `sender/` (`kvakk-sender.exe`, released on its own
`sender-v<version>` tags with its SHA-256), replaces the PowerShell
reference sender `reporters/windows/kvakk-sender.ps1` (PowerShell 7
only); both use the event trigger query and the example config in
`reporters/windows/` and the same state folder. Installing and updating
either is the operator's own tooling. One suite tests both in `brokkr
check`: the PowerShell sender under the PowerShell at
`/opt/microsoft/powershell/7/pwsh`, which must be a release of a line
`reporters/windows/powershell-lines.psd1` accepts, with PSScriptAnalyzer
1.25.0, and fails without them; a static check keeps it to the oldest
accepted line, the one the servers run. The compiled sender's Windows
code is linted from Linux and built and tested on Windows in CI.
[`reference/protocol.md`](reference/protocol.md)
is the full contract. For a change of sender, follow the
[cutover and rollback procedure](reference/requirements.md#switching-windows-senders).
In short, a sender

- posts to one fixed `https://<receiver domain>/v1/` base over TLS 1.2 or
  1.3, verifying the certificate against the system store, with a bearer
  token bound to its host name and a JSON body of at most 512 KiB;
- sends `events` (up to 500 Windows events per post, each with channel,
  provider, ID, record ID, UTC time, level, raw fields as defined in the
  contract, and the rendered message when available) on event triggers and
  on every periodic run. The receiver flags batches over 500 as a content
  problem and still examines their entries;
- sends a `heartbeat` every 5 minutes with its queue length. It includes
  Defender state (real-time protection, behaviour monitoring, Tamper Protection,
  signature time, active threats) on hosts configured with Defender;
- reads events with per-channel record-ID cursors, queues posts that fail
  and resends them in order. Acknowledged posts leave the queue, and
  kvakk's own refusals can require splitting a batch or keeping a post in
  the rejected folder. Delivery is at least once for queued posts, and
  kvakk absorbs exact post retries and duplicate events.

The `/v1/` prefix keeps its meaning; an incompatible contract gets a new
prefix.

A Linux host reports through the reference reporter in `reporters/linux/`
(Python 3.11 or later, standard library only): a ZED hook
(`zed.d/all-kvakk.sh`), a smartd hook (`kvakk-smartd`, with
`-m <nomailer> -M exec`), and a heartbeat every 5 minutes from
`kvakk-linux-heartbeat.timer` carrying the host's ZFS pools and the
filesystems listed in its config. The module's docstring gives the config
and what each piece needs. A token host or pinned Linux node uses
`defender = false` in kvakk's config. For tailnet posting, set
`tailnet = true` and an HTTP base URL for the tailnet listener. Set
`host` for a pin or omit it for automatic naming and enrollment.
Its tests run in `brokkr check` against a test
receiver, and `scripts/session.py local` runs the hooks against kvakk
itself.

## Compatibility

The store, its stored codes and the wire contract are kept compatible
across releases: codes are appended and never renumbered, and a record's
encoding changes only in a way old records still decode.

## License

MIT. See [LICENSE](LICENSE).
