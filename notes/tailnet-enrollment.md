# Tailnet enrollment

A plan, not built. kvakk accepts reporters on a Tailscale tailnet, knows
who they are from the tailnet itself instead of from a token, and judges
each by a class. Getting reporters onto machines is out of scope: that is
the operator's deployment, not kvakk's.

## Scope

kvakk's repo holds the receiver, the watcher and the reference reporters
(the Windows sender, the Linux hooks), each tested against the receiver it
talks to. Install scripts, update channels, scheduled tasks that fetch or
upgrade software, and which machine runs which version belong to the
operator's own tooling.

The receiver only receives. It never serves anything another machine
executes: no manifests, no downloads, no desired state. A compromised
receiver must not become a way onto the machines that report to it.

## Identity

- kvakk listens on the host's tailnet address in addition to the public
  listener, and asks the host's own tailscaled who sent each post (WhoIs
  over the local API socket): node name, tags, owning user, OS.
- No embedded Tailscale node (tsnet is Go; kvakk is Rust). The host runs
  tailscaled; the service user needs read access to its socket.
- WhoIs runs on every post, uncached. A tag change takes effect on the
  next post.
- The post's `host` field stays and is checked against the identity (via
  the rename map, if any). A mismatch is rejected and alerts, as a token
  used for the wrong host is today.
- Tokens become optional. The public endpoint stays for hosts that have
  one, as a fallback when a host's Tailscale is broken.

## Classes

The class comes from config first, then from tags:

1. **Pinned hosts.** A `[hosts.*]` entry fixes the host's class whatever
   its tags say. A tag that disagrees alerts. This is how servers are
   protected from silently dropping out.
2. **Tags.** A configured map from tailnet tag to class. Tag names are the
   operator's choice; kvakk suggests defaults.
3. **Owner's untagged devices.** In Tailscale a tag replaces the owner,
   so an operator's personal devices often can't carry one. A configured
   owner login plus a class per OS covers them.

A device matching none of these is rejected and alerts.

Sketch:

```toml
[tailnet]
listen = "100.64.0.1:8443"
socket = "/var/run/tailscale/tailscaled.sock"   # default
owner = "user@example.com"

[tailnet.classes]
"tag:kvakk-server" = "server"
"tag:kvakk-client" = "client"
"tag:kvakk-linux"  = "linux"

[tailnet.owner_classes]
windows = "client"
linux = "linux"

[hosts.db]
class = "server"
token = "..."        # optional
```

## Enrollment and class changes

- A new identity with a class alerts once ("new host, class") and is
  accepted from then on. No config edit.
- A known host whose class drops (server to client, or to none) alerts.
  A class going up goes in the digest.
- A known host keeps being watched by its last class until the operator
  removes it, so losing a tag never silences a host.

## Class rules

| Class | Events | Silence |
|---|---|---|
| server | Full rule set, as today | Heartbeat expected; dead-man alert after the configured gap |
| client | Alert: detections and actions, protection or Tamper Protection off, log cleared, exclusions added, collection gaps. Digest: logons, reconnects, firewall rule churn, Defender bookkeeping | No dead-man alert. "Last seen" per host in the digest; one warning after a long absence (default 14 days, configurable) |
| linux | Storage and system health (below) | Dead-man alert for hosts configured as always-on; otherwise as client |

## Linux events

A new event kind with its own fields, not a mapping onto the Windows
shape (`channel`, `provider`, `id`, `record`). Sources:

- ZFS: a ZED hook for pool faults, device errors, checksum errors, scrub
  results.
- Disks: a smartd `-M exec` hook for SMART failures and warnings.
- Space: a periodic check per pool or filesystem, warning and critical
  thresholds configurable.
- Pool health and fill levels ride the heartbeat as state, as Defender
  state does on Windows.

New stored codes are appended; nothing existing is renumbered.

## Heartbeat additions

Optional reporter version and Tailscale version. The digest lists hosts
whose versions lag the newest seen in the fleet.

## Work slices

Done in order, one agent per slice. Each slice ends at a green
`brokkr check` and a commit; the orchestrator reads the diff against the
spec between slices and passes the next agent what the last one decided.

Rules for the IDs:

- An ID (`TE-n`) is a handle for this note and for conversation only.
- It never goes into a commit message. The message says what changed.
- It never goes into code, code comments, `reference/` or `docs/`. This
  note is transient; nothing durable may point at it.
- IDs are stable: a slice keeps its ID if the order changes, and a new
  slice gets the next unused number. A dropped slice's ID is not reused.

### TE-0: spec

Documents only. Write the whole plan into `reference/protocol.md` and
`reference/requirements.md`: Linux event kind, heartbeat additions,
identity, classes, pinning, enrollment, client rules. Confirm the watcher
needs no change. The owner reviews before any code is written; every
later slice implements the reference, not this note.

### TE-1: Linux event kind

The new kind through the existing token path: contract, envelope, record
(new codes appended), rules, wording. Pool health and fill as heartbeat
state. Optional reporter and Tailscale versions in the heartbeat. No
tailnet work.

### TE-2: Linux reference hooks

ZED hook, smartd exec hook and space check under `reporters/linux/`,
with tests that post to a test receiver. After this a Linux host can be
enrolled with a token.

### TE-3: classes in config

Tag-to-class map, owner classes, `class` on `[hosts.*]`, optional
tokens, and class as a concept in rules, dead-man and digest. Pinned
hosts work with tokens. No tailnet, so classes are testable without one.

### TE-4: client class rules

Which events alert and which go to the digest, "last seen" lines, the
long-absence warning, always-on versus not for Linux, version lag in the
digest.

### TE-5: tailnet listener and WhoIs

A second listener on the tailnet address, a client for tailscaled's local
API over its Unix socket, identity alongside tokens in authentication,
and the `host` field checked against it. The only slice with new I/O.

### TE-6: enrollment and class changes

Known hosts persisted in the journal (new record tags), the one-time
new-host alert, alerts on class drops, watching by last class. Comes
after TE-5 because "new host" only means something once identity no
longer comes from config.

### TE-7: Windows sender into the repo

Brought in from the operator's tooling with every host, domain, company
and person removed, plus tests against the receiver. Starts by proposing
how PowerShell is tested from this repo, for the owner to decide, before
building it.

Each slice keeps `reference/` in step and says what reporters must
change.
