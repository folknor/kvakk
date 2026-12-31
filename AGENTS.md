# kvakk

kvakk receives security alerts from the Windows servers and gets them to the
owner within minutes: Defender detections, disabled protection, cleared
logs, and servers that go silent. The receiver runs on an internet-facing
host behind Caddy, deployed with `deploy` (`~/Programs/deploy`, project
type `rust`); the watcher runs on a second host. The sender is a
scheduled task on each Windows server: the compiled sender in `sender/`,
which replaces the PowerShell reference implementation in
`reporters/windows/`; both share one state folder and one test suite.
Installing and updating either is the owner's operations tooling, not
here.

The repository is public: nothing in it names the owner's hosts, domains,
companies or people. Deployment facts live in the owner's private
operations project.

What the receiver must do is `reference/requirements.md`, and the wire
contract with everything that posts to it is `reference/protocol.md`. Read
them before changing anything. Open findings are in `notes/bugs*.md` and
`notes/hygiene.md`.

kvakk is deployed, so there is a live store, a watcher state and senders
to stay compatible with. Stored codes (kinds, problems, findings, key and
record tags) are appended, never renumbered or reused; a record's
encoding changes only in a way old records still decode, or with a
migration, or with the owner's explicit decision to start a fresh store.
The wire contract changes only in step with the sender: say what the
sender must do in the text the owner forwards. Keep `reference/` in step
with every change.

## Layout

```
src/
  main.rs, config.rs, data.rs, status.rs, deploy.rs   # startup, config, data dir, --status, kvakk deploy
  history.rs                                         # stored publications for kvakk --history
  hosts.rs, roster.rs                                # kvakk --hosts, and the watch and bindings fold it shares
  check.rs                                           # kvakk --check: a config's names and pins against the store
  server.rs, conn.rs, shutdown.rs                    # HTTP listener, a connection's permits, stopping
  exchange.rs                                        # one connection's request and answer, driven by straumr-server
  log.rs                                             # the daemon's one stderr owner
  contract.rs                                        # API constants and response types
  wire.rs                                            # wire values the compiled sender shares, by path
  auth.rs, ingest.rs, json.rs, content.rs            # ingress: token, path, body, envelope
  body.rs                                            # a stored post's body, parsed once for all who read it
  tailnet.rs                                         # WhoIs of tailnet peers over tailscaled's socket
  note.rs                                            # a pinned machine's note: its body, bounds and budget
  client.rs                                          # what the commands that ask a receiver share
  send.rs                                            # kvakk note: posts a note from a pinned machine
  commands.rs, commands/                             # kvakk open, claim, resolve and the rest, and what they keep
  identity.rs                                        # tailnet node classes, bindings and names
  journal.rs, record.rs, ledger.rs, time.rs          # store and the one commit path
  claims.rs, claims/                                 # who has which alert: a journal, thread and HTTP paths of its own, and kvakk --verdicts, and what machines read of the past
  rules.rs, logins.rs, sysmon.rs, settings.rs        # classification and severity
  firewall.rs                                        # reported firewall rules and their changes
  sqlstop.rs                                         # SQL Server stops around a boot
  rules/loss.rs                                      # where a host's history has a hole, for sqlstop.rs and firewall.rs
  rules/tail.rs                                      # which collection gaps an unclean stop explains
  unlocks.rs                                         # which session reconnects a known logon quiets
  asr.rs                                             # attack surface reduction blocks and known LSASS accesses
  site.rs                                            # per-host logon, known process, LSASS and IPBan rules
  linux.rs, storage.rs                               # Linux events, pool and filesystem state
  timing.rs                                          # configurable timings and their bounds
  numbers.rs                                         # parsing Windows numeric spellings
  defect.rs                                          # malformed-threat wording
  entropy.rs                                         # random identifiers from the kernel
  dedup.rs, deadman.rs, digest.rs                    # timeline decisions
  lag.rs                                             # heartbeat versions and the digest's lag
  text.rs                                            # every word the owner reads
  publish.rs, subscribe.rs                           # ntfy delivery to the phone
  watcher.rs, watcher/                               # the watcher: probe, judge, state, mail, tuning
reporters/linux/                                     # the reference Linux reporter: ZED and smartd hooks, heartbeat
reporters/windows/                                   # the PowerShell Windows sender (pwsh 7), trigger query, both senders' tests
sender/                                              # the compiled Windows sender (kvakk-sender.exe), never published
tools/wmi-bindgen/                                   # generates sender/src/wmi/bindings.rs (brokkr run wmi-bindgen)
.github/workflows/windows.yml                        # the compiled sender on Windows: build, hash, tests, end to end, release
```

The workspace's default member is the receiver alone, so `deploy`'s plain
build at the root builds only it; `brokkr check` names every member. The
compiled sender's Windows code is linted here by the `windows-msvc` lint
sweep and built and tested on Windows only in CI.

## Build & run

Dev tooling goes through [brokkr](brokkr.toml) (shared tooling; wraps cargo):

```bash
brokkr fmt        # then brokkr check, before every commit
brokkr check      # gremlins + clippy + tests
brokkr test <name>
brokkr run
```

`brokkr check` and `brokkr test` need a nightly toolchain: the test lanes
pass libtest unstable options, and the install feature check runs Cargo's
package-mode feature unification.

Rust edition 2024. Strict lints, as in the owner's other tools: see
`[workspace.lints]` in Cargo.toml. Every deny stays a deny.

The actual testing of kvakk, on real hosts with a real receiver, senders and
tailnet, happens outside this project. Work here is done when it is committed
with `brokkr check` green. That it has not run for real is the normal state:
do not report it as a caveat or a gap in reports or commit messages. A ticket
whose change is to be tested for real stays open after the commit, with a
comment that says what to test: the open tickets are the list of that.

## Running under deploy

The deploy.toml entry wants `config_files = ["config.toml"]`,
`local_dirs = ["data"]` and `status_command = "./.deploy-bin/kvakk --status"`.

- Listens on both 127.0.0.1 and ::1 at `$PORT` (required); Caddy terminates
  TLS and forwards every path, so every path kvakk serves is public.
  With a `[tailnet]` table it also listens, plain HTTP, on the host's
  tailnet address for hosts and pinned machines, and reads tailscaled's local API
  socket, so kvakk's user needs read access to it.
- Shuts down cleanly when `~/.restart-requested` appears or on SIGTERM.
- Runtime data lives in `./data` (a `local_dirs` entry), never elsewhere in
  `current/`. `data/kvakk.lock` is held by the one running instance and is
  never removed.
- Secrets (sender tokens, the ntfy subscriber's) are in
  `./config.toml`, a `config_files` entry, never in the repo.

## Invariants

- The receiver host holds no credential that opens any other host, and
  kvakk there needs no outbound credential at all. The watcher holds only
  its own sender token for posting to the receiver and its SMTP login.
- Tokens are issued, replaced and revoked by the owner by hand, in the
  config. kvakk has no machinery for it.
- Every post is authenticated, by a token on the public listener or by
  tailscaled's WhoIs of a node on the tailnet listener, and each is bound
  to one host name. A post for another host is rejected and itself
  alerts. An unknown host behind a token is an alert, never a new host. A
  tailnet node becomes a new host only by its stable ID, with a class
  from the owner's pin, tags or devices, under a name with no past, and
  that enrollment alerts once; a name never attaches a node.
- A note is the one post bound to no host: it comes only from
  the tailnet node a `[[machine]]` pins by stable ID, and only on `POST
  note`. It is stored before it is published, and one that does not
  conform is refused unstored.
- A pinned machine may post notes and nothing else, unless its pin says
  `claims = true`: it may then also list, claim and resolve open alerts, and
  read every message and verdict kvakk has stored.
- kvakk knows which machine is allowed what, never who uses it: nothing in
  it depends on, or speaks of, that being a person or a program.
- Claims never touch an alert. They read the store's synced frames and have
  a journal, a thread and limits of their own; nothing that decides, stores
  or publishes an alert reads a claim or waits for one, a claims
  request holds nothing a post waits for once it is known as one, and no error or
  panic of theirs stops kvakk. At most one claim holds a kvakk, decided and synced
  by that one thread.
- The messages a stored frame makes (ids, order, which alerts each holds)
  never change: claims name them. A new grouping is for later frames only.
- Every accepted post is stored append-only before anything acts on it.
- The only other API reachable from outside is the ntfy subscription the
  owner's phone reads, behind its own read-only token. Claims, and what
  machines read, are on the tailnet listener only.

## Rules

### General rules

- Don't use gremlins! Em-dash, en-dash, strange quotes, whatever - they're all verboten.
- Don't remind the user of the rules. They wrote them, so they know them.
- The user can exempt you from any rule at any time.

### PowerShell rules

- PowerShell 7 only, never Windows PowerShell 5.1. The servers run the 7.6
  LTS line, the scheduled task's action is `pwsh.exe` 7, and every script
  starts with `#Requires -Version 7`. Never write for, test under or fall
  back to `powershell.exe`.

### Bash rules

- Never read or write from `/tmp`. All data lives in the project.
- Never run raw `cargo`, `curl`, `pkill`. Use `brokkr`.

## Document folders

The standing layout, across every project. Three live folders plus one retired,
split by durability first, subject second.

| Folder | Contents | Rule |
|---|---|---|
| `reference/` | Durable in-repo reference for anyone working on or with the code - how the thing is built and why: `architecture.md`, `technical-implementation-spec.md`, `performance.md` (the durable record of measured numbers over time), invariants, protocol contracts | Citable from source as a source of truth. What it says must be true. |
| `docs/` | Durable in-repo documentation of how the thing is used - guides, CLI reference, the consumer-facing API surface. Sometimes exposed as a hand-edited VitePress gh-pages site | Same must-be-true rule. |
| `notes/` | Transient - work items (`todo.md`), future plans, hypotheticals, bug reports, research, analysis. Things that will die | No truth guarantee. Nothing durable cites it. |
| `plans/` | Retired | Plan documents are transient: they go in `notes/`. |

`reference/` and `docs/` are both durable and both binding. The difference is
subject, not audience: `reference/` covers how the thing is built and why - what
you need in order to change it safely - while `docs/` covers how it is used. A
developer or library consumer reads both. Where a project publishes a site,
`docs/` is what gets published; the folder means the same thing either way.
`notes/` is neither durable nor binding, which is the whole point of keeping it
separate: a document that may be wrong must not sit where a document that must
be right is expected.

The dependency direction is therefore one-way. `notes/` may cite `docs/` and
`reference/`; nothing durable may cite `notes/` - not a code comment, not
`docs/`, not `reference/`. A code comment must carry its full context, because
it outlives the note.

**Root-level convention files are exempt.** `AGENTS.md`, `CLAUDE.md`,
`README.md`, `LICENSE`, `CHANGELOG.md` and their kin are found by tooling and by
convention at the repository root, and stay there. These folders govern
documents we chose where to put, not files whose location is dictated.

In `notes/`, `docs/` and `reference/` alike, avoid citing source line numbers -
they drift fast.
