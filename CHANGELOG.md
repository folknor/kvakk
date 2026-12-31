# Changelog

All notable changes to kvakk are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and kvakk uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `kvakk --check [CONFIG]`, run in the receiver's directory, says whether the
  names and pins of a config fit the store. A host without `node` cannot have a
  name a tailnet node owns, an earlier one or a forgotten node's included,
  and until now only the failing start told. `scripts/rename-host.py` runs it
  where the store is, and says so where it is not. Both warn when a pin
  gives another node's name to a new owner, starting that host afresh.

- The receiver logs each live stream's id and the last publication position
  handed on whenever that position advances.

- `[[host.known_logon]]` with `account` and `source`: that account's RDP
  logons and session reconnects on that host from that address are counted
  in the digest instead of notifying (kvakk#51). A reconnect is counted
  only when a 4624 of type 7 beside it shows the address too, since a
  4778's own is the client's word, and a type 7 of a listed account from
  anywhere else notifies by itself. An account with several addresses has
  an entry for each. New kinds 47 to 49 and record tag 28;
  an older kvakk cannot read a store holding them.
- `[[host.known_program_logon]]` with `account`, `program` and `caller`:
  the logons of kind 50 (below) that program asks Windows for on that
  host, for that account and run as that caller, are counted in the digest
  instead of notifying (kvakk#55). Read "Known program logons" in
  `reference/protocol.md` before adding one. It uses kind 47 and record
  tag 28 above and adds no stored code of its own. A kvakk without it
  refuses the config table, so remove the table before going back to one.
  No sender change.
- `[[host.known_lsass_access]]` with `program` and `user`: blocks of that
  program by the attack surface reduction rule that guards LSASS are
  counted in the digest on that host instead of warning (kvakk#56). The
  same program blocked by another rule, opening something else or run as
  another user is judged as without the entry. Read "Attack surface reduction blocks" in
  `reference/protocol.md` before adding one. New kind 51 and digest record
  tag 29; an older kvakk cannot read a store holding either. It refuses the
  config table too: to go back to one while the store holds neither,
  remove the table first. No sender change.
- Two firewall changes are counted in the digest instead of warning, judged
  by what kvakk stored of the host's rules: an inbound allow rule that is
  only disabled or deleted (kvakk#63), and a rule that a program running as
  SYSTEM deletes and puts back unchanged within 10 minutes, as installers do
  and services when they start (kvakk#53). A rule kvakk has not seen reported
  yet warns as before. New kinds 52 and 53; an older kvakk cannot read a
  store holding them. No sender change.
- A product that replaces its own firewall rules as it updates no longer
  warns for the rules kvakk knows (kvakk#75): the delete of an outbound allow
  rule is counted in the digest when the same program, as SYSTEM, puts the
  rule back within 10 minutes. On a server the delete waits up to 15 minutes
  for that, and then warns. A rule kvakk had no report of, deleted and
  replaced by one of its name, gives one warning if the delete is in the
  same post or was held. If the delete already warned, the add warns too.
  A block rule's delete, a rule for something new, and an outbound rule
  deleted by a user warn at once as before. New kinds 60 to 62; an older kvakk cannot
  read a store holding them. No sender change.
- `after_boot_minutes` in a `[[host.known_lsass_access]]`: the entry then
  counts only blocks in the first 1 to 15 minutes after the host booted, for
  a Windows service that opens LSASS at every boot from `svchost.exe`
  (kvakk#61). It needs kvakk-sender 3.14.0 or 4.10.0; with
  an older sender such a block warns. A kvakk without it refuses the key. No
  new stored code.
- `command_line` in a `[[host.known_lsass_access]]`: the entry then counts
  only blocks whose `Target Commandline` is that, and not every service in
  `svchost.exe` that runs as the same user (kvakk#61). A command line without
  `-s` names a group of services and covers them all. The
  alert shows only the service's name of the command line, since one can carry
  credentials;
  "Attack surface reduction blocks" in `reference/protocol.md` says where to
  read it. An entry for `svchost.exe` must now have both this key and
  `after_boot_minutes`, and a config where one lacks either is refused. A
  kvakk without it refuses the key. No new stored code and no sender change.
- A SQL Server stop by a restart of its host is counted in the digest and no
  longer warns, once the service runs again after the boot (kvakk#62). Until
  then it is held, at most 15 minutes, and warns if the service does not come
  back. Any other stop warns at once as before, and so does one more than 64
  held on a host. It needs kvakk-sender 3.14.0
  or 4.10.0 and `"Application": [17147]` among the `channels` of the sender's
  config, beside System 7036. New kinds 54 to 57 and payload format 12; an
  older kvakk cannot read a store holding them.
- kvakk-sender 3.14.0 (PowerShell) and 4.10.0 (compiled) state the host's
  last boot in every events post, name the service of a SQL Server stop, and
  report SQL Server running as the new sender event 6 (kvakk#61, kvakk#62).
  Upgrade the receiver first: an older one alerts at critical on that event
  and on Application 17147. The event trigger is unchanged.
- `claims = true` in a `[[machine]]`: kvakk keeps a ledger of open alerts
  that whoever uses such a machine can list, claim and resolve, so no two
  take on the same one (kvakk#57). The requests are `GET open`,
  `POST claim`, `POST renew`, `POST release` and `POST resolve` on the
  tailnet listener ("Claims" in `reference/protocol.md`). It is stored apart, in `data/claims`, and the store
  gets nothing new, so an older kvakk reads the store as before and ignores
  that file. It refuses the config key: remove it before going back to one.
  No sender change.
- `kvakk open`, `claim`, `claims`, `renew`, `release`, `resolve` and `retry`,
  run on such a machine, list the open alerts, take some on and resolve them
  (kvakk#57). Each has `--help`, and `--json` for a script. What someone wrote
  about an alert is kept until it is stored, whatever becomes of the answer.
  The commands reject inconsistent open lists and keep a resolution ready
  to retry if a 429 takes the place of its answer. Even a message that
  cannot be saved comes back on stderr, escaped byte by byte up to 1 MiB.
- `about` beside `message` in `GET open` and `kvakk open --json`, and in `kvakk
  --verdicts --json`: the host an alert is about, or that it is about a machine, a
  refused node or address, or the ntfy token (kvakk#73).
- `GET history` and `GET verdicts` on the tailnet listener, and `kvakk history`
  and `kvakk verdicts` on a machine with `claims = true`: every message kvakk
  has made, the daily digest and all machines' notes included, and how alerts
  were resolved, without a login on the receiver (kvakk#74). Each gives a place
  to go on from, so a script that asks every minute gets each once. "What is
  answered" in `reference/protocol.md` has the rules. `claims = true` so
  allows reading everything, from before the pin too. Upgrade the receiver
  first: an older one alerts at critical when a machine asks for these paths.
- `kvakk --help` lists every command and exits 0, and `kvakk note --help`
  explains that one.
- `kvakk --verdicts [SINCE] [--json]`, run on the receiver beside the running
  kvakk, prints how alerts were resolved, by whom and with what words.
- The environment variable `KVAKK_TO` stands in for `--to` in `kvakk open`,
  `kvakk claim` and a new `kvakk note`. Unset, `kvakk note` is as before.

### Changed

- The summary of a warning's repeats no longer sounds on the phone
  (kvakk#76): it comes when the window ends, up to an hour after the last of
  them, and goes out at priority 2 instead of 3. The warning's next
  occurrence then alerts afresh at priority 4 instead of only being counted
  in a next window, so a storm of warnings that goes on alerts once per
  window, of something that just happened. A critical's summary still sounds
  at 4, and a notice's was silent already. Every summary now says when kvakk
  received the last repeat. New record tag 31; an older kvakk cannot read a
  store holding one, which the first summary of any alert stores. Summaries
  stored before get the new priority too, without the time. A window that
  followed a warning's summary before the upgrade still only counts until it
  ends, and its summary is silent. No sender change.

- A collection gap that is likely the end of a log lost to a power loss or
  crash is a warning on a server, counted in the digest on a client, and no
  longer critical (kvakk#71). It needs kvakk-sender 3.22.0 (PowerShell) or
  4.18.0 (compiled), which reports what the log and System show of the stop,
  and reads the log again from an earlier anchor instead of from its oldest
  record. kvakk makes it a warning only if all of that fits; a cleared log, one
  wrapped past the anchor and any doubt page at critical as before. The gap and
  the records that survived are stored either way. Upgrade either side first: gaps
  stay critical until both are new and the sender has read each channel a few
  times. New kind 59; an older kvakk cannot read a store holding it. Read "Lost
  tails" in `reference/protocol.md` for what can still be missed.

- The receiver takes about half the memory or less on a large store, and
  starts faster on one. What it recognises as sent again is
  unchanged, and so is the store. Its `records replayed` line now says how
  long that took and how much memory kvakk has.

- kvakk-sender 3.21.0 (PowerShell) and 4.17.0 (compiled) keep file
  activity in queues and index the latest README.md write by folder.
  They reuse the encoded counts when saving an unrelated channel.
  The saved windows and the reports stay the same.

- `kvakk open` and `kvakk claim` keep less in memory for long lists and
  stop reading pages once they find all the whole names requested, unless
  a short name also needs checking. `kvakk --verdicts` writes one resolution
  at a time after reading the ledger and store.

- An alert the phone does not get is noticed better (kvakk#65). A message of
  priority 4 no ntfy stream has taken for over 5 minutes now makes health
  degraded, as one of priority 5 does after 2, so the watcher mails that it
  waits. The watcher mails this also while an incident is open, such as the
  phone's absence, and again only for a higher priority until no message
  waits. On a WebSocket a message counts as
  taken only when the app answers a ping sent after it, where it was enough
  that kvakk had passed it on, also to a phone already gone. A stream from a
  known id starts at the oldest message still waited on if that is before
  its margin. A WebSocket whose pongs stop is ended after 2 minutes instead
  of 30 seconds, since the ntfy app can take an hour to reconnect; "When the
  app stays away" in `reference/delivery.md` says why. Upgrade the watcher
  first: an older one calls the priority 4 problem unrecognized. Its state
  file becomes version 6, which an older watcher refuses; versions 4 and 5
  are read. No sender change.
- kvakk reads the ntfy app's answers to its pings also while a message is
  being written to its WebSocket. It did not, and could end a slow stream as
  unanswered although the answer was in. A due ping goes out before the next
  message, where messages could hold it back again and again and so be
  reported as undelivered. And a message that waits behind such a ping no
  longer counts as a missed handoff in health.
- The watcher's HTTPS client and its mail use straumr-tls, which is pure
  Rust, instead of rustls with graviola and OpenSSL (kvakk#39). Building
  kvakk no longer needs OpenSSL, and the watcher's host no particular CPU
  features. Trust is the system's root certificates. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` each replace only their own kind of source now, a directory
  needs OpenSSL's hashed names, and one of them that cannot be read stops
  the watcher at start. A receiver or mail relay that speaks only TLS 1.2
  without Extended Master Secret, or whose certificate has an Ed25519 or
  P-521 key, is now refused.
- The receiver serves HTTP and the phone's WebSocket with straumr-server and
  straumr-ws, and asks tailscaled with straumr-http, instead of hyper and
  tokio-tungstenite (kvakk#39). Paths, answers, limits and deadlines are as
  before, except that malformed HTTP is refused more strictly and for four
  differences: an HTTP/1.1 request needs a `Host` header; its
  request line may have 8 KiB and its headers 16 KiB, 8 KiB each; a
  WebSocket request must be a whole RFC 6455 handshake, version 13
  included; and after refusing a body it has not read, kvakk takes in up to
  a second of the rest, so that the client gets the answer rather than a
  reset. No sender change.
- kvakk-sender 4.7.0 (compiled) speaks HTTPS with straumr-tls instead of
  Schannel, so with TLS 1.3 on every Windows (kvakk#39). The certificate
  must still be trusted by Windows, with the same store, and now also pass
  straumr's own checks: the host name among its alternative names, and no
  outdated key or algorithm in its chain. TLS 1.2 needs Extended Master
  Secret. Windows may now go online to see whether a certificate was
  revoked, for up to 5 seconds, where it only looked in its cache. A failed
  post is logged with its cause. What it posts is unchanged.
- The config table `[[agent]]` is now `[[machine]]`, and so are the words of
  the documentation, config errors, logs and the alert for a path a pinned
  machine may not use: kvakk knows the machine and nothing of who uses it.
  `[[agent]]` is still accepted, beside the new name too, so a config needs
  no change. An older kvakk refuses `[[machine]]`: name it `[[agent]]` again
  before going back to one. Notes, what is stored and message ids are as
  before.
- The warning for a firewall rule added or changed says how the rule was
  left: enabled or disabled, inbound or outbound, allow or block (kvakk#63).
- An attack surface reduction block (Defender 1121) names its rule, where
  Microsoft's list has it, instead of giving a GUID, and one under the rule
  that guards LSASS says which program tried to open it, as which user,
  where its fields tell (kvakk#56). Warnings under that rule now have a
  dedup window per program and user, where one program's block hid every
  other's. No sender change.
- Two Windows services in `svchost.exe` that the LSASS rule blocks as the same
  user each warn, where the second was only counted in a silent summary, and
  each has a digest line. The alert names the service, or the group where the
  command line names no service. Nothing else of the command line is shown. At
  the upgrade a service can warn once more beside a window already open. No new
  stored code: an older kvakk reads the store, but shows such a threat raw and
  cut at 200 characters, which can hide the service. No sender change.
- Release builds check for integer overflow, as the tested ones do. A
  number out of range now stops what computes it, which shows, instead of giving a
  wrong judgement that nobody sees. None is known. For the compiled sender this
  comes with the next build.
- Characters that show as nothing, look like a space or turn the text
  around, such as U+202E and zero-width ones, are escaped (`\u{202e}`) in
  the values alerts, summaries and the digest show, so they cannot make a
  program's path or an account read as another one. Letters of any script read as
  before, a note is still published as written, and nothing
  stored or matched changes.
- A logon that a program asked Windows for, such as a service checking a
  password, no longer reads "console" (type 2) or only "cached" (type 11,
  where Windows accepted cached credentials, as when no domain controller
  can be reached, kvakk#66): the alert names the
  program and the account it ran as. Its repeats within the dedup window
  are counted in one summary per account, program and caller instead of
  each notifying (kvakk#54). New kind 50; an older kvakk cannot read a
  store holding it. No sender change.
- kvakk-sender 3.10.0 (PowerShell) and 4.5.0 (compiled) also send Security
  4624 of type 7. Upgrade the receiver first: an older one alerts at
  critical on each. The config and the event trigger are unchanged.
- kvakk-sender 3.11.0 (PowerShell) and 4.6.0 (compiled) leave files that
  Firefox writes below a profile folder of its account's name out of mass
  file activity (kvakk#52); its files anywhere else count as before. An
  MSI install writing that many files still alerts at critical. The file
  activity count starts afresh once at the upgrade; the queue and the
  anchors are kept.
- The daily digest says that a restart of kvakk starts its count of requests
  without a known token again, and `reference/` that those counted since the
  last digest are then in none. The log has them, but for
  those not yet logged at an abrupt stop. How it counts is unchanged.

### Fixed

- Installed programs that put their firewall rules back as a server starts
  warn less because their posts came in the wrong order (kvakk#77). Where the
  post with the deletes failed and the next one, with the adds, went through,
  all of them warned, and kvakk forgot every rule of the host, so the next
  restart warned again. kvakk-sender 3.23.0 (PowerShell) and 4.19.0 (compiled)
  send posts of firewall events in order: a newer one waits for the older ones,
  behind all other new posts, and for the next drain where one fails at its
  first try. Order can still be lost where one fails twice. The receiver,
  where such a post comes late, warns as before, but forgets only the rules it
  names if the records it has around it show that it only came late. A rule
  kvakk has no report of still warns when it is replaced, and twice where its
  delete was in an earlier post and was not held. Either side can be upgraded
  first. No new stored code.
- kvakk-sender 3.22.1 (PowerShell) and 4.18.1 (compiled) no longer take a
  record number from an event log's metadata. Its oldest number is not an
  `EventRecordID`: Windows gave 1 for a log that began at 5755. Where a record
  could not be read, the sender could then anchor far below the log's end,
  report a gap that was none, or take an overwritten record for an unreadable
  one. The numbers now come from the log's oldest and newest records, and only
  the count from the metadata. No receiver change.
- The daily digest no longer calls a host "all quiet" while an alert about it
  is open that its heartbeats say nothing of any more, such as a pool alerted
  as DEGRADED and then exported, or a channel the sender stopped reading. It
  names them with when they alerted, up to 16 per host, and counts the rest;
  `reference/delivery.md`, "The daily digest", has the two it leaves out. New
  digest record tag
  30; an older kvakk cannot read a store holding it. No sender change.
- Renaming a host, in the config or by a pin, no longer loses an alert that
  waits under its old name: a channel that could not be read, Defender's
  network sensor flag or a SQL Server stop. If its wait was not over at the
  restart, kvakk dropped it without a word. It now alerts then, before the new
  watch is stored. So does one of a host that is removed, since a renamed
  token host looks the same, and of one whose name a pin gives to another
  node. An older kvakk cannot read a store holding an alert of the first two
  made before its wait was over. No sender change.
- `reference/protocol.md` says that a tailnet node may go on naming an
  earlier name that a pin has since given to another node, and why. Its
  posts are filed under its own name, as before.
- A ZFS pool that cannot be opened pages. `zpool` lists it as `FAULTED`
  with no capacity, and kvakk-linux dropped the whole line. And a storage
  reading the reporter could not take is no longer known to its journal
  only: a `zpool` that fails or hangs, a pool without a capacity and a
  watched filesystem that is not mounted or cannot be read each alert at
  critical, on a client too, until they are read again. A fill warning open
  meanwhile stays open. New state rules 21 to 23 and problem 37; an older
  kvakk cannot read a store holding them.
  This needs kvakk-linux 1.3.0. Upgrade the receiver first, since an older
  one takes such an entry for malformed and the host for silent. Before
  upgrading a reporter, take filesystems that are not always mounted out of
  its `filesystems`, and set `zpool = []` on a host that has the `zpool`
  command and no pools, which was refused before. On a host whose pools must
  be watched set `zpool = ["zpool"]`, so that a missing command is reported
  as well.
- kvakk-linux 1.3.0 sends its heartbeat also when `zpool` or a mount hangs
  beyond any kill. Install the changed `kvakk-linux-heartbeat.service` with
  it: without `KillMode=process` systemd waits for the hung process and can
  run the next heartbeat late.

- Defender's in-box engine rewriting its firewall rules as SYSTEM now
  counts in the digest like the engine in a versioned platform folder.
  An add or change still needs the WinDefend service. No sender change.

- Respelling a staff or known account in the config, in letter case only,
  no longer makes the two linked 4624 tokens of a logon under way at the
  restart count twice, one unlock back two reconnects, or a genuine
  reconnect notify. And the second half of a linked type 7 is evidence at
  its own time too: one from an address that is not listed, within 2 seconds
  of a reconnect its first half is too far from, now makes that reconnect
  notify, where it was counted. What is stored stays as it is. No sender
  change.
- A tailnet node pinned to another class and unpinned again before it made a
  request kept that class while its tags or owner gave the same one as before
  the pin: a server stayed on a client's rules, without a server's silence
  alert, and a client left as a server gave no warning. Its next request is
  now judged against the class the pin left, and raises it or warns, also for
  a host already stuck before the upgrade. No sender change.
- A post queued on a tailnet host before a pin renamed it, and stored already,
  is answered as a retry under the new name, where it was stored again and
  alerted again. This ends if a pin gives the old name to another node. No
  sender change.

- kvakk-linux 1.2.0 keeps its automatic tailnet name across lost answers
  and renames. Only a 403 can change an unconfirmed name. Until confirmation
  the heartbeat is queued before sending. On either route a refused name
  no longer blocks retries for other hosts, and the reporter refuses an
  invalid configured host name before capture.

- Pool and filesystem warnings say "at or above" the warning level.
  The digest makes clear that the critical level can belong to an earlier
  reading in the same episode.
- The receiver logs the ids of new publications made while settling a
  changed watch at startup. The store log now describes pages for pending
  holds without calling every one a collection gap.
- The daily digest finds the newest version of each reporter in one pass
  over the hosts and skips comparisons when retrying without version lag.

- kvakk-sender 3.19.0 (PowerShell) and 4.15.0 (compiled) keep events
  that fit in a 512 KiB post, report malformed event times as unreadable,
  and keep queue numbering across failed metadata checks. Both bound the
  wait for helper output and require one Defender status. The compiled
  sender now refuses null `tailnet` and `run_budget_seconds` values too.
- The PowerShell sender sends even damaged queue files for a definitive
  answer, checks echoed ids and README.md names exactly, removes partial
  writes, and includes sleep in uptime on PowerShell 7.7. Malformed
  Defender flags now trigger a retry instead of appearing as enabled.

- The receiver's startup log labels its count as configured hosts. The
  watch shown by `--hosts` can also include hosts enrolled automatically.
- Deleting an `IPBan_EmergingThreats_*` firewall rule warns also when
  svchost as SYSTEM deletes it under an ID known as a Teams rule's, where it was
  counted. An add of such a rule, or of a WinDefend one, for a Teams
  program no longer makes the ID one of Teams'. No sender change.
- What kvakk remembers of a host's firewall rules and SQL Server stops is
  no longer trusted across more kinds of loss: a gap or log-cleared event whose
  channel name is empty counts as one of any channel, a post without a list of
  events counts as a loss, and evidence from before a loss no longer counts
  when it arrives after it. Such events warn. No sender change.
- After kvakk's clock was set back and ran on, a heartbeat from before the
  step could become a host's current state again and keep newer ones out:
  the digest showed its state and judged version lag by it, and the queue
  rule compared with its count. Whatever kvakk stores now retires for good,
  also across a restart, every host's current heartbeat sent more than two
  minutes after that record's arrival. The stored records stay as they are.
  No sender change.
- A changed Windows Firewall profile setting warns also under event 2082,
  the number Windows 11 has for it since 22H2 beside 2003. A sender passes
  over a number its config does not list, so such a change went unreported.
  Upgrade the receiver first, since an older one alerts at critical on 2082;
  then add 2082 to the firewall channel in the `channels` of each sender's
  config, as in the updated example. This needs no sender upgrade.
- Deleting all rules of a Windows Firewall store at once (2033, on newer
  builds 2059), resetting the firewall (2032, 2060) and changing a global
  setting such as stateful FTP or the IPsec exemptions (2002, 2083) warn. No
  sender selected these events, so they went unreported. The Windows
  Firewall service emptying a store of its own at every start, as Windows 11
  does, is counted in the digest, and the profile switching with the network is
  stored only, as the new kind 58; an older kvakk cannot read a store holding
  it. Upgrade the receiver first, since an older one alerts at critical on
  each of them; then add 2002, 2032, 2033, 2059, 2060 and 2083 to the firewall
  channel in the `channels` of each sender's config, as in the updated
  example. This needs no sender upgrade.
- A Defender change that sets the network sensor flag over the value of
  another setting warns at once when no set of Defender's own waits beside
  it. Such a change could wait 7 minutes by itself, and a platform update
  in a later post could count it as Defender's own. No sender change.
- Every platform update of the last 10 minutes explains a network sensor
  flag, not only a host's latest 64. One received before kvakk's clock was
  set back by more than 10 minutes no longer does. No sender change.
- A malformed Defender platform folder no longer counts as an install.
  Exclusion alerts keep both managed lists as written, including leading
  zeroes, and omit individual entries' placeholder data.
- The digest counts brief gaps separately for channels whose long names
  start alike. Linux events show up to 200 characters of device names,
  pools, vdev paths and states.

- The watcher rejects a heartbeat answer with an object in place of a
  health or mail failure string. Such an answer could count toward recovery
  and acknowledge mail failures.
- When the watcher changes receivers during an incident, its mail says
  recovery was unconfirmed. The old receiver may have answered healthy once.
- `kvakk deploy` rejects malformed SMTP server names such as
  `smtp..example.org` before restarting the watcher.
- The receiver and watcher refuse to lock a data directory that failed to
  resolve at startup, even if its symlink starts working before the lock.
- Clock readings just before the Unix epoch round down to the containing
  100 ns tick. Registry hex values with a sign are rejected as numbers.
- Invalid UTF-8 in command arguments now exits 2 without a panic.

- After a disk write or sync that failed, a restarted kvakk could count an
  alert as stored that the disk never got, and lose it once the host
  restarted (kvakk#59). Every start now writes the store's last record once
  more, the same bytes in the same place, and syncs it before it counts. If
  that fails kvakk does not start, and systemd tries again; on a file system
  that copies on write, such as Btrfs or ZFS, a full disk can cause it. A
  record that an older kvakk counted so, and stored others after, is not
  repaired. The store's format and message ids are as before. No sender
  change.
- A watcher whose disk took its old state but not the larger one with a new
  incident restarted every 30 seconds without ever mailing, while its
  heartbeats kept it looking alive. A watcher that cannot write its state
  now goes on from memory, mails included, and mails the owner about the
  disk, at most once a day while it runs. It starts so too, where it refused to. Restarted
  before it can write again, it may forget mail it owed or repeat mail.
- The watcher refuses a state file of the current version that lacks a member
  or has a waiting priority other than 4 or 5, where it took a missing one
  for none and could repeat a mail or forget a failed login check.
- One event with a character XML 1.0 does not allow no longer stops the
  Windows sender from reading its channel (kvakk#64); anyone who could start
  a process could cause it. kvakk-sender 3.12.0 (PowerShell) and 4.8.0
  (compiled) make such a character visible, U+0007 as U+2407, and judge and
  send the event like any other. A record that cannot be read for any other
  reason is reported once, as `kvakk-sender` 5 with its channel, record and
  event ID, and passed. A sender that is stuck carries on from its anchor
  after the update and sends what it missed; its state needs no edit. kvakk
  alerts on the new report at once, at critical, as a collection gap. Sender
  and receiver may be upgraded in either order: an older kvakk calls the
  report an unrecognised event, also critical. No new stored code. See
  "Records that cannot be read" in `reference/protocol.md`.
- The Windows sender no longer misses events of a channel it has no anchor
  for when a later record follows them before it reads (kvakk#50).
  kvakk-sender 3.13.0 (PowerShell) and 4.9.0 (compiled) read a channel they
  found empty, also after a clear, from its oldest record, and one they
  never read from 10 minutes before they first set out to, however long the
  first read takes to succeed; before, both began at the newest record. A
  new install can therefore alert on what was logged in those 10 minutes,
  the logon of whoever installs it included. Channels with an anchor are
  read as before, and `state.json` may get a new member, `starts`, which an
  older sender ignores and drops. No receiver change.
- A channel with a long backlog no longer keeps the Windows sender from
  reading the channels after it, nor from sending what it read. kvakk-sender
  3.15.0 (PowerShell) and 4.11.0 (compiled) read the channels in turns of
  2,000 records, and a run that was cut short is carried on by the next one
  where it stopped. Reading ends at three quarters of `run_budget_seconds`,
  and a periodic run sends what is queued before it reads as well as after.
  `Application` is read just before `System` and no longer before all others.
  `state.json` may get a new member, `turn`, which an older sender ignores and
  drops. The config is unchanged. No receiver change.
- After a gap, the same versions of the sender read on from a log that is
  full and overwrites its oldest records all the time. Before, everything read
  could be discarded on every run, with the gap reported anew each time and
  the channel not read at all. No receiver change.
- A record number missing in the middle of a Windows log no longer stops the
  Windows sender from reading that channel, without a word and with heartbeats
  that look healthy. kvakk-sender 3.16.0 (PowerShell) and 4.12.0 (compiled)
  report the channel unreadable (`kvakk-sender` 2), look for the record again in
  a later run, and then report its number (`kvakk-sender` 5, critical) and read on.
  Numbers that run backwards are reported as an unreadable channel too, and so
  is a pass that neither gets on nor finds the channel read to its end, unless it
  reported a gap. `state.json` may get a new member, `looks`, which an
  older sender ignores and drops. No receiver change.
- The same versions no longer take a query that Windows broke off, because the
  log was cleared or wrapped under it, for an empty log or a gap. The compiled
  sender could then report the channel read, drop its anchor and later send
  the whole log as new. The query is made again, and if that does not help and
  the log did not wrap or get cleared, the channel is reported unreadable. No
  receiver change.
- Channels of a Windows server could go unread behind healthy heartbeats,
  without a word. kvakk-sender 3.17.0 (PowerShell) and 4.13.0 (compiled) report
  each channel concerned as unreadable (`kvakk-sender` 2), before they read on, when
  a run was killed in a read that never returned, when `state.json` cannot be
  read or saved, and when `capture.lock` cannot be opened. The run budget now
  counts from when that lock is had, so a slow heartbeat takes nothing from the
  reading, and a run that gets to the channels reads at least one, however small
  `run_budget_seconds` is. A report that cannot be queued is posted directly, and a
  heartbeat that cannot be queued no longer keeps the channels from being read.
  A `state.json` without anchors, or with a malformed one, is refused and left
  as it is. It may get a new member, `reading`, which an older sender ignores and
  drops. The scheduled tasks must end a run after 5 minutes, as before. No
  receiver change.
- A detection could wait behind older queued posts, an unanswered heartbeat
  for one, when another run than the one it triggered had captured it, or when
  its run was killed before sending. kvakk-sender 3.18.0 (PowerShell) and 4.14.0
  (compiled) send every events post not tried yet before the rest of the queue,
  whichever run captured it. One tried in vain gets an empty file beside it in
  the queue folder, ending in `.tried`, which an older sender leaves alone. One
  queued file that cannot be read no longer keeps newer events back, and in the
  PowerShell sender a post that another run finishes at that moment no longer
  ends the run. No receiver change.
- A Windows sender with the automatic tailnet name could go on under a name
  kvakk refuses, for good, when the first answer was lost and the node then
  renamed, when two runs overlapped, or when `tailnet-host.json` could not be
  written. kvakk-sender 3.20.0 (PowerShell) and 4.16.0 (compiled) keep the first
  name until kvakk refuses it, keep a stored post queued until its name is
  confirmed on disk, and refuse to run on a `tailnet-host.json` they cannot use.
  Before the name is confirmed, a rename is thus followed only after one refused
  post, which alerts. No receiver change.
- Posts queued under a name kvakk refuses with 403 no longer hold up the ones
  behind them in the same versions, on the tailnet or with a token. They stay
  queued, and go once kvakk takes the name.
- The same versions check `config.json` before they capture anything: `url` must
  be HTTPS, or plain HTTP to `127.0.0.1` or `[::1]`, which goes to no proxy, and
  `host` must be a host name. The PowerShell sender queued posts without one,
  which kvakk never takes. Check each config before the upgrade, since a sender
  that refuses it reports nothing: on the tailnet leave `host` out for the
  automatic name, as null and an empty string are refused now.
- A subscription or poll whose reader takes nothing ends after 120 seconds
  without progress, where its connection could stay for as long as the
  reader did.
- A refusal is stored, or reported in health as lost, also when the client
  leaves before its 403. A stop waits for it as for an open connection.
- `kvakk --history` and `kvakk --hosts` end quietly when their reader closes
  the output early, as `head` does, where they panicked. A command whose
  words cannot be written to stderr exits with its own status, not 101.

## [2.0.0] - 2026-12-22

This is the first tagged receiver with tailnet agent notes. Upgrade the
receiver before adding an agent pin. Existing stores remain readable.
Back up the store before upgrading because older binaries cannot read
all new record tags and kinds.

### Added

- Pin an agent by Tailscale stable node ID with `[[agent]]` and post to
  `POST /v1/note` on the tailnet listener. The `kvakk note` command sends
  notes and supports retrying the same request. An agent cannot report
  as a host. Each agent can send 100 notes per 24 hours.
- `kvakk --hosts` shows watch state and tailnet bindings. Pre-pin a
  managed client before enabling its sender to avoid an automatic
  enrollment warning.

- `POST /v1/linux` for a Linux reporter's ZED and smartd hooks: ZFS
  faults and SMART failures alert at critical, other SMART fail types
  warn, finished scrubs and resilvers and a device back online count in
  the digest, anything unrecognised is critical.
- Heartbeat `pools` and `filesystems`: a pool not `ONLINE` alerts, and
  fill alerts once per level reached (warning, then critical) against the
  new optional `[storage]` table, until a current heartbeat shows it below
  the warning level.
- The reference Linux reporter in `reporters/linux/`: a ZED hook and a
  smartd hook that queue each event durably and send it at once, and a
  5-minute heartbeat with the host's pools and watched filesystems.
- kvakk-linux 1.1.0 posts directly to the tailnet listener with
  `tailnet = true`. It uses an explicit host for a pin or derives the
  enrollment name from Tailscale and keeps it once a post is stored.
- The reference Windows sender in `reporters/windows/`, kvakk-sender
  3.4.0 (PowerShell 7 only), with its event trigger query and an example
  config; installing it stays with the operator. New in it: the heartbeat
  `version` (reporter and Tailscale), the optional `run_budget_seconds`,
  and a queued post claimed by an exclusive lock off Windows. Its tests
  run in `brokkr check` under PowerShell 7 with PSScriptAnalyzer 1.25.0,
  which the build host now needs.
- kvakk-sender 3.5.0 posts to the tailnet listener with `"tailnet": true`:
  no token, plain HTTP, no proxy, and for an unpinned node the first
  label of its tailnet name, kept once kvakk stores a post under it. A
  split's halves keep their parent's `host`. The gate adds a kill between
  a split's writes and the original's removal, which needs strace on the
  build host, and an answer missing its last chunk.
- The compiled Windows sender, `sender/`, kvakk-sender 4.0.0: one
  executable, `kvakk-sender.exe periodic` or `events`, run by the same two
  scheduled tasks as SYSTEM, that reads the event log through the Windows
  Event Log API and Defender's state over WMI in a child it kills at its
  deadline, so a run writes nothing to PowerShellCore/Operational, where
  the PowerShell sender wrote dozens of records of itself every run. It
  posts what the PowerShell sender posts and keeps its state folder as it
  does, so either takes over from the other. HTTPS is Windows' own
  Schannel. The repository becomes a workspace (the receiver stays the
  root package and the default member); the Windows reporter suite runs
  every case against both senders; CI on Windows builds the release with
  its SHA-256, runs the native tests and an end-to-end run as SYSTEM, and
  publishes `sender-v<version>` tags, run by hand only.
- Client hosts: `class = "client"` on a `[[host]]` (the default stays
  `server`). A client's critical alerts page as before; its warnings and
  notices (logons, ASR blocks, firewall changes, stale signatures, a
  growing queue and the like) are counted in the digest instead, each
  warning state rule once per opening. A client has no 15-minute
  dead-man: going without a fresh heartbeat for the new `[timing]
  absent_after_days` (default 14) warns once, and the next fresh
  heartbeat says "back". Pinning a client as a server starts the server
  deadline from its last fresh heartbeat, and an open absence then pages
  at critical. New record tags 14 to 17; stores written before read as
  all servers.
- Version lag in the digest: a heartbeat's optional `version` (the
  reporter's name and version, the host's Tailscale version) is compared
  across the hosts that are neither silent nor absent, and a host behind
  the newest gets a "versions behind the fleet" line. Routine: it never
  pages or breaks "all quiet". Heartbeats stored before are read again
  from the store. New record tag 18.
- The tailnet listener: with the new optional `[tailnet]` table (`listen`,
  `socket`), kvakk also listens on the host's tailnet address, plain HTTP,
  for host posts and agent notes, and asks the host's own `tailscaled` who each peer
  is over its local API socket. A `[[host]]` with `node = "<stable ID>"`
  is that node there, with no token; `token` becomes optional when `node`
  is given, and a host with both keeps the public endpoint as a fallback,
  retries shared across the two. A node without admission, a peer that is no
  node, and a request carrying `Authorization` are refused and alert,
  grouped by stable ID or address; a failed lookup answers 503 and puts
  "kvakk cannot identify tailnet peers" in health, and an unbound listener
  "kvakk's tailnet listener is not bound". New record tag 19, key tag 7
  and principal tags 3 to 5.
- Enrollment and class changes on the tailnet: `[tailnet]` `owner` and
  `forget`, `[tailnet.classes]` (tags to classes) and
  `[tailnet.owner_classes]` (the owner's untagged devices by OS). A node no
  host pins, with a class, is enrolled under the first label of its
  tailnet name by its first accepted post, which alerts "new host" once;
  its Defender expectation comes from its OS. A host keeps the highest
  class it has held: a drop to client warns once, a drop to no class is
  refused and pages, a rise takes effect at once and is named in the
  digest. A pinned node whose tags give another class warns once. A
  forgotten node is refused and unwatched, its name kept. A name with a
  past is never given to a new node except by a pin, and a pin giving a
  name to another node starts that host afresh. A `[[host]]` without
  `node` whose name a node owns stops kvakk at start. New record tags 20
  to 23, key tag 8, peer refusal reasons 4 to 10; every watch is stored
  under tag 20 from the first start.

### Changed

- Mass file activity is counted per process within a sliding window, not
  over the process's life (kvakk#26), so a service writing steadily for
  weeks no longer pages as ransomware once Sysmon logs every file
  creation. kvakk-sender 3.6.0 (PowerShell) and 4.1.0 (compiled) report
  a burst when a process writes `files` files within `minutes`, then at
  10, 100, ... times that while the burst lasts, and a notes burst once
  when it writes README.md into `notes` folders within `minutes`; config.json
  `file_activity` sets them (default 500, 20 and 10). Reports carry the new
  `threshold` and `minutes` fields, and kvakk's alert leads with what was
  counted ("500 files within 10 minutes"). kvakk still accepts reports from
  older senders. The detector's state is the new `activity` in
  `state.json`; a cutover between the old and new senders, either way,
  starts it afresh and keeps the anchors and the queue.
- An application's own scratch-file churn no longer pages as mass file
  activity (kvakk#31). kvakk-sender 3.7.0 (PowerShell) and 4.2.0
  (compiled) take `file_activity.exclude`, a list of `{"image",
  "folder"}`: a file that image creates directly in that folder counts
  toward no files burst, while it still moves the detector's clock and
  README.md there still counts as a note. Where Sysmon logs a scratch
  folder's SMB writes with Image `System`, it is excluded as
  `{"image": "System", "folder": "C:\\App\\Scratch"}`; System's writes
  anywhere else still count. A change to the list starts the detector
  afresh.
- A Defender read that fails only because Defender is still starting
  after boot or a resume from sleep no longer pages critical when Defender
  answers a retry in the same run (kvakk#40).
  kvakk-sender 3.9.0 (PowerShell) and 4.4.0 (compiled) read a failed
  read once more, after config.json `defender_retry_seconds` (1 to 30,
  default 15) and within 30 seconds, and report what that second read
  finds: a retry that succeeds replaces the first error, and one that
  fails is still `defender.error` in the same heartbeat. They read
  Defender and the Tailscale version before taking the heartbeat's
  `sent`, so those reads do not age it.
- One request per connection: every answer but a WebSocket upgrade closes
  its connection. An idle kept-alive proxy connection no longer ends as a
  header timeout every minute, so a header timeout in the log now means
  headers that never arrived. The log's failure counts are per listener,
  public or tailnet, and count the failures since the last line.
- An R5 summary pages one ntfy priority below the alert it counts
  repeats of: a critical's summary is priority 4, no longer 5.
- Digest lines read like alert lines: one fact per line, no full stops,
  and no host name ahead of the host's summary, since the title names it.
  Read the daily digest with `kvakk --history`. It is no longer pushed
  to the phone or included in ntfy replay.
- Defender setting `NIS\Consumers\IPS\DisableBmNetworkSensor` to a
  non-zero value within 2 minutes of a platform update that kvakk already
  holds, or that arrives in the same post, is counted beside the digest's
  update line instead of warning: Defender sets it for itself while it
  swaps platforms. On a server, a set with no update yet is held 7
  minutes for one that matches it to arrive in a later post, and warns
  only if none does. Set anywhere else, it still warns. New kind 39.
- Host names are DNS labels: up to 63 characters instead of 15, and a
  name starting or ending with a hyphen is now refused at startup, in the
  receiver's and the watcher's config alike.
- IPBan refreshing its Emerging Threats blocklist (`IPBan_EmergingThreats_*`
  block rules written by IPBan as SYSTEM) is counted in the digest with its
  block rules instead of paging; another writer or an allow rule still warns.
- Defender's engine rewriting its own firewall rules on a platform update
  (any delete, and adds and changes of its WinDefend rules, by MsMpEng.exe
  in its platform folder as SYSTEM) is counted with the digest's platform
  update line; a WinDefend rule written by anything else still warns. New
  stored kind 36.
- A browser's updater rewriting that browser's own firewall rules as it
  installs a new version (Brave Update, Google Update or Edge Update, as
  SYSTEM, adding or changing a rule for the browser's own program, or
  deleting a rule) is counted in the digest instead of warning; the same
  updater writing a rule for any other program still warns. New stored
  kind 40.
- svchost as SYSTEM adding a firewall rule for a program inside the Teams
  package (`C:\Program Files\WindowsApps\MSTeams_<version>_x64__8wekyb3d8bbwe\`),
  as Teams does on every update, is counted in the digest instead of
  warning; a change, a delete, another writer or a path outside the
  package still warns. New stored kind 42. A path component holding a `/`
  no longer matches the browser updater, Edge mDNS or package rules.
- A Security 4719 that only adds auditing (`%%8449`, `%%8451`), well formed
  with a non-blank subject, is counted and listed in the digest by
  subject, subcategory and changes instead of paging at critical; any
  removal, unknown token or malformed event still pages. New stored kind
  41 and digest record tag 24.
- Office's Integrator (`<root>\Integration\Integrator.exe` below
  `C:\Program Files\Microsoft Office\root` or its `Program Files (x86)`
  twin) adding or changing a firewall rule, as SYSTEM, for a program below
  its own root, as it does on every Office update, is counted in the
  digest instead of warning; a delete, another writer or a program
  outside that root is judged by the other rules. New stored kind 43.
- svchost as SYSTEM deleting a firewall rule whose ID kvakk stored only
  Teams package adds for, as Teams does to the old version's rules on
  every update (kvakk#27), is counted in the digest instead of warning.
  kvakk learns the IDs from every stored add and change, those stored
  before kvakk#21 included; an ID anything else ever added or changed,
  or that kvakk never saw added, still warns. New stored kind 44.
- A Defender 5007 that only strengthens a setting (kvakk#43) is counted
  and listed in the digest by setting instead of warning: an ASR rule
  from off, audit or warn to block, network protection or Controlled
  Folder Access from off or audit to block, Tamper Protection 0 to 5,
  `DisableRealtimeMonitoring` 1 to 0, on exact paths, the same value on
  both sides. Every other change keeps its decision, a weakening stays
  critical. Receiver only. New stored kind 45 and digest record tag 27.
- An ASR rule or network protection moving from off to audit, or set to
  audit below Defender's own root where it was not set (kvakk#45), is
  counted and listed the same way instead of paging critical as weakened.
  From block to audit or off still pages critical, and so does a new value
  at audit below the policy root, which may override a local block.
  Receiver only.
- An ASR rule set to block where it was not set, and
  `AllowNetworkProtectionOnWinServer` turned on from 0 or unset
  (kvakk#47), are counted and listed the same way instead of warning,
  below Defender's own root and its policy root. So, beyond what was
  reported, is network protection set to block where it was not set. The
  other way alerts as before. Receiver only.
- Blocks by different ASR rules (Defender 1121) no longer share one R5
  window (kvakk#46): the threat is the rule's GUID, so each rule's first
  block notifies and a summary names its rule. An `ID` missing, repeated
  or invalid has one window per defect. Windows open at the upgrade end on
  their own, so a rule may notify once more beside one. Receiver only.
- A state rule that stays the same pages once, when it begins (kvakk#28):
  until a current heartbeat shows it cleared, its repeats, and those from
  heartbeats that did not become current, are neither paged nor
  summarised hourly, and the digest's current state carries it, so a
  clearing reports no count of repeats. Repeats counted before the
  upgrade are reported by a clearing while their window is open, or
  summarised once when it ends, with no window after it.
- The sender's queue warns only when two current heartbeats running both
  report posts in it, whether it grew, held or shrank, and the warning
  ends only when a current heartbeat reports it empty. A queue back at
  zero by the next current heartbeat, with no queue warning owed, is
  counted in the digest instead of paging "the sender's queue grew". New stored state
  rule 20, heartbeat detail tag 3 and digest record tag 25. Rule 10, the
  growth, is no longer decided; one stored before still ends where the
  queue no longer grows. A growth warning open at the upgrade can overlap
  once with the new warning for the same queue.
- Microsoft's cloud-pushed `Features\EcsConfigs\MpDisableEngineControlledResolveVid`
  counts as a routine Defender change; every other `MpDisable` value still
  alerts.
- A channel the sender cannot read pages only if it is not read again
  within the new `[timing] gap_grace_minutes` (default 10, 0 pages at
  once); one read again in time is a "briefly unreadable" digest line.
  New stored kind 37, record tags 11 and 12, and store format 11, which
  still reads format 10.
- Identical lines within one push share one line ending in how many they
  are (` (2x)`), so a change Windows logs twice reads once. Never across
  pushes, and which alerts share a push is unchanged.
- The Windows reporter's gate accepts any release of the PowerShell lines
  listed in `reporters/windows/powershell-lines.psd1`, starting with 7.6
  and 7.7, not one exact version. The new `windows-compat` check fails on any use
  of what that file lists as new or changed since the oldest accepted
  line, which is the line the servers run. .NET APIs that only a newer
  runtime has, and behaviour that differs only at run time, stay outside
  what it can see.

### Fixed

- Linked 4624 tokens for one interactive logon now notify or count once
  (kvakk#41). Both events stay in the store. The matching second token
  uses new kind 46. Earlier decisions stand.
- PowerShell sender 3.9.1 waits for the Defender child's redirected output
  to drain before reading either file on Linux (kvakk#18).

- A stop on a store of years no longer exits as unclean: the store thread
  reports itself stopped once it can commit nothing more, before freeing
  an index of gigabytes, which took longer than the stop allows.

## [1.1.0] - 2026-12-16

Quieter pushes after the first days in production, alert history for the
operator, and gaps that clear.

### Added

- `kvakk --history [SINCE]` prints every stored publication as ntfy JSON
  lines, any age, read from the store without the lock or any write. Run
  on the receiver host; no token and no new HTTP surface.
- An optional `[outbox]` table: `retain_days` (1 to 90) and `cap` (1,000
  to 50,000) for the phone's replay. Defaults are unchanged.
- A collection gap now ends with "readable again" at Info once a fresh
  heartbeat's new optional `read` object shows the channel read after the
  latest failure. Senders must send id 2 on every failed pass and `read`
  in each heartbeat for this to work; older senders are accepted as
  before.
- A refusal of the ntfy token off the subscription routes stores the
  requested path (without query string) and names it in the alert.
- Stricter checks in the build: rustdoc with private items, more text
  rules, and a check that cited paths and reference sections exist.

### Changed

- A push is one plain line: no event ids, routes, channel numbers or
  doubled backslashes. Firewall rule alerts name the rule, program,
  ports, remote addresses and writer instead of every property.
- Defender's own housekeeping (platform updates, feature controls, cloud
  configuration, diagnostics) is counted in the digest instead of paged;
  a platform update is one digest line naming the version. Values named
  `MpDisable...` still alert wherever they sit.
- Edge's installer adding its mDNS firewall rule as SYSTEM is counted,
  not paged.
- Routine counted changes no longer break "all quiet" in the digest.
- A 5007 side keyed `Default\` is classified as its full key, so a
  protective value or exclusion written that way is judged, and the
  "was" text no longer reads backwards. An exclusion flipping between the
  two forms alerts as "exclusion changed".
- Silence texts say they are measured by kvakk's clock at detection, and
  summaries count "in the window" rather than "within".
- The watcher's opening mail dates the first unhealthy observation.

### Fixed

- A phone poll could stall forever when the message after its cursor did
  not fit in one poll beside the cursor's own line.

New stored codes, all appended: kind 28 (Defender platform update), kind
29 (Edge mDNS rule), digest record tag 9, refusal-with-path record tag
10. Stores written by 1.0.0 decode unchanged.

## [1.0.0] - 2026-12-15

First release, after the first live run with senders on every Windows
server.

### Added

- Receiver: an authenticated HTTP ingest where each sender token is bound
  to one host name, and a post for another host or from an unknown host is
  itself an alert.
- An append-only store, committed before anything acts on a post.
- Classification and severity rules for Defender detections and state,
  disabled protection, cleared logs, logons, Sysmon and firewall events.
- Deduplication, a dead-man switch for servers that go silent, and a daily
  digest.
- Delivery to the owner's phone through ntfy, behind a read-only
  subscriber token.
- `--status` for deploy, and a `deploy` subcommand.
- Watcher: probes the receiver from another host and mails the owner when
  the receiver itself goes quiet.

[2.0.0]: https://github.com/folknor/kvakk/releases/tag/v2.0.0
[1.1.0]: https://github.com/folknor/kvakk/releases/tag/v1.1.0
[1.0.0]: https://github.com/folknor/kvakk/releases/tag/v1.0.0
