1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

## OPS-001 - A temporary pin can leave a server on client monitoring indefinitely

Source scope: identity-ops.

Requirements 15 and 16 and "Class at each post" in reference/protocol.md require an immediate rise when the observed class outranks the watch. Removing a pin leaves the host enrolled at the pinned class until the next observation warrants a change.

1. Enroll a node whose tag resolves to server. Its saved observation is (no pin, server).
2. With the node offline, start the receiver with that same node and name pinned as client. Let the watch commit. Remove that pin and restart before the node makes any request. Keep another configured host throughout.
3. Resume reporting with the original server tag. Even repeated heartbeats leave the node a client. The receiver applies client warning and absence rules, misses the server silence deadline and records no rise for the digest. The listing faithfully repeats this wrong class.

In src/identity.rs, Identities::fold_watch clears a previous observation on a class change only if the observation itself had a pin. Here fold_enroll saved an unpinned observation. In src/roster.rs the watch changes the deadman class independently. Writer::watch_entries in src/ledger.rs carries that client class forward when the pin disappears. Both admit and observe skip an equal observation before identity::effect can compare it with the new watch. Replay reconstructs the same mismatch.

The reverse sequence (client, temporary server pin, unpin, client tag) misses the drop warning. The server watch correctly persists in that case. An unrelated restart cannot repair either sequence.

Invalidate the observation baseline when a committed watch changes the effective class for the same node. Compare with the live class before folding the watch, including rises since the last watch. Do not reset on every watch edit, which would repeat warnings. Test both sequences with a reopen between each step, another restart after the first resumed post and a control where an unrelated host changes during an existing drop. Check the stored effect, deadline, digest and --hosts. Preserve the decisions already stored in historical frames.

## OPS-002 - Linux can report the underlying filesystem as a recovered mount

Source scope: identity-ops.

"Linux reporters" promises to omit an unmounted path. "Linux storage" makes one current reading below the warning threshold clear every open fill level for that mount.

In reporters/linux/kvakk_linux.py, filesystems samples the path four ways. Suppose /srv is mounted and 95 percent full. The first ismount and stat see it. It is unmounted during maintenance, statvfs reads the parent volume at 6 percent, then the same device is mounted back before the second ismount and stat. Both device checks agree. The reporter sends 6 percent for /srv and kvakk can announce a false recovery. A mock returning matching outer checks and those middle statistics produced that reading.

Read the statistics from an open directory descriptor and verify that descriptor's mount identity against the watched mount before accepting it. Linux mount IDs also distinguish same-device bind mounts that os.path.ismount can omit. Test an intervening remount of the same device and a stable bind mount.

## OPS-003 - A pool's reported fault disappears when its capacity is unreadable

Source scope: classify, identity-ops.

Requirements point 18 and the protocol's "Linux storage" give pool health
and fill separate rules. They become inseparable before classification.
In `reporters/linux/kvakk_linux.py`, `pools` skips the entire row when
capacity cannot be parsed. I called it with a successful mocked listing
containing these two tab-separated rows.

```text
tank    123    FAULTED    -
backup  456    ONLINE     50
```

The reporter warned locally about capacity and returned only backup.
This verifies the parser behavior for that input. I did not establish
which zpool versions or pool states produce that spelling in service.

`heartbeat_body` sends the reduced array. It conforms, so the heartbeat
can become current. `rules::state` gets no chance to classify the explicit
FAULTED reading. An existing episode stays open, but a first observation
produces no pool alert. A separate ZED event is independent.

The deployed pool object requires integer `used`. Do not substitute zero,
which could clear a real fill episode. First try an independent capacity
read. For persistent partial readings, a compatible extension could carry
health separately for pools absent from the full array. Deploy receiver
support first, then have the reporter send those partial observations.
Test that an existing fill episode survives both failed and recovered
health readings without capacity.

The identity-ops report's account of the same:

Requirements 18 and the heartbeat contract give pool health and fill independent alert rules. The wire entry requires both. In pools(), a row with a name, GUID and health but a nonnumeric capacity is dropped wholesale. For example, a successful command returning the tab-separated fields tank, 42, UNAVAIL and - yields an empty array. The owner gets only a local stderr warning. A fresh heartbeat can continue indefinitely without conveying that known unhealthy state. This is a parser case, not a claim about which zpool versions produce that row.

Keep omission for unknown fill. To convey independently known health, coordinate an optional health-only reading between receiver and reporter, with the receiver accepting it first. Never substitute zero, which would clear a fill episode. Test that unhealthy status alerts while the previous fill episode stays open.

notes/hygiene.md has a neighbour with another mechanism: the reporter is silent when `zpool` itself fails.

## OPS-004 - The Linux temporary-file sweep removes unrelated files and races writers

Source scope: identity-ops.

Spool.sweep promises to remove temporary files left by a crash. It unlinks every regular dotfile older than an hour in the state root, queue and rejected directories. A mocked directory containing only .unrelated produced an unlink in all three. A retained .keep or operator metadata meets the predicate. The state root is configurable.

The sweep also runs outside spool.lock. A forward wall-clock correction during a write can make a live temporary file look old. If the writer renames it between isfile and getmtime or unlink, FileNotFoundError escapes periodic before the heartbeat. If the sweep wins, the writer's rename fails instead. Restrict cleanup to the exact temporary names _write creates, serialize with writers and tolerate a vanished entry. Test unrelated old files and a clock jump during capture.

## OPS-005 - The Linux two-request limit assumes a single periodic invocation

Source scope: identity-ops.

"Linux reporters" and the module's delivery description promise at most one fresh heartbeat and one queued request in flight. periodic calls post_outcome before acquiring send.lock. Two overlapping heartbeat invocations can therefore both be in send while a hook owns send.lock. The supplied timer normally serializes its own service, but a manual heartbeat during the service is the same documented command and shares the same state. The extra request can consume the host's allowance and cause retries.

Give periodic runs a separate nonblocking lock in the state directory. Keep the fresh heartbeat independent of queued delivery. Test two periodic callers while a hook is waiting for its answer.

## OPS-006 - Config editors confuse machine names with host names

Source scope: identity-ops.

Config::check_unique explicitly allows a machine and host to share a name. scripts/rename-host.py, scripts/set-staff.py and scripts/set-site-rules.py search for a literal name line across the file. None establishes that the line belongs to a host.

- With only a machine named qa and a host named nas, renaming qa to lab changes the machine and reports success. With a machine and host both named qa, the script refuses a unique host rename.
- Put the machine first with both named qa. The staff and ipban edits insert host-only fields into the machine table. RawMachine rejects them on the next load. A known-process table appended there can instead attach to the preceding host array entry.
- Renaming nas to QA while a host qa exists passes the literal conflict check. The receiver rejects the duplicate normalized host key.

Resolve one host by parsed table and normalized key. Verify that only its intended fields changed and the result loads before replacing the file. Include the legacy agent table in fixtures.

## OPS-007 - Valid TOML edits can leave duplicate keys, broken arrays or old settings

Source scope: identity-ops.

The same editors assume key order and a one-line spelling. In an in-memory run with ipban before name, set_ipban returned success and left both old and new keys. tomllib refused the result. set-staff likewise misses staff before name, and removing a multiline staff array deletes only its opening line. A removal with staff before name reports zero accounts while preserving the old list. A known process whose command line uses double quotes evades the literal comparison with the helper's single-quoted equivalent.

All three promise to preserve mode. Passing the original bits to os.open still applies umask, so 0640 becomes 0600 under 0077. They also read before reserving the .new path. Two editors can read the same original and successfully replace it in succession, silently undoing the first edit.

Use one table-aware editing implementation. Lock across read, validation and replacement, preserve mode explicitly and compare parsed values. Check multiline arrays, keys before name, equivalent string spellings and two coordinated writers.

## OPS-008 - store-posts.py gives character offsets for byte offsets

Source scope: identity-ops.

scripts/store-posts.py promises byte offsets. It decodes the entire binary store with replacement, then uses character indices for both FROM_OFFSET and output. With a two-byte UTF-8 character before an envelope the tool printed 1 and found nothing when started at the correct byte offset 2. Binary framing can cause the same drift. Search in bytes and retain the physical position.

Both examples used in-memory byte streams. A shared reader over the existing checked journal snapshot would also distinguish post bodies from incidental JSON and avoid decoding the remaining store for every match.

## OPS-009 - show-event.py can print another record

Source scope: identity-ops.

scripts/show-event.py locates a record number, searches backward for a compact object starting with channel and never checks the decoded record. With adjacent objects {"channel":"A","record":1,"id":10} and {"id":20,"channel":"B","record":2}, asking for 2 printed channel A and id 10. The wire contract permits both member orders and whitespace. The backward search can even cross posts. Decode each envelope once and match each event's own record.

Both examples used in-memory byte streams. A shared reader over the existing checked journal snapshot would also distinguish post bodies from incidental JSON and avoid decoding the remaining store for every match.

## OPS-010 - The listening log counts configured hosts as all hosts

Source scope: identity-ops.

src/main.rs passes config.hosts().len() to the listening log in src/server.rs. After one configured host and three automatic enrollments, restart reports one host while --hosts shows four watched. Label this count as configured, as --status does, or return the committed watch count from startup.

## OPS-011 - The mail server name check accepts an empty DNS label

Source scope: identity-ops.

src/config.rs check_server accepts an empty DNS label such as smtp..example.org. It only checks total length and the character set. The deploy hook promises to reject invalid watcher configuration before restarting. This spelling passes Mode::load, so the hook can stop a working watcher before mail setup or delivery discovers the error. Share server-name validation with the mail transport preflight. No live SMTP connection is needed.

## OPS-012 - make-config.py collapses a host named ntfy with the phone's token

Source scope: identity-ops.

scripts/make-config.py uses the same output namespace for host names and ntfy. A roster containing the valid host name ntfy collapses two entries in the token dictionary, passes its uniqueness check, writes a config that Config::check_unique rejects and fails creating the second file of that name. Validate output names and normalized host keys before writing.

## OPS-013 - check_doc_links.py folds whitespace on one side and skips some files

Source scope: identity-ops.

scripts/check_doc_links.py promises to fold whitespace when comparing headings. It folds the citation but only strips backticks from the heading. A heading with two internal spaces fails a citation with one. The file filter also excludes shell hooks and service units despite the stated coverage of every Git-visible file outside the listed exceptions. Share the normalization and align the coverage claim with files actually scanned.
