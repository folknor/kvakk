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

## HYGIENE-055 - Forever-growing store indexes and replay

Store: Index::bodies, ids and per-host event identities grow with the store and are never pruned (pruning breaks the protocol's unbounded Retries and Duplicate events and R7), and replay decodes every frame and copies each body (record.rs decode_post), so restart time and RAM grow with the store. Normal growth is small, but RAM is not bounded by disk: a token holder posting 1 MiB bodies of over 500 minimal events (about 10k new identities each) can push memory past RAM before the disk fills. Revoking the token stops new growth but does not undo it, and R7 forbids cutting frames, so a store whose replay exhausts RAM may never start again. The fix is an exact disk-backed index with a bounded cache (a checkpoint loaded into the same hash maps saves replay time but not RAM), or one transactional store committing post, keys and decisions together. Measure cold replay time and peak RSS on an aged store at the first live run before choosing.

## HYGIENE-231 - A Linux reporter that cannot read its storage is silent about it

Contract gap: the Linux reporter leaves `pools` out when `zpool` fails or times out, and a filesystem out when it is not mounted, as protocol.md "Linux reporters" says; an absent reading ends nothing at kvakk. So a host whose `zpool` keeps failing, or whose watched filesystem is gone, stays alive and green with no storage visibility, and only the reporter's stderr (the journal of its timer unit) says so. Settling it needs a wire field (for example a list of readings the reporter could not take, judged as a state rule) agreed with the owner, then the reporter sending it.

## HYGIENE-232 - The Linux hooks' daemon interfaces are unverified on a real host

Verification: checked on a ZFS 2.4.5 host (kvakk#30): `zpool list -Hp` output, a pool_import and scrub_finish in `zpool events -v`, and the smartd test message end to end. The GUID spelling difference (ZED hex, zpool decimal) is handled; the time and eid fields are decimal as read. Still unchecked: a zedlet environment for a vdev statechange (to DEGRADED and back to ONLINE) and for an ereport, i.e. `ZEVENT_VDEV_PATH` and `ZEVENT_VDEV_STATE_STR` as ZED fills them, and a heartbeat with a pool not ONLINE. Producing them means faulting a disk in a pool, e.g. a file-backed test pool.

## HYGIENE-282 - A pin that renames an enrolled host lets an old queued body be stored again

Identity: after a pin gives an enrolled node's host a different name, the node's earlier names stay accepted in `host` on the tailnet listener so its queued posts drain, but retries, event identities and R5 windows are keyed by the new host key. A body queued under the old name that was already stored there is therefore stored again as new under the new name, and its events alert again. A config rename of a token host does the same today (history stays under the old name). protocol.md "The tailnet listener" says the history stays under the old name but not that an old queued body is stored again. Either state it where the rename is described, or answer such a post as a retry of the stored one by consulting the earlier name's identities.

## HYGIENE-289 - Each post holds its host's slot through a detached task

Source scope: ingress.

`hold_host_slot` adds a detached task and second oneshot to each post
and note. The writer already owns the global permit until processing
finishes. Carrying both permits together in the command would release
them together even after handler cancellation and remove the extra
scheduling delay before the HTTP answer. Preserve the existing tests
for slots held beyond an answer timeout.

## HYGIENE-290 - The digest's version comparison is quadratic in the hosts

Source scope: timeline.

lag::compare_fleet rescans all eligible hosts for each reporter and
reparses every matching version. With one common reporter name this
makes quadratic work on the store writer. Compute one maximum per
name in the same pass as the Tailscale maximum, preserving the byte
tie-break for equal versions. The oversized-digest retry also computes
the entire comparison again before discarding it.

## HYGIENE-291 - An events post judges the SQL and firewall history more than once

Source scope: timeline, settings.

A server events post can run SqlServers::take three times, twice on
clones and once in the committed fold. Each relevant pass parses the
body again. The two speculative judgments split responsibility for
kinds and endings. Produce one proposed transition, reconcile it with
R5, then fold the committed result.

The settings report's account of the same:

Parse the stored event list once into borrowed facts for the history
folds. The ledger currently clones the whole firewall map even for an
unrelated events post, computes SQL decisions twice on copies for a
server, then parses and folds again after commit. A per-post set of
changes to the touched rules and services could supply both the proposed
verdicts and the state installed after sync. Rebuild that state from the
stored decisions and evidence on replay. In particular, make the
firewall classification explicitly say whether a later history rule may change the verdict. These changes can
stay internal to the receiver.

## HYGIENE-292 - Every frame and settlement scans all windows and hosts

Source scope: timeline.

Windows::fold scans every open window on every frame. Deadman::due_with,
pages_due and Windows::due also scan their collections during settlement.
The small fleet makes the host scan unsurprising. The event window count
depends on distinct events, independent of fleet size. If profiling shows
pressure, index both time boundaries and preserve inclusive equality,
rollback behavior, commit-only expiry and deterministic batch ordering.
I found no separate range or default mismatch in src/timing.rs.

## HYGIENE-293 - The claim commands hold every open page in memory

Source scope: claims.

The size bound on an open page does not bound the command's memory. Receiver::open holds every page, including both whole JSON and cloned display text. Command::open then builds the entire output, and call scans all rows for every short name, giving quadratic work. Even a claim by whole name fetches all pages for titles. A ledger with years of unresolved alerts has no retention cutoff. Index short-name counts once, retain only matches and ambiguity counts for named operations, and write the completed listing incrementally. Likewise --verdicts holds all selected messages and a second rendered copy. Preserve its no-output-on-read-failure guarantee if changing this.

## HYGIENE-294 - The senders' file activity bookkeeping does avoidable work

Source scope: windows-senders.

The largest supported files window retains 100000 pairs for one process.
Every subsequent hit can shift almost that whole array in Process::file
or Add-FileActivity. Notes scan up to 10000 folders per write. Rust
complete also clones the entire detector for every unrelated channel,
even for empty slices. Every turn save serializes it again. A deque for
files, an indexed recency list for folders and staging only Sysmon
changes would bound work much better. Preserve the existing serialized
order and verify identical reports across slice boundaries. These are
costs evident in the algorithms, not measured throughput claims.

## HYGIENE-295 - The journal calls every settled page a collection gap page

`Writer::settle` in `src/ledger.rs` logs "committed {count} collection gap
pages" for whatever `Windows::pages_due` returns: collection gaps, but also
network sensor flag holds and SQL Server stop holds that ran out, and SQL
Server stops beyond those a host may have held. One such hold is enough for
the journal to name a collection gap that never was. The doc comment on
`settle` calls them "Collection-gap pages" too. `scripts/session.py` waits
for the string "committed 1 collection gap pages", so it changes with the
log line. Read in the source, not reproduced.

## HYGIENE-296 - The package evidence doc comment leaves out the family exception

The doc comment on `RuleEvidence::Package` in `src/settings.rs` says a
`package_rule` add makes the ID the package's unless something else ever
named it, and the one on `Delete` says it is counted when the ID is the
package's. Both leave out that `rule_evidence` in `src/ledger.rs` turns an
add of a `rules::FirewallFamily` (WinDefend, IPBan's Emerging Threats list)
into a taint and drops a delete of one. `package_evidence` alone still
answers `Package` for such an add, so another caller would miss the rule.

## HYGIENE-297 - No sender test reaches the latest start of a turn

Both senders start no post, and no turn but the first, once a run is 260
seconds old (`LAST_START` in `sender/src/run.rs`, `$LastStart` in
`reporters/windows/kvakk-sender.ps1`), and give the first turn although the
budget is then spent. No test in `reporters/windows/test_kvakk_sender.py`
reaches that age, and none is known to isolate the first turn on a spent
budget, since the budget counts only from when `capture.lock` is had. A
change that dropped the cut, or the first turn's exemption from it, could
pass the suite. Testing it needs a way to shorten the limit or to age a run.
