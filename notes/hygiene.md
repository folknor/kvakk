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
