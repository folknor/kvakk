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

## HYGIENE-176 - Owner text varies in form across channels

Classify and timeline: digest lines in text.rs are sentences ending in a full stop, alert lines are fragments. One form for both would read better on the phone; an owner call on which.

## HYGIENE-180 - An R5 summary pages at its alert's full priority

Timeline and delivery: a summary ("N more within 60 minutes: ...") is published at the severity of the key it summarises, so a critical's summary is p5 an hour after the alert the owner already saw. Live run 2026-12-15: the summary of two test path refusals arrived at 10:43:45 as p5 and, with ntfy's insistent mode on, rang until the app was force-stopped. A summary adds a count, not a new danger; a lower priority (or the digest alone) may serve. An owner call.

## HYGIENE-231 - A Linux reporter that cannot read its storage is silent about it

Contract gap: the Linux reporter leaves `pools` out when `zpool` fails or times out, and a filesystem out when it is not mounted, as protocol.md "Linux reporters" says; an absent reading ends nothing at kvakk. So a host whose `zpool` keeps failing, or whose watched filesystem is gone, stays alive and green with no storage visibility, and only the reporter's stderr (the journal of its timer unit) says so. Settling it needs a wire field (for example a list of readings the reporter could not take, judged as a state rule) agreed with the owner, then the reporter sending it.

## HYGIENE-232 - The Linux hooks' daemon interfaces are unverified on a real host

Verification: reporters/linux/kvakk_linux.py reads ZED's `ZEVENT_CLASS`, `ZEVENT_EID`, `ZEVENT_TIME_SECS`, `ZEVENT_TIME_NSECS`, `ZEVENT_POOL`, `ZEVENT_POOL_GUID`, `ZEVENT_VDEV_PATH`, `ZEVENT_VDEV_STATE_STR` and smartd's `SMARTD_DEVICESTRING`, `SMARTD_DEVICE`, `SMARTD_FAILTYPE`, `SMARTD_MESSAGE`, and parses `zpool list -Hp -o name,guid,health,capacity`. None of it was checked against installed zed or smartd (neither is on the build host). On a host with ZFS: capture a real zedlet environment for a statechange to ONLINE and to DEGRADED, a scrub_finish and an ereport, run `smartd -M test` with `-m <nomailer> -M exec`, and fix the hooks or the tests where they differ.

## HYGIENE-282 - A pin that renames an enrolled host lets an old queued body be stored again

Identity: after a pin gives an enrolled node's host a different name, the node's earlier names stay accepted in `host` on the tailnet listener so its queued posts drain, but retries, event identities and R5 windows are keyed by the new host key. A body queued under the old name that was already stored there is therefore stored again as new under the new name, and its events alert again. A config rename of a token host does the same today (history stays under the old name). protocol.md "The tailnet listener" says the history stays under the old name but not that an old queued body is stored again. Either state it where the rename is described, or answer such a post as a retry of the stored one by consulting the earlier name's identities.

## HYGIENE-283 - The live session posts no read object, no id 2 and nothing over the tailnet listener

Verification: scripts/session.py local builds its heartbeats and events by hand and has a version case, but no heartbeat carries a `read` object, no case sends a kvakk-sender id 2 to open and resolve a collection gap hold, and no case reaches the tailnet listener (the session half of the closed listener-tests item was dropped when the Rust integration tests landed, with no decision recorded on whether session.py can reach a tailnet address on its host). The Rust tests cover all three, so the gap is in the live run against a real binary only. Add the id 2 and `read` cases (a held gap resolved by a heartbeat, one paged at the deadline), and either a tailnet case or a recorded reason session.py cannot have one.
