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

## HYGIENE-284 - The receiver's log does not say what a stream was handed

Diagnosis: the log names each live stream by route and process-local id, with the position it started at and why it ended (delivery.md "Subscribing"; `run_stream` in `src/subscribe.rs`). Nothing is logged when a publication is handed on (`relay` on a matching pong, the JSON route in `feed`, both through `Outbox::handed`). So after a stretch without a stream, or an alert the owner says never reached the phone, the log cannot say which stream took which message or when; only health, while it lasts, and the watcher's mail say that one waited. One line per advance of what a stream has handed on (stream id and position) would answer it. The line must not carry what a message says, and pongs come often enough that only an advance should log.

## HYGIENE-282 - A pin that renames an enrolled host lets an old queued body be stored again

Identity: after a pin gives an enrolled node's host a different name, the node's earlier names stay accepted in `host` on the tailnet listener so its queued posts drain, but retries, event identities and R5 windows are keyed by the new host key. A body queued under the old name that was already stored there is therefore stored again as new under the new name, and its events alert again. A config rename of a token host does the same today (history stays under the old name). protocol.md "The tailnet listener" says the history stays under the old name but not that an old queued body is stored again. Either state it where the rename is described, or answer such a post as a retry of the stored one by consulting the earlier name's identities.

## HYGIENE-285 - A Windows channel that is always behind starves the channels after it

Capture: every run starts with the first channel of config.json and stays with it, slice after slice, until it is read to its end or the run budget is spent; the loop then stops (`capture` and `Capture::channel` in `sender/src/capture.rs`, `Invoke-Capture` in `reporters/windows/kvakk-sender.ps1`). An early channel with a backlog that several runs do not clear (a busy Security log read again from its oldest record after a gap, or one written faster than the sender reads it) leaves the later channels unread meanwhile, and their logs can wrap. No read failed, so no id 2 is sent, and kvakk uses a channel's `read` time only to end an id 2, so one that stops moving raises nothing. Giving every channel a first slice before any gets a second, or starting where the last run stopped, would end it, in both senders. Read in the source, not reproduced.

## HYGIENE-286 - Recovery after a gap may never succeed on a log that wraps all the time

Capture: recovery samples the oldest record, reads a slice from it, and keeps the slice only if that record is the first one read and is still there afterwards (`Capture::recover` in `sender/src/capture.rs`, the end of `Invoke-CaptureChannel` in `reporters/windows/kvakk-sender.ps1`, protocol.md "What the sender owes", under Continuity). On a full log written so fast that its oldest records are overwritten while one slice is read, every attempt is discarded: the anchor stays the old one, nothing of the channel is read, and the next run queues another id 1 and tries the same. The first read of a channel with no anchor does not have this: it checks that the newest record sampled before the read is still there, which shows the log was not cleared, and begins at the oldest record left when the log has wrapped past its start. The same check would serve recovery, changing the contract and both senders together. Read in the source, not reproduced.
