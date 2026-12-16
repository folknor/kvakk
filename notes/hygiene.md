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

## HYGIENE-225 - protocol.md says the envelope sender is shown

Contract: the `sender` row of the envelope table in protocol.md says "Stored and shown, never interpreted". Nothing shows it: no alert, digest, ntfy message or `--history` line in text.rs, publish.rs or history.rs renders the field; it exists only in the stored body. Either reword the row to "stored, never interpreted" or show it somewhere (a reporter's version would be the use). The wording matters now that heartbeats may carry a version of their own and the text promises `sender` is never read for it.

## HYGIENE-226 - The delivery.md message examples use a real host's name

Docs: delivery.md "Messages" gives `db: critical` and `db: logon` as example alert lines, and the owner's own fleet has a host with exactly that name. The repository is public and may not name the owner's hosts. A two-letter generic word, so possibly harmless; an owner call, and if it goes, an obviously invented name (the README's `server-01`) serves.

## HYGIENE-227 - record.rs says payload format 7

Store: the comment above the tag enums in record.rs says the explicit repr and values "are part of payload format 7", while `VERSION` is 10 and has been since the first release. Reword so no number is hard-coded ("part of the payload format"), as the stale-fact rule asks.

## HYGIENE-228 - The doc-link check misses some citations

Tooling: scripts/check_doc_links.py checks paths only under reference, docs, src and scripts, so a durable file citing a `reporters/...` path (the Linux hooks directory the next slices create) is never checked for existence. It also validates only the first quoted heading after a document name, so a list of headings goes unchecked: requirements.md's specified-extensions intro lists protocol.md sections "Transport", "Authentication", "The envelope", "The answers" and "Retries", and protocol.md has no "Retries" heading (it is a bold lead-in inside "The answers"; "Resending" is the heading). Fix the citation and extend the script's path and heading patterns.

## HYGIENE-229 - todo.md describes items it does not hold

Notes: the opening paragraph of todo.md says it is the receiver as requirements.md specifies it, cut into items, but the file holds only standing rulings and no items. Reword the paragraph to what the file is.

## HYGIENE-230 - No slice builds the host name grammar change

Config: protocol.md "The tailnet listener" specifies host names as DNS labels of 1 to 63 ASCII letters, digits and hyphens on both routes, and the owner approved it, but no work slice in the enrollment plan names the change. The code still enforces 1 to 15: config.rs `check_host_name` and its test that refuses a 20-character name, the README config comment, and the dedup.rs overhead bound ("the host name is at most 15 bytes by config") that feeds a compile-time frame-size assert, which must be rechecked at 63. Assign the change to a slice (the classes-in-config one is the natural home) and keep reference/ and README in step when it lands.

## HYGIENE-231 - A Linux reporter that cannot read its storage is silent about it

Contract gap: the Linux reporter leaves `pools` out when `zpool` fails or times out, and a filesystem out when it is not mounted, as protocol.md "Linux reporters" says; an absent reading ends nothing at kvakk. So a host whose `zpool` keeps failing, or whose watched filesystem is gone, stays alive and green with no storage visibility, and only the reporter's stderr (the journal of its timer unit) says so. Settling it needs a wire field (for example a list of readings the reporter could not take, judged as a state rule) agreed with the owner, then the reporter sending it.

## HYGIENE-232 - The Linux hooks' daemon interfaces are unverified on a real host

Verification: reporters/linux/kvakk_linux.py reads ZED's `ZEVENT_CLASS`, `ZEVENT_EID`, `ZEVENT_TIME_SECS`, `ZEVENT_TIME_NSECS`, `ZEVENT_POOL`, `ZEVENT_POOL_GUID`, `ZEVENT_VDEV_PATH`, `ZEVENT_VDEV_STATE_STR` and smartd's `SMARTD_DEVICESTRING`, `SMARTD_DEVICE`, `SMARTD_FAILTYPE`, `SMARTD_MESSAGE`, and parses `zpool list -Hp -o name,guid,health,capacity`. None of it was checked against installed zed or smartd (neither is on the build host). On a host with ZFS: capture a real zedlet environment for a statechange to ONLINE and to DEGRADED, a scrub_finish and an ereport, run `smartd -M test` with `-m <nomailer> -M exec`, and fix the hooks or the tests where they differ.
