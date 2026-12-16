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

## HYGIENE-177 - Silence texts do not say whose clock or when

Timeline: silence_text's forward sentence ("no fresh heartbeat for over 15 minutes"), the never-heard one ("since kvakk began watching it ... ago") and "kvakk itself started ... ago" are differences of kvakk's wall-clock readings at the silence frame's arrival, not real elapsed time: a forward clock step can produce one seconds after a fresh heartbeat. The rollback sentence already names the clock and says the quiet time is unknown; the others do not. A replayed silence reads "ago" relative to its original arrival, which only the message timestamp reveals. Candidate wording: "at detection, the last fresh heartbeat was over 15 minutes earlier by kvakk's clock". Found sparring the whole-seconds change on 2026-12-15; predates it.

## HYGIENE-180 - An R5 summary pages at its alert's full priority

Timeline and delivery: a summary ("N more within 60 minutes: ...") is published at the severity of the key it summarises, so a critical's summary is p5 an hour after the alert the owner already saw. Live run 2026-12-15: the summary of two test path refusals arrived at 10:43:45 as p5 and, with ntfy's insistent mode on, rang until the app was force-stopped. A summary adds a count, not a new danger; a lower priority (or the digest alone) may serve. An owner call.

## HYGIENE-179 - The watcher's opening mail dates the last healthy answer wrongly

Watcher mail: the opening mail says it "has had no healthy answer from the receiver since" the incident's opening time, but the last healthy answer came earlier (live run 2026-12-15: healthy at 10:22:20, degraded at 10:24:20, mail said "since 10:24"). It should name the last healthy answer's time, or say "since" the first unhealthy one.

## HYGIENE-178 - R5 summaries say "within" a window that can count earlier arrivals

Timeline: window_text writes "N more within 60 minutes", which reads as N repeats after the opening alert, but after a clock step an R5 window can count arrivals that fall before its start (dedup.rs window membership). "N more in the 60-minute window" names what the count describes. Found sparring the whole-seconds change on 2026-12-15; predates it.

## HYGIENE-190 - Local session still expects internal identifiers and an older Sysmon headline

Live-run harness: `scripts/session.py local` against the receiver fails five notification assertions. The 1116 detection check expects its numeric Threat ID, the sender 3 repeated Image check expects the post ID, and both Threat Name hashing checks expect the hash in the push. The Sysmon 1 repeated Image check expects the old `w3wp.exe > first1022.exe` headline. Check the current wording and assert the owner-facing fields in the push. Keep checks for stored identifiers and for hashing and deduplication at the layers that use them.
