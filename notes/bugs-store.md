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

## STORE-001 - An early SQL page can outlive the post that caused it

Source scope: store, settings, timeline.

The store invariant requires the post to be stored before anything acts on it. The protocol's "The answers" promises that a write refused for space and rolled back stores nothing. "Sysmon and services" says a second stop ends a pending hold and counts in the resulting window.

Take the second-stop case from `a_held_stop_whose_service_does_not_come_back_warns` in `src/ledger.rs`. The first post has a shutdown and a stop. Before the 15 minutes are up, a second post reports another stop. In `Writer::decide_post`, the writer derives `gaps.ended` from that second body, commits a separate `GapPages` frame, folds it and publishes it. Only then does it call `commit_with` for the second body.

Let the small page fit and the following post write run out of space. The rollback in `Framed::roll_back` returns to the synced end **after the page**. The sender gets 503. The owner has the warning, the digest counts it and the R5 window is open, yet the store has no evidence for ending the wait early. Exiting between the two writes has the same effect. On restart `Windows::stage_pages` explicitly allows a SQL page before its deadline. A valid running report arriving before the resend now finds no hold to resolve. Waiting to publish until the second sync would still leave the page on replay.

Store the early pages and the deciding post in one new frame layout. Stage the page effects first on a temporary view so the second stop still counts in the window. Give this layout a fixed publication order and teach history and claims to read it. Keep old page and post frames and their message identities intact. Test loss of space and every incomplete prefix of the new frame, followed by recovery and a running report. The old hold should remain until the whole decision is present.

The first change I would make is to commit an early SQL page and its evidence together. The current writer can publish a decision that survives the loss of the post it was based on.

The settings report's account of the same:

R7 and the store step of reference/protocol.md require durable input before
action. "Sysmon and services" ends a hold early when a post establishes
that the service cannot be counted as back.

In src/ledger.rs the writer decides a post, takes pages from
`windows.pages_of(&gaps.ended)`, commits and publishes GapPages, then
attempts commit_with for the post. Consider a held stop, followed a minute
later by a second stop. Let the page sync succeed and the post append run
out of space and roll back. The sender gets 503. The owner already has a
warning, the digest counts a stop, and the store has an R5 window but no
second stop. A restart between the two commits has the same effect.
A valid recovery received next cannot resolve the original wait. The
original stop is durable, but the fact justifying an immediate page is not.
Replay accepts an early SQL page without that fact in stage_pages.

Store the triggering post and early decisions in one atomic journal unit.
Within it apply the pages before the post's warning marks. Give this a new
encoding for future frames and leave existing page frames, message IDs and
grouping readable as they stand. Test failed append, restart and retry on
both sides of the sync. No sender change is needed.

The first change I would make is to commit the evidence that ends a SQL wait
together with the decision to end it. There are currently two independent
accounts of which stops are waiting. The difference matters even with one
writer and a perfectly readable journal.

The timeline report's account of the same:

R7 and the SQL restart contract make the stored reports the basis of the
decision. Writer::post in src/ledger.rs commits and publishes GapPages for
gaps.ended before attempting the Post. For example, a second stop ends an
earlier wait. If the page sync succeeds and the post append runs out of
space, the sender gets a failure, yet the owner already has the warning,
the digest has a stop, and the R5 window is open. A crash between appends
has the same effect. The store contains no second stop to explain the
early page. A timely running report arriving before the retry cannot undo
it. Windows::stage_pages accepts an early SQL page on replay without that
evidence.

Make the early pages and the triggering post one durable decision. Stage
the pages first in memory so the new stop still counts in the right window.
A new record variant can hold the ordered decisions for future commits.
Keep decoding old standalone pages and preserve existing message membership
and ids. Exercise failure between the two current writes and reopen the
store to check the decision, digest and retry together.

## STORE-002 - An early SQL page settles at most one batch of holds

Source scope: store, settings.

There is a second limit here. `Windows::pages_of` uses `pages`, which returns at most one 4 MiB batch. Deadline settlement loops, but `decide_post` calls it once. If a loss report ends more than one batch of pending SQL holds, the remainder can wait until their deadlines even though the post ended them all. This needs an unusually large number of distinct services on one host. Account for the full set in the transaction design, for example by storing a compact indication that all that host's pending SQL holds ended and reconstructing their fixed order from the prefix.

The settings report's account of the same:

There is a second mismatch here. Windows::pages_of uses the same 4 MiB
batch limit as pages_due. The deadline path loops in settle. The early
path takes one batch and proceeds. A host-wide loss ending more than one
batch of waits leaves the remainder pending even though SqlServers::take
discards all services. This is a remote case for a small fleet. Test it
with a reduced batch limit and ensure the complete decision is represented
before the post advances the service history.

## STORE-003 - A retired heartbeat becomes current again after a clock correction

Source scope: store, timeline.

Under "Current state" in `reference/protocol.md`, a current sample more than two minutes ahead of a later arrival is retired. The next fresh sample becomes current regardless of its sent time.

- At 12:00 store a fresh heartbeat sent at 12:00.
- Set the receiver back to 11:55. Store a new, late heartbeat for the same host sent at 11:45. The old sample is now five minutes ahead. The late one cannot itself become current.
- At 11:59 store a fresh heartbeat sent at 11:59 with different state.

`Index::current_at` only filters a lookup. `Index::fold` leaves the 12:00 entry in `current` across the late post. At 11:59 it passes the filter again, so `becomes_current` rejects the 11:59 sample. The dead-man accepts it as fresh while the digest and the next queue comparison still use the old sample. Reopening between the last two posts produces the same result. The existing forward-and-back test never stores a current sample while the clock is ahead.

Make retirement a lasting effect of folding a committed arrival. Apply the same rule during replay, respecting the stored current bits of older frames. Test both paths with a nonzero old queue and verify the old baseline cannot generate a drain or backlog.

The timeline report's account of the same:

"Current state" in reference/protocol.md retires a heartbeat whose sent
time lies more than two minutes ahead at a later arrival. The next fresh
heartbeat is to become current regardless of sent time.

Store a current heartbeat sent and received at 12:00. Set the receiver
clock back and commit a non-fresh heartbeat at 11:55. At 11:59 receive a
fresh heartbeat sent at 11:59. Index::current_at filters the 12:00 sample
out at 11:55, but Index::fold never removes it. At 11:59 it passes the
filter again, so becomes_current rejects the fresh 11:59 sample. The
dead-man and Recent advance last_fresh, while state, queue baseline and
versions still come from 12:00. This also happens across replay.

Retire the baseline on a committed arrival that crosses the boundary.
Keep the episode history independent. Test with different queue counts
and reporter versions, and with a restart after the 11:55 frame. Existing
coverage of a fresh replacement during the rollback misses the return
inside the two-minute margin.

## STORE-004 - Resolving the data directory can silently fall back to a moving path

Source scope: store.

`Root` in `src/data.rs` promises that retargeting a data symlink cannot split the lock and the store. `Root::at` uses `canonicalize(...).unwrap_or_else(...)` for every error. It does not remember that resolution failed. If the data symlink is briefly dangling at resolution and valid by `lock`, the directory check and lock succeed through the unresolved path. A further deployment switch before `Journal::open` makes the two operations use different directories. This requires a changing installation during startup. A missing directory that stays missing is handled correctly.

Require successful resolution for a writer before taking the lock and derive all subsequent paths from that same resolved root. Preserve any missing-directory diagnostics needed by the read-only commands. Test by making the target available between root construction and locking.

## STORE-005 - The benchmark generator can drop a promised weekly detection

Source scope: store.

The method in `reference/performance.md` promises a weekly detection per host and the workload requested by the generation command.

`schedule` selects one detection batch. The resend branch in `generate_store` can replace that exact batch with the previous events. I reproduced the generator's unsigned 64-bit random draws in memory for one host, 120 batches a day and mean five events. On zero-based day 98 the selected batch is 91 and takes the resend branch with a previous batch available. No new detection is produced that week. Reserve the detection batch before choosing resends and assert the weekly total.

## STORE-006 - The benchmark reuses or mixes stores made with other parameters

Source scope: store.

The generator header says existing cases are refused. `resume` actually reads only the start and next day. `scripts/store-bench.py generate` skips the entire run when an existing progress file says done, even if the requested parameters have changed. It reports success for the old store. An unfinished case can mix workloads, and the in-memory previous batch is lost at each process boundary. Persist and compare the workload specification and generator version, distinguish completed cases from resumable ones, and make the previous-batch choice reproducible across resumes.

The identity-ops report has this too, at the end of its account of the failed benchmark launch, next in this document.

## STORE-007 - A failed benchmark launch aborts the measurement

Source scope: store, identity-ops.

In `scripts/store-bench.py::run_once`, if the receiver exits before listening and `proc.poll()` observes it, that call has already reaped the child. The unconditional `os.wait4` then raises `ChildProcessError` instead of returning the promised miss and exit status. Use one owner for reaping and collecting usage, including early exits. Test with a child that exits immediately.

The identity-ops report's account of the same:

scripts/store-bench.py promises to report a readiness miss and exit status. run_once calls Popen.poll in the read loop and again before SIGTERM. If the child has already exited, poll reaps it. The unconditional os.wait4 then raises ChildProcessError. I reproduced that sequence with a short-lived failing child. The run loses the result and skips subsequent repetitions. Lines already consumed before EOF are also missing from the diagnostic tail.

Use one owner for child collection, for example wait4 with WNOHANG and a saved result, and retain the stderr tail throughout. Exercise immediate failure, normal readiness and deadline expiry. The generate command also treats any completed progress marker for CASE as success even if HOSTS, DAYS, BATCHES, EVENTS or MESSAGE changed. Persist and compare the generation inputs before resuming or reusing a case.

## STORE-008 - The performance reference understates what grows with the store

Source scope: store.

`reference/performance.md` says everything outside the retry, post ID and event identity indexes is bounded. The ledger explicitly keeps distinct IPBan hashes, package rule IDs, unreadable channels and every note ID and digest. The note budget only bounds the arrival deque. Also, the journal header estimates well under 1 MB per day for five hosts, while the measured pilot in the performance reference is about 9.7 MB in two days. Update the capacity description and distinguish measured traffic from estimates.

## STORE-009 - time::now truncates pre-epoch instants toward zero

Source scope: store.

`time::now` truncates the magnitude of a pre-epoch duration before negating it. One nanosecond before the epoch becomes tick zero, whereas parsing `1969-12-31T23:59:59.999999999Z` gives tick -1 and Unix second -1. This is a conversion inconsistency at negative sub-tick instants, with little relevance to the live receiver. Use floor division on signed elapsed nanoseconds and check the two sides of the epoch.

## STORE-010 - The benchmark accepts a mean of zero events

Source scope: store.

The bench's `Spec::parse` accepts a mean of zero events. With a nonempty batch schedule, `events` computes twice that mean minus one in unsigned arithmetic. The range is invalid before sampling starts. Reject zero for a requested nonempty workload and reject message selectors outside the documented 0 or 1.
