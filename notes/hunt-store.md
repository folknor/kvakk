# Store correctness review

The first change I would make is to commit an early SQL page and its evidence together. The current writer can publish a decision that survives the loss of the post it was based on.

I traced the live writer, frame codec, recovery, index, history reader and relevant neighbouring folds. The cases below are source traces unless otherwise indicated. I ran an in-memory calculation of the benchmark schedule. I did not run the Rust suite or inject filesystem faults because those runs write files beyond this report.

## 1. An early SQL warning can outlive the post that caused it

The store invariant requires the post to be stored before anything acts on it. The protocol's "The answers" promises that a write refused for space and rolled back stores nothing. "Sysmon and services" says a second stop ends a pending hold and counts in the resulting window.

Take the second-stop case from `a_held_stop_whose_service_does_not_come_back_warns` in `src/ledger.rs`. The first post has a shutdown and a stop. Before the 15 minutes are up, a second post reports another stop. In `Writer::decide_post`, the writer derives `gaps.ended` from that second body, commits a separate `GapPages` frame, folds it and publishes it. Only then does it call `commit_with` for the second body.

Let the small page fit and the following post write run out of space. The rollback in `Framed::roll_back` returns to the synced end **after the page**. The sender gets 503. The owner has the warning, the digest counts it and the R5 window is open, yet the store has no evidence for ending the wait early. Exiting between the two writes has the same effect. On restart `Windows::stage_pages` explicitly allows a SQL page before its deadline. A valid running report arriving before the resend now finds no hold to resolve. Waiting to publish until the second sync would still leave the page on replay.

Store the early pages and the deciding post in one new frame layout. Stage the page effects first on a temporary view so the second stop still counts in the window. Give this layout a fixed publication order and teach history and claims to read it. Keep old page and post frames and their message identities intact. Test loss of space and every incomplete prefix of the new frame, followed by recovery and a running report. The old hold should remain until the whole decision is present.

There is a second limit here. `Windows::pages_of` uses `pages`, which returns at most one 4 MiB batch. Deadline settlement loops, but `decide_post` calls it once. If a loss report ends more than one batch of pending SQL holds, the remainder can wait until their deadlines even though the post ended them all. This needs an unusually large number of distinct services on one host. Account for the full set in the transaction design, for example by storing a compact indication that all that host's pending SQL holds ended and reconstructing their fixed order from the prefix.

## 2. A retired heartbeat comes back after a clock correction

Under "Current state" in `reference/protocol.md`, a current sample more than two minutes ahead of a later arrival is retired. The next fresh sample becomes current regardless of its sent time.

- At 12:00 store a fresh heartbeat sent at 12:00.
- Set the receiver back to 11:55. Store a new, late heartbeat for the same host sent at 11:45. The old sample is now five minutes ahead. The late one cannot itself become current.
- At 11:59 store a fresh heartbeat sent at 11:59 with different state.

`Index::current_at` only filters a lookup. `Index::fold` leaves the 12:00 entry in `current` across the late post. At 11:59 it passes the filter again, so `becomes_current` rejects the 11:59 sample. The dead-man accepts it as fresh while the digest and the next queue comparison still use the old sample. Reopening between the last two posts produces the same result. The existing forward-and-back test never stores a current sample while the clock is ahead.

Make retirement a lasting effect of folding a committed arrival. Apply the same rule during replay, respecting the stored current bits of older frames. Test both paths with a nonzero old queue and verify the old baseline cannot generate a drain or backlog.

## 3. A change that fails the sensor flag predicate can open a hold on its own

R2 and R13 and "Defender's network sensor flag while it updates" restrict the exception to specific old values. Another change sharing the warning key can join a hold. That distinction matters when there is no qualifying set.

Use just the `other` and `flag_new` pair from the ledger's existing mixed flag test on a server with no previous hold or window. The old value names `NIS\Other`. The new one sets `NIS\Consumers\IPS\DisableBmNetworkSensor` to 1 under Defender's full root. `settings::update_flag` rejects this pair. Nevertheless the fallback for **every** server `DefenderChanged` in `Index::verdicts` constructs a held candidate. `What::held_warning` tests the normalized new threat alone, and `Windows::flag_holding` returns true even with no pending hold if there is no open window. The isolated change waits seven minutes. A subsequent nearby platform update can resolve it without the warning ever appearing.

Decide which keys have a qualifying new, unexplained set before assigning verdicts. Allow a nonqualifying change to join only such a group or an existing pending hold. Test the isolated pair, both orders of the mixed pair, and a duplicate qualifying set beside a new unrelated change.

## 4. The ten-minute platform update rule has two undocumented exceptions

The same protocol section says an update received no more than ten minutes before the post counts if its event time is within two minutes of the flag.

- `Index::fold_updates` keeps only 64 updates. Store 65 distinct updates in one batch, with only the first near the flag by event time. A flag in the next post a minute later waits and can warn. The source acknowledges this tradeoff, but the protocol promises the match. A batch may contain 500 events. Retain all evidence in the promised interval or document the limit and the resulting extra warnings.
- Both retention and lookup use signed `arrival.saturating_sub(at) <= UPDATE_EVIDENCE`. After a rollback an update stamped hours ahead still passes. For example, receive a queued update at 15:00, correct the receiver to 12:00 and receive the related flag at 12:01. Even a three-hour discrepancy qualifies. This conflicts with "The answers" on time decisions after a large clock setback. Define the permitted rollback tolerance and enforce it in both places. Include a reopen between posts.

## 5. The SQL service history keeps waits that the ledger has finished

"Sysmon and services" gives an explained stop 15 minutes to recover. A warning window and a pending wait have different effects on subsequent stops.

When a hold times out, `Index::fold` applies the page to the windows and digest and returns without touching `self.sql`. `SqlServers::take` only advances on events posts. Its `Service::open` survives indefinitely if there is no further transition or loss report. It can also be created for a stop that `hold_sql_stops` downgraded to an ordinary warning under an existing window, since the fold reconstructs transitions from channel, provider and ID.

For a visible difference, let an explained stop time out. After its warning window expires, send a new shutdown, stop and running report with a valid intervening boot in one post. Give the first stop no stated post-stop boot and omit any intervening service report. The old open entry survives `booted`. In `transition`, it makes `before.is_empty()` false, so the new stop warns immediately even though all its own restart evidence is present. The old warning has already been delivered. The same state is rebuilt on restart.

Keep the service's transition time and spent shutdowns, but reconcile pending waits with the actual holds after each commit. If an unobserved start is intended to disqualify the next restart even after paging, specify that separately and test it. Today the protocol describes this exception while a stop waits.

## 6. Resolving the data directory can silently fall back to a moving path

`Root` in `src/data.rs` promises that retargeting a data symlink cannot split the lock and the store. `Root::at` uses `canonicalize(...).unwrap_or_else(...)` for every error. It does not remember that resolution failed. If the data symlink is briefly dangling at resolution and valid by `lock`, the directory check and lock succeed through the unresolved path. A further deployment switch before `Journal::open` makes the two operations use different directories. This requires a changing installation during startup. A missing directory that stays missing is handled correctly.

Require successful resolution for a writer before taking the lock and derive all subsequent paths from that same resolved root. Preserve any missing-directory diagnostics needed by the read-only commands. Test by making the target available between root construction and locking.

## 7. Benchmark generation can silently measure a different workload

The method in `reference/performance.md` promises a weekly detection per host and the workload requested by the generation command.

- `schedule` selects one detection batch. The resend branch in `generate_store` can replace that exact batch with the previous events. I reproduced the generator's unsigned 64-bit random draws in memory for one host, 120 batches a day and mean five events. On zero-based day 98 the selected batch is 91 and takes the resend branch with a previous batch available. No new detection is produced that week. Reserve the detection batch before choosing resends and assert the weekly total.
- The generator header says existing cases are refused. `resume` actually reads only the start and next day. `scripts/store-bench.py generate` skips the entire run when an existing progress file says done, even if the requested parameters have changed. It reports success for the old store. An unfinished case can mix workloads, and the in-memory previous batch is lost at each process boundary. Persist and compare the workload specification and generator version, distinguish completed cases from resumable ones, and make the previous-batch choice reproducible across resumes.
- In `scripts/store-bench.py::run_once`, if the receiver exits before listening and `proc.poll()` observes it, that call has already reaped the child. The unconditional `os.wait4` then raises `ChildProcessError` instead of returning the promised miss and exit status. Use one owner for reaping and collecting usage, including early exits. Test with a child that exits immediately.

## Smaller discrepancies

- `reference/performance.md` says everything outside the retry, post ID and event identity indexes is bounded. The ledger explicitly keeps distinct IPBan hashes, package rule IDs, unreadable channels and every note ID and digest. The note budget only bounds the arrival deque. Also, the journal header estimates well under 1 MB per day for five hosts, while the measured pilot in the performance reference is about 9.7 MB in two days. Update the capacity description and distinguish measured traffic from estimates.
- `time::now` truncates the magnitude of a pre-epoch duration before negating it. One nanosecond before the epoch becomes tick zero, whereas parsing `1969-12-31T23:59:59.999999999Z` gives tick -1 and Unix second -1. This is a conversion inconsistency at negative sub-tick instants, with little relevance to the live receiver. Use floor division on signed elapsed nanoseconds and check the two sides of the epoch.
- The bench's `Spec::parse` accepts a mean of zero events. With a nonempty batch schedule, `events` computes twice that mean minus one in unsigned arithmetic. The range is invalid before sampling starts. Reject zero for a requested nonempty workload and reject message selectors outside the documented 0 or 1.
