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

## STORE-008 - The performance reference understates what grows with the store

Source scope: store.

`reference/performance.md` says everything outside the retry, post ID and event identity indexes is bounded. The ledger explicitly keeps distinct IPBan hashes, package rule IDs, unreadable channels and every note ID and digest. The note budget only bounds the arrival deque. Also, the journal header estimates well under 1 MB per day for five hosts, while the measured pilot in the performance reference is about 9.7 MB in two days. Update the capacity description and distinguish measured traffic from estimates.
