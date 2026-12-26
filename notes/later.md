# Later

Things kvakk might do, not promised anywhere. Set aside from the findings
because each would make kvakk claim something new, and is the owner's to rule
on.

## Canarytokens webhook as an alert source (kvakk#5)

Deferred by the owner (2026-12-14) until the decoy rollout is scheduled.
Canarytokens catches bait used from the attacker's own machine, which no
Windows event can show; kvakk would put that alert on the same channel and in
the same store and digest as the hosts' alerts. It costs a third public
endpoint, authenticated by a secret in the URL (Canarytokens sends no
headers), so R1 changes and the path must never be logged. Until then,
Canarytokens' own email alerts cover it.

## Cached RDP and unlock logons

Requirement 11 selects logon types 2, 10 and 11. RDP with cached
credentials is type 12 (CachedRemoteInteractive) and unlock is 7 or 13. A
type-12 RDP logon is never sent, and if a sender did send it kvakk would
call it a sender defect at critical. Widening the selection changes R11 and
the protocol's "Logons" section on both sides of the wire.

## Alert when an expected ZFS pool is not there

`zpool list` shows imported pools only. A pool that did not import at boot, or
was exported and forgotten, is left out of a listing that succeeds, and
nothing alerts; the protocol's "Linux reporters" says it is not noticed.
Noticing it takes a list of the pools a host should have, stated by the owner
in the reporter's config, and a report for each one that is not listed. The
reporter remembering which pools it once saw was declined.

## Watch IPsec rules

The Windows Firewall writes changes of connection security rules to a channel
of its own, `ConnectionSecurity`, which no sender reads, and the protocol says
they go unseen. Requirement 13 names firewall rules and profile settings only,
so watching these would widen it.

## Bound a flood of distinct alert keys

R5 groups alerts per key, so many distinct threat names, event IDs or
claimed host names still alert once each: a sender (or an attacker holding a
host token) varying the key gets one phone notification per variant.
Bounding that needs its own policy, decided at commit like every other
decision, e.g. a cap on new windows per host per hour with one summary for
the overflow.

## Bound what one sender may store

Any token or enrolled node may post as many new posts as the writer can sync,
all kept for good. What is limited is the size of a body and how many are in
flight; only notes have a budget. What one sender stores takes disk, memory for
its retries and event identities, and replay time, all shared by every host,
and revoking its token gives none of it back. A disk-backed index would bound
part of the memory and neither of the others. It takes a compromised or runaway
sender posting for hours. A bound per host and day, answered so that a correct
sender keeps the post queued, would contain it, but it changes the wire
contract and holds back a real incident's events.

## Watcher clock skew detection

The watcher assumes NTP and detects no skew. The receiver may then report
the watcher silent while the watcher reports healthy, and the opening mail's
"since" time uses the skewed clock. Comparing against the receiver's clock
or its HTTP `Date`, and logging or opening an incident past about 60 s,
would make skew visible.

## Watcher service watchdog

The watcher sends READY=1 with no STATUS= and no watchdog. Restart=on-failure
without WatchdogSec does not restart a wedged coordinator (blocking pool
exhaustion, say); the receiver's dead-man only notices stopped heartbeats after
15 minutes.
