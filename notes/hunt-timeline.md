# Timeline review

I traced the six timeline modules through classification, commit, replay and
publication. These are source traces and proposed regression cases. I did
not run the suite or modify the implementation. The highest priority is to
make the stored hold authoritative for SQL stops. Two independent histories
currently disagree about which stops are still waiting.

## A SQL stop can still be waiting after it paged

R12 and "A stop by a restart of the host" in reference/protocol.md give a
stop 15 minutes to recover. A second stop while it waits ends the wait.
Once the warning and its R5 window are over, a new restart with all the
required evidence should count.

1. Store a 17147 and a matching stop, with no subsequent boot stated yet.
   Let the hold page and the resulting empty R5 window expire.
2. Suppose the first start was never reported. On the next restart receive
   a new 17147, stop and running report, in that order, all in one post.
   Use the same service and display name. Put the 17147 one second before
   the stop, boot ten seconds after it and the start another minute later.
   This is the first post stating a boot after the old stop.
3. The new stop warns immediately. Its matching start has nothing to
   resolve. The digest counts a warning instead of a restart.

In src/dedup.rs, Windows::stage_pages consumes the hold. In src/ledger.rs,
Index::fold returns on GapPages without updating SqlServers. In
src/sqlstop.rs, booted records the first boot on the stale Open, then
transition puts that Open in before. Even with explained true, the new
stop cannot open because before is nonempty. The old key in Judged::ended
finds no page in Windows::pages_of. Replay restores the same disagreement.

There are other ways to create this state. A Watch can discard a hold
while Index::fold_watch keeps the SQL entry. SqlServers::take can also
keep an Open for a stop that Index::hold_sql_stops converted to a warning
under an existing window, or that a client counted. The SQL fold reconstructs
a wait from the events without consulting the final decision.

Keep the service's chronology and spent 17147s, but carry an unresolved
stop across frames only for an actual committed hold. Consume that state
on every page, resolution and watch removal. Test the sequence above both
live and with a restart after the page. Include a second case where the
first stop was counted on a client before promotion.

## A SQL page can be committed on evidence that never reaches the store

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

## A retired heartbeat can become current again without a new sample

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

## A change can start a network sensor hold without qualifying as a flag

R13 and "Defender's network sensor flag while it updates" distinguish a
qualifying set from another change with the same warning key. The latter
can join a hold. The old side of a qualifying set must be empty, the
same key or its Default form.

Consider a server with no hold, window or update. A readable 5007 has an
old side naming a different ordinary setting and a new side setting the
full DisableBmNetworkSensor key to 1. settings::update_flag rejects the
pair. Index::update_flags therefore omits the position. In Index::verdicts
the fallback for every DefenderChanged tries What::held_warning, which
checks the new threat alone. Windows::flag_holding returns true even with
no hold, so the change starts a seven-minute wait. A later matching
platform update can even count it as routine. With an update in the same
post it can instead wait for another update, since the pair failed the
immediate matching test.

Decide eligibility to open once per key and post from qualifying new
sets. Separately allow other changes sharing the key to join an actual
hold. Test a different old key alone, beside a qualifying set in either
order, and during a pending hold.

## The ten-minute platform history has an undocumented event limit

The same protocol section allows a matching update received within ten
minutes. Index::fold_updates retains only the last 64 update events per
host, including multiple writes of the same version. A backlog can bring
65 distinct update records in one post. Give the first an event time near
the flag and the remaining 64 times more than two minutes away. A flag
arriving in the next post one minute later waits and eventually warns
despite the stored match. The source comment acknowledges the false
warning. The protocol's eight-version limit concerns digest display only.

Keep the evidence for the promised interval, indexed by event time and
arrival, or explicitly document the additional limit. Test the 64th and
65th records with separate identities.

## Two briefly unreadable channels can become one

"The daily digest" in reference/delivery.md promises a count and longest
span per channel, with a display cut at 200 characters and eight channels
per host. Window::brief_gaps in src/digest.rs keys the map by the first
201 characters. Two channel names sharing 201 ASCII characters and
ending in different letters are distinct stored threats well below the
1024-byte limit. Resolve one after a minute and the other after five.
The digest reports one channel twice with a longest span of five minutes.
This also changes which channels fit under the cap.

Aggregate by the complete stored threat and cut only when forming GapRow.
Test both orders and the overflow count with nine channels.

## Managed exclusion lists lose the values needed to read a change

R13 and "Security settings" promise the old value and the managed list
as written. In src/text.rs, defender_change_text uses names_exclusion
for both entries and lists. That branch never calls was and guesses that
any numeric data is an entry placeholder. For Policy Manager's
ExcludedExtensions changing from abc to abc|def the alert shows the new
list without the previous one. For a new list containing just 123 it
shows no list at all. settings::changed already treats list items as
text. Removing a list through an empty new side also goes through the
generic number formatter, so an old item 001 reads as 1.

Expose the entry/list distinction from settings to the renderer. Preserve
both list values as text under the documented cut and omit only entry
placeholders. Verify additions, shrinkage, empty sides and numeric items.

## Other contract and wording discrepancies

- "State rules" says a rule the config stops checking is never reported
  cleared. Open TamperOff, restart with tamper false, then receive a
  current sample reporting tamper true. StateRule::is_recovered checks
  the sample alone and Windows::decide closes the old episode. The
  recovery is genuine positive evidence. If that is intended, narrow the
  documentation to say that changing the config alone never clears it.
- "Collection gaps" says a malformed read object acts as absent as a
  whole. src/content.rs read skips an empty channel name before parsing
  its value. An empty key with a non-time value alongside a valid channel
  time still lets that time resolve a hold or clear an episode. Validate
  every value before skipping empty names.
- "Messages" in reference/delivery.md gives a default cut of 200
  characters. linux_details uses named for device, pool, vdev path and
  state, cutting at 80. Two long device paths differing at character 81
  can read identically, even merge into one repeated line in a mixed
  batch of otherwise identical readings. The Linux contract specifies
  no 80-character exception. Apply the promised cut or document the
  shorter one. Keep grouping fixed.
- The fill comparisons are inclusive. At exactly 80 percent under the
  defaults, fill_text, headline and opening_text say "past" the warning
  level. Use "at or above" in all three. A separate case worth wording
  explicitly is a reading of 85 after 95. The critical episode is still
  open by design, but the digest's "85% full, critical level reached"
  does not distinguish the earlier peak from the current reading.
- The digest module introduction and Writer::settle still describe a
  daily proof of phone delivery. R6 and reference/delivery.md explicitly
  withdrew that claim. The deadman module introduction calls silence the
  only decision driven by time, despite summaries, hold pages and digests.

## Cost and maintenance observations

- lag::compare_fleet rescans all eligible hosts for each reporter and
  reparses every matching version. With one common reporter name this
  makes quadratic work on the store writer. Compute one maximum per
  name in the same pass as the Tailscale maximum, preserving the byte
  tie-break for equal versions. The oversized-digest retry also computes
  the entire comparison again before discarding it.
- A server events post can run SqlServers::take three times, twice on
  clones and once in the committed fold. Each relevant pass parses the
  body again. The two speculative judgments split responsibility for
  kinds and endings. Produce one proposed transition, reconcile it with
  R5, then fold the committed result. This would also give one place to
  enforce the SQL hold invariant above.
- Windows::fold scans every open window on every frame. Deadman::due_with,
  pages_due and Windows::due also scan their collections during settlement.
  The small fleet makes the host scan unsurprising. The event window count
  depends on distinct events, independent of fleet size. If profiling shows
  pressure, index both time boundaries and preserve inclusive equality,
  rollback behavior, commit-only expiry and deterministic batch ordering.
  I found no separate range or default mismatch in src/timing.rs.
