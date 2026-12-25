# Settings, remembered firewall rules and SQL Server stops

Static review of classification, commit, replay, hold settlement and the
phone and digest consumers. The examples below are regression cases traced
through the source. I did not run tests or change the implementation.

The first change I would make is to commit the evidence that ends a SQL wait
together with the decision to end it. There are currently two independent
accounts of which stops are waiting. The difference matters even with one
writer and a perfectly readable journal.

## 1. An early SQL page can survive without the evidence that caused it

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

There is a second mismatch here. Windows::pages_of uses the same 4 MiB
batch limit as pages_due. The deadline path loops in settle. The early
path takes one batch and proceeds. A host-wide loss ending more than one
batch of waits leaves the remainder pending even though SqlServers::take
discards all services. This is a remote case for a small fleet. Test it
with a reduced batch limit and ensure the complete decision is represented
before the post advances the service history.

## 2. SQL still treats a paged or never-held stop as waiting

"Sysmon and services" limits the wait to 15 minutes and says a second
service sharing the display name conflicts while the first waits.

SqlServers::transition creates Service.open on the strength of a 17147 and
stop. Index::hold_sql_stops can then decline the hold because a warning
window is open. Index::fold_events runs take again, which reads the event
triple regardless of the final kind. It recreates the open stop anyway.
Likewise Index::fold applies a deadline page to Windows and returns for
GapPages without retiring Service.open. Replay reproduces both outcomes.

For a clean example, let service A's hold page by timeout and let its R5
window expire. No start was reported. A different service B with the same
display name now reports its own 17147, stop and valid recovery in one post.
Use no boot on A's stop post, so B's boot is the first one seen after A.
The scan of other services finds A in `before`. B warns even though it
qualifies for kind 55 and no wait or window remains. With no new transition
or second stated boot the stale state has no time limit.

Keep transition times and spent shutdown evidence independently. Carry a
wait across frames only for a stored kind 54 with a corresponding pending
hold. Retire it on every removal of that hold, including watch removal.
Exercise the same sequences live and after reopening the store.

## 3. An empty channel is mistaken for a known unrelated log

The event threat rules explicitly equate empty and absent Channel/channel.
Both history rules require a loss naming no log to invalidate history.

In src/firewall.rs step and src/sqlstop.rs step, Fields::one returns
Ok("") for a single empty value. Both predicates take the successful
comparison branch and return false. Missing and repeated fields take the
loss branch. The content reader accepts empty field values.

Compare System 104 with no Channel to the same record with one empty
Channel. After a known inbound allow, the latter leaves enough history
to count a subsequent ordinary delete as closed. During a SQL wait it
leaves the wait pending instead of paging it. The 104 itself still alerts.
The same discrepancy applies to sender 1 and 5 with empty channel.
Share one interpretation of an unknown log across the two folds. Test
absent, empty, repeated, matching and unrelated names in separate posts
and together with the rule or transition.

## 4. SQL loss can leave the time cutoff behind the loss

"Sysmon and services" says that after an unreadable event no 17147 up to
then explains a later stop. In sqlstop::read a Malformed verdict sets lost
without contributing a time. A transition dated too far ahead also sets
lost after its time has been filtered out. On loss, take clears the map
but advances floor only to the latest usable SQL or loss event time.

On a fresh host receive an unreadable event at noon, then a delayed post
with a previously unseen 11:59:30 shutdown and 11:59:40 stop. The floor
is still None. The stop is held despite both events predating the hole.
The same happens with a sufficiently old previous maximum. Clearing the
map only handles evidence that already arrived.

Define and persist a conservative cutoff for an undated loss using the
stored arrival when no reliable event time exists. Account explicitly for
sender clock skew. Test late evidence as well as evidence already in the
map, including after replay.

## 5. Package history can reverse an explicit firewall warning

R13 and "Security settings" say a different writer of an Emerging Threats
rule warns. In rules::classify the special case correctly returns
FirewallChanged. That result is also the input to Index::package_deletes.

Take a stored qualifying Teams package add. A later delete of its ID by
svchost as SYSTEM carrying an IPBan_EmergingThreats_ name qualifies as
RuleEvidence::Delete. The ledger changes the warning to PackageRuleDeleted.
The protection check in Firewall::rule cannot undo it. Even an add that
matched the package path but was judged an Emerging Threats warning can
teach package ownership, since package_evidence calls package_rule alone.

Distinguish a final warning from an ordinary event eligible for history
rules. Use the same precedence for package evidence rebuilt from old
bodies. Preserve the original kinds on disk. Test both the add and delete
with overlapping families and check the next decision after replay.

## 6. Two firewall restore cases warn despite matching evidence

The put-back rule permits an ID that is not known to be in use, within
ten minutes by event time. Firewall::rule imposes two further constraints.

- Delete A and B with different properties, then add A's exact properties
  under B's now free ID. Use the same SYSTEM writer throughout. The inner
  search rejects A because B has an outstanding deletion, even though B
  is absent from the live rules map. B's deletion cannot match the new
  state. The final retain discards B's deletion anyway. Match against
  unused IDs using the live map and invalidate B's deletion on reuse.
- A delete at second 0, unrelated rule at 600.5 and matching add at 600
  have increasing record numbers. The half-second reversal is explicitly
  allowed. The unrelated event already pruned the deletion. Retain through
  RESTORE plus the allowed one-second slack and check the exact interval
  separately at match time. Include a control at 600 plus one tick.

## 7. A different 5007 can open a sensor hold by itself

The sensor exception requires an empty old side, the same key or its
Default form. Another change sharing the warning key joins a hold.
settings::update_flag makes this distinction, but Index::verdicts tests
only the positive immediate match and otherwise tries What::held_warning
on every DefenderChanged event. That checks only the normalized new side.

With no pending hold or window, a change from another setting to the
sensor value alone becomes kind DefenderUpdateFlagHeld. A platform update
in the next post can count it as Defender's own. With the update in the
same post it waits instead. The existing ledger test includes a different
old side alongside genuine flags, so it does not test this distinction.

Decide eligibility to open per key from genuine new candidates first.
Then attach the other changes sharing a pending or newly opened hold.
Test the lone change and both orders in a mixed post.

## 8. Platform evidence differs from the documented rule

- settings::platform_version checks a leading digit and a character set.
  A folder such as `Platform\\4.18--` passes despite having no version
  suffix after the dash. This turns bookkeeping into a reported install
  and supplies evidence to the sensor rule. Parse the documented version
  components and optional suffix. defender_engine already parses a
  closely related grammar.
- Index::fold_updates keeps at most 64 entries per host. After 65 distinct
  update events within ten arrival minutes, a flag near only the first
  event can wait and page. R13 and the protocol give the time bound alone.
  The code acknowledges this trade. Either retain all qualifying times
  or document the limit and its effect.
- Both fold_updates and update_flags compare signed saturating subtraction
  only to an upper bound. After a large backward clock correction a stored
  arrival far in the future still qualifies. This conflicts with the
  store step's clock rollback rule. Bound the backward distance as well,
  with a test just inside and outside the ten-minute tolerance.

## 9. The phone can omit a managed exclusion list

"Security settings" requires managed list data as written and omission of
an individual entry's placeholder. settings::changed preserves the list
for the threat. In src/text.rs defender_change_text receives only a
boolean from names_exclusion and guesses from numeric syntax. A managed
ExcludedExtensions list containing just `001` disappears from the line,
and a nonnumeric entry placeholder is printed. The branch also omits the
old list on a rewrite. Render from the parsed entry or list classification
and show the old and new list using the documented truncation. Check the
actual alert line as well as the stored threat.

## Implementation direction

Parse the stored event list once into borrowed facts for the history
folds. The ledger currently clones the whole firewall map even for an
unrelated events post, computes SQL decisions twice on copies for a
server, then parses and folds again after commit. A per-post set of
changes to the touched rules and services could supply both the proposed
verdicts and the state installed after sync. Rebuild that state from the
stored decisions and evidence on replay. In particular, keep one owner
for pending waits and make the firewall classification explicitly say
whether a later history rule may change the verdict. These changes can
stay internal to the receiver.
