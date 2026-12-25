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

## RULES-001 - A SQL stop can still count as waiting after it paged or was never held

Source scope: timeline, store, settings.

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

The store report's account of the same:

"Sysmon and services" gives an explained stop 15 minutes to recover. A warning window and a pending wait have different effects on subsequent stops.

When a hold times out, `Index::fold` applies the page to the windows and digest and returns without touching `self.sql`. `SqlServers::take` only advances on events posts. Its `Service::open` survives indefinitely if there is no further transition or loss report. It can also be created for a stop that `hold_sql_stops` downgraded to an ordinary warning under an existing window, since the fold reconstructs transitions from channel, provider and ID.

For a visible difference, let an explained stop time out. After its warning window expires, send a new shutdown, stop and running report with a valid intervening boot in one post. Give the first stop no stated post-stop boot and omit any intervening service report. The old open entry survives `booted`. In `transition`, it makes `before.is_empty()` false, so the new stop warns immediately even though all its own restart evidence is present. The old warning has already been delivered. The same state is rebuilt on restart.

Keep the service's transition time and spent shutdowns, but reconcile pending waits with the actual holds after each commit. If an unobserved start is intended to disqualify the next restart even after paging, specify that separately and test it. Today the protocol describes this exception while a stop waits.

The settings report's account of the same:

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

## RULES-002 - A change that is no sensor flag can open a sensor hold by itself

Source scope: timeline, store, settings.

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

The store report's account of the same:

R2 and R13 and "Defender's network sensor flag while it updates" restrict the exception to specific old values. Another change sharing the warning key can join a hold. That distinction matters when there is no qualifying set.

Use just the `other` and `flag_new` pair from the ledger's existing mixed flag test on a server with no previous hold or window. The old value names `NIS\Other`. The new one sets `NIS\Consumers\IPS\DisableBmNetworkSensor` to 1 under Defender's full root. `settings::update_flag` rejects this pair. Nevertheless the fallback for **every** server `DefenderChanged` in `Index::verdicts` constructs a held candidate. `What::held_warning` tests the normalized new threat alone, and `Windows::flag_holding` returns true even with no pending hold if there is no open window. The isolated change waits seven minutes. A subsequent nearby platform update can resolve it without the warning ever appearing.

Decide which keys have a qualifying new, unexplained set before assigning verdicts. Allow a nonqualifying change to join only such a group or an existing pending hold. Test the isolated pair, both orders of the mixed pair, and a duplicate qualifying set beside a new unrelated change.

The settings report's account of the same:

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

## RULES-003 - The ten-minute platform history keeps only 64 updates

Source scope: timeline, store, settings.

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

The store report's account of the same:

The same protocol section says an update received no more than ten minutes before the post counts if its event time is within two minutes of the flag.

`Index::fold_updates` keeps only 64 updates. Store 65 distinct updates in one batch, with only the first near the flag by event time. A flag in the next post a minute later waits and can warn. The source acknowledges this tradeoff, but the protocol promises the match. A batch may contain 500 events. Retain all evidence in the promised interval or document the limit and the resulting extra warnings.

The settings report's account of the same:

Index::fold_updates keeps at most 64 entries per host. After 65 distinct
update events within ten arrival minutes, a flag near only the first
event can wait and page. R13 and the protocol give the time bound alone.
The code acknowledges this trade. Either retain all qualifying times
or document the limit and its effect.

The section meant is "Defender's network sensor flag while it updates" in reference/protocol.md.

## RULES-004 - A platform update stamped far ahead still counts after a clock setback

Source scope: store, settings.

The same protocol section says an update received no more than ten minutes before the post counts if its event time is within two minutes of the flag.

Both retention and lookup use signed `arrival.saturating_sub(at) <= UPDATE_EVIDENCE`. After a rollback an update stamped hours ahead still passes. For example, receive a queued update at 15:00, correct the receiver to 12:00 and receive the related flag at 12:01. Even a three-hour discrepancy qualifies. This conflicts with "The answers" on time decisions after a large clock setback. Define the permitted rollback tolerance and enforce it in both places. Include a reopen between posts.

The settings report's account of the same:

Both fold_updates and update_flags compare signed saturating subtraction
only to an upper bound. After a large backward clock correction a stored
arrival far in the future still qualifies. This conflicts with the
store step's clock rollback rule. Bound the backward distance as well,
with a test just inside and outside the ten-minute tolerance.

The section meant is "Defender's network sensor flag while it updates" in reference/protocol.md.

## RULES-005 - An empty channel is mistaken for a known unrelated log

Source scope: settings.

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

## RULES-006 - SQL loss can leave the time cutoff behind the loss

Source scope: settings.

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

## RULES-007 - Package history can reverse an explicit firewall warning

Source scope: settings.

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

## RULES-008 - A firewall rule put back under another freed ID warns

Source scope: settings.

The put-back rule permits an ID that is not known to be in use, within
ten minutes by event time. Firewall::rule imposes two further constraints.

Delete A and B with different properties, then add A's exact properties
under B's now free ID. Use the same SYSTEM writer throughout. The inner
search rejects A because B has an outstanding deletion, even though B
is absent from the live rules map. B's deletion cannot match the new
state. The final retain discards B's deletion anyway. Match against
unused IDs using the live map and invalidate B's deletion on reuse.

## RULES-009 - A matching put-back at the ten-minute edge warns after a half-second reversal

Source scope: settings.

A delete at second 0, unrelated rule at 600.5 and matching add at 600
have increasing record numbers. The half-second reversal is explicitly
allowed. The unrelated event already pruned the deletion. Retain through
RESTORE plus the allowed one-second slack and check the exact interval
separately at match time. Include a control at 600 plus one tick.

## RULES-010 - platform_version accepts a folder with no version

Source scope: settings.

settings::platform_version checks a leading digit and a character set.
A folder such as `Platform\\4.18--` passes despite having no version
suffix after the dash. This turns bookkeeping into a reported install
and supplies evidence to the sensor rule. Parse the documented version
components and optional suffix. defender_engine already parses a
closely related grammar.

## RULES-011 - The phone can omit a managed exclusion list or its old value

Source scope: timeline, settings.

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

The settings report's account of the same:

"Security settings" requires managed list data as written and omission of
an individual entry's placeholder. settings::changed preserves the list
for the threat. In src/text.rs defender_change_text receives only a
boolean from names_exclusion and guesses from numeric syntax. A managed
ExcludedExtensions list containing just `001` disappears from the line,
and a nonnumeric entry placeholder is printed. The branch also omits the
old list on a rewrite. Render from the parsed entry or list classification
and show the old and new list using the documented truncation. Check the
actual alert line as well as the stored threat.

## RULES-012 - Two briefly unreadable channels can become one in the digest

Source scope: timeline.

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

## RULES-013 - A case-only staff edit counts one linked logon twice

Source scope: classify.

`reference/protocol.md`, "Linked tokens", requires matching staff status
and byte-identical event fields. "Logons" makes the configured account
case-insensitive and preserves its spelling for the digest.

Take a reciprocal pair of otherwise identical eligible 4624s one tenth
of a second apart. Store the first with staff entry `D\Alex`. Restart
with that entry written `D\ALEX` and receive the second half in the next
post. Leave both events' account fields unchanged. Both qualify as staff.
The expected result is one staff count under the first spelling and a
stored-only second half. Instead the digest gets two rows of one each.

In `src/logins.rs`, `by_account` returns the configured spelling.
`tokens` passes it to `token`, which includes its exact bytes in
`Token.context`. Replay in `src/ledger.rs` reconstructs the first
candidate with the old spelling. The second fails `Token::mates` solely
on the label. The same distinction affects a known RDP entry whose
account spelling changes while its address stays the same.

Separate matching identity from the display label. Keep the exact event
comparisons and distinguish known program entries by their actual matching
rules. Test a restart between halves and another after the pair, including
a genuinely changed status as a negative control. Preserve earlier stored
decisions when rebuilding the unmatched queue. In particular, consuming
two historical first halves under a new comparison would change the
evidence available to later posts.

## RULES-014 - A Tamper Protection requirement turned off can still produce a clearing

Source scope: classify, timeline.

`reference/protocol.md`, "POST heartbeat", says a rule the config stops
checking is never reported cleared. The code distinguishes dropping the
requirement from later observing protection on. The text misses that
distinction.

Open a TamperOff episode with a current false reading on a host that
requires it. Restart with `tamper = false`. A further false reading leaves
the episode alone, as the ledger test
`the_tamper_expectation_is_fixed_at_commit` would suggest. Now send a
current true reading with the requirement still off.

`rules::state` consults the expectation when opening. In contrast,
`StateRule::is_recovered` tests only for a true reading. The ledger sends
that live key to `Windows::decide`, which records a clearing for the open
episode. `rules::shown` emits it at Info. The existing test checks the
findings alone and never exercises the true reading or the clearing.

I would keep the positive-evidence behavior and correct the protocol.
The config edit itself proves nothing, but a current true reading proves
the condition ended. Test the clearing and a subsequent relapse after
re-enabling the requirement.

The timeline report's account of the same:

"State rules" says a rule the config stops checking is never reported
cleared. Open TamperOff, restart with tamper false, then receive a
current sample reporting tamper true. StateRule::is_recovered checks
the sample alone and Windows::decide closes the old episode. The
recovery is genuine positive evidence. If that is intended, narrow the
documentation to say that changing the config alone never clears it.

## RULES-015 - The documented one-address rule is ambiguous in configuration

Source scope: classify.

Requirements point 11, the README and "Known logons" describe one expected
address per account on a host. `LoginRules::known` enforces uniqueness of
the account and address pair. Two entries with the same folded account
and different addresses load. Both are used by `Logins::known`. The
existing duplicate test covers two spellings of the same address.

This matters when replacing a workstation. Leaving the previous row in
place is accepted as an additional configured source. Decide whether one
address is a host-level invariant or just the shape of each entry. If the
former, diagnose repeated folded accounts at load and check existing
configs before rollout. If multiple addresses are intended, document the
set and test two distinct sources for the same account.

## RULES-016 - The hex reader for registry numbers accepts a plus sign

Source scope: classify.

`src/numbers.rs` describes registry data as unsigned decimal or hex
digits after the prefix. The decimal branch checks every byte, while
the hex branch passes a nonempty suffix directly to
`u64::from_str_radix`, which accepts a leading plus. Thus `0x+10`
becomes 16, including in the 5007 value renderer in `src/text.rs`.
Use the same ASCII hex digit check as the linked-token and ZED GUID
readers. Cover both prefix cases, signs, leading zeros and overflow.

## RULES-017 - The bounds claimed for staff and known rows hold for one config only

Source scope: classify.

The bounds claimed for staff and known rows in `src/digest.rs` and
`src/record.rs` apply to one loaded configuration. A digest window
spans restarts. One hundred distinct staff labels before a config
replacement and one new label afterwards produce 101 rows on a host
kept in the watch. Replay accumulates the stored labels and the rows
collector emits them all. This is correct for historical accounting.
Correct the bound comments and test the window across a reload. Keep
every stored label. The separate rendered line limit in
`reference/delivery.md` still applies.

## RULES-018 - The introduction of sysmon.rs predates known processes

Source scope: classify.

The introductory comments in `src/sysmon.rs` also predate known
processes. They call every non-stop event critical, while
`rules::classify_fields` and the protocol agree that a matching Sysmon 1
is counted. The implementation agrees with the detailed contract here.

## RULES-019 - Linux device names are cut at 80 characters, not the documented 200

Source scope: timeline.

"Messages" in reference/delivery.md gives a default cut of 200
characters. linux_details uses named for device, pool, vdev path and
state, cutting at 80. Two long device paths differing at character 81
can read identically, even merge into one repeated line in a mixed
batch of otherwise identical readings. The Linux contract specifies
no 80-character exception. Apply the promised cut or document the
shorter one. Keep grouping fixed.

## RULES-020 - Fill messages say past a level that is inclusive

Source scope: timeline.

The fill comparisons are inclusive. At exactly 80 percent under the
defaults, fill_text, headline and opening_text say "past" the warning
level. Use "at or above" in all three. A separate case worth wording
explicitly is a reading of 85 after 95. The critical episode is still
open by design, but the digest's "85% full, critical level reached"
does not distinguish the earlier peak from the current reading.

## RULES-021 - Module comments still describe withdrawn or incomplete time decisions

Source scope: timeline.

The digest module introduction and Writer::settle still describe a
daily proof of phone delivery. R6 and reference/delivery.md explicitly
withdrew that claim. The deadman module introduction calls silence the
only decision driven by time, despite summaries, hold pages and digests.

The delivery report names the same comment in `Writer::settle`.
