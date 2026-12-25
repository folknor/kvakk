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

The same label is also what a type 7 is evidence for, so respelling a
known logon's account has two effects on reconnects. `Unlocks::add` in
`src/unlocks.rs` recognises the other half of a split token through
`logins::token`, which hashes the stored label, and `Unlocks::spend`
compares labels.

- One unlock counts two reconnects. With `DOM\adm` listed at an address,
  store the first half of a split type 7 at t=0 and a 4778 from there at
  t=0, which is counted. Restart with the entry spelled `dom\adm`. Store
  the second half at t=1s and another 4778 claiming that address at t=3s.
  The second half is kept as a new unlock, the first half is too far from
  the second 4778 to stand against it, and the 4778 is counted.
  "Known logons" in `reference/protocol.md` says that the two halves of a
  split token are one unlock.
- A genuine reconnect notifies. An unlock stored under the old spelling
  stands against a 4778 judged under the new one, though both name the
  same account and address.

Both take a restart with a respelled entry between events seconds apart by
their own times. A separation of matching identity from label covers them
only if it reaches `src/unlocks.rs`. Read in the source, not reproduced.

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
