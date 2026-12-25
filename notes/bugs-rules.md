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
