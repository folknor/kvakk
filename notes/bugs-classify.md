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

## CLASSIFY-008 - No newer event ID is listed for firewall profile setting changes

Source scope: classify.

The "numbers newer Windows builds write" (R13) are listed only for rule events;
no newer number is selected for profile setting changes (if one exists it
would alert as unrecognised critical, so not quiet, but at the wrong
severity and text).

## CLASSIFY-020 - 5007 sides keyed `Default\` instead of `HKLM\`

Source scope: raw XML captured from the deployment's hosts, 2026-12-15.

Some 5007 sides start `Default\` (`Default\ServiceStartStates = 0x0`,
`Default\ProductAppDataPath = ...`). Seen in four events on one host:
always `Default\` plus the bare value name, on one side only,
paired with the full `HKLM\SOFTWARE\Microsoft\Windows Defender\...` key of
the same name on the other; the owner's reading, not stated in the event:
the side where Defender has no registry value and uses its built-in
default. kvakk treats it as a different key, so a flip between the two
forms is a change from another key: judged on the new side alone. The
bookkeeping list alone counts `Default\<name>` as its full key, for the
two values seen flipping (`reference/protocol.md`, "Defender
bookkeeping"). A table control is matched by its last component, so a
`Default\`-keyed protective value is still judged. Open: what a protective
value's flip to `Default\` means for its effective state (removed, its
default applies), and whether that should be judged as a removal.

## CLASSIFY-022 - `Features\Controls\<n>` removals warn

Source scope: raw XML captured from the deployment's hosts, 2026-12-15.

Defender removed feature flags `HKLM\SOFTWARE\Microsoft\Windows
Defender\Features\Controls\<n>` (five in a row on one host, n = 417, 381,
277, 418, 203), each a 5007 warning. Frequency unknown; if they recur,
an owner ruling on counting them.
