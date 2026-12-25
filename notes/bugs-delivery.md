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

## DELIVERY-005 - New publications made during startup escape the journal

Source scope: delivery.

`reference/delivery.md`, "Retained history", promises a journal entry per publication with id, priority, sequence and part. This is the link from a phone message to its stored record.

Start with a changed watch and a silence or R5 summary due during downtime. In `src/ledger.rs`, `Writer::start` replays retained drafts, then calls `settle` before committing the changed watch. Settlement commits and publishes *new* records. In `src/main.rs`, the receiver awaits `start_watch` before calling `publish::log`. That function initializes its cursor to the current end. It silently skips all those live publications, with no lag count. They are retained and watched for delivery normally. A generic store log about settlement cannot supply their ids.

Capture the position immediately after replay and before settlement, and give that cursor to the logger. This keeps historical replay quiet and lets the normal lag accounting cover startup. Test a restart with a changed watch, an old retained message and a due summary. Expect just the new summary in the ordinary publication log.

The hunter's label: medium.

## DELIVERY-009 - Two details of a grouped message's layout are undocumented

Source scope: delivery.

"Messages" in `reference/delivery.md` says a cut alert ends with the cut marker. `capped_with` puts the repetition count after that marker, explicitly tested by `identical_lines_in_one_message_share_a_line`. The same section should spell out that all standalone logons precede the host groups, even if a grouped alert occurred first. `the_layout_of_stored_frames_is_fixed` pins this order. Document both details and preserve the deployed grouping.
