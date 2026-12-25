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

## DELIVERY-004 - The watcher accepts non-string health and open-mail values

Source scope: delivery.

`reference/protocol.md`, "The answer carries kvakk's health", requires the named health strings and a well-formed list of mail failure strings. Only a verified answer can acknowledge failure tallies or count toward recovery.

For a 200 response to id `abc`, each of these currently passes `watcher::probe::judge` as healthy.

```json
{"ok":true,"id":"abc","health":{"ok":null},"mail_open":[]}
{"ok":true,"id":"abc","health":"ok","mail_open":[{"send-failed":null}]}
```

The duplicate-name check in `src/json.rs` permits these ordinary JSON objects. `HeartbeatAnswer` in `src/contract.rs` uses derived enums. In the pinned serde_json 1.0.157, the owned Value deserializer accepts a single-entry object for an enum and `unit_variant` deserializes its value as unit, which accepts null. The later mail check sees only the decoded variant. The second example can even request a proving mail. The receiver's own serializer emits strings, so this matters when judging a malformed response.

Require strings at the answer boundary before mapping to the enums. Add both bodies and the analogous degraded and check-failed forms to `only_kvakks_own_answer_counts`. Keep the existing tolerance for missing problem descriptions.

The hunter's label: medium.

## DELIVERY-005 - New publications made during startup escape the journal

Source scope: delivery.

`reference/delivery.md`, "Retained history", promises a journal entry per publication with id, priority, sequence and part. This is the link from a phone message to its stored record.

Start with a changed watch and a silence or R5 summary due during downtime. In `src/ledger.rs`, `Writer::start` replays retained drafts, then calls `settle` before committing the changed watch. Settlement commits and publishes *new* records. In `src/main.rs`, the receiver awaits `start_watch` before calling `publish::log`. That function initializes its cursor to the current end. It silently skips all those live publications, with no lag count. They are retained and watched for delivery normally. A generic store log about settlement cannot supply their ids.

Capture the position immediately after replay and before settlement, and give that cursor to the logger. This keeps historical replay quiet and lets the normal lag accounting cover startup. Test a restart with a changed watch, an old retained message and a due summary. Expect just the new summary in the ordinary publication log.

The hunter's label: medium.

## DELIVERY-007 - Retarget mail can falsely claim an uninterrupted outage

Source scope: delivery.

In `src/watcher/judge.rs`, `retarget` says the old receiver had had no healthy answer since the incident began. Open an incident, receive one healthy answer, then restart with a changed URL. `Judge::observe` correctly requires two healthy answers to close, so the incident remains. `watcher::run` queues the retarget mail even though there was a healthy answer. The same error occurs with any number of isolated healthy probes between failures.

Say when the incident opened and that recovery was unconfirmed when monitoring moved. This needs no new state. Test the one-healthy-answer sequence across a reload.

The hunter's label: low.

## DELIVERY-009 - Two details of a grouped message's layout are undocumented

Source scope: delivery.

"Messages" in `reference/delivery.md` says a cut alert ends with the cut marker. `capped_with` puts the repetition count after that marker, explicitly tested by `identical_lines_in_one_message_share_a_line`. The same section should spell out that all standalone logons precede the host groups, even if a grouped alert occurred first. `the_layout_of_stored_frames_is_fixed` pins this order. Document both details and preserve the deployed grouping.

## DELIVERY-010 - The watcher's header says every mail failure is counted

Source scope: delivery.

The header of `src/watcher.rs` says a failed login check is held and every failure is durably counted. `State::record_outcome` and the protocol agree that the first failed check is provisional and disappears on a successful retry. The comment in `Writer::settle` also still calls the digest daily proof that the chain works, despite R6 keeping it off the phone. Update the comments to match the actual decisions.
