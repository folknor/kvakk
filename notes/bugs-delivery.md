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

## DELIVERY-001 - The watcher can fail to store every opening mail and still look alive

Source scope: delivery.

R9 in `reference/requirements.md` relies on the receiver's dead-man to cover the watcher. The module comment in `src/watcher/state.rs` explicitly says the startup write keeps a persistently unwritable watcher down so the receiver reports it silent.

Consider a filesystem with room for a temporary copy of the current state but too little room for the larger state containing an incident and mail. This can happen at a block or quota boundary. The old state stays allocated until rename. Assume an empty outbox and a receiver reporting a missing subscription.

1. `watcher::run` loads and saves the small state, reports ready and starts probing. The receiver stores a fresh heartbeat and replies degraded.
2. `Watch::probed` opens the incident, queues the mail in memory and calls `State::save`. Writing or syncing the larger temporary file fails. The error exits coordination before the send can start. This is a state write failure, so no SMTP fault is recorded.
3. On restart, `State::load_from` sees the old file. `save_to` truncates the partial temporary file and can again write the small state. The next fresh heartbeat resets the receiver's silence timer. Repeat indefinitely. The documented 30 second restart delay is well within the silence window.

The missing subscription can therefore disable both ways the owner would hear of this incident. Even a journal line saying the incident opened precedes the failed save. This differs from the documented case where a transient write failure goes away and the incident has already recovered.

Make the ability to persist a decision part of watcher liveness. One option is a durable pending-probe marker set before posting and cleared with the resulting state. On an interrupted cycle, require enough reserved space for the bounded next decision before resuming normal probes. A marker alone must not let each restart post another fresh heartbeat. Another option is preallocated alternating state slots sized for a validated maximum, with a migration from the existing JSON file. Keep the save-before-send ordering.

Test with a state backend that accepts rewrites of the initial size and rejects growth. Simulate several restarts against a continuously degraded receiver. Require either a durable opening mail or an interval long enough for the receiver to detect silence.

The most serious gap is in the watcher's failure handling. The receiver can keep seeing fresh heartbeats from a watcher that cannot queue its opening mail. There are also two ways the receiver can mistake its own WebSocket scheduling for trouble at the phone.

The hunter's label: high.

## DELIVERY-002 - A timely pong can be ignored while a later line is being written

Source scope: delivery.

`reference/delivery.md`, "Health" and "Subscribing", count a publication when the app answers a subsequent ping and allow two minutes for that answer. A missed pong drops a connection which the app may take an hour to restore.

In `src/subscribe.rs`, `relay` splits the socket but polls `stream.recv()` only in the outer select. Once it starts a send or flush, the inner select waits only for the write or shutdown. Its deadline is the earlier of the write deadline and the oldest pong deadline.

For example, take a ping covering a priority 5 message. At ping age 100 seconds, start writing another line under downstream backpressure. At age 105 seconds the peer's matching pong arrives in the read direction. Leave the write blocked until age 121 seconds. At 120 the relay returns "missed pong" without polling the readable half, even though the write has used only 20 of its 60 seconds. It discards evidence for the earlier message, drops the stream and can cause an overdue mail. The existing overdue-stream test deliberately leaves the relay unpolled until *after* the deadline. It does not cover this case where the relay is running and the answer is already readable.

Keep receiving while a write is pending. Retain the same in-flight write future and its original deadline, advance receipts only through the matched ping's saved position, and recompute the pong deadline after each match. Test with paused time and a duplex socket with independent backpressure in the two directions. Verify that the earlier message clears, the later one stays pending and the stream survives when the write completes at age 121.

The hunter's label: high.

## DELIVERY-003 - An already due ping can lose repeatedly to new writes

Source scope: delivery.

The same subscription contract allows an in-progress write to delay a 30 second ping. In `relay`, after the write finishes, the timer competes in an unbiased Tokio select with the next line. A ready line can win even when the ping is already overdue. Each win starts a fresh 60 second write. There is no bound of one in-progress write on this delay.

For a concrete schedule, send a priority 5 line immediately, then take 45 seconds per subsequent line with the next line queued. At seconds 45 and 90 the ready line can win both times. At second 121 there has been no ping to confirm the first line, even with a responsive peer. Each handoff and write is within its individual timeout. A probe can now report an overdue message. With no ping outstanding there is also no pong deadline to bound this delay.

Give a due ping precedence over starting another data write, while still servicing shutdown and incoming control frames. Exercise a continuously ready feed with slow successful writes and assert the next frame after the first write crossing the probe time is a ping.

The hunter's label: medium.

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

## DELIVERY-006 - Current watcher state silently accepts missing decision fields

Source scope: delivery.

`src/watcher/state.rs` says the current format requires explicit nulls for absent values. The protocol says restarts preserve the login failure streak and do not repeat an overdue mail already queued in the same incident.

`read_version` converts versions 4, 5 and 6 to 6 immediately. Both `State::check_streak` and `Incident::waiting` have unconditional serde defaults. A version 6 file missing the former loses a first failed check. An open version 6 incident missing the latter forgets the priority already mailed and can queue it again on the next degraded answer. Startup saves the inferred values over the evidence. This requires an incomplete but syntactically valid state file. Normal atomic writes include both fields.

Decode by version before upgrading. Default the streak only for version 4 and the waiting field only for versions 4 and 5. Require the current waiting field to be present even when null, and validate a present priority as 4 or 5. Extend the existing compatibility fixtures with current-version omissions and an out-of-range waiting priority, which can otherwise suppress a real escalation.

The hunter's label: medium.

## DELIVERY-007 - Retarget mail can falsely claim an uninterrupted outage

Source scope: delivery.

In `src/watcher/judge.rs`, `retarget` says the old receiver had had no healthy answer since the incident began. Open an incident, receive one healthy answer, then restart with a changed URL. `Judge::observe` correctly requires two healthy answers to close, so the incident remains. `watcher::run` queues the retarget mail even though there was a healthy answer. The same error occurs with any number of isolated healthy probes between failures.

Say when the incident opened and that recovery was unconfirmed when monitoring moved. This needs no new state. Test the one-healthy-answer sequence across a reload.

The hunter's label: low.

## DELIVERY-008 - kvakk can answer a WebSocket Close although the documents say it never sends one

Source scope: delivery.

`reference/delivery.md` and the header of `src/subscribe.rs` say kvakk never sends a WebSocket Close. The pinned straumr-ws 0.0.1 connection queues automatic Close replies and Tokio's `poll_receive` tries to flush them before returning a received Close. On a writable socket the reply can already be out when `relay` returns "connection closed". Narrow the wording to describe how kvakk ends its own streams. Keep the library's peer-close handling.

## DELIVERY-009 - Two details of a grouped message's layout are undocumented

Source scope: delivery.

"Messages" in `reference/delivery.md` says a cut alert ends with the cut marker. `capped_with` puts the repetition count after that marker, explicitly tested by `identical_lines_in_one_message_share_a_line`. The same section should spell out that all standalone logons precede the host groups, even if a grouped alert occurred first. `the_layout_of_stored_frames_is_fixed` pins this order. Document both details and preserve the deployed grouping.

## DELIVERY-010 - The watcher's header says every mail failure is counted

Source scope: delivery.

The header of `src/watcher.rs` says a failed login check is held and every failure is durably counted. `State::record_outcome` and the protocol agree that the first failed check is provisional and disappears on a successful retry. The comment in `Writer::settle` also still calls the digest daily proof that the chain works, despite R6 keeping it off the phone. Update the comments to match the actual decisions.
