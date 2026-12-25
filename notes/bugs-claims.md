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

## CLAIMS-001 - A released alert comes back locally and blocks resolution of the rest

Source scope: claims.

R21 and "How much is resolved" promise that a command here which released A leaves A out of a later resolve --all. "Kept claims" relies on request numbers for overlapping commands.

Take a claim on A and B. Pause a release of A after Command::ask records request 2 but before the receiver takes it up. Let renew, request 3, reach the receiver first. It gets a standing of A and B. Delay that answer. Now let the release through and let it finish locally. Kept::finish puts A in done. Deliver the renewal answer.

In src/commands/kept.rs, Kept::stands sees 3 >= 2 and removes A from done because it is in the reply. Command::standing now reports both alerts held, with time left, even if someone else has taken A. The next resolve --all includes A and the receiver refuses both. Deliver the same two answers in the opposite order and finish unconditionally adds A, giving the correct result. The test an_older_answer_never_replaces_a_newer and the integration test what_is_over_here_is_not_told_as_held cover the other request numbering.

This needs a distinction between overlap and a later observation of a restored ledger. Record which completions were already known when a request began. A reply can reverse only those completions, never one learned during the request. Use the merged state for the displayed holdings, suggested --only set and exit decision. Test both arrival orders with the release numbered first.

The highest impact findings concern what the machine tells the operator and what it remembers for the next command. I found no path in the receiver's ordinary grant, takeover and replay decisions that gives two claims the same alert. A command can still say it holds an alert after this machine has already let it go.

## CLAIMS-002 - An unanswered grant can disappear from the recovery list

Source scope: claims.

"One at a time", "A lost answer" and the guide promise that claims shows what still waits. The sending lock excludes another grant, but deliberately allows a renewal, release or resolution.

Let a grant be counted and then delayed before the ledger sees it. A concurrent renew with a higher request number gets no-claim. In src/commands.rs, absent changes Asked to Refused because ask > claimed. The grant now succeeds and loses its answer and every retry response. Command::grant leaves the state alone on that uncertain result. The receiver holds the alert for this claim, but claims hides it, claims --all calls it refused and advice excludes it when the user tries claiming the same alert again.

Ordering the start of two requests does not order their decisions. Keep an outstanding grant generation pending through such a negative observation. Let a no-claim lookup settle it only if that lookup began after the sender finished. Include the case where the sender dies. The existing late no-claim test has the lookup numbered *before* the retry.

## CLAIMS-003 - One successful resolution takes two independent local commits

Source scope: claims.

"Kept claims" and "--all" require a known resolution to be remembered as finished. Command::settle first uses Shelf::settle to mark a resolution Stored, then a separate Shelf::change to run Kept::finish. Each rewrites and syncs claims.json under its own lock. A kill between them leaves an entirely readable book saying the resolution was stored and its alerts are held. A failure of just the second replacement leaves the same contradiction. retry RESOLUTION sees Stored and reports success without repairing it.

Resolve A of A and B, interrupt at that boundary, then try to resolve B with --all and different words. The command includes A again and gets a refusal for the whole group. Even a renewal showing B alone puts A in missing, which --all deliberately includes. Apply the resolution state, any reuse of earlier words and the claim's completion in one Book mutation and one replacement. Before that commit the existing waiting resolution is safe to retry.

The first change I would make is a single local state transition per answer, tested with request starts, server decisions, response deliveries and file replacements varied independently. The claims journal and wire names can stay as deployed.

## CLAIMS-004 - A failure to record a refusal can make the recovery advice unusable

Source scope: claims.

In Command::settle, a definitive refusal normally changes Waiting to Unused. If Shelf::settle fails, the code warns but still calls unresolved with waits false. For example, have A taken over after lapse and resolve A and B together. Fail the local replacement after the request was sent, then restore writes. The advice to resolve B with --words names a resolution still Waiting for A and B. Command::resolve rejects the suggested command because the sets differ. A fresh 400 has a similar problem if the words need changing.

"Nobody writes a message twice" promises usable recovery instructions. On a failed local commit reread the book if possible, since a directory sync can fail after rename. If still waiting, explain retry or --forget before reusing the words. Keep the receiver's exit status.

## CLAIMS-005 - Time left can be overstated after a snapshot resume

Source scope: claims.

"Kept claims" says time left is unknown after a snapshot resume until another answer. Until::left in src/commands/kept.rs rejects only a difference greater than 900 whole seconds. For a request at uptime 1000 with 300 seconds returned, the saved end is 1299. Resume the same boot with the newer state file at uptime 800. The command reports 499 seconds left, more than the original grant of remaining time. The existing rollback test uses a jump large enough to exceed 900. The file keeps no observation time with which to detect this smaller, directly observable rollback.

Keep a sample uptime alongside the deadline and reject a current reading earlier than that sample. Treat old files conservatively. A snapshot that rolls back all evidence cannot generally be detected, so qualify the guarantee accordingly.

## CLAIMS-006 - An open page can show an expired claim as held

Source scope: claims.

Separately, a valid GET open page can be stale by the time the last page arrives. Command::row passes a negative remaining time to show::left, which prints "less than a minute left". footer still counts it as claimed and skips it when picking a free alert. Hold page two for several seconds with one second left on a first-page holder. Mark that observation expired or uncertain and use the same interpretation in the footer. A later renewal elsewhere is possible.

## CLAIMS-007 - A known end of authority can disagree with the saved display

Source scope: claims.

The ledger limits a claim to 24 hours. In src/commands.rs, gone sets ended on an ended refusal, but no subsequent Kept::stands clears it. After a receiver reboot with a clock set far ahead, an ended answer can be followed by restoration of the pre-boot journal and a corrected clock on another boot. With less than 15 minutes actually elapsed since grant, a successful renewal then prints time remaining, while claims still says "more than 24 hours old" and advises release. Conversely kept_json ignores ended and can keep reporting positive time immediately after an ended answer if the local deadline is still ahead.

Reconcile terminal observations and subsequent authoritative standing in one place, with ordering, and derive both displays from that state. Include clock changes across receiver boots, which "The ledger" explicitly allows.

## CLAIMS-008 - The client accepts an inconsistent open list as success

Source scope: claims.

"What is answered" binds each kvakk's name to its message id and requires open, the holder's at and the state appropriate to lapses_in. "The claim commands" assigns exit 75 to answers outside the contract. In src/commands/ask.rs, page validates the name and some display fields independently. It never checks the message id against the name, and holder never reads at.

I gave the existing binary a single 200 page with ok true, more false, no open count, one claimed row named cDW7KRTryIis-0f3a9c51d27be486, a message with id different123, machine ops, no at and zero seconds left. It exited 0 and printed the message under the supplied alert name and "1 alert open, 1 of them claimed". The same parser supplies the names and titles used by claim. A mixed-up response can associate an operator's decision with different text.

Validate the relationships as well as the individual fields before accepting the page. Check the count within a page without demanding a constant count between pages. Test each inconsistency separately. Keep unknown additive fields compatible.

The hunter reproduced this against the existing debug binary.

## CLAIMS-009 - An invalid temporary refusal can settle a resolution

Source scope: claims.

"That nothing was done is said only where it is known" and the exit table distinguish a foreign answer from a ledger refusal. In ask::told every 429 becomes Told::Later, even without a refusal body. Receiver::change sets turned solely from the status. Command::settle therefore marks a first resolution Unused and says nothing was done on a bare 429. The actual Board::decide_resolve cannot issue any 429. Only a grant or renewal can meet a live limit, and only a grant can meet the budget. A malformed 429 to a grant also marks it Refused, hiding it from the default list.

Keep the temporary exit but preserve uncertainty for answers the path cannot give. Validate status, path and reason together before using a refusal to change the book. Test a lost response replaced by an unrelated 429, then retry the original resolution by name.

## CLAIMS-010 - retry RESOLUTION --json prints nothing for a known settled resolution

Source scope: claims.

Two differences from "What is shown" in src/commands.rs:

retry RESOLUTION --json on Unused or Used exits 1 with empty stdout. The contract specifies a line with null status and answer for a retry with nothing to send. Stored and an already granted claim have that line. Emit it for these known resolution names too, preserving the refusal exit.

## CLAIMS-011 - claims --json leaves out unused words the text listing shows

Source scope: claims.

claims prints Unused words even for a finished claim. claims --json first filters out finished and refused claims unless a resolution is Waiting, then returns before the separate Unused pass. For example, give up waiting with --forget and release the claim. The text listing still shows the words and their name, but the JSON listing drops both. The command table and help promise the unused words. Include their owning claim in the JSON result or document that scripts need --all for this case.

## CLAIMS-012 - Invalid Unix arguments panic before the command can reject them

Source scope: claims.

Both command contracts give bad input exit 2. src/main.rs collects std::env::args() into strings before dispatch. I passed a single argument consisting of byte 0xff to note and to open with the existing binary. Both panicked and exited 101. Use args_os and handle failed conversion explicitly. This matters for shell arguments taken from filenames and for note --resend paths.

The hunter reproduced this against the existing debug binary.

## CLAIMS-013 - The guide overstates renewal and takeover feedback

Source scope: claims.

In docs/claims.md, "If it takes longer than 15 minutes" says renewal and resolution work until someone takes the alert and that each renewal gives 15 minutes. The guide mentions the 24-hour limit separately. During the last 15 minutes of the claim's day a renewal is capped, and once the day ends another holder is unnecessary for a refusal. A lapsed claim can also be refused renewal at the machine's 50-live limit. State the cap alongside the renewal instruction.

The introductory promise that everyone else is told who holds an alert also needs qualification. An entirely taken-over claim's renew gets over with no holder, and the command sends the user to open. The guide's suggestion to use open for what nobody has dealt with should make clear that it includes claimed work.

## CLAIMS-014 - An unsendable message from stdin is not given back whole

Source scope: claims.

"Nobody writes a message twice" promises the first MiB of an unsendable stdin message back. Command::input skips blank input entirely, uses lossy UTF-8 conversion for malformed bytes, and show::quoted removes all trailing newlines. A valid message ending in several newlines also loses them on a failed save. Preserve an unambiguous escaped representation for recovery, separately from the ordinary prose renderer.

## CLAIMS-015 - Two lines with names do not wrap

Source scope: claims.

"What is shown" promises wrapping lines with names. Command::claim prints the initial by label directly. A legal 64-character label overruns 80 columns with the prefix. Command::kept similarly interpolates the origin without wrapping. Use the same continuation logic as the alert rows.

## CLAIMS-016 - send.rs and the protocol disagree on how long to keep a resend file

Source scope: claims.

src/send.rs tells callers in its module documentation to retain a resend file until exit 0. "Machines and notes" says until 0 or 1. Exit 1 is a definitive refusal. Make the source guidance agree with the protocol.

## CLAIMS-017 - A bare trailing question mark is accepted on paths that take no query

Source scope: claims.

The claims HTTP reader explicitly discards an empty query on every route. "The paths" says the POST paths take no query. State whether a bare trailing question mark counts as absent, since that is what the implementation allows.
