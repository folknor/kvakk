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

## CLAIMS-006 - An open page can show an expired claim as held

Source scope: claims.

A valid GET open page can be stale by the time the last page arrives. Command::row passes a negative remaining time to show::left, which prints "less than a minute left". footer still counts it as claimed and skips it when picking a free alert. Hold page two for several seconds with one second left on a first-page holder. Mark that observation expired or uncertain and use the same interpretation in the footer. A later renewal elsewhere is possible.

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

## CLAIMS-017 - A bare trailing question mark is accepted on paths that take no query

Source scope: claims.

The claims HTTP reader explicitly discards an empty query on every route. "The paths" says the POST paths take no query. State whether a bare trailing question mark counts as absent, since that is what the implementation allows.
