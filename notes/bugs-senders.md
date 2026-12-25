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

## SENDER-006 - A confirmed tailnet name can be ignored by the run that learned it

Source scope: windows-senders.

Claim: protocol "A sender on the tailnet" and sender/src/tailnet.rs say
that after confirmation the name carried by the stored post is used.
The receiver retains a node's binding across a tailnet rename.

Consider a first post under A stored by the receiver with the answer lost.
It remains queued. Rename the node to B. An automatic periodic run derives
B and the fresh heartbeat gets 403. That heartbeat is queued. The final
drain can now get the retry's 200 for A and confirm A. Future runs use A,
but the B heartbeat at the head gets 403 forever. This is a rename *after*
storage. The documented exception covers a rename before any post was
stored. A lost confirmation write has similar consequences because a 200
retires the only queued evidence even when confirm returns false.

There is also a race after successful local confirmation. Run X resolves B
while run Y is finishing the A retry. Y confirms A before X captures.
X still queues newly captured events under B. Run.host and script:HostName
are snapshots. confirm and Confirm-TailnetName update a boolean and disk,
never the host used to build new envelopes. The no-CLI fallback in resolve
and Resolve-TailnetName also returns the pre-CLI snapshot without the
locked reread on the successful CLI branch.

Resolve outstanding first-post acknowledgements before committing a
different candidate to new work. Recheck confirmation at publication under
the same lock as the name change. Retain evidence of an acknowledged name
until its confirmation is durable. Do not edit the host or bytes of an
already published retry. Test both the lost answer and overlapping runs,
including an unavailable CLI. Assert that later valid events can drain.

## SENDER-015 - Neither sender requires HTTPS on the public route

Source scope: windows-senders.

Claims: "Transport", sender configuration comments, and the shared
configuration in requirements.md.

Both validate the HTTP scheme for the tailnet route but have no
corresponding HTTPS requirement for the public route. The conformance
harness uses plain loopback HTTP with a token, so it already depends on
that behavior. Separate test transport from production configuration
validation and require the documented public scheme in production.

## SENDER-017 - The PowerShell sender captures without a public host

Source scope: windows-senders.

Rust rejects a missing public host at startup. PowerShell casts the
missing value to an empty string, proceeds to capture, queues bodies
with that host and can advance anchors. Correcting the config later
cannot fix those immutable 403 retries. Reject the missing host before
capture in both. Validate the documented host grammar for explicit
names too.
