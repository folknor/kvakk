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

## OPS-014 - A node may claim an earlier name that a pin has given to another node

`Identities::bind` in `src/identity.rs` never takes a name out of another
node's `earlier` list, `Identities::names` returns that list whole, and
`claim_refusal` in `src/ingest.rs` accepts any name in it. So after a pin
renames node A and a later pin gives the old name to node B, a post of A with
the old name, now B's, in `host` is taken without a word. It is stored under
A's own key, so nothing is filed under B, but AGENTS.md says a post for
another host is rejected and itself alerts. "Binding" in
`reference/protocol.md` says a node's earlier names stay accepted and does not
say what holds once such a name has a new owner. Refusing it would strand what
A queued under the name in good faith, so the fix has to weigh that. Read in
the source, not run over HTTP.

## OPS-015 - Renaming a host silently drops what was held under its old name

A collection gap, a network sensor flag and a SQL Server stop wait some
minutes for evidence and page if none comes. A pin with a new name, or a
config rename of a token host, takes the old name off the watch, and
`Windows::transition` in `src/dedup.rs` drops the pending holds of every host
a watch no longer lists. Only a hold already due at that start pages first.
The others never page, the old name's digest history goes too, and the journal
line for the removed host does not mention them. `reference/protocol.md`
states the drop for a host removed from the watch, which the owner has given
up; a renamed machine is still watched. A gap that persists is reported again
under the new name and held afresh. A SQL Server stop, a changed sensor flag
or a gap seen once is not reported again, so its alert is lost. It takes a
restart with a rename while a hold is pending. An open silence of the old name
also ends without a "back", though a host still quiet goes silent again under
the new name. Read in the source, not run.
