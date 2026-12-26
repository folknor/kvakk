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

## OPS-019 - Renaming a pinned host onto another node's name drops that name's history without a word

`scripts/rename-host.py` on a `[[host]]` with `node`, given a new name that another tailnet node owns (one that enrolled by itself, was renamed or was forgotten), passes every check. At the restart the name goes to the pinned node, the other node is displaced, and what the store remembers under the name (retries, event identities, R5 windows, open alerts, digest history) is dropped. An explicit pin means exactly that (`reference/protocol.md`, "The tailnet listener", under Binding), so kvakk is right to do it. But the script knows only that the name is in no other `[[host]]`, and `kvakk --check`, which it now runs, asks only whether kvakk would start, so a slip of the pen looks the same as a wanted replacement. `Identities::replaced` (`src/identity.rs`) already works out which hosts a watch would start afresh, so `kvakk --check` could name them. Found by reading; not run.
