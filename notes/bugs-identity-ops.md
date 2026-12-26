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

## OPS-017 - The digest can call a host all quiet while an alert about its storage is open

The digest shows the findings of the current heartbeat. A pool or filesystem that the arrays leave out has none, while its episode stays open, since leaving out ends nothing (`recovered` in `src/rules.rs`). So a pool alerted as DEGRADED and then exported, or a watched mount taken out of the reporter's config while its alert was open, leaves the host reading "all quiet" (`host_lines` in `src/text.rs`), and a later relapse of the same resource does not page, since the old episode absorbs it. Read, not run. It takes a resource that stops being reported while an alert about it is open. The digest could name the open episodes that the current heartbeat says nothing of.

## OPS-018 - rename-host can pass a name that then keeps kvakk from starting

`scripts/edit_host.py` checks an edited config by running `kvakk --status` against an empty data directory, on purpose (`reference/operations-scripts.md` says so). The writer refuses, from the store, a `[[host]]` without `node` whose name belongs to a tailnet node, an earlier name of one included (`watch_entries` in `src/ledger.rs`, "its name belongs to tailnet node"). So renaming a token host to a name that an enrolled, renamed or forgotten node still owns passes `scripts/rename-host.py`, and the receiver then does not start until the config is changed again. Read, not run. The start error names the host and the node. kvakk#67 reworks the same script.
