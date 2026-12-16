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

