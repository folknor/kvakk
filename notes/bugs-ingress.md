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

## INGRESS-004 - The digest can permanently miss a batch of 401s

Source scope: ingress.

"The answers" step 1 promises a digest count. `reference/delivery.md` also
says the count continues from the last stored digest after an oversized
one. `auth::Unauthorized` keeps only a process total. The shutdown flush
writes a log batch, and the next writer starts `reported` at zero with
the new start time. A 401 between the morning digest and a midday deploy
never appears in any digest, even on a clean restart. The stored
`unauthorized_since` accurately describes the shorter interval.

If the daily total matters, checkpoint aggregate counts with their covered
interval and digest baseline, including at clean shutdown. Define the
remaining crash window. If the current interval is intentional, qualify
both references to say counts restart with the process. Test across a
restart between slots, including a skipped oversized digest.
