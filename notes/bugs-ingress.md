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

## INGRESS-008 - An ntfy app probe outside the subscription routes can alert

Source scope: ingress.

`ingest.rs` module doc, "Every request comes here first ... served to
the ntfy token only": true. But a GET from the ntfy token to any path
outside `subscribe::route` (for example `/v1/health`, `/v1/account` or
`/v1/config`, which ntfy clients probe) is `PathRefused(Ntfy)` and alerts.
That matches protocol.md's letter ("the ntfy token on any path here").
Still, if the Android app probes such paths routinely, each probe is a
403 alert. Whether the app does is delivery's question; flagged because
ingress is where it would surface.
