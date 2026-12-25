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

## CLASSIFY-008 - The example sender config does not select firewall event 2082

Source scope: classify.

Windows 11 from 22H2 on has the number 2082 for a changed firewall profile
setting, beside 2003. The receiver judges both alike and `protocol.md`
("Security settings") says the config must list both, but the firewall
channel's list in `reporters/windows/config.example.json` has only 2003. Both
senders pass over a number the config does not list without a word, so a host
set up from the example does not report a profile change that its Windows
writes as 2082, such as the firewall being turned off. No server's log with a
2082 has been seen; a published Windows 11 log holds some.

To do: add 2082 to that list, with a test that the example lists every number
`FirewallOperation::from_id` knows, and tell the operator, whose hosts have
configs of their own. The receiver is upgraded first: one without this
alerts on 2082 at critical, as unrecognised.

