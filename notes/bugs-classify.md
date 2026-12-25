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

## CLASSIFY-023 - Deleting every firewall rule, or resetting the firewall, is never reported

Source scope: classify.

Published lists of the firewall provider's events give 2033, and 2059 on newer
builds, for "all rules deleted", and 2032, and 2060 on newer builds, for "reset
to the default configuration", on the channel kvakk reads. None of the four is
in the firewall list of `reporters/windows/config.example.json`, so both senders
pass over them without a word. `netsh advfirewall reset`, or a program that
deletes all rules in one call, is what writes them. Whether Windows also writes
a delete event for each rule is not established.

`FirewallOperation::from_id` in `src/settings.rs` does not know them either.
From a config that listed one, it would alert as unrecognised at critical and
`step` in `src/firewall.rs` would forget the host's rules. As the numbers are
not selected, that memory also goes on believing in rules that are gone.

Point 13 of `reference/requirements.md` wants rules added, changed or deleted as
warnings, which "all rules deleted" is on its face; it does not name a reset.

To do: decide the severity and what the rule memory and the package rule IDs do
on such an event, list the numbers, and tell the operator, whose hosts have
configs of their own. The receiver is upgraded first. Read in the source and in
published event lists, not reproduced on a host.

## CLASSIFY-024 - Changes of global firewall settings are left out, and no document says so

Source scope: classify.

The same channel has 2002, and 2083 on newer builds, for a changed global
setting, with `SettingType` and `SettingValueDisplay` and no profile. Neither is
in the example config's firewall list or known to `FirewallOperation::from_id`.
Point 13 of `reference/requirements.md` names only profile setting changes, so
leaving them out may be right, but nothing records the choice. One such setting
is the current profile, which Windows writes when a network changes, so
selecting them all would be noisy on a machine that moves.

To do: either a sentence in `reference/protocol.md`, "Security settings", saying
they are left out and why, or a rule for which of them warn. Read in the source
and in published event lists, not reproduced on a host.
