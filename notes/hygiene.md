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

## HYGIENE-232 - The Linux hooks' daemon interfaces are unverified on a real host

Verification: checked on a ZFS 2.4.5 host (kvakk#30): `zpool list -Hp` output, a pool_import and scrub_finish in `zpool events -v`, and the smartd test message end to end. The GUID spelling difference (ZED hex, zpool decimal) is handled; the time and eid fields are decimal as read. Still unchecked: a zedlet environment for a vdev statechange (to DEGRADED and back to ONLINE) and for an ereport, i.e. `ZEVENT_VDEV_PATH` and `ZEVENT_VDEV_STATE_STR` as ZED fills them, and a heartbeat with a pool not ONLINE (from the OpenZFS 2.4.0 source, one that cannot be opened is listed as FAULTED with "-" for its capacity; not seen on a host). Producing them means faulting a disk in a pool, e.g. a file-backed test pool.

## HYGIENE-300 - Why was a failed read missing after a log clear?

In the PowerShell pass of `windows-senders`, the first assertion after the clear in `MissingNumbers.test_a_cleared_log_is_looked_at_afresh` (`reporters/windows/test_kvakk_sender.py`) once saw only one of two expected `kvakk-sender` 2 reports. Records 1 and 2 and the gap arrived, and no missing number was passed. The next run and 24 repeats passed. A dropped post can give the same result, but the original run left no evidence to distinguish it from a second turn skipped or ended silently.

On recurrence, check the assertion output for the report about record 3 in the queue and its send attempt in `sender.log`. If neither is there, check `looks` and the Security anchor in `state.json` to see how far the second turn got. There is no evidence yet of permanent loss.

## HYGIENE-302 - "Collection gaps" names two of the three warnings that wait

`reference/protocol.md`, "Collection gaps", says that a hold ending with its host's watch "holds for the two warnings that wait", a network sensor flag and a SQL Server stop. Since kvakk#75 a firewall rule's delete waits too (`What::is_held_warning` in `src/record.rs`) and pages the same way when its host is removed, renamed or its name given to another node. "Security settings" in the same document says so and points at "Collection gaps", and `reference/requirements.md` point 2 counts three. The comment on `a_removed_host_warns_of_a_held_flag_and_stop` in `src/ledger.rs` also says two, and no test was found that removes a host with a firewall delete held.

## HYGIENE-303 - Some texts still promise one warning for every replaced unknown firewall rule

A rule kvakk had no report of, deleted and replaced by one of its name, gives one warning only where the delete is in the add's post or was held. Where the delete came in an earlier post and warned at once, as one through `netsh.exe` does, the add warns as well, so there are two. kvakk#77 corrected `reference/requirements.md` point 13 and the *Replaced* bullet in `reference/protocol.md`, "Security settings". Still without the exception: in that same section, the paragraph on a rule kvakk holds no report of ("once for both if it is replaced as above", and "warns once for each rule it replaces") and the table row "warning, for the delete too"; the kvakk#75 entry under Unreleased in `CHANGELOG.md`; the introduction of `src/firewall.rs`; and the comment on `Kind::FirewallReplaced` in `src/rules.rs`. The behaviour is decided and only the texts are off.

## HYGIENE-304 - The layout in AGENTS.md lacks firewall.rs and sqlstop.rs

`src/firewall.rs` (what each host's firewall rules were last reported to be) and `src/sqlstop.rs` (SQL Server stops around a boot) have no line in the layout list of `AGENTS.md`. They are named only in the line of `rules/loss.rs`, as its users, so the list does not say where either is judged. Every other module `src/main.rs` declares is there.

## HYGIENE-305 - Two services in svchost.exe share one LSASS warning

The threat of an LSASS-rule 1121 (`asr::access` in `src/asr.rs`) is rule, program and user, and it is the R5 key. So two blocks of `C:\Windows\System32\svchost.exe` as the same user share a window though they come from different services, with different `Target Commandline`. If no `known_lsass_access` entry matches the first, such as SysMain's at boot on a host without the entry, another service's block as that user within the window (an hour by default) reaches the phone only as part of the count in the silent summary. The digest also adds up two listed services in one row. `reference/protocol.md`, "Attack surface reduction blocks", states both as accepted since kvakk#61.

Not changed there because threats are shown in summaries and digests while a command line can carry credentials, and because a line with a random argument would give each block a window of its own. The command line must stay out of the threat. A way out would tell svchost services apart without storing the line, and leave the windows open at an upgrade to end by themselves.
