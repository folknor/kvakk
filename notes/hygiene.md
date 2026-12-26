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

## HYGIENE-301 - Two stored codes are missing from the pinned lists

`key_and_decision_tag_codes_are_pinned` in `src/record.rs` lists the key tags up to the peer tag and the principal tags up to the IPv6 one, so neither the key tag of a lost class (`KeyTag::Unclassed`) nor the principal tag of a machine (`PrincipalTag::Machine`) has its number pinned there. The golden key bytes exercise the machine's; no test was found that would notice the lost class's number changing, as the round trips pass under any number.
