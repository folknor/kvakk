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

## HYGIENE-308 - A config edited as another user can become unreadable to kvakk

`replace` in `scripts/edit_host.py` puts a new file in place of the config and restores its mode, not its owner. Run as root on a config of mode 0600, it leaves a file only root can read, and kvakk's user fails to load it at the next start. `reference/operations-scripts.md`, "Config edits", says to run as kvakk's user, but only of the rename and its store check. Read, not run.

## HYGIENE-309 - The edited config is not synced before it replaces the old one

`replace` in `scripts/edit_host.py` writes the candidate and calls `os.replace` with no `fsync` of the file or its directory. A power loss or kernel crash soon after can, depending on the filesystem, leave an empty or short config, or the old one after the script reported success. Read, not run.

## HYGIENE-310 - A config editor can report failure after the edit is made

`replace` in `scripts/edit_host.py` calls `os.replace` as the last statement inside a `tempfile.TemporaryDirectory`. If removing that directory then raises an `OSError`, `edit` prints "cannot edit config: ..." and exits 1 though the config already holds the edit, and the operator takes it as unchanged. It takes a removal that fails, as on a failing filesystem or when someone else deletes the directory's contents at that moment. Read, not provoked.

## HYGIENE-311 - make-watcher-config.py can stop halfway and then block its own rerun

`scripts/make-watcher-config.py` writes `.secrets/watcher-config.toml` and then `.secrets/kvakk.service`, each with `O_EXCL`, and looks for neither beforehand. If only the unit exists, as when the config alone was removed to be generated anew, the config is written and the script ends in a `FileExistsError` traceback without saying what it wrote. A second run fails on the config the first one left. Read, not run.

## HYGIENE-315 - A panic of the compiled sender leaves no word in sender.log

`main` in `sender/src/main.rs` logs a run that returns an error, but installs no panic hook and catches no unwind. The message of a panic goes only to the stderr of a scheduled task, and `sender.log` just stops. Exit code 101 in Task Scheduler is what is left, unless the task's action keeps stderr.

The owner learns only what follows from it: a turn that never ended (`kvakk-sender` 2), a queue that stays above 0, or silence where the heartbeat itself panicked. A panic while sending from the queue comes after a good heartbeat, so the word is that posts are waiting, not that the sender crashed. Release builds now panic on integer overflow too, on the premise that a panic shows. No panic that input can reach is known. Read, not run.
