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

## HYGIENE-305 - Two services in svchost.exe share one LSASS warning

The threat of an LSASS-rule 1121 (`asr::access` in `src/asr.rs`) is rule, program and user, and it is the R5 key. So two blocks of `C:\Windows\System32\svchost.exe` as the same user share a window though they come from different services, with different `Target Commandline`. If no `known_lsass_access` entry matches the first, such as SysMain's at boot on a host without the entry, another service's block as that user within the window (an hour by default) reaches the phone only as part of the count in the silent summary. The digest also adds up two listed services in one row. `reference/protocol.md`, "Attack surface reduction blocks", states both as accepted since kvakk#61.

Not changed there because threats are shown in summaries and digests while a command line can carry credentials, and because a line with a random argument would give each block a window of its own. The command line must stay out of the threat. A way out would tell svchost services apart without storing the line, and leave the windows open at an upgrade to end by themselves.

## HYGIENE-308 - A config edited as another user can become unreadable to kvakk

`replace` in `scripts/edit_host.py` puts a new file in place of the config and restores its mode, not its owner. Run as root on a config of mode 0600, it leaves a file only root can read, and kvakk's user fails to load it at the next start. `reference/operations-scripts.md`, "Config edits", says to run as kvakk's user, but only of the rename and its store check. Read, not run.

## HYGIENE-309 - The edited config is not synced before it replaces the old one

`replace` in `scripts/edit_host.py` writes the candidate and calls `os.replace` with no `fsync` of the file or its directory. A power loss or kernel crash soon after can, depending on the filesystem, leave an empty or short config, or the old one after the script reported success. Read, not run.

## HYGIENE-310 - A config editor can report failure after the edit is made

`replace` in `scripts/edit_host.py` calls `os.replace` as the last statement inside a `tempfile.TemporaryDirectory`. If removing that directory then raises an `OSError`, `edit` prints "cannot edit config: ..." and exits 1 though the config already holds the edit, and the operator takes it as unchanged. It takes a removal that fails, as on a failing filesystem or when someone else deletes the directory's contents at that moment. Read, not provoked.

## HYGIENE-311 - make-watcher-config.py can stop halfway and then block its own rerun

`scripts/make-watcher-config.py` writes `.secrets/watcher-config.toml` and then `.secrets/kvakk.service`, each with `O_EXCL`, and looks for neither beforehand. If only the unit exists, as when the config alone was removed to be generated anew, the config is written and the script ends in a `FileExistsError` traceback without saying what it wrote. A second run fails on the config the first one left. Read, not run.

## HYGIENE-313 - Undecided: should release builds check for integer overflow?

`[profile.release]` in `Cargo.toml` does not set `overflow-checks`, so arithmetic that panics in the dev builds `brokkr check` tests wraps silently in the deployed receiver and the Windows sender. kvakk#60 settled the rest of the profile and left this open, as it is about behaviour and not build time. It takes an arithmetic bug that no test reaches. A look through grep output for the arithmetic in `src/` and `sender/src/` found no overflow that input can reach, which is no proof.

- For: a wrong judgement in an alert service is silent, while a crash of the receiver is seen by the watcher.
- Against: `Index::fold` in `src/ledger.rs` runs after the frame is appended, so a panic there would repeat at every replay and the receiver would not start again without a new build. One in rendering would repeat until the frame is past retention.
- Cost: with the profile otherwise as it is, the start on a generated year was within noise, 0 to 3 percent. The figures are in kvakk#60.

The owner decides.
