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

## OPS-001 - A temporary pin can leave a server on client monitoring indefinitely

Source scope: identity-ops.

Requirements 15 and 16 and "Class at each post" in reference/protocol.md require an immediate rise when the observed class outranks the watch. Removing a pin leaves the host enrolled at the pinned class until the next observation warrants a change.

1. Enroll a node whose tag resolves to server. Its saved observation is (no pin, server).
2. With the node offline, start the receiver with that same node and name pinned as client. Let the watch commit. Remove that pin and restart before the node makes any request. Keep another configured host throughout.
3. Resume reporting with the original server tag. Even repeated heartbeats leave the node a client. The receiver applies client warning and absence rules, misses the server silence deadline and records no rise for the digest. The listing faithfully repeats this wrong class.

In src/identity.rs, Identities::fold_watch clears a previous observation on a class change only if the observation itself had a pin. Here fold_enroll saved an unpinned observation. In src/roster.rs the watch changes the deadman class independently. Writer::watch_entries in src/ledger.rs carries that client class forward when the pin disappears. Both admit and observe skip an equal observation before identity::effect can compare it with the new watch. Replay reconstructs the same mismatch.

The reverse sequence (client, temporary server pin, unpin, client tag) misses the drop warning. The server watch correctly persists in that case. An unrelated restart cannot repair either sequence.

Invalidate the observation baseline when a committed watch changes the effective class for the same node. Compare with the live class before folding the watch, including rises since the last watch. Do not reset on every watch edit, which would repeat warnings. Test both sequences with a reopen between each step, another restart after the first resumed post and a control where an unrelated host changes during an existing drop. Check the stored effect, deadline, digest and --hosts. Preserve the decisions already stored in historical frames.

## OPS-003 - A pool's reported fault disappears when its capacity is unreadable

Source scope: classify, identity-ops.

Requirements point 18 and the protocol's "Linux storage" give pool health
and fill separate rules. They become inseparable before classification.
In `reporters/linux/kvakk_linux.py`, `pools` skips the entire row when
capacity cannot be parsed. I called it with a successful mocked listing
containing these two tab-separated rows.

```text
tank    123    FAULTED    -
backup  456    ONLINE     50
```

The reporter warned locally about capacity and returned only backup.
This verifies the parser behavior for that input. I did not establish
which zpool versions or pool states produce that spelling in service.

`heartbeat_body` sends the reduced array. It conforms, so the heartbeat
can become current. `rules::state` gets no chance to classify the explicit
FAULTED reading. An existing episode stays open, but a first observation
produces no pool alert. A separate ZED event is independent.

The deployed pool object requires integer `used`. Do not substitute zero,
which could clear a real fill episode. First try an independent capacity
read. For persistent partial readings, a compatible extension could carry
health separately for pools absent from the full array. Deploy receiver
support first, then have the reporter send those partial observations.
Test that an existing fill episode survives both failed and recovered
health readings without capacity.

The identity-ops report's account of the same:

Requirements 18 and the heartbeat contract give pool health and fill independent alert rules. The wire entry requires both. In pools(), a row with a name, GUID and health but a nonnumeric capacity is dropped wholesale. For example, a successful command returning the tab-separated fields tank, 42, UNAVAIL and - yields an empty array. The owner gets only a local stderr warning. A fresh heartbeat can continue indefinitely without conveying that known unhealthy state. This is a parser case, not a claim about which zpool versions produce that row.

Keep omission for unknown fill. To convey independently known health, coordinate an optional health-only reading between receiver and reporter, with the receiver accepting it first. Never substitute zero, which would clear a fill episode. Test that unhealthy status alerts while the previous fill episode stays open.

notes/hygiene.md has a neighbour with another mechanism: the reporter is silent when `zpool` itself fails.

## OPS-010 - The listening log counts configured hosts as all hosts

Source scope: identity-ops.

src/main.rs passes config.hosts().len() to the listening log in src/server.rs. After one configured host and three automatic enrollments, restart reports one host while --hosts shows four watched. Label this count as configured, as --status does, or return the committed watch count from startup.

## OPS-011 - The mail server name check accepts an empty DNS label

Source scope: identity-ops.

src/config.rs check_server accepts an empty DNS label such as smtp..example.org. It only checks total length and the character set. The deploy hook promises to reject invalid watcher configuration before restarting. This spelling passes Mode::load, so the hook can stop a working watcher before mail setup or delivery discovers the error. Share server-name validation with the mail transport preflight. No live SMTP connection is needed.
