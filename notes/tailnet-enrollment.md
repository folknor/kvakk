# Tailnet enrollment

A plan, not built. kvakk accepts reporters on a Tailscale tailnet, knows
who they are from the tailnet itself instead of from a token, and judges
each by a class. Getting reporters onto machines is out of scope: that is
the operator's deployment, not kvakk's.

## Spec

The spec is in reference/requirements.md points 14 to 19 and
reference/protocol.md, both under "Specified extensions, not yet built",
with a pointer in reference/delivery.md "The daily digest". It differs
from the first sketch of this note: two classes (server, client) as role,
not a linux class; space is heartbeat state, not an event; identity binds
the node's stable ID, never its name; tokens are refused on the tailnet
listener. The owner approved it. AGENTS.md's invariant
"An unknown host is an alert, never a new host" stays until enrollment
lands; that slice rewrites it.

## Work slices

Done in order, one agent per slice. Each slice ends at a green
`brokkr check` and a commit; the orchestrator reads the diff against the
spec between slices and passes the next agent what the last one decided.

Rules for the IDs:

- An ID (`TE-n`) is a handle for this note and for conversation only.
- It never goes into a commit message. The message says what changed.
- It never goes into code, code comments, `reference/` or `docs/`. This
  note is transient; nothing durable may point at it.
- IDs are stable: a slice keeps its ID if the order changes, and a new
  slice gets the next unused number. A dropped slice's ID is not reused.

### TE-3: classes in config

The host-name grammar (DNS labels, 1 to 63) has landed. The rest is a
chain and is not built on its own: each config field lands with its first
consumer, since an accepted field that changes nothing is a config that
lies. So `class` on `[[host]]` lands with TE-4, and `node`, optional
tokens, `[tailnet] owner`, `forget`, `classes`, `owner_classes` and the
class resolver land with TE-5.

For the `class` half (with TE-4): a client leaves R4 only together with
the client filter and the long-absence warning. `Writer::start` settles
the old watch under the new config's views, so a removed or renamed
overdue client cannot be told from a server without a stored class: carry
class in a new appended Watch record tag (old tag 4 decodes as all-server,
correct since every such watch was under R4); treat a class-only edit as a
watch change (`Deadman::changed` compares keys only today); at startup
settle retained keys by their new class and removed keys by their stored
class. A promotion runs from the last fresh heartbeat or the watch start.
For the resolver (with TE-5), test a node with only unmapped tags that
matches the owner (no owner class: owner-by-OS needs an untagged node) and
a pinned server carrying both a server and a client tag (still alerts).

### TE-4: client class rules

Which events alert and which go to the digest, "last seen" lines, the
long-absence warning, version lag in the
digest.

### TE-5: tailnet listener and WhoIs

A second listener on the tailnet address, a client for tailscaled's local
API over its Unix socket, identity alongside tokens in authentication,
and the `host` field checked against it. The only slice with new I/O.

### TE-6: enrollment and class changes

Known hosts persisted in the journal (new record tags), the one-time
new-host alert, alerts on class drops, watching by last class. Comes
after TE-5 because "new host" only means something once identity no
longer comes from config.

### TE-7: Windows sender into the repo

Brought in from the operator's tooling with every host, domain, company
and person removed, plus tests against the receiver. Starts by proposing
how PowerShell is tested from this repo, for the owner to decide, before
building it.

Each slice keeps `reference/` in step and says what reporters must
change.
