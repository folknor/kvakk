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

### TE-6: enrollment and class changes

TE-5 landed the listener, the WhoIs client, `[tailnet] listen` and
`socket`, `node` and optional tokens, for pinned nodes only: every
unpinned node is refused as unpinned, and a pin's binding lives in the
config as a token's does. This slice takes the rest of the config chain
too, since each field lands with its first consumer and none of these has
one before enrollment: `[tailnet] owner`, `forget`, `[tailnet.classes]`,
`[tailnet.owner_classes]` and the class resolver. `[tailnet.classes]`
does have one consumer with pins alone (the pinned-node tag alert); it
was deferred anyway, with that alert, because it needs the same class
observation path as the drop alert below.

Known hosts persisted in the journal (new record tags), pin bindings
stored from the first one seen (earlier pin history is unknowable), the
one-time new-host alert, alerts on class drops, watching by last class,
and the AGENTS.md "unknown host" invariant rewritten.

Class at each post is one stored observation from WhoIs, shared by the
drop alert and the pinned-node tag alert, and must settle: where the
observation commits when the body is an exact retry (the ledger answers
retries early), what an append failure does to the reply, whether a
request refused for path, body or host still records it, and how
concurrent lookups reaching the writer out of order are ordered. The
pin alert predicate is "any mapped tag maps to another class than the
pin", independent of effective-class transitions: a server pin carrying
both a server and a client tag alerts though its class stays server.
Resolver tests: a node with only unmapped tags that matches the owner
gets no owner class (owner-by-OS needs an untagged node); the pinned
server with both tags still alerts.

### TE-7: Windows sender into the repo

Brought in from the operator's tooling with every host, domain, company
and person removed, plus tests against the receiver. Starts by proposing
how PowerShell is tested from this repo, for the owner to decide, before
building it.

Each slice keeps `reference/` in step and says what reporters must
change.
