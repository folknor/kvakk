# Tailnet enrollment

A plan, not built. kvakk accepts reporters on a Tailscale tailnet, knows
who they are from the tailnet itself instead of from a token, and judges
each by a class. Getting reporters onto machines is out of scope: that is
the operator's deployment, not kvakk's.

## Spec

The spec is in reference/requirements.md points 14 to 19 ("Tailnet,
classes, Linux hosts and versions") and reference/protocol.md ("Tailnet
and classes"), with a paragraph in reference/delivery.md "The daily
digest". It differs from the first sketch of this note: two classes
(server, client) as role, not a linux class; space is heartbeat state,
not an event; identity binds the node's stable ID, never its name; tokens
are refused on the tailnet listener. The owner approved it. Everything in
it through enrollment and class changes is built; the Windows sender
remains.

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

### TE-7: Windows sender into the repo

Brought in from the operator's tooling with every host, domain, company
and person removed, plus tests against the receiver. Starts by proposing
how PowerShell is tested from this repo, for the owner to decide, before
building it. For a node no `[[host]]` pins, the sender's `host` must be
the first label of its tailnet name, lowercased: that is the name it
enrolls under.

#### OPEN DECISION FOR THE OWNER: how the Windows reporter is tested

Proposed, argued with a codex partner to agreement; nothing is built.
The sender's source was not on the build host when this was written, so
the proposal is about the testing method, not about that script.

Proposal:

- `reporters/windows/` holds the reporter, split into a definitions file
  and a thin entry script, plus the Task Scheduler event subscription XML
  (the trigger selection is contract, so it is a reporter artifact; the
  task's registration, install and update stay in the operator's tooling).
- PowerShell 7 (`pwsh`) and PSScriptAnalyzer, pinned versions, become
  required dev tools on the build host. `brokkr check` fails, never
  skips, when either is missing, on a parse error, an analyzer finding,
  or a suite that ran zero cases. Today neither is installed here.
- Layer 1: parse every `.ps1` with the pwsh parser; PSScriptAnalyzer with
  compatibility rules for the chosen edition (weak evidence for Defender
  and Event Log commands, which its profiles may not know).
- Layer 2: behaviour tests driven from Python, as for the Linux reporter,
  with a Python fake receiver, wired as a `script_check`. Each case runs
  the real entry script in a fresh pwsh process with the production
  argument shape. Windows-only commands are replaced at one seam by
  stand-ins that feed raw event XML and record metadata and Defender
  cmdlet-shaped objects and errors, never pre-filtered records; HTTP,
  serialization, queue files, cursors and locks stay real. No Pester:
  the cases need raw request bytes, dropped or stalled answers, process
  kills and concurrent runs, which a Python driver gives directly.
- Required cases beyond answer classification and heartbeat contents:
  two runs with one answer blocked (capture serialized, sending
  independent, heartbeat-first periodic run, event run with no
  heartbeat); kills between queue write and anchor move and between split
  writes and original removal; a lost answer then byte-exact resend;
  continuity changing between the before and after checks, with the
  discarded pass adding neither Sysmon counts nor a `read` time; gap ids
  1, 2, 3 and 4; answers truncated against Content-Length, missing the
  last chunk, or stalling after headers, each keeping the post queued.
- HTTP through `System.Net.Http.HttpClient` (SendAsync, no
  EnsureSuccessStatusCode, whole body read under its own deadline), not
  Invoke-WebRequest, so answer classification does not depend on web
  cmdlet error shapes that differ between editions.
- The subscription XML is tested by channel, provider, event ID and
  data predicates, with negative cases (same ID on another channel,
  firewall events that are periodic only), not by a flat ID set.
- Layer 3: `scripts/session.py` runs the real sender under pwsh against a
  real kvakk, as it does the Linux hooks.
- `.ps1` joins the gremlin scan and `scripts/check_doc_links.py`.
- Outside the gate, a recorded acceptance run before Windows support is
  claimed: the real task action as SYSTEM on a disposable Windows
  instance with the chosen edition, native Event Log and Defender data,
  trigger delivery and overlap, token and queue ACLs, HTTPS with normal
  certificate validation on the Server 2019 baseline, the HTTP fault
  cases, and the subscription through the native query engine. No
  credential to a deployed server is needed.

Sub-decision for the owner: the edition the task runs, Windows
PowerShell 5.1 (`powershell.exe`) or PowerShell 7. No document says.
With 5.1 the Linux gate tests on a different runtime, and the Windows
acceptance run must repeat the HTTP fault cases under `powershell.exe`.

Weighed and set aside: Pester that skips where pwsh is absent (the gate
would pass by skipping on the build host); no execution, only static
checks and wire fixtures (misses the scoping and binding bugs real runs
catch); the gate running on a remote Windows host (the gate would depend
on a credentialed machine); rewriting the reporter in another language
(the servers have no Python).

Each slice keeps `reference/` in step and says what reporters must
change.
