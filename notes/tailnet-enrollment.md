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

Built: `reporters/windows/` holds the scrubbed sender (kvakk-sender
3.5.0, with the tailnet route), its trigger query and an example config;
its tests run in `brokkr check`, the split-kill and missing-last-chunk
cases included, and `scripts/session.py local` runs it against kvakk.
Only the Windows acceptance run remains.

#### Decided by the owner

- PowerShell 7 only, never Windows PowerShell 5.1: the servers run pwsh
  7.6.11, the task action is pwsh.exe 7, the sender starts with
  `#Requires -Version 7`. The Linux gate tests supported PowerShell lines; the
  acceptance run repeats nothing under powershell.exe. Stated durably in
  reference/requirements.md "The sender" and AGENTS.md.
- The gate calls pwsh at /opt/microsoft/powershell/7/pwsh and fails
  unless its release belongs to a line in reporters/windows/powershell-lines.psd1; PSScriptAnalyzer 1.25.0 must load. A
  missing tool fails, never skips.
- Python-driven behaviour tests against a fake receiver, each case a
  fresh pwsh running the real script with the task's argument shape.
  Defender stand-ins are CIM-shaped (MSFT_MpComputerStatus,
  MSFT_MpThreat over Get-CimInstance in the child pwsh), not cmdlets.
- Install scripts and update channels stay in the operator's tooling.

#### Decided in the build (sparred to agreement)

- One deployable file, no definitions/entry split. The seam needs no
  test hook: the state root is `%ProgramData%\kvakk`, and Get-WinEvent
  and Get-CimInstance come from a stand-in module on PSModulePath that
  command autoload finds (neither exists in Linux pwsh), in the Defender
  child pwsh too. Tailscale's version is read from
  `%ProgramFiles%\Tailscale\tailscale.exe version`.
- Off Windows only, for the gate: a plain rename instead of MoveFileEx
  (atomic, no power-loss claim), lock contention is error 11 rather than
  32, and a queued file's claim is an exclusive lock rechecked against
  the queue after it is taken, since .NET's Linux lock for a
  delete-sharing open is shared and two drains could both split a post.
- id 2 stays for thrown read errors only; deferral (budget, full slice),
  a log moving during recovery and continuity breaking after progress are
  not read errors and move no read time.
- New config key `run_budget_seconds` (1 to 240, default 240), a soft
  cutoff, so the budget case runs in seconds.
- The 2.x `anchors.json` migration was dropped: every deployed sender is
  3.x.

#### Remaining

- The recorded Windows acceptance run, not done: the real task action as
  SYSTEM on a disposable instance, native Event Log and Defender data,
  the trigger query through the native engine, trigger delivery and
  overlap, token and queue ACLs, HTTPS with normal certificate validation
  on Server 2019, MoveFileEx replacing a file a reader holds open, lock
  contention (error 32), the HTTP fault cases, and how much
  PowerShellCore log a day of heartbeats writes.
  The acceptance run should also cover the tailnet route (3.5.0): a real
  `tailscale status --json` on Windows, a post with no token reaching
  the listener, and enrollment under the first label.
- Sender text for the owner to forward: 3.4.0 adds the heartbeat
  `version` (reporter name and version, Tailscale as a plain dotted
  decimal, left out when absent); id 2 on every failed pass and `read`
  were already in 3.3.0. 3.5.0 adds `"tailnet": true` (tokenless plain
  HTTP to the tailnet listener, the name from the tailnet unless `host`
  is set, kept in tailnet-host.json once confirmed), and a split's
  halves keep their parent's host.

Each slice keeps `reference/` in step and says what reporters must
change.
