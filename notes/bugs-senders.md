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

## SENDER-001 - A stationary discontinuity can stop both readers indefinitely

Source scope: windows-senders.

Claims: reference/protocol.md, "What the sender owes", "Records that cannot
be read" and "Collection gaps". In particular a record gone without the log
having wrapped past it is a channel failure, with id 2 and the anchor kept.

Take an anchor of 1 and a log returning records 2 and 4 in order, with 2
the oldest. Keep that view fixed. This case requires a discontinuous
result, not an ordinary wrap. Both implementations have explicit checks
for just this condition.

- In sender/src/capture.rs, turn cannot verify 1. recover sees 4 then 2.
  Because 2 follows 1, it suppresses id 1.
- read_from discards the entire result on seeing 4 where it expected 3.
  step checks the oldest again. It is still 2, so the result is Moved.
  recover returns Stopped. Nothing was queued, no read time moved and
  nothing distinguishes this failure on the wire.
- The next run repeats exactly this. With no anchor and both records
  recent, chunk can also return Moved on every first read. With an older
  record still present the recovery may instead repeatedly issue id 1
  without ever committing even the good prefix.
- The same branches are Read-From, Read-Left, Invoke-Recovery and
  Find-Recent in reporters/windows/kvakk-sender.ps1.

Keep the first unexpected number and the expected number. Recheck that
boundary and the extent. Separate wrap, changed generation, an unreadable
record and an unexplained interior hole. On a stable hole send id 2 and
retain the cursor as promised. Test the stationary case for several runs
as well as a wrap that really does move the oldest. The existing moving-log
cases do not establish this.

I would fix capture progress and the way runs share work first. A fresh
heartbeat and an empty queue can coexist with selected records that no run
is delivering. Checking only that Windows started the tasks and that the
receiver got a heartbeat misses these cases.

## SENDER-002 - The native reader can certify an empty log from a stale query

Source scope: windows-senders.

Claims: "No anchor", "Reading again" and the heartbeat's read field. Only
a completed pass or a verified empty channel can move read.

sender/src/evt.rs query distinguishes Done from Stale. range preserves the
distinction for zero results. single matches (event, _) after handling
Broken, so zero events and Stale becomes Ok(None), exactly like a successful
end of enumeration. This affects newest, oldest and mark.

For example, on a first read, let the newest query go stale before its first
result. end_record returns None, first_read returns Through and read_through
saves a success. This can close a pending read failure on the next heartbeat.
It also turns a never-read channel into a recorded-empty one. The next
successful run reads the entire retained history instead of the first-read
interval. In recovery two stale samples can clear an existing anchor. A
stale anchor lookup alone can cause a spurious gap and detector reset.

Carry a distinct stale result through the single-record interface. Retry
the sample or abandon this pass without publishing success. Exercise
Stale with zero results at each of those calls. Replacing the simulated
channel between two successful queries does not exercise this native
translation.

## SENDER-003 - A healthy heartbeat can consume every periodic capture opportunity

Source scope: windows-senders.

Claims: requirements.md, "The sender" promises missed triggers are picked
up by the periodic run. The protocol also relies on periodic collection
for events deliberately absent from subscription.xml.

Run::capture_over and Invoke-Capture compare total elapsed run time with
three quarters of the configured budget. The clock includes the Defender
child, retry sleep, Tailscale version, heartbeat request, early drain and
capture lock wait. The first turn is optional even with a free lock.

For a concrete case set the supported run_budget_seconds to 15. Let the
first Defender query fail promptly on each run and the second succeed
after the default 15 second delay. Each fresh heartbeat can report entirely
healthy state. At 11.25 seconds the capture cutoff has already passed.
With an empty queue both tasks' periodic implementations can exit
successfully every time without a single turn. No id 2 is made. Without
an event trigger, even a quiet channel's one periodic-only event can wait
forever. On a new install note_starts/Add-Start can keep saving the duty
without ever reading it. The documented soft overrun of an in-flight read
is a different case.

Give periodic capture an independent opportunity to run, for example by
starting it independently of heartbeat collection, with a shared hard task
deadline and the existing capture lock. At minimum make repeated zero-turn
runs observable and reconcile the permitted budget with the guarantees.
A single successful retry plus a periodic-only record makes a useful test.

## SENDER-004 - An unreadable state file stops collection behind fresh heartbeats

Source scope: windows-senders.

A related limit applies at the default budget. State::load/Read-State
failures occur outside the per-channel error handler, after the heartbeat.
A persistently unreadable state file can therefore give fresh heartbeats
and zero queue indefinitely too. In this case the task exits unsuccessfully,
so the separate operator check in requirements.md matters. Preserve the
fail-closed cursor behavior and surface the collection failure independently
of the heartbeat's optional read map.

## SENDER-005 - Event priority belongs to the capturing process, not the event

Source scope: windows-senders.

Claim: protocol "Order on the wire" says an event run sends the triggering
events first and a heartbeat cannot delay a detection.

A periodic capture can already own capture.lock when an event arrives.
It reads the event, queues it behind existing posts and advances the anchor.
The event run acquires the lock next, finds nothing new, and gets an empty
mine list. Run::events and the PowerShell events branch now do a normal
oldest-first drain. The periodic run also drains oldest first. If another
run holds the oldest queued heartbeat, both stop at Busy. The detection
can sit behind that heartbeat without anybody attempting its post.
The same loss of priority occurs if the capturing process dies after
saving the anchor but before sending. Even within mine, posts from earlier
channels come first, since neither action receives a triggering record ID.

This is separate from the documented choice to resend old posts in order.
The only priority information is a transient list of paths in one process.
Make the promised ordering explicit. If newly captured events must get an
attempt ahead of a backlog, persist that obligation with publication and
let any drainer claim it. Keep existing numbered files readable and the
per-file claim. Test with an old heartbeat held, a periodic reader between
channels, and an event task waiting on the lock. Check the order of actual
HTTP attempts.

## SENDER-006 - A confirmed tailnet name can be ignored by the run that learned it

Source scope: windows-senders.

Claim: protocol "A sender on the tailnet" and sender/src/tailnet.rs say
that after confirmation the name carried by the stored post is used.
The receiver retains a node's binding across a tailnet rename.

Consider a first post under A stored by the receiver with the answer lost.
It remains queued. Rename the node to B. An automatic periodic run derives
B and the fresh heartbeat gets 403. That heartbeat is queued. The final
drain can now get the retry's 200 for A and confirm A. Future runs use A,
but the B heartbeat at the head gets 403 forever. This is a rename *after*
storage. The documented exception covers a rename before any post was
stored. A lost confirmation write has similar consequences because a 200
retires the only queued evidence even when confirm returns false.

There is also a race after successful local confirmation. Run X resolves B
while run Y is finishing the A retry. Y confirms A before X captures.
X still queues newly captured events under B. Run.host and script:HostName
are snapshots. confirm and Confirm-TailnetName update a boolean and disk,
never the host used to build new envelopes. The no-CLI fallback in resolve
and Resolve-TailnetName also returns the pre-CLI snapshot without the
locked reread on the successful CLI branch.

Resolve outstanding first-post acknowledgements before committing a
different candidate to new work. Recheck confirmation at publication under
the same lock as the name change. Retain evidence of an acknowledged name
until its confirmation is durable. Do not edit the host or bytes of an
already published retry. Test both the lost answer and overlapping runs,
including an unavailable CLI. Assert that later valid events can drain.

## SENDER-007 - A malformed queued post stops the PowerShell drain

Source scope: windows-senders.

Claims: "The answers", "Resending" and requirements.md's shared queue and
safe rollback.

PowerShell Send-QueuedFile parses every events file with Read-JsonText
before attempting HTTP. A truncated JSON document throws out of the
drain. Every subsequent ordinary drain fails on the same file. Rust
send_queued treats the metadata parse as optional, sends the original
bytes, and can move the post to rejected on the receiver's 400. This
matters for a damaged queue or an older writer's invalid JSON. The
periodic early catch permits capture but the final drain still fails.
Make parsing optional for transport and mandatory for a split. Exercise
a malformed events file followed by a good one on both implementations.

## SENDER-008 - A file finished by another drainer ends the PowerShell event run

Source scope: windows-senders.

Invoke-Drain -Only checks Test-Path and then separately calls Get-Item
with ErrorActionPreference Stop. A concurrent drainer can finish the
file between those calls. Get-Item then terminates the run before
Open-Claim can handle FileNotFoundException as skip. Since the list is
built first, even other available files lose their priority attempt.
Construct FileInfo from the path and let the claiming open decide.

## SENDER-009 - A failed metadata check can replace real anchors or the queue counter

Source scope: windows-senders.

Rust State::load uses Path::exists before reading. A metadata error is
indistinguishable there from absence. If the check fails transiently
and the next save works, note_starts or begin can replace real anchors
with fresh state before reading a record. This contradicts load's own
reason for failing on unreadable state. The same check in posts::enqueue
can restart queue.counter and reorder new work ahead of older files.
Read directly and default only on NotFound. Inject a one-shot metadata
error followed by successful I/O and check both files.

## SENDER-010 - PowerShell compares the echoed id and a file name linguistically

Source scope: windows-senders.

Claim: "The answers" requires the 200 to echo this post's id, and anything
else stays queued. Rust judge compares strings exactly. PowerShell
Send-BodyOnce uses -ceq. As the script's own Test-Same comment notes,
that comparison is linguistic even when case-sensitive. An echo with an
extra ignorable character such as U+00AD can compare equal to the original
ASCII id. The script removes the file where Rust keeps it. This is an
answer-validation defect, independent of how likely kvakk itself is to
send an incorrect echo. Use Test-Same for the id and test an otherwise
valid answer with that one difference. See Microsoft's
[comparison operator semantics](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_comparison_operators?view=powershell-7.6).

The same comparison appears in Add-FileActivity for the lowercased
README.md name. A filename with a soft hyphen inside it can count as a
note in PowerShell alone. With notes set to 1, compare reports and saved
notes_burst after one such file. Use the ordinal helper there as well.

## SENDER-011 - PowerShell can report malformed Defender flags as true

Source scope: windows-senders.

Claim: "POST heartbeat" requires a retry on a malformed property and
defender.error alone if it fails twice. Rust wmi::Value::boolean rejects
a non-boolean. The PowerShell child in Read-DefenderState checks IsActive
with -isnot [bool] but checks the three protection flags only for null,
then casts them. A string "False" is nonempty and becomes true. Neither
the retry nor the error happens. This concerns malformed provider results,
not the ordinary typed CIM response. See Microsoft's
[PowerShell boolean conversion rules](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_booleans?view=powershell-7.6).

Require exactly one status instance and typed flags before projection.
Test a bad type followed by a good response and two bad responses.
The parent currently accepts any dictionary as successful child output.
Validate its shape too so a malformed helper result follows the same retry
path. Rust's typed State already rejects missing and mistyped members.

## SENDER-012 - PowerShell 7.7 can move the reported boot forward by time asleep

Source scope: windows-senders.

Claim: "POST events" defines boot as the last boot. Both accepted lines
in powershell-lines.psd1 are supposed to produce the same wire behavior.
requirements.md identifies 7.7 as .NET 11. Microsoft documents the
[Windows TickCount64 change in .NET 11](https://learn.microsoft.com/en-us/dotnet/core/compatibility/core-libraries/11/environment-tickcount-windows-behavior).

Get-BootTime subtracts Environment.TickCount64 from UTC now. Under the
new behavior that counter excludes sleep and hibernation. Rust boot.rs
uses Win32 GetTickCount64, which includes them, as did .NET 10. Boot at
08:00, sleep from 08:05 to 09:05 and post at 09:06. The PowerShell 7.7
estimate is about 09:00, an hour late. The clock need never be adjusted.
This changes the input to the receiver's after-boot rules in content::facts
and SQL restart correlation. The deployed 7.6 line does not have this
particular discrepancy. Call the same Windows counter on both lines and
compare a post after resume on Windows. The off-Windows boot stand-in
supplies an already computed time.

## SENDER-013 - Record validation accepts times the receiver will reject

Source scope: windows-senders.

Claims: "Times" and "Records that cannot be read". Both Parsed::whole and
Get-SystemValue use an instant parser that accepts offsets and lowercase
separators. Neither checks offset hour and minute ranges. For example a
selected record with SystemTime 2026-01-01T12:00:00+00:00 passes both and
is sent unchanged. src/time.rs parse requires uppercase T and terminal Z.
src/content.rs facts returns EventTime, so the receiver stores a content
problem instead of classifying the event. Even a fallback id 5 for a
different XML error can reuse this same unusable timestamp and fail itself.
This is a malformed-input case, not a claim about normal Windows timestamps.

Separate lenient conversion for local calculations from wire validation.
Test the original event and an unreadable record with the same non-wire
time. The latter needs the sender's current time. For numbers, PowerShell
Get-SystemNumber also relies on a general [long] conversion, accepting
spellings such as 0x10 where Rust number requires decimal. Use the same
integer grammar before converting.

## SENDER-014 - Both batchers can quarantine a deliverable event

Source scope: windows-senders.

Claims: queue_events and Add-EventPost say an event too large alone loses
its optional message first. With a serialized event of exactly 511600
UTF-8 bytes including a nonempty message, adding the 400-byte reserve
gives exactly 512000. The strict greater-than check keeps the message.
The next check charges one further byte for a comma and writes the event
directly to rejected. A singleton has no comma. The receiver never sees
the event even though it fits, and dropping the message would also work.
The protocol's 512 KiB ceiling is 524288 bytes, larger still.

Use one size calculation for admission, fallback and batching. Before
quarantine measure a real singleton envelope without the optional message.
Cover the equality boundary and adjacent lengths in both senders. The
root.rs and PowerShell folder descriptions also omit local quarantine
when describing rejected as receiver refusals.

## SENDER-015 - Neither sender requires HTTPS on the public route

Source scope: windows-senders.

Claims: "Transport", sender configuration comments, and the shared
configuration in requirements.md.

Both validate the HTTP scheme for the tailnet route but have no
corresponding HTTPS requirement for the public route. The conformance
harness uses plain loopback HTTP with a token, so it already depends on
that behavior. Separate test transport from production configuration
validation and require the documented public scheme in production.

## SENDER-016 - Explicit null in the config is accepted by one sender only

Source scope: windows-senders.

Rust Raw uses Option<Value> for run_budget_seconds and tailnet. Explicit
null takes the defaults 240 and false. PowerShell checks key presence
and rejects both. Rust already avoids this problem for
defender_retry_seconds by looking in the document. Use one presence
rule for all three.

## SENDER-017 - The PowerShell sender captures without a public host

Source scope: windows-senders.

Rust rejects a missing public host at startup. PowerShell casts the
missing value to an empty string, proceeds to capture, queues bodies
with that host and can advance anchors. Correcting the config later
cannot fix those immutable 403 retries. Reject the missing host before
capture in both. Validate the documented host grammar for explicit
names too.

## SENDER-018 - A helper's child can keep a run waiting past its deadline

Source scope: windows-senders.

The child deadline in sender/src/child.rs ends at direct process exit.
A normal exit goes on to unbounded reader joins, even though the timeout
branch explicitly anticipates inherited pipe handles. A child exiting
successfully with a descendant holding stdout can keep the run waiting.
Invoke-Tailscale likewise awaits ReadToEndAsync without a remaining
deadline after a successful exit. This is a conditional limit of the
helpers. I did not establish that the installed CLI spawns such a child.
Bound output completion by the original deadline too.

## SENDER-019 - PowerShell leaves a partial temporary file after a failed write

Source scope: windows-senders.

PowerShell Write-Durable deletes its temporary file on rename failure
only. A failed Write or Flush leaves a partial file under a unique name
outside the queue and rejected counts. Rust cleans up both paths.
Repeated disk-full failures can leave space occupied after recovery.

## SENDER-020 - The compiled sender's introduction leaves out the early drain

Source scope: windows-senders.

sender/src/main.rs still describes periodic as heartbeat, capture,
drain. Run::periodic also drains before capture on a definitive answer.
The protocol and PowerShell header already mention that phase.
