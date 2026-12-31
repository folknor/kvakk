#Requires -Version 7
<#
kvakk sender, the reference Windows reporter: posts security events and a
heartbeat from a Windows server to kvakk. Wire contract: kvakk's
reference/protocol.md (/v1/): "What the sender owes", "Collection gaps",
"Logons", "Sysmon and services", "Security settings", "POST heartbeat",
"Resending". PowerShell 7 only (pwsh.exe), never Windows PowerShell 5.1.

Run as SYSTEM by two scheduled tasks, both MultipleInstances Parallel
(overlapping runs are safe, see the locks below), with the action
  pwsh.exe -NoProfile -NonInteractive -File "<state>\kvakk-sender.ps1" -Mode <mode>
and the state folder as working directory:

  -Mode periodic   every 5 min: fresh heartbeat, drain, capture, drain
  -Mode events     on an event trigger (subscription.xml): capture, drain; no
                   heartbeat
  -NoSend          queue everything, send nothing (testing)

Installing the tasks, the folder's ACL and the token is the operator's
tooling, not part of this reporter.

State under %ProgramData%\kvakk (ACL SYSTEM + Administrators; token SYSTEM only):
  config.json    {"url": "https://<kvakk domain>/v1/" (or http to 127.0.0.1 or
                  [::1] itself), "host": "<host name in kvakk>", "channels": {"<channel>": [event ids]},
                  "run_budget_seconds": 240, "file_activity": {"files": 500,
                  "notes": 20, "minutes": 10}}; config.example.json is the
                  full selection. The IDs pre-select, then the contract's
                  own predicates apply (Select-Event). run_budget_seconds
                  (optional, 1 to 240, default 240) is a soft cutoff for
                  starting more work, counted from when capture.lock is
                  had, or what the task's 5 minutes leave of it; reads and
                  requests already under way can overrun it. Its last
                  quarter is for sending alone.
                  defender_retry_seconds (optional, 1 to 30, default 15)
                  is how long a failed Defender read waits before it is
                  read again (kvakk#40). file_activity (optional,
                  each a whole number: files 1 to 100000, notes 1 to 10000,
                  minutes 1 to 1440) sets the file activity reports; its
                  exclude, [{"image": "System", "folder": "C:\\App\\Scratch"}],
                  keeps files an image creates directly in a folder out of
                  files bursts (kvakk#31).
                 With "tailnet": true it posts to kvakk's tailnet listener
                  instead (below); "host" may then be left out, but is never
                  null or empty
  token          bearer token; none = queue only. Never read on the tailnet
  tailnet-host.json  {"name": "<host>", "confirmed": bool}: the automatic
                  tailnet name (below)
  state.json     {"anchors": per channel {"record": n, "time": "<SystemTime as
                  in the XML>"}, "activity": the file activity detector
                  (New-Activity), "read": per channel the time (sender
                  clock) its last capture finished without a read error,
                  "starts": per channel without an anchor the time its first
                  read goes back to (contract "No anchor"), "turn": where a
                  run was cut (contract "Turns"), "reading": the turn under
                  way, {"channel", "time"} (contract "Stopped reads"), "looks": per channel
                  the record numbers found missing after its anchor and when,
                  {"time", "missing": [[first, last], ...]} (contract
                  "Missing numbers"), "marks": per channel earlier anchors, and
                  "system_marks": per channel records System had before the
                  channel was read through (contract "Lost tails")}:
                  written in one piece, so anchors and activity move
                  together (contract "File activity reports"). Heartbeats
                  carry "read" (contract "Collection gaps")
  queue\         <counter>-<kind>-<id>.json, sent byte for byte: events posts
                 never tried first, by number, whichever run captured them,
                 then oldest first (contract "Order on the wire"). Beside an
                 events post tried in vain an empty file of its name with
                 .tried for .json: not part of the post's name, which an older
                 sender would then not know and leave in the queue for good
  rejected\      posts kvakk refused with its own 400/413 refusal body,
                 and single events too large even without their message
  capture.lock   held while reading channels and moving anchors; never across
                 network I/O (contract "One reader")
  queue.lock     held while a queue file is numbered and published, and while
                 the tailnet name is written or read for a post
  sender.log     best effort, rotated at 1 MB: failures, what each read
                 queued, and every post's outcome (kind, id, when it went
                 out, ms, HTTP status, stored/retry/forbidden/rejected/split)
A queued file being sent is claimed by an open held until it is deleted,
moved or split: on Windows an exclusive open sharing only delete; elsewhere
an exclusive lock, checked against the queue again once taken.

The anchor is the last record processed (read), including records filtered
out; every selected record up to it is durably queued before it moves
(contract "Cursor", "Queue before cursor"). No one record stops its channel
(contract "Records that cannot be read", kvakk#64): characters XML does not
allow are replaced before an event is parsed, and a record that still cannot
be parsed, rendered or fetched is reported (sender event 5) and passed. The
anchor's time is "" for a record whose time could not be read.

File activity counting needs Sysmon to log the file creations it counts:
the host's Sysmon configuration must include *.sorry and README.md, and
every file creation for the mass file activity count to see an unknown
extension. The count is per process within a sliding window (kvakk#26), so
a service writing steadily is not a burst.

The heartbeat's version names this reporter and, where Tailscale is
installed under %ProgramFiles%\Tailscale, its version (contract "POST
heartbeat", "Heartbeat additions").

The tailnet route (contract "The tailnet listener"): with "tailnet": true
in config.json, "url" must be http://<kvakk's tailnet address>:<port>/v1/,
plain HTTP by design (WireGuard carries it, and kvakk knows the node by
WhoIs); posts carry no Authorization, go to it directly, never through a
proxy, and the token file is not read. "host" in config.json, when given,
is the name used, always: a node the owner pinned under a name, or any
name the owner chose. Without it the sender names itself as kvakk enrolls
an unpinned node: the first label of its tailnet name (`tailscale status
--json`, Self.DNSName), ASCII-lowercased, which must be a host name. The
first post published under a name keeps it in tailnet-host.json, and from then
on it is used and none derived: kvakk may have bound the node to it by a post
whose answer was lost, and then refuses every other. Only when kvakk refuses
the kept name (403) is a name derived again, and another one kept instead.
With none kept and none to derive, the run fails at start and captures nothing.
The first stored answer confirms the name its post carried. A confirmed name
is final, so a node renamed in the tailnet keeps its kvakk name, as kvakk
does. Until the confirmation is on disk the post stays in the queue. Moving a
node to another receiver or another tailnet identity needs tailnet-host.json
deleted first, and so does one that is damaged: a run fails at start on a file
it cannot use, since taking it for absent could replace a confirmed name.
#>
param(
    [ValidateSet('periodic', 'events')][string]$Mode = 'periodic',
    [switch]$NoSend
)

$ErrorActionPreference = 'Stop'
# Where a token may be posted: over HTTPS, or in clear to this machine itself,
# by number, since a name such as localhost is looked up and could be another's.
$PublicUrl = '\A(?:(?i:https)://[^/]|(?i:http)://(?:127\.0\.0\.1|\[::1\])(?::[0-9]+)?/)'
$ReporterName = 'kvakk-sender'
$ReporterVersion = '3.23.0'
$Version = "$ReporterName $ReporterVersion"
$SysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
$ToleranceMs = 60000                             # contract "File activity reports": T, 1 minute
$CountMax = 9007199254740991                     # 2^53 - 1: JSON integers both senders read exactly
if (-not $env:ProgramData) { throw 'ProgramData is not set' }
$Root = Join-Path $env:ProgramData 'kvakk'
$QueueDir = Join-Path $Root 'queue'
$RejectDir = Join-Path $Root 'rejected'
$LogFile = Join-Path $Root 'sender.log'
$Clock = [Diagnostics.Stopwatch]::StartNew()
$RunBudget = [TimeSpan]::FromMinutes(4)          # task limit is 5 min; config may lower it
$LastStart = [TimeSpan]::FromSeconds(260)        # how old a run gets before it starts no more posts and no turn but its first
$StateTries = 3                                  # how often what holds up a capture is tried, a second apart
$MaxPasses = 3                                   # how many captures of a run may end for a report
$MaxEventsPerPost = 500                          # contract: at most 500
$MaxPostBytes = 512KB                            # contract: keep posts to 512 KiB (whole body)
$MaxReadPerChannel = 2000                        # records per read slice; the anchor is saved after each
$LookbackMinutes = 10                            # how far back the first read of a channel goes: periodic runs come every
                                                 # 5 minutes, and as much again for a late start
$SecondLookMinutes = 1                           # how long after numbers were first found missing they may be passed
$MarksMax = 8                                    # how many marks of one log are kept, and how far apart they are, in
$MarksApartMs = 60000                            # time or else in records: enough to reach behind what an unclean stop
$MarksApart = 1000                               # costs a log, with a run every 5 minutes and one on every trigger
$StaleTries = 3                                  # how often a query is made whose results go stale before their first record
$CmdletTimeoutSec = 60
$DefenderRetrySec = 15                           # wait before a failed Defender read is read again; config may set it
$DefenderRetryTimeoutSec = 30                    # that second read's timeout
$TailscaleTimeoutSec = 10

# ---------------------------------------------------------------- primitives

if ($IsWindows) {
    Add-Type -Namespace Kvakk -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool MoveFileEx(string from, string to, int flags);
[DllImport("kernel32.dll")]
public static extern ulong GetTickCount64();
'@
}
# On Windows MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH: the rename is
# on disk before we return, so "queue before anchor" holds across power loss
# too. Elsewhere (only the tests run there) a same-folder rename: atomic, but
# no claim of durability across power loss.
function Move-Durable([string]$from, [string]$to) {
    if (-not $IsWindows) { [IO.File]::Move($from, $to, $true); return }
    if (-not [Kvakk.Native]::MoveFileEx($from, $to, 0x1 -bor 0x8)) {
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
}

function Write-Durable([string]$path, [byte[]]$bytes) {
    $tmp = "$path.tmp-$PID-$([guid]::NewGuid().ToString('N'))"
    $fs = [IO.FileStream]::new($tmp, 'CreateNew', 'Write', 'None')
    try {
        try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
        Move-Durable $tmp $path
    }
    catch { [IO.File]::Delete($tmp); throw }
}

$Utf8 = [Text.UTF8Encoding]::new($false)

function Write-SenderLog([string]$msg) {
    try {
        if ((Test-Path -LiteralPath $LogFile) -and (Get-Item -LiteralPath $LogFile).Length -gt 1MB) {
            [IO.File]::Move($LogFile, "$LogFile.1", $true)
        }
        [IO.File]::AppendAllText($LogFile, ('{0:u} [{1} {2}] {3}{4}' -f (Get-Date).ToUniversalTime(), $Mode, $PID, $msg, [Environment]::NewLine))
    } catch { $null = $_ }   # logging is best effort
}

function Get-UtcString([datetime]$t) {
    $t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

# JSON in: strings stay strings (no DateTime conversion), so times and field
# values survive a read and rewrite unchanged.
function Read-JsonText([string]$text) { $text | ConvertFrom-Json -AsHashtable -DateKind String -NoEnumerate }

function ConvertTo-Byte($obj) { $Utf8.GetBytes(($obj | ConvertTo-Json -Depth 12 -Compress)) }

# Is this exception, or one it wraps, another process holding the file?
# ERROR_SHARING_VIOLATION (32) on Windows; EWOULDBLOCK (11) from .NET's
# file lock on Linux.
function Test-Contention([Exception]$ex) {
    for ($x = $ex; $x; $x = $x.InnerException) {
        if ($x -is [IO.IOException]) {
            $code = $x.HResult -band 0xFFFF
            return ($IsWindows -and $code -eq 32) -or (-not $IsWindows -and $code -eq 11)
        }
    }
    $false
}

# Exclusive lock file. Returns the stream, or $null if another run holds it
# after $waitSec. Anything but contention is a real error and throws.
function Get-Lock([string]$path, [int]$waitSec) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try { return [IO.File]::Open($path, 'OpenOrCreate', 'ReadWrite', 'None') }
        catch {
            if (-not (Test-Contention $_.Exception)) { throw }
            if ($sw.Elapsed.TotalSeconds -ge $waitSec) { return $null }
            Start-Sleep -Milliseconds 500
        }
    }
}

# The run budget, or what the task's limit leaves of it.
function Get-BudgetLeft {
    $age = $Clock.Elapsed
    # The conformance suite can spend the task allowance before capture.lock.
    if (-not $IsWindows -and $env:KVAKK_STUB_AGED) { $age += [TimeSpan]::FromSeconds(260) }
    $left = $LastStart - $age
    if ($left -lt [TimeSpan]::Zero) { $left = [TimeSpan]::Zero }
    if ($left -lt $RunBudget) { $left } else { $RunBudget }
}

# The budget counts from here, once capture.lock is had or given up: what came
# before (Defender, the heartbeat, the lock) is waiting, and must not take the
# time to read from the channels.
function Start-Budget { $script:Budget = @{ from = $Clock.Elapsed; length = (Get-BudgetLeft) } }

# Past capture's part of the run budget? The last quarter is for sending what
# was read, which a channel always behind would otherwise keep from ever going
# out.
function Test-CaptureOver { $Clock.Elapsed -gt $script:Budget.from + $script:Budget.length * 0.75 }

# When the last drain ends: with the budget, but after a quarter of it at the
# soonest, so that reading that overran leaves it something.
function Get-LastUntil {
    $end = $script:Budget.from + $script:Budget.length
    $quarter = $Clock.Elapsed + (Get-BudgetLeft) / 4
    if ($quarter -gt $end) { $quarter } else { $end }
}

# The first success of a few tries, or else the last failure: another program
# can have the file open for a moment.
function Invoke-Patiently([scriptblock]$attempt) {
    for ($try = 1; $try -lt $StateTries; $try++) {
        try { return & $attempt } catch { Start-Sleep -Seconds 1 }
    }
    & $attempt
}

# Is this a version as the contract's "Heartbeat additions" defines it: a
# dotted decimal of at most 64 bytes, each component at most 2^32 - 1?
function Test-DottedVersion([string]$s) {
    if ($s.Length -gt 64 -or $s -cnotmatch '\A[0-9]+(\.[0-9]+)*\z') { return $false }
    foreach ($c in $s.Split('.')) {
        $n = [uint32]0
        if (-not [uint32]::TryParse($c, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $false }
    }
    $true
}

# ---------------------------------------------------------------- queue

function Get-QueueLock {
    $ql = Get-Lock (Join-Path $Root 'queue.lock') 30
    if (-not $ql) { throw 'queue.lock not available in 30 s' }
    $ql
}

# Queues the post @{ id; bytes } that $build gives for the host name it gets.
# Built, numbered and published under queue.lock, so a higher number never
# becomes visible before a lower one, and no post is published under a name that
# another run has replaced. Counter, not the clock (which can be set back).
function Add-ToQueue([string]$kind, [scriptblock]$build) {
    $ql = Get-QueueLock
    try {
        $post = & $build (Get-HeldName)
        $cp = Join-Path $Root 'queue.counter'
        try { $last = [long]::Parse([IO.File]::ReadAllText($cp), [Globalization.CultureInfo]::InvariantCulture) }
        catch {
            if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException]) { throw }
            $last = 0L
        }
        $n = $last + 1
        Write-Durable $cp $Utf8.GetBytes([string]$n)
        $path = Join-Path $QueueDir ('{0:D12}-{1}-{2}.json' -f $n, $kind, $post.id)
        Write-Durable $path $post.bytes
    } finally { $ql.Dispose() }
    $path
}

function New-Envelope([string]$HostName) {
    [ordered]@{ id = [guid]::NewGuid().ToString(); host = $HostName; sent = (Get-UtcString (Get-Date)); sender = $Version }
}

# When the host last booted, which every events post states (contract "POST
# events", boot): the clock now less the uptime, so it moves with a clock that
# is set. Off Windows only the tests' stub module has the command; $null there
# when no boot is given.
function Get-BootTime {
    # Win32 includes sleep even on runtimes whose managed counter excludes it.
    if ($IsWindows) { return Get-UtcString ([datetime]::UtcNow.AddMilliseconds(-[double][Kvakk.Native]::GetTickCount64())) }
    Get-StubBootTime
}

# An events post's envelope. -Firewall: there are firewall events in it.
function New-EventEnvelope([string]$HostName, $boot, [switch]$Firewall) {
    $env = New-Envelope $HostName
    if ($Firewall) { $env.id = $FirewallId + $env.id }
    if ($boot) { $env.boot = [string]$boot }
    $env
}

# For answers, helper results and splits, require one JSON object with unique names.
# Every object at any depth: member names unique, compared ordinally.
function Test-UniqueName([Text.Json.JsonElement]$el) {
    switch ($el.ValueKind) {
        'Object' {
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            foreach ($p in $el.EnumerateObject()) {
                if (-not $seen.Add($p.Name)) { return $false }
                if (-not (Test-UniqueName $p.Value)) { return $false }
            }
        }
        'Array' { foreach ($x in $el.EnumerateArray()) { if (-not (Test-UniqueName $x)) { return $false } } }
    }
    $true
}

function Read-UniqueObject([string]$content) {
    try {
        $doc = [Text.Json.JsonDocument]::Parse($content)
        try {
            if ($doc.RootElement.ValueKind -ne 'Object' -or -not (Test-UniqueName $doc.RootElement)) { return $null }
        } finally { $doc.Dispose() }
        Read-JsonText $content
    } catch { $null }
}

# One client per run. Timeout bounds the whole request, answer body included
# (ResponseContentRead): contract "Clients bound every request: 30 seconds".
$script:Http = $null
function Get-HttpClient {
    if (-not $script:Http) {
        $handler = [Net.Http.SocketsHttpHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.ConnectTimeout = [TimeSpan]::FromSeconds(10)
        # kvakk's tailnet listener knows the node by the TCP peer: a proxy
        # in between would be the peer. A token posted in plain HTTP goes to
        # this machine alone, so to no proxy either.
        if ($script:Url.StartsWith('http://', [StringComparison]::OrdinalIgnoreCase)) { $handler.UseProxy = $false }
        $c = [Net.Http.HttpClient]::new($handler)
        $c.Timeout = [TimeSpan]::FromSeconds(30)
        $c.MaxResponseContentBufferSize = 1MB
        $script:Http = $c
    }
    $script:Http
}

# Returns 'stored', 'rejected', 'split' (413 refusal on a multi-event post),
# 'forbidden' (HTTP 403: refused for the host it names or for who sends it, which
# a human can change), 'unconfirmed' (stored, but the automatic name it carried
# could not be confirmed on disk) or 'retry'; it stays queued after the last
# three. Every attempt's outcome is logged with the time the request went out and
# how long it took, so the log answers which posts reached kvakk. What the answer
# says of the name the post carries is kept: after a 403, or a confirmation that
# could not be written, the name is set aside for the run ($AsideNames).
function Send-Body([string]$kind, [string]$id, [byte[]]$bytes, [ref]$split) {
    if ($NoSend) { return 'retry' }
    $out = Get-UtcString (Get-Date)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Send-BodyOnce $kind $id $bytes $split
    Write-SenderLog ("send {0} {1}: out {2}, {3} ms, {4} {5}" -f $kind, $id, $out, $sw.ElapsedMilliseconds, $script:LastStatus, $r)
    if ($r -eq 'stored' -and $script:AutoName -and -not $script:NameConfirmed) {
        $name = Get-PostHost $bytes
        if (Confirm-TailnetName $name) { return $r }
        $r = 'unconfirmed'
    } elseif ($r -eq 'forbidden') {
        $name = Get-PostHost $bytes
        Step-TailnetName $name
    } else { return $r }
    if ($AsideNames.Add($name)) { Write-SenderLog "queue: posts under the name '$name' stay and are passed over in this run" }
    $r
}

# What this run's drains pass over: the queued posts under a name that kvakk
# refused in this run, or whose confirmation could not be written. Nothing more
# comes of them now, and those behind them must not wait for a human.
$AsideNames = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$AsidePosts = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)

# The host a post names, '' when it names none that can be read.
function Get-PostHost([byte[]]$bytes) {
    try { $j = Read-JsonText $Utf8.GetString($bytes) } catch { return '' }
    if ($j -is [Collections.IDictionary] -and $j['host'] -is [string]) { $j['host'] } else { '' }
}

function Send-BodyOnce([string]$kind, [string]$id, [byte[]]$bytes, [ref]$split) {
    $script:LastStatus = 'no-answer'
    try {
        $req = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post, $script:Url + $kind)
        if (-not $script:Tailnet) { $req.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $script:Token) }
        $req.Content = [Net.Http.ByteArrayContent]::new($bytes)
        $req.Content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
        $resp = (Get-HttpClient).SendAsync($req, [Net.Http.HttpCompletionOption]::ResponseContentRead).GetAwaiter().GetResult()
        $code = [int]$resp.StatusCode
        $script:LastStatus = "HTTP $code"
        $content = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch {
        Write-SenderLog "send $kind ${id}: $($_.Exception.Message)"
        return 'retry'
    }
    $j = Read-UniqueObject ([string]$content)
    if ($code -eq 200 -and $j -and $j['ok'] -is [bool] -and $j['ok'] -and $j['id'] -is [string] -and (Test-Same $j['id'] $id)) {
        return 'stored'
    }
    if ($code -eq 403) { return 'forbidden' }
    if ($code -in 400, 413 -and $j -and $j['ok'] -is [bool] -and -not $j['ok'] -and $j['refused'] -is [string]) {
        Write-SenderLog "send $kind ${id}: $code refused: $($j['refused'])"
        # Only a queued post refused for size needs parsing. Even a damaged
        # file goes to kvakk byte for byte and can get a definitive refusal.
        if ($code -eq 413 -and $kind -eq 'events' -and $null -ne $split) {
            try { $post = Read-UniqueObject ([Text.UTF8Encoding]::new($false, $true).GetString($bytes)) }
            catch { return 'rejected' }
            if ($post -and $post['events'] -is [array] -and $post['events'].Count -gt 1 -and
                $post['host'] -is [string] -and ($null -eq $post['boot'] -or $post['boot'] -is [string])) {
                $split.Value = $post
                return 'split'
            }
        }
        return 'rejected'
    }
    Write-SenderLog "send $kind ${id}: HTTP $code, not kvakk's answer; kept"
    'retry'
}

# Claim a queued file: the open stream, 'skip' (gone: another run finished
# it) or 'busy' (another run is sending it). On Windows an open sharing only
# delete keeps every other reader out while letting the holder delete or
# move it. Elsewhere .NET's exclusive file lock does that, but the open and
# the lock are two steps, so a claim taken after the holder retired the file
# is checked against the queue again. Queue names are never reused.
function Open-Claim([IO.FileInfo]$f) {
    $share = if ($IsWindows) { 'Delete' } else { 'None' }
    try { $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', $share) }
    catch {
        for ($x = $_.Exception; $x; $x = $x.InnerException) {
            if ($x -is [IO.FileNotFoundException]) { return 'skip' }
        }
        if (Test-Contention $_.Exception) { return 'busy' }
        throw
    }
    if (-not $IsWindows -and -not (Test-Path -LiteralPath $f.FullName)) { $fs.Dispose(); return 'skip' }
    $fs
}

# The results of Send-Body after which a post stays queued.
$Staying = @('retry', 'forbidden', 'unconfirmed')
$QueueName = '^\d{12}-(events|heartbeat)-([A-Za-z0-9_-]{1,64})\.json$'

# What the id of a post of firewall events begins with, before its GUID. Its
# file's name so tells that it keeps its place among the others of its kind
# (contract "Order on the wire"), to an older sender too, which only sends it.
$FirewallChannel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
$FirewallId = 'firewall-'
function Test-FirewallPost([string]$path) { [IO.Path]::GetFileName($path).IndexOf("-events-$FirewallId", [StringComparison]::Ordinal) -eq 12 }

# The mark beside a queued events post that says that a try of it failed: empty
# after the first and not after another. An older sender looks only at whether
# there is one.
function Get-TriedMark([string]$path) { [IO.Path]::ChangeExtension($path, '.tried') }

# Send one queued file, holding the claim until its transition is done, or until
# it is marked as tried. Returns the Send-Body result, 'busy' (another run has
# it), 'skip' or 'aside' (not sent, its name set aside before). -New: picked as
# never tried; one that another run has tried since is busy too, and it is sent
# whatever its name.
function Send-QueuedFile([string]$path, [switch]$New) {
    $f = [IO.FileInfo]::new($path)
    if ($f.Name -notmatch $QueueName) { throw "not a queue file: $path" }
    $kind = $Matches[1]; $id = $Matches[2]
    $fs = Open-Claim $f
    if ($fs -is [string]) { return $fs }
    try {
        $mark = Get-TriedMark $path
        if ($New -and [IO.File]::Exists($mark)) { return 'busy' }
        $bytes = [byte[]]::new($fs.Length)
        $read = 0; while ($read -lt $bytes.Length) { $read += $fs.Read($bytes, $read, $bytes.Length - $read) }
        if (-not $New -and $AsideNames.Count -and $AsideNames.Contains((Get-PostHost $bytes))) { $null = $AsidePosts.Add($path); return 'aside' }
        $parent = $null
        $result = Send-Body $kind $id $bytes ([ref]$parent)
        switch ($result) {
            'stored' { [IO.File]::Delete($f.FullName) }
            'rejected' { Move-Durable $f.FullName (Join-Path $RejectDir $f.Name) }
            'split' {
                # Each half is a new post with a new id under the parent's
                # host and boot, not today's: the events stay with the name
                # and the boot they were queued under.
                $events = $parent['events']; $count = $events.Count
                $half = [int][math]::Floor($count / 2)
                foreach ($part in @(, $events[0..($half - 1)]) + @(, $events[$half..($count - 1)])) {
                    $env = New-EventEnvelope $parent['host'] $parent['boot'] -Firewall:(Test-FirewallPost $path); $env.events = @($part)
                    $null = Add-ToQueue 'events' { @{ id = $env.id; bytes = (ConvertTo-Byte $env) } }
                }
                [IO.File]::Delete($f.FullName)                 # after both halves are durable
            }
        }
        try {
            # Not flushed: a mark that is lost costs one more early try. One that
            # stays without its post is deleted by a later listing.
            if ($result -in 'forbidden', 'unconfirmed') { $null = $AsidePosts.Add($path) }
            if ($result -notin $Staying) { [IO.File]::Delete($mark) }
            elseif ($kind -eq 'events') { [IO.File]::WriteAllText($mark, ([IO.File]::Exists($mark) ? 'again' : '')) }
        } catch { Write-SenderLog "mark of ${id}: $($_.Exception.Message)" }
        $result
    } finally { $fs.Dispose() }
}

# What the queue holds: posts, its posts, oldest first; new, the events posts no
# run has tried yet and neither $picked nor $AsidePosts has; unexpected, the *.json files that
# are none of the sender's. A heartbeat is queued only once its first try has
# failed, so it is never new. A mark whose post is gone, as after an older sender
# sent it, is deleted.
function Get-Queued([Collections.Generic.HashSet[string]]$picked) {
    $paths = [IO.Directory]::GetFiles($QueueDir, '*.json')
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    # After the posts: a mark made meanwhile is seen, and one of a post that is
    # not in the list is no use to it.
    $tried = [Collections.Generic.HashSet[string]]::new([IO.Directory]::GetFiles($QueueDir, '*.tried'), [StringComparer]::Ordinal)
    $queue = @{ posts = [Collections.Generic.List[string]]::new(); new = [Collections.Generic.List[string]]::new(); unexpected = @() }
    foreach ($p in $paths) {
        $name = [IO.Path]::GetFileName($p)
        if ($name -notmatch $QueueName) { $queue.unexpected += $name; continue }
        $queue.posts.Add($p)
        # The mark as Get-TriedMark names it, without a call for each post.
        if ($tried.Remove($p.Substring(0, $p.Length - 5) + '.tried')) { continue }
        if ($Matches[1] -eq 'events' -and -not $picked.Contains($p) -and -not $AsidePosts.Contains($p)) { $queue.new.Add($p) }
    }
    foreach ($mark in $tried) {
        # Its post may have come after the list was made, so it is asked for, and
        # only a certain no counts, which File.Exists does not tell from an error.
        $p = [IO.Path]::ChangeExtension($mark, '.json')
        if ([IO.Path]::GetFileName($p) -notmatch $QueueName) { continue }
        try { $null = [IO.File]::GetAttributes($p) }
        catch {
            if ($_.Exception.GetBaseException() -is [IO.FileNotFoundException]) {
                try { [IO.File]::Delete($mark) } catch { $null = $_ }   # the next listing's then
            }
        }
    }
    $queue
}

# Send these posts before anything else, whatever the time, until one must wait.
function Send-Ahead([string[]]$paths) {
    foreach ($p in $paths) { if ($NoSend -or (Send-QueuedFile $p -New) -in ($Staying + 'busy')) { return } }
}

# The post to send before the rest: the first of the queue's new ones, but for
# one of firewall events with an older one in the queue that has not failed
# twice, and where only such are left, that older one. $order is how a drain keeps
# those posts in order: the oldest goes first, unless order.waits, one did not go
# at its first try or another run has it, and the newer ones are left to the next
# drain or to that run, since the network of a host that starts often comes up
# between two requests. Those in order.exempt did not go again or cannot be read,
# and must not keep the newer ones back for good. The first are marked, so that no
# later drain tries them ahead either and spends its time on that.
function Test-FailedTwice([string]$path) {
    $mark = [IO.FileInfo]::new((Get-TriedMark $path))
    $mark.Exists -and $mark.Length -gt 0
}
function Get-NextNew([hashtable]$queue, [hashtable]$order) {
    $first = $null
    if (-not $order.waits) {
        foreach ($p in $queue.posts) {
            if ((Test-FirewallPost $p) -and -not $AsidePosts.Contains($p) -and -not $order.exempt.Contains($p) -and -not (Test-FailedTwice $p)) { $first = $p; break }
        }
    }
    $behind = $false
    foreach ($p in $queue.new) {
        if (-not (Test-FirewallPost $p) -or $p -ceq $first) { return $p }
        $behind = $true
    }
    if ($behind) { $first }
}

# Send the queue until the run is $until old: the events posts nobody has tried
# yet, by number, then the oldest post there is that is not set aside
# ($AsideNames). The folder is listed again after each request, so a post any run
# captures meanwhile goes before the backlog, and no run has to live to send what
# it captured. A new post that must wait, that another run holds or that cannot be
# read keeps no other new one back. Among the rest order holds: they end at the
# first such post, but for those set aside. Posts of firewall events keep their
# order as far as Get-NextNew says, since kvakk judges each by what the ones before
# it held. Throws the first failure in the end.
function Invoke-Drain([TimeSpan]$until = (Get-LastUntil)) {
    $picked = [Collections.Generic.HashSet[string]]::new()   # new posts had here, so that none is picked as new twice
    $passed = [Collections.Generic.HashSet[string]]::new()   # posts had here that the rest end at if they are still there
    $more = $true; $failed = $null; $listed = $false
    $order = @{ waits = $false; exempt = [Collections.Generic.HashSet[string]]::new() }
    while ($more -and -not $NoSend -and $Clock.Elapsed -le $until) {
        try { $queue = Get-Queued $picked } catch { if (-not $failed) { $failed = $_ }; break }
        if (-not $listed) {
            $listed = $true
            foreach ($name in $queue.unexpected) { Write-SenderLog "queue: unexpected file $name, left alone" }
        }
        $next = Get-NextNew $queue $order
        if ($next) {
            $new = $queue.new.Contains($next)
            try { $r = Send-QueuedFile $next -New:$new }
            catch { $r = 'failed'; if (-not $failed) { $failed = $_ } }
            if (Test-FirewallPost $next) {
                if ($r -eq 'busy' -or ($new -and $r -eq 'retry')) { $order.waits = $true }
                elseif ($r -in 'retry', 'failed') { $null = $order.exempt.Add($next) }
            }
            if ($new) { $null = $picked.Add($next) }
            if ($r -ne 'busy') { $null = $passed.Add($next) }
            continue
        }
        $more = $false
        foreach ($path in $queue.posts) {
            if ($AsidePosts.Contains($path)) { continue }
            # Many can be passed over, each read once a run.
            if ($passed.Contains($path) -or $Clock.Elapsed -gt $until) { break }
            try { $r = Send-QueuedFile $path }
            catch { $r = 'failed'; if (-not $failed) { $failed = $_ } }
            if ($r -eq 'aside') { continue }
            $null = $passed.Add($path)
            $more = $r -notin 'retry', 'busy', 'failed'
            break
        }
    }
    if ($failed) { throw $failed }
}

# ---------------------------------------------------------------- events

# Windows writes an event's text into its XML as it is, characters XML 1.0
# does not allow included, and any program can put one in an event, such as a
# control character in its command line (kvakk#64). What stands for them: a
# control character's picture (U+2407 for 0x07), U+FFFD for an unpaired
# surrogate, U+FFFE and U+FFFF. Never a \ or /, which would move a path's
# final component. Whole-string replaces only, no script block per character:
# thousands of events full of them must fit in a run.
$Controls = @(0..31 | Where-Object { $_ -notin 9, 10, 13 })
$Replacement = [string][char]0xFFFD
$DisallowedText = [regex]'[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]'
# A numeric reference to one that is no control character.
$DisallowedRef = [regex]'&#(?:x0*(?i:d[89a-f][0-9a-f]{2}|fff[ef])|0*(?:5529[6-9]|55[3-9][0-9]{2}|56[0-9]{3}|57[0-2][0-9]{2}|573[0-3][0-9]|5734[0-3]|6553[45]));'

function ConvertTo-VisibleText([string]$s) {
    if (-not $DisallowedText.IsMatch($s)) { return $s }
    foreach ($c in $Controls) { $s = $s.Replace([char]$c, [char](0x2400 + $c)) }
    $DisallowedText.Replace($s, $Replacement)
}

# An event's XML as a parser takes it: the same for references to such
# characters.
function ConvertTo-CleanXml([string]$xml) {
    $xml = ConvertTo-VisibleText $xml
    if (-not $xml.Contains('&#')) { return $xml }
    foreach ($c in $Controls) { $xml = [regex]::Replace($xml, ('&#(?:x0*(?i:{0:x})|0*{0});' -f $c), [string][char](0x2400 + $c)) }
    $DisallowedRef.Replace($xml, $Replacement)
}

$script:Ns = $null
function Get-EventXml($e) {
    $doc = [Xml.XmlDocument]::new()
    $doc.PreserveWhitespace = $true                   # whitespace-only field text is data too
    $doc.LoadXml((ConvertTo-CleanXml $e.ToXml()))
    if (-not $script:Ns) {
        $script:Ns = [Xml.XmlNamespaceManager]::new($doc.NameTable)
        $script:Ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
    }
    $doc
}

# A record's System/TimeCreated/@SystemTime as its XML spells it, '' when it
# cannot be known. Found without parsing, so a record whose XML does not
# parse still has its time: System comes first and Windows escapes < in text,
# so no event's text can stand for it.
$TimeCreated = [regex]'<TimeCreated[^>]*?SystemTime\s*=\s*(?:"([^">]*)"|''([^''>]*)'')'
function Get-RecordTime($e) {
    if ($null -eq $e) { return '' }
    try { $m = $TimeCreated.Match($e.ToXml()) } catch { return '' }
    $m.Groups[1].Value + $m.Groups[2].Value
}

# Can a record that has the time $now be the one kept under its number with the
# time $kept? One kept without a time goes by its number; a time that was known
# and is not any more shows nothing.
function Test-KeptTime([string]$now, [string]$kept) { -not $kept -or (Test-Same $now $kept) }

# The text of a System value an event cannot do without; throws when the XML
# has none, since [int] would read that as 0.
function Get-SystemText([Xml.XmlNode]$sys, [string]$xpath) {
    $n = $sys.SelectSingleNode($xpath, $script:Ns)
    $text = if ($n -is [Xml.XmlAttribute]) { $n.Value } elseif ($n) { $n.InnerText }   # an attribute's InnerText reads as $null
    if ([string]::IsNullOrWhiteSpace($text)) { throw "event XML has no $($xpath.Replace('e:', ''))" }
    $text
}

# The same as a number, which is never negative.
function Get-SystemNumber([Xml.XmlNode]$sys, [string]$xpath) {
    $text = (Get-SystemText $sys $xpath).Trim()
    if ($text -cnotmatch '\A[+-]?[0-9]+\z') { throw "event XML: $xpath is not a number: $text" }
    $n = [long]::Parse($text, [Globalization.CultureInfo]::InvariantCulture)
    if ($n -lt 0) { throw "event XML: $($xpath.Replace('e:', '')) is negative: $n" }
    $n
}

# A record's own number: Windows' value, or else the one in its XML; $null when
# neither gives one.
function Get-RecordNumber($e) {
    $n = try { $e.RecordId } catch { $null }
    if ($null -ne $n) { return [long]$n }
    try { Get-SystemNumber (Get-EventXml $e).SelectSingleNode('/e:Event/e:System', $script:Ns) 'e:EventRecordID' } catch { $null }
}
# Its event ID, $null when Windows cannot give it.
function Get-RecordEventId($e) { try { $e.Id } catch { $null } }

# Contract "POST events": fields as [name, value] pairs in XML order; Data
# without a Name gives ""; UserData: every leaf element, by element name.
function Get-EventField([Xml.XmlDocument]$doc) {
    $fields = [Collections.Generic.List[object]]::new()
    $ed = $doc.SelectSingleNode('/e:Event/e:EventData', $script:Ns)
    $ud = $doc.SelectSingleNode('/e:Event/e:UserData', $script:Ns)
    if ($ed) {
        foreach ($d in $ed.ChildNodes) {
            if ($d.NodeType -ne 'Element' -or $d.LocalName -ne 'Data') { continue }
            $fields.Add([string[]]@($d.GetAttribute('Name'), $d.InnerText))
        }
    } elseif ($ud) {
        foreach ($n in $ud.SelectNodes('.//*')) {
            if (-not $n.SelectSingleNode('*')) { $fields.Add([string[]]@($n.LocalName, $n.InnerText)) }
        }
    }
    , $fields.ToArray()
}

# The first value of a named field, or $null.
function Get-FirstField([object[]]$fields, [string]$name) {
    foreach ($f in $fields) { if ([string]::Equals($f[0], $name, [StringComparison]::Ordinal)) { return $f[1] } }
    $null
}

# The value of the field $name when it occurs exactly once, else $null.
function Get-OneField([object[]]$fields, [string]$name) {
    $found = $false; $v = $null
    foreach ($f in $fields) {
        if ([string]::Equals($f[0], $name, [StringComparison]::Ordinal)) {
            if ($found) { return $null }
            $found = $true; $v = $f[1]
        }
    }
    $v
}

# Final path component (after the last \ or /), ASCII-lowercased; '' for $null.
function Get-FinalName([string]$path) {
    if ($null -eq $path) { return '' }
    $i = $path.LastIndexOfAny([char[]]@('\', '/'))
    ConvertTo-AsciiLower $(if ($i -ge 0) { $path.Substring($i + 1) } else { $path })
}

# Lowercase A-Z only (the contract compares ASCII case-insensitively).
function ConvertTo-AsciiLower([string]$s) {
    $c = $s.ToCharArray()
    for ($k = 0; $k -lt $c.Length; $k++) { if ($c[$k] -cge 'A' -and $c[$k] -cle 'Z') { $c[$k] = [char]([int]$c[$k] + 32) } }
    [string]::new($c)
}

# System 7036's EventData/Binary, hex-decoded as UTF-16LE up to the first NUL
# (contract "Sysmon and services"). Returns @{ Text; Reason }: Reason is
# $null when decoded, 'missing' (no Binary, or an empty one) or 'undecodable'.
function Read-7036Binary([Xml.XmlDocument]$doc) {
    $b = $doc.SelectSingleNode('/e:Event/e:EventData/e:Binary', $script:Ns)
    if (-not $b -or $b.InnerText.Trim().Length -eq 0) { return @{ Text = $null; Reason = 'missing' } }
    $hex = $b.InnerText.Trim()
    if ($hex.Length % 2 -ne 0 -or $hex -cnotmatch '\A[0-9A-Fa-f]+\z') { return @{ Text = $null; Reason = 'undecodable' } }
    $bytes = [Convert]::FromHexString($hex)
    # Only the code units before the first NUL count (whatever follows it);
    # those are decoded strictly: invalid UTF-16 (an unpaired surrogate, or
    # an odd byte left over with no NUL) is "cannot be decoded".
    $end = -1
    for ($k = 0; $k + 1 -lt $bytes.Length; $k += 2) { if ($bytes[$k] -eq 0 -and $bytes[$k + 1] -eq 0) { $end = $k; break } }
    if ($end -lt 0) {
        if ($bytes.Length % 2 -ne 0) { return @{ Text = $null; Reason = 'undecodable' } }
        $end = $bytes.Length
    }
    try { @{ Text = [Text.UnicodeEncoding]::new($false, $false, $true).GetString($bytes, 0, $end); Reason = $null } }
    catch { @{ Text = $null; Reason = 'undecodable' } }
}

# Is this SQL Server's service name, default or named instance?
function Test-SqlService([string]$name) { (ConvertTo-AsciiLower $name) -cmatch '\A(mssqlserver|mssql\$[^/]+)\z' }

# The service and state of a decoded 7036 as @{ Service; State }, State '1' for
# stopped and '4' for running; $null for any other service or state.
function Get-SqlChange([string]$text) {
    $i = $text.LastIndexOf([char]'/')
    if ($i -lt 0) { return $null }
    $service = $text.Substring(0, $i); $state = $text.Substring($i + 1)
    if ((Test-OneOf $state @('1', '4')) -and (Test-SqlService $service)) { @{ Service = $service; State = $state } }
}

# What the sender reports of a 7036 about itself: one it cannot read (sender
# event 4, $name 'reason') or SQL Server running (6, 'service'). Built only
# from the source record, so a re-read gives the identical event.
function New-ServiceReport([int]$id, [string]$name, [string]$value, [object[]]$fields, [Xml.XmlDocument]$doc) {
    $sys = $doc.SelectSingleNode('/e:Event/e:System', $script:Ns)
    $pairs = [Collections.Generic.List[object]]::new()
    $pairs.Add([string[]]@('record', $sys.SelectSingleNode('e:EventRecordID', $script:Ns).InnerText))
    $pairs.Add([string[]]@($name, $value))
    foreach ($n in 'param1', 'param2') {
        $v = Get-FirstField $fields $n
        if ($null -ne $v) { $pairs.Add([string[]]@($n, [string]$v)) }
    }
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = $id; record = 0
        time = $sys.SelectSingleNode('e:TimeCreated/@SystemTime', $script:Ns).Value; level = 1; fields = $pairs.ToArray() }
}

# Ordinal string equality (PowerShell's -ceq/-cin compare culture-aware, which
# ignores e.g. a soft hyphen); the contract compares raw values.
function Test-Same([string]$a, [string]$b) { [string]::Equals($a, $b, [StringComparison]::Ordinal) }
function Test-OneOf([string]$a, [string[]]$set) { foreach ($s in $set) { if (Test-Same $a $s) { return $true } }; $false }

$W3wpShells = @('msbuild.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe')
$W3wpShellOriginals = @('msbuild.exe', 'cmd.exe', 'powershell.exe', 'pwsh.dll', 'pwsh.exe')   # compared lowercased

# Providers the contract names for its selected events, by channel and ID.
$Providers = @{
    'Security/4624' = 'Microsoft-Windows-Security-Auditing'
    'Security/4719' = 'Microsoft-Windows-Security-Auditing'
    'Security/4778' = 'Microsoft-Windows-Security-Auditing'
    'System/7036'   = 'Service Control Manager'
    "$SysmonChannel/1"  = 'Microsoft-Windows-Sysmon'
    "$SysmonChannel/11" = 'Microsoft-Windows-Sysmon'
}
$FirewallChannel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'

# The contract's predicates on top of config.json's event IDs. Events without
# one are selected by their ID alone.
# Is the record from the provider the contract names for it (if it names one)?
# A 17147's is the SQL Server service itself.
function Test-Provider([string]$ch, [int]$id, [Xml.XmlDocument]$doc) {
    $prov = $doc.SelectSingleNode('/e:Event/e:System/e:Provider/@Name', $script:Ns).Value
    if ((Test-Same $ch 'Application') -and $id -eq 17147) { return Test-SqlService $prov }
    $want = if (Test-Same $ch $FirewallChannel) { 'Microsoft-Windows-Windows Firewall With Advanced Security' } else { $Providers["$ch/$id"] }
    (-not $want) -or (Test-Same $prov $want)
}

function Select-Event([string]$ch, [int]$id, [object[]]$fields, [Xml.XmlDocument]$doc) {
    if (-not (Test-Provider $ch $id $doc)) { return $false }
    if ((Test-Same $ch 'Security') -and $id -eq 4624) {
        # "Logons": exactly one LogonType, 2, 7, 10 or 11 by the raw XML value; no other 4624.
        $lt = @($fields | Where-Object { Test-Same $_[0] 'LogonType' })
        return $lt.Count -eq 1 -and (Test-OneOf $lt[0][1] @('2', '7', '10', '11'))
    }
    if ((Test-Same $ch $SysmonChannel) -and $id -eq 1) {
        $img = Get-FinalName (Get-FirstField $fields 'Image')
        $orig = Get-FinalName (Get-FirstField $fields 'OriginalFileName')
        $parent = Get-FinalName (Get-FirstField $fields 'ParentImage')
        if ((Test-Same $img 'msbuild.exe') -or (Test-Same $orig 'msbuild.exe')) { return $true }   # MSBuild, any parent
        return (Test-Same $parent 'w3wp.exe') -and ((Test-OneOf $img $W3wpShells) -or (Test-OneOf $orig $W3wpShellOriginals))
    }
    if ((Test-Same $ch $SysmonChannel) -and $id -eq 11) {
        return (Get-FinalName (Get-FirstField $fields 'TargetFilename')).EndsWith('.sorry', [StringComparison]::Ordinal)
    }
    if ((Test-Same $ch 'System') -and $id -eq 7036) {
        # Sent only for a verified SQL Server stop, default or named instance.
        # A start, or an unreadable Binary, is not a 7036 on the wire:
        # Complete-Read reports them as sender events 6 and 4 instead.
        $bin = Read-7036Binary $doc
        if ($bin.Reason) { return $false }
        $change = Get-SqlChange $bin.Text
        return $null -ne $change -and (Test-Same $change.State '1')
    }
    $true
}

# ---- file activity reports (contract "Sysmon and services")

# Is $n 10 * $base, 100 * $base, ...? (Counts stay below 2^53, so no overflow.)
function Test-Escalation([long]$n, [long]$base) {
    $m = $base
    while ($m * 10 -le $n) { $m *= 10 }
    ($m -eq $n) -and ($m -ne $base)
}

# An RFC 3339 time (zero to nine fractional digits, Z or an hh:mm offset)
# as milliseconds since 1970, truncated, as the compiled sender reads it;
# $null if not one.
function ConvertTo-Millis([string]$s) {
    if ($s -cnotmatch '^(\d{4}-\d{2}-\d{2})[Tt](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(?:([Zz])|([+-])(\d{2}):(\d{2}))$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $null }
    $ms = [long]([DateTimeOffset]::new($d, [TimeSpan]::Zero).ToUnixTimeSeconds()) * 1000
    if ($Matches[3]) { $ms += [long]($Matches[3] + '00').Substring(0, 3) }
    if (-not $Matches[4]) {
        if ([long]$Matches[6] -gt 23 -or [long]$Matches[7] -gt 59) { return $null }
        $off = ([long]$Matches[6] * 60 + [long]$Matches[7]) * 60000
        $ms -= $(if ($Matches[5] -ceq '-') { - $off } else { $off })
    }
    $ms
}

# A ProcessGuid map: keys compared ordinally, as the compiled sender does.
function New-ProcessMap { [Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal) }

function Format-Millis([long]$ms) {
    [DateTimeOffset]::FromUnixTimeMilliseconds($ms).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Test-Whole($v) { $v -is [long] -or $v -is [int] }

# Sysmon's UtcTime ("2025-01-01 20:14:03.123") as RFC 3339 UTC; $null if not one.
function ConvertFrom-SysmonTime([string]$t) {
    if ($t -cnotmatch '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(\.\d{1,9})?$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) { return $null }
    "$($Matches[1])T$($Matches[2])$($Matches[3])Z"
}

function New-FileReport([string]$reason, [string]$guid, [object[]]$fields, [long]$count, [long]$record, [long]$first, [string]$time, [Collections.IDictionary]$settings) {
    $threshold = if ($reason -ceq 'files') { $settings['files'] } else { $settings['notes'] }
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = 3; record = 0; time = $time; level = 1
        fields = @(
            , [string[]]@('reason', $reason)
            , [string[]]@('ProcessGuid', $guid)
            , [string[]]@('Image', [string](Get-FirstField $fields 'Image'))
            , [string[]]@('User', [string](Get-FirstField $fields 'User'))
            , [string[]]@('count', [string]$count)
            , [string[]]@('record', [string]$record)
            , [string[]]@('first', (Format-Millis $first))
            , [string[]]@('target', [string](Get-FirstField $fields 'TargetFilename'))
            , [string[]]@('threshold', [string]$threshold)
            , [string[]]@('minutes', [string]$settings['minutes'])) }
}

# The file activity detector (contract "File activity reports", kvakk#26),
# kept in state.json as `activity` in the compiled sender's shape: times in
# milliseconds since 1970, per ProcessGuid its newest effective time, its
# files within the window as [effective, real] (at most the threshold), an
# open burst, its README.md folders as [folder, effective, real] by latest
# write (at most the notes threshold) and an open notes burst.
function New-Activity([Collections.IDictionary]$settings) {
    $s = [ordered]@{ files = [long]$settings['files']; notes = [long]$settings['notes']; minutes = [long]$settings['minutes'] }
    # The exclusions (kvakk#31) are left out when there are none, as the
    # compiled sender leaves them out.
    $x = @(Get-Exclusions $settings)
    if ($x.Count) { $s['exclude'] = $x }
    # Version 2 since kvakk#36 kept Edge's own update out of files bursts
    # (Test-EdgeUpdate), 3 since kvakk#52 kept Firefox's profile out
    # (Test-FirefoxProfile): activity of another version, kept under other
    # rules, is dropped, as the compiled sender drops it.
    [ordered]@{ version = 3; settings = $s; watermark = $null; processes = (New-ProcessMap) }
}

# The settings' exclusions, each an ordered image and folder, both
# lowercased; none when absent.
function Get-Exclusions([Collections.IDictionary]$settings) {
    if (-not $settings.Contains('exclude') -or $null -eq $settings['exclude']) { return }
    foreach ($x in @($settings['exclude'])) { [ordered]@{ image = [string]$x['image']; folder = [string]$x['folder'] } }
}

# Exclusions (kvakk#31) from config.json or state.json: each an object with
# a nonempty string image and folder, the folder not ending in a backslash.
# Canonical: ASCII lowercased, sorted ordinally by image then folder, and
# deduplicated, as the compiled sender keeps them. $null if malformed.
function ConvertTo-Exclusions($v) {
    if ($null -eq $v -or $v -is [string] -or $v -is [Collections.IDictionary] -or -not ($v -is [Collections.IEnumerable])) { return $null }
    $list = [Collections.Generic.List[object]]::new()
    foreach ($x in $v) {
        if (-not ($x -is [Collections.IDictionary])) { return $null }
        $image = $x['image']; $folder = $x['folder']
        if (-not ($image -is [string]) -or -not ($folder -is [string]) -or -not $image -or -not $folder -or $folder.EndsWith('\')) { return $null }
        $list.Add([ordered]@{ image = (ConvertTo-AsciiLower $image); folder = (ConvertTo-AsciiLower $folder) })
    }
    $list.Sort([Comparison[object]] {
            param($a, $b)
            $c = Compare-Utf8 $a['image'] $b['image']
            if ($c) { $c } else { Compare-Utf8 $a['folder'] $b['folder'] }
        })
    $out = [Collections.Generic.List[object]]::new()
    foreach ($x in $list) {
        $last = if ($out.Count) { $out[$out.Count - 1] } else { $null }
        if (-not $last -or -not [string]::Equals($last['image'], $x['image'], [StringComparison]::Ordinal) -or -not [string]::Equals($last['folder'], $x['folder'], [StringComparison]::Ordinal)) { $out.Add($x) }
    }
    , $out.ToArray()
}

# Two strings compared by their UTF-8 bytes, the compiled sender's order;
# UTF-16 ordinal order differs past U+FFFF.
function Compare-Utf8([string]$a, [string]$b) {
    $x = [Text.Encoding]::UTF8.GetBytes($a); $y = [Text.Encoding]::UTF8.GetBytes($b)
    $n = [math]::Min($x.Length, $y.Length)
    for ($i = 0; $i -lt $n; $i++) { if ($x[$i] -ne $y[$i]) { return [int]$x[$i] - [int]$y[$i] } }
    $x.Length - $y.Length
}

# Whether two settings are the same: the three numbers and the exclusions.
function Test-SameSettings([Collections.IDictionary]$a, [Collections.IDictionary]$b) {
    foreach ($k in 'files', 'notes', 'minutes') { if ($a[$k] -ne $b[$k]) { return $false } }
    $x = @(Get-Exclusions $a); $y = @(Get-Exclusions $b)
    if ($x.Count -ne $y.Count) { return $false }
    for ($i = 0; $i -lt $x.Count; $i++) {
        foreach ($k in 'image', 'folder') { if (-not [string]::Equals($x[$i][$k], $y[$i][$k], [StringComparison]::Ordinal)) { return $false } }
    }
    $true
}

# Whether a file of $image at $target is excluded from files bursts
# (kvakk#31): an exclusion's image and folder, ASCII case-insensitively,
# with a nonempty name after the folder.
function Test-Excluded([Collections.IDictionary]$settings, [string]$image, [string]$target) {
    if (-not $image) { return $false }
    $i = $target.LastIndexOf('\')
    if ($i -lt 0 -or $i + 1 -ge $target.Length) { return $false }
    $dir = ConvertTo-AsciiLower $target.Substring(0, $i)
    $img = ConvertTo-AsciiLower $image
    foreach ($x in @(Get-Exclusions $settings)) {
        if ([string]::Equals($x['image'], $img, [StringComparison]::Ordinal) -and [string]::Equals($x['folder'], $dir, [StringComparison]::Ordinal)) { return $true }
    }
    $false
}

# Whether a file is Edge installing a new version of itself (kvakk#36),
# kept out of files bursts as an exclusion is: Image, User and
# TargetFilename each exactly once (Get-OneField gives $null otherwise);
# User NT AUTHORITY\SYSTEM; Image exactly Edge's installer,
# EdgeUpdate\Install\{GUID}\EDGEMITMP_<name>.tmp\setup.exe; the target below
# a version folder of EdgeCore or Edge\Application. ASCII case-insensitive,
# on the path Sysmon reports; a / or an empty, . or .. component matches
# nothing. The compiled sender's edge_update.
function Test-EdgeUpdate($image, $user, $target) {
    if (-not ($image -is [string]) -or -not ($user -is [string]) -or -not ($target -is [string])) { return $false }
    if (-not [string]::Equals((ConvertTo-AsciiLower $user), 'nt authority\system', [StringComparison]::Ordinal)) { return $false }
    $i = ConvertTo-AsciiLower $image; $t = ConvertTo-AsciiLower $target
    if (-not (Test-WholePath $i) -or -not (Test-WholePath $t)) { return $false }
    $hex = '[0-9a-f]'
    $setup = "\Ac:\\program files \(x86\)\\microsoft\\edgeupdate\\install\\\{$hex{8}-$hex{4}-$hex{4}-$hex{4}-$hex{12}\}\\edgemitmp_[0-9a-z]+\.tmp\\setup\.exe\z"
    $version = '\Ac:\\program files \(x86\)\\microsoft\\(edgecore|edge\\application)\\[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\\'
    ($i -cmatch $setup) -and ($t -cmatch $version)
}

# Whether a file is Firefox writing below a Firefox profile path of the
# account's name (kvakk#52), kept out of files bursts as an exclusion is:
# Image, User and TargetFilename each exactly once; Image exactly Firefox's
# under Program Files; the target below a folder directly in C:\Users\<name>\
# AppData\Roaming or Local, Mozilla\Firefox\Profiles, where User is
# DOMAIN\account and <name> is account or account.DOMAIN. Compared as
# Test-EdgeUpdate compares. The compiled sender's firefox_profile.
function Test-FirefoxProfile($image, $user, $target) {
    if (-not ($image -is [string]) -or -not ($user -is [string]) -or -not ($target -is [string])) { return $false }
    if (-not [string]::Equals((ConvertTo-AsciiLower $image), 'c:\program files\mozilla firefox\firefox.exe', [StringComparison]::Ordinal)) { return $false }
    $u = ConvertTo-AsciiLower $user; $t = ConvertTo-AsciiLower $target
    if (-not (Test-WholePath $u) -or -not (Test-WholePath $t)) { return $false }
    $who = $u.Split('\')
    if ($who.Length -ne 2) { return $false }
    foreach ($name in $who[1], "$($who[1]).$($who[0])") {
        foreach ($kind in 'roaming', 'local') {
            $root = "c:\users\$name\appdata\$kind\mozilla\firefox\profiles\"
            # The profile's folder and something in it.
            if ($t.StartsWith($root, [StringComparison]::Ordinal) -and $t.Substring($root.Length).Contains('\')) { return $true }
        }
    }
    $false
}

# Whether a path has no / and no empty, . or .. component.
function Test-WholePath([string]$path) {
    if ($path.Contains('/')) { return $false }
    # Ordinal: -ceq is linguistic, and reads a soft hyphen as nothing.
    foreach ($c in $path.Split('\')) {
        if ($c.Length -eq 0 -or [string]::Equals($c, '.', [StringComparison]::Ordinal) -or [string]::Equals($c, '..', [StringComparison]::Ordinal)) { return $false }
    }
    $true
}

# Activity as read from JSON, in that shape with lists to grow, or $null if
# it is not one (dropped, as the compiled sender drops it).
function ConvertFrom-Activity($a) {
    try {
        if (-not ($a -is [Collections.IDictionary]) -or -not (Test-Whole $a['version']) -or $a['version'] -ne 3) { return $null }
        $s = $a['settings']
        if (-not ($s -is [Collections.IDictionary])) { return $null }
        foreach ($k in 'files', 'notes', 'minutes') { if (-not (Test-Whole $s[$k])) { return $null } }
        # Exclusions are read as written, each an image and a folder string,
        # as the compiled sender reads them; the comparison with the config
        # decides whether they still hold.
        if ($s.Contains('exclude')) {
            $ex = $s['exclude']
            if ($null -eq $ex -or $ex -is [string] -or $ex -is [Collections.IDictionary] -or -not ($ex -is [Collections.IEnumerable])) { return $null }
            foreach ($x in $ex) { if (-not ($x -is [Collections.IDictionary]) -or -not ($x['image'] -is [string]) -or -not ($x['folder'] -is [string])) { return $null } }
        }
        $out = New-Activity $s
        $w = $a['watermark']
        if ($null -ne $w) { if (-not (Test-Whole $w)) { return $null }; $out['watermark'] = [long]$w }
        $ps = $a['processes']
        if (-not ($ps -is [Collections.IDictionary])) { return $null }
        foreach ($g in $ps.Keys) {
            $p = $ps[$g]
            if (-not ($p -is [Collections.IDictionary]) -or -not (Test-Whole $p['newest'])) { return $null }
            $files = [Collections.Generic.Queue[object]]::new()
            foreach ($f in @($p['files'])) {
                if (@($f).Count -ne 2 -or -not (Test-Whole $f[0]) -or -not (Test-Whole $f[1])) { return $null }
                $files.Enqueue([long[]]@($f[0], $f[1]))
            }
            $notes = [Collections.Generic.LinkedList[object]]::new()
            foreach ($n in @($p['notes'])) {
                if (@($n).Count -ne 3 -or -not ($n[0] -is [string]) -or -not (Test-Whole $n[1]) -or -not (Test-Whole $n[2])) { return $null }
                $null = $notes.AddLast([object[]]@($n[0], [long]$n[1], [long]$n[2]))
            }
            $b = $p['burst']; $burst = $null
            if ($null -ne $b) {
                if (-not ($b -is [Collections.IDictionary])) { return $null }
                foreach ($k in 'count', 'first', 'last_hit') { if (-not (Test-Whole $b[$k])) { return $null } }
                if ($b['count'] -lt 0) { return $null }
                $burst = [ordered]@{ count = [long]$b['count']; first = [long]$b['first']; last_hit = [long]$b['last_hit'] }
            }
            $nb = $p['notes_burst']; $notesBurst = $null
            if ($null -ne $nb) {
                if (-not ($nb -is [Collections.IDictionary]) -or -not (Test-Whole $nb['last_hit'])) { return $null }
                $notesBurst = [ordered]@{ last_hit = [long]$nb['last_hit'] }
            }
            $out['processes'][[string]$g] = [ordered]@{ newest = [long]$p['newest']; files = $files; burst = $burst; notes = $notes; notes_burst = $notesBurst }
        }
        # Processes are counted against a watermark: none without one.
        if ($null -eq $out['watermark'] -and $out['processes'].Count) { return $null }
        foreach ($k in 'files', 'notes', 'minutes') { if ($out['settings'][$k] -lt 0) { return $null } }
        $out
    } catch { $null }
}

# Count one Sysmon 11 into $act; returns the reports it makes. Every rule
# reads only the stream of counted records, so how reads are sliced into
# runs changes when a report goes out, never whether. $recordTime is the
# record's System/TimeCreated, used only if Sysmon's UtcTime is missing or
# malformed; a record with neither time, or no ProcessGuid, is not counted.
function Add-FileActivity([Collections.IDictionary]$act, [hashtable]$indexes, [object[]]$fields, [long]$record, [string]$recordTime) {
    $guid = [string](Get-FirstField $fields 'ProcessGuid')
    if (-not $guid) { return @() }
    $utc = ConvertFrom-SysmonTime ([string](Get-FirstField $fields 'UtcTime'))
    if (-not $utc) { $utc = $recordTime }
    $t = ConvertTo-Millis $utc
    if ($null -eq $t) { return @() }
    $settings = $act['settings']
    $window = [long]$settings['minutes'] * 60000
    # A clock discontinuity, or a record later than the tolerance: everything
    # starts afresh, this record first.
    $w = $act['watermark']
    if ($null -ne $w -and $t -lt $w - $ToleranceMs) { $act['processes'] = New-ProcessMap; $act['watermark'] = $t }
    elseif ($null -eq $w -or $t -gt $w) { $act['watermark'] = $t }
    $procs = $act['processes']
    $p = if ($procs.Contains($guid)) { $procs[$guid] } else { $null }
    if ($p -and $act['watermark'] - $p['newest'] -ge $window + $ToleranceMs) { $procs.Remove($guid); $p = $null }
    if ($p) {
        $e = [math]::Max($t, [long]$p['newest'])                # within the tolerance: at its latest
    } else {
        $e = $t
        $p = [ordered]@{ newest = $t; files = [Collections.Generic.Queue[object]]::new(); burst = $null; notes = [Collections.Generic.LinkedList[object]]::new(); notes_burst = $null }
        $procs[$guid] = $p
    }
    $p['newest'] = $e
    $cut = $e - $window
    $reports = @()
    # Notes past the window go with any file, so none is kept stale.
    $notes = $p['notes']
    $index = $indexes.get_Item($notes)
    while ($notes.Count -and $notes.First.Value[1] -le $cut) {
        if ($null -ne $index) { $null = $index.Remove($notes.First.Value[0]) }
        $notes.RemoveFirst()
    }

    # Files. An excluded file (kvakk#31) has moved the clock and its
    # process's time above; it only stays out of the files burst.
    $tf = [string](Get-FirstField $fields 'TargetFilename')
    $excluded = (Test-Excluded $settings ([string](Get-OneField $fields 'Image')) ([string](Get-OneField $fields 'TargetFilename'))) -or
        (Test-EdgeUpdate (Get-OneField $fields 'Image') (Get-OneField $fields 'User') (Get-OneField $fields 'TargetFilename')) -or
        (Test-FirefoxProfile (Get-OneField $fields 'Image') (Get-OneField $fields 'User') (Get-OneField $fields 'TargetFilename'))
    if (-not $excluded) {
        # A whole window with no record at which the window held ends the
        # burst, before this record counts.
        if ($p['burst'] -and $e - $p['burst']['last_hit'] -ge $window) { $p['burst'] = $null }
        $files = $p['files']
        $files.Enqueue([long[]]@($e, $t))
        $n = [long]$settings['files']
        while ($files.Count -gt $n -or ($files.Count -and $files.Peek()[0] -le $cut)) { $null = $files.Dequeue() }
        $holds = $files.Count -eq $n
        if (-not $p['burst']) {
            if ($holds) {
                $first = ($files | ForEach-Object { $_[1] } | Measure-Object -Minimum).Minimum
                $p['burst'] = [ordered]@{ count = $n; first = [long]$first; last_hit = $e }
                $reports += New-FileReport 'files' $guid $fields $n $record $first $utc $settings
            }
        } else {
            $b = $p['burst']
            if ($holds) { $b['last_hit'] = $e }
            if ($b['count'] -lt $CountMax) {
                $b['count'] = [long]$b['count'] + 1
                if (Test-Escalation $b['count'] $n) { $reports += New-FileReport 'files' $guid $fields $b['count'] $record $b['first'] $utc $settings }
            }
        }
    }

    # Notes: distinct folders a README.md was written into, within the window.
    if (Test-Same (Get-FinalName $tf) 'readme.md') {
        if ($p['notes_burst'] -and $e - $p['notes_burst']['last_hit'] -ge $window) { $p['notes_burst'] = $null }
        $i = $tf.LastIndexOf('\')
        $dir = ConvertTo-AsciiLower $(if ($i -ge 0) { $tf.Substring(0, $i) } else { '' })
        # One index per list in this slice. A reset or expiry gives the
        # process a new list. Only the ordered triples go to disk.
        if ($null -eq $index) {
            $index = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
            for ($node = $notes.First; $null -ne $node; $node = $node.Next) { $index[$node.Value[0]] = $node }
            $indexes.set_Item($notes, $index)
        }
        if ($index.ContainsKey($dir)) { $notes.Remove($index[$dir]) }
        $index[$dir] = $notes.AddLast([object[]]@($dir, $e, $t))
        $n = [long]$settings['notes']
        while ($notes.Count -gt $n) {
            $null = $index.Remove($notes.First.Value[0])
            $notes.RemoveFirst()
        }
        if ($notes.Count -eq $n) {
            if ($p['notes_burst']) { $p['notes_burst']['last_hit'] = $e }
            else {
                $first = ($notes | ForEach-Object { $_[2] } | Measure-Object -Minimum).Minimum
                $p['notes_burst'] = [ordered]@{ last_hit = $e }
                $reports += New-FileReport 'notes' $guid $fields $n $record $first $utc $settings
            }
        }
    }
    $reports
}

# Drops every process the watermark has run a window and the tolerance past:
# the same as forgetting each at the record that expired it, since the
# watermark only rises between resets.
function Remove-ExpiredActivity([Collections.IDictionary]$act) {
    $window = [long]$act['settings']['minutes'] * 60000
    $procs = $act['processes']
    foreach ($g in @($procs.Keys)) {
        if ($act['watermark'] - $procs[$g]['newest'] -ge $window + $ToleranceMs) { $procs.Remove($g) }
    }
}

# A time copied unchanged into a post must already be UTC as the wire spells it.
function Test-WireTime([string]$s) {
    if ($s -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z\z') { return $false }
    # Year zero shares 2000's calendar but is outside DateTime.
    if ($s.StartsWith('0000', [StringComparison]::Ordinal)) { $s = '2000' + $s.Substring(4) }
    $null -ne (ConvertTo-Millis $s)
}

# The System values of an event as it is sent, without its fields. Throws when
# one is missing or malformed: kvakk refuses such an event.
function Get-SystemValue([Xml.XmlNode]$sys) {
    $rec = [ordered]@{
        channel  = Get-SystemText $sys 'e:Channel'
        provider = Get-SystemText $sys 'e:Provider/@Name'
        id       = Get-SystemNumber $sys 'e:EventID'
        record   = Get-SystemNumber $sys 'e:EventRecordID'
        time     = Get-SystemText $sys 'e:TimeCreated/@SystemTime'
        level    = Get-SystemNumber $sys 'e:Level'
    }
    if (-not (Test-WireTime $rec.time)) { throw "event XML: SystemTime is not a time: $($rec.time)" }
    $rec
}

function ConvertTo-EventRecord($e, [Collections.IDictionary]$rec, [object[]]$fields) {
    $rec.fields = $fields
    try { $m = $e.FormatDescription(); if ($m) { $rec.message = ConvertTo-VisibleText $m } } catch { $null = $_ }   # optional
    $rec
}

function New-GapEvent([int]$id, [object[]]$pairs) {
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = $id; record = 0
        time = (Get-UtcString (Get-Date)); level = 1; fields = @($pairs | ForEach-Object { , [string[]]$_ }) }
}

# A record of $ch the sender cannot read, reported about itself (sender event
# 5). Its time is the record's own, so a re-read gives the identical event, or
# now where that is not known. $id is $null when it cannot be known.
function New-UnreadableRecord([string]$ch, [long]$number, $id, [string]$time, [string]$why) {
    $why = ConvertTo-VisibleText $why
    if ($why.Length -gt 300) { $why = ConvertTo-VisibleText $why.Substring(0, 300) }
    Write-SenderLog "$ch : record $number could not be read, reported: $why"
    if (-not (Test-WireTime $time)) { $time = Get-UtcString (Get-Date) }
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = 5; record = 0; time = $time; level = 1
        fields = @(
            , [string[]]@('channel', $ch)
            , [string[]]@('record', [string]$number)
            , [string[]]@('event', [string]$id)
            , [string[]]@('error', $why)) }
}

# A post body built from already-serialised events: the envelope's JSON with
# "events":[...] spliced in, so each event is serialised once.
function New-EventPostBytes([string]$name, [string[]]$eventJson, $boot = (Get-BootTime), [switch]$Firewall) {
    $env = New-EventEnvelope $name $boot -Firewall:$Firewall
    $head = ($env | ConvertTo-Json -Compress)
    $text = $head.Substring(0, $head.Length - 1) + ',"events":[' + ($eventJson -join ',') + ']}'
    @{ id = $env.id; bytes = $Utf8.GetBytes($text) }
}

# Queue events as posts within the event count and the whole-body byte limit.
# An event too big alone loses its optional 'message'; if still too big it
# is written straight to rejected\ (counted in heartbeats, so kvakk alerts),
# never left to block the queue. The files go to $script:Done.paths.
function Add-EventPost([object[]]$records) {
    # Fixed-width id and sent, and the longest the host can be. Keep the same
    # boot as the measured envelope.
    $boot = Get-BootTime
    # They are of one channel, but for the sender's own reports.
    $firewall = $false
    foreach ($r in $records) { if (Test-Same $r.channel $FirewallChannel) { $firewall = $true; break } }
    $overhead = (New-EventPostBytes $(if (Test-Settled) { $script:HostName } else { 'x' * 63 }) @() $boot -Firewall:$firewall).bytes.Length
    $batch = [Collections.Generic.List[string]]::new(); $size = $overhead
    $post = { param($name) New-EventPostBytes $name $batch.ToArray() $boot -Firewall:$firewall }
    foreach ($r in $records) {
        $j = $r | ConvertTo-Json -Depth 12 -Compress
        if ($Utf8.GetByteCount($j) + $overhead -gt $MaxPostBytes -and $r.Contains('message')) {
            $r.Remove('message'); $j = $r | ConvertTo-Json -Depth 12 -Compress
        }
        $b = $Utf8.GetByteCount($j)
        if ($b + $overhead -gt $MaxPostBytes) {
            $q = New-EventPostBytes (Get-HostName) @($j) $boot -Firewall:$firewall
            Write-Durable (Join-Path $RejectDir ('000000000000-events-{0}.json' -f $q.id)) $q.bytes
            Write-SenderLog "event $($r.channel)/$($r.record) too large ($b bytes): to rejected\"
            continue
        }
        if ($batch.Count -and ($batch.Count -ge $MaxEventsPerPost -or $size + 1 + $b -gt $MaxPostBytes)) {
            $script:Done.paths += Add-ToQueue 'events' $post
            $batch = [Collections.Generic.List[string]]::new(); $size = $overhead
        }
        if ($batch.Count) { $size++ }   # comma between events
        $batch.Add($j); $size += $b
    }
    if ($batch.Count) { $script:Done.paths += Add-ToQueue 'events' $post }
}

# A channel that could not be read (sender event 2).
function New-UnreadGap([string]$ch, [string]$why) { New-GapEvent 2 @(@('channel', $ch), @('error', $why)) }

# Keeps the first thing that went wrong beyond a channel's own read.
function Set-Failure([string]$why) { if (-not $script:Done.failed) { $script:Done.failed = $why } }

# Queues reports of the sender about itself, or keeps them to be posted without
# the queue (Send-Unqueued). Whether they were queued.
function Add-Report([object[]]$reports) {
    try { Add-EventPost $reports; return $true }
    catch {
        Write-SenderLog "report not queued: $($_.Exception.Message)"
        Set-Failure $_.Exception.Message
        $script:Done.unqueued += $reports
        $false
    }
}

# The same for what stands in the way of the reading: its files go to
# $script:Done.urgent too, to be sent before any other and before anything more
# is read.
function Add-UrgentReport([object[]]$reports) {
    $before = $script:Done.paths.Count
    $queued = Add-Report $reports
    $script:Done.urgent += @($script:Done.paths | Select-Object -Skip $before)
    $queued
}

# Posts such reports, once and without keeping them (contract "Stopped reads").
function Send-Unqueued([object[]]$reports) {
    try {
        $q = New-EventPostBytes (Get-HostName) @($reports | ForEach-Object { $_ | ConvertTo-Json -Depth 12 -Compress })
        if ((Send-Body 'events' $q.id $q.bytes) -notin 'stored', 'unconfirmed') { Write-SenderLog "report neither queued nor stored: $($q.id)" }
    } catch { Write-SenderLog "report neither queued nor sent: $($_.Exception.Message)" }
}

function Test-NoMatch($failure) { $failure.FullyQualifiedErrorId -match 'NoMatchingEventsFound' }

# Did the results go stale under the reader, the channel cleared or wrapped
# meanwhile? That says nothing of what the log holds: never an empty answer nor
# one bad record. By code, ERROR_EVT_QUERY_RESULT_STALE and
# ERROR_EVT_QUERY_RESULT_INVALID_POSITION, which .NET's EventLogReadingException
# carries.
function Test-Stale($failure) { $failure.Exception.GetBaseException().HResult -in 0x80073AA3, 0x80073AA4 }

# The first record $xpath matches, or $null. Stale results are asked for again;
# stale every time, that is the error.
function Get-OneRecord([string]$ch, [string]$xpath, [switch]$Oldest) {
    for ($try = 1; ; $try++) {
        try { return Get-WinEvent -LogName $ch -FilterXPath $xpath -MaxEvents 1 -Oldest:$Oldest -ErrorAction Stop }
        catch {
            if (Test-NoMatch $_) { return $null }
            $failure = $_
        }
        try { return Read-WithoutMessage $ch $xpath -Oldest:$Oldest }
        catch {
            if (Test-NoMatch $_) { return $null }
            if (Test-Stale $_) { $failure = $_ }
        }
        if ($try -ge $StaleTries -or -not (Test-Stale $failure)) { throw $failure }
    }
}

# The same past Get-WinEvent, which formats every record's message and fails
# on one that cannot be formatted, though the record itself reads. Only for a
# read that failed: on Windows the .NET reader below it, which formats none,
# one record at a time, so the next one's failure is not this one's.
function Read-WithoutMessage([string]$ch, [string]$xpath, [switch]$Oldest) {
    if ($IsWindows) {
        $q = [Diagnostics.Eventing.Reader.EventLogQuery]::new($ch, [Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
        $q.ReverseDirection = -not $Oldest
        $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($q)
        $reader.BatchSize = 1
        try { return $reader.ReadEvent() } finally { $reader.Dispose() }
    }
    $failures = $null
    $r = @(Get-WinEvent -LogName $ch -FilterXPath $xpath -MaxEvents 1 -Oldest:$Oldest -ErrorAction SilentlyContinue -ErrorVariable failures)
    if ($r.Count) { return $r[0] }
    if ($failures) { throw $failures[0] }
}

# The number of the channel's newest or oldest record, or nothing where it
# cannot be had. Throws on a stale answer, which is none.
function Get-EndNumber([string]$ch, [switch]$Oldest) {
    try { $r = Get-OneRecord $ch '*' -Oldest:$Oldest } catch { if (Test-Stale $_) { throw }; return }
    if ($r) { Get-RecordNumber $r }
}

# The channel's oldest and newest record numbers; nothing when it is empty. Each
# is its record's own, or where that cannot be had, the other's and the count of
# records in the log's metadata: where numbers are missing, that is too near.
# Throws where neither can be had, or the count cannot. The metadata's
# OldestRecordNumber is never used, since it is no EventRecordID: Windows gave 1
# for a log whose records were numbered from 5755. Read from .NET,
# since the PowerShell lines differ over Get-WinEvent's list of logs; off
# Windows only the tests' stub module has the command.
function Get-Extent([string]$ch) {
    $first = Get-EndNumber $ch -Oldest
    $last = Get-EndNumber $ch
    $log = if ($IsWindows) { [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($ch, [Diagnostics.Eventing.Reader.PathType]::LogName) }
    else { Get-StubLogInformation -LogName $ch -ErrorAction Stop }
    if ($null -eq $log.RecordCount) { throw "the metadata of $ch has no record count" }
    if ($log.RecordCount -le 0) { return }
    if ($null -eq $first -and $null -eq $last) { throw "neither end of $ch gives its number" }
    $span = [long]$log.RecordCount - 1
    if ($null -ne $first) { [long]$first } else { [Math]::Max([long]0, [long]$last - $span) }
    if ($null -ne $last) { [long]$last } else { [long]$first + $span }
}

# Does the channel answer apart from record $record: the next number, with a
# record or with nothing, or else its oldest or newest record? Throws on a stale
# answer, which is none.
function Test-Answer([string]$ch, [long]$record) {
    try { $null = Get-OneRecord $ch "*[System[EventRecordID >= $($record + 1)]]" -Oldest; return $true } catch { if (Test-Stale $_) { throw } }
    try { if (Get-OneRecord $ch '*' -Oldest) { return $true } } catch { if (Test-Stale $_) { throw } }
    try { [bool](Get-OneRecord $ch '*') } catch { if (Test-Stale $_) { throw }; $false }
}

# Record $record asked for by itself: @{ record }, @{} when the channel has
# none, or @{ why } when it has it, and gives other records, but not this one.
# Throws when the channel, not the record, is what fails.
function Read-One([string]$ch, [long]$record) {
    $xpath = "*[System[EventRecordID=$record]]"
    $first = $null
    try { $r = Get-OneRecord $ch $xpath } catch { $first = $_ }
    if ($first) {
        if ((Test-Stale $first) -or -not (Test-Answer $ch $record)) { throw $first }
        # Asked again now that the channel is known to answer, so a failure of
        # the channel that has just passed is not taken for the record's.
        try { $r = Get-OneRecord $ch $xpath }
        catch {
            $again = $_
            if (Test-Stale $again) { throw }
            try { $extent = @(Get-Extent $ch) } catch { if (Test-Stale $_) { throw }; throw $again }
            if ($extent.Count -and $record -ge $extent[0] -and $record -le $extent[1]) {
                return @{ why = $again.Exception.GetBaseException().Message }
            }
            return @{}
        }
    }
    if ($r) { @{ record = $r } } else { @{} }
}

# Is the record with this number still in the channel with this time? One that
# could be read when it was anchored and cannot be now does not hold: nothing
# shows it is the same record. One already unreadable then (time '') holds by
# its number.
function Test-Mark([string]$ch, [long]$record, [string]$time) {
    $one = Read-One $ch $record
    if ($one.Contains('why')) { return -not $time }
    $one.Contains('record') -and (Test-KeptTime (Get-RecordTime $one.record) $time)
}

# The number and time of the channel's newest or oldest record as
# @{ record; time }, or $null when it is empty. Where the record itself does
# not give its number, Get-Extent does.
function Get-EndRecord([string]$ch, [switch]$Oldest) {
    try {
        $r = Get-OneRecord $ch '*' -Oldest:$Oldest
        if (-not $r) { return $null }
        $n = Get-RecordNumber $r
        if ($null -ne $n) { return @{ record = [long]$n; time = (Get-RecordTime $r) } }
        throw 'a record without a readable number'
    } catch {
        $failure = $_
        # Nor does the count stand in for a stale answer.
        if (Test-Stale $failure) { throw }
        try { $extent = @(Get-Extent $ch) } catch { if (Test-Stale $_) { throw }; throw $failure }
        if (-not $extent.Count) { throw $failure }
        @{ record = $(if ($Oldest) { $extent[0] } else { $extent[1] }); time = '' }
    }
}

# What stands for numbers $first to $last missing in a log that has the record
# after them (contract "Missing numbers"). A slice never ends with it.
function New-MissingRun([long]$first, [long]$last) {
    $why = if ($first -eq $last) { "record $first is not in the log, which goes on at record $($last + 1)" }
    else { "records $first to $last are not in the log, which goes on at record $($last + 1)" }
    @{ number = $first; last = $last; missing = $why }
}

# Up to a slice of records with numbers >= $from, oldest first, as
# @{ events; failure }: the error the read broke at after them, if any. Stale
# results are asked for again while there is no record.
function Get-Slice([string]$ch, [long]$from) {
    for ($try = 1; ; $try++) {
        $evs = [Collections.Generic.List[object]]::new()
        $failure = $null
        try {
            Get-WinEvent -LogName $ch -FilterXPath "*[System[EventRecordID >= $from]]" -Oldest -MaxEvents $MaxReadPerChannel -ErrorAction Stop |
                ForEach-Object { $evs.Add($_) }
        } catch { if (-not (Test-NoMatch $_)) { $failure = $_ } }
        if ($evs.Count -or -not $failure -or $try -ge $StaleTries -or -not (Test-Stale $failure)) {
            return @{ events = $evs; failure = $failure }
        }
    }
}

# Read records with numbers >= $from, unfiltered, oldest first, with the numbers
# missing among them; one whose number cannot be had has the one it follows to.
# Returns @{ ok; end; records }: records as @{ number; record }, @{ number; why }
# for one that cannot be fetched, or New-MissingRun's; end when the channel ended
# there. A full slice, or one cut short, has more after it. Not ok when nothing
# can be kept, with the oldest record as wrapped where the log is seen to have
# wrapped past $from, or else with the reason as refused: a failed read, unless
# the log turns out to have moved.
function Read-From([string]$ch, [long]$from) {
    $stale = { param($failure) @{ ok = $false; end = $false; records = @(); refused = $failure.Exception.GetBaseException().Message } }
    $slice = Get-Slice $ch $from
    if ($slice.failure -and -not $slice.events.Count) {
        if (Test-Stale $slice.failure) { return & $stale $slice.failure }
        # Broken at its first record: that one by itself.
        $one = Read-One $ch $from
        if ($one.Count) {
            $one.number = $from
            return @{ ok = $true; end = $false; records = @($one) }
        }
        # Overwritten since, or missing.
        $oldest = Get-EndRecord $ch -Oldest
        if ($oldest -and $oldest.record -gt $from) { return @{ ok = $false; end = $false; records = @(); wrapped = $oldest } }
        $broken = $slice.failure
        $slice = Get-Slice $ch ($from + 1)
        if (-not $slice.events.Count) {
            if ($slice.failure -and (Test-Stale $slice.failure)) { return & $stale $slice.failure }
            # With the anchor the newest record, the one after it is just not
            # written yet.
            throw $broken
        }
    }
    $records = [Collections.Generic.List[object]]::new()
    $end = -not $slice.failure -and $slice.events.Count -lt $MaxReadPerChannel
    $expect = $from
    foreach ($e in $slice.events) {
        $n = Get-RecordNumber $e
        if ($null -eq $n) { $n = $expect }
        if ($n -lt $expect) {
            return @{ ok = $false; end = $false; records = @(); refused = "the record numbers run backwards: $n where $expect or a later one was due" }
        }
        if ($n -gt $expect) {
            # Asked for by itself now that a later one is seen, since it may
            # only just have been written.
            $one = Read-One $ch $expect
            if ($one.Contains('record')) {
                $records.Add(@{ number = $expect; record = $one.record }); $end = $false
                break
            }
            $records.Add((New-MissingRun $expect ($n - 1)))
        }
        $records.Add(@{ number = $n; record = $e })
        $expect = $n + 1
    }
    @{ ok = $true; end = $end; records = $records.ToArray() }
}

# The records after the anchor's. Where there are none, the anchor's must be the
# newest, or numbers that run backwards would hide what came after it.
function Read-After([string]$ch, [long]$record, [string]$time) {
    $read = Read-From $ch ($record + 1)
    if (-not $read.ok -or $read.records.Count) { return $read }
    try {
        $r = Get-OneRecord $ch '*'
        $n = if ($r) { Get-RecordNumber $r }
        $isAnchor = $r -and $(if ($null -ne $n) { $n -eq $record } else { Test-KeptTime (Get-RecordTime $r) $time })
    } catch {
        if (Test-Stale $_) { throw }
        $isAnchor = -not $time                       # cannot be had, as the anchor's could not
    }
    if ($isAnchor) { return $read }
    $read = Read-From $ch ($record + 1)              # one may just have been written
    if (-not $read.ok -or $read.records.Count) { return $read }
    @{ ok = $false; end = $false; records = @(); refused = "nothing follows record $record, which is not the newest" }
}

# Anchors, file activity and read times in one file, so they move together.
# The lifetime `counts` of senders before kvakk#26 are neither read nor
# written: a cutover between the two forms starts the detector afresh.
function Save-State {
    $s = [ordered]@{ anchors = $script:Anchors }
    $s.read = $script:ReadTimes
    if ($script:Starts.Count) { $s.starts = $script:Starts }
    if ($script:LastTurn) { $s.turn = $script:LastTurn }
    if ($script:Reading) { $s.reading = $script:Reading }
    if ($script:Looks.Count) { $s.looks = $script:Looks }
    if ($script:Marks.Count) { $s.marks = $script:Marks }
    if ($script:SystemMarks.Count) { $s.system_marks = $script:SystemMarks }
    $json = $s | ConvertTo-Json -Depth 12 -Compress
    if ($script:ActivityState) {
        # Append the already encoded member inside the outer object.
        $json = $json.Substring(0, $json.Length - 1) + ',"activity":' + (Get-ActivityJson) + '}'
    }
    Write-Durable (Join-Path $Root 'state.json') $Utf8.GetBytes($json)
    $script:Noted = $null -ne $script:Reading
}

# Is this a look at missing numbers as Add-Look keeps it?
function Test-Look($look) {
    if ($look -isnot [Collections.IDictionary] -or $look['time'] -isnot [string] -or $look['missing'] -isnot [Array]) { return $false }
    foreach ($run in $look['missing']) {
        if ($run -isnot [Array] -or $run.Count -ne 2 -or -not (Test-Whole $run[0]) -or -not (Test-Whole $run[1])) { return $false }
    }
    $true
}

# How many milliseconds ago the look at a channel's missing numbers was; $null
# when there is none, or it is yet to come: the clock was set back.
function Get-LookAge([string]$ch) {
    $look = $script:Looks[$ch]
    if (-not $look -or -not (Test-UtcString $look.time)) { return $null }
    $age = (ConvertTo-Millis (Get-UtcString (Get-Date))) - (ConvertTo-Millis $look.time)
    if ($age -ge 0) { $age }
}

# Is $run within one of the $noted runs? Both are in the log's order, so $at,
# where the last one asked for was found, is where to go on.
function Test-Noted([object[]]$noted, [ref]$at, [hashtable]$run) {
    while ($at.Value -lt $noted.Count -and $noted[$at.Value][1] -lt $run.last) { $at.Value++ }
    $at.Value -lt $noted.Count -and $noted[$at.Value][0] -le $run.number
}

# Notes the runs of numbers missing in a channel, the first of which stands in
# its way, unless that one's first look is noted.
function Add-Look([string]$ch, [object[]]$runs) {
    $at = 0
    if ($null -ne (Get-LookAge $ch) -and (Test-Noted $script:Looks[$ch].missing ([ref]$at) $runs[0])) { return }
    $script:Looks[$ch] = [ordered]@{ time = (Get-UtcString (Get-Date)); missing = @($runs | ForEach-Object { , [long[]]@($_.number, $_.last) }) }
}

# Records a log was seen to have, by which it is known again (contract "Lost
# tails"): those of a saved marks or system_marks, per channel a list, oldest
# first. A channel's are dropped where one of them is no mark.
function ConvertFrom-Marks($saved) {
    $out = [ordered]@{}
    if ($saved -isnot [Collections.IDictionary]) { return $out }
    foreach ($ch in $saved.Keys) {
        if ($saved[$ch] -isnot [Array]) { continue }
        $marks = [Collections.Generic.List[object]]::new()
        $sound = $true
        foreach ($m in $saved[$ch]) {
            $sound = $m -is [Collections.IDictionary] -and (Test-Whole $m['record']) -and $m['record'] -ge 0 -and
                $m['time'] -is [string] -and $null -ne (ConvertTo-Millis $m['time'])
            if (-not $sound) { break }
            $marks.Add([ordered]@{ record = [long]$m['record']; time = $m['time'] })
        }
        if ($sound) { $out[$ch] = $marks }
    }
    $out
}

# Keeps a record as the latest mark of $ch in $all, unless its time is not known
# or it is close to the last.
function Add-Mark([Collections.IDictionary]$all, [string]$ch, [long]$record, [string]$time) {
    $ms = ConvertTo-Millis $time
    if ($null -eq $ms) { return }
    if (-not $all.Contains($ch)) { $all[$ch] = [Collections.Generic.List[object]]::new() }
    $marks = $all[$ch]
    if ($marks.Count) {
        $last = $marks[$marks.Count - 1]
        if ([Math]::Abs($record - $last.record) -lt $MarksApart -and [Math]::Abs($ms - (ConvertTo-Millis $last.time)) -lt $MarksApartMs) { return }
    }
    $marks.Add([ordered]@{ record = $record; time = $time })
    while ($marks.Count -gt $MarksMax) { $marks.RemoveAt(0) }
}

# The latest of a channel's $marks below record $below that is still in its log,
# as @{ record; time }; nothing where none is.
function Find-Mark([string]$ch, $marks, [long]$below = [long]::MaxValue) {
    if ($null -eq $marks) { return }
    for ($i = $marks.Count - 1; $i -ge 0; $i--) {
        $m = $marks[$i]
        if ($m.record -lt $below -and (Test-Mark $ch $m.record $m.time)) { return @{ record = $m.record; time = $m.time } }
    }
}

# Reads state.json, or gives the empty state when there is none. One that cannot
# be read throws and changes nothing: starting over would silently skip what
# lies between the anchors and a first read's start. So does one without the
# anchors every sender writes, or with one that is none.
function Read-State {
    try {
        # Decoded strictly, as the compiled sender does: a replaced byte would
        # pass for what an anchor says.
        $text = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes((Join-Path $Root 'state.json')))
        if ($text.StartsWith([char]0xFEFF)) { $text = $text.Substring(1) }
    } catch {
        # Only its absence is a first run, not a failure to look for it.
        if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException]) { throw "state.json: $($_.Exception.GetBaseException().Message)" }
        $text = '{"anchors":{}}'
    }
    try { $s = Read-JsonText $text } catch { throw "state.json: $($_.Exception.Message)" }
    if ($s -isnot [Collections.IDictionary] -or $s['anchors'] -isnot [Collections.IDictionary]) { throw 'state.json: it has no anchors' }
    foreach ($ch in $s['anchors'].Keys) {
        $a = $s['anchors'][$ch]
        if ($a -isnot [Collections.IDictionary] -or -not (Test-Whole $a['record']) -or $a['record'] -lt 0 -or $a['time'] -isnot [string]) {
            throw "state.json: the anchor of $ch is no record"
        }
    }
    $script:Anchors = $s['anchors']
    Set-Activity (ConvertFrom-Activity $s['activity'])
    $script:ReadTimes = if ($s['read'] -is [Collections.IDictionary]) { $s['read'] } else { [ordered]@{} }
    $script:Starts = if ($s['starts'] -is [Collections.IDictionary]) { $s['starts'] } else { [ordered]@{} }
    $script:LastTurn = if ($s['turn'] -is [string]) { $s['turn'] }
    $r = $s['reading']
    $script:Reading = if ($r -is [Collections.IDictionary] -and $r['channel'] -is [string] -and $r['time'] -is [string] -and (Test-UtcString $r['time'])) {
        [ordered]@{ channel = $r['channel']; time = $r['time'] }
    }
    $script:Noted = $null -ne $script:Reading
    $script:Looks = [ordered]@{}
    if ($s['looks'] -is [Collections.IDictionary]) {
        foreach ($ch in $s['looks'].Keys) { if (Test-Look $s['looks'][$ch]) { $script:Looks[$ch] = $s['looks'][$ch] } }
    }
    $script:Marks = ConvertFrom-Marks $s['marks']
    $script:SystemMarks = ConvertFrom-Marks $s['system_marks']
}

# The read times for a heartbeat: configured channels only, as the protocol's
# `read` object; $null when none or unreadable (the field is optional, and a
# heartbeat must never fail over it). Reads state.json under the capture lock,
# held only for the read: an open handle on it can make Write-Durable's
# replacing MoveFileEx fail even with delete sharing. If a capture holds the
# lock, this heartbeat goes without `read`; a later one carries it.
function Get-ReadTime([int]$waitSec = 2) {
    try {
        $sp = Join-Path $Root 'state.json'
        $lock = Get-Lock (Join-Path $Root 'capture.lock') $waitSec
        if (-not $lock) { return $null }
        try {
            if (-not (Test-Path -LiteralPath $sp)) { return $null }
            $text = [IO.File]::ReadAllText($sp)
        } finally { $lock.Dispose() }
        $r = (Read-JsonText $text)['read']
        if (-not ($r -is [Collections.IDictionary])) { return $null }
        $out = [ordered]@{}
        # Only real times in Get-UtcString's exact form: one bad entry would
        # make kvakk ignore the whole `read` object.
        foreach ($ch in $script:Cfg.channels.Keys) {
            if ($r.Contains($ch) -and $r[$ch] -is [string] -and (Test-UtcString $r[$ch])) { $out[$ch] = $r[$ch] }
        }
        if ($out.Count) { $out } else { $null }
    } catch { Write-SenderLog "read times unavailable: $($_.Exception.Message)"; $null }
}

# Is this exactly what Get-UtcString writes, and a real date and time?
function Test-UtcString([string]$s) {
    $d = [datetime]::MinValue
    [datetime]::TryParseExact($s, "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)
}

# A gap or a failed read: the detector starts afresh (contract "File
# activity reports").
function Clear-Count { if ($script:ActivityState) { Set-Activity (New-Activity $script:ActivityState['settings']) } }

# Each turn writes the whole state. Encode the committed detector only
# once, until it is replaced together with its cached JSON.
function Set-Activity($activity) {
    $script:ActivityState = $activity
    $script:ActivityJson = $null
}

function Get-ActivityJson {
    if (-not $script:ActivityJson) { $script:ActivityJson = $script:ActivityState | ConvertTo-Json -Depth 12 -Compress }
    $script:ActivityJson
}

# The activity to count into: a deep copy of the saved one if it was kept
# under the configured settings, else a fresh one.
function Get-ActivityCopy {
    $a = $script:ActivityState
    $same = $a -and (Test-SameSettings $a['settings'] $script:FileActivity)
    if (-not $same) { return New-Activity $script:FileActivity }
    ConvertFrom-Activity (Read-JsonText (Get-ActivityJson))
}

# Queue the selected events of a verified read (and, for Sysmon, the file
# activity reports it reaches), then move the anchor and the activity
# together to its last record. A record the sender would have read and cannot
# is reported instead (sender event 5), and so is a run of missing numbers,
# once; one whose event ID it does not read is passed over unseen.
function Complete-Read([string]$ch, [int[]]$ids, [object[]]$records) {
    $count = $ch -ceq $SysmonChannel
    # A copy, committed only with the anchor.
    $act = $null; $indexes = @{}
    $out = [Collections.Generic.List[object]]::new()
    foreach ($item in $records) {
        if ($item.Contains('missing')) { $out.Add((New-UnreadableRecord $ch $item.number $null '' $item.missing)); continue }
        if ($item.Contains('why')) { $out.Add((New-UnreadableRecord $ch $item.number $null '' $item.why)); continue }
        $e = $item.record
        $known = Get-RecordEventId $e
        if ($null -ne $known -and $known -notin $ids -and -not ($count -and $known -eq 11)) { continue }
        try {
            $doc = Get-EventXml $e
            $sys = $doc.SelectSingleNode('/e:Event/e:System', $script:Ns)
            if (-not $sys) { throw 'event XML has no Event/System' }
            if ($null -eq $known) { $known = Get-SystemNumber $sys 'e:EventID' }
            $id = [int]$known
            $wanted = $id -in $ids
            if (-not $wanted -and -not ($count -and $id -eq 11)) { continue }
            $values = Get-SystemValue $sys
            $fields = Get-EventField $doc
            if ($wanted -and (Select-Event $ch $id $fields $doc)) {
                if ($id -eq 7036 -and (Test-Same $ch 'System')) {
                    $fields = @($fields) + , [string[]]@('service', (Get-SqlChange (Read-7036Binary $doc).Text).Service)
                }
                $out.Add((ConvertTo-EventRecord $e $values $fields))
            }
            elseif ($wanted -and $id -eq 7036 -and (Test-Same $ch 'System') -and (Test-Provider $ch 7036 $doc)) {
                $bin = Read-7036Binary $doc
                if ($bin.Reason) { $out.Add((New-ServiceReport 4 'reason' $bin.Reason $fields $doc)) }
                else {
                    $change = Get-SqlChange $bin.Text
                    if ($change) { $out.Add((New-ServiceReport 6 'service' $change.Service $fields $doc)) }
                }
            }
            if ($count -and $id -eq 11 -and (Test-Provider $ch 11 $doc)) {
                if (-not $act) { $act = Get-ActivityCopy }
                foreach ($r in @(Add-FileActivity $act $indexes $fields $item.number (Get-RecordTime $e))) { $out.Add($r) }
            }
        } catch { $out.Add((New-UnreadableRecord $ch $item.number $known (Get-RecordTime $e) $_.Exception.GetBaseException().Message)) }
    }
    if ($out.Count) { Add-EventPost $out.ToArray(); Write-SenderLog "$ch : $($out.Count) event(s) queued" }
    if ($records.Count) {
        $last = $records[-1]
        $script:Anchors[$ch] = [ordered]@{ record = [long]$last.number; time = (Get-RecordTime $last.record) }   # after the posts are durable
        $script:Reading = $null
        $script:Starts.Remove($ch); $script:Looks.Remove($ch)
        if ($act) { Remove-ExpiredActivity $act; Set-Activity $act }
        Save-State
    }
}

# Was this channel's log found empty when it was last read through? Only that
# leaves a read time without an anchor.
function Test-Emptied([string]$ch) {
    -not $script:Anchors[$ch] -and $script:ReadTimes[$ch] -is [string] -and (Test-UtcString $script:ReadTimes[$ch])
}

# Notes, before any channel is read, where the first read of each one never
# read goes back to, so that a read which fails, waits for the next run or
# finds the log moving loses nothing by it.
function Add-Start {
    $start = Get-UtcString (Get-Date).AddMinutes(-$LookbackMinutes)
    $noted = $false
    foreach ($ch in $script:Cfg.channels.Keys) {
        if ($script:Anchors[$ch] -or (Test-Emptied $ch)) { continue }
        if ($script:Starts[$ch] -is [string] -and (Test-UtcString $script:Starts[$ch])) { continue }
        $script:Starts[$ch] = $start; $noted = $true
    }
    if ($noted) { try { Save-State } catch { Write-SenderLog "starts not saved: $($_.Exception.Message)" } }
}

# Goes through the records $low to $high for the first recent one, at or after
# $since (milliseconds). A record whose time is unknown goes with the one after
# it, and so does a missing number, since a record that only shows late may be
# recent. Returns @{ found } with that record as @{ record; time }; @{ old }, the
# number that those of an unknown time just before what follows $high begin at,
# or $null; @{ unfinished } when the run budget was spent first. Throws when the
# log moved.
function Find-Recent([string]$ch, [long]$low, [long]$high, [long]$newest, [long]$since) {
    $at = $low
    $unknown = $null
    while ($at -le $high) {
        if ($at -gt $low -and (Test-CaptureOver)) { return @{ unfinished = $true } }
        $read = Read-From $ch $at
        if (-not ($read.ok -and $read.records.Count)) {
            # Wrapped past it, or else the log is changing.
            $oldest = if ($read.wrapped) { $read.wrapped } else { Get-EndRecord $ch -Oldest }
            if (-not $oldest -or $oldest.record -le $at) { throw $(if ($read.refused) { $read.refused } else { $MovedFirst }) }
            $at = $oldest.record; $unknown = $null
            continue
        }
        foreach ($item in $read.records) {
            if ($item.number -gt $high) { break }
            $at = 1 + $(if ($item.Contains('last')) { $item.last } else { $item.number })
            $time = Get-RecordTime $item.record
            $ms = ConvertTo-Millis $time
            if ($null -eq $ms) { if ($null -eq $unknown) { $unknown = $item.number } }
            elseif ($ms -ge $since) {
                if ($null -ne $unknown) { return @{ found = @{ record = $unknown; time = '' } } }
                return @{ found = @{ record = $item.number; time = $time } }
            }
            # The newest is read whatever its time, so those before it go
            # with it.
            elseif ($item.number -ne $newest) { $unknown = $null }
        }
    }
    @{ old = $unknown }
}

# Where the first read of a channel never read begins, as @{ record; time }: the
# first recent record, by its own time at or after the start noted for the
# channel or at most $LookbackMinutes ago, or the newest one if none is. Times
# need not follow the numbers (a clock may be set), so the records are gone
# through and not searched: the newest slice, and each slice before one that has
# a recent record. Throws when the log moved.
$MovedFirst = 'the log moved during its first read'
function Find-Start([string]$ch, [hashtable]$newest) {
    $since = ConvertTo-Millis (Get-UtcString (Get-Date).AddMinutes(-$LookbackMinutes))
    if ($script:Starts[$ch] -is [string] -and (Test-UtcString $script:Starts[$ch])) {
        $since = [Math]::Min($since, (ConvertTo-Millis $script:Starts[$ch]))
    }
    $oldest = Get-EndRecord $ch -Oldest
    if (-not $oldest) { throw $MovedFirst }
    $found = $newest
    $high = $newest.record
    while ($true) {
        $low = [Math]::Max($oldest.record, $high + 1 - $MaxReadPerChannel)
        $chunk = Find-Recent $ch $low $high $newest.record $since
        if ($chunk.unfinished) {
            Write-SenderLog "$ch : run budget spent; its first read starts at record $low"
            return @{ record = $low; time = '' }
        }
        if (-not $chunk.found) {
            if ($null -ne $chunk.old -and ($high -eq $newest.record -or $found.record -eq $high + 1)) { return @{ record = $chunk.old; time = '' } }
            return $found
        }
        $found = $chunk.found
        if ($low -le $oldest.record) { return $found }
        if (Test-CaptureOver) {
            Write-SenderLog "$ch : run budget spent; its first read starts at record $($found.record)"
            return $found
        }
        $high = $low - 1
    }
}

# Reads a slice from the record $from (@{ record; time }), which was in the log
# a moment ago. It must be the first one read, with its time, and $newest,
# sampled before it, must still be there afterwards: so the log was not cleared
# meanwhile and all that was read is of one log, though it may have wrapped
# past $from by then. Where the time of $newest is not known, its number alone
# shows too little, and $from itself must still be there. A $Placed one without
# a time was not sampled but is where a first read goes back to, and may be a
# missing number. Returns @{ read },
# @{ wrapped } with the oldest record now when the log wrapped past $from, or
# @{} when it moved otherwise. Throws when it did not move and still cannot be
# read from there.
function Read-Left([string]$ch, [hashtable]$from, [hashtable]$newest, [switch]$Placed) {
    $read = Read-From $ch $from.record
    # Not asked for again: it may be all that shows a gap.
    if ($read.wrapped) { return @{ wrapped = $read.wrapped } }
    $first = if ($read.ok -and $read.records.Count) { $read.records[0] }
    $begins = $first -and -not $first.Contains('missing') -and (Test-KeptTime (Get-RecordTime $first.record) $from.time)
    if (-not $begins) {
        $oldest = Get-EndRecord $ch -Oldest
        if ($oldest -and $oldest.record -gt $from.record) { return @{ wrapped = $oldest } }
    }
    $mark = if ($newest.time) { $newest } else { $from }
    if (-not (Test-Mark $ch $mark.record $mark.time)) {
        if ($newest.time) { return @{} }
        # Wrapped past it: what is left begins at the oldest.
        $oldest = Get-EndRecord $ch -Oldest
        if ($oldest -and $oldest.record -gt $from.record) { return @{ wrapped = $oldest } }
        return @{}
    }
    if ($read.refused) { throw $read.refused }
    if (-not $begins -and ($from.time -or -not $first -or -not $Placed)) { throw "record $($from.record) was in the log and cannot be read from" }
    @{ read = $read }
}

# Commits a verified slice up to the first run of missing numbers that may not be
# passed yet; sets $script:Turn. A run the slice begins with is a failed read,
# noted for a later run: the caller saves the note and queues the report.
function Complete-Slice([string]$ch, [int[]]$ids, [hashtable]$read) {
    $records = $read.records; $end = $read.end
    $age = Get-LookAge $ch
    $noted = @()                                     # not from an if: that would unroll a single run
    if ($null -ne $age -and $age -ge $SecondLookMinutes * 60000) { $noted = @($script:Looks[$ch].missing) }
    $at = 0
    for ($i = 0; $i -lt $records.Count; $i++) {
        if (-not $records[$i].Contains('missing')) { continue }
        if (Test-Noted $noted ([ref]$at) $records[$i]) { continue }
        if ($i -eq 0) {
            Add-Look $ch @($records | Where-Object { $_.Contains('missing') })
            throw $records[0].missing
        }
        $records = $records[0..($i - 1)]; $end = $false
        break
    }
    Complete-Read $ch $ids $records
    $script:Progressed[$ch] = $true
    $script:Turn = if ($end) { 'through' } else { 'more' }
}

# No anchor (contract "No anchor", kvakk#50): from the oldest record if the log
# was recorded empty, since all of it is new, else from the first recent one.
# Not a gap. $script:Turn as Invoke-Turn.
function Invoke-FirstRead([string]$ch, [int[]]$ids) {
    $newest = Get-EndRecord $ch
    if (-not $newest) { $script:Turn = 'through'; return }   # empty
    $placed = -not (Test-Emptied $ch)
    $next = if ($placed) { Find-Start $ch $newest } else { Get-EndRecord $ch -Oldest }
    while ($next -and $next.record -le $newest.record) {
        $left = Read-Left $ch $next $newest -Placed:$placed
        if ($left.read) { Complete-Slice $ch $ids $left.read; return }
        $placed = $false
        $next = if (Test-CaptureOver) { $null } else { $left.wrapped }
    }
    throw $MovedFirst
}

# The log was found empty where an anchor was: the anchor goes and the read
# time comes in one save, so the next read knows that all it finds is new.
# Neither stays in memory if the save fails, so that no other channel's save
# carries it.
function Clear-Anchor([string]$ch) {
    $anchor = $script:Anchors[$ch]
    $had = $script:ReadTimes.Contains($ch); $prev = $script:ReadTimes[$ch]
    $script:Marks.Remove($ch)
    $script:Anchors.Remove($ch); $script:ReadTimes[$ch] = Get-UtcString (Get-Date)
    try { Save-State }
    catch {
        $script:Anchors[$ch] = $anchor
        if ($had) { $script:ReadTimes[$ch] = $prev } else { $script:ReadTimes.Remove($ch) }
        throw
    }
}

# Reports a gap (sender event 1), durable before the anchor changes. The
# detector's reset is saved at once: a recovery that stops short keeps it.
# $evidence is what Get-LostTail found.
function Add-Gap([string]$ch, [long]$ar, [string]$at, $oldest, $newest, [object[]]$evidence) {
    $pairs = @(@('channel', $ch), @('anchor record', [string]$ar), @('anchor time', $at),
        @('oldest', $(if ($oldest) { [string]$oldest.record } else { '' })), @('newest', $(if ($newest) { [string]$newest.record } else { '' })))
    Add-EventPost @(New-GapEvent 1 ($pairs + $evidence))
    Clear-Count; Save-State
}

# What the System log tells of a stop that cost a channel its last records
# (contract "Lost tails", kvakk#71). Windows writes a log's newest records to
# disk a while after it takes them in, so a power loss or a crash drops them, and
# the log goes on from what was left, under the same numbers. Facts only:
# whether they make a gap less than critical is kvakk's to say.
#
# "The operating system started", the first thing a boot logs, and "The system
# has rebooted without cleanly shutting down first", logged by the boot that
# finds it so.
$BootRecord = "Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12 and "
$UncleanRecord = "Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41 and "

# The newest record of System that $source selects, any where it is '', or with
# -Oldest the oldest, numbered above $above and, where given, below $below, as
# @{ record; time }; nothing where there is none. One without a number or a time
# cannot be judged by.
function Find-SystemRecord([string]$source, [long]$above, [long]$below, [switch]$Oldest) {
    $bound = if ($below) { " and EventRecordID < $below" } else { '' }
    $r = Get-OneRecord 'System' "*[System[${source}EventRecordID > $above$bound]]" -Oldest:$Oldest
    if (-not $r) { return }
    $n = Get-RecordNumber $r; $time = Get-RecordTime $r
    if ($null -eq $n -or -not (Test-WireTime $time)) { throw 'a System record without a number or a time' }
    @{ record = $n; time = $time }
}

# The boots after the latest of the channel's marks of System that System still
# has, by their place after it and not by the clock, which a boot may have got
# wrong: @{ first; unclean; alive; next; last }, all times: the first boot, when
# it logged that the stop before it was unclean, the last sign of life before it,
# the second boot, and the last sign of life before the latest, both '' when
# there was only one. Nothing where that does not show, or where the first came
# after a clean stop.
function Get-Boots([string]$ch) {
    $mark = Find-Mark 'System' $script:SystemMarks[$ch]
    if (-not $mark) { return }
    $boot = Find-SystemRecord $BootRecord $mark.record -Oldest
    if (-not $boot) { return }
    $next = Find-SystemRecord $BootRecord $boot.record -Oldest
    $unclean = Find-SystemRecord $UncleanRecord $boot.record $(if ($next) { $next.record } else { 0 }) -Oldest
    $alive = Find-SystemRecord '' 0 $boot.record
    if (-not $unclean -or -not $alive) { return }
    $boots = @{ first = $boot.time; unclean = $unclean.time; alive = $alive.time; next = ''; last = '' }
    if ($next) {
        $latest = Find-SystemRecord $BootRecord 0
        $last = if ($latest) { Find-SystemRecord '' 0 $latest.record }
        if (-not $last) { return }
        $boots.next = $next.time; $boots.last = $last.time
    }
    $boots
}

# Where a log that lost its end was cut: after the last record numbered below the
# anchor's and no later than it, within a slice from $mark. @{ record; time;
# resumed }, resumed being the time of the record after it, '' where the log ends
# at the cut. Only told of, never read by, since a clock set wrong at a boot can
# misplace it. Nothing where it does not show.
function Get-Cut([string]$ch, [hashtable]$mark, [long]$ar, [string]$at, [long]$newest) {
    $limit = ConvertTo-Millis $at
    if ($null -eq $limit) { return }
    $read = Read-From $ch $mark.record
    if (-not $read.ok) { return }
    # What came after the sample is left for the read itself.
    $items = @($read.records | Where-Object { $(if ($_.Contains('last')) { $_.last } else { $_.number }) -le $newest })
    for ($i = $items.Count - 1; $i -ge 0; $i--) {
        if ($items[$i].number -ge $ar) { continue }
        $time = Get-RecordTime $items[$i].record
        $ms = ConvertTo-Millis $time
        if ($null -eq $ms -or $ms -gt $limit) { continue }
        # A number a record does not give itself may hide a missing one.
        foreach ($item in @($items | Select-Object -Skip $i -First 2)) { if ((Get-RecordNumber $item.record) -ne $item.number) { return } }
        $cut = @{ record = $items[$i].number; time = $time; resumed = '' }
        if ($i + 1 -lt $items.Count) {
            $cut.resumed = Get-RecordTime $items[$i + 1].record
            if (-not (Test-WireTime $cut.resumed)) { return }
        } elseif ($cut.record -ne $newest) { return }
        return $cut
    }
}

# What shows of an unclean stop that cost the channel its last records, as pairs
# for its gap. Nothing where any of it cannot be had.
function Get-LostTail([string]$ch, [hashtable]$mark, [long]$ar, [string]$at, [long]$newest) {
    $read = $script:ReadTimes[$ch]
    if ($read -isnot [string] -or -not (Test-UtcString $read)) { return }
    $cut = Get-Cut $ch $mark $ar $at $newest
    if (-not $cut) { return }
    $boots = Get-Boots $ch
    if (-not $boots) { return }
    , @('survived record', [string]$cut.record)
    , @('survived time', $cut.time)
    , @('resumed', $cut.resumed)
    , @('read', $read)
    , @('alive', $boots.alive)
    , @('boot', $boots.first)
    , @('unclean stop', $boots.unclean)
    , @('next boot', $boots.next)
    , @('last alive', $boots.last)
}

# Continuity failed: cleared, wrapped past the anchor, renumbered, or the log
# lost its end. The channel is read again from the latest earlier anchor still
# there, since all up to that one was queued, or else from its oldest record, or
# from the oldest one left when it wraps on meanwhile. A gap, unless the oldest
# is the one after the anchor's. $script:Turn as Invoke-Turn.
function Invoke-Recovery([string]$ch, [int[]]$ids, [long]$ar, [string]$at) {
    $script:Looks.Remove($ch)                        # a look at missing numbers was at the log as it was
    # The newest first: a log cleared after that no longer has it.
    $newest = Get-EndRecord $ch
    $oldest = Get-EndRecord $ch -Oldest
    # A failure to look only means reading from the oldest record.
    $mark = $null; $evidence = @()
    try { $mark = Find-Mark $ch $script:Marks[$ch] $ar } catch { Write-SenderLog "$ch : earlier anchors not looked for: $($_.Exception.Message)" }
    if ($mark -and $newest) {
        try { $evidence = @(Get-LostTail $ch $mark $ar $at $newest.record) }
        catch { $evidence = @(); Write-SenderLog "$ch : nothing to show for a lost tail: $($_.Exception.Message)" }
    }
    $reported = $tried = $void = $false
    while ($true) {
        # Before anything else is decided, so that no way out of here leaves a
        # known gap unreported.
        if (-not $reported -and ($void -or -not ($oldest -and $oldest.record -eq $ar + 1))) { Add-Gap $ch $ar $at $oldest $newest $evidence; $reported = $true }
        $next = if ($mark) { $mark } else { $oldest }
        if (-not $next -and -not $newest) { Clear-Anchor $ch; $script:Turn = 'through'; return }   # verified empty
        if (-not $next -or -not $newest) {
            # Truly empty only if both samples say so; if they disagree the log
            # is being refilled right now: keep the anchor.
            Write-SenderLog "$ch : oldest/newest disagree during recovery"
            break
        }
        if ($next.record -gt $newest.record -or ($tried -and (Test-CaptureOver))) { break }
        $tried = $true
        $left = Read-Left $ch $next $newest
        if ($left.read) {
            # Later marks are of what the log no longer has.
            if ($mark) { $null = $script:Marks[$ch].RemoveAll({ param($m) $m.record -gt $mark.record }) } else { $script:Marks.Remove($ch) }
            Complete-Slice $ch $ids $left.read
            return
        }
        # More is gone than the stop explained, so what was reported of it is not
        # left to stand alone. Where the log moved otherwise that is told before
        # this run gives up: the next one may find the log going on right after
        # the anchor's number.
        $stands = $evidence.Count -and $reported
        if (-not $left.wrapped -and -not $stands) { break }
        if ($stands) { $reported = $false; $void = $true }
        $evidence = @()
        $mark = $null
        if ($left.wrapped) { $oldest = $left.wrapped }
        else { try { $oldest = Get-EndRecord $ch -Oldest } catch { Write-SenderLog "$ch : oldest record not read: $($_.Exception.Message)" } }
    }
    if (-not $reported) { throw 'the log moved during recovery' }
    Write-SenderLog "$ch : log moved during recovery; again next run"
}

# One turn of a channel: one slice, or a first read or a recovery, which end
# with one. Sets $script:Turn: 'through' only when
# this verified the channel through to its end (or verified it empty), so the
# `read` time may move; 'more' when a slice was committed with more after it;
# 'stopped' when the rest waits for the next run (the log moved after a slice
# was committed or a gap reported). None is a read error: no id 2. A turn that
# keeps nothing and has reported nothing throws.
function Invoke-Turn([string]$ch, [int[]]$ids) {
    $script:Turn = 'stopped'
    if (-not $script:Anchors[$ch]) { return Invoke-FirstRead $ch $ids }
    $ar = [long]$script:Anchors[$ch].record; $at = [string]$script:Anchors[$ch].time
    # Before and after: the anchor is there, and is still there, so numbers
    # missing after it are so in the log itself, and a read refused is no gap.
    # Each slice is committed (posts durable, then anchor) before the next, so a
    # run killed at the task limit keeps its progress.
    if (Test-Mark $ch $ar $at) {
        $read = Read-After $ch $ar $at
        if (Test-Mark $ch $ar $at) {
            if ($read.ok) {
                if ($read.records.Count) { Add-Mark $script:Marks $ch $ar $at }
                return Complete-Slice $ch $ids $read
            }
            if ($read.refused) { throw $read.refused }
        }
    }
    if ($script:Progressed[$ch]) { return }   # continuity broke after progress: recover from the new anchor next run
    Invoke-Recovery $ch $ids $ar $at
}

# The order a run gives the channels their first turns in: the config's, with
# Application moved to just before System, so that a SQL Server's word that a
# shutdown ends it is as a rule queued ahead of the stop it explains (contract
# "Sysmon and services"), and begun after the state's `turn`, where the run
# before was cut.
function Get-Order {
    $names = @($script:Cfg.channels.Keys)
    $order = @(foreach ($n in $names) {
            if ((Test-Same $n 'Application') -and (Test-OneOf 'System' $names)) { continue }
            if (Test-Same $n 'System') { $names | Where-Object { Test-Same $_ 'Application' } }
            $n
        })
    $at = if ($script:LastTurn) { [Array]::IndexOf($order, $script:LastTurn) } else { -1 }
    if ($at -lt 0) { $order } else { @($order | Select-Object -Skip ($at + 1)) + @($order | Select-Object -First ($at + 1)) }
}

# Reports every channel unread, for something that keeps them all from being
# read or their reading from being kept.
function Stop-Channel([string]$why) {
    Write-SenderLog "capture stopped: $why"
    $reports = @(foreach ($ch in $script:Cfg.channels.Keys) { New-UnreadGap $ch $why })
    if ($reports.Count) { $null = Add-UrgentReport $reports }
    Set-Failure $why
}

# Ends the capture for its reports to be sent before a read: $MaxPasses times a
# run at most, and then the reading is left to the next run. More than one takes
# other runs that die meanwhile.
function Stop-Pass {
    $script:Told.passes++
    $script:Done.again = $script:Told.passes -lt $MaxPasses
    if (-not $script:Done.again) { Set-Failure 'captures kept being stopped' }
}

# Takes the note of a turn that is over out of state.json, where no save has
# yet. One that stays is reported by the next run.
function Clear-Reading {
    $script:Reading = $null
    if ($script:Noted) { try { Save-State } catch { Write-SenderLog "end of the reading not saved: $($_.Exception.Message)" } }
}

# Reports the turn state.json notes, whose end no run could save: the one it was
# in was killed or crashed, as a read that never returns ends (contract "Stopped
# reads"). The note goes only once the report is queued. Whether the capture
# ends here for the report to be sent. What was kept of the turn is whole, so
# the detector goes on.
function Test-Stopped {
    $r = $script:Reading
    $script:Reading = $null
    if (-not $r) { return $false }
    # One reported before in this run stays until the next turn is noted.
    $told = $script:Told.stopped
    if ($told -and (Test-Same $told.channel $r.channel) -and (Test-Same $told.time $r.time)) { return $false }
    # No later read of it would ever show it readable again.
    if (-not (Test-OneOf $r.channel @($script:Cfg.channels.Keys))) {
        Write-SenderLog "$($r.channel) : a read of it was stopped, but it is no longer configured"
        return $false
    }
    $why = "the read begun at $($r.time) was never recorded as done"
    Write-SenderLog "$($r.channel) : $why"
    if (Add-UrgentReport @(New-UnreadGap $r.channel $why)) { Clear-Reading }
    $script:Told.stopped = $r
    Stop-Pass
    $true
}

# Notes and saves, before a channel's turn, that it is under way, with `turn`,
# the last channel to have had its first one, or none where that completes the
# round. So a run cut by its budget or killed in the read is carried on with the
# next channel, and a read that never returns is reported. Whether to go on:
# where the save fails, every channel is reported first, once a run.
function Enter-Turn([string]$ch) {
    $script:Reading = [ordered]@{ channel = $ch; time = (Get-UtcString (Get-Date)) }
    try { if ($script:Told.unsaved) { Save-State } else { Invoke-Patiently { Save-State } }; return $true }
    catch { $why = "state.json could not be saved before a read: $($_.Exception.Message)" }
    if ($script:Told.unsaved) { Write-SenderLog $why; Set-Failure $why; return $true }
    $script:Told.unsaved = $true
    Stop-Channel $why
    Stop-Pass
    $false
}

# Captures the configured channels (contract "One reader", "Stopped reads"). What
# came of it is $script:Done: paths, the queue files it wrote; urgent, those of
# them that tell what stands in the way of the reading; unqueued, reports
# the queue did not take; failed, the first thing that went wrong beyond a
# channel's own read; again, when it ended for its reports to be sent and is to
# be made again. $script:Told is what the run's captures have reported.
function Invoke-Capture([int]$waitSec) {
    $script:Done = @{ paths = @(); urgent = @(); unqueued = @(); failed = $null; again = $false }
    try { $lock = Get-Lock (Join-Path $Root 'capture.lock') $waitSec }
    catch { Start-Budget; Stop-Channel "capture.lock: $($_.Exception.GetBaseException().Message)"; return }
    Start-Budget
    if (-not $lock) { Write-SenderLog 'capture.lock held by another run; it captures'; return }
    try {
        try { Invoke-Patiently { Read-State } } catch { Stop-Channel $_.Exception.Message; return }
        # Activity kept under other settings is dropped now, so the next save
        # of any channel removes it and settings changed back cannot revive it.
        $a = $script:ActivityState
        if ($a -and -not (Test-SameSettings $a['settings'] $script:FileActivity)) { Set-Activity $null }
        if (Test-Stopped) { return }
        Add-Start
        Invoke-Channel
    } finally { $lock.Dispose() }
}

# Gives the channels their turns of one slice, until none has more to read or the
# budget's part for it is spent (contract "Turns"): one that has more goes
# behind the others, so none that is always behind keeps them from being read.
# The first turn is given whatever is left: a run that never came to one would
# leave every channel unread in silence, where a turn too many is found by the
# next run.
function Invoke-Channel {
    $script:Progressed = @{}                         # the channels that committed a slice in this capture
    $waiting = [Collections.Generic.Queue[string]]::new([string[]]@(Get-Order))
    $firsts = $waiting.Count                         # the first turns come before every second one
    $any = $false
    $system = $null                                  # System's newest record before any channel was read
    while ($waiting.Count) {
        $ch = $waiting.Dequeue()
        if ($any -and (Test-CaptureOver)) { Write-SenderLog 'run budget spent; capture continues next run'; break }
        $begun = $any
        $any = $true
        if ($firsts -gt 0) { $firsts--; $script:LastTurn = if ($firsts) { $ch } }
        if (-not (Enter-Turn $ch)) { return }
        if (-not $begun) {
            # Before any channel is read, but with a turn noted, so that one that
            # never returns is told of too.
            try { $system = Find-SystemRecord '' 0 } catch { Write-SenderLog "no System record to know a later stop by: $($_.Exception.Message)" }
        }
        $reading = $script:Reading
        try {
            $null = Invoke-Turn $ch @($script:Cfg.channels[$ch])
            if ($script:Turn -eq 'more') { $waiting.Enqueue($ch) }
            if ($script:Turn -eq 'through') {
                # Read through to the end without a read error: the time
                # kvakk compares with this channel's latest id 2 to call it
                # readable again. Taken after the capture, so later than any
                # id 2 an earlier pass sent. Kept in memory only once it is
                # on disk, so a failed save can't publish it. The channel
                # was read fine, so a failed save of this time alone is
                # logged, not a read failure: no id 2, counts kept. The System
                # record sampled before the capture is kept with it and never
                # without it, since a sample later than the read could hide a
                # boot between the two.
                $script:Reading = $null
                $had = $script:ReadTimes.Contains($ch); $prev = $script:ReadTimes[$ch]
                $script:ReadTimes[$ch] = Get-UtcString (Get-Date)
                $marks = $null
                if ($script:SystemMarks.Contains($ch)) { $marks = [Collections.Generic.List[object]]::new($script:SystemMarks[$ch]) }
                if ($system) { Add-Mark $script:SystemMarks $ch $system.record $system.time }
                try { Save-State }
                catch {
                    if ($null -ne $marks) { $script:SystemMarks[$ch] = $marks } else { $script:SystemMarks.Remove($ch) }
                    if ($had) { $script:ReadTimes[$ch] = $prev } else { $script:ReadTimes.Remove($ch) }
                    Write-SenderLog "$ch : read time not saved: $($_.Exception.Message)"
                }
            }
        } catch {
            # Every failed pass sends id 2, not only the first (contract
            # "Collection gaps"); the channel's read time stays as it was.
            $why = $_.Exception.Message
            Write-SenderLog "read $ch failed: $why"
            # The detector's reset is saved before the report is queued, with
            # the turn still noted, so that a crash between the two leaves both
            # the reset and the word.
            $script:Reading = $reading
            Clear-Count
            try { Save-State } catch { Write-SenderLog "state not saved: $($_.Exception.Message)"; Set-Failure $_.Exception.Message }
            $null = Add-Report @(New-UnreadGap $ch $why)
        }
        $script:Reading = $null
    }
    Clear-Reading
}

# Captures, and again where a capture ended for its reports: what stands in the
# way of the reading is sent before a read that may never return, ahead of the
# queue. $script:Failures gets what failed.
function Invoke-Collection([int]$waitSec) {
    $script:Told = @{ passes = 0; stopped = $null; unsaved = $false }
    do {
        Invoke-Capture $waitSec
        $done = $script:Done
        if ($done.unqueued.Count) { Send-Unqueued $done.unqueued }
        if ($done.failed) { $script:Failures += $done.failed }
        if ($done.urgent.Count) {
            try { Send-Ahead $done.urgent } catch { Write-SenderLog "report not sent ahead: $($_.Exception.Message)" }
        }
    } while ($done.again)
}

# ---------------------------------------------------------------- heartbeat

# Defender's state is read over CIM (the classes Get-MpComputerStatus and
# Get-MpThreat return), not through the cmdlets: in PowerShell 7 those load
# Defender's module through the Windows PowerShell compatibility layer, which
# writes hundreds of PowerShellCore/Operational records per heartbeat and can
# wrap that log within a day; the CIM query writes a handful. MSFT_MpThreat
# holds past threats too, as Get-MpThreat does; IsActive picks the current
# ones, and no threats is an empty result rather than an error.
# The query runs in a child pwsh that is killed after the timeout: a stuck
# call in a thread job can't be stopped without waiting for it.
# A failed read is read once more after $DefenderRetrySec, and the heartbeat
# carries what that second read finds (kvakk#40): just after boot or a resume
# from sleep, Defender's service and WMI provider can take seconds to answer,
# and a first read that fails then paged critical for a Defender that was
# fine. A read that fails twice is the error, in the same run. The retry gets
# $DefenderRetryTimeoutSec, not the full timeout: for a read that hangs twice
# the two deadlines and the wait add up to 60 + 30 + 30 s at most, plus child
# start and cleanup, leaving the periodic run time to capture.
function Get-DefenderState {
    $d = Read-DefenderState $CmdletTimeoutSec
    if (-not $d.Contains('error')) { return $d }
    Write-SenderLog "Defender state read failed, retrying in $DefenderRetrySec s: $($d.error)"
    Start-Sleep -Seconds $DefenderRetrySec
    Read-DefenderState $DefenderRetryTimeoutSec
}

# Process exit and both pipes share one deadline. A descendant may still
# hold a pipe after the direct child has exited successfully.
function Invoke-Helper([string]$exe, [string[]]$arguments, [int]$seconds) {
    $si = [Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($a in $arguments) { $si.ArgumentList.Add($a) }
    $si.UseShellExecute = $false
    $si.RedirectStandardOutput = $true
    $si.RedirectStandardError = $true
    $si.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($si)
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        $limit = $seconds * 1000
        if (-not $p.WaitForExit($limit)) { $p.Kill($true); throw "query timed out after $seconds s" }
        $left = [int][math]::Max(0L, $limit - $timer.ElapsedMilliseconds)
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), $left)) {
            throw "output timed out after $seconds s"
        }
        if ($p.ExitCode -ne 0) { throw "exit $($p.ExitCode): $($stderr.Result.Trim())" }
        $stdout.Result
    } finally { $p.Dispose() }
}

function Read-DefenderState([int]$TimeoutSec) {
    $cmd = @'
$ErrorActionPreference = 'Stop'
$ns = 'root/Microsoft/Windows/Defender'
$status = @(Get-CimInstance -Namespace $ns -ClassName MSFT_MpComputerStatus -OperationTimeoutSec 50)
if ($status.Count -ne 1) { throw "expected one MSFT_MpComputerStatus instance" }
$s = $status[0]
$t = @(Get-CimInstance -Namespace $ns -ClassName MSFT_MpThreat -OperationTimeoutSec 50)
# A missing value is an error, never a silent false that would read as
# protection off.
foreach ($n in 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IsTamperProtected') {
  if ($s.$n -isnot [bool]) { throw "MSFT_MpComputerStatus.$n is missing or malformed" }
}
if ($s.AntivirusSignatureLastUpdated -isnot [datetime]) { throw "MSFT_MpComputerStatus.AntivirusSignatureLastUpdated is missing or malformed" }
foreach ($x in $t) { if ($x.IsActive -isnot [bool]) { throw "MSFT_MpThreat.IsActive is missing on threat $($x.ThreatID)" } }
[ordered]@{ realtime = $s.RealTimeProtectionEnabled; behavior = $s.BehaviorMonitorEnabled
  tamper = $s.IsTamperProtected
  signatures = $s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture)
  threats = @($t | Where-Object IsActive).Count } | ConvertTo-Json -Compress
'@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    try {
        $text = Invoke-Helper (Get-Process -Id $PID).Path @('-NoProfile', '-NonInteractive', '-EncodedCommand', $enc) $TimeoutSec
        $d = Read-UniqueObject $text
        if (-not $d -or $d.Count -ne 5 -or $d['realtime'] -isnot [bool] -or $d['behavior'] -isnot [bool] -or
            $d['tamper'] -isnot [bool] -or $d['signatures'] -isnot [string] -or -not (Test-UtcString $d['signatures']) -or
            -not (Test-Whole $d['threats']) -or $d['threats'] -lt 0) { throw 'Defender state unreadable' }
        $d
    } catch { [ordered]@{ error = $_.Exception.Message } }
}

# What the installed Tailscale CLI prints for these arguments, or $null when
# it is not installed, fails, or overruns its bound (so a stuck CLI never
# holds up a run).
function Invoke-Tailscale([string[]]$arguments) {
    $what = "tailscale $($arguments -join ' ')"
    try {
        if (-not $env:ProgramFiles) { return $null }
        $exe = Join-Path (Join-Path $env:ProgramFiles 'Tailscale') 'tailscale.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $null }
        Invoke-Helper $exe $arguments $TailscaleTimeoutSec
    } catch { Write-SenderLog "$what unavailable: $($_.Exception.Message)"; $null }
}

# The installed Tailscale's version: the first line `tailscale version`
# prints, if it is a version as the contract defines one; otherwise $null and
# the heartbeat leaves it out.
function Get-TailscaleVersion {
    $out = Invoke-Tailscale @('version')
    if ($null -eq $out) { return $null }
    $first = ($out -split "`r?`n", 2)[0].Trim()
    if (Test-DottedVersion $first) { $first } else { $null }
}

# ---------------------------------------------------------------- tailnet name

# kvakk's host-name grammar: 1 to 63 ASCII letters, digits and hyphens, not
# starting or ending with a hyphen.
function Test-HostName([string]$s) {
    $s.Length -ge 1 -and $s.Length -le 63 -and $s -cmatch '\A[A-Za-z0-9-]+\z' -and -not $s.StartsWith('-') -and -not $s.EndsWith('-')
}

# The name kvakk enrolls this node under: the first label of Self.DNSName,
# ASCII-lowercased, if a host name; otherwise $null.
function Get-TailnetCandidate {
    $out = Invoke-Tailscale @('status', '--json', '--peers=false')
    if ($null -eq $out) { return $null }
    try { $s = Read-JsonText $out } catch { Write-SenderLog 'tailscale status: not JSON'; return $null }
    $self = if ($s -is [Collections.IDictionary]) { $s['Self'] }
    $dns = if ($self -is [Collections.IDictionary] -and $self['DNSName'] -is [string]) { $self['DNSName'] } else { '' }
    $label = ConvertTo-AsciiLower ($dns.Split('.')[0])
    if (Test-HostName $label) { return $label }
    Write-SenderLog "tailscale status: no usable tailnet name in '$dns'"
    $null
}

$TailnetNameFile = Join-Path $Root 'tailnet-host.json'

# tailnet-host.json as @{ name; confirmed }, $null only when there is no such
# file. A confirmed name is this run's from here on: it never changes.
function Read-TailnetName {
    try { $text = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($TailnetNameFile)) }
    catch {
        $why = $_.Exception.GetBaseException()
        if ($why -is [IO.FileNotFoundException]) { return $null }
        throw "tailnet-host.json: $($why.Message)"
    }
    if ($text.StartsWith([char]0xFEFF)) { $text = $text.Substring(1) }
    $t = try { Read-JsonText $text } catch { $null }
    if (-not ($t -is [Collections.IDictionary]) -or -not ($t['name'] -is [string]) -or -not (Test-HostName $t['name']) -or
        ($t.Contains('confirmed') -and $t['confirmed'] -isnot [bool])) { throw 'tailnet-host.json holds no name' }
    if ($t['confirmed']) { $script:HostName = $t['name']; $script:NameConfirmed = $true }
    @{ name = $t['name']; confirmed = [bool]$t['confirmed'] }
}

# Several tries: on Windows another run that is reading the file keeps it from
# being replaced.
function Write-TailnetName([string]$name, [bool]$confirmed) {
    $kept = ConvertTo-Byte ([ordered]@{ name = $name; confirmed = $confirmed })
    Invoke-Patiently { Write-Durable $TailnetNameFile $kept }
}

# Can no other run change this run's host name any more?
function Test-Settled { -not $script:AutoName -or $script:NameConfirmed }

# The automatic name, when config.json gives no host: the kept one is read, or
# else one derived for the first post to keep.
function Initialize-TailnetName {
    $script:AutoName = $true
    if (Invoke-Patiently { Read-TailnetName }) { return }
    $script:Derived = Get-TailnetCandidate
    if (-not $script:Derived) { throw 'no tailnet name: tailscale status gives no usable name and none is kept' }
}

# The host name for a post that is published under the caller's hold of
# queue.lock, under which it is also changed.
function Get-HeldName {
    if (Test-Settled) { return $script:HostName }
    $t = Read-TailnetName
    if ($t) { return $t.name }
    if (-not $script:Derived) { throw 'tailnet-host.json is gone' }
    Write-TailnetName $script:Derived $false
    $script:Derived
}

# The host name for a post that does not go to the queue.
function Get-HostName {
    if (Test-Settled) { return $script:HostName }
    $ql = Get-QueueLock
    try { Get-HeldName } finally { $ql.Dispose() }
}

# kvakk stored a post: the host $name it carried is bound to this node, so it
# becomes the confirmed name, unless one is confirmed already. Whether one is, and
# the post may go. A name whose confirmation could not be written is not tried
# again in this run.
$Unwritten = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
function Confirm-TailnetName([string]$name) {
    if ((Test-Settled) -or -not (Test-HostName $name)) { return $true }
    if ($Unwritten.Contains($name)) { return $false }
    try {
        $ql = Get-QueueLock
        try {
            $t = Read-TailnetName
            if ($t -and $t.confirmed) { return $true }
            Write-TailnetName $name $true
            $script:HostName = $name; $script:NameConfirmed = $true
            Write-SenderLog "tailnet name $name confirmed"
        } finally { $ql.Dispose() }
        $true
    } catch {
        Write-SenderLog "tailnet name $name not confirmed: $($_.Exception.Message)"
        $null = $Unwritten.Add($name)
        $false
    }
}

# Is $name the kept name, and not confirmed? Under queue.lock.
function Test-KeptName([string]$name) {
    $t = Read-TailnetName
    $t -and -not $t.confirmed -and $t.name -eq $name
}

# kvakk refused the host $name. If that is the kept name and not confirmed, the
# node may have been renamed before kvakk stored a post from it: the name it has
# now is kept instead, for the posts from here on. Asked once a run, without
# queue.lock, and dropped if another run changed the name meanwhile.
$script:Asked = $false
function Step-TailnetName([string]$name) {
    if ((Test-Settled) -or $script:Asked -or -not (Test-HostName $name)) { return }
    try {
        $ql = Get-QueueLock
        try { if (-not (Test-KeptName $name)) { return } } finally { $ql.Dispose() }
        $script:Asked = $true
        $now = Get-TailnetCandidate
        if (-not $now -or $now -eq $name) { return }
        $ql = Get-QueueLock
        try {
            if (-not (Test-KeptName $name)) { return }
            Write-TailnetName $now $false
        } finally { $ql.Dispose() }
        Write-SenderLog "tailnet name $name refused by kvakk; $now from here on"
    } catch { Write-SenderLog "tailnet name not changed: $($_.Exception.Message)" }
}

# What a heartbeat says. Its envelope is made after it (New-HeartbeatPost): a
# Defender read and its retry can take minutes, and sent must still be within two
# minutes of arrival (contract "Fresh").
function New-Heartbeat {
    $defender = Get-DefenderState
    $ts = Get-TailscaleVersion
    $hb = [ordered]@{}
    $hb.queue = @(Get-ChildItem -LiteralPath $QueueDir -Filter *.json).Count
    $hb.rejected = @(Get-ChildItem -LiteralPath $RejectDir -Filter *.json).Count
    $rt = Get-ReadTime
    if ($rt) { $hb.read = $rt }
    $hb.defender = $defender
    $ver = [ordered]@{ reporter = [ordered]@{ name = $ReporterName; version = $ReporterVersion } }
    if ($ts) { $ver.tailscale = $ts }
    $hb.version = $ver
    $hb
}

# The heartbeat's post for the host $name, sent now, as @{ id; bytes }.
function New-HeartbeatPost([string]$name, [Collections.IDictionary]$says) {
    $env = New-Envelope $name
    foreach ($k in $says.Keys) { $env[$k] = $says[$k] }
    @{ id = $env.id; bytes = (ConvertTo-Byte $env) }
}

# Builds the heartbeat and sends it, outside the queue and without any lock, or
# queues it if kvakk did not take it. Under an automatic name not confirmed yet it
# is queued before it is sent: kvakk binds the node to the name of the first post
# it stores, and if the answer is lost and the run killed, that very post must
# still be there to be asked about again. Whether kvakk's answer settled what
# becomes of it.
function Send-Heartbeat {
    $says = New-Heartbeat
    if (-not (Test-Settled)) {
        $path = Add-ToQueue 'heartbeat' { param($name) New-HeartbeatPost $name $says }
        return -not $NoSend -and (Send-QueuedFile $path) -notin ($Staying + 'busy')
    }
    $hb = New-HeartbeatPost $script:HostName $says
    $r = Send-Body 'heartbeat' $hb.id $hb.bytes
    if ($r -eq 'rejected') { Write-Durable (Join-Path $RejectDir ('000000000000-heartbeat-{0}.json' -f $hb.id)) $hb.bytes }
    elseif ($r -ne 'stored') { $null = Add-ToQueue 'heartbeat' { $hb }; return $false }
    $true
}

# ---------------------------------------------------------------- main

try {
    $script:Cfg = Read-JsonText ([IO.File]::ReadAllText((Join-Path $Root 'config.json')))
    if ($script:Cfg.Contains('run_budget_seconds')) {
        $b = $script:Cfg.run_budget_seconds
        if (-not ($b -is [long] -or $b -is [int]) -or $b -lt 1 -or $b -gt 240) { throw 'run_budget_seconds must be a whole number from 1 to 240' }
        $RunBudget = [TimeSpan]::FromSeconds($b)
    }
    if ($script:Cfg.Contains('defender_retry_seconds')) {
        $r = $script:Cfg.defender_retry_seconds
        if (-not (Test-Whole $r) -or $r -lt 1 -or $r -gt 30) { throw 'defender_retry_seconds must be a whole number from 1 to 30' }
        $DefenderRetrySec = [int]$r
    }
    $script:Tailnet = $false; $script:AutoName = $false; $script:NameConfirmed = $false
    if ($script:Cfg.Contains('tailnet')) {
        if (-not ($script:Cfg.tailnet -is [bool])) { throw 'tailnet must be true or false' }
        $script:Tailnet = $script:Cfg.tailnet
    }
    $script:Url = $script:Cfg['url']
    if ($script:Url -isnot [string] -or -not $script:Url) { throw 'config.json gives no url' }
    if ($script:Tailnet) {
        if (-not $script:Url.StartsWith('http://', [StringComparison]::OrdinalIgnoreCase)) { throw 'with tailnet, url must be http://<kvakk tailnet address>:<port>/v1/' }
    } elseif ($script:Url -cnotmatch $PublicUrl) { throw 'url must be https://<kvakk domain>/v1/, or http to 127.0.0.1 or [::1]' }
    $script:HostName = $null
    if ($script:Cfg.Contains('host')) {
        $script:HostName = $script:Cfg['host']
        if ($script:HostName -isnot [string] -or -not (Test-HostName $script:HostName)) {
            throw 'host must be a host name: 1 to 63 ASCII letters, digits and hyphens, no hyphen first or last'
        }
    } elseif (-not $script:Tailnet) { throw 'config.json gives no host' }
    $script:FileActivity = [ordered]@{ files = [long]500; notes = [long]20; minutes = [long]10 }
    if ($script:Cfg.Contains('file_activity')) {
        $fa = $script:Cfg.file_activity
        if (-not ($fa -is [Collections.IDictionary])) { throw 'file_activity must be an object' }
        foreach ($s in @(@('files', 100000), @('notes', 10000), @('minutes', 1440))) {
            $name = $s[0]; $max = $s[1]
            if (-not $fa.Contains($name)) { continue }
            $v = $fa[$name]
            if (-not (Test-Whole $v) -or $v -lt 1 -or $v -gt $max) { throw "file_activity $name must be a whole number from 1 to $max" }
            $script:FileActivity[$name] = [long]$v
        }
        if ($fa.Contains('exclude')) {
            $ex = ConvertTo-Exclusions $fa['exclude']
            if ($null -eq $ex) { throw 'file_activity exclude must be an array of objects with a nonempty image and a nonempty folder not ending in a backslash' }
            if ($ex.Count) { $script:FileActivity['exclude'] = $ex }
        }
    }
    # CreateDirectory succeeds if the folder exists (parallel runs may create
    # it at the same moment) and fails on a file in the way.
    foreach ($d in $QueueDir, $RejectDir) { $null = [IO.Directory]::CreateDirectory($d) }
    if ($script:Tailnet) {
        if (-not $script:HostName) { Initialize-TailnetName }
    } else {
        $tp = Join-Path $Root 'token'
        $script:Token = if (Test-Path -LiteralPath $tp) { ([string](Get-Content -LiteralPath $tp -Raw)).Trim() } else { '' }
        if (-not $script:Token) { $NoSend = $true }
    }

    # What failed in one part of the run does not keep the others from their
    # work, and fails it in the end.
    $script:Failures = @()
    if ($Mode -eq 'periodic') {
        # Fresh heartbeat first.
        try { $settled = Send-Heartbeat }
        catch { Write-SenderLog "heartbeat failed: $($_.Exception.Message)"; $script:Failures += $_.Exception.Message; $settled = $false }
        if ($settled) {
            # What earlier runs left in the queue, before reading more, so that
            # a run that overruns or is killed in a read has sent something: for
            # as long as a quarter of the run budget. A failure must not keep
            # the channels from being read.
            try { Invoke-Drain -until ($Clock.Elapsed + (Get-BudgetLeft) / 4) } catch { Write-SenderLog "queue not sent before the capture: $($_.Exception.Message)" }
        }
        Invoke-Collection 30
        Invoke-Drain
    } else {
        # Event-triggered: capture, then send (contract "Order on the wire").
        Invoke-Collection 120
        Invoke-Drain
    }
    if ($script:Failures.Count) { throw $script:Failures[0] }
} catch {
    Write-SenderLog "run failed: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    exit 1
}
