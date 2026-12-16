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

  -Mode periodic   every 5 min: fresh heartbeat, capture, drain
  -Mode events     on an event trigger (subscription.xml): capture, send what
                   was just captured, then queued events; no heartbeat
  -NoSend          queue everything, send nothing (testing)

Installing the tasks, the folder's ACL and the token is the operator's
tooling, not part of this reporter.

State under %ProgramData%\kvakk (ACL SYSTEM + Administrators; token SYSTEM only):
  config.json    {"url": "https://<kvakk domain>/v1/", "host": "<host name in
                  kvakk>", "channels": {"<channel>": [event ids]},
                  "run_budget_seconds": 240}; config.example.json is the
                  full selection. The IDs pre-select, then the contract's
                  own predicates apply (Select-Event). run_budget_seconds
                  (optional, 1 to 240, default 240) is a soft cutoff for
                  starting more work; reads, lock waits and requests
                  already under way can overrun it
                 With "tailnet": true it posts to kvakk's tailnet listener
                  instead (below); "host" may then be left out
  token          bearer token; none = queue only. Never read on the tailnet
  tailnet-host.json  {"name": "<host>", "confirmed": bool}: the automatic
                  tailnet name (below)
  state.json     {"anchors": per channel {"record": n, "time": "<SystemTime as
                  in the XML>"}, "counts": Sysmon 11 per ProcessGuid, "read":
                  per channel the time (sender clock) its last capture
                  finished without a read error}: written in one piece, so
                  anchors and counts move together (contract "File activity
                  reports"). Heartbeats carry "read" (contract "Collection gaps")
  queue\         <counter>-<kind>-<id>.json, sent oldest first, byte for byte
  rejected\      posts kvakk refused with its own 400/413 refusal body
  capture.lock   held while reading channels and moving anchors; never across
                 network I/O (contract "One reader")
  queue.lock     held while a queue file is numbered and published
  sender.log     best effort, rotated at 1 MB: failures, what each read
                 queued, and every post's outcome (kind, id, when it went
                 out, ms, HTTP status, stored/retry/rejected/split)
A queued file being sent is claimed by an open held until it is deleted,
moved or split: on Windows an exclusive open sharing only delete; elsewhere
an exclusive lock, checked against the queue again once taken.

The anchor is the last record processed (read), including records filtered
out; every selected record up to it is durably queued before it moves
(contract "Cursor", "Queue before cursor").

File activity counting needs Sysmon to log the file creations it counts:
the host's Sysmon configuration must include *.sorry and README.md.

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
--json`, Self.DNSName), ASCII-lowercased, which must be a host name. Until
kvakk has stored a post from it, every run derives the name afresh and
keeps the latest in tailnet-host.json, falling back to it while the
tailscale CLI cannot answer; with neither, the run fails at start and
captures nothing. The first stored answer confirms the name its post
carried, and from then on that name is used and never derived again, so
a node renamed in the tailnet keeps its kvakk name, as kvakk does. Posts
queued under a candidate kvakk never stored, because the node was renamed
before its first post was stored, are refused (403) and stop the drain:
the owner either pins the node on kvakk under that name, or moves those
files out of queue\, their events then undelivered. Moving a node to
another receiver or another tailnet identity needs tailnet-host.json
deleted first.
#>
param(
    [ValidateSet('periodic', 'events')][string]$Mode = 'periodic',
    [switch]$NoSend
)

$ErrorActionPreference = 'Stop'
$ReporterName = 'kvakk-sender'
$ReporterVersion = '3.5.0'
$Version = "$ReporterName $ReporterVersion"
$SysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
$CountForgetAfter = [TimeSpan]::FromHours(24)    # contract: forget a process not counted for 24 h
if (-not $env:ProgramData) { throw 'ProgramData is not set' }
$Root = Join-Path $env:ProgramData 'kvakk'
$QueueDir = Join-Path $Root 'queue'
$RejectDir = Join-Path $Root 'rejected'
$LogFile = Join-Path $Root 'sender.log'
$Clock = [Diagnostics.Stopwatch]::StartNew()
$RunBudget = [TimeSpan]::FromMinutes(4)          # task limit is 5 min; config may lower it
$MaxEventsPerPost = 500                          # contract: at most 500
$MaxPostBytes = 500KB                            # contract: keep posts to 512 KiB (whole body)
$MaxReadPerChannel = 2000                        # records per read slice; the anchor is saved after each
$CmdletTimeoutSec = 60
$TailscaleTimeoutSec = 10

# ---------------------------------------------------------------- primitives

if ($IsWindows) {
    Add-Type -Namespace Kvakk -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern bool MoveFileEx(string from, string to, int flags);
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
    try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    try { Move-Durable $tmp $path }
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

# Numbered and published under queue.lock, so a higher number never becomes
# visible before a lower one. Counter, not the clock (which can be set back).
function Add-ToQueue([string]$kind, [string]$id, [byte[]]$bytes) {
    $ql = Get-Lock (Join-Path $Root 'queue.lock') 30
    if (-not $ql) { throw 'queue.lock not available in 30 s' }
    try {
        $cp = Join-Path $Root 'queue.counter'
        $n = 1 + $(if (Test-Path -LiteralPath $cp) { [long][IO.File]::ReadAllText($cp) } else { 0 })
        Write-Durable $cp $Utf8.GetBytes([string]$n)
        $path = Join-Path $QueueDir ('{0:D12}-{1}-{2}.json' -f $n, $kind, $id)
        Write-Durable $path $bytes
    } finally { $ql.Dispose() }
    $path
}

function New-Envelope([string]$HostName = $script:HostName) {
    [ordered]@{ id = [guid]::NewGuid().ToString(); host = $HostName; sent = (Get-UtcString (Get-Date)); sender = $Version }
}

# kvakk's answers are exactly one JSON object with unique member names; anything
# else (an array, duplicates, a proxy's page) is not kvakk's and moves nothing.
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

function Read-KvakkAnswer([string]$content) {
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
        # in between would be the peer.
        if ($script:Tailnet) { $handler.UseProxy = $false }
        $c = [Net.Http.HttpClient]::new($handler)
        $c.Timeout = [TimeSpan]::FromSeconds(30)
        $c.MaxResponseContentBufferSize = 1MB
        $script:Http = $c
    }
    $script:Http
}

# Returns 'stored', 'rejected', 'split' (413 refusal on a multi-event post) or
# 'retry'. Every attempt's outcome is logged with the time the request went
# out and how long it took, so the log answers which posts reached kvakk.
function Send-Body([string]$kind, [string]$id, [byte[]]$bytes, [int]$eventCount) {
    if ($NoSend) { return 'retry' }
    $out = Get-UtcString (Get-Date)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = Send-BodyOnce $kind $id $bytes $eventCount
    Write-SenderLog ("send {0} {1}: out {2}, {3} ms, {4} {5}" -f $kind, $id, $out, $sw.ElapsedMilliseconds, $script:LastStatus, $r)
    $r
}

function Send-BodyOnce([string]$kind, [string]$id, [byte[]]$bytes, [int]$eventCount) {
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
    $j = Read-KvakkAnswer ([string]$content)
    if ($code -eq 200 -and $j -and $j['ok'] -is [bool] -and $j['ok'] -and $j['id'] -is [string] -and $j['id'] -ceq $id) {
        if ($script:AutoName -and -not $script:NameConfirmed) { Confirm-TailnetName $bytes }
        return 'stored'
    }
    if ($code -in 400, 413 -and $j -and $j['ok'] -is [bool] -and -not $j['ok'] -and $j['refused'] -is [string]) {
        Write-SenderLog "send $kind ${id}: $code refused: $($j['refused'])"
        if ($code -eq 413 -and $kind -eq 'events' -and $eventCount -gt 1) { return 'split' }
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

# Send one queued file, holding the claim until its transition is done.
# Returns the Send-Body result, 'busy' (another run has it) or 'skip'.
function Send-QueuedFile([IO.FileInfo]$f) {
    if ($f.Name -notmatch '^\d{12}-(events|heartbeat)-([A-Za-z0-9_-]{1,64})\.json$') {
        Write-SenderLog "queue: unexpected file $($f.Name), left alone"; return 'skip'
    }
    $kind = $Matches[1]; $id = $Matches[2]
    $fs = Open-Claim $f
    if ($fs -is [string]) { return $fs }
    try {
        $bytes = [byte[]]::new($fs.Length)
        $read = 0; while ($read -lt $bytes.Length) { $read += $fs.Read($bytes, $read, $bytes.Length - $read) }
        $events = $null; $count = 0; $parentHost = $null
        if ($kind -eq 'events') {
            $post = Read-JsonText $Utf8.GetString($bytes)
            $events = @($post['events']); $count = $events.Count; $parentHost = [string]$post['host']
        }
        $result = Send-Body $kind $id $bytes $count
        switch ($result) {
            'stored' { [IO.File]::Delete($f.FullName) }
            'rejected' { Move-Durable $f.FullName (Join-Path $RejectDir $f.Name) }
            'split' {
                # Each half is a new post with a new id under the parent's
                # host, not today's: the events stay with the name they were
                # queued under.
                $half = [int][math]::Floor($count / 2)
                foreach ($part in @(, $events[0..($half - 1)]) + @(, $events[$half..($count - 1)])) {
                    $env = New-Envelope $parentHost; $env.events = @($part)
                    $null = Add-ToQueue 'events' $env.id (ConvertTo-Byte $env)
                }
                [IO.File]::Delete($f.FullName)                 # after both halves are durable
            }
        }
        $result
    } finally { $fs.Dispose() }
}

# Drain oldest first; stop at the first post that must wait or that another
# run holds (order). -Only: just these files (this run's own posts).
function Invoke-Drain([string[]]$Only) {
    $files = if ($Only) { $Only | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ } }
             else { Get-ChildItem -LiteralPath $QueueDir -Filter *.json | Sort-Object Name }
    foreach ($f in $files) {
        if ($Clock.Elapsed -gt $RunBudget -or $NoSend) { return }
        $r = Send-QueuedFile $f
        if ($r -in 'retry', 'busy') { return }
    }
}

# ---------------------------------------------------------------- events

$script:Ns = $null
function Get-EventXml($e) {
    $doc = [Xml.XmlDocument]::new()
    $doc.PreserveWhitespace = $true                   # whitespace-only field text is data too
    $doc.LoadXml($e.ToXml())
    if (-not $script:Ns) {
        $script:Ns = [Xml.XmlNamespaceManager]::new($doc.NameTable)
        $script:Ns.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
    }
    $doc
}

function Get-RecordTime($e) {
    (Get-EventXml $e).SelectSingleNode('/e:Event/e:System/e:TimeCreated/@SystemTime', $script:Ns).Value
}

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

# A 7036 the sender cannot read, reported about itself (sender event 4). Built
# only from the source record, so a re-read gives the identical event.
function New-Unreadable7036([object[]]$fields, [Xml.XmlDocument]$doc, [string]$reason) {
    $sys = $doc.SelectSingleNode('/e:Event/e:System', $script:Ns)
    $pairs = [Collections.Generic.List[object]]::new()
    $pairs.Add([string[]]@('record', $sys.SelectSingleNode('e:EventRecordID', $script:Ns).InnerText))
    $pairs.Add([string[]]@('reason', $reason))
    foreach ($n in 'param1', 'param2') {
        $v = Get-FirstField $fields $n
        if ($null -ne $v) { $pairs.Add([string[]]@($n, [string]$v)) }
    }
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = 4; record = 0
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
function Test-Provider([string]$ch, [int]$id, [Xml.XmlDocument]$doc) {
    $prov = $doc.SelectSingleNode('/e:Event/e:System/e:Provider/@Name', $script:Ns).Value
    $want = if (Test-Same $ch $FirewallChannel) { 'Microsoft-Windows-Windows Firewall With Advanced Security' } else { $Providers["$ch/$id"] }
    (-not $want) -or (Test-Same $prov $want)
}

function Select-Event([string]$ch, [int]$id, [object[]]$fields, [Xml.XmlDocument]$doc) {
    if (-not (Test-Provider $ch $id $doc)) { return $false }
    if ((Test-Same $ch 'Security') -and $id -eq 4624) {
        # "Logons": exactly one LogonType, 2, 10 or 11 by the raw XML value; no other 4624.
        $lt = @($fields | Where-Object { Test-Same $_[0] 'LogonType' })
        return $lt.Count -eq 1 -and (Test-OneOf $lt[0][1] @('2', '10', '11'))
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
        # An unreadable Binary is not a 7036 on the wire: Complete-Read
        # reports it as sender event 4 instead.
        $bin = Read-7036Binary $doc
        return (-not $bin.Reason) -and ((ConvertTo-AsciiLower $bin.Text) -cmatch '\A(mssqlserver|mssql\$[^/]+)/1\z')
    }
    $true
}

# ---- file activity reports (contract "Sysmon and services")

# Is $n a milestone: $base, 10 * $base, 100 * $base, ...?
function Test-Milestone([long]$n, [long]$base) {
    $m = $base
    while ($m -lt $n) { $m *= 10 }
    $m -eq $n
}

# Sysmon's UtcTime ("2025-01-01 20:14:03.123") as RFC 3339 UTC; $null if not one.
function ConvertFrom-SysmonTime([string]$t) {
    if ($t -cnotmatch '^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(\.\d{1,9})?$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact("$($Matches[1]) $($Matches[2])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) { return $null }
    "$($Matches[1])T$($Matches[2])$($Matches[3])Z"
}

function New-FileReport([string]$reason, [string]$guid, [object[]]$fields, [long]$count, [long]$record, [string]$first, [string]$time) {
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = 3; record = 0; time = $time; level = 1
        fields = @(
            , [string[]]@('reason', $reason)
            , [string[]]@('ProcessGuid', $guid)
            , [string[]]@('Image', [string](Get-FirstField $fields 'Image'))
            , [string[]]@('User', [string](Get-FirstField $fields 'User'))
            , [string[]]@('count', [string]$count)
            , [string[]]@('record', [string]$record)
            , [string[]]@('first', $first)
            , [string[]]@('target', [string](Get-FirstField $fields 'TargetFilename'))) }
}

# Count one Sysmon 11 into $counts (a hashtable keyed by ProcessGuid);
# returns the reports it makes. $now is the run's UTC time, kept as 'last'.
# $recordTime is the record's System/TimeCreated, used only if Sysmon's
# UtcTime is missing or malformed (a record time all the same).
function Add-FileCount([Collections.IDictionary]$counts, [object[]]$fields, [long]$record, [string]$now, [string]$recordTime) {
    $guid = [string](Get-FirstField $fields 'ProcessGuid')
    if (-not $guid) { return @() }
    $utc = ConvertFrom-SysmonTime ([string](Get-FirstField $fields 'UtcTime'))
    if (-not $utc) { $utc = $recordTime }
    if (-not $counts.Contains($guid)) { $counts[$guid] = [ordered]@{ files = 0; notes = @(); first = $utc; last = $now } }
    $c = $counts[$guid]
    $c.last = $now
    $reports = @()
    $c.files = [long]$c.files + 1
    if (Test-Milestone $c.files 500) { $reports += New-FileReport 'files' $guid $fields $c.files $record $c.first $utc }
    $tf = [string](Get-FirstField $fields 'TargetFilename')
    if ((Get-FinalName $tf) -ceq 'readme.md') {
        $i = $tf.LastIndexOf('\')
        $dir = ConvertTo-AsciiLower $(if ($i -ge 0) { $tf.Substring(0, $i) } else { '' })
        if ($dir -cnotin @($c.notes)) {
            $c.notes = @($c.notes) + $dir
            if (Test-Milestone $c.notes.Count 20) { $reports += New-FileReport 'notes' $guid $fields $c.notes.Count $record $c.first $utc }
        }
    }
    $reports
}

function ConvertTo-EventRecord($e, [Xml.XmlDocument]$doc, [object[]]$fields) {
    $sys = $doc.SelectSingleNode('/e:Event/e:System', $script:Ns)
    $rec = [ordered]@{
        channel  = $sys.SelectSingleNode('e:Channel', $script:Ns).InnerText
        provider = $sys.SelectSingleNode('e:Provider/@Name', $script:Ns).Value
        id       = [int]$sys.SelectSingleNode('e:EventID', $script:Ns).InnerText
        record   = [long]$sys.SelectSingleNode('e:EventRecordID', $script:Ns).InnerText
        time     = $sys.SelectSingleNode('e:TimeCreated/@SystemTime', $script:Ns).Value
        level    = [int]$sys.SelectSingleNode('e:Level', $script:Ns).InnerText
        fields   = $fields
    }
    try { $m = $e.FormatDescription(); if ($m) { $rec.message = $m } } catch { $null = $_ }   # optional
    $rec
}

function New-GapEvent([int]$id, [object[]]$pairs) {
    [ordered]@{ channel = 'kvakk-sender'; provider = 'kvakk-sender'; id = $id; record = 0
        time = (Get-UtcString (Get-Date)); level = 1; fields = @($pairs | ForEach-Object { , [string[]]$_ }) }
}

# A post body built from already-serialised events: the envelope's JSON with
# "events":[...] spliced in, so each event is serialised once.
function New-EventPostBytes([string[]]$eventJson) {
    $env = New-Envelope
    $head = ($env | ConvertTo-Json -Compress)
    $text = $head.Substring(0, $head.Length - 1) + ',"events":[' + ($eventJson -join ',') + ']}'
    @{ id = $env.id; bytes = $Utf8.GetBytes($text) }
}
$EnvelopeOverhead = 400                          # envelope + "events":[] , generous

# Queue events as posts within the event count and the whole-body byte limit.
# An event too big alone loses its optional 'message'; if still too big it
# is written straight to rejected\ (counted in heartbeats, so kvakk alerts),
# never left to block the queue.
function Add-EventPost([object[]]$records) {
    $paths = @()
    $batch = [Collections.Generic.List[string]]::new(); $size = $EnvelopeOverhead
    foreach ($r in $records) {
        $j = $r | ConvertTo-Json -Depth 12 -Compress
        if ($Utf8.GetByteCount($j) + $EnvelopeOverhead -gt $MaxPostBytes -and $r.Contains('message')) {
            $r.Remove('message'); $j = $r | ConvertTo-Json -Depth 12 -Compress
        }
        $b = $Utf8.GetByteCount($j) + 1
        if ($b + $EnvelopeOverhead -gt $MaxPostBytes) {
            $q = New-EventPostBytes @($j)
            Write-Durable (Join-Path $RejectDir ('000000000000-events-{0}.json' -f $q.id)) $q.bytes
            Write-SenderLog "event $($r.channel)/$($r.record) too large ($b bytes): to rejected\"
            continue
        }
        if ($batch.Count -and ($batch.Count -ge $MaxEventsPerPost -or $size + $b -gt $MaxPostBytes)) {
            $q = New-EventPostBytes $batch.ToArray(); $paths += Add-ToQueue 'events' $q.id $q.bytes
            $batch = [Collections.Generic.List[string]]::new(); $size = $EnvelopeOverhead
        }
        $batch.Add($j); $size += $b
    }
    if ($batch.Count) { $q = New-EventPostBytes $batch.ToArray(); $paths += Add-ToQueue 'events' $q.id $q.bytes }
    $paths
}

function Get-OneRecord([string]$ch, [string]$xpath, [switch]$Oldest) {
    try { Get-WinEvent -LogName $ch -FilterXPath $xpath -MaxEvents 1 -Oldest:$Oldest -ErrorAction Stop }
    catch { if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { $null } else { throw } }
}

# Is the record with this number still in the channel with this time?
function Test-Mark([string]$ch, [long]$record, [string]$time) {
    $r = Get-OneRecord $ch "*[System[EventRecordID=$record]]"
    [bool]($r -and (Get-RecordTime $r) -ceq $time)
}

# Read records with numbers >= $from, unfiltered, oldest first, requiring the
# first to be exactly $from and each next one +1. Returns @{ ok; records }.
function Read-From([string]$ch, [long]$from) {
    $evs = try { @(Get-WinEvent -LogName $ch -FilterXPath "*[System[EventRecordID >= $from]]" -Oldest -MaxEvents $MaxReadPerChannel -ErrorAction Stop) }
           catch { if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { @() } else { throw } }
    $expect = $from
    foreach ($e in $evs) { if ($e.RecordId -ne $expect) { return @{ ok = $false; records = $evs } }; $expect++ }
    @{ ok = $true; records = $evs }
}

# Anchors, counts and read times in one file, so they move together.
function Save-State {
    Write-Durable (Join-Path $Root 'state.json') (ConvertTo-Byte ([ordered]@{ anchors = $script:Anchors; counts = $script:Counts; read = $script:ReadTimes }))
}

function Read-State {
    $sp = Join-Path $Root 'state.json'
    if (Test-Path -LiteralPath $sp) {
        $s = Read-JsonText ([IO.File]::ReadAllText($sp))
        $script:Anchors = if ($s['anchors']) { $s['anchors'] } else { [ordered]@{} }
        $script:Counts = if ($s['counts']) { $s['counts'] } else { [ordered]@{} }
        $script:ReadTimes = if ($s['read'] -is [Collections.IDictionary]) { $s['read'] } else { [ordered]@{} }
    } else {
        $script:Anchors = [ordered]@{}; $script:Counts = [ordered]@{}; $script:ReadTimes = [ordered]@{}
    }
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

# A gap empties all counts (contract "File activity reports").
function Clear-Count { $script:Counts = [ordered]@{} }

# Queue the selected events of a verified read (and, for Sysmon, the file
# activity reports it reaches), then move the anchor and the counts together
# to its last record. Returns the queue paths.
function Complete-Read([string]$ch, [int[]]$ids, [object[]]$records) {
    $paths = @()
    $count = $ch -ceq $SysmonChannel
    $now = Get-UtcString (Get-Date)
    # A deep copy, committed only with the anchor. Processes not counted for
    # 24 h are forgotten first, so their next record starts a new count.
    $counts = [ordered]@{}
    $cut = (Get-Date).ToUniversalTime() - $CountForgetAfter
    foreach ($k in $script:Counts.Keys) {
        $o = $script:Counts[$k]
        $seen = [datetime]::Parse([string]$o['last'], [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')
        if ($seen -lt $cut) { continue }
        $counts[$k] = [ordered]@{ files = [long]$o['files']; notes = @($o['notes']); first = [string]$o['first']; last = [string]$o['last'] }
    }
    $out = [Collections.Generic.List[object]]::new()
    foreach ($e in $records) {
        $wanted = $e.Id -in $ids
        if (-not $wanted -and -not ($count -and $e.Id -eq 11)) { continue }
        $doc = Get-EventXml $e
        $fields = Get-EventField $doc
        if ($wanted -and (Select-Event $ch $e.Id $fields $doc)) { $out.Add((ConvertTo-EventRecord $e $doc $fields)) }
        elseif ($wanted -and $e.Id -eq 7036 -and (Test-Same $ch 'System') -and (Test-Provider $ch 7036 $doc)) {
            $bin = Read-7036Binary $doc
            if ($bin.Reason) { $out.Add((New-Unreadable7036 $fields $doc $bin.Reason)) }
        }
        if ($count -and $e.Id -eq 11 -and (Test-Provider $ch 11 $doc)) {
            $rt = $doc.SelectSingleNode('/e:Event/e:System/e:TimeCreated/@SystemTime', $script:Ns).Value
            foreach ($r in @(Add-FileCount $counts $fields ([long]$e.RecordId) $now $rt)) { $out.Add($r) }
        }
    }
    if ($out.Count) { $paths += Add-EventPost $out.ToArray(); Write-SenderLog "$ch : $($out.Count) event(s) queued" }
    if ($records.Count) {
        $last = $records[-1]
        $script:Anchors[$ch] = [ordered]@{ record = [long]$last.RecordId; time = Get-RecordTime $last }   # after the posts are durable
        if ($count) { $script:Counts = $counts }
        Save-State
    }
    $paths
}

# Sets $script:ReadComplete: $true only when this pass verified the channel
# through to its end (or verified it empty), so the `read` time may move;
# $false when it stopped early (run budget, a full slice, continuity broken,
# the log moving under it) and the work is deferred. Those are not read
# errors: no id 2, the next run carries on.
function Invoke-CaptureChannel([string]$ch, [int[]]$ids) {
    $paths = @()
    $script:ReadComplete = $false
    $a = $script:Anchors[$ch]
    if (-not $a) {
        # No anchor: from the newest record onward, the newest itself included
        # (it may be the detection that triggered this run). Not a gap.
        $newest = Get-OneRecord $ch '*'
        if (-not $newest) { $script:ReadComplete = $true; return $paths }   # empty
        $t = Get-RecordTime $newest
        $read = Read-From $ch ([long]$newest.RecordId)
        if ($read.ok -and $read.records.Count -and (Test-Mark $ch ([long]$newest.RecordId) $t)) {
            $paths += Complete-Read $ch $ids $read.records
            $script:ReadComplete = $read.records.Count -lt $MaxReadPerChannel
        }
        return $paths
    }
    $ar = [long]$a.record; $at = [string]$a.time
    # Before, during, after: the anchor is there, the records continue from it,
    # the anchor is still there. In slices, each committed (posts durable, then
    # anchor) before the next, so a run killed at the task limit keeps its progress.
    $sliced = $false
    while (Test-Mark $ch $ar $at) {
        $read = Read-From $ch ($ar + 1)
        if (-not ($read.ok -and (Test-Mark $ch $ar $at))) { break }
        $paths += Complete-Read $ch $ids $read.records
        $sliced = $true
        if ($read.records.Count -lt $MaxReadPerChannel) { $script:ReadComplete = $true; return $paths }   # read to the end
        if ($Clock.Elapsed -gt $RunBudget) { return $paths }                                              # deferred
        $ar = [long]$script:Anchors[$ch].record; $at = [string]$script:Anchors[$ch].time
    }
    if ($sliced) { return $paths }   # continuity broke after progress: recover from the new anchor next run
    # Continuity failed: cleared, wrapped past the anchor, or renumbered.
    $oldest = Get-OneRecord $ch '*' -Oldest
    $newest = Get-OneRecord $ch '*'
    if (-not ($oldest -and [long]$oldest.RecordId -eq $ar + 1)) {
        $g = New-GapEvent 1 @(@('channel', $ch), @('anchor record', [string]$ar), @('anchor time', $at),
            @('oldest', $(if ($oldest) { [string]$oldest.RecordId } else { '' })), @('newest', $(if ($newest) { [string]$newest.RecordId } else { '' })))
        $paths += Add-EventPost @($g)                    # durable before the anchor changes
        Clear-Count                                      # saved with the next anchor change
    }
    if (-not $oldest -or -not $newest) {
        # Truly empty only if both samples say so; if they disagree the log is
        # being refilled right now: keep the anchor and recover next run.
        if (-not $oldest -and -not $newest) { $script:Anchors.Remove($ch); Save-State; $script:ReadComplete = $true }   # verified empty
        else { Write-SenderLog "$ch : oldest/newest disagree during recovery; again next run" }
        return $paths
    }
    # Re-read from the sampled oldest, inclusive: it must be the first record
    # read and still be there afterwards; otherwise try again next run.
    $or = [long]$oldest.RecordId; $ot = Get-RecordTime $oldest
    $read = Read-From $ch $or
    if ($read.ok -and $read.records.Count -and (Get-RecordTime $read.records[0]) -ceq $ot -and (Test-Mark $ch $or $ot)) {
        $paths += Complete-Read $ch $ids $read.records
        $script:ReadComplete = $read.records.Count -lt $MaxReadPerChannel
    } else { Write-SenderLog "$ch : log moved during recovery; again next run" }
    $paths
}

function Invoke-Capture([int]$waitSec) {
    $lock = Get-Lock (Join-Path $Root 'capture.lock') $waitSec
    if (-not $lock) { Write-SenderLog 'capture.lock held by another run; it captures'; return @() }
    $paths = @()
    try {
        Read-State
        foreach ($ch in $script:Cfg.channels.Keys) {
            if ($Clock.Elapsed -gt $RunBudget) { Write-SenderLog 'run budget spent; capture continues next run'; break }
            try {
                $paths += Invoke-CaptureChannel $ch @($script:Cfg.channels[$ch])
                if ($script:ReadComplete) {
                    # Read through to the end without a read error: the time
                    # kvakk compares with this channel's latest id 2 to call it
                    # readable again. Taken after the capture, so later than any
                    # id 2 an earlier pass sent. Kept in memory only once it is
                    # on disk, so a failed save can't publish it. The channel
                    # was read fine, so a failed save of this time alone is
                    # logged, not a read failure: no id 2, counts kept.
                    $had = $script:ReadTimes.Contains($ch); $prev = $script:ReadTimes[$ch]
                    $script:ReadTimes[$ch] = Get-UtcString (Get-Date)
                    try { Save-State }
                    catch {
                        if ($had) { $script:ReadTimes[$ch] = $prev } else { $script:ReadTimes.Remove($ch) }
                        Write-SenderLog "$ch : read time not saved: $($_.Exception.Message)"
                    }
                }
            } catch {
                # Every failed pass sends id 2, not only the first (contract
                # "Collection gaps"); the channel's read time stays as it was.
                Write-SenderLog "read $ch failed: $($_.Exception.Message)"
                $paths += Add-EventPost @(New-GapEvent 2 @(@('channel', $ch), @('error', $_.Exception.Message)))
                Clear-Count; Save-State
            }
        }
    } finally { $lock.Dispose() }
    $paths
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
function Get-DefenderState {
    $out = Join-Path $Root "defender-$PID.json"
    $cmd = @'
$ErrorActionPreference = 'Stop'
$ns = 'root/Microsoft/Windows/Defender'
$s = Get-CimInstance -Namespace $ns -ClassName MSFT_MpComputerStatus -OperationTimeoutSec 50
$t = @(Get-CimInstance -Namespace $ns -ClassName MSFT_MpThreat -OperationTimeoutSec 50)
# A missing value is an error, never a silent false that would read as
# protection off.
foreach ($n in 'RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IsTamperProtected', 'AntivirusSignatureLastUpdated') {
  if ($null -eq $s.$n) { throw "MSFT_MpComputerStatus.$n is missing" }
}
foreach ($x in $t) { if ($x.IsActive -isnot [bool]) { throw "MSFT_MpThreat.IsActive is missing on threat $($x.ThreatID)" } }
[ordered]@{ realtime = [bool]$s.RealTimeProtectionEnabled; behavior = [bool]$s.BehaviorMonitorEnabled
  tamper = [bool]$s.IsTamperProtected
  signatures = $s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture)
  threats = @($t | Where-Object IsActive).Count } | ConvertTo-Json -Compress
'@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    try {
        # Launch inside the try: a failed launch is a defender.error, not a lost heartbeat.
        $p = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile', '-NonInteractive', '-EncodedCommand', $enc `
            -RedirectStandardOutput $out -RedirectStandardError "$out.err" -NoNewWindow -PassThru
        if (-not $p.WaitForExit($CmdletTimeoutSec * 1000)) { $p.Kill($true); return [ordered]@{ error = "Defender state query timed out after $CmdletTimeoutSec s" } }
        if ($p.ExitCode -ne 0) { return [ordered]@{ error = ([IO.File]::ReadAllText("$out.err")).Trim() } }
        $d = Read-JsonText ([IO.File]::ReadAllText($out))
        if (-not ($d -is [Collections.IDictionary])) { return [ordered]@{ error = 'Defender state unreadable' } }
        $d
    } catch { [ordered]@{ error = $_.Exception.Message } }
    finally { Remove-Item -LiteralPath $out, "$out.err" -Force -ErrorAction SilentlyContinue }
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
        $si = [Diagnostics.ProcessStartInfo]::new($exe)
        foreach ($a in $arguments) { $si.ArgumentList.Add($a) }
        $si.UseShellExecute = $false
        $si.RedirectStandardOutput = $true
        $si.CreateNoWindow = $true
        $p = [Diagnostics.Process]::Start($si)
        $text = $p.StandardOutput.ReadToEndAsync()
        if (-not $p.WaitForExit($TailscaleTimeoutSec * 1000)) { $p.Kill($true); Write-SenderLog "$what timed out"; return $null }
        if ($p.ExitCode -ne 0) { Write-SenderLog "$what exited $($p.ExitCode)"; return $null }
        $text.GetAwaiter().GetResult()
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

# tailnet-host.json as @{ name; confirmed }, or $null when absent or unusable.
function Read-TailnetName {
    if (-not (Test-Path -LiteralPath $TailnetNameFile)) { return $null }
    try { $t = Read-JsonText ([IO.File]::ReadAllText($TailnetNameFile)) } catch { return $null }
    if (-not ($t -is [Collections.IDictionary]) -or -not ($t['name'] -is [string]) -or -not (Test-HostName $t['name'])) { return $null }
    @{ name = $t['name']; confirmed = ($t['confirmed'] -is [bool] -and $t['confirmed']) }
}

function Write-TailnetName([string]$name, [bool]$confirmed) {
    Write-Durable $TailnetNameFile (ConvertTo-Byte ([ordered]@{ name = $name; confirmed = $confirmed }))
}

# The host for this run when config.json gives none. A confirmed name is
# final. Otherwise the freshly derived candidate, kept for later runs, or the
# kept one when none can be derived now. Written under queue.lock and
# re-read there, so a confirmation another run made meanwhile wins.
function Resolve-TailnetName {
    $t = Read-TailnetName
    if ($t -and $t.confirmed) { $script:NameConfirmed = $true; return $t.name }
    $c = Get-TailnetCandidate
    if ($c) {
        $ql = Get-Lock (Join-Path $Root 'queue.lock') 30
        if (-not $ql) { throw 'queue.lock not available in 30 s' }
        try {
            $t = Read-TailnetName
            if ($t -and $t.confirmed) { $script:NameConfirmed = $true; return $t.name }
            if (-not $t -or -not (Test-Same $t.name $c)) { Write-TailnetName $c $false }
        } finally { $ql.Dispose() }
        return $c
    }
    if ($t) { Write-SenderLog "tailnet name not derived; using the kept candidate $($t.name)"; return $t.name }
    throw 'no tailnet name: tailscale status gives no usable name and none is kept'
}

# kvakk stored a post: the host that post carried is bound to this node, so
# it becomes the confirmed name, unless one is confirmed already.
function Confirm-TailnetName([byte[]]$bytes) {
    try {
        $h = (Read-JsonText $Utf8.GetString($bytes))['host']
        if (-not ($h -is [string]) -or -not (Test-HostName $h)) { return }
        $ql = Get-Lock (Join-Path $Root 'queue.lock') 30
        if (-not $ql) { return }
        try {
            $t = Read-TailnetName
            if (-not ($t -and $t.confirmed)) { Write-TailnetName $h $true; Write-SenderLog "tailnet name $h confirmed" }
        } finally { $ql.Dispose() }
        $script:NameConfirmed = $true
    } catch { Write-SenderLog "tailnet name not confirmed: $($_.Exception.Message)" }
}

function New-Heartbeat {
    $hb = New-Envelope
    $hb.queue = @(Get-ChildItem -LiteralPath $QueueDir -Filter *.json).Count
    $hb.rejected = @(Get-ChildItem -LiteralPath $RejectDir -Filter *.json).Count
    $rt = Get-ReadTime
    if ($rt) { $hb.read = $rt }
    $hb.defender = Get-DefenderState
    $ver = [ordered]@{ reporter = [ordered]@{ name = $ReporterName; version = $ReporterVersion } }
    $ts = Get-TailscaleVersion
    if ($ts) { $ver.tailscale = $ts }
    $hb.version = $ver
    $hb
}

# ---------------------------------------------------------------- main

try {
    $script:Cfg = Read-JsonText ([IO.File]::ReadAllText((Join-Path $Root 'config.json')))
    $script:Url = [string]$script:Cfg.url
    $script:HostName = [string]$script:Cfg.host
    if ($script:Cfg.Contains('run_budget_seconds')) {
        $b = $script:Cfg.run_budget_seconds
        if (-not ($b -is [long] -or $b -is [int]) -or $b -lt 1 -or $b -gt 240) { throw 'run_budget_seconds must be a whole number from 1 to 240' }
        $RunBudget = [TimeSpan]::FromSeconds($b)
    }
    $script:Tailnet = $false; $script:AutoName = $false; $script:NameConfirmed = $false
    if ($script:Cfg.Contains('tailnet')) {
        if (-not ($script:Cfg.tailnet -is [bool])) { throw 'tailnet must be true or false' }
        $script:Tailnet = $script:Cfg.tailnet
    }
    # CreateDirectory succeeds if the folder exists (parallel runs may create
    # it at the same moment) and fails on a file in the way.
    foreach ($d in $QueueDir, $RejectDir) { $null = [IO.Directory]::CreateDirectory($d) }
    if ($script:Tailnet) {
        if (-not $script:Url.StartsWith('http://', [StringComparison]::OrdinalIgnoreCase)) { throw 'with tailnet, url must be http://<kvakk tailnet address>:<port>/v1/' }
        if (-not $script:HostName) { $script:AutoName = $true; $script:HostName = Resolve-TailnetName }
    } else {
        $tp = Join-Path $Root 'token'
        $script:Token = if (Test-Path -LiteralPath $tp) { ([string](Get-Content -LiteralPath $tp -Raw)).Trim() } else { '' }
        if (-not $script:Token) { $NoSend = $true }
    }

    if ($Mode -eq 'periodic') {
        # Fresh heartbeat first, outside the queue and without any lock.
        $hb = New-Heartbeat
        $bytes = ConvertTo-Byte $hb
        $r = Send-Body 'heartbeat' $hb.id $bytes 0
        if ($r -eq 'rejected') { Write-Durable (Join-Path $RejectDir ('000000000000-heartbeat-{0}.json' -f $hb.id)) $bytes }
        elseif ($r -ne 'stored') { $null = Add-ToQueue 'heartbeat' $hb.id $bytes }
        $null = Invoke-Capture 30
        Invoke-Drain
    } else {
        # Event-triggered: capture, send this run's posts first, then the
        # queue oldest first (contract "Order on the wire", "Resending").
        $mine = @(Invoke-Capture 120)
        if ($mine.Count) { Invoke-Drain -Only $mine }
        Invoke-Drain
    }
} catch {
    Write-SenderLog "run failed: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    exit 1
}
