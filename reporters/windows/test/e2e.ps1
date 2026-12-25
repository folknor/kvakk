#Requires -Version 7
<#
The end-to-end run of the compiled sender on Windows, as Administrator on a
CI runner (.github/workflows/windows.yml). It installs the executable as the
operator's tooling does, in a versioned folder under Program Files, with the
state folder under ProgramData, and runs it as SYSTEM from two scheduled
tasks against the host's real Application channel and Defender, posting to
e2e_receiver.py. It checks that:
- a periodic run's heartbeat names the host and this sender's version, has
  nothing queued or rejected, and carries Defender's state or its error;
- the first capture, with no anchor, posts an event written just before it
  though another record follows it;
- an event written to Application after that (eventcreate, ID 999) reaches
  the receiver from the next event run, with its fields and its message;
- the next heartbeat carries the Application channel's read time;
- sender.log records no failed run.
Prints "e2e ok" as its last line when all of that holds. The receiver's
posts, sender.log and state.json are copied to -LogDirectory either way.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$LogDirectory
)
$ErrorActionPreference = 'Stop'

$Repo = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))
$Version = (Select-String -LiteralPath (Join-Path $Repo 'sender/Cargo.toml') -Pattern '^version = "([0-9.]+)"$').Matches[0].Groups[1].Value
$State = Join-Path $env:ProgramData 'kvakk'
$Received = Join-Path $LogDirectory 'received'
$HostName = 'e2e-01'
$TaskLimit = [TimeSpan]::FromMinutes(5)
# A run here takes seconds; waiting the task's whole limit only delays the
# report.
$WaitLimit = [TimeSpan]::FromMinutes(2)

# A run's end is Task Scheduler's own record of it, event 201 (action
# completed, with the exit code) in its Operational log: LastRunTime was
# seen not to change for a second run, even seconds apart.
$TaskLog = 'Microsoft-Windows-TaskScheduler/Operational'

function Invoke-Task([string]$mode) {
    $name = "kvakk-e2e-$mode"
    $since = Get-Date
    Start-ScheduledTask -TaskName $name
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        Start-Sleep -Milliseconds 500
        $done = @(Get-WinEvent -FilterHashtable @{ LogName = $TaskLog; Id = 201; StartTime = $since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Properties[0].Value -ceq "\$name" })
        if ($done) { break }
        if ($sw.Elapsed -gt $WaitLimit) {
            $alive = @(Get-Process -Name 'kvakk-sender' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id) since $($_.StartTime.ToString('o'))" })
            throw "$name did not finish in $WaitLimit; state $((Get-ScheduledTask -TaskName $name).State), processes: $($alive -join ', ')"
        }
    }
    $code = $done[0].Properties[3].Value
    if ($code -ne 0) { throw "$name exited $code" }
    "ran $mode in $([int]$sw.Elapsed.TotalSeconds) s"
}

# An event in the Application channel.
function Write-Marker([int]$id, [string]$text) {
    & "$env:SystemRoot\System32\eventcreate.exe" /L APPLICATION /T ERROR /SO kvakk-e2e /ID $id /D $text | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "eventcreate exited $LASTEXITCODE" }
}

function Get-Post([string]$endpoint) {
    @(Get-ChildItem -LiteralPath $Received -Filter "*-$endpoint.json" | Sort-Object Name |
        ForEach-Object { [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json -AsHashtable -DateKind String })
}

$null = New-Item -ItemType Directory -Force -Path $LogDirectory, $Received, $State
& "$env:SystemRoot\System32\wevtutil.exe" set-log $TaskLog /enabled:true
if ($LASTEXITCODE -ne 0) { throw "wevtutil exited $LASTEXITCODE" }
$receiver = $null
try {
    $receiver = Start-Process -FilePath 'python' -ArgumentList (Join-Path $PSScriptRoot 'e2e_receiver.py'), $Received -PassThru -NoNewWindow
    $portFile = Join-Path $Received 'port'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $portFile)) {
        if ($sw.Elapsed.TotalSeconds -gt 30) { throw 'the receiver did not start' }
        Start-Sleep -Milliseconds 200
    }
    $port = [IO.File]::ReadAllText($portFile).Trim()

    # Installed as the operator installs it: a versioned folder, the state
    # folder as working directory, both tasks as SYSTEM.
    $bin = Join-Path $env:ProgramFiles "kvakk\$Version"
    $null = New-Item -ItemType Directory -Force -Path $bin
    $exePath = Join-Path $bin 'kvakk-sender.exe'
    Copy-Item -LiteralPath $Exe -Destination $exePath -Force
    $config = [ordered]@{ url = "http://127.0.0.1:$port/v1/"; host = $HostName; channels = [ordered]@{ Application = @(999) } }
    Set-Content -LiteralPath (Join-Path $State 'config.json') -Value ($config | ConvertTo-Json -Depth 4)
    Set-Content -LiteralPath (Join-Path $State 'token') -Value ('cd' * 32) -NoNewline
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances Parallel -ExecutionTimeLimit $TaskLimit
    foreach ($mode in 'periodic', 'events') {
        $action = New-ScheduledTaskAction -Execute $exePath -Argument $mode -WorkingDirectory $State
        $null = Register-ScheduledTask -TaskName "kvakk-e2e-$mode" -Action $action -Principal $principal -Settings $settings -Force
    }

    $before = [guid]::NewGuid().ToString()
    Write-Marker 999 "kvakk e2e $before"
    Write-Marker 998 'kvakk e2e, not selected'
    Invoke-Task 'periodic'
    $hb = @(Get-Post 'heartbeat')
    if ($hb.Count -ne 1) { throw "expected one heartbeat, got $($hb.Count)" }
    $first = $hb[0]
    if ($first['host'] -cne $HostName -or $first['sender'] -cne "kvakk-sender $Version") { throw "heartbeat envelope: $($first['host']) $($first['sender'])" }
    if ($first['version']['reporter']['version'] -cne $Version) { throw 'heartbeat version' }
    if ($first['queue'] -ne 0 -or $first['rejected'] -ne 0) { throw "queue $($first['queue']), rejected $($first['rejected'])" }
    $defender = $first['defender']
    if (-not ($defender.Contains('error') -or ($defender.Contains('realtime') -and $defender.Contains('signatures')))) { throw 'defender is neither state nor error' }
    "defender: $($defender | ConvertTo-Json -Compress)"

    Invoke-Task 'events'
    $saved = [IO.File]::ReadAllText((Join-Path $State 'state.json')) | ConvertFrom-Json -AsHashtable -DateKind String
    if (-not $saved['anchors'].Contains('Application')) { throw 'no Application anchor after the first captures' }
    $early = @(Get-Post 'events' | ForEach-Object { $_['events'] } | Where-Object { $_['provider'] -ceq 'kvakk-e2e' })
    if ($early.Count -ne 1) { throw "expected the one event written before the first capture, got $($early.Count)" }
    if (-not @($early[0]['fields'] | Where-Object { $_[1].Contains($before) })) { throw 'the first event lacks its marker' }

    $marker = [guid]::NewGuid().ToString()
    Write-Marker 999 "kvakk e2e $marker"
    Invoke-Task 'events'
    $events = @(Get-Post 'events' | ForEach-Object { $_['events'] })
    $mine = @($events | Where-Object { $_['id'] -eq 999 -and $_['provider'] -ceq 'kvakk-e2e' -and $_['record'] -ne $early[0]['record'] })
    if ($mine.Count -ne 1) { throw "expected the one event written, got $($mine.Count) of $($events.Count)" }
    $e = $mine[0]
    if ($e['channel'] -cne 'Application') { throw "channel $($e['channel'])" }
    if (-not @($e['fields'] | Where-Object { $_[1].Contains($marker) })) { throw 'the event fields lack the marker' }
    if (-not ($e['message'] -and $e['message'].Contains($marker))) { throw "message: $($e['message'])" }
    "event $($e['record']) at $($e['time'])"

    Invoke-Task 'periodic'
    $last = @(Get-Post 'heartbeat')[-1]
    if (-not ($last.Contains('read') -and $last['read'].Contains('Application'))) { throw 'the heartbeat has no Application read time' }
    "read $($last['read']['Application'])"

    $log = [IO.File]::ReadAllText((Join-Path $State 'sender.log'))
    if ($log.Contains('run failed')) { throw 'sender.log records a failed run' }
    'e2e ok'
} finally {
    foreach ($f in 'sender.log', 'state.json') {
        $p = Join-Path $State $f
        if (Test-Path -LiteralPath $p) { Copy-Item -LiteralPath $p -Destination $LogDirectory }
    }
    if ($receiver) { Stop-Process -Id $receiver.Id -Force -ErrorAction SilentlyContinue }
    foreach ($mode in 'periodic', 'events') {
        Unregister-ScheduledTask -TaskName "kvakk-e2e-$mode" -Confirm:$false -ErrorAction SilentlyContinue
    }
}
