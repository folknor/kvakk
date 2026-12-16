#Requires -Version 7
<#
Stand-ins for the two Windows-only commands the sender calls, for its tests
on a host without them: Get-WinEvent (raw event XML) and Get-CimInstance
(Defender's MSFT_MpComputerStatus and MSFT_MpThreat). The tests put this
folder on PSModulePath, so the sender and its Defender child pwsh find these
by command autoload exactly where Windows has the real ones. Never deployed.

Driven by the folder in $env:KVAKK_STUB:
  scenario.json  read afresh on every call, so a test can change the log
                 between calls:
                 {"channels": {"<name>": {"records": [{"xml": "...",
                   "message": "..."}], "error": "<thrown on every query>"}},
                  "defender": {"status": {...}, "threats": [{...}],
                   "error": "...", "sleep": seconds},
                  "holds": [{"kind": "...", "nth": n}]}
  calls.log      one JSON line per call: pid, kind, log, xpath, class
  held-<kind>-<nth>-<pid>     written when a call stops at a hold
  release-<kind>-<nth>        the call goes on once this exists
Kinds: newest (*), oldest (* -Oldest), mark (EventRecordID=n), range
(EventRecordID >= n), toxml (an event's ToXml), cim (any CIM query).
A hold's nth counts calls of that kind in this process.
#>

$script:Counts = @{}

function Get-StubDir {
    if (-not $env:KVAKK_STUB) { throw 'KVAKK_STUB is not set' }
    $env:KVAKK_STUB
}

function Get-Scenario {
    (Get-Content -LiteralPath (Join-Path (Get-StubDir) 'scenario.json') -Raw) | ConvertFrom-Json -AsHashtable -DateKind String
}

# Log the call, then stop at a matching hold until the test releases it.
function Step([string]$kind, [hashtable]$info) {
    $n = 1 + [int]$script:Counts[$kind]
    $script:Counts[$kind] = $n
    $dir = Get-StubDir
    $line = [ordered]@{ pid = $PID; kind = $kind; nth = $n }
    foreach ($k in $info.Keys) { $line[$k] = $info[$k] }
    [IO.File]::AppendAllText((Join-Path $dir 'calls.log'), (($line | ConvertTo-Json -Compress) + "`n"))
    foreach ($h in @((Get-Scenario)['holds'])) {
        if ($h -and $h['kind'] -ceq $kind -and [int]$h['nth'] -eq $n) {
            [IO.File]::WriteAllText((Join-Path $dir "held-$kind-$n-$PID"), '')
            while (-not (Test-Path -LiteralPath (Join-Path $dir "release-$kind-$n"))) { Start-Sleep -Milliseconds 20 }
        }
    }
}

function New-StubEvent([string]$xml, $message) {
    $doc = [xml]$xml
    $sys = $doc.Event.System
    $o = [pscustomobject]@{
        Id       = [int]$sys.EventID
        RecordId = [long]$sys.EventRecordID
        Xml      = $xml
        Message  = $message
    }
    $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value { Step 'toxml' @{ record = $this.RecordId }; $this.Xml }
    $o | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value { $this.Message }
    $o
}

function Get-WinEvent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][string]$FilterXPath,
        [long]$MaxEvents = [long]::MaxValue,
        [switch]$Oldest
    )
    $kind = switch -Regex ($FilterXPath) {
        '^\*$' { if ($Oldest) { 'oldest' } else { 'newest' }; break }
        '^\*\[System\[EventRecordID=(\d+)\]\]$' { 'mark'; break }
        '^\*\[System\[EventRecordID >= (\d+)\]\]$' { 'range'; break }
        default { throw "stub: XPath not understood: $FilterXPath" }
    }
    $from = if ($kind -in 'mark', 'range') { [long]$Matches[1] } else { 0 }
    Step $kind @{ log = $LogName; xpath = $FilterXPath }
    $ch = (Get-Scenario)['channels'][$LogName]
    if ($null -eq $ch) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [Exception]::new("There is not an event log on the localhost computer that matches `"$LogName`"."),
            'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $LogName))
    }
    if ($ch['error']) { throw [Exception]::new($ch['error']) }
    $all = @(foreach ($r in @($ch['records'])) { if ($r) { New-StubEvent $r['xml'] $r['message'] } })
    $hits = switch ($kind) {
        'newest' { @($all | Sort-Object RecordId -Descending) }
        'oldest' { @($all | Sort-Object RecordId) }
        'mark' { @($all | Where-Object RecordId -EQ $from) }
        'range' { @($all | Where-Object RecordId -GE $from | Sort-Object RecordId -Descending:(-not $Oldest)) }
    }
    $hits = @($hits | Select-Object -First $MaxEvents)
    if (-not $hits.Count) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [Exception]::new('No events were found that match the specified selection criteria.'),
            'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $null))
    }
    $hits
}

function Get-CimInstance {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$ClassName,
        [int]$OperationTimeoutSec
    )
    Step 'cim' @{ namespace = $Namespace; class = $ClassName; timeout = $OperationTimeoutSec }
    $d = (Get-Scenario)['defender']
    if ($d['sleep']) { Start-Sleep -Seconds $d['sleep'] }
    if ($d['error']) { throw [Exception]::new($d['error']) }
    if ($Namespace -cne 'root/Microsoft/Windows/Defender') { throw "stub: namespace $Namespace" }
    # CIM-shaped: the property names and types of the real classes, a
    # DateTime for the signature time.
    $shape = {
        param($h)
        $o = [ordered]@{}
        foreach ($k in $h.Keys) {
            $v = $h[$k]
            if ($k -ceq 'AntivirusSignatureLastUpdated' -and $v -is [string]) {
                $v = [datetime]::Parse($v, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')
            }
            $o[$k] = $v
        }
        [pscustomobject]$o
    }
    switch -CaseSensitive ($ClassName) {
        'MSFT_MpComputerStatus' { & $shape $d['status'] }
        'MSFT_MpThreat' { foreach ($t in @($d['threats'])) { if ($t) { & $shape $t } } }
        default { throw "stub: class $ClassName" }
    }
}

Export-ModuleMember -Function Get-WinEvent, Get-CimInstance
