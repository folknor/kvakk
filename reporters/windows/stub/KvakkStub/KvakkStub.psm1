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
                  "holds": [{"kind": "...", "nth": n}], "boot": "<time>"};
                 without a "boot" none is known (Get-StubBootTime, which stands
                 in for a .NET call)
                 A record's number and event ID are found in its XML, or given
                 beside it as "record" and "id" where the XML has none to
                 find; "xml16", the XML as hex of UTF-16LE, stands in for
                 "xml" where that cannot be JSON. A record can fail in the
                 ways Windows' can: "fetch_error" (a read breaks at it),
                 "system_error": true (it has no number and event ID to
                 read), "render_error" (ToXml throws) and "message_error"
                 (its message cannot be formatted, which Get-WinEvent, and
                 only it, reports as an error of the read). A channel with
                 "no_metadata": true gives nulls for its metadata.
                 The records are in the log's order, as listed.
                 "goes_stale": true on a record: results go stale at it;
                 "stale": {"<kind>": [nth, ...]} on a channel: those calls of
                 that kind (below) go stale before their first record, all of
                 them with true
  calls.log      one JSON line per call: pid, kind, log, xpath, class
  held-<kind>-<nth>-<pid>     written when a call stops at a hold
  release-<kind>-<nth>        the call goes on once this exists
Kinds: newest (*), oldest (* -Oldest), mark (EventRecordID=n), range
(EventRecordID >= n), find (one record by its source and number bounds,
EventRecordID > n), extent (the log's metadata, asked for with
Get-StubLogInformation, which stands in for a .NET call), toxml (an
event's ToXml), cim (any CIM query).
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

# Log the call, then stop at a matching hold until the test releases it. Its
# number among those of its kind is left in $script:Nth.
function Step([string]$kind, [hashtable]$info) {
    $n = 1 + [int]$script:Counts[$kind]
    $script:Counts[$kind] = $script:Nth = $n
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

# What .NET throws when a query's results go stale: its message and its code.
function New-StaleError {
    $x = [Exception]::new('The query result is stale / invalid and must be recreated.')
    $x.HResult = 0x80073AA3
    $x
}

# A record of the scenario: its place in the log (Number), the event a fetch
# gives, and the errors of fetching it and of formatting its message.
function New-StubRecord([Collections.IDictionary]$r) {
    $xml = if ($r['xml16']) { [Text.Encoding]::Unicode.GetString([Convert]::FromHexString($r['xml16'])) } else { [string]$r['xml'] }
    # Without a parse, as Windows needs none.
    $number = if ($null -ne $r['record']) { [long]$r['record'] } else { [long][regex]::Match($xml, '<EventRecordID>\s*(\d+)').Groups[1].Value }
    $id = if ($null -ne $r['id']) { [int]$r['id'] } else { [int][regex]::Match($xml, '<EventID>\s*(\d+)').Groups[1].Value }
    $provider = [regex]::Match($xml, '<Provider Name="([^"]*)"').Groups[1].Value
    $readable = -not $r['system_error']
    $o = [pscustomobject]@{
        Id           = $(if ($readable) { $id })
        RecordId     = $(if ($readable) { $number })
        Xml          = $xml
        Message      = $r['message']
        RenderError  = $r['render_error']
        MessageError = $r['message_error']
    }
    $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
        Step 'toxml' @{ record = $this.RecordId }
        if ($this.RenderError) { throw [Exception]::new($this.RenderError) }
        $this.Xml
    }
    $o | Add-Member -MemberType ScriptMethod -Name FormatDescription -Value {
        if ($this.MessageError) { throw [Exception]::new($this.MessageError) }
        $this.Message
    }
    [pscustomobject]@{ Number = $number; Id = $id; Provider = $provider; Event = $o; FetchError = $(if ($r['goes_stale']) { New-StaleError } elseif ($r['fetch_error']) { [Exception]::new($r['fetch_error']) }); MessageError = $r['message_error'] }
}

# The log's metadata, as .NET's EventLogInformation has it on Windows. Its oldest
# number is no EventRecordID there either: Windows gave 1 for a log whose
# records were numbered from 5755.
function Get-StubLogInformation {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LogName)
    Step 'extent' @{ log = $LogName }
    $ch = (Get-Scenario)['channels'][$LogName]
    if ($null -eq $ch) { throw "stub: no log $LogName" }
    if ($ch['error']) { throw [Exception]::new($ch['error']) }
    if ($ch['no_metadata']) { return [pscustomobject]@{ RecordCount = $null; OldestRecordNumber = $null } }
    [pscustomobject]@{ RecordCount = @($ch['records'] | Where-Object { $_ }).Count; OldestRecordNumber = 1 }
}

# The host's last boot, if the scenario has one.
function Get-StubBootTime {
    $boot = (Get-Scenario)['boot']
    if ($boot) { ([datetime]::Parse($boot, [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture) }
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
        '^\*\[System\[(?:Provider\[@Name=''([^'']+)''\] and EventID=(\d+) and )?EventRecordID > (\d+)(?: and EventRecordID < (\d+))?\]\]$' { 'find'; break }
        default { throw "stub: XPath not understood: $FilterXPath" }
    }
    $from = if ($kind -in 'mark', 'range') { [long]$Matches[1] } else { 0 }
    $find = if ($kind -eq 'find') { $Matches.Clone() }
    Step $kind @{ log = $LogName; xpath = $FilterXPath }
    $ch = (Get-Scenario)['channels'][$LogName]
    if ($null -eq $ch) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [Exception]::new("There is not an event log on the localhost computer that matches `"$LogName`"."),
            'NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $LogName))
    }
    if ($ch['error']) { throw [Exception]::new($ch['error']) }
    $stale = if ($ch['stale']) { $ch['stale'][$kind] }
    if ($stale -eq $true -and $stale -is [bool] -or $script:Nth -in @($stale)) { throw (New-StaleError) }
    $all = @(foreach ($r in @($ch['records'])) { if ($r) { New-StubRecord $r } })
    $hits = switch ($kind) {
        'newest' { @($all | Select-Object -Last 1) }
        'oldest' { $all }
        'mark' { @($all | Where-Object Number -EQ $from) }
        'range' { @($all | Where-Object Number -GE $from) }
        'find' {
            $fits = @($all | Where-Object {
                    (-not $find[1] -or ($_.Provider -ceq $find[1] -and $_.Id -eq [int]$find[2])) -and
                    $_.Number -gt [long]$find[3] -and (-not $find[4] -or $_.Number -lt [long]$find[4]) })
            if ($Oldest) { $fits } else { @($fits | Select-Object -Last 1) }
        }
    }
    $hits = @($hits | Select-Object -First $MaxEvents)
    if (-not $hits.Count) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
            [Exception]::new('No events were found that match the specified selection criteria.'),
            'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $null))
    }
    # As the real one: an error of one record is not terminating by itself,
    # and the records before it are already out.
    foreach ($h in $hits) {
        foreach ($e in $h.FetchError, $(if ($h.MessageError) { [Exception]::new($h.MessageError) })) {
            if ($e) { $PSCmdlet.WriteError([Management.Automation.ErrorRecord]::new($e, $e.Message, 'NotSpecified', $null)) }
        }
        if (-not $h.FetchError) { $h.Event }
    }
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
        'MSFT_MpComputerStatus' { foreach ($s in @($d['status'])) { & $shape $s } }
        'MSFT_MpThreat' { foreach ($t in @($d['threats'])) { if ($t) { & $shape $t } } }
        default { throw "stub: class $ClassName" }
    }
}

Export-ModuleMember -Function Get-WinEvent, Get-StubLogInformation, Get-StubBootTime, Get-CimInstance
