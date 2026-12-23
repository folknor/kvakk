#Requires -Version 7
<#
The Windows reporter's PowerShell kept to the oldest accepted PowerShell
line. A static check, run by brokkr check as the windows-compat script
check under whichever accepted pwsh is installed.

The gate runs the reporter's tests on a release of any line
powershell-lines.psd1 accepts, while the servers run the oldest of them, so
a pass on a newer line does not by itself show that the code works on the
servers. This check covers what can be seen in the source. It parses
every .ps1 and .psm1 under reporters/windows: the sender, the stand-in
module, the test harness's scripts and this one. It fails on any use of
a construct that powershell-lines.psd1 lists as new or changed in a line
newer than the oldest accepted one. First it checks that every listed
entry flags its own Example, so a mistyped entry fails instead of passing
everything.

What it cannot see, left to review and to the Windows acceptance run:
- .NET APIs. Each line runs on its own .NET (7.6 on .NET 10, 7.7 on
  .NET 11). A type, member or overload that only the newer runtime has
  passes the tests there and fails on the servers. Only the few members
  the list names are checked.
- Behaviour that differs only at run time: values, formatting, error text,
  anything not tied to a construct in the list.
- Syntax newer than the oldest line: the installed pwsh does the parsing.
- Indirect use: aliases (PSScriptAnalyzer's alias rule refuses them in these
  files), parameter aliases, splatted or computed parameters, and commands,
  members or variables named by a string (& $cmd, $x.$name, Get-Variable).
- Anything nobody has listed: the list is as complete as the release notes
  it was written from.
- Windows-only paths, which no line runs here.

Prints "compat:" notes, then "windows compat ok" as its last line when
nothing was found.
#>
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Repo = Split-Path -Parent (Split-Path -Parent $Root)
$Data = Import-PowerShellDataFile -LiteralPath (Join-Path $Root 'powershell-lines.psd1')

$Accepted = @($Data.Accepted)
if (-not $Accepted.Count) { throw 'powershell-lines.psd1: Accepted lists no line' }
foreach ($l in $Accepted) {
    if ($l -cnotmatch '\A[0-9]+\.[0-9]+\z') { throw "powershell-lines.psd1: '$l' is not a line such as 7.6" }
}
$Oldest = @($Accepted | Sort-Object { [version]$_ })[0]

# Is $Written (a parameter as written, perhaps abbreviated) one of $Names?
function Test-ParameterName([string]$Written, [string[]]$Names) {
    if (-not $Written) { return $false }
    foreach ($n in $Names) { if ($n.StartsWith($Written, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    $false
}

function Test-TypeName([string]$FullName, [string[]]$Names) {
    foreach ($n in $Names) {
        if ($FullName -match "(?:\A|[.\[,])$([regex]::Escape($n))(?:\z|[\],])") { return $true }
    }
    $false
}

# Does $Command, a use of a command $Entry names, have the parameters it asks for?
function Test-CommandUse([Management.Automation.Language.CommandAst]$Command, [hashtable]$Entry) {
    $params = @($Command.CommandElements | Where-Object { $_ -is [Management.Automation.Language.CommandParameterAst] })
    if ($Entry.Explicit) { $params = @($params | Where-Object { $null -ne $_.Argument }) }
    if ($Entry.Contains('AllOf')) {
        foreach ($n in $Entry.AllOf) {
            if (-not @($params | Where-Object { Test-ParameterName $_.ParameterName @($n) }).Count) { return $false }
        }
        return $true
    }
    if ($Entry.Contains('Parameter')) {
        return @($params | Where-Object { Test-ParameterName $_.ParameterName @($Entry.Parameter) }).Count -gt 0
    }
    if ($Entry.Explicit) { return $params.Count -gt 0 }
    $true
}

# Every node of $Ast that an entry could name, by kind and then by name, case
# ignored. One walk of the tree serves all entries: a walk calls back into
# script for every node, so a walk per entry would dominate this check.
function Get-Uses([Management.Automation.Language.Ast]$Ast) {
    $uses = @{ Command = @{}; Member = @{}; Variable = @{}; Type = @{} }
    $nodes = $Ast.FindAll({
            param($n)
            $n -is [Management.Automation.Language.CommandAst] -or
            $n -is [Management.Automation.Language.MemberExpressionAst] -or
            $n -is [Management.Automation.Language.VariableExpressionAst] -or
            $n -is [Management.Automation.Language.TypeExpressionAst] -or
            $n -is [Management.Automation.Language.TypeConstraintAst]
        }, $true)
    foreach ($n in $nodes) {
        $name = $null
        if ($n -is [Management.Automation.Language.CommandAst]) {
            $kind = 'Command'
            $name = $n.GetCommandName()
            if ($name) { $name = $name.Substring($name.LastIndexOf('\') + 1) }    # Module\Name
        } elseif ($n -is [Management.Automation.Language.MemberExpressionAst]) {
            $kind = 'Member'
            if ($n.Member -is [Management.Automation.Language.StringConstantExpressionAst]) { $name = $n.Member.Value }
        } elseif ($n -is [Management.Automation.Language.VariableExpressionAst]) {
            $kind = 'Variable'
            $name = $n.VariablePath.UserPath
            $name = $name.Substring($name.LastIndexOf(':') + 1)
        } else {
            $kind = 'Type'
            $name = $n.TypeName.FullName
        }
        if (-not $name) { continue }    # named only at run time
        $byName = $uses[$kind]
        if (-not $byName.Contains($name)) { $byName[$name] = [Collections.Generic.List[object]]::new() }
        $byName[$name].Add($n)
    }
    $uses
}

# The nodes among $Uses (from Get-Uses) that use what $Entry names.
function Find-Use([hashtable]$Uses, [hashtable]$Entry) {
    if ($Entry.Contains('Type')) {
        foreach ($t in $Uses['Type'].GetEnumerator()) {
            if (Test-TypeName $t.Key @($Entry.Type)) { foreach ($n in $t.Value) { $n } }
        }
        return
    }
    foreach ($kind in 'Command', 'Member', 'Variable') {
        foreach ($name in $Entry[$kind]) {
            foreach ($n in $Uses[$kind][$name]) {
                if ($kind -ne 'Command' -or (Test-CommandUse $n $Entry)) { $n }
            }
        }
    }
}

# Every entry well formed, and flagging its own Example.
$Kinds = @('Command', 'Member', 'Variable', 'Type')
$Keys = $Kinds + @('Since', 'Why', 'Example', 'Parameter', 'AllOf', 'Explicit')
$Entries = @($Data.Differences)
for ($i = 0; $i -lt $Entries.Count; $i++) {
    $e = $Entries[$i]
    $at = "powershell-lines.psd1 difference $($i + 1)"
    foreach ($k in $e.Keys) { if ($k -cnotin $Keys) { throw "${at}: unknown key $k" } }
    if (@($Kinds | Where-Object { $e.Contains($_) }).Count -ne 1) { throw "${at}: needs exactly one of $($Kinds -join ', ')" }
    foreach ($k in 'Since', 'Why', 'Example') { if (-not $e[$k]) { throw "${at}: $k is missing" } }
    if ($e.Since -cnotmatch '\A[0-9]+\.[0-9]+\z') { throw "${at}: Since '$($e.Since)' is not a line such as 7.7" }
    if (-not $e.Contains('Command') -and ($e.Contains('Parameter') -or $e.Contains('AllOf') -or $e.Contains('Explicit'))) {
        throw "${at}: Parameter, AllOf and Explicit go with Command"
    }
    if ($e.Contains('Parameter') -and $e.Contains('AllOf')) { throw "${at}: Parameter and AllOf exclude each other" }
    $errs = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($e.Example, [ref]$null, [ref]$errs)
    if ($errs) { throw "${at}: its Example does not parse: $($errs[0].Message)" }
    if (-not @(Find-Use (Get-Uses $ast) $e).Count) { throw "${at}: its Example is not flagged, so the entry matches nothing" }
}

$Active = @($Entries | Where-Object { [version]$_.Since -gt [version]$Oldest })
$Files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -Include *.ps1, *.psm1)
foreach ($must in 'kvakk-sender.ps1', 'KvakkStub.psm1', 'preflight.ps1', 'subscription.ps1', 'compat.ps1') {
    if ($must -notin $Files.Name) { throw "$must not found under $Root" }
}

$bad = 0
foreach ($f in $Files) {
    $rel = [IO.Path]::GetRelativePath($Repo, $f.FullName)
    $errs = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    foreach ($x in $errs) { "${rel}:$($x.Extent.StartLineNumber): does not parse: $($x.Message)"; $bad++ }
    $uses = Get-Uses $ast
    foreach ($e in $Active) {
        foreach ($hit in @(Find-Use $uses $e)) {
            "${rel}:$($hit.Extent.StartLineNumber): differs from PowerShell $Oldest, the oldest accepted line: $($e.Why)"
            $bad++
        }
    }
}

"compat: oldest accepted line $Oldest; $($Active.Count) of $($Entries.Count) listed differences apply, checked in $($Files.Count) files"
$inert = $Entries.Count - $Active.Count
if ($inert) { "compat: $inert listed difference(s) arrived by $Oldest and no longer apply; they can go from powershell-lines.psd1" }
if ($bad) { exit 1 }
'windows compat ok'
