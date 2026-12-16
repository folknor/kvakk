#Requires -Version 7
<#
The preflight of the Windows reporter tests, run by test_kvakk_sender.py
before any case. It checks that:
- this pwsh is a release (no preview) of a line powershell-lines.psd1
  accepts;
- PSScriptAnalyzer is exactly the version in $env:KVAKK_ANALYZER;
- every PowerShell file under reporters/windows parses and passes the
  analyzer with PSScriptAnalyzerSettings.psd1.
Prints "preflight ok <pwsh> <analyzer> <files>" as its last line when all of
that holds; anything else fails the gate.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lines = @((Import-PowerShellDataFile -LiteralPath (Join-Path $root 'powershell-lines.psd1')).Accepted)
$v = $PSVersionTable.PSVersion
if ($v.PreReleaseLabel -or "$($v.Major).$($v.Minor)" -notin $lines) {
    throw "pwsh is $v, the gate needs a release of PowerShell $($lines -join ' or ') (reporters/windows/powershell-lines.psd1)"
}
Import-Module PSScriptAnalyzer -RequiredVersion $env:KVAKK_ANALYZER
$a = (Get-Module PSScriptAnalyzer).Version.ToString()
if ($a -cne $env:KVAKK_ANALYZER) { throw "PSScriptAnalyzer is $a, the gate needs exactly $($env:KVAKK_ANALYZER)" }
$files = @(Get-ChildItem -LiteralPath $root -Recurse -File -Include *.ps1, *.psm1, *.psd1)
if ($files.Count -lt 4) { throw "only $($files.Count) PowerShell files found" }
$bad = 0
foreach ($f in $files) {
    $errs = $null; $null = [Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    foreach ($e in $errs) { "parse: $($f.Name):$($e.Extent.StartLineNumber): $($e.Message)"; $bad++ }
}
$found = @(Invoke-ScriptAnalyzer -Path $root -Recurse -Settings (Join-Path $root 'PSScriptAnalyzerSettings.psd1'))
foreach ($x in $found) { "analyzer: $($x.ScriptName):$($x.Line): $($x.RuleName): $($x.Message)"; $bad++ }
if ($bad) { exit 1 }
"preflight ok $v $a $($files.Count)"
