#Requires -Version 7
<#
subscription.xml's queries evaluated by .NET's XPath, for the Subscription
case in test_kvakk_sender.py. $env:KVAKK_CASES names a JSON array of event
XML, each with its namespace removed. For each event in order this prints
"true" when a Select of the query for the event's channel selects it, and
"false" otherwise.
#>
$ErrorActionPreference = 'Stop'
$q = [xml][IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'subscription.xml'))
$cases = [IO.File]::ReadAllText($env:KVAKK_CASES) | ConvertFrom-Json
foreach ($c in $cases) {
    $doc = [xml]$c
    $ch = $doc.Event.System.Channel
    $hit = $false
    foreach ($s in $q.QueryList.Query.Select) {
        if ($s.Path -ceq $ch -and $doc.SelectSingleNode('/' + $s.InnerText.Substring(1).Insert(0, 'Event'))) { $hit = $true }
    }
    [Console]::Out.WriteLine($hit.ToString().ToLowerInvariant())
}
