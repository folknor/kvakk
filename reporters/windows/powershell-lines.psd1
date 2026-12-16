# The PowerShell lines the Windows reporter's gate accepts, and what differs
# between them. Read by test/preflight.ps1 (the version check) and
# test/compat.ps1 (the static check, the windows-compat script check).
#
# Accepted: the lines whose releases the gate runs on, any patch release,
# never a preview. The servers run the oldest line still listed, so that is
# the line the code must keep to. When Microsoft ships a new line, add it
# here and list below what it adds or changes. When the servers no longer
# run the oldest line, drop it: its entries stop applying, and compat.ps1
# names those that can go.
#
# Differences: constructs a line adds, or reads differently, compared with
# the line before it. An entry applies while its Since line is newer than
# the oldest accepted line, and compat.ps1 then fails on any use of it in
# the reporter's PowerShell. Each entry names one of:
#   Command    cmdlet names: any use, or only with
#     Parameter  any of these parameters (a unique prefix counts too)
#     AllOf      all of these parameters together
#     Explicit   $true: a parameter given an explicit -Name:value
#   Member     property or method names, on any object
#   Variable   variable names, in any scope
#   Type       type names, however qualified
# with Since (the line it arrived in), Why (what differs, with the
# PowerShell pull request) and Example (code the entry must flag; compat.ps1
# checks that it does). The entries were written from the 7.7 release notes
# and checked against the 7.6 servicing changelog: only what 7.6 never got.
@{
    Accepted    = @('7.6', '7.7')

    Differences = @(
        @{
            Since   = '7.7'
            Command = 'New-TemporaryDirectory'
            Why     = 'the cmdlet is new in 7.7 (PowerShell/PowerShell#27549)'
            Example = 'New-TemporaryDirectory'
        },
        @{
            Since     = '7.7'
            Command   = 'Join-Path'
            Parameter = 'Extension'
            Why       = 'Join-Path -Extension is new in 7.7 (PowerShell/PowerShell#26482)'
            Example   = 'Join-Path -Path a -ChildPath b -Extension .txt'
        },
        @{
            Since     = '7.7'
            Command   = @('Format-Table', 'Format-List', 'Format-Custom', 'Format-Wide')
            Parameter = @('ExcludeProperty', 'Property')
            Why       = '-ExcludeProperty is new in 7.7 (PowerShell/PowerShell#26514), and 7.7 refuses an empty -Property (PowerShell/PowerShell#26552)'
            Example   = 'Get-Item -Path . | Format-Table -ExcludeProperty Mode'
        },
        @{
            Since     = '7.7'
            Command   = 'Test-Json'
            Parameter = @('FetchExternalReference', 'Schema', 'SchemaFile')
            Why       = '7.7 resolves a schema''s external references only with its new -FetchExternalReference, 7.6 always (PowerShell/PowerShell#28205)'
            Example   = 'Test-Json -Json $j -SchemaFile s.json'
        },
        @{
            Since   = '7.7'
            Member  = 'ToRegex'
            Why     = 'WildcardPattern.ToRegex is new in 7.7 (PowerShell/PowerShell#26515)'
            Example = '[WildcardPattern]::new("a*").ToRegex()'
        },
        @{
            Since   = '7.7'
            Member  = 'SubjectAlternativeName'
            Why     = 'the Signature object''s SubjectAlternativeName is new in 7.7 (PowerShell/PowerShell#26252)'
            Example = '(Get-AuthenticodeSignature -FilePath f).SubjectAlternativeName'
        },
        @{
            Since    = '7.7'
            Variable = 'PSApplicationOutputEncoding'
            Why      = '$PSApplicationOutputEncoding is new in 7.7; 7.6 ignores it (PowerShell/PowerShell#21219)'
            Example  = '$PSApplicationOutputEncoding = [Text.Encoding]::UTF8'
        },
        @{
            Since   = '7.7'
            Command = 'New-Guid'
            Why     = 'New-Guid returns version 7 GUIDs on 7.7 and version 4 on 7.6 (PowerShell/PowerShell#27033); [guid]::NewGuid() is version 4 on both'
            Example = 'New-Guid'
        },
        @{
            Since    = '7.7'
            Command  = @('Where-Object', 'Get-Random', 'Get-SecureRandom', 'Get-TimeZone', 'Get-Uptime',
                'New-PSSession', 'Split-Path', 'Test-Connection',
                'ConvertFrom-Csv', 'ConvertTo-Csv', 'Export-Csv', 'Import-Csv')
            Explicit = $true
            Why      = '7.7 reads an explicit -Switch:$false on this cmdlet as off where 7.6 acted on the switch (PowerShell/PowerShell#26485, #26457, #26460, #26463, #26141, #26469, #26474, #26479, #26719)'
            Example  = '$x | Where-Object -Not:$false Enabled'
        },
        @{
            Since   = '7.7'
            Command = 'Export-Csv'
            AllOf   = @('Append', 'NoHeader')
            Why     = '7.7 refuses -Append with -NoHeader, 7.6 takes them (PowerShell/PowerShell#26472)'
            Example = '$x | Export-Csv -Path f -Append -NoHeader'
        },
        @{
            Since   = '7.7'
            Command = 'Get-ChildItem'
            AllOf   = @('Name', 'Recurse')
            Why     = '7.7 honours -Recurse with -Name where 7.6 did not (PowerShell/PowerShell#28078)'
            Example = 'Get-ChildItem -Path . -Name -Recurse'
        },
        @{
            Since     = '7.7'
            Command   = 'Resolve-Path'
            Parameter = 'Relative'
            Why       = '7.7 changed -Relative output for names starting with a dot (PowerShell/PowerShell#28087)'
            Example   = 'Resolve-Path -Path .x -Relative'
        },
        @{
            Since   = '7.7'
            Type    = 'PSArgumentNullException'
            Why     = 'a not-null-or-empty validation throws ArgumentException on 7.7, PSArgumentNullException on 7.6 (PowerShell/PowerShell#26668)'
            Example = 'try { } catch [Management.Automation.PSArgumentNullException] { }'
        },
        @{
            Since   = '7.7'
            Command = @('Invoke-WebRequest', 'Invoke-RestMethod')
            Why     = '7.7 changed the Authorization header default, redirects and -OutFile paths (PowerShell/PowerShell#27873, #27872); the sender posts with HttpClient'
            Example = 'Invoke-RestMethod -Uri $u'
        },
        @{
            Since     = '7.7'
            Command   = 'Get-WinEvent'
            Parameter = 'ListLog'
            Why       = '7.7 reports a log it cannot open differently under -ListLog (PowerShell/PowerShell#27395)'
            Example   = 'Get-WinEvent -ListLog Security'
        }
    )
}
