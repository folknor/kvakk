# PSScriptAnalyzer settings for the Windows reporter and its test stand-ins,
# used by test_kvakk_sender.py. Every default rule applies except these:
#   ShouldProcess, positional parameters, singular nouns, comment help and
#   output types are cmdlet-authoring rules; these are a script's private
#   helper functions, never exported or run interactively.
#   Overwriting built-in cmdlets is the stand-in module's whole purpose.
# No compatibility rules: the newest PowerShell profile PSScriptAnalyzer
# ships is 7.0, older than any line the servers run, and it flags what those
# lines have (such as ConvertFrom-Json -DateKind). Instead, the tests run
# the sender under a release of an accepted line (powershell-lines.psd1).
# test/compat.ps1 refuses what the list there names as new or changed since
# the oldest accepted line, the one the servers run.
@{
    ExcludeRules = @(
        'PSUseShouldProcessForStateChangingFunctions',
        'PSAvoidUsingPositionalParameters',
        'PSUseSingularNouns',
        'PSProvideCommentHelp',
        'PSUseOutputTypeCorrectly',
        'PSAvoidOverwritingBuiltInCmdlets'
    )
}
