# PSScriptAnalyzer settings for the Windows reporter and its test stand-ins,
# used by test_kvakk_sender.py. Every default rule applies except these:
#   ShouldProcess, positional parameters, singular nouns, comment help and
#   output types are cmdlet-authoring rules; these are a script's private
#   helper functions, never exported or run interactively.
#   Overwriting built-in cmdlets is the stand-in module's whole purpose.
# No compatibility rules: the newest PowerShell profile PSScriptAnalyzer
# ships is 7.0, older than the servers' 7.6, and flags what 7.6 has (such as
# ConvertFrom-Json -DateKind). The tests run the sender under the servers'
# own PowerShell version instead.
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
