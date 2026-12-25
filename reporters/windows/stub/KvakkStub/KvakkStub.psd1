@{
    RootModule        = 'KvakkStub.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '5d0f6c1e-8a43-4b8e-9c7a-2f61e0b4d9a1'
    Description       = 'Test stand-ins for the event log and Get-CimInstance; never deployed.'
    PowerShellVersion = '7.6'
    FunctionsToExport = @('Get-WinEvent', 'Get-StubLogInformation', 'Get-StubBootTime', 'Get-CimInstance')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
