@{
    RootModule        = 'LabIdentity.psm1'
    ModuleVersion     = '0.2.0'
    GUID              = '3f1d6a52-8d0e-4f5b-9a21-5c3a7f6e9b10'
    Author            = 'Sri Krishna Akella'
    Description       = 'Joiner-mover-leaver automation and access review against a SCIM 2.0 endpoint (lab).'
    PowerShellVersion = '7.0'
    FunctionsToExport = @('Connect-LabIdp', 'New-LabUser', 'Move-LabUser', 'Disable-LabUser', 'Get-LabAccessReview', 'Grant-LabPrivilegedAccess', 'Revoke-LabExpiredPrivilegedAccess')
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
