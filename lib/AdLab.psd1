@{
    RootModule           = 'AdLab.psm1'
    ModuleVersion        = '0.1.0'
    GUID                 = '7338f28c-9776-45fd-8f91-d78d88988435'
    Author               = 'Luke Bakken'
    Description          = 'Builds and manages a two-domain Active Directory lab on Hyper-V.'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @(
        'ConvertFrom-LabDismWimInfo',
        'ConvertFrom-LabSecureString',
        'ConvertTo-LabDomainDN',
        'ConvertTo-LabErlangSecretFile',
        'ConvertTo-LabSecureString',
        'ConvertTo-LabUnattendXml',
        'Get-LabAccount',
        'Get-LabAdminCredential',
        'Get-LabConfig',
        'Get-LabCredential',
        'Get-LabDomain',
        'Get-LabForbiddenFragment',
        'Get-LabIsoPath',
        'Get-LabLockoutThreshold',
        'Get-LabSecretSpec',
        'Get-LabVMOwnership',
        'Install-LabChildDomain',
        'Install-LabForest',
        'Invoke-LabGuest',
        'Merge-LabSecurityTemplateValue',
        'New-LabBaseImage',
        'New-LabPassword',
        'New-LabSecretSet',
        'New-LabVM',
        'Read-LabSecretSet',
        'Resolve-LabGuestCredential',
        'Restart-LabVM',
        'Save-LabIso',
        'Save-LabSecretSet',
        'Select-LabFreeDriveLetter',
        'Set-LabDomainAccount',
        'Set-LabDomainPolicy',
        'Set-LabGuestAddress',
        'Set-LabLdapSigning',
        'Start-LabDomainController',
        'Stop-LabDomainController',
        'Test-LabDomainController',
        'Test-LabIPv4InSubnet',
        'Test-LabLdapEndpoint',
        'Test-LabPassword',
        'Test-LabTcpPort',
        'Wait-LabDomain',
        'Wait-LabGuest',
        'Write-LabMessage',
        'Write-LabStage'
    )
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
}
