#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Restores both domain controllers to the baseline checkpoint.

.DESCRIPTION
Always restores both together. Restoring one DC on its own rolls back its
update sequence numbers while the other DC remembers the newer ones, which
breaks replication between them.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string] $LabPath = (Join-Path $PSScriptRoot 'lab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Lab.psd1')
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\AdLab.psm1') -Force

$config = Get-LabConfig -Path $ConfigPath
$forest = Get-LabDomain -Config $config -NetbiosName $config.Forest.NetbiosName
$child = Get-LabDomain -Config $config -NetbiosName $config.Child.NetbiosName
$secrets = Read-LabSecretSet -Path (Join-Path $LabPath 'secrets.clixml')
$names = @($forest.VMName, $child.VMName)
foreach ($name in $names) {
    if (-not (Get-VMSnapshot -VMName $name -Name baseline -ErrorAction SilentlyContinue)) {
        throw "$name has no baseline checkpoint. Run .\New-AdLab.ps1 -Stage Baseline first."
    }
}
if (-not $PSCmdlet.ShouldProcess(($names -join ' and '), 'Discard all changes since the baseline checkpoint')) { return }
Stop-LabDomainControllers -Forest $forest -Child $child -TurnOff
foreach ($name in $names) { Restore-VMSnapshot -VMName $name -Name baseline -Confirm:$false }
Start-LabDomainControllers -Forest $forest -Child $child -Secrets $secrets
Write-Host "$($forest.VMName) and $($child.VMName) are back at the baseline"
