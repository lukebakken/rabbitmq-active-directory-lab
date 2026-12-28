#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Starts both domain controllers, the forest root first, and waits until both answer.
#>
[CmdletBinding()]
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
Start-LabDomainControllers -Forest $forest -Child $child -Secrets $secrets
Write-Host "$($forest.VMName) and $($child.VMName) are up"
