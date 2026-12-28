#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Starts both domain controllers, the forest root first, and waits until both answer.

.PARAMETER LabPath
The lab directory that holds secrets.clixml. The default is
lab next to this script.

.PARAMETER ConfigPath
The lab settings file. The default is Lab.psd1 next to this script.
#>
[CmdletBinding()]
param
(
    [string] $LabPath,

    [string] $ConfigPath
)

# Windows PowerShell 5.1 can leave $PSScriptRoot empty in parameter defaults.
if (-not $LabPath)
{
    $LabPath = Join-Path -Path $PSScriptRoot -ChildPath 'lab'
}
if (-not $ConfigPath)
{
    $ConfigPath = Join-Path -Path $PSScriptRoot -ChildPath 'Lab.psd1'
}
Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$InformationPreference = 'Continue'
# Module functions don't see this script's preference variables, so pass them explicitly.
$PSDefaultParameterValues = @{
    '*-Lab*:ErrorAction'       = $ErrorActionPreference
    '*-Lab*:InformationAction' = $InformationPreference
    '*-Lab*:Verbose'           = ($VerbosePreference -eq 'Continue')
}
Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'lib\AdLab.psd1') -Force

$config = Get-LabConfig -Path $ConfigPath
$forest = Get-LabDomain -Config $config -NetbiosName $config.Forest.NetbiosName
$child = Get-LabDomain -Config $config -NetbiosName $config.Child.NetbiosName
$secrets = Read-LabSecretSet -Path (Join-Path -Path $LabPath -ChildPath 'secrets.clixml')
Start-LabDomainController -Forest $forest -Child $child -SecretSet $secrets
Write-Information -MessageData "$($forest.VMName) and $($child.VMName) are up"
