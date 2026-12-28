#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Shuts down both domain controllers, the child domain first.

.PARAMETER ConfigPath
The lab settings file. The default is Lab.psd1 next to this script.
#>
[CmdletBinding(SupportsShouldProcess)]
param
(
    [string] $ConfigPath
)

# Windows PowerShell 5.1 can leave $PSScriptRoot empty in parameter defaults.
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
$common = @{ WhatIf = $WhatIfPreference }
if ($PSBoundParameters.ContainsKey('Confirm'))
{
    $common.Confirm = $PSBoundParameters['Confirm']
}
Stop-LabDomainController -Forest $forest -Child $child @common
