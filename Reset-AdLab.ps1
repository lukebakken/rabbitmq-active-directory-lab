#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Restores both domain controllers to the baseline checkpoint.

.DESCRIPTION
Always restores both together. Restoring one DC on its own rolls back its
update sequence numbers while the other DC remembers the newer ones, which
breaks replication between them.

.PARAMETER LabPath
The lab directory that holds secrets.clixml. The default is
lab next to this script.

.PARAMETER ConfigPath
The lab settings file. The default is Lab.psd1 next to this script.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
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
$names = @($forest.VMName, $child.VMName)
foreach ($name in $names)
{
    if (-not (Get-VMSnapshot -VMName $name -Name baseline -ErrorAction SilentlyContinue))
    {
        throw "$name has no baseline checkpoint. Run .\New-AdLab.ps1 -Stage Baseline first."
    }
}
if (-not $PSCmdlet.ShouldProcess(($names -join ' and '), 'Discard all changes since the baseline checkpoint'))
{
    return
}
Stop-LabDomainController -Forest $forest -Child $child -TurnOff -Confirm:$false
foreach ($name in $names)
{
    Restore-VMSnapshot -VMName $name -Name baseline -Confirm:$false
}
Start-LabDomainController -Forest $forest -Child $child -SecretSet $secrets -Confirm:$false
Write-Information -MessageData "$($forest.VMName) and $($child.VMName) are back at the baseline"
