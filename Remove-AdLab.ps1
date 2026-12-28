#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Removes the lab VMs, their disks and the lab switch.

.DESCRIPTION
Keeps the downloaded ISO, the base images and the secrets unless asked to
remove them. Only touches VMs whose disks are under the lab's vms directory,
and only removes the switch when no other VM uses it.

.PARAMETER LabPath
The lab directory. The default is
lab next to this script.

.PARAMETER ConfigPath
The lab settings file. The default is Lab.psd1 next to this script.

.PARAMETER IncludeBaseImages
Also deletes the base images.

.PARAMETER IncludeSecrets
Also deletes secrets.clixml.

.PARAMETER IncludeIso
Also deletes the downloaded ISO.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param
(
    [string] $LabPath,

    [string] $ConfigPath,

    [switch] $IncludeBaseImages,

    [switch] $IncludeSecrets,

    [switch] $IncludeIso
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

$LabPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabPath)
$config = Get-LabConfig -Path $ConfigPath
$vmRoot = Join-Path -Path $LabPath -ChildPath 'vms'

foreach ($name in @($config.Child.VMName, $config.Forest.VMName))
{
    $ownership = Get-LabVMOwnership -Name $name -VmRoot $vmRoot
    if ($ownership -eq 'Foreign')
    {
        Write-Warning -Message "Skipping VM '$name': its disks are not under $vmRoot."
    }
    elseif ($ownership -eq 'Owned' -and $PSCmdlet.ShouldProcess($name, 'Remove the VM and its checkpoints'))
    {
        if ((Get-VM -Name $name).State -ne 'Off')
        {
            Stop-VM -Name $name -TurnOff -Force
        }
        Remove-VM -Name $name -Force
    }
}

$kept = @(@($config.Child.VMName, $config.Forest.VMName) | Where-Object { (Get-LabVMOwnership -Name $_ -VmRoot $vmRoot) -eq 'Owned' })
if ($kept.Count -gt 0)
{
    Write-Warning -Message "Keeping $vmRoot`: $($kept -join ', ') still use it."
}
elseif ((Test-Path -LiteralPath $vmRoot) -and $PSCmdlet.ShouldProcess($vmRoot, 'Delete the VM disks'))
{
    Remove-Item -LiteralPath $vmRoot -Recurse -Force
}

$switchName = $config.Network.SwitchName
if (Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue)
{
    $users = @(Get-VMNetworkAdapter -All | Where-Object { $_.SwitchName -eq $switchName -and $_.VMName })
    if ($users.Count -gt 0)
    {
        $vmNames = ($users | ForEach-Object { $_.VMName } | Select-Object -Unique) -join ', '
        Write-Warning -Message "Keeping switch '$switchName': $vmNames still use it."
    }
    elseif ($PSCmdlet.ShouldProcess($switchName, 'Remove the switch and its host address'))
    {
        Remove-VMSwitch -Name $switchName -Force
    }
}

$extra = @()
if ($IncludeBaseImages)
{
    $extra += Join-Path -Path $LabPath -ChildPath 'base'
}
if ($IncludeIso)
{
    $extra += Join-Path -Path $LabPath -ChildPath 'iso'
}
if ($IncludeSecrets)
{
    $extra += Join-Path -Path $LabPath -ChildPath 'secrets.clixml'
}
foreach ($path in $extra)
{
    if ((Test-Path -LiteralPath $path) -and $PSCmdlet.ShouldProcess($path, 'Delete'))
    {
        # The base images are read-only.
        Get-ChildItem -LiteralPath $path -Recurse -Force -File | ForEach-Object { $_.IsReadOnly = $false }
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}
if ($IncludeSecrets)
{
    Write-Information -MessageData 'Also delete ~/ad-lab-secrets.config in WSL.'
}
