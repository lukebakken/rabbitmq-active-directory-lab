#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Removes the lab VMs, their disks and the lab switch.

.DESCRIPTION
Keeps the downloaded ISO, the base images and the secrets unless asked to
remove them. Only touches VMs whose disks are under the lab's vms directory,
and only removes the switch when no other VM uses it.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string] $LabPath = (Join-Path $PSScriptRoot 'lab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Lab.psd1'),
    [switch] $IncludeBaseImages,
    [switch] $IncludeSecrets,
    [switch] $IncludeIso
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\AdLab.psm1') -Force

$LabPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabPath)
$config = Get-LabConfig -Path $ConfigPath
$vmRoot = Join-Path $LabPath 'vms'
$own = [System.IO.Path]::GetFullPath($vmRoot).TrimEnd('\') + '\'

foreach ($name in @($config.Child.VMName, $config.Forest.VMName)) {
    $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
    if (-not $vm) { continue }
    $foreign = @(Get-VMHardDiskDrive -VMName $name | Where-Object {
        -not ([System.IO.Path]::GetFullPath($_.Path)).StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase) })
    if ($foreign.Count -gt 0) { Write-Warning "Skipping VM '$name': its disks are not under $vmRoot."; continue }
    if ($PSCmdlet.ShouldProcess($name, 'Remove the VM and its checkpoints')) {
        if ($vm.State -ne 'Off') { Stop-VM -Name $name -TurnOff -Force }
        Remove-VM -Name $name -Force
    }
}

if ((Test-Path -LiteralPath $vmRoot) -and $PSCmdlet.ShouldProcess($vmRoot, 'Delete the VM disks')) {
    Remove-Item -LiteralPath $vmRoot -Recurse -Force
}

$switchName = $config.Network.SwitchName
if (Get-VMSwitch -Name $switchName -ErrorAction SilentlyContinue) {
    $users = @(Get-VMNetworkAdapter -All | Where-Object { $_.SwitchName -eq $switchName -and $_.VMName })
    if ($users.Count -gt 0) {
        Write-Warning "Keeping switch '$switchName': $(($users | ForEach-Object { $_.VMName } | Select-Object -Unique) -join ', ') still use it."
    } elseif ($PSCmdlet.ShouldProcess($switchName, 'Remove the switch and its host address')) {
        Remove-VMSwitch -Name $switchName -Force
    }
}

$extra = @()
if ($IncludeBaseImages) { $extra += Join-Path $LabPath 'base' }
if ($IncludeIso) { $extra += Join-Path $LabPath 'iso' }
if ($IncludeSecrets) { $extra += Join-Path $LabPath 'secrets.clixml' }
foreach ($path in $extra) {
    if (-not (Test-Path -LiteralPath $path)) { continue }
    if ($PSCmdlet.ShouldProcess($path, 'Delete')) {
        Get-ChildItem -LiteralPath $path -Recurse -Force -File -ErrorAction SilentlyContinue | ForEach-Object { $_.IsReadOnly = $false }
        if ((Get-Item -LiteralPath $path).PSIsContainer -eq $false) { (Get-Item -LiteralPath $path).IsReadOnly = $false }
        Remove-Item -LiteralPath $path -Recurse -Force
    }
}
if ($IncludeSecrets) { Write-Host 'Also delete ~/ad-lab-secrets.config in WSL.' }
