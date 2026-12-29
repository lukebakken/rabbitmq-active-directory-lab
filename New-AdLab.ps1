#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Builds the two-domain Active Directory lab on Hyper-V.

.DESCRIPTION
Runs every stage in order, or Preflight and then the stage named by -Stage. Each stage checks
what already exists first, so a failed run can be started again.

.PARAMETER Stage
Runs only this stage, after Preflight.

.PARAMETER LabPath
Where the ISO, base images, VMs, logs and secrets go. Must be on a local NTFS
or ReFS drive. The default is
lab next to this script.

.PARAMETER ConfigPath
The lab settings file. The default is Lab.psd1 next to this script.

.PARAMETER IsoPath
An ISO to use instead of downloading one.

.PARAMETER IsoSha256
The expected SHA-256 of the ISO given with -IsoPath.

.PARAMETER DesktopExperience
Installs Windows Server with the desktop instead of Server Core.

.EXAMPLE
.\New-AdLab.ps1

.EXAMPLE
.\New-AdLab.ps1 -Stage Verify
#>
[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '',
    Justification = 'The stage script blocks use the parameters.')]
param
(
    [ValidateSet('Preflight', 'Iso', 'Secrets', 'BaseImage', 'Network', 'VMs', 'Forest', 'Child', 'Verify', 'HandOff', 'Baseline')]
    [string] $Stage,

    [string] $LabPath,

    [string] $ConfigPath,

    [string] $IsoPath,

    [string] $IsoSha256,

    [switch] $DesktopExperience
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
# Load these now, so that -Verbose doesn't list every function they export.
foreach ($module in @('Hyper-V', 'Storage'))
{
    if (Get-Module -ListAvailable -Name $module)
    {
        Import-Module -Name $module -Verbose:$false
    }
}

$LabPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabPath)
if ($LabPath.StartsWith('\\'))
{
    throw "LabPath $LabPath is a network path. Hyper-V needs a local drive: clone the repository to a local NTFS drive or pass -LabPath."
}
$Config = Get-LabConfig -Path $ConfigPath
$Forest = Get-LabDomain -Config $Config -NetbiosName $Config.Forest.NetbiosName
$Child = Get-LabDomain -Config $Config -NetbiosName $Config.Child.NetbiosName
$SecretsPath = Join-Path -Path $LabPath -ChildPath 'secrets.clixml'
$VmRoot = Join-Path -Path $LabPath -ChildPath 'vms'
$Flavor = if ($DesktopExperience) { 'Desktop' } else { 'Core' }
$BaseImagePath = Join-Path -Path $LabPath -ChildPath ('base\{0}.vhdx' -f $Flavor.ToLowerInvariant())
$script:SecretSet = $null

function Get-SecretSet
{
    <#
    .SYNOPSIS
    Reads the lab secrets once, after the Secrets stage has created them.
    #>
    if ($null -eq $script:SecretSet)
    {
        if (-not (Test-Path -LiteralPath $SecretsPath))
        {
            throw "No secrets at $SecretsPath. Run the Secrets stage first."
        }
        $script:SecretSet = Read-LabSecretSet -Path $SecretsPath
    }
    $script:SecretSet
}

function Assert-OwnedOrMissingVM
{
    <#
    .SYNOPSIS
    Stops the build if a VM with a lab VM's name belongs to something else.
    #>
    param
    (
        [Parameter(Mandatory)]
        [string] $Name
    )

    if ((Get-LabVMOwnership -Name $Name -VmRoot $VmRoot) -eq 'Foreign')
    {
        throw "A VM named '$Name' already exists with a disk outside $VmRoot. Rename or remove it, or change the VM names in $ConfigPath."
    }
}

$Stages = [ordered]@{}

$Stages.Preflight = {
    Write-LabStage -Name 'Preflight'
    if (-not (Get-Command -Name New-VM -ErrorAction SilentlyContinue))
    {
        throw 'The Hyper-V PowerShell module is missing. Enable Hyper-V first.'
    }
    $vmms = Get-Service -Name vmms -ErrorAction SilentlyContinue
    if (-not $vmms -or $vmms.Status -ne 'Running')
    {
        throw 'The Hyper-V Virtual Machine Management service is not running.'
    }
    $drive = New-Object -TypeName System.IO.DriveInfo -ArgumentList ([System.IO.Path]::GetPathRoot($LabPath))
    if ($drive.DriveType -ne 'Fixed' -or @('NTFS', 'ReFS') -notcontains $drive.DriveFormat)
    {
        throw "LabPath must be on a fixed NTFS or ReFS drive, not $($drive.DriveType) $($drive.DriveFormat)."
    }
    $freeGb = [Math]::Floor($drive.AvailableFreeSpace / 1GB)
    $writesDisks = @($run | Where-Object { @('Iso', 'BaseImage', 'VMs') -contains $_ }).Count -gt 0
    if ($writesDisks -and $freeGb -lt 40)
    {
        throw "$($drive.Name) has $freeGb GB free; the lab needs about 40 GB."
    }
    $neededGb = 2 * $Config.Vm.MemoryBytes / 1GB
    $freeMemGb = [Math]::Floor((Get-CimInstance -ClassName Win32_OperatingSystem).FreePhysicalMemory * 1KB / 1GB)
    if ($freeMemGb -lt $neededGb + 1)
    {
        Write-Warning -Message "Only $freeMemGb GB of memory is free; the two VMs use $neededGb GB."
    }
    $alias = 'vEthernet ({0})' -f $Config.Network.SwitchName
    $clash = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
            $_.InterfaceAlias -ne $alias -and
            (Test-LabIPv4InSubnet -Address $_.IPAddress -Network $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength)
        })
    if ($clash.Count -gt 0)
    {
        throw "The lab subnet is already in use on $($clash[0].InterfaceAlias) ($($clash[0].IPAddress))."
    }
    foreach ($name in @($Forest.VMName, $Child.VMName))
    {
        Assert-OwnedOrMissingVM -Name $name
    }
    $wslConfig = Join-Path -Path $env:USERPROFILE -ChildPath '.wslconfig'
    $mirrored = $false
    if (Test-Path -LiteralPath $wslConfig)
    {
        $mirrored = (Get-Content -LiteralPath $wslConfig -Raw) -match '(?im)^\s*networkingMode\s*=\s*mirrored'
    }
    if (-not $mirrored)
    {
        Write-Warning -Message "WSL isn't set to mirrored networking in $wslConfig, so WSL won't reach the lab. See README.md."
    }
    Write-LabMessage -Message "LabPath $LabPath, $freeGb GB free"
}

$Stages.Iso = {
    Write-LabStage -Name 'ISO'
    if ($IsoPath)
    {
        Write-LabMessage -Message (Get-LabIsoPath -Config $Config -LabPath $LabPath -IsoPath $IsoPath -IsoSha256 $IsoSha256)
    }
    else
    {
        Write-LabMessage -Message (Save-LabIso -Config $Config -LabPath $LabPath)
    }
}

$Stages.Secrets = {
    Write-LabStage -Name 'Secrets'
    if (Test-Path -LiteralPath $SecretsPath)
    {
        $existing = Read-LabSecretSet -Path $SecretsPath
        $missing = @((Get-LabSecretSpec -Config $Config).Keys | Where-Object { -not $existing.ContainsKey($_) })
        if ($missing.Count -eq 0)
        {
            Write-LabMessage -Message "$SecretsPath exists"
            return
        }
        $fresh = New-LabSecretSet -Config $Config
        foreach ($k in $missing)
        {
            $existing[$k] = $fresh[$k]
        }
        Save-LabSecretSet -SecretSet $existing -Path $SecretsPath
        Write-LabMessage -Message "Added $($missing -join ', ') to $SecretsPath"
    }
    else
    {
        Save-LabSecretSet -SecretSet (New-LabSecretSet -Config $Config) -Path $SecretsPath
        Write-LabMessage -Message "Wrote $SecretsPath"
    }
    $script:SecretSet = $null
}

$Stages.BaseImage = {
    Write-LabStage -Name "Base image ($Flavor)"
    if (Test-Path -LiteralPath $BaseImagePath)
    {
        Write-LabMessage -Message "$BaseImagePath exists"
        return
    }
    $iso = Get-LabIsoPath -Config $Config -LabPath $LabPath -IsoPath $IsoPath -IsoSha256 $IsoSha256
    New-LabBaseImage -IsoPath $iso -ImageName $Config.Images[$Flavor] -Path $BaseImagePath -SizeBytes $Config.Vm.DiskBytes
    Write-LabMessage -Message "Wrote $BaseImagePath"
}

$Stages.Network = {
    Write-LabStage -Name 'Network'
    $name = $Config.Network.SwitchName
    $switch = Get-VMSwitch -Name $name -ErrorAction SilentlyContinue
    if (-not $switch)
    {
        [void] (New-VMSwitch -Name $name -SwitchType Internal)
    }
    elseif ($switch.SwitchType -ne 'Internal')
    {
        throw "Switch '$name' exists but is $($switch.SwitchType), not Internal."
    }
    $alias = 'vEthernet ({0})' -f $name
    if (-not (Get-NetIPAddress -InterfaceAlias $alias -IPAddress $Config.Network.HostAddress -ErrorAction SilentlyContinue))
    {
        [void] (New-NetIPAddress -InterfaceAlias $alias -IPAddress $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength)
    }
    $nat = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object {
            $_.InternalIPInterfaceAddressPrefix -and
            (Test-LabIPv4InSubnet -Address ($_.InternalIPInterfaceAddressPrefix -split '/')[0] -Network $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength)
        })
    if ($nat.Count -gt 0)
    {
        throw "NAT '$($nat[0].Name)' covers the lab subnet. Remove it: the DCs must not reach other networks."
    }
    if ((Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4).Forwarding -eq 'Enabled')
    {
        throw "IP forwarding is enabled on $alias. Disable it: the DCs must not reach other networks."
    }
    Write-LabMessage -Message "$alias has $($Config.Network.HostAddress)/$($Config.Network.PrefixLength)"
}

$Stages.VMs = {
    Write-LabStage -Name 'VMs'
    foreach ($domain in @($Forest, $Child))
    {
        if ((Get-LabVMOwnership -Name $domain.VMName -VmRoot $VmRoot) -eq 'Owned')
        {
            if ((Get-VM -Name $domain.VMName).State -eq 'Off')
            {
                Start-VM -Name $domain.VMName
                Write-LabMessage -Message "$($domain.VMName) exists and was off; started it"
            }
            else
            {
                Write-LabMessage -Message "$($domain.VMName) exists"
            }
            continue
        }
        Assert-OwnedOrMissingVM -Name $domain.VMName
        if (-not (Test-Path -LiteralPath $BaseImagePath))
        {
            throw "No base image at $BaseImagePath. Run the BaseImage stage first."
        }
        New-LabVM -Domain $domain -Config $Config -SecretSet (Get-SecretSet) -VmRoot $VmRoot -BaseImagePath $BaseImagePath `
            -TemplatePath (Join-Path -Path $PSScriptRoot -ChildPath 'templates\unattend.xml')
        Write-LabMessage -Message "$($domain.VMName) created and started"
    }
}

$Stages.Forest = {
    Write-LabStage -Name "Forest root $($Forest.DnsName) on $($Forest.VMName)"
    $secrets = Get-SecretSet
    $cred = Resolve-LabGuestCredential -Domain $Forest -SecretSet $secrets
    Set-LabGuestAddress -Domain $Forest -Credential $cred -PrefixLength $Config.Network.PrefixLength -DnsServer @('127.0.0.1')
    if (-not (Test-LabDomainController -Domain $Forest -Credential $cred))
    {
        Write-LabMessage -Message 'Promoting to the forest root domain controller'
        $dsrm = Get-LabCredential -UserName 'dsrm' -SecretSet $secrets -SecretName $Config.Forest.DsrmSecret
        Install-LabForest -Domain $Forest -Credential $cred -DsrmCredential $dsrm
        Restart-LabVM -Name $Forest.VMName
    }
    $cred = Wait-LabDomain -Domain $Forest -SecretSet $secrets
    Set-LabDomainPolicy -Domain $Forest -Credential $cred -LockoutPolicy $Config.LockoutPolicy -UpnSuffix $Config.Forest.UpnSuffixes
    Set-LabLdapSigning -Domain $Forest -Credential $cred
    Set-LabDomainAccount -Domain $Forest -Credential $cred -Config $Config -SecretSet $secrets |
        ForEach-Object { Write-LabMessage -Message ('{0}: {1}' -f $_.Account, $_.Result) }
}

$Stages.Child = {
    Write-LabStage -Name "Child domain $($Child.DnsName) on $($Child.VMName)"
    $secrets = Get-SecretSet
    $cred = Resolve-LabGuestCredential -Domain $Child -SecretSet $secrets
    Set-LabGuestAddress -Domain $Child -Credential $cred -PrefixLength $Config.Network.PrefixLength -DnsServer @($Forest.Address, '127.0.0.1')
    if (-not (Test-LabDomainController -Domain $Child -Credential $cred))
    {
        Write-LabMessage -Message 'Promoting to the child domain controller'
        $parentCred = Get-LabCredential -UserName ('Administrator@{0}' -f $Forest.DnsName) -SecretSet $secrets -SecretName $Forest.AdminSecret
        $dsrm = Get-LabCredential -UserName 'dsrm' -SecretSet $secrets -SecretName $Config.Child.DsrmSecret
        Install-LabChildDomain -Domain $Child -Parent $Forest -DomainLabel $Config.Child.DomainLabel -Credential $cred `
            -ParentCredential $parentCred -DsrmCredential $dsrm
        Restart-LabVM -Name $Child.VMName
    }
    $cred = Wait-LabDomain -Domain $Child -SecretSet $secrets
    Set-LabDomainPolicy -Domain $Child -Credential $cred -LockoutPolicy $Config.LockoutPolicy
    Set-LabLdapSigning -Domain $Child -Credential $cred
    Set-LabDomainAccount -Domain $Child -Credential $cred -Config $Config -SecretSet $secrets |
        ForEach-Object { Write-LabMessage -Message ('{0}: {1}' -f $_.Account, $_.Result) }
}

$Stages.Verify = {
    Write-LabStage -Name 'Verify'
    $secrets = Get-SecretSet
    $failed = 0
    foreach ($endpoint in @(@($Forest.Address, 389), @($Forest.Address, 3268), @($Child.Address, 389)))
    {
        $open = Test-LabTcpPort -Address $endpoint[0] -Port $endpoint[1]
        Write-LabMessage -Message ('{0}:{1} reachable: {2}' -f $endpoint[0], $endpoint[1], $open)
        if (-not $open)
        {
            $failed++
        }
    }
    if ($failed)
    {
        throw 'A domain controller is not reachable from the host.'
    }

    foreach ($domain in @($Forest, $Child))
    {
        $cred = (Get-LabAdminCredential -Domain $domain -SecretSet $secrets)[0]
        $threshold = Get-LabLockoutThreshold -Domain $domain -Credential $cred
        Write-LabMessage -Message ('{0} lockout threshold: {1}' -f $domain.DnsName, $threshold)
        if ($threshold -ne $Config.LockoutPolicy.Threshold)
        {
            $failed++
        }
        foreach ($account in @($Config.Accounts | Where-Object { $_.Domain -eq $domain.NetbiosName }))
        {
            $label = '{0}\{1}' -f $domain.NetbiosName, $account.Sam
            $a = Get-LabAccount -Domain $domain -Credential $cred -SamAccountName $account.Sam
            if ($null -eq $a)
            {
                Write-LabMessage -Message "${label}: missing"
                $failed++
                continue
            }
            $ok = $a.Upn -eq $account.Upn -and $a.Enabled -and $a.PasswordNeverExpires -and -not $a.LockedOut
            $note = if ($ok) { '' } else { ' (NOT OK)' }
            Write-LabMessage -Message ('{0}: {1}, UPN {2}, msDS-PrincipalName {3}{4}' -f $label, $a.DN, $a.Upn, $a.PrincipalName, $note)
            if (-not $ok)
            {
                $failed++
            }
        }
    }
    if ($failed)
    {
        throw "$failed account or policy checks failed."
    }

    # One bind per endpoint as the lookup account. A wrong password counts
    # towards its lockout, so stop at the first failure.
    $lookup = $Config.Accounts | Where-Object { $_.Domain -eq $Config.LookupAccount.Domain -and $_.Sam -eq $Config.LookupAccount.Sam }
    $lookupCred = Get-LabCredential -UserName ('{0}\{1}' -f $lookup.Domain, $lookup.Sam) -SecretSet $secrets -SecretName $lookup.Secret
    $amerUser = '{0}\USER' -f $Forest.NetbiosName
    $emeaUser = '{0}\USER' -f $Child.NetbiosName
    $checks = @(
        @($Forest.Address, 389, $Forest.DistinguishedName, @($amerUser)),
        @($Child.Address, 389, $Child.DistinguishedName, @($emeaUser)),
        @($Forest.Address, 3268, $Forest.DistinguishedName, @($amerUser, $emeaUser))
    )
    foreach ($check in $checks)
    {
        $r = Test-LabLdapEndpoint -Server $check[0] -Port $check[1] -Base $check[2] -Credential $lookupCred -Expected $check[3]
        $note = if ($r.Ok) { 'ok' } else { 'expected ' + ($check[3] -join ', ') }
        Write-LabMessage -Message ('{0} msDS-PrincipalName: {1} ({2})' -f $r.Endpoint, ($r.Names -join ', '), $note)
        if (-not $r.Ok)
        {
            throw 'An LDAP check failed.'
        }
    }
}

$Stages.HandOff = {
    Write-LabStage -Name 'Hand off to WSL'
    if (-not (Get-Command -Name wsl.exe -ErrorAction SilentlyContinue))
    {
        throw 'wsl.exe not found.'
    }
    $keys = @(@($Forest.AdminSecret, $Child.AdminSecret) + @($Config.Accounts | ForEach-Object { $_.Secret })) | Select-Object -Unique
    $text = ConvertTo-LabErlangSecretFile -SecretSet (Get-SecretSet) -Key $keys
    $text | & wsl.exe -e sh -c 'rm -f ~/ad-lab-secrets.config && umask 077 && tr -d ''\r'' > ~/ad-lab-secrets.config'
    if ($LASTEXITCODE -ne 0)
    {
        throw "Writing ~/ad-lab-secrets.config in WSL failed with $LASTEXITCODE."
    }
    $escript = (& wsl.exe -e wslpath -a (Join-Path -Path $PSScriptRoot -ChildPath 'escript\adlab.escript')) -join ''
    Write-LabMessage -Message 'Wrote ~/ad-lab-secrets.config in WSL (mode 600). Check the lab from WSL with:'
    Write-LabMessage -Message "  escript '$escript' check ~/ad-lab-secrets.config"
}

$Stages.Baseline = {
    Write-LabStage -Name 'Baseline checkpoint'
    $names = @($Forest.VMName, $Child.VMName)
    $have = @($names | Where-Object { Get-VMSnapshot -VMName $_ -Name baseline -ErrorAction SilentlyContinue })
    if ($have.Count -eq 2)
    {
        Write-LabMessage -Message 'Both VMs have a baseline checkpoint'
        return
    }
    if ($have.Count -eq 1)
    {
        throw "Only $($have[0]) has a baseline checkpoint. Remove it, then run this stage again: restoring one DC without the other breaks replication."
    }
    Stop-LabDomainController -Forest $Forest -Child $Child
    foreach ($n in $names)
    {
        Checkpoint-VM -Name $n -SnapshotName baseline
    }
    Start-LabDomainController -Forest $Forest -Child $Child -SecretSet (Get-SecretSet)
    Write-LabMessage -Message 'Checkpointed both VMs as baseline'
}

$logDir = Join-Path -Path $LabPath -ChildPath 'logs'
[void] (New-Item -ItemType Directory -Force -Path $logDir)
[void] (Start-Transcript -Path (Join-Path -Path $logDir -ChildPath ('New-AdLab-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))))
try
{
    $run = if ($Stage) { @($Stage) } else { @($Stages.Keys) }
    if ($run[0] -ne 'Preflight')
    {
        . $Stages.Preflight
    }
    foreach ($stageName in $run)
    {
        . $Stages[$stageName]
    }
}
finally
{
    [void] (Stop-Transcript)
}
