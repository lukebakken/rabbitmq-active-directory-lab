#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Builds the two-domain Active Directory lab on Hyper-V.

.DESCRIPTION
Runs every stage in order, or only the one named by -Stage. Each stage checks
what already exists first, so a failed run can be started again.

.EXAMPLE
.\New-AdLab.ps1

.EXAMPLE
.\New-AdLab.ps1 -Stage Verify
#>
[CmdletBinding()]
param(
    [ValidateSet('Preflight', 'Iso', 'Secrets', 'BaseImage', 'Network', 'VMs', 'Forest', 'Child', 'Verify', 'HandOff', 'Baseline')]
    [string] $Stage,
    [string] $LabPath = (Join-Path $PSScriptRoot 'lab'),
    [string] $ConfigPath = (Join-Path $PSScriptRoot 'Lab.psd1'),
    [string] $IsoPath,
    [string] $IsoSha256,
    [switch] $DesktopExperience
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\AdLab.psm1') -Force

$LabPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LabPath)
$Config = Get-LabConfig -Path $ConfigPath
$Forest = Get-LabDomain -Config $Config -NetbiosName $Config.Forest.NetbiosName
$Child = Get-LabDomain -Config $Config -NetbiosName $Config.Child.NetbiosName
$SecretsPath = Join-Path $LabPath 'secrets.clixml'
$VmRoot = Join-Path $LabPath 'vms'
$Flavor = if ($DesktopExperience) { 'Desktop' } else { 'Core' }
$BaseImagePath = Join-Path $LabPath ('base\{0}.vhdx' -f $Flavor.ToLowerInvariant())
$script:Secrets = $null

function Get-Secrets {
    if ($null -eq $script:Secrets) {
        if (-not (Test-Path -LiteralPath $SecretsPath)) { throw "No secrets at $SecretsPath. Run the Secrets stage first." }
        $script:Secrets = Read-LabSecretSet -Path $SecretsPath
    }
    $script:Secrets
}

function Write-Stage([string] $Name) { Write-Host "`n== $Name" -ForegroundColor Cyan }

function Get-AdminCredentials($Domain) { Get-LabAdminCredential -Domain $Domain -Secrets (Get-Secrets) }

# Before promotion only the local administrator exists, afterwards only the
# domain one. Both have the same password.
function Resolve-GuestCredential($Domain, [int] $TimeoutMinutes = 30) {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        foreach ($cred in (Get-AdminCredentials $Domain)) {
            try {
                [void] (Invoke-LabGuest -VMName $Domain.VMName -Credential $cred -ScriptBlock { $env:COMPUTERNAME })
                return $cred
            } catch {
                Write-Verbose "$($Domain.VMName) as $($cred.UserName): $($_.Exception.Message)"
            }
        }
        Start-Sleep -Seconds 15
    }
    throw "Timed out waiting for PowerShell Direct on $($Domain.VMName)."
}

function Wait-Domain($Domain) { Wait-LabDomain -Domain $Domain -Secrets (Get-Secrets) }

function Assert-OwnVM([string] $Name) {
    $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if (-not $vm) { return $false }
    $own = [System.IO.Path]::GetFullPath($VmRoot).TrimEnd('\') + '\'
    foreach ($disk in (Get-VMHardDiskDrive -VMName $Name)) {
        if (-not ([System.IO.Path]::GetFullPath($disk.Path)).StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "A VM named '$Name' already exists with a disk outside $VmRoot. Rename or remove it, or change the VM names in $ConfigPath."
        }
    }
    $true
}

function Get-ResolvedIsoPath([switch] $Download) {
    if ($IsoPath) {
        if (-not (Test-Path -LiteralPath $IsoPath)) { throw "No ISO at $IsoPath." }
        if ($IsoSha256) {
            $hash = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256).Hash
            if ($hash -ne $IsoSha256.ToUpperInvariant()) { throw "SHA-256 of $IsoPath is $hash, expected $IsoSha256." }
        }
        return $IsoPath
    }
    $path = Join-Path $LabPath ('iso\' + $Config.Iso.FileName)
    if (Test-Path -LiteralPath $path) { return $path }
    if (-not $Download) { throw "No ISO at $path. Run the Iso stage or pass -IsoPath." }
    [void] (New-Item -ItemType Directory -Force -Path (Split-Path $path))
    $partial = $path + '.partial'
    Write-Host "Downloading $($Config.Iso.Url)"
    try {
        Start-BitsTransfer -Source $Config.Iso.Url -Destination $partial
    } catch {
        Write-Warning "BITS failed ($($_.Exception.Message)), trying Invoke-WebRequest."
        $progress = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue'
        try { Invoke-WebRequest -Uri $Config.Iso.Url -OutFile $partial -UseBasicParsing } finally { $ProgressPreference = $progress }
    }
    $hash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash
    if ($hash -ne $Config.Iso.Sha256) {
        Remove-Item -LiteralPath $partial -Force
        throw "Downloaded ISO has SHA-256 $hash, expected $($Config.Iso.Sha256). Microsoft may have replaced it; download it from the Evaluation Center and pass -IsoPath."
    }
    Move-Item -LiteralPath $partial -Destination $path
    $path
}

function New-BaseImage([string] $Iso, [string] $Path) {
    $image = Mount-DiskImage -ImagePath $Iso -PassThru
    try {
        $isoLetter = ($image | Get-Volume).DriveLetter
        $wim = '{0}:\sources\install.wim' -f $isoLetter
        $info = ConvertFrom-DismWimInfo -Lines (& dism.exe /English /Get-WimInfo "/WimFile:$wim")
        if ($LASTEXITCODE -ne 0) { throw "dism.exe /Get-WimInfo failed with $LASTEXITCODE." }
        $wanted = $Config.Images[$Flavor]
        $match = @($info | Where-Object { $_.Name -eq $wanted })
        if ($match.Count -ne 1) {
            throw "No image named '$wanted' in $Iso. Available: $(($info | ForEach-Object { $_.Name }) -join '; ')"
        }
        $partial = $Path + '.partial'
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
        [void] (New-Item -ItemType Directory -Force -Path (Split-Path $Path))
        [void] (New-VHD -Path $partial -SizeBytes $Config.Vm.DiskBytes -Dynamic)
        $disk = Mount-VHD -Path $partial -NoDriveLetter -Passthru | Get-Disk
        try {
            $used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
            $letters = Select-FreeDriveLetter -Used $used -Count 2
            $system = $letters[0]
            $windows = $letters[1]
            # The UEFI layout from Microsoft's "Capture and apply Windows images" guide.
            $script = @(
                "select disk $($disk.Number)",
                'convert gpt',
                'create partition efi size=260',
                'format quick fs=fat32 label="System"',
                "assign letter=$system",
                'create partition msr size=16',
                'create partition primary',
                'format quick fs=ntfs label="Windows"',
                "assign letter=$windows",
                'exit')
            $scriptFile = Join-Path ([System.IO.Path]::GetTempPath()) ('adlab-diskpart-{0}.txt' -f [guid]::NewGuid())
            Set-Content -LiteralPath $scriptFile -Value $script -Encoding Ascii
            try {
                & diskpart.exe /s $scriptFile | Write-Verbose
                if ($LASTEXITCODE -ne 0) { throw "diskpart.exe failed with $LASTEXITCODE." }
            } finally {
                Remove-Item -LiteralPath $scriptFile -Force
            }
            Write-Host "Applying '$wanted' (index $($match[0].Index))"
            & dism.exe /English /Apply-Image "/ImageFile:$wim" "/Index:$($match[0].Index)" "/ApplyDir:${windows}:\"
            if ($LASTEXITCODE -ne 0) { throw "dism.exe /Apply-Image failed with $LASTEXITCODE." }
            & "${windows}:\Windows\System32\bcdboot.exe" "${windows}:\Windows" /s "${system}:" /f UEFI
            if ($LASTEXITCODE -ne 0) { throw "bcdboot.exe failed with $LASTEXITCODE." }
        } finally {
            Dismount-VHD -Path $partial
        }
        Move-Item -LiteralPath $partial -Destination $Path
        Set-ItemProperty -LiteralPath $Path -Name IsReadOnly -Value $true
    } finally {
        [void] (Dismount-DiskImage -ImagePath $Iso)
    }
}

function New-LabVM($Domain) {
    if (Assert-OwnVM $Domain.VMName) {
        Write-Host "$($Domain.VMName) exists"
        return
    }
    if (-not (Test-Path -LiteralPath $BaseImagePath)) { throw "No base image at $BaseImagePath. Run the BaseImage stage first." }
    $dir = Join-Path $VmRoot $Domain.VMName
    $vhd = Join-Path $dir ('{0}.vhdx' -f $Domain.VMName)
    # A disk without a VM is left over from a failed run and may have booted.
    if (Test-Path -LiteralPath $vhd) { Remove-Item -LiteralPath $vhd -Force }
    [void] (New-Item -ItemType Directory -Force -Path $dir)
    [void] (New-VHD -Path $vhd -ParentPath $BaseImagePath -Differencing)

    $template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'templates\unattend.xml') -Raw -Encoding UTF8
    $password = ConvertFrom-LabSecureString (Get-Secrets)[$Domain.AdminSecret]
    $xml = ConvertTo-UnattendXml -Template $template -ComputerName $Domain.VMName -TimeZone $Config.Vm.TimeZone -AdministratorPassword $password
    $disk = Mount-VHD -Path $vhd -NoDriveLetter -Passthru | Get-Disk
    try {
        $partition = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}' }
        $partition | Add-PartitionAccessPath -AssignDriveLetter
        $letter = (Get-Partition -DiskNumber $disk.Number -PartitionNumber $partition.PartitionNumber).DriveLetter
        $panther = '{0}:\Windows\Panther' -f $letter
        [void] (New-Item -ItemType Directory -Force -Path $panther)
        [System.IO.File]::WriteAllText((Join-Path $panther 'unattend.xml'), $xml, (New-Object System.Text.UTF8Encoding($false)))
    } finally {
        Dismount-VHD -Path $vhd
    }

    [void] (New-VM -Name $Domain.VMName -Generation 2 -MemoryStartupBytes $Config.Vm.MemoryBytes -VHDPath $vhd `
        -SwitchName $Config.Network.SwitchName -Path $VmRoot)
    Set-VM -Name $Domain.VMName -ProcessorCount $Config.Vm.ProcessorCount -StaticMemory `
        -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Set-VMFirmware -VMName $Domain.VMName -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    Start-VM -Name $Domain.VMName
    Write-Host "$($Domain.VMName) created and started"
}

$SetAddress = {
    param($Address, $PrefixLength, $DnsServers)
    $ErrorActionPreference = 'Stop'
    Remove-Item -LiteralPath 'C:\Windows\Panther\unattend.xml' -Force -ErrorAction SilentlyContinue
    $nic = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
    if ($nic.Count -ne 1) { throw "Expected one network adapter that is up, found $($nic.Count)." }
    $index = $nic[0].ifIndex
    if (-not (Get-NetIPAddress -InterfaceIndex $index -IPAddress $Address -ErrorAction SilentlyContinue)) {
        Set-NetIPInterface -InterfaceIndex $index -Dhcp Disabled
        Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
        [void] (New-NetIPAddress -InterfaceIndex $index -IPAddress $Address -PrefixLength $PrefixLength)
    }
    Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $DnsServers
}

$InstallFeature = {
    $ErrorActionPreference = 'Stop'
    if ((Get-WindowsFeature AD-Domain-Services).InstallState -ne 'Installed') {
        [void] (Install-WindowsFeature AD-Domain-Services -IncludeManagementTools)
    }
    (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
}

$InstallForest = {
    param($DomainName, $NetbiosName, [pscredential] $Dsrm)
    $ErrorActionPreference = 'Stop'
    $r = Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName -InstallDns `
        -SafeModeAdministratorPassword $Dsrm.Password -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
    if ($r.Status -ne 'Success') { throw "Install-ADDSForest: $($r.Status): $($r.Message)" }
}

$InstallChild = {
    param($Label, $Parent, $NetbiosName, [pscredential] $ParentCredential, [pscredential] $Dsrm)
    $ErrorActionPreference = 'Stop'
    $r = Install-ADDSDomain -NewDomainName $Label -ParentDomainName $Parent -DomainType ChildDomain `
        -NewDomainNetbiosName $NetbiosName -InstallDns -CreateDnsDelegation -Credential $ParentCredential `
        -SafeModeAdministratorPassword $Dsrm.Password -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
    if ($r.Status -ne 'Success') { throw "Install-ADDSDomain: $($r.Status): $($r.Message)" }
}

$ConfigureDomain = {
    param($Server, $DnsName, $Lockout, $UpnSuffixes)
    $ErrorActionPreference = 'Stop'
    Set-ADDefaultDomainPasswordPolicy -Server $Server -Identity $DnsName -LockoutThreshold $Lockout.Threshold `
        -LockoutDuration $Lockout.Duration -LockoutObservationWindow $Lockout.ObservationWindow
    foreach ($suffix in $UpnSuffixes) {
        $forest = Get-ADForest -Server $Server
        if ($forest.UPNSuffixes -notcontains $suffix) { Set-ADForest -Identity $forest -Server $Server -UPNSuffixes @{ Add = $suffix } }
    }
}

# A new Windows Server 2025 forest requires LDAP signing, which rejects simple
# binds over plain LDAP. This sets both signing policies in the Default Domain
# Controllers Policy and in the registry, the same as editing them in GPMC.
$RelaxLdapSigning = {
    param($DnsName, $PolicyGuid, $EditFunction)
    $ErrorActionPreference = 'Stop'
    $edit = [scriptblock]::Create($EditFunction)
    # SYSVOL is shared a little while after the first boot as a DC.
    $share = Get-SmbShare -Name SYSVOL
    $root = Join-Path $share.Path "$DnsName\Policies\$PolicyGuid"
    $inf = Join-Path $root 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    $key = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters'
    $values = [ordered]@{ "$key\LDAPServerIntegrity" = '4,1'; "$key\LDAPServerEnforceIntegrity" = '4,0' }
    $new = & $edit -Lines @(Get-Content -LiteralPath $inf -Encoding Unicode) -Values $values
    if ($null -ne $new) {
        Set-Content -LiteralPath $inf -Value $new -Encoding Unicode
        $ini = Join-Path $root 'GPT.INI'
        $iniLines = @(Get-Content -LiteralPath $ini)
        $iniVersion = [int] ((@($iniLines | Where-Object { $_ -match '^Version=' })[0]) -replace '^Version=', '')
        $gpo = Get-ADObject -Identity ('CN={0},CN=Policies,CN=System,{1}' -f $PolicyGuid, (Get-ADDomain).DistinguishedName) -Properties versionNumber
        # The computer half of the version is the low 16 bits.
        $next = [Math]::Max($iniVersion, [int] $gpo.versionNumber) + 1
        $iniLines = $iniLines | ForEach-Object { if ($_ -match '^Version=') { "Version=$next" } else { $_ } }
        Set-Content -LiteralPath $ini -Value $iniLines -Encoding Ascii
        Set-ADObject -Identity $gpo -Replace @{ versionNumber = $next }
    }
    $parameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
    Set-ItemProperty -Path $parameters -Name LDAPServerIntegrity -Value 1 -Type DWord
    Set-ItemProperty -Path $parameters -Name LDAPServerEnforceIntegrity -Value 0 -Type DWord
    [void] (& gpupdate.exe /target:computer /force)
}

$EnsureAccount = {
    param($Server, $Path, $Name, $Sam, $Upn, [pscredential] $Credential)
    $ErrorActionPreference = 'Stop'
    $user = Get-ADUser -Server $Server -SearchBase $Path -SearchScope OneLevel -LDAPFilter "(sAMAccountName=$Sam)"
    if (-not $user) {
        New-ADUser -Server $Server -Path $Path -Name $Name -SamAccountName $Sam -UserPrincipalName $Upn `
            -AccountPassword $Credential.Password -Enabled $true -PasswordNeverExpires $true
        return 'created'
    }
    Set-ADAccountPassword -Server $Server -Identity $user -Reset -NewPassword $Credential.Password
    Set-ADUser -Server $Server -Identity $user -UserPrincipalName $Upn -PasswordNeverExpires $true
    Enable-ADAccount -Server $Server -Identity $user
    Unlock-ADAccount -Server $Server -Identity $user
    'updated'
}

$ReadAccount = {
    param($Server, $Path, $Sam)
    $ErrorActionPreference = 'Stop'
    $u = @(Get-ADUser -Server $Server -SearchBase $Path -SearchScope OneLevel -LDAPFilter "(sAMAccountName=$Sam)" `
        -Properties userPrincipalName, 'msDS-PrincipalName', Enabled, PasswordNeverExpires, LockedOut)
    if ($u.Count -ne 1) { return $null }
    @{ DN = $u[0].DistinguishedName; Upn = $u[0].UserPrincipalName; PrincipalName = $u[0].'msDS-PrincipalName'
       Enabled = $u[0].Enabled; PasswordNeverExpires = $u[0].PasswordNeverExpires; LockedOut = $u[0].LockedOut }
}

function Set-DomainAccounts($Domain, [pscredential] $AdminCredential) {
    $path = 'CN=Users,' + $Domain.DistinguishedName
    foreach ($account in @($Config.Accounts | Where-Object { $_.Domain -eq $Domain.NetbiosName })) {
        $cred = Get-LabCredential -UserName $account.Sam -Secrets (Get-Secrets) -Secret $account.Secret
        $result = Invoke-LabGuest -VMName $Domain.VMName -Credential $AdminCredential -ScriptBlock $EnsureAccount `
            -ArgumentList @($Domain.Address, $path, $account.Name, $account.Sam, $account.Upn, $cred)
        Write-Host ('{0}\{1}: {2}' -f $Domain.NetbiosName, $account.Sam, $result)
    }
}

function Set-LdapSigning($Domain, [pscredential] $AdminCredential) {
    $edit = (Get-Command Set-SecurityTemplateValue).ScriptBlock.ToString()
    [void] (Wait-LabGuest -VMName $Domain.VMName -Credential $AdminCredential -ScriptBlock $RelaxLdapSigning `
        -ArgumentList @($Domain.DnsName, '{6AC1786C-016F-11D2-945F-00C04fB984F9}', $edit) `
        -TimeoutMinutes 15 -Activity 'the LDAP signing change')
}

function Test-LdapEndpoint([string] $Server, [int] $Port, [string] $Base, [pscredential] $Credential, [string[]] $Expected) {
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    $id = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($Server, $Port)
    $connection = New-Object System.DirectoryServices.Protocols.LdapConnection($id)
    try {
        $connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Basic
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        # Basic binds send the user name as given, so keep `DOMAIN\user` whole.
        $connection.Bind((New-Object System.Net.NetworkCredential($Credential.UserName, $Credential.Password)))
        $request = New-Object System.DirectoryServices.Protocols.SearchRequest($Base, '(sAMAccountName=USER)',
            [System.DirectoryServices.Protocols.SearchScope]::Subtree, @('msDS-PrincipalName'))
        $response = $connection.SendRequest($request)
        $names = @($response.Entries | ForEach-Object { [string] $_.Attributes['msDS-PrincipalName'][0] }) | Sort-Object
        $ok = (($names -join ',') -eq ((@($Expected) | Sort-Object) -join ','))
        Write-Host ('{0}:{1} msDS-PrincipalName: {2} ({3})' -f $Server, $Port, ($names -join ', '), $(if ($ok) { 'ok' } else { 'expected ' + ($Expected -join ', ') }))
        $ok
    } finally {
        $connection.Dispose()
    }
}

$Stages = [ordered]@{}

$Stages.Preflight = {
    Write-Stage 'Preflight'
    if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) { throw 'The Hyper-V PowerShell module is missing. Enable Hyper-V first.' }
    $vmms = Get-Service vmms -ErrorAction SilentlyContinue
    if (-not $vmms -or $vmms.Status -ne 'Running') { throw 'The Hyper-V Virtual Machine Management service is not running.' }
    [void] (New-Item -ItemType Directory -Force -Path $LabPath)
    $full = (Resolve-Path -LiteralPath $LabPath).ProviderPath
    if ($full.StartsWith('\\')) { throw "LabPath $full is a network path. Hyper-V needs a local drive: clone the repository to a local NTFS drive or pass -LabPath." }
    $drive = New-Object System.IO.DriveInfo([System.IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne 'Fixed' -or @('NTFS', 'ReFS') -notcontains $drive.DriveFormat) { throw "LabPath must be on a fixed NTFS or ReFS drive, not $($drive.DriveType) $($drive.DriveFormat)." }
    $freeGb = [Math]::Floor($drive.AvailableFreeSpace / 1GB)
    if ($freeGb -lt 40) { throw "$($drive.Name) has $freeGb GB free; the lab needs about 40 GB." }
    $freeMemGb = [Math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB / 1GB)
    if ($freeMemGb -lt (2 * $Config.Vm.MemoryBytes / 1GB + 1)) { Write-Warning "Only $freeMemGb GB of memory is free; the two VMs use $(2 * $Config.Vm.MemoryBytes / 1GB) GB." }
    $alias = 'vEthernet ({0})' -f $Config.Network.SwitchName
    $clash = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.InterfaceAlias -ne $alias -and (Test-IPv4InSubnet -Address $_.IPAddress -Network $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength) })
    if ($clash.Count -gt 0) { throw "The lab subnet is already in use on $($clash[0].InterfaceAlias) ($($clash[0].IPAddress))." }
    foreach ($name in @($Forest.VMName, $Child.VMName)) { [void] (Assert-OwnVM $name) }
    $wslConfig = Join-Path $env:USERPROFILE '.wslconfig'
    if (-not ((Test-Path -LiteralPath $wslConfig) -and ((Get-Content -LiteralPath $wslConfig -Raw) -match '(?im)^\s*networkingMode\s*=\s*mirrored'))) {
        Write-Warning "WSL isn't set to mirrored networking in $wslConfig, so WSL won't reach the lab. See README.md."
    }
    Write-Host "LabPath $full, $freeGb GB free"
}

$Stages.Iso = {
    Write-Stage 'ISO'
    Write-Host (Get-ResolvedIsoPath -Download)
}

$Stages.Secrets = {
    Write-Stage 'Secrets'
    if (Test-Path -LiteralPath $SecretsPath) {
        $existing = Read-LabSecretSet -Path $SecretsPath
        $missing = @((Get-LabSecretSpec -Config $Config).Keys | Where-Object { -not $existing.ContainsKey($_) })
        if ($missing.Count -eq 0) { Write-Host "$SecretsPath exists"; return }
        $fresh = New-LabSecretSet -Config $Config
        foreach ($k in $missing) { $existing[$k] = $fresh[$k] }
        Save-LabSecretSet -Secrets $existing -Path $SecretsPath
        Write-Host "Added $($missing -join ', ') to $SecretsPath"
    } else {
        Save-LabSecretSet -Secrets (New-LabSecretSet -Config $Config) -Path $SecretsPath
        Write-Host "Wrote $SecretsPath"
    }
    $script:Secrets = $null
}

$Stages.BaseImage = {
    Write-Stage "Base image ($Flavor)"
    if (Test-Path -LiteralPath $BaseImagePath) { Write-Host "$BaseImagePath exists"; return }
    New-BaseImage -Iso (Get-ResolvedIsoPath) -Path $BaseImagePath
    Write-Host "Wrote $BaseImagePath"
}

$Stages.Network = {
    Write-Stage 'Network'
    $name = $Config.Network.SwitchName
    $switch = Get-VMSwitch -Name $name -ErrorAction SilentlyContinue
    if (-not $switch) { [void] (New-VMSwitch -Name $name -SwitchType Internal) }
    elseif ($switch.SwitchType -ne 'Internal') { throw "Switch '$name' exists but is $($switch.SwitchType), not Internal." }
    $alias = 'vEthernet ({0})' -f $name
    if (-not (Get-NetIPAddress -InterfaceAlias $alias -IPAddress $Config.Network.HostAddress -ErrorAction SilentlyContinue)) {
        [void] (New-NetIPAddress -InterfaceAlias $alias -IPAddress $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength)
    }
    $nat = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object {
        $_.InternalIPInterfaceAddressPrefix -and (Test-IPv4InSubnet -Address ($_.InternalIPInterfaceAddressPrefix -split '/')[0] -Network $Config.Network.HostAddress -PrefixLength $Config.Network.PrefixLength) })
    if ($nat.Count -gt 0) { throw "NAT '$($nat[0].Name)' covers the lab subnet. Remove it: the DCs must not reach other networks." }
    if ((Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4).Forwarding -eq 'Enabled') {
        throw "IP forwarding is enabled on $alias. Disable it: the DCs must not reach other networks."
    }
    Write-Host "$alias has $($Config.Network.HostAddress)/$($Config.Network.PrefixLength)"
}

$Stages.VMs = {
    Write-Stage 'VMs'
    New-LabVM $Forest
    New-LabVM $Child
}

$Stages.Forest = {
    Write-Stage "Forest root $($Forest.DnsName) on $($Forest.VMName)"
    $cred = Resolve-GuestCredential $Forest
    Invoke-LabGuest -VMName $Forest.VMName -Credential $cred -ScriptBlock $SetAddress `
        -ArgumentList @($Forest.Address, $Config.Network.PrefixLength, @('127.0.0.1'))
    $isDc = Invoke-LabGuest -VMName $Forest.VMName -Credential $cred -ScriptBlock $InstallFeature
    if (-not $isDc) {
        $dsrm = Get-LabCredential -UserName 'dsrm' -Secrets (Get-Secrets) -Secret $Config.Forest.DsrmSecret
        Write-Host 'Promoting to the forest root domain controller'
        Invoke-LabGuest -VMName $Forest.VMName -Credential $cred -ScriptBlock $InstallForest `
            -ArgumentList @($Forest.DnsName, $Forest.NetbiosName, $dsrm)
        Restart-LabVM $Forest.VMName
    }
    $cred = Wait-Domain $Forest
    Invoke-LabGuest -VMName $Forest.VMName -Credential $cred -ScriptBlock $ConfigureDomain `
        -ArgumentList @($Forest.Address, $Forest.DnsName, $Config.LockoutPolicy, $Config.Forest.UpnSuffixes)
    Set-LdapSigning $Forest $cred
    Set-DomainAccounts $Forest $cred
}

$Stages.Child = {
    Write-Stage "Child domain $($Child.DnsName) on $($Child.VMName)"
    $cred = Resolve-GuestCredential $Child
    Invoke-LabGuest -VMName $Child.VMName -Credential $cred -ScriptBlock $SetAddress `
        -ArgumentList @($Child.Address, $Config.Network.PrefixLength, @($Forest.Address, '127.0.0.1'))
    $isDc = Invoke-LabGuest -VMName $Child.VMName -Credential $cred -ScriptBlock $InstallFeature
    if (-not $isDc) {
        [void] (Wait-LabGuest -VMName $Child.VMName -Credential $cred -Activity "DNS for $($Forest.DnsName)" -ArgumentList @($Forest.DnsName) `
            -ScriptBlock { param($Parent) [void] (Resolve-DnsName -Type SRV "_ldap._tcp.dc._msdcs.$Parent" -ErrorAction Stop) })
        $parent = Get-LabCredential -UserName ('Administrator@{0}' -f $Forest.DnsName) -Secrets (Get-Secrets) -Secret $Forest.AdminSecret
        $dsrm = Get-LabCredential -UserName 'dsrm' -Secrets (Get-Secrets) -Secret $Config.Child.DsrmSecret
        Write-Host 'Promoting to the child domain controller'
        Invoke-LabGuest -VMName $Child.VMName -Credential $cred -ScriptBlock $InstallChild `
            -ArgumentList @($Config.Child.DomainLabel, $Forest.DnsName, $Child.NetbiosName, $parent, $dsrm)
        Restart-LabVM $Child.VMName
    }
    $cred = Wait-Domain $Child
    Invoke-LabGuest -VMName $Child.VMName -Credential $cred -ScriptBlock $ConfigureDomain `
        -ArgumentList @($Child.Address, $Child.DnsName, $Config.LockoutPolicy, @())
    Set-LdapSigning $Child $cred
    Set-DomainAccounts $Child $cred
}

$Stages.Verify = {
    Write-Stage 'Verify'
    $failed = 0
    foreach ($check in @(@($Forest.Address, 389), @($Forest.Address, 3268), @($Child.Address, 389))) {
        $open = Test-TcpPort -Address $check[0] -Port $check[1]
        Write-Host ('{0}:{1} reachable: {2}' -f $check[0], $check[1], $open)
        if (-not $open) { $failed++ }
    }
    if ($failed) { throw 'A domain controller is not reachable from the host.' }

    foreach ($domain in @($Forest, $Child)) {
        $cred = (Get-AdminCredentials $domain)[0]
        $policy = Invoke-LabGuest -VMName $domain.VMName -Credential $cred -ArgumentList @($domain.Address) `
            -ScriptBlock { param($Server) (Get-ADDefaultDomainPasswordPolicy -Server $Server).LockoutThreshold }
        Write-Host ('{0} lockout threshold: {1}' -f $domain.DnsName, $policy)
        if ($policy -ne $Config.LockoutPolicy.Threshold) { $failed++ }
        foreach ($account in @($Config.Accounts | Where-Object { $_.Domain -eq $domain.NetbiosName })) {
            $a = Invoke-LabGuest -VMName $domain.VMName -Credential $cred -ScriptBlock $ReadAccount `
                -ArgumentList @($domain.Address, ('CN=Users,' + $domain.DistinguishedName), $account.Sam)
            $label = '{0}\{1}' -f $domain.NetbiosName, $account.Sam
            if ($null -eq $a) { Write-Host "${label}: missing"; $failed++; continue }
            $ok = $a.Upn -eq $account.Upn -and $a.Enabled -and $a.PasswordNeverExpires -and -not $a.LockedOut
            Write-Host ('{0}: {1}, UPN {2}, msDS-PrincipalName {3}{4}' -f $label, $a.DN, $a.Upn, $a.PrincipalName, $(if ($ok) { '' } else { ' (NOT OK)' }))
            if (-not $ok) { $failed++ }
        }
    }
    if ($failed) { throw "$failed account or policy checks failed." }

    # One bind per endpoint as the lookup account. A wrong password counts
    # towards its lockout, so stop at the first failure.
    $lookup = $Config.Accounts | Where-Object { $_.Domain -eq $Config.LookupAccount.Domain -and $_.Sam -eq $Config.LookupAccount.Sam }
    $cred = Get-LabCredential -UserName ('{0}\{1}' -f $lookup.Domain, $lookup.Sam) -Secrets (Get-Secrets) -Secret $lookup.Secret
    $amerUser = '{0}\USER' -f $Forest.NetbiosName
    $emeaUser = '{0}\USER' -f $Child.NetbiosName
    foreach ($check in @(@($Forest.Address, 389, $Forest.DistinguishedName, @($amerUser)),
                         @($Child.Address, 389, $Child.DistinguishedName, @($emeaUser)),
                         @($Forest.Address, 3268, $Forest.DistinguishedName, @($amerUser, $emeaUser)))) {
        if (-not (Test-LdapEndpoint -Server $check[0] -Port $check[1] -Base $check[2] -Credential $cred -Expected $check[3])) {
            throw 'An LDAP check failed.'
        }
    }
}

$Stages.HandOff = {
    Write-Stage 'Hand off to WSL'
    $keys = @(@($Forest.AdminSecret, $Child.AdminSecret) + @($Config.Accounts | ForEach-Object { $_.Secret })) | Select-Object -Unique
    $text = ConvertTo-ErlangSecretFile -Secrets (Get-Secrets) -Keys $keys
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { throw 'wsl.exe not found.' }
    $text | & wsl.exe -e sh -c 'umask 077; tr -d ''\r'' > ~/ad-lab-secrets.config'
    if ($LASTEXITCODE -ne 0) { throw "Writing ~/ad-lab-secrets.config in WSL failed with $LASTEXITCODE." }
    $escript = (& wsl.exe -e wslpath -a (Join-Path $PSScriptRoot 'escript\adlab.escript')) -join ''
    Write-Host 'Wrote ~/ad-lab-secrets.config in WSL (mode 600). Check the lab from WSL with:'
    Write-Host "  escript '$escript' check ~/ad-lab-secrets.config"
}

$Stages.Baseline = {
    Write-Stage 'Baseline checkpoint'
    $names = @($Forest.VMName, $Child.VMName)
    $have = @($names | Where-Object { Get-VMSnapshot -VMName $_ -Name baseline -ErrorAction SilentlyContinue })
    if ($have.Count -eq 2) { Write-Host 'Both VMs have a baseline checkpoint'; return }
    if ($have.Count -eq 1) { throw "Only $($have[0]) has a baseline checkpoint. Remove it, then run this stage again: restoring one DC without the other breaks replication." }
    Stop-LabDomainControllers -Forest $Forest -Child $Child
    foreach ($n in $names) { Checkpoint-VM -Name $n -SnapshotName baseline }
    Start-LabDomainControllers -Forest $Forest -Child $Child -Secrets (Get-Secrets)
    Write-Host 'Checkpointed both VMs as baseline'
}

$logDir = Join-Path $LabPath 'logs'
[void] (New-Item -ItemType Directory -Force -Path $logDir)
Start-Transcript -Path (Join-Path $logDir ('New-AdLab-{0}.log' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) | Out-Null
try {
    $run = if ($Stage) { @($Stage) } else { @($Stages.Keys) }
    if ($run[0] -ne 'Preflight') { . $Stages.Preflight }
    foreach ($name in $run) { . $Stages[$name] }
} finally {
    Stop-Transcript | Out-Null
}
