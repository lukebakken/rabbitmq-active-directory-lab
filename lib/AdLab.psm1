Set-StrictMode -Version 3.0

# Passwords also travel inside Erlang binaries, XML and a POSIX shell pipe, so
# the alphabet leaves out quotes, backslashes, XML metacharacters and `$`.
$script:PasswordSymbols = '!#%*+-=?@_.,:'
$script:PasswordAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' + $script:PasswordSymbols
$script:PasswordPattern = '^[A-Za-z0-9!#%*+\-=?@_.,:]+$'
$script:GptTypeBasicData = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
$script:DefaultDomainControllersPolicy = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'

#region Configuration

function Get-LabConfig
{
    <#
    .SYNOPSIS
    Reads the lab settings from a PowerShell data file such as Lab.psd1.
    #>
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory)]
        [string] $Path
    )

    Import-PowerShellDataFile -Path $Path
}

function ConvertTo-LabDomainDN
{
    <#
    .SYNOPSIS
    Converts a DNS domain name to the distinguished name of its naming context.

    .EXAMPLE
    ConvertTo-LabDomainDN -DnsName 'amer.example.test'
    Returns DC=amer,DC=example,DC=test.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [string] $DnsName
    )

    ($DnsName.Split('.') | ForEach-Object { 'DC=' + $_ }) -join ','
}

function Get-LabDomain
{
    <#
    .SYNOPSIS
    Returns the settings of one lab domain, by NetBIOS name.

    .DESCRIPTION
    The result is a hashtable with NetbiosName, DnsName, DistinguishedName,
    Address, VMName and AdminSecret.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Config,

        [Parameter(Mandatory)]
        [string] $NetbiosName
    )

    $forest = $Config.Forest
    $child = $Config.Child
    if ($NetbiosName -eq $forest.NetbiosName)
    {
        $dnsName = $forest.DomainName
        $settings = $forest
    }
    elseif ($NetbiosName -eq $child.NetbiosName)
    {
        $dnsName = '{0}.{1}' -f $child.DomainLabel, $forest.DomainName
        $settings = $child
    }
    else
    {
        throw "Unknown domain '$NetbiosName'."
    }

    @{
        NetbiosName       = $settings.NetbiosName
        DnsName           = $dnsName
        DistinguishedName = ConvertTo-LabDomainDN -DnsName $dnsName
        Address           = $settings.Address
        VMName            = $settings.VMName
        AdminSecret       = $settings.AdminSecret
    }
}

#endregion

#region Passwords and secrets

function Get-LabSecretSpec
{
    <#
    .SYNOPSIS
    Lists every secret the lab needs, with the account names its password must avoid.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Config
    )

    $spec = [ordered]@{}
    foreach ($key in @($Config.Forest.AdminSecret, $Config.Child.AdminSecret, $Config.Forest.DsrmSecret, $Config.Child.DsrmSecret))
    {
        $spec[$key] = @('Administrator')
    }
    foreach ($account in $Config.Accounts)
    {
        if (-not $spec.Contains($account.Secret))
        {
            $spec[$account.Secret] = @()
        }
        $spec[$account.Secret] = @($spec[$account.Secret]) + @($account.Sam, $account.Name)
    }
    $spec
}

function Get-LabForbiddenFragment
{
    <#
    .SYNOPSIS
    Returns every three-character piece of the given names, in lower case.

    .DESCRIPTION
    The domain password filter rejects a password that contains the account
    name, or a token of three or more characters from the display name.
    Rejecting every three-character piece of either is stricter.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param
    (
        [AllowEmptyCollection()]
        [string[]] $Name = @()
    )

    $fragments = @()
    foreach ($n in $Name)
    {
        $lower = $n.ToLowerInvariant()
        for ($i = 0; $i -le $lower.Length - 3; $i++)
        {
            $fragments += $lower.Substring($i, 3)
        }
    }
    $fragments | Sort-Object -Unique
}

function Test-LabPassword
{
    <#
    .SYNOPSIS
    Tests that a password suits the lab: length, character classes, alphabet and account names.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password',
        Justification = 'Checks generated passwords, which go into unattend.xml and an Erlang file as text.')]
    [OutputType([bool])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Password,

        [AllowEmptyCollection()]
        [string[]] $AvoidName = @()
    )

    if ($Password.Length -lt 14 -or $Password -cnotmatch $script:PasswordPattern)
    {
        return $false
    }
    foreach ($class in @('[A-Z]', '[a-z]', '[0-9]'))
    {
        if ($Password -cnotmatch $class)
        {
            return $false
        }
    }
    if ($Password.IndexOfAny($script:PasswordSymbols.ToCharArray()) -lt 0)
    {
        return $false
    }
    $lower = $Password.ToLowerInvariant()
    foreach ($fragment in (Get-LabForbiddenFragment -Name $AvoidName))
    {
        if ($lower.Contains($fragment))
        {
            return $false
        }
    }
    $true
}

function New-LabPassword
{
    <#
    .SYNOPSIS
    Generates a random password that passes Test-LabPassword.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Returns a value and changes no state.')]
    [OutputType([string])]
    param
    (
        [ValidateRange(14, 128)]
        [int] $Length = 20,

        [AllowEmptyCollection()]
        [string[]] $AvoidName = @()
    )

    $alphabet = $script:PasswordAlphabet
    $limit = 256 - (256 % $alphabet.Length)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object -TypeName byte[] -ArgumentList 64
    try
    {
        while ($true)
        {
            $sb = New-Object -TypeName System.Text.StringBuilder
            while ($sb.Length -lt $Length)
            {
                $rng.GetBytes($buffer)
                foreach ($b in $buffer)
                {
                    if ($sb.Length -ge $Length)
                    {
                        break
                    }
                    # Rejection sampling keeps every character equally likely.
                    if ($b -lt $limit)
                    {
                        [void] $sb.Append($alphabet[$b % $alphabet.Length])
                    }
                }
            }
            $candidate = $sb.ToString()
            if (Test-LabPassword -Password $candidate -AvoidName $AvoidName)
            {
                return $candidate
            }
        }
    }
    finally
    {
        $rng.Dispose()
    }
}

function ConvertFrom-LabSecureString
{
    <#
    .SYNOPSIS
    Returns the plain text of a SecureString.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [System.Security.SecureString] $SecureString
    )

    (New-Object -TypeName System.Net.NetworkCredential -ArgumentList '', $SecureString).Password
}

function ConvertTo-LabSecureString
{
    <#
    .SYNOPSIS
    Returns a read-only SecureString holding the given text.
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Text
    )

    $s = New-Object -TypeName System.Security.SecureString
    foreach ($c in $Text.ToCharArray())
    {
        $s.AppendChar($c)
    }
    $s.MakeReadOnly()
    $s
}

function New-LabSecretSet
{
    <#
    .SYNOPSIS
    Generates a password for every secret the lab needs.

    .OUTPUTS
    A hashtable of secret name to SecureString.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Returns a value and changes no state.')]
    [OutputType([hashtable])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Config
    )

    $secrets = @{}
    $spec = Get-LabSecretSpec -Config $Config
    foreach ($key in $spec.Keys)
    {
        $secrets[$key] = ConvertTo-LabSecureString -Text (New-LabPassword -AvoidName $spec[$key])
    }
    $secrets
}

function Save-LabSecretSet
{
    <#
    .SYNOPSIS
    Saves the secrets to a file that only the current Windows account on this computer can read.

    .DESCRIPTION
    Export-Clixml encrypts each SecureString with DPAPI.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $SecretSet,

        [Parameter(Mandatory)]
        [string] $Path
    )

    if ($PSCmdlet.ShouldProcess($Path, 'Save the lab secrets'))
    {
        @{ Format = 1; Secrets = $SecretSet } | Export-Clixml -Path $Path
    }
}

function Read-LabSecretSet
{
    <#
    .SYNOPSIS
    Reads secrets saved by Save-LabSecretSet.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Path
    )

    $data = Import-Clixml -Path $Path
    if ($data.Format -ne 1)
    {
        throw "Unknown secrets format in $Path."
    }
    $data.Secrets
}

function Get-LabCredential
{
    <#
    .SYNOPSIS
    Returns a PSCredential for a user name and a named secret.
    #>
    [CmdletBinding()]
    [OutputType([pscredential])]
    param
    (
        [Parameter(Mandatory)]
        [string] $UserName,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet,

        [Parameter(Mandatory)]
        [string] $SecretName
    )

    if (-not $SecretSet.ContainsKey($SecretName))
    {
        throw "No secret named '$SecretName'."
    }
    New-Object -TypeName System.Management.Automation.PSCredential -ArgumentList $UserName, $SecretSet[$SecretName]
}

function Get-LabAdminCredential
{
    <#
    .SYNOPSIS
    Returns the domain administrator credential of a lab domain, then the local one.

    .DESCRIPTION
    Before promotion only the local administrator exists, afterwards only the
    domain one. Both have the same password.
    #>
    [CmdletBinding()]
    [OutputType([pscredential])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet
    )

    Get-LabCredential -UserName ('{0}\Administrator' -f $Domain.NetbiosName) -SecretSet $SecretSet -SecretName $Domain.AdminSecret
    Get-LabCredential -UserName 'Administrator' -SecretSet $SecretSet -SecretName $Domain.AdminSecret
}

#endregion

#region File formats

function ConvertTo-LabUnattendXml
{
    <#
    .SYNOPSIS
    Fills in the unattend.xml template for one VM.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Template,

        [Parameter(Mandatory)]
        [string] $ComputerName,

        [Parameter(Mandatory)]
        [string] $TimeZone,

        [Parameter(Mandatory)]
        [System.Security.SecureString] $AdministratorPassword
    )

    # With `PlainText` false, Setup expects Base64 of the UTF-16LE password
    # followed by the literal `AdministratorPassword`. It hides the value from
    # a casual look, nothing more.
    $plain = ConvertFrom-LabSecureString -SecureString $AdministratorPassword
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($plain + 'AdministratorPassword'))
    $xml = $Template.Replace('{{ComputerName}}', [System.Security.SecurityElement]::Escape($ComputerName))
    $xml = $xml.Replace('{{TimeZone}}', [System.Security.SecurityElement]::Escape($TimeZone))
    $xml.Replace('{{AdministratorPassword}}', $encoded)
}

function ConvertTo-LabErlangSecretFile
{
    <#
    .SYNOPSIS
    Returns the secrets file that the escripts read.

    .DESCRIPTION
    The text is ASCII only, so a native-command pipe in Windows PowerShell 5.1
    passes it unchanged.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $SecretSet,

        [Parameter(Mandatory)]
        [string[]] $Key
    )

    $entries = foreach ($k in $Key)
    {
        if ($k -cnotmatch '^[a-z0-9-]+$')
        {
            throw "Secret name '$k' must be lower-case ASCII."
        }
        $plain = ConvertFrom-LabSecureString -SecureString $SecretSet[$k]
        if ($plain -cnotmatch $script:PasswordPattern)
        {
            throw "Secret '$k' has characters the escripts can't read."
        }
        '{{"{0}", <<"{1}">>}}' -f $k, $plain
    }
    $lines = @(
        '%% Generated by New-AdLab.ps1. Lab passwords: keep this file out of any repository.',
        ('{passwords, [' + ($entries -join (",`n" + (' ' * 13))) + ']}.')
    )
    ($lines -join "`n") + "`n"
}

function ConvertFrom-LabDismWimInfo
{
    <#
    .SYNOPSIS
    Parses the output of `dism.exe /English /Get-WimInfo` into index and name pairs.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param
    (
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string[]] $Line
    )

    $index = $null
    foreach ($l in $Line)
    {
        if ($l -match '^\s*Index\s*:\s*(\d+)\s*$')
        {
            $index = [int] $Matches[1]
        }
        elseif ($l -match '^\s*Name\s*:\s*(.+?)\s*$' -and $null -ne $index)
        {
            [pscustomobject] @{ Index = $index; Name = $Matches[1] }
            $index = $null
        }
    }
}

function Merge-LabSecurityTemplateValue
{
    <#
    .SYNOPSIS
    Adds or replaces values in the [Registry Values] section of a security template such as GptTmpl.inf.

    .OUTPUTS
    The new lines, or nothing if the template already has the values.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param
    (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]] $Line,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Value
    )

    $out = New-Object -TypeName System.Collections.Generic.List[string]
    foreach ($l in $Line)
    {
        $out.Add($l)
    }
    $changed = $false
    $section = -1
    for ($i = 0; $i -lt $out.Count; $i++)
    {
        if ($out[$i].Trim() -ieq '[Registry Values]')
        {
            $section = $i
            break
        }
    }
    if ($section -lt 0)
    {
        $out.Add('[Registry Values]')
        $section = $out.Count - 1
        $changed = $true
    }
    foreach ($name in $Value.Keys)
    {
        $wanted = '{0}={1}' -f $name, $Value[$name]
        $found = $false
        for ($i = $section + 1; $i -lt $out.Count -and -not $out[$i].StartsWith('['); $i++)
        {
            if ($out[$i].StartsWith($name + '=', [System.StringComparison]::OrdinalIgnoreCase))
            {
                $found = $true
                if ($out[$i] -ne $wanted)
                {
                    $out[$i] = $wanted
                    $changed = $true
                }
            }
        }
        if (-not $found)
        {
            $out.Insert($section + 1, $wanted)
            $changed = $true
        }
    }
    if ($changed)
    {
        $out
    }
}

#endregion

#region Host helpers

function Select-LabFreeDriveLetter
{
    <#
    .SYNOPSIS
    Picks unused drive letters, starting from Z.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param
    (
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Used,

        [ValidateRange(1, 23)]
        [int] $Count = 1
    )

    $free = @()
    foreach ($code in 90..68)
    {
        $letter = [string][char] $code
        if ($Used -notcontains $letter)
        {
            $free += $letter
        }
        if ($free.Count -eq $Count)
        {
            return $free
        }
    }
    throw 'Not enough free drive letters.'
}

function Test-LabIPv4InSubnet
{
    <#
    .SYNOPSIS
    Tests whether an IPv4 address is inside a subnet.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Address,

        [Parameter(Mandatory)]
        [string] $Network,

        [Parameter(Mandatory)]
        [ValidateRange(0, 32)]
        [int] $PrefixLength
    )

    $a = [System.Net.IPAddress]::Parse($Address).GetAddressBytes()
    $n = [System.Net.IPAddress]::Parse($Network).GetAddressBytes()
    $bits = $PrefixLength
    for ($i = 0; $i -lt 4; $i++)
    {
        $take = [Math]::Min(8, [Math]::Max(0, $bits))
        $mask = [byte] ((0xFF -shl (8 - $take)) -band 0xFF)
        if (($a[$i] -band $mask) -ne ($n[$i] -band $mask))
        {
            return $false
        }
        $bits -= 8
    }
    $true
}

function Test-LabTcpPort
{
    <#
    .SYNOPSIS
    Tests whether a TCP port accepts a connection within a timeout.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Address,

        [Parameter(Mandatory)]
        [int] $Port,

        [int] $TimeoutMilliseconds = 3000
    )

    $client = New-Object -TypeName System.Net.Sockets.TcpClient
    try
    {
        $task = $client.ConnectAsync($Address, $Port)
        $task.Wait($TimeoutMilliseconds) -and $client.Connected
    }
    catch
    {
        $false
    }
    finally
    {
        $client.Dispose()
    }
}

function Write-LabStage
{
    <#
    .SYNOPSIS
    Writes a stage heading.
    #>
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory)]
        [string] $Name
    )

    Write-LabMessage -Message "`n== $Name"
}

function Write-LabMessage
{
    <#
    .SYNOPSIS
    Writes a progress message to the host and the information stream.

    .DESCRIPTION
    Uses Write-Host because Windows PowerShell 5.1 leaves Write-Information
    output out of transcripts.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '',
        Justification = 'Windows PowerShell 5.1 transcripts only record Write-Host.')]
    param
    (
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Message
    )

    Write-Host -Object $Message
}

function Get-LabVMOwnership
{
    <#
    .SYNOPSIS
    Tells whether a VM is missing, belongs to this lab, or belongs to something else.

    .DESCRIPTION
    Returns Missing, Owned or Foreign. A VM belongs to the lab when its
    configuration and all of its disks, of which it has at least one, are under VmRoot.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Name,

        [Parameter(Mandatory)]
        [string] $VmRoot
    )

    $vm = Get-VM -Name $Name -ErrorAction SilentlyContinue
    if (-not $vm)
    {
        return 'Missing'
    }
    $own = [System.IO.Path]::GetFullPath($VmRoot).TrimEnd('\') + '\'
    $paths = @($vm.ConfigurationLocation) + @(Get-VMHardDiskDrive -VMName $Name | ForEach-Object { $_.Path })
    if ($paths.Count -lt 2)
    {
        return 'Foreign'
    }
    foreach ($path in $paths)
    {
        if (-not ([System.IO.Path]::GetFullPath($path) + '\').StartsWith($own, [System.StringComparison]::OrdinalIgnoreCase))
        {
            return 'Foreign'
        }
    }
    'Owned'
}

#endregion

#region ISO and base image

function Get-LabIsoPath
{
    <#
    .SYNOPSIS
    Returns the path of the installation ISO, and checks its SHA-256.

    .DESCRIPTION
    Without IsoPath, uses the ISO in LabPath\iso and checks it against the
    hash in Lab.psd1. With IsoPath, checks the hash only if IsoSha256 is given.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Config,

        [Parameter(Mandatory)]
        [string] $LabPath,

        [string] $IsoPath,

        [string] $IsoSha256
    )

    if (-not $IsoPath)
    {
        $IsoPath = Join-Path -Path (Join-Path -Path $LabPath -ChildPath 'iso') -ChildPath $Config.Iso.FileName
        if (-not $IsoSha256)
        {
            $IsoSha256 = $Config.Iso.Sha256
        }
    }
    if (-not (Test-Path -LiteralPath $IsoPath))
    {
        throw "No ISO at $IsoPath. Run the Iso stage or pass -IsoPath."
    }
    if ($IsoSha256)
    {
        Write-Verbose -Message "Checking the SHA-256 of $IsoPath"
        $hash = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256).Hash
        if ($hash -ne $IsoSha256.ToUpperInvariant())
        {
            throw "SHA-256 of $IsoPath is $hash, expected $IsoSha256."
        }
    }
    $IsoPath
}

function Save-LabIso
{
    <#
    .SYNOPSIS
    Downloads the evaluation ISO into LabPath\iso and checks its SHA-256.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Config,

        [Parameter(Mandatory)]
        [string] $LabPath
    )

    $dir = Join-Path -Path $LabPath -ChildPath 'iso'
    $path = Join-Path -Path $dir -ChildPath $Config.Iso.FileName
    if (Test-Path -LiteralPath $path)
    {
        return $path
    }
    if (-not $PSCmdlet.ShouldProcess($Config.Iso.Url, "Download to $path"))
    {
        return
    }
    [void] (New-Item -ItemType Directory -Force -Path $dir)
    $partial = $path + '.partial'
    Write-LabMessage -Message "Downloading $($Config.Iso.Url)"
    # Start-BitsTransfer failed with E_HANDLE when elevated in the first build,
    # and the progress bar makes Invoke-WebRequest in Windows PowerShell 5.1 very slow.
    $progress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try
    {
        Invoke-WebRequest -Uri $Config.Iso.Url -OutFile $partial -UseBasicParsing
    }
    finally
    {
        $ProgressPreference = $progress
    }
    $hash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash
    if ($hash -ne $Config.Iso.Sha256)
    {
        Remove-Item -LiteralPath $partial -Force
        throw "Downloaded ISO has SHA-256 $hash, expected $($Config.Iso.Sha256). Microsoft may have replaced it; download it from the Evaluation Center and pass -IsoPath."
    }
    Move-Item -LiteralPath $partial -Destination $path
    $path
}

function New-LabBaseImage
{
    <#
    .SYNOPSIS
    Applies one Windows image from the ISO to a new, never-booted VHDX with a UEFI layout.

    .DESCRIPTION
    The layout is MSR, EFI and Windows: `convert gpt` creates the MSR partition
    first. The finished disk is marked read-only, because every lab VM
    uses it as the parent of a differencing disk.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [string] $IsoPath,

        [Parameter(Mandatory)]
        [string] $ImageName,

        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [uint64] $SizeBytes
    )

    if (-not $PSCmdlet.ShouldProcess($Path, "Create a base image of '$ImageName'"))
    {
        return
    }
    $image = Mount-DiskImage -ImagePath $IsoPath -PassThru
    try
    {
        $isoLetter = ($image | Get-Volume).DriveLetter
        if (-not $isoLetter)
        {
            throw "$IsoPath is mounted without a drive letter. Dismount it, or turn on automount, and try again."
        }
        $wim = '{0}:\sources\install.wim' -f $isoLetter
        $info = @(ConvertFrom-LabDismWimInfo -Line (& dism.exe /English /Get-WimInfo "/WimFile:$wim"))
        if ($LASTEXITCODE -ne 0)
        {
            throw "dism.exe /Get-WimInfo failed with $LASTEXITCODE."
        }
        $match = @($info | Where-Object { $_.Name -eq $ImageName })
        if ($match.Count -ne 1)
        {
            throw "No image named '$ImageName' in $IsoPath. Available: $(($info | ForEach-Object { $_.Name }) -join '; ')"
        }

        # New-VHD and Mount-VHD need the .vhdx extension.
        $partial = [System.IO.Path]::ChangeExtension($Path, '.partial.vhdx')
        if (Test-Path -LiteralPath $partial)
        {
            # A run that was killed may have left it attached.
            Dismount-VHD -Path $partial -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $partial -Force
        }
        [void] (New-Item -ItemType Directory -Force -Path (Split-Path -Path $Path -Parent))
        [void] (New-VHD -Path $partial -SizeBytes $SizeBytes -Dynamic)
        $disk = Mount-VHD -Path $partial -NoDriveLetter -Passthru | Get-Disk
        try
        {
            $used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() })
            # An elevated session doesn't see the drives mapped in the user's normal session.
            if (Test-Path -LiteralPath 'HKCU:\Network')
            {
                $used += @(Get-ChildItem -LiteralPath 'HKCU:\Network' | ForEach-Object { $_.PSChildName.ToUpperInvariant() })
            }
            $letters = @(Select-LabFreeDriveLetter -Used $used -Count 2)
            $system = $letters[0]
            $windows = $letters[1]
            $script = @(
                "select disk $($disk.Number)",
                'convert gpt',
                'create partition efi size=260',
                'format quick fs=fat32 label="System"',
                "assign letter=$system",
                'create partition primary',
                'format quick fs=ntfs label="Windows"',
                "assign letter=$windows",
                'exit'
            )
            $scriptFile = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('adlab-diskpart-{0}.txt' -f [guid]::NewGuid())
            Set-Content -LiteralPath $scriptFile -Value $script -Encoding Ascii
            try
            {
                & diskpart.exe /s $scriptFile | Write-Verbose
                if ($LASTEXITCODE -ne 0)
                {
                    throw "diskpart.exe failed with $LASTEXITCODE."
                }
            }
            finally
            {
                Remove-Item -LiteralPath $scriptFile -Force
            }

            Write-LabMessage -Message "Applying '$ImageName' (index $($match[0].Index))"
            & dism.exe /English /Apply-Image "/ImageFile:$wim" "/Index:$($match[0].Index)" "/ApplyDir:${windows}:\" | Write-Verbose
            if ($LASTEXITCODE -ne 0)
            {
                throw "dism.exe /Apply-Image failed with $LASTEXITCODE."
            }
            # The image's bcdboot.exe loads the image's bcrypt.dll, which the host rejects with 0xC0E90002.
            # cmd.exe merges stderr, because Windows PowerShell 5.1 turns redirected stderr into errors.
            $bcdboot = Join-Path -Path ([Environment]::SystemDirectory) -ChildPath 'bcdboot.exe'
            & cmd.exe /d /c "`"$bcdboot`" ${windows}:\Windows /s ${system}: /f UEFI /v 2>&1" | Write-Verbose
            if ($LASTEXITCODE -ne 0)
            {
                throw "bcdboot.exe failed with $LASTEXITCODE."
            }
        }
        finally
        {
            # Windows keeps a letter given to an EFI partition after the disk is gone.
            Get-Partition -DiskNumber $disk.Number | Where-Object { $_.DriveLetter } | ForEach-Object {
                [void] (& mountvol.exe "$($_.DriveLetter):" /D)
            }
            Dismount-VHD -Path $partial
        }
        Move-Item -LiteralPath $partial -Destination $Path
        Set-ItemProperty -LiteralPath $Path -Name IsReadOnly -Value $true
    }
    finally
    {
        [void] (Dismount-DiskImage -ImagePath $IsoPath)
    }
}

#endregion

#region VMs

function New-LabVM
{
    <#
    .SYNOPSIS
    Creates and starts one lab VM on a differencing disk with its own unattend.xml.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [hashtable] $Config,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet,

        [Parameter(Mandatory)]
        [string] $VmRoot,

        [Parameter(Mandatory)]
        [string] $BaseImagePath,

        [Parameter(Mandatory)]
        [string] $TemplatePath
    )

    $name = $Domain.VMName
    if (-not $PSCmdlet.ShouldProcess($name, 'Create and start the VM'))
    {
        return
    }
    $switch = Get-VMSwitch -Name $Config.Network.SwitchName -ErrorAction SilentlyContinue
    if (-not $switch -or $switch.SwitchType -ne 'Internal')
    {
        throw "Switch '$($Config.Network.SwitchName)' is missing or not Internal. Run the Network stage first."
    }
    $dir = Join-Path -Path $VmRoot -ChildPath $name
    $vhd = Join-Path -Path $dir -ChildPath "$name.vhdx"
    # A disk without a VM is left over from a failed run and may have booted.
    if (Test-Path -LiteralPath $vhd)
    {
        Dismount-VHD -Path $vhd -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $vhd -Force
    }
    [void] (New-Item -ItemType Directory -Force -Path $dir)
    [void] (New-VHD -Path $vhd -ParentPath $BaseImagePath -Differencing)

    $template = Get-Content -LiteralPath $TemplatePath -Raw -Encoding UTF8
    $xml = ConvertTo-LabUnattendXml -Template $template -ComputerName $name -TimeZone $Config.Vm.TimeZone `
        -AdministratorPassword $SecretSet[$Domain.AdminSecret]
    # A folder rather than a drive letter, so that Explorer doesn't react to a new drive.
    $mount = Join-Path -Path $dir -ChildPath 'mount'
    [void] (New-Item -ItemType Directory -Force -Path $mount)
    $disk = Mount-VHD -Path $vhd -NoDriveLetter -Passthru | Get-Disk
    $partition = $null
    try
    {
        $partition = Get-Partition -DiskNumber $disk.Number | Where-Object { $_.GptType -eq $script:GptTypeBasicData }
        $partition | Add-PartitionAccessPath -AccessPath $mount
        $panther = Join-Path -Path $mount -ChildPath 'Windows\Panther'
        [void] (New-Item -ItemType Directory -Force -Path $panther)
        $utf8 = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
        [System.IO.File]::WriteAllText((Join-Path -Path $panther -ChildPath 'unattend.xml'), $xml, $utf8)
    }
    finally
    {
        if ($partition)
        {
            $partition | Remove-PartitionAccessPath -AccessPath $mount -ErrorAction SilentlyContinue
        }
        Dismount-VHD -Path $vhd
        Remove-Item -LiteralPath $mount -Force -ErrorAction SilentlyContinue
    }

    [void] (New-VM -Name $name -Generation 2 -MemoryStartupBytes $Config.Vm.MemoryBytes -VHDPath $vhd `
            -SwitchName $Config.Network.SwitchName -Path $VmRoot)
    Set-VM -Name $name -ProcessorCount $Config.Vm.ProcessorCount -StaticMemory `
        -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Set-VMFirmware -VMName $name -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows
    Start-VM -Name $name
}

function Restart-LabVM
{
    <#
    .SYNOPSIS
    Shuts a VM down through its integration services, then starts it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($PSCmdlet.ShouldProcess($Name, 'Shut down and start'))
    {
        Stop-VM -Name $Name -Force
        Start-VM -Name $Name
    }
}

function Start-LabDomainController
{
    <#
    .SYNOPSIS
    Starts both DCs and waits until each answers for its domain.

    .DESCRIPTION
    The forest root DC starts first: the child DC needs it for DNS and logons.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Forest,

        [Parameter(Mandatory)]
        [hashtable] $Child,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet
    )

    foreach ($domain in @($Forest, $Child))
    {
        if ($PSCmdlet.ShouldProcess($domain.VMName, 'Start'))
        {
            Start-VM -Name $domain.VMName
            [void] (Wait-LabDomain -Domain $domain -SecretSet $SecretSet)
        }
    }
}

function Stop-LabDomainController
{
    <#
    .SYNOPSIS
    Shuts down both DCs, the child domain first.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Forest,

        [Parameter(Mandatory)]
        [hashtable] $Child,

        [switch] $TurnOff
    )

    foreach ($name in @($Child.VMName, $Forest.VMName))
    {
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if ($vm -and $vm.State -ne 'Off' -and $PSCmdlet.ShouldProcess($name, 'Stop'))
        {
            if ($TurnOff)
            {
                Stop-VM -Name $name -TurnOff -Force
            }
            else
            {
                Stop-VM -Name $name -Force
            }
        }
    }
}

#endregion

#region PowerShell Direct

function Invoke-LabGuest
{
    <#
    .SYNOPSIS
    Runs a script block in a lab VM over PowerShell Direct.
    #>
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory)]
        [string] $VMName,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [scriptblock] $ScriptBlock,

        [object[]] $ArgumentList = @()
    )

    Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
}

function Wait-LabGuest
{
    <#
    .SYNOPSIS
    Retries a PowerShell Direct call until it succeeds, and returns its result.
    #>
    [CmdletBinding()]
    param
    (
        [Parameter(Mandatory)]
        [string] $VMName,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [scriptblock] $ScriptBlock = { $env:COMPUTERNAME },

        [object[]] $ArgumentList = @(),

        [int] $TimeoutMinutes = 30,

        [string] $Activity = 'the guest'
    )

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $last = $null
    while ((Get-Date) -lt $deadline)
    {
        try
        {
            return Invoke-LabGuest -VMName $VMName -Credential $Credential -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
        }
        catch
        {
            $last = $_
            Write-Verbose -Message "$VMName, waiting for ${Activity}: $($_.Exception.Message)"
            Start-Sleep -Seconds 15
        }
    }
    throw "Timed out after $TimeoutMinutes minutes waiting for $Activity on $VMName. Last error: $last"
}

function Resolve-LabGuestCredential
{
    <#
    .SYNOPSIS
    Waits for PowerShell Direct and returns whichever administrator credential works.
    #>
    [CmdletBinding()]
    [OutputType([pscredential])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet,

        [int] $TimeoutMinutes = 30
    )

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline)
    {
        foreach ($cred in (Get-LabAdminCredential -Domain $Domain -SecretSet $SecretSet))
        {
            try
            {
                [void] (Invoke-LabGuest -VMName $Domain.VMName -Credential $cred -ScriptBlock { $env:COMPUTERNAME })
                return $cred
            }
            catch
            {
                Write-Verbose -Message "$($Domain.VMName) as $($cred.UserName): $($_.Exception.Message)"
            }
        }
        Start-Sleep -Seconds 15
    }
    throw "Timed out waiting for PowerShell Direct on $($Domain.VMName)."
}

function Wait-LabDomain
{
    <#
    .SYNOPSIS
    Waits until a DC answers for its own domain, and returns the domain administrator credential.
    #>
    [CmdletBinding()]
    [OutputType([pscredential])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet
    )

    $cred = (Get-LabAdminCredential -Domain $Domain -SecretSet $SecretSet)[0]
    $root = Wait-LabGuest -VMName $Domain.VMName -Credential $cred -Activity 'Active Directory Web Services' `
        -ArgumentList @($Domain.Address) -ScriptBlock {
        param($Server)
        # Without this, loading the module before ADWS is up prints a warning about the AD: drive.
        $env:ADPS_LoadDefaultDrive = 0
        (Get-ADDomain -Server $Server -ErrorAction Stop).DNSRoot
    }
    if ($root -ne $Domain.DnsName)
    {
        throw "$($Domain.VMName) answers for '$root', expected '$($Domain.DnsName)'."
    }
    $cred
}

#endregion

#region Domain controller configuration

function Set-LabGuestAddress
{
    <#
    .SYNOPSIS
    Gives a VM its static address and DNS servers, and deletes the unattend.xml that carried its password.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [int] $PrefixLength,

        [Parameter(Mandatory)]
        [string[]] $DnsServer
    )

    if (-not $PSCmdlet.ShouldProcess($Domain.VMName, "Set address $($Domain.Address)/$PrefixLength"))
    {
        return
    }
    $arguments = @($Domain.Address, $PrefixLength, $DnsServer)
    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
        param($Address, $PrefixLength, $DnsServer)
        $ErrorActionPreference = 'Stop'
        Remove-Item -LiteralPath 'C:\Windows\Panther\unattend.xml' -Force -ErrorAction SilentlyContinue
        $nic = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
        if ($nic.Count -ne 1)
        {
            throw "Expected one network adapter that is up, found $($nic.Count)."
        }
        $index = $nic[0].ifIndex
        if (-not (Get-NetIPAddress -InterfaceIndex $index -IPAddress $Address -ErrorAction SilentlyContinue))
        {
            Set-NetIPInterface -InterfaceIndex $index -Dhcp Disabled
            Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false
            [void] (New-NetIPAddress -InterfaceIndex $index -IPAddress $Address -PrefixLength $PrefixLength)
        }
        Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $DnsServer
    }
}

function Test-LabDomainController
{
    <#
    .SYNOPSIS
    Tells whether the VM is already a domain controller.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential
    )

    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4
    }
}

function Install-LabForest
{
    <#
    .SYNOPSIS
    Promotes a VM to the first DC of a new forest, without restarting it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '',
        Justification = 'Runs in the Windows Server guest, which has ServerManager.')]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [pscredential] $DsrmCredential
    )

    if (-not $PSCmdlet.ShouldProcess($Domain.VMName, "Create the forest $($Domain.DnsName)"))
    {
        return
    }
    $arguments = @($Domain.DnsName, $Domain.NetbiosName, $DsrmCredential)
    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
        param($DomainName, $NetbiosName, [pscredential] $DsrmCredential)
        $ErrorActionPreference = 'Stop'
        if ((Get-WindowsFeature -Name AD-Domain-Services).InstallState -ne 'Installed')
        {
            [void] (Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools)
        }
        $r = Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName -InstallDns `
            -SafeModeAdministratorPassword $DsrmCredential.Password -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        if ($r.Status -ne 'Success')
        {
            throw "Install-ADDSForest: $($r.Status): $($r.Message)"
        }
    }
}

function Install-LabChildDomain
{
    <#
    .SYNOPSIS
    Promotes a VM to the first DC of a child domain, without restarting it.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '',
        Justification = 'Runs in the Windows Server guest, which has ServerManager.')]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [hashtable] $Parent,

        [Parameter(Mandatory)]
        [string] $DomainLabel,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [pscredential] $ParentCredential,

        [Parameter(Mandatory)]
        [pscredential] $DsrmCredential
    )

    if (-not $PSCmdlet.ShouldProcess($Domain.VMName, "Create the child domain $($Domain.DnsName)"))
    {
        return
    }
    [void] (Wait-LabGuest -VMName $Domain.VMName -Credential $Credential -Activity "DNS for $($Parent.DnsName)" `
            -ArgumentList @($Parent.DnsName) -ScriptBlock {
            param($ParentName)
            [void] (Resolve-DnsName -Type SRV -Name "_ldap._tcp.dc._msdcs.$ParentName" -ErrorAction Stop)
        })
    $arguments = @($DomainLabel, $Parent.DnsName, $Domain.NetbiosName, $ParentCredential, $DsrmCredential)
    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
        param($Label, $ParentName, $NetbiosName, [pscredential] $ParentCredential, [pscredential] $DsrmCredential)
        $ErrorActionPreference = 'Stop'
        if ((Get-WindowsFeature -Name AD-Domain-Services).InstallState -ne 'Installed')
        {
            [void] (Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools)
        }
        $r = Install-ADDSDomain -NewDomainName $Label -ParentDomainName $ParentName -DomainType ChildDomain `
            -NewDomainNetbiosName $NetbiosName -InstallDns -CreateDnsDelegation -Credential $ParentCredential `
            -SafeModeAdministratorPassword $DsrmCredential.Password -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        if ($r.Status -ne 'Success')
        {
            throw "Install-ADDSDomain: $($r.Status): $($r.Message)"
        }
    }
}

function Set-LabDomainPolicy
{
    <#
    .SYNOPSIS
    Sets a domain's lockout policy and adds forest UPN suffixes.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [hashtable] $LockoutPolicy,

        [AllowEmptyCollection()]
        [string[]] $UpnSuffix = @()
    )

    if (-not $PSCmdlet.ShouldProcess($Domain.DnsName, 'Set the lockout policy and UPN suffixes'))
    {
        return
    }
    $arguments = @($Domain.Address, $Domain.DnsName, $LockoutPolicy, $UpnSuffix)
    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
        param($Server, $DnsName, $Lockout, $UpnSuffix)
        $ErrorActionPreference = 'Stop'
        Set-ADDefaultDomainPasswordPolicy -Server $Server -Identity $DnsName -LockoutThreshold $Lockout.Threshold `
            -LockoutDuration $Lockout.Duration -LockoutObservationWindow $Lockout.ObservationWindow
        foreach ($suffix in $UpnSuffix)
        {
            $forest = Get-ADForest -Server $Server
            if ($forest.UPNSuffixes -notcontains $suffix)
            {
                Set-ADForest -Identity $forest -Server $Server -UPNSuffixes @{ Add = $suffix }
            }
        }
    }
}

function Set-LabLdapSigning
{
    <#
    .SYNOPSIS
    Allows simple binds over plain LDAP on a lab DC.

    .DESCRIPTION
    A new Windows Server 2025 forest requires LDAP signing, which rejects simple
    binds over plain LDAP. This writes the same two lines to the Default Domain
    Controllers Policy's GptTmpl.inf that GPMC writes for "LDAP server signing
    requirements" None and "LDAP server signing requirements enforcement"
    Disabled, bumps the policy version, and sets the registry values directly.
    It retries until SYSVOL is shared after the first boot as a DC.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential
    )

    if (-not $PSCmdlet.ShouldProcess($Domain.DnsName, 'Allow simple binds over plain LDAP'))
    {
        return
    }
    $merge = (Get-Command -Name Merge-LabSecurityTemplateValue).ScriptBlock.ToString()
    $arguments = @($Domain.DnsName, $script:DefaultDomainControllersPolicy, $merge)
    [void] (Wait-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments `
            -TimeoutMinutes 15 -Activity 'the LDAP signing change' -ScriptBlock {
            param($DnsName, $PolicyGuid, $MergeFunction)
            $ErrorActionPreference = 'Stop'
            $merge = [scriptblock]::Create($MergeFunction)
            $share = Get-SmbShare -Name SYSVOL
            $root = Join-Path -Path $share.Path -ChildPath "$DnsName\Policies\$PolicyGuid"
            $inf = Join-Path -Path $root -ChildPath 'MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
            $key = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters'
            $values = [ordered]@{ "$key\LDAPServerIntegrity" = '4,1'; "$key\LDAPServerEnforceIntegrity" = '4,0' }
            $new = & $merge -Line @(Get-Content -LiteralPath $inf -Encoding Unicode) -Value $values
            if ($null -ne $new)
            {
                # Bump the version first, so that a failed bump is retried with the edit still to make.
                $ini = Join-Path -Path $root -ChildPath 'GPT.INI'
                $iniLines = @(Get-Content -LiteralPath $ini)
                $iniVersion = [int] ((@($iniLines | Where-Object { $_ -match '^Version=' })[0]) -replace '^Version=', '')
                $gpoDN = 'CN={0},CN=Policies,CN=System,{1}' -f $PolicyGuid, (Get-ADDomain).DistinguishedName
                $gpo = Get-ADObject -Identity $gpoDN -Properties versionNumber
                # The computer half of the version is the low 16 bits.
                $next = [Math]::Max($iniVersion, [int] $gpo.versionNumber) + 1
                $iniLines = $iniLines | ForEach-Object { if ($_ -match '^Version=') { "Version=$next" } else { $_ } }
                Set-Content -LiteralPath $ini -Value $iniLines -Encoding Ascii
                Set-ADObject -Identity $gpo -Replace @{ versionNumber = $next }
                Set-Content -LiteralPath $inf -Value $new -Encoding Unicode
            }
            $parameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
            [void] (New-ItemProperty -Path $parameters -Name LDAPServerIntegrity -Value 1 -PropertyType DWord -Force)
            [void] (New-ItemProperty -Path $parameters -Name LDAPServerEnforceIntegrity -Value 0 -PropertyType DWord -Force)
            [void] (& gpupdate.exe /target:computer /force)
        })
}

function Set-LabDomainAccount
{
    <#
    .SYNOPSIS
    Creates the lab accounts of one domain, or resets their passwords and settings.

    .OUTPUTS
    One object per account, with Account and Result (created or updated).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [hashtable] $Config,

        [Parameter(Mandatory)]
        [hashtable] $SecretSet
    )

    $path = 'CN=Users,' + $Domain.DistinguishedName
    foreach ($account in @($Config.Accounts | Where-Object { $_.Domain -eq $Domain.NetbiosName }))
    {
        $label = '{0}\{1}' -f $Domain.NetbiosName, $account.Sam
        if (-not $PSCmdlet.ShouldProcess($label, 'Create or reset the account'))
        {
            continue
        }
        $accountCredential = Get-LabCredential -UserName $account.Sam -SecretSet $SecretSet -SecretName $account.Secret
        $arguments = @($Domain.Address, $path, $account.Name, $account.Sam, $account.Upn, $accountCredential)
        $result = Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
            param($Server, $Path, $Name, $SamAccountName, $Upn, [pscredential] $AccountCredential)
            $ErrorActionPreference = 'Stop'
            $user = Get-ADUser -Server $Server -SearchBase $Path -SearchScope OneLevel -LDAPFilter "(sAMAccountName=$SamAccountName)"
            if (-not $user)
            {
                New-ADUser -Server $Server -Path $Path -Name $Name -SamAccountName $SamAccountName -UserPrincipalName $Upn `
                    -AccountPassword $AccountCredential.Password -Enabled $true -PasswordNeverExpires $true
                return 'created'
            }
            Set-ADAccountPassword -Server $Server -Identity $user -Reset -NewPassword $AccountCredential.Password
            Set-ADUser -Server $Server -Identity $user -UserPrincipalName $Upn -PasswordNeverExpires $true
            Enable-ADAccount -Server $Server -Identity $user
            Unlock-ADAccount -Server $Server -Identity $user
            'updated'
        }
        [pscustomobject] @{ Account = $label; Result = $result }
    }
}

function Get-LabAccount
{
    <#
    .SYNOPSIS
    Reads one lab account from its domain's DC, or returns nothing if it is missing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [string] $SamAccountName
    )

    $arguments = @($Domain.Address, ('CN=Users,' + $Domain.DistinguishedName), $SamAccountName)
    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList $arguments -ScriptBlock {
        param($Server, $Path, $SamAccountName)
        $ErrorActionPreference = 'Stop'
        $u = @(Get-ADUser -Server $Server -SearchBase $Path -SearchScope OneLevel -LDAPFilter "(sAMAccountName=$SamAccountName)" `
                -Properties userPrincipalName, 'msDS-PrincipalName', Enabled, PasswordNeverExpires, LockedOut)
        if ($u.Count -eq 1)
        {
            @{
                DN                   = $u[0].DistinguishedName
                Upn                  = $u[0].UserPrincipalName
                PrincipalName        = $u[0].'msDS-PrincipalName'
                Enabled              = $u[0].Enabled
                PasswordNeverExpires = $u[0].PasswordNeverExpires
                LockedOut            = $u[0].LockedOut
            }
        }
    }
}

function Get-LabLockoutThreshold
{
    <#
    .SYNOPSIS
    Reads a domain's lockout threshold from its DC.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param
    (
        [Parameter(Mandatory)]
        [hashtable] $Domain,

        [Parameter(Mandatory)]
        [pscredential] $Credential
    )

    Invoke-LabGuest -VMName $Domain.VMName -Credential $Credential -ArgumentList @($Domain.Address) -ScriptBlock {
        param($Server)
        (Get-ADDefaultDomainPasswordPolicy -Server $Server).LockoutThreshold
    }
}

function Test-LabLdapEndpoint
{
    <#
    .SYNOPSIS
    Binds once with a simple bind and checks the msDS-PrincipalName of every USER entry.

    .OUTPUTS
    An object with Endpoint, Names and Ok.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleTypes', '',
        Justification = 'Add-Type loads System.DirectoryServices.Protocols first.')]
    [OutputType([pscustomobject])]
    param
    (
        [Parameter(Mandatory)]
        [string] $Server,

        [Parameter(Mandatory)]
        [int] $Port,

        [Parameter(Mandatory)]
        [string] $Base,

        [Parameter(Mandatory)]
        [pscredential] $Credential,

        [Parameter(Mandatory)]
        [string[]] $Expected
    )

    Add-Type -AssemblyName System.DirectoryServices.Protocols
    $id = [System.DirectoryServices.Protocols.LdapDirectoryIdentifier]::new($Server, $Port)
    $connection = [System.DirectoryServices.Protocols.LdapConnection]::new($id)
    try
    {
        $connection.AuthType = [System.DirectoryServices.Protocols.AuthType]::Basic
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.SessionOptions.ReferralChasing = [System.DirectoryServices.Protocols.ReferralChasingOptions]::None
        # A basic bind sends the user name as given, so keep `DOMAIN\user` whole.
        $networkCredential = New-Object -TypeName System.Net.NetworkCredential -ArgumentList $Credential.UserName, $Credential.Password
        $connection.Bind($networkCredential)
        $scope = [System.DirectoryServices.Protocols.SearchScope]::Subtree
        $request = [System.DirectoryServices.Protocols.SearchRequest]::new($Base, '(sAMAccountName=USER)', $scope, [string[]] @('msDS-PrincipalName'))
        $response = $connection.SendRequest($request)
        $names = @($response.Entries | ForEach-Object { [string] $_.Attributes['msDS-PrincipalName'][0] } | Sort-Object)
        [pscustomobject] @{
            Endpoint = '{0}:{1}' -f $Server, $Port
            Names    = $names
            Ok       = (($names -join ',') -eq ((@($Expected) | Sort-Object) -join ','))
        }
    }
    finally
    {
        $connection.Dispose()
    }
}

#endregion
