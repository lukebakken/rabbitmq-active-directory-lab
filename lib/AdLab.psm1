Set-StrictMode -Version 3.0

# Passwords also travel inside Erlang binaries, XML and a POSIX shell pipe, so
# the alphabet leaves out quotes, backslashes, XML metacharacters and `$`.
$script:PasswordSymbols = '!#%*+-=?@_.,:'
$script:PasswordAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' + $script:PasswordSymbols
$script:PasswordPattern = '^[A-Za-z0-9!#%*+\-=?@_.,:]+$'

$script:GptTypeBasicData = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'
$script:DefaultDomainControllersPolicy = '{6AC1786C-016F-11D2-945F-00C04fB984F9}'

function Get-LabConfig {
    param([Parameter(Mandatory)] [string] $Path)
    Import-PowerShellDataFile -Path $Path
}

function Get-LabDomain {
    param([Parameter(Mandatory)] $Config, [Parameter(Mandatory)] [string] $NetbiosName)
    $forest = $Config.Forest
    $child = $Config.Child
    $childDns = '{0}.{1}' -f $child.DomainLabel, $forest.DomainName
    if ($NetbiosName -eq $forest.NetbiosName) {
        return @{ NetbiosName = $forest.NetbiosName; DnsName = $forest.DomainName; Address = $forest.Address
                  VMName = $forest.VMName; AdminSecret = $forest.AdminSecret; DistinguishedName = ConvertTo-DomainDN $forest.DomainName }
    }
    if ($NetbiosName -eq $child.NetbiosName) {
        return @{ NetbiosName = $child.NetbiosName; DnsName = $childDns; Address = $child.Address
                  VMName = $child.VMName; AdminSecret = $child.AdminSecret; DistinguishedName = ConvertTo-DomainDN $childDns }
    }
    throw "Unknown domain '$NetbiosName'."
}

function ConvertTo-DomainDN {
    param([Parameter(Mandatory)] [string] $DnsName)
    ($DnsName.Split('.') | ForEach-Object { 'DC=' + $_ }) -join ','
}

# Every secret the lab needs, and the account names each password must avoid.
function Get-LabSecretSpec {
    param([Parameter(Mandatory)] $Config)
    $spec = [ordered]@{}
    foreach ($key in @($Config.Forest.AdminSecret, $Config.Child.AdminSecret)) {
        $spec[$key] = @('Administrator')
    }
    foreach ($key in @($Config.Forest.DsrmSecret, $Config.Child.DsrmSecret)) {
        $spec[$key] = @('Administrator')
    }
    foreach ($account in $Config.Accounts) {
        if (-not $spec.Contains($account.Secret)) { $spec[$account.Secret] = @() }
        $spec[$account.Secret] = @($spec[$account.Secret]) + @($account.Sam, $account.Name)
    }
    $spec
}

# The domain password filter rejects a password that contains the account
# name, or any token of three or more characters from the display name. This
# rejects every three-character piece of either, which is stricter.
function Get-ForbiddenFragment {
    param([string[]] $Names)
    $fragments = @()
    foreach ($name in $Names) {
        $lower = $name.ToLowerInvariant()
        for ($i = 0; $i -le $lower.Length - 3; $i++) {
            $fragments += $lower.Substring($i, 3)
        }
    }
    $fragments | Sort-Object -Unique
}

function Test-LabPassword {
    param([Parameter(Mandatory)] [string] $Password, [string[]] $AvoidNames = @())
    if ($Password.Length -lt 14) { return $false }
    if ($Password -cnotmatch $script:PasswordPattern) { return $false }
    if ($Password -cnotmatch '[A-Z]') { return $false }
    if ($Password -cnotmatch '[a-z]') { return $false }
    if ($Password -cnotmatch '[0-9]') { return $false }
    if ($Password.IndexOfAny($script:PasswordSymbols.ToCharArray()) -lt 0) { return $false }
    $lower = $Password.ToLowerInvariant()
    foreach ($fragment in (Get-ForbiddenFragment -Names $AvoidNames)) {
        if ($lower.Contains($fragment)) { return $false }
    }
    $true
}

function New-LabPassword {
    param([int] $Length = 20, [string[]] $AvoidNames = @())
    $alphabet = $script:PasswordAlphabet
    $limit = 256 - (256 % $alphabet.Length)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object byte[] 64
    try {
        while ($true) {
            $sb = New-Object System.Text.StringBuilder
            while ($sb.Length -lt $Length) {
                $rng.GetBytes($buffer)
                foreach ($b in $buffer) {
                    if ($sb.Length -ge $Length) { break }
                    # Rejection sampling keeps every character equally likely.
                    if ($b -lt $limit) { [void] $sb.Append($alphabet[$b % $alphabet.Length]) }
                }
            }
            $candidate = $sb.ToString()
            if (Test-LabPassword -Password $candidate -AvoidNames $AvoidNames) { return $candidate }
        }
    } finally {
        $rng.Dispose()
    }
}

function ConvertFrom-LabSecureString {
    param([Parameter(Mandatory)] [System.Security.SecureString] $SecureString)
    (New-Object System.Net.NetworkCredential('', $SecureString)).Password
}

function ConvertTo-LabSecureString {
    param([Parameter(Mandatory)] [string] $Password)
    $s = New-Object System.Security.SecureString
    foreach ($c in $Password.ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

# Returns a hashtable of secret name to SecureString.
function New-LabSecretSet {
    param([Parameter(Mandatory)] $Config)
    $secrets = @{}
    $spec = Get-LabSecretSpec -Config $Config
    foreach ($key in $spec.Keys) {
        $secrets[$key] = ConvertTo-LabSecureString (New-LabPassword -AvoidNames $spec[$key])
    }
    $secrets
}

# `Export-Clixml` encrypts each SecureString with DPAPI, so the file can only
# be read by the same Windows account on the same computer.
function Save-LabSecretSet {
    param([Parameter(Mandatory)] [hashtable] $Secrets, [Parameter(Mandatory)] [string] $Path)
    @{ Format = 1; Secrets = $Secrets } | Export-Clixml -Path $Path
}

function Read-LabSecretSet {
    param([Parameter(Mandatory)] [string] $Path)
    $data = Import-Clixml -Path $Path
    if ($data.Format -ne 1) { throw "Unknown secrets format in $Path." }
    $data.Secrets
}

function Get-LabCredential {
    param([Parameter(Mandatory)] [string] $UserName, [Parameter(Mandatory)] [hashtable] $Secrets,
          [Parameter(Mandatory)] [string] $Secret)
    if (-not $Secrets.ContainsKey($Secret)) { throw "No secret named '$Secret'." }
    New-Object System.Management.Automation.PSCredential($UserName, $Secrets[$Secret])
}

function ConvertTo-UnattendXml {
    param([Parameter(Mandatory)] [string] $Template, [Parameter(Mandatory)] [string] $ComputerName,
          [Parameter(Mandatory)] [string] $TimeZone, [Parameter(Mandatory)] [string] $AdministratorPassword)
    # With `PlainText` false, Setup expects Base64 of the UTF-16LE password
    # followed by the literal `AdministratorPassword`. It hides the value from
    # a casual look, nothing more.
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($AdministratorPassword + 'AdministratorPassword'))
    $xml = $Template.Replace('{{ComputerName}}', [System.Security.SecurityElement]::Escape($ComputerName))
    $xml = $xml.Replace('{{TimeZone}}', [System.Security.SecurityElement]::Escape($TimeZone))
    $xml.Replace('{{AdministratorPassword}}', $encoded)
}

# The secrets file the escripts read. Only ASCII, so piping it through a
# native-command pipe in Windows PowerShell 5.1 does not change it.
function ConvertTo-ErlangSecretFile {
    param([Parameter(Mandatory)] [hashtable] $Secrets, [Parameter(Mandatory)] [string[]] $Keys)
    $entries = foreach ($key in $Keys) {
        $plain = ConvertFrom-LabSecureString $Secrets[$key]
        if ($plain -cnotmatch $script:PasswordPattern) { throw "Secret '$key' has characters the escripts can't read." }
        if ($key -cnotmatch '^[a-z0-9-]+$') { throw "Secret name '$key' must be lower-case ASCII." }
        '{{"{0}", <<"{1}">>}}' -f $key, $plain
    }
    $lines = @('%% Generated by New-AdLab.ps1. Lab passwords: keep this file out of any repository.',
               ('{passwords, [' + ($entries -join (",`n" + (' ' * 13))) + ']}.'))
    ($lines -join "`n") + "`n"
}

# Parses `dism.exe /English /Get-WimInfo` output.
function ConvertFrom-DismWimInfo {
    param([Parameter(Mandatory)] [AllowEmptyString()] [string[]] $Lines)
    $images = @()
    $index = $null
    foreach ($line in $Lines) {
        if ($line -match '^\s*Index\s*:\s*(\d+)\s*$') { $index = [int] $Matches[1] }
        elseif ($line -match '^\s*Name\s*:\s*(.+?)\s*$' -and $null -ne $index) {
            $images += New-Object psobject -Property @{ Index = $index; Name = $Matches[1] }
            $index = $null
        }
    }
    $images
}

function Select-FreeDriveLetter {
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Used, [int] $Count = 1)
    $free = @()
    foreach ($code in 90..68) {
        $letter = [string][char] $code
        if ($Used -notcontains $letter) { $free += $letter }
        if ($free.Count -eq $Count) { return $free }
    }
    throw 'Not enough free drive letters.'
}

function Test-IPv4InSubnet {
    param([Parameter(Mandatory)] [string] $Address, [Parameter(Mandatory)] [string] $Network,
          [Parameter(Mandatory)] [int] $PrefixLength)
    $a = [System.Net.IPAddress]::Parse($Address).GetAddressBytes()
    $n = [System.Net.IPAddress]::Parse($Network).GetAddressBytes()
    $bits = $PrefixLength
    for ($i = 0; $i -lt 4; $i++) {
        $take = [Math]::Min(8, [Math]::Max(0, $bits))
        $mask = [byte] ((0xFF -shl (8 - $take)) -band 0xFF)
        if (($a[$i] -band $mask) -ne ($n[$i] -band $mask)) { return $false }
        $bits -= 8
    }
    $true
}

# Adds or replaces values in the `[Registry Values]` section of a security
# template (`GptTmpl.inf`). Returns the new lines, or $null if nothing changed.
function Set-SecurityTemplateValue {
    param([Parameter(Mandatory)] [AllowEmptyCollection()] [string[]] $Lines,
          [Parameter(Mandatory)] [System.Collections.IDictionary] $Values)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in $Lines) { $out.Add($l) }
    $changed = $false
    $section = -1
    for ($i = 0; $i -lt $out.Count; $i++) {
        if ($out[$i].Trim() -ieq '[Registry Values]') { $section = $i; break }
    }
    if ($section -lt 0) {
        $out.Add('[Registry Values]')
        $section = $out.Count - 1
        $changed = $true
    }
    foreach ($name in $Values.Keys) {
        $wanted = '{0}={1}' -f $name, $Values[$name]
        $found = $false
        for ($i = $section + 1; $i -lt $out.Count -and -not $out[$i].StartsWith('['); $i++) {
            if ($out[$i] -like "$name=*") {
                $found = $true
                if ($out[$i] -ne $wanted) { $out[$i] = $wanted; $changed = $true }
            }
        }
        if (-not $found) { $out.Insert($section + 1, $wanted); $changed = $true }
    }
    if ($changed) { , $out.ToArray() } else { $null }
}

function Invoke-LabGuest {
    param([Parameter(Mandatory)] [string] $VMName, [Parameter(Mandatory)] [pscredential] $Credential,
          [Parameter(Mandatory)] [scriptblock] $ScriptBlock, [object[]] $ArgumentList = @())
    Invoke-Command -VMName $VMName -Credential $Credential -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
}

# Waits until a PowerShell Direct call succeeds, and returns its result.
function Wait-LabGuest {
    param([Parameter(Mandatory)] [string] $VMName, [Parameter(Mandatory)] [pscredential] $Credential,
          [scriptblock] $ScriptBlock = { $env:COMPUTERNAME }, [object[]] $ArgumentList = @(),
          [int] $TimeoutMinutes = 30, [string] $Activity = 'guest')
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $last = $null
    while ((Get-Date) -lt $deadline) {
        try {
            return Invoke-LabGuest -VMName $VMName -Credential $Credential -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
        } catch {
            $last = $_
            Write-Verbose "$VMName, waiting for ${Activity}: $($_.Exception.Message)"
            Start-Sleep -Seconds 15
        }
    }
    throw "Timed out after $TimeoutMinutes minutes waiting for $Activity on $VMName. Last error: $last"
}

function Restart-LabVM {
    param([Parameter(Mandatory)] [string] $VMName)
    Stop-VM -Name $VMName -ErrorAction Stop
    Start-VM -Name $VMName -ErrorAction Stop
}

function Test-TcpPort {
    param([Parameter(Mandatory)] [string] $Address, [Parameter(Mandatory)] [int] $Port, [int] $TimeoutMs = 3000)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($Address, $Port)
        $task.Wait($TimeoutMs) -and $client.Connected
    } catch {
        $false
    } finally {
        $client.Dispose()
    }
}

function Get-LabAdminCredential {
    param([Parameter(Mandatory)] $Domain, [Parameter(Mandatory)] [hashtable] $Secrets)
    @((Get-LabCredential -UserName ('{0}\Administrator' -f $Domain.NetbiosName) -Secrets $Secrets -Secret $Domain.AdminSecret),
      (Get-LabCredential -UserName 'Administrator' -Secrets $Secrets -Secret $Domain.AdminSecret))
}

# Waits until the domain controller answers for its own domain, and returns
# the domain administrator credential.
function Wait-LabDomain {
    param([Parameter(Mandatory)] $Domain, [Parameter(Mandatory)] [hashtable] $Secrets)
    $cred = (Get-LabAdminCredential -Domain $Domain -Secrets $Secrets)[0]
    $root = Wait-LabGuest -VMName $Domain.VMName -Credential $cred -Activity 'Active Directory Web Services' `
        -ArgumentList @($Domain.Address) -ScriptBlock { param($Server) (Get-ADDomain -Server $Server -ErrorAction Stop).DNSRoot }
    if ($root -ne $Domain.DnsName) { throw "$($Domain.VMName) answers for '$root', expected '$($Domain.DnsName)'." }
    $cred
}

# The forest root DC goes first: the child DC needs it for DNS and logons.
function Start-LabDomainControllers {
    param([Parameter(Mandatory)] $Forest, [Parameter(Mandatory)] $Child, [Parameter(Mandatory)] [hashtable] $Secrets)
    Start-VM -Name $Forest.VMName
    [void] (Wait-LabDomain -Domain $Forest -Secrets $Secrets)
    Start-VM -Name $Child.VMName
    [void] (Wait-LabDomain -Domain $Child -Secrets $Secrets)
}

function Stop-LabDomainControllers {
    param([Parameter(Mandatory)] $Forest, [Parameter(Mandatory)] $Child, [switch] $TurnOff)
    foreach ($name in @($Child.VMName, $Forest.VMName)) {
        $vm = Get-VM -Name $name -ErrorAction SilentlyContinue
        if ($vm -and $vm.State -ne 'Off') {
            if ($TurnOff) { Stop-VM -Name $name -TurnOff -Force } else { Stop-VM -Name $name -Force }
        }
    }
}

Export-ModuleMember -Function *-*
