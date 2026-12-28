[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester BeforeAll variables are used in It blocks.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingComputerNameHardcoded', '', Justification = 'Test data.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'Pester is not in the compatibility profiles.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Stand-ins for Hyper-V commands take their parameters.')]
param()

BeforeAll {
    $root = Split-Path -Path $PSScriptRoot -Parent
    Import-Module -Name (Join-Path -Path $root -ChildPath 'lib/AdLab.psd1') -Force
    $config = Get-LabConfig -Path (Join-Path -Path $root -ChildPath 'Lab.psd1')
}

Describe 'Lab.psd1' {
    It 'loads, with unique secrets for the domain administrators' {
        $config.Accounts.Count | Should -Be 9
        $config.Forest.AdminSecret | Should -Not -Be $config.Child.AdminSecret
    }

    It 'names only the two lab domains in Accounts' {
        @($config.Accounts | Where-Object { @('AMER', 'EMEA') -notcontains $_.Domain }).Count | Should -Be 0
    }

    It 'keeps Jörg intact, so the file was read as UTF-8' {
        @($config.Accounts | Where-Object { $_.Sam -ceq 'J' + [char] 0xF6 + 'rg' }).Count | Should -Be 1
    }

    It 'has a lookup account that is in Accounts' {
        @($config.Accounts | Where-Object { $_.Domain -eq $config.LookupAccount.Domain -and $_.Sam -eq $config.LookupAccount.Sam }).Count | Should -Be 1
    }
}

Describe 'Get-LabDomain' {
    It 'derives the child domain DNS name and DN' {
        $d = Get-LabDomain -Config $config -NetbiosName 'EMEA'
        $d.DnsName | Should -Be 'emea.amer.example.test'
        $d.DistinguishedName | Should -Be 'DC=emea,DC=amer,DC=example,DC=test'
    }
}

Describe 'Passwords' {
    It 'generates passwords that pass Test-LabPassword' {
        foreach ($i in 1..50)
        {
            $p = New-LabPassword -AvoidName @('svc', 'USER')
            Test-LabPassword -Password $p -AvoidName @('svc', 'USER') | Should -BeTrue
            $p.Length | Should -Be 20
        }
    }

    It 'rejects a password that contains a piece of an account name' {
        Test-LabPassword -Password 'Abcdef1!xSvC9876543' -AvoidName @('svc') | Should -BeFalse
        Test-LabPassword -Password 'Abcdef1!xyz9876543' -AvoidName @('svc') | Should -BeTrue
    }

    It 'rejects characters that need quoting' {
        foreach ($c in @('"', "'", '\', '<', '>', '&', '$', '`', ' '))
        {
            Test-LabPassword -Password ('Abcdef1!xyz98765' + $c) | Should -BeFalse
        }
    }

    It 'requires all four character classes' {
        Test-LabPassword -Password 'abcdefgh1!xyzwvu' | Should -BeFalse
        Test-LabPassword -Password 'ABCDEFGH1!XYZWVU' | Should -BeFalse
        Test-LabPassword -Password 'Abcdefgh!!xyzwvu' | Should -BeFalse
        Test-LabPassword -Password 'Abcdefgh11xyzwvu' | Should -BeFalse
    }

    It 'gives every secret in the spec its account names to avoid' {
        $spec = Get-LabSecretSpec -Config $config
        $spec['shared'] | Should -Contain 'svc'
        $spec['amer'] | Should -Contain 'alt'
        $spec.Keys | Should -Contain 'amer-dsrm'
    }

    It 'round-trips through a SecureString' {
        ConvertFrom-LabSecureString -SecureString (ConvertTo-LabSecureString -Text 'Abc123!x') | Should -BeExactly 'Abc123!x'
    }
}

Describe 'ConvertTo-LabUnattendXml' {
    BeforeAll {
        $template = Get-Content -Path (Join-Path -Path $root -ChildPath 'templates/unattend.xml') -Raw
        $password = ConvertTo-LabSecureString -Text 'Abc123!x'
    }

    It 'produces XML with the computer name and an encoded password' {
        $xml = [xml] (ConvertTo-LabUnattendXml -Template $template -ComputerName 'DC1' -TimeZone 'UTC' -AdministratorPassword $password)
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('u', 'urn:schemas-microsoft-com:unattend')
        $xml.SelectSingleNode('//u:ComputerName', $ns).InnerText | Should -Be 'DC1'
        $value = $xml.SelectSingleNode('//u:AdministratorPassword/u:Value', $ns).InnerText
        [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($value)) | Should -BeExactly 'Abc123!xAdministratorPassword'
    }

    It 'leaves no placeholders' {
        ConvertTo-LabUnattendXml -Template $template -ComputerName 'DC1' -TimeZone 'UTC' -AdministratorPassword $password | Should -Not -Match '\{\{'
    }
}

Describe 'ConvertTo-LabErlangSecretFile' {
    It 'writes one ASCII binary per key' {
        $s = @{ 'amer' = (ConvertTo-LabSecureString -Text 'Abc123!x'); 'amer-admin' = (ConvertTo-LabSecureString -Text 'Xyz789#q') }
        $text = ConvertTo-LabErlangSecretFile -SecretSet $s -Key @('amer', 'amer-admin')
        $text | Should -Match ([regex]::Escape('{"amer", <<"Abc123!x">>}'))
        $text | Should -Match ([regex]::Escape('{"amer-admin", <<"Xyz789#q">>}'))
        $text | Should -Match '\]\}\.\n$'
        [System.Text.Encoding]::ASCII.GetString([System.Text.Encoding]::ASCII.GetBytes($text)) | Should -BeExactly $text
    }

    It 'refuses a password with a quote' {
        $s = @{ 'amer' = (ConvertTo-LabSecureString -Text 'Abc"123') }
        { ConvertTo-LabErlangSecretFile -SecretSet $s -Key @('amer') } | Should -Throw
    }
}

Describe 'ConvertFrom-LabDismWimInfo' {
    It 'reads index and name pairs' {
        $lines = @(
            'Deployment Image Servicing and Management tool',
            'Details for image : D:\sources\install.wim',
            '',
            'Index : 1',
            'Name : Windows Server 2025 Standard Evaluation',
            'Description : Core',
            'Size : 9,000,000,000 bytes',
            '',
            'Index : 4',
            'Name : Windows Server 2025 Datacenter Evaluation (Desktop Experience)',
            'Description : GUI',
            'The operation completed successfully.')
        $images = @(ConvertFrom-LabDismWimInfo -Line $lines)
        $images.Count | Should -Be 2
        $images[1].Index | Should -Be 4
        $images[1].Name | Should -Be 'Windows Server 2025 Datacenter Evaluation (Desktop Experience)'
    }
}

Describe 'Select-LabFreeDriveLetter' {
    It 'picks letters from the end of the alphabet' {
        Select-LabFreeDriveLetter -Used @('C', 'Z') -Count 2 | Should -Be @('Y', 'X')
    }
}

Describe 'Test-LabIPv4InSubnet' {
    It 'matches inside the prefix only' {
        Test-LabIPv4InSubnet -Address '10.77.0.200' -Network '10.77.0.1' -PrefixLength 24 | Should -BeTrue
        Test-LabIPv4InSubnet -Address '10.77.1.1' -Network '10.77.0.1' -PrefixLength 24 | Should -BeFalse
        Test-LabIPv4InSubnet -Address '10.77.1.1' -Network '10.77.0.1' -PrefixLength 16 | Should -BeTrue
    }
}

Describe 'Merge-LabSecurityTemplateValue' {
    BeforeAll {
        $key = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters'
        $values = [ordered]@{ "$key\LDAPServerIntegrity" = '4,1'; "$key\LDAPServerEnforceIntegrity" = '4,0' }
    }

    It 'replaces an existing value and adds a missing one' {
        $lines = @('[Unicode]', 'Unicode=yes', '[Registry Values]', "$key\LDAPServerIntegrity=4,2", "$key\Other=4,1", '[Version]', 'Revision=1')
        $new = Merge-LabSecurityTemplateValue -Line $lines -Value $values
        $new | Should -Contain "$key\LDAPServerIntegrity=4,1"
        $new | Should -Contain "$key\LDAPServerEnforceIntegrity=4,0"
        $new | Should -Contain "$key\Other=4,1"
        [array]::IndexOf($new, "$key\LDAPServerEnforceIntegrity=4,0") | Should -BeLessThan ([array]::IndexOf($new, '[Version]'))
    }

    It 'adds the section when it is missing' {
        $new = Merge-LabSecurityTemplateValue -Line @('[Unicode]', 'Unicode=yes') -Value $values
        $new | Should -Contain '[Registry Values]'
        $new | Should -Contain "$key\LDAPServerIntegrity=4,1"
    }

    It 'returns nothing when the values are already set' {
        $lines = @('[Registry Values]', "$key\LDAPServerEnforceIntegrity=4,0", "$key\LDAPServerIntegrity=4,1")
        Merge-LabSecurityTemplateValue -Line $lines -Value $values | Should -BeNullOrEmpty
    }
}

Describe 'AdLab.psd1' {
    It 'exports every function in AdLab.psm1' {
        $manifest = Import-PowerShellDataFile -Path (Join-Path -Path $root -ChildPath 'lib/AdLab.psd1')
        $defined = Select-String -Path (Join-Path -Path $root -ChildPath 'lib/AdLab.psm1') -Pattern '^function (\S+)' |
            ForEach-Object { $_.Matches[0].Groups[1].Value }
        @($manifest.FunctionsToExport | Sort-Object) | Should -Be @($defined | Sort-Object)
    }
}

Describe 'Get-LabSecretSpec' {
    It 'covers every secret in Lab.psd1 and keeps account names out of passwords' {
        $spec = Get-LabSecretSpec -Config $config
        foreach ($key in @($config.Forest.AdminSecret, $config.Child.AdminSecret, $config.Forest.DsrmSecret, $config.Child.DsrmSecret))
        {
            $spec[$key] | Should -Contain 'Administrator'
        }
        foreach ($account in $config.Accounts)
        {
            $spec[$account.Secret] | Should -Contain $account.Sam
        }
        @((New-LabSecretSet -Config $config).Keys | Sort-Object) | Should -Be @($spec.Keys | Sort-Object)
    }
}

Describe 'Get-LabVMOwnership' {
    BeforeAll {
        # Hyper-V isn't available on the test runners, so stand in for its commands.
        function global:Get-VM
        {
            param($Name, $ErrorAction)
        }
        function global:Get-VMHardDiskDrive
        {
            param($VMName)
        }
        $vmRoot = 'C:\lab\vms'
    }

    AfterAll {
        Remove-Item -Path Function:\Get-VM, Function:\Get-VMHardDiskDrive
    }

    It 'returns Missing when there is no VM' {
        Mock -ModuleName AdLab Get-VM { }
        Get-LabVMOwnership -Name 'DC1' -VmRoot $vmRoot | Should -Be 'Missing'
    }

    It 'returns Owned when the configuration and every disk are under VmRoot' {
        Mock -ModuleName AdLab Get-VM { [pscustomobject] @{ ConfigurationLocation = 'C:\lab\vms\DC1' } }
        Mock -ModuleName AdLab Get-VMHardDiskDrive { [pscustomobject] @{ Path = 'C:\lab\vms\DC1\DC1.vhdx' } }
        Get-LabVMOwnership -Name 'DC1' -VmRoot $vmRoot | Should -Be 'Owned'
    }

    It 'returns Foreign for a VM without disks' {
        Mock -ModuleName AdLab Get-VM { [pscustomobject] @{ ConfigurationLocation = 'C:\lab\vms\DC1' } }
        Mock -ModuleName AdLab Get-VMHardDiskDrive { }
        Get-LabVMOwnership -Name 'DC1' -VmRoot $vmRoot | Should -Be 'Foreign'
    }

    It 'returns Foreign when a disk or the configuration is elsewhere' {
        Mock -ModuleName AdLab Get-VM { [pscustomobject] @{ ConfigurationLocation = 'C:\lab\vms\DC1' } }
        Mock -ModuleName AdLab Get-VMHardDiskDrive { [pscustomobject] @{ Path = 'D:\other\DC1.vhdx' } }
        Get-LabVMOwnership -Name 'DC1' -VmRoot $vmRoot | Should -Be 'Foreign'

        Mock -ModuleName AdLab Get-VM { [pscustomobject] @{ ConfigurationLocation = 'C:\lab\vms-old\DC1' } }
        Mock -ModuleName AdLab Get-VMHardDiskDrive { [pscustomobject] @{ Path = 'C:\lab\vms\DC1\DC1.vhdx' } }
        Get-LabVMOwnership -Name 'DC1' -VmRoot $vmRoot | Should -Be 'Foreign'
    }
}

Describe 'Entry scripts' {
    It '<Name> does not use $PSScriptRoot in a parameter default' -TestCases @(
        @{ Name = 'New-AdLab.ps1' }, @{ Name = 'Start-AdLab.ps1' }, @{ Name = 'Stop-AdLab.ps1' },
        @{ Name = 'Reset-AdLab.ps1' }, @{ Name = 'Remove-AdLab.ps1' }
    ) {
        param($Name)
        # Windows PowerShell 5.1 can leave it empty there when the script is run with -File.
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path -Path $root -ChildPath $Name), [ref] $null, [ref] $null)
        $ast.ParamBlock.Extent.Text | Should -Not -Match 'PSScriptRoot'
    }
}
