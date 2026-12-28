BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $root 'lib/AdLab.psm1') -Force
    $config = Get-LabConfig -Path (Join-Path $root 'Lab.psd1')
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
        foreach ($i in 1..50) {
            $p = New-LabPassword -AvoidNames @('svc', 'USER')
            Test-LabPassword -Password $p -AvoidNames @('svc', 'USER') | Should -BeTrue
            $p.Length | Should -Be 20
        }
    }

    It 'rejects a password that contains a piece of an account name' {
        Test-LabPassword -Password 'Abcdef1!xSvC9876543' -AvoidNames @('svc') | Should -BeFalse
        Test-LabPassword -Password 'Abcdef1!xyz9876543' -AvoidNames @('svc') | Should -BeTrue
    }

    It 'rejects characters that need quoting' {
        foreach ($c in @('"', "'", '\', '<', '>', '&', '$', '`', ' ')) {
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
        ConvertFrom-LabSecureString (ConvertTo-LabSecureString 'Abc123!x') | Should -BeExactly 'Abc123!x'
    }
}

Describe 'ConvertTo-UnattendXml' {
    BeforeAll {
        $template = Get-Content -Path (Join-Path $root 'templates/unattend.xml') -Raw
    }

    It 'produces XML with the computer name and an encoded password' {
        $xml = [xml] (ConvertTo-UnattendXml -Template $template -ComputerName 'DC1' -TimeZone 'UTC' -AdministratorPassword 'Abc123!x')
        $ns = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $ns.AddNamespace('u', 'urn:schemas-microsoft-com:unattend')
        $xml.SelectSingleNode('//u:ComputerName', $ns).InnerText | Should -Be 'DC1'
        $value = $xml.SelectSingleNode('//u:AdministratorPassword/u:Value', $ns).InnerText
        [System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($value)) | Should -BeExactly 'Abc123!xAdministratorPassword'
    }

    It 'leaves no placeholders' {
        ConvertTo-UnattendXml -Template $template -ComputerName 'DC1' -TimeZone 'UTC' -AdministratorPassword 'x' | Should -Not -Match '\{\{'
    }
}

Describe 'ConvertTo-ErlangSecretFile' {
    It 'writes one ASCII binary per key' {
        $s = @{ 'amer' = (ConvertTo-LabSecureString 'Abc123!x'); 'amer-admin' = (ConvertTo-LabSecureString 'Xyz789#q') }
        $text = ConvertTo-ErlangSecretFile -Secrets $s -Keys @('amer', 'amer-admin')
        $text | Should -Match ([regex]::Escape('{"amer", <<"Abc123!x">>}'))
        $text | Should -Match ([regex]::Escape('{"amer-admin", <<"Xyz789#q">>}'))
        $text | Should -Match '\]\}\.\n$'
        [System.Text.Encoding]::ASCII.GetString([System.Text.Encoding]::ASCII.GetBytes($text)) | Should -BeExactly $text
    }

    It 'refuses a password with a quote' {
        $s = @{ 'amer' = (ConvertTo-LabSecureString 'Abc"123') }
        { ConvertTo-ErlangSecretFile -Secrets $s -Keys @('amer') } | Should -Throw
    }
}

Describe 'ConvertFrom-DismWimInfo' {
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
        $images = @(ConvertFrom-DismWimInfo -Lines $lines)
        $images.Count | Should -Be 2
        $images[1].Index | Should -Be 4
        $images[1].Name | Should -Be 'Windows Server 2025 Datacenter Evaluation (Desktop Experience)'
    }
}

Describe 'Select-FreeDriveLetter' {
    It 'picks letters from the end of the alphabet' {
        Select-FreeDriveLetter -Used @('C', 'Z') -Count 2 | Should -Be @('Y', 'X')
    }
}

Describe 'Test-IPv4InSubnet' {
    It 'matches inside the prefix only' {
        Test-IPv4InSubnet -Address '10.77.0.200' -Network '10.77.0.1' -PrefixLength 24 | Should -BeTrue
        Test-IPv4InSubnet -Address '10.77.1.1' -Network '10.77.0.1' -PrefixLength 24 | Should -BeFalse
        Test-IPv4InSubnet -Address '10.77.1.1' -Network '10.77.0.1' -PrefixLength 16 | Should -BeTrue
    }
}

Describe 'Set-SecurityTemplateValue' {
    BeforeAll {
        $key = 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters'
        $values = [ordered]@{ "$key\LDAPServerIntegrity" = '4,1'; "$key\LDAPServerEnforceIntegrity" = '4,0' }
    }

    It 'replaces an existing value and adds a missing one' {
        $lines = @('[Unicode]', 'Unicode=yes', '[Registry Values]', "$key\LDAPServerIntegrity=4,2", "$key\Other=4,1", '[Version]', 'Revision=1')
        $new = Set-SecurityTemplateValue -Lines $lines -Values $values
        $new | Should -Contain "$key\LDAPServerIntegrity=4,1"
        $new | Should -Contain "$key\LDAPServerEnforceIntegrity=4,0"
        $new | Should -Contain "$key\Other=4,1"
        [array]::IndexOf($new, "$key\LDAPServerEnforceIntegrity=4,0") | Should -BeLessThan ([array]::IndexOf($new, '[Version]'))
    }

    It 'adds the section when it is missing' {
        $new = Set-SecurityTemplateValue -Lines @('[Unicode]', 'Unicode=yes') -Values $values
        $new | Should -Contain '[Registry Values]'
        $new | Should -Contain "$key\LDAPServerIntegrity=4,1"
    }

    It 'returns nothing when the values are already set' {
        $lines = @('[Registry Values]', "$key\LDAPServerEnforceIntegrity=4,0", "$key\LDAPServerIntegrity=4,1")
        Set-SecurityTemplateValue -Lines $lines -Values $values | Should -BeNullOrEmpty
    }
}
