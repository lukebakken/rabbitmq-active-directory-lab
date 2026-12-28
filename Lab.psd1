@{
    # The escripts in escript/ use the same addresses and names. If you change
    # them here, change escript/matrix.config too.

    Iso = @{
        Url      = 'https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso'
        FileName = '26100.1742.240906-0331.ge_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso'
        Sha256   = 'D0EF4502E350E3C6C53C15B1B3020D38A5DED011BF04998E950720AC8579B23D'
    }

    Images = @{
        Core    = 'Windows Server 2025 Datacenter Evaluation'
        Desktop = 'Windows Server 2025 Datacenter Evaluation (Desktop Experience)'
    }

    Network = @{
        SwitchName   = 'ADLab'
        HostAddress  = '10.77.0.1'
        PrefixLength = 24
    }

    Vm = @{
        ProcessorCount = 2
        MemoryBytes    = 4GB
        DiskBytes      = 60GB
        TimeZone       = 'UTC'
    }

    LockoutPolicy = @{
        Threshold         = 3
        Duration          = '00:15:00'
        ObservationWindow = '00:15:00'
    }

    Forest = @{
        VMName      = 'DC1'
        Address     = '10.77.0.10'
        DomainName  = 'amer.example.test'
        NetbiosName = 'AMER'
        UpnSuffixes = @('corp.example.test')
        AdminSecret = 'amer-admin'
        DsrmSecret  = 'amer-dsrm'
    }

    Child = @{
        VMName      = 'DC2'
        Address     = '10.77.0.11'
        DomainLabel = 'emea'
        NetbiosName = 'EMEA'
        AdminSecret = 'emea-admin'
        DsrmSecret  = 'emea-dsrm'
    }

    # Accounts that share a Secret share a password. Domain is the NetBIOS name.
    Accounts = @(
        @{ Domain = 'AMER'; Name = 'User';      Sam = 'USER';      Upn = 'USER@amer.example.test';       Secret = 'amer' }
        @{ Domain = 'AMER'; Name = 'svc';       Sam = 'svc';       Upn = 'svc@amer.example.test';        Secret = 'shared' }
        @{ Domain = 'AMER'; Name = 'Alt';       Sam = 'alt';       Upn = 'alt@corp.example.test';        Secret = 'amer' }
        @{ Domain = 'AMER'; Name = 'rmqlookup'; Sam = 'rmqlookup'; Upn = 'rmqlookup@amer.example.test';  Secret = 'rmqlookup' }
        @{ Domain = 'AMER'; Name = 'JSmith';    Sam = 'jsmith';    Upn = 'john.smith@amer.example.test'; Secret = 'jsmith' }
        @{ Domain = 'EMEA'; Name = 'User';      Sam = 'USER';      Upn = 'USER@emea.amer.example.test';  Secret = 'emea' }
        @{ Domain = 'EMEA'; Name = 'svc';       Sam = 'svc';       Upn = 'svc@emea.amer.example.test';   Secret = 'shared' }
        @{ Domain = 'EMEA'; Name = 'Jörg';      Sam = 'Jörg';      Upn = 'joerg@emea.amer.example.test'; Secret = 'emea' }
        @{ Domain = 'EMEA'; Name = 'AJS';       Sam = 'ajs';       Upn = 'jsmith@amer.example.test';     Secret = 'ajs' }
    )

    # The account the host and the escripts bind as to check the lab.
    LookupAccount = @{ Domain = 'AMER'; Sam = 'rmqlookup' }
}
