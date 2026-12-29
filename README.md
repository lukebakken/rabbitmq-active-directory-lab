# RabbitMQ Active Directory lab

Scripts that build a small Active Directory forest on Hyper-V for testing
the [RabbitMQ LDAP plugin](https://www.rabbitmq.com/docs/ldap) against a real
directory, plus Erlang scripts that run checks and a login matrix against it
from WSL.

| Machine | Role | Address |
|---|---|---|
| Host, `vEthernet (ADLab)` | Host side of the lab switch; WSL reaches the DCs through it | `10.77.0.1` |
| `DC1` | Forest root `amer.example.test`, NetBIOS `AMER`, DNS, global catalog | `10.77.0.10` |
| `DC2` | Child domain `emea.amer.example.test`, NetBIOS `EMEA`, DNS, global catalog | `10.77.0.11` |

Both DCs run Windows Server 2025 Datacenter Evaluation, Server Core by
default, with 2 vCPUs and 4 GB of memory each. They're connected only to an
internal Hyper-V switch with no NAT, so nothing outside the host can reach
them and they can't reach anything beyond the host.

Status: the PowerShell build has run end to end once, and the escripts pass
against the lab it built; see [Known gaps](#known-gaps).

## Requirements

- Windows 11 Pro, Enterprise or Education, with Hyper-V enabled
- About 40 GB of free disk space and 9 GB of free memory
- Windows PowerShell 5.1 (included with Windows), run as Administrator. The
  scripts parse and their tests pass under PowerShell 7, but the build has
  only been run under 5.1
- For the escripts: WSL 2 in mirrored networking mode, with Erlang 27 installed in WSL
- For the login matrix: a [`rabbitmq-server`](https://github.com/rabbitmq/rabbitmq-server) checkout in WSL with `deps/rabbitmq_auth_backend_ldap` built

Clone this repository to a local NTFS or ReFS drive on Windows, for example
`C:\src\rabbitmq-active-directory-lab`, not inside the WSL file system:
Hyper-V can't keep VM disks on a network path. Everything the build creates
goes into the repository's `lab` directory, which Git ignores. Pass
`-LabPath` to put it somewhere else.

If you already have VMs named `DC1` or `DC2`, or another network on
`10.77.0.0/24`, the build stops at `Preflight`. Rename or remove them, or
change the names and addresses in `Lab.psd1` and `escript/matrix.config`.

## Building the lab

In an elevated PowerShell window, from the repository root:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\New-AdLab.ps1
```

`-ExecutionPolicy Bypass` applies to that one process only. Add
`-DesktopExperience` to install Windows Server with the desktop instead of
Server Core.

The build runs these stages in order. Each one checks what already exists, so
after a failure you can fix the cause and run the script again.
`-Stage <name>` runs `Preflight` and then that one stage.

1. `Preflight`: Hyper-V, disk space, memory, that the lab subnet is free, that
   no other VM uses the names `DC1` and `DC2`, and whether WSL is in
   mirrored mode
2. `Iso`: downloads the Windows Server 2025 evaluation ISO from Microsoft and
   checks its SHA-256. Pass `-IsoPath` (and `-IsoSha256`) to use an ISO you
   already have
3. `Secrets`: generates a random password for each domain administrator,
   each Directory Services Restore Mode password and each account `Secret` in
   `Lab.psd1` (accounts with the same `Secret` share a password), and saves
   them in `lab\secrets.clixml`, encrypted with DPAPI so that only your
   Windows account on this computer can read them
4. `BaseImage`: applies the chosen edition to a new VHDX with a UEFI layout.
   This disk is never booted; each VM gets a differencing disk on top of it
5. `Network`: creates the internal switch `ADLab` and gives the host
   `10.77.0.1/24`
6. `VMs`: creates and starts `DC1` and `DC2` with an `unattend.xml` that sets
   the computer name and the Administrator password
7. `Forest`: over PowerShell Direct, gives `DC1` its address, promotes it to
   the forest root, sets the lockout policy, adds the `corp.example.test` UPN
   suffix, allows simple binds over plain LDAP and creates the AMER accounts
8. `Child`: the same for `DC2` and the `emea` child domain
9. `Verify`: checks that `DC1` ports 389 and 3268 and `DC2` port 389 answer,
   checks the accounts and lockout policies, then binds as `AMER\rmqlookup`
   on `DC1` port 389, `DC2` port 389 and `DC1` port 3268 and reads
   `msDS-PrincipalName`
10. `HandOff`: writes the administrator and account passwords to
    `~/ad-lab-secrets.config` in the default WSL distribution (mode 600) and
    prints the command that checks the lab from WSL
11. `Baseline`: shuts down both DCs, checkpoints both as `baseline`, and
    starts them again

A transcript of each `New-AdLab.ps1` run goes to `lab\logs`. No password is
printed or put on a command line.

### The evaluation licence

The evaluation edition runs for 180 days. Microsoft may move or replace the
ISO; if the download or the hash check fails, download the ISO from the
[Evaluation Center](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025)
and pass `-IsoPath`. When the evaluation expires, rebuild the lab: restoring
the baseline checkpoint doesn't reset the clock.

## Day-to-day use

In an elevated PowerShell window, run
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` once, then:

```powershell
.\Start-AdLab.ps1    # DC1, then DC2, and waits until both answer
.\Stop-AdLab.ps1     # DC2, then DC1
.\Reset-AdLab.ps1    # back to the baseline checkpoint
.\Remove-AdLab.ps1   # removes the VMs, their disks and, if nothing else uses it, the switch
```

`Reset-AdLab.ps1` always restores both DCs together. Restoring only one would
roll back its view of the directory while the other remembers the newer
changes, and replication between them would stop.

`Remove-AdLab.ps1` keeps the ISO, the base images, the secrets and `lab\logs`
unless you add `-IncludeIso`, `-IncludeBaseImages` or `-IncludeSecrets`. It
only removes VMs whose disks are under `lab\vms`, and keeps the `ADLab` switch
while another VM uses it. It asks before each removal; add `-Confirm:$false`
to skip the prompts. `Reset-AdLab.ps1` asks too.

## Accounts

| Account | UPN | Purpose |
|---|---|---|
| `AMER\USER` | `USER@amer.example.test` | The same name exists in both domains |
| `EMEA\USER` | `USER@emea.amer.example.test` | Not visible to a search on DC1's port 389 |
| `AMER\svc`, `EMEA\svc` | `svc@...` in each domain | Same name and same password in both domains |
| `AMER\alt` | `alt@corp.example.test` | UPN suffix that differs from the domain |
| `EMEA\Jörg` | `joerg@emea.amer.example.test` | Non-ASCII `sAMAccountName` |
| `EMEA\ajs` (`AJS`) | `jsmith@amer.example.test` | Its UPN matches the implicit UPN of `AMER\jsmith` |
| `AMER\jsmith` (`JSmith`) | `john.smith@amer.example.test` | The account `AJS` must never resolve to |
| `AMER\rmqlookup` | `rmqlookup@amer.example.test` | An ordinary account for `dn_lookup_bind` |

Both domains lock an account out after 3 bad passwords for 15 minutes.

## WSL and the escripts

WSL's default NAT mode can't reach a Hyper-V internal switch. Set mirrored
mode in `%USERPROFILE%\.wslconfig`:

```ini
[wsl2]
networkingMode=mirrored
```

Then run `wsl --shutdown`, which stops every WSL process, and start WSL
again. In mirrored mode a listener on `0.0.0.0` in WSL is also reachable on
the host's other networks, so bind anything you start there, including a
RabbitMQ node, epmd and the management plugin, to `127.0.0.1`.

`escript/adlab.escript` reads `escript/matrix.config`, which describes the
lab and the test cases, and the secrets file that the `HandOff` stage writes.
It refuses a secrets file that other users can read.

```sh
E=/mnt/c/src/rabbitmq-active-directory-lab/escript/adlab.escript
escript "$E" check ~/ad-lab-secrets.config     # admin binds, lockout policy, every account, msDS-PrincipalName
escript "$E" search ~/ad-lab-secrets.config    # raw equality-match searches on ports 389 and 3268
escript "$E" state ~/ad-lab-secrets.config     # badPwdCount and lockoutTime of the watched accounts
escript "$E" unlock ~/ad-lab-secrets.config    # clears lockoutTime of the watched accounts
```

Run `check` first. It stops before any further binds if an account is
missing or its password doesn't work, because each failed bind counts towards
lockout.

The login matrix calls `rabbit_auth_backend_ldap:user_login_authentication/2`
directly, so it needs no broker and opens no ports. Run it from the root of a
`rabbitmq-server` checkout:

```sh
cd ~/src/rabbitmq-server
gmake -C deps/rabbitmq_auth_backend_ldap
escript "$E" matrix ~/ad-lab-secrets.config "$(git rev-parse --short HEAD)" > matrix.tsv
```

The first line is a header. Each line after it has the label given on the
command line, the plugin configuration, the login name, the password key, the
number of attempts, the result, the DN or the reason, and the `badPwdCount` and `lockoutTime` of
each watched account before and after. Watched accounts are unlocked and
their `badPwdCount` is reset between cases. Set `ADLAB_MATRIX` to use a
different `matrix.config`.

## Security notes

- The DCs have only the internal `ADLab` adapter. The `Network` stage refuses
  to continue if a NAT or IP forwarding covers the lab subnet
- Simple binds over plain LDAP are allowed on both DCs, so passwords cross
  the lab switch in clear text. This is only acceptable because the switch is
  isolated and the accounts are disposable. Don't copy this setting to a real
  directory
- Passwords exist only in `lab\secrets.clixml`, in `~/ad-lab-secrets.config`
  in WSL and on the VMs. The `unattend.xml` that carries the Administrator
  password is deleted when the `Forest` or `Child` stage first configures
  that VM
- The scripts don't change WinRM, `TrustedHosts` or CredSSP on the host

## Known gaps

- The build has run end to end once, with Server Core. A build with
  `-DesktopExperience` is untested
- Re-running `Forest` or `Child` after promotion but before the restart
  probably fails; restart the VM by hand and run the stage again
- A build run from PowerShell 7 itself is untested
- Removing the switch, and `Remove-AdLab.ps1` with `-IncludeIso`,
  `-IncludeBaseImages` or `-IncludeSecrets`, are untested

## Testing the scripts

```powershell
Install-Module Pester -MinimumVersion 5.6 -Scope CurrentUser -Force -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser
Import-Module Pester -MinimumVersion 5.6; Invoke-Pester ./tests
./tests/Invoke-ScriptAnalysis.ps1
```

The tests cover the parts that don't need Hyper-V. GitHub Actions runs them
under both Windows PowerShell 5.1 and PowerShell 7. All PowerShell files are
saved as UTF-8 with a byte-order mark, because Windows PowerShell 5.1 reads a
file without one in the ANSI code page; a test checks this.

`Invoke-ScriptAnalysis.ps1` retries the analysis in a new process when
PSScriptAnalyzer fails internally, which `1.24.0` and `1.25.0` sometimes do.

## License

[MIT](LICENSE)
