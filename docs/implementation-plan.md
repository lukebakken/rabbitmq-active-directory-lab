# Implementation plan

The lab replaces a manual procedure: two Windows Server 2025 evaluation DCs
built by hand in Hyper-V Manager, configured from their consoles, then
tested from WSL with a set of separate Erlang scripts. The goal is to rebuild
the same lab from nothing with one command.

## Decisions

- Plain PowerShell, no lab framework. AutomatedLab changes WinRM,
  `TrustedHosts` and CredSSP on the host and has open issues with Windows
  Server 2025 and UEFI boot from a base disk. Vagrant's Hyper-V support is
  no longer maintained, and a Packer template would still need everything
  that happens after the first boot
- Windows PowerShell 5.1 syntax everywhere, so that the scripts run on a
  stock Windows 11 and inside the guests. The tests also run under
  PowerShell 7. PSScriptAnalyzer's compatible-syntax rule enforces 5.1, 7.0
  and 7.4
- The code follows the PowerShell approved verbs, singular nouns,
  comment-based help and `SupportsShouldProcess` for changes. The formatting
  rules match the ones in `chocolatey-beam/au-packages`
- All PowerShell files are UTF-8 with a byte-order mark. Without one,
  Windows PowerShell 5.1 reads them in the ANSI code page and `Jörg` breaks
- Server Core by default, Desktop Experience with `-DesktopExperience`
- Everything the build creates goes into `lab` in the repository, which Git
  ignores. It has to be on a local NTFS or ReFS drive
- The ISO is downloaded from Microsoft's CDN and checked against a pinned
  SHA-256, as other public image builders do. `-IsoPath` uses a local copy
- The guests are configured over PowerShell Direct, so the host needs no
  remoting changes and the VMs need no network path to the host beyond the
  lab switch
- Passwords are generated per lab, stored with DPAPI in
  `lab\secrets.clixml`, passed to the guests as `PSCredential` arguments,
  except the Administrator password, which goes in `unattend.xml`, and to
  WSL through a pipe into a mode 600 file. They never appear on a command
  line, in the repository or in the transcript
- Generated passwords are ASCII, avoid quotes, backslashes, XML
  metacharacters and `$`, and contain no three-character piece of the account
  name, so that the domain password filter accepts them
- LDAP signing is relaxed by editing the Default Domain Controllers Policy's
  security template in SYSVOL (`LDAPServerIntegrity=4,1`,
  `LDAPServerEnforceIntegrity=4,0`), bumping the policy version in `GPT.INI`
  and in AD, and setting the same registry values directly. That is what the
  two settings in GPMC write
- The VMs get a static address over PowerShell Direct rather than through
  `unattend.xml`, which keeps the template independent of the adapter name
- The escripts are one script, `adlab.escript`, with subcommands. The lab
  layout and the test cases are in `matrix.config`, which is committed and
  holds no secrets; passwords are referenced by key and read from the
  secrets file
- The baseline checkpoint is taken with both DCs shut down, and both are
  always restored together, to avoid an update sequence number rollback

## Stages of `New-AdLab.ps1`

`Preflight`, `Iso`, `Secrets`, `BaseImage`, `Network`, `VMs`, `Forest`,
`Child`, `Verify`, `HandOff` and `Baseline`, as described in the README.
Each stage checks the current state first, so a failed run can be restarted,
and `-Stage` runs `Preflight` and then one stage.

## Verification so far

- The full build ran stage by stage on a Windows 11 Pro host on 2026-12-28,
  Server Core, from an elevated PowerShell 7 window that started Windows
  PowerShell 5.1. Both VMs booted with Secure Boot, promotion and the
  reboots worked over PowerShell Direct, and simple binds worked after the
  LDAP signing change without a restart
- From WSL, `adlab.escript check` passed, port 3268 answered on both DCs, and
  `matrix` ran 154 cases. The passwordless logins that succeed are all in
  the `*-otherbind` configurations, and the watched accounts end with
  `badPwdCount` 0
- Fixed during that run: `$PSScriptRoot` in parameter defaults, transcripts
  without `Write-Information` output, BITS failing when elevated, the
  `New-VHD` file name, `bcdboot.exe` from the image failing on the host, a
  second MSR partition, drive letters left behind after `Dismount-VHD`,
  letters mapped in the unelevated session, Explorer reacting to a temporary
  drive letter, and the AD module's warning about the `AD:` drive
- `Stop-AdLab.ps1`, `Start-AdLab.ps1` and `Reset-AdLab.ps1` worked on the
  built lab, and `check` passed after the reset. `Remove-AdLab.ps1` removed
  the VMs and their disks and kept the ISO, base image and secrets; it kept
  the switch while other VMs used it, and removed it and the host address
  once they were gone
- The Pester tests and PSScriptAnalyzer pass under PowerShell `7.7.1` on
  Linux and under Windows PowerShell 5.1

## Still to verify

1. A build with `-DesktopExperience`
2. Re-running a stage after it failed half-way, for example `Forest` between
   promotion and the restart
3. A build run from PowerShell 7 itself
4. `Remove-AdLab.ps1` with `-IncludeIso`, `-IncludeBaseImages` or
   `-IncludeSecrets`
