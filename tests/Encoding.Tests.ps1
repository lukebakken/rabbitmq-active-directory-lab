# Windows PowerShell 5.1 reads a script without a byte-order mark in the ANSI
# code page, which garbles non-ASCII text such as Jörg.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Pester binds every test case key to a parameter.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseCompatibleCommands', '', Justification = 'Pester is not in the compatibility profiles.')]
param()

Describe 'Script encoding' {
    $root = Split-Path $PSScriptRoot -Parent
    $files = @(Get-ChildItem -Path $root -Recurse -File -Include *.ps1, *.psm1, *.psd1 |
            Where-Object { $_.FullName -notmatch '[\\/]lab[\\/]' } |
            ForEach-Object { @{ Name = $_.FullName.Substring($root.Length + 1); Path = $_.FullName } })

    It '<Name> starts with a UTF-8 byte-order mark' -TestCases $files {
        param($Name, $Path)
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue
    }
}
