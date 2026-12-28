<#
.SYNOPSIS
Runs PSScriptAnalyzer on the repository and fails on any finding.

.DESCRIPTION
PSScriptAnalyzer 1.24.0 and 1.25.0 sometimes fail inside a rule, and once
that happens every later file in the same session fails too. Each attempt
therefore runs in a new process, and the analysis is retried when it reports
errors rather than findings.

.PARAMETER Attempts
How many times to run the analysis before giving up.
#>
[CmdletBinding()]
param
(
    [ValidateRange(1, 10)]
    [int] $Attempts = 5
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$root = Split-Path -Path $PSScriptRoot -Parent
$exe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$command = @'
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$errors = $null
$found = Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1 -ErrorVariable errors 2>$null
if ($errors)
{
    $errors | ForEach-Object { 'analyzer error: {0}' -f $_ }
    exit 2
}
$found | Format-Table -Property ScriptName, Line, RuleName, Message -AutoSize -Wrap | Out-String -Width 200
if ($found)
{
    exit 1
}
exit 0
'@
$encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($command))

Push-Location -LiteralPath $root
try
{
    foreach ($attempt in 1..$Attempts)
    {
        & $exe -NoProfile -NonInteractive -EncodedCommand $encoded
        $code = $LASTEXITCODE
        if ($code -ne 2)
        {
            break
        }
        Write-Warning -Message "PSScriptAnalyzer failed internally on attempt $attempt of $Attempts."
    }
}
finally
{
    Pop-Location
}
exit $code
