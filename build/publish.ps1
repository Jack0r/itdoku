#Requires -Version 5.1
<#
.SYNOPSIS
  Builds the portable package (self-contained, a folder instead of a single file) and writes checksums.
.DESCRIPTION
  Single-file is deliberately not used: it unpacks native libraries to %TEMP%
  (traces in the profile of the customer's machine) and does not get along well with the PowerShell SDK.
#>
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')

if (Test-Path $Output) { Remove-Item $Output -Recurse -Force }

$common = @('-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
            '-p:PublishSingleFile=false', '-p:PublishReadyToRun=false', '-o', $Output)
dotnet publish (Join-Path $root 'src\ItDoku.App\ItDoku.App.csproj') @common
if ($LASTEXITCODE) { throw "Publishing the app failed" }
dotnet publish (Join-Path $root 'src\ItDoku.Cli\ItDoku.Cli.csproj') @common
if ($LASTEXITCODE) { throw "Publishing the CLI failed" }

# Checksums of all shipped files, so that customers can verify the package.
$files = Get-ChildItem $Output -Recurse -File | Sort-Object FullName
$lines = foreach ($f in $files) {
    $rel = $f.FullName.Substring((Resolve-Path $Output).Path.Length + 1)
    '{0}  {1}' -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $rel
}
Set-Content -Path (Join-Path $Output 'SHA256SUMS.txt') -Value $lines -Encoding UTF8
"Package: $Output ({0:N0} MB, {1} files)" -f (($files | Measure-Object Length -Sum).Sum / 1MB), $files.Count
