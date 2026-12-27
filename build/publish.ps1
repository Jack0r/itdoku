#Requires -Version 5.1
<#
.SYNOPSIS
  Builds the portable package (self-contained, a folder instead of a single file) and writes checksums.
.DESCRIPTION
  Single-file is deliberately not used: it unpacks native libraries to %TEMP%
  (traces in the profile of the customer's machine) and does not get along well with the PowerShell SDK.
.PARAMETER Release
  Builds the package for a public download: without the files whose license does not allow passing them on, with license
  texts and the script that fetches the missing files, and packed as a ZIP next to the folder.
#>
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [string]$Configuration = 'Release',
    [switch]$Release
)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')

if (Test-Path $Output) { Remove-Item $Output -Recurse -Force }

$common = @('-p:RestoreLockedMode=true', '-c', $Configuration, '-r', 'win-x64', '--self-contained', 'true',
            '-p:PublishSingleFile=false', '-p:PublishReadyToRun=false', '-o', $Output)
dotnet publish (Join-Path $root 'src\ItDoku.App\ItDoku.App.csproj') @common
if ($LASTEXITCODE) { throw "Publishing the app failed" }
dotnet publish (Join-Path $root 'src\ItDoku.Cli\ItDoku.Cli.csproj') @common
if ($LASTEXITCODE) { throw "Publishing the CLI failed" }

if ($Release) {
    # Not redistributable: the CIM runtime (needed for Windows systems, see build/release/get-microsoft-files.ps1).
    # Own license terms and not used by ITDoku: sni.dll.
    foreach ($name in 'microsoft.management.infrastructure.dll', 'microsoft.management.infrastructure.native.dll',
                      'microsoft.management.infrastructure.native.unmanaged.dll', 'sni.dll') {
        Remove-Item (Join-Path $Output $name) # an error if it is no longer there: then this list has to be checked
    }
    Copy-Item (Join-Path $PSScriptRoot 'release\*') $Output
    Copy-Item (Join-Path $root 'LICENSE') (Join-Path $Output 'LICENSE.txt')
    Copy-Item (Join-Path $root 'NOTICE.md') $Output
    & (Join-Path $PSScriptRoot 'third-party-licenses.ps1') -Package $Output
}

# Checksums of all shipped files, so that customers can verify the package.
$files = Get-ChildItem $Output -Recurse -File | Sort-Object FullName
$lines = foreach ($f in $files) {
    $rel = $f.FullName.Substring((Resolve-Path $Output).Path.Length + 1)
    '{0}  {1}' -f (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant(), $rel
}
Set-Content -Path (Join-Path $Output 'SHA256SUMS.txt') -Value $lines -Encoding UTF8
"Package: $Output ({0:N0} MB, {1} files)" -f (($files | Measure-Object Length -Sum).Sum / 1MB), $files.Count

if ($Release) {
    $version = ([xml](Get-Content (Join-Path $root 'Directory.Build.props'))).Project.PropertyGroup.Version | Where-Object { $_ }
    $zip = Join-Path (Split-Path (Resolve-Path $Output).Path) "ITDoku-$version-win-x64.zip"
    if (Test-Path $zip) { Remove-Item $zip }
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # File by file: CreateFromDirectory writes "\" into the names in Windows PowerShell, which other systems cannot unpack.
    $folder = (Resolve-Path $Output).Path
    $archive = [IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        foreach ($f in Get-ChildItem $folder -Recurse -File) {
            $name = 'ITDoku/' + $f.FullName.Substring($folder.Length + 1).Replace('\', '/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $f.FullName, $name, 'Optimal') | Out-Null
        }
    } finally { $archive.Dispose() }
    "Download: $zip ({0:N0} MB)" -f ((Get-Item $zip).Length / 1MB)
}
