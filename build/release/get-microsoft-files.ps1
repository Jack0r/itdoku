#Requires -Version 5.1
<#
.SYNOPSIS
  Fetches three files of Microsoft that ITDoku needs to read Windows systems.
.DESCRIPTION
  Their license does not allow passing them on, so the download of ITDoku does not contain them. This script gets the
  package Microsoft.Management.Infrastructure.Runtime.Win directly from nuget.org, shows its license, takes the files
  out after your consent and checks them against fixed SHA-256 values. Run it on your own computer, not at the customer.
  ITDoku itself never connects to the internet.
.PARAMETER Source
  Path of an already downloaded .nupkg file, for a computer without internet.
.PARAMETER AcceptLicense
  Accepts the license of Microsoft without the question.
#>
param([string]$Source, [switch]$AcceptLicense)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Must be the version in the lock files; a test compares them.
$version = '3.0.0'
$url = "https://api.nuget.org/v3-flatcontainer/microsoft.management.infrastructure.runtime.win/$version/microsoft.management.infrastructure.runtime.win.$version.nupkg"
$files = @(
    @{ Entry = 'LICENSE.txt'; Target = 'microsoft-cim-license.txt'; Hash = 'ee5d22efde160810352055a04f9c0ee55afd66ff0e52512b5f624e4c8297e680' },
    @{ Entry = 'runtimes/win-x64/lib/netstandard1.6/microsoft.management.infrastructure.dll'; Hash = '50557f6674bc1570308b3f326ae7b6b72839cc9bbac8934ab16ff563178d28f9' },
    @{ Entry = 'runtimes/win-x64/lib/netstandard1.6/microsoft.management.infrastructure.native.dll'; Hash = 'ef675cf5c7e0e4ba6291e4644d3ceba378ce9685eb179c6afa8f0bf8f9cadc32' },
    @{ Entry = 'runtimes/win-x64/native/microsoft.management.infrastructure.native.unmanaged.dll'; Hash = '9bee4e35576355156f00e2e47ef57aa2c8ca64390c112f083a772f2219026293' }
)
Add-Type -AssemblyName System.IO.Compression

if ($Source) {
    $package = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Source).ProviderPath)
} else {
    "Downloading from nuget.org ..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $package = (Invoke-WebRequest $url -UseBasicParsing).Content
}

# Everything stays in memory: exactly the bytes that were checked are shown and written, and nothing is written before.
$zip = New-Object IO.Compression.ZipArchive((New-Object IO.MemoryStream(, $package)))
$sha = [Security.Cryptography.SHA256]::Create()
foreach ($f in $files) {
    if (-not $f.Target) { $f.Target = Split-Path $f.Entry -Leaf }
    $entry = $zip.GetEntry($f.Entry)
    if (-not $entry) { throw "$($f.Entry) is not in the package. Nothing was changed." }
    $stream = $entry.Open()
    $memory = New-Object IO.MemoryStream
    $stream.CopyTo($memory)
    $stream.Dispose()
    $f.Bytes = $memory.ToArray()
    $hash = [BitConverter]::ToString($sha.ComputeHash($f.Bytes)).Replace('-', '')
    if ($hash -ne $f.Hash) { throw "$($f.Entry) is not the expected file (SHA-256). Nothing was changed." }
}

if (-not $AcceptLicense) {
    [Text.Encoding]::UTF8.GetString($files[0].Bytes) | Out-Host
    ""
    "These are the license terms of Microsoft for the three files (shown above)."
    if ((Read-Host "Do you accept them? Type yes to continue") -ne 'yes') { "Cancelled, nothing was changed."; exit 1 }
}

try {
    foreach ($f in $files) { [IO.File]::WriteAllBytes((Join-Path $PSScriptRoot $f.Target), $f.Bytes) }
} catch {
    throw "The files could not be written completely. Close ITDoku and run this script again. $($_.Exception.Message)"
}
"Done. ITDoku can now read Windows systems. Do not pass this folder on to others with these files in it."
