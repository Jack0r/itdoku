#Requires -Version 5.1
<#
.SYNOPSIS
  Updates the built-in vendor list for MAC addresses (src/ItDoku.Core/Net/mac-vendors.tsv).
.DESCRIPTION
  Run on the development machine only: downloads the public lists of the IEEE Registration Authority
  (MA-L 24-bit, MA-M 28-bit, MA-S and IAB 36-bit) into its own empty folder under %TEMP%, reads them as CSV and
  writes a compact, sorted list "prefix<TAB>vendor". The program itself never downloads anything from the internet;
  it only reads the built-in list. The download folder is deleted afterwards.
#>
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\src\ItDoku.Core\Net\mac-vendors.tsv')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Without this line, Windows PowerShell 5.1 does not speak TLS 1.2 on older systems.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$sources = @(
    @{ Name = 'oui.csv';   Url = 'https://standards-oui.ieee.org/oui/oui.csv' },
    @{ Name = 'mam.csv';   Url = 'https://standards-oui.ieee.org/oui28/mam.csv' },
    @{ Name = 'oui36.csv'; Url = 'https://standards-oui.ieee.org/oui36/oui36.csv' },
    # Old IAB blocks (36-bit, e.g. 00-50-C2): otherwise the vendor stays empty for many industrial and embedded devices.
    @{ Name = 'iab.csv';   Url = 'https://standards-oui.ieee.org/iab/iab.csv' }
)

# Downloaded files are foreign data: own empty folder, only read as CSV, never executed.
$work = Join-Path ([IO.Path]::GetTempPath()) ('itdoku-oui-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $vendors = @{}
    foreach ($s in $sources) {
        $file = Join-Path $work $s.Name
        Invoke-WebRequest -Uri $s.Url -OutFile $file -UseBasicParsing
        foreach ($row in (Import-Csv -Path $file -Encoding UTF8)) {
            $prefix = ($row.Assignment -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            if ($prefix.Length -notin 6, 7, 9) { continue }
            # Remove control characters and double spaces, limit the length (the list is foreign text).
            $name = ($row.'Organization Name' -replace '[\p{C}]', ' ' -replace '\s+', ' ').Trim()
            if ($name.Length -eq 0) { continue }
            if ($name.Length -gt 80) { $name = $name.Substring(0, 80).Trim() }
            $vendors[$prefix] = $name
        }
    }
    if ($vendors.Count -lt 30000) { throw "Only $($vendors.Count) entries read: lists incomplete?" }

    $lines = $vendors.GetEnumerator() | Sort-Object { $_.Key } | ForEach-Object { "$($_.Key)`t$($_.Value)" }
    # "as of <date>": MacVendors.cs reads the list date with exactly this pattern.
    $header = "# Source: IEEE Registration Authority (MA-L, MA-M, MA-S, IAB), as of $(Get-Date -Format 'yyyy-MM-dd'). Generated with build/update-oui.ps1."
    $text = ((@($header) + $lines) -join "`n") + "`n"
    New-Item -ItemType Directory -Force -Path (Split-Path $Output) | Out-Null
    [IO.File]::WriteAllText($Output, $text, (New-Object Text.UTF8Encoding($false)))
    Write-Host "Wrote $($vendors.Count) prefixes to $Output."
}
finally {
    Remove-Item -Recurse -Force $work
}
