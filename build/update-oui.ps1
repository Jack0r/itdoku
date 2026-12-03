#Requires -Version 5.1
<#
.SYNOPSIS
  Aktualisiert die eingebaute Herstellerliste für MAC-Adressen (src/ItDoku.Core/Net/mac-vendors.tsv).
.DESCRIPTION
  Nur auf dem Entwicklungsrechner ausführen: Lädt die drei öffentlichen Listen der IEEE Registration Authority
  (MA-L 24 Bit, MA-M 28 Bit, MA-S und IAB 36 Bit) in einen eigenen, leeren Ordner unter %TEMP%, liest sie als CSV und
  schreibt eine kompakte, sortierte Liste "Präfix<TAB>Hersteller". Das Programm selbst lädt nie etwas aus dem Internet;
  es liest nur die eingebaute Liste. Der Download-Ordner wird danach gelöscht.
#>
param(
    [string]$Output = (Join-Path $PSScriptRoot '..\src\ItDoku.Core\Net\mac-vendors.tsv')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Windows PowerShell 5.1 spricht ohne diese Zeile auf älteren Systemen kein TLS 1.2.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$sources = @(
    @{ Name = 'oui.csv';   Url = 'https://standards-oui.ieee.org/oui/oui.csv' },
    @{ Name = 'mam.csv';   Url = 'https://standards-oui.ieee.org/oui28/mam.csv' },
    @{ Name = 'oui36.csv'; Url = 'https://standards-oui.ieee.org/oui36/oui36.csv' },
    # Alte IAB-Blöcke (36 Bit, z. B. 00-50-C2): sonst bleibt bei vielen Industrie- und Embedded-Geräten der Hersteller leer.
    @{ Name = 'iab.csv';   Url = 'https://standards-oui.ieee.org/iab/iab.csv' }
)

# Heruntergeladene Dateien sind fremde Daten: eigener, leerer Ordner, nur als CSV gelesen, nie ausgeführt.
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
            # Steuerzeichen und doppelte Leerzeichen entfernen, Länge begrenzen (die Liste ist fremder Text).
            $name = ($row.'Organization Name' -replace '[\p{C}]', ' ' -replace '\s+', ' ').Trim()
            if ($name.Length -eq 0) { continue }
            if ($name.Length -gt 80) { $name = $name.Substring(0, 80).Trim() }
            $vendors[$prefix] = $name
        }
    }
    if ($vendors.Count -lt 30000) { throw "Nur $($vendors.Count) Einträge gelesen: Listen unvollständig?" }

    $lines = $vendors.GetEnumerator() | Sort-Object { $_.Key } | ForEach-Object { "$($_.Key)`t$($_.Value)" }
    $header = "# Quelle: IEEE Registration Authority (MA-L, MA-M, MA-S, IAB), Stand $(Get-Date -Format 'yyyy-MM-dd'). Erzeugt mit build/update-oui.ps1."
    $text = ((@($header) + $lines) -join "`n") + "`n"
    New-Item -ItemType Directory -Force -Path (Split-Path $Output) | Out-Null
    [IO.File]::WriteAllText($Output, $text, (New-Object Text.UTF8Encoding($false)))
    Write-Host "$($vendors.Count) Präfixe nach $Output geschrieben."
}
finally {
    Remove-Item -Recurse -Force $work
}
