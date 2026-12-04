#Requires -Version 5.1
<#
.SYNOPSIS
  Misst, was die Dateiauswahl der Oberflaeche (Logo waehlen) im Benutzerprofil hinterlaesst: Registry (HKCU, z. B.
  ComDlg32-Verlaeufe und ShellBags) sowie Dateien unter "Zuletzt verwendet" und im Vorschaubild-Speicher des Explorers.
.DESCRIPTION
  Braucht echte Bedienung: Das Skript kopiert das Paket in einen Wegwerf-Ordner, legt dort ein Test-Logo in einem Ordner mit
  eindeutigem Namen an, startet ITDoku und wartet, bis es beendet ist. Dazwischen waehlt der Bediener einmal dieses Logo
  (Anleitung erscheint). Vorher und nachher wird HKCU nach "itdoku", dem Wegwerf-Ordner und dem Ordnernamen des Logos
  durchsucht (wie build/test-traces.ps1); gemeldet wird, was neu ist. Exit 1, wenn Spuren gefunden wurden.

  Gegenprobe: -SelfTest startet ITDoku nicht, sondern legt selbst einen Wert mit dem Ordnernamen des Logos unter HKCU\Software
  an (wie eine Spur); er muss gefunden werden (Exit 1) und wird danach geloescht.

  Nicht aus einer laufenden PowerShell 7 (pwsh) starten (siehe test-traces.ps1). Nur auf dem Entwicklungsrechner, nie beim Kunden.
#>
param(
    [string]$Package = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'RegistryTraces.cs')

# Ohne "itdoku" im Namen: So prueft die Gegenprobe wirklich die Suche nach Ordner und Logo-Ordner, nicht nur nach "itdoku".
$runDir = Join-Path ([IO.Path]::GetTempPath()) ("zzzqa-dialog-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $runDir | Out-Null
# Langer Pfad: GetTempPath() kann Kurznamen (8.3) liefern, der Dialog speichert den langen.
$runDir = (Get-Item $runDir).FullName
Copy-Item (Join-Path $Package '*') $runDir -Recurse -Exclude 'Ausgabe'
$marker = 'ZZZQALogoOrdner' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$logoDir = Join-Path $runDir $marker
New-Item -ItemType Directory -Path $logoDir | Out-Null
$logo = Join-Path $logoDir 'zzzqa-logo.png'
# 1 x 1 Pixel, vollstaendiges PNG.
[IO.File]::WriteAllBytes($logo, [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))
$output = Join-Path $runDir 'ZZZQA-Ausgabe'
New-Item -ItemType Directory -Path $output | Out-Null

# "itdoku" fuer Programmnamen (z. B. LastVisitedPidlMRU), der Ordnername fuer Ordnerverlaeufe und ShellBags.
$needles = @('itdoku', $runDir.TrimEnd('\'), $marker)
$fileWatch = @(
    (Join-Path $env:APPDATA 'Microsoft\Windows\Recent'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Explorer')
)
"Durchsuche HKCU (vorher) ..."
$regBefore = [RegistryTraces]::Find($needles)
$selfKey = 'HKCU:\Software\ZZZQA-DialogSelfTest-' + [guid]::NewGuid().ToString('N')
$start = Get-Date
try {
    if ($SelfTest) {
        New-Item -Path $selfKey | Out-Null
        # Nur der Ordnername des Logos, wie in einem ShellBag-Eintrag (ohne "itdoku" und ohne den Paketordner).
        New-ItemProperty -Path $selfKey -Name 'Ordner' -Value $marker | Out-Null
    } else {
        ""
        "ITDoku startet jetzt. Bitte:"
        "  1. Im Schritt Projekt als Ausgabeordner eintragen:  $output"
        "  2. 'Firmenvorlage ...' -> 'Logo waehlen ...' -> diese Datei waehlen:  $logo"
        "  3. Im Fenster 'Abbrechen' und ITDoku schliessen (nichts speichern)."
        "Das Skript wartet, bis ITDoku beendet ist (hoechstens 15 Minuten)."
        $gui = Start-Process (Join-Path $runDir 'ITDoku.exe') -WorkingDirectory $runDir -PassThru
        if (-not $gui.WaitForExit(15 * 60 * 1000)) { taskkill /PID $gui.Id /T /F | Out-Null; "ITDoku nach 15 Minuten nicht beendet: abgebrochen."; exit 2 }
    }
    "Durchsuche HKCU (nachher) ..."
    $regAfter = [RegistryTraces]::Find($needles)
    $regHits = @($regAfter.Keys | Where-Object { -not $regBefore.ContainsKey($_) } | ForEach-Object { $regAfter[$_] })
    # Diese Ordner beschreibt Windows auch bei anderer Bedienung: alles Geaenderte nennen, mit dem Logo-Namen markiert.
    $fileHits = foreach ($dir in $fileWatch) {
        if (-not (Test-Path $dir)) { continue }
        Get-ChildItem $dir -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $start }
    }
    $found = $false
    if ($regHits.Count -gt 0) {
        "SPUREN GEFUNDEN (Registry):"
        $regHits | Sort-Object | ForEach-Object { "  $_" }
        $found = $true
    } else {
        "Keine neuen Eintraege in HKCU mit ITDoku, dem Paketordner oder dem Logo-Ordner."
    }
    if ($fileHits) {
        "Seit dem Start geaendert (kann auch von anderer Bedienung stammen; Namen mit 'zzzqa' sind sicher vom Test):"
        $fileHits | ForEach-Object { "  $($_.FullName)" }
        if ($fileHits | Where-Object { $_.Name -match '(?i)zzzqa' }) { $found = $true }
    } else {
        "Keine Aenderungen unter 'Zuletzt verwendet' und im Vorschaubild-Speicher."
    }
    if ($found) { exit 1 }
} finally {
    Remove-Item $runDir -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path $selfKey) { Remove-Item $selfKey -Recurse -Force }
}
