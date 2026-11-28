#Requires -Version 5.1
<#
.SYNOPSIS
  Prüft die Zusage "keine Spuren im Benutzerprofil": Startet das veröffentlichte Paket
  aus einem fremden Ordner und listet alle Dateien, die danach in typischen Profilorten
  neu oder geändert sind.
.NOTES
  %TEMP% wird auch von anderen Programmen beschrieben; gemeldet werden deshalb nur Einträge,
  deren Pfad nach .NET, PowerShell oder ITDoku aussieht. Gegenprobe: -SelfTest legt selbst
  eine passende Datei an, die gefunden werden muss.
#>
param(
    [string]$Package = (Join-Path $PSScriptRoot '..\publish\ITDoku'),
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'

$watch = @(
    $env:TEMP,
    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\PowerShell'),
    (Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell'),
    (Join-Path $env:USERPROFILE 'Documents\PowerShell'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\PowerShell'),
    (Join-Path $env:USERPROFILE '.dotnet')
) | Where-Object { $_ }
$pattern = '(?i)dotnet|\.net|powershell|ModuleAnalysis|itdoku|StartupProfileData|clr'

$runDir = Join-Path ([IO.Path]::GetTempPath()) ("itdoku-trace-" + [guid]::NewGuid().ToString('N'))
Copy-Item $Package $runDir -Recurse
$start = Get-Date
try {
    if ($SelfTest) {
        New-Item -ItemType File -Path (Join-Path $env:TEMP "itdoku-selftest-$([guid]::NewGuid().ToString('N')).txt") | Out-Null
    } else {
        & (Join-Path $runDir 'itdoku-cli.exe') preflight (Join-Path $runDir 'Ausgabe') | Out-Host
        # Oberflaeche: WPF laedt eigene Bausteine (Schriften, Themes); das Fenster schliesst sich nach dem Laden selbst.
        $gui = Start-Process (Join-Path $runDir 'ITDoku.exe') -ArgumentList '--smoke-exit' -WorkingDirectory $runDir -PassThru
        if (-not $gui.WaitForExit(60000)) { taskkill /PID $gui.Id /T /F | Out-Null; "Oberflaeche nach 60 s nicht beendet"; exit 1 }
        if ($gui.ExitCode -ne 0) { "Oberflaeche endete mit Exit $($gui.ExitCode)"; exit 1 }
        "Oberflaeche gestartet und geschlossen."
    }
    $hits = foreach ($dir in $watch) {
        if (-not (Test-Path $dir)) { continue }
        Get-ChildItem $dir -Recurse -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $start -and -not $_.FullName.StartsWith($runDir) -and $_.FullName -match $pattern }
    }
    if ($hits) {
        "SPUREN GEFUNDEN:"
        $hits | ForEach-Object { "  $($_.FullName)" }
        exit 1
    }
    "Keine Spuren in den Profilorten gefunden."
} finally {
    Remove-Item $runDir -Recurse -Force -ErrorAction SilentlyContinue
    if ($SelfTest) { Get-ChildItem $env:TEMP -Filter 'itdoku-selftest-*.txt' | Remove-Item -Force }
}
