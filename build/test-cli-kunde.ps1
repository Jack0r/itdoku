#Requires -Version 5.1
<#
.SYNOPSIS
  Prueft "itdoku-cli run --kunde" am echten Programm: Ein Kundenprofil (Wegwerf-Kunde "ZZZ QA CLI" in einem Ordner
  unter %TEMP%) mit localhost als System von Hand wird ohne Assistenten gelesen; danach stehen der Lauf in der
  Laufliste und localhost unter den bekannten Adressen, die Abwahl bleibt erhalten.
.NOTES
  Nur lesend gegen localhost (CIM ueber DCOM mit dem angemeldeten Konto), ohne Zugangsdaten-Abfrage: Das Profil hat
  keine Vorlagen und es gibt keinen Tresor (Console.ReadKey geht bei umgeleiteter Eingabe nicht; die Abfragen sind
  so nicht testbar). Gegenproben: --kunde mit unbekanntem Kunden, zusammen mit --customer und mit einem Profil einer
  neueren Version muessen mit Exit 1 enden, ohne einen Laufordner anzulegen.
  Aus cmd, Git Bash oder Windows PowerShell starten.
#>
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$cli = Join-Path $root "src\ItDoku.Cli\bin\$Configuration\net10.0-windows\itdoku-cli.exe"
if (-not (Test-Path $cli)) { throw "Nicht gebaut: $cli (dotnet build ItDoku.slnx -c $Configuration)" }

$work = Join-Path $env:TEMP ('itdoku-cli-kunde-' + [guid]::NewGuid().ToString('N'))
$output = Join-Path $work 'Ausgabe'
$customer = 'ZZZ QA CLI'
$customerDir = Join-Path $output $customer
$failed = @()
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "  ok: $what" } else { Write-Host "  FEHLER: $what" -ForegroundColor Red; $script:failed += $what }
}
function Write-Profile([int]$version, [bool]$discovery = $false) {
    $profile = [ordered]@{
        Version = $version; Customer = $customer; Ranges = @(); Exclusions = @(); ManualTargets = @('localhost'); UseDiscovery = $discovery
        Deselected = @('10.0.0.7'); KnownTargets = @('10.0.0.7'); Credentials = @(); Runs = @()
    }
    New-Item -ItemType Directory -Force $customerDir | Out-Null
    # Ohne BOM, wie ITDoku selbst schreibt.
    [IO.File]::WriteAllText((Join-Path $customerDir 'kunde.json'), ($profile | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}
function Run-Cli([string[]]$cliArgs, [string]$answer = $null) {
    # Meldungen auf stderr sind hier erwartet; Windows PowerShell 5.1 machte sie unter "Stop" zum Abbruch.
    $ErrorActionPreference = 'Continue'
    # Antwort auf die Rueckfrage ueber die Standardeingabe (ReadLine); ohne Antwort keine Eingabe.
    if ($answer) { $out = $answer | & $cli @cliArgs 2>&1 | ForEach-Object { "$_" } }
    else { $out = & $cli @cliArgs 2>&1 | ForEach-Object { "$_" } }
    return @{ Exit = $LASTEXITCODE; Text = ($out -join "`n") }
}
function Run-Folders { @(Get-ChildItem $customerDir -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'run.json') }) }

try {
    Write-Host 'Gegenproben (Exit 1, kein Laufordner):'
    $r = Run-Cli @('run', '--kunde', 'ZZZ QA Unbekannt', '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'Kein Kundenprofil') 'unbekannter Kunde abgelehnt'
    Write-Profile 1
    $r = Run-Cli @('run', '--kunde', $customer, '--customer', $customer, '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'nicht zusammen') '--kunde mit --customer abgelehnt'
    Write-Profile 99
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output)
    Check ($r.Exit -eq 1 -and $r.Text -match 'neueren ITDoku-Version') 'Profil einer neueren Version abgelehnt'
    Check ((Get-Content (Join-Path $customerDir 'kunde.json') -Raw) -match '"Version":\s*99') 'Profil der neueren Version unveraendert'
    Write-Profile 1
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output, '--dns', '10.0.0.53')
    Check ($r.Exit -eq 1 -and $r.Text -match 'Bereich erg') '--dns ausserhalb des Zielbereichs abgelehnt'
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output, '--dns', 'dns.example.invalid')
    Check ($r.Exit -eq 1 -and $r.Text -match 'IP-Adresse') '--dns als Name abgelehnt'
    Check ((Run-Folders).Count -eq 0) 'kein Laufordner nach abgelehntem --dns'
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output) 'n'
    Check ($r.Exit -eq 2 -and $r.Text -match 'localhost') 'Rueckfrage zeigt die Systeme, "n" bricht ab (Exit 2)'
    Check ((Run-Folders).Count -eq 0) 'kein Laufordner angelegt'

    Write-Host 'Lauf aus dem Profil (localhost, Suche im Profil an, Rueckfrage mit "j"):'
    Write-Profile 1 $true
    # 127.0.0.1 liegt im ergaenzten Bereich; gefragt wird nichts, weil das einzige Ziel ein Name ist (localhost).
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output, '--dns', '127.0.0.1') 'j'
    Check ($r.Exit -in 0, 3) "Lauf beendet (Exit $($r.Exit))"
    Check ($r.Text -match 'DNS-Server:\s+.*127\.0\.0\.1') 'Rueckfrage nennt den DNS-Server'
    $runs = Run-Folders
    Check ($runs.Count -eq 1) 'genau ein Laufordner'
    # Windows PowerShell 5.1 gibt ein JSON-Array als ein Objekt weiter; erst die Pipeline rollt es aus.
    $read = @((Get-Content (Join-Path $runs[0].FullName 'targets.json') -Raw -Encoding UTF8 | ConvertFrom-Json) | ForEach-Object { $_ })
    Check ($read.Count -eq 1 -and $read[0].Address -eq 'localhost') 'nur localhost gelesen (keine Suche in 127.0.0.1)'
    $saved = Get-Content (Join-Path $customerDir 'kunde.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Check (@($saved.Ranges).Count -eq 0) '127.0.0.1 nicht als Bereich ins Profil uebernommen'
    Check (@($saved.Runs).Count -eq 1 -and $saved.Runs[0].Path -eq $runs[0].Name) 'Lauf in der Laufliste (relativ zum Kundenordner)'
    Check (@($saved.KnownTargets) -contains 'localhost' -and @($saved.KnownTargets) -contains '10.0.0.7') 'localhost bekannt, bisher Bekanntes bleibt'
    Check (@($saved.Deselected) -contains '10.0.0.7') 'Abwahl aus dem Assistenten bleibt'
    Check ($null -ne $saved.Saved) 'Speicherzeit gesetzt'
    Check ($saved.Version -eq 2) 'Profil als Version 2 geschrieben'
    Check (@($saved.DnsServers).Count -eq 1 -and $saved.DnsServers[0] -eq '127.0.0.1') '--dns ins Profil uebernommen'
    $html = Get-ChildItem $runs[0].FullName -Filter '*.html' -File | Select-Object -First 1
    Check ($null -ne $html) 'Dokument (HTML) erzeugt'
    Check ($r.Text -notmatch 'Kundenprofil nicht gespeichert') 'Profil ohne Fehler gespeichert'
    $marker = 'ZZZQA-Redaktion-Einleitung'
    Check ((Get-Content $html.FullName -Raw -Encoding UTF8) -notmatch $marker) 'ohne Redaktion keine eigene Einleitung (Gegenprobe)'
    $findingMarker = 'ZZZQA-Eigener-Befund'
    Check ((Get-Content $html.FullName -Raw -Encoding UTF8) -notmatch 'Befunde und Empfehlungen') 'ohne Redaktion kein Kapitel Befunde (Gegenprobe)'
    Check (@(Get-ChildItem $runs[0].FullName -Filter '*.xlsx' -File).Count -eq 0) 'ohne --excel keine Excel-Datei (Gegenprobe)'
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output, '--rueckfrage', 'nein', '--excel', 'vielleicht')
    Check ($r.Exit -eq 1 -and $r.Text -match '--excel') '--excel mit ungueltigem Wert abgelehnt'
    Check ((Run-Folders).Count -eq 1) 'kein Laufordner nach abgelehntem --excel'

    # Redaktion des Kunden: Der naechste Lauf muss sie uebernehmen und eine Kopie in den Laufordner legen.
    $redaction = [ordered]@{ Version = 1; Customer = $customer; Introduction = $marker; ManualFindings = @([ordered]@{ Priority = 'High'; Text = $findingMarker }) }
    [IO.File]::WriteAllText((Join-Path $customerDir 'redaktion.json'), ($redaction | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))

    Write-Host 'Zweiter Lauf ohne Rueckfrage (--rueckfrage nein), mit Redaktion:'
    $before = @(Run-Folders | ForEach-Object Name)
    $r = Run-Cli @('run', '--kunde', $customer, '--output', $output, '--rueckfrage', 'nein', '--excel', 'ja')
    Check ($r.Exit -in 0, 3) "Lauf beendet (Exit $($r.Exit))"
    $saved = Get-Content (Join-Path $customerDir 'kunde.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    Check (@($saved.Runs).Count -eq 2) 'beide Laeufe in der Laufliste'
    $second = @(Run-Folders | Where-Object { $before -notcontains $_.Name })
    Check ($second.Count -eq 1) 'genau ein neuer Laufordner'
    if ($second.Count -eq 1) {
        $html2 = Get-ChildItem $second[0].FullName -Filter '*.html' -File | Select-Object -First 1
        Check ($null -ne $html2 -and (Get-Content $html2.FullName -Raw -Encoding UTF8) -match $marker) 'Redaktion im Dokument (eigene Einleitung)'
        Check ($null -ne $html2 -and (Get-Content $html2.FullName -Raw -Encoding UTF8) -match "Befunde und Empfehlungen[\s\S]*$findingMarker") 'eigener Befund im Kapitel Befunde'
        Check (Test-Path (Join-Path $second[0].FullName 'redaktion.json')) 'Kopie der Redaktion im Laufordner'
        Check ($r.Text -notmatch 'Hinweis:') 'kein Hinweis auf eine unlesbare Redaktion'
        $xlsx = @(Get-ChildItem $second[0].FullName -Filter '*.xlsx' -File)
        Check ($xlsx.Count -eq 1 -and $r.Text -match 'Excel: ') 'mit --excel ja eine Excel-Datei (und im Text genannt)'
    }
}
finally {
    if (Test-Path $work) { Remove-Item -Recurse -Force $work }
}
if ($failed.Count -gt 0) { Write-Host "$($failed.Count) Pruefung(en) fehlgeschlagen." -ForegroundColor Red; exit 1 }
Write-Host 'Alle Pruefungen bestanden.'
exit 0
